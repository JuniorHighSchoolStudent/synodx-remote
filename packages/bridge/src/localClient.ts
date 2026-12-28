import type { RpcRequestEnvelope, RpcResponseEnvelope } from '@synodx/protocol';
import { isSafeTargetId, MOBILE_FEED_SCHEMA, RPC_SCHEMA } from '@synodx/protocol';
import {
  extractPositiveResolvedHelpIds,
  fetchAggregatedMobileFeed,
  validateProjectScopeForResolved,
  verifyInboxScopeProvenance,
  verifyMobileFeedScopeProvenance,
  verifyTurnsScopeProvenance,
  type AdapterFetchJson,
} from './mobileFeedAdapter.js';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export function assertLoopbackBaseUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('local_url_invalid_scheme');
  }
  if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error('local_url_must_be_loopback');
  }
  return parsed;
}

export function validateRpcApiPath(apiPath: string): string {
  if (typeof apiPath !== 'string' || !apiPath.startsWith('/api/v1/')) {
    throw new Error('rpc_path_not_allowed');
  }
  if (apiPath.includes('..') || apiPath.includes('\\') || apiPath.includes('://') || apiPath.includes('\0')) {
    throw new Error('rpc_path_not_allowed');
  }
  return apiPath;
}

export interface LoopbackClientOptions {
  fetchFn?: typeof fetch;
  hostId?: string;
  getLatestCursor?: () => string;
  supplementaryInboxTimeoutMs?: number;
}

export interface ExecuteRpcOptions {
  signal?: AbortSignal;
  requiredProjectScope?: string;
}

const DEFAULT_SUPPLEMENTARY_INBOX_TIMEOUT_MS = 1500;

export interface JsonFetchResult {
  status: number;
  body: unknown;
}

/** Shared loopback + redirect:'error' + device-token GET for the mobile feed adapter. */
export function createLoopbackFetchJson(
  baseUrl: string,
  deviceToken: string,
  fetchImpl: typeof fetch,
): AdapterFetchJson {
  const base = assertLoopbackBaseUrl(baseUrl);
  return async (path, query) => {
    const target = new URL(validateRpcApiPath(path), base);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (typeof v === 'string') target.searchParams.set(k, v);
      }
    }
    return fetchJsonResponse(target.toString(), {
      method: 'GET',
      headers: { Authorization: `Bearer ${deviceToken}`, Accept: 'application/json' },
      redirect: 'error',
    }, fetchImpl);
  };
}

export async function fetchJsonResponse(
  url: string,
  init: RequestInit,
  fetchImpl: typeof fetch,
): Promise<JsonFetchResult> {
  const response = await fetchImpl(url, init);
  if (response.status >= 300 && response.status < 400) {
    throw new Error('local_redirect_rejected');
  }
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = { raw: text.slice(0, 1024) };
  }
  return { status: response.status, body };
}

function isSuccessStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

/** Verifies upstream response scope provenance for scoped read routes on restricted devices. */
export function verifyScopedReadProvenance(
  routePath: string,
  body: unknown,
  requiredProjectScope: string,
): boolean {
  if (routePath === '/api/v1/mobile/feed') return verifyMobileFeedScopeProvenance(body, requiredProjectScope);
  if (routePath === '/api/v1/turns') return verifyTurnsScopeProvenance(body, requiredProjectScope);
  if (routePath === '/api/v1/inbox') return verifyInboxScopeProvenance(body, requiredProjectScope);
  return true;
}

export class LoopbackSynodxClient {
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;
  private readonly hostId: string;
  private readonly getLatestCursor?: () => string;
  private readonly supplementaryInboxTimeoutMs: number;

  constructor(localBaseUrl: string, fetchFnOrOptions?: typeof fetch | LoopbackClientOptions) {
    this.baseUrl = assertLoopbackBaseUrl(localBaseUrl);
    this.supplementaryInboxTimeoutMs =
      typeof fetchFnOrOptions === 'function'
        ? DEFAULT_SUPPLEMENTARY_INBOX_TIMEOUT_MS
        : fetchFnOrOptions?.supplementaryInboxTimeoutMs ?? DEFAULT_SUPPLEMENTARY_INBOX_TIMEOUT_MS;
    if (typeof fetchFnOrOptions === 'function') {
      this.fetchImpl = fetchFnOrOptions;
      this.hostId = 'local-host';
    } else {
      this.fetchImpl = fetchFnOrOptions?.fetchFn ?? globalThis.fetch;
      this.hostId = fetchFnOrOptions?.hostId ?? 'local-host';
      this.getLatestCursor = fetchFnOrOptions?.getLatestCursor;
    }
  }

  async executeRpc(
    req: RpcRequestEnvelope,
    deviceToken: string,
    options?: ExecuteRpcOptions,
  ): Promise<RpcResponseEnvelope> {
    const aborted = (): RpcResponseEnvelope => ({
      schema: RPC_SCHEMA, kind: 'res', req_id: req.req_id, status: 502, body: { error: 'rpc_aborted' },
    });
    if (options?.signal?.aborted) return aborted();
    let safePath: string;
    try {
      safePath = validateRpcApiPath(req.path);
    } catch {
      return { schema: RPC_SCHEMA, kind: 'res', req_id: req.req_id, status: 403, body: { error: 'rpc_path_not_allowed' } };
    }
    const requiredScope = options?.requiredProjectScope?.trim() || undefined;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${deviceToken}`,
      Accept: 'application/json',
    };
    try {
      const result = req.method === 'GET' && safePath === '/api/v1/mobile/feed'
        ? await this.executeMobileFeed(req, deviceToken, headers, options?.signal, requiredScope)
        : await this.executeDirect(req, safePath, headers, options?.signal, requiredScope);
      if (options?.signal?.aborted) return aborted();
      return { schema: RPC_SCHEMA, kind: 'res', req_id: req.req_id, status: result.status, body: result.body };
    } catch (err) {
      if (options?.signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return aborted();
      return {
        schema: RPC_SCHEMA,
        kind: 'res',
        req_id: req.req_id,
        status: 502,
        body: { error: 'local_synodx_unreachable', detail: err instanceof Error ? err.message : 'fetch_failed' },
      };
    }
  }

  private buildTarget(safePath: string, query?: Record<string, string>): string {
    const target = new URL(safePath, this.baseUrl);
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (typeof v === 'string') target.searchParams.set(k, v);
      }
    }
    return target.toString();
  }

  private async executeDirect(
    req: RpcRequestEnvelope,
    safePath: string,
    headers: Record<string, string>,
    signal?: AbortSignal,
    requiredScope?: string,
  ): Promise<JsonFetchResult> {
    const init: RequestInit = { method: req.method, headers, redirect: 'error', signal };
    if (req.method === 'POST') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(req.body ?? {});
    }
    const result = await fetchJsonResponse(this.buildTarget(safePath, req.query), init, this.fetchImpl);
    if (req.method === 'GET' && requiredScope && isSuccessStatus(result.status)) {
      if (!verifyScopedReadProvenance(safePath, result.body, requiredScope)) {
        return { status: 403, body: { error: 'project_scope_forbidden' } };
      }
    }
    return result;
  }

  private async executeMobileFeed(
    req: RpcRequestEnvelope,
    deviceToken: string,
    headers: Record<string, string>,
    signal?: AbortSignal,
    requiredScope?: string,
  ): Promise<JsonFetchResult> {
    const upstream = await fetchJsonResponse(
      this.buildTarget('/api/v1/mobile/feed', req.query),
      { method: 'GET', headers, redirect: 'error', signal },
      this.fetchImpl,
    );
    let cleanBody: unknown = upstream.body;
    if (isSuccessStatus(upstream.status) && isRecord(upstream.body)) {
      const { resolved_help_ids: _ignored, ...rest } = upstream.body;
      cleanBody = rest;
    }
    if (isSuccessStatus(upstream.status) && requiredScope) {
      if (!verifyMobileFeedScopeProvenance(cleanBody, requiredScope)) {
        return { status: 403, body: { error: 'project_scope_forbidden' } };
      }
    }
    const parsedExpectedRevision = parseExpectedFeedRevision(req.query?.expected_revision);
    const expectedFeedRevision = parsedExpectedRevision === 'invalid' ? -1 : parsedExpectedRevision;
    if (upstream.status === 200 && isValidNativeFeedBody(cleanBody, expectedFeedRevision)) {
      try {
        return await this.attachResolvedHelpIds(req, headers, signal, cleanBody, requiredScope);
      } catch {
        return { status: 200, body: cleanBody };
      }
    }
    if (upstream.status !== 404) return { ...upstream, body: cleanBody };
    return fetchAggregatedMobileFeed({
      fetchJson: createLoopbackFetchJson(this.baseUrl.toString(), deviceToken, this.fetchImpl),
      hostId: this.hostId,
      projectId: typeof req.query?.project === 'string' ? req.query.project : '',
      latestCursor: this.getLatestCursor?.() ?? '',
      expectedFeedRevision,
      requiredProjectScope: requiredScope,
    });
  }

  private async fetchSupplementaryInbox(
    url: string,
    headers: Record<string, string>,
    signal: AbortSignal | undefined,
  ): Promise<JsonFetchResult | null> {
    const controller = new AbortController();
    const onUpstreamAbort = () => controller.abort();
    if (signal?.aborted) controller.abort();
    else signal?.addEventListener('abort', onUpstreamAbort, { once: true });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<null>((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve(null);
      }, Math.max(1, this.supplementaryInboxTimeoutMs));
    });
    try {
      return await Promise.race([
        fetchJsonResponse(
          url,
          { method: 'GET', headers, redirect: 'error', signal: controller.signal },
          this.fetchImpl,
        ),
        timedOut,
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      signal?.removeEventListener('abort', onUpstreamAbort);
    }
  }

  private async attachResolvedHelpIds(
    req: RpcRequestEnvelope,
    headers: Record<string, string>,
    signal: AbortSignal | undefined,
    feedBody: Record<string, unknown>,
    requiredScope?: string,
  ): Promise<JsonFetchResult> {
    const query = typeof req.query?.project === 'string' ? { project: req.query.project } : undefined;
    const inbox = await this.fetchSupplementaryInbox(
      this.buildTarget('/api/v1/inbox', query),
      headers,
      signal,
    );
    if (!inbox || inbox.status !== 200 || !isRecord(inbox.body)) return { status: 200, body: feedBody };
    const inboxBody = inbox.body;
    if (requiredScope && !verifyInboxScopeProvenance(inboxBody, requiredScope)) {
      return { status: 200, body: feedBody };
    }
    const feedRevision = feedBody.inbox_revision;
    if (!isPositiveSafeInt(inboxBody.inbox_revision) || inboxBody.inbox_revision !== feedRevision) {
      return { status: 200, body: feedBody };
    }
    const effectiveProjectId = typeof feedBody.project_id === 'string' ? feedBody.project_id.trim() : '';
    const requestedProject = typeof req.query?.project === 'string' ? req.query.project.trim() : undefined;
    if (requestedProject !== undefined && requestedProject !== effectiveProjectId) {
      return { status: 200, body: feedBody };
    }
    if (!validateProjectScopeForResolved(inboxBody.project_id, effectiveProjectId)) {
      return { status: 200, body: feedBody };
    }
    const pendingApprovalIds = new Set<string>();
    for (const entry of feedBody.pending_approvals as Array<Record<string, unknown>>) {
      if (isSafeTargetId(entry.id)) pendingApprovalIds.add(entry.id.trim());
    }
    const resolved = extractPositiveResolvedHelpIds(
      inboxBody.help_requests,
      inboxBody.inbox_revision,
      feedRevision,
      pendingApprovalIds,
      effectiveProjectId,
    );
    if (resolved === undefined || resolved.length === 0) return { status: 200, body: feedBody };
    return { status: 200, body: { ...feedBody, resolved_help_ids: resolved } };
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function parseExpectedFeedRevision(raw: unknown): number | 'invalid' | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || !/^[1-9]\d*$/.test(raw)) return 'invalid';
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) ? parsed : 'invalid';
}

function isValidNativeFeedBody(body: unknown, expectedRevision?: number): body is Record<string, unknown> {
  if (!isRecord(body) || body.schema !== MOBILE_FEED_SCHEMA) return false;
  if (typeof body.host_id !== 'string' || !body.host_id.trim()) return false;
  if (typeof body.project_id !== 'string' || !body.project_id.trim()) return false;
  if (!isPositiveSafeInt(body.inbox_revision)) return false;
  const revision = body.inbox_revision;
  if (body.expected_revision !== undefined && body.expected_revision !== revision) return false;
  if (expectedRevision !== undefined && expectedRevision !== revision) return false;
  if (!Array.isArray(body.pending_approvals)) return false;
  for (const entry of body.pending_approvals) {
    if (!isRecord(entry)) return false;
    if (typeof entry.id !== 'string' || !entry.id.trim()) return false;
    if (entry.kind !== 'help_request' && entry.kind !== 'turn_approval') return false;
    if (typeof entry.status !== 'string' || !entry.status.trim()) return false;
    if (entry.expected_revision !== undefined && entry.expected_revision !== revision) return false;
  }
  return true;
}
