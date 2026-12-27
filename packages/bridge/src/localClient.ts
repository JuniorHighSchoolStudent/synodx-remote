import type { RpcRequestEnvelope, RpcResponseEnvelope } from '@synodx/protocol';
import { RPC_SCHEMA } from '@synodx/protocol';
import { fetchAggregatedMobileFeed, type AdapterFetchJson } from './mobileFeedAdapter.js';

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
}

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

export class LoopbackSynodxClient {
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;
  private readonly hostId: string;
  private readonly getLatestCursor?: () => string;

  constructor(localBaseUrl: string, fetchFnOrOptions?: typeof fetch | LoopbackClientOptions) {
    this.baseUrl = assertLoopbackBaseUrl(localBaseUrl);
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
    options?: { signal?: AbortSignal },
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
    const headers: Record<string, string> = {
      Authorization: `Bearer ${deviceToken}`,
      Accept: 'application/json',
    };
    try {
      const result = req.method === 'GET' && safePath === '/api/v1/mobile/feed'
        ? await this.executeMobileFeed(req, deviceToken, headers, options?.signal)
        : await this.executeDirect(req, safePath, headers, options?.signal);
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
  ): Promise<JsonFetchResult> {
    const init: RequestInit = { method: req.method, headers, redirect: 'error', signal };
    if (req.method === 'POST') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(req.body ?? {});
    }
    return fetchJsonResponse(this.buildTarget(safePath, req.query), init, this.fetchImpl);
  }

  private async executeMobileFeed(
    req: RpcRequestEnvelope,
    deviceToken: string,
    headers: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<JsonFetchResult> {
    const upstream = await fetchJsonResponse(
      this.buildTarget('/api/v1/mobile/feed', req.query),
      { method: 'GET', headers, redirect: 'error', signal },
      this.fetchImpl,
    );
    if (upstream.status !== 404) return upstream;
    return fetchAggregatedMobileFeed({
      fetchJson: createLoopbackFetchJson(this.baseUrl.toString(), deviceToken, this.fetchImpl),
      hostId: this.hostId,
      projectId: req.query?.project ?? '',
      latestCursor: this.getLatestCursor?.() ?? '',
    });
  }
}
