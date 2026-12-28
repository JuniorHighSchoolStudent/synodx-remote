import { createHash } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  buildWeComMessageBody,
  buildWeComTaskId,
  isValidWeComTaskId,
  projectExternalNotifySummary,
  type WeComEgressPayload,
} from '@synodx/protocol';

const MAX_EGRESS_BODY = 32 * 1024;
const WECOM_ORIGIN = 'https://qyapi.weixin.qq.com';
const DEFAULT_EGRESS_TIMEOUT_MS = 8000;
const MAX_TOKEN_CACHE_ENTRIES = 64;
const TOKEN_REFRESH_MARGIN_MS = 30_000;

export interface WeComUrlValidationOptions {
  allowedPwaOrigins?: string[];
  allowLoopbackUrl?: boolean;
}

export interface WeComEgressOptions {
  fetchFn?: typeof fetch;
  signal?: AbortSignal;
  tokenCache?: WeComTokenCache;
  timeoutMs?: number;
  allowedPwaOrigins?: string[];
  allowLoopbackUrl?: boolean;
  nowMs?: () => number;
}

interface TokenEntry {
  token: string;
  generation: number;
  expiresAt: number;
}

interface RefreshEntry {
  generation: number;
  controller: AbortController;
  timer: ReturnType<typeof setTimeout>;
  deadlineAt: number;
  waiters: number;
  promise: Promise<TokenEntry>;
}

function safeCode(err: unknown): string {
  const message = err instanceof Error ? err.message : '';
  return /^[a-z0-9_]+$/.test(message) ? message : 'wecom_egress_failed';
}

function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>): void {
  if (res.headersSent || res.writableEnded) return;
  const raw = Buffer.from(JSON.stringify(body), 'utf-8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(raw.byteLength),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(raw);
}

function sendDraining(res: ServerResponse): number {
  sendJson(res, 503, { ok: false, error: 'relay_draining' });
  return 503;
}

async function readJsonBody(req: IncomingMessage, signal: AbortSignal): Promise<Record<string, unknown>> {
  let onAbort: (() => void) | undefined;
  try {
    const reader = (async () => {
      const chunks: Buffer[] = [];
      let total = 0;
      for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.byteLength;
        if (total > MAX_EGRESS_BODY) throw new Error('payload_too_large');
        chunks.push(buf);
      }
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
      if (!parsed || typeof parsed !== 'object') throw new Error('invalid_json');
      return parsed as Record<string, unknown>;
    })();
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => reject(new Error('relay_draining'));
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    });
    return await Promise.race([reader, aborted]);
  } finally {
    if (onAbort) signal.removeEventListener('abort', onAbort);
  }
}

export function validateWeComUrl(rawUrl: unknown, options: WeComUrlValidationOptions = {}): string {
  if (typeof rawUrl !== 'string') throw new Error('invalid_target_url');
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('invalid_target_url');
  }
  if (parsed.username || parsed.password) throw new Error('wecom_url_credentials_forbidden');
  if (parsed.protocol === 'http:') {
    const loopback = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'
      || parsed.hostname === '::1' || parsed.hostname === '[::1]';
    if (options.allowLoopbackUrl !== true || !loopback) throw new Error('wecom_url_scheme_invalid');
  } else if (parsed.protocol !== 'https:') {
    throw new Error('wecom_url_scheme_invalid');
  }
  const allowed = options.allowedPwaOrigins;
  if (allowed && allowed.length > 0 && !allowed.includes(parsed.origin)) {
    throw new Error('wecom_url_origin_not_allowed');
  }
  return parsed.toString();
}

function parseEgressRequest(raw: Record<string, unknown>, options: WeComUrlValidationOptions): WeComEgressPayload {
  const agentId = Number(raw.agent_id);
  if (
    typeof raw.corp_id !== 'string' || !raw.corp_id ||
    typeof raw.corp_secret !== 'string' || !raw.corp_secret ||
    typeof raw.to_user !== 'string' || !raw.to_user ||
    !Number.isInteger(agentId) || agentId < 1 ||
    raw.summary === undefined || raw.summary === null || typeof raw.summary !== 'object'
  ) {
    throw new Error('invalid_wecom_payload');
  }
  if (raw.interactive_buttons !== undefined && typeof raw.interactive_buttons !== 'boolean') {
    throw new Error('invalid_interactive_buttons');
  }
  const interactiveButtons = raw.interactive_buttons === true;
  const summary = projectExternalNotifySummary(raw.summary, 'sanitized_card');
  let taskId: string | undefined;
  if (raw.task_id !== undefined) {
    if (!isValidWeComTaskId(raw.task_id)) throw new Error('invalid_wecom_task_id');
    taskId = raw.task_id;
  } else if (interactiveButtons) {
    taskId = buildWeComTaskId({
      hostId: summary.host_id,
      projectId: summary.scope_project_id,
      targetId: summary.target_id,
      expectedRevision: summary.expected_revision,
    });
  }
  const payload: WeComEgressPayload = {
    corp_id: raw.corp_id,
    corp_secret: raw.corp_secret,
    agent_id: agentId,
    to_user: raw.to_user,
    summary,
    url: validateWeComUrl(raw.url, options),
  };
  if (interactiveButtons) payload.interactive_buttons = true;
  if (taskId !== undefined) payload.task_id = taskId;
  return payload;
}

function waitWithSignal<T>(promise: Promise<T>, signal: AbortSignal, code = 'wecom_timeout'): Promise<T> {
  if (signal.aborted) return Promise.reject(new Error(code));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new Error(code));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
  });
}

function tokenCacheKey(corpId: string, corpSecret: string): string {
  return `${corpId}:${createHash('sha256').update(corpSecret, 'utf8').digest('hex')}`;
}

export class WeComTokenCache {
  private readonly entries = new Map<string, TokenEntry>();
  private readonly inflight = new Map<string, RefreshEntry>();
  private generationSeq = 0;

  constructor(
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
    private readonly nowMs: () => number = Date.now,
  ) {}

  async getToken(
    corpId: string, corpSecret: string, signal: AbortSignal, callerDeadlineAt: number,
  ): Promise<TokenEntry> {
    const key = tokenCacheKey(corpId, corpSecret);
    const cached = this.entries.get(key);
    if (cached && cached.expiresAt > this.nowMs() + TOKEN_REFRESH_MARGIN_MS) {
      this.entries.delete(key);
      this.entries.set(key, cached);
      return cached;
    }
    return await this.refresh(key, corpId, corpSecret, signal, callerDeadlineAt);
  }

  invalidate(corpId: string, corpSecret: string, failedGeneration: number): void {
    const key = tokenCacheKey(corpId, corpSecret);
    const cached = this.entries.get(key);
    if (cached && cached.generation === failedGeneration) this.entries.delete(key);
  }

  private put(key: string, entry: TokenEntry): void {
    if (this.entries.has(key)) this.entries.delete(key);
    else if (this.entries.size >= MAX_TOKEN_CACHE_ENTRIES) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    this.entries.set(key, entry);
  }

  private refresh(
    key: string, corpId: string, corpSecret: string, signal: AbortSignal, callerDeadlineAt: number,
  ): Promise<TokenEntry> {
    const existing = this.inflight.get(key);
    if (existing && !existing.controller.signal.aborted) {
      if (callerDeadlineAt > existing.deadlineAt) {
        existing.deadlineAt = callerDeadlineAt;
        clearTimeout(existing.timer);
        existing.timer = setTimeout(() => existing.controller.abort(), Math.max(1, callerDeadlineAt - this.nowMs()));
      }
      return this.joinRefresh(key, existing, signal);
    }
    const generation = ++this.generationSeq;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1, callerDeadlineAt - this.nowMs()));
    const entry: RefreshEntry = {
      generation,
      controller,
      timer,
      deadlineAt: callerDeadlineAt,
      waiters: 0,
      promise: waitWithSignal(this.fetchTokenRaw(key, corpId, corpSecret, controller.signal, generation), controller.signal)
        .finally(() => {
          clearTimeout(timer);
          if (this.inflight.get(key) === entry) this.inflight.delete(key);
        }),
    };
    entry.promise.catch(() => undefined);
    this.inflight.set(key, entry);
    return this.joinRefresh(key, entry, signal);
  }

  private async joinRefresh(key: string, entry: RefreshEntry, signal: AbortSignal): Promise<TokenEntry> {
    entry.waiters += 1;
    try {
      return await waitWithSignal(entry.promise, signal);
    } finally {
      entry.waiters -= 1;
      if (entry.waiters === 0 && this.inflight.get(key) === entry) entry.controller.abort();
    }
  }

  private async fetchTokenRaw(
    key: string, corpId: string, corpSecret: string, signal: AbortSignal, generation: number,
  ): Promise<TokenEntry> {
    const qs = new URLSearchParams({ corpid: corpId, corpsecret: corpSecret });
    const res = await this.fetchImpl(`${WECOM_ORIGIN}/cgi-bin/gettoken?${qs.toString()}`, {
      method: 'GET',
      redirect: 'error',
      signal,
    });
    if (signal.aborted) throw new Error('wecom_timeout');
    if (!res.ok) throw new Error(`wecom_token_http_${res.status}`);
    let data: { errcode?: number; access_token?: string; expires_in?: number };
    try {
      data = (await res.json()) as typeof data;
    } catch {
      throw new Error('wecom_token_invalid_json');
    }
    if (signal.aborted) throw new Error('wecom_timeout');
    if (data.errcode !== undefined && data.errcode !== 0) {
      throw new Error(`wecom_token_error_${Number.isInteger(data.errcode) ? data.errcode : 'unknown'}`);
    }
    if (typeof data.access_token !== 'string' || !data.access_token) throw new Error('wecom_token_missing');
    const ttlMs = typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) && data.expires_in > 60
      ? Math.min((data.expires_in - 60) * 1000, 7_200_000)
      : 0;
    const entry: TokenEntry = { token: data.access_token, generation, expiresAt: this.nowMs() + ttlMs };
    if (signal.aborted || this.inflight.get(key)?.generation !== generation) throw new Error('wecom_timeout');
    this.put(key, entry);
    return entry;
  }
}

async function postWeComMessage(
  token: string,
  body: Record<string, unknown>,
  fetchImpl: typeof fetch,
  signal: AbortSignal,
): Promise<{ errcode?: number }> {
  if (signal.aborted) throw new Error('wecom_timeout');
  const url = `${WECOM_ORIGIN}/cgi-bin/message/send?access_token=${encodeURIComponent(token)}`;
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    redirect: 'error',
    signal,
  });
  if (signal.aborted) throw new Error('wecom_timeout');
  if (!res.ok) throw new Error(`wecom_send_http_${res.status}`);
  try {
    return (await res.json()) as { errcode?: number };
  } catch {
    throw new Error('wecom_send_invalid_json');
  }
}

async function sendWeComChain(
  payload: WeComEgressPayload,
  messageBody: Record<string, unknown>,
  cache: WeComTokenCache,
  fetchImpl: typeof fetch,
  signal: AbortSignal,
  deadlineAt: number,
): Promise<string | null> {
  let entry = await cache.getToken(payload.corp_id, payload.corp_secret, signal, deadlineAt);
  let data = await postWeComMessage(entry.token, messageBody, fetchImpl, signal);
  if (data.errcode === 40014 || data.errcode === 42001) {
    cache.invalidate(payload.corp_id, payload.corp_secret, entry.generation);
    entry = await cache.getToken(payload.corp_id, payload.corp_secret, signal, deadlineAt);
    data = await postWeComMessage(entry.token, messageBody, fetchImpl, signal);
  }
  if (data.errcode === 0) return null;
  return `wecom_send_error_${Number.isInteger(data.errcode) ? data.errcode : 'unknown'}`;
}

export async function handleWeComEgress(
  req: IncomingMessage,
  res: ServerResponse,
  options: WeComEgressOptions = {},
): Promise<number> {
  const externalSignal = options.signal;
  if (externalSignal?.aborted) return sendDraining(res);
  const nowMs = options.nowMs ?? Date.now;
  const timeoutMs = Math.max(1, options.timeoutMs ?? DEFAULT_EGRESS_TIMEOUT_MS);
  const deadlineAt = nowMs() + timeoutMs;
  const controller = new AbortController();
  const onShutdown = () => controller.abort();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (externalSignal?.aborted) controller.abort();
  else externalSignal?.addEventListener('abort', onShutdown, { once: true });
  try {
    let payload: WeComEgressPayload;
    try {
      payload = parseEgressRequest(await readJsonBody(req, controller.signal), {
        allowedPwaOrigins: options.allowedPwaOrigins,
        allowLoopbackUrl: options.allowLoopbackUrl,
      });
    } catch (err) {
      if (externalSignal?.aborted) return sendDraining(res);
      sendJson(res, 400, { ok: false, error: safeCode(err) });
      return 400;
    }
    const fetchImpl = options.fetchFn ?? globalThis.fetch;
    const cache = options.tokenCache ?? new WeComTokenCache(fetchImpl, nowMs);
    const summary = projectExternalNotifySummary(payload.summary, 'sanitized_card');
    const messageBody = buildWeComMessageBody({
      toUser: payload.to_user,
      agentId: payload.agent_id,
      summary,
      url: payload.url,
      enableInteractiveButtons: payload.interactive_buttons === true,
      taskId: payload.task_id,
    });
    try {
      const error = await sendWeComChain(payload, messageBody, cache, fetchImpl, controller.signal, deadlineAt);
      if (externalSignal?.aborted) return sendDraining(res);
      if (error) {
        sendJson(res, 502, { ok: false, error });
        return 502;
      }
      sendJson(res, 200, { ok: true });
      return 200;
    } catch (err) {
      if (externalSignal?.aborted) return sendDraining(res);
      const status = controller.signal.aborted ? 504 : 502;
      sendJson(res, status, { ok: false, error: safeCode(err) });
      return status;
    }
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener('abort', onShutdown);
  }
}
