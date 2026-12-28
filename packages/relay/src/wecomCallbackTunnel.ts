import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  MAX_WECOM_CALLBACK_RAW_BODY_BYTES,
  MAX_WECOM_CALLBACK_RESPONSE_BODY_BYTES,
  type RelayControlFrame,
} from '@synodx/protocol';
import { WebSocket } from 'ws';
import type { RelayMetricsCollector } from './metrics.js';
import { TokenBucketRateLimiter } from './rateLimiter.js';

const MAX_PENDING_CALLBACKS = 64;
const DEFAULT_CALLBACK_TIMEOUT_MS = 3000;
const MAX_CALLBACK_TIMEOUT_MS = 4000;
const DEFAULT_CALLBACK_RATE = 10;
const JSON_CONTENT_TYPE = 'application/json; charset=utf-8';
const TEXT_CONTENT_TYPE = 'text/plain; charset=utf-8';
const ALLOWED_STATUSES = new Set([200, 400, 401, 403, 405, 409, 500, 503]);
const ALLOWED_CONTENT_TYPES = new Set([TEXT_CONTENT_TYPE, 'application/xml; charset=utf-8']);

export interface WeComCallbackTunnelOptions {
  enableWeComCallback?: boolean;
  wecomCallbackHostId?: string;
  callbackTimeoutMs?: number;
  callbackRateLimit?: { capacity: number; refillPerSec: number };
}

export interface CallbackTunnelRuntime {
  readonly draining: boolean;
  readonly hosts: Map<string, { ws: WebSocket; since: number }>;
  readonly metrics: RelayMetricsCollector;
  readonly shutdownController: AbortController;
  readonly nowMs: () => number;
  notifyDrainWaiters: () => void;
}

interface CallbackQuery {
  msg_signature: string;
  timestamp: string;
  nonce: string;
  echostr?: string;
}

interface PendingCallback {
  hostId: string;
  hostWs: WebSocket;
  settle: (status: number, contentType: string, body: string, extraHeaders?: Record<string, string>) => void;
}

interface PreBodyAdmission {
  method: 'GET' | 'POST';
  query: CallbackQuery;
}

interface ForwardAdmission extends PreBodyAdmission {
  rawBody?: string;
  remainingMs: number;
  hostWs: WebSocket;
}

function sendFrame(ws: WebSocket, frame: RelayControlFrame): void {
  if (ws.readyState === WebSocket.OPEN) {
    try {
      ws.send(JSON.stringify(frame));
    } catch {
      // socket already closing
    }
  }
}

function sendRaw(
  res: ServerResponse,
  status: number,
  contentType: string,
  body: string,
  extraHeaders?: Record<string, string>,
): void {
  if (res.headersSent || res.writableEnded || res.destroyed) return;
  const raw = Buffer.from(body, 'utf-8');
  try {
    res.writeHead(status, {
      'Content-Type': contentType,
      'Content-Length': String(raw.byteLength),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...(extraHeaders ?? {}),
    });
    res.end(raw);
  } catch {
    // response already torn down
  }
}

function sendError(res: ServerResponse, status: number, error: string, extraHeaders?: Record<string, string>): number {
  sendRaw(res, status, JSON_CONTENT_TYPE, JSON.stringify({ ok: false, error }), extraHeaders);
  return status;
}

function readCallbackQuery(parsed: URL, method: 'GET' | 'POST'): CallbackQuery | null {
  const required = method === 'GET'
    ? ['msg_signature', 'timestamp', 'nonce', 'echostr']
    : ['msg_signature', 'timestamp', 'nonce'];
  const values: Record<string, string> = {};
  for (const key of required) {
    const found = parsed.searchParams.getAll(key);
    if (found.length !== 1 || !found[0]) return null;
    values[key] = found[0];
  }
  return values as unknown as CallbackQuery;
}

async function readCallbackBody(req: IncomingMessage): Promise<{ ok: true; rawBody: string } | { ok: false }> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > MAX_WECOM_CALLBACK_RAW_BODY_BYTES) return { ok: false };
    chunks.push(buf);
  }
  return { ok: true, rawBody: Buffer.concat(chunks).toString('utf-8') };
}

function validateHostResponse(msg: Record<string, unknown>): { status: number; contentType: string; body: string } {
  const rawStatus = msg.status;
  const rawContentType = msg.content_type;
  const rawBody = msg.body;
  const statusOk = typeof rawStatus === 'number' && Number.isInteger(rawStatus) && ALLOWED_STATUSES.has(rawStatus);
  const contentType = typeof rawContentType === 'string' && rawContentType !== ''
    ? rawContentType : TEXT_CONTENT_TYPE;
  const contentTypeOk = ALLOWED_CONTENT_TYPES.has(contentType);
  const body = typeof rawBody === 'string' ? rawBody : '';
  const bodyOk = Buffer.byteLength(body, 'utf-8') <= MAX_WECOM_CALLBACK_RESPONSE_BODY_BYTES;
  if (!statusOk || !contentTypeOk || !bodyOk) {
    return { status: 502, contentType: TEXT_CONTENT_TYPE, body: 'wecom_callback_bad_response' };
  }
  return { status: rawStatus as number, contentType, body };
}

export class WeComCallbackTunnel {
  private readonly pending = new Map<string, PendingCallback>();
  private readonly enable: boolean;
  private readonly hostId: string | undefined;
  private readonly timeoutMs: number;
  private readonly limiter: TokenBucketRateLimiter;

  constructor(options: WeComCallbackTunnelOptions, private readonly runtime: CallbackTunnelRuntime) {
    this.enable = options.enableWeComCallback === true;
    this.hostId = options.wecomCallbackHostId;
    const timeout = options.callbackTimeoutMs ?? DEFAULT_CALLBACK_TIMEOUT_MS;
    this.timeoutMs = Math.min(MAX_CALLBACK_TIMEOUT_MS, Math.max(1, Math.floor(timeout)));
    this.limiter = new TokenBucketRateLimiter({
      capacity: options.callbackRateLimit?.capacity ?? DEFAULT_CALLBACK_RATE * 3,
      refillPerSec: options.callbackRateLimit?.refillPerSec ?? DEFAULT_CALLBACK_RATE,
      maxKeys: 1,
      nowMs: () => runtime.nowMs(),
    });
  }

  attachShutdown(): void {
    this.runtime.shutdownController.signal.addEventListener('abort', () => this.abortAll(), { once: true });
  }

  async handle(req: IncomingMessage, res: ServerResponse): Promise<number> {
    const reqStartMs = this.runtime.nowMs();
    const pre = this.checkPreBody(req, res);
    if (typeof pre === 'number') return pre;
    let bodyResult: { ok: true; rawBody: string } | { ok: false };
    try {
      bodyResult = pre.method === 'POST' ? await readCallbackBody(req) : { ok: true, rawBody: '' };
    } catch {
      return 400;
    }
    if (!bodyResult.ok) {
      this.runtime.metrics.inc('wecom_callback_err');
      return sendError(res, 413, 'wecom_callback_body_too_large');
    }
    const admission = this.checkForward(res, pre, pre.method === 'POST' ? bodyResult.rawBody : undefined, reqStartMs);
    if (typeof admission === 'number') return admission;
    return await this.forward(req, res, admission);
  }

  private checkPreBody(req: IncomingMessage, res: ServerResponse): PreBodyAdmission | number {
    if (!this.enable) return sendError(res, 404, 'wecom_callback_disabled');
    if (this.runtime.draining) return sendError(res, 503, 'relay_draining');
    if (req.method !== 'GET' && req.method !== 'POST') {
      return sendError(res, 405, 'method_not_allowed', { Allow: 'GET, POST' });
    }
    const limit = this.limiter.consume('callback:wecom');
    if (!limit.allowed) {
      this.runtime.metrics.inc('rate_limited_callbacks');
      return sendError(res, 429, 'rate_limit_exceeded', { 'Retry-After': String(limit.retryAfterSec) });
    }
    const parsed = new URL(req.url ?? '/', 'http://relay.local');
    const query = readCallbackQuery(parsed, req.method);
    if (!query) {
      this.runtime.metrics.inc('wecom_callback_err');
      return sendError(res, 400, 'invalid_wecom_callback_query');
    }
    return { method: req.method, query };
  }

  private checkForward(
    res: ServerResponse,
    pre: PreBodyAdmission,
    rawBody: string | undefined,
    reqStartMs: number,
  ): ForwardAdmission | number {
    if (this.pending.size >= MAX_PENDING_CALLBACKS) {
      this.runtime.metrics.inc('wecom_callback_err');
      return sendError(res, 503, 'callback_capacity_exceeded');
    }
    const hostWs = this.runtime.hosts.get(this.hostId ?? '')?.ws;
    if (!hostWs || hostWs.readyState !== WebSocket.OPEN) {
      this.runtime.metrics.inc('wecom_callback_err');
      return sendError(res, 503, 'wecom_callback_host_offline');
    }
    const remainingMs = Math.floor(this.timeoutMs - (this.runtime.nowMs() - reqStartMs));
    if (remainingMs < 1) {
      this.runtime.metrics.inc('wecom_callback_timeout');
      return sendError(res, 504, 'wecom_callback_timeout');
    }
    return { ...pre, rawBody, remainingMs, hostWs };
  }

  private buildRequestFrame(callbackId: string, admission: ForwardAdmission): RelayControlFrame {
    const query: CallbackQuery = {
      msg_signature: admission.query.msg_signature,
      timestamp: admission.query.timestamp,
      nonce: admission.query.nonce,
    };
    if (admission.query.echostr !== undefined) query.echostr = admission.query.echostr;
    return {
      type: 'wecom_callback_req',
      callback_id: callbackId,
      remaining_ms: admission.remainingMs,
      method: admission.method,
      query,
      ...(admission.rawBody !== undefined ? { raw_body: admission.rawBody } : {}),
    };
  }

  private forward(req: IncomingMessage, res: ServerResponse, admission: ForwardAdmission): Promise<number> {
    return new Promise<number>((resolve) => {
      const hostId = this.hostId!;
      const callbackId = randomUUID();
      let done = false;
      let settle!: PendingCallback['settle'];
      const drainBody = JSON.stringify({ ok: false, error: 'relay_draining' });
      const timeoutBody = JSON.stringify({ ok: false, error: 'wecom_callback_timeout' });
      settle = (status, contentType, body, extraHeaders) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.runtime.shutdownController.signal.removeEventListener('abort', onShutdown);
        req.off('close', onReqClose);
        res.off('close', onResClose);
        if (this.pending.get(callbackId)?.hostWs === admission.hostWs) this.pending.delete(callbackId);
        if (status > 0) sendRaw(res, status, contentType, body, extraHeaders);
        this.runtime.notifyDrainWaiters();
        resolve(status);
      };
      const onShutdown = () => settle(503, JSON_CONTENT_TYPE, drainBody);
      const onReqClose = () => { if (!req.complete) settle(0, '', ''); };
      const onResClose = () => { if (!res.writableEnded) settle(0, '', ''); };
      const timer = setTimeout(() => {
        this.runtime.metrics.inc('wecom_callback_timeout');
        settle(504, JSON_CONTENT_TYPE, timeoutBody);
      }, admission.remainingMs);
      const entry: PendingCallback = { hostId, hostWs: admission.hostWs, settle };
      this.pending.set(callbackId, entry);
      if (this.runtime.shutdownController.signal.aborted) {
        onShutdown();
        return;
      }
      this.runtime.shutdownController.signal.addEventListener('abort', onShutdown, { once: true });
      req.once('close', onReqClose);
      res.once('close', onResClose);
      sendFrame(admission.hostWs, this.buildRequestFrame(callbackId, admission));
    });
  }

  handleHostResponse(ws: WebSocket, hostId: string, msg: Record<string, unknown>): boolean {
    const callbackId = msg.callback_id;
    if (typeof callbackId !== 'string') return false;
    const pending = this.pending.get(callbackId);
    if (!pending) return true;
    if (ws !== pending.hostWs || hostId !== pending.hostId) {
      this.runtime.metrics.inc('identity_mismatches');
      sendFrame(ws, { type: 'error', code: 'callback_identity_mismatch', message: 'Callback identity mismatch' });
      return true;
    }
    const response = validateHostResponse(msg);
    pending.settle(response.status, response.contentType, response.body);
    this.runtime.metrics.inc(response.status === 200 ? 'wecom_callback_ok' : 'wecom_callback_err');
    return true;
  }

  abortForHostSocket(closedWs: WebSocket): void {
    const body = JSON.stringify({ ok: false, error: 'relay_draining' });
    for (const entry of Array.from(this.pending.values())) {
      if (entry.hostWs === closedWs) entry.settle(503, JSON_CONTENT_TYPE, body);
    }
  }

  abortAll(): void {
    const body = JSON.stringify({ ok: false, error: 'relay_draining' });
    for (const entry of Array.from(this.pending.values())) {
      entry.settle(503, JSON_CONTENT_TYPE, body);
    }
  }
}
