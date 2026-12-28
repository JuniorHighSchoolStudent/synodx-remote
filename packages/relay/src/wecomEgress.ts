import type { IncomingMessage, ServerResponse } from 'node:http';
import { sanitizeNotifySummary } from '@synodx/protocol';

const MAX_EGRESS_BODY = 32 * 1024;
const WECOM_ORIGIN = 'https://qyapi.weixin.qq.com';

interface WeComEgressRequest {
  corp_id: string;
  corp_secret: string;
  agent_id: number;
  to_user: string;
  summary: unknown;
  url: string;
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

async function readJsonBody(req: IncomingMessage, signal?: AbortSignal): Promise<Record<string, unknown>> {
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
    if (!signal) return await reader;
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => reject(new Error('relay_draining'));
      if (signal.aborted) onAbort();
      else signal.addEventListener('abort', onAbort, { once: true });
    });
    return await Promise.race([reader, aborted]);
  } finally {
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
  }
}

function validateWeComUrl(rawUrl: unknown): string {
  if (typeof rawUrl !== 'string') throw new Error('invalid_target_url');
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') throw new Error('invalid_target_url');
  return parsed.toString();
}

function parseEgressRequest(raw: Record<string, unknown>): WeComEgressRequest {
  const agentId = Number(raw.agent_id);
  if (
    typeof raw.corp_id !== 'string' || !raw.corp_id ||
    typeof raw.corp_secret !== 'string' || !raw.corp_secret ||
    typeof raw.to_user !== 'string' || !raw.to_user ||
    !Number.isInteger(agentId) || agentId < 1
  ) {
    throw new Error('invalid_wecom_payload');
  }
  return {
    corp_id: raw.corp_id,
    corp_secret: raw.corp_secret,
    agent_id: agentId,
    to_user: raw.to_user,
    summary: raw.summary,
    url: validateWeComUrl(raw.url),
  };
}

interface WeComChainResult {
  status: number;
  error?: string;
}

async function callWeComChain(
  body: WeComEgressRequest,
  fetchImpl: typeof fetch,
  signal?: AbortSignal,
): Promise<WeComChainResult> {
  const clean = sanitizeNotifySummary(body.summary);
  const qs = new URLSearchParams({ corpid: body.corp_id, corpsecret: body.corp_secret });
  const tokRes = await fetchImpl(`${WECOM_ORIGIN}/cgi-bin/gettoken?${qs.toString()}`, { signal });
  if (signal?.aborted) return { status: 503, error: 'relay_draining' };
  if (!tokRes.ok) return { status: 502, error: `wecom_token_http_${tokRes.status}` };
  const tokData = (await tokRes.json()) as { errcode?: number; errmsg?: string; access_token?: string };
  if (signal?.aborted) return { status: 503, error: 'relay_draining' };
  if (tokData.errcode !== 0 || !tokData.access_token) {
    return { status: 502, error: tokData.errmsg ?? `wecom_token_${tokData.errcode ?? 'err'}` };
  }
  const sendRes = await fetchImpl(
    `${WECOM_ORIGIN}/cgi-bin/message/send?access_token=${encodeURIComponent(tokData.access_token)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        touser: body.to_user,
        msgtype: 'textcard',
        agentid: body.agent_id,
        textcard: {
          title: `[SynodX · ${clean.project_id}] ${clean.title}`,
          description: clean.summary,
          url: body.url,
          btntxt: clean.action_kind === 'view_only' ? '查看详情' : '前往审批',
        },
      }),
      signal,
    },
  );
  const sendData = (await sendRes.json().catch(() => ({}))) as { errcode?: number; errmsg?: string };
  if (!sendRes.ok || sendData.errcode !== 0) {
    return { status: 502, error: sendData.errmsg ?? `wecom_send_${sendData.errcode ?? sendRes.status}` };
  }
  return { status: 200 };
}

export async function handleWeComEgress(
  req: IncomingMessage,
  res: ServerResponse,
  options: { fetchFn?: typeof fetch; signal?: AbortSignal },
): Promise<number> {
  const signal = options.signal;
  const fetchImpl = options.fetchFn ?? globalThis.fetch;
  if (signal?.aborted) return sendDraining(res);
  let body: WeComEgressRequest;
  try {
    body = parseEgressRequest(await readJsonBody(req, signal));
  } catch (err) {
    if (signal?.aborted) return sendDraining(res);
    sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'invalid_payload' });
    return 400;
  }
  try {
    const result = await callWeComChain(body, fetchImpl, signal);
    if (signal?.aborted) return sendDraining(res);
    sendJson(res, result.status, result.status === 200 ? { ok: true } : { ok: false, error: result.error });
    return result.status;
  } catch (err) {
    if (signal?.aborted) return sendDraining(res);
    sendJson(res, 502, { ok: false, error: err instanceof Error ? err.message : 'wecom_egress_failed' });
    return 502;
  }
}
