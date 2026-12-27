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
  const raw = Buffer.from(JSON.stringify(body), 'utf-8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(raw.byteLength),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(raw);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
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
}

function validateWeComUrl(rawUrl: unknown): string {
  if (typeof rawUrl !== 'string') throw new Error('invalid_target_url');
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') throw new Error('invalid_target_url');
  return parsed.toString();
}

export async function handleWeComEgress(
  req: IncomingMessage,
  res: ServerResponse,
  options: { fetchFn?: typeof fetch },
): Promise<void> {
  const fetchImpl = options.fetchFn ?? globalThis.fetch;
  let body: WeComEgressRequest;
  try {
    const raw = await readJsonBody(req);
    const agentId = Number(raw.agent_id);
    if (
      typeof raw.corp_id !== 'string' || !raw.corp_id ||
      typeof raw.corp_secret !== 'string' || !raw.corp_secret ||
      typeof raw.to_user !== 'string' || !raw.to_user ||
      !Number.isInteger(agentId) || agentId < 1
    ) {
      throw new Error('invalid_wecom_payload');
    }
    body = {
      corp_id: raw.corp_id,
      corp_secret: raw.corp_secret,
      agent_id: agentId,
      to_user: raw.to_user,
      summary: raw.summary,
      url: validateWeComUrl(raw.url),
    };
  } catch (err) {
    sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : 'invalid_payload' });
    return;
  }

  const clean = sanitizeNotifySummary(body.summary);
  try {
    const qs = new URLSearchParams({ corpid: body.corp_id, corpsecret: body.corp_secret });
    const tokRes = await fetchImpl(`${WECOM_ORIGIN}/cgi-bin/gettoken?${qs.toString()}`);
    if (!tokRes.ok) {
      sendJson(res, 502, { ok: false, error: `wecom_token_http_${tokRes.status}` });
      return;
    }
    const tokData = (await tokRes.json()) as { errcode?: number; errmsg?: string; access_token?: string };
    if (tokData.errcode !== 0 || !tokData.access_token) {
      sendJson(res, 502, { ok: false, error: tokData.errmsg ?? `wecom_token_${tokData.errcode ?? 'err'}` });
      return;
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
      },
    );
    const sendData = (await sendRes.json().catch(() => ({}))) as { errcode?: number; errmsg?: string };
    if (!sendRes.ok || sendData.errcode !== 0) {
      sendJson(res, 502, { ok: false, error: sendData.errmsg ?? `wecom_send_${sendData.errcode ?? sendRes.status}` });
      return;
    }
    sendJson(res, 200, { ok: true });
  } catch (err) {
    sendJson(res, 502, { ok: false, error: err instanceof Error ? err.message : 'wecom_egress_failed' });
  }
}
