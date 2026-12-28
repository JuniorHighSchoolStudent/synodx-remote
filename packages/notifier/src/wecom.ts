import {
  buildWeComMessageBody,
  buildWeComTaskId,
  projectExternalNotifySummary,
  type NotifySummary,
  type WeComEgressPayload,
} from '@synodx/protocol';
import { buildDeepLink } from './feishu.js';
import type { NotificationResult, NotifierChannel, WeComNotifierConfig } from './types.js';

const DEFAULT_API_BASE = 'https://qyapi.weixin.qq.com';
const DEFAULT_TIMEOUT_MS = 8000;

interface WeComTokenResponse {
  errcode?: number;
  errmsg?: string;
  access_token?: string;
  expires_in?: number;
}

interface WeComSendResponse {
  errcode?: number;
  errmsg?: string;
}

function apiBase(cfg: WeComNotifierConfig): string {
  return (cfg.apiBaseUrl ?? DEFAULT_API_BASE).replace(/\/+$/, '');
}

function requestTimeoutMs(cfg: WeComNotifierConfig): number {
  return typeof cfg.requestTimeoutMs === 'number' &&
    Number.isSafeInteger(cfg.requestTimeoutMs) &&
    cfg.requestTimeoutMs > 0
    ? cfg.requestTimeoutMs
    : DEFAULT_TIMEOUT_MS;
}

function safeError(cfg: WeComNotifierConfig, err: unknown): string {
  let message = err instanceof Error ? err.message : 'wecom_network_error';
  for (const secret of [cfg.corpSecret, cfg.relayAuthToken]) {
    if (secret) message = message.split(secret).join('[redacted]');
  }
  return /^[a-z0-9_]+$/.test(message) ? message : 'wecom_network_error';
}

/**
 * Wait for a shared promise without letting this caller's abort signal cancel
 * the underlying work for other callers. The abort listener is always removed.
 */
export function waitWithSignal<T>(
  promise: Promise<T>,
  signal: AbortSignal,
  timeoutCode = 'wecom_timeout',
): Promise<T> {
  if (signal.aborted) return Promise.reject(new Error(timeoutCode));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(new Error(timeoutCode));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(resolve, reject).finally(() => {
      signal.removeEventListener('abort', onAbort);
    });
  });
}

async function parseSendResponse(res: Response): Promise<WeComSendResponse> {
  try {
    return (await res.json()) as WeComSendResponse;
  } catch {
    throw new Error('wecom_invalid_json');
  }
}

interface WeComTokenEntry {
  token: string;
  generation: number;
}

export class WeComNotifier implements NotifierChannel {
  readonly name = 'wecom-app';
  private readonly cfg: WeComNotifierConfig;
  private readonly fetchImpl: typeof fetch;
  private cachedToken: { token: string; generation: number; expiresAt: number } | null = null;
  private tokenGeneration = 0;
  private inFlightRefresh: {
    generation: number;
    controller: AbortController;
    timer: ReturnType<typeof setTimeout>;
    deadlineAt: number;
    waiters: number;
    promise: Promise<WeComTokenEntry>;
  } | null = null;

  constructor(cfg: WeComNotifierConfig) {
    this.cfg = cfg;
    this.fetchImpl = cfg.fetchFn ?? globalThis.fetch;
  }

  private invalidateToken(failedGeneration: number): void {
    if (this.cachedToken !== null && this.cachedToken.generation === failedGeneration) {
      this.cachedToken = null;
    }
  }

  private async fetchDirectAccessTokenRaw(signal: AbortSignal, generation: number): Promise<WeComTokenEntry> {
    const qs = new URLSearchParams({ corpid: this.cfg.corpId, corpsecret: this.cfg.corpSecret });
    const res = await this.fetchImpl(`${apiBase(this.cfg)}/cgi-bin/gettoken?${qs.toString()}`, {
      method: 'GET',
      redirect: 'error',
      signal,
    });
    if (!res.ok) throw new Error(`wecom_token_http_${res.status}`);
    const data = (await res.json()) as WeComTokenResponse;
    if (data.errcode !== undefined && data.errcode !== 0) throw new Error(`wecom_token_error_${data.errcode}`);
    if (typeof data.access_token !== 'string' || !data.access_token) throw new Error('wecom_token_missing');
    if (signal.aborted) throw new Error('wecom_timeout');
    const ttlMs = typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) && data.expires_in > 60
      ? Math.min((data.expires_in - 60) * 1000, 7_200_000)
      : 0;
    this.cachedToken = { token: data.access_token, generation, expiresAt: Date.now() + ttlMs };
    return { token: data.access_token, generation };
  }

  private async joinRefresh(
    entry: NonNullable<WeComNotifier['inFlightRefresh']>,
    signal: AbortSignal,
  ): Promise<WeComTokenEntry> {
    entry.waiters += 1;
    try {
      return await waitWithSignal(entry.promise, signal);
    } finally {
      entry.waiters -= 1;
      if (entry.waiters === 0 && this.inFlightRefresh === entry) entry.controller.abort();
    }
  }

  private getDirectAccessToken(signal: AbortSignal, callerDeadlineAt: number): Promise<WeComTokenEntry> {
    const existing = this.inFlightRefresh;
    if (existing && !existing.controller.signal.aborted) {
      if (callerDeadlineAt > existing.deadlineAt) {
        existing.deadlineAt = callerDeadlineAt;
        clearTimeout(existing.timer);
        existing.timer = setTimeout(() => existing.controller.abort(), Math.max(1, callerDeadlineAt - Date.now()));
      }
      return this.joinRefresh(existing, signal);
    }
    if (this.cachedToken && this.cachedToken.expiresAt > Date.now() + 30_000) {
      return Promise.resolve({ token: this.cachedToken.token, generation: this.cachedToken.generation });
    }
    const generation = ++this.tokenGeneration;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1, callerDeadlineAt - Date.now()));
    const entry: NonNullable<WeComNotifier['inFlightRefresh']> = {
      generation,
      controller,
      timer,
      deadlineAt: callerDeadlineAt,
      waiters: 0,
      promise: waitWithSignal(this.fetchDirectAccessTokenRaw(controller.signal, generation), controller.signal)
        .finally(() => {
          clearTimeout(entry.timer);
          if (this.inFlightRefresh === entry) this.inFlightRefresh = null;
        }),
    };
    entry.promise.catch(() => undefined);
    this.inFlightRefresh = entry;
    return this.joinRefresh(entry, signal);
  }

  private async postDirectMessage(
    token: string,
    body: Record<string, unknown>,
    signal: AbortSignal,
  ): Promise<WeComSendResponse> {
    const url = `${apiBase(this.cfg)}/cgi-bin/message/send?access_token=${encodeURIComponent(token)}`;
    const res = await this.fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      redirect: 'error',
      signal,
    });
    if (!res.ok) throw new Error(`wecom_http_${res.status}`);
    return parseSendResponse(res);
  }

  private async sendDirect(
    body: Record<string, unknown>,
    signal: AbortSignal,
    callerDeadlineAt: number,
  ): Promise<NotificationResult> {
    const tokenEntry = await this.getDirectAccessToken(signal, callerDeadlineAt);
    let data = await this.postDirectMessage(tokenEntry.token, body, signal);
    if (data.errcode === 40014 || data.errcode === 42001) {
      this.invalidateToken(tokenEntry.generation);
      const freshToken = await this.getDirectAccessToken(signal, callerDeadlineAt);
      data = await this.postDirectMessage(freshToken.token, body, signal);
    }
    return data.errcode === 0
      ? { channel: this.name, ok: true }
      : { channel: this.name, ok: false, error: `wecom_error_${data.errcode ?? 'unknown'}` };
  }

  private async sendViaRelayEgress(
    summary: NotifySummary,
    url: string,
    interactive: boolean,
    taskId: string | undefined,
    signal: AbortSignal,
  ): Promise<NotificationResult> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.cfg.relayAuthToken) headers['X-Synodx-Relay-Auth'] = `Bearer ${this.cfg.relayAuthToken}`;
    const payload: WeComEgressPayload = {
      corp_id: this.cfg.corpId,
      corp_secret: this.cfg.corpSecret,
      agent_id: this.cfg.agentId,
      to_user: this.cfg.toUser,
      summary,
      url,
      interactive_buttons: interactive,
    };
    if (taskId !== undefined) payload.task_id = taskId;
    const res = await this.fetchImpl(this.cfg.relayEgressUrl!, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      redirect: 'error',
      signal,
    });
    if (!res.ok) throw new Error(`egress_http_${res.status}`);
    const data = (await res.json().catch(() => ({}))) as { ok?: boolean };
    return data.ok ? { channel: this.name, ok: true } : { channel: this.name, ok: false, error: 'egress_failed' };
  }

  async send(rawSummary: NotifySummary): Promise<NotificationResult> {
    const summary = projectExternalNotifySummary(rawSummary, 'sanitized_card');
    const url = buildDeepLink(this.cfg.pwaBaseUrl, summary.deep_link_fragment);
    const interactive = this.cfg.enableInteractiveButtons === true;
    const taskId = interactive
      ? buildWeComTaskId({
          hostId: summary.host_id,
          projectId: summary.scope_project_id,
          targetId: summary.target_id,
          expectedRevision: summary.expected_revision,
        })
      : undefined;
    const body = buildWeComMessageBody({
      toUser: this.cfg.toUser,
      agentId: this.cfg.agentId,
      summary,
      url,
      enableInteractiveButtons: interactive,
      taskId,
    });
    const callerDeadlineAt = Date.now() + requestTimeoutMs(this.cfg);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), requestTimeoutMs(this.cfg));
    try {
      if (this.cfg.relayEgressUrl) {
        return await this.sendViaRelayEgress(summary, url, interactive, taskId, controller.signal);
      }
      return await this.sendDirect(body, controller.signal, callerDeadlineAt);
    } catch (err) {
      return { channel: this.name, ok: false, error: safeError(this.cfg, err) };
    } finally {
      clearTimeout(timer);
    }
  }
}
