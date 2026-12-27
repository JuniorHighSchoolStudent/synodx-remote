import { sanitizeNotifySummary, type NotifySummary } from '@synodx/protocol';
import { buildDeepLink } from './feishu.js';
import type { NotificationResult, NotifierChannel, WeComNotifierConfig } from './types.js';

export class WeComNotifier implements NotifierChannel {
  readonly name = 'wecom-app';
  private readonly cfg: WeComNotifierConfig;
  private readonly fetchImpl: typeof fetch;
  private cachedToken: { token: string; expiresAt: number } | null = null;

  constructor(cfg: WeComNotifierConfig) {
    this.cfg = cfg;
    this.fetchImpl = cfg.fetchFn ?? globalThis.fetch;
  }

  private async sendViaRelayEgress(summary: NotifySummary, url: string): Promise<NotificationResult> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.cfg.relayAuthToken) {
      headers['X-Synodx-Relay-Auth'] = `Bearer ${this.cfg.relayAuthToken}`;
    }
    const res = await this.fetchImpl(this.cfg.relayEgressUrl!, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        corp_id: this.cfg.corpId,
        corp_secret: this.cfg.corpSecret,
        agent_id: this.cfg.agentId,
        to_user: this.cfg.toUser,
        summary,
        url,
      }),
    });
    if (!res.ok) return { channel: this.name, ok: false, error: `egress_http_${res.status}` };
    const data = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string };
    return data.ok ? { channel: this.name, ok: true } : { channel: this.name, ok: false, error: data.error ?? 'egress_failed' };
  }

  private async getDirectAccessToken(): Promise<string> {
    const now = Date.now();
    if (this.cachedToken && this.cachedToken.expiresAt > now + 30_000) {
      return this.cachedToken.token;
    }
    const qs = new URLSearchParams({ corpid: this.cfg.corpId, corpsecret: this.cfg.corpSecret });
    const res = await this.fetchImpl(`https://qyapi.weixin.qq.com/cgi-bin/gettoken?${qs.toString()}`);
    if (!res.ok) throw new Error(`wecom_token_http_${res.status}`);
    const data = (await res.json()) as { errcode?: number; errmsg?: string; access_token?: string; expires_in?: number };
    if (data.errcode !== 0 || !data.access_token) {
      throw new Error(data.errmsg ?? `wecom_token_${data.errcode ?? 'err'}`);
    }
    this.cachedToken = { token: data.access_token, expiresAt: now + (data.expires_in ?? 7200) * 1000 };
    return data.access_token;
  }

  async send(rawSummary: NotifySummary): Promise<NotificationResult> {
    const summary = sanitizeNotifySummary(rawSummary);
    const url = buildDeepLink(this.cfg.pwaBaseUrl, summary.deep_link_fragment);
    try {
      if (this.cfg.relayEgressUrl) {
        return await this.sendViaRelayEgress(summary, url);
      }
      const token = await this.getDirectAccessToken();
      const res = await this.fetchImpl(
        `https://qyapi.weixin.qq.com/cgi-bin/message/send?access_token=${encodeURIComponent(token)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            touser: this.cfg.toUser,
            msgtype: 'textcard',
            agentid: this.cfg.agentId,
            textcard: {
              title: `[SynodX · ${summary.project_id}] ${summary.title}`,
              description: summary.summary,
              url,
              btntxt: summary.action_kind === 'view_only' ? '查看详情' : '前往审批',
            },
          }),
        },
      );
      if (!res.ok) return { channel: this.name, ok: false, error: `wecom_http_${res.status}` };
      const data = (await res.json()) as { errcode?: number; errmsg?: string };
      return data.errcode === 0 ? { channel: this.name, ok: true } : { channel: this.name, ok: false, error: data.errmsg ?? `wecom_${data.errcode}` };
    } catch (err) {
      return { channel: this.name, ok: false, error: err instanceof Error ? err.message : 'wecom_send_failed' };
    }
  }
}
