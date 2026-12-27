import { createHmac } from 'node:crypto';
import { sanitizeNotifySummary, type NotifySummary } from '@synodx/protocol';
import type { FeishuOpenIdBinding, FeishuWebhookConfig, NotificationResult, NotifierChannel } from './types.js';

function headerTemplate(severity: NotifySummary['severity']): string {
  if (severity === 'action_required') return 'red';
  if (severity === 'warning') return 'orange';
  return 'blue';
}

export function buildDeepLink(pwaBaseUrl: string, fragment: string): string {
  const cleanBase = pwaBaseUrl.replace(/\/+$/, '');
  const cleanFrag = fragment.startsWith('#') ? fragment : `#/${fragment.replace(/^\/+/, '')}`;
  return `${cleanBase}/${cleanFrag}`;
}

export function buildFeishuCardPayload(rawSummary: NotifySummary, pwaBaseUrl: string): Record<string, unknown> {
  const s = sanitizeNotifySummary(rawSummary);
  const url = buildDeepLink(pwaBaseUrl, s.deep_link_fragment);
  return {
    msg_type: 'interactive',
    card: {
      header: {
        template: headerTemplate(s.severity),
        title: { tag: 'plain_text', content: `[SynodX · ${s.project_id}] ${s.title}` },
      },
      elements: [
        { tag: 'div', text: { tag: 'lark_md', content: s.summary } },
        {
          tag: 'action',
          actions: [
            {
              tag: 'button',
              text: { tag: 'plain_text', content: s.action_kind === 'view_only' ? '查看详情' : '前往 E2EE 审批' },
              type: s.action_kind === 'view_only' ? 'default' : 'primary',
              url,
            },
          ],
        },
      ],
    },
  };
}

function signFeishuTimestamp(secret: string, timestampSec: number): string {
  const stringToSign = `${timestampSec}\n${secret}`;
  return createHmac('sha256', stringToSign).update('').digest('base64');
}

export class FeishuWebhookNotifier implements NotifierChannel {
  readonly name = 'feishu-webhook';
  private readonly cfg: FeishuWebhookConfig;
  private readonly fetchImpl: typeof fetch;

  constructor(cfg: FeishuWebhookConfig) {
    this.cfg = cfg;
    this.fetchImpl = cfg.fetchFn ?? globalThis.fetch;
  }

  async send(summary: NotifySummary): Promise<NotificationResult> {
    const body = buildFeishuCardPayload(summary, this.cfg.pwaBaseUrl);
    if (this.cfg.signingSecret) {
      const ts = Math.floor(Date.now() / 1000);
      body.timestamp = String(ts);
      body.sign = signFeishuTimestamp(this.cfg.signingSecret, ts);
    }
    try {
      const res = await this.fetchImpl(this.cfg.webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) return { channel: this.name, ok: false, error: `http_${res.status}` };
      const data = (await res.json().catch(() => ({}))) as { code?: number; StatusCode?: number; msg?: string };
      const code = data.code ?? data.StatusCode ?? 0;
      return code === 0 ? { channel: this.name, ok: true } : { channel: this.name, ok: false, error: data.msg ?? `feishu_${code}` };
    } catch (err) {
      return { channel: this.name, ok: false, error: err instanceof Error ? err.message : 'send_failed' };
    }
  }
}

export interface ParsedFeishuActionIntent {
  actorDeviceId: string;
  actorRole: FeishuOpenIdBinding['role'];
  targetId: string;
  decision: 'approve' | 'reject';
  expectedRevision: number;
  note: string;
}

/**
 * Parse a Feishu interactive card callback event under strict open_id whitelist RBAC.
 * Unmapped open_id or viewer role is always rejected fail-closed.
 */
export function parseFeishuCardAction(
  event: unknown,
  bindings: readonly FeishuOpenIdBinding[],
): ParsedFeishuActionIntent {
  if (!event || typeof event !== 'object') throw new Error('invalid_feishu_event');
  const e = event as Record<string, unknown>;
  const openId = typeof e.open_id === 'string' ? e.open_id.trim() : '';
  const binding = bindings.find((b) => b.openId === openId);
  if (!binding) throw new Error('feishu_open_id_unauthorized');
  if (binding.role === 'viewer') throw new Error('insufficient_device_role');
  const action = (e.action && typeof e.action === 'object' ? e.action : {}) as Record<string, unknown>;
  const value = (action.value && typeof action.value === 'object' ? action.value : {}) as Record<string, unknown>;
  const decision = value.decision;
  const targetId = typeof value.target_id === 'string' ? value.target_id.trim() : '';
  const expectedRevision = value.expected_revision;
  if ((decision !== 'approve' && decision !== 'reject') || !targetId) {
    throw new Error('invalid_feishu_action_payload');
  }
  if (typeof expectedRevision !== 'number' || !Number.isInteger(expectedRevision) || expectedRevision < 1) {
    throw new Error('missing_expected_revision');
  }
  const note = typeof value.note === 'string' ? value.note.trim().slice(0, 200) : '';
  return {
    actorDeviceId: binding.deviceId,
    actorRole: binding.role,
    targetId,
    decision,
    expectedRevision,
    note,
  };
}
