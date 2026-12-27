import { createHmac } from 'node:crypto';
import {
  isSafeHostId,
  isSafeProjectScopeId,
  isSafeTargetId,
  sanitizeNotifySummary,
  type NotifySummary,
} from '@synodx/protocol';
import type {
  FeishuAppNotifierConfig,
  FeishuCardActionOptions,
  FeishuOpenIdBinding,
  FeishuWebhookConfig,
  NotificationResult,
  NotifierChannel,
} from './types.js';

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

function buildInteractiveActions(
  targetId: string,
  hostId: string,
  projectId: string,
  expectedRevision: number,
): Record<string, unknown>[] {
  return (['approve', 'reject'] as const).map((decision) => ({
    tag: 'button',
    text: { tag: 'plain_text', content: decision === 'approve' ? '批准' : '打回' },
    type: decision === 'approve' ? 'primary' : 'danger',
    value: { target_id: targetId, host_id: hostId, project_id: projectId, decision, expected_revision: expectedRevision },
  }));
}

export function buildFeishuCardPayload(
  rawSummary: NotifySummary,
  pwaBaseUrl: string,
  options?: FeishuCardActionOptions,
): Record<string, unknown> {
  const s = sanitizeNotifySummary(rawSummary);
  const url = buildDeepLink(pwaBaseUrl, s.deep_link_fragment);
  const targetId = s.target_id;
  const hostId = s.host_id;
  const projectId = s.scope_project_id;
  const expectedRevision = s.expected_revision;
  const interactiveEligible =
    options?.enableInteractiveButtons === true &&
    s.action_kind === 'help_request' &&
    isSafeTargetId(targetId) &&
    isSafeHostId(hostId) &&
    isSafeProjectScopeId(projectId) &&
    typeof expectedRevision === 'number' &&
    Number.isSafeInteger(expectedRevision) &&
    expectedRevision >= 1;
  const linkButton = {
    tag: 'button',
    text: { tag: 'plain_text', content: s.action_kind === 'view_only' ? '查看详情' : '前往 E2EE 审批' },
    type: s.action_kind === 'view_only' ? 'default' : 'primary',
    url,
  };
  const actions = interactiveEligible
    ? [
        ...buildInteractiveActions(targetId as string, hostId as string, projectId as string, expectedRevision as number),
        linkButton,
      ]
    : [linkButton];
  return {
    msg_type: 'interactive',
    card: {
      header: {
        template: headerTemplate(s.severity),
        title: { tag: 'plain_text', content: `[SynodX · ${s.project_id}] ${s.title}` },
      },
      elements: [
        { tag: 'div', text: { tag: 'lark_md', content: s.summary } },
        { tag: 'action', actions },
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

export class FeishuAppNotifier implements NotifierChannel {
  readonly name = 'feishu-app';
  private readonly cfg: FeishuAppNotifierConfig;
  private readonly apiBaseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private token = '';
  private tokenExpiresAtMs = 0;

  constructor(cfg: FeishuAppNotifierConfig) {
    this.cfg = cfg;
    this.apiBaseUrl = (cfg.apiBaseUrl ?? 'https://open.feishu.cn').replace(/\/+$/, '');
    this.fetchImpl = cfg.fetchImpl ?? globalThis.fetch;
  }

  async send(summary: NotifySummary): Promise<NotificationResult> {
    try {
      const token = await this.getTenantAccessToken();
      const payload = buildFeishuCardPayload(summary, this.cfg.pwaBaseUrl, {
        enableInteractiveButtons: this.cfg.enableInteractiveButtons ?? true,
      });
      const endpoint = `${this.apiBaseUrl}/open-apis/im/v1/messages?receive_id_type=${encodeURIComponent(this.cfg.receiveIdType)}`;
      const res = await this.fetchImpl(endpoint, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          receive_id: this.cfg.receiveId,
          msg_type: 'interactive',
          content: JSON.stringify(payload.card),
        }),
      });
      if (!res.ok) return { channel: this.name, ok: false, error: `feishu_message_http_${res.status}` };
      const data = (await res.json().catch(() => ({}))) as { code?: number };
      if (data.code !== 0) return { channel: this.name, ok: false, error: `feishu_message_error_${String(data.code)}` };
      return { channel: this.name, ok: true };
    } catch (err) {
      const message = err instanceof Error ? err.message : '';
      return { channel: this.name, ok: false, error: /^feishu_[a-z0-9_]+$/.test(message) ? message : 'feishu_network_error' };
    }
  }

  private async getTenantAccessToken(): Promise<string> {
    if (this.token && Date.now() < this.tokenExpiresAtMs) return this.token;
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.apiBaseUrl}/open-apis/auth/v3/tenant_access_token/internal`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app_id: this.cfg.appId, app_secret: this.cfg.appSecret }),
      });
    } catch {
      throw new Error('feishu_network_error');
    }
    if (!res.ok) throw new Error(`feishu_token_http_${res.status}`);
    const data = (await res.json().catch(() => ({}))) as {
      code?: number;
      tenant_access_token?: string;
      expire?: number;
    };
    if (data.code !== 0 || typeof data.tenant_access_token !== 'string' || !data.tenant_access_token) {
      throw new Error(`feishu_token_error_${String(data.code)}`);
    }
    const expire = typeof data.expire === 'number' && Number.isFinite(data.expire) ? data.expire : 7200;
    this.token = data.tenant_access_token;
    this.tokenExpiresAtMs = Date.now() + Math.max(0, (expire - 60) * 1000);
    return this.token;
  }
}

export interface ParsedFeishuActionIntent {
  actorDeviceId: string;
  actorRole: FeishuOpenIdBinding['role'];
  targetId: string;
  decision: 'approve' | 'reject';
  expectedRevision: number;
  note: string;
  hostId?: string;
  projectId?: string;
}

function readOpenId(e: Record<string, unknown>): string {
  const operator = e.operator && typeof e.operator === 'object' ? (e.operator as Record<string, unknown>) : undefined;
  const raw = typeof operator?.open_id === 'string' ? operator.open_id : e.open_id;
  return typeof raw === 'string' ? raw.trim() : '';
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
  const openId = readOpenId(e);
  const binding = bindings.find((b) => b.openId === openId);
  if (!binding) throw new Error('feishu_open_id_unauthorized');
  if (binding.role === 'viewer') throw new Error('insufficient_device_role');
  const action = (e.action && typeof e.action === 'object' ? e.action : {}) as Record<string, unknown>;
  const value = (action.value && typeof action.value === 'object' ? action.value : {}) as Record<string, unknown>;
  const decision = value.decision;
  const targetId = typeof value.target_id === 'string' ? value.target_id.trim() : '';
  const expectedRevision = value.expected_revision;
  if ((decision !== 'approve' && decision !== 'reject') || !isSafeTargetId(targetId)) {
    throw new Error('invalid_feishu_action_payload');
  }
  if (typeof expectedRevision !== 'number' || !Number.isInteger(expectedRevision) || expectedRevision < 1) {
    throw new Error('missing_expected_revision');
  }
  const note = typeof value.note === 'string' ? value.note.trim().slice(0, 200) : '';
  const result: ParsedFeishuActionIntent = {
    actorDeviceId: binding.deviceId,
    actorRole: binding.role,
    targetId,
    decision,
    expectedRevision,
    note,
  };
  if (isSafeHostId(value.host_id)) result.hostId = value.host_id.trim();
  if (isSafeProjectScopeId(value.project_id)) result.projectId = value.project_id.trim();
  return result;
}
