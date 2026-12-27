import type { DeviceRole, NotifySummary } from '@synodx/protocol';

export interface NotificationResult {
  channel: string;
  ok: boolean;
  error?: string;
}

export interface NotifierChannel {
  readonly name: string;
  send(summary: NotifySummary): Promise<NotificationResult>;
}

export interface FeishuWebhookConfig {
  webhookUrl: string;
  signingSecret?: string;
  pwaBaseUrl: string;
  fetchFn?: typeof fetch;
}

export interface FeishuOpenIdBinding {
  openId: string;
  deviceId: string;
  role: DeviceRole;
}

export interface WeComNotifierConfig {
  corpId: string;
  corpSecret: string;
  agentId: number;
  toUser: string;
  pwaBaseUrl: string;
  relayEgressUrl?: string;
  relayAuthToken?: string;
  fetchFn?: typeof fetch;
}

export type FeishuReceiveIdType = 'chat_id' | 'open_id' | 'user_id' | 'union_id' | 'email';

export interface FeishuAppNotifierConfig {
  appId: string;
  appSecret: string;
  receiveId: string;
  receiveIdType: FeishuReceiveIdType;
  pwaBaseUrl: string;
  apiBaseUrl?: string;
  enableInteractiveButtons?: boolean;
  fetchImpl?: typeof fetch;
}

export interface FeishuCardActionOptions {
  enableInteractiveButtons?: boolean;
}

export interface FeishuCardActionToast {
  type: 'info' | 'success' | 'warning' | 'error';
  content: string;
}

export interface FeishuActionOutcome {
  ok: boolean;
  status: number;
  code: string;
  toast: FeishuCardActionToast;
}

export type FeishuCardCallbackResult =
  | {
      ok: true;
      eventId: string;
      targetId: string;
      hostId: string;
      projectId: string;
      decision: 'approve' | 'reject';
      expectedRevision: number;
      actorDeviceId: string;
      actorRole: DeviceRole;
      openId: string;
      note: string;
    }
  | { ok: false; eventId?: string; error: string };
