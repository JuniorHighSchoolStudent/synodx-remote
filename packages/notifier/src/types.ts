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
