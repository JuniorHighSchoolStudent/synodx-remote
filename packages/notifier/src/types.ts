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
  enableInteractiveButtons?: boolean;
  requestTimeoutMs?: number;
  apiBaseUrl?: string;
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

export interface WebPushVapidKeyPair {
  publicKey: string;
  privateKey: string;
}

export interface WebPushActiveSubscription {
  subscriptionId: string;
  deviceId: string;
  clientPublicKey: string;
  keyEpoch: number;
  endpoint: string;
  keys: { p256dh: string; auth: string };
}

export interface WebPushExpiredSubscriptionInfo {
  endpoint: string;
  subscriptionId: string;
  deviceId: string;
  clientPublicKey: string;
  keyEpoch: number;
}

export type WebPushLookupFn = (
  hostname: string,
  options: { all: true },
) => Promise<Array<{ address: string; family: number }>>;

export interface WebPushNotifierConfig {
  vapidKeys: WebPushVapidKeyPair;
  subject: string;
  getSubscriptions: (
    summary?: NotifySummary,
  ) => Promise<readonly WebPushActiveSubscription[]> | readonly WebPushActiveSubscription[];
  onSubscriptionExpired?: (info: WebPushExpiredSubscriptionInfo) => Promise<void> | void;
  deliveryTtlSec?: number;
  jwtTtlSec?: number;
  requestTimeoutMs?: number;
  allowLoopbackEndpoint?: boolean;
  fetchFn?: typeof fetch;
  lookupFn?: WebPushLookupFn;
  nowSecFn?: () => number;
}

export interface WeComUserIdBinding {
  userId: string;
  deviceId: string;
  role: DeviceRole;
}

export type WeComCardCallbackResult =
  | {
      ok: true;
      eventId: string;
      targetId: string;
      hostId: string;
      projectId: string;
      decision: 'approve' | 'reject';
      expectedRevision: number;
      actorDeviceId: string;
      actorRole: 'owner';
      userId: string;
      taskId: string;
      note: string;
    }
  | { ok: false; eventId?: string; error: string };
