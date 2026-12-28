import { PAIRING_BUNDLE_SCHEMA } from './pairing.js';

export const WIRE_SCHEMA = 'synodx-relay-wire/1' as const;
export const E2EE_FRAME_SCHEMA = 'synodx-e2ee-frame/1' as const;
export const E2EE_INFO = 'synodx-e2ee/1' as const;
export const RPC_SCHEMA = 'synodx-rpc/1' as const;
export const MOBILE_FEED_SCHEMA = 'synodx-mobile-feed/1' as const;

export const MAX_WECOM_CALLBACK_RAW_BODY_BYTES = 32768 as const;
export const MAX_WECOM_CALLBACK_RESPONSE_BODY_BYTES = 16384 as const;
export const MAX_WECOM_CALLBACK_REMAINING_MS = 4000 as const;

export const WEBPUSH_VAPID_KEY_PATH = '/api/v1/remote/webpush/vapid-key' as const;
export const WEBPUSH_SUBSCRIBE_PATH = '/api/v1/remote/webpush/subscribe' as const;
export const WEBPUSH_UNSUBSCRIBE_PATH = '/api/v1/remote/webpush/unsubscribe' as const;
export const REMOTE_TICKET_RENEW_PATH = '/api/v1/remote/ticket/renew' as const;
export const REMOTE_SESSION_PATH = '/api/v1/remote/session' as const;

export type RevokeChannelReason = 'channel_revoked' | 'key_rotation_required';

export type DeviceRole = 'viewer' | 'operator' | 'owner';
export type PeerSide = 'host' | 'client';
export type NotifySeverity = 'action_required' | 'warning' | 'info';
export type NotifyActionKind = 'turn_approval' | 'help_request' | 'view_only';

export interface E2eeWireFrame {
  schema: typeof E2EE_FRAME_SCHEMA;
  type: 'e2ee_frame';
  host_id: string;
  channel_id: string;
  sender: PeerSide;
  recipient: PeerSide;
  key_epoch: number;
  seq: number;
  nonce: string;
  ciphertext: string;
}

export type RelayControlFrame =
  | { type: 'welcome'; role: PeerSide; host_id: string; host_online: boolean; max_frame_bytes: number; server_time: number }
  | { type: 'ping'; ts: number }
  | { type: 'pong'; ts: number }
  | { type: 'presence'; host_id: string; online: boolean; since: number }
  | {
      type: 'revoke_channel';
      host_id: string;
      channel_id: string;
      reason?: RevokeChannelReason;
      up_to_key_epoch?: number;
      reset_id?: string;
    }
  | { type: 'revoke_channel_ack'; host_id: string; channel_id: string; reset_id?: string }
  | { type: 'resync_required'; reason: string; latest_seq: number }
  | { type: 'error'; code: string; message: string }
  | {
      type: 'wecom_callback_req';
      callback_id: string;
      remaining_ms: number;
      method: 'GET' | 'POST';
      query: { msg_signature: string; timestamp: string; nonce: string; echostr?: string };
      raw_body?: string;
    }
  | {
      type: 'wecom_callback_res';
      callback_id: string;
      status: number;
      content_type: string;
      body: string;
    };

export type RelayWireMessage = E2eeWireFrame | RelayControlFrame;

export interface RpcRequestEnvelope {
  schema: typeof RPC_SCHEMA;
  kind: 'req';
  req_id: string;
  method: 'GET' | 'POST';
  path: string;
  query?: Record<string, string>;
  body?: Record<string, unknown>;
}

export interface RpcResponseEnvelope {
  schema: typeof RPC_SCHEMA;
  kind: 'res';
  req_id: string;
  status: number;
  body: unknown;
}

export interface RpcEventEnvelope {
  schema: typeof RPC_SCHEMA;
  kind: 'event';
  cursor_id: string;
  event_type: string;
  state_revision: string;
  payload: Record<string, unknown>;
}

export type RpcEnvelope = RpcRequestEnvelope | RpcResponseEnvelope | RpcEventEnvelope;

export interface NotifySummary {
  severity: NotifySeverity;
  project_id: string;
  title: string;
  summary: string;
  action_kind: NotifyActionKind;
  target_id: string;
  deep_link_fragment: string;
  host_id?: string;
  scope_project_id?: string;
  expected_revision?: number;
}

export interface RelayTicketPayload {
  v: 1;
  host_id: string;
  device_id: string;
  role: DeviceRole;
  exp: number;
  iat?: number;
  key_epoch?: number;
}

export interface RemoteTicketRenewRequest {
  requested_ttl_sec?: number;
}

export interface RemoteTicketRenewResponse {
  ok: true;
  relay_ticket: string;
  host_id: string;
  device_id: string;
  role: DeviceRole;
  allowed_projects: string[] | null;
  key_epoch: number;
  access_revision: number;
  expires_at: number;
  issued_ttl_sec: number;
}

export interface RemoteSessionInfoResponse {
  ok: true;
  host_id: string;
  device_id: string;
  role: DeviceRole;
  allowed_projects: string[] | null;
  key_epoch: number;
  host_key_epoch: number;
  access_revision: number;
  ticket_renewal_enabled: boolean;
}

export interface AccessUpdatedEventPayload {
  role: DeviceRole;
  allowed_projects: string[] | null;
  access_revision: number;
  host_key_epoch: number;
}

export const PROTOCOL_COMPAT_MATRIX = {
  protocol_package_version: '0.2.0',
  wire_schema: WIRE_SCHEMA,
  e2ee_frame_schema: E2EE_FRAME_SCHEMA,
  e2ee_info: E2EE_INFO,
  rpc_schema: RPC_SCHEMA,
  mobile_feed_schema: MOBILE_FEED_SCHEMA,
  pairing_bundle_schema: PAIRING_BUNDLE_SCHEMA,
  supported_ticket_versions: [1] as const,
  min_node_major: 22,
  ws_close_codes: {
    replaced: 4001,
    revoked: 4003,
    key_rotation_required: 4004,
    shutting_down: 1001,
  } as const,
} as const;

export type ProtocolCompatMatrix = typeof PROTOCOL_COMPAT_MATRIX;

export interface MobileApprovalItem {
  id: string;
  kind: 'turn_approval' | 'help_request';
  title: string;
  summary: string;
  status: string;
  expected_revision?: number;
  approval_digest?: string;
  created_at?: number;
}

export interface MobileFeedSnapshot {
  schema: typeof MOBILE_FEED_SCHEMA;
  host_id: string;
  project_id: string;
  dispatch_state: string;
  inbox_revision: number;
  pending_approvals: MobileApprovalItem[];
  active_tasks: Array<{ id: string; title: string; stage: string; status: string }>;
  latest_cursor: string;
  /**
   * Positive per-item list of safe `help_id` strings explicitly observed with
   * `entry.status === 'resolved'` in `GET /api/v1/inbox` (`entry.help_id`) at
   * exact matching `inbox.inbox_revision === feed.inbox_revision`; never inferred
   * from empty/filtered arrays.
   */
  resolved_help_ids?: string[];
}

export interface WebPushSubscriptionKeys {
  p256dh: string;
  auth: string;
}

export interface WebPushSubscriptionInput {
  endpoint: string;
  keys: WebPushSubscriptionKeys;
}

export interface WebPushVapidKeyResponse {
  enabled: boolean;
  public_key: string | null;
}

export interface WebPushSubscribeResponse {
  ok: true;
  subscription_id: string;
}

export interface WebPushUnsubscribeRequest {
  endpoint: string;
}

export interface WebPushUnsubscribeResponse {
  ok: true;
  removed: boolean;
}

export interface WebPushLockscreenPayload {
  schema: 'synodx-webpush-msg/1';
  severity: NotifySeverity;
  action_kind: NotifyActionKind;
  project_id: string;
  target_id: string;
  title: string;
  summary: string;
  deep_link_fragment: string;
}

export interface WeComEgressPayload {
  corp_id: string;
  corp_secret: string;
  agent_id: number;
  to_user: string;
  summary: NotifySummary;
  url: string;
  interactive_buttons?: boolean;
  task_id?: string;
}

export function isValidE2eeWireFrame(value: unknown): value is E2eeWireFrame {
  if (!value || typeof value !== 'object') return false;
  const f = value as Record<string, unknown>;
  if (f.schema !== E2EE_FRAME_SCHEMA || f.type !== 'e2ee_frame') return false;
  if (typeof f.host_id !== 'string' || !f.host_id || typeof f.channel_id !== 'string' || !f.channel_id) return false;
  const pairValid = (f.sender === 'host' && f.recipient === 'client') || (f.sender === 'client' && f.recipient === 'host');
  if (!pairValid) return false;
  if (!Number.isInteger(f.key_epoch) || (f.key_epoch as number) < 1) return false;
  if (!Number.isInteger(f.seq) || (f.seq as number) < 1) return false;
  return typeof f.nonce === 'string' && f.nonce.length >= 16 && typeof f.ciphertext === 'string' && f.ciphertext.length >= 20;
}
