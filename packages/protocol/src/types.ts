export const WIRE_SCHEMA = 'synodx-relay-wire/1' as const;
export const E2EE_FRAME_SCHEMA = 'synodx-e2ee-frame/1' as const;
export const E2EE_INFO = 'synodx-e2ee/1' as const;
export const RPC_SCHEMA = 'synodx-rpc/1' as const;
export const MOBILE_FEED_SCHEMA = 'synodx-mobile-feed/1' as const;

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
  | { type: 'revoke_channel'; host_id: string; channel_id: string }
  | { type: 'resync_required'; reason: string; latest_seq: number }
  | { type: 'error'; code: string; message: string };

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
}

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
