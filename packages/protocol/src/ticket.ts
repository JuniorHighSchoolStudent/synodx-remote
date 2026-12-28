import { fromBase64Url, toBase64Url, utf8Decode, utf8Encode } from './base64url.js';
import type { DeviceRole, RelayTicketPayload } from './types.js';

const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);

export interface MintRelayTicketParams {
  hostId: string;
  deviceId: string;
  role: DeviceRole;
  ttlSec?: number;
  nowSec?: number;
  keyEpoch?: number;
}

export interface VerifyRelayTicketOptions {
  expectedHostId?: string;
  expectedDeviceId?: string;
  nowSec?: number;
}

export interface VerifyRelayTicketResult {
  payload: RelayTicketPayload;
  matchedSecretIndex: number;
}

function toBuf(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  if (typeof secret !== 'string' || secret.length < 16) {
    throw new Error('relay_ticket_secret_too_short');
  }
  return globalThis.crypto.subtle.importKey(
    'raw',
    toBuf(utf8Encode(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

function normalizeCandidateSecrets(secretOrSecrets: string | readonly string[]): readonly string[] {
  const list = typeof secretOrSecrets === 'string' ? [secretOrSecrets] : Array.from(secretOrSecrets);
  if (list.length === 0) throw new Error('relay_ticket_secret_too_short');
  for (const s of list) {
    if (typeof s !== 'string' || s.length < 16) throw new Error('relay_ticket_secret_too_short');
  }
  return list;
}

function parseTicketPayloadRecord(raw: unknown): RelayTicketPayload | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) return null;
  const obj = raw as Record<string, unknown>;
  if (
    obj.v !== 1 ||
    typeof obj.host_id !== 'string' ||
    !obj.host_id ||
    typeof obj.device_id !== 'string' ||
    !obj.device_id ||
    !VALID_ROLES.has(obj.role as DeviceRole) ||
    typeof obj.exp !== 'number' ||
    !Number.isSafeInteger(obj.exp)
  ) {
    return null;
  }
  if (obj.iat !== undefined) {
    if (typeof obj.iat !== 'number' || !Number.isSafeInteger(obj.iat) || obj.iat < 0 || obj.iat >= obj.exp) {
      return null;
    }
  }
  if (obj.key_epoch !== undefined) {
    if (typeof obj.key_epoch !== 'number' || !Number.isSafeInteger(obj.key_epoch) || obj.key_epoch < 1) {
      return null;
    }
  }
  const payload: RelayTicketPayload = {
    v: 1,
    host_id: obj.host_id,
    device_id: obj.device_id,
    role: obj.role as DeviceRole,
    exp: obj.exp,
  };
  if (obj.iat !== undefined) payload.iat = obj.iat;
  if (obj.key_epoch !== undefined) payload.key_epoch = obj.key_epoch;
  return payload;
}

export async function mintRelayTicket(secret: string, params: MintRelayTicketParams): Promise<string> {
  if (!params.hostId || !params.deviceId || !VALID_ROLES.has(params.role)) {
    throw new Error('invalid_ticket_params');
  }
  const now = params.nowSec ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSec ?? 30 * 24 * 3600;
  if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(ttl) || ttl < 1) {
    throw new Error('invalid_ticket_params');
  }
  const exp = now + ttl;
  if (!Number.isSafeInteger(exp) || exp <= now) {
    throw new Error('invalid_ticket_params');
  }
  if (params.keyEpoch !== undefined && (!Number.isSafeInteger(params.keyEpoch) || params.keyEpoch < 1)) {
    throw new Error('invalid_ticket_params');
  }
  const payload: RelayTicketPayload = {
    v: 1,
    host_id: params.hostId,
    device_id: params.deviceId,
    role: params.role,
    iat: now,
    exp,
  };
  if (params.keyEpoch !== undefined) payload.key_epoch = params.keyEpoch;
  const body = toBase64Url(utf8Encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, toBuf(utf8Encode(body))));
  return `${body}.${toBase64Url(sig)}`;
}

export async function verifyRelayTicketWithMeta(
  secretOrSecrets: string | readonly string[],
  ticket: string,
  options?: VerifyRelayTicketOptions,
): Promise<VerifyRelayTicketResult> {
  const secrets = normalizeCandidateSecrets(secretOrSecrets);
  if (typeof ticket !== 'string' || !ticket.includes('.')) {
    throw new Error('invalid_ticket_format');
  }
  const parts = ticket.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error('invalid_ticket_format');
  }
  const [body, sigB64] = parts;
  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(sigB64);
  } catch {
    throw new Error('invalid_ticket_format');
  }
  const bodyBytes = utf8Encode(body);
  const keys = await Promise.all(secrets.map((s) => importHmacKey(s)));
  const checks = await Promise.all(
    keys.map((key) => globalThis.crypto.subtle.verify('HMAC', key, toBuf(sigBytes), toBuf(bodyBytes))),
  );
  let matchedSecretIndex = -1;
  for (let i = 0; i < checks.length; i += 1) {
    if (checks[i] && matchedSecretIndex === -1) matchedSecretIndex = i;
  }
  if (matchedSecretIndex < 0) {
    throw new Error('invalid_ticket_signature');
  }
  let rawParsed: unknown;
  try {
    rawParsed = JSON.parse(utf8Decode(fromBase64Url(body)));
  } catch {
    throw new Error('invalid_ticket_payload');
  }
  const payload = parseTicketPayloadRecord(rawParsed);
  if (!payload) {
    throw new Error('invalid_ticket_payload');
  }
  const now = options?.nowSec ?? Math.floor(Date.now() / 1000);
  if (payload.exp <= now) {
    throw new Error('ticket_expired');
  }
  if (options?.expectedHostId && payload.host_id !== options.expectedHostId) {
    throw new Error('ticket_host_mismatch');
  }
  if (options?.expectedDeviceId && payload.device_id !== options.expectedDeviceId) {
    throw new Error('ticket_device_mismatch');
  }
  return { payload, matchedSecretIndex };
}

export async function verifyRelayTicket(
  secretOrSecrets: string | readonly string[],
  ticket: string,
  options?: VerifyRelayTicketOptions,
): Promise<RelayTicketPayload> {
  const result = await verifyRelayTicketWithMeta(secretOrSecrets, ticket, options);
  return result.payload;
}

/** Untrusted structural decoder for client-side expiry/UI hints only; never verifies HMAC. */
export function decodeRelayTicketPayloadUnsafe(ticket: string): RelayTicketPayload | null {
  if (typeof ticket !== 'string') return null;
  const parts = ticket.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  try {
    const raw: unknown = JSON.parse(utf8Decode(fromBase64Url(parts[0])));
    return parseTicketPayloadRecord(raw);
  } catch {
    return null;
  }
}
