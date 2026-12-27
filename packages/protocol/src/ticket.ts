import { fromBase64Url, toBase64Url, utf8Decode, utf8Encode } from './base64url.js';
import type { DeviceRole, RelayTicketPayload } from './types.js';

const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);

function toBuf(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 16) {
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

export async function mintRelayTicket(
  secret: string,
  params: { hostId: string; deviceId: string; role: DeviceRole; ttlSec?: number; nowSec?: number },
): Promise<string> {
  if (!params.hostId || !params.deviceId || !VALID_ROLES.has(params.role)) {
    throw new Error('invalid_ticket_params');
  }
  const now = params.nowSec ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSec ?? 30 * 24 * 3600;
  const payload: RelayTicketPayload = {
    v: 1,
    host_id: params.hostId,
    device_id: params.deviceId,
    role: params.role,
    exp: now + ttl,
  };
  const body = toBase64Url(utf8Encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, toBuf(utf8Encode(body))));
  return `${body}.${toBase64Url(sig)}`;
}

export async function verifyRelayTicket(
  secret: string,
  ticket: string,
  options?: { expectedHostId?: string; expectedDeviceId?: string; nowSec?: number },
): Promise<RelayTicketPayload> {
  if (typeof ticket !== 'string' || !ticket.includes('.')) {
    throw new Error('invalid_ticket_format');
  }
  const parts = ticket.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error('invalid_ticket_format');
  }
  const [body, sigB64] = parts;
  const key = await importHmacKey(secret);
  const sigBytes = fromBase64Url(sigB64);
  const ok = await globalThis.crypto.subtle.verify('HMAC', key, toBuf(sigBytes), toBuf(utf8Encode(body)));
  if (!ok) {
    throw new Error('invalid_ticket_signature');
  }
  const payload = JSON.parse(utf8Decode(fromBase64Url(body))) as RelayTicketPayload;
  if (
    payload.v !== 1 ||
    typeof payload.host_id !== 'string' ||
    typeof payload.device_id !== 'string' ||
    !VALID_ROLES.has(payload.role) ||
    typeof payload.exp !== 'number'
  ) {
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
  return payload;
}
