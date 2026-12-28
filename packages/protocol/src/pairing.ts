import { fromBase64Url, toBase64Url, utf8Decode, utf8Encode } from './base64url.js';

export const PAIRING_BUNDLE_SCHEMA = 'synodx-pair-bundle/1' as const;
export const MAX_PAIRING_INPUT_LENGTH = 8192;

const ROTATION_PROOF_SALT_PREFIX = 'synodx-host-rotate/1:';
const ROTATION_PROOF_HKDF_INFO = 'synodx-rotation-proof/1';
const ROTATION_PROOF_MSG_PREFIX = 'synodx-rotate-proof/1:';

export interface PairingBundleV1 {
  schema: typeof PAIRING_BUNDLE_SCHEMA;
  v: 1;
  mode: 'relay_e2ee';
  host_id: string;
  device_id: string;
  key_epoch: number;
  relay_ws_url: string;
  host_pubkey: string;
  relay_ticket: string;
  host_key_epoch?: number;
  previous_host_pubkey?: string;
  rotation_proof?: string;
}

export interface SignHostRotationProofParams {
  previousHostPrivateKeyPkcs8: string;
  clientPublicKey: string;
  hostId: string;
  deviceId: string;
  previousHostPubkey: string;
  nextHostPubkey: string;
  nextHostKeyEpoch: number;
  nextDeviceKeyEpoch: number;
  relayWsUrl: string;
}

export interface VerifyHostRotationProofParams {
  clientPrivateKeyPkcs8: string;
  previousHostPubkey: string;
  bundle: PairingBundleV1;
}

const ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const TICKET_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

function toBuf(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function assert32ByteBase64Url(value: unknown, errorCode: string): string {
  if (typeof value !== 'string' || !value) throw new Error(errorCode);
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(value);
  } catch {
    throw new Error(errorCode);
  }
  if (bytes.byteLength !== 32) throw new Error(errorCode);
  return value;
}

export function assertValidRelayWsUrl(rawUrl: string): string {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new Error('invalid_relay_ws_url');
  }
  const trimmed = rawUrl.trim();
  if (trimmed.includes('#')) {
    throw new Error('invalid_relay_ws_url');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('invalid_relay_ws_url');
  }
  if (
    (parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.href.includes('#')
  ) {
    throw new Error('invalid_relay_ws_url');
  }
  return parsed.href;
}

function validateContinuityFields(
  b: Record<string, unknown>,
  hostPubkey: string,
): { host_key_epoch?: number; previous_host_pubkey?: string; rotation_proof?: string } {
  let hostKeyEpoch: number | undefined;
  if (b.host_key_epoch !== undefined) {
    if (typeof b.host_key_epoch !== 'number' || !Number.isSafeInteger(b.host_key_epoch) || b.host_key_epoch < 1) {
      throw new Error('invalid_pairing_bundle');
    }
    hostKeyEpoch = b.host_key_epoch;
  }
  let previousHostPubkey: string | undefined;
  if (b.previous_host_pubkey !== undefined) {
    previousHostPubkey = assert32ByteBase64Url(b.previous_host_pubkey, 'invalid_pairing_bundle');
    if (previousHostPubkey === hostPubkey) throw new Error('invalid_pairing_bundle');
  }
  let rotationProof: string | undefined;
  if (b.rotation_proof !== undefined) {
    rotationProof = assert32ByteBase64Url(b.rotation_proof, 'invalid_pairing_bundle');
    if (!previousHostPubkey || hostKeyEpoch === undefined || hostKeyEpoch < 2) {
      throw new Error('invalid_pairing_bundle');
    }
  }
  return {
    ...(hostKeyEpoch !== undefined ? { host_key_epoch: hostKeyEpoch } : {}),
    ...(previousHostPubkey !== undefined ? { previous_host_pubkey: previousHostPubkey } : {}),
    ...(rotationProof !== undefined ? { rotation_proof: rotationProof } : {}),
  };
}

export function validatePairingBundle(raw: unknown): PairingBundleV1 {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('invalid_pairing_bundle');
  }
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) {
    throw new Error('invalid_pairing_bundle');
  }
  const b = raw as Record<string, unknown>;
  if (b.schema !== PAIRING_BUNDLE_SCHEMA || b.v !== 1 || b.mode !== 'relay_e2ee') {
    throw new Error('invalid_pairing_bundle');
  }
  const hostId = b.host_id;
  const deviceId = b.device_id;
  const keyEpoch = b.key_epoch;
  if (
    typeof hostId !== 'string' || !ID_RE.test(hostId) ||
    typeof deviceId !== 'string' || !ID_RE.test(deviceId) ||
    typeof keyEpoch !== 'number' || !Number.isSafeInteger(keyEpoch) || keyEpoch < 1
  ) {
    throw new Error('invalid_pairing_bundle');
  }
  const relayWsUrlRaw = b.relay_ws_url;
  const relayTicket = b.relay_ticket;
  if (typeof relayWsUrlRaw !== 'string' || typeof relayTicket !== 'string' || !TICKET_RE.test(relayTicket)) {
    throw new Error('invalid_pairing_bundle');
  }
  const hostPubkey = assert32ByteBase64Url(b.host_pubkey, 'invalid_pairing_bundle');
  const relayWsUrl = assertValidRelayWsUrl(relayWsUrlRaw);
  const continuity = validateContinuityFields(b, hostPubkey);
  return {
    schema: PAIRING_BUNDLE_SCHEMA,
    v: 1,
    mode: 'relay_e2ee',
    host_id: hostId,
    device_id: deviceId,
    key_epoch: keyEpoch,
    relay_ws_url: relayWsUrl,
    host_pubkey: hostPubkey,
    relay_ticket: relayTicket,
    ...continuity,
  };
}

function buildRotationProofMessage(params: {
  hostId: string;
  deviceId: string;
  previousHostPubkey: string;
  nextHostPubkey: string;
  nextHostKeyEpoch: number;
  nextDeviceKeyEpoch: number;
  normalizedRelayWsUrl: string;
}): Uint8Array {
  return utf8Encode(
    `${ROTATION_PROOF_MSG_PREFIX}${params.hostId}:${params.deviceId}:${params.previousHostPubkey}:${params.nextHostPubkey}:${params.nextHostKeyEpoch}:${params.nextDeviceKeyEpoch}:${params.normalizedRelayWsUrl}`,
  );
}

async function deriveRotationProofHmacKey(
  localPrivateKeyPkcs8: string,
  peerPublicKey: string,
  hostId: string,
  deviceId: string,
  usage: 'sign' | 'verify',
): Promise<CryptoKey> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('webcrypto_unavailable');
  const localPriv = await subtle.importKey(
    'pkcs8',
    toBuf(fromBase64Url(localPrivateKeyPkcs8)),
    { name: 'X25519' },
    false,
    ['deriveBits'],
  );
  const peerPub = await subtle.importKey('raw', toBuf(fromBase64Url(peerPublicKey)), { name: 'X25519' }, false, []);
  const sharedBits = await subtle.deriveBits({ name: 'X25519', public: peerPub }, localPriv, 256);
  const hkdfKey = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveBits']);
  const salt = utf8Encode(`${ROTATION_PROOF_SALT_PREFIX}${hostId}:${deviceId}`);
  const info = utf8Encode(ROTATION_PROOF_HKDF_INFO);
  const rawHmacKey = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: toBuf(salt), info: toBuf(info) }, hkdfKey, 256);
  return subtle.importKey('raw', rawHmacKey, { name: 'HMAC', hash: 'SHA-256' }, false, [usage]);
}

export async function signHostRotationProof(params: SignHostRotationProofParams): Promise<string> {
  if (!ID_RE.test(params.hostId) || !ID_RE.test(params.deviceId)) {
    throw new Error('invalid_rotation_proof_params');
  }
  if (
    !Number.isSafeInteger(params.nextHostKeyEpoch) || params.nextHostKeyEpoch < 2 ||
    !Number.isSafeInteger(params.nextDeviceKeyEpoch) || params.nextDeviceKeyEpoch < 2
  ) {
    throw new Error('invalid_rotation_proof_params');
  }
  assert32ByteBase64Url(params.previousHostPubkey, 'invalid_rotation_proof_params');
  assert32ByteBase64Url(params.nextHostPubkey, 'invalid_rotation_proof_params');
  assert32ByteBase64Url(params.clientPublicKey, 'invalid_rotation_proof_params');
  if (params.previousHostPubkey === params.nextHostPubkey) {
    throw new Error('invalid_rotation_proof_params');
  }
  const normalizedRelayWsUrl = assertValidRelayWsUrl(params.relayWsUrl);
  const hmacKey = await deriveRotationProofHmacKey(
    params.previousHostPrivateKeyPkcs8,
    params.clientPublicKey,
    params.hostId,
    params.deviceId,
    'sign',
  );
  const message = buildRotationProofMessage({
    hostId: params.hostId,
    deviceId: params.deviceId,
    previousHostPubkey: params.previousHostPubkey,
    nextHostPubkey: params.nextHostPubkey,
    nextHostKeyEpoch: params.nextHostKeyEpoch,
    nextDeviceKeyEpoch: params.nextDeviceKeyEpoch,
    normalizedRelayWsUrl,
  });
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', hmacKey, toBuf(message)));
  return toBase64Url(sig);
}

export async function verifyHostRotationProof(params: VerifyHostRotationProofParams): Promise<boolean> {
  let valid: PairingBundleV1;
  try {
    valid = validatePairingBundle(params.bundle);
  } catch {
    return false;
  }
  if (
    !valid.rotation_proof ||
    !valid.previous_host_pubkey ||
    valid.host_key_epoch === undefined ||
    valid.host_key_epoch < 2 ||
    valid.key_epoch < 2 ||
    valid.previous_host_pubkey !== params.previousHostPubkey
  ) {
    return false;
  }
  try {
    const sigBytes = fromBase64Url(valid.rotation_proof);
    if (sigBytes.byteLength !== 32) return false;
    const normalizedRelayWsUrl = assertValidRelayWsUrl(valid.relay_ws_url);
    const hmacKey = await deriveRotationProofHmacKey(
      params.clientPrivateKeyPkcs8,
      params.previousHostPubkey,
      valid.host_id,
      valid.device_id,
      'verify',
    );
    const message = buildRotationProofMessage({
      hostId: valid.host_id,
      deviceId: valid.device_id,
      previousHostPubkey: valid.previous_host_pubkey,
      nextHostPubkey: valid.host_pubkey,
      nextHostKeyEpoch: valid.host_key_epoch,
      nextDeviceKeyEpoch: valid.key_epoch,
      normalizedRelayWsUrl,
    });
    return await globalThis.crypto.subtle.verify('HMAC', hmacKey, toBuf(sigBytes), toBuf(message));
  } catch {
    return false;
  }
}

export function encodePairingFragment(bundle: PairingBundleV1): string {
  const valid = validatePairingBundle(bundle);
  const fragment = `#pair=${toBase64Url(utf8Encode(JSON.stringify(valid)))}`;
  if (fragment.length > MAX_PAIRING_INPUT_LENGTH) {
    throw new Error('pairing_payload_too_large');
  }
  return fragment;
}

export function buildPairingUrl(pwaBaseUrl: string, bundle: PairingBundleV1): string {
  if (typeof pwaBaseUrl !== 'string' || pwaBaseUrl.trim().length === 0) {
    throw new Error('invalid_pwa_base_url');
  }
  let parsed: URL;
  try {
    parsed = new URL(pwaBaseUrl.trim());
  } catch {
    throw new Error('invalid_pwa_base_url');
  }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.username !== '' || parsed.password !== '') {
    throw new Error('invalid_pwa_base_url');
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  const fragment = encodePairingFragment(bundle);
  const fullUrl = `${parsed.origin}${cleanPath}/${fragment}`;
  if (fullUrl.length > MAX_PAIRING_INPUT_LENGTH) {
    throw new Error('pairing_payload_too_large');
  }
  return fullUrl;
}

export type ParsePairingInputResult = { ok: true; bundle: PairingBundleV1 } | { ok: false; error: string };

export function parsePairingInput(raw: string): ParsePairingInputResult {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { ok: false, error: 'pairing_input_empty' };
  }
  if (raw.length > MAX_PAIRING_INPUT_LENGTH) {
    return { ok: false, error: 'pairing_input_too_large' };
  }
  const trimmed = raw.trim();
  const marker = '#pair=';
  const idx = trimmed.indexOf(marker);
  const payload = idx >= 0 ? trimmed.slice(idx + marker.length) : trimmed.startsWith('pair=') ? trimmed.slice(5) : trimmed;
  try {
    const bundle = validatePairingBundle(JSON.parse(utf8Decode(fromBase64Url(payload))));
    return { ok: true, bundle };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'invalid_pairing_input' };
  }
}
