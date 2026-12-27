import { fromBase64Url, toBase64Url, utf8Decode, utf8Encode } from './base64url.js';

export const PAIRING_BUNDLE_SCHEMA = 'synodx-pair-bundle/1' as const;
export const MAX_PAIRING_INPUT_LENGTH = 8192;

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
}

const ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const TICKET_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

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
  if (typeof hostId !== 'string' || !ID_RE.test(hostId)) {
    throw new Error('invalid_pairing_bundle');
  }
  const deviceId = b.device_id;
  if (typeof deviceId !== 'string' || !ID_RE.test(deviceId)) {
    throw new Error('invalid_pairing_bundle');
  }
  const keyEpoch = b.key_epoch;
  if (typeof keyEpoch !== 'number' || !Number.isSafeInteger(keyEpoch) || keyEpoch < 1) {
    throw new Error('invalid_pairing_bundle');
  }
  const hostPubkey = b.host_pubkey;
  const relayWsUrlRaw = b.relay_ws_url;
  const relayTicket = b.relay_ticket;
  if (typeof hostPubkey !== 'string' || typeof relayWsUrlRaw !== 'string' || typeof relayTicket !== 'string') {
    throw new Error('invalid_pairing_bundle');
  }
  if (!TICKET_RE.test(relayTicket)) {
    throw new Error('invalid_pairing_bundle');
  }
  let pubBytes: Uint8Array;
  try {
    pubBytes = fromBase64Url(hostPubkey);
  } catch {
    throw new Error('invalid_pairing_bundle');
  }
  if (pubBytes.byteLength !== 32) {
    throw new Error('invalid_pairing_bundle');
  }
  const relayWsUrl = assertValidRelayWsUrl(relayWsUrlRaw);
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
  };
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
