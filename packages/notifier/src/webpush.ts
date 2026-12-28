import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  createSign,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  type KeyObject,
} from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns';
import { isIP } from 'node:net';
import http from 'node:http';
import https from 'node:https';
import {
  fromBase64Url,
  projectExternalNotifySummary,
  toBase64Url,
  type NotifySummary,
  type WebPushLockscreenPayload,
} from '@synodx/protocol';
import type {
  NotificationResult,
  NotifierChannel,
  WebPushActiveSubscription,
  WebPushExpiredSubscriptionInfo,
  WebPushLookupFn,
  WebPushNotifierConfig,
  WebPushVapidKeyPair,
} from './types.js';
import { waitWithSignal } from './wecom.js';

const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
const WEBPUSH_INFO = Buffer.from('WebPush: info\0', 'utf8');
const CEK_INFO = Buffer.from('Content-Encoding: aes128gcm\0', 'utf8');
const NONCE_INFO = Buffer.from('Content-Encoding: nonce\0', 'utf8');
const MAX_PUSH_PLAINTEXT_BYTES = 3072;
const DEFAULT_RECORD_SIZE = 4096;
const DEFAULT_DELIVERY_TTL_SEC = 300;
const DEFAULT_JWT_TTL_SEC = 43200;
const MAX_JWT_TTL_SEC = 86400;
const DEFAULT_REQUEST_TIMEOUT_MS = 8000;

export interface WebPushSafeTarget {
  url: URL;
  pinnedIp: string;
  family: 4 | 6;
}

export interface WebPushEncryptTestOpts {
  salt?: Uint8Array;
  senderPrivateKey?: KeyObject;
  senderPublicKeyRaw?: Uint8Array;
  recordSize?: number;
}

function parseP256PrivateKey(privateKey: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: Buffer.from(fromBase64Url(privateKey)), format: 'der', type: 'pkcs8' });
  } catch {
    throw new Error('invalid_vapid_private_key');
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new Error('invalid_vapid_private_key');
  }
  return key;
}

function uncompressedPublicKey(key: KeyObject): Buffer {
  let pub: KeyObject;
  try {
    pub = key.type === 'private' ? createPublicKey(key) : key;
  } catch {
    throw new Error('invalid_vapid_private_key');
  }
  const jwk = pub.export({ format: 'jwk' }) as { x?: string; y?: string };
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') throw new Error('invalid_vapid_private_key');
  const x = fromBase64Url(jwk.x);
  const y = fromBase64Url(jwk.y);
  if (x.length !== 32 || y.length !== 32) throw new Error('invalid_vapid_private_key');
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(x), Buffer.from(y)]);
}

function validateVapidSubject(subject: string): void {
  if (typeof subject !== 'string' || !subject || /[\s\x00-\x1f\x7f]/.test(subject)) {
    throw new Error('invalid_vapid_subject');
  }
  let parsed: URL;
  try {
    parsed = new URL(subject);
  } catch {
    throw new Error('invalid_vapid_subject');
  }
  if (parsed.protocol === 'mailto:') {
    if (!/^[^\s@]+@[^\s@]+$/.test(parsed.pathname)) throw new Error('invalid_vapid_subject');
    return;
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname) throw new Error('invalid_vapid_subject');
}

function parseEndpointUrl(endpoint: string): URL {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error('webpush_endpoint_invalid');
  }
  if (url.username || url.password) throw new Error('webpush_endpoint_credentials_forbidden');
  return url;
}

export function generateVapidKeyPair(): WebPushVapidKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    publicKey: toBase64Url(uncompressedPublicKey(publicKey)),
    privateKey: toBase64Url(privateKey.export({ format: 'der', type: 'pkcs8' })),
  };
}

export function validateVapidConfig(keys: WebPushVapidKeyPair, subject: string): void {
  if (!keys || typeof keys !== 'object') throw new Error('invalid_vapid_keys');
  let pubRaw: Buffer;
  try {
    pubRaw = Buffer.from(fromBase64Url(keys.publicKey));
  } catch {
    throw new Error('invalid_vapid_public_key');
  }
  if (pubRaw.length !== 65 || pubRaw[0] !== 0x04) throw new Error('invalid_vapid_public_key');
  const derived = uncompressedPublicKey(parseP256PrivateKey(keys.privateKey));
  if (!derived.equals(pubRaw)) throw new Error('invalid_vapid_key_pair_mismatch');
  validateVapidSubject(subject);
}

export function buildVapidAuthHeader(args: {
  endpoint: string;
  subject: string;
  publicKey: string;
  privateKey: string;
  jwtTtlSec?: number;
  nowSec?: number;
}): string {
  validateVapidConfig({ publicKey: args.publicKey, privateKey: args.privateKey }, args.subject);
  const url = parseEndpointUrl(args.endpoint);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('webpush_endpoint_invalid');
  const rawTtl = args.jwtTtlSec ?? DEFAULT_JWT_TTL_SEC;
  const ttl = Number.isFinite(rawTtl) ? Math.min(Math.max(1, Math.floor(rawTtl)), MAX_JWT_TTL_SEC) : DEFAULT_JWT_TTL_SEC;
  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const encodeJson = (value: object): string => toBase64Url(Buffer.from(JSON.stringify(value), 'utf8'));
  const signingInput = `${encodeJson({ typ: 'JWT', alg: 'ES256' })}.${encodeJson({ aud: url.origin, exp: nowSec + ttl, sub: args.subject })}`;
  const signer = createSign('SHA256');
  signer.update(signingInput, 'utf8');
  const signature = signer.sign({ key: parseP256PrivateKey(args.privateKey), dsaEncoding: 'ieee-p1363' });
  return `vapid t=${signingInput}.${toBase64Url(signature)}, k=${args.publicKey}`;
}

function parseEcPublicPoint(raw: Uint8Array): { keyObj: KeyObject; raw: Buffer } {
  const buf = Buffer.from(raw);
  if (buf.length !== 65 || buf[0] !== 0x04) throw new Error('invalid_webpush_ua_public_key');
  try {
    const keyObj = createPublicKey({ key: Buffer.concat([P256_SPKI_PREFIX, buf]), format: 'der', type: 'spki' });
    return { keyObj, raw: buf };
  } catch {
    throw new Error('invalid_webpush_ua_public_key');
  }
}

function parseAuthSecret(auth: string): Buffer {
  let buf: Buffer;
  try {
    buf = Buffer.from(fromBase64Url(auth));
  } catch {
    throw new Error('invalid_webpush_auth_secret');
  }
  if (buf.length !== 16) throw new Error('invalid_webpush_auth_secret');
  return buf;
}

function resolveSenderKeyPair(opts?: WebPushEncryptTestOpts): { priv: KeyObject; pubRaw: Buffer } {
  if (opts?.senderPrivateKey) {
    const pubRaw = uncompressedPublicKey(opts.senderPrivateKey);
    if (opts.senderPublicKeyRaw && !Buffer.from(opts.senderPublicKeyRaw).equals(pubRaw)) {
      throw new Error('invalid_webpush_sender_key');
    }
    return { priv: opts.senderPrivateKey, pubRaw };
  }
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { priv: privateKey, pubRaw: uncompressedPublicKey(publicKey) };
}

function deriveWebPushKeys(
  ecdhSecret: Uint8Array,
  authSecret: Uint8Array,
  uaPubRaw: Uint8Array,
  asPubRaw: Uint8Array,
  salt: Uint8Array,
): { cek: Buffer; nonce: Buffer } {
  const keyInfo = Buffer.concat([WEBPUSH_INFO, Buffer.from(uaPubRaw), Buffer.from(asPubRaw)]);
  const ikm = Buffer.from(hkdfSync('sha256', ecdhSecret, authSecret, keyInfo, 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, CEK_INFO, 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, NONCE_INFO, 12));
  return { cek, nonce };
}

export function encryptWebPushPayload(
  plaintext: Uint8Array,
  subKeys: { p256dh: string; auth: string },
  internalTestOpts?: WebPushEncryptTestOpts,
): Uint8Array {
  if (!(plaintext instanceof Uint8Array) || plaintext.byteLength > MAX_PUSH_PLAINTEXT_BYTES) {
    throw new Error('invalid_webpush_plaintext');
  }
  let ua: { keyObj: KeyObject; raw: Buffer };
  try {
    ua = parseEcPublicPoint(fromBase64Url(subKeys.p256dh));
  } catch {
    throw new Error('invalid_webpush_ua_public_key');
  }
  const authSecret = parseAuthSecret(subKeys.auth);
  const rs = internalTestOpts?.recordSize ?? DEFAULT_RECORD_SIZE;
  if (!Number.isSafeInteger(rs) || rs <= plaintext.byteLength + 17) throw new Error('invalid_webpush_record_size');
  const salt = internalTestOpts?.salt ? Buffer.from(internalTestOpts.salt) : randomBytes(16);
  if (salt.length !== 16) throw new Error('invalid_webpush_salt');
  const sender = resolveSenderKeyPair(internalTestOpts);
  const ecdhSecret = diffieHellman({ privateKey: sender.priv, publicKey: ua.keyObj });
  const { cek, nonce } = deriveWebPushKeys(ecdhSecret, authSecret, ua.raw, sender.pubRaw, salt);
  const header = Buffer.concat([salt, Buffer.from([(rs >>> 24) & 0xff, (rs >>> 16) & 0xff, (rs >>> 8) & 0xff, rs & 0xff]), Buffer.from([65]), sender.pubRaw]);
  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  const recordPlaintext = Buffer.concat([Buffer.from(plaintext), Buffer.from([0x02])]);
  const ciphertext = Buffer.concat([cipher.update(recordPlaintext), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([header, ciphertext]);
}

export function decryptWebPushPayload(
  encrypted: Uint8Array,
  uaPrivateKey: KeyObject,
  uaPublicKeyRaw: Uint8Array,
  authSecret: Uint8Array,
): Uint8Array {
  const buf = Buffer.from(encrypted);
  if (buf.length < 86 + 16) throw new Error('invalid_webpush_encrypted');
  const salt = buf.subarray(0, 16);
  const rs = buf.readUInt32BE(16);
  const idLen = buf[20]!;
  if (idLen !== 65 || rs <= 17) throw new Error('invalid_webpush_header');
  const sender = parseEcPublicPoint(buf.subarray(21, 86));
  const ciphertext = buf.subarray(86);
  if (rs <= ciphertext.length) throw new Error('invalid_webpush_record_size');
  const ecdhSecret = diffieHellman({ privateKey: uaPrivateKey, publicKey: sender.keyObj });
  const { cek, nonce } = deriveWebPushKeys(ecdhSecret, authSecret, uaPublicKeyRaw, sender.raw, salt);
  const decipher = createDecipheriv('aes-128-gcm', cek, nonce);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  const plain = Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)), decipher.final()]);
  let end = plain.length;
  while (end > 0 && plain[end - 1] === 0) end -= 1;
  if (end < 1 || plain[end - 1] !== 0x02) throw new Error('invalid_webpush_padding');
  return Buffer.from(plain.subarray(0, end - 1));
}

function ipv6Groups(raw: string): number[] | null {
  const lower = raw.toLowerCase().replace(/^\[|\]$/g, '');
  const doubleColon = lower.indexOf('::');
  if (doubleColon !== -1 && lower.indexOf('::', doubleColon + 2) !== -1) return null;
  let head: string[] = [];
  let tail: string[] = [];
  if (doubleColon === -1) {
    head = lower.split(':');
  } else {
    head = lower.slice(0, doubleColon) ? lower.slice(0, doubleColon).split(':') : [];
    tail = lower.slice(doubleColon + 2) ? lower.slice(doubleColon + 2).split(':') : [];
  }
  const last = tail.length > 0 ? tail[tail.length - 1]! : head[head.length - 1]!;
  const dotted = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(last);
  if (dotted) {
    const parts = dotted.slice(1).map(Number);
    if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const pair = [((parts[0]! << 8) | parts[1]!).toString(16), ((parts[2]! << 8) | parts[3]!).toString(16)];
    if (doubleColon === -1) {
      head = [...head.slice(0, -1), ...pair];
    } else {
      tail = [...tail.slice(0, -1), ...pair];
    }
  }
  if (head.some((g) => !/^[0-9a-f]{1,4}$/.test(g)) || tail.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  const missing = 8 - head.length - tail.length;
  if (doubleColon === -1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array<string>(missing).fill('0'), ...tail];
  return groups.length === 8 ? groups.map((g) => parseInt(g, 16)) : null;
}

function normalizeIp(ip: string): string {
  const raw = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(raw)) {
    const octets = raw.split('.').map(Number);
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return raw;
    return octets.join('.');
  }
  const groups = ipv6Groups(raw);
  if (groups && groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const g6 = groups[6]!;
    const g7 = groups[7]!;
    return `${g6 >> 8}.${g6 & 0xff}.${g7 >> 8}.${g7 & 0xff}`;
  }
  return raw;
}

function isIpv4(ip: string): boolean {
  return /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(ip);
}

function classifyIpv4(ip: string): 'loopback' | 'blocked' | 'public' {
  const parts = ip.split('.').map(Number);
  const [a, b, c] = parts as [number, number, number, number];
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return 'blocked';
  if (a === 127) return 'loopback';
  if (
    a === 0 || a === 10 || (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && ((b === 0 && (c === 0 || c === 2)) || b === 168)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113) || (a >= 224)
  ) return 'blocked';
  return 'public';
}

function classifyIpv6(ip: string): 'loopback' | 'blocked' | 'public' {
  const g = ipv6Groups(ip);
  if (!g) return 'blocked';
  const [a, b, , , , , , h] = g as [number, number, number, number, number, number, number, number];
  if (g.slice(0, 7).every((v) => v === 0) && h === 1) return 'loopback';
  if (
    g.every((v) => v === 0) || g.slice(0, 6).every((v) => v === 0) ||
    (a & 0xfe00) === 0xfc00 || (a & 0xffc0) === 0xfe80 || (a & 0xffc0) === 0xfec0 ||
    (a & 0xff00) === 0xff00 || a === 0x2002 || (a === 0x2001 && (b === 0x0000 || b === 0x0db8)) ||
    (a === 0x0064 && b === 0xff9b)
  ) return 'blocked';
  return 'public';
}

function classifyIp(ip: string): 'loopback' | 'blocked' | 'public' {
  const normalized = normalizeIp(ip);
  return isIpv4(normalized) ? classifyIpv4(normalized) : classifyIpv6(normalized);
}

const defaultLookupAll: WebPushLookupFn = (hostname, options) =>
  new Promise((resolve, reject) => {
    dnsLookup(hostname, options, (err, addresses) => {
      if (err) reject(err);
      else resolve(addresses);
    });
  });

async function resolveEndpointAddresses(
  host: string,
  lookupFn: WebPushLookupFn,
): Promise<Array<{ address: string; family: number }>> {
  if (isIpv4(normalizeIp(host)) || ipv6Groups(host)) {
    return [{ address: normalizeIp(host), family: isIpv4(normalizeIp(host)) ? 4 : 6 }];
  }
  return lookupFn(host, { all: true });
}

export async function resolveSafePushTarget(
  endpoint: string,
  options?: { allowLoopbackEndpoint?: boolean; lookupFn?: WebPushLookupFn },
): Promise<WebPushSafeTarget> {
  const url = parseEndpointUrl(endpoint);
  const allowLoopback = options?.allowLoopbackEndpoint === true;
  if (allowLoopback) {
    if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('webpush_endpoint_invalid');
  } else {
    if (url.protocol !== 'https:') throw new Error('webpush_endpoint_insecure');
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host === 'localhost' || host.endsWith('.localhost')) throw new Error('webpush_endpoint_blocked_ip');
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const addresses = await resolveEndpointAddresses(host, options?.lookupFn ?? defaultLookupAll);
  if (addresses.length === 0) throw new Error(allowLoopback ? 'webpush_endpoint_not_loopback' : 'webpush_endpoint_blocked_ip');
  let pinnedIp = '';
  let family: 4 | 6 = 4;
  for (const entry of addresses) {
    const normalized = normalizeIp(entry.address);
    const ipFamily: 4 | 6 = isIpv4(normalized) ? 4 : 6;
    const cls = classifyIp(normalized);
    if (allowLoopback ? cls !== 'loopback' : cls !== 'public') {
      throw new Error(allowLoopback ? 'webpush_endpoint_not_loopback' : 'webpush_endpoint_blocked_ip');
    }
    if (pinnedIp === '') {
      pinnedIp = normalized;
      family = ipFamily;
    }
  }
  return { url, pinnedIp, family };
}

function makePinnedLookup(target: WebPushSafeTarget): NonNullable<https.RequestOptions['lookup']> {
  return ( (_hostname: string, options: unknown, callback: unknown) => {
    const cb = callback as (err: Error | null, address?: string | Array<{ address: string; family: number }>, family?: number) => void;
    const entry = { address: target.pinnedIp, family: target.family };
    if (options && typeof options === 'object' && (options as { all?: boolean }).all === true) cb(null, [entry]);
    else cb(null, target.pinnedIp, target.family);
  }) as NonNullable<https.RequestOptions['lookup']>;
}

function sendPinnedRequest(
  target: WebPushSafeTarget,
  headers: Record<string, string>,
  body: Uint8Array,
  timeoutMs: number,
  signal: AbortSignal,
): Promise<{ status: number }> {
  return new Promise((resolve, reject) => {
    const transport = target.url.protocol === 'https:' ? https : http;
    let activeRes: http.IncomingMessage | null = null;
    const onAbort = () => {
      const err = new Error('webpush_timeout');
      activeRes?.destroy(err);
      req.destroy(err);
    };
    const cleanup = () => signal.removeEventListener('abort', onAbort);
    const req = transport.request(
      target.url,
      { method: 'POST', headers, lookup: makePinnedLookup(target), timeout: timeoutMs },
      (res) => {
        activeRes = res;
        res.resume();
        res.on('end', () => { cleanup(); resolve({ status: res.statusCode ?? 0 }); });
        res.on('error', (err) => { cleanup(); reject(err); });
      },
    );
    signal.addEventListener('abort', onAbort, { once: true });
    if (signal.aborted) onAbort();
    req.on('timeout', () => req.destroy(new Error('webpush_request_timeout')));
    req.on('error', (err) => { cleanup(); reject(err); });
    req.end(Buffer.from(body));
  });
}

function deliverWithFetch(
  cfg: WebPushNotifierConfig,
  target: WebPushSafeTarget,
  headers: Record<string, string>,
  body: Uint8Array,
  signal: AbortSignal,
): Promise<number> {
  // Fail closed when the fetch target is a DNS name: fetchFn could perform an
  // unpinned second DNS resolution (DNS rebinding SSRF) even after resolveSafePushTarget.
  const bareHost = target.url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (isIP(bareHost) === 0 || normalizeIp(bareHost) !== normalizeIp(target.pinnedIp)) {
    throw new Error('webpush_unpinned_fetch_forbidden');
  }
  return waitWithSignal(
    cfg.fetchFn!(target.url.toString(), {
      method: 'POST',
      headers,
      body: Buffer.from(body),
      redirect: 'error',
      signal,
    }).then((res) => res.status),
    signal,
    'webpush_timeout',
  );
}

function buildWebPushHeaders(args: {
  cfg: WebPushNotifierConfig;
  target: WebPushSafeTarget;
  encrypted: Uint8Array;
  severity: NotifySummary['severity'];
}): Record<string, string> {
  const { cfg, target, encrypted, severity } = args;
  return {
    Authorization: buildVapidAuthHeader({
      endpoint: target.url.toString(),
      subject: cfg.subject,
      publicKey: cfg.vapidKeys.publicKey,
      privateKey: cfg.vapidKeys.privateKey,
      jwtTtlSec: cfg.jwtTtlSec,
      nowSec: cfg.nowSecFn?.(),
    }),
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(encrypted.byteLength),
    TTL: String(cfg.deliveryTtlSec ?? DEFAULT_DELIVERY_TTL_SEC),
    Urgency: severity === 'action_required' ? 'high' : 'normal',
  };
}

export class WebPushNotifier implements NotifierChannel {
  readonly name = 'webpush';
  private readonly cfg: WebPushNotifierConfig;

  constructor(cfg: WebPushNotifierConfig) {
    this.cfg = cfg;
    validateVapidConfig(cfg.vapidKeys, cfg.subject);
    const ttl = cfg.deliveryTtlSec ?? DEFAULT_DELIVERY_TTL_SEC;
    if (typeof ttl !== 'number' || !Number.isSafeInteger(ttl) || ttl < 0) {
      throw new Error('invalid_webpush_delivery_ttl');
    }
  }

  private notifyExpired(sub: WebPushActiveSubscription, signal: AbortSignal): Promise<void> {
    const info: WebPushExpiredSubscriptionInfo = {
      endpoint: sub.endpoint,
      subscriptionId: sub.subscriptionId,
      deviceId: sub.deviceId,
      clientPublicKey: sub.clientPublicKey,
      keyEpoch: sub.keyEpoch,
    };
    const callback = this.cfg.onSubscriptionExpired;
    if (!callback) return Promise.resolve();
    const result = Promise.resolve().then(() => callback(info));
    // Keep the background cleanup running without unhandled rejections if we stop awaiting.
    result.catch(() => undefined);
    return waitWithSignal(result, signal, 'webpush_timeout').then(
      () => undefined,
      () => undefined,
    );
  }

  private async deliverToSubscription(
    sub: WebPushActiveSubscription,
    plaintext: Uint8Array,
    severity: NotifySummary['severity'],
  ): Promise<'delivered' | 'expired'> {
    const deadlineMs = this.cfg.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    const deadlineAt = Date.now() + deadlineMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(0, deadlineAt - Date.now()));
    try {
      const signal = controller.signal;
      const target = await waitWithSignal(
        resolveSafePushTarget(sub.endpoint, {
          allowLoopbackEndpoint: this.cfg.allowLoopbackEndpoint,
          lookupFn: this.cfg.lookupFn,
        }),
        signal,
        'webpush_timeout',
      );
      const encrypted = encryptWebPushPayload(plaintext, sub.keys);
      const headers = buildWebPushHeaders({ cfg: this.cfg, target, encrypted, severity });
      const status = this.cfg.fetchFn
        ? await deliverWithFetch(this.cfg, target, headers, encrypted, signal)
        : (await sendPinnedRequest(target, headers, encrypted, deadlineMs, signal)).status;
      if (status >= 300 && status < 400) throw new Error('webpush_redirect_forbidden');
      if (status === 404 || status === 410) {
        await this.notifyExpired(sub, signal);
        return 'expired';
      }
      if (status >= 200 && status < 300) return 'delivered';
      throw new Error(`webpush_http_${status}`);
    } finally {
      clearTimeout(timer);
    }
  }

  async send(rawSummary: NotifySummary): Promise<NotificationResult> {
    const projected = projectExternalNotifySummary(rawSummary, 'lockscreen_minimal');
    let subscriptions: readonly WebPushActiveSubscription[];
    try {
      subscriptions = await this.cfg.getSubscriptions(projected);
    } catch {
      return { channel: this.name, ok: false, error: 'webpush_subscriptions_error' };
    }
    if (!subscriptions || subscriptions.length === 0) return { channel: this.name, ok: true };
    const payload: WebPushLockscreenPayload = {
      schema: 'synodx-webpush-msg/1',
      severity: projected.severity,
      action_kind: projected.action_kind,
      project_id: projected.project_id,
      target_id: projected.target_id,
      title: projected.title,
      summary: projected.summary,
      deep_link_fragment: projected.deep_link_fragment,
    };
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
    const outcomes = await Promise.allSettled(
      subscriptions.map((sub) => this.deliverToSubscription(sub, plaintext, projected.severity)),
    );
    return summarizeDeliveryOutcomes(outcomes);
  }
}

function summarizeDeliveryOutcomes(
  outcomes: Array<PromiseSettledResult<'delivered' | 'expired'>>,
): NotificationResult {
  const delivered = outcomes.some((r) => r.status === 'fulfilled' && r.value === 'delivered');
  if (delivered) return { channel: 'webpush', ok: true };
  const firstError = outcomes.find((r): r is PromiseRejectedResult => r.status === 'rejected');
  if (firstError) {
    const message = firstError.reason instanceof Error ? firstError.reason.message : 'webpush_error';
    return { channel: 'webpush', ok: false, error: /^webpush_[a-z0-9_]+$/.test(message) ? message : 'webpush_error' };
  }
  return { channel: 'webpush', ok: false, error: 'webpush_all_expired' };
}
