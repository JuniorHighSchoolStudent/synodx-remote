import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { decodeWeComActionKey } from '@synodx/protocol';
import type { WeComCardCallbackResult, WeComUserIdBinding } from './types.js';

const SHA1_HEX_RE = /^[0-9a-f]{40}$/;
const BASE64_AES_KEY_RE = /^[A-Za-z0-9+/]{43}$/;
const BASE64_CIPHER_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MSG_ID_RE = /^[A-Za-z0-9._:-]{1,96}$/;
const WECOM_ROLES = new Set<WeComUserIdBinding['role']>(['owner', 'operator', 'viewer']);
const XML_FIELDS = [
  'ToUserName', 'FromUserName', 'CreateTime', 'MsgType', 'Event',
  'EventKey', 'TaskId', 'AgentID', 'MsgId', 'Encrypt',
] as const;
const MAX_ENCRYPT_XML_FIELD_CHARS = 32768;
const MAX_METADATA_XML_FIELD_CHARS = 1024;

function verifySha1Hex(actual: string, expected: string): boolean {
  if (!SHA1_HEX_RE.test(expected)) return false;
  const a = Buffer.from(actual, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

export function verifyWeComSignature(
  token: string,
  timestamp: string,
  nonce: string,
  encrypted: string,
  expectedSignature: string,
): boolean {
  if (!token || !timestamp || !nonce || !encrypted || !SHA1_HEX_RE.test(expectedSignature.toLowerCase())) {
    return false;
  }
  const sorted = [token, timestamp, nonce, encrypted].sort().join('');
  const digest = createHash('sha1').update(sorted, 'utf8').digest('hex');
  return verifySha1Hex(digest, expectedSignature.toLowerCase());
}

function parseAesKey(encodingAesKey: string): Buffer {
  if (typeof encodingAesKey !== 'string' || !BASE64_AES_KEY_RE.test(encodingAesKey)) {
    throw new Error('invalid_wecom_encoding_aes_key');
  }
  const aesKey = Buffer.from(`${encodingAesKey}=`, 'base64');
  if (aesKey.length !== 32 || aesKey.toString('base64').replace(/=+$/, '') !== encodingAesKey) {
    throw new Error('invalid_wecom_encoding_aes_key');
  }
  return aesKey;
}

function verifyPkcs7Padding32(decrypted: Buffer): number {
  if (decrypted.length < 32 || decrypted.length % 32 !== 0) throw new Error('invalid_wecom_padding');
  const pad = decrypted[decrypted.length - 1]!;
  const inRange = pad >= 1 && pad <= 32 ? 1 : 0;
  const effectivePad = inRange ? pad : 1;
  const blockStart = decrypted.length - 32;
  let bad = inRange ^ 1;
  for (let i = 0; i < 32; i += 1) {
    const shouldCheck = i >= 32 - effectivePad ? 1 : 0;
    const mask = -shouldCheck & 0xff;
    bad |= (decrypted[blockStart + i]! ^ effectivePad) & mask;
  }
  if (bad !== 0) throw new Error('invalid_wecom_padding');
  return pad;
}

function verifyReceiveId(actual: Buffer, expectedCorpId: string): void {
  const a = createHash('sha256').update(actual).digest();
  const b = createHash('sha256').update(expectedCorpId, 'utf8').digest();
  if (!timingSafeEqual(a, b)) throw new Error('wecom_receive_id_mismatch');
}

function decodeStrictUtf8(bytes: Uint8Array): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error('invalid_wecom_message_utf8');
  }
}

export function encryptWeComMessage(
  encodingAesKey: string,
  corpId: string,
  plaintext: string,
  random16?: Uint8Array,
): string {
  const aesKey = parseAesKey(encodingAesKey);
  const iv = aesKey.subarray(0, 16);
  const random = random16 ? Buffer.from(random16) : randomBytes(16);
  if (random.length !== 16) throw new Error('invalid_wecom_random');
  const msgBytes = Buffer.from(plaintext, 'utf8');
  const lenBytes = Buffer.alloc(4);
  lenBytes.writeUInt32BE(msgBytes.length, 0);
  const body = Buffer.concat([random, lenBytes, msgBytes, Buffer.from(corpId, 'utf8')]);
  const pad = 32 - (body.length % 32);
  const padded = Buffer.concat([body, Buffer.alloc(pad, pad)]);
  const cipher = createCipheriv('aes-256-cbc', aesKey, iv);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(padded), cipher.final()]).toString('base64');
}

export function decryptWeComMessage(
  encodingAesKey: string,
  expectedCorpId: string,
  msgEncrypt: string,
): string {
  const aesKey = parseAesKey(encodingAesKey);
  const iv = aesKey.subarray(0, 16);
  if (typeof msgEncrypt !== 'string' || !BASE64_CIPHER_RE.test(msgEncrypt)) {
    throw new Error('invalid_wecom_ciphertext');
  }
  const encrypted = Buffer.from(msgEncrypt, 'base64');
  if (encrypted.length === 0 || encrypted.length % 32 !== 0 || encrypted.toString('base64') !== msgEncrypt) {
    throw new Error('invalid_wecom_ciphertext');
  }
  const decipher = createDecipheriv('aes-256-cbc', aesKey, iv);
  decipher.setAutoPadding(false);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  const pad = verifyPkcs7Padding32(decrypted);
  const unpadded = decrypted.subarray(0, decrypted.length - pad);
  if (unpadded.length < 20) throw new Error('invalid_wecom_message');
  const msgLen = unpadded.readUInt32BE(16);
  if (20 + msgLen > unpadded.length) throw new Error('invalid_wecom_message');
  const msgUtf8 = unpadded.subarray(20, 20 + msgLen);
  const receiveId = unpadded.subarray(20 + msgLen);
  verifyReceiveId(receiveId, expectedCorpId);
  return decodeStrictUtf8(msgUtf8);
}

export interface VerifyAndDecryptWeComMessageArgs {
  token: string;
  encodingAesKey: string;
  corpId: string;
  msgSignature: string;
  timestamp: string;
  nonce: string;
  encrypted: string;
}

export function verifyAndDecryptWeComMessage(
  args: VerifyAndDecryptWeComMessageArgs,
): { ok: true; plaintext: string } | { ok: false; error: 'wecom_callback_decrypt_failed' } {
  if (!verifyWeComSignature(args.token, args.timestamp, args.nonce, args.encrypted, args.msgSignature)) {
    return { ok: false, error: 'wecom_callback_decrypt_failed' };
  }
  try {
    return { ok: true, plaintext: decryptWeComMessage(args.encodingAesKey, args.corpId, args.encrypted) };
  } catch {
    return { ok: false, error: 'wecom_callback_decrypt_failed' };
  }
}

export function verifyWeComUrlChallenge(args: {
  token: string;
  encodingAesKey: string;
  corpId: string;
  msgSignature: string;
  timestamp: string;
  nonce: string;
  echostr: string;
}): { ok: true; echostr: string } | { ok: false; error: string } {
  if (!verifyWeComSignature(args.token, args.timestamp, args.nonce, args.echostr, args.msgSignature)) {
    return { ok: false, error: 'invalid_wecom_signature' };
  }
  try {
    const decrypted = decryptWeComMessage(args.encodingAesKey, args.corpId, args.echostr);
    if (Buffer.byteLength(decrypted, 'utf8') > 16384) return { ok: false, error: 'wecom_echostr_too_large' };
    return { ok: true, echostr: decrypted };
  } catch {
    return { ok: false, error: 'invalid_wecom_echostr' };
  }
}

function decodeXmlText(raw: string): string {
  return raw
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

export function extractWeComXmlFields(xml: string): Record<string, string> {
  if (typeof xml !== 'string' || Buffer.byteLength(xml, 'utf8') > 32768) {
    throw new Error('wecom_xml_too_large');
  }
  if (/<!doctype|<!entity/i.test(xml)) throw new Error('wecom_xml_forbidden_doctype');
  const fields: Record<string, string> = {};
  for (const tag of XML_FIELDS) {
    const re = new RegExp(`<${tag}>(?:<!\\[CDATA\\[([\\s\\S]*?)\\]\\]>|([\\s\\S]*?))</${tag}>`);
    const match = re.exec(xml);
    if (match) {
      const value = decodeXmlText(match[1] ?? match[2] ?? '');
      const cap = tag === 'Encrypt' ? MAX_ENCRYPT_XML_FIELD_CHARS : MAX_METADATA_XML_FIELD_CHARS;
      if (value.length > cap) throw new Error('wecom_xml_field_too_large');
      fields[tag] = value;
    }
  }
  return fields;
}

export function deriveWeComEventId(args: {
  msgId?: string;
  agentId: string;
  fromUserName: string;
  taskId: string;
  eventKey: string;
  createTime: string;
}): string {
  if (args.msgId && MSG_ID_RE.test(args.msgId)) return `msgid:${args.msgId}`;
  const seed = `${args.agentId}\0${args.fromUserName}\0${args.taskId}\0${args.eventKey}\0${args.createTime}`;
  return `card:${createHash('sha256').update(seed, 'utf8').digest('hex').slice(0, 32)}`;
}

export function parseWeComBindingsJson(raw: string): WeComUserIdBinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('invalid_wecom_bindings');
  }
  if (!Array.isArray(parsed)) throw new Error('invalid_wecom_bindings');
  const bindings: WeComUserIdBinding[] = [];
  for (const item of parsed) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error('invalid_wecom_bindings');
    const rec = item as Record<string, unknown>;
    const userId = typeof rec.userId === 'string' ? rec.userId.trim() : '';
    const deviceId = typeof rec.deviceId === 'string' ? rec.deviceId.trim() : '';
    const role = typeof rec.role === 'string' ? rec.role.trim() : '';
    if (!userId || !deviceId || !WECOM_ROLES.has(role as WeComUserIdBinding['role'])) {
      throw new Error('invalid_wecom_bindings');
    }
    bindings.push({ userId, deviceId, role: role as WeComUserIdBinding['role'] });
  }
  return bindings;
}

function parsePositiveAgentId(raw: string | undefined): number | null {
  if (!raw || !/^[1-9]\d*$/.test(raw)) return null;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : null;
}

function validateCallbackFreshness(
  createTime: string | undefined,
  nowSec: number,
  maxSkewSec: number,
): boolean {
  if (!createTime || !/^\d{1,12}$/.test(createTime)) return false;
  const tsSec = Number(createTime);
  return Number.isSafeInteger(tsSec) && Math.abs(nowSec - tsSec) <= maxSkewSec;
}

function callbackFail(eventId: string | undefined, error: string): WeComCardCallbackResult {
  return eventId ? { ok: false, eventId, error } : { ok: false, error };
}

export function parseWeComCardCallback(
  xmlOrFields: string | Record<string, string>,
  bindings: readonly WeComUserIdBinding[],
  options?: {
    expectedAgentId?: number;
    expectedHostId?: string;
    expectedProjectId?: string;
    nowSec?: number;
    maxSkewSec?: number;
  },
): WeComCardCallbackResult {
  let fields: Record<string, string>;
  try {
    fields = typeof xmlOrFields === 'string' ? extractWeComXmlFields(xmlOrFields) : xmlOrFields;
  } catch (err) {
    return callbackFail(undefined, err instanceof Error ? err.message : 'invalid_wecom_xml');
  }
  if (fields.MsgType !== 'event' || fields.Event !== 'template_card_event') {
    return callbackFail(undefined, 'unsupported_wecom_event');
  }
  const agentId = parsePositiveAgentId(fields.AgentID);
  if (agentId === null || (options?.expectedAgentId !== undefined && agentId !== options.expectedAgentId)) {
    return callbackFail(undefined, 'invalid_wecom_agent_id');
  }
  const nowSec = options?.nowSec ?? Math.floor(Date.now() / 1000);
  const maxSkewSec = options?.maxSkewSec ?? 300;
  if (!validateCallbackFreshness(fields.CreateTime, nowSec, maxSkewSec)) {
    return callbackFail(undefined, 'wecom_event_expired');
  }
  const decoded = decodeWeComActionKey(fields.EventKey);
  if (!decoded) return callbackFail(undefined, 'invalid_wecom_event_key');
  if (options?.expectedHostId && decoded.hostId !== options.expectedHostId) {
    return callbackFail(undefined, 'wecom_host_mismatch');
  }
  if (options?.expectedProjectId && decoded.projectId !== options.expectedProjectId) {
    return callbackFail(undefined, 'wecom_project_mismatch');
  }
  const eventId = deriveWeComEventId({
    msgId: fields.MsgId,
    agentId: fields.AgentID ?? '',
    fromUserName: fields.FromUserName ?? '',
    taskId: fields.TaskId ?? '',
    eventKey: fields.EventKey ?? '',
    createTime: fields.CreateTime ?? '',
  });
  return authorizeWeComCallbackActor(fields, bindings, decoded, eventId);
}

function authorizeWeComCallbackActor(
  fields: Record<string, string>,
  bindings: readonly WeComUserIdBinding[],
  decoded: NonNullable<ReturnType<typeof decodeWeComActionKey>>,
  eventId: string,
): WeComCardCallbackResult {
  const userId = typeof fields.FromUserName === 'string' ? fields.FromUserName.trim() : '';
  const binding = bindings.find((b) => b.userId === userId);
  if (!binding) return callbackFail(eventId, 'wecom_user_unauthorized');
  if (binding.role !== 'owner') return callbackFail(eventId, 'wecom_owner_role_required');
  return {
    ok: true,
    eventId,
    targetId: decoded.targetId,
    hostId: decoded.hostId,
    projectId: decoded.projectId,
    decision: decoded.decision,
    expectedRevision: decoded.expectedRevision,
    actorDeviceId: binding.deviceId,
    actorRole: 'owner',
    userId,
    taskId: typeof fields.TaskId === 'string' ? fields.TaskId.trim() : '',
    note: decoded.decision === 'approve' ? '企业微信卡片批准' : '企业微信卡片打回',
  };
}
