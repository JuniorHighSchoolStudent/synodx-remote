const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const MAX_UINT64 = 0xffffffffffffffffn;
const MAX_INT32 = 2147483647;

export interface FeishuPbHeader {
  key: string;
  value: string;
}

export interface FeishuPbFrame {
  seqId: bigint;
  logId: bigint;
  service: number;
  method: 0 | 1;
  headers: FeishuPbHeader[];
  payloadEncoding?: string;
  payloadType?: string;
  payload?: Uint8Array;
  logIdNew?: string;
}

export interface FeishuWsClientConfig {
  pingIntervalSec: number;
  reconnectIntervalSec: number;
  reconnectCount: number;
  reconnectNonceSec: number;
}

export interface FeishuWsEndpointInfo {
  url: string;
  serviceId: number;
  clientConfig: FeishuWsClientConfig;
}

export interface FeishuWsDataResponse {
  code: number;
  headers?: Record<string, string>;
  data?: Record<string, unknown>;
}

export type FeishuChunkAssemblyResult =
  | { status: 'complete'; payload: Uint8Array; firstReceivedAtMs: number }
  | { status: 'pending'; messageId: string; firstReceivedAtMs: number; firstFrame: FeishuPbFrame }
  | { status: 'expired'; messageId: string; firstReceivedAtMs: number; firstFrame: FeishuPbFrame }
  | { status: 'saturated' }
  | { status: 'oversized' };

interface AssemblyEntry {
  sum: number;
  parts: Map<number, Uint8Array>;
  totalBytes: number;
  firstReceivedAtMs: number;
  firstFrame: FeishuPbFrame;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let size = 0;
  for (const part of parts) size += part.length;
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function encodeVarint(value: bigint): Uint8Array {
  if (value < 0n || value > MAX_UINT64) throw new Error('feishu_invalid_varint');
  const out: number[] = [];
  let v = value;
  while (v >= 0x80n) {
    out.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  out.push(Number(v));
  return new Uint8Array(out);
}

function decodeVarint(bytes: Uint8Array, offset: number): { value: bigint; next: number } {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < bytes.length) {
    const b = bytes[pos]!;
    result |= BigInt(b & 0x7f) << shift;
    pos++;
    if ((b & 0x80) === 0) {
      if (result > MAX_UINT64) throw new Error('feishu_invalid_varint');
      return { value: result, next: pos };
    }
    shift += 7n;
    if (shift > 63n) throw new Error('feishu_invalid_varint');
  }
  throw new Error('feishu_truncated_varint');
}

function encodeVarintField(tag: number, value: bigint): Uint8Array {
  return concatBytes(new Uint8Array([(tag << 3) | 0]), encodeVarint(value));
}

function encodeInt32Field(tag: number, value: number): Uint8Array {
  return encodeVarintField(tag, BigInt.asUintN(64, BigInt(value)));
}

function encodeBytesField(tag: number, value: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([(tag << 3) | 2]), encodeVarint(BigInt(value.length)), value);
}

function encodeStringField(tag: number, value: string): Uint8Array {
  return encodeBytesField(tag, textEncoder.encode(value));
}

function decodeBytesValue(bytes: Uint8Array, offset: number): { value: Uint8Array; next: number } {
  const len = decodeVarint(bytes, offset);
  if (len.value > BigInt(bytes.length - len.next)) throw new Error('feishu_truncated_length');
  const size = Number(len.value);
  const start = len.next;
  return { value: bytes.subarray(start, start + size), next: start + size };
}

function decodeUtf8(bytes: Uint8Array): string {
  try {
    return textDecoder.decode(bytes);
  } catch {
    throw new Error('feishu_invalid_utf8');
  }
}

function encodeHeader(header: FeishuPbHeader): Uint8Array {
  return encodeBytesField(5, concatBytes(encodeStringField(1, header.key), encodeStringField(2, header.value)));
}

function decodeHeader(bytes: Uint8Array): FeishuPbHeader {
  const header: FeishuPbHeader = { key: '', value: '' };
  let pos = 0;
  while (pos < bytes.length) {
    const tag = decodeVarint(bytes, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (wire !== 2 || (field !== 1 && field !== 2) || tag.value > 0xffffffffn) {
      throw new Error('feishu_invalid_header_field');
    }
    const str = decodeBytesValue(bytes, pos);
    pos = str.next;
    const text = decodeUtf8(str.value);
    if (field === 1) header.key = text;
    else header.value = text;
  }
  return header;
}

export function encodeFeishuFrame(frame: FeishuPbFrame): Uint8Array {
  const parts: Uint8Array[] = [
    encodeVarintField(1, frame.seqId),
    encodeVarintField(2, frame.logId),
    encodeInt32Field(3, frame.service),
    encodeInt32Field(4, frame.method),
    ...frame.headers.map((h) => encodeHeader(h)),
  ];
  if (frame.payloadEncoding !== undefined) parts.push(encodeStringField(6, frame.payloadEncoding));
  if (frame.payloadType !== undefined) parts.push(encodeStringField(7, frame.payloadType));
  if (frame.payload !== undefined) parts.push(encodeBytesField(8, frame.payload));
  if (frame.logIdNew !== undefined) parts.push(encodeStringField(9, frame.logIdNew));
  return concatBytes(...parts);
}

export function decodeFeishuFrame(bytes: Uint8Array): FeishuPbFrame {
  const frame: FeishuPbFrame = { seqId: 0n, logId: 0n, service: 0, method: 0, headers: [] };
  let pos = 0;
  while (pos < bytes.length) {
    const tag = decodeVarint(bytes, pos);
    pos = tag.next;
    const field = Number(tag.value >> 3n);
    const wire = Number(tag.value & 7n);
    if (field < 1 || field > 9 || tag.value > 0xffffffffn) throw new Error('feishu_invalid_field_tag');
    if (wire === 0) {
      const v = decodeVarint(bytes, pos);
      pos = v.next;
      if (field === 1) frame.seqId = v.value;
      else if (field === 2) frame.logId = v.value;
      else if (field === 3) frame.service = Number(BigInt.asIntN(32, v.value));
      else if (field === 4) frame.method = Number(BigInt.asIntN(32, v.value)) as 0 | 1;
      else throw new Error('feishu_invalid_wire_type');
    } else if (wire === 2) {
      const value = decodeBytesValue(bytes, pos);
      pos = value.next;
      if (field === 5) frame.headers.push(decodeHeader(value.value));
      else if (field === 6) frame.payloadEncoding = decodeUtf8(value.value);
      else if (field === 7) frame.payloadType = decodeUtf8(value.value);
      else if (field === 8) frame.payload = value.value.slice();
      else if (field === 9) frame.logIdNew = decodeUtf8(value.value);
      else throw new Error('feishu_invalid_wire_type');
    } else {
      throw new Error('feishu_invalid_wire_type');
    }
  }
  if (frame.method !== 0 && frame.method !== 1) throw new Error('feishu_invalid_frame_method');
  return frame;
}

export function getFeishuHeader(frame: FeishuPbFrame, key: string): string | undefined {
  return frame.headers.find((h) => h.key === key)?.value;
}

export function extractFeishuServiceId(wsUrl: string): number {
  let url: URL;
  try {
    url = new URL(wsUrl);
  } catch {
    throw new Error('missing_feishu_service_id');
  }
  const raw = url.searchParams.get('service_id');
  if (raw === null || !/^\d+$/.test(raw)) throw new Error('missing_feishu_service_id');
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_INT32) throw new Error('missing_feishu_service_id');
  return value;
}

function boundedInt(value: unknown, fallback: number, min: number): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min ? value : fallback;
}

export function parseFeishuWsEndpointResponse(raw: unknown): FeishuWsEndpointInfo {
  if (!isRecord(raw) || raw.code !== 0 || !isRecord(raw.data)) throw new Error('invalid_feishu_ws_endpoint');
  const url = raw.data.URL;
  if (typeof url !== 'string' || !url) throw new Error('invalid_feishu_ws_endpoint');
  const serviceId = extractFeishuServiceId(url);
  const cc = isRecord(raw.data.ClientConfig) ? raw.data.ClientConfig : {};
  return {
    url,
    serviceId,
    clientConfig: {
      pingIntervalSec: boundedInt(cc.PingInterval, 120, 1),
      reconnectIntervalSec: boundedInt(cc.ReconnectInterval, 120, 1),
      reconnectCount: boundedInt(cc.ReconnectCount, -1, -1),
      reconnectNonceSec: boundedInt(cc.ReconnectNonce, 30, 1),
    },
  };
}

export function buildFeishuPingFrame(serviceId: number, seqId: bigint): Uint8Array {
  return encodeFeishuFrame({
    seqId,
    logId: 0n,
    service: serviceId,
    method: 0,
    headers: [{ key: 'type', value: 'ping' }],
  });
}

export function buildFeishuPongFrame(pingFrame: FeishuPbFrame): Uint8Array {
  return encodeFeishuFrame({
    seqId: pingFrame.seqId,
    logId: pingFrame.logId,
    service: pingFrame.service,
    method: 0,
    headers: [...pingFrame.headers.filter((h) => h.key !== 'type'), { key: 'type', value: 'pong' }],
  });
}

export function buildFeishuDataResponseFrame(
  requestFrame: FeishuPbFrame,
  response: FeishuWsDataResponse,
  bizRtMs: number,
): Uint8Array {
  const body = {
    code: response.code,
    headers: response.headers ?? {},
    data: response.data ? Buffer.from(JSON.stringify(response.data), 'utf-8').toString('base64') : '',
  };
  const bizRt = String(Math.max(0, Math.round(bizRtMs)));
  const headers = [...requestFrame.headers.filter((h) => h.key !== 'biz_rt'), { key: 'biz_rt', value: bizRt }];
  return encodeFeishuFrame({
    seqId: requestFrame.seqId,
    logId: requestFrame.logId,
    service: requestFrame.service,
    method: 1,
    headers,
    payload: textEncoder.encode(JSON.stringify(body)),
  });
}

function parseHeaderInt(frame: FeishuPbFrame, key: string, fallback: number): number {
  const raw = getFeishuHeader(frame, key);
  if (raw === undefined || !/^\d+$/.test(raw)) return fallback;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : fallback;
}

export class FeishuChunkAssembler {
  private readonly assemblies = new Map<string, AssemblyEntry>();
  private readonly maxAssemblies: number;
  private readonly maxAssembledBytes: number;
  private readonly maxAssemblyMs: number;

  constructor(options?: { maxAssemblies?: number; maxAssembledBytes?: number; maxAssemblyMs?: number }) {
    this.maxAssemblies = boundedInt(options?.maxAssemblies, 64, 1);
    this.maxAssembledBytes = boundedInt(options?.maxAssembledBytes, 262_144, 1);
    this.maxAssemblyMs = boundedInt(options?.maxAssemblyMs, 1200, 1);
  }

  get pendingCount(): number {
    return this.assemblies.size;
  }

  drop(messageId: string): boolean {
    return this.assemblies.delete(messageId);
  }

  push(frame: FeishuPbFrame, nowMs: number = Date.now()): FeishuChunkAssemblyResult {
    const messageId = getFeishuHeader(frame, 'message_id') ?? '';
    const sum = parseHeaderInt(frame, 'sum', 1);
    const seq = parseHeaderInt(frame, 'seq', 0);
    const bytes = frame.payload?.byteLength ?? 0;
    const existing = this.assemblies.get(messageId);
    for (const [id, entry] of this.assemblies) {
      if (nowMs - entry.firstReceivedAtMs > this.maxAssemblyMs) this.assemblies.delete(id);
    }
    if (sum <= 1) {
      return bytes <= this.maxAssembledBytes
        ? { status: 'complete', payload: frame.payload ?? new Uint8Array(), firstReceivedAtMs: nowMs }
        : { status: 'oversized' };
    }
    if (sum > 64 || seq >= sum) return { status: 'oversized' };
    if (existing) {
      if (nowMs - existing.firstReceivedAtMs > this.maxAssemblyMs) {
        this.assemblies.delete(messageId);
        return {
          status: 'expired',
          messageId,
          firstReceivedAtMs: existing.firstReceivedAtMs,
          firstFrame: existing.firstFrame,
        };
      }
      if (existing.parts.has(seq)) {
        return {
          status: 'pending',
          messageId,
          firstReceivedAtMs: existing.firstReceivedAtMs,
          firstFrame: existing.firstFrame,
        };
      }
    }
    if (bytes + (existing?.totalBytes ?? 0) > this.maxAssembledBytes) {
      this.assemblies.delete(messageId);
      return { status: 'oversized' };
    }
    const entry: AssemblyEntry = existing ?? {
      sum,
      parts: new Map<number, Uint8Array>(),
      totalBytes: 0,
      firstReceivedAtMs: nowMs,
      firstFrame: frame,
    };
    if (!existing) {
      if (this.assemblies.size >= this.maxAssemblies) return { status: 'saturated' };
      this.assemblies.set(messageId, entry);
    }
    entry.parts.set(seq, frame.payload ?? new Uint8Array());
    entry.totalBytes += bytes;
    if (entry.parts.size === entry.sum) {
      const chunks: Uint8Array[] = [];
      for (let i = 0; i < entry.sum; i++) chunks.push(entry.parts.get(i) ?? new Uint8Array());
      this.assemblies.delete(messageId);
      return { status: 'complete', payload: concatBytes(...chunks), firstReceivedAtMs: entry.firstReceivedAtMs };
    }
    return {
      status: 'pending',
      messageId,
      firstReceivedAtMs: entry.firstReceivedAtMs,
      firstFrame: entry.firstFrame,
    };
  }
}
