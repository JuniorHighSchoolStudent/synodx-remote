import { open } from 'node:fs/promises';
import {
  BoundedEventDeduper,
  FeishuChunkAssembler,
  buildFeishuCardActionToast,
  buildFeishuDataResponseFrame,
  buildFeishuPingFrame,
  buildFeishuPongFrame,
  decodeFeishuFrame,
  extractFeishuServiceId,
  getFeishuHeader,
  parseFeishuCardCallback,
  parseFeishuWsEndpointResponse,
  type FeishuActionOutcome,
  type FeishuCardActionToast,
  type FeishuOpenIdBinding,
  type FeishuPbFrame,
  type FeishuWsDataResponse,
} from '@synodx/notifier';
import { fromBase64Url, RPC_SCHEMA, type RpcRequestEnvelope, type RpcResponseEnvelope } from '@synodx/protocol';
import { WebSocket } from 'ws';
import type { HostBridgeState, PairedRemoteDevice } from './hostStore.js';
import type { LoopbackSynodxClient } from './localClient.js';

export const DEFAULT_CALLBACK_DEADLINE_MS = 2200;
export const MAX_CALLBACK_DEADLINE_MS = 2500;

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const VALID_ROLES = new Set(['owner', 'operator', 'viewer']);
const DEFAULT_MAX_FRAME_BYTES = 262_144;
const MIN_SETTLED_MESSAGE_TTL_MS = 60_000;
const MAX_SETTLED_MESSAGES = 512;

export interface FeishuLongConnClientOptions {
  appId: string;
  appSecret: string;
  hostId: string;
  hostPublicKey: string;
  stateFilePath: string;
  localClient: LoopbackSynodxClient;
  bindings: readonly FeishuOpenIdBinding[];
  projectId?: string;
  verificationToken?: string;
  apiBaseUrl?: string;
  wsEndpointUrl?: string;
  allowLoopbackPlainWs?: boolean;
  callbackDeadlineMs?: number;
  maxFrameBytes?: number;
  maxInFlight?: number;
  maxSkewSec?: number;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  fetchFn?: typeof fetch;
  nowMs?: () => number;
  readAuthoritativeState?: () => Promise<HostBridgeState | null>;
}

interface CallbackLifecycle {
  firstFrame: FeishuPbFrame;
  firstReceivedAtMs: number;
  deadlineAtMs: number;
  settled: boolean;
  timer: ReturnType<typeof setTimeout>;
  controller: AbortController;
  eventId?: string;
  attemptId?: number;
  messageId?: string;
}

type AuthorizedCallback = Extract<ReturnType<typeof parseFeishuCardCallback>, { ok: true }>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function parseHeaderInt(frame: FeishuPbFrame, key: string, fallback: number): number {
  const raw = getFeishuHeader(frame, key);
  if (raw === undefined || !/^\d+$/.test(raw)) return fallback;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : fallback;
}

function decodeKeyMaterial(value: unknown, exactBytes?: number): void {
  if (typeof value !== 'string' || value.length === 0 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('state_corrupt');
  }
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(value);
  } catch {
    throw new Error('state_corrupt');
  }
  if (exactBytes === undefined ? bytes.byteLength < 32 : bytes.byteLength !== exactBytes) {
    throw new Error('state_corrupt');
  }
}

/** Mirrors hostStore.ts:377-437 so pre-S2 state (absent revision) stays compatible. */
function validateAuthoritativeState(raw: unknown): HostBridgeState {
  if (!isRecord(raw) || raw.schema !== 'synodx-bridge-state/1') throw new Error('state_corrupt');
  if (!nonEmptyString(raw.hostId)) throw new Error('state_corrupt');
  const kp = raw.hostKeyPair;
  if (!isRecord(kp)) throw new Error('state_corrupt');
  decodeKeyMaterial(kp.publicKey, 32);
  decodeKeyMaterial(kp.privateKeyPkcs8);
  if (!isRecord(raw.devices)) throw new Error('state_corrupt');
  let revision = 0;
  if (raw.revision !== undefined) {
    if (typeof raw.revision !== 'number' || !Number.isSafeInteger(raw.revision) || raw.revision < 0) {
      throw new Error('state_corrupt');
    }
    revision = raw.revision;
  }
  const devices: Record<string, PairedRemoteDevice> = {};
  for (const [key, value] of Object.entries(raw.devices)) {
    if (!isRecord(value)) throw new Error('state_corrupt');
    if (
      value.deviceId !== key ||
      typeof value.deviceId !== 'string' ||
      !DEVICE_ID_RE.test(value.deviceId) ||
      typeof value.role !== 'string' ||
      !VALID_ROLES.has(value.role) ||
      typeof value.deviceToken !== 'string' ||
      value.deviceToken.length === 0 ||
      typeof value.clientPublicKey !== 'string' ||
      typeof value.keyEpoch !== 'number' ||
      !Number.isSafeInteger(value.keyEpoch) ||
      value.keyEpoch < 1 ||
      typeof value.revoked !== 'boolean' ||
      typeof value.pairedAt !== 'number' ||
      !Number.isFinite(value.pairedAt) ||
      value.pairedAt < 0
    ) {
      throw new Error('state_corrupt');
    }
    decodeKeyMaterial(value.clientPublicKey, 32);
    devices[key] = {
      deviceId: value.deviceId,
      deviceToken: value.deviceToken,
      clientPublicKey: value.clientPublicKey,
      role: value.role as PairedRemoteDevice['role'],
      keyEpoch: value.keyEpoch,
      revoked: value.revoked,
      pairedAt: value.pairedAt,
    };
  }
  return {
    schema: 'synodx-bridge-state/1',
    hostId: raw.hostId,
    hostKeyPair: { publicKey: kp.publicKey as string, privateKeyPkcs8: kp.privateKeyPkcs8 as string },
    devices,
    revision,
  };
}

/** Non-blocking authoritative disk read via fs/promises; never blocks the callback deadline timer. */
export async function readAuthoritativeBridgeStateAsync(
  stateFilePath: string,
): Promise<HostBridgeState | null> {
  let raw: string;
  try {
    const fh = await open(stateFilePath, 'r');
    try {
      raw = await fh.readFile('utf-8');
    } finally {
      await fh.close();
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null;
    throw new Error('state_corrupt');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('state_corrupt');
  }
  return validateAuthoritativeState(parsed);
}

function assertAllowedWsUrl(rawUrl: string, allowLoopbackPlainWs: boolean): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('feishu_ws_url_not_allowed');
  }
  if (parsed.protocol === 'wss:') return parsed;
  if (parsed.protocol === 'ws:' && allowLoopbackPlainWs && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    return parsed;
  }
  throw new Error('feishu_ws_url_not_allowed');
}

export class FeishuLongConnClient {
  private readonly options: FeishuLongConnClientOptions;
  private readonly fetchImpl: typeof fetch;
  private readonly nowMs: () => number;
  private readonly callbackDeadlineMs: number;
  private readonly maxFrameBytes: number;
  private readonly assembler: FeishuChunkAssembler;
  private readonly deduper: BoundedEventDeduper;
  private readonly readAuthoritativeState: () => Promise<HostBridgeState | null>;
  private readonly pendingLifecycles = new Map<string, CallbackLifecycle>();
  private readonly settledMessageIds = new Map<string, number>();
  private readonly activePromises = new Set<Promise<void>>();
  private readonly stopWaiters = new Set<() => void>();
  private ws: WebSocket | null = null;
  private connectLoopPromise: Promise<void> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private serviceId = 0;
  private pingSeq = 0;
  private nextFrameKey = 1;
  private stopped = false;

  constructor(options: FeishuLongConnClientOptions) {
    this.options = options;
    this.fetchImpl = options.fetchFn ?? globalThis.fetch;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.callbackDeadlineMs = Math.min(
      MAX_CALLBACK_DEADLINE_MS,
      Math.max(50, options.callbackDeadlineMs ?? DEFAULT_CALLBACK_DEADLINE_MS),
    );
    this.maxFrameBytes =
      typeof options.maxFrameBytes === 'number' && Number.isSafeInteger(options.maxFrameBytes) && options.maxFrameBytes >= 1
        ? options.maxFrameBytes
        : DEFAULT_MAX_FRAME_BYTES;
    this.assembler = new FeishuChunkAssembler({ maxAssembledBytes: this.maxFrameBytes });
    this.deduper = new BoundedEventDeduper({ maxInFlight: options.maxInFlight });
    this.readAuthoritativeState =
      options.readAuthoritativeState ?? (() => readAuthoritativeBridgeStateAsync(options.stateFilePath));
  }

  start(): void {
    if (this.stopped || this.connectLoopPromise) return;
    this.connectLoopPromise = this.runConnectLoop();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    for (const done of [...this.stopWaiters]) done();
    this.stopWaiters.clear();
    this.stopHeartbeat();
    for (const [key, lifecycle] of this.pendingLifecycles) {
      clearTimeout(lifecycle.timer);
      lifecycle.settled = true;
      if (lifecycle.messageId) {
        this.assembler.drop(lifecycle.messageId);
        this.markMessageSettled(lifecycle.messageId);
      }
      lifecycle.controller.abort();
      if (lifecycle.eventId && lifecycle.attemptId !== undefined) {
        this.deduper.abort(lifecycle.eventId, lifecycle.attemptId, this.nowMs());
      }
      this.pendingLifecycles.delete(key);
    }
    const ws = this.ws;
    this.ws = null;
    if (ws && ws.readyState !== WebSocket.CLOSED) {
      await this.closeBounded(ws);
    }
    await this.settleBounded();
  }

  private async closeBounded(ws: WebSocket): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      new Promise<void>((resolve) => {
        ws.once('close', () => resolve());
        ws.close();
      }),
      new Promise<void>((resolve) => { timer = setTimeout(resolve, 200); }),
    ]);
    if (timer) clearTimeout(timer);
  }

  private async settleBounded(): Promise<void> {
    const targets: Array<Promise<unknown>> = [...this.activePromises];
    if (this.connectLoopPromise) targets.push(this.connectLoopPromise);
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      Promise.allSettled(targets),
      new Promise<void>((resolve) => { timer = setTimeout(resolve, 300); }),
    ]);
    if (timer) clearTimeout(timer);
  }

  private async runConnectLoop(): Promise<void> {
    let backoff = this.options.initialBackoffMs ?? 500;
    const maxBackoff = this.options.maxBackoffMs ?? 30_000;
    while (!this.stopped) {
      try {
        await this.connectOnce();
      } catch {
        // Backoff reconnect on discovery or socket failure.
      }
      if (this.stopped) return;
      const delay = backoff;
      backoff = Math.min(maxBackoff, Math.max(1, delay * 2));
      await this.waitBackoff(delay);
    }
  }

  private waitBackoff(delay: number): Promise<void> {
    if (this.stopped) return Promise.resolve();
    return new Promise((resolve) => {
      let timer: ReturnType<typeof setTimeout>;
      const done = () => {
        clearTimeout(timer);
        this.reconnectTimer = null;
        this.stopWaiters.delete(done);
        resolve();
      };
      timer = setTimeout(done, delay);
      this.reconnectTimer = timer;
      this.stopWaiters.add(done);
    });
  }

  private async discoverEndpoint(): Promise<{ url: string; serviceId: number; pingIntervalSec: number }> {
    const allowPlainWs = this.options.allowLoopbackPlainWs === true;
    if (this.options.wsEndpointUrl) {
      const parsed = assertAllowedWsUrl(this.options.wsEndpointUrl, allowPlainWs);
      return {
        url: parsed.toString(),
        serviceId: extractFeishuServiceId(parsed.toString()),
        pingIntervalSec: 120,
      };
    }
    const apiBase = (this.options.apiBaseUrl ?? 'https://open.feishu.cn').replace(/\/+$/, '');
    const res = await this.fetchImpl(`${apiBase}/callback/ws/endpoint`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ AppID: this.options.appId, AppSecret: this.options.appSecret }),
    });
    if (!res.ok) throw new Error('feishu_endpoint_http_error');
    const info = parseFeishuWsEndpointResponse(await res.json());
    const parsed = assertAllowedWsUrl(info.url, allowPlainWs);
    return {
      url: parsed.toString(),
      serviceId: info.serviceId,
      pingIntervalSec: info.clientConfig.pingIntervalSec,
    };
  }

  private async connectOnce(): Promise<void> {
    const info = await this.discoverEndpoint();
    if (this.stopped) return;
    this.serviceId = info.serviceId;
    const ws = new WebSocket(info.url);
    this.ws = ws;
    ws.on('open', () => {
      if (this.stopped || this.ws !== ws) {
        ws.close();
        return;
      }
      this.startHeartbeat(Math.max(1, info.pingIntervalSec) * 1000);
    });
    ws.on('message', (data, isBinary) => {
      if (!isBinary || typeof data === 'string') return;
      if (Buffer.isBuffer(data)) this.handleBinaryFrame(data);
      else if (data instanceof ArrayBuffer) this.handleBinaryFrame(new Uint8Array(data));
      else if (Array.isArray(data)) this.handleBinaryFrame(Buffer.concat(data));
    });
    ws.on('close', () => {
      if (this.ws === ws) this.ws = null;
      this.stopHeartbeat();
    });
    ws.on('error', () => {
      // Close handler drives the backoff reconnect loop.
    });
    await new Promise<void>((resolve) => {
      ws.once('close', () => resolve());
    });
  }

  private startHeartbeat(intervalMs: number): void {
    this.stopHeartbeat();
    this.pingTimer = setInterval(() => {
      if (this.stopped || this.ws?.readyState !== WebSocket.OPEN) return;
      this.sendBinary(buildFeishuPingFrame(this.serviceId, BigInt(++this.pingSeq)));
    }, intervalMs);
  }

  private stopHeartbeat(): void {
    if (this.pingTimer) clearInterval(this.pingTimer);
    this.pingTimer = null;
  }

  private sendBinary(bytes: Uint8Array): void {
    if (this.stopped || this.ws?.readyState !== WebSocket.OPEN) return;
    this.ws.send(Buffer.from(bytes));
  }

  private settledMessageTtlMs(): number {
    return Math.max(MIN_SETTLED_MESSAGE_TTL_MS, this.callbackDeadlineMs * 10);
  }

  /** Bounded TTL quarantine for multipart messageIds whose lifecycle already settled. */
  private markMessageSettled(messageId: string): void {
    const now = this.nowMs();
    const ttlMs = this.settledMessageTtlMs();
    for (const [id, atMs] of this.settledMessageIds) {
      if (now - atMs > ttlMs) this.settledMessageIds.delete(id);
    }
    if (!this.settledMessageIds.has(messageId)) {
      if (this.settledMessageIds.size >= MAX_SETTLED_MESSAGES) {
        const oldest = this.settledMessageIds.keys().next().value;
        if (oldest !== undefined) this.settledMessageIds.delete(oldest);
      }
      this.settledMessageIds.set(messageId, now);
    }
  }

  private isSettledMessageId(key: string): boolean {
    const atMs = this.settledMessageIds.get(key);
    if (atMs === undefined) return false;
    if (this.nowMs() - atMs > this.settledMessageTtlMs()) {
      this.settledMessageIds.delete(key);
      return false;
    }
    return true;
  }

  private sendOutcomeToast(lifecycle: CallbackLifecycle, toast: FeishuCardActionToast): void {
    if (this.stopped || this.ws?.readyState !== WebSocket.OPEN) return;
    // Official Feishu WS SDK expects HTTP-style code: 200 for handled callbacks.
    const response: FeishuWsDataResponse = { code: 200, data: { toast } };
    const bizRtMs = Math.max(0, this.nowMs() - lifecycle.firstReceivedAtMs);
    this.sendBinary(buildFeishuDataResponseFrame(lifecycle.firstFrame, response, bizRtMs));
  }

  private handleBinaryFrame(raw: Uint8Array): void {
    let frame: FeishuPbFrame;
    try {
      frame = decodeFeishuFrame(raw);
    } catch {
      return;
    }
    if (frame.method === 0) {
      if (getFeishuHeader(frame, 'type') === 'ping') this.sendBinary(buildFeishuPongFrame(frame));
      return;
    }
    if (frame.method !== 1) return;
    const sum = parseHeaderInt(frame, 'sum', 1);
    const messageId = getFeishuHeader(frame, 'message_id') ?? '';
    const key = sum > 1 && messageId ? messageId : `frame:${this.nextFrameKey++}`;
    if (sum > 1 && this.isSettledMessageId(key)) return;
    let lifecycle = sum > 1 ? this.pendingLifecycles.get(key) : undefined;
    if (!lifecycle) {
      if (sum > 1 && !messageId) return;
      lifecycle = this.createLifecycle(frame, key, sum > 1 ? messageId : undefined);
    }
    if ((frame.payload?.byteLength ?? 0) > this.maxFrameBytes) {
      this.settleWithToast(lifecycle, key, 'error', '消息过大，请重试');
      return;
    }
    const assembly = this.assembler.push(frame, this.nowMs());
    if (assembly.status === 'pending') return;
    if (assembly.status === 'expired') {
      this.settleTimeout(lifecycle, key);
      return;
    }
    if (assembly.status !== 'complete') {
      this.settleWithToast(lifecycle, key, 'error', '消息无效，请重试');
      return;
    }
    this.processCallbackPayload(lifecycle, key, assembly.payload);
  }

  private createLifecycle(
    frame: FeishuPbFrame,
    key: string,
    messageId?: string,
  ): CallbackLifecycle {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      const active = this.pendingLifecycles.get(key);
      if (active && !active.settled) this.settleTimeout(active, key);
    }, this.callbackDeadlineMs);
    const firstReceivedAtMs = this.nowMs();
    const lifecycle: CallbackLifecycle = {
      firstFrame: frame,
      firstReceivedAtMs,
      deadlineAtMs: firstReceivedAtMs + this.callbackDeadlineMs,
      settled: false,
      timer,
      controller,
      messageId,
    };
    this.pendingLifecycles.set(key, lifecycle);
    return lifecycle;
  }

  private processCallbackPayload(
    lifecycle: CallbackLifecycle,
    key: string,
    payload: Uint8Array,
  ): void {
    if (lifecycle.settled) return;
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(Buffer.from(payload).toString('utf-8'));
    } catch {
      this.settleWithToast(lifecycle, key, 'error', '事件无效，请重试');
      return;
    }
    const cb = parseFeishuCardCallback(parsedJson, this.options.bindings, {
      verificationToken: this.options.verificationToken,
      nowSec: Math.floor(this.nowMs() / 1000),
      maxSkewSec: this.options.maxSkewSec,
      requireTimestamp: true,
      requireHostId: true,
      expectedHostId: this.options.hostId,
      requireProjectId: true,
      expectedProjectId: this.options.projectId,
    });
    if (!cb.ok) {
      this.settleWithToast(lifecycle, key, 'error', '事件校验失败，请重试');
      return;
    }
    const began = this.deduper.begin(cb.eventId, this.nowMs());
    if (began.status === 'in_flight') {
      this.settleWithToast(lifecycle, key, 'info', '审批处理中，请稍候');
      return;
    }
    if (began.status === 'committed') {
      this.settleWithToast(lifecycle, key, began.outcome.toast.type, began.outcome.toast.content);
      return;
    }
    if (began.status === 'saturated') {
      this.settleWithToast(lifecycle, key, 'warning', '系统繁忙，请稍候重试');
      return;
    }
    lifecycle.eventId = cb.eventId;
    lifecycle.attemptId = began.attemptId;
    this.trackPromise(this.executeAuthorizedCallback(lifecycle, key, cb, began.attemptId));
  }

  private trackPromise(promise: Promise<void>): void {
    const tracked = promise.catch(() => undefined);
    this.activePromises.add(tracked);
    void tracked.finally(() => this.activePromises.delete(tracked));
  }

  private settleTimeout(lifecycle: CallbackLifecycle, key: string): void {
    if (lifecycle.settled) return;
    lifecycle.settled = true;
    clearTimeout(lifecycle.timer);
    if (lifecycle.messageId) {
      this.assembler.drop(lifecycle.messageId);
      this.markMessageSettled(lifecycle.messageId);
    }
    this.pendingLifecycles.delete(key);
    lifecycle.controller.abort();
    if (lifecycle.eventId && lifecycle.attemptId !== undefined) {
      this.deduper.abort(lifecycle.eventId, lifecycle.attemptId, this.nowMs());
    }
    this.sendOutcomeToast(
      lifecycle,
      buildFeishuCardActionToast('warning', '操作超时，请重试').toast,
    );
  }

  private settleWithToast(
    lifecycle: CallbackLifecycle,
    key: string,
    type: FeishuCardActionToast['type'],
    content: string,
  ): void {
    if (lifecycle.settled) return;
    lifecycle.settled = true;
    clearTimeout(lifecycle.timer);
    if (lifecycle.messageId) {
      this.assembler.drop(lifecycle.messageId);
      this.markMessageSettled(lifecycle.messageId);
    }
    this.pendingLifecycles.delete(key);
    this.sendOutcomeToast(lifecycle, buildFeishuCardActionToast(type, content).toast);
  }

  private failWithToast(
    lifecycle: CallbackLifecycle,
    key: string,
    eventId: string,
    attemptId: number,
    content: string,
  ): void {
    if (lifecycle.settled) return;
    lifecycle.settled = true;
    clearTimeout(lifecycle.timer);
    if (lifecycle.messageId) {
      this.assembler.drop(lifecycle.messageId);
      this.markMessageSettled(lifecycle.messageId);
    }
    this.pendingLifecycles.delete(key);
    this.deduper.abort(eventId, attemptId, this.nowMs());
    this.sendOutcomeToast(
      lifecycle,
      buildFeishuCardActionToast('error', content).toast,
    );
  }

  private commitOutcome(
    lifecycle: CallbackLifecycle,
    key: string,
    eventId: string,
    attemptId: number,
    outcome: FeishuActionOutcome,
  ): void {
    if (lifecycle.settled) return;
    lifecycle.settled = true;
    clearTimeout(lifecycle.timer);
    if (lifecycle.messageId) {
      this.assembler.drop(lifecycle.messageId);
      this.markMessageSettled(lifecycle.messageId);
    }
    this.pendingLifecycles.delete(key);
    this.deduper.commit(eventId, outcome, attemptId, this.nowMs());
    this.sendOutcomeToast(lifecycle, outcome.toast);
  }

  private async executeAuthorizedCallback(
    lifecycle: CallbackLifecycle,
    key: string,
    cb: AuthorizedCallback,
    attemptId: number,
  ): Promise<void> {
    let diskState: HostBridgeState | null;
    try {
      diskState = await this.readAuthoritativeState();
    } catch {
      this.failWithToast(lifecycle, key, cb.eventId, attemptId, '状态不可用，请重试');
      return;
    }
    if (lifecycle.settled || this.stopped || this.nowMs() >= lifecycle.deadlineAtMs) {
      if (!lifecycle.settled) this.settleTimeout(lifecycle, key);
      return;
    }
    if (
      !diskState ||
      diskState.hostId !== this.options.hostId ||
      diskState.hostKeyPair.publicKey !== this.options.hostPublicKey
    ) {
      this.failWithToast(lifecycle, key, cb.eventId, attemptId, '状态不可用，请重试');
      return;
    }
    const device = diskState.devices[cb.actorDeviceId];
    if (!device || device.revoked || device.role === 'viewer') {
      const outcome: FeishuActionOutcome = {
        ok: false,
        status: 403,
        code: 'device_revoked_or_unauthorized',
        toast: buildFeishuCardActionToast('error', '设备已吊销或无审批权限').toast,
      };
      this.commitOutcome(lifecycle, key, cb.eventId, attemptId, outcome);
      return;
    }
    await this.executeApprovalRpc(lifecycle, key, cb, device.deviceToken, attemptId);
  }

  private async executeApprovalRpc(
    lifecycle: CallbackLifecycle,
    key: string,
    cb: AuthorizedCallback,
    deviceToken: string,
    attemptId: number,
  ): Promise<void> {
    const rpcReq: RpcRequestEnvelope = {
      schema: RPC_SCHEMA,
      kind: 'req',
      req_id: `feishu-${cb.eventId}`,
      method: 'POST',
      path: '/api/v1/intents',
      query: { project: cb.projectId },
      body: {
        intent_type: 'resolve_help_request',
        idempotency_key: `feishu:${cb.actorDeviceId}:${cb.eventId}`,
        expected_revision: cb.expectedRevision,
        payload: {
          help_id: cb.targetId,
          decision: cb.decision,
          note: cb.note || (cb.decision === 'approve' ? '飞书卡片批准' : '飞书卡片打回'),
        },
      },
    };
    let res: RpcResponseEnvelope;
    try {
      res = await this.options.localClient.executeRpc(rpcReq, deviceToken, {
        signal: lifecycle.controller.signal,
      });
    } catch {
      this.failWithToast(lifecycle, key, cb.eventId, attemptId, '审批提交失败，请重试');
      return;
    }
    if (lifecycle.settled) return;
    lifecycle.settled = true;
    clearTimeout(lifecycle.timer);
    this.pendingLifecycles.delete(key);
    this.settleRpcOutcome(lifecycle, cb, res, attemptId);
  }

  private settleRpcOutcome(
    lifecycle: CallbackLifecycle,
    cb: AuthorizedCallback,
    res: RpcResponseEnvelope,
    attemptId: number,
  ): void {
    if (lifecycle.messageId) {
      this.assembler.drop(lifecycle.messageId);
      this.markMessageSettled(lifecycle.messageId);
    }
    if (lifecycle.controller.signal.aborted) {
      this.deduper.abort(cb.eventId, attemptId, this.nowMs());
      this.sendOutcomeToast(
        lifecycle,
        buildFeishuCardActionToast('warning', '操作超时，请重试').toast,
      );
      return;
    }
    const terminalFailure =
      res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 408 && res.status !== 429;
    if (res.status >= 200 && res.status < 300) {
      const outcome: FeishuActionOutcome = {
        ok: true, status: res.status, code: 'approval_accepted',
        toast: buildFeishuCardActionToast('success', '审批已提交').toast,
      };
      this.deduper.commit(cb.eventId, outcome, attemptId, this.nowMs());
      this.sendOutcomeToast(lifecycle, outcome.toast);
    } else if (terminalFailure) {
      const outcome: FeishuActionOutcome = {
        ok: false, status: res.status, code: 'approval_rejected',
        toast: buildFeishuCardActionToast('error', '审批未通过，请查看详情').toast,
      };
      this.deduper.commit(cb.eventId, outcome, attemptId, this.nowMs());
      this.sendOutcomeToast(lifecycle, outcome.toast);
    } else {
      this.deduper.abort(cb.eventId, attemptId, this.nowMs());
      this.sendOutcomeToast(
        lifecycle,
        buildFeishuCardActionToast('error', '审批提交失败，请重试').toast,
      );
    }
  }
}
