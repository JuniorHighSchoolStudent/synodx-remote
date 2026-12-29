import { createHash, createHmac, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http, { type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { WebSocket, WebSocketServer } from 'ws';
import { describe, expect, it, test } from 'vitest';
import {
  channelWatermarkKey,
  deriveE2eeSession,
  encodeWeComActionKey,
  generateX25519KeyPair,
  isValidE2eeWireFrame,
  MOBILE_FEED_SCHEMA,
  parsePairingInput,
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  RPC_SCHEMA,
  toBase64Url,
  verifyHostRotationProof,
  WEBPUSH_SUBSCRIBE_PATH,
  type E2eeChannelSession,
  type ExportedX25519KeyPair,
  type MobileFeedSnapshot,
  type PairingBundleV1,
  type RpcEnvelope,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
} from '@synodx/protocol';
import { createBlindRelayServer } from '@synodx/relay';
import {
  decodeFeishuFrame as decodePbbp2Frame,
  encodeFeishuFrame as encodePbbp2Frame,
  encryptWeComMessage,
  getFeishuHeader,
  type FeishuOpenIdBinding,
  type FeishuPbFrame,
  type WeComUserIdBinding,
} from '@synodx/notifier';
import {
  FeishuLongConnClient,
  HostBridgeStore,
  HostOutboundBridge,
  LoopbackSynodxClient,
  runBridgeCliCommand,
  TURN_SAFE_FIELDS,
  WebPushSubscriptionCoordinator,
  WeComCallbackHandler,
} from '@synodx/bridge';
import {
  channelSeqStorageKey,
  loadChannelWatermarks,
  type StorageLike,
} from '../../pwa/src/lib/keyStore.js';
import { E2eeWssTransport, type ConnectionProfile, type LockManagerLike } from '../../pwa/src/lib/transport.js';
import { createNodeWsAdapter } from '../../pwa/src/testDomFixture.js';

const HOST_SECRET = 'e2e-host-secret-minimum-16-chars';
const TICKET_SECRET = 'e2e-ticket-secret-minimum-16-chars';
const PWA_BASE_URL = 'https://pwa.example/app';
const HOST_ID = 'host-live';
const PROJECT_ID = 'proj-live';
const APPROVAL_ID = 'help:301';
const DEVICE_TOKEN = 'tok-live-owner';

// Production E2eeWssTransport persists per-channel seq watermarks under this prefix
// (conceptual channel-watermarks v1 store: synodx_remote_channel_watermarks_v1).
const CHANNEL_WATERMARK_KEY_PREFIX = 'synodx_remote_seq_v1:';

function createChannelWatermarkStorage(initial: Record<string, string> = {}) {
  const map = new Map<string, string>(Object.entries(initial));
  const writes: Array<{ op: 'set' | 'remove'; key: string; value: string | null }> = [];
  const storage: StorageLike & { map: Map<string, string>; writes: typeof writes } = {
    map,
    writes,
    getItem(key: string): string | null { return map.has(key) ? map.get(key)! : null; },
    setItem(key: string, value: string): void {
      writes.push({ op: 'set', key, value });
      map.set(key, value);
    },
    removeItem(key: string): void {
      writes.push({ op: 'remove', key, value: null });
      map.delete(key);
    },
  };
  return storage;
}

function createSerialLockManager(): LockManagerLike {
  const chains = new Map<string, Promise<void>>();
  return {
    request<T>(name: string, callback: () => Promise<T>): Promise<T> {
      const previous = chains.get(name) ?? Promise.resolve();
      let release!: () => void;
      const current = new Promise<void>((resolve) => { release = resolve; });
      chains.set(name, previous.then(() => current));
      return previous.then(async () => {
        try {
          return await callback();
        } finally {
          release();
        }
      });
    },
  };
}

function createInstrumentedWsFactory(
  observedCloseEvents: Array<{ code: number; reason: string }>,
  observedControlFrames: ControlFrame[],
): (url: string) => ReturnType<typeof createNodeWsAdapter> {
  return (url) => {
    const socket = createNodeWsAdapter(WebSocket as never)(url);
    let transportOnMessage: ((ev: { data: unknown }) => void) | null = null;
    Object.defineProperty(socket, 'onmessage', {
      configurable: true,
      get: () => transportOnMessage && ((ev: { data: unknown }) => {
        try {
          const parsed = JSON.parse(String(ev.data)) as Record<string, unknown>;
          if (!isValidE2eeWireFrame(parsed)) observedControlFrames.push(parsed as ControlFrame);
        } catch {
          // Ignore non-JSON frames.
        }
        transportOnMessage?.(ev);
      }),
      set: (fn: ((ev: { data: unknown }) => void) | null) => {
        transportOnMessage = fn;
      },
    });
    let transportOnClose: ((ev: { code?: number; reason?: string }) => void) | null = null;
    Object.defineProperty(socket, 'onclose', {
      configurable: true,
      // Keep observing the raw socket close even after the transport intentionally
      // clears its own onclose handler during immediate in-band revocation teardown.
      get: () => ((ev: { code?: number; reason?: string }) => {
        observedCloseEvents.push({ code: ev.code ?? 0, reason: ev.reason ?? '' });
        transportOnClose?.(ev);
      }),
      set: (fn: ((ev: { code?: number; reason?: string }) => void) | null) => {
        transportOnClose = fn;
      },
    });
    return socket;
  };
}

class ResourceBag {
  private readonly cleanups: Array<() => Promise<void> | void> = [];

  add(fn: () => Promise<void> | void): void {
    this.cleanups.push(fn);
  }

  async dispose(originalFailure?: unknown): Promise<void> {
    const cleanupErrors: unknown[] = [];
    // REV-013: isolate every cleanup in reverse acquisition order; never skip remaining steps.
    for (const fn of this.cleanups.splice(0).reverse()) {
      try {
        await fn();
      } catch (err) {
        cleanupErrors.push(err);
      }
    }
    // REV-009: both undefined and null mean "no original failure"; never dereference null.
    const hasOriginal = originalFailure !== undefined && originalFailure !== null;
    if (cleanupErrors.length > 0) {
      if (!hasOriginal) {
        throw new AggregateError(cleanupErrors, 'Resource cleanup failed');
      }
      if (typeof originalFailure === 'object') {
        (originalFailure as { cleanupErrors?: unknown[] }).cleanupErrors = cleanupErrors;
      } else {
        throw new AggregateError([originalFailure, ...cleanupErrors], 'Resource cleanup failed');
      }
    }
  }
}

async function waitFor<T>(
  probe: () => T | undefined,
  timeoutMs = 5000,
  label = 'live_stack_e2e_wait_timeout',
): Promise<T> {
  const start = Date.now();
  while (Date.now() - start <= timeoutMs) {
    const value = probe();
    if (value !== undefined) return value;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(label);
}

async function waitUntil(
  condition: () => boolean,
  timeoutMs = 5000,
  label = 'live_stack_e2e_wait_timeout',
): Promise<void> {
  await waitFor(() => (condition() ? true : undefined), timeoutMs, label);
}

interface CoreCall {
  method: string;
  path: string;
  query: Record<string, string>;
  authorization: string;
  body: Record<string, unknown>;
  status: number;
}

interface LoopbackCore {
  url: string;
  calls: CoreCall[];
  sseConnections(): number;
  pushSse(frame: string): void;
  close(): Promise<void>;
}

async function startLoopbackCore(config: {
  hostId: string;
  projectId: string;
  approvalId: string;
  casConflict?: boolean;
}): Promise<LoopbackCore> {
  const calls: CoreCall[] = [];
  const sseStreams = new Set<ServerResponse>();
  let inboxRevision = 1;
  let conflictDelivered = false;
  const server = http.createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const query = Object.fromEntries(url.searchParams.entries());
      let body: Record<string, unknown> = {};
      if (req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
        }
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf-8')) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }
      if (req.method === 'GET' && url.pathname === '/api/v1/events') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          'X-Coop-Event-Cursor': 'ep-live:1',
        });
        res.flushHeaders();
        sseStreams.add(res);
        res.on('close', () => sseStreams.delete(res));
        return;
      }
      let status = 200;
      let payload: unknown = { ok: true };
      if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
        const snapshot: MobileFeedSnapshot = {
          schema: MOBILE_FEED_SCHEMA,
          host_id: config.hostId,
          project_id: config.projectId,
          dispatch_state: 'awaiting_owner',
          inbox_revision: inboxRevision,
          pending_approvals: [{
            id: config.approvalId,
            kind: 'help_request',
            title: 'Live approval',
            summary: '请确认本次操作',
            status: 'open',
            expected_revision: inboxRevision,
          }],
          active_tasks: [],
          latest_cursor: `ep-live:${inboxRevision}`,
        };
        payload = snapshot;
      } else if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
        const expectedRevision = body.expected_revision;
        const hasIdempotencyKey = typeof body.idempotency_key === 'string' && body.idempotency_key.length > 0;
        if (config.casConflict && !conflictDelivered && expectedRevision === 1) {
          conflictDelivered = true;
          inboxRevision = 2;
          status = 409;
          payload = { error: 'revision_conflict' };
        } else if (
          hasIdempotencyKey &&
          expectedRevision === inboxRevision &&
          (!config.casConflict || expectedRevision === 2)
        ) {
          inboxRevision += 1;
          status = 200;
          payload = { ok: true };
        } else {
          status = 409;
          payload = { error: 'revision_conflict' };
        }
      } else {
        status = 404;
        payload = { error: 'not_found' };
      }
      calls.push({
        method: req.method ?? 'GET',
        path: url.pathname,
        query,
        authorization: String(req.headers.authorization ?? ''),
        body,
        status,
      });
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500).end('{}');
      else res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    calls,
    sseConnections: () => sseStreams.size,
    pushSse(frame: string) {
      for (const res of sseStreams) res.write(frame);
    },
    close: () => new Promise<void>((resolve) => {
      for (const res of sseStreams) res.end();
      sseStreams.clear();
      server.close(() => resolve());
      server.closeAllConnections?.();
    }),
  };
}

interface WeComLiveCore {
  url: string;
  calls: CoreCall[];
  setNextIntentStatus(status: number): void;
  close(): Promise<void>;
}

async function startWeComLiveCore(): Promise<WeComLiveCore> {
  const calls: CoreCall[] = [];
  let nextIntentStatus: number | null = null;
  const server = http.createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const query = Object.fromEntries(url.searchParams.entries());
      let body: Record<string, unknown> = {};
      if (req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
        }
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf-8')) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }
      let status = 200;
      let payload: unknown = { ok: true };
      if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
        const injected = nextIntentStatus;
        nextIntentStatus = null;
        if (injected !== null) {
          status = injected;
          payload = { error: 'injected_retryable_failure' };
        } else {
          status = 200;
          payload = { ok: true };
        }
      } else {
        status = 404;
        payload = { error: 'not_found' };
      }
      calls.push({
        method: req.method ?? 'GET',
        path: url.pathname,
        query,
        authorization: String(req.headers.authorization ?? ''),
        body,
        status,
      });
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500).end('{}');
      else res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    calls,
    setNextIntentStatus(status: number) {
      nextIntentStatus = status;
    },
    close: () => new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    }),
  };
}

async function pairViaCli(opts: {
  relayWsUrl: string;
  stateDir: string;
  hostId: string;
  deviceId: string;
  clientPublicKey: string;
  role?: 'owner' | 'operator' | 'viewer';
  deviceToken?: string;
}): Promise<{ pairingFragment: string; bundle: PairingBundleV1 }> {
  const res = await runBridgeCliCommand([
    'pair',
    '--device-id', opts.deviceId,
    '--client-pubkey', opts.clientPublicKey,
    '--role', opts.role ?? 'owner',
    '--device-token', opts.deviceToken ?? DEVICE_TOKEN,
    '--relay-ws-url', opts.relayWsUrl,
    '--pwa-base-url', PWA_BASE_URL,
    '--state-dir', opts.stateDir,
    '--host-id', opts.hostId,
  ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
  expect(res.exitCode, res.stderr).toBe(0);
  const out = JSON.parse(res.stdout) as {
    ok: boolean;
    host_id: string;
    device_id: string;
    pairing_fragment: string;
    pairing_url: string | null;
  };
  expect(out.ok).toBe(true);
  expect(out.host_id).toBe(opts.hostId);
  expect(out.device_id).toBe(opts.deviceId);
  expect(out.pairing_fragment.startsWith('#pair=')).toBe(true);
  expect(out.pairing_url?.startsWith(PWA_BASE_URL)).toBe(true);
  const parsed = parsePairingInput(out.pairing_fragment);
  expect(parsed.ok).toBe(true);
  if (!parsed.ok) throw new Error(parsed.error);
  return { pairingFragment: out.pairing_fragment, bundle: parsed.bundle };
}

interface ControlFrame {
  type: string;
  code?: string;
  channel_id?: string;
  [key: string]: unknown;
}

interface E2eeTestClient {
  ws: WebSocket;
  session: E2eeChannelSession;
  sentSeqs: number[];
  receivedSeqs: number[];
  controls: ControlFrame[];
  decryptErrors: unknown[];
  sendRpc(rpc: RpcRequestEnvelope): Promise<void>;
  waitResponse(reqId: string, timeoutMs?: number): Promise<RpcResponseEnvelope>;
  waitControl(pred: (c: ControlFrame) => boolean, timeoutMs?: number): Promise<ControlFrame>;
  waitClose(timeoutMs?: number): Promise<{ code: number; reason: string }>;
}

async function connectE2eeClient(bag: ResourceBag, opts: {
  bundle: PairingBundleV1;
  clientKeys: ExportedX25519KeyPair;
  initialSendSeq?: number;
  initialLastRecvSeq?: number;
}): Promise<E2eeTestClient> {
  const { bundle, clientKeys } = opts;
  const session = await deriveE2eeSession({
    hostId: bundle.host_id,
    channelId: bundle.device_id,
    role: 'client',
    localPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
    peerPublicKey: bundle.host_pubkey,
    keyEpoch: bundle.key_epoch,
    initialSendSeq: opts.initialSendSeq,
    initialLastRecvSeq: opts.initialLastRecvSeq,
  });
  const url = new URL(bundle.relay_ws_url);
  url.searchParams.set('role', 'client');
  url.searchParams.set('host_id', bundle.host_id);
  url.searchParams.set('device_id', bundle.device_id);
  url.searchParams.set('ticket', bundle.relay_ticket);
  const ws = new WebSocket(url.toString());
  ws.on('error', () => {});
  bag.add(async () => {
    if (ws.readyState !== WebSocket.CLOSED) ws.terminate();
  });

  const state: {
    sentSeqs: number[];
    receivedSeqs: number[];
    controls: ControlFrame[];
    decryptErrors: unknown[];
    responses: Map<string, RpcResponseEnvelope>;
    responseWaiters: Map<string, (res: RpcResponseEnvelope) => void>;
    controlWaiters: Array<{ pred: (c: ControlFrame) => boolean; resolve: (c: ControlFrame) => void }>;
    closeInfo?: { code: number; reason: string };
    closeWaiters: Array<(info: { code: number; reason: string }) => void>;
  } = {
    sentSeqs: [],
    receivedSeqs: [],
    controls: [],
    decryptErrors: [],
    responses: new Map(),
    responseWaiters: new Map(),
    controlWaiters: [],
    closeWaiters: [],
  };

  ws.on('message', (data) => {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
    } catch {
      return;
    }
    if (!isValidE2eeWireFrame(parsed)) {
      const control = parsed as ControlFrame;
      state.controls.push(control);
      for (let i = state.controlWaiters.length - 1; i >= 0; i -= 1) {
        const waiter = state.controlWaiters[i]!;
        if (waiter.pred(control)) {
          state.controlWaiters.splice(i, 1);
          waiter.resolve(control);
        }
      }
      return;
    }
    void session.open<RpcEnvelope>(parsed).then((env) => {
      state.receivedSeqs.push(parsed.seq);
      if (env.kind === 'res') {
        const waiter = state.responseWaiters.get(env.req_id);
        if (waiter) {
          state.responseWaiters.delete(env.req_id);
          waiter(env);
        } else {
          state.responses.set(env.req_id, env);
        }
      }
    }).catch((err: unknown) => { state.decryptErrors.push(err); });
  });

  ws.on('close', (code, reason) => {
    const info = { code, reason: reason.toString('utf-8') };
    state.closeInfo = info;
    for (const waiter of state.closeWaiters.splice(0)) waiter(info);
  });

  const client: E2eeTestClient = {
    ws,
    session,
    get sentSeqs() { return state.sentSeqs; },
    get receivedSeqs() { return state.receivedSeqs; },
    get controls() { return state.controls; },
    get decryptErrors() { return state.decryptErrors; },
    async sendRpc(rpc) {
      const sealed = await session.seal(rpc);
      state.sentSeqs.push(sealed.seq);
      ws.send(JSON.stringify(sealed));
    },
    waitResponse(reqId, timeoutMs = 5000) {
      const cached = state.responses.get(reqId);
      if (cached) {
        state.responses.delete(reqId);
        return Promise.resolve(cached);
      }
      return new Promise<RpcResponseEnvelope>((resolve, reject) => {
        const timer = setTimeout(() => {
          state.responseWaiters.delete(reqId);
          reject(new Error(`e2ee_response_timeout:${reqId}`));
        }, timeoutMs);
        state.responseWaiters.set(reqId, (res) => {
          clearTimeout(timer);
          resolve(res);
        });
      });
    },
    waitControl(pred, timeoutMs = 5000) {
      const found = state.controls.find(pred);
      if (found) return Promise.resolve(found);
      return new Promise<ControlFrame>((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error('control_frame_timeout'));
        }, timeoutMs);
        state.controlWaiters.push({
          pred,
          resolve: (c) => { clearTimeout(timer); resolve(c); },
        });
      });
    },
    waitClose(timeoutMs = 5000) {
      if (state.closeInfo) return Promise.resolve(state.closeInfo);
      return new Promise<{ code: number; reason: string }>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('ws_close_timeout')), timeoutMs);
        state.closeWaiters.push((info) => {
          clearTimeout(timer);
          resolve(info);
        });
      });
    },
  };
  await client.waitControl((c) => c.type === 'welcome');
  return client;
}

function feedRpc(reqId: string): RpcRequestEnvelope {
  return { schema: RPC_SCHEMA, kind: 'req', req_id: reqId, method: 'GET', path: '/api/v1/mobile/feed' };
}

function intentRpc(reqId: string, expectedRevision: number, idempotencyKey: string): RpcRequestEnvelope {
  return {
    schema: RPC_SCHEMA,
    kind: 'req',
    req_id: reqId,
    method: 'POST',
    path: '/api/v1/intents',
    body: {
      intent_type: 'resolve_help_request',
      idempotency_key: idempotencyKey,
      expected_revision: expectedRevision,
      payload: { help_id: APPROVAL_ID, decision: 'approve', note: 'live-e2e' },
    },
  };
}

async function rpcRoundTrip(
  client: E2eeTestClient,
  rpc: RpcRequestEnvelope,
  timeoutMs = 5000,
): Promise<RpcResponseEnvelope> {
  const response = client.waitResponse(rpc.req_id, timeoutMs);
  await client.sendRpc(rpc);
  return response;
}

function readSeqWatermark(opts: {
  stateDir: string;
  hostPublicKey: string;
  deviceId: string;
  clientPublicKey: string;
  keyEpoch: number;
}): { sendSeq: number; lastRecvSeq: number } {
  const filePath = path.join(opts.stateDir, 'bridge-seq.json');
  const parsed = JSON.parse(readFileSync(filePath, 'utf-8')) as {
    schema: string;
    channels: Record<string, { sendSeq: number; lastRecvSeq: number }>;
  };
  expect(parsed.schema).toBe('synodx-bridge-seq/1');
  const key = channelWatermarkKey({
    hostId: HOST_ID,
    hostPublicKey: opts.hostPublicKey,
    deviceId: opts.deviceId,
    clientPublicKey: opts.clientPublicKey,
    keyEpoch: opts.keyEpoch,
  });
  const entry = parsed.channels[key];
  expect(entry).toBeDefined();
  return entry!;
}

describe('S5 Wave 2A real-socket live stack E2E', () => {
  it(
    '1-4. #pair= E2EE CAS 409->200, bridge restart seq continuity, relay 1001 drain/reconnect, and device revocation',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-live-e2e-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startLoopbackCore({
          hostId: HOST_ID, projectId: PROJECT_ID, approvalId: APPROVAL_ID, casConflict: true,
        });
        bag.add(() => core.close());

        const relay1 = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound1 = await relay1.listen(0, '127.0.0.1');
        bag.add(() => relay1.close({ drainTimeoutMs: 50 }));

        const clientKeys = await generateX25519KeyPair();
        const paired = await pairViaCli({
          relayWsUrl: bound1.wsUrl,
          stateDir,
          hostId: HOST_ID,
          deviceId: 'mob-live-1',
          clientPublicKey: clientKeys.publicKey,
        });
        const store1 = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridge1 = new HostOutboundBridge({
          relayWsUrl: bound1.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store: store1,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge1.stop());
        await bridge1.start();

        // REV-006: drive the real production E2eeWssTransport with a real ws adapter and
        // a persistent in-memory channel-watermark StorageLike (no fake client / manual seq copy).
        const clientStorage = createChannelWatermarkStorage();
        const observedCloseEvents: Array<{ code: number; reason: string }> = [];
        const observedControlFrames: ControlFrame[] = [];
        const clientStatuses: Array<{ connected: boolean; hostOnline: boolean; note?: string }> = [];
        const profile: ConnectionProfile = {
          mode: 'relay_e2ee',
          hostId: HOST_ID,
          deviceId: paired.bundle.device_id,
          relayWsUrl: bound1.wsUrl,
          relayTicket: paired.bundle.relay_ticket,
          hostPublicKey: paired.bundle.host_pubkey,
          clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
          clientPublicKey: clientKeys.publicKey,
          keyEpoch: paired.bundle.key_epoch,
          directBaseUrl: PWA_BASE_URL,
          directToken: DEVICE_TOKEN,
        };
        const client = new E2eeWssTransport(profile, {
          storage: clientStorage,
          locks: createSerialLockManager(),
          wsFactory: createInstrumentedWsFactory(observedCloseEvents, observedControlFrames),
          reconnectDelayMs: 50,
        });
        bag.add(() => client.close());
        client.onStatus((state) => clientStatuses.push(state));
        await client.ready();
        await waitUntil(
          () => clientStatuses.some((s) => s.connected && s.note === 'E2EE WSS 已连接'),
          5000,
          'production_transport_welcome_timeout',
        );

        const channelKey = channelWatermarkKey({
          hostId: HOST_ID,
          hostPublicKey: paired.bundle.host_pubkey,
          deviceId: paired.bundle.device_id,
          clientPublicKey: clientKeys.publicKey,
          keyEpoch: paired.bundle.key_epoch,
        });
        const watermarkStorageKey = channelSeqStorageKey(channelKey);
        expect(watermarkStorageKey.startsWith(CHANNEL_WATERMARK_KEY_PREFIX)).toBe(true);
        const readClientWatermarks = () => loadChannelWatermarks(channelKey, clientStorage);

        // ---- Scenario 1: live #pair= -> E2EE feed -> 409 CAS conflict -> refresh -> 200 ----
        const feed1 = await client.request('GET', '/api/v1/mobile/feed');
        expect(feed1.status).toBe(200);
        expect(feed1.body).toMatchObject({
          schema: MOBILE_FEED_SCHEMA,
          host_id: HOST_ID,
          project_id: PROJECT_ID,
          inbox_revision: 1,
          pending_approvals: [{ id: APPROVAL_ID, kind: 'help_request', status: 'open', expected_revision: 1 }],
        });
        const conflict = await client.request('POST', '/api/v1/intents', {
          body: intentRpc('s1-intent-1', 1, 'idem-live-1').body,
        });
        expect(conflict.status).toBe(409);
        const feed2 = await client.request('GET', '/api/v1/mobile/feed');
        expect(feed2.status).toBe(200);
        expect((feed2.body as { inbox_revision: number }).inbox_revision).toBe(2);
        const accepted = await client.request('POST', '/api/v1/intents', {
          body: intentRpc('s1-intent-2', 2, 'idem-live-1').body,
        });
        expect(accepted.status).toBe(200);
        expect(core.calls.filter((c) => c.path === '/api/v1/intents').map((c) => c.status)).toEqual([409, 200]);
        expect(core.calls.every((c) => c.authorization === `Bearer ${DEVICE_TOKEN}`)).toBe(true);
        expect(clientStorage.writes.some((w) => w.key === watermarkStorageKey)).toBe(true);
        expect(readClientWatermarks()).toEqual({ sendSeq: 4, lastRecvSeq: 4 });

        // ---- Scenario 2: stop bridge, reopen stateDir, strict monotonic seq continuity ----
        await bridge1.stop();
        const watermarksBefore = readSeqWatermark({
          stateDir, hostPublicKey: store1.hostPublicKey,
          deviceId: paired.bundle.device_id, clientPublicKey: clientKeys.publicKey,
          keyEpoch: paired.bundle.key_epoch,
        });
        expect(watermarksBefore).toEqual({ sendSeq: 4, lastRecvSeq: 4 });
        expect(readClientWatermarks()).toEqual(watermarksBefore);

        const store2 = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridge2 = new HostOutboundBridge({
          relayWsUrl: bound1.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store: store2,
          pingIntervalMs: 60_000,
          initialBackoffMs: 40,
          maxBackoffMs: 120,
          enableSseSubscription: true,
        });
        bag.add(() => bridge2.stop());
        await bridge2.start();

        expect((await client.request('GET', '/api/v1/mobile/feed')).status).toBe(200);
        expect((await client.request('GET', '/api/v1/mobile/feed')).status).toBe(200);
        const watermarksAfter = readSeqWatermark({
          stateDir, hostPublicKey: store2.hostPublicKey,
          deviceId: paired.bundle.device_id, clientPublicKey: clientKeys.publicKey,
          keyEpoch: paired.bundle.key_epoch,
        });
        expect(watermarksAfter).toEqual({ sendSeq: 6, lastRecvSeq: 6 });
        expect(readClientWatermarks()).toEqual(watermarksAfter);

        // ---- Scenario 3: 1001 drain, same-port relay restart, automatic production transport reconnect ----
        const statusCountBeforeDrain = clientStatuses.length;
        const drained = waitUntil(
          () => (clientStatuses.slice(statusCountBeforeDrain).some(
            (s) => !s.connected && s.note === '连接中断，正在重连…',
          ) ? true : undefined),
          5000,
          'production_transport_1001_disconnect_timeout',
        );
        await relay1.close({ drainTimeoutMs: 150 });
        await drained;
        expect(observedCloseEvents).toContainEqual({ code: 1001, reason: 'relay_shutting_down' });

        const relay2 = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound2 = await relay2.listen(bound1.port, '127.0.0.1');
        expect(bound2.port).toBe(bound1.port);
        bag.add(() => relay2.close({ drainTimeoutMs: 50 }));
        await waitUntil(() => relay2.stats().onlineHosts === 1, 5000, 'bridge_auto_reconnect_timeout');
        await waitUntil(
          () => clientStatuses.slice(statusCountBeforeDrain).some(
            (s) => s.connected && s.note === 'E2EE WSS 已连接',
          ),
          5000,
          'production_transport_auto_reconnect_timeout',
        );

        // Same production transport reconnected and restored persisted watermarks on its own.
        expect(readClientWatermarks()).toEqual({ sendSeq: 6, lastRecvSeq: 6 });
        expect((await client.request('GET', '/api/v1/mobile/feed')).status).toBe(200);
        expect(readClientWatermarks()).toEqual({ sendSeq: 7, lastRecvSeq: 7 });
        expect(relay2.metrics().buffered_bytes).toBeGreaterThan(0);
        const persistedWatermarks = readClientWatermarks();

        // ---- Scenario 4: CLI revoke + SSE device_revoked -> revoke_channel / 4003 / ring purge ----
        const revokeRes = await runBridgeCliCommand([
          'revoke', '--device-id', paired.bundle.device_id,
          '--state-dir', stateDir, '--host-id', HOST_ID,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(revokeRes.exitCode, revokeRes.stderr).toBe(0);
        expect(JSON.parse(revokeRes.stdout)).toMatchObject({
          ok: true, device_id: paired.bundle.device_id, revoked: true,
        });

        await waitUntil(() => core.sseConnections() >= 1, 5000, 'sse_connection_timeout');
        const statusCountBeforeRevoke = clientStatuses.length;
        const closeCountBeforeRevoke = observedCloseEvents.length;
        core.pushSse(
          `id: ep-live:9\nevent: delta\ndata: ${JSON.stringify({
            event_type: 'device_revoked',
            state_revision: '9',
            payload: { device_id: paired.bundle.device_id },
          })}\n\n`,
        );
        // Production transport observes the 4003 channel_revoked wire frame and stops reconnecting.
        await waitUntil(
          () => observedControlFrames.some(
            (c) => c.type === 'revoke_channel' && c.channel_id === paired.bundle.device_id,
          ),
          5000,
          'revoke_channel_frame_timeout',
        );
        expect(observedControlFrames.find((c) => c.type === 'revoke_channel')).toMatchObject({
          type: 'revoke_channel', host_id: HOST_ID, channel_id: paired.bundle.device_id,
        });
        await waitUntil(
          () => clientStatuses.slice(statusCountBeforeRevoke).some(
            (s) => !s.connected && s.note === '设备已被吊销',
          ) && observedCloseEvents.length > closeCountBeforeRevoke,
          5000,
          'production_transport_revoke_timeout',
        );
        const revokeCloseEvents = observedCloseEvents.slice(closeCountBeforeRevoke);
        expect(revokeCloseEvents.length).toBeGreaterThan(0);
        // WP-S6-4 immediate in-band revoke_channel latch: accept either the relay's
        // server close 4003/channel_revoked or immediate client-side teardown
        // (ws.close() without a status code reports 1005 locally).
        expect(revokeCloseEvents.some(
          (ev) => (ev.code === 4003 && ev.reason === 'channel_revoked') || ev.code === 1005,
        )).toBe(true);
        expect(relay2.metrics().buffered_bytes).toBe(0);

        const callsBeforeRejoin = core.calls.length;
        const client3 = await connectE2eeClient(bag, {
          bundle: paired.bundle,
          clientKeys,
          initialSendSeq: persistedWatermarks.sendSeq,
          initialLastRecvSeq: persistedWatermarks.lastRecvSeq,
        });
        await client3.sendRpc(feedRpc('s4-revoked-feed'));
        expect(client3.sentSeqs).toEqual([persistedWatermarks.sendSeq + 1]);
        expect(await client3.waitControl((c) => c.type === 'revoke_channel')).toMatchObject({
          type: 'revoke_channel', channel_id: paired.bundle.device_id,
        });
        expect((await client3.waitClose()).code).toBe(4003);
        await new Promise((resolve) => setTimeout(resolve, 100));
        expect(core.calls.length).toBe(callsBeforeRejoin);
        expect(client3.decryptErrors).toEqual([]);
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    45_000,
  );

  it(
    '5. client frame burst yields non-fatal rate_limit_exceeded without E2EE seq desync',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-live-rate-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startLoopbackCore({
          hostId: HOST_ID, projectId: PROJECT_ID, approvalId: APPROVAL_ID,
        });
        bag.add(() => core.close());

        let clockMs = 1_760_000_000_000;
        const relay = createBlindRelayServer({
          hostSecret: HOST_SECRET,
          ticketSecret: TICKET_SECRET,
          rateLimits: { frameCapacity: 1, frameRefillPerSec: 1 },
          nowMs: () => clockMs,
        });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const clientKeys = await generateX25519KeyPair();
        const paired = await pairViaCli({
          relayWsUrl: bound.wsUrl,
          stateDir,
          hostId: HOST_ID,
          deviceId: 'mob-live-rate',
          clientPublicKey: clientKeys.publicKey,
        });
        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const client = await connectE2eeClient(bag, { bundle: paired.bundle, clientKeys });

        expect((await rpcRoundTrip(client, feedRpc('rl-1'))).status).toBe(200);
        const limited = client.waitControl((c) => c.type === 'error' && c.code === 'rate_limit_exceeded');
        await client.sendRpc(feedRpc('rl-2'));
        expect(await limited).toMatchObject({ type: 'error', code: 'rate_limit_exceeded' });
        expect(client.ws.readyState).toBe(WebSocket.OPEN);
        expect(client.sentSeqs).toEqual([1, 2]);
        expect(relay.metrics().counters.rate_limited_frames).toBe(1);

        clockMs += 1500;
        expect((await rpcRoundTrip(client, feedRpc('rl-3'))).status).toBe(200);
        expect(client.sentSeqs).toEqual([1, 2, 3]);
        expect(client.receivedSeqs).toEqual([1, 2]);
        expect(client.decryptErrors).toEqual([]);
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    30_000,
  );

  it(
    '6. hermetic loopback FeishuLongConnClient pbbp2 approval flow end-to-end',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-live-feishu-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startLoopbackCore({
          hostId: HOST_ID, projectId: PROJECT_ID, approvalId: APPROVAL_ID,
        });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const clientKeys = await generateX25519KeyPair();
        await pairViaCli({
          relayWsUrl: bound.wsUrl,
          stateDir,
          hostId: HOST_ID,
          deviceId: 'dev-feishu',
          clientPublicKey: clientKeys.publicKey,
        });
        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);

        // In-process loopback Feishu discovery + binary pbbp2.Frame WebSocket stub.
        const receivedFrames: FeishuPbFrame[] = [];
        const serverSockets = new Set<WebSocket>();
        let endpointCalls = 0;
        const feishuServer = http.createServer((req, res) => {
          if (req.method === 'POST' && req.url === '/callback/ws/endpoint') {
            endpointCalls += 1;
            const port = (feishuServer.address() as AddressInfo).port;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              code: 0,
              data: {
                URL: `ws://127.0.0.1:${port}/ws?service_id=42`,
                ClientConfig: { PingInterval: 60 },
              },
            }));
            return;
          }
          res.writeHead(404).end();
        });
        const feishuWss = new WebSocketServer({ server: feishuServer, path: '/ws' });
        feishuWss.on('connection', (socket) => {
          serverSockets.add(socket);
          socket.on('message', (data, isBinary) => {
            if (!isBinary || typeof data === 'string') return;
            try {
              receivedFrames.push(decodePbbp2Frame(new Uint8Array(data as Buffer)));
            } catch {
              // Ignore malformed binary frames.
            }
          });
          socket.on('close', () => serverSockets.delete(socket));
        });
        await new Promise<void>((resolve) => feishuServer.listen(0, '127.0.0.1', () => resolve()));
        const feishuPort = (feishuServer.address() as AddressInfo).port;
        bag.add(async () => {
          for (const socket of serverSockets) socket.terminate();
          await new Promise<void>((resolve) => feishuWss.close(() => feishuServer.close(() => resolve())));
          feishuServer.closeAllConnections?.();
        });

        const feishuNowMs = 1_760_000_000_000;
        const bindings: readonly FeishuOpenIdBinding[] = [
          { openId: 'ou_live_owner', deviceId: 'dev-feishu', role: 'owner' },
        ];
        const feishuClient = new FeishuLongConnClient({
          appId: 'cli_live',
          appSecret: 'secret_live',
          hostId: HOST_ID,
          hostPublicKey: store.hostPublicKey,
          stateFilePath: path.join(stateDir, 'bridge-state.json'),
          localClient: new LoopbackSynodxClient(core.url, { hostId: HOST_ID }),
          bindings,
          projectId: PROJECT_ID,
          verificationToken: 'verify-live-token',
          apiBaseUrl: `http://127.0.0.1:${feishuPort}`,
          allowLoopbackPlainWs: true,
          nowMs: () => feishuNowMs,
          initialBackoffMs: 30,
          maxBackoffMs: 60,
        });
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store,
          feishuLongConn: feishuClient,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();
        await waitUntil(() => serverSockets.size >= 1 && endpointCalls >= 1, 5000, 'feishu_ws_connect_timeout');

        const callback = {
          schema: '2.0',
          header: {
            event_id: 'evt-live-feishu',
            event_type: 'card.action.trigger',
            token: 'verify-live-token',
            create_time: String(feishuNowMs),
          },
          event: {
            operator: { open_id: 'ou_live_owner' },
            action: {
              value: {
                target_id: APPROVAL_ID,
                host_id: HOST_ID,
                project_id: PROJECT_ID,
                decision: 'approve',
                expected_revision: 1,
              },
            },
          },
        };
        const inbound: FeishuPbFrame = {
          seqId: 42n,
          logId: 7n,
          service: 42,
          method: 1,
          headers: [{ key: 'type', value: 'data' }],
          payload: Buffer.from(JSON.stringify(callback), 'utf-8'),
        };
        for (const socket of serverSockets) socket.send(Buffer.from(encodePbbp2Frame(inbound)));

        const response = await waitFor(
          () => receivedFrames.find((f) => f.method === 1 && f.seqId === 42n),
          5000,
          'feishu_pbbp2_response_timeout',
        );
        expect(response).toMatchObject({ seqId: 42n, logId: 7n, service: 42, method: 1 });
        expect(getFeishuHeader(response, 'biz_rt')).toMatch(/^\d+$/);
        const body = JSON.parse(Buffer.from(response.payload ?? new Uint8Array()).toString('utf-8')) as {
          code: number;
          data: string;
        };
        expect(body.code).toBe(200);
        const toast = JSON.parse(Buffer.from(body.data, 'base64').toString('utf-8')) as {
          toast: { type: string; content: string };
        };
        expect(toast.toast).toEqual({ type: 'success', content: '审批已提交' });

        const intentCalls = core.calls.filter((c) => c.method === 'POST' && c.path === '/api/v1/intents');
        expect(intentCalls).toHaveLength(1);
        expect(intentCalls[0]).toMatchObject({
          query: { project: PROJECT_ID },
          authorization: `Bearer ${DEVICE_TOKEN}`,
          status: 200,
          body: {
            intent_type: 'resolve_help_request',
            idempotency_key: 'feishu:dev-feishu:evt-live-feishu',
            expected_revision: 1,
            payload: { help_id: APPROVAL_ID, decision: 'approve', note: '飞书卡片批准' },
          },
        });
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    30_000,
  );

  it(
    '7. AC-S6-03c: live Relay /callback/wecom <-> Bridge <-> Mock Core challenge, approval, dedupe, RBAC, revocation & retry',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-live-wecom-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startWeComLiveCore();
        bag.add(() => core.close());
        const relay = createBlindRelayServer({
          hostSecret: HOST_SECRET,
          ticketSecret: TICKET_SECRET,
          enableWeComCallback: true,
          wecomCallbackHostId: HOST_ID,
          wecomCallbackTimeoutMs: 3000,
        });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };
        const ownerDevId = 'dev-wecom-owner';
        const opDevId = 'dev-wecom-op';
        const viewDevId = 'dev-wecom-view';
        const revokedDevId = 'dev-wecom-revoked';
        const deviceSpecs: Array<{
          deviceId: string;
          role: 'owner' | 'operator' | 'viewer';
          deviceToken: string;
        }> = [
          { deviceId: ownerDevId, role: 'owner', deviceToken: 'tok-wecom-owner' },
          { deviceId: opDevId, role: 'operator', deviceToken: 'tok-wecom-op' },
          { deviceId: viewDevId, role: 'viewer', deviceToken: 'tok-wecom-view' },
          { deviceId: revokedDevId, role: 'owner', deviceToken: 'tok-wecom-revoked' },
        ];
        for (const spec of deviceSpecs) {
          const keys = await generateX25519KeyPair();
          await pairViaCli({
            relayWsUrl: bound.wsUrl,
            stateDir,
            hostId: HOST_ID,
            deviceId: spec.deviceId,
            clientPublicKey: keys.publicKey,
            role: spec.role,
            deviceToken: spec.deviceToken,
          });
        }
        const revokeRes = await runBridgeCliCommand([
          'revoke', '--device-id', revokedDevId,
          '--state-dir', stateDir, '--host-id', HOST_ID,
        ], env);
        expect(revokeRes.exitCode, revokeRes.stderr).toBe(0);

        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        expect(store.getDevice(ownerDevId)?.revoked).toBe(false);
        expect(store.getDevice(opDevId)?.revoked).toBe(false);
        expect(store.getDevice(viewDevId)?.revoked).toBe(false);
        expect(store.getDevice(revokedDevId)?.revoked).toBe(true);

        const token = 'wecom-live-callback-token';
        const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
        const corpId = 'corp-wecom-live';
        const bindings: readonly WeComUserIdBinding[] = [
          { userId: 'wx-owner', deviceId: ownerDevId, role: 'owner' },
          { userId: 'wx-op', deviceId: opDevId, role: 'operator' },
          { userId: 'wx-view', deviceId: viewDevId, role: 'viewer' },
          { userId: 'wx-revoked', deviceId: revokedDevId, role: 'owner' },
        ];
        const localClient = new LoopbackSynodxClient(core.url, { hostId: HOST_ID });
        const wecomHandler = new WeComCallbackHandler({
          token,
          encodingAesKey: aesKey,
          corpId,
          hostId: HOST_ID,
          hostPublicKey: store.hostPublicKey,
          stateFilePath: store.stateFilePath,
          localClient,
          bindings,
          expectedAgentId: 1000002,
          callbackDeadlineMs: 2200,
          maxSkewSec: 300,
        });
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store,
          wecomCallbackHandler: wecomHandler,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();
        await waitUntil(() => relay.stats().onlineHosts === 1, 5000, 'wecom_bridge_online_timeout');

        const callbackUrl = `http://127.0.0.1:${bound.port}/callback/wecom`;
        const nowSec = Math.floor(Date.now() / 1000);
        const timestamp = String(nowSec);
        let nonceSeq = 0;
        const sign = (nonce: string, encrypted: string): string =>
          createHash('sha1').update([token, timestamp, nonce, encrypted].sort().join(''), 'utf8').digest('hex');

        // 1. GET challenge: valid signature + encrypted echostr returns exact plaintext.
        const originalEcho = 'echo-live-verify-42';
        const encryptedEcho = encryptWeComMessage(aesKey, corpId, originalEcho);
        const challengeNonce = 'challenge-nonce-live';
        const challengeUrl = new URL(callbackUrl);
        challengeUrl.searchParams.set('msg_signature', sign(challengeNonce, encryptedEcho));
        challengeUrl.searchParams.set('timestamp', timestamp);
        challengeUrl.searchParams.set('nonce', challengeNonce);
        challengeUrl.searchParams.set('echostr', encryptedEcho);
        const challengeRes = await fetch(challengeUrl);
        expect(challengeRes.status).toBe(200);
        expect(await challengeRes.text()).toBe(originalEcho);

        const eventKey = encodeWeComActionKey({
          decision: 'approve',
          hostId: HOST_ID,
          projectId: 'proj-alpha',
          expectedRevision: 1,
          targetId: 'help:101',
        });
        expect(eventKey).toBeTruthy();

        const postEvent = async (opts: {
          userId: string;
          taskId: string;
          msgType?: string;
          event?: string;
        }): Promise<{ status: number; body: string }> => {
          const fields: Record<string, string> = {
            ToUserName: corpId,
            FromUserName: opts.userId,
            CreateTime: timestamp,
            MsgType: opts.msgType ?? 'event',
            Event: opts.event ?? 'template_card_event',
            EventKey: eventKey!,
            TaskId: opts.taskId,
            AgentID: '1000002',
          };
          const plaintext = `<xml>${Object.entries(fields)
            .map(([key, value]) => `<${key}><![CDATA[${value}]]></${key}>`)
            .join('')}</xml>`;
          const encrypted = encryptWeComMessage(aesKey, corpId, plaintext);
          nonceSeq += 1;
          const nonce = `nonce-live-${nonceSeq}`;
          const postUrl = new URL(callbackUrl);
          postUrl.searchParams.set('msg_signature', sign(nonce, encrypted));
          postUrl.searchParams.set('timestamp', timestamp);
          postUrl.searchParams.set('nonce', nonce);
          const res = await fetch(postUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/xml; charset=utf-8' },
            body: `<xml><ToUserName><![CDATA[${corpId}]]></ToUserName><Encrypt><![CDATA[${encrypted}]]></Encrypt></xml>`,
          });
          return { status: res.status, body: await res.text() };
        };
        const intentCalls = () => core.calls.filter(
          (call) => call.method === 'POST' && call.path === '/api/v1/intents',
        );

        // 2. Owner approval: POST -> 200 success and exactly one scoped Core intent.
        expect(await postEvent({ userId: 'wx-owner', taskId: 'task-live-1' }))
          .toEqual({ status: 200, body: 'success' });
        expect(intentCalls()).toHaveLength(1);
        expect(intentCalls()[0]).toMatchObject({
          query: { project: 'proj-alpha' },
          authorization: 'Bearer tok-wecom-owner',
          status: 200,
          body: {
            intent_type: 'resolve_help_request',
            expected_revision: 1,
            payload: { help_id: 'help:101', decision: 'approve' },
          },
        });
        const ownerNote = (intentCalls()[0]!.body.payload as Record<string, unknown>).note;
        expect(typeof ownerNote).toBe('string');
        expect((ownerNote as string).trim().length).toBeGreaterThan(0);

        // 3. Replay of the same event (same TaskId/FromUserName/AgentID) is deduped.
        expect(await postEvent({ userId: 'wx-owner', taskId: 'task-live-1' }))
          .toEqual({ status: 200, body: 'success' });
        expect(intentCalls()).toHaveLength(1);

        // 4. RBAC + revoked owner device -> 403 with zero intents.
        for (const [userId, taskId] of [
          ['wx-op', 'task-live-op'],
          ['wx-view', 'task-live-view'],
          ['wx-revoked', 'task-live-revoked'],
        ] as const) {
          const denied = await postEvent({ userId, taskId });
          expect(denied, userId).toEqual({ status: 403, body: 'forbidden' });
        }
        expect(intentCalls()).toHaveLength(1);

        // 5. Wrong MsgType / Event is rejected with zero intents.
        // NOTE: the production WeComCallbackHandler fails closed with 403 here.
        for (const wrong of [
          { userId: 'wx-owner', taskId: 'task-live-text', msgType: 'text', event: 'template_card_event' },
          { userId: 'wx-owner', taskId: 'task-live-click', msgType: 'event', event: 'click' },
        ]) {
          const rejected = await postEvent(wrong);
          expect(rejected, wrong.taskId).toEqual({ status: 403, body: 'forbidden' });
        }
        expect(intentCalls()).toHaveLength(1);

        // 6. Retryable Core 503 -> callback 503 without commit; same event retry succeeds.
        core.setNextIntentStatus(503);
        expect(await postEvent({ userId: 'wx-owner', taskId: 'task-live-retry' }))
          .toEqual({ status: 503, body: 'retry_later' });
        expect(intentCalls()).toHaveLength(2);
        expect(intentCalls()[1]!.status).toBe(503);
        expect(await postEvent({ userId: 'wx-owner', taskId: 'task-live-retry' }))
          .toEqual({ status: 200, body: 'success' });
        const retried = intentCalls();
        expect(retried).toHaveLength(3);
        expect(retried.map((call) => call.status)).toEqual([200, 503, 200]);
        expect(retried[2]).toMatchObject({
          query: { project: 'proj-alpha' },
          authorization: 'Bearer tok-wecom-owner',
          body: { expected_revision: 1, payload: { help_id: 'help:101', decision: 'approve' } },
        });
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    45_000,
  );

  test('ResourceBag.dispose isolates cleanup errors and preserves primary error', async () => {
    const firstCleanupError = new Error('cleanup-first-failed');
    const secondCleanupError = new Error('cleanup-second-failed');
    const makeBag = () => {
      const bag = new ResourceBag();
      const order: string[] = [];
      bag.add(() => { order.push('first'); throw firstCleanupError; });
      bag.add(() => { order.push('second'); throw secondCleanupError; });
      return { bag, order };
    };

    // Successful execution: dispose() and dispose(null) both isolate both cleanup errors.
    for (const original of [undefined, null]) {
      const { bag, order } = makeBag();
      let caught: unknown;
      try {
        await bag.dispose(original);
      } catch (err) {
        caught = err;
      }
      expect(order).toEqual(['second', 'first']);
      expect(caught).toBeInstanceOf(AggregateError);
      expect((caught as AggregateError).errors).toEqual([secondCleanupError, firstCleanupError]);
      expect((caught as Error).message).toBe('Resource cleanup failed');
    }

    // Failed execution: primary error is preserved and both cleanup errors are attached.
    const primaryErr = new Error('primary-failure');
    const { bag, order } = makeBag();
    let caught: unknown;
    try {
      await bag.dispose(primaryErr);
    } catch (err) {
      caught = err;
    }
    expect(order).toEqual(['second', 'first']);
    expect(caught).toBeUndefined();
    expect((primaryErr as Error & { cleanupErrors?: unknown[] }).cleanupErrors)
      .toEqual([secondCleanupError, firstCleanupError]);
  });
});

interface S7CoreState {
  projects: Array<{
    project_id: string;
    display_name: string;
    mode: string;
    healthy: boolean;
    is_primary: boolean;
    target_root: string;
    config_path: string;
  }>;
  feed404: boolean;
  scopedInbox: boolean;
}

interface S7LoopbackCore {
  url: string;
  state: S7CoreState;
  calls: CoreCall[];
  close(): Promise<void>;
}

const S7_SECRET_TITLE = 'S7-SECRET-HELP-TITLE';
const S7_SECRET_QUESTION = 'S7-SECRET-HELP-QUESTION';
const S7_SECRET_PROMPT = 'S7-SECRET-TURN-PROMPT';
const S7_SECRET_DIGEST = 'S7-SECRET-APPROVAL-DIGEST';
const S7_SECRET_CWD = '/private/secret/cwd';
const S7_OWNER_ACTOR_ID = 'core-owner-actor-99';

async function startS7LoopbackCore(hostId: string): Promise<S7LoopbackCore> {
  const calls: CoreCall[] = [];
  const state: S7CoreState = {
    projects: [
      {
        project_id: 'proj-alpha',
        display_name: 'Alpha Project',
        mode: 'active',
        healthy: true,
        is_primary: true,
        target_root: '/secret/root/alpha',
        config_path: '/secret/root/alpha/synodx.json',
      },
      {
        project_id: 'proj-beta',
        display_name: 'Beta Project',
        mode: 'active',
        healthy: true,
        is_primary: false,
        target_root: '/secret/root/beta',
        config_path: '/secret/root/beta/synodx.json',
      },
      {
        project_id: 'proj-gamma',
        display_name: 'Gamma Project',
        mode: 'observe',
        healthy: true,
        is_primary: false,
        target_root: '/secret/root/gamma',
        config_path: '/secret/root/gamma/synodx.json',
      },
    ],
    feed404: false,
    scopedInbox: true,
  };
  const server = http.createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const query = Object.fromEntries(url.searchParams.entries());
      let body: Record<string, unknown> = {};
      if (req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
        }
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf-8')) as Record<string, unknown>;
        } catch {
          body = {};
        }
      }
      const requestedProject = query.project || 'proj-alpha';
      let status = 200;
      let payload: unknown = { ok: true };
      if (req.method === 'GET' && url.pathname === '/api/v1/projects') {
        payload = {
          ok: true,
          schema: 'synodx-projects-list/2',
          revision: 7,
          generated_at: '2026-12-28T00:00:00Z',
          project_scope: {
            mode: 'all',
            project_ids: state.projects.map((p) => p.project_id),
            restricted: false,
          },
          viewer_redacted: false,
          data: {
            projects: state.projects,
            total: state.projects.length,
            active_project_id: state.projects[0]?.project_id ?? null,
          },
          empty_state: state.projects.length === 0 ? { code: 'no_visible_projects' } : null,
        };
      } else if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
        if (state.feed404) {
          status = 404;
          payload = { error: 'not_found' };
        } else {
          payload = {
            schema: MOBILE_FEED_SCHEMA,
            host_id: hostId,
            project_id: requestedProject,
            dispatch_state: 'awaiting_owner',
            inbox_revision: 4,
            pending_approvals: [
              {
                id: 'help:s7-1',
                kind: 'help_request',
                title: S7_SECRET_TITLE,
                summary: S7_SECRET_QUESTION,
                status: 'open',
                expected_revision: 4,
                created_at: 1760000100,
              },
              {
                id: 'turn:s7-2',
                kind: 'turn_approval',
                title: S7_SECRET_PROMPT,
                summary: S7_SECRET_PROMPT,
                status: 'awaiting_approval',
                approval_digest: S7_SECRET_DIGEST,
                created_at: 1760000200,
              },
            ],
            active_tasks: [
              {
                id: 'turn:s7-active',
                title: S7_SECRET_PROMPT,
                stage: 'work',
                status: 'running',
              },
            ],
            latest_cursor: 'ep-s7:4',
          };
        }
      } else if (req.method === 'GET' && url.pathname === '/api/v1/turns') {
        const turnRow = {
          turn_id: 'turn:s7-1',
          project_id: requestedProject,
          session_id: 'sess-s7-1',
          status: 'running',
          mode: 'ask',
          created_at: 1760000100,
          started_at: 1760000101,
          finished_at: null,
          updated_at: 1760000102,
          approval_required: false,
          cancel_requested: false,
          paused_deferred: false,
          duration_ms: 42,
          exit_code: null,
          prompt: S7_SECRET_PROMPT,
          output: 'SECRET-TURN-OUTPUT',
          cwd: S7_SECRET_CWD,
          created_actor_id: S7_OWNER_ACTOR_ID,
        };
        payload = {
          turns: [turnRow],
          pending_approvals: [{ ...turnRow, turn_id: 'turn:s7-2', status: 'awaiting_approval', approval_required: true }],
          total_turns: 2,
          has_more: false,
          actor_id: S7_OWNER_ACTOR_ID,
          actor_verifiable: true,
          has_unreadable_turns: false,
          key_lookup: {
            'k-1': turnRow,
            'k-missing': null,
            'k-unverifiable': 'unverifiable',
          },
          key_lookup_truncated: false,
          bridge: {
            running: true,
            active_turn_id: 'turn:s7-1',
            processed_count: 3,
            executors_configured: true,
            cwd: S7_SECRET_CWD,
            pid: 99999,
            token: 'secret-bridge-token',
          },
        };
      } else if (req.method === 'GET' && url.pathname === '/api/v1/inbox') {
        payload = {
          ...(state.scopedInbox ? { project_id: requestedProject } : {}),
          dispatch_state: 'awaiting_owner',
          inbox_revision: 4,
          help_requests: [
            {
              help_id: 'help:s7-1',
              ...(state.scopedInbox ? { project_id: requestedProject } : {}),
              status: 'open',
              title: S7_SECRET_TITLE,
              question: S7_SECRET_QUESTION,
              created_at: 1760000100,
              updated_at: 1760000105,
            },
          ],
        };
      } else if (req.method === 'POST' && (url.pathname === '/api/v1/intents' || url.pathname === '/api/v1/turns')) {
        payload = { ok: true, project_id: requestedProject };
      } else {
        status = 404;
        payload = { error: 'not_found' };
      }
      calls.push({
        method: req.method ?? 'GET',
        path: url.pathname,
        query,
        authorization: String(req.headers.authorization ?? ''),
        body,
        status,
      });
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500).end('{}');
      else res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    state,
    calls,
    close: () => new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    }),
  };
}

function mintLegacyV010Ticket(secret: string, params: {
  hostId: string;
  deviceId: string;
  role: 'owner' | 'operator' | 'viewer';
  exp: number;
}): string {
  // Frozen v0.1.0 ticket format: strictly omits `iat` and `key_epoch`.
  const payload = {
    v: 1,
    host_id: params.hostId,
    device_id: params.deviceId,
    role: params.role,
    exp: params.exp,
  };
  const payloadB64 = toBase64Url(Buffer.from(JSON.stringify(payload), 'utf-8'));
  const sig = createHmac('sha256', Buffer.from(secret, 'utf-8')).update(payloadB64).digest();
  return `${payloadB64}.${toBase64Url(sig)}`;
}

async function expectWsUpgradeRejected(url: string, headers?: Record<string, string>): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const ws = new WebSocket(url, headers ? { headers } : undefined);
    const timer = setTimeout(() => {
      ws.terminate();
      reject(new Error('ws_upgrade_reject_timeout'));
    }, 5000);
    ws.once('unexpected-response', (_req, res) => {
      clearTimeout(timer);
      ws.terminate();
      resolve(res.statusCode ?? 0);
    });
    ws.once('open', () => {
      clearTimeout(timer);
      ws.terminate();
      reject(new Error('ws_upgrade_unexpectedly_succeeded'));
    });
    ws.once('error', () => {
      // Handled by unexpected-response.
    });
  });
}

describe('S7 live-stack E2E: key rotation, dual-secret rollover, team RBAC & v0.1.0 compatibility', () => {
  it(
    '1. host key rotation keep-devices (rotation_proof, 4004, ack, replay reject), --revoke-all (4003), and crash recovery',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-hostrot-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startLoopbackCore({
          hostId: HOST_ID, projectId: PROJECT_ID, approvalId: APPROVAL_ID,
        });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const keysA = await generateX25519KeyPair();
        const keysB = await generateX25519KeyPair();
        const pairA = await pairViaCli({
          relayWsUrl: bound.wsUrl, stateDir, hostId: HOST_ID,
          deviceId: 'mob-rot-a', clientPublicKey: keysA.publicKey, role: 'owner',
        });
        const pairB = await pairViaCli({
          relayWsUrl: bound.wsUrl, stateDir, hostId: HOST_ID,
          deviceId: 'mob-rot-b', clientPublicKey: keysB.publicKey, role: 'operator',
        });

        const coordinator = new WebPushSubscriptionCoordinator(stateDir);
        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          relayTicketSecret: TICKET_SECRET,
          localSynodxUrl: core.url,
          store,
          webPushCoordinator: coordinator,
          webPushAllowLoopbackEndpoint: true,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();
        await waitUntil(() => relay.stats().onlineHosts === 1, 5000, 's7_hostrot_online_timeout');

        const clientA1 = await connectE2eeClient(bag, { bundle: pairA.bundle, clientKeys: keysA });
        const clientB1 = await connectE2eeClient(bag, { bundle: pairB.bundle, clientKeys: keysB });
        expect((await rpcRoundTrip(clientA1, feedRpc('rot-a-1'))).status).toBe(200);
        expect((await rpcRoundTrip(clientB1, feedRpc('rot-b-1'))).status).toBe(200);
        expect(relay.metrics().buffered_bytes).toBeGreaterThan(0);

        // Register a WebPush subscription at epoch 1 for mob-rot-a via coordinator.
        const rotP256dh = randomBytes(65);
        rotP256dh[0] = 0x04;
        const rotSubRes = await coordinator.upsertSubscription(
          { deviceId: 'mob-rot-a', clientPublicKey: keysA.publicKey, keyEpoch: 1 },
          {
            endpoint: 'http://127.0.0.1:9999/push/rot-a',
            keys: { p256dh: toBase64Url(rotP256dh), auth: toBase64Url(randomBytes(16)) },
          },
          async () => ({ ok: true, state: store.snapshot() }),
        );
        expect(rotSubRes.ok).toBe(true);

        // Keep-devices host key rotation via CLI.
        const rotRes = await runBridgeCliCommand([
          'rotate-host-key',
          '--state-dir', stateDir,
          '--host-id', HOST_ID,
          '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(rotRes.exitCode, rotRes.stderr).toBe(0);
        const rotOut = JSON.parse(rotRes.stdout) as {
          ok: boolean;
          previous_host_pubkey: string;
          host_pubkey: string;
          previous_host_key_epoch: number;
          host_key_epoch: number;
          rotated_devices: string[];
          bundles: Array<{
            device_id: string;
            key_epoch: number;
            host_key_epoch: number;
            previous_host_pubkey: string;
            rotation_proof: string;
            pairing_fragment: string;
          }>;
        };
        expect(rotOut.ok).toBe(true);
        expect(rotOut.previous_host_key_epoch).toBe(1);
        expect(rotOut.host_key_epoch).toBe(2);
        expect(rotOut.host_pubkey).not.toBe(rotOut.previous_host_pubkey);
        expect(rotOut.rotated_devices.sort()).toEqual(['mob-rot-a', 'mob-rot-b']);
        expect(rotOut.bundles).toHaveLength(2);

        const bundleA2 = parsePairingInput(
          rotOut.bundles.find((b) => b.device_id === 'mob-rot-a')!.pairing_fragment,
        );
        const bundleB2 = parsePairingInput(
          rotOut.bundles.find((b) => b.device_id === 'mob-rot-b')!.pairing_fragment,
        );
        expect(bundleA2.ok && bundleB2.ok).toBe(true);
        if (!bundleA2.ok || !bundleB2.ok) throw new Error('rotated_bundle_parse_failed');
        expect(bundleA2.bundle.key_epoch).toBe(2);
        expect(bundleB2.bundle.key_epoch).toBe(2);
        expect(await verifyHostRotationProof({
          bundle: bundleA2.bundle,
          clientPrivateKeyPkcs8: keysA.privateKeyPkcs8,
          previousHostPubkey: pairA.bundle.host_pubkey,
        })).toBe(true);
        expect(await verifyHostRotationProof({
          bundle: bundleB2.bundle,
          clientPrivateKeyPkcs8: keysB.privateKeyPkcs8,
          previousHostPubkey: pairB.bundle.host_pubkey,
        })).toBe(true);

        // Trigger Bridge reconcile -> Relay sends 4004 key_rotation_required & revoke_channel_ack.
        const closeA1 = clientA1.waitClose();
        const closeB1 = clientB1.waitClose();
        await bridge.reconcileState();
        expect(await closeA1).toEqual({ code: 4004, reason: 'key_rotation_required' });
        expect(await closeB1).toEqual({ code: 4004, reason: 'key_rotation_required' });
        expect(relay.metrics().counters.rotated_channels).toBeGreaterThanOrEqual(2);

        // revoke_channel_ack cleared persisted pendingChannelResets in bridge-state.json.
        await waitUntil(() => {
          const persisted = JSON.parse(readFileSync(path.join(stateDir, 'bridge-state.json'), 'utf-8')) as {
            pendingChannelResets?: Record<string, unknown>;
          };
          return Object.keys(persisted.pendingChannelResets ?? {}).length === 0;
        }, 5000, 's7_pending_resets_ack_clear_timeout');
        expect(relay.metrics().buffered_bytes).toBe(0);

        // Old-epoch frame replay from epoch-1 client after rotation is rejected by Bridge (zero Core calls, zero reply).
        const callsBeforeReplay = core.calls.length;
        const replayClient = await connectE2eeClient(bag, { bundle: pairA.bundle, clientKeys: keysA });
        await replayClient.sendRpc(feedRpc('rot-a-replay'));
        await new Promise((resolve) => setTimeout(resolve, 150));
        expect(core.calls.length).toBe(callsBeforeReplay);
        expect(replayClient.receivedSeqs).toEqual([]);
        const replayCloseDone = replayClient.waitClose();
        replayClient.ws.close();
        await replayCloseDone;

        // Connect rotated epoch-2 client -> succeeds E2EE RPC.
        const clientA2 = await connectE2eeClient(bag, { bundle: bundleA2.bundle, clientKeys: keysA });
        expect((await rpcRoundTrip(clientA2, feedRpc('rot-a-2'))).status).toBe(200);

        // Stale epoch-1 reconnect while epoch-2 is active is rejected with HTTP 401.
        const staleUrl = new URL(pairA.bundle.relay_ws_url);
        staleUrl.searchParams.set('role', 'client');
        staleUrl.searchParams.set('host_id', HOST_ID);
        staleUrl.searchParams.set('device_id', 'mob-rot-a');
        staleUrl.searchParams.set('ticket', pairA.bundle.relay_ticket);
        expect(await expectWsUpgradeRejected(staleUrl.toString())).toBe(401);

        // Run --revoke-all host rotation while epoch-2 is active -> 4003 channel_revoked.
        const revokeAllRes = await runBridgeCliCommand([
          'rotate-host-key', '--revoke-all',
          '--state-dir', stateDir, '--host-id', HOST_ID,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(revokeAllRes.exitCode, revokeAllRes.stderr).toBe(0);
        const revokeAllOut = JSON.parse(revokeAllRes.stdout) as {
          ok: boolean;
          revoked_all: boolean;
          host_key_epoch: number;
          bundles: unknown[];
        };
        expect(revokeAllOut).toMatchObject({ ok: true, revoked_all: true, host_key_epoch: 3, bundles: [] });
        const closeRevokeAll = clientA2.waitClose();
        await bridge.reconcileState();
        expect(await closeRevokeAll).toEqual({ code: 4003, reason: 'channel_revoked' });

        // ---- Crash recovery: persisted pendingChannelResets & pendingWebPushPurges completed on restart ----
        const crashDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-crash-'));
        bag.add(() => rmSync(crashDir, { recursive: true, force: true }));
        const crashKeys = await generateX25519KeyPair();
        const crashPair = await pairViaCli({
          relayWsUrl: bound.wsUrl, stateDir: crashDir, hostId: 'host-crash',
          deviceId: 'mob-crash-1', clientPublicKey: crashKeys.publicKey,
        });
        const crashStoreBefore = await HostBridgeStore.openExisting(crashDir, 'host-crash');
        const crashCoord = new WebPushSubscriptionCoordinator(crashDir);
        const crashP256dh = randomBytes(65);
        crashP256dh[0] = 0x04;
        const crashSubRes = await crashCoord.upsertSubscription(
          { deviceId: 'mob-crash-1', clientPublicKey: crashKeys.publicKey, keyEpoch: 1 },
          {
            endpoint: 'http://127.0.0.1:9999/push/crash-1',
            keys: { p256dh: toBase64Url(crashP256dh), auth: toBase64Url(randomBytes(16)) },
          },
          async () => ({ ok: true, state: crashStoreBefore.snapshot() }),
        );
        expect(crashSubRes.ok).toBe(true);
        // Simulate rotation persisted right before crash (Bridge stopped before flushing resets/purges).
        await crashStoreBefore.rotateHostKeyAsync({ revokeAllDevices: false });
        const persistedBeforeRestart = JSON.parse(
          readFileSync(path.join(crashDir, 'bridge-state.json'), 'utf-8'),
        ) as {
          pendingChannelResets?: Record<string, unknown>;
          pendingWebPushPurges?: Record<string, number>;
        };
        expect(persistedBeforeRestart.pendingChannelResets?.['mob-crash-1']).toBeDefined();
        expect(persistedBeforeRestart.pendingWebPushPurges?.['mob-crash-1']).toBe(1);

        // Old-epoch client connected to Relay before Bridge restarts.
        const staleCrashClient = await connectE2eeClient(bag, {
          bundle: crashPair.bundle, clientKeys: crashKeys,
        });
        const crashClose = staleCrashClient.waitClose();

        // Restart fresh Bridge from crashDir -> reconciles persisted resets & WebPush purges automatically.
        const crashStoreAfter = await HostBridgeStore.openExisting(crashDir, 'host-crash');
        const crashBridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store: crashStoreAfter,
          webPushCoordinator: crashCoord,
          webPushAllowLoopbackEndpoint: true,
          pingIntervalMs: 60_000,
        });
        bag.add(() => crashBridge.stop());
        await crashBridge.start();

        expect(await crashClose).toEqual({ code: 4004, reason: 'key_rotation_required' });
        await waitUntil(() => {
          const persisted = JSON.parse(
            readFileSync(path.join(crashDir, 'bridge-state.json'), 'utf-8'),
          ) as {
            pendingChannelResets?: Record<string, unknown>;
            pendingWebPushPurges?: Record<string, number>;
          };
          const subs = JSON.parse(
            readFileSync(path.join(crashDir, 'webpush-subscriptions.json'), 'utf-8'),
          ) as { subscriptions: unknown[] };
          return (
            Object.keys(persisted.pendingChannelResets ?? {}).length === 0 &&
            Object.keys(persisted.pendingWebPushPurges ?? {}).length === 0 &&
            subs.subscriptions.length === 0
          );
        }, 5000, 's7_crash_recovery_flush_timeout');
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    45_000,
  );

  it(
    '2. single-device rotation isolation: rotating device A does not disrupt device B and rejects stale-epoch 401',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-devrot-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startLoopbackCore({
          hostId: HOST_ID, projectId: PROJECT_ID, approvalId: APPROVAL_ID,
        });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const keysA = await generateX25519KeyPair();
        const keysB = await generateX25519KeyPair();
        const pairA = await pairViaCli({
          relayWsUrl: bound.wsUrl, stateDir, hostId: HOST_ID,
          deviceId: 'mob-iso-a', clientPublicKey: keysA.publicKey,
        });
        const pairB = await pairViaCli({
          relayWsUrl: bound.wsUrl, stateDir, hostId: HOST_ID,
          deviceId: 'mob-iso-b', clientPublicKey: keysB.publicKey,
        });

        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const clientA1 = await connectE2eeClient(bag, { bundle: pairA.bundle, clientKeys: keysA });
        const clientB = await connectE2eeClient(bag, { bundle: pairB.bundle, clientKeys: keysB });
        expect((await rpcRoundTrip(clientA1, feedRpc('iso-a-1'))).status).toBe(200);
        expect((await rpcRoundTrip(clientB, feedRpc('iso-b-1'))).status).toBe(200);

        // Rotate ONLY device A via CLI (`epoch_advance`).
        const rotA = await runBridgeCliCommand([
          'rotate-device-key',
          '--device-id', 'mob-iso-a',
          '--state-dir', stateDir,
          '--host-id', HOST_ID,
          '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(rotA.exitCode, rotA.stderr).toBe(0);
        const rotAOut = JSON.parse(rotA.stdout) as {
          ok: boolean;
          mode: string;
          key_epoch: number;
          pairing_fragment: string;
        };
        expect(rotAOut).toMatchObject({ ok: true, mode: 'epoch_advance', key_epoch: 2 });
        const parsedA2 = parsePairingInput(rotAOut.pairing_fragment);
        if (!parsedA2.ok) throw new Error(parsedA2.error);

        const closeA1 = clientA1.waitClose();
        await bridge.reconcileState();
        expect(await closeA1).toEqual({ code: 4004, reason: 'key_rotation_required' });

        // Device B MUST remain open and undisrupted with monotonic seqs.
        expect(clientB.ws.readyState).toBe(WebSocket.OPEN);
        expect(clientB.controls.some((c) => c.type === 'revoke_channel')).toBe(false);
        expect((await rpcRoundTrip(clientB, feedRpc('iso-b-2'))).status).toBe(200);
        expect(clientB.sentSeqs).toEqual([1, 2]);
        expect(clientB.receivedSeqs).toEqual([1, 2]);

        // Device A reconnects at epoch 2; stale epoch-1 reconnect rejected HTTP 401.
        const clientA2 = await connectE2eeClient(bag, { bundle: parsedA2.bundle, clientKeys: keysA });
        expect((await rpcRoundTrip(clientA2, feedRpc('iso-a-2'))).status).toBe(200);
        const staleUrl = new URL(pairA.bundle.relay_ws_url);
        staleUrl.searchParams.set('role', 'client');
        staleUrl.searchParams.set('host_id', HOST_ID);
        staleUrl.searchParams.set('device_id', 'mob-iso-a');
        staleUrl.searchParams.set('ticket', pairA.bundle.relay_ticket);
        expect(await expectWsUpgradeRejected(staleUrl.toString())).toBe(401);
        expect(clientA2.ws.readyState).toBe(WebSocket.OPEN);
        expect((await rpcRoundTrip(clientA2, feedRpc('iso-a-3'))).status).toBe(200);
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    30_000,
  );

  it(
    '3. 4-phase Relay dual-secret rollover (Stage -> Cutover -> Overlap with prev_* metrics -> Retire)',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const HOST_SECRET_OLD = 's7-rollover-host-secret-old-16';
        const HOST_SECRET_NEW = 's7-rollover-host-secret-new-16';
        const TICKET_SECRET_OLD = 's7-rollover-ticket-secret-old-16';
        const TICKET_SECRET_NEW = 's7-rollover-ticket-secret-new-16';

        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-rollover-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startLoopbackCore({
          hostId: HOST_ID, projectId: PROJECT_ID, approvalId: APPROVAL_ID,
        });
        bag.add(() => core.close());

        // Phase 1 (Stage): primary = OLD, previous = NEW.
        const relayStage = createBlindRelayServer({
          hostSecret: HOST_SECRET_OLD,
          previousHostSecret: HOST_SECRET_NEW,
          ticketSecret: TICKET_SECRET_OLD,
          previousTicketSecret: TICKET_SECRET_NEW,
        });
        const bound = await relayStage.listen(0, '127.0.0.1');
        const port = bound.port;
        bag.add(() => relayStage.close({ drainTimeoutMs: 50 }));

        const clientKeys = await generateX25519KeyPair();
        const pairOldRes = await runBridgeCliCommand([
          'pair', '--device-id', 'mob-roll-1', '--client-pubkey', clientKeys.publicKey,
          '--role', 'owner', '--device-token', DEVICE_TOKEN,
          '--relay-ws-url', bound.wsUrl, '--state-dir', stateDir, '--host-id', HOST_ID,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET_OLD });
        expect(pairOldRes.exitCode).toBe(0);
        const parsedOld = parsePairingInput(
          (JSON.parse(pairOldRes.stdout) as { pairing_fragment: string }).pairing_fragment,
        );
        if (!parsedOld.ok) throw new Error(parsedOld.error);

        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridgeOld = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET_OLD,
          relayTicketSecret: TICKET_SECRET_OLD,
          localSynodxUrl: core.url,
          store,
          pingIntervalMs: 60_000,
          initialBackoffMs: 40,
          maxBackoffMs: 120,
        });
        bag.add(() => bridgeOld.stop());
        await bridgeOld.start();

        const clientStage = await connectE2eeClient(bag, { bundle: parsedOld.bundle, clientKeys });
        expect((await rpcRoundTrip(clientStage, feedRpc('roll-stage-1'))).status).toBe(200);
        expect(relayStage.metrics().counters.prev_host_secret_auths).toBe(0);
        expect(relayStage.metrics().counters.prev_ticket_secret_auths).toBe(0);

        // Phase 2 (Cutover): Relay flips to primary = NEW, previous = OLD.
        const stageClose = clientStage.waitClose();
        await relayStage.close({ drainTimeoutMs: 100 });
        expect((await stageClose).code).toBe(1001);

        const relayCutover = createBlindRelayServer({
          hostSecret: HOST_SECRET_NEW,
          previousHostSecret: HOST_SECRET_OLD,
          ticketSecret: TICKET_SECRET_NEW,
          previousTicketSecret: TICKET_SECRET_OLD,
        });
        await relayCutover.listen(port, '127.0.0.1');
        bag.add(() => relayCutover.close({ drainTimeoutMs: 50 }));

        // Existing OLD Bridge auto-reconnects via previousHostSecret; OLD ticket connects via previousTicketSecret.
        await waitUntil(() => relayCutover.stats().onlineHosts === 1, 5000, 's7_cutover_bridge_reconnect_timeout');
        const clientCutover = await connectE2eeClient(bag, {
          bundle: parsedOld.bundle,
          clientKeys,
          initialSendSeq: clientStage.session.currentSendSeq,
          initialLastRecvSeq: clientStage.session.currentLastRecvSeq,
        });
        expect((await rpcRoundTrip(clientCutover, feedRpc('roll-cutover-1'))).status).toBe(200);
        expect(relayCutover.metrics().counters.prev_host_secret_auths).toBeGreaterThanOrEqual(1);
        expect(relayCutover.metrics().counters.prev_ticket_secret_auths).toBeGreaterThanOrEqual(1);

        // Phase 3 (Overlap): Bridge upgrades to NEW secrets and renews client ticket in-band.
        await bridgeOld.stop();
        const storeOverlap = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridgeNew = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET_NEW,
          relayTicketSecret: TICKET_SECRET_NEW,
          localSynodxUrl: core.url,
          store: storeOverlap,
          pingIntervalMs: 60_000,
          initialBackoffMs: 40,
          maxBackoffMs: 120,
        });
        bag.add(() => bridgeNew.stop());
        await bridgeNew.start();

        const prevHostAuthsBeforeNew = relayCutover.metrics().counters.prev_host_secret_auths;
        const renewRes = await rpcRoundTrip(clientCutover, {
          schema: RPC_SCHEMA,
          kind: 'req',
          req_id: 'roll-renew-1',
          method: 'POST',
          path: REMOTE_TICKET_RENEW_PATH,
          body: {},
        });
        expect(renewRes.status).toBe(200);
        const renewedTicket = (renewRes.body as { relay_ticket: string }).relay_ticket;
        expect(typeof renewedTicket).toBe('string');
        expect(renewedTicket).not.toBe(parsedOld.bundle.relay_ticket);
        expect(relayCutover.metrics().counters.prev_host_secret_auths).toBe(prevHostAuthsBeforeNew);

        // Phase 4 (Retire): Relay restarts with ONLY NEW primary secrets.
        const cutoverClose = clientCutover.waitClose();
        await relayCutover.close({ drainTimeoutMs: 100 });
        expect((await cutoverClose).code).toBe(1001);

        const relayRetire = createBlindRelayServer({
          hostSecret: HOST_SECRET_NEW,
          ticketSecret: TICKET_SECRET_NEW,
        });
        await relayRetire.listen(port, '127.0.0.1');
        bag.add(() => relayRetire.close({ drainTimeoutMs: 50 }));
        await waitUntil(() => relayRetire.stats().onlineHosts === 1, 5000, 's7_retire_bridge_reconnect_timeout');

        // Renewed ticket succeeds on retired Relay.
        const renewedBundle: PairingBundleV1 = { ...parsedOld.bundle, relay_ticket: renewedTicket };
        const clientRetire = await connectE2eeClient(bag, {
          bundle: renewedBundle,
          clientKeys,
          initialSendSeq: clientCutover.session.currentSendSeq,
          initialLastRecvSeq: clientCutover.session.currentLastRecvSeq,
        });
        expect((await rpcRoundTrip(clientRetire, feedRpc('roll-retire-1'))).status).toBe(200);

        // Old ticket and old host secret are both rejected HTTP 401.
        const oldClientUrl = new URL(bound.wsUrl);
        oldClientUrl.searchParams.set('role', 'client');
        oldClientUrl.searchParams.set('host_id', HOST_ID);
        oldClientUrl.searchParams.set('device_id', 'mob-roll-1');
        oldClientUrl.searchParams.set('ticket', parsedOld.bundle.relay_ticket);
        expect(await expectWsUpgradeRejected(oldClientUrl.toString())).toBe(401);

        const oldHostUrl = new URL(bound.wsUrl);
        oldHostUrl.searchParams.set('role', 'host');
        oldHostUrl.searchParams.set('host_id', HOST_ID);
        expect(await expectWsUpgradeRejected(oldHostUrl.toString(), {
          'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET_OLD}`,
        })).toBe(401);
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    45_000,
  );

  it(
    '4. team allowedProjects RBAC, unconditional /projects filter, Core-parity viewer allowlists, scoped/unscoped /inbox & 4003',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-rbac-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startS7LoopbackCore(HOST_ID);
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const keys = await generateX25519KeyPair();
        const pairRes = await runBridgeCliCommand([
          'pair',
          '--device-id', 'mob-rbac-1',
          '--client-pubkey', keys.publicKey,
          '--role', 'operator',
          '--allowed-projects', 'proj-alpha,proj-beta',
          '--device-token', DEVICE_TOKEN,
          '--relay-ws-url', bound.wsUrl,
          '--state-dir', stateDir,
          '--host-id', HOST_ID,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(pairRes.exitCode, pairRes.stderr).toBe(0);
        const parsed = parsePairingInput(
          (JSON.parse(pairRes.stdout) as { pairing_fragment: string }).pairing_fragment,
        );
        if (!parsed.ok) throw new Error(parsed.error);

        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          relayTicketSecret: TICKET_SECRET,
          localSynodxUrl: core.url,
          store,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const client = await connectE2eeClient(bag, { bundle: parsed.bundle, clientKeys: keys });

        // Deny-by-default unknown route -> 403 rpc_route_not_allowed.
        const unknownRes = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-unk', method: 'GET', path: '/api/v1/secret-debug',
        });
        expect(unknownRes).toMatchObject({ status: 403, body: { error: 'rpc_route_not_allowed' } });

        // Initial restriction: /projects unconditionally filtered to [proj-alpha, proj-beta].
        const projInit = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-proj-1', method: 'GET', path: '/api/v1/projects',
        });
        expect(projInit.status).toBe(200);
        expect(projInit.body).toMatchObject({
          ok: true,
          schema: 'synodx-projects-list/2',
          project_scope: { mode: 'all', project_ids: ['proj-alpha', 'proj-beta'], restricted: true },
          data: { total: 2, active_project_id: 'proj-alpha' },
        });
        // Allowed project succeeds; disallowed & missing project fail-closed 403.
        expect((await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-feed-ok', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-alpha' },
        })).status).toBe(200);
        expect((await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-feed-deny', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-gamma' },
        }))).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });
        expect((await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-feed-noproj', method: 'GET',
          path: '/api/v1/mobile/feed',
        }))).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });

        // Scoped /inbox & 404-fallback aggregate feed succeed when Core emits inbox.project_id.
        core.state.scopedInbox = true;
        expect((await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-inbox-scoped', method: 'GET',
          path: '/api/v1/inbox', query: { project: 'proj-alpha' },
        })).status).toBe(200);
        core.state.feed404 = true;
        const fallbackOk = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-fb-scoped', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-alpha' },
        });
        expect(fallbackOk.status).toBe(200);
        expect((fallbackOk.body as { project_id: string }).project_id).toBe('proj-alpha');

        // Unscoped /inbox (real Core omits project_id) -> fail-closed 403 project_scope_forbidden!
        core.state.scopedInbox = false;
        expect(await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-inbox-unscoped', method: 'GET',
          path: '/api/v1/inbox', query: { project: 'proj-alpha' },
        })).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });
        expect(await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-fb-unscoped', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-alpha' },
        })).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });
        core.state.feed404 = false;
        core.state.scopedInbox = true;

        // Narrowing scope: [proj-alpha, proj-beta] -> [proj-beta].
        const narrowRes = await runBridgeCliCommand([
          'update-device', '--device-id', 'mob-rbac-1', '--allowed-projects', 'proj-beta',
          '--state-dir', stateDir, '--host-id', HOST_ID,
        ], process.env);
        expect(narrowRes.exitCode, narrowRes.stderr).toBe(0);
        const projNarrow = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-proj-2', method: 'GET', path: '/api/v1/projects',
        });
        expect(projNarrow.status).toBe(200);
        expect(projNarrow.body).toMatchObject({
          project_scope: { project_ids: ['proj-beta'], restricted: true },
          data: { total: 1, active_project_id: 'proj-beta' },
        });

        // Mid-session replacement: [proj-beta] -> [proj-gamma], plus downgrade to viewer.
        const replaceRes = await runBridgeCliCommand([
          'update-device', '--device-id', 'mob-rbac-1', '--role', 'viewer', '--allowed-projects', 'proj-gamma',
          '--state-dir', stateDir, '--host-id', HOST_ID,
        ], process.env);
        expect(replaceRes.exitCode, replaceRes.stderr).toBe(0);

        // /projects: replaced to [proj-gamma] AND viewer-redacted (target_root/config_path null).
        const projViewer = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-proj-3', method: 'GET', path: '/api/v1/projects',
        });
        expect(projViewer.status).toBe(200);
        expect(projViewer.body).toMatchObject({
          viewer_redacted: true,
          project_scope: { project_ids: ['proj-gamma'], restricted: true },
          data: {
            total: 1,
            active_project_id: 'proj-gamma',
            projects: [{
              project_id: 'proj-gamma',
              display_name: 'Gamma Project',
              mode: 'observe',
              healthy: true,
              is_primary: false,
              target_root: null,
              config_path: null,
            }],
          },
        });

        // /mobile/feed viewer allowlist (exact Core parity).
        const feedViewer = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-feed-v', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-gamma' },
        });
        expect(feedViewer.status).toBe(200);
        expect(feedViewer.body).toMatchObject({
          schema: MOBILE_FEED_SCHEMA,
          host_id: HOST_ID,
          project_id: 'proj-gamma',
          viewer: true,
          redacted: true,
          pending_approvals: [
            { id: 'help:s7-1', kind: 'help_request', title: '待处理求助（访客只读摘要）', summary: '', status: 'open', expected_revision: 4 },
            { id: 'turn:s7-2', kind: 'turn_approval', title: '待审批回合（访客只读摘要）', summary: '', status: 'awaiting_approval' },
          ],
          active_tasks: [
            { id: 'turn:s7-active', title: '进行中任务（访客只读摘要）', stage: 'work', status: 'running' },
          ],
        });
        expect(JSON.stringify(feedViewer.body)).not.toContain(S7_SECRET_TITLE);
        expect(JSON.stringify(feedViewer.body)).not.toContain(S7_SECRET_QUESTION);
        expect(JSON.stringify(feedViewer.body)).not.toContain(S7_SECRET_PROMPT);
        expect(JSON.stringify(feedViewer.body)).not.toContain(S7_SECRET_DIGEST);

        // /turns viewer allowlist: omits actor_id + retains safe bridge scalar metadata only.
        const turnsViewer = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-turns-v', method: 'GET',
          path: '/api/v1/turns', query: { project: 'proj-gamma' },
        });
        expect(turnsViewer.status).toBe(200);
        const turnsBody = turnsViewer.body as Record<string, unknown>;
        expect('actor_id' in turnsBody).toBe(false);
        expect(turnsBody.viewer).toBe(true);
        expect(turnsBody.redacted).toBe(true);
        expect(turnsBody.bridge).toEqual({
          running: true,
          active_turn_id: 'turn:s7-1',
          processed_count: 3,
          executors_configured: true,
        });
        const firstTurn = (turnsBody.turns as Array<Record<string, unknown>>)[0]!;
        expect(firstTurn.redacted).toBe(true);
        for (const k of Object.keys(firstTurn)) {
          expect(k === 'redacted' || (TURN_SAFE_FIELDS as readonly string[]).includes(k)).toBe(true);
        }
        expect(JSON.stringify(turnsBody)).not.toContain(S7_OWNER_ACTOR_ID);
        expect(JSON.stringify(turnsBody)).not.toContain(S7_SECRET_PROMPT);
        expect(JSON.stringify(turnsBody)).not.toContain(S7_SECRET_CWD);

        // Strict Bridge /inbox viewer subset (scoped).
        const inboxViewer = await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-inbox-v', method: 'GET',
          path: '/api/v1/inbox', query: { project: 'proj-gamma' },
        });
        expect(inboxViewer.status).toBe(200);
        expect(inboxViewer.body).toMatchObject({
          project_id: 'proj-gamma',
          viewer: true,
          redacted: true,
          help_requests: [{
            help_id: 'help:s7-1',
            project_id: 'proj-gamma',
            status: 'open',
            title: '待处理求助（访客只读摘要）',
            question: '',
            redacted: true,
          }],
        });

        // Viewer write blocked 403 role_forbidden_write.
        expect(await rpcRoundTrip(client, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'rbac-write-v', method: 'POST',
          path: '/api/v1/intents', query: { project: 'proj-gamma' },
          body: { intent_type: 'resolve_help_request', idempotency_key: 'k', expected_revision: 4, payload: {} },
        })).toMatchObject({ status: 403, body: { error: 'role_forbidden_write' } });

        // 4003 revocation closes active channel.
        const revRes = await runBridgeCliCommand([
          'revoke', '--device-id', 'mob-rbac-1', '--state-dir', stateDir, '--host-id', HOST_ID,
        ], process.env);
        expect(revRes.exitCode).toBe(0);
        const closePromise = client.waitClose();
        await bridge.reconcileState();
        expect(await closePromise).toEqual({ code: 4003, reason: 'channel_revoked' });
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    45_000,
  );

  it(
    '5. frozen v0.1.0 compatibility: legacy tickets (no iat/key_epoch, unrestricted & restricted) and legacy Relay without revoke_channel_ack',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-compat-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startS7LoopbackCore(HOST_ID);
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const keysUnrest = await generateX25519KeyPair();
        const keysRest = await generateX25519KeyPair();
        const pairUnrest = await pairViaCli({
          relayWsUrl: bound.wsUrl, stateDir, hostId: HOST_ID,
          deviceId: 'mob-v010-unrest', clientPublicKey: keysUnrest.publicKey, role: 'owner',
        });
        const pairRestRes = await runBridgeCliCommand([
          'pair', '--device-id', 'mob-v010-rest', '--client-pubkey', keysRest.publicKey,
          '--role', 'operator', '--allowed-projects', 'proj-alpha',
          '--device-token', DEVICE_TOKEN, '--relay-ws-url', bound.wsUrl,
          '--state-dir', stateDir, '--host-id', HOST_ID,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(pairRestRes.exitCode).toBe(0);
        const pairRest = parsePairingInput(
          (JSON.parse(pairRestRes.stdout) as { pairing_fragment: string }).pairing_fragment,
        );
        if (!pairRest.ok) throw new Error(pairRest.error);

        const store = await HostBridgeStore.openExisting(stateDir, HOST_ID);
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          relayTicketSecret: TICKET_SECRET,
          localSynodxUrl: core.url,
          store,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const exp = Math.floor(Date.now() / 1000) + 3600;
        const legacyTicketUnrest = mintLegacyV010Ticket(TICKET_SECRET, {
          hostId: HOST_ID, deviceId: 'mob-v010-unrest', role: 'owner', exp,
        });
        const legacyTicketRest = mintLegacyV010Ticket(TICKET_SECRET, {
          hostId: HOST_ID, deviceId: 'mob-v010-rest', role: 'operator', exp,
        });

        // Legacy v0.1.0 unrestricted ticket works seamlessly on v0.2.0 Relay + Bridge.
        const clientUnrest = await connectE2eeClient(bag, {
          bundle: { ...pairUnrest.bundle, relay_ticket: legacyTicketUnrest },
          clientKeys: keysUnrest,
        });
        expect((await rpcRoundTrip(clientUnrest, feedRpc('v010-unrest-1'))).status).toBe(200);
        const sessInfo = await rpcRoundTrip(clientUnrest, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'v010-sess', method: 'GET', path: REMOTE_SESSION_PATH,
        });
        expect(sessInfo.status).toBe(200);
        expect(sessInfo.body).toMatchObject({ ok: true, allowed_projects: null, key_epoch: 1 });

        // Legacy v0.1.0 restricted ticket works with explicit query.project and fails closed without it.
        const clientRest = await connectE2eeClient(bag, {
          bundle: { ...pairRest.bundle, relay_ticket: legacyTicketRest },
          clientKeys: keysRest,
        });
        expect((await rpcRoundTrip(clientRest, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'v010-rest-ok', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-alpha' },
        })).status).toBe(200);
        expect(await rpcRoundTrip(clientRest, {
          schema: RPC_SCHEMA, kind: 'req', req_id: 'v010-rest-noproj', method: 'GET',
          path: '/api/v1/mobile/feed',
        })).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });

        // ---- Legacy v0.1.0 Relay stub (emits NO revoke_channel_ack): capped at 3 retries, cleared on higher-epoch E2EE frame ----
        const legacyDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-legacy-relay-'));
        bag.add(() => rmSync(legacyDir, { recursive: true, force: true }));
        let hostSocket: WebSocket | null = null;
        let clientSocket: WebSocket | null = null;
        const observedRevokeFrames: Array<Record<string, unknown>> = [];
        const legacyServer = http.createServer();
        const legacyWss = new WebSocketServer({ server: legacyServer, path: '/ws' });
        legacyWss.on('connection', (ws, req) => {
          const url = new URL(req.url ?? '/ws', 'http://127.0.0.1');
          const role = url.searchParams.get('role');
          if (role === 'host') {
            hostSocket = ws;
            ws.send(JSON.stringify({ type: 'welcome', role: 'host', host_id: 'host-legacy' }));
            ws.on('message', (data) => {
              const msg = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
              if (msg.type === 'revoke_channel') {
                // Intentionally emit NO revoke_channel_ack (legacy v0.1.0 Relay behavior).
                observedRevokeFrames.push(msg);
                return;
              }
              if (isValidE2eeWireFrame(msg) && clientSocket?.readyState === WebSocket.OPEN) {
                clientSocket.send(JSON.stringify(msg));
              }
            });
          } else {
            clientSocket = ws;
            ws.send(JSON.stringify({ type: 'welcome', role: 'client', host_id: 'host-legacy', host_online: true }));
            ws.on('message', (data) => {
              if (hostSocket?.readyState === WebSocket.OPEN) hostSocket.send(data.toString('utf-8'));
            });
          }
        });
        await new Promise<void>((resolve) => legacyServer.listen(0, '127.0.0.1', () => resolve()));
        const legacyPort = (legacyServer.address() as AddressInfo).port;
        const legacyWsUrl = `ws://127.0.0.1:${legacyPort}/ws`;
        bag.add(async () => {
          hostSocket?.terminate();
          clientSocket?.terminate();
          await new Promise<void>((resolve) => legacyWss.close(() => legacyServer.close(() => resolve())));
          legacyServer.closeAllConnections?.();
        });

        const legacyKeys = await generateX25519KeyPair();
        await pairViaCli({
          relayWsUrl: legacyWsUrl, stateDir: legacyDir, hostId: 'host-legacy',
          deviceId: 'mob-legacy-1', clientPublicKey: legacyKeys.publicKey,
        });
        const legacyRot = await runBridgeCliCommand([
          'rotate-device-key', '--device-id', 'mob-legacy-1',
          '--state-dir', legacyDir, '--host-id', 'host-legacy',
          '--relay-ws-url', legacyWsUrl,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(legacyRot.exitCode).toBe(0);
        const legacyBundle2 = parsePairingInput(
          (JSON.parse(legacyRot.stdout) as { pairing_fragment: string }).pairing_fragment,
        );
        if (!legacyBundle2.ok) throw new Error(legacyBundle2.error);

        const legacyStore = await HostBridgeStore.openExisting(legacyDir, 'host-legacy');
        const legacyBridge = new HostOutboundBridge({
          relayWsUrl: legacyWsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store: legacyStore,
          pingIntervalMs: 60_000,
        });
        bag.add(() => legacyBridge.stop());
        await legacyBridge.start();

        // Call reconcileState() 5 additional times -> unacked revoke_channel retries capped at 3 per WS session.
        for (let i = 0; i < 5; i += 1) {
          await legacyBridge.reconcileState();
        }
        await new Promise((resolve) => setTimeout(resolve, 60));
        expect(observedRevokeFrames.length).toBe(3);
        const persistedStillPending = JSON.parse(
          readFileSync(path.join(legacyDir, 'bridge-state.json'), 'utf-8'),
        ) as { pendingChannelResets?: Record<string, unknown> };
        expect(persistedStillPending.pendingChannelResets?.['mob-legacy-1']).toBeDefined();

        // Higher-epoch (key_epoch = 2 > upToKeyEpoch = 1) authenticated E2EE frame clears persisted pendingChannelResets.
        const legacyClient2 = await connectE2eeClient(bag, {
          bundle: legacyBundle2.bundle, clientKeys: legacyKeys,
        });
        expect((await rpcRoundTrip(legacyClient2, feedRpc('legacy-ep2-1'))).status).toBe(200);
        await waitUntil(() => {
          const persisted = JSON.parse(
            readFileSync(path.join(legacyDir, 'bridge-state.json'), 'utf-8'),
          ) as { pendingChannelResets?: Record<string, unknown> };
          return Object.keys(persisted.pendingChannelResets ?? {}).length === 0;
        }, 5000, 's7_legacy_relay_higher_epoch_clear_timeout');
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    45_000,
  );
});
