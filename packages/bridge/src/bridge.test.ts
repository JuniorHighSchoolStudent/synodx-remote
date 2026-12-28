import { createECDH, createHash, createPrivateKey, randomBytes } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import http, { type IncomingHttpHeaders, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  deriveE2eeSession,
  encodeWeComActionKey,
  fromBase64Url,
  generateX25519KeyPair,
  isValidE2eeWireFrame,
  mintRelayTicket,
  MOBILE_FEED_SCHEMA,
  parsePairingInput,
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  RPC_SCHEMA,
  toBase64Url,
  verifyHostRotationProof,
  verifyRelayTicket,
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  type AccessUpdatedEventPayload,
  type DeviceRole,
  type E2eeChannelSession,
  type E2eeWireFrame,
  type ExportedX25519KeyPair,
  type NotifySummary,
  type PairingBundleV1,
  type RemoteSessionInfoResponse,
  type RemoteTicketRenewResponse,
  type RpcEnvelope,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
  type WebPushSubscriptionInput,
} from '@synodx/protocol';
import {
  BoundedEventDeduper,
  FeishuAppNotifier,
  NotificationDispatcher,
  buildFeishuCardActionToast,
  buildFeishuDataResponseFrame,
  buildFeishuPingFrame,
  decodeFeishuFrame,
  decryptWebPushPayload,
  encodeFeishuFrame,
  encryptWeComMessage,
  generateVapidKeyPair,
  getFeishuHeader,
  parseFeishuBindingsJson,
  type FeishuOpenIdBinding,
  type FeishuPbFrame,
  type NotifierChannel,
  type WeComUserIdBinding,
} from '@synodx/notifier';
import { createBlindRelayServer, type BlindRelayInstance } from '../../relay/src/index.js';
import { WebSocket, WebSocketServer } from 'ws';
import {
  AuthoritativeHostStateMonitor,
  DEFAULT_CALLBACK_DEADLINE_MS,
  FeishuLongConnClient,
  HostBridgeStore,
  HostOutboundBridge,
  LoopbackSynodxClient,
  LoopbackSseSubscriber,
  MAX_CALLBACK_DEADLINE_MS,
  WebPushSubscriptionCoordinator,
  WeComCallbackHandler,
  assertLoopbackBaseUrl,
  buildNotifierFromEnv,
  checkedIncrement,
  cloneBridgeState,
  createBridgeDaemonFromEnv,
  extractPositiveResolvedHelpIds,
  fetchAggregatedMobileFeed,
  filterProjectsResponseForScope,
  loadOrCreateVapidKeys,
  parseBridgeCliArgs,
  parsePositiveIntRevision,
  projectResponseForViewer,
  readAuthoritativeBridgeStateAsync,
  readAuthoritativeHostState,
  readBridgeStateWithSig,
  resolveBridgeEnvDefaults,
  revokeDeviceAndCleanupWebPush,
  resolveWebPushEnv,
  resolveWeComCallbackEnv,
  runBridgeCliCommand,
  sanitizeRestrictedErrorBody,
  setBridgeStateReadHook,
  statSig,
  validateStateTransition,
  withStateLock,
  type AuthoritativeHostStateResult,
  type BridgeCliResult,
  type HostBridgeState,
  type WeComCallbackReqFrame,
  type WeComCallbackResFrame,
} from './index.js';
import { resolveFeishuAppNotifierEnv, resolveFeishuLongConnEnv } from './cli.js';
import { SseFrameParser } from './sseSubscriber.js';

const HOST_SECRET = 'e2e-host-secret-minimum-16-chars';
const TICKET_SECRET = 'e2e-ticket-secret-minimum-16-chars';

interface SseRequestRecord {
  url: string;
  headers: IncomingHttpHeaders;
}

interface SseTestServer {
  url: string;
  requests: SseRequestRecord[];
  push(frame: string): void;
  interrupt(): void;
  close(): Promise<void>;
}

interface CliPairOutput {
  ok: boolean;
  host_id: string;
  device_id: string;
  role: DeviceRole;
  key_epoch: number;
  host_pubkey: string;
  relay_ws_url: string;
  expires_at: number;
  pairing_fragment: string;
  pairing_url: string | null;
}

interface CliListDevicesOutput {
  ok: boolean;
  host_id: string;
  devices: Array<{
    device_id: string;
    role: DeviceRole;
    key_epoch: number;
    revoked: boolean;
    paired_at: number;
    client_pubkey: string;
  }>;
}

function nextMessage(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    ws.once('message', (data) => resolve(JSON.parse(data.toString('utf-8'))));
    ws.once('error', reject);
  });
}

async function waitFor(cond: () => boolean, timeoutMs = 5000): Promise<void> {
  const start = Date.now();
  while (!cond()) {
    if (Date.now() - start > timeoutMs) throw new Error('wait_for_timeout');
    await new Promise((r) => setTimeout(r, 10));
  }
}

/** Response with an observable ReadableStream.cancel() spy for rejected SSE requests. */
function makeRejectResponse(status: number): {
  res: Response;
  cancelCalls: () => number;
} {
  let cancelCalls = 0;
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('denied'));
    },
    cancel() {
      cancelCalls += 1;
    },
  });
  return {
    res: new Response(body, { status, headers: { 'Content-Type': 'text/plain' } }),
    cancelCalls: () => cancelCalls,
  };
}

function writeChunked(res: ServerResponse, frame: string): void {
  const bytes = Buffer.from(frame, 'utf-8');
  // 3-byte slices deliberately split multi-byte UTF-8 sequences across chunks
  for (let i = 0; i < bytes.length; i += 3) {
    res.write(bytes.subarray(i, i + 3));
  }
}

async function createSseTestServer(
  headCursor = 'ep-abc:99',
  extraHandler?: (req: http.IncomingMessage, res: ServerResponse) => boolean,
): Promise<SseTestServer> {
  const requests: SseRequestRecord[] = [];
  const streams = new Set<ServerResponse>();
  const pending: string[] = [];
  const server = http.createServer((req, res) => {
    if (extraHandler && extraHandler(req, res)) return;
    requests.push({ url: req.url ?? '', headers: req.headers });
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache',
      'X-Coop-Event-Cursor': headCursor,
    });
    res.flushHeaders();
    streams.add(res);
    for (const frame of pending.splice(0)) writeChunked(res, frame);
    res.on('close', () => streams.delete(res));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    push(frame: string) {
      if (streams.size === 0) {
        pending.push(frame);
        return;
      }
      for (const res of streams) writeChunked(res, frame);
    },
    interrupt() {
      for (const res of streams) res.end();
      streams.clear();
    },
    async close() {
      for (const res of streams) res.end();
      streams.clear();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

function createEventCollector(ws: WebSocket, session: E2eeChannelSession) {
  const queue: RpcEventEnvelope[] = [];
  const waiters: Array<(evt: RpcEventEnvelope) => void> = [];
  const responseWaiters = new Map<string, (res: RpcResponseEnvelope) => void>();
  ws.on('message', (data) => {
    const parsed = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
    if (!isValidE2eeWireFrame(parsed)) return;
    void session.open<RpcEnvelope>(parsed).then((env) => {
      if (env.kind === 'res') {
        const resWaiter = responseWaiters.get(env.req_id);
        if (resWaiter) {
          responseWaiters.delete(env.req_id);
          resWaiter(env);
        }
        return;
      }
      const evt = env as RpcEventEnvelope;
      const waiter = waiters.shift();
      if (waiter) waiter(evt);
      else queue.push(evt);
    });
  });
  return {
    next(): Promise<RpcEventEnvelope> {
      const queued = queue.shift();
      if (queued) return Promise.resolve(queued);
      return new Promise((resolve) => waiters.push(resolve));
    },
    drain(): RpcEventEnvelope[] {
      return queue.splice(0);
    },
    waitResponse(reqId: string): Promise<RpcResponseEnvelope> {
      return new Promise((resolve) => responseWaiters.set(reqId, resolve));
    },
  };
}

const LIVE_INBOX = {
  dispatch_state: 'awaiting_owner',
  inbox_revision: 13,
  help_requests: [
    { help_id: 'help-1', title: '发布确认', question: '是否发布 v2?', status: 'open', severity: 'awaiting_owner', created_at: 1700000000 },
    { help_id: 'help-2', title: '旧求助', question: '已解决', status: 'resolved', severity: 'info', created_at: 1699999000 },
  ],
};

const LIVE_TURNS = {
  turns: [
    { turn_id: 'turn-1', prompt: '执行部署', mode: 'plan', status: 'running', created_at: 1700000001 },
    { turn_id: 'turn-2', prompt: '等待审批', mode: 'ask', status: 'awaiting_approval', created_at: 1700000002 },
    { turn_id: 'turn-3', prompt: '已完成', mode: 'ask', status: 'completed', created_at: 1700000003 },
  ],
  pending_approvals: [
    { turn_id: 'turn-2', prompt: '等待审批', mode: 'ask', status: 'awaiting_approval', approval_digest: 'sha256:abc', created_at: 1700000002 },
  ],
};

async function connectE2eeClient(
  wsUrl: string,
  store: HostBridgeStore,
  deviceId: string,
  role: DeviceRole,
  keys: ExportedX25519KeyPair,
) {
  const ticket = await mintRelayTicket(TICKET_SECRET, { hostId: store.hostId, deviceId, role });
  const ws = new WebSocket(`${wsUrl}?role=client&host_id=${store.hostId}&device_id=${deviceId}&ticket=${encodeURIComponent(ticket)}`);
  expect((await nextMessage(ws)).type).toBe('welcome');
  const session = await deriveE2eeSession({
    hostId: store.hostId, channelId: deviceId, role: 'client',
    localPrivateKeyPkcs8: keys.privateKeyPkcs8, peerPublicKey: store.hostPublicKey,
  });
  return { ws, session, collector: createEventCollector(ws, session) };
}

async function sendRpc(
  ws: WebSocket,
  session: E2eeChannelSession,
  collector: { waitResponse(reqId: string): Promise<RpcResponseEnvelope> },
  rpc: RpcRequestEnvelope,
): Promise<RpcResponseEnvelope> {
  const response = collector.waitResponse(rpc.req_id);
  ws.send(JSON.stringify(await session.seal(rpc)));
  return response;
}

async function startMockCore(
  handler: (req: http.IncomingMessage, res: ServerResponse) => boolean,
): Promise<{ server: http.Server; url: string }> {
  const server = http.createServer((req, res) => {
    if (handler(req, res)) return;
    res.writeHead(404).end();
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as AddressInfo).port;
  return { server, url: `http://127.0.0.1:${port}` };
}

describe('@synodx/bridge end-to-end', () => {
  let relay: BlindRelayInstance | null = null;
  let bridge: HostOutboundBridge | null = null;
  let mockCore: http.Server | null = null;
  let sseServer: SseTestServer | null = null;
  let tmpDir: string | null = null;
  const openSockets: WebSocket[] = [];

  afterEach(async () => {
    for (const ws of openSockets.splice(0)) {
      if (ws.readyState !== WebSocket.CLOSED) ws.terminate();
    }
    if (bridge) {
      await bridge.stop();
      bridge = null;
    }
    if (sseServer) {
      await sseServer.close();
      sseServer = null;
    }
    if (relay) {
      await relay.close();
      relay = null;
    }
    if (mockCore) {
      await new Promise<void>((r) => mockCore!.close(() => r()));
      mockCore = null;
    }
    if (tmpDir) {
      rmSync(tmpDir, { recursive: true, force: true });
      tmpDir = null;
    }
  });

  it('rejects non-loopback local synodx URLs fail-closed', () => {
    expect(() => assertLoopbackBaseUrl('http://192.168.1.50:8765')).toThrow('local_url_must_be_loopback');
    expect(assertLoopbackBaseUrl('http://127.0.0.1:8765').hostname).toBe('127.0.0.1');
    expect(() => new LoopbackSseSubscriber({
      localSynodxUrl: 'http://example.com',
      onEvent: () => {},
    })).toThrow('local_url_must_be_loopback');
  });

  it('runs full E2EE RPC, multi-device isolation, event broadcast, notification dispatch, and single-device revocation', async () => {
    const core = await startMockCore((req, res) => {
      const auth = req.headers.authorization ?? '';
      const role = auth === 'Bearer tok-owner' ? 'owner' : auth === 'Bearer tok-viewer' ? 'viewer' : 'denied';
      if (role === 'denied') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return true;
      }
      if (req.url?.startsWith('/api/v1/mobile/feed')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          schema: MOBILE_FEED_SCHEMA,
          host_id: 'host-pc',
          project_id: 'proj-1',
          dispatch_state: 'awaiting_owner',
          inbox_revision: 1,
          pending_approvals: [{ id: 'h-1', kind: 'help_request', title: 'Secret help', summary: 'Secret summary', status: 'open', expected_revision: 1 }],
          active_tasks: [],
          latest_cursor: 'ep-1:1',
          ...(role === 'owner' ? { role: 'owner', redacted: false } : {}),
        }));
        return true;
      }
      return false;
    });
    mockCore = core.server;
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    tmpDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-bridge-'));
    const store = await HostBridgeStore.open(tmpDir, 'host-pc');
    const ownerKeys = await generateX25519KeyPair();
    const viewerKeys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: ownerKeys.publicKey, role: 'owner' });
    store.registerDevice({ deviceId: 'dev-viewer', deviceToken: 'tok-viewer', clientPublicKey: viewerKeys.publicKey, role: 'viewer' });

    const notified: string[] = [];
    const mockNotifier: NotifierChannel = {
      name: 'mock',
      async send(summary) {
        notified.push(`${summary.project_id}:${summary.title}`);
        return { channel: 'mock', ok: true };
      },
    };
    bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: core.url,
      store,
      notifier: new NotificationDispatcher([mockNotifier]),
    });
    await bridge.start();

    const ownerE2ee = await deriveE2eeSession({ hostId: 'host-pc', channelId: 'dev-owner', role: 'client', localPrivateKeyPkcs8: ownerKeys.privateKeyPkcs8, peerPublicKey: store.hostPublicKey });
    const viewerE2ee = await deriveE2eeSession({ hostId: 'host-pc', channelId: 'dev-viewer', role: 'client', localPrivateKeyPkcs8: viewerKeys.privateKeyPkcs8, peerPublicKey: store.hostPublicKey });
    const ownerTicket = await mintRelayTicket(TICKET_SECRET, { hostId: 'host-pc', deviceId: 'dev-owner', role: 'owner' });
    const viewerTicket = await mintRelayTicket(TICKET_SECRET, { hostId: 'host-pc', deviceId: 'dev-viewer', role: 'viewer' });
    const ownerWs = new WebSocket(`${bound.wsUrl}?role=client&host_id=host-pc&device_id=dev-owner&ticket=${encodeURIComponent(ownerTicket)}`);
    const viewerWs = new WebSocket(`${bound.wsUrl}?role=client&host_id=host-pc&device_id=dev-viewer&ticket=${encodeURIComponent(viewerTicket)}`);
    openSockets.push(ownerWs, viewerWs);
    expect((await nextMessage(ownerWs)).type).toBe('welcome');
    expect((await nextMessage(viewerWs)).type).toBe('welcome');

    const ownerResP = nextMessage(ownerWs);
    ownerWs.send(JSON.stringify(await ownerE2ee.seal({ schema: RPC_SCHEMA, kind: 'req', req_id: 'r1', method: 'GET', path: '/api/v1/mobile/feed' })));
    const ownerRes = await ownerE2ee.open<RpcResponseEnvelope>(await ownerResP);
    expect(ownerRes.status).toBe(200);
    expect(ownerRes.body).toMatchObject({ role: 'owner', redacted: false });

    const viewerResP = nextMessage(viewerWs);
    viewerWs.send(JSON.stringify(await viewerE2ee.seal({ schema: RPC_SCHEMA, kind: 'req', req_id: 'r2', method: 'GET', path: '/api/v1/mobile/feed' })));
    const viewerRes = await viewerE2ee.open<RpcResponseEnvelope>(await viewerResP);
    expect(viewerRes.status).toBe(200);
    expect(viewerRes.body).toMatchObject({ viewer: true, redacted: true });

    const ownerEvtP = nextMessage(ownerWs);
    const viewerEvtP = nextMessage(viewerWs);
    await bridge.broadcastEvent(
      { cursor_id: 'ep-1:1', event_type: 'turn_awaiting_approval', state_revision: '2', payload: { turn_id: 't1' } },
      { severity: 'action_required', project_id: 'synodx', title: '审批确认', summary: '待批准', action_kind: 'turn_approval', target_id: 't1', deep_link_fragment: '#/approvals/t1' },
    );
    expect((await ownerE2ee.open<RpcEventEnvelope>(await ownerEvtP)).event_type).toBe('turn_awaiting_approval');
    expect((await viewerE2ee.open<RpcEventEnvelope>(await viewerEvtP)).event_type).toBe('turn_awaiting_approval');
    expect(notified).toEqual(['synodx:审批确认']);

    const viewerClosed = new Promise<number>((r) => viewerWs.once('close', (code) => r(code)));
    bridge.revokeDevice('dev-viewer');
    expect(await viewerClosed).toBe(4003);

    const ownerRes2P = nextMessage(ownerWs);
    ownerWs.send(JSON.stringify(await ownerE2ee.seal({ schema: RPC_SCHEMA, kind: 'req', req_id: 'r3', method: 'GET', path: '/api/v1/mobile/feed' })));
    expect((await ownerE2ee.open<RpcResponseEnvelope>(await ownerRes2P)).status).toBe(200);
    ownerWs.close();
  });

  it('passes through native /api/v1/mobile/feed 200, 401, and 403 verbatim', async () => {
    const core = await startMockCore((req, res) => {
      const auth = req.headers.authorization ?? '';
      const status = auth === 'Bearer tok-owner' ? 200 : auth === 'Bearer tok-viewer' ? 403 : 401;
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ native: true, status, token: auth }));
      return true;
    });
    mockCore = core.server;
    const client = new LoopbackSynodxClient(core.url);
    const req = { schema: RPC_SCHEMA, kind: 'req' as const, req_id: 'n1', method: 'GET' as const, path: '/api/v1/mobile/feed' };
    expect(await client.executeRpc(req, 'tok-owner')).toMatchObject({ status: 200, body: { native: true, status: 200 } });
    expect(await client.executeRpc(req, 'tok-viewer')).toMatchObject({ status: 403, body: { native: true, status: 403 } });
    expect(await client.executeRpc(req, 'tok-unknown')).toMatchObject({ status: 401, body: { native: true, status: 401 } });
  });

  it('aggregates live agent-coop inbox + turns on 404 with per-device token isolation and fail-closed subrequests', async () => {
    const seenAuth: string[] = [];
    const core = await startMockCore((req, res) => {
      const auth = req.headers.authorization ?? '';
      seenAuth.push(auth);
      if (auth === 'Bearer tok-owner') {
        if (req.url?.startsWith('/api/v1/inbox')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(LIVE_INBOX));
          return true;
        }
        if (req.url?.startsWith('/api/v1/turns')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(LIVE_TURNS));
          return true;
        }
      }
      if (auth === 'Bearer tok-forbidden' && req.url?.startsWith('/api/v1/inbox')) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'forbidden_inbox' }));
        return true;
      }
      return false;
    });
    mockCore = core.server;
    const client = new LoopbackSynodxClient(core.url, {
      hostId: 'host-pc',
      getLatestCursor: () => 'ep-abc:7',
    });
    const req = {
      schema: RPC_SCHEMA, kind: 'req' as const, req_id: 'f1', method: 'GET' as const,
      path: '/api/v1/mobile/feed', query: { project: ' proj-1 ' },
    };
    const res = await client.executeRpc(req, 'tok-owner');
    expect(res.status).toBe(200);
    expect(seenAuth.every((a) => a === 'Bearer tok-owner')).toBe(true);
    expect(res.body).toEqual({
      schema: MOBILE_FEED_SCHEMA,
      host_id: 'host-pc',
      project_id: 'proj-1',
      dispatch_state: 'awaiting_owner',
      inbox_revision: 13,
      pending_approvals: [
        { id: 'help-1', kind: 'help_request', title: '发布确认', summary: '是否发布 v2?', status: 'open', expected_revision: 13, created_at: 1700000000 },
        { id: 'turn-2', kind: 'turn_approval', title: '等待审批', summary: '等待审批', status: 'awaiting_approval', approval_digest: 'sha256:abc', created_at: 1700000002 },
      ],
      active_tasks: [
        { id: 'turn-1', title: '执行部署', stage: 'plan', status: 'running' },
        { id: 'turn-2', title: '等待审批', stage: 'ask', status: 'awaiting_approval' },
      ],
      resolved_help_ids: ['help-2'],
      latest_cursor: 'ep-abc:7',
    });
    const denied = await client.executeRpc(req, 'tok-forbidden');
    expect(denied).toMatchObject({ status: 403, body: { error: 'forbidden_inbox' } });
  });

  it('rejects 3xx redirects fail-closed in LoopbackSynodxClient and LoopbackSseSubscriber', async () => {
    const core = await startMockCore((req, res) => {
      res.writeHead(302, { Location: 'http://example.com/evil' });
      res.end();
      return true;
    });
    mockCore = core.server;
    const fetchCalls: Array<{ url: string; init?: RequestInit }> = [];
    const spyFetch: typeof fetch = (input, init) => {
      fetchCalls.push({ url: String(input), init });
      return globalThis.fetch(input, init);
    };
    const client = new LoopbackSynodxClient(core.url, spyFetch);
    const blocked = await client.executeRpc({
      schema: RPC_SCHEMA, kind: 'req', req_id: 'redir', method: 'GET', path: '/api/v1/mobile/feed',
    }, 'tok-owner');
    expect(blocked.status).toBe(502);
    expect(blocked.body).toMatchObject({ error: 'local_synodx_unreachable' });
    expect(fetchCalls.length).toBeGreaterThan(0);
    expect(fetchCalls.every((c) => c.url.startsWith(core.url) && c.init?.redirect === 'error')).toBe(true);

    const subscriber = new LoopbackSseSubscriber({
      localSynodxUrl: core.url,
      fetchFn: spyFetch,
      initialBackoffMs: 20,
      maxBackoffMs: 25,
      onEvent: () => {},
    });
    subscriber.start();
    await waitFor(() => fetchCalls.length > 1);
    expect(fetchCalls.some((c) => c.url.includes('/api/v1/events?cursor=1'))).toBe(true);
    expect(fetchCalls.every((c) => !c.url.includes('example.com') && c.init?.redirect === 'error')).toBe(true);
    await subscriber.stop();
  });

  it('throttles synthetic telemetry hints and backs off maxBackoffMs on 403', async () => {
    sseServer = await createSseTestServer('ep-abc:99');
    const authErrors: number[] = [];
    const telemetry: string[] = [];
    const subscriber = new LoopbackSseSubscriber({
      localSynodxUrl: sseServer.url,
      authMode: 'session_token',
      authToken: 'secret-token',
      initialBackoffMs: 20,
      maxBackoffMs: 25,
      telemetryThrottleMs: 1000,
      onAuthError: (status) => authErrors.push(status),
      onEvent: (evt) => { telemetry.push(evt.cursor_id); },
    });
    subscriber.start();
    await waitFor(() => sseServer!.requests.length >= 1);
    expect(sseServer.requests[0]?.headers['x-coop-session-token']).toBe('secret-token');
    expect(subscriber.getLatestCursor()).toBe('ep-abc:99');
    sseServer.push(
      ': heartbeat\n\n'
      + 'id: telemetry:14\nevent: delta\ndata: {"event_type":"telemetry_updated","state_revision":"14","payload":{"cpu":0.9}}\n\n'
      + 'id: telemetry:15\nevent: delta\ndata: {"event_type":"telemetry_updated","state_revision":"15","payload":{"cpu":0.8}}\n\n',
    );
    await waitFor(() => telemetry.length >= 1);
    expect(telemetry).toEqual(['telemetry:14']);
    sseServer.interrupt();
    await waitFor(() => sseServer!.requests.length >= 2);
    expect(sseServer.requests[1]?.headers['last-event-id']).toBeUndefined();
    await subscriber.stop();

    const deny = await startMockCore((_req, res) => {
      res.writeHead(403).end();
      return true;
    });
    mockCore = deny.server;
    const denied = new LoopbackSseSubscriber({
      localSynodxUrl: deny.url, maxBackoffMs: 3000, onAuthError: (s) => authErrors.push(s), onEvent: () => {},
    });
    denied.start();
    await waitFor(() => authErrors.length >= 1);
    expect(authErrors).toEqual([403]);
    await denied.stop();
  });

  const setupSseE2e = async (notified: NotifySummary[]) => {
    sseServer = await createSseTestServer('ep-abc:99', (req, res) => {
      if (req.url?.startsWith('/api/v1/mobile/feed') && req.headers.authorization === 'Bearer tok-owner') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return true;
      }
      return false;
    });
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    tmpDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-bridge-'));
    const store = await HostBridgeStore.open(tmpDir, 'host-pc');
    const ownerKeys = await generateX25519KeyPair();
    const viewerKeys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: ownerKeys.publicKey, role: 'owner' });
    store.registerDevice({ deviceId: 'dev-viewer', deviceToken: 'tok-viewer', clientPublicKey: viewerKeys.publicKey, role: 'viewer' });
    const mockNotifier: NotifierChannel = {
      name: 'mock',
      async send(summary) {
        notified.push(summary);
        return { channel: 'mock', ok: true };
      },
    };
    bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: sseServer.url,
      store,
      notifier: new NotificationDispatcher([mockNotifier]),
      enableSseSubscription: true,
      sseAuthToken: 'sse-secret',
      sseAuthMode: 'bearer',
      sseProjectId: 'proj-1',
      sseTelemetryThrottleMs: 1000,
      sseMaxEventBytes: 512 * 1024,
      initialBackoffMs: 30,
      maxBackoffMs: 60,
    });
    await bridge.start();
    await waitFor(() => sseServer!.requests.length >= 1);
    const owner = await connectE2eeClient(bound.wsUrl, store, 'dev-owner', 'owner', ownerKeys);
    const viewer = await connectE2eeClient(bound.wsUrl, store, 'dev-viewer', 'viewer', viewerKeys);
    openSockets.push(owner.ws, viewer.ws);
    return { owner, viewer, store };
  };

  it('SSE E2E: role-safe payload:{}, committed-cursor replay, notification dedupe, device_revoked and clean stop', async () => {
    const notified: NotifySummary[] = [];
    const { owner, viewer, store } = await setupSseE2e(notified);
    expect(sseServer!.requests[0]?.url).toContain('/api/v1/events?cursor=1&project=proj-1');
    expect(sseServer!.requests[0]?.headers.authorization).toBe('Bearer sse-secret');
    expect(sseServer!.requests[0]?.headers.accept).toBe('text/event-stream');
    expect(sseServer!.requests[0]?.headers['last-event-id']).toBeUndefined();

    // 1. Chunked UTF-8 delta with sensitive owner fields + : heartbeat comments
    sseServer!.push(
      ': heartbeat\n\n'
      + 'id: ep-abc:1\nevent: delta\ndata: {"event_type":"turn_awaiting_approval","state_revision":"13","cursor_id":"ep-abc:1",'
      + '"payload":{"turn_id":"t1","secret":"TOP_SECRET_OWNER","title":"审批 /Users/june/secret.txt Bearer sk-abcdefghijklmnop",'
      + '"summary":"请审批 /Users/june/secret.txt Bearer super-secret-token","project_id":"proj-1"}}\n\n',
    );
    const [ownerEvt, viewerEvt] = await Promise.all([owner.collector.next(), viewer.collector.next()]);
    expect(ownerEvt.payload).toEqual({});
    expect(viewerEvt.payload).toEqual({});
    expect(ownerEvt.cursor_id).toBe('ep-abc:1');
    expect(viewerEvt.state_revision).toBe('13');
    expect(JSON.stringify([ownerEvt, viewerEvt])).not.toContain('TOP_SECRET_OWNER');
    await waitFor(() => notified.length >= 1);
    expect(notified).toHaveLength(1);
    expect(notified[0]?.title).not.toContain('/Users/june');
    expect(notified[0]?.summary).not.toContain('Bearer');
    expect(notified[0]?.action_kind).toBe('turn_approval');

    // 2. Interrupt replay right after headers: X-Coop-Event-Cursor ep-abc:99 is ahead of committed ep-abc:1
    sseServer!.interrupt();
    await waitFor(() => sseServer!.requests.length >= 2);
    expect(sseServer!.requests[1]?.headers['last-event-id']).toBe('ep-abc:1');

    // 3. resync_required with sensitive snapshot + throttled telemetry hint
    sseServer!.push(
      'event: resync_required\ndata: {"snapshot":{"secret":"SNAPSHOT_SECRET","owner_email":"owner@private.local"}}\n\n'
      + 'id: telemetry:14\nevent: delta\ndata: {"event_type":"telemetry_updated","state_revision":"14","payload":{"cpu":0.9}}\n\n'
      + 'id: telemetry:15\nevent: delta\ndata: {"event_type":"telemetry_updated","state_revision":"15","payload":{"cpu":0.8}}\n\n',
    );
    const batch = await Promise.all([
      owner.collector.next(), viewer.collector.next(), owner.collector.next(), viewer.collector.next(),
    ]);
    expect(batch[0]?.event_type).toBe('resync_required');
    expect(batch.every((e) => !e || Object.keys(e.payload).length === 0)).toBe(true);
    expect(JSON.stringify(batch)).not.toContain('SNAPSHOT_SECRET');
    expect(batch.filter((e) => e?.event_type === 'telemetry_updated')).toHaveLength(2);

    // 4. Mid-replay interrupt -> still committed ep-abc:1, never ep-abc:99 or telemetry:...
    sseServer!.interrupt();
    await waitFor(() => sseServer!.requests.length >= 3);
    expect(sseServer!.requests[2]?.headers['last-event-id']).toBe('ep-abc:1');

    // 5. Replay remaining events: unknown device revoked, duplicated help_request_opened, viewer revoked
    const viewerClosed = new Promise<number>((r) => viewer.ws.once('close', (code) => r(code)));
    sseServer!.push(
      'id: ep-abc:3\nevent: delta\ndata: {"event_type":"device_revoked","state_revision":"14","payload":{"device_id":"dev-unknown"}}\n\n'
      + 'id: ep-abc:4\nevent: delta\ndata: {"event_type":"help_request_opened","state_revision":"15","payload":{"help_id":"help-1","title":"求助 /Users/june/secret.txt","summary":"令牌 Bearer sk-abcdefghijklmnop","project_id":"proj-1"}}\n\n'
      + 'id: ep-abc:5\nevent: delta\ndata: {"event_type":"help_request_opened","state_revision":"15","payload":{"help_id":"help-1","title":"求助 /Users/june/secret.txt","summary":"令牌 Bearer sk-abcdefghijklmnop","project_id":"proj-1"}}\n\n'
      + 'id: ep-abc:6\nevent: delta\ndata: {"event_type":"device_revoked","state_revision":"16","payload":{"device_id":"dev-viewer"}}\n\n',
    );
    const ownerEvents: RpcEventEnvelope[] = [];
    await waitFor(() => {
      ownerEvents.push(...owner.collector.drain());
      return ownerEvents.some((e) => e.cursor_id === 'ep-abc:6');
    });
    expect(ownerEvents.map((e) => e.cursor_id)).toEqual(['ep-abc:3', 'ep-abc:4', 'ep-abc:5', 'ep-abc:6']);
    expect(ownerEvents.every((e) => Object.keys(e.payload).length === 0)).toBe(true);
    await waitFor(() => notified.length >= 2);
    expect(notified).toHaveLength(2);
    expect(notified[1]?.action_kind).toBe('help_request');
    expect(notified[1]?.title).not.toContain('/Users/june');
    expect(notified[1]?.summary).not.toContain('Bearer');
    expect(await viewerClosed).toBe(4003);
    expect(store.getDevice('dev-owner')?.revoked).toBe(false);
    expect(store.getDevice('dev-viewer')?.revoked).toBe(true);

    const ownerRes = await sendRpc(owner.ws, owner.session, owner.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'after-revoke', method: 'GET', path: '/api/v1/mobile/feed',
    });
    expect(ownerRes.status).toBe(200);

    await bridge!.stop();
    const requestsAfterStop = sseServer!.requests.length;
    await new Promise((r) => setTimeout(r, 150));
    expect(sseServer!.requests.length).toBe(requestsAfterStop);
  });

  it('SseFrameParser measures UTF-8 bytes (not UTF-16 length) and discards oversized multibyte events', () => {
    const parser = new SseFrameParser(100);
    const hugeValue = '中'.repeat(40); // UTF-16 length 46 < 100, UTF-8 bytes 120 > 100
    expect(('data: ' + hugeValue).length).toBeLessThan(100);
    expect(Buffer.byteLength('data: ' + hugeValue, 'utf8')).toBeGreaterThan(100);
    const frames = parser.push(
      `id: ep-1:1\nevent: delta\ndata: ${hugeValue}\n\n`
      + 'id: ep-1:2\nevent: delta\ndata: {"event_type":"ok"}\n\n',
    );
    expect(frames).toHaveLength(1);
    expect(frames[0]).toMatchObject({ id: 'ep-1:2', event: 'delta', data: '{"event_type":"ok"}' });
  });

  it('SseFrameParser discards whole oversized event split across chunks with \\n followed by more fields', () => {
    const parser = new SseFrameParser(60);
    const hugeValue = '中'.repeat(40); // 120 UTF-8 bytes > 60
    const chunk1 = `id: ep-1:1\nevent: delta\ndata: ${hugeValue}`; // unterminated oversized line
    const chunk2 = '\ndata: extra-field\n\n'
      + 'id: ep-1:2\nevent: delta\ndata: {"event_type":"valid"}\n\n';
    expect(parser.push(chunk1)).toEqual([]);
    const frames = parser.push(chunk2);
    expect(frames).toHaveLength(1);
    expect(frames[0]).toMatchObject({ id: 'ep-1:2', event: 'delta', data: '{"event_type":"valid"}' });
  });

  it('SseFrameParser retains zero bytes across repeated unterminated continuation chunks after overflow', () => {
    const parser = new SseFrameParser(60);
    const bufferLen = () => (parser as unknown as { lineBuffer: string }).lineBuffer.length;
    const hugeValue = '中'.repeat(40); // 120 UTF-8 bytes > 60
    expect(parser.push(`id: ep-1:1\nevent: delta\ndata: ${hugeValue}`)).toEqual([]);
    expect(bufferLen()).toBe(0);
    for (let i = 0; i < 5; i += 1) {
      expect(parser.push('x'.repeat(500))).toEqual([]);
      expect(bufferLen()).toBe(0);
    }
    // Terminating '\n' plus remaining fields of the oversized event must stay suppressed.
    expect(parser.push('\ndata: extra-field\n\n')).toEqual([]);
    expect(bufferLen()).toBe(0);
    const frames = parser.push('id: ep-1:2\nevent: delta\ndata: {"event_type":"valid"}\n\n');
    expect(frames).toHaveLength(1);
    expect(frames[0]).toMatchObject({ id: 'ep-1:2', event: 'delta', data: '{"event_type":"valid"}' });
    expect(bufferLen()).toBe(0);
  });

  it('SseFrameParser handles CRLF split across chunks', () => {
    const parser = new SseFrameParser(200);
    expect(parser.push('id: ep-1:1\r\nevent: delta\r\ndata: {"ok":tr')).toEqual([]);
    expect(parser.push('ue}\r\n\r')).toEqual([]);
    const frames = parser.push('\nid: ep-1:2\r\nevent: delta\r\ndata: {"ok":true}\r\n\r\n');
    expect(frames).toEqual([
      { id: 'ep-1:1', event: 'delta', data: '{"ok":true}' },
      { id: 'ep-1:2', event: 'delta', data: '{"ok":true}' },
    ]);
  });

  it('SseFrameParser ignores a complete oversized comment before a valid event (S1-R3-001)', () => {
    const parser = new SseFrameParser(60);
    const frames = parser.push(`:${'x'.repeat(80)}\ndata: ok\n\n`);
    expect(frames).toEqual([{ id: '', event: '', data: 'ok' }]);
    expect((parser as unknown as { discardingEvent: boolean }).discardingEvent).toBe(false);
  });

  it('SseFrameParser discards chunk-split oversized comment interleaved in a valid event in O(1) memory (S1-R3-001)', () => {
    const parser = new SseFrameParser(60);
    const bufferLen = () => (parser as unknown as { lineBuffer: string }).lineBuffer.length;
    expect(parser.push('id: ep-c:1\n:')).toEqual([]);
    expect(bufferLen()).toBe(0);
    expect(parser.push('x'.repeat(80))).toEqual([]);
    expect(bufferLen()).toBe(0);
    expect(parser.push('y'.repeat(80))).toEqual([]);
    expect(bufferLen()).toBe(0);
    expect((parser as unknown as { discardingEvent: boolean }).discardingEvent).toBe(false);
    const frames = parser.push('\ndata: interleaved\n\n');
    expect(frames).toEqual([{ id: 'ep-c:1', event: '', data: 'interleaved' }]);
    expect(bufferLen()).toBe(0);
  });

  it('SseFrameParser does not clear discardingEvent on oversized comments (S1-R3-001)', () => {
    const parser = new SseFrameParser(60);
    const discardingEvent = () => (parser as unknown as { discardingEvent: boolean }).discardingEvent;
    expect(parser.push(`data: ${'z'.repeat(80)}\n`)).toEqual([]);
    expect(discardingEvent()).toBe(true);
    expect(parser.push(`:${'x'.repeat(80)}\n`)).toEqual([]);
    expect(discardingEvent()).toBe(true);
    expect(parser.push(`:${'y'.repeat(80)}`)).toEqual([]);
    expect(discardingEvent()).toBe(true);
    expect(parser.push('\ndata: still-suppressed\n')).toEqual([]);
    expect(discardingEvent()).toBe(true);
    expect(parser.push('\n')).toEqual([]);
    expect(discardingEvent()).toBe(false);
    expect(parser.push('data: fresh\n\n')).toEqual([{ id: '', event: '', data: 'fresh' }]);
  });

  it('SseFrameParser.flush preserves pending event after a short unterminated comment (S1-R4-001)', () => {
    const parser = new SseFrameParser(60);
    expect(parser.push('data: ok\n:keepalive')).toEqual([]);
    expect(parser.flush()).toEqual({ id: '', event: '', data: 'ok' });
  });

  it('SseFrameParser.flush preserves pending event after an oversized unterminated comment (S1-R4-001)', () => {
    const parser = new SseFrameParser(60);
    expect(parser.push('data: ok\n:' + 'x'.repeat(100))).toEqual([]);
    expect(parser.flush()).toEqual({ id: '', event: '', data: 'ok' });
  });

  it('SseFrameParser.flush still suppresses an oversized unterminated data field (S1-R4-001)', () => {
    const parser = new SseFrameParser(60);
    expect(parser.push('data: ' + 'x'.repeat(100))).toEqual([]);
    expect(parser.flush()).toBeNull();
  });

  it('SseFrameParser.flush returns a frame terminated by trailing CRLF exactly once (S1-R5-001)', () => {
    const parser = new SseFrameParser(60);
    expect(parser.push('data: ok\n\r')).toEqual([]);
    expect(parser.flush()).toEqual({ id: '', event: '', data: 'ok' });
    expect(parser.flush()).toBeNull();
  });

  it('LoopbackSseSubscriber cancels response body on every 401, 403 and 500 rejection', async () => {
    const statuses = [401, 403, 500];
    const spies: Array<() => number> = [];
    let calls = 0;
    const fetchFn: typeof fetch = async () => {
      const reject = makeRejectResponse(statuses[calls % statuses.length] ?? 500);
      spies.push(reject.cancelCalls);
      calls += 1;
      return reject.res;
    };
    const subscriber = new LoopbackSseSubscriber({
      localSynodxUrl: 'http://127.0.0.1:8765',
      fetchFn,
      initialBackoffMs: 5,
      maxBackoffMs: 8,
      onEvent: () => {},
    });
    subscriber.start();
    await waitFor(() => calls >= 3);
    await subscriber.stop();
    expect(spies.slice(0, 3).every((get) => get() >= 1)).toBe(true);
  });

  it('LoopbackSseSubscriber.stop() cancels an active reader.read() when the stream ignores init.signal', async () => {
    let fetchCalls = 0;
    let cancelCalls = 0;
    const events: string[] = [];
    const encoder = new TextEncoder();
    const initialFrame = 'id: ep-cancel:1\nevent: delta\ndata: '
      + JSON.stringify({ event_type: 'device_revoked', state_revision: '1', payload: { device_id: 'dev-x' } })
      + '\n\n';
    const fetchFn: typeof fetch = async () => {
      fetchCalls += 1;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(initialFrame));
          // Keep the stream open after the first event and ignore init.signal entirely.
        },
        cancel() {
          cancelCalls += 1;
        },
      });
      return new Response(body, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
    };
    const subscriber = new LoopbackSseSubscriber({
      localSynodxUrl: 'http://127.0.0.1:8765',
      fetchFn,
      onEvent: (evt) => { events.push(evt.cursor_id); },
    });
    subscriber.start();
    await waitFor(() => events.length === 1);
    expect(events).toEqual(['ep-cancel:1']);
    expect(cancelCalls).toBe(0);

    let timeoutId: ReturnType<typeof setTimeout> | undefined;
    let settled: 'stopped' | 'timeout';
    try {
      settled = await Promise.race([
        subscriber.stop().then(() => 'stopped' as const),
        new Promise<'timeout'>((resolve) => { timeoutId = setTimeout(() => resolve('timeout'), 1000); }),
      ]);
    } finally {
      if (timeoutId !== undefined) clearTimeout(timeoutId);
    }
    expect(settled).toBe('stopped');
    expect(cancelCalls).toBe(1);
    await new Promise((r) => setTimeout(r, 80));
    expect(fetchCalls).toBe(1);
  });

  it('LoopbackSseSubscriber.stop() settles before a pending underlying cancel() resolves (S5-SSEFIX-REV-001)', async () => {
    let fetchCalls = 0;
    let cancelCalls = 0;
    let cancelResolved = false;
    let resolveCancel!: () => void;
    const cancelPromise = new Promise<void>((resolve) => {
      resolveCancel = () => { cancelResolved = true; resolve(); };
    });
    const events: string[] = [];
    const encoder = new TextEncoder();
    const initialFrame = 'id: ep-pending-cancel:1\nevent: delta\ndata: '
      + JSON.stringify({ event_type: 'device_revoked', state_revision: '1', payload: { device_id: 'dev-x' } })
      + '\n\n';
    const fetchFn: typeof fetch = async () => {
      fetchCalls += 1;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode(initialFrame));
          // Keep the stream open after the first event and ignore init.signal entirely.
        },
        cancel() {
          cancelCalls += 1;
          // Underlying cancel() stays pending until the test explicitly resolves it.
          return cancelPromise;
        },
      });
      return new Response(body, { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
    };
    const subscriber = new LoopbackSseSubscriber({
      localSynodxUrl: 'http://127.0.0.1:8765',
      fetchFn,
      onEvent: (evt) => { events.push(evt.cursor_id); },
    });
    subscriber.start();
    await waitFor(() => events.length === 1);
    expect(events).toEqual(['ep-pending-cancel:1']);
    expect(cancelCalls).toBe(0);

    let timeoutId: ReturnType<typeof setTimeout> | undefined;
    let settled: 'stopped' | 'timeout';
    try {
      settled = await Promise.race([
        subscriber.stop().then(() => 'stopped' as const),
        new Promise<'timeout'>((resolve) => { timeoutId = setTimeout(() => resolve('timeout'), 1000); }),
      ]);
    } finally {
      if (timeoutId !== undefined) clearTimeout(timeoutId);
    }
    expect(settled).toBe('stopped');
    expect(cancelCalls).toBe(1);
    expect(cancelResolved).toBe(false);

    resolveCancel();
    await new Promise((r) => setTimeout(r, 80));
    expect(fetchCalls).toBe(1);
  });

  for (const status of [401, 403]) {
    it(`LoopbackSseSubscriber backs off to maxBackoffMs on ${status} and stops cleanly`, async () => {
      const maxBackoffMs = 120;
      vi.useFakeTimers();
      try {
        let requestCount = 0;
        const spies: Array<() => number> = [];
        const fetchFn: typeof fetch = async () => {
          requestCount += 1;
          const reject = makeRejectResponse(status);
          spies.push(reject.cancelCalls);
          return reject.res;
        };
        const subscriber = new LoopbackSseSubscriber({
          localSynodxUrl: 'http://127.0.0.1:8765',
          fetchFn,
          initialBackoffMs: 10,
          maxBackoffMs,
          onEvent: () => {},
        });
        subscriber.start();
        await vi.advanceTimersByTimeAsync(0);
        expect(requestCount).toBe(1);
        await vi.advanceTimersByTimeAsync(maxBackoffMs - 1);
        expect(requestCount).toBe(1);
        await vi.advanceTimersByTimeAsync(1);
        expect(requestCount).toBe(2);
        expect(spies.every((get) => get() >= 1)).toBe(true);
        await subscriber.stop();
        await vi.advanceTimersByTimeAsync(maxBackoffMs * 2);
        expect(requestCount).toBe(2);
      } finally {
        vi.useRealTimers();
      }
    });
  }

  it('propagates inbox 401 and turns 403 fail-closed on /api/v1/mobile/feed 404 fallback', async () => {
    let inboxOk = false;
    const core = await startMockCore((req, res) => {
      if (req.url?.startsWith('/api/v1/inbox')) {
        if (inboxOk) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(LIVE_INBOX));
        } else {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'inbox_unauthorized' }));
        }
        return true;
      }
      if (req.url?.startsWith('/api/v1/turns')) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'turns_forbidden' }));
        return true;
      }
      return false;
    });
    mockCore = core.server;
    const client = new LoopbackSynodxClient(core.url);
    const req = {
      schema: RPC_SCHEMA, kind: 'req' as const, req_id: 'fb1', method: 'GET' as const,
      path: '/api/v1/mobile/feed',
    };
    expect(await client.executeRpc(req, 'tok-owner')).toMatchObject({
      status: 401, body: { error: 'inbox_unauthorized' },
    });
    inboxOk = true;
    expect(await client.executeRpc(req, 'tok-owner')).toMatchObject({
      status: 403, body: { error: 'turns_forbidden' },
    });
  });

  it('propagates turns 401 fail-closed on /api/v1/mobile/feed 404 fallback when inbox is 200', async () => {
    const core = await startMockCore((req, res) => {
      if (req.url?.startsWith('/api/v1/inbox')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(LIVE_INBOX));
        return true;
      }
      if (req.url?.startsWith('/api/v1/turns')) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'turns_unauthorized' }));
        return true;
      }
      return false;
    });
    mockCore = core.server;
    const client = new LoopbackSynodxClient(core.url);
    const req = {
      schema: RPC_SCHEMA, kind: 'req' as const, req_id: 'fb-turns-401', method: 'GET' as const,
      path: '/api/v1/mobile/feed',
    };
    expect(await client.executeRpc(req, 'tok-owner')).toMatchObject({
      status: 401, body: { error: 'turns_unauthorized' },
    });
  });
});

const tempDirs: string[] = [];
const bridges: HostOutboundBridge[] = [];
  const relays: BlindRelayInstance[] = [];
  const servers: http.Server[] = [];
  const sockets: WebSocket[] = [];

  const makeTempDir = (): string => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s2-'));
    tempDirs.push(dir);
    return dir;
  };

  const trackRelay = (relay: BlindRelayInstance): BlindRelayInstance => {
    relays.push(relay);
    return relay;
  };

  const trackBridge = (bridge: HostOutboundBridge): HostOutboundBridge => {
    bridges.push(bridge);
    return bridge;
  };

  const trackSocket = (ws: WebSocket): WebSocket => {
    sockets.push(ws);
    return ws;
  };

  const trackServer = (server: http.Server): http.Server => {
    servers.push(server);
    return server;
  };

  afterEach(async () => {
    for (const ws of sockets.splice(0)) {
      if (ws.readyState !== WebSocket.CLOSED) ws.terminate();
    }
    for (const bridge of bridges.splice(0)) await bridge.stop();
    for (const relay of relays.splice(0)) await relay.close();
    for (const server of servers.splice(0)) await new Promise<void>((r) => server.close(() => r()));
    for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function statePath(dir: string): string {
    return path.join(dir, 'bridge-state.json');
  }

  function readStateJson(dir: string): Record<string, any> {
    return JSON.parse(readFileSync(statePath(dir), 'utf-8')) as Record<string, any>;
  }

  function cliEnv(stateDir: string, extra: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
    return {
      BRIDGE_STATE_DIR: stateDir,
      RELAY_WS_URL: 'ws://127.0.0.1:9/ws',
      RELAY_TICKET_SECRET: TICKET_SECRET,
      SYNODX_DEVICE_TOKEN: 'tok-cli-default-secret',
      ...extra,
    };
  }

  function parseCliJson(res: BridgeCliResult): Record<string, any> {
    expect(res.exitCode).toBe(0);
    return JSON.parse(res.stdout) as Record<string, any>;
  }

  async function pairViaCli(
    stateDir: string,
    deviceId: string,
    clientPubkey: string,
    extraEnv: Record<string, string | undefined> = {},
    extraArgs: string[] = [],
  ): Promise<{ out: CliPairOutput; bundle: PairingBundleV1 }> {
    const res = await runBridgeCliCommand(
      ['pair', '--device-id', deviceId, '--client-pubkey', clientPubkey, '--state-dir', stateDir, ...extraArgs],
      cliEnv(stateDir, extraEnv),
    );
    const out = parseCliJson(res) as unknown as CliPairOutput;
    const parsed = parsePairingInput(out.pairing_fragment);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) throw new Error('pairing_fragment_invalid');
    return { out, bundle: parsed.bundle };
  }

  async function startRelay(): Promise<string> {
    const relay = trackRelay(createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET }));
    const bound = await relay.listen(0, '127.0.0.1');
    return bound.wsUrl;
  }

  async function startEchoCore(seenAuth: string[] = []): Promise<{ url: string; server: http.Server }> {
    const core = await startMockCore((req, res) => {
      seenAuth.push(req.headers.authorization ?? '');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, url: req.url ?? '', auth: req.headers.authorization ?? '' }));
      return true;
    });
    trackServer(core.server);
    return { url: core.url, server: core.server };
  }

  async function connectTestClient(params: {
    relayWsUrl: string;
    hostId: string;
    deviceId: string;
    role: DeviceRole;
    keys: ExportedX25519KeyPair;
    hostPublicKey: string;
    keyEpoch?: number;
    initialSendSeq?: number;
    initialLastRecvSeq?: number;
    ticket?: string;
  }) {
    const ticket =
      params.ticket ??
      (await mintRelayTicket(TICKET_SECRET, {
        hostId: params.hostId,
        deviceId: params.deviceId,
        role: params.role,
      }));
    const url =
      `${params.relayWsUrl}?role=client&host_id=${encodeURIComponent(params.hostId)}` +
      `&device_id=${encodeURIComponent(params.deviceId)}&ticket=${encodeURIComponent(ticket)}`;
    const ws = trackSocket(new WebSocket(url));
    expect((await nextMessage(ws)).type).toBe('welcome');
    const session = await deriveE2eeSession({
      hostId: params.hostId,
      channelId: params.deviceId,
      role: 'client',
      localPrivateKeyPkcs8: params.keys.privateKeyPkcs8,
      peerPublicKey: params.hostPublicKey,
      keyEpoch: params.keyEpoch ?? 1,
      initialSendSeq: params.initialSendSeq,
      initialLastRecvSeq: params.initialLastRecvSeq,
    });
    const collector = createEventCollector(ws, session);
    return { ws, session, collector, ticket };
  }

  function connectBundleClient(
    bundle: PairingBundleV1,
    keys: ExportedX25519KeyPair,
    relayWsUrl: string,
    opts: { role?: DeviceRole; initialSendSeq?: number; initialLastRecvSeq?: number } = {},
  ) {
    return connectTestClient({
      relayWsUrl,
      hostId: bundle.host_id,
      deviceId: bundle.device_id,
      role: opts.role ?? 'owner',
      keys,
      hostPublicKey: bundle.host_pubkey,
      keyEpoch: bundle.key_epoch,
      initialSendSeq: opts.initialSendSeq,
      initialLastRecvSeq: opts.initialLastRecvSeq,
      ticket: bundle.relay_ticket,
    });
  }

  async function exercisePausedBroadcast(mode: 'revoke' | 'repair'): Promise<void> {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    const core = await startEchoCore();
    const store = await HostBridgeStore.open(dir, 'host-bc');
    const targetKeys = await generateX25519KeyPair();
    const otherKeys = await generateX25519KeyPair();
    const newKeys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-target', deviceToken: 'tok-target', clientPublicKey: targetKeys.publicKey, role: 'owner' });
    store.registerDevice({ deviceId: 'dev-other', deviceToken: 'tok-other', clientPublicKey: otherKeys.publicKey, role: 'viewer' });
    let armed = true;
    let paused!: () => void;
    const pausedP = new Promise<void>((r) => { paused = r; });
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const bridge = trackBridge(new HostOutboundBridge({
      relayWsUrl: wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: core.url,
      store,
      beforeBroadcastQueueHook: async (deviceId) => {
        if (armed && deviceId === 'dev-target') {
          armed = false;
          paused();
          await gate;
        }
      },
    }));
    await bridge.start();
    const target = await connectTestClient({ relayWsUrl: wsUrl, hostId: 'host-bc', deviceId: 'dev-target', role: 'owner', keys: targetKeys, hostPublicKey: store.hostPublicKey });
    const other = await connectTestClient({ relayWsUrl: wsUrl, hostId: 'host-bc', deviceId: 'dev-other', role: 'viewer', keys: otherKeys, hostPublicKey: store.hostPublicKey });
    const broadcastP = bridge.broadcastEvent({
      cursor_id: 'ep-bc:1',
      event_type: 'turn_awaiting_approval',
      state_revision: '1',
      payload: {},
    });
    await pausedP;
    expect((await other.collector.next()).event_type).toBe('turn_awaiting_approval');
    if (mode === 'revoke') {
      const res = await runBridgeCliCommand(['revoke', '--device-id', 'dev-target', '--state-dir', dir], cliEnv(dir));
      expect(res.exitCode).toBe(0);
    } else {
      const repaired = await pairViaCli(dir, 'dev-target', newKeys.publicKey, { SYNODX_DEVICE_TOKEN: 'tok-target-new' });
      expect(repaired.out.key_epoch).toBe(2);
    }
    release();
    await broadcastP;
    await new Promise((r) => setTimeout(r, 40));
    expect(target.collector.drain()).toEqual([]);
    expect(store.loadChannelWatermarks('dev-target', targetKeys.publicKey, 1)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });
    if (mode === 'repair') {
      expect(store.getDevice('dev-target')).toMatchObject({ keyEpoch: 2, clientPublicKey: newKeys.publicKey, revoked: false });
      expect(store.loadChannelWatermarks('dev-target', newKeys.publicKey, 2)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });
    } else {
      expect(store.getDevice('dev-target')?.revoked).toBe(true);
    }
  }

  it('resolves env defaults and parses CLI subcommands without throwing', () => {
    const defaults = resolveBridgeEnvDefaults({
      SYNODX_HOST_ID: ' h1 ',
      BRIDGE_STATE_DIR: ' /tmp/s ',
      RELAY_WS_URL: ' ws://x/ws ',
      PWA_BASE_URL: ' https://pwa/ ',
      SYNODX_LOCAL_URL: 'http://127.0.0.1:9999',
    });
    expect(defaults.explicitHostId).toBe('h1');
    expect(defaults.stateDir).toBe('/tmp/s');
    expect(defaults.relayWsUrl).toBe('ws://x/ws');
    expect(defaults.pwaBaseUrl).toBe('https://pwa/');
    expect(defaults.localSynodxUrl).toBe('http://127.0.0.1:9999');
    expect(defaults.fallbackHostId.length).toBeGreaterThan(0);
    expect(parseBridgeCliArgs([]).command).toBe('run');
    const parsed = parseBridgeCliArgs(['pair', '--device-id', 'dev-1', '--client-pubkey=abc', '--ttl-sec', '120']);
    expect(parsed.command).toBe('pair');
    expect(parsed.deviceId).toBe('dev-1');
    expect(parsed.clientPubkey).toBe('abc');
    expect(parsed.ttlSec).toBe(120);
    expect(parseBridgeCliArgs(['--state-dir', '/tmp/a']).command).toBe('run');
  });

  it('opens pre-S2 bridge-state.json (nested hostKeyPair, no revision) cleanly', async () => {
    const dir = makeTempDir();
    const hostKeys = await generateX25519KeyPair();
    const deviceKeys = await generateX25519KeyPair();
    const fixture = {
      schema: 'synodx-bridge-state/1',
      hostId: 'legacy-host',
      hostKeyPair: { publicKey: hostKeys.publicKey, privateKeyPkcs8: hostKeys.privateKeyPkcs8 },
      devices: {
        'dev-legacy': {
          deviceId: 'dev-legacy',
          deviceToken: 'tok-legacy-secret',
          clientPublicKey: deviceKeys.publicKey,
          role: 'owner',
          keyEpoch: 2,
          revoked: false,
          pairedAt: 1700000000,
        },
      },
    };
    writeFileSync(statePath(dir), JSON.stringify(fixture, null, 2) + '\n');
    const store = await HostBridgeStore.openExisting(dir);
    expect(store.hostId).toBe('legacy-host');
    expect(store.hostPublicKey).toBe(hostKeys.publicKey);
    expect(store.getDevice('dev-legacy')?.keyEpoch).toBe(2);
    const reopened = await HostBridgeStore.open(dir, undefined, { fallbackHostId: 'fallback-ignored' });
    expect(reopened.hostId).toBe('legacy-host');
    expect((await HostBridgeStore.preparePairContext(dir, 'dev-legacy')).nextKeyEpoch).toBe(3);
    const clone = store.getDevice('dev-legacy');
    if (clone) clone.revoked = true;
    expect(store.getDevice('dev-legacy')?.revoked).toBe(false);
  });

  it('fails closed with state_not_found on empty stateDir for read/revoke/mint-ticket commands', async () => {
    const dir = makeTempDir();
    const env = cliEnv(dir);
    const calls: string[][] = [
      ['info'],
      ['list-devices'],
      ['mint-ticket', '--device-id', 'dev-x'],
      ['revoke', '--device-id', 'dev-x'],
    ];
    for (const call of calls) {
      const res = await runBridgeCliCommand([...call, '--state-dir', dir], env);
      expect(res.exitCode).toBe(1);
      expect(res.stderr).toContain('state_not_found');
      expect(existsSync(statePath(dir))).toBe(false);
    }
    const nested = path.join(dir, 'nested', 'state');
    const resNested = await runBridgeCliCommand(['info', '--state-dir', nested], env);
    expect(resNested.exitCode).toBe(1);
    expect(resNested.stderr).toContain('state_not_found');
    expect(existsSync(nested)).toBe(false);
    expect(existsSync(path.join(dir, 'bridge-seq.json'))).toBe(false);
  });

  it('creates no bridge-state.json when the first pair fails validation', async () => {
    const keys = await generateX25519KeyPair();
    const cases: Array<{ extraEnv?: Record<string, string | undefined>; extraArgs?: string[] }> = [
      { extraArgs: ['--client-pubkey', 'not-valid-key'] },
      { extraArgs: ['--client-pubkey', 'A'.repeat(43)] },
      { extraEnv: { RELAY_TICKET_SECRET: undefined } },
      { extraEnv: { RELAY_WS_URL: 'wss://relay.example/#' } },
      { extraEnv: { RELAY_WS_URL: `wss://relay.example/${'a'.repeat(9000)}` } },
      { extraEnv: { PWA_BASE_URL: 'ftp://pwa.example/synodx' } },
      { extraEnv: { PWA_BASE_URL: 'https://user:pass@pwa.example/synodx' } },
    ];
    for (const item of cases) {
      const dir = makeTempDir();
      const baseArgs = ['pair', '--device-id', 'dev-fail', '--client-pubkey', keys.publicKey, '--state-dir', dir];
      const args = item.extraArgs ? [...baseArgs, ...item.extraArgs] : baseArgs;
      const res = await runBridgeCliCommand(args, cliEnv(dir, item.extraEnv));
      expect(res.exitCode).toBe(1);
      expect(res.stdout).toBe('');
      expect(existsSync(statePath(dir))).toBe(false);
    }
  });

  it('fails closed with state_corrupt and preserves malformed bridge-state.json bytes on pair', async () => {
    const keys = await generateX25519KeyPair();
    const payloads = [
      '{"broken":',
      JSON.stringify({ schema: 'wrong/1', hostId: 'h', hostKeyPair: { publicKey: 'AA', privateKeyPkcs8: 'AA' }, devices: {} }),
    ];
    for (const payload of payloads) {
      const dir = makeTempDir();
      writeFileSync(statePath(dir), payload, 'utf-8');
      const res = await runBridgeCliCommand(
        ['pair', '--device-id', 'dev-corrupt', '--client-pubkey', keys.publicKey, '--state-dir', dir],
        cliEnv(dir),
      );
      expect(res.exitCode).toBe(1);
      expect(res.stderr).toContain('state_corrupt');
      expect(readFileSync(statePath(dir), 'utf-8')).toBe(payload);
    }
    const dir = makeTempDir();
    const host = await generateX25519KeyPair();
    const malformed = {
      schema: 'synodx-bridge-state/1',
      hostId: 'h',
      hostKeyPair: { publicKey: host.publicKey, privateKeyPkcs8: host.privateKeyPkcs8 },
      devices: [] as unknown,
    };
    writeFileSync(statePath(dir), JSON.stringify(malformed));
    await expect(HostBridgeStore.open(dir, undefined, { fallbackHostId: 'x' })).rejects.toThrow('state_corrupt');
    await expect(HostBridgeStore.openExisting(dir)).rejects.toThrow('state_corrupt');
  });

  it('failed re-pair preserves prior device record and exact state bytes', async () => {
    const dir = makeTempDir();
    const keys = await generateX25519KeyPair();
    const first = await pairViaCli(dir, 'dev-keep-state', keys.publicKey, { SYNODX_DEVICE_TOKEN: 'tok-original' });
    expect(first.out.key_epoch).toBe(1);
    const beforeBytes = readFileSync(statePath(dir));
    const beforeRecord = { ...readStateJson(dir).devices['dev-keep-state'] };
    const newKeys = await generateX25519KeyPair();
    const badUrl = await runBridgeCliCommand(
      ['pair', '--device-id', 'dev-keep-state', '--client-pubkey', newKeys.publicKey, '--state-dir', dir, '--relay-ws-url', 'wss://relay.example/#'],
      cliEnv(dir, { SYNODX_DEVICE_TOKEN: 'tok-should-not-write' }),
    );
    expect(badUrl.exitCode).toBe(1);
    expect(badUrl.stderr).toContain('invalid_relay_ws_url');
    expect(readFileSync(statePath(dir)).equals(beforeBytes)).toBe(true);
    const oversized = await runBridgeCliCommand(
      ['pair', '--device-id', 'dev-keep-state', '--client-pubkey', newKeys.publicKey, '--state-dir', dir],
      cliEnv(dir, { SYNODX_DEVICE_TOKEN: 'tok-should-not-write', RELAY_WS_URL: `wss://relay.example/${'b'.repeat(9000)}` }),
    );
    expect(oversized.exitCode).toBe(1);
    expect(readFileSync(statePath(dir)).equals(beforeBytes)).toBe(true);
    expect(readStateJson(dir).devices['dev-keep-state']).toEqual(beforeRecord);
  });

  it('pairs multiple devices with distinct per-device key epochs matching bundles', async () => {
    const dir = makeTempDir();
    const keysA = await generateX25519KeyPair();
    const keysB = await generateX25519KeyPair();
    const keysC = await generateX25519KeyPair();
    const a1 = await pairViaCli(dir, 'dev-a', keysA.publicKey);
    expect(a1.bundle.key_epoch).toBe(1);
    const b1 = await pairViaCli(dir, 'dev-b', keysB.publicKey);
    expect(b1.bundle.key_epoch).toBe(1);
    const b2 = await pairViaCli(dir, 'dev-b', keysB.publicKey);
    expect(b2.bundle.key_epoch).toBe(2);
    const b3 = await pairViaCli(dir, 'dev-b', keysB.publicKey);
    expect(b3.bundle.key_epoch).toBe(3);
    const c1 = await pairViaCli(dir, 'dev-c', keysC.publicKey);
    expect(c1.bundle.key_epoch).toBe(1);
    const listRes = await runBridgeCliCommand(['list-devices', '--state-dir', dir], cliEnv(dir));
    const list = parseCliJson(listRes) as unknown as CliListDevicesOutput;
    const byId = Object.fromEntries(list.devices.map((d) => [d.device_id, d]));
    expect(byId['dev-a']?.key_epoch).toBe(1);
    expect(byId['dev-b']?.key_epoch).toBe(3);
    expect(byId['dev-c']?.key_epoch).toBe(1);
  });

  it('never leaks deviceToken, RELAY_TICKET_SECRET, or host private key in CLI output/stderr', async () => {
    const dir = makeTempDir();
    const keys = await generateX25519KeyPair();
    const deviceToken = 'tok-ultra-secret-value-987';
    const outputs: string[] = [];
    const pairRes = await runBridgeCliCommand(
      ['pair', '--device-id', 'dev-secret', '--client-pubkey', keys.publicKey, '--state-dir', dir, '--pwa-base-url', 'https://pwa.example/synodx'],
      cliEnv(dir, { SYNODX_DEVICE_TOKEN: deviceToken, RELAY_TICKET_SECRET: TICKET_SECRET }),
    );
    outputs.push(pairRes.stdout, pairRes.stderr);
    expect(pairRes.exitCode).toBe(0);
    const privateKey = readStateJson(dir).hostKeyPair.privateKeyPkcs8 as string;
    const mintRes = await runBridgeCliCommand(
      ['mint-ticket', '--device-id', 'dev-secret', '--state-dir', dir],
      cliEnv(dir, { SYNODX_DEVICE_TOKEN: deviceToken, RELAY_TICKET_SECRET: TICKET_SECRET }),
    );
    outputs.push(mintRes.stdout, mintRes.stderr);
    expect(mintRes.exitCode).toBe(0);
    const listRes = await runBridgeCliCommand(['list-devices', '--state-dir', dir], cliEnv(dir));
    outputs.push(listRes.stdout, listRes.stderr);
    expect(listRes.exitCode).toBe(0);
    expect(listRes.stdout).not.toContain('deviceToken');
    const errRes = await runBridgeCliCommand(
      ['pair', '--device-id', 'dev-secret', '--client-pubkey', 'bad-key', '--state-dir', dir],
      cliEnv(dir, { SYNODX_DEVICE_TOKEN: deviceToken, RELAY_TICKET_SECRET: TICKET_SECRET }),
    );
    outputs.push(errRes.stdout, errRes.stderr);
    expect(errRes.exitCode).toBe(1);
    for (const text of outputs) {
      expect(text).not.toContain(deviceToken);
      expect(text).not.toContain(TICKET_SECRET);
      expect(text).not.toContain(privateKey);
    }
  });

  it('serializes overlapping unrelated pair + revoke writers without losing either update', async () => {
    const dir = makeTempDir();
    const keysA = await generateX25519KeyPair();
    const keysB = await generateX25519KeyPair();
    const keysC = await generateX25519KeyPair();
    await pairViaCli(dir, 'dev-a', keysA.publicKey);
    await pairViaCli(dir, 'dev-b', keysB.publicKey);
    const [pairRes, revokeRes] = await Promise.all([
      runBridgeCliCommand(['pair', '--device-id', 'dev-c', '--client-pubkey', keysC.publicKey, '--state-dir', dir], cliEnv(dir)),
      runBridgeCliCommand(['revoke', '--device-id', 'dev-b', '--state-dir', dir], cliEnv(dir)),
    ]);
    expect(pairRes.exitCode).toBe(0);
    expect(revokeRes.exitCode).toBe(0);
    const state = readStateJson(dir);
    expect(state.devices['dev-a'].revoked).toBe(false);
    expect(state.devices['dev-b'].revoked).toBe(true);
    expect(state.devices['dev-c'].keyEpoch).toBe(1);
    expect(state.devices['dev-c'].revoked).toBe(false);
  });

  it('never steals a live holder lock even after staleLockMs and times out', async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, 'live.lock');
    let releaseHolder!: () => void;
    const holderGate = new Promise<void>((r) => { releaseHolder = r; });
    const holder = withStateLock(lockPath, async () => { await holderGate; }, { timeoutMs: 1000, staleLockMs: 25, retryMs: 5 });
    await waitFor(() => existsSync(lockPath));
    await new Promise((r) => setTimeout(r, 45));
    let err: unknown;
    try {
      await withStateLock(lockPath, () => 'stolen', { timeoutMs: 110, staleLockMs: 25, retryMs: 5 });
    } catch (e) {
      err = e;
    }
    expect((err as Error).message).toBe('state_lock_timeout');
    expect(existsSync(lockPath)).toBe(true);
    releaseHolder();
    await holder;
    expect(existsSync(lockPath)).toBe(false);
  });

  it('ABA-safe recovery leaves a fresh live primary lock untouched', async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, 'aba.lock');
    const isProcessAlive = (pid: number): boolean => pid === process.pid;
    writeFileSync(lockPath, JSON.stringify({ owner: 'dead-holder', pid: 999_999, createdAt: Date.now() - 60_000 }));
    let resumeWaiter2!: () => void;
    const waiter2Gate = new Promise<void>((r) => { resumeWaiter2 = r; });
    let waiter2Paused!: () => void;
    const waiter2PausedP = new Promise<void>((r) => { waiter2Paused = r; });
    const waiter2 = withStateLock(lockPath, () => 'waiter2', {
      timeoutMs: 800,
      staleLockMs: 40,
      retryMs: 5,
      isProcessAlive,
      onBeforeRecovery: async () => {
        waiter2Paused();
        await waiter2Gate;
      },
    });
    await waiter2PausedP;
    let releaseW1!: () => void;
    const w1Gate = new Promise<void>((r) => { releaseW1 = r; });
    let w1Acquired!: () => void;
    const w1Ready = new Promise<void>((r) => { w1Acquired = r; });
    const waiter1 = withStateLock(lockPath, async () => {
      w1Acquired();
      await w1Gate;
      return 'waiter1';
    }, { timeoutMs: 1000, staleLockMs: 40, retryMs: 5, isProcessAlive });
    await w1Ready;
    const w1LockText = readFileSync(lockPath, 'utf-8');
    expect(JSON.parse(w1LockText).pid).toBe(process.pid);
    resumeWaiter2();
    await new Promise((r) => setTimeout(r, 50));
    expect(readFileSync(lockPath, 'utf-8')).toBe(w1LockText);
    releaseW1();
    expect(await waiter1).toBe('waiter1');
    expect(await waiter2).toBe('waiter2');
  });

  it('fails closed with state_recovery_lock_stuck and leaves abandoned .recover untouched', async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, 'stuck.lock');
    const recoverPath = `${lockPath}.recover`;
    writeFileSync(lockPath, JSON.stringify({ owner: 'dead', pid: 999_998, createdAt: Date.now() - 60_000 }));
    writeFileSync(recoverPath, 'abandoned-recover');
    const lockBefore = readFileSync(lockPath, 'utf-8');
    let err: unknown;
    try {
      await withStateLock(lockPath, () => 'never', {
        timeoutMs: 70,
        staleLockMs: 20,
        retryMs: 5,
        isProcessAlive: () => false,
      });
    } catch (e) {
      err = e;
    }
    expect((err as Error).message.startsWith('state_recovery_lock_stuck')).toBe(true);
    expect((err as Error).message).toContain(recoverPath);
    expect(readFileSync(lockPath, 'utf-8')).toBe(lockBefore);
    expect(readFileSync(recoverPath, 'utf-8')).toBe('abandoned-recover');
  });

  it('recovers an empty 0-byte lockfile older than staleLockMs via stat mtimeMs', async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, 'empty.lock');
    writeFileSync(lockPath, '');
    const old = new Date(Date.now() - 60_000);
    utimesSync(lockPath, old, old);
    const result = await withStateLock(lockPath, (assertLockOwned) => {
      assertLockOwned();
      return 'recovered';
    }, { timeoutMs: 500, staleLockMs: 100, retryMs: 5 });
    expect(result).toBe('recovered');
    expect(existsSync(lockPath)).toBe(false);
  });

  it('assertLockOwned detects ownership loss and release never deletes a new holder lock', async () => {
    const dir = makeTempDir();
    const lockPath = path.join(dir, 'owner.lock');
    let acquired!: () => void;
    const acquiredP = new Promise<void>((r) => { acquired = r; });
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    let assertErr: unknown;
    const holder = withStateLock(lockPath, async (assertLockOwned) => {
      acquired();
      await gate;
      try {
        assertLockOwned();
      } catch (e) {
        assertErr = e;
      }
    }, { timeoutMs: 500, staleLockMs: 5000 });
    await acquiredP;
    const newHolder = { owner: 'new-holder-owner', pid: process.pid, createdAt: Date.now() };
    writeFileSync(lockPath, JSON.stringify(newHolder));
    release();
    await holder;
    expect((assertErr as Error).message).toBe('state_lock_lost');
    expect(JSON.parse(readFileSync(lockPath, 'utf-8')).owner).toBe('new-holder-owner');
  });

  it('keeps RPC B, broadcast, notifier, and other devices unblocked while RPC A hangs', async () => {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    let hangRes: ServerResponse | undefined;
    let hangEntered!: () => void;
    const hangEnteredP = new Promise<void>((r) => { hangEntered = r; });
    const core = await startMockCore((req, res) => {
      if (req.url?.includes('project=hang')) {
        hangRes = res;
        hangEntered();
        return true;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        schema: MOBILE_FEED_SCHEMA,
        host_id: 'host-nb',
        project_id: 'fast',
        dispatch_state: 'idle',
        inbox_revision: 1,
        pending_approvals: [],
        active_tasks: [],
        latest_cursor: 'ep-nb:1',
        auth: req.headers.authorization ?? '',
      }));
      return true;
    });
    trackServer(core.server);
    const store = await HostBridgeStore.open(dir, 'host-nb');
    const keysA = await generateX25519KeyPair();
    const keysB = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-nb-a', deviceToken: 'tok-nb-a', clientPublicKey: keysA.publicKey, role: 'owner' });
    store.registerDevice({ deviceId: 'dev-nb-b', deviceToken: 'tok-nb-b', clientPublicKey: keysB.publicKey, role: 'viewer' });
    const notified: string[] = [];
    const mockNotifier: NotifierChannel = {
      name: 'mock-s2',
      async send(summary) {
        notified.push(`${summary.project_id}:${summary.title}`);
        return { channel: 'mock-s2', ok: true };
      },
    };
    const bridge = trackBridge(new HostOutboundBridge({
      relayWsUrl: wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: core.url,
      store,
      notifier: new NotificationDispatcher([mockNotifier]),
    }));
    await bridge.start();
    const clientA = await connectTestClient({ relayWsUrl: wsUrl, hostId: 'host-nb', deviceId: 'dev-nb-a', role: 'owner', keys: keysA, hostPublicKey: store.hostPublicKey });
    const clientB = await connectTestClient({ relayWsUrl: wsUrl, hostId: 'host-nb', deviceId: 'dev-nb-b', role: 'viewer', keys: keysB, hostPublicKey: store.hostPublicKey });
    const hangPromise = sendRpc(clientA.ws, clientA.session, clientA.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'rpc-a-hang', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'hang' },
    });
    await hangEnteredP;
    const resB = await sendRpc(clientA.ws, clientA.session, clientA.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'rpc-b-fast', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'fast' },
    });
    expect(resB.status).toBe(200);
    const evtAP = clientA.collector.next();
    const evtBP = clientB.collector.next();
    await bridge.broadcastEvent(
      { cursor_id: 'ep-nb:1', event_type: 'turn_awaiting_approval', state_revision: '1', payload: {} },
      {
        severity: 'action_required',
        project_id: 'synodx',
        title: 'NB',
        summary: 'NB',
        action_kind: 'turn_approval',
        target_id: 't1',
        deep_link_fragment: '#/approvals/t1',
      },
    );
    expect((await evtAP).event_type).toBe('turn_awaiting_approval');
    expect((await evtBP).event_type).toBe('turn_awaiting_approval');
    expect(notified).toEqual(['synodx:NB']);
    const resBOther = await sendRpc(clientB.ws, clientB.session, clientB.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'rpc-b-other', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'fast' },
    });
    expect(resBOther.status).toBe(200);
    hangRes!.writeHead(200, { 'Content-Type': 'application/json' });
    hangRes!.end(JSON.stringify({
      schema: MOBILE_FEED_SCHEMA,
      host_id: 'host-nb',
      project_id: 'hang',
      dispatch_state: 'idle',
      inbox_revision: 1,
      pending_approvals: [],
      active_tasks: [],
      latest_cursor: 'ep-nb:1',
      released: true,
    }));
    expect((await hangPromise).status).toBe(200);
  });

  it('concurrent cold-init derives one session per device with strictly monotonic host sendSeq', async () => {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    const core = await startEchoCore();
    const store = await HostBridgeStore.open(dir, 'host-cold');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-cold', deviceToken: 'tok-cold', clientPublicKey: keys.publicKey, role: 'owner' });
    const derives = new Map<string, number>();
    const bridge = trackBridge(new HostOutboundBridge({
      relayWsUrl: wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: core.url,
      store,
      beforeSessionDeriveHook: (device) => {
        derives.set(device.deviceId, (derives.get(device.deviceId) ?? 0) + 1);
      },
    }));
    await bridge.start();
    const client = await connectTestClient({ relayWsUrl: wsUrl, hostId: 'host-cold', deviceId: 'dev-cold', role: 'owner', keys, hostPublicKey: store.hostPublicKey });
    const hostSeqs: number[] = [];
    client.ws.on('message', (data) => {
      const frame = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
      if (isValidE2eeWireFrame(frame) && frame.sender === 'host') hostSeqs.push(frame.seq);
    });
    const reqIds = Array.from({ length: 5 }, (_, i) => `cold-${i}`);
    const responses = reqIds.map((reqId) => client.collector.waitResponse(reqId));
    for (const reqId of reqIds) {
      const frame = await client.session.seal({
        schema: RPC_SCHEMA, kind: 'req', req_id: reqId, method: 'GET', path: '/api/v1/projects',
      });
      client.ws.send(JSON.stringify(frame));
    }
    const results = await Promise.all(responses);
    expect(results.every((r) => r.status === 200)).toBe(true);
    expect(derives.get('dev-cold')).toBe(1);
    expect(hostSeqs.length).toBe(5);
    for (let i = 1; i < hostSeqs.length; i += 1) {
      expect(hostSeqs[i]!).toBeGreaterThan(hostSeqs[i - 1]!);
    }
  });

  it('Phase A uses one device snapshot: live re-pair during session derivation never mixes token or watermark', async () => {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    const seenAuth: string[] = [];
    const core = await startEchoCore(seenAuth);
    const store = await HostBridgeStore.open(dir, 'host-snap');
    const oldKeys = await generateX25519KeyPair();
    const newKeys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-snap', deviceToken: 'tok-snap-old', clientPublicKey: oldKeys.publicKey, role: 'owner' });
    let repairOut: CliPairOutput | null = null;
    let repaired = false;
    const bridge = trackBridge(new HostOutboundBridge({
      relayWsUrl: wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: core.url,
      store,
      beforeSessionDeriveHook: async (device) => {
        if (device.deviceId !== 'dev-snap' || repaired) return;
        repaired = true;
        const res = await runBridgeCliCommand(
          ['pair', '--device-id', 'dev-snap', '--client-pubkey', newKeys.publicKey, '--state-dir', dir],
          cliEnv(dir, { SYNODX_DEVICE_TOKEN: 'tok-snap-new' }),
        );
        repairOut = parseCliJson(res) as unknown as CliPairOutput;
      },
    }));
    await bridge.start();
    const oldClient = await connectTestClient({ relayWsUrl: wsUrl, hostId: 'host-snap', deviceId: 'dev-snap', role: 'owner', keys: oldKeys, hostPublicKey: store.hostPublicKey });
    const rawFrames: unknown[] = [];
    oldClient.ws.on('message', (data) => rawFrames.push(JSON.parse(data.toString('utf-8'))));
    oldClient.ws.send(JSON.stringify(await oldClient.session.seal({
      schema: RPC_SCHEMA, kind: 'req', req_id: 'snap-old', method: 'GET', path: '/api/v1/projects',
    })));
    await waitFor(() => repaired);
    await new Promise((r) => setTimeout(r, 80));
    expect(repaired).toBe(true);
    expect((repairOut as CliPairOutput | null)?.key_epoch).toBe(2);
    // S7 dispatch-time re-check aborts stale epoch-1 RPC before Core is even called.
    expect(seenAuth).toEqual([]);
    expect(rawFrames.length).toBe(0);
    expect(store.loadChannelWatermarks('dev-snap', oldKeys.publicKey, 1)).toEqual({ sendSeq: 0, lastRecvSeq: 1 });
    expect(store.loadChannelWatermarks('dev-snap', newKeys.publicKey, 2)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });
    expect(store.getDevice('dev-snap')).toMatchObject({ keyEpoch: 2, deviceToken: 'tok-snap-new', revoked: false });
  });

  it('Phase B/C discards an in-flight RPC response after live re-pair while replacement RPC succeeds', async () => {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    let hangRes: ServerResponse | undefined;
    let hangAuth = '';
    let entered!: () => void;
    const enteredP = new Promise<void>((r) => { entered = r; });
    const authLog: string[] = [];
    const core = await startMockCore((req, res) => {
      const auth = req.headers.authorization ?? '';
      authLog.push(auth);
      if (req.url?.includes('project=hang')) {
        hangRes = res;
        hangAuth = auth;
        entered();
        return true;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, auth }));
      return true;
    });
    trackServer(core.server);
    const store = await HostBridgeStore.open(dir, 'host-flight');
    const oldKeys = await generateX25519KeyPair();
    const newKeys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-flight', deviceToken: 'tok-flight-old', clientPublicKey: oldKeys.publicKey, role: 'owner' });
    const bridge = trackBridge(new HostOutboundBridge({ relayWsUrl: wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: core.url, store }));
    await bridge.start();
    const oldClient = await connectTestClient({ relayWsUrl: wsUrl, hostId: 'host-flight', deviceId: 'dev-flight', role: 'owner', keys: oldKeys, hostPublicKey: store.hostPublicKey });
    const oldResP = oldClient.collector.waitResponse('flight-old');
    oldClient.ws.send(JSON.stringify(await oldClient.session.seal({
      schema: RPC_SCHEMA, kind: 'req', req_id: 'flight-old', method: 'GET', path: '/api/v1/projects', query: { project: 'hang' },
    })));
    await enteredP;
    const repaired = await pairViaCli(dir, 'dev-flight', newKeys.publicKey, { SYNODX_DEVICE_TOKEN: 'tok-flight-new' });
    expect(repaired.out.key_epoch).toBe(2);
    const replacement = await connectBundleClient(repaired.bundle, newKeys, wsUrl);
    const replacementFrames: Array<Record<string, unknown>> = [];
    replacement.ws.on('message', (data) => replacementFrames.push(JSON.parse(data.toString('utf-8')) as Record<string, unknown>));
    hangRes!.writeHead(200, { 'Content-Type': 'application/json' });
    hangRes!.end(JSON.stringify({ ok: true, auth: hangAuth }));
    await new Promise((r) => setTimeout(r, 80));
    expect(replacementFrames.length).toBe(0);
    const resB = await sendRpc(replacement.ws, replacement.session, replacement.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'flight-new', method: 'GET', path: '/api/v1/projects',
    });
    expect(resB.status).toBe(200);
    expect(resB.body).toMatchObject({ ok: true, auth: 'Bearer tok-flight-new' });
    expect(authLog).toContain('Bearer tok-flight-old');
    expect(authLog[authLog.length - 1]).toBe('Bearer tok-flight-new');
    void oldResP;
  });

  it('queued broadcast discarded after cross-process CLI revoke while unaffected device receives', async () => {
    await exercisePausedBroadcast('revoke');
  });

  it('queued broadcast discarded after cross-process CLI re-pair while unaffected device receives', async () => {
    await exercisePausedBroadcast('repair');
  });

  it('re-pairs at keyEpoch 1 after host-state wipe despite existing bridge-seq.json', async () => {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    const core = await startEchoCore();
    const keys = await generateX25519KeyPair();
    const seedEnv = { SYNODX_HOST_ID: 'host-wipe' };
    const first = await pairViaCli(dir, 'dev-wipe', keys.publicKey, seedEnv);
    expect(first.bundle.key_epoch).toBe(1);
    const store1 = await HostBridgeStore.openExisting(dir, 'host-wipe');
    const bridge1 = trackBridge(new HostOutboundBridge({ relayWsUrl: wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: core.url, store: store1 }));
    await bridge1.start();
    const client1 = await connectBundleClient(first.bundle, keys, wsUrl);
    const res1 = await sendRpc(client1.ws, client1.session, client1.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'wipe-1', method: 'GET', path: '/api/v1/projects',
    });
    expect(res1.status).toBe(200);
    await bridge1.stop();
    unlinkSync(statePath(dir));
    expect(existsSync(path.join(dir, 'bridge-seq.json'))).toBe(true);
    const second = await pairViaCli(dir, 'dev-wipe', keys.publicKey, seedEnv);
    expect(second.bundle.key_epoch).toBe(1);
    expect(second.bundle.host_pubkey).not.toBe(first.bundle.host_pubkey);
    expect(second.bundle.host_id).toBe('host-wipe');
    const store2 = await HostBridgeStore.openExisting(dir, 'host-wipe');
    const bridge2 = trackBridge(new HostOutboundBridge({ relayWsUrl: wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: core.url, store: store2 }));
    await bridge2.start();
    const client2 = await connectBundleClient(second.bundle, keys, wsUrl);
    const res2 = await sendRpc(client2.ws, client2.session, client2.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'wipe-2', method: 'GET', path: '/api/v1/projects',
    });
    expect(res2.status).toBe(200);
  });

  it('live daemon keeps persisted hostId, survives restart with watermarks, and rejects pre-restart replay frames', async () => {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    const core = await startEchoCore();
    const keepKeys = await generateX25519KeyPair();
    const newKeys = await generateX25519KeyPair();
    const hostEnv = { SYNODX_HOST_ID: 'custom-host-s2' };
    const defaults = resolveBridgeEnvDefaults(cliEnv(dir, hostEnv));
    const store1 = await HostBridgeStore.open(dir, undefined, {
      explicitHostId: defaults.explicitHostId,
      fallbackHostId: defaults.fallbackHostId,
    });
    expect(store1.hostId).toBe('custom-host-s2');
    const keep = await pairViaCli(dir, 'dev-keep', keepKeys.publicKey, { ...hostEnv, SYNODX_DEVICE_TOKEN: 'tok-keep' });
    const bridge1 = trackBridge(new HostOutboundBridge({ relayWsUrl: wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: core.url, store: store1 }));
    await bridge1.start();
    const keepClient = await connectBundleClient(keep.bundle, keepKeys, wsUrl);
    expect((await sendRpc(keepClient.ws, keepClient.session, keepClient.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'keep-1', method: 'GET', path: '/api/v1/projects',
    })).status).toBe(200);
    const paired = await pairViaCli(dir, 'dev-new', newKeys.publicKey, { SYNODX_DEVICE_TOKEN: 'tok-new' });
    expect(paired.out.host_id).toBe('custom-host-s2');
    expect(paired.bundle.host_id).toBe('custom-host-s2');
    const client1 = await connectBundleClient(paired.bundle, newKeys, wsUrl);
    const hostFrames1: Array<Record<string, unknown>> = [];
    client1.ws.on('message', (data) => hostFrames1.push(JSON.parse(data.toString('utf-8')) as Record<string, unknown>));
    const clientFrame1 = await client1.session.seal({
      schema: RPC_SCHEMA, kind: 'req', req_id: 'new-1', method: 'GET', path: '/api/v1/projects',
    });
    const res1P = client1.collector.waitResponse('new-1');
    client1.ws.send(JSON.stringify(clientFrame1));
    expect((await res1P).status).toBe(200);
    const hostResponseFrame1 = hostFrames1.find((f) => isValidE2eeWireFrame(f) && f.recipient === 'client');
    expect(hostResponseFrame1).toBeDefined();
    const reloaded = await connectBundleClient(paired.bundle, newKeys, wsUrl, { initialSendSeq: 1, initialLastRecvSeq: 1 });
    const res2 = await sendRpc(reloaded.ws, reloaded.session, reloaded.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'new-2', method: 'GET', path: '/api/v1/projects',
    });
    expect(res2.status).toBe(200);
    await bridge1.stop();
    const store2 = await HostBridgeStore.open(dir, undefined, {
      explicitHostId: 'custom-host-s2',
      fallbackHostId: defaults.fallbackHostId,
    });
    const bridge2 = trackBridge(new HostOutboundBridge({ relayWsUrl: wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: core.url, store: store2 }));
    await bridge2.start();
    const res3 = await sendRpc(reloaded.ws, reloaded.session, reloaded.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'new-3', method: 'GET', path: '/api/v1/projects',
    });
    expect(res3.status).toBe(200);
    await expect(reloaded.session.open(hostResponseFrame1!)).rejects.toMatchObject({ code: 'e2ee_replay_detected' });
    const wm = store2.loadChannelWatermarks('dev-new', newKeys.publicKey, 1);
    const hostCheck = await deriveE2eeSession({
      hostId: store2.hostId,
      channelId: 'dev-new',
      role: 'host',
      localPrivateKeyPkcs8: store2.hostPrivateKeyPkcs8,
      peerPublicKey: newKeys.publicKey,
      keyEpoch: 1,
      initialSendSeq: wm.sendSeq,
      initialLastRecvSeq: wm.lastRecvSeq,
    });
    await expect(hostCheck.open(clientFrame1)).rejects.toMatchObject({ code: 'e2ee_replay_detected' });
  });

  it('live CLI re-pair and revoke take effect without daemon restart, keep other devices, and preserve revocations on daemon save', async () => {
    const wsUrl = await startRelay();
    const dir = makeTempDir();
    const core = await startEchoCore();
    const keepKeys = await generateX25519KeyPair();
    const keysV1 = await generateX25519KeyPair();
    const keysV2 = await generateX25519KeyPair();
    const store = await HostBridgeStore.open(dir, undefined, { explicitHostId: 'custom-host-s2', fallbackHostId: 'fallback' });
    const keep = await pairViaCli(dir, 'dev-keep', keepKeys.publicKey, { SYNODX_HOST_ID: 'custom-host-s2', SYNODX_DEVICE_TOKEN: 'tok-keep' });
    const bridge = trackBridge(new HostOutboundBridge({ relayWsUrl: wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: core.url, store }));
    await bridge.start();
    const keepClient = await connectBundleClient(keep.bundle, keepKeys, wsUrl);
    const req = (id: string) => ({ schema: RPC_SCHEMA, kind: 'req' as const, req_id: id, method: 'GET' as const, path: '/api/v1/projects' });
    expect((await sendRpc(keepClient.ws, keepClient.session, keepClient.collector, req('keep-live-1'))).status).toBe(200);
    const first = await pairViaCli(dir, 'dev-live', keysV1.publicKey, { SYNODX_DEVICE_TOKEN: 'tok-live-v1' });
    expect(first.out.key_epoch).toBe(1);
    const clientV1 = await connectBundleClient(first.bundle, keysV1, wsUrl);
    expect((await sendRpc(clientV1.ws, clientV1.session, clientV1.collector, req('live-v1-1'))).status).toBe(200);
    const repaired = await pairViaCli(dir, 'dev-live', keysV2.publicKey, { SYNODX_DEVICE_TOKEN: 'tok-live-v2' });
    expect(repaired.out.key_epoch).toBe(2);
    const clientV2 = await connectBundleClient(repaired.bundle, keysV2, wsUrl);
    const resV2 = await sendRpc(clientV2.ws, clientV2.session, clientV2.collector, req('live-v2-1'));
    expect(resV2.status).toBe(200);
    expect(resV2.body).toMatchObject({ ok: true, auth: 'Bearer tok-live-v2' });
    const revokeRes = await runBridgeCliCommand(['revoke', '--device-id', 'dev-live', '--state-dir', dir], cliEnv(dir));
    const revokeOut = parseCliJson(revokeRes) as { already_revoked: boolean; revoked: boolean };
    expect(revokeOut.revoked).toBe(true);
    expect(revokeOut.already_revoked).toBe(false);
    const closed = new Promise<number>((resolve) => clientV2.ws.once('close', (code) => resolve(code)));
    clientV2.ws.send(JSON.stringify(await clientV2.session.seal(req('live-v2-after-revoke'))));
    expect(await closed).toBe(4003);
    expect((await sendRpc(keepClient.ws, keepClient.session, keepClient.collector, req('keep-live-2'))).status).toBe(200);
    expect(bridge.revokeDevice('dev-keep')).toBe(true);
    const listRes = await runBridgeCliCommand(['list-devices', '--state-dir', dir], cliEnv(dir));
    const list = parseCliJson(listRes) as unknown as CliListDevicesOutput;
    const byId = Object.fromEntries(list.devices.map((d) => [d.device_id, d]));
    expect(byId['dev-live']?.revoked).toBe(true);
    expect(byId['dev-keep']?.revoked).toBe(true);
  });

  it('binds cached devices to the exact fd stat signature across a concurrent atomic commit', async () => {
    const dir = makeTempDir();
    const earlyKeys = await generateX25519KeyPair();
    const lateKeys = await generateX25519KeyPair();
    const writer = await HostBridgeStore.open(dir, 'host-toctou');
    writer.registerDevice({
      deviceId: 'dev-early', deviceToken: 'tok-early', clientPublicKey: earlyKeys.publicKey, role: 'viewer',
    });
    const sigBefore = statSig(statePath(dir));
    const separate = await HostBridgeStore.openExisting(dir, 'host-toctou');
    let armed = true;
    let committedSig: string | null = null;
    setBridgeStateReadHook(() => {
      if (!armed) return;
      armed = false;
      separate.registerDevice({
        deviceId: 'dev-late', deviceToken: 'tok-late', clientPublicKey: lateKeys.publicKey, role: 'owner',
      });
      committedSig = statSig(statePath(dir));
    });
    try {
      const reader = await HostBridgeStore.open(dir, 'host-toctou');
      expect(armed).toBe(false);
      expect(committedSig).not.toBeNull();
      expect(committedSig).not.toBe(sigBefore);
      expect(reader.getDevice('dev-early')?.deviceId).toBe('dev-early');
      expect(reader.getDevice('dev-late')?.deviceId).toBe('dev-late');
      expect(reader.listAllDevices().map((d) => d.deviceId).sort()).toEqual(['dev-early', 'dev-late']);
      const direct = readBridgeStateWithSig(statePath(dir));
      expect(direct?.sig).toBe(statSig(statePath(dir)));
      expect(direct?.state.devices['dev-late']?.deviceId).toBe('dev-late');
    } finally {
      setBridgeStateReadHook(undefined);
    }
  });

  it('fails closed with state_corrupt on malformed nested device entries and bad host key material, preserving bytes', async () => {
    const host = await generateX25519KeyPair();
    const device = await generateX25519KeyPair();
    const validDevice = {
      deviceId: 'dev-good', deviceToken: 'tok-good', clientPublicKey: device.publicKey,
      role: 'viewer', keyEpoch: 1, revoked: false, pairedAt: 1700000000,
    };
    const shortKey = 'A'.repeat(14); // 10 decoded bytes
    const badDevices: Record<string, unknown>[] = [
      { 'dev-bad': null },
      { 'dev-bad': [validDevice] },
      { 'dev-bad': { ...validDevice, deviceId: 'mismatch' } },
      { 'dev-bad': { ...validDevice, deviceId: 'dev-bad', role: 'admin' } },
      { 'dev-bad': { ...validDevice, deviceId: 'dev-bad', deviceToken: '' } },
      { 'dev-bad': { ...validDevice, deviceId: 'dev-bad', clientPublicKey: shortKey } },
      { 'dev-bad': { ...validDevice, deviceId: 'dev-bad', keyEpoch: 0 } },
      { 'dev-bad': { ...validDevice, deviceId: 'dev-bad', revoked: 'no' } },
      { 'dev-bad': { ...validDevice, deviceId: 'dev-bad', pairedAt: -1 } },
    ];
    const makePayload = (hostKeyPair: unknown, devices: unknown): string => JSON.stringify({
      schema: 'synodx-bridge-state/1', hostId: 'h', hostKeyPair, devices,
    });
    const payloads = [
      makePayload({ publicKey: shortKey, privateKeyPkcs8: host.privateKeyPkcs8 }, {}),
      makePayload({ publicKey: host.publicKey, privateKeyPkcs8: shortKey }, {}),
      ...badDevices.map((devices) =>
        makePayload({ publicKey: host.publicKey, privateKeyPkcs8: host.privateKeyPkcs8 }, devices)),
    ];
    for (const payload of payloads) {
      const dir = makeTempDir();
      writeFileSync(statePath(dir), payload, 'utf-8');
      await expect(HostBridgeStore.open(dir, undefined, { fallbackHostId: 'x' })).rejects.toThrow('state_corrupt');
      await expect(HostBridgeStore.openExisting(dir)).rejects.toThrow('state_corrupt');
      await expect(HostBridgeStore.preparePairContext(dir, 'dev-corrupt', undefined, 'x')).rejects.toThrow('state_corrupt');
      const res = await runBridgeCliCommand(
        ['pair', '--device-id', 'dev-corrupt', '--client-pubkey', device.publicKey, '--state-dir', dir],
        cliEnv(dir),
      );
      expect(res.exitCode).toBe(1);
      expect(res.stderr).toContain('state_corrupt');
      expect(readFileSync(statePath(dir), 'utf-8')).toBe(payload);
    }
  });

  it('validates candidate state before atomic write on invalid device records, preserving bytes and valid pairings', async () => {
    const dir = makeTempDir();
    const validKeys = await generateX25519KeyPair();
    const store = await HostBridgeStore.open(dir, 'host-validate');
    store.registerDevice({
      deviceId: 'dev-valid', deviceToken: 'tok-valid', clientPublicKey: validKeys.publicKey, role: 'owner',
    });
    const before = readFileSync(statePath(dir));
    const badCases = [
      { deviceId: 'dev-bad', deviceToken: '', clientPublicKey: validKeys.publicKey, role: 'viewer' as const },
      { deviceId: 'dev-bad', deviceToken: 'tok-bad', clientPublicKey: 'short', role: 'viewer' as const },
      { deviceId: 'bad id!', deviceToken: 'tok-bad', clientPublicKey: validKeys.publicKey, role: 'viewer' as const },
      { deviceId: 'dev-bad', deviceToken: 'tok-bad', clientPublicKey: validKeys.publicKey, role: 'admin' as unknown as DeviceRole },
    ];

    for (const bad of badCases) {
      expect(() => store.registerDevice(bad)).toThrow('state_corrupt');
      expect(readFileSync(statePath(dir)).equals(before)).toBe(true);
      await expect(store.registerDeviceAsync(bad)).rejects.toThrow('state_corrupt');
      expect(readFileSync(statePath(dir)).equals(before)).toBe(true);

      const ctx = await HostBridgeStore.preparePairContext(dir, bad.deviceId);
      await expect(HostBridgeStore.commitPairedDevice(dir, {
        ctx,
        deviceId: bad.deviceId,
        deviceToken: bad.deviceToken,
        clientPublicKey: bad.clientPublicKey,
        role: bad.role,
        expectedKeyEpoch: ctx.nextKeyEpoch,
      })).rejects.toThrow('state_corrupt');
      expect(readFileSync(statePath(dir)).equals(before)).toBe(true);

      const freshDir = makeTempDir();
      const freshKeys = await generateX25519KeyPair();
      await expect(HostBridgeStore.commitPairedDevice(freshDir, {
        ctx: {
          isNewHost: true,
          hostId: 'host-new',
          hostPublicKey: freshKeys.publicKey,
          hostPrivateKeyPkcs8: freshKeys.privateKeyPkcs8,
          nextKeyEpoch: 1,
          revision: 0,
        },
        deviceId: bad.deviceId,
        deviceToken: bad.deviceToken,
        clientPublicKey: bad.clientPublicKey,
        role: bad.role,
        expectedKeyEpoch: 1,
      })).rejects.toThrow('state_corrupt');
      expect(existsSync(statePath(freshDir))).toBe(false);
    }

    expect(store.getDevice('dev-valid')?.deviceToken).toBe('tok-valid');
    expect(store.getDevice('dev-bad')).toBeUndefined();
    expect(store.listAllDevices().map((d) => d.deviceId)).toEqual(['dev-valid']);
    expect(readFileSync(statePath(dir)).equals(before)).toBe(true);

    const reopened = await HostBridgeStore.openExisting(dir);
    expect(reopened.getDevice('dev-valid')?.deviceToken).toBe('tok-valid');
    expect(reopened.listAllDevices().map((d) => d.deviceId)).toEqual(['dev-valid']);
    expect(readFileSync(statePath(dir)).equals(before)).toBe(true);
  });

  it('resolves run overrides with the same precedence as pair and opens the persisted host', async () => {
    const dir = makeTempDir();
    const hostId = 'override-host-s2';
    const relayWsUrl = 'wss://relay.override.example/ws';
    const pwaBaseUrl = 'https://pwa.override.example/synodx';
    const keys = await generateX25519KeyPair();
    const env = cliEnv(dir, {
      SYNODX_HOST_ID: 'env-host-should-lose',
      RELAY_WS_URL: 'wss://relay.env.example/ws',
      PWA_BASE_URL: 'https://pwa.env.example/synodx',
    });
    const pairRes = await runBridgeCliCommand(
      ['pair', '--device-id', 'dev-run', '--client-pubkey', keys.publicKey,
        '--state-dir', dir, '--host-id', hostId, '--relay-ws-url', relayWsUrl],
      env,
    );
    const paired = parseCliJson(pairRes) as unknown as CliPairOutput;
    const runRes = await runBridgeCliCommand(
      ['run', '--state-dir', dir, '--host-id', hostId, '--relay-ws-url', relayWsUrl, '--pwa-base-url', pwaBaseUrl],
      env,
    );
    expect(runRes.exitCode).toBe(0);
    expect(runRes.runDaemon).toBe(true);
    const cfg = runRes.daemonConfig;
    expect(cfg).toBeDefined();
    const defaults = resolveBridgeEnvDefaults(env);
    expect(cfg!.stateDir).toBe(dir);
    expect(cfg!.explicitHostId).toBe(hostId);
    expect(cfg!.relayWsUrl).toBe(paired.relay_ws_url);
    expect(cfg!.pwaBaseUrl).toBe(pwaBaseUrl);
    expect(cfg!.fallbackHostId).toBe(defaults.fallbackHostId);
    expect(cfg!.localSynodxUrl).toBe(defaults.localSynodxUrl);
    const store = await HostBridgeStore.open(cfg!.stateDir, undefined, {
      explicitHostId: cfg!.explicitHostId,
      fallbackHostId: cfg!.fallbackHostId,
    });
    expect(store.hostId).toBe(paired.host_id);
    expect(store.hostPublicKey).toBe(paired.host_pubkey);
    expect(store.getDevice('dev-run')?.deviceId).toBe('dev-run');
    const badRun = await runBridgeCliCommand(['run', '--device-id', 'dev-run'], env);
    expect(badRun.exitCode).toBe(1);
    expect(badRun.stderr).toContain('unsupported_run_flag:--device-id');
  });

describe('WP-S3-1 Part B: @synodx/bridge longconn + multihost deeplink', () => {
  const HOST_A = 'host-a';
  const PROJ_B = 'proj-b';
  const FEISHU_NOW_MS = 1_760_000_000_000;
  const FEISHU_NOW_SEC = Math.floor(FEISHU_NOW_MS / 1000);
  const BINDINGS: readonly FeishuOpenIdBinding[] = [
    { openId: 'ou_owner', deviceId: 'dev-owner', role: 'owner' },
    { openId: 'ou_operator', deviceId: 'dev-operator', role: 'operator' },
    { openId: 'ou_viewer', deviceId: 'dev-viewer', role: 'viewer' },
  ];
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    for (const cleanup of cleanups.splice(0)) await cleanup();
  });

  interface BinaryFrameRecord {
    frame: FeishuPbFrame;
    atMs: number;
  }

  interface FeishuWsHarness {
    apiBaseUrl: string;
    wsUrl: string;
    serviceId: number;
    endpointBodies: Array<Record<string, unknown>>;
    binaryFrames: BinaryFrameRecord[];
    textFrames: string[];
    serverSockets: Set<WebSocket>;
    sendBinary(frame: FeishuPbFrame): void;
    sendText(text: string): void;
    waitForBinary(
      predicate: (rec: BinaryFrameRecord) => boolean,
      timeoutMs?: number,
    ): Promise<BinaryFrameRecord>;
    clear(): void;
    close(): Promise<void>;
  }

  async function createFeishuWsHarness(serviceId = 100, pingIntervalSec = 120): Promise<FeishuWsHarness> {
    const binaryFrames: BinaryFrameRecord[] = [];
    const textFrames: string[] = [];
    const endpointBodies: Array<Record<string, unknown>> = [];
    const serverSockets = new Set<WebSocket>();
    let port = 0;
    const server = http.createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/callback/ws/endpoint') {
        let buf = '';
        req.on('data', (chunk) => { buf += chunk.toString('utf-8'); });
        req.on('end', () => {
          endpointBodies.push(JSON.parse(buf || '{}') as Record<string, unknown>);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            code: 0,
            data: {
              URL: `ws://127.0.0.1:${port}/ws?service_id=${serviceId}`,
              ClientConfig: {
                PingInterval: pingIntervalSec,
                ReconnectInterval: 1,
                ReconnectCount: 1,
                ReconnectNonce: 1,
              },
            },
          }));
        });
        return;
      }
      res.writeHead(404).end();
    });
    const wss = new WebSocketServer({ server, path: '/ws' });
    wss.on('connection', (socket) => {
      serverSockets.add(socket);
      socket.on('message', (data, isBinary) => {
        if (!isBinary) {
          textFrames.push(data.toString('utf-8'));
          return;
        }
        try {
          binaryFrames.push({ frame: decodeFeishuFrame(new Uint8Array(data as Buffer)), atMs: Date.now() });
        } catch {
          // Ignore malformed binary frames.
        }
      });
      socket.on('close', () => serverSockets.delete(socket));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    port = (server.address() as AddressInfo).port;
    return {
      apiBaseUrl: `http://127.0.0.1:${port}`,
      wsUrl: `ws://127.0.0.1:${port}/ws?service_id=${serviceId}`,
      serviceId,
      endpointBodies,
      binaryFrames,
      textFrames,
      serverSockets,
      sendBinary(frame) {
        const bytes = Buffer.from(encodeFeishuFrame(frame));
        for (const socket of serverSockets) {
          if (socket.readyState === WebSocket.OPEN) socket.send(bytes);
        }
      },
      sendText(text) {
        for (const socket of serverSockets) {
          if (socket.readyState === WebSocket.OPEN) socket.send(text);
        }
      },
      async waitForBinary(predicate, timeoutMs = 4000) {
        const start = Date.now();
        while (Date.now() - start <= timeoutMs) {
          const found = binaryFrames.find(predicate);
          if (found) return found;
          await new Promise((r) => setTimeout(r, 10));
        }
        throw new Error('feishu_wait_for_binary_timeout');
      },
      clear() {
        binaryFrames.length = 0;
        textFrames.length = 0;
      },
      async close() {
        for (const socket of serverSockets) socket.terminate();
        await new Promise<void>((r) => wss.close(() => server.close(() => r())));
      },
    };
  }

  function frameToast(rec: BinaryFrameRecord): { type: string; content: string } | undefined {
    const raw = rec.frame.payload ? Buffer.from(rec.frame.payload).toString('utf-8') : '';
    const parsed = JSON.parse(raw) as { data?: string };
    if (!parsed.data) return undefined;
    return (JSON.parse(Buffer.from(parsed.data, 'base64').toString('utf-8')) as {
      toast?: { type: string; content: string };
    }).toast;
  }

  function responseCode(rec: BinaryFrameRecord): number | undefined {
    const raw = rec.frame.payload ? Buffer.from(rec.frame.payload).toString('utf-8') : '';
    return (JSON.parse(raw) as { code?: number }).code;
  }

  function isResponseToast(rec: BinaryFrameRecord, content?: string): boolean {
    if (rec.frame.method !== 1) return false;
    const toast = frameToast(rec);
    return !!toast && (content === undefined || toast.content === content);
  }

  function dataFrame(
    json: unknown,
    serviceId: number,
    headers: Record<string, string> = {},
    seqId = 42n,
    logId = 7n,
  ): FeishuPbFrame {
    return {
      seqId,
      logId,
      service: serviceId,
      method: 1,
      headers: [['type', 'data'], ...Object.entries(headers)].map(([key, value]) => ({ key, value })),
      payload: Buffer.from(JSON.stringify(json), 'utf-8'),
    };
  }

  function chunkFrame(
    serviceId: number,
    messageId: string,
    sum: number,
    seq: number,
    payload: string,
    seqId = 42n,
  ): FeishuPbFrame {
    return {
      seqId,
      logId: 7n,
      service: serviceId,
      method: 1,
      headers: [
        { key: 'type', value: 'data' },
        { key: 'message_id', value: messageId },
        { key: 'sum', value: String(sum) },
        { key: 'seq', value: String(seq) },
      ],
      payload: Buffer.from(payload, 'utf-8'),
    };
  }

  function feishuCallback(nowSec: number, overrides: {
    eventId?: string;
    hostId?: string;
    projectId?: string;
    targetId?: string;
    decision?: 'approve' | 'reject';
    expectedRevision?: number;
    openId?: string;
    token?: string;
    createTime?: string;
    note?: string;
  } = {}): Record<string, unknown> {
    return {
      schema: '2.0',
      header: {
        event_id: overrides.eventId ?? 'evt-123',
        event_type: 'card.action.trigger',
        token: overrides.token ?? 'verify-token',
        create_time: overrides.createTime ?? String(nowSec * 1000),
      },
      event: {
        operator: { open_id: overrides.openId ?? 'ou_owner' },
        action: {
          value: {
            target_id: overrides.targetId ?? 'help:17',
            host_id: overrides.hostId ?? HOST_A,
            project_id: overrides.projectId ?? PROJ_B,
            decision: overrides.decision ?? 'approve',
            expected_revision: overrides.expectedRevision ?? 15,
            ...(overrides.note ? { note: overrides.note } : {}),
          },
        },
      },
    };
  }

  function createFeishuAppCapture() {
    const sentCards: Array<Record<string, unknown>> = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      if (url.includes('/tenant_access_token/internal')) {
        return new Response(JSON.stringify({ code: 0, tenant_access_token: 'test-token', expire: 7200 }), { status: 200 });
      }
      if (url.includes('/im/v1/messages')) {
        sentCards.push(JSON.parse(String(body.content)) as Record<string, unknown>);
        return new Response(JSON.stringify({ code: 0 }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };
    return {
      sentCards,
      notifier: new NotificationDispatcher([
        new FeishuAppNotifier({
          appId: 'cli_app',
          appSecret: 'cli_secret',
          receiveId: 'ou_owner',
          receiveIdType: 'open_id',
          pwaBaseUrl: 'https://pwa.example/synodx',
          apiBaseUrl: 'https://open.feishu.cn',
          fetchImpl,
        }),
      ]),
    };
  }

  interface RecordedIntent {
    url: string;
    method: string;
    authorization: string;
    body: Record<string, unknown>;
  }

  function createIntentCore(status = 200): {
    client: LoopbackSynodxClient;
    rpcs: RecordedIntent[];
    setStatus(status: number): void;
  } {
    const rpcs: RecordedIntent[] = [];
    let currentStatus = status;
    const fetchImpl: typeof fetch = async (input, init) => {
      rpcs.push({
        url: String(input),
        method: String(init?.method ?? 'GET'),
        authorization: String((init?.headers as Record<string, string> | undefined)?.Authorization ?? ''),
        body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
      });
      return new Response(JSON.stringify({ ok: currentStatus >= 200 && currentStatus < 300 }), { status: currentStatus });
    };
    return {
      client: new LoopbackSynodxClient('http://127.0.0.1:8765', fetchImpl),
      rpcs,
      setStatus(s: number) { currentStatus = s; },
    };
  }

  async function createStateHost(hostId = HOST_A): Promise<{
    dir: string;
    stateFilePath: string;
    store: HostBridgeStore;
    backup: Buffer;
  }> {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s3-longconn-'));
    const store = await HostBridgeStore.open(dir, hostId);
    const keys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner',
    });
    const stateFilePath = path.join(dir, 'bridge-state.json');
    const backup = readFileSync(stateFilePath);
    return { dir, stateFilePath, store, backup };
  }

  function cardActions(card: Record<string, unknown>): Array<Record<string, unknown>> {
    const outer = ((card.card ?? card) as Record<string, unknown>);
    const elements = (outer.elements ?? []) as Array<Record<string, unknown>>;
    const actions = elements.find((el) => el.tag === 'action');
    return (actions?.actions ?? []) as Array<Record<string, unknown>>;
  }

  it('1. two-project live-stream & replay SSE provenance, colon-tuple dedupe, CAS revision and button gating', async () => {
    expect(parsePositiveIntRevision(15)).toBe(15);
    expect(parsePositiveIntRevision('15')).toBe(15);
    expect(parsePositiveIntRevision('0')).toBeUndefined();
    expect(parsePositiveIntRevision('-1')).toBeUndefined();
    expect(parsePositiveIntRevision('01')).toBeUndefined();
    expect(parsePositiveIntRevision(1.5)).toBeUndefined();
    expect(parsePositiveIntRevision('99')).toBe(99);

    const sse = await createSseTestServer('ep-s3:99');
    cleanups.push(() => sse.close());
    const capture = createFeishuAppCapture();
    const summaries: NotifySummary[] = [];
    const channel: NotifierChannel = {
      name: 'capture',
      async send(summary) { summaries.push(summary); return { channel: 'capture', ok: true }; },
    };
    const notifier = new NotificationDispatcher([channel]);
    const subscriber = new LoopbackSseSubscriber({
      localSynodxUrl: sse.url,
      hostId: HOST_A,
      projectId: PROJ_B,
      onEvent: (_evt, notify) => {
        if (!notify) return Promise.resolve();
        return notifier.dispatch(notify).then(() => capture.notifier.dispatch(notify).then(() => undefined));
      },
    });
    subscriber.start();
    cleanups.push(() => subscriber.stop());

    const delta = (id: string, eventType: string, payload: Record<string, unknown>, stateRevision = '99') =>
      `id: ep-s3:${id}\nevent: delta\ndata: ${JSON.stringify({ event_type: eventType, state_revision: stateRevision, payload })}\n\n`;

    // Foreign project dropped (0 notifications).
    sse.push(delta('1', 'help_request_opened', {
      project_id: 'proj-foreign', help_id: 'help-foreign', expected_revision: 9,
    }));
    // Unscoped event: link-only, no expected_revision, no scope_project_id.
    sse.push(delta('2', 'help_request_opened', { help_id: 'help:unscoped', title: '无项目求助' }));
    // Divergent state_revision "99" + payload.inbox_revision "15" -> authoritative CAS 15.
    sse.push(delta('3', 'help_request_opened', {
      project_id: PROJ_B, help_id: 'help:17', inbox_revision: '15', title: '发布确认',
    }, '99'));
    // state_revision-only -> link-only.
    sse.push(delta('4', 'help_request_opened', {
      project_id: PROJ_B, help_id: 'help:only-state',
    }, '42'));
    // turn_awaiting_approval -> 0 buttons.
    sse.push(delta('5', 'turn_awaiting_approval', {
      project_id: PROJ_B, turn_id: 'turn:9', expected_revision: 22,
    }));

    await waitFor(() => summaries.length >= 4, 4000);
    await waitFor(() => capture.sentCards.length >= 4, 4000);
    expect(summaries).toHaveLength(4);
    expect(summaries.some((s) => s.target_id === 'help-foreign')).toBe(false);
    const unscoped = summaries.find((s) => s.target_id === 'help:unscoped');
    expect(unscoped).toMatchObject({
      project_id: 'unknown-project',
      host_id: HOST_A,
      deep_link_fragment: '#/hosts/host-a/approvals/help:unscoped',
    });
    expect(unscoped?.scope_project_id).toBeUndefined();
    expect(unscoped?.expected_revision).toBeUndefined();
    const authoritative = summaries.find((s) => s.target_id === 'help:17');
    expect(authoritative).toMatchObject({
      project_id: PROJ_B,
      scope_project_id: PROJ_B,
      host_id: HOST_A,
      expected_revision: 15,
      deep_link_fragment: `#/hosts/${HOST_A}/projects/${PROJ_B}/approvals/help:17`,
    });
    const stateOnly = summaries.find((s) => s.target_id === 'help:only-state');
    expect(stateOnly?.expected_revision).toBeUndefined();
    const turnApproval = summaries.find((s) => s.target_id === 'turn:9');
    expect(turnApproval?.expected_revision).toBeUndefined();

    const buttonsByTitle = (fragment: string) => {
      const found = capture.sentCards.find((c) => JSON.stringify(c).includes(fragment));
      return found ? cardActions(found) : [];
    };
    expect(buttonsByTitle('help:17').filter((b) => b.value && (b.value as Record<string, unknown>).decision)).toHaveLength(2);
    expect(buttonsByTitle('help:unscoped').filter((b) => b.value && (b.value as Record<string, unknown>).decision)).toHaveLength(0);
    expect(buttonsByTitle('help:only-state').filter((b) => b.value && (b.value as Record<string, unknown>).decision)).toHaveLength(0);
    expect(buttonsByTitle('turn:9').filter((b) => b.value && (b.value as Record<string, unknown>).decision)).toHaveLength(0);

    // Separate unfiltered subscription: colliding colon tuples must both be delivered.
    const sse2 = await createSseTestServer('ep-s3b:99');
    cleanups.push(() => sse2.close());
    const colonSummaries: NotifySummary[] = [];
    const colonSubscriber = new LoopbackSseSubscriber({
      localSynodxUrl: sse2.url,
      hostId: HOST_A,
      onEvent: (_evt, notify) => {
        if (notify) colonSummaries.push(notify);
        return Promise.resolve();
      },
    });
    colonSubscriber.start();
    cleanups.push(() => colonSubscriber.stop());
    sse2.push(
      delta('10', 'help_request_opened', { project_id: 'p', target_id: 'x:help:17' })
      + delta('11', 'help_request_opened', { project_id: 'p:x', target_id: 'help:17' }),
    );
    await waitFor(() => colonSummaries.length >= 2, 4000);
    expect(colonSummaries.map((s) => [s.scope_project_id, s.target_id])).toEqual([
      ['p', 'x:help:17'],
      ['p:x', 'help:17'],
    ]);
  });

  it('1b. mixed-source SSE revision precedence fails closed on malformed payload.expected_revision', async () => {
    const sse = await createSseTestServer('ep-s3-mixed:99');
    cleanups.push(() => sse.close());
    const capture = createFeishuAppCapture();
    const summaries: NotifySummary[] = [];
    const subscriber = new LoopbackSseSubscriber({
      localSynodxUrl: sse.url,
      hostId: HOST_A,
      projectId: PROJ_B,
      onEvent: (_evt, notify) => {
        if (!notify) return Promise.resolve();
        summaries.push(notify);
        return capture.notifier.dispatch(notify).then(() => undefined);
      },
    });
    subscriber.start();
    cleanups.push(() => subscriber.stop());

    const delta = (id: string, payload: Record<string, unknown>) =>
      `id: ep-s3-mixed:${id}\nevent: delta\ndata: ${JSON.stringify({
        event_type: 'help_request_opened', state_revision: '99', inbox_revision: 15, payload,
      })}\n\n`;
    sse.push(
      delta('1', { project_id: PROJ_B, help_id: 'help:mixed-zero', expected_revision: 0, title: '零来源' })
      + delta('2', { project_id: PROJ_B, help_id: 'help:mixed-bad', expected_revision: 'bad', title: '坏来源' }),
    );
    await waitFor(() => summaries.length >= 2, 4000);
    expect(summaries.map((s) => s.expected_revision)).toEqual([undefined, undefined]);
    expect(summaries.every((s) => s.scope_project_id === PROJ_B)).toBe(true);
    for (const card of capture.sentCards) {
      expect(cardActions(card).filter((b) => b.value && (b.value as Record<string, unknown>).decision)).toHaveLength(0);
    }
  });

  it('2. official pbbp2 binary WS + Schema 2.0 E2E: discovery, ping/pong, single + 2-part callbacks, text drop', async () => {
    const harness = await createFeishuWsHarness(100, 1);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const client = new FeishuLongConnClient({
      appId: 'cli_app',
      appSecret: 'cli_secret',
      hostId: HOST_A,
      hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client,
      bindings: BINDINGS,
      projectId: PROJ_B,
      verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl,
      allowLoopbackPlainWs: true,
      fetchFn: globalThis.fetch,
      nowMs: () => FEISHU_NOW_MS,
      initialBackoffMs: 30,
      maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1 && harness.endpointBodies.length >= 1, 4000);
    expect(harness.endpointBodies[0]).toEqual({ AppID: 'cli_app', AppSecret: 'cli_secret' });

    const pingRec = await harness.waitForBinary((rec) =>
      getFeishuHeader(rec.frame, 'type') === 'ping', 3000);
    expect(pingRec.frame.service).toBe(100);
    expect(pingRec.frame.method).toBe(0);

    // Inbound control ping -> binary pong.
    const inboundPing: FeishuPbFrame = {
      seqId: 777n, logId: 9n, service: 100, method: 0,
      headers: [{ key: 'type', value: 'ping' }],
    };
    harness.sendBinary(inboundPing);
    const pongRec = await harness.waitForBinary((rec) =>
      rec.frame.method === 0 && getFeishuHeader(rec.frame, 'type') === 'pong', 2000);
    expect(pongRec.frame).toMatchObject({ seqId: 777n, logId: 9n, service: 100 });

    harness.clear();
    const callback = feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-single' });
    harness.sendBinary(dataFrame(callback, harness.serviceId));

    const singleToast = await harness.waitForBinary((rec) => isResponseToast(rec, '审批已提交'), 2000);
    expect(responseCode(singleToast)).toBe(200);
    expect(singleToast.frame).toMatchObject({ seqId: 42n, logId: 7n, service: 100, method: 1 });
    expect(core.rpcs).toHaveLength(1);
    expect(core.rpcs[0]?.method).toBe('POST');
    expect(core.rpcs[0]?.url).toBe('http://127.0.0.1:8765/api/v1/intents?project=proj-b');
    expect(core.rpcs[0]?.authorization).toBe('Bearer tok-owner');
    expect(core.rpcs[0]?.body).toEqual({
      intent_type: 'resolve_help_request',
      idempotency_key: 'feishu:dev-owner:evt-single',
      expected_revision: 15,
      payload: { help_id: 'help:17', decision: 'approve', note: '飞书卡片批准' },
    });
    expect(harness.textFrames).toHaveLength(0);

    // 2-part chunked Schema 2.0 callback.
    harness.clear();
    const chunked = JSON.stringify(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-chunked', decision: 'reject' }));
    const mid = Math.floor(chunked.length / 2);
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-chunked', 2, 0, chunked.slice(0, mid), 101n));
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-chunked', 2, 1, chunked.slice(mid), 102n));
    const chunkedToast = await harness.waitForBinary((rec) => isResponseToast(rec, '审批已提交') && rec.frame.seqId === 101n, 2000);
    expect(responseCode(chunkedToast)).toBe(200);
    expect(core.rpcs).toHaveLength(2);
    expect(core.rpcs[1]?.body).toMatchObject({
      idempotency_key: 'feishu:dev-owner:evt-chunked',
      payload: { help_id: 'help:17', decision: 'reject', note: '飞书卡片打回' },
    });

    // Plain text JSON frame is silently dropped: 0 RPCs, 0 text acks.
    harness.clear();
    harness.sendText(JSON.stringify(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-text' })));
    await new Promise((r) => setTimeout(r, 120));
    expect(core.rpcs).toHaveLength(2);
    expect(harness.binaryFrames).toHaveLength(0);
    expect(harness.textFrames).toEqual([]);
  });

  it('2b. reversed-order [1,0] multipart succeeds and late fragment after expiry is isolated', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      callbackDeadlineMs: 200, nowMs: () => FEISHU_NOW_MS,
      initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    // Out-of-order [1, 0]: lifecycle is created on first arriving fragment regardless of seq.
    harness.clear();
    const reversed = JSON.stringify(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-reversed' }));
    const cut = Math.floor(reversed.length / 2);
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-reversed', 2, 1, reversed.slice(cut), 301n));
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-reversed', 2, 0, reversed.slice(0, cut), 302n));
    const success = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);
    expect(responseCode(success)).toBe(200);
    expect(success.frame.seqId).toBe(301n);
    expect(core.rpcs).toHaveLength(1);
    expect(core.rpcs[0]?.body).toMatchObject({ idempotency_key: 'feishu:dev-owner:evt-reversed' });

    // Part 0 alone expires -> exactly ONE code:200 timeout toast; late part 1 is quarantined.
    harness.clear();
    const late = JSON.stringify(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-late-isolated' }));
    const lateCut = Math.floor(late.length / 2);
    const beforeExpiry = core.rpcs.length;
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-late-isolated', 2, 0, late.slice(0, lateCut), 303n));
    const timeout = await harness.waitForBinary((r) => isResponseToast(r, '操作超时，请重试'), 1000);
    expect(responseCode(timeout)).toBe(200);
    const framesAfterTimeout = harness.binaryFrames.length;
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-late-isolated', 2, 1, late.slice(lateCut), 304n));
    await new Promise((r) => setTimeout(r, 150));
    expect(core.rpcs).toHaveLength(beforeExpiry);
    expect(harness.binaryFrames.length).toBe(framesAfterTimeout);
  });

  it('2c. settled multipart message_id quarantines retransmitted fragment after success (S3-CODE-R2-REV-001)', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const callbackDeadlineMs = 200;
    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      callbackDeadlineMs, nowMs: () => FEISHU_NOW_MS,
      initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    harness.clear();
    const payload = JSON.stringify(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-settled-quarantine' }));
    const cut = Math.floor(payload.length / 2);
    const part1 = payload.slice(cut);
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-settled-quarantine', 2, 1, part1, 299n));
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-settled-quarantine', 2, 0, payload.slice(0, cut), 300n));
    const success = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);
    expect(responseCode(success)).toBe(200);
    expect(success.frame.seqId).toBe(299n);
    expect(core.rpcs).toHaveLength(1);

    // Retransmitted seq=1 fragment with the same message_id must be silently dropped:
    // no new lifecycle, no assembler push, no second response or contradictory timeout.
    harness.clear();
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-settled-quarantine', 2, 1, part1, 301n));
    await new Promise((r) => setTimeout(r, callbackDeadlineMs + 120));
    expect(harness.binaryFrames).toHaveLength(0);
    expect(core.rpcs).toHaveLength(1);
  });

  it('3. two-host foreign callback isolation: host-b stamped callback fails closed on host-a bridge', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      nowMs: () => FEISHU_NOW_MS, initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    const foreign = feishuCallback(FEISHU_NOW_SEC, {
      eventId: 'evt-foreign-host', hostId: 'host-b', projectId: PROJ_B,
      targetId: 'help:17', expectedRevision: 15,
    });
    harness.sendBinary(dataFrame(foreign, harness.serviceId));
    const toastRec = await harness.waitForBinary((rec) => isResponseToast(rec), 2000);
    expect(responseCode(toastRec)).toBe(200);
    expect(frameToast(toastRec)?.content).toBe('事件校验失败，请重试');
    expect(core.rpcs).toHaveLength(0);
  });

  it('3b. pre-S2 bridge-state.json (no revision) works via callback; malformed device state fails closed', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const hostKeys = await generateX25519KeyPair();
    const deviceKeys = await generateX25519KeyPair();
    const preS2 = {
      schema: 'synodx-bridge-state/1',
      hostId: HOST_A,
      hostKeyPair: { publicKey: hostKeys.publicKey, privateKeyPkcs8: hostKeys.privateKeyPkcs8 },
      devices: {
        'dev-owner': {
          deviceId: 'dev-owner',
          deviceToken: 'tok-owner',
          clientPublicKey: deviceKeys.publicKey,
          role: 'owner',
          keyEpoch: 2,
          revoked: false,
          pairedAt: 1700000000,
        },
      },
    };
    expect(preS2).not.toHaveProperty('revision');
    writeFileSync(state.stateFilePath, JSON.stringify(preS2, null, 2) + '\n');
    expect((await readAuthoritativeBridgeStateAsync(state.stateFilePath))?.revision).toBe(0);

    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: hostKeys.publicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      nowMs: () => FEISHU_NOW_MS, initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-pre-s2' }), harness.serviceId));
    const success = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 2000);
    expect(responseCode(success)).toBe(200);
    expect(core.rpcs).toHaveLength(1);
    expect(core.rpcs[0]?.authorization).toBe('Bearer tok-owner');

    // Malformed device clientPublicKey -> state_corrupt, error toast code:200, 0 RPCs.
    const badKey = JSON.parse(JSON.stringify(preS2)) as typeof preS2;
    badKey.devices['dev-owner']!.clientPublicKey = 'bad!!key';
    writeFileSync(state.stateFilePath, JSON.stringify(badKey));
    await expect(readAuthoritativeBridgeStateAsync(state.stateFilePath)).rejects.toThrow('state_corrupt');
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-bad-device-key' }), harness.serviceId));
    const badKeyToast = await harness.waitForBinary((r) => isResponseToast(r, '状态不可用，请重试'), 2000);
    expect(responseCode(badKeyToast)).toBe(200);
    expect(core.rpcs).toHaveLength(1);

    // deviceId !== mapKey -> state_corrupt, error toast code:200, 0 RPCs.
    const mismatch = JSON.parse(JSON.stringify(preS2)) as Record<string, unknown>;
    (mismatch.devices as Record<string, Record<string, unknown>>)['dev-owner']!.deviceId = 'dev-other';
    writeFileSync(state.stateFilePath, JSON.stringify(mismatch));
    await expect(readAuthoritativeBridgeStateAsync(state.stateFilePath)).rejects.toThrow('state_corrupt');
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-device-id-mismatch' }), harness.serviceId));
    const mismatchToast = await harness.waitForBinary((r) => isResponseToast(r, '状态不可用，请重试'), 2000);
    expect(responseCode(mismatchToast)).toBe(200);
    expect(core.rpcs).toHaveLength(1);

    // Invalid revision values rejected (negative / fractional / non-number).
    for (const revision of [-1, 1.5, '2']) {
      const badRev = { ...preS2, revision };
      writeFileSync(state.stateFilePath, JSON.stringify(badRev));
      await expect(readAuthoritativeBridgeStateAsync(state.stateFilePath)).rejects.toThrow('state_corrupt');
    }
  });

  it('4. strict async authoritative disk auth: corrupt, missing, hostId/key mismatch, CLI revoke, viewer downgrade, restore retry', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      nowMs: () => FEISHU_NOW_MS, initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    const sendAndExpectToast = async (eventId: string, content: string) => {
      const before = core.rpcs.length;
      harness.clear();
      harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId }), harness.serviceId));
      const rec = await harness.waitForBinary((r) => isResponseToast(r, content), 2000);
      expect(responseCode(rec)).toBe(200);
      expect(frameToast(rec)?.content).toBe(content);
      expect(core.rpcs).toHaveLength(before);
    };

    // Non-blocking authoritative read helper check.
    expect((await readAuthoritativeBridgeStateAsync(state.stateFilePath))?.hostId).toBe(HOST_A);
    await expect(readAuthoritativeBridgeStateAsync(path.join(state.dir, 'missing.json'))).resolves.toBeNull();

    writeFileSync(state.stateFilePath, 'not-json');
    await expect(readAuthoritativeBridgeStateAsync(state.stateFilePath)).rejects.toThrow('state_corrupt');
    await sendAndExpectToast('evt-corrupt', '状态不可用，请重试');

    unlinkSync(state.stateFilePath);
    await sendAndExpectToast('evt-missing', '状态不可用，请重试');

    const valid = JSON.parse(state.backup.toString('utf-8')) as Record<string, unknown>;
    writeFileSync(state.stateFilePath, JSON.stringify({ ...valid, hostId: 'host-other' }));
    await sendAndExpectToast('evt-host-mismatch', '状态不可用，请重试');

    const kp = valid.hostKeyPair as Record<string, string>;
    writeFileSync(state.stateFilePath, JSON.stringify({
      ...valid,
      hostKeyPair: { ...kp, publicKey: 'Z'.repeat(43) },
    }));
    await sendAndExpectToast('evt-key-mismatch', '状态不可用，请重试');

    // Restore exact state -> successful retry on a fresh eventId.
    writeFileSync(state.stateFilePath, state.backup);
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-restored' }), harness.serviceId));
    const restoredToast = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 2000);
    expect(responseCode(restoredToast)).toBe(200);
    expect(core.rpcs).toHaveLength(1);

    // CLI viewer downgrade (monotonic revision bump) -> 0 RPCs; rollback attempt -> fail-closed unavailable.
    const downgraded = await runBridgeCliCommand(
      ['update-device', '--device-id', 'dev-owner', '--role', 'viewer', '--state-dir', state.dir],
      { RELAY_TICKET_SECRET: TICKET_SECRET },
    );
    expect(downgraded.exitCode).toBe(0);
    await sendAndExpectToast('evt-viewer', '设备已吊销或无审批权限');

    // CLI revoke via a separate store instance -> 0 RPCs.
    const revoke = await runBridgeCliCommand(
      ['revoke', '--device-id', 'dev-owner', '--state-dir', state.dir],
      { RELAY_TICKET_SECRET: TICKET_SECRET },
    );
    expect(revoke.exitCode).toBe(0);
    await sendAndExpectToast('evt-cli-revoked', '设备已吊销或无审批权限');

    // Rollback to pre-revoke backup fails closed via AuthoritativeHostStateMonitor.
    writeFileSync(state.stateFilePath, state.backup);
    await sendAndExpectToast('evt-rollback', '状态不可用，请重试');
  });

  it('5. slow async state read fires deadline on time without blocking a concurrent fast callback', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    let readCount = 0;
    let slowDone: (() => void) | undefined;
    const slowGate = new Promise<void>((resolve) => { slowDone = resolve; });
    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      callbackDeadlineMs: 150, nowMs: () => FEISHU_NOW_MS,
      initialBackoffMs: 30, maxBackoffMs: 60,
      readAuthoritativeState: async () => {
        if (++readCount === 1) await slowGate;
        return readAuthoritativeBridgeStateAsync(state.stateFilePath);
      },
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    const startedAt = Date.now();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-slow-read' }), harness.serviceId));
    await new Promise((r) => setTimeout(r, 20));
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-fast' }), harness.serviceId));

    const fastToast = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 2000);
    expect(responseCode(fastToast)).toBe(200);
    expect(fastToast.atMs - startedAt).toBeLessThan(1000);
    const slowToast = await harness.waitForBinary((r) => isResponseToast(r, '操作超时，请重试'), 2000);
    expect(responseCode(slowToast)).toBe(200);
    expect(slowToast.atMs - startedAt).toBeLessThan(600);
    expect(core.rpcs.map((r) => String((r.body.idempotency_key as string).split(':').pop()))).toEqual(['evt-fast']);
    // Late slow state resolution must not produce any RPC or second frame.
    const framesAfter = harness.binaryFrames.length;
    slowDone?.();
    await new Promise((r) => setTimeout(r, 80));
    expect(harness.binaryFrames.length).toBe(framesAfter);
    expect(core.rpcs).toHaveLength(1);
  });

  it('6. contended live state lock across actual deadline + SSE device_revoked yields one code:200 timeout', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const lockPath = path.join(state.dir, 'bridge-state.lock');
    const sse = await createSseTestServer('ep-s3-lock:99');
    cleanups.push(() => sse.close());
    const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    cleanups.push(() => relay.close());
    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      nowMs: () => FEISHU_NOW_MS, initialBackoffMs: 30, maxBackoffMs: 60,
      readAuthoritativeState: () => withStateLock(
        lockPath,
        () => readAuthoritativeBridgeStateAsync(state.stateFilePath),
        { timeoutMs: 5000 },
      ),
    });
    const bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: sse.url,
      store: state.store,
      enableSseSubscription: true,
      sseProjectId: PROJ_B,
      initialBackoffMs: 30,
      maxBackoffMs: 60,
      feishuLongConn: client,
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();
    await waitFor(() => harness.serverSockets.size >= 1 && sse.requests.length >= 1, 4000);

    let releaseLock!: () => void;
    const lockHeld = new Promise<void>((resolve) => { releaseLock = resolve; });
    const lockHolder = withStateLock(lockPath, async () => {
      await lockHeld;
    });
    cleanups.push(() => { releaseLock(); });

    // SSE device_revoked contends for the same live state lock (awaits revokeDeviceAsync).
    sse.push('id: ep-s3-lock:1\nevent: delta\ndata: '
      + JSON.stringify({ event_type: 'device_revoked', state_revision: '99', payload: { device_id: 'dev-owner' } }) + '\n\n');
    await new Promise((r) => setTimeout(r, 60));

    const cbStart = Date.now();
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-under-lock' }), harness.serviceId));
    const timeout = await harness.waitForBinary((r) => isResponseToast(r, '操作超时，请重试'), 3000);
    expect(responseCode(timeout)).toBe(200);
    expect(timeout.atMs - cbStart).toBeLessThan(3000);
    expect(harness.binaryFrames.filter((r) => isResponseToast(r))).toHaveLength(1);
    expect(core.rpcs).toHaveLength(0);
    const framesAtDeadline = harness.binaryFrames.length;

    releaseLock();
    await lockHolder;
    await waitFor(() => state.store.getDevice('dev-owner')?.revoked === true, 4000);
    let diskRevoked = false;
    const diskStart = Date.now();
    while (!diskRevoked && Date.now() - diskStart < 4000) {
      diskRevoked = (await readAuthoritativeBridgeStateAsync(state.stateFilePath))?.devices['dev-owner']?.revoked === true;
      if (!diskRevoked) await new Promise((r) => setTimeout(r, 20));
    }
    expect(diskRevoked).toBe(true);
    // Zero post-deadline RPCs or correlated frames from the stale lifecycle.
    expect(core.rpcs).toHaveLength(0);
    expect(harness.binaryFrames.length).toBe(framesAtDeadline);

    // Revocation now fails closed with a code:200 error toast and still 0 RPCs.
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-after-revoke' }), harness.serviceId));
    const revokedToast = await harness.waitForBinary((r) => isResponseToast(r, '设备已吊销或无审批权限'), 5000);
    expect(responseCode(revokedToast)).toBe(200);
    expect(core.rpcs).toHaveLength(0);
  });

  it('7. first-byte <3s lifecycle deadline, abort-ignoring RPC, redelivery dedupe, stop settlement and CLI env gates', async () => {
    expect(DEFAULT_CALLBACK_DEADLINE_MS).toBe(2200);
    expect(MAX_CALLBACK_DEADLINE_MS).toBe(2500);
    expect(DEFAULT_CALLBACK_DEADLINE_MS).toBeLessThanOrEqual(3000);
    expect(DEFAULT_CALLBACK_DEADLINE_MS).toBeLessThanOrEqual(MAX_CALLBACK_DEADLINE_MS);

    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const core = createIntentCore(200);
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));
    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: core.client, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      nowMs: () => FEISHU_NOW_MS, initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    // Missing final chunk -> on-time timeout toast, 0 RPC.
    let startedAt = Date.now();
    harness.clear();
    const partial = JSON.stringify(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-missing-chunk' }));
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-missing', 2, 0, partial.slice(0, 20)));
    const missingToast = await harness.waitForBinary((r) => isResponseToast(r, '操作超时，请重试'), 3000);
    expect(responseCode(missingToast)).toBe(200);
    expect(missingToast.atMs - startedAt).toBeLessThan(3000);
    expect(core.rpcs).toHaveLength(0);

    // Delayed 2nd chunk exceeding deadline -> timeout toast, 0 RPC.
    startedAt = Date.now();
    harness.clear();
    const delayed = JSON.stringify(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-late-chunk' }));
    const cut = Math.floor(delayed.length / 2);
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-late', 2, 0, delayed.slice(0, cut), 201n));
    await new Promise((r) => setTimeout(r, 2350));
    harness.sendBinary(chunkFrame(harness.serviceId, 'msg-late', 2, 1, delayed.slice(cut), 202n));
    const lateToast = await harness.waitForBinary((r) => isResponseToast(r, '操作超时，请重试'), 1000);
    expect(responseCode(lateToast)).toBe(200);
    expect(lateToast.atMs - startedAt).toBeLessThan(3000);
    await new Promise((r) => setTimeout(r, 60));
    expect(core.rpcs).toHaveLength(0);
    expect(harness.binaryFrames.filter((r) => isResponseToast(r))).toHaveLength(1);
  });

  it('7b. abort-ignoring loopback, redelivery idempotency, clean stop, dedupe matrix and CLI env gates', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));

    let rpcStatus = 200;
    let gateResolve: (() => void) | undefined;
    let gatePromise: Promise<void> | undefined;
    const armGate = () => { gatePromise = new Promise<void>((resolve) => { gateResolve = resolve; }); };
    armGate();
    let blockNext = false;
    let ignoreAbort = false;
    const capturedSignals: AbortSignal[] = [];
    const rpcs: RecordedIntent[] = [];
    const mockLocalClient = {
      async executeRpc(req: RpcRequestEnvelope, _deviceToken: string, options?: { signal?: AbortSignal }) {
        rpcs.push({
          url: `http://127.0.0.1:8765${req.path}${req.query ? '?' + new URLSearchParams(req.query).toString() : ''}`,
          method: req.method,
          authorization: `Bearer ${_deviceToken}`,
          body: (req.body ?? {}) as Record<string, unknown>,
        });
        capturedSignals.push(options?.signal as AbortSignal);
        if (ignoreAbort) {
          await new Promise((r) => setTimeout(r, 350));
        } else if (blockNext) {
          blockNext = false;
          await gatePromise;
        } else {
          await Promise.resolve();
        }
        return { schema: RPC_SCHEMA, kind: 'res' as const, req_id: req.req_id, status: rpcStatus, body: {} };
      },
    } as unknown as LoopbackSynodxClient;

    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: mockLocalClient, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      callbackDeadlineMs: 120, nowMs: () => FEISHU_NOW_MS,
      initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    // Abort-ignoring loopback -> 1 timely timeout toast, late completion sends 0 second frames.
    ignoreAbort = true;
    harness.clear();
    const abortStart = Date.now();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-abort-ignore' }), harness.serviceId));
    const timeout = await harness.waitForBinary((r) => isResponseToast(r, '操作超时，请重试'), 1000);
    expect(responseCode(timeout)).toBe(200);
    expect(timeout.atMs - abortStart).toBeLessThan(400);
    expect(capturedSignals.at(-1)?.aborted).toBe(true);
    const framesAfterTimeout = harness.binaryFrames.length;
    await new Promise((r) => setTimeout(r, 400));
    expect(harness.binaryFrames.length).toBe(framesAfterTimeout);
    expect(harness.binaryFrames.filter((r) => isResponseToast(r))).toHaveLength(1);

    // Subsequent retry with a new event succeeds (deduper slot clean).
    ignoreAbort = false;
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-retry-clean' }), harness.serviceId));
    await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);
    expect(rpcs).toHaveLength(2);

    // Redelivery with same eventId -> identical idempotency_key, ONE logical decision, exact toast replay.
    const lastKey = String(rpcs[1]?.body.idempotency_key);
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-retry-clean' }), harness.serviceId));
    const replay = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);
    expect(frameToast(replay)?.content).toBe('审批已提交');
    expect(rpcs).toHaveLength(2);
    expect(String(rpcs[1]?.body.idempotency_key)).toBe(lastKey);

    // Terminal failures 409/403 commit exact toast replay.
    for (const [status, eventId] of [[409, 'evt-409'], [403, 'evt-403']] as const) {
      rpcStatus = status;
      harness.clear();
      harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId }), harness.serviceId));
      const first = await harness.waitForBinary((r) => isResponseToast(r, '审批未通过，请查看详情'), 1000);
      const toast = frameToast(first);
      harness.clear();
      harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId }), harness.serviceId));
      const second = await harness.waitForBinary((r) => isResponseToast(r), 1000);
      expect(frameToast(second)).toEqual(toast);
    }
    const terminalRpcs = rpcs.length;

    // Retryable statuses 401/429/503 abort-for-retry.
    for (const [status, eventId] of [[401, 'evt-401'], [429, 'evt-429'], [503, 'evt-503']] as const) {
      rpcStatus = status;
      harness.clear();
      harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId }), harness.serviceId));
      await harness.waitForBinary((r) => isResponseToast(r, '审批提交失败，请重试'), 1000);
      rpcStatus = 200;
      harness.clear();
      harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId }), harness.serviceId));
      await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);
      expect(rpcs.filter((r) => String(r.body.idempotency_key).endsWith(eventId))).toHaveLength(2);
    }
    expect(rpcs.length).toBe(terminalRpcs + 6);

    // in_flight + maxInFlight saturation.
    rpcStatus = 200;
    blockNext = true;
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-inflight' }), harness.serviceId));
    await waitFor(() => rpcs.some((r) => String(r.body.idempotency_key).endsWith('evt-inflight')), 1000);
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-inflight' }), harness.serviceId));
    const inFlightToast = await harness.waitForBinary((r) => isResponseToast(r, '审批处理中，请稍候'), 1000);
    expect(frameToast(inFlightToast)?.type).toBe('info');
    gateResolve?.();
    await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);

    armGate();
    const satHarness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => satHarness.close());
    const saturatedClient = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: mockLocalClient, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: satHarness.apiBaseUrl, allowLoopbackPlainWs: true,
      maxInFlight: 1, callbackDeadlineMs: 1500, nowMs: () => FEISHU_NOW_MS,
      initialBackoffMs: 30, maxBackoffMs: 60,
    });
    const beforeSaturation = rpcs.length;
    cleanups.push(() => saturatedClient.stop());
    saturatedClient.start();
    await waitFor(() => satHarness.serverSockets.size >= 1, 4000);
    blockNext = true;
    satHarness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-block' }), satHarness.serviceId));
    await new Promise((r) => setTimeout(r, 60));
    satHarness.clear();
    satHarness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-saturated' }), satHarness.serviceId));
    await satHarness.waitForBinary((r) => isResponseToast(r, '系统繁忙，请稍候重试'), 1000);
    expect(rpcs.length).toBe(beforeSaturation + 1);
    gateResolve?.();

    // Clean stop settlement.
    await client.stop();
    await saturatedClient.stop();
    expect(harness.textFrames).toHaveLength(0);

    // CLI env resolvers: env-gated, fail-closed on malformed bindings, never logging secrets.
    const baseEnv = {
      FEISHU_APP_ID: 'cli_app',
      FEISHU_APP_SECRET: 'cli_secret',
      FEISHU_RECEIVE_ID: 'ou_owner',
      FEISHU_VERIFICATION_TOKEN: 'verify-token',
      FEISHU_OPENID_BINDINGS_JSON: JSON.stringify(BINDINGS),
    };
    const envClient = new LoopbackSynodxClient('http://127.0.0.1:8765');
    expect(resolveFeishuAppNotifierEnv({}, 'https://pwa.example/synodx')).toBeUndefined();
    expect(resolveFeishuLongConnEnv({}, { localClient: envClient })).toBeUndefined();
    expect(resolveFeishuAppNotifierEnv(baseEnv, 'https://pwa.example/synodx')).toMatchObject({
      appId: 'cli_app', receiveId: 'ou_owner', receiveIdType: 'open_id', enableInteractiveButtons: true,
    });
    const longConnEnv = resolveFeishuLongConnEnv(baseEnv, {
      stateDir: state.dir,
      store: state.store,
      localClient: envClient,
      sseProjectId: PROJ_B,
    });
    expect(longConnEnv).toMatchObject({
      hostId: HOST_A,
      hostPublicKey: state.store.hostPublicKey,
      stateFilePath: path.join(state.dir, 'bridge-state.json'),
      projectId: PROJ_B,
      verificationToken: 'verify-token',
    });
    expect(parseFeishuBindingsJson(baseEnv.FEISHU_OPENID_BINDINGS_JSON!)).toHaveLength(3);
    expect(() => resolveFeishuLongConnEnv(
      { ...baseEnv, FEISHU_OPENID_BINDINGS_JSON: '{bad json' },
      { stateDir: state.dir, store: state.store, localClient: envClient },
    )).toThrow('invalid_feishu_bindings');
  });

  it('8. overlapping same-eventId retry during abort-ignoring attempt 1 commits cleanly (S3-CODE-R1-REV-010)', async () => {
    const harness = await createFeishuWsHarness(100, 120);
    cleanups.push(() => harness.close());
    const state = await createStateHost(HOST_A);
    cleanups.push(() => rmSync(state.dir, { recursive: true, force: true }));

    let resolveStale!: () => void;
    const staleRpc = new Promise<void>((resolve) => { resolveStale = resolve; });
    const rpcs: RecordedIntent[] = [];
    const capturedSignals: Array<AbortSignal | undefined> = [];
    const mockLocalClient = {
      async executeRpc(req: RpcRequestEnvelope, deviceToken: string, options?: { signal?: AbortSignal }) {
        rpcs.push({
          url: `http://127.0.0.1:8765${req.path}`,
          method: req.method,
          authorization: `Bearer ${deviceToken}`,
          body: (req.body ?? {}) as Record<string, unknown>,
        });
        capturedSignals.push(options?.signal);
        if (rpcs.length === 1) {
          // Attempt 1 deliberately ignores abort and stays hung until released.
          await staleRpc;
        }
        return { schema: RPC_SCHEMA, kind: 'res' as const, req_id: req.req_id, status: 200, body: {} };
      },
    } as unknown as LoopbackSynodxClient;

    const client = new FeishuLongConnClient({
      appId: 'cli_app', appSecret: 'cli_secret',
      hostId: HOST_A, hostPublicKey: state.store.hostPublicKey,
      stateFilePath: state.stateFilePath,
      localClient: mockLocalClient, bindings: BINDINGS,
      projectId: PROJ_B, verificationToken: 'verify-token',
      apiBaseUrl: harness.apiBaseUrl, allowLoopbackPlainWs: true,
      callbackDeadlineMs: 120, nowMs: () => FEISHU_NOW_MS,
      initialBackoffMs: 30, maxBackoffMs: 60,
    });
    cleanups.push(() => client.stop());
    client.start();
    await waitFor(() => harness.serverSockets.size >= 1, 4000);

    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-overlap-1' }), harness.serviceId));
    await waitFor(() => rpcs.length === 1, 1000);
    const timeout = await harness.waitForBinary((r) => isResponseToast(r, '操作超时，请重试'), 1000);
    expect(responseCode(timeout)).toBe(200);
    expect(capturedSignals[0]?.aborted).toBe(true);

    // Attempt 2 for the EXACT SAME eventId while attempt 1's RPC is still hung.
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-overlap-1' }), harness.serviceId));
    const success = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);
    expect(responseCode(success)).toBe(200);
    expect(rpcs).toHaveLength(2);
    expect(rpcs[1]?.body.idempotency_key).toBe(rpcs[0]?.body.idempotency_key);

    // Attempt 1's stale resolution sends ZERO extra WS frames and leaves attempt 2's outcome intact.
    const framesBeforeStale = harness.binaryFrames.length;
    resolveStale();
    await new Promise((r) => setTimeout(r, 150));
    expect(harness.binaryFrames.length).toBe(framesBeforeStale);
    expect(rpcs).toHaveLength(2);

    // Third duplicate replays attempt 2's success toast with 0 additional RPCs.
    harness.clear();
    harness.sendBinary(dataFrame(feishuCallback(FEISHU_NOW_SEC, { eventId: 'evt-overlap-1' }), harness.serviceId));
    const replay = await harness.waitForBinary((r) => isResponseToast(r, '审批已提交'), 1000);
    expect(responseCode(replay)).toBe(200);
    expect(rpcs).toHaveLength(2);
  });
});

describe('WP-S6-3B: bridge WebPush RPCs, vapid-keygen, NotificationDispatcher & WeCom callback wiring', () => {
  const cleanups: Array<() => Promise<void> | void> = [];
  const clientSockets: WebSocket[] = [];
  let sseServer: SseTestServer | null = null;
  let relay: BlindRelayInstance | null = null;
  let bridge: HostOutboundBridge | null = null;

  const makeDir = (): string => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'synodx-wp3b-'));
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
    return dir;
  };

  const waitForAsync = async (cond: () => Promise<boolean>, timeoutMs = 5000): Promise<void> => {
    const start = Date.now();
    while (!await cond()) {
      if (Date.now() - start > timeoutMs) throw new Error('wait_for_async_timeout');
      await new Promise((r) => setTimeout(r, 10));
    }
  };

  afterEach(async () => {
    for (const ws of clientSockets.splice(0)) {
      if (ws.readyState !== WebSocket.CLOSED) ws.terminate();
    }
    if (bridge) { await bridge.stop(); bridge = null; }
    if (sseServer) { await sseServer.close(); sseServer = null; }
    if (relay) { await relay.close(); relay = null; }
    for (const fn of cleanups.splice(0)) await fn();
  });

  const makeUaKeys = () => {
    const scalar = randomBytes(32);
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(scalar);
    const rawPublic = ecdh.getPublicKey();
    const privateKey = createPrivateKey({
      key: {
        kty: 'EC', crv: 'P-256', d: scalar.toString('base64url'),
        x: rawPublic.subarray(1, 33).toString('base64url'),
        y: rawPublic.subarray(33, 65).toString('base64url'),
      },
      format: 'jwk',
    });
    const auth = randomBytes(16);
    return { p256dh: toBase64Url(rawPublic), auth: toBase64Url(auth), privateKey, rawPublic };
  };

  const authReaderFor = (store: HostBridgeStore) => () =>
    readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);

  const startPushServer = async (
    decideStatus: (urlPath: string) => number = (u) => (u.includes('/gone') ? 410 : 201),
  ) => {
    const requests: Array<{ path: string; headers: IncomingHttpHeaders; body: Buffer }> = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const urlPath = req.url ?? '/';
        requests.push({ path: urlPath, headers: req.headers, body: Buffer.concat(chunks) });
        res.writeHead(decideStatus(urlPath)).end();
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as AddressInfo).port;
    cleanups.push(() => new Promise<void>((r) => server.close(() => r())));
    return { url: `http://127.0.0.1:${port}`, requests };
  };

  const startFakeRelay = async () => {
    let hostSocket: WebSocket | null = null;
    const inbound: Record<string, unknown>[] = [];
    const waiters: Array<(f: Record<string, unknown>) => void> = [];
    let resolveHost!: (ws: WebSocket) => void;
    const hostPromise = new Promise<WebSocket>((r) => { resolveHost = r; });
    const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    wss.on('connection', (ws) => {
      hostSocket = ws;
      ws.send(JSON.stringify({ type: 'welcome', role: 'host', host_online: true, max_frame_bytes: 1048576, server_time: 1 }));
      resolveHost(ws);
      ws.on('message', (data) => {
        const parsed = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
        const waiter = waiters.shift();
        if (waiter) waiter(parsed);
        else inbound.push(parsed);
      });
    });
    await new Promise<void>((r) => wss.once('listening', () => r()));
    const port = (wss.address() as AddressInfo).port;
    cleanups.push(() => {
      hostSocket?.terminate();
      return new Promise<void>((r) => wss.close(() => r()));
    });
    return {
      wsUrl: `ws://127.0.0.1:${port}`,
      waitHost: () => hostPromise,
      sendToHost(frame: Record<string, unknown>) { hostSocket?.send(JSON.stringify(frame)); },
      nextFromHost(): Promise<Record<string, unknown>> {
        const queued = inbound.shift();
        if (queued) return Promise.resolve(queued);
        return new Promise((resolve) => waiters.push(resolve));
      },
    };
  };

  const weComSignature = (token: string, timestamp: string, nonce: string, encrypted: string): string =>
    createHash('sha1').update([token, timestamp, nonce, encrypted].sort().join(''), 'utf8').digest('hex');

  const buildWeComReq = (args: {
    token: string;
    aesKey: string;
    corpId: string;
    userId: string;
    eventKey: string;
    nowSec: number;
    callbackId: string;
    msgId: string;
    remainingMs?: number;
  }): WeComCallbackReqFrame => {
    const fields = {
      ToUserName: args.corpId,
      FromUserName: args.userId,
      CreateTime: String(args.nowSec),
      MsgType: 'event',
      Event: 'template_card_event',
      EventKey: args.eventKey,
      TaskId: 'task-1',
      AgentID: '1000002',
      MsgId: args.msgId,
    };
    const plaintext = `<xml>${Object.entries(fields).map(([k, v]) => `<${k}><![CDATA[${v}]]></${k}>`).join('')}</xml>`;
    const encrypted = encryptWeComMessage(args.aesKey, args.corpId, plaintext);
    const timestamp = String(args.nowSec);
    const nonce = 'nonce-1';
    return {
      type: 'wecom_callback_req',
      callback_id: args.callbackId,
      remaining_ms: args.remainingMs ?? 3500,
      method: 'POST',
      query: { msg_signature: weComSignature(args.token, timestamp, nonce, encrypted), timestamp, nonce },
      raw_body: `<xml><ToUserName><![CDATA[${args.corpId}]]></ToUserName><Encrypt><![CDATA[${encrypted}]]></Encrypt></xml>`,
    };
  };

  it('AC-S6-01b: SSE -> NotificationDispatcher -> WebPushNotifier -> real loopback push server (aes128gcm, RFC 8030, 410 cleanup, revocation)', async () => {
    const dir = makeDir();
    const push = await startPushServer();
    const vapidKeys = loadOrCreateVapidKeys(dir);
    const subject = 'mailto:ops@example.com';
    const store = await HostBridgeStore.open(dir, 'host-wp');
    const ownerKeys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: ownerKeys.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const coordinator = new WebPushSubscriptionCoordinator(dir);
    const identity = { deviceId: 'dev-owner', clientPublicKey: ownerKeys.publicKey, keyEpoch: 1 };
    const uaHealthy = makeUaKeys();
    const uaGone = makeUaKeys();
    const okEndpoint = `${push.url}/push/ok`;
    const goneEndpoint = `${push.url}/push/gone`;
    const subOk = await coordinator.upsertSubscription(identity, { endpoint: okEndpoint, keys: { p256dh: uaHealthy.p256dh, auth: uaHealthy.auth } }, readAuthState);
    expect(subOk.ok).toBe(true);
    await coordinator.upsertSubscription(identity, { endpoint: goneEndpoint, keys: { p256dh: uaGone.p256dh, auth: uaGone.auth } }, readAuthState);

    const notifier = buildNotifierFromEnv({
      env: {},
      webPush: { vapidKeys, subject, coordinator, readAuthState, allowLoopbackEndpoint: true },
    });
    expect(notifier).toBeInstanceOf(NotificationDispatcher);
    sseServer = await createSseTestServer('ep-wp:99', (req, res) => {
      if (req.url?.startsWith('/api/v1/mobile/feed') && req.headers.authorization === 'Bearer tok-owner') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return true;
      }
      return false;
    });
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: sseServer.url,
      store, notifier, enableSseSubscription: true, sseAuthToken: 'sse-secret',
      sseProjectId: 'proj-1', initialBackoffMs: 30, maxBackoffMs: 60,
    });
    await bridge.start();
    await waitFor(() => sseServer!.requests.length >= 1);

    sseServer.push(
      'id: ep-wp:1\nevent: delta\ndata: {"event_type":"help_request_opened","state_revision":"30","cursor_id":"ep-wp:1",'
      + '"payload":{"help_id":"help-1","title":"SECRET RAW PROMPT /Users/june/secret.txt","summary":"Bearer sk-abcdefghijklmnop","project_id":"proj-1"}}\n\n',
    );
    await waitFor(() => push.requests.length >= 2, 5000);
    expect(push.requests).toHaveLength(2);
    const byPath = new Map(push.requests.map((r) => [r.path, r]));
    const healthy = byPath.get('/push/ok')!;
    const gone = byPath.get('/push/gone')!;
    for (const entry of [healthy, gone]) {
      expect(entry.headers['content-encoding']).toBe('aes128gcm');
      expect(entry.headers['content-type']).toBe('application/octet-stream');
      expect(entry.headers['content-length']).toBe(String(entry.body.byteLength));
      expect(entry.headers['ttl']).toBe('300');
      expect(entry.headers['urgency']).toBe('high');
      const auth = String(entry.headers['authorization']);
      expect(auth).toMatch(/^vapid t=/);
      const jwt = /^vapid t=([A-Za-z0-9_.-]+), k=([A-Za-z0-9_-]+)$/.exec(auth)!;
      const claims = JSON.parse(Buffer.from(fromBase64Url(jwt[1]!.split('.')[1]!)).toString('utf8')) as Record<string, unknown>;
      expect(claims).toMatchObject({ sub: subject, aud: push.url });
      expect(jwt[2]).toBe(vapidKeys.publicKey);
    }
    const plainHealthy = Buffer.from(decryptWebPushPayload(healthy.body, uaHealthy.privateKey, uaHealthy.rawPublic, fromBase64Url(uaHealthy.auth))).toString('utf8');
    const plainGone = Buffer.from(decryptWebPushPayload(gone.body, uaGone.privateKey, uaGone.rawPublic, fromBase64Url(uaGone.auth))).toString('utf8');
    for (const plain of [plainHealthy, plainGone]) {
      expect(JSON.parse(plain)).toMatchObject({
        schema: 'synodx-webpush-msg/1', severity: 'action_required', action_kind: 'help_request',
        project_id: 'proj-1', target_id: 'help-1', title: 'SynodX · proj-1',
        summary: '有一项协助请求待处理，请打开控制台查看', deep_link_fragment: '#/approvals',
      });
      expect(plain).not.toContain('SECRET RAW');
      expect(plain).not.toContain('sk-abcdefghijklmnop');
    }
    await waitForAsync(async () => (await coordinator.listActiveSubscriptions(readAuthState)).length === 1);
    expect((await coordinator.listActiveSubscriptions(readAuthState))[0]?.endpoint).toBe(okEndpoint);

    // Delayed 410 for a replaced subscriptionId must NOT delete the new subscription.
    expect(await coordinator.removeOwnSubscription(identity, okEndpoint, readAuthState)).toMatchObject({ ok: true, removed: true });
    const uaReplacement = makeUaKeys();
    const replacement = await coordinator.upsertSubscription(identity, {
      endpoint: okEndpoint, keys: { p256dh: uaReplacement.p256dh, auth: uaReplacement.auth },
    }, readAuthState);
    expect(replacement.ok).toBe(true);
    expect(await coordinator.removeIfMatching({ endpoint: okEndpoint, subscriptionId: subOk.ok ? subOk.subscription_id : 'stale' })).toBe(false);
    expect(await coordinator.listActiveSubscriptions(readAuthState)).toHaveLength(1);
    expect(await coordinator.removeIfMatching({
      endpoint: okEndpoint,
      subscriptionId: replacement.ok ? replacement.subscription_id : 'none',
    })).toBe(true);
    expect(await coordinator.listActiveSubscriptions(readAuthState)).toHaveLength(0);

    // Zero delivery after revocation.
    await coordinator.upsertSubscription(identity, { endpoint: okEndpoint, keys: { p256dh: uaHealthy.p256dh, auth: uaHealthy.auth } }, readAuthState);
    await bridge.revokeDeviceAsync('dev-owner');
    expect(await coordinator.listActiveSubscriptions(readAuthState)).toHaveLength(0);
    const beforeRevokedPush = push.requests.length;
    sseServer.push(
      'id: ep-wp:2\nevent: delta\ndata: {"event_type":"help_request_opened","state_revision":"31","cursor_id":"ep-wp:2",'
      + '"payload":{"help_id":"help-2","title":"again","project_id":"proj-1"}}\n\n',
    );
    await new Promise((r) => setTimeout(r, 200));
    expect(push.requests.length).toBe(beforeRevokedPush);
  });

  it('AC-S6-01b: bridge vapid-keygen and bridge info never leak private keys unless requested', async () => {
    const dir = makeDir();
    const parsed = parseBridgeCliArgs(['vapid-keygen', '--force', '--show-private-key', '--state-dir', dir]);
    expect(parsed.errors).toEqual([]);
    expect(parsed.force).toBe(true);
    expect(parsed.showPrivateKey).toBe(true);
    expect(parsed.stateDir).toBe(dir);

    const first = await runBridgeCliCommand(['vapid-keygen', '--state-dir', dir], {});
    expect(first.exitCode).toBe(0);
    const firstOut = JSON.parse(first.stdout) as Record<string, unknown>;
    expect(firstOut.ok).toBe(true);
    expect(Object.keys(firstOut).sort()).toEqual(['ok', 'public_key', 'vapid_keys_file']);
    expect(typeof firstOut.public_key).toBe('string');
    expect(firstOut.vapid_keys_file).toBe(path.join(dir, 'vapid-keys.json'));
    expect('created' in firstOut).toBe(false);
    expect('private_key' in firstOut).toBe(false);
    const file = JSON.parse(readFileSync(path.join(dir, 'vapid-keys.json'), 'utf-8')) as { publicKey: string; privateKey: string };
    expect(firstOut.public_key).toBe(file.publicKey);
    expect(first.stdout).not.toContain(file.privateKey);
    if (process.platform !== 'win32') expect(statSync(path.join(dir, 'vapid-keys.json')).mode & 0o777).toBe(0o600);

    const reused = await runBridgeCliCommand(['vapid-keygen', '--state-dir', dir], {});
    const reusedOut = JSON.parse(reused.stdout) as Record<string, unknown>;
    expect(Object.keys(reusedOut).sort()).toEqual(['ok', 'public_key', 'vapid_keys_file']);
    expect(reusedOut.public_key).toBe(firstOut.public_key);
    expect('created' in reusedOut).toBe(false);
    expect('private_key' in reusedOut).toBe(false);

    const forced = await runBridgeCliCommand(['vapid-keygen', '--state-dir', dir, '--force', '--show-private-key'], {});
    const forcedOut = JSON.parse(forced.stdout) as Record<string, unknown>;
    expect(Object.keys(forcedOut).sort()).toEqual(['ok', 'private_key', 'public_key', 'vapid_keys_file']);
    expect(forcedOut.public_key).not.toBe(firstOut.public_key);
    expect('created' in forcedOut).toBe(false);
    const nextFile = JSON.parse(readFileSync(path.join(dir, 'vapid-keys.json'), 'utf-8')) as { publicKey: string; privateKey: string };
    expect(forcedOut.private_key).toBe(nextFile.privateKey);

    await HostBridgeStore.open(dir, 'host-info');
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const bindings = JSON.stringify([{ userId: 'u1', deviceId: 'dev-owner', role: 'owner' }]);
    const infoPlain = JSON.parse((await runBridgeCliCommand(['info', '--state-dir', dir], {
      WECOM_CORP_ID: 'corp-1',
      WECOM_CALLBACK_TOKEN: 'tok-callback',
      WECOM_ENCODING_AES_KEY: aesKey,
      WECOM_USERID_BINDINGS_JSON: bindings,
    })).stdout) as Record<string, unknown>;
    expect(infoPlain).toMatchObject({ ok: true, webpush_enabled: false, wecom_callback_enabled: true });
    expect(JSON.stringify(infoPlain)).not.toContain('tok-callback');
    expect(JSON.stringify(infoPlain)).not.toContain(aesKey);
    expect(JSON.stringify(infoPlain)).not.toContain(bindings);
    expect(JSON.stringify(infoPlain)).not.toContain(nextFile.privateKey);

    const infoWebPush = JSON.parse((await runBridgeCliCommand(['info', '--state-dir', dir], {
      WEBPUSH_VAPID_SUBJECT: 'mailto:ops@example.com',
    })).stdout) as Record<string, unknown>;
    expect(infoWebPush.webpush_enabled).toBe(true);
    expect(infoWebPush.wecom_callback_enabled).toBe(false);
    expect(Object.keys(infoWebPush).sort()).toEqual([
      'active_devices', 'host_id', 'host_key_epoch', 'host_pubkey', 'ok', 'revision', 'total_devices', 'webpush_enabled', 'wecom_callback_enabled',
    ]);
  });

  it('AC-S6-02b: WebPushSubscriptionCoordinator + E2EE RPCs, cross-owner 409, 503 fail-closed, held purge & CLI revoke', async () => {
    const dir = makeDir();
    const vapid = generateVapidKeyPair();
    const store = await HostBridgeStore.open(dir, 'host-rpc');
    const keysA = await generateX25519KeyPair();
    const keysB = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-a', deviceToken: 'tok-a', clientPublicKey: keysA.publicKey, role: 'owner' });
    store.registerDevice({ deviceId: 'dev-b', deviceToken: 'tok-b', clientPublicKey: keysB.publicKey, role: 'operator' });
    const coordinator = new WebPushSubscriptionCoordinator(dir);
    const readAuthState = authReaderFor(store);
    const lookupFn = async () => [{ address: '127.0.0.1', family: 4 }];
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: 'http://127.0.0.1:8765',
      store, webPushCoordinator: coordinator, webPushVapidPublicKey: vapid.publicKey,
      webPushAllowLoopbackEndpoint: true, webPushLookupFn: lookupFn,
    });
    await bridge.start();
    const clientA = await connectE2eeClient(bound.wsUrl, store, 'dev-a', 'owner', keysA);
    const clientB = await connectE2eeClient(bound.wsUrl, store, 'dev-b', 'operator', keysB);
    clientSockets.push(clientA.ws, clientB.ws);
    const rpc = async (c: typeof clientA, reqId: string, path: string, method: 'GET' | 'POST', body?: Record<string, unknown>) =>
      sendRpc(c.ws, c.session, c.collector, { schema: RPC_SCHEMA, kind: 'req', req_id: reqId, method, path, body });

    expect(await rpc(clientA, 'vk-1', WEBPUSH_VAPID_KEY_PATH, 'GET')).toMatchObject({
      status: 200, body: { enabled: true, public_key: vapid.publicKey },
    });
    const uaA = makeUaKeys();
    const uaB = makeUaKeys();
    const ep1 = 'http://push.example.test/push/ep1';
    const ep2 = 'http://push.example.test/push/ep2';
    const subA: WebPushSubscriptionInput = { endpoint: ep1, keys: { p256dh: uaA.p256dh, auth: uaA.auth } };
    const subB1: WebPushSubscriptionInput = { endpoint: ep1, keys: { p256dh: uaB.p256dh, auth: uaB.auth } };
    const subB2: WebPushSubscriptionInput = { endpoint: ep2, keys: { p256dh: uaB.p256dh, auth: uaB.auth } };
    expect(await rpc(clientA, 'sub-bad', WEBPUSH_SUBSCRIBE_PATH, 'POST', {
      endpoint: 'http://169.254.169.254/push', keys: subA.keys,
    })).toMatchObject({ status: 400, body: { error: 'invalid_webpush_endpoint' } });
    const first = await rpc(clientA, 'sub-a1', WEBPUSH_SUBSCRIBE_PATH, 'POST', subA as unknown as Record<string, unknown>);
    expect(first.status).toBe(200);
    const subIdA = (first.body as { subscription_id: string }).subscription_id;
    expect(await rpc(clientA, 'sub-a2', WEBPUSH_SUBSCRIBE_PATH, 'POST', {
      endpoint: ep1, keys: { p256dh: uaB.p256dh, auth: uaA.auth },
    })).toMatchObject({ status: 200, body: { ok: true, subscription_id: subIdA } });
    expect(await rpc(clientB, 'sub-b-conflict', WEBPUSH_SUBSCRIBE_PATH, 'POST', subB1 as unknown as Record<string, unknown>))
      .toMatchObject({ status: 409, body: { error: 'subscription_endpoint_owned_by_other_device' } });
    const persistedA = (await coordinator.listActiveSubscriptions(readAuthState)).find((s) => s.endpoint === ep1);
    expect(persistedA?.keys.p256dh).toBe(uaB.p256dh);
    expect(persistedA?.deviceId).toBe('dev-a');
    expect((await rpc(clientB, 'sub-b-ok', WEBPUSH_SUBSCRIBE_PATH, 'POST', subB2 as unknown as Record<string, unknown>)).status).toBe(200);
    expect(await rpc(clientB, 'unsub-other', WEBPUSH_UNSUBSCRIBE_PATH, 'POST', { endpoint: ep1 }))
      .toMatchObject({ status: 200, body: { ok: true, removed: false } });
    expect((await coordinator.listActiveSubscriptions(readAuthState)).some((s) => s.endpoint === ep1 && s.deviceId === 'dev-a')).toBe(true);
    expect(await rpc(clientA, 'unsub-bad', WEBPUSH_UNSUBSCRIBE_PATH, 'POST', { endpoint: '' }))
      .toMatchObject({ status: 400, body: { error: 'invalid_endpoint' } });
    expect(await rpc(clientA, 'unsub-a', WEBPUSH_UNSUBSCRIBE_PATH, 'POST', { endpoint: ep1 }))
      .toMatchObject({ status: 200, body: { ok: true, removed: true } });
    expect(await rpc(clientA, 'unsub-a-again', WEBPUSH_UNSUBSCRIBE_PATH, 'POST', { endpoint: ep1 }))
      .toMatchObject({ status: 200, body: { ok: true, removed: false } });

    // Missing / corrupt / mismatched-host state -> 503 without purging persisted subscriptions.
    await rpc(clientA, 'sub-hold', WEBPUSH_SUBSCRIBE_PATH, 'POST', subA as unknown as Record<string, unknown>);
    const subsFile = path.join(dir, 'webpush-subscriptions.json');
    const subsBytes = readFileSync(subsFile, 'utf-8');
    const stateFile = path.join(dir, 'bridge-state.json');
    const stateBytes = readFileSync(stateFile, 'utf-8');
    writeFileSync(stateFile, '{corrupt', 'utf-8');
    expect((await rpc(clientA, 'vk-corrupt', WEBPUSH_VAPID_KEY_PATH, 'GET')).status).toBe(503);
    expect((await rpc(clientA, 'sub-corrupt', WEBPUSH_SUBSCRIBE_PATH, 'POST', subB2 as unknown as Record<string, unknown>)).status).toBe(503);
    expect((await rpc(clientA, 'unsub-corrupt', WEBPUSH_UNSUBSCRIBE_PATH, 'POST', { endpoint: ep1 })).status).toBe(503);
    expect(readFileSync(subsFile, 'utf-8')).toBe(subsBytes);
    const mismatch = JSON.parse(stateBytes) as Record<string, unknown>;
    mismatch.hostId = 'host-other';
    writeFileSync(stateFile, JSON.stringify(mismatch), 'utf-8');
    expect((await rpc(clientA, 'vk-mismatch', WEBPUSH_VAPID_KEY_PATH, 'GET')).status).toBe(503);
    expect(readFileSync(subsFile, 'utf-8')).toBe(subsBytes);
    unlinkSync(stateFile);
    expect((await rpc(clientA, 'vk-missing', WEBPUSH_VAPID_KEY_PATH, 'GET')).status).toBe(503);
    expect(readFileSync(subsFile, 'utf-8')).toBe(subsBytes);
    writeFileSync(stateFile, stateBytes, 'utf-8');
    await waitForAsync(async () => (await coordinator.listActiveSubscriptions(readAuthState)).length === 2);

    // Revoke -> held purge -> same-ID re-pair (higher keyEpoch) survival.
    await bridge.revokeDeviceAsync('dev-a');
    await waitForAsync(async () => (await coordinator.listActiveSubscriptions(readAuthState)).length === 1);
    expect((await coordinator.listActiveSubscriptions(readAuthState))[0]?.deviceId).toBe('dev-b');
    const keysA2 = await generateX25519KeyPair();
    const repaired = await store.registerDeviceAsync({
      deviceId: 'dev-a', deviceToken: 'tok-a2', clientPublicKey: keysA2.publicKey, role: 'owner',
    });
    expect(repaired.keyEpoch).toBe(2);
    const epNew = 'http://push.example.test/push/new-epoch';
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-a', clientPublicKey: keysA2.publicKey, keyEpoch: 2,
    }, { endpoint: epNew, keys: { p256dh: uaA.p256dh, auth: uaA.auth } }, readAuthState)).ok).toBe(true);
    expect(await coordinator.removeSubscriptionsUpToEpoch('dev-a', 1)).toBe(0);
    expect((await coordinator.listActiveSubscriptions(readAuthState)).map((s) => s.endpoint).sort())
      .toEqual([ep2, epNew].sort());

    // CLI bridge revoke cleans persisted WebPush subscriptions up to the revoked epoch (raw file check).
    const cliRevoke = await runBridgeCliCommand(['revoke', '--state-dir', dir, '--device-id', 'dev-b'], {});
    expect(cliRevoke.exitCode).toBe(0);
    expect(JSON.parse(cliRevoke.stdout)).toMatchObject({ ok: true, webpush_cleanup_ok: true });
    await waitForAsync(async () => (await coordinator.listActiveSubscriptions(readAuthState)).length === 1);
    expect((await coordinator.listActiveSubscriptions(readAuthState))[0]?.endpoint).toBe(epNew);
    const rawAfterCliRevoke = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ deviceId: string; keyEpoch: number; endpoint: string }>;
    };
    expect(rawAfterCliRevoke.subscriptions.every((s) => s.deviceId !== 'dev-b')).toBe(true);
    expect(rawAfterCliRevoke.subscriptions.map((s) => s.endpoint)).toEqual([epNew]);
  });

  it('S6-WP3-R1-REV-007..008: held epoch-1 purge interleaved with epoch-2 re-pair keeps epoch-2 and removes epoch-1', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-held');
    const keys1 = await generateX25519KeyPair();
    const keys2 = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const ua1 = makeUaKeys();
    const ep1 = 'http://push.example.test/push/held-ep1';
    let releasePurge!: () => void;
    const purgeHeld = new Promise<void>((r) => { releasePurge = r; });
    let purgeEntered!: () => void;
    const purgeStarted = new Promise<void>((r) => { purgeEntered = r; });
    const coordinator = new WebPushSubscriptionCoordinator(dir, {
      beforePurge: async () => { purgeEntered(); await purgeHeld; },
    });
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys1.publicKey, keyEpoch: 1,
    }, { endpoint: ep1, keys: { p256dh: ua1.p256dh, auth: ua1.auth } }, readAuthState)).ok).toBe(true);

    const revokePromise = revokeDeviceAndCleanupWebPush({
      store, deviceId: 'dev-1', coordinator, stateDir: dir,
    });
    await purgeStarted;
    // Epoch-1 purge is still in flight; same-ID epoch-2 re-pair commits now.
    const paired2 = await store.registerDeviceAsync({
      deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
    });
    expect(paired2.keyEpoch).toBe(2);
    const ua2 = makeUaKeys();
    const ep2 = 'http://push.example.test/push/held-ep2';
    const sub2 = await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys2.publicKey, keyEpoch: 2,
    }, { endpoint: ep2, keys: { p256dh: ua2.p256dh, auth: ua2.auth } }, readAuthState);
    expect(sub2.ok).toBe(true);
    releasePurge();
    const result = await revokePromise;
    expect(result).toMatchObject({ revoked: true, revokedKeyEpoch: 1, webpushCleanupOk: true });
    const raw = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ subscriptionId: string; keyEpoch: number; endpoint: string }>;
    };
    expect(raw.subscriptions.map((s) => s.endpoint)).toEqual([ep2]);
    expect(sub2.ok && raw.subscriptions.some((s) => s.subscriptionId === sub2.subscription_id)).toBe(true);
    expect((await coordinator.listActiveSubscriptions(readAuthState)).map((s) => s.endpoint)).toEqual([ep2]);
  });

  it('S6-WP3-R1-REV-006: stale epoch-1 subscriptions are evicted before the live epoch-2 re-pair record', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-evict');
    const keys1 = await generateX25519KeyPair();
    const keys2 = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const coordinator = new WebPushSubscriptionCoordinator(dir);
    const identity1 = { deviceId: 'dev-1', clientPublicKey: keys1.publicKey, keyEpoch: 1 };
    for (let i = 0; i < 4; i += 1) {
      const ua = makeUaKeys();
      expect((await coordinator.upsertSubscription(identity1, {
        endpoint: `http://push.example.test/push/stale-${i}`, keys: { p256dh: ua.p256dh, auth: ua.auth },
      }, readAuthState)).ok).toBe(true);
    }
    const paired2 = await store.registerDeviceAsync({
      deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
    });
    expect(paired2.keyEpoch).toBe(2);
    coordinator.recordRevocation('dev-1', 1);
    const uaLive = makeUaKeys();
    const result = await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys2.publicKey, keyEpoch: 2,
    }, {
      endpoint: 'http://push.example.test/push/epoch-2', keys: { p256dh: uaLive.p256dh, auth: uaLive.auth },
    }, readAuthState);
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error('upsert_failed');
    expect(result.status).toBe(200);
    const raw = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ subscriptionId: string; keyEpoch: number; endpoint: string }>;
    };
    // One stale record was evicted; the live epoch-2 record is never evicted.
    expect(raw.subscriptions).toHaveLength(4);
    expect(raw.subscriptions.filter((s) => s.keyEpoch === 1)).toHaveLength(3);
    expect(raw.subscriptions.some(
      (s) => s.subscriptionId === result.subscription_id && s.keyEpoch === 2,
    )).toBe(true);
    const active = await coordinator.listActiveSubscriptions(readAuthState);
    expect(active.map((s) => s.subscriptionId)).toEqual([result.subscription_id]);
  });

  it('AC-S6-02b: localClient & mobileFeedAdapter positive resolved_help_ids are strictly validated', async () => {
    const nativeFeed = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
      schema: MOBILE_FEED_SCHEMA, host_id: 'host-pc', project_id: 'proj-1',
      inbox_revision: 7, pending_approvals: [], active_tasks: [], latest_cursor: '', ...overrides,
    });
    const callNative = async (feed: Record<string, unknown>, inbox: unknown): Promise<Record<string, unknown>> => {
      const core = await startMockCore((req, res) => {
        if (req.url?.startsWith('/api/v1/mobile/feed') || req.url?.startsWith('/api/v1/inbox')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(req.url?.startsWith('/api/v1/inbox') ? inbox : feed));
          return true;
        }
        return false;
      });
      try {
        const client = new LoopbackSynodxClient(core.url, { hostId: 'host-pc' });
        const res = await client.executeRpc({
          schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-1' },
        }, 'tok-owner');
        expect(res.status).toBe(200);
        return res.body as Record<string, unknown>;
      } finally {
        await new Promise<void>((r) => core.server.close(() => r()));
      }
    };

    // Exact core wire shape { help_id: 'hlp-123', status: 'resolved' } (no `id` alias!).
    const exact = await callNative(nativeFeed(), {
      inbox_revision: 7, project_id: 'proj-1',
      help_requests: [{ help_id: 'hlp-123', status: 'resolved' }],
    });
    expect(exact.resolved_help_ids).toEqual(['hlp-123']);

    // Negative fixture with ONLY { id: 'hlp-999', status: 'resolved' } -> excluded.
    const idAliasOnly = await callNative(nativeFeed(), {
      inbox_revision: 7, project_id: 'proj-1',
      help_requests: [{ id: 'hlp-999', status: 'resolved' }],
    });
    expect(idAliasOnly.resolved_help_ids).toBeUndefined();

    // Unsupported statuses at matched revision -> excluded.
    const unsupported = ['pending', 'unknown', 'approved', 'rejected', 'closed', 'cancelled'];
    const statuses = await callNative(nativeFeed(), {
      inbox_revision: 7, project_id: 'proj-1',
      help_requests: unsupported.map((status) => ({ help_id: `hlp-${status}`, status })),
    });
    expect(statuses.resolved_help_ids).toBeUndefined();

    // Identical lossy empty projections -> empty / no fabricated IDs.
    const empty = await callNative(nativeFeed(), { inbox_revision: 7, project_id: 'proj-1', help_requests: [] });
    expect(empty.resolved_help_ids).toBeUndefined();

    // Missing or mismatched inbox_revision -> omitted.
    const missingRev = await callNative(nativeFeed(), {
      project_id: 'proj-1', help_requests: [{ help_id: 'hlp-123', status: 'resolved' }],
    });
    expect(missingRev.resolved_help_ids).toBeUndefined();
    const mismatchRev = await callNative(nativeFeed(), {
      inbox_revision: 8, project_id: 'proj-1', help_requests: [{ help_id: 'hlp-123', status: 'resolved' }],
    });
    expect(mismatchRev.resolved_help_ids).toBeUndefined();

    // Wrong-project inbox snapshot -> omitted.
    const wrongProject = await callNative(nativeFeed(), {
      inbox_revision: 7, project_id: 'proj-other', help_requests: [{ help_id: 'hlp-123', status: 'resolved' }],
    });
    expect(wrongProject.resolved_help_ids).toBeUndefined();

    // turn_approval never added to resolved_help_ids.
    const withTurnApproval = await callNative(nativeFeed({
      pending_approvals: [{ id: 'turn-1', kind: 'turn_approval', status: 'awaiting_approval', expected_revision: 7 }],
    }), {
      inbox_revision: 7, project_id: 'proj-1',
      help_requests: [{ help_id: 'turn-1', status: 'resolved' }],
    });
    expect(withTurnApproval.resolved_help_ids).toBeUndefined();

    // Aggregated 404 fallback path (mobileFeedAdapter).
    const callAggregated = async (inbox: unknown, turns: unknown) => {
      const core = await startMockCore((req, res) => {
        res.writeHead(req.url?.startsWith('/api/v1/inbox') || req.url?.startsWith('/api/v1/turns') ? 200 : 404, {
          'Content-Type': 'application/json',
        });
        res.end(JSON.stringify(req.url?.startsWith('/api/v1/inbox') ? inbox : turns));
        return true;
      });
      try {
        const result = await fetchAggregatedMobileFeed({
          fetchJson: async (p) => {
            const url = `${core.url}${p}`;
            const response = await fetch(url, { headers: { Authorization: 'Bearer tok-owner' } });
            return { status: response.status, body: await response.json() };
          },
          hostId: 'host-pc', projectId: 'proj-1', latestCursor: '',
        });
        return result.body as Record<string, unknown>;
      } finally {
        await new Promise<void>((r) => core.server.close(() => r()));
      }
    };
    const turns = { inbox_revision: 9, turns: [], pending_approvals: [] };
    expect((await callAggregated({
      inbox_revision: 9, help_requests: [{ help_id: 'hlp-123', status: 'resolved' }],
    }, turns)).resolved_help_ids).toEqual(['hlp-123']);
    expect((await callAggregated({
      inbox_revision: 9, help_requests: [{ id: 'hlp-999', status: 'resolved' }],
    }, turns)).resolved_help_ids).toBeUndefined();
    expect((await callAggregated({
      inbox_revision: 9, help_requests: unsupported.map((status) => ({ help_id: `hlp-${status}`, status })),
    }, turns)).resolved_help_ids).toBeUndefined();
    expect((await callAggregated({
      inbox_revision: 10, help_requests: [{ help_id: 'hlp-123', status: 'resolved' }],
    }, turns)).resolved_help_ids).toBeUndefined();
    expect(extractPositiveResolvedHelpIds([{ help_id: 'hlp-1', status: 'resolved' }], 7, 7, new Set(['hlp-1']))).toEqual([]);
  });

  it('S6-WP3-R1-REV-001..003: aggregated feed uses constructed inboxRevision, enforces project scope, and prefers pending over resolved', async () => {
    const aggregate = async (
      inbox: unknown,
      turns: unknown,
      projectId = 'proj-1',
      expectedFeedRevision?: number,
    ): Promise<Record<string, unknown>> => {
      const core = await startMockCore((req, res) => {
        const isInbox = req.url?.startsWith('/api/v1/inbox');
        const isTurns = req.url?.startsWith('/api/v1/turns');
        res.writeHead(isInbox || isTurns ? 200 : 404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(isInbox ? inbox : turns));
        return true;
      });
      try {
        const result = await fetchAggregatedMobileFeed({
          fetchJson: async (p) => {
            const response = await fetch(`${core.url}${p}`, { headers: { Authorization: 'Bearer tok-owner' } });
            return { status: response.status, body: await response.json() };
          },
          hostId: 'host-pc', projectId, latestCursor: '',
          ...(expectedFeedRevision !== undefined ? { expectedFeedRevision } : {}),
        });
        return result.body as Record<string, unknown>;
      } finally {
        await new Promise<void>((r) => core.server.close(() => r()));
      }
    };

    // REV-001: unchanged LIVE_INBOX / LIVE_TURNS have NO turns.inbox_revision; help-2 must be resolved.
    const live = await aggregate(LIVE_INBOX, LIVE_TURNS);
    expect(live.inbox_revision).toBe(13);
    expect(live.resolved_help_ids).toEqual(['help-2']);
    expect((live.pending_approvals as Array<{ id: string }>).map((a) => a.id)).toEqual(['help-1', 'turn-2']);
    expect((await aggregate(LIVE_INBOX, LIVE_TURNS, 'proj-1', 99)).resolved_help_ids).toBeUndefined();
    expect((await aggregate(LIVE_INBOX, LIVE_TURNS, 'proj-1', 13)).resolved_help_ids).toEqual(['help-2']);
    expect((await aggregate(LIVE_INBOX, { ...LIVE_TURNS, inbox_revision: 12 })).resolved_help_ids).toBeUndefined();

    // REV-002: wrong project_id in either source omits resolved_help_ids.
    expect((await aggregate({ ...LIVE_INBOX, project_id: 'proj-other' }, LIVE_TURNS)).resolved_help_ids).toBeUndefined();
    expect((await aggregate(LIVE_INBOX, { ...LIVE_TURNS, project_id: 'proj-other' })).resolved_help_ids).toBeUndefined();
    expect((await aggregate({
      ...LIVE_INBOX, project_id: 'proj-1',
    }, {
      ...LIVE_TURNS, project_id: 'proj-1',
    })).resolved_help_ids).toEqual(['help-2']);

    // REV-003: help-1 appears as both open and resolved -> pending wins, never in resolved_help_ids.
    const contradictory = await aggregate({
      dispatch_state: 'awaiting_owner',
      inbox_revision: 13,
      project_id: 'proj-1',
      help_requests: [
        { help_id: 'help-1', title: '仍待处理', question: '是否发布 v2?', status: 'open', created_at: 1700000000 },
        { help_id: 'help-1', title: '旧记录', question: '矛盾', status: 'resolved', created_at: 1699999000 },
        { help_id: 'help-2', title: '旧求助', question: '已解决', status: 'resolved', created_at: 1699999000 },
      ],
    }, LIVE_TURNS);
    expect((contradictory.pending_approvals as Array<{ id: string }>).map((a) => a.id)).toContain('help-1');
    expect(contradictory.resolved_help_ids).toEqual(['help-2']);
  });

  it('S6-WP3-R1-REV-004..005: native feed strips unverified resolved_help_ids and bounds supplementary inbox', async () => {
    const nativeFeed = (): Record<string, unknown> => ({
      schema: MOBILE_FEED_SCHEMA, host_id: 'host-pc', project_id: 'proj-1',
      inbox_revision: 7, pending_approvals: [], active_tasks: [], latest_cursor: '',
      resolved_help_ids: ['old'],
    });
    const call = async (
      inboxHandler: (req: http.IncomingMessage, res: ServerResponse) => void,
      timeoutMs = 60,
    ): Promise<{ body: Record<string, unknown>; elapsedMs: number; inboxCalls: number }> => {
      let inboxCalls = 0;
      const core = await startMockCore((req, res) => {
        if (req.url?.startsWith('/api/v1/mobile/feed')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(nativeFeed()));
          return true;
        }
        if (req.url?.startsWith('/api/v1/inbox')) {
          inboxCalls += 1;
          inboxHandler(req, res);
          return true;
        }
        return false;
      });
      try {
        const client = new LoopbackSynodxClient(core.url, {
          hostId: 'host-pc', supplementaryInboxTimeoutMs: timeoutMs,
        });
        const start = Date.now();
        const res = await client.executeRpc({
          schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'proj-1' },
        }, 'tok-owner');
        const elapsedMs = Date.now() - start;
        expect(res.status).toBe(200);
        return { body: res.body as Record<string, unknown>, elapsedMs, inboxCalls };
      } finally {
        await new Promise<void>((r) => {
          const t = setTimeout(() => core.server.closeAllConnections(), 250);
          core.server.close(() => { clearTimeout(t); r(); });
        });
      }
    };
    const json = (res: ServerResponse, status: number, body: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };

    // Empty / failed / malformed / mismatched supplementary responses never leak prepopulated IDs.
    const cases: Array<(req: http.IncomingMessage, res: ServerResponse) => void> = [
      (_req, res) => json(res, 200, { inbox_revision: 7, project_id: 'proj-1', help_requests: [] }),
      (_req, res) => json(res, 200, {}),
      (_req, res) => json(res, 200, '{malformed'),
      (_req, res) => json(res, 503, { error: 'unavailable' }),
      (_req, res) => json(res, 200, { inbox_revision: 8, project_id: 'proj-1', help_requests: [{ help_id: 'hlp-1', status: 'resolved' }] }),
      (_req, res) => json(res, 200, { inbox_revision: 7, project_id: 'proj-other', help_requests: [{ help_id: 'hlp-1', status: 'resolved' }] }),
    ];
    for (const handler of cases) {
      expect((await call(handler)).body.resolved_help_ids).toBeUndefined();
    }

    // Unresponsive abort-ignoring supplementary /api/v1/inbox: bounded timeout, clean 200, late enrichment discarded.
    const unresponsive = await call((_req, res) => {
      setTimeout(() => {
        if (!res.writableEnded) json(res, 200, {
          inbox_revision: 7, project_id: 'proj-1',
          help_requests: [{ help_id: 'hlp-late', status: 'resolved' }],
        });
      }, 90);
    }, 40);
    expect(unresponsive.body.resolved_help_ids).toBeUndefined();
    expect(unresponsive.inboxCalls).toBe(1);
    expect(unresponsive.elapsedMs).toBeLessThan(500);

    // Valid enrichment still replaces prepopulated IDs with verified ones.
    const enriched = await call((_req, res) => json(res, 200, {
      inbox_revision: 7, project_id: 'proj-1', help_requests: [{ help_id: 'hlp-ok', status: 'resolved' }],
    }));
    expect(enriched.body.resolved_help_ids).toEqual(['hlp-ok']);
  });

  it('AC-S6-03b: egress-only & tuning-only env disables WeCom callback; partial credentials fail closed', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-wecom-env');
    const localClient = new LoopbackSynodxClient('http://127.0.0.1:8765', { hostId: store.hostId });
    const deps = { store, localClient };
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const bindings = JSON.stringify([{ userId: 'u1', deviceId: 'dev-1', role: 'owner' }]);
    expect(resolveWeComCallbackEnv({ WECOM_CORP_ID: 'corp-1' }, deps)).toBeUndefined();
    expect(resolveWeComCallbackEnv({ WECOM_CALLBACK_DEADLINE_MS: '100', WECOM_MAX_SKEW_SEC: '10' }, deps)).toBeUndefined();
    expect(resolveWeComCallbackEnv({ WECOM_AGENT_ID: '1000002' }, deps)).toBeUndefined();

    const partials: NodeJS.ProcessEnv[] = [
      { WECOM_CALLBACK_TOKEN: 'tok' },
      { WECOM_ENCODING_AES_KEY: aesKey },
      { WECOM_USERID_BINDINGS_JSON: bindings },
      { WECOM_CALLBACK_TOKEN: 'tok', WECOM_ENCODING_AES_KEY: aesKey },
      { WECOM_CALLBACK_TOKEN: 'tok', WECOM_USERID_BINDINGS_JSON: bindings },
      { WECOM_ENCODING_AES_KEY: aesKey, WECOM_USERID_BINDINGS_JSON: bindings },
      { WECOM_CALLBACK_TOKEN: 'tok', WECOM_ENCODING_AES_KEY: aesKey, WECOM_USERID_BINDINGS_JSON: bindings },
      { WECOM_CALLBACK_TOKEN: 'tok', WECOM_ENCODING_AES_KEY: 'short', WECOM_USERID_BINDINGS_JSON: bindings, WECOM_CORP_ID: 'corp-1' },
      { WECOM_CALLBACK_TOKEN: 'tok', WECOM_ENCODING_AES_KEY: aesKey, WECOM_USERID_BINDINGS_JSON: 'not-json', WECOM_CORP_ID: 'corp-1' },
      { WECOM_CALLBACK_TOKEN: 'tok', WECOM_ENCODING_AES_KEY: aesKey, WECOM_USERID_BINDINGS_JSON: '[]', WECOM_CORP_ID: 'corp-1' },
    ];
    for (const env of partials) expect(() => resolveWeComCallbackEnv(env, deps)).toThrow();
    for (const deadline of ['0', '2501', '-1', 'abc']) {
      expect(() => resolveWeComCallbackEnv({
        WECOM_CALLBACK_TOKEN: 'tok', WECOM_ENCODING_AES_KEY: aesKey,
        WECOM_USERID_BINDINGS_JSON: bindings, WECOM_CORP_ID: 'corp-1',
        WECOM_CALLBACK_DEADLINE_MS: deadline,
      }, deps)).toThrow('invalid_wecom_callback_deadline_ms');
    }
    for (const skew of ['0', '-1', 'abc']) {
      expect(() => resolveWeComCallbackEnv({
        WECOM_CALLBACK_TOKEN: 'tok', WECOM_ENCODING_AES_KEY: aesKey,
        WECOM_USERID_BINDINGS_JSON: bindings, WECOM_CORP_ID: 'corp-1',
        WECOM_MAX_SKEW_SEC: skew,
      }, deps)).toThrow('invalid_wecom_max_skew_sec');
    }

    // End-to-end disabled callback replies 503 through HostOutboundBridge.
    const fakeRelay = await startFakeRelay();
    for (const env of [
      { WECOM_CORP_ID: 'corp-1' },
      { WECOM_CALLBACK_DEADLINE_MS: '300', WECOM_MAX_SKEW_SEC: '120' },
    ]) {
      const daemon = await createBridgeDaemonFromEnv({
        env, stateDir: dir, localSynodxUrl: 'http://127.0.0.1:8765',
        relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
      });
      cleanups.push(() => daemon.bridge.stop());
      expect(daemon.wecomCallbackHandler).toBeUndefined();
      await daemon.bridge.start();
      await fakeRelay.waitHost();
      fakeRelay.sendToHost({ type: 'wecom_callback_req', callback_id: 'cb-off', remaining_ms: 3000, method: 'GET', query: {} });
      expect(await fakeRelay.nextFromHost()).toEqual({
        type: 'wecom_callback_res', callback_id: 'cb-off', status: 503,
        content_type: 'text/plain; charset=utf-8', body: 'wecom_callback_disabled',
      });
      await daemon.bridge.stop();
      cleanups.pop();
    }

    // WebPush env fail-closed resolvers.
    expect(resolveWebPushEnv({}, dir)).toBeUndefined();
    expect(() => resolveWebPushEnv({ WEBPUSH_VAPID_PUBLIC_KEY: 'pub' }, dir)).toThrow('missing_webpush_vapid_subject');
    expect(() => resolveWebPushEnv({
      WEBPUSH_VAPID_SUBJECT: 'mailto:ops@example.com', WEBPUSH_VAPID_PUBLIC_KEY: 'pub',
    }, dir)).toThrow('incomplete_webpush_vapid_env');
    expect(() => resolveWebPushEnv({ WEBPUSH_VAPID_SUBJECT: 'mailto:ops@example.com' }, dir))
      .toThrow('missing_webpush_vapid_keys');
    const generated = loadOrCreateVapidKeys(dir);
    expect(resolveWebPushEnv({ WEBPUSH_VAPID_SUBJECT: 'mailto:ops@example.com' }, dir)?.vapidKeys)
      .toEqual({ publicKey: generated.publicKey, privateKey: generated.privateKey });
    expect(resolveWebPushEnv({
      WEBPUSH_VAPID_SUBJECT: 'mailto:ops@example.com',
      WEBPUSH_VAPID_PUBLIC_KEY: generated.publicKey,
      WEBPUSH_VAPID_PRIVATE_KEY: generated.privateKey,
    }, dir)?.subject).toBe('mailto:ops@example.com');
  });

  it('AC-S6-03b: complete env -> createBridgeDaemonFromEnv wires WeComCallbackHandler through HostOutboundBridge', async () => {
    const dir = makeDir();
    const token = 'wecom-token-xyz';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-wecom';
    const bindings = JSON.stringify([
      { userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' },
      { userId: 'u_operator', deviceId: 'dev-operator', role: 'operator' },
      { userId: 'u_viewer', deviceId: 'dev-viewer', role: 'viewer' },
    ]);
    let intentMode: 'ok' | '500' | '429' | 'hang' = 'ok';
    let intentCount = 0;
    const intentAuth: string[] = [];
    const core = await startMockCore((req, res) => {
      if (req.url?.startsWith('/api/v1/intents') && req.method === 'POST') {
        intentCount += 1;
        intentAuth.push(String(req.headers.authorization ?? ''));
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          if (intentMode === 'hang') return;
          res.writeHead(intentMode === 'ok' ? 200 : Number(intentMode), { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: intentMode === 'ok' }));
        });
        return true;
      }
      return false;
    });
    cleanups.push(() => new Promise<void>((r) => core.server.close(() => r())));
    const store = await HostBridgeStore.open(dir, 'host-wecom');
    for (const [id, role] of [['dev-owner', 'owner'], ['dev-operator', 'operator'], ['dev-viewer', 'viewer']] as const) {
      const keys = await generateX25519KeyPair();
      store.registerDevice({ deviceId: id, deviceToken: `tok-${id}`, clientPublicKey: keys.publicKey, role });
    }
    const env: NodeJS.ProcessEnv = {
      WECOM_CORP_ID: corpId,
      WECOM_CALLBACK_TOKEN: token,
      WECOM_ENCODING_AES_KEY: aesKey,
      WECOM_USERID_BINDINGS_JSON: bindings,
      WECOM_AGENT_ID: '1000002',
      WECOM_CALLBACK_DEADLINE_MS: '800',
      WECOM_MAX_SKEW_SEC: '300',
    };
    const fakeRelay = await startFakeRelay();
    const daemon = await createBridgeDaemonFromEnv({
      env, stateDir: dir, localSynodxUrl: core.url,
      relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
    });
    cleanups.push(() => daemon.bridge.stop());
    expect(daemon.wecomCallbackHandler).toBeInstanceOf(WeComCallbackHandler);
    await daemon.bridge.start();
    await fakeRelay.waitHost();

    const send = async (frame: WeComCallbackReqFrame): Promise<WeComCallbackResFrame> => {
      fakeRelay.sendToHost(frame as unknown as Record<string, unknown>);
      return (await fakeRelay.nextFromHost()) as unknown as WeComCallbackResFrame;
    };
    const ts = String(Math.floor(Date.now() / 1000));
    const echostr = encryptWeComMessage(aesKey, corpId, 'verify-echo-123');
    const challenge = await send({
      type: 'wecom_callback_req', callback_id: 'cb-get', remaining_ms: 3500, method: 'GET',
      query: { msg_signature: weComSignature(token, ts, 'nonce-g', echostr), timestamp: ts, nonce: 'nonce-g', echostr },
    });
    expect(challenge).toMatchObject({
      type: 'wecom_callback_res', callback_id: 'cb-get', status: 200,
      content_type: 'text/plain; charset=utf-8', body: 'verify-echo-123',
    });
    const eventKey = encodeWeComActionKey({
      decision: 'approve', hostId: 'host-wecom', projectId: 'proj-1', expectedRevision: 3, targetId: 'hlp-1',
    })!;
    const post = (userId: string, callbackId: string, msgId: string, remainingMs?: number) => buildWeComReq({
      token, aesKey, corpId, userId, eventKey, nowSec: Number(ts), callbackId, msgId, remainingMs,
    });
    expect(await send(post('u_owner', 'cb-owner', 'msg-owner'))).toMatchObject({
      callback_id: 'cb-owner', status: 200, body: 'success',
    });
    expect(intentCount).toBe(1);
    expect(intentAuth).toEqual(['Bearer tok-dev-owner']);
    expect(await send(post('u_owner', 'cb-owner-dup', 'msg-owner'))).toMatchObject({
      callback_id: 'cb-owner-dup', status: 200, body: 'success',
    });
    expect(intentCount).toBe(1);
    expect(await send(post('u_operator', 'cb-op', 'msg-op'))).toMatchObject({ status: 403, body: 'forbidden' });
    expect(await send(post('u_viewer', 'cb-view', 'msg-view'))).toMatchObject({ status: 403, body: 'forbidden' });
    expect(intentCount).toBe(1);

    for (const mode of ['500', '429'] as const) {
      intentMode = mode;
      expect(await send(post('u_owner', `cb-${mode}`, `msg-${mode}`))).toMatchObject({ status: 503, body: 'retry_later' });
    }
    intentMode = 'hang';
    expect(await send(post('u_owner', 'cb-hang', 'msg-hang'))).toMatchObject({ status: 503, body: 'retry_later' });
    expect(await send(post('u_owner', 'cb-expired', 'msg-expired', 0))).toMatchObject({ status: 503, body: 'retry_later' });
    intentMode = 'ok';

    store.revokeDevice('dev-owner');
    expect(await send(post('u_owner', 'cb-revoked', 'msg-revoked'))).toMatchObject({ status: 403, body: 'forbidden' });

    // WECOM_ENABLE_INTERACTIVE_BUTTONS=true wires WeComNotifier interactive buttons.
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      return new Response(JSON.stringify(url.includes('gettoken')
        ? { errcode: 0, access_token: 'access-token' }
        : { errcode: 0 }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });
    const notifier = buildNotifierFromEnv({
      env: {
        WECOM_CORP_ID: corpId, WECOM_CORP_SECRET: 'corp-secret',
        WECOM_AGENT_ID: '1000002', WECOM_TO_USER: 'u1',
        WECOM_ENABLE_INTERACTIVE_BUTTONS: 'true',
      },
    });
    expect(notifier).toBeInstanceOf(NotificationDispatcher);
    try {
      await notifier!.dispatch({
        severity: 'action_required', project_id: 'proj-1', title: 'SECRET', summary: 'SECRET',
        action_kind: 'help_request', target_id: 'hlp-1', host_id: 'host-wecom',
        scope_project_id: 'proj-1', expected_revision: 3, deep_link_fragment: '#/approvals/hlp-1',
      });
      const sent = fetchSpy.mock.calls.map((c) => String(c[1]?.body ?? '')).join('\n');
      expect(sent).toContain('template_card');
      expect(sent).toContain('button_list');
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('S6-WP3-R1-REV-009: monotonic clock past deadline before executeRpc makes zero core calls and returns 503', async () => {
    const dir = makeDir();
    const token = 'wecom-token-mono';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-mono';
    const bindings: readonly WeComUserIdBinding[] = [
      { userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' },
    ];
    const store = await HostBridgeStore.open(dir, 'host-mono');
    const ownerKeys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-owner', deviceToken: 'tok-dev-owner',
      clientPublicKey: ownerKeys.publicKey, role: 'owner',
    });
    const wallClock = Date.now();
    let monoCalls = 0;
    const monotonicNowMs = () => {
      monoCalls += 1;
      return monoCalls <= 3 ? 0 : 200;
    };
    let coreCalls = 0;
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-mono',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        readAuthoritativeState: authReaderFor(store),
        bindings,
        callbackDeadlineMs: 100,
        nowMs: () => wallClock,
        monotonicNowMs,
        localClient: {
          executeRpc: async () => {
            coreCalls += 1;
            return { schema: RPC_SCHEMA, kind: 'res', req_id: 'x', status: 200, body: { ok: true } };
          },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-mono', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });
      const first = await handler.handleRequest(post('cb-mono', 'msg-mono'));
      expect(first).toMatchObject({ status: 503, body: 'retry_later' });
      expect(coreCalls).toBe(0);
      expect(commitSpy).toHaveBeenCalledTimes(0);
      expect(abortSpy).toHaveBeenCalledTimes(1);
      // Same eventId is retryable once the monotonic clock is well-behaved.
      monoCalls = 0;
      const retryMono = () => 0;
      (handler as unknown as { monotonicNowMs: () => number }).monotonicNowMs = retryMono;
      expect(await handler.handleRequest(post('cb-mono-retry', 'msg-mono'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(coreCalls).toBe(1);
    } finally {
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('S6-WP3-R1-REV-010: table-driven WeCom settlement matrix with exactly-once commit/abort per attempt', async () => {
    const dir = makeDir();
    const token = 'wecom-token-matrix';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-matrix';
    const store = await HostBridgeStore.open(dir, 'host-matrix');
    const ownerKeys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-owner', deviceToken: 'tok-dev-owner',
      clientPublicKey: ownerKeys.publicKey, role: 'owner',
    });
    const bindings: readonly WeComUserIdBinding[] = [
      { userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' },
    ];
    const wallClock = Date.now();
    const authOk = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
    if (!authOk.ok) throw new Error('state_unavailable');
    let mono = 0;
    let rpcStatus: 'ok' | 'hang' | number = 'ok';
    let authResult: AuthoritativeHostStateResult = authOk;
    let coreCalls = 0;
    const gates: Array<() => void> = [];
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-matrix',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        bindings,
        callbackDeadlineMs: 80,
        nowMs: () => wallClock,
        monotonicNowMs: () => mono,
        readAuthoritativeState: async () => authResult,
        localClient: {
          executeRpc: async () => {
            coreCalls += 1;
            const captured = rpcStatus;
            if (captured === 'hang') {
              return new Promise<RpcResponseEnvelope>((resolve) => {
                gates.push(() => resolve({
                  schema: RPC_SCHEMA, kind: 'res', req_id: 'x', status: 200, body: { ok: true },
                }));
              });
            }
            const status = captured === 'ok' ? 200 : captured;
            return { schema: RPC_SCHEMA, kind: 'res', req_id: 'x', status, body: { ok: status === 200 } };
          },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-matrix', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });
      let commits = 0;
      let aborts = 0;
      const assertSettled = () => {
        expect(commitSpy).toHaveBeenCalledTimes(commits);
        expect(abortSpy).toHaveBeenCalledTimes(aborts);
      };

      // Terminal statuses -> commit 200 success, deduped on same eventId.
      for (const status of [200, 400, 403, 404, 409]) {
        rpcStatus = status;
        const msgId = `msg-terminal-${status}`;
        expect(await handler.handleRequest(post(`cb-t-${status}`, msgId))).toMatchObject({
          status: 200, body: 'success',
        });
        commits += 1;
        assertSettled();
        const before = coreCalls;
        expect(await handler.handleRequest(post(`cb-t-${status}-dup`, msgId))).toMatchObject({
          status: 200, body: 'success',
        });
        expect(coreCalls).toBe(before);
      }
      // Retryable statuses -> abort 503, retry with same eventId succeeds.
      for (const status of [401, 408, 429, 500, 503]) {
        rpcStatus = status;
        const msgId = `msg-retry-${status}`;
        expect(await handler.handleRequest(post(`cb-r-${status}`, msgId))).toMatchObject({
          status: 503, body: 'retry_later',
        });
        aborts += 1;
        assertSettled();
        rpcStatus = 200;
        expect(await handler.handleRequest(post(`cb-r-${status}-ok`, msgId))).toMatchObject({
          status: 200, body: 'success',
        });
        commits += 1;
        assertSettled();
      }

      // in_flight overlap with same eventId -> 503 (no settlement for rejected attempt).
      const beforeInflight = coreCalls;
      rpcStatus = 'hang';
      const inflightFirst = handler.handleRequest(post('cb-inflight', 'msg-inflight'));
      await waitFor(() => coreCalls > beforeInflight);
      expect(coreCalls).toBe(beforeInflight + 1);
      expect(await handler.handleRequest(post('cb-inflight-2', 'msg-inflight'))).toMatchObject({
        status: 503, body: 'retry_later',
      });
      assertSettled();
      gates.shift()?.();
      expect(await inflightFirst).toMatchObject({ status: 200, body: 'success' });
      commits += 1;
      assertSettled();

      // Authoritative-read failure -> 503, retryable with same eventId.
      authResult = { ok: false, reason: 'corrupt' };
      const beforeAuthFail = coreCalls;
      expect(await handler.handleRequest(post('cb-auth', 'msg-auth'))).toMatchObject({
        status: 503, body: 'retry_later',
      });
      expect(coreCalls).toBe(beforeAuthFail);
      aborts += 1;
      assertSettled();
      authResult = authOk;
      rpcStatus = 200;
      expect(await handler.handleRequest(post('cb-auth-ok', 'msg-auth'))).toMatchObject({
        status: 200, body: 'success',
      });
      commits += 1;
      assertSettled();

      // Abort-ignoring late core completion -> 503, discarded, retryable with same eventId.
      rpcStatus = 'hang';
      expect(await handler.handleRequest(post('cb-late', 'msg-late'))).toMatchObject({
        status: 503, body: 'retry_later',
      });
      aborts += 1;
      assertSettled();
      gates.shift()?.();
      await new Promise((r) => setTimeout(r, 20));
      assertSettled();
      rpcStatus = 200;
      expect(await handler.handleRequest(post('cb-late-ok', 'msg-late'))).toMatchObject({
        status: 200, body: 'success',
      });
      commits += 1;
      assertSettled();

      // saturated (64 in-flight attempts) -> 503, no settlement for rejected attempt.
      const saturatedHandler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-matrix',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        bindings,
        callbackDeadlineMs: 2000,
        nowMs: () => wallClock,
        monotonicNowMs: () => mono,
        readAuthoritativeState: async () => authResult,
        localClient: {
          executeRpc: async () => new Promise<RpcResponseEnvelope>((resolve) => {
            gates.push(() => resolve({
              schema: RPC_SCHEMA, kind: 'res', req_id: 'x', status: 200, body: { ok: true },
            }));
          }),
        },
      });
      rpcStatus = 'hang';
      const inflightAttempts: Array<Promise<WeComCallbackResFrame>> = [];
      for (let i = 0; i < 64; i += 1) {
        inflightAttempts.push(saturatedHandler.handleRequest(post(`cb-sat-${i}`, `msg-sat-${i}`)));
      }
      await waitFor(() => gates.length >= 64);
      const beforeSatCommits = commitSpy.mock.calls.length;
      const beforeSatAborts = abortSpy.mock.calls.length;
      expect(await saturatedHandler.handleRequest(post('cb-sat-overflow', 'msg-sat-overflow'))).toMatchObject({
        status: 503, body: 'retry_later',
      });
      expect(commitSpy).toHaveBeenCalledTimes(beforeSatCommits);
      expect(abortSpy).toHaveBeenCalledTimes(beforeSatAborts);
      for (const release of gates.splice(0)) release();
      expect(await Promise.all(inflightAttempts)).toHaveLength(64);
    } finally {
      for (const release of gates.splice(0)) release();
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('S6-WP3-R1-REV-012: boolean flags reject =value forms (--force=false, --force=, --show-private-key=0)', async () => {
    const cases: Array<[string, string]> = [
      ['--force=false', 'invalid_boolean_flag:--force'],
      ['--force=', 'invalid_boolean_flag:--force'],
      ['--show-private-key=0', 'invalid_boolean_flag:--show-private-key'],
    ];
    for (const [arg, error] of cases) {
      const parsed = parseBridgeCliArgs(['vapid-keygen', arg]);
      expect(parsed.errors).toEqual([error]);
      expect(parsed.force).toBeUndefined();
      expect(parsed.showPrivateKey).toBeUndefined();
      const result = await runBridgeCliCommand(['vapid-keygen', arg], {});
      expect(result.exitCode).toBe(1);
      expect(JSON.parse(result.stderr)).toEqual({ ok: false, error });
    }
  });

  it('S6-WP3-R1-REV-013: bridge info reports disabled for invalid but non-empty VAPID/WeCom config', async () => {
    const dir = makeDir();
    await HostBridgeStore.open(dir, 'host-info-invalid');
    const runInfo = async (env: NodeJS.ProcessEnv) => {
      const result = await runBridgeCliCommand(['info', '--state-dir', dir], env);
      expect(result.exitCode).toBe(0);
      return JSON.parse(result.stdout) as Record<string, unknown>;
    };

    const invalidVapid = await runInfo({
      WEBPUSH_VAPID_SUBJECT: 'mailto:ops@example.com',
      WEBPUSH_VAPID_PUBLIC_KEY: 'not-a-valid-public-key',
      WEBPUSH_VAPID_PRIVATE_KEY: 'not-a-valid-private-key',
    });
    expect(invalidVapid).toMatchObject({ ok: true, webpush_enabled: false, wecom_callback_enabled: false });

    const missingVapidKeys = await runInfo({ WEBPUSH_VAPID_SUBJECT: 'mailto:ops@example.com' });
    expect(missingVapidKeys).toMatchObject({ ok: true, webpush_enabled: false, wecom_callback_enabled: false });

    const invalidWeCom = await runInfo({
      WECOM_CORP_ID: 'corp-1',
      WECOM_CALLBACK_TOKEN: 'tok-callback',
      WECOM_ENCODING_AES_KEY: 'not-a-valid-aes-key',
      WECOM_USERID_BINDINGS_JSON: JSON.stringify([{ userId: 'u1', deviceId: 'dev-owner', role: 'owner' }]),
    });
    expect(invalidWeCom).toMatchObject({ ok: true, webpush_enabled: false, wecom_callback_enabled: false });
  });

  it('S6-WP3-R1-REV-014: createBridgeDaemonFromEnv honors explicit feishuLongConnOptions', async () => {
    const dir = makeDir();
    const seedStore = await HostBridgeStore.open(dir, 'host-feishu-explicit');
    const explicitLocalClient = new LoopbackSynodxClient('http://127.0.0.1:8765');
    const explicitBindings: readonly FeishuOpenIdBinding[] = [
      { openId: 'ou_owner', deviceId: 'dev-owner', role: 'owner' },
    ];
    const fakeRelay = await startFakeRelay();
    const daemon = await createBridgeDaemonFromEnv({
      // Malformed env would throw if the env resolver ran instead of the explicit options.
      env: {
        FEISHU_APP_ID: 'env_app',
        FEISHU_APP_SECRET: 'env_secret',
        FEISHU_OPENID_BINDINGS_JSON: '{bad json',
      },
      stateDir: dir,
      localSynodxUrl: 'http://127.0.0.1:8765',
      relayWsUrl: fakeRelay.wsUrl,
      relayHostSecret: HOST_SECRET,
      feishuLongConnOptions: {
        appId: 'explicit_app',
        appSecret: 'explicit_secret',
        hostId: seedStore.hostId,
        hostPublicKey: seedStore.hostPublicKey,
        stateFilePath: seedStore.stateFilePath,
        localClient: explicitLocalClient,
        bindings: explicitBindings,
      },
    });
    cleanups.push(() => daemon.bridge.stop());
    expect(daemon.feishuLongConn).toBeInstanceOf(FeishuLongConnClient);
    expect((daemon.feishuLongConn as unknown as {
      options: { appId: string; localClient: unknown; bindings: readonly FeishuOpenIdBinding[] };
    }).options).toMatchObject({
      appId: 'explicit_app',
      localClient: explicitLocalClient,
      bindings: explicitBindings,
    });
  });
});

describe('WP-S6-3 R3 audit regressions (REV-001..011 + SUP-001..002)', () => {
  const cleanups: Array<() => Promise<void> | void> = [];
  const makeDir = (): string => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'synodx-wp3r3-'));
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
    return dir;
  };
  const waitForAsync = async (cond: () => Promise<boolean>, timeoutMs = 5000): Promise<void> => {
    const start = Date.now();
    while (!await cond()) {
      if (Date.now() - start > timeoutMs) throw new Error('wait_for_async_timeout');
      await new Promise((r) => setTimeout(r, 10));
    }
  };
  const makeUaKeys = () => {
    const scalar = randomBytes(32);
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(scalar);
    const rawPublic = ecdh.getPublicKey();
    const privateKey = createPrivateKey({
      key: {
        kty: 'EC', crv: 'P-256', d: scalar.toString('base64url'),
        x: rawPublic.subarray(1, 33).toString('base64url'),
        y: rawPublic.subarray(33, 65).toString('base64url'),
      },
      format: 'jwk',
    });
    const auth = randomBytes(16);
    return { p256dh: toBase64Url(rawPublic), auth: toBase64Url(auth), privateKey, rawPublic };
  };
  const authReaderFor = (store: HostBridgeStore) => () =>
    readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
  const bridgeInternals = (bridge: HostOutboundBridge) => bridge as unknown as {
    sessions: Map<string, { keyEpoch: number }>;
    ws: WebSocket | null;
    getOrCreateSessionForDevice(device: NonNullable<ReturnType<HostBridgeStore['getDevice']>>): Promise<unknown>;
    webPushCoordinatorForCleanup(): WebPushSubscriptionCoordinator;
    cleanupRevokedWebPush(
      deviceId: string,
      revokedKeyEpoch: number | undefined,
    ): Promise<{ webpushCleanupOk: boolean; webpushCleanupPending: boolean }>;
  };
  const startFakeRelay = async () => {
    let hostSocket: WebSocket | null = null;
    const inbound: Record<string, unknown>[] = [];
    const waiters: Array<(f: Record<string, unknown>) => void> = [];
    let resolveHost!: (ws: WebSocket) => void;
    const hostPromise = new Promise<WebSocket>((r) => { resolveHost = r; });
    const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    wss.on('connection', (ws) => {
      hostSocket = ws;
      ws.send(JSON.stringify({ type: 'welcome', role: 'host', host_online: true, max_frame_bytes: 1048576, server_time: 1 }));
      resolveHost(ws);
      ws.on('message', (data) => {
        const parsed = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
        const waiter = waiters.shift();
        if (waiter) waiter(parsed);
        else inbound.push(parsed);
      });
    });
    await new Promise<void>((r) => wss.once('listening', () => r()));
    const port = (wss.address() as AddressInfo).port;
    cleanups.push(() => {
      hostSocket?.terminate();
      return new Promise<void>((r) => wss.close(() => r()));
    });
    return {
      wsUrl: `ws://127.0.0.1:${port}`,
      waitHost: () => hostPromise,
      nextFromHost(): Promise<Record<string, unknown>> {
        const queued = inbound.shift();
        if (queued) return Promise.resolve(queued);
        return new Promise((resolve) => waiters.push(resolve));
      },
    };
  };
  const weComSignature = (token: string, timestamp: string, nonce: string, encrypted: string): string =>
    createHash('sha1').update([token, timestamp, nonce, encrypted].sort().join(''), 'utf8').digest('hex');
  const buildWeComReq = (args: {
    token: string;
    aesKey: string;
    corpId: string;
    userId: string;
    eventKey: string;
    nowSec: number;
    callbackId: string;
    msgId: string;
    remainingMs?: number;
  }): WeComCallbackReqFrame => {
    const fields = {
      ToUserName: args.corpId,
      FromUserName: args.userId,
      CreateTime: String(args.nowSec),
      MsgType: 'event',
      Event: 'template_card_event',
      EventKey: args.eventKey,
      TaskId: 'task-1',
      AgentID: '1000002',
      MsgId: args.msgId,
    };
    const plaintext = `<xml>${Object.entries(fields).map(([k, v]) => `<${k}><![CDATA[${v}]]></${k}>`).join('')}</xml>`;
    const encrypted = encryptWeComMessage(args.aesKey, args.corpId, plaintext);
    const timestamp = String(args.nowSec);
    const nonce = 'nonce-1';
    return {
      type: 'wecom_callback_req',
      callback_id: args.callbackId,
      remaining_ms: args.remainingMs ?? 3500,
      method: 'POST',
      query: { msg_signature: weComSignature(args.token, timestamp, nonce, encrypted), timestamp, nonce },
      raw_body: `<xml><ToUserName><![CDATA[${args.corpId}]]></ToUserName><Encrypt><![CDATA[${encrypted}]]></Encrypt></xml>`,
    };
  };
  const okRpcResponse = (): RpcResponseEnvelope => ({
    schema: RPC_SCHEMA, kind: 'res', req_id: 'x', status: 200, body: { ok: true },
  });
  const makeHeldPurgeCoordinator = (dir: string) => {
    let releasePurge!: () => void;
    const purgeHeld = new Promise<void>((r) => { releasePurge = r; });
    let purgeEntered!: () => void;
    const purgeStarted = new Promise<void>((r) => { purgeEntered = r; });
    const coordinator = new WebPushSubscriptionCoordinator(dir, {
      beforePurge: async () => { purgeEntered(); await purgeHeld; },
    });
    return { coordinator, purgeStarted, releasePurge };
  };

  afterEach(async () => {
    for (const fn of cleanups.splice(0)) await fn();
  });

  it('REV-001: synchronous daemon revokeDevice captures exact revokedKeyEpoch before same-ID epoch-2 re-pair', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-sync-revoke');
    const keys1 = await generateX25519KeyPair();
    const keys2 = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const ua1 = makeUaKeys();
    const ep1 = 'http://push.example.test/push/sync-ep1';
    const { coordinator, purgeStarted, releasePurge } = makeHeldPurgeCoordinator(dir);
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys1.publicKey, keyEpoch: 1,
    }, { endpoint: ep1, keys: { p256dh: ua1.p256dh, auth: ua1.auth } }, readAuthState)).ok).toBe(true);

    const fakeRelay = await startFakeRelay();
    const daemon = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      store, webPushCoordinator: coordinator,
      webPushVapidPublicKey: generateVapidKeyPair().publicKey,
      webPushAllowLoopbackEndpoint: true,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();
    await fakeRelay.waitHost();
    const dev1 = store.getDevice('dev-1')!;
    await bridgeInternals(daemon).getOrCreateSessionForDevice(dev1);
    expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(1);

    // Synchronous revoke atomically captures epoch 1 even though getDevice will see epoch 2.
    expect(daemon.revokeDevice('dev-1')).toBe(true);
    expect(await fakeRelay.nextFromHost()).toMatchObject({
      type: 'revoke_channel', host_id: store.hostId, channel_id: 'dev-1', reason: 'channel_revoked', up_to_key_epoch: 1,
    });
    await purgeStarted;
    expect(coordinator.maxRevokedEpochByDevice.get('dev-1')).toBe(1);
    const paired2 = await store.registerDeviceAsync({
      deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
    });
    expect(paired2.keyEpoch).toBe(2);
    expect(store.getDevice('dev-1')?.keyEpoch).toBe(2);
    const ua2 = makeUaKeys();
    const ep2 = 'http://push.example.test/push/sync-ep2';
    const sub2 = await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys2.publicKey, keyEpoch: 2,
    }, { endpoint: ep2, keys: { p256dh: ua2.p256dh, auth: ua2.auth } }, readAuthState);
    expect(sub2.ok).toBe(true);
    releasePurge();
    await waitForAsync(async () =>
      (await coordinator.listActiveSubscriptions(readAuthState)).map((s) => s.endpoint).includes(ep2));
    const raw = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ subscriptionId: string; keyEpoch: number; endpoint: string }>;
    };
    expect(raw.subscriptions.map((s) => s.endpoint)).toEqual([ep2]);
    expect(coordinator.maxRevokedEpochByDevice.get('dev-1')).toBe(1);
    expect((await coordinator.listActiveSubscriptions(readAuthState)).map((s) => s.endpoint)).toEqual([ep2]);
    // Epoch-2 subscription remains registrable.
    const again = await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys2.publicKey, keyEpoch: 2,
    }, { endpoint: ep2, keys: { p256dh: ua2.p256dh, auth: ua2.auth } }, readAuthState);
    expect(again.ok).toBe(true);
    expect(again.ok && again.subscription_id).toBe(sub2.ok ? sub2.subscription_id : '');
  });

  it('REV-002: async revokeDeviceAsync sends revoke_channel before held purge, preserves epoch-2 session and emits no late revoke', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-async-revoke');
    const keys1 = await generateX25519KeyPair();
    const keys2 = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const ua1 = makeUaKeys();
    const ep1 = 'http://push.example.test/push/async-ep1';
    const { coordinator, purgeStarted, releasePurge } = makeHeldPurgeCoordinator(dir);
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys1.publicKey, keyEpoch: 1,
    }, { endpoint: ep1, keys: { p256dh: ua1.p256dh, auth: ua1.auth } }, readAuthState)).ok).toBe(true);

    const fakeRelay = await startFakeRelay();
    const daemon = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      store, webPushCoordinator: coordinator,
      webPushVapidPublicKey: generateVapidKeyPair().publicKey,
      webPushAllowLoopbackEndpoint: true,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();
    await fakeRelay.waitHost();
    await bridgeInternals(daemon).getOrCreateSessionForDevice(store.getDevice('dev-1')!);
    expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(1);

    const revokePromise = daemon.revokeDeviceAsync('dev-1');
    // revoke_channel is emitted immediately, before the held purge resolves.
    expect(await fakeRelay.nextFromHost()).toMatchObject({
      type: 'revoke_channel', host_id: store.hostId, channel_id: 'dev-1', reason: 'channel_revoked', up_to_key_epoch: 1,
    });
    await purgeStarted;
    // Install replacement epoch-2 session + subscription while purge is held.
    const paired2 = await store.registerDeviceAsync({
      deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
    });
    expect(paired2.keyEpoch).toBe(2);
    await bridgeInternals(daemon).getOrCreateSessionForDevice(store.getDevice('dev-1')!);
    expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(2);
    const ua2 = makeUaKeys();
    const ep2 = 'http://push.example.test/push/async-ep2';
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys2.publicKey, keyEpoch: 2,
    }, { endpoint: ep2, keys: { p256dh: ua2.p256dh, auth: ua2.auth } }, readAuthState)).ok).toBe(true);

    releasePurge();
    expect(await revokePromise).toBe(true);
    expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(2);
    expect(coordinator.maxRevokedEpochByDevice.get('dev-1')).toBe(1);
    const raw = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ keyEpoch: number; endpoint: string }>;
    };
    expect(raw.subscriptions.map((s) => s.endpoint)).toEqual([ep2]);
    expect((await coordinator.listActiveSubscriptions(readAuthState)).map((s) => s.endpoint)).toEqual([ep2]);
    // Zero extra late revoke_channel frame.
    let lateFrame: Record<string, unknown> | undefined;
    const probe = fakeRelay.nextFromHost().then((frame) => { lateFrame = frame; });
    await new Promise((r) => setTimeout(r, 80));
    expect(lateFrame).toBeUndefined();
    void probe;
  });

  it('REV-003: WeCom final monotonic observation at deadline makes zero executeRpc calls and aborts once', async () => {
    const dir = makeDir();
    const token = 'wecom-token-rev003';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-rev003';
    const store = await HostBridgeStore.open(dir, 'host-rev003');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner' });
    const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
    const wallClock = Date.now();
    const deadlineAtMs = 100;
    const monoSequence = [0, 0, 0, 0, deadlineAtMs];
    let monoIdx = 0;
    let coreCalls = 0;
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-rev003',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        readAuthoritativeState: authReaderFor(store), bindings,
        callbackDeadlineMs: deadlineAtMs,
        nowMs: () => wallClock,
        monotonicNowMs: () => monoSequence[Math.min(monoIdx++, monoSequence.length - 1)]!,
        localClient: {
          executeRpc: async () => {
            coreCalls += 1;
            return okRpcResponse();
          },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-rev003', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });
      const first = await handler.handleRequest(post('cb-final', 'msg-final'));
      expect(first).toMatchObject({ status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later' });
      expect(monoIdx).toBe(6); // 5th observation is the pre-dispatch deadline check; 6th is abort()
      expect(coreCalls).toBe(0);
      expect(commitSpy).toHaveBeenCalledTimes(0);
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy.mock.calls[0]?.[0]).toBe('msgid:msg-final');
      expect(abortSpy.mock.calls[0]?.[1]).toBe(1);
      // Immediate successful retry with the SAME eventId.
      (handler as unknown as { monotonicNowMs: () => number }).monotonicNowMs = () => 0;
      expect(await handler.handleRequest(post('cb-final-retry', 'msg-final'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(coreCalls).toBe(1);
      expect(commitSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy).toHaveBeenCalledTimes(1);
    } finally {
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('REV-004: bounded async readAuthoritativeState expiry aborts once, discards late result, allows same-eventId retry', async () => {
    const dir = makeDir();
    const token = 'wecom-token-rev004';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-rev004';
    const store = await HostBridgeStore.open(dir, 'host-rev004');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner' });
    const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
    const authOk = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
    if (!authOk.ok) throw new Error('state_unavailable');
    const wallClock = Date.now();
    let authCalls = 0;
    let releaseAuth!: (result: AuthoritativeHostStateResult) => void;
    let coreCalls = 0;
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-rev004',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        bindings, callbackDeadlineMs: 15,
        nowMs: () => wallClock,
        monotonicNowMs: () => 0,
        readAuthoritativeState: () => {
          authCalls += 1;
          if (authCalls === 1) {
            return new Promise<AuthoritativeHostStateResult>((resolve) => { releaseAuth = resolve; });
          }
          return Promise.resolve(authOk);
        },
        localClient: {
          executeRpc: async () => {
            coreCalls += 1;
            return okRpcResponse();
          },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-rev004', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });
      const start = Date.now();
      const first = await handler.handleRequest(post('cb-auth-deadline', 'msg-auth-deadline'));
      const elapsedMs = Date.now() - start;
      expect(first).toMatchObject({ status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later' });
      expect(elapsedMs).toBeLessThan(200);
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy.mock.calls[0]?.[0]).toBe('msgid:msg-auth-deadline');
      expect(abortSpy.mock.calls[0]?.[1]).toBe(1);
      expect(commitSpy).toHaveBeenCalledTimes(0);
      expect(coreCalls).toBe(0);
      // Late auth result is discarded: 0 RPC calls, 0 extra settlement.
      releaseAuth(authOk);
      await new Promise((r) => setTimeout(r, 30));
      expect(coreCalls).toBe(0);
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(commitSpy).toHaveBeenCalledTimes(0);
      // Immediate same-eventId retry succeeds.
      expect(await handler.handleRequest(post('cb-auth-retry', 'msg-auth-deadline'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(coreCalls).toBe(1);
      expect(commitSpy).toHaveBeenCalledTimes(1);
    } finally {
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('REV-005: wall-clock jump inside skew with monotonic deduper cache, and failed commit() never yields 200', async () => {
    const dir = makeDir();
    const token = 'wecom-token-rev005';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-rev005';
    const store = await HostBridgeStore.open(dir, 'host-rev005');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner' });
    const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
    let wallClock = Date.now();
    let coreCalls = 0;
    const handler = new WeComCallbackHandler({
      token, encodingAesKey: aesKey, corpId, hostId: 'host-rev005',
      hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
      readAuthoritativeState: authReaderFor(store), bindings,
      callbackDeadlineMs: 1000,
      nowMs: () => wallClock,
      monotonicNowMs: () => 0,
      localClient: {
        executeRpc: async () => {
          coreCalls += 1;
          wallClock += 31_000;
          return okRpcResponse();
        },
      },
    });
    const deduper = (handler as unknown as { deduper: BoundedEventDeduper }).deduper;
    const eventKey = encodeWeComActionKey({
      decision: 'approve', hostId: 'host-rev005', projectId: 'proj-1',
      expectedRevision: 3, targetId: 'hlp-1',
    })!;
    const post = (callbackId: string, msgId: string) => buildWeComReq({
      token, aesKey, corpId, userId: 'u_owner', eventKey,
      nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
    });
    expect(await handler.handleRequest(post('cb-jump', 'msg-jump'))).toMatchObject({
      status: 200, body: 'success',
    });
    expect(deduper.committedCount).toBe(1);
    expect(coreCalls).toBe(1);
    expect(await handler.handleRequest(post('cb-jump-replay', 'msg-jump'))).toMatchObject({
      status: 200, body: 'success',
    });
    expect(deduper.committedCount).toBe(1);
    expect(coreCalls).toBe(1);

    // Post-RPC commit() === false (mutation already ran) must yield 500 commit_failed, never 200 or retry_later.
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit').mockReturnValueOnce(false);
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    try {
      expect(await handler.handleRequest(post('cb-commit-false', 'msg-commit-false'))).toMatchObject({
        status: 500, content_type: 'text/plain; charset=utf-8', body: 'commit_failed',
      });
      expect(commitSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy).toHaveBeenCalledTimes(1);
    } finally {
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('REV-006 + SUP-001: native HTTP 200 unconditionally strips upstream resolved_help_ids on invalid feed', async () => {
    const nativeFeed = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
      schema: MOBILE_FEED_SCHEMA, host_id: 'host-pc', project_id: 'p',
      inbox_revision: 7, pending_approvals: [], active_tasks: [], latest_cursor: '',
      resolved_help_ids: ['old'], ...overrides,
    });
    const cases: Array<{ name: string; query: Record<string, string>; feed: Record<string, unknown> }> = [
      { name: 'malformed-native-body', query: { project: 'p' }, feed: nativeFeed({ schema: 'invalid' }) },
      {
        name: 'conflicting-pending-expected-revision',
        query: { project: 'p' },
        feed: nativeFeed({
          pending_approvals: [{ id: 'hlp-1', kind: 'help_request', status: 'awaiting_owner', expected_revision: 8 }],
        }),
      },
      { name: 'conflicting-query-expected-revision', query: { project: 'p', expected_revision: '8' }, feed: nativeFeed() },
      { name: 'malformed-query-expected-revision', query: { project: 'p', expected_revision: 'abc' }, feed: nativeFeed() },
    ];
    for (const c of cases) {
      let supplementaryCalls = 0;
      const core = await startMockCore((req, res) => {
        if (req.url?.startsWith('/api/v1/mobile/feed')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(c.feed));
          return true;
        }
        if (req.url?.startsWith('/api/v1/inbox') || req.url?.startsWith('/api/v1/turns')) {
          supplementaryCalls += 1;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            inbox_revision: 7, project_id: 'p',
            help_requests: [{ help_id: 'hlp-1', status: 'resolved' }],
          }));
          return true;
        }
        return false;
      });
      try {
        const client = new LoopbackSynodxClient(core.url, { hostId: 'host-pc' });
        const res = await client.executeRpc({
          schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
          path: '/api/v1/mobile/feed', query: c.query,
        }, 'tok-owner');
        expect(res.status, c.name).toBe(200);
        expect((res.body as Record<string, unknown>).resolved_help_ids, c.name).toBeUndefined();
        expect(supplementaryCalls, c.name).toBe(0);
      } finally {
        await new Promise<void>((r) => core.server.close(() => r()));
      }
    }
  });

  it('REV-007: production LoopbackSynodxClient native-404 fallback propagates expected_revision', async () => {
    const core = await startMockCore((req, res) => {
      if (req.url?.startsWith('/api/v1/mobile/feed')) {
        res.writeHead(404).end();
        return true;
      }
      if (req.url?.startsWith('/api/v1/inbox')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          inbox_revision: 7, project_id: 'p',
          help_requests: [{ help_id: 'abc', status: 'resolved', project_id: 'p' }],
        }));
        return true;
      }
      if (req.url?.startsWith('/api/v1/turns')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ inbox_revision: 7, project_id: 'p', turns: [], pending_approvals: [] }));
        return true;
      }
      return false;
    });
    try {
      const client = new LoopbackSynodxClient(core.url, { hostId: 'host-pc' });
      const call = async (expectedRevision?: string) => {
        const res = await client.executeRpc({
          schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
          path: '/api/v1/mobile/feed',
          query: { project: 'p', ...(expectedRevision !== undefined ? { expected_revision: expectedRevision } : {}) },
        }, 'tok-owner');
        expect(res.status).toBe(200);
        return (res.body as Record<string, unknown>).resolved_help_ids;
      };
      expect(await call('7')).toEqual(['abc']);
      expect(await call('8')).toBeUndefined();
      expect(await call('abc')).toBeUndefined();
      expect(await call()).toEqual(['abc']);
    } finally {
      await new Promise<void>((r) => core.server.close(() => r()));
    }
  });

  it('REV-008 + SUP-002: strict project-scope validation on native, fallback and per-item resolved IDs', async () => {
    const callNative = async (
      args: { feedProject: string; inboxProject?: unknown; queryProject?: string; helpRequests: unknown[] },
    ): Promise<Record<string, unknown>> => {
      const core = await startMockCore((req, res) => {
        if (req.url?.startsWith('/api/v1/mobile/feed')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            schema: MOBILE_FEED_SCHEMA, host_id: 'host-pc', project_id: args.feedProject,
            inbox_revision: 7, pending_approvals: [], active_tasks: [], latest_cursor: '',
            resolved_help_ids: ['old'],
          }));
          return true;
        }
        if (req.url?.startsWith('/api/v1/inbox')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            inbox_revision: 7,
            ...(args.inboxProject !== undefined ? { project_id: args.inboxProject } : {}),
            help_requests: args.helpRequests,
          }));
          return true;
        }
        return false;
      });
      try {
        const client = new LoopbackSynodxClient(core.url, { hostId: 'host-pc' });
        const res = await client.executeRpc({
          schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
          path: '/api/v1/mobile/feed',
          query: args.queryProject !== undefined ? { project: args.queryProject } : {},
        }, 'tok-owner');
        expect(res.status).toBe(200);
        return res.body as Record<string, unknown>;
      } finally {
        await new Promise<void>((r) => core.server.close(() => r()));
      }
    };
    const callFallback = async (
      args: { inboxProject?: unknown; turnsProject?: unknown; helpRequests: unknown[] },
    ): Promise<Record<string, unknown>> => {
      const core = await startMockCore((req, res) => {
        if (req.url?.startsWith('/api/v1/mobile/feed')) {
          res.writeHead(404).end();
          return true;
        }
        if (req.url?.startsWith('/api/v1/inbox')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            inbox_revision: 7,
            ...(args.inboxProject !== undefined ? { project_id: args.inboxProject } : {}),
            help_requests: args.helpRequests,
          }));
          return true;
        }
        if (req.url?.startsWith('/api/v1/turns')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            inbox_revision: 7,
            ...(args.turnsProject !== undefined ? { project_id: args.turnsProject } : {}),
            turns: [], pending_approvals: [],
          }));
          return true;
        }
        return false;
      });
      try {
        const client = new LoopbackSynodxClient(core.url, { hostId: 'host-pc' });
        const res = await client.executeRpc({
          schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'p' },
        }, 'tok-owner');
        expect(res.status).toBe(200);
        return res.body as Record<string, unknown>;
      } finally {
        await new Promise<void>((r) => core.server.close(() => r()));
      }
    };
    const resolvedA = { help_id: 'abc', status: 'resolved', project_id: 'p' };

    // Fallback: malformed inbox.project_id (77 / '' / 'q') suppresses resolved_help_ids.
    for (const bad of [77, '', 'q']) {
      expect((await callFallback({
        inboxProject: bad, helpRequests: [resolvedA],
      })).resolved_help_ids, `inbox.project_id=${JSON.stringify(bad)}`).toBeUndefined();
    }
    expect((await callFallback({ inboxProject: 'p', turnsProject: 'q', helpRequests: [resolvedA] })).resolved_help_ids)
      .toBeUndefined();

    // Native: requested 'p' while both native feed and supplementary inbox declare 'q'.
    expect((await callNative({
      feedProject: 'q', inboxProject: 'q', queryProject: 'p', helpRequests: [resolvedA],
    })).resolved_help_ids).toBeUndefined();
    expect((await callNative({
      feedProject: 'p', inboxProject: 'q', queryProject: 'p', helpRequests: [resolvedA],
    })).resolved_help_ids).toBeUndefined();
    expect((await callNative({
      feedProject: 'p', inboxProject: 77, queryProject: 'p', helpRequests: [resolvedA],
    })).resolved_help_ids).toBeUndefined();

    // Per-item project_id 'q' excluded while inbox/request is 'p'.
    const mixed = [
      resolvedA,
      { help_id: 'wrong', status: 'resolved', project_id: 'q' },
    ];
    expect((await callFallback({ inboxProject: 'p', helpRequests: mixed })).resolved_help_ids).toEqual(['abc']);
    expect((await callNative({
      feedProject: 'p', inboxProject: 'p', queryProject: 'p', helpRequests: mixed,
    })).resolved_help_ids).toEqual(['abc']);

    // Valid legacy fixture omitting project_id still works cleanly.
    expect((await callFallback({ helpRequests: [resolvedA] })).resolved_help_ids).toEqual(['abc']);
    expect((await callNative({
      feedProject: 'p', helpRequests: [resolvedA],
    })).resolved_help_ids).toEqual(['abc']);
  });

  it('REV-009: corrupt webpush-subscriptions.json fails closed with cleanup receipt and preserves bytes', async () => {
    const corruptBytes = [
      '{corrupt-json',
      '{"schema":"wrong","subscriptions":[]}',
      '{"schema":"synodx-webpush-subs/1","subscriptions":[{"bad":true}]}',
    ];
    for (const bytes of corruptBytes) {
      const dir = makeDir();
      const store = await HostBridgeStore.open(dir, 'host-corrupt-subs');
      store.registerDevice({
        deviceId: 'dev-1', deviceToken: 'tok-1',
        clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
      });
      const subsFile = path.join(dir, 'webpush-subscriptions.json');
      writeFileSync(subsFile, bytes, 'utf-8');
      const result = await revokeDeviceAndCleanupWebPush({
        store, deviceId: 'dev-1', coordinator: new WebPushSubscriptionCoordinator(dir), stateDir: dir,
      });
      expect(result).toMatchObject({
        revoked: true, revokedKeyEpoch: 1, webpushCleanupOk: false, webpushCleanupPending: true,
      });
      expect(readFileSync(subsFile, 'utf-8')).toBe(bytes);
      const cli = await runBridgeCliCommand(['revoke', '--state-dir', dir, '--device-id', 'dev-1'], {});
      expect(cli.exitCode).toBe(0);
      expect(JSON.parse(cli.stdout)).toMatchObject({
        ok: true, webpush_cleanup_ok: false, webpush_cleanup_pending: true,
      });
      expect(readFileSync(subsFile, 'utf-8')).toBe(bytes);
    }
    for (const mode of ['empty', 'enoent'] as const) {
      const dir = makeDir();
      const store = await HostBridgeStore.open(dir, 'host-valid-subs');
      store.registerDevice({
        deviceId: 'dev-1', deviceToken: 'tok-1',
        clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
      });
      const subsFile = path.join(dir, 'webpush-subscriptions.json');
      if (mode === 'empty') {
        writeFileSync(subsFile, '{\n  "schema": "synodx-webpush-subs/1",\n  "subscriptions": []\n}\n', 'utf-8');
      }
      const result = await revokeDeviceAndCleanupWebPush({
        store, deviceId: 'dev-1', coordinator: new WebPushSubscriptionCoordinator(dir), stateDir: dir,
      });
      expect(result).toMatchObject({ revoked: true, webpushCleanupOk: true, webpushCleanupPending: false });
      const cli = await runBridgeCliCommand(['revoke', '--state-dir', dir, '--device-id', 'dev-1'], {});
      expect(cli.exitCode).toBe(0);
      const out = JSON.parse(cli.stdout) as Record<string, unknown>;
      expect(out).toMatchObject({ ok: true, webpush_cleanup_ok: true });
      expect(out).not.toHaveProperty('webpush_cleanup_pending');
    }
  });

  it('REV-010: padded pending help_id and turn_id normalize and retain precedence over resolved', async () => {
    const core = await startMockCore((req, res) => {
      if (req.url?.startsWith('/api/v1/mobile/feed')) {
        res.writeHead(404).end();
        return true;
      }
      if (req.url?.startsWith('/api/v1/inbox')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          inbox_revision: 7, project_id: 'p',
          help_requests: [
            { help_id: ' abc ', status: 'open', title: 'padded open' },
            { help_id: 'abc', status: 'resolved' },
            { help_id: 'turn-1', status: 'resolved' },
            { help_id: 'other', status: 'resolved' },
          ],
        }));
        return true;
      }
      if (req.url?.startsWith('/api/v1/turns')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          inbox_revision: 7, project_id: 'p', turns: [],
          pending_approvals: [{ turn_id: ' turn-1 ', prompt: 'padded turn', mode: 'ask', status: 'awaiting_approval' }],
        }));
        return true;
      }
      return false;
    });
    try {
      const client = new LoopbackSynodxClient(core.url, { hostId: 'host-pc' });
      const res = await client.executeRpc({
        schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
        path: '/api/v1/mobile/feed', query: { project: 'p' },
      }, 'tok-owner');
      expect(res.status).toBe(200);
      const body = res.body as Record<string, unknown>;
      expect((body.pending_approvals as Array<{ id: string }>).map((a) => a.id).sort()).toEqual(['abc', 'turn-1']);
      expect(body.resolved_help_ids).toEqual(['other']);
    } finally {
      await new Promise<void>((r) => core.server.close(() => r()));
    }
  });

  it('REV-011: strict deduper saturation, cached 403 replay, thrown RPC exception and unexpected status', async () => {
    const dir = makeDir();
    const token = 'wecom-token-rev011';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-rev011';
    const store = await HostBridgeStore.open(dir, 'host-rev011');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner' });
    const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
    const authOk = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
    if (!authOk.ok) throw new Error('state_unavailable');
    const revokedAuth: AuthoritativeHostStateResult = {
      ok: true,
      state: {
        ...authOk.state,
        devices: {
          ...authOk.state.devices,
          'dev-owner': { ...authOk.state.devices['dev-owner']!, revoked: true },
        },
      },
    };
    const wallClock = Date.now();
    let authResult: AuthoritativeHostStateResult = authOk;
    let rpcMode: 'ok' | 'hang' | 'throw' | number = 'ok';
    let coreCalls = 0;
    const gates: Array<() => void> = [];
    let onHangEntered: (() => void) | undefined;
    const beginSpy = vi.spyOn(BoundedEventDeduper.prototype, 'begin');
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-rev011',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        bindings, callbackDeadlineMs: 5000,
        nowMs: () => wallClock,
        monotonicNowMs: () => 0,
        readAuthoritativeState: async () => authResult,
        localClient: {
          executeRpc: async () => {
            coreCalls += 1;
            if (rpcMode === 'throw') throw new Error('rpc_boom');
            if (rpcMode === 'hang') {
              return new Promise<RpcResponseEnvelope>((resolve) => {
                gates.push(() => resolve(okRpcResponse()));
                onHangEntered?.();
              });
            }
            return {
              ...okRpcResponse(),
              status: rpcMode === 'ok' ? 200 : rpcMode,
            };
          },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-rev011', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });

      // Cached 403 forbidden replay: commit once, replay cached 403 with zero RPC/settlement.
      authResult = revokedAuth;
      expect(await handler.handleRequest(post('cb-forbidden', 'msg-forbidden'))).toMatchObject({
        status: 403, body: 'forbidden',
      });
      expect(coreCalls).toBe(0);
      expect(commitSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy).toHaveBeenCalledTimes(0);
      expect(await handler.handleRequest(post('cb-forbidden-replay', 'msg-forbidden'))).toMatchObject({
        status: 403, body: 'forbidden',
      });
      expect(commitSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy).toHaveBeenCalledTimes(0);
      expect(coreCalls).toBe(0);
      authResult = authOk;

      // Thrown RPC exception -> abort(eventId, attemptId) + 503, same-eventId retry commits.
      rpcMode = 'throw';
      expect(await handler.handleRequest(post('cb-throw', 'msg-throw'))).toMatchObject({
        status: 503, body: 'retry_later',
      });
      expect(coreCalls).toBe(1);
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy.mock.calls[0]?.[0]).toBe('msgid:msg-throw');
      expect(abortSpy.mock.calls[0]?.[1]).toBe(beginSpy.mock.results[2]?.value.attemptId);
      expect(commitSpy).toHaveBeenCalledTimes(1);
      rpcMode = 'ok';
      expect(await handler.handleRequest(post('cb-throw-ok', 'msg-throw'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(commitSpy).toHaveBeenCalledTimes(2);
      expect(abortSpy).toHaveBeenCalledTimes(1);

      // Unexpected status (302) -> abort + 503, same-eventId retry commits.
      rpcMode = 302;
      expect(await handler.handleRequest(post('cb-302', 'msg-302'))).toMatchObject({
        status: 503, body: 'retry_later',
      });
      expect(abortSpy).toHaveBeenCalledTimes(2);
      expect(abortSpy.mock.calls[1]?.[0]).toBe('msgid:msg-302');
      expect(commitSpy).toHaveBeenCalledTimes(2);
      rpcMode = 'ok';
      expect(await handler.handleRequest(post('cb-302-ok', 'msg-302'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(commitSpy).toHaveBeenCalledTimes(3);
      expect(abortSpy).toHaveBeenCalledTimes(2);

      // Saturation: 64 distinct in-flight slots all checked; 65th gets 503 saturated with no attempt.
      const beforeSatCommits = commitSpy.mock.calls.length;
      const beforeSatAborts = abortSpy.mock.calls.length;
      const beforeSatBegins = beginSpy.mock.calls.length;
      const expectedAttemptByEvent = new Map<string, number>();
      let entered = 0;
      onHangEntered = () => { entered += 1; };
      rpcMode = 'hang';
      const inflightAttempts: Array<Promise<WeComCallbackResFrame>> = [];
      for (let i = 0; i < 64; i += 1) {
        const msgId = `msg-sat-${i}`;
        const beginIdx = beginSpy.mock.calls.length;
        inflightAttempts.push(handler.handleRequest(post(`cb-sat-${i}`, msgId)));
        const begun = beginSpy.mock.results[beginIdx]?.value as { status: string; attemptId?: number };
        expect(begun.status).toBe('acquired');
        expectedAttemptByEvent.set(`msgid:${msgId}`, begun.attemptId!);
      }
      await waitFor(() => entered === 64);
      expect(gates).toHaveLength(64);
      expect(await handler.handleRequest(post('cb-sat-overflow', 'msg-sat-overflow'))).toMatchObject({
        status: 503, body: 'retry_later',
      });
      expect(beginSpy.mock.calls.length).toBe(beforeSatBegins + 65);
      expect(beginSpy.mock.results[beforeSatBegins + 64]?.value).toMatchObject({ status: 'saturated' });
      expect(commitSpy).toHaveBeenCalledTimes(beforeSatCommits);
      expect(abortSpy).toHaveBeenCalledTimes(beforeSatAborts);
      onHangEntered = undefined;
      for (const release of gates.splice(0)) release();
      const results = await Promise.all(inflightAttempts);
      expect(results).toHaveLength(64);
      expect(results.every((r) => r.status === 200 && r.body === 'success')).toBe(true);
      expect(commitSpy).toHaveBeenCalledTimes(beforeSatCommits + 64);
      expect(abortSpy).toHaveBeenCalledTimes(beforeSatAborts);
      const commitsByEvent = new Map<string, number[]>();
      for (const call of commitSpy.mock.calls.slice(beforeSatCommits)) {
        const [eventId, , attemptId] = call as [string, unknown, number];
        commitsByEvent.set(eventId, [...(commitsByEvent.get(eventId) ?? []), attemptId]);
      }
      expect(commitsByEvent.size).toBe(64);
      for (const [eventId, attemptId] of expectedAttemptByEvent) {
        expect(commitsByEvent.get(eventId)).toEqual([attemptId]);
      }
      expect(commitsByEvent.has('msgid:msg-sat-overflow')).toBe(false);
    } finally {
      for (const release of gates.splice(0)) release();
      beginSpy.mockRestore();
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('S6-WP3-R4-REV-001+SUP-001: sync revokeDevice epoch-2 barrier right after locked mutation + real purge completion', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-r4-sync-barrier');
    const keys1 = await generateX25519KeyPair();
    const keys2 = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const ua1 = makeUaKeys();
    const ua2 = makeUaKeys();
    const ep1 = 'http://push.example.test/push/r4-sync-ep1';
    const ep2 = 'http://push.example.test/push/r4-sync-ep2';
    const { coordinator, purgeStarted, releasePurge } = makeHeldPurgeCoordinator(dir);
    let resolvePurgeDone!: () => void;
    const purgeDone = new Promise<void>((r) => { resolvePurgeDone = r; });
    const origRemove = coordinator.removeSubscriptionsUpToEpoch.bind(coordinator);
    coordinator.removeSubscriptionsUpToEpoch = async (deviceId, maxRevokedEpoch) => {
      try { return await origRemove(deviceId, maxRevokedEpoch); }
      finally { resolvePurgeDone(); }
    };
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys1.publicKey, keyEpoch: 1,
    }, { endpoint: ep1, keys: { p256dh: ua1.p256dh, auth: ua1.auth } }, readAuthState)).ok).toBe(true);

    const fakeRelay = await startFakeRelay();
    const daemon = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      store, webPushCoordinator: coordinator,
      webPushVapidPublicKey: generateVapidKeyPair().publicKey,
      webPushAllowLoopbackEndpoint: true,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();
    await fakeRelay.waitHost();
    await bridgeInternals(daemon).getOrCreateSessionForDevice(store.getDevice('dev-1')!);
    expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(1);

    // Mock store omits onRevokedLocked; daemon falls back to invalidating after the epoch-2 barrier.
    const origRevoke = store.revokeDeviceWithEpoch.bind(store);
    store.revokeDeviceWithEpoch = (deviceId, _onRevokedLocked) => {
      const res = origRevoke(deviceId);
      if (res.revoked) {
        const paired2 = store.registerDevice({
          deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
        });
        expect(paired2.keyEpoch).toBe(2);
      }
      return res;
    };
    expect(daemon.revokeDevice('dev-1')).toBe(true);
    await purgeStarted;
    expect(coordinator.maxRevokedEpochByDevice.get('dev-1')).toBe(1);
    expect(store.getDevice('dev-1')).toMatchObject({ keyEpoch: 2, revoked: false });
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys2.publicKey, keyEpoch: 2,
    }, { endpoint: ep2, keys: { p256dh: ua2.p256dh, auth: ua2.auth } }, readAuthState)).ok).toBe(true);
    releasePurge();
    await purgeDone;
    const raw = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ keyEpoch: number; endpoint: string }>;
    };
    expect(raw.subscriptions.map((s) => s.endpoint)).toEqual([ep2]);
    expect((await coordinator.listActiveSubscriptions(readAuthState)).map((s) => s.endpoint)).toEqual([ep2]);
    let staleFrame: Record<string, unknown> | undefined;
    const probe = fakeRelay.nextFromHost().then((frame) => { staleFrame = frame; });
    await new Promise((r) => setTimeout(r, 60));
    expect(staleFrame).toBeUndefined();
    void probe;
  });

  it('S6-WP3-R4-REV-001+SUP-001: async revoke pre-notification epoch-2 preserves cached session, emits zero revoke and purges epoch-1', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-r4-async-pre');
    const keys1 = await generateX25519KeyPair();
    const keys2 = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const ua1 = makeUaKeys();
    const ep1 = 'http://push.example.test/push/r4-async-pre-ep1';
    const coordinator = new WebPushSubscriptionCoordinator(dir);
    expect((await coordinator.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys1.publicKey, keyEpoch: 1,
    }, { endpoint: ep1, keys: { p256dh: ua1.p256dh, auth: ua1.auth } }, readAuthState)).ok).toBe(true);

    const fakeRelay = await startFakeRelay();
    const daemon = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      store, webPushCoordinator: coordinator,
      webPushVapidPublicKey: generateVapidKeyPair().publicKey,
      webPushAllowLoopbackEndpoint: true,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();
    await fakeRelay.waitHost();
    await bridgeInternals(daemon).getOrCreateSessionForDevice(store.getDevice('dev-1')!);
    expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(1);

    // Mock store omits onRevokedLocked; epoch-2 pairing + cached session land AFTER unlock,
    // BEFORE revokeDeviceAsync's fallback invalidation runs.
    const origRevokeAsync = store.revokeDeviceWithEpochAsync.bind(store);
    store.revokeDeviceWithEpochAsync = async (deviceId, _onRevokedLocked) => {
      const res = await origRevokeAsync(deviceId);
      if (res.revoked) {
        const paired2 = await store.registerDeviceAsync({
          deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
        });
        expect(paired2.keyEpoch).toBe(2);
        await bridgeInternals(daemon).getOrCreateSessionForDevice(store.getDevice('dev-1')!);
        expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(2);
      }
      return res;
    };
    expect(await daemon.revokeDeviceAsync('dev-1')).toBe(true);
    expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(2);
    expect(coordinator.maxRevokedEpochByDevice.get('dev-1')).toBe(1);
    const raw = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ keyEpoch: number; endpoint: string }>;
    };
    expect(raw.subscriptions).toEqual([]);
    expect(await coordinator.listActiveSubscriptions(readAuthState)).toEqual([]);
    let obsoleteFrame: Record<string, unknown> | undefined;
    const probe = fakeRelay.nextFromHost().then((frame) => { obsoleteFrame = frame; });
    await new Promise((r) => setTimeout(r, 80));
    expect(obsoleteFrame).toBeUndefined();
    void probe;
  });

  it('S6-WP3-R4-REV-003: uninjected-coordinator revokeDeviceAsync and revokeDevice purge pre-existing stateDir subscriptions', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-r4-default-coordinator');
    const keys1 = await generateX25519KeyPair();
    const keysOther = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    store.registerDevice({ deviceId: 'dev-other', deviceToken: 'tok-other', clientPublicKey: keysOther.publicKey, role: 'owner' });
    const readAuthState = authReaderFor(store);
    const preExistingWriter = new WebPushSubscriptionCoordinator(dir);
    const ua = makeUaKeys();
    const ep1 = 'http://push.example.test/push/r4-default-ep1';
    const epOther = 'http://push.example.test/push/r4-default-other';
    expect((await preExistingWriter.upsertSubscription({
      deviceId: 'dev-1', clientPublicKey: keys1.publicKey, keyEpoch: 1,
    }, { endpoint: ep1, keys: { p256dh: ua.p256dh, auth: ua.auth } }, readAuthState)).ok).toBe(true);
    expect((await preExistingWriter.upsertSubscription({
      deviceId: 'dev-other', clientPublicKey: keysOther.publicKey, keyEpoch: 1,
    }, { endpoint: epOther, keys: { p256dh: ua.p256dh, auth: ua.auth } }, readAuthState)).ok).toBe(true);

    const fakeRelay = await startFakeRelay();
    const daemon = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765', store,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();
    await fakeRelay.waitHost();
    expect(await daemon.revokeDeviceAsync('dev-1')).toBe(true);
    expect((await fakeRelay.nextFromHost()).type).toBe('revoke_channel');
    const raw1 = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
      subscriptions: Array<{ endpoint: string }>;
    };
    expect(raw1.subscriptions.map((s) => s.endpoint)).toEqual([epOther]);

    expect(daemon.revokeDevice('dev-other')).toBe(true);
    await waitForAsync(async () => {
      const raw = JSON.parse(readFileSync(path.join(dir, 'webpush-subscriptions.json'), 'utf-8')) as {
        subscriptions: Array<{ endpoint: string }>;
      };
      return raw.subscriptions.length === 0;
    });
  });

  it('S6-WP3-R4-REV-002: async shared-helper lock contention releases via setTimeout without state_lock_timeout', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-r4-async-lock');
    store.registerDevice({
      deviceId: 'dev-1', deviceToken: 'tok-1',
      clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
    });
    let releaseLock!: () => void;
    const lockHeld = new Promise<void>((r) => { releaseLock = r; });
    const holder = withStateLock(path.join(dir, 'bridge-state.lock'), () => lockHeld);
    const revokePromise = revokeDeviceAndCleanupWebPush({
      store, deviceId: 'dev-1', coordinator: new WebPushSubscriptionCoordinator(dir), stateDir: dir,
    });
    setTimeout(() => releaseLock(), 5);
    const [result] = await Promise.all([revokePromise, holder]);
    expect(result).toMatchObject({
      revoked: true, revokedKeyEpoch: 1, webpushCleanupOk: true, webpushCleanupPending: false,
    });
  });

  it('S6-WP3-R4-REV-004: monotonic clock reaching deadline before RPC dispatch yields 503, zero executeRpc, single abort and immediate retry', async () => {
    const dir = makeDir();
    const token = 'wecom-token-r4-rev004';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-r4-rev004';
    const store = await HostBridgeStore.open(dir, 'host-r4-rev004');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner' });
    const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
    const wallClock = Date.now();
    const deadlineAtMs = 100;
    // Calls: receivedAt, handlePost, begin, initial fast check, timerDelayMs,
    // post-auth guard, pre-dispatch check (= deadline), abort().
    const monoSequence = [0, 0, 0, 0, 0, 0, deadlineAtMs, deadlineAtMs];
    let monoIdx = 0;
    let coreCalls = 0;
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    const setSpy = vi.spyOn(globalThis, 'setTimeout');
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-r4-rev004',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        readAuthoritativeState: authReaderFor(store), bindings,
        callbackDeadlineMs: deadlineAtMs,
        nowMs: () => wallClock,
        monotonicNowMs: () => monoSequence[Math.min(monoIdx++, monoSequence.length - 1)]!,
        localClient: {
          executeRpc: async () => { coreCalls += 1; return okRpcResponse(); },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-r4-rev004', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });
      const setStart = setSpy.mock.results.length;
      const first = await handler.handleRequest(post('cb-timer-expiry', 'msg-timer-expiry'));
      expect(first).toMatchObject({ status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later' });
      expect(coreCalls).toBe(0);
      expect(commitSpy).toHaveBeenCalledTimes(0);
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy.mock.calls[0]?.[0]).toBe('msgid:msg-timer-expiry');
      const opened = setSpy.mock.results.slice(setStart).map((r) => r.value);
      const cleared = new Set(clearSpy.mock.calls.map((c) => c[0]));
      expect(setSpy.mock.calls.slice(setStart).map((c) => c[1])).toEqual([deadlineAtMs]);
      expect(opened).toHaveLength(1); // single receipt-relative deadline timer
      expect(opened.every((handle) => cleared.has(handle))).toBe(true);
      // Immediate same-eventId retry with a fresh clock.
      (handler as unknown as { monotonicNowMs: () => number }).monotonicNowMs = () => 0;
      expect(await handler.handleRequest(post('cb-timer-retry', 'msg-timer-expiry'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(coreCalls).toBe(1);
      expect(commitSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy).toHaveBeenCalledTimes(1);
    } finally {
      setSpy.mockRestore();
      clearSpy.mockRestore();
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('S6-WP3-R4-REV-006: sync-throw and rejected-promise readAuthoritativeState always clear authTimer and stay retryable', async () => {
    const dir = makeDir();
    const token = 'wecom-token-r4-rev006';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-r4-rev006';
    const store = await HostBridgeStore.open(dir, 'host-r4-rev006');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner' });
    const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
    const authOk = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
    if (!authOk.ok) throw new Error('state_unavailable');
    const wallClock = Date.now();
    let authCalls = 0;
    let coreCalls = 0;
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    const setSpy = vi.spyOn(globalThis, 'setTimeout');
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-r4-rev006',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        bindings, callbackDeadlineMs: 1000,
        nowMs: () => wallClock,
        monotonicNowMs: () => 0,
        readAuthoritativeState: () => {
          authCalls += 1;
          if (authCalls === 1) throw new Error('sync_read_boom');
          if (authCalls === 2) return Promise.reject(new Error('async_read_boom'));
          return Promise.resolve(authOk);
        },
        localClient: {
          executeRpc: async () => { coreCalls += 1; return okRpcResponse(); },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-r4-rev006', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });
      for (const [callbackId, msgId] of [['cb-sync-throw', 'msg-sync-throw'], ['cb-reject', 'msg-reject']]) {
        const setStart = setSpy.mock.results.length;
        expect(await handler.handleRequest(post(callbackId, msgId))).toMatchObject({
          status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
        });
        const opened = setSpy.mock.results.slice(setStart).map((r) => r.value);
        const cleared = new Set(clearSpy.mock.calls.map((c) => c[0]));
        expect(opened).toHaveLength(1);
        expect(opened.every((handle) => cleared.has(handle))).toBe(true);
      }
      expect(coreCalls).toBe(0);
      expect(commitSpy).toHaveBeenCalledTimes(0);
      expect(abortSpy).toHaveBeenCalledTimes(2);
      expect(abortSpy.mock.calls.map((c) => c[0])).toEqual(['msgid:msg-sync-throw', 'msgid:msg-reject']);
      // Both msg-sync-throw and msg-reject retry cleanly with 200 'success' and zero remaining timers.
      for (const msgId of ['msg-sync-throw', 'msg-reject']) {
        expect(await handler.handleRequest(post(`cb-retry-${msgId}`, msgId))).toMatchObject({
          status: 200, body: 'success',
        });
      }
      expect(coreCalls).toBe(2);
      expect(commitSpy).toHaveBeenCalledTimes(2);
      expect(abortSpy).toHaveBeenCalledTimes(2);
      const opened = setSpy.mock.results.map((r) => r.value);
      const cleared = new Set(clearSpy.mock.calls.map((c) => c[0]));
      expect(opened.length).toBeGreaterThan(0);
      expect(opened.every((handle) => cleared.has(handle))).toBe(true);
    } finally {
      setSpy.mockRestore();
      clearSpy.mockRestore();
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('S6-WP3-R4-SUP-002: post-RPC commit()===false yields 500 commit_failed and releases attempt slot; pre-RPC false aborts', async () => {
    const dir = makeDir();
    const token = 'wecom-token-r4-sup002';
    const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
    const corpId = 'corp-r4-sup002';
    const store = await HostBridgeStore.open(dir, 'host-r4-sup002');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner' });
    const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
    const authOk = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
    if (!authOk.ok) throw new Error('state_unavailable');
    const revokedAuth: AuthoritativeHostStateResult = {
      ok: true,
      state: {
        ...authOk.state,
        devices: {
          ...authOk.state.devices,
          'dev-owner': { ...authOk.state.devices['dev-owner']!, revoked: true },
        },
      },
    };
    const wallClock = Date.now();
    let authResult: AuthoritativeHostStateResult = authOk;
    let coreCalls = 0;
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    try {
      const handler = new WeComCallbackHandler({
        token, encodingAesKey: aesKey, corpId, hostId: 'host-r4-sup002',
        hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
        bindings, callbackDeadlineMs: 1000,
        nowMs: () => wallClock,
        monotonicNowMs: () => 0,
        readAuthoritativeState: async () => authResult,
        localClient: {
          executeRpc: async () => { coreCalls += 1; return okRpcResponse(); },
        },
      });
      const eventKey = encodeWeComActionKey({
        decision: 'approve', hostId: 'host-r4-sup002', projectId: 'proj-1',
        expectedRevision: 3, targetId: 'hlp-1',
      })!;
      const post = (callbackId: string, msgId: string) => buildWeComReq({
        token, aesKey, corpId, userId: 'u_owner', eventKey,
        nowSec: Math.floor(wallClock / 1000), callbackId, msgId,
      });
      // Post-RPC: mutation already ran -> 500 commit_failed (neither 200 nor retry_later), slot released.
      commitSpy.mockReturnValueOnce(false);
      expect(await handler.handleRequest(post('cb-post-false', 'msg-post-false'))).toMatchObject({
        status: 500, content_type: 'text/plain; charset=utf-8', body: 'commit_failed',
      });
      expect(coreCalls).toBe(1);
      expect(commitSpy).toHaveBeenCalledTimes(1);
      expect(abortSpy).toHaveBeenCalledTimes(1);
      expect(await handler.handleRequest(post('cb-post-retry', 'msg-post-false'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(coreCalls).toBe(2);
      expect(commitSpy).toHaveBeenCalledTimes(2);
      expect(abortSpy).toHaveBeenCalledTimes(1);

      // Pre-RPC forbidden branch: no side effect ran -> commit false aborts and returns 503 retry_later.
      authResult = revokedAuth;
      commitSpy.mockReturnValueOnce(false);
      expect(await handler.handleRequest(post('cb-pre-false', 'msg-pre-false'))).toMatchObject({
        status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
      });
      expect(coreCalls).toBe(2);
      expect(commitSpy).toHaveBeenCalledTimes(3);
      expect(abortSpy).toHaveBeenCalledTimes(2);
      authResult = authOk;
      expect(await handler.handleRequest(post('cb-pre-retry', 'msg-pre-false'))).toMatchObject({
        status: 200, body: 'success',
      });
      expect(coreCalls).toBe(3);
      expect(abortSpy).toHaveBeenCalledTimes(2);
    } finally {
      commitSpy.mockRestore();
      abortSpy.mockRestore();
    }
  });

  it('S6-WP3-R4-REV-005: explicit-project legacy omission parity on native and 404 fallback', async () => {
    const runCase = async (mode: 'native' | 'fallback', args: {
      inboxProject?: unknown;
      turnsProject?: unknown;
      itemProject?: unknown;
    }): Promise<unknown> => {
      const core = await startMockCore((req, res) => {
        if (req.url?.startsWith('/api/v1/mobile/feed')) {
          if (mode === 'fallback') { res.writeHead(404).end(); return true; }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            schema: MOBILE_FEED_SCHEMA, host_id: 'host-pc', project_id: 'p',
            inbox_revision: 7, pending_approvals: [], active_tasks: [], latest_cursor: '',
          }));
          return true;
        }
        if (req.url?.startsWith('/api/v1/inbox')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            inbox_revision: 7,
            ...(args.inboxProject !== undefined ? { project_id: args.inboxProject } : {}),
            help_requests: [{
              help_id: 'abc', status: 'resolved',
              ...(args.itemProject !== undefined ? { project_id: args.itemProject } : {}),
            }],
          }));
          return true;
        }
        if (req.url?.startsWith('/api/v1/turns')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            inbox_revision: 7,
            ...(args.turnsProject !== undefined ? { project_id: args.turnsProject } : {}),
            turns: [], pending_approvals: [],
          }));
          return true;
        }
        return false;
      });
      try {
        const client = new LoopbackSynodxClient(core.url, { hostId: 'host-pc' });
        const res = await client.executeRpc({
          schema: RPC_SCHEMA, kind: 'req', req_id: 'feed', method: 'GET',
          path: '/api/v1/mobile/feed', query: { project: 'p' },
        }, 'tok-owner');
        expect(res.status).toBe(200);
        return (res.body as Record<string, unknown>).resolved_help_ids;
      } finally {
        await new Promise<void>((r) => core.server.close(() => r()));
      }
    };
    for (const mode of ['native', 'fallback'] as const) {
      expect(await runCase(mode, {}), `${mode}: omitted legacy project_id`).toEqual(['abc']);
      for (const bad of [77, null, '', '   ', 'q']) {
        const label = JSON.stringify(bad);
        expect(await runCase(mode, { inboxProject: bad }), `${mode}: inbox.project_id=${label}`).toBeUndefined();
        expect(await runCase(mode, { itemProject: bad }), `${mode}: item.project_id=${label}`).toBeUndefined();
        if (mode === 'fallback') {
          expect(await runCase(mode, { turnsProject: bad }), `${mode}: turns.project_id=${label}`).toBeUndefined();
        }
      }
    }
  });

  it('S6-WP3-R5-REV-002+SUP-001: store-only epoch-2 replacement evicts stale epoch-1 cache and suppresses obsolete revoke on both sync and async revokes', async () => {
    const runCase = async (mode: 'sync' | 'async') => {
      const dir = makeDir();
      const store = await HostBridgeStore.open(dir, `host-r5-store-only-${mode}`);
      const keys1 = await generateX25519KeyPair();
      const keys2 = await generateX25519KeyPair();
      store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
      const fakeRelay = await startFakeRelay();
      const daemon = new HostOutboundBridge({
        relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
        localSynodxUrl: 'http://127.0.0.1:8765', store,
        webPushCoordinator: new WebPushSubscriptionCoordinator(dir),
      });
      cleanups.push(() => daemon.stop());
      await daemon.start();
      await fakeRelay.waitHost();
      await bridgeInternals(daemon).getOrCreateSessionForDevice(store.getDevice('dev-1')!);
      expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(1);

      // Mock store omits onRevokedLocked and commits store-only epoch-2 replacement before invalidation.
      if (mode === 'sync') {
        const origSync = store.revokeDeviceWithEpoch.bind(store);
        store.revokeDeviceWithEpoch = (deviceId) => {
          const res = origSync(deviceId);
          if (res.revoked) {
            expect(store.registerDevice({
              deviceId, deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
            }).keyEpoch).toBe(2);
          }
          return res;
        };
        expect(daemon.revokeDevice('dev-1')).toBe(true);
      } else {
        const origAsync = store.revokeDeviceWithEpochAsync.bind(store);
        store.revokeDeviceWithEpochAsync = async (deviceId) => {
          const res = await origAsync(deviceId);
          if (res.revoked) {
            expect((await store.registerDeviceAsync({
              deviceId, deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
            })).keyEpoch).toBe(2);
          }
          return res;
        };
        expect(await daemon.revokeDeviceAsync('dev-1')).toBe(true);
      }
      expect(store.getDevice('dev-1')?.keyEpoch).toBe(2);
      expect(bridgeInternals(daemon).sessions.has('dev-1')).toBe(false);
      let frame: Record<string, unknown> | undefined;
      const probe = fakeRelay.nextFromHost().then((f) => { frame = f; });
      await new Promise((r) => setTimeout(r, 60));
      expect(frame).toBeUndefined();
      void probe;
    };
    await runCase('sync');
    await runCase('async');
  });

  it('S6-WP3-R5-REV-002: 2nd-position lockOptions { timeoutMs: 0 } yields state_lock_timeout under contention on both sync and async revoke', async () => {
    for (const mode of ['sync', 'async'] as const) {
      const dir = makeDir();
      const store = await HostBridgeStore.open(dir, `host-r5-lockopts-${mode}`);
      store.registerDevice({
        deviceId: 'dev-1', deviceToken: 'tok-1',
        clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
      });
      const lockPath = path.join(dir, 'bridge-state.lock');
      let releaseLock!: () => void;
      const lockHeld = new Promise<void>((r) => { releaseLock = r; });
      const holder = withStateLock(lockPath, () => lockHeld);
      try {
        if (mode === 'sync') {
          const waitSpy = vi.spyOn(Atomics, 'wait');
          try {
            const t0 = Date.now();
            expect(() => store.revokeDeviceWithEpoch('dev-1', { timeoutMs: 0 }))
              .toThrow('state_lock_timeout');
            expect(waitSpy).toHaveBeenCalledTimes(0); // zero retry sleeps: immediate timeout
            expect(Date.now() - t0).toBeLessThan(50);
            expect(store.getDevice('dev-1')?.revoked).toBe(false);
            // Control: without { timeoutMs: 0 } the default timeout retries until the lock is released.
            waitSpy.mockImplementation(() => { unlinkSync(lockPath); return 'ok'; });
            expect(store.revokeDeviceWithEpoch('dev-1'))
              .toMatchObject({ revoked: true, revokedKeyEpoch: 1 });
            expect(waitSpy.mock.calls.length).toBeGreaterThanOrEqual(1);
          } finally {
            waitSpy.mockRestore();
          }
        } else {
          let lockReleased = false;
          // Schedule the competing release BEFORE the { timeoutMs: 0 } call so the rejection
          // is deterministically proven to precede lock release (zero wall-clock assertions).
          const releaseTimer = setTimeout(() => {
            lockReleased = true;
            releaseLock();
          }, 20);
          try {
            await expect(store.revokeDeviceWithEpochAsync('dev-1', { timeoutMs: 0 }))
              .rejects.toThrow('state_lock_timeout');
            expect(lockReleased).toBe(false);
            expect(store.getDevice('dev-1')?.revoked).toBe(false);
            // Control: without { timeoutMs: 0 } the call waits for the 20ms release and commits.
            await expect(store.revokeDeviceWithEpochAsync('dev-1'))
              .resolves.toMatchObject({ revoked: true, revokedKeyEpoch: 1 });
            expect(lockReleased).toBe(true);
            expect(store.getDevice('dev-1')?.revoked).toBe(true);
          } finally {
            clearTimeout(releaseTimer);
          }
        }
      } finally {
        releaseLock();
        await holder;
      }
      // Uncontended { timeoutMs: 0 } must still succeed on both sync and async revoke paths.
      const freshSyncId = 'dev-fresh-sync';
      const freshAsyncId = 'dev-fresh-async';
      store.registerDevice({
        deviceId: freshSyncId, deviceToken: 'tok-fresh-sync',
        clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
      });
      store.registerDevice({
        deviceId: freshAsyncId, deviceToken: 'tok-fresh-async',
        clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
      });
      expect(store.getDevice(freshSyncId)?.revoked).toBe(false);
      expect(store.getDevice(freshAsyncId)?.revoked).toBe(false);
      expect(store.revokeDeviceWithEpoch(freshSyncId, { timeoutMs: 0 }))
        .toMatchObject({ revoked: true, revokedKeyEpoch: 1 });
      expect(store.getDevice(freshSyncId)).toMatchObject({ revoked: true, keyEpoch: 1 });
      expect(await store.revokeDeviceWithEpochAsync(freshAsyncId, { timeoutMs: 0 }))
        .toMatchObject({ revoked: true, revokedKeyEpoch: 1 });
      expect(store.getDevice(freshAsyncId)).toMatchObject({ revoked: true, keyEpoch: 1 });
    }
  });

  it('S6-WP3-R5-REV-001: competing epoch-2 writer on state lock never sees revoke_channel after epoch 2 commits', async () => {
    const runCase = async (mode: 'async' | 'sync') => {
      const dir = makeDir();
      const store = await HostBridgeStore.open(dir, `host-r5-lock-${mode}`);
      const keys1 = await generateX25519KeyPair();
      const keys2 = await generateX25519KeyPair();
      store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
      const fakeRelay = await startFakeRelay();
      const daemon = new HostOutboundBridge({
        relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
        localSynodxUrl: 'http://127.0.0.1:8765', store,
        webPushCoordinator: new WebPushSubscriptionCoordinator(dir),
      });
      cleanups.push(() => daemon.stop());
      await daemon.start();
      await fakeRelay.waitHost();
      await bridgeInternals(daemon).getOrCreateSessionForDevice(store.getDevice('dev-1')!);
      expect(bridgeInternals(daemon).sessions.get('dev-1')?.keyEpoch).toBe(1);

      const lockPath = path.join(dir, 'bridge-state.lock');
      const order: string[] = [];
      let boundaryChecks = 0;
      const sock = bridgeInternals(daemon).ws!;
      const origSend = sock.send.bind(sock);
      const sendSpy = vi.spyOn(sock, 'send').mockImplementation((data) => {
        if (typeof data === 'string' && data.includes('revoke_channel')) {
          boundaryChecks += 1;
          order.push('revoke_channel');
          expect(existsSync(lockPath)).toBe(true); // still inside state-lock critical section
          // Authoritative revoke mutation is already committed on disk at the notification boundary.
          expect(readBridgeStateWithSig(store.stateFilePath)?.state.devices['dev-1']).toMatchObject({
            revoked: true, keyEpoch: 1,
          });
          // A bounded competing lock acquisition must fail while revoke_channel is being enqueued.
          let competingAcquired = false;
          try {
            const fd = openSync(lockPath, 'wx', 0o600);
            closeSync(fd);
            competingAcquired = true;
          } catch (err) {
            expect((err as NodeJS.ErrnoException).code).toBe('EEXIST');
          }
          expect(competingAcquired).toBe(false);
        }
        origSend(data);
      });
      try {
        if (mode === 'async') {
          let releaseLock!: () => void;
          const lockHeld = new Promise<void>((r) => { releaseLock = r; });
          const holder = withStateLock(lockPath, () => lockHeld);
          const revokePromise = daemon.revokeDeviceAsync('dev-1');
          const pairPromise = store.registerDeviceAsync({
            deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
          }).then((paired) => { order.push('epoch2_committed'); return paired; });
          releaseLock();
          await holder;
          expect(await revokePromise).toBe(true);
          expect((await pairPromise).keyEpoch).toBe(2);
          expect(order).toEqual(['revoke_channel', 'epoch2_committed']);
          expect(await fakeRelay.nextFromHost()).toMatchObject({
            type: 'revoke_channel', host_id: store.hostId, channel_id: 'dev-1', reason: 'channel_revoked', up_to_key_epoch: 1,
          });
        } else {
          expect(daemon.revokeDevice('dev-1')).toBe(true);
          expect(order).toEqual(['revoke_channel']);
          const paired2 = await store.registerDeviceAsync({
            deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
          });
          expect(paired2.keyEpoch).toBe(2);
          expect(await fakeRelay.nextFromHost()).toMatchObject({
            type: 'revoke_channel', host_id: store.hostId, channel_id: 'dev-1', reason: 'channel_revoked', up_to_key_epoch: 1,
          });
        }
        expect(boundaryChecks).toBe(1);
        let late: Record<string, unknown> | undefined;
        const probe = fakeRelay.nextFromHost().then((f) => { late = f; });
        await new Promise((r) => setTimeout(r, 60));
        expect(late).toBeUndefined();
        void probe;
      } finally {
        sendSpy.mockRestore();
      }
    };
    await runCase('async');
    await runCase('sync');
  });

  it('S6-WP3-R5-REV-003: single receipt-relative deadline on one deterministic virtual clock (40ms prep in budget, 101ms prep past deadline)', async () => {
    const deadlineAtMs = 100;
    vi.useFakeTimers();
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    const setSpy = vi.spyOn(globalThis, 'setTimeout');
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout');
    try {
      vi.setSystemTime(1_700_000_000_000);
      const setup = async (prepMs: number) => {
        const dir = makeDir();
        const token = 'wecom-token-r5-virtual';
        const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
        const corpId = 'corp-r5-virtual';
        const store = await HostBridgeStore.open(dir, 'host-r5-virtual');
        const keys = await generateX25519KeyPair();
        store.registerDevice({
          deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner',
        });
        const authOk = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
        if (!authOk.ok) throw new Error('state_unavailable');
        const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
        let authCalls = 0;
        let rpcCalls = 0;
        let abortEvents = 0;
        let capturedSignal: AbortSignal | undefined;
        let releaseRpc!: (res: RpcResponseEnvelope) => void;
        let hangRpc = true;
        const handler = new WeComCallbackHandler({
          token, encodingAesKey: aesKey, corpId, hostId: 'host-r5-virtual',
          hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
          bindings, callbackDeadlineMs: deadlineAtMs,
          nowMs: () => Date.now(),
          monotonicNowMs: () => Date.now(),
          readAuthoritativeState: async () => {
            authCalls += 1;
            if (authCalls === 1 && prepMs > 0) await new Promise<void>((r) => setTimeout(r, prepMs));
            return authOk;
          },
          localClient: {
            executeRpc: (_rpc, _deviceToken, opts) => {
              rpcCalls += 1;
              capturedSignal = opts?.signal;
              capturedSignal?.addEventListener('abort', () => { abortEvents += 1; });
              if (!hangRpc) return Promise.resolve(okRpcResponse());
              return new Promise<RpcResponseEnvelope>((resolve) => { releaseRpc = resolve; });
            },
          },
        });
        const eventKey = encodeWeComActionKey({
          decision: 'approve', hostId: 'host-r5-virtual', projectId: 'proj-1',
          expectedRevision: 3, targetId: 'hlp-1',
        })!;
        const post = (callbackId: string, msgId: string) => buildWeComReq({
          token, aesKey, corpId, userId: 'u_owner', eventKey,
          nowSec: Math.floor(Date.now() / 1000), callbackId, msgId, remainingMs: deadlineAtMs,
        });
        return {
          post,
          handler,
          getRpcCalls: () => rpcCalls,
          getSignal: () => capturedSignal,
          getAbortEvents: () => abortEvents,
          releaseRpc: (res: RpcResponseEnvelope) => releaseRpc(res),
          allowRpcSuccess: () => { hangRpc = false; },
        };
      };

      // Case A: 40ms prep/auth inside the 100ms receipt budget; single timer fires at exact t=100ms.
      {
        const ctx = await setup(40);
        const setStart = setSpy.mock.calls.length;
        const pending = ctx.handler.handleRequest(ctx.post('cb-a', 'msg-a'));
        expect(setSpy.mock.calls.slice(setStart).map((c) => c[1])).toEqual([deadlineAtMs, 40]);
        const opened = setSpy.mock.results.slice(setStart).map((r) => r.value);
        await vi.advanceTimersByTimeAsync(99);
        expect(ctx.getRpcCalls()).toBe(1);
        expect(ctx.getSignal()?.aborted).toBe(false);
        expect(ctx.getAbortEvents()).toBe(0);
        expect(commitSpy).toHaveBeenCalledTimes(0);
        expect(abortSpy).toHaveBeenCalledTimes(0);
        await vi.advanceTimersByTimeAsync(1); // exact t = 100ms receipt deadline
        expect(ctx.getSignal()?.aborted).toBe(true);
        expect(ctx.getAbortEvents()).toBe(1);
        expect(await pending).toMatchObject({
          status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
        });
        expect(abortSpy).toHaveBeenCalledTimes(1);
        expect(abortSpy.mock.calls[0]?.[0]).toBe('msgid:msg-a');
        expect(commitSpy).toHaveBeenCalledTimes(0);
        expect(vi.getTimerCount()).toBe(0);
        const cleared = new Set(clearSpy.mock.calls.map((c) => c[0]));
        expect(cleared.has(opened[0])).toBe(true); // single deadline timer cleared in finally
        ctx.releaseRpc(okRpcResponse());
        await vi.advanceTimersByTimeAsync(0);
        expect(commitSpy).toHaveBeenCalledTimes(0);
        expect(abortSpy).toHaveBeenCalledTimes(1);
        ctx.allowRpcSuccess();
        expect(await ctx.handler.handleRequest(ctx.post('cb-a-retry', 'msg-a'))).toMatchObject({
          status: 200, body: 'success',
        });
        expect(ctx.getRpcCalls()).toBe(2);
        expect(commitSpy).toHaveBeenCalledTimes(1);
        expect(abortSpy).toHaveBeenCalledTimes(1);
        expect(vi.getTimerCount()).toBe(0);
      }

      // Case B: prep/auth crosses 100ms (101ms) -> zero executeRpc, 503, one abort, zero timers left.
      {
        const ctx = await setup(101);
        const commitBefore = commitSpy.mock.calls.length;
        const abortBefore = abortSpy.mock.calls.length;
        const setStart = setSpy.mock.calls.length;
        const pending = ctx.handler.handleRequest(ctx.post('cb-b', 'msg-b'));
        expect(setSpy.mock.calls.slice(setStart).map((c) => c[1])).toEqual([deadlineAtMs, 101]);
        await vi.advanceTimersByTimeAsync(100);
        expect(await pending).toMatchObject({
          status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
        });
        expect(ctx.getRpcCalls()).toBe(0);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(abortSpy.mock.calls[abortBefore]?.[0]).toBe('msgid:msg-b');
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore);
        // Handler armed only the single 100ms deadline timer; the remaining timer is the injected 101ms auth prep.
        expect(vi.getTimerCount()).toBe(1);
        await vi.advanceTimersByTimeAsync(1); // late auth crosses 100ms at t=101 and is ignored
        expect(vi.getTimerCount()).toBe(0);
        expect(ctx.getRpcCalls()).toBe(0);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore);
        ctx.allowRpcSuccess();
        expect(await ctx.handler.handleRequest(ctx.post('cb-b-retry', 'msg-b'))).toMatchObject({
          status: 200, body: 'success',
        });
        expect(ctx.getRpcCalls()).toBe(1);
        expect(vi.getTimerCount()).toBe(0);
      }
    } finally {
      setSpy.mockRestore();
      clearSpy.mockRestore();
      commitSpy.mockRestore();
      abortSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it('S6-WP3-R6-REV-003: controller-prep virtual clock and post-auth expiry guard', async () => {
    const deadlineAtMs = 100;
    vi.useFakeTimers();
    const RealSetTimeout = globalThis.setTimeout;
    const commitSpy = vi.spyOn(BoundedEventDeduper.prototype, 'commit');
    const abortSpy = vi.spyOn(BoundedEventDeduper.prototype, 'abort');
    const setSpy = vi.spyOn(globalThis, 'setTimeout');
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout');
    const RealAbortController = globalThis.AbortController;
    try {
      vi.setSystemTime(1_700_000_000_000);
      const setup = async (opts: {
        authAdvanceMs?: number;
        revokedDevice?: boolean;
      }) => {
        const dir = makeDir();
        const token = 'wecom-token-r6-virtual';
        const aesKey = randomBytes(32).toString('base64').replace(/=+$/, '');
        const corpId = 'corp-r6-virtual';
        const store = await HostBridgeStore.open(dir, 'host-r6-virtual');
        const keys = await generateX25519KeyPair();
        store.registerDevice({
          deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner',
        });
        if (opts.revokedDevice) store.revokeDevice('dev-owner');
        let authOk = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
        if (!authOk.ok) throw new Error('state_unavailable');
        const bindings: readonly WeComUserIdBinding[] = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' }];
        let authCalls = 0;
        let rpcCalls = 0;
        let abortEvents = 0;
        let capturedSignal: AbortSignal | undefined;
        let releaseRpc!: (res: RpcResponseEnvelope) => void;
        let hangRpc = true;
        const handler = new WeComCallbackHandler({
          token, encodingAesKey: aesKey, corpId, hostId: 'host-r6-virtual',
          hostPublicKey: store.hostPublicKey, stateFilePath: store.stateFilePath,
          bindings, callbackDeadlineMs: deadlineAtMs,
          nowMs: () => Date.now(),
          monotonicNowMs: () => Date.now(),
          readAuthoritativeState: async () => {
            authCalls += 1;
            if (authCalls === 1 && opts.authAdvanceMs) vi.setSystemTime(Date.now() + opts.authAdvanceMs);
            return authOk;
          },
          localClient: {
            executeRpc: (_rpc, _deviceToken, rpcOpts) => {
              rpcCalls += 1;
              capturedSignal = rpcOpts?.signal;
              capturedSignal?.addEventListener('abort', () => { abortEvents += 1; });
              if (!hangRpc) return Promise.resolve(okRpcResponse());
              return new Promise<RpcResponseEnvelope>((resolve) => { releaseRpc = resolve; });
            },
          },
        });
        const eventKey = encodeWeComActionKey({
          decision: 'approve', hostId: 'host-r6-virtual', projectId: 'proj-1',
          expectedRevision: 3, targetId: 'hlp-1',
        })!;
        const post = (callbackId: string, msgId: string) => buildWeComReq({
          token, aesKey, corpId, userId: 'u_owner', eventKey,
          nowSec: Math.floor(Date.now() / 1000), callbackId, msgId, remainingMs: deadlineAtMs,
        });
        return {
          post, handler,
          getRpcCalls: () => rpcCalls,
          getSignal: () => capturedSignal,
          getAbortEvents: () => abortEvents,
          releaseRpc: (res: RpcResponseEnvelope) => releaseRpc(res),
          allowRpcSuccess: () => { hangRpc = false; },
          makeDeviceValid: async () => {
            store.registerDevice({
              deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: keys.publicKey, role: 'owner',
            });
            const next = await readAuthoritativeHostState(store.stateFilePath, store.hostId, store.hostPublicKey);
            if (!next.ok) throw new Error('state_unavailable');
            authOk = next;
          },
        };
      };
      const stubControllerPrep = (prepMs: number) => {
        globalThis.AbortController = class extends RealAbortController {
          constructor() {
            super();
            vi.advanceTimersByTime(prepMs);
          }
        } as unknown as typeof AbortController;
      };

      // Case C: +40ms AbortController prep inside budget -> single 60ms timer installed.
      {
        stubControllerPrep(40);
        const ctx = await setup({});
        const commitBefore = commitSpy.mock.calls.length;
        const abortBefore = abortSpy.mock.calls.length;
        const setStart = setSpy.mock.calls.length;
        const clearStart = clearSpy.mock.calls.length;
        const pending = ctx.handler.handleRequest(ctx.post('cb-c', 'msg-c'));
        expect(setSpy.mock.calls.slice(setStart).map((c) => c[1])).toEqual([60]);
        const opened = setSpy.mock.results.slice(setStart).map((r) => r.value);
        await vi.advanceTimersByTimeAsync(59);
        expect(ctx.getRpcCalls()).toBe(1);
        expect(ctx.getSignal()?.aborted).toBe(false);
        expect(ctx.getAbortEvents()).toBe(0);
        expect(clearSpy.mock.calls.slice(clearStart)).toHaveLength(0);
        await vi.advanceTimersByTimeAsync(1); // exact t = 100ms receipt deadline
        expect(ctx.getSignal()?.aborted).toBe(true);
        expect(ctx.getAbortEvents()).toBe(1);
        expect(await pending).toMatchObject({
          status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
        });
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(abortSpy.mock.calls[abortBefore]?.[0]).toBe('msgid:msg-c');
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore);
        expect(clearSpy.mock.calls.slice(clearStart).map((c) => c[0])).toEqual([opened[0]]);
        expect(vi.getTimerCount()).toBe(0);
        ctx.releaseRpc(okRpcResponse());
        await vi.advanceTimersByTimeAsync(0);
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        ctx.allowRpcSuccess();
        globalThis.AbortController = RealAbortController;
        expect(await ctx.handler.handleRequest(ctx.post('cb-c-retry', 'msg-c'))).toMatchObject({
          status: 200, body: 'success',
        });
        expect(ctx.getRpcCalls()).toBe(2);
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore + 1);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(vi.getTimerCount()).toBe(0);
      }

      // Case D: +101ms controller prep crosses deadline -> ZERO timers, ZERO executeRpc, 503, 1 abort.
      {
        stubControllerPrep(101);
        const ctx = await setup({});
        const commitBefore = commitSpy.mock.calls.length;
        const abortBefore = abortSpy.mock.calls.length;
        const setStart = setSpy.mock.calls.length;
        expect(await ctx.handler.handleRequest(ctx.post('cb-d', 'msg-d'))).toMatchObject({
          status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
        });
        expect(setSpy.mock.calls.slice(setStart)).toHaveLength(0);
        expect(ctx.getRpcCalls()).toBe(0);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(abortSpy.mock.calls[abortBefore]?.[0]).toBe('msgid:msg-d');
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore);
        expect(vi.getTimerCount()).toBe(0);
        ctx.allowRpcSuccess();
        globalThis.AbortController = RealAbortController;
        expect(await ctx.handler.handleRequest(ctx.post('cb-d-retry', 'msg-d'))).toMatchObject({
          status: 200, body: 'success',
        });
        expect(ctx.getRpcCalls()).toBe(1);
        expect(vi.getTimerCount()).toBe(0);
      }

      // Case E: authorization crosses deadline with a revoked device BEFORE timer callback -> 503, no FORBIDDEN commit.
      {
        globalThis.AbortController = RealAbortController;
        const ctx = await setup({ revokedDevice: true, authAdvanceMs: deadlineAtMs });
        const commitBefore = commitSpy.mock.calls.length;
        const abortBefore = abortSpy.mock.calls.length;
        const setStart = setSpy.mock.calls.length;
        const pending = ctx.handler.handleRequest(ctx.post('cb-e', 'msg-e'));
        expect(setSpy.mock.calls.slice(setStart).map((c) => c[1])).toEqual([deadlineAtMs]);
        expect(await pending).toMatchObject({
          status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
        });
        expect(ctx.getRpcCalls()).toBe(0);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(abortSpy.mock.calls[abortBefore]?.[0]).toBe('msgid:msg-e');
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore);
        expect(vi.getTimerCount()).toBe(0);
        await ctx.makeDeviceValid();
        ctx.allowRpcSuccess();
        expect(await ctx.handler.handleRequest(ctx.post('cb-e-retry', 'msg-e'))).toMatchObject({
          status: 200, body: 'success',
        });
        expect(ctx.getRpcCalls()).toBe(1);
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore + 1);
        expect(vi.getTimerCount()).toBe(0);
      }

      // Case F: virtual clock crosses the receipt deadline inside the very setTimeout call
      // that installs the deadline timer (between sampling timerDelayMs and returning the handle).
      {
        globalThis.AbortController = RealAbortController;
        const ctx = await setup({});
        const commitBefore = commitSpy.mock.calls.length;
        const abortBefore = abortSpy.mock.calls.length;
        const clearStart = clearSpy.mock.calls.length;
        let injected = false;
        const prevSetTimeout = globalThis.setTimeout;
        try {
          globalThis.setTimeout = ((handler: (...args: unknown[]) => void, timeout?: number, ...args: unknown[]) => {
            if (!injected) {
              injected = true;
              vi.setSystemTime(Date.now() + 120); // past the receipt deadline before the handle is returned
            }
            return RealSetTimeout(handler, timeout, ...args);
          }) as typeof setTimeout;
          expect(await ctx.handler.handleRequest(ctx.post('cb-f', 'msg-f'))).toMatchObject({
            status: 503, content_type: 'text/plain; charset=utf-8', body: 'retry_later',
          });
        } finally {
          globalThis.setTimeout = prevSetTimeout;
        }
        expect(injected).toBe(true);
        expect(ctx.getRpcCalls()).toBe(0);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(abortSpy.mock.calls[abortBefore]?.[0]).toBe('msgid:msg-f');
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore);
        expect(clearSpy.mock.calls.slice(clearStart)).toHaveLength(1); // installed deadline timer cleaned up
        expect(vi.getTimerCount()).toBe(0);
        ctx.allowRpcSuccess();
        expect(await ctx.handler.handleRequest(ctx.post('cb-f-retry', 'msg-f'))).toMatchObject({
          status: 200, body: 'success',
        });
        expect(ctx.getRpcCalls()).toBe(1);
        expect(commitSpy).toHaveBeenCalledTimes(commitBefore + 1);
        expect(abortSpy).toHaveBeenCalledTimes(abortBefore + 1);
        expect(vi.getTimerCount()).toBe(0);
      }
    } finally {
      globalThis.AbortController = RealAbortController;
      setSpy.mockRestore();
      clearSpy.mockRestore();
      commitSpy.mockRestore();
      abortSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it('S6-WP3-R5-REV-004: default coordinator initialization failure yields fail-closed cleanup without unhandled rejections', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-r5-coordinator-fail');
    store.registerDevice({
      deviceId: 'dev-1', deviceToken: 'tok-1',
      clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
    });
    store.registerDevice({
      deviceId: 'dev-2', deviceToken: 'tok-2',
      clientPublicKey: (await generateX25519KeyPair()).publicKey, role: 'owner',
    });
    const fakeRelay = await startFakeRelay();
    const daemon = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl, relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765', store,
    });
    cleanups.push(() => daemon.stop());
    await daemon.start();
    await fakeRelay.waitHost();
    const internals = bridgeInternals(daemon);
    internals.webPushCoordinatorForCleanup = () => { throw new Error('coordinator_init_failed'); };
    const unhandled: unknown[] = [];
    const onUnhandled = (err: unknown) => { unhandled.push(err); };
    process.on('unhandledRejection', onUnhandled);
    try {
      expect(daemon.revokeDevice('dev-1')).toBe(true);
      expect(await fakeRelay.nextFromHost()).toMatchObject({
        type: 'revoke_channel', host_id: store.hostId, channel_id: 'dev-1', reason: 'channel_revoked', up_to_key_epoch: 1,
      });
      await new Promise((r) => setTimeout(r, 30));
      expect(unhandled).toEqual([]);

      expect(await daemon.revokeDeviceAsync('dev-2')).toBe(true);
      expect(await fakeRelay.nextFromHost()).toMatchObject({
        type: 'revoke_channel', host_id: store.hostId, channel_id: 'dev-2', reason: 'channel_revoked', up_to_key_epoch: 1,
      });
      expect({
        revoked: true,
        ...(await internals.cleanupRevokedWebPush('dev-2', 1)),
      }).toEqual({ revoked: true, webpushCleanupOk: false, webpushCleanupPending: true });
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });
});


describe('WP-S7-3: canonical state transitions, key rotation, RBAC/viewer oracles, scope provenance, and scoped push', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    for (const fn of cleanups.splice(0).reverse()) {
      await fn();
    }
  });

  function makeDir(prefix = 'synodx-s7-'): string {
    const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
    return dir;
  }

  function makeUaKeys() {
    const ecdh = createECDH('prime256v1');
    ecdh.generateKeys();
    return {
      p256dh: toBase64Url(ecdh.getPublicKey()),
      auth: toBase64Url(randomBytes(16)),
    };
  }

  async function startFakeRelayWs() {
    const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    await new Promise<void>((r) => wss.once('listening', () => r()));
    cleanups.push(() => new Promise<void>((r) => wss.close(() => r())));
    const fromHost: Array<Record<string, unknown>> = [];
    const waiters: Array<(msg: Record<string, unknown>) => void> = [];
    let hostWs: WebSocket | null = null;
    let hostReady!: () => void;
    const hostReadyP = new Promise<void>((r) => { hostReady = r; });
    wss.on('connection', (ws) => {
      hostWs = ws;
      ws.send(JSON.stringify({
        type: 'welcome', role: 'host', host_id: 'host-s7',
        host_online: true, max_frame_bytes: 262144, server_time: Date.now(),
      }));
      ws.on('message', (data) => {
        const msg = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
        if (msg.type === 'ping') return;
        const w = waiters.shift();
        if (w) w(msg);
        else fromHost.push(msg);
      });
      hostReady();
    });
    const port = (wss.address() as AddressInfo).port;
    return {
      wsUrl: `ws://127.0.0.1:${port}`,
      waitHost: () => hostReadyP,
      sendToHost: (frame: Record<string, unknown>) => { hostWs?.send(JSON.stringify(frame)); },
      nextFromHost: (): Promise<Record<string, unknown>> => {
        const queued = fromHost.shift();
        if (queued) return Promise.resolve(queued);
        return new Promise((resolve) => waiters.push(resolve));
      },
      drainFromHost: () => fromHost.splice(0),
    };
  }

  it('enforces all 6 canonical validateStateTransition invariants including equal-revision pending maps and checkedIncrement bounds', async () => {
    const hostA = await generateX25519KeyPair();
    const hostB = await generateX25519KeyPair();
    const devA1 = await generateX25519KeyPair();
    const devA2 = await generateX25519KeyPair();
    const base: HostBridgeState = {
      schema: 'synodx-bridge-state/1',
      hostId: 'host-inv',
      hostKeyPair: hostA,
      hostKeyEpoch: 1,
      revision: 3,
      devices: {
        'dev-1': {
          deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: devA1.publicKey,
          role: 'owner', keyEpoch: 1, revoked: false, pairedAt: 1700000000,
        },
        'dev-rev': {
          deviceId: 'dev-rev', deviceToken: 'tok-r', clientPublicKey: devA2.publicKey,
          role: 'operator', keyEpoch: 2, revoked: true, pairedAt: 1700000000,
        },
      },
      pendingChannelResets: {
        'dev-rev': { reason: 'channel_revoked', upToKeyEpoch: 2, resetId: 'rst-1', createdAt: 100 },
      },
      pendingWebPushPurges: { 'dev-rev': 2 },
    };

    expect(validateStateTransition(base, cloneBridgeState(base))).toEqual({ ok: true });

    // Invariant 1: hostId immutable
    expect(validateStateTransition(base, { ...cloneBridgeState(base), hostId: 'host-other' }))
      .toEqual({ ok: false, reason: 'host_id_changed' });

    // Invariant 2: strict < Number.MAX_SAFE_INTEGER bounds & checkedIncrement overflow
    expect(() => checkedIncrement(Number.MAX_SAFE_INTEGER - 1)).toThrow('state_counter_overflow');
    expect(validateStateTransition(base, { ...cloneBridgeState(base), revision: Number.MAX_SAFE_INTEGER }))
      .toEqual({ ok: false, reason: 'unsafe_integer_bound' });
    expect(validateStateTransition(base, { ...cloneBridgeState(base), hostKeyEpoch: Number.MAX_SAFE_INTEGER }))
      .toEqual({ ok: false, reason: 'unsafe_integer_bound' });
    const badDevEpoch = cloneBridgeState(base);
    badDevEpoch.devices['dev-1']!.keyEpoch = Number.MAX_SAFE_INTEGER;
    expect(validateStateTransition(base, badDevEpoch)).toEqual({ ok: false, reason: 'unsafe_integer_bound' });

    // Invariant 3: monotonic hostKeyEpoch & revision
    expect(validateStateTransition(base, { ...cloneBridgeState(base), revision: 2 }))
      .toEqual({ ok: false, reason: 'epoch_or_revision_regressed' });
    expect(validateStateTransition({ ...cloneBridgeState(base), hostKeyEpoch: 2 }, base))
      .toEqual({ ok: false, reason: 'epoch_or_revision_regressed' });

    // Invariant 4: complete equal-revision immutability (including pendingChannelResets & pendingWebPushPurges!)
    const eqPendingReset = cloneBridgeState(base);
    eqPendingReset.pendingChannelResets!['dev-rev']!.resetId = 'rst-tampered';
    expect(validateStateTransition(base, eqPendingReset))
      .toEqual({ ok: false, reason: 'equal_revision_state_mutated' });
    const eqPendingPurge = cloneBridgeState(base);
    eqPendingPurge.pendingWebPushPurges!['dev-rev'] = 3;
    expect(validateStateTransition(base, eqPendingPurge))
      .toEqual({ ok: false, reason: 'equal_revision_state_mutated' });
    const eqDeviceRole = cloneBridgeState(base);
    eqDeviceRole.devices['dev-1']!.role = 'viewer';
    expect(validateStateTransition(base, eqDeviceRole))
      .toEqual({ ok: false, reason: 'equal_revision_state_mutated' });

    // Invariant 5: host rotation invariant
    expect(validateStateTransition(base, { ...cloneBridgeState(base), revision: 4, hostKeyPair: hostB }))
      .toEqual({ ok: false, reason: 'host_key_changed_without_epoch_bump' });
    expect(validateStateTransition(base, { ...cloneBridgeState(base), revision: 4, hostKeyEpoch: 2 }))
      .toEqual({ ok: false, reason: 'host_rotation_key_unchanged' });
    const rotNoDevBump = cloneBridgeState(base);
    rotNoDevBump.hostKeyEpoch = 2;
    rotNoDevBump.hostKeyPair = hostB;
    rotNoDevBump.revision = 4;
    expect(validateStateTransition(base, rotNoDevBump))
      .toEqual({ ok: false, reason: 'host_rotation_active_device_epoch_not_bumped' });
    rotNoDevBump.devices['dev-1']!.keyEpoch = 2;
    // Active device bumped, already-revoked device stays at epoch 2 -> valid!
    expect(validateStateTransition(base, rotNoDevBump)).toEqual({ ok: true });

    // Invariant 6: per-device invariants
    const deleted = cloneBridgeState(base);
    deleted.revision = 4;
    delete deleted.devices['dev-rev'];
    expect(validateStateTransition(base, deleted)).toEqual({ ok: false, reason: 'device_deleted' });

    const keyChangedNoBump = cloneBridgeState(base);
    keyChangedNoBump.revision = 4;
    keyChangedNoBump.devices['dev-1']!.clientPublicKey = devA2.publicKey;
    expect(validateStateTransition(base, keyChangedNoBump))
      .toEqual({ ok: false, reason: 'device_key_changed_without_epoch_bump' });

    const unrevokedNoBump = cloneBridgeState(base);
    unrevokedNoBump.revision = 4;
    unrevokedNoBump.devices['dev-rev']!.revoked = false;
    expect(validateStateTransition(base, unrevokedNoBump))
      .toEqual({ ok: false, reason: 'device_unrevoked_without_epoch_bump' });
  });

  it('AuthoritativeHostStateMonitor advances high-water-mark across host rotation and fails closed on rollback without stale fallback', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-mon');
    const devKeys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: devKeys.publicKey, role: 'owner',
    });
    const monitor = new AuthoritativeHostStateMonitor({
      stateFilePath: store.stateFilePath,
      expectedHostId: 'host-mon',
      initialState: store.snapshot(),
    });
    const beforeBytes = readFileSync(store.stateFilePath, 'utf-8');
    const r1 = await monitor.read();
    expect(r1.ok).toBe(true);

    // Legitimate host key rotation advances hostKeyEpoch 1 -> 2 and active device keyEpoch 1 -> 2
    const rotated = await store.rotateHostKeyAsync();
    expect(rotated.hostKeyEpoch).toBe(2);
    expect(rotated.rotatedDevices[0]?.keyEpoch).toBe(2);
    const r2 = await monitor.read();
    expect(r2.ok).toBe(true);
    if (r2.ok) {
      expect(r2.state.hostKeyEpoch).toBe(2);
      expect(r2.state.hostKeyPair.publicKey).toBe(rotated.hostKeyPair.publicKey);
    }

    // Rollback to pre-rotation state fails closed (never falls back to stale cached state)
    writeFileSync(store.stateFilePath, beforeBytes, 'utf-8');
    const r3 = await monitor.read();
    expect(r3).toEqual({ ok: false, reason: 'invalid_transition', detail: 'epoch_or_revision_regressed' });
  });

  it('flushes persisted pendingChannelResets on restart, clears on revoke_channel_ack, caps legacy unacked retries at 3, and clears on higher-epoch E2EE frame', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-crash');
    const devKeys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: devKeys.publicKey, role: 'owner',
    });
    const rotated = await store.rotateDeviceKeyEpochAsync('dev-1');
    expect(rotated.device.keyEpoch).toBe(2);
    expect(store.pendingChannelResets['dev-1']).toMatchObject({
      reason: 'key_rotation_required',
      upToKeyEpoch: 1,
      resetId: rotated.pendingReset.resetId,
    });

    // Crash recovery: new bridge boots with persisted pendingChannelResets -> flushes on welcome
    const fakeRelay = await startFakeRelayWs();
    const bridge = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      store: await HostBridgeStore.openExisting(dir, 'host-crash'),
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();
    await fakeRelay.waitHost();

    const firstReset = await fakeRelay.nextFromHost();
    expect(firstReset).toMatchObject({
      type: 'revoke_channel',
      host_id: 'host-crash',
      channel_id: 'dev-1',
      reason: 'key_rotation_required',
      up_to_key_epoch: 1,
      reset_id: rotated.pendingReset.resetId,
    });

    // Legacy v0.1.0 Relay sends no ack -> retries capped at 3 per WS session
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      await bridge.reconcileState(); // attempt 2
      await bridge.reconcileState(); // attempt 3 (warns)
      await bridge.reconcileState(); // capped: no 4th send
      await bridge.reconcileState(); // capped: no 5th send
      const retry2 = await fakeRelay.nextFromHost();
      const retry3 = await fakeRelay.nextFromHost();
      expect(retry2.type).toBe('revoke_channel');
      expect(retry3.type).toBe('revoke_channel');
      await new Promise((r) => setTimeout(r, 40));
      expect(fakeRelay.drainFromHost().filter((m) => m.type === 'revoke_channel')).toHaveLength(0);
      expect(warnSpy).toHaveBeenCalledTimes(1);
    } finally {
      warnSpy.mockRestore();
    }

    // Clearing via revoke_channel_ack removes persisted reset with revision bump
    fakeRelay.sendToHost({
      type: 'revoke_channel_ack',
      host_id: 'host-crash',
      channel_id: 'dev-1',
      reset_id: rotated.pendingReset.resetId,
    });
    await waitFor(() => store.pendingChannelResets['dev-1'] === undefined);
    expect(store.pendingChannelResets['dev-1']).toBeUndefined();

    // Rotate again to epoch 3, then clear pending reset by opening an authenticated epoch-3 E2EE frame!
    const rotated3 = await store.rotateDeviceKeyEpochAsync('dev-1');
    expect(rotated3.device.keyEpoch).toBe(3);
    expect(store.pendingChannelResets['dev-1']?.upToKeyEpoch).toBe(2);
    const clientE2ee3 = await deriveE2eeSession({
      hostId: 'host-crash',
      channelId: 'dev-1',
      role: 'client',
      localPrivateKeyPkcs8: devKeys.privateKeyPkcs8,
      peerPublicKey: store.hostPublicKey,
      keyEpoch: 3,
    });
    const sessionReq = await clientE2ee3.seal({
      schema: RPC_SCHEMA, kind: 'req', req_id: 'sess-e3', method: 'GET', path: REMOTE_SESSION_PATH,
    });
    fakeRelay.sendToHost(sessionReq as unknown as Record<string, unknown>);
    await waitFor(() => store.pendingChannelResets['dev-1'] === undefined);
    expect(store.pendingChannelResets['dev-1']).toBeUndefined();
  });

  it('viewerProjection.ts matches exact Core parity oracles across /mobile/feed, /projects, /turns (omitting actor_id), /inbox, and sanitizeRestrictedErrorBody', () => {
    // 1. /api/v1/mobile/feed
    const rawFeed = {
      schema: MOBILE_FEED_SCHEMA,
      host_id: 'host-1',
      project_id: 'proj-a',
      dispatch_state: 'awaiting_owner',
      inbox_revision: 5,
      pending_approvals: [
        { id: 'help-1', kind: 'help_request', title: 'Secret help', summary: 'Secret question', status: 'open', expected_revision: 5, created_at: 100 },
        { id: 'turn-1', kind: 'turn_approval', title: 'Secret prompt', summary: 'Secret code', status: 'awaiting_approval', approval_digest: 'sha256:secret', created_at: 200 },
      ],
      active_tasks: [
        { id: 'turn-2', title: 'Deploy prod secrets', stage: 'work', status: 'running' },
      ],
      latest_cursor: 'ep-1:5',
      resolved_help_ids: ['help-0'],
      extra_sensitive: 'must-strip',
    };
    const feedProj = projectResponseForViewer('/api/v1/mobile/feed', rawFeed);
    expect(feedProj).toEqual({
      ok: true,
      body: {
        schema: MOBILE_FEED_SCHEMA,
        host_id: 'host-1',
        project_id: 'proj-a',
        dispatch_state: 'awaiting_owner',
        inbox_revision: 5,
        pending_approvals: [
          { id: 'help-1', kind: 'help_request', title: '待处理求助（访客只读摘要）', summary: '', status: 'open', expected_revision: 5, created_at: 100 },
          { id: 'turn-1', kind: 'turn_approval', title: '待审批回合（访客只读摘要）', summary: '', status: 'awaiting_approval', created_at: 200 },
        ],
        active_tasks: [
          { id: 'turn-2', title: '进行中任务（访客只读摘要）', stage: 'work', status: 'running' },
        ],
        latest_cursor: 'ep-1:5',
        resolved_help_ids: ['help-0'],
        viewer: true,
        redacted: true,
      },
    });
    expect(projectResponseForViewer('/api/v1/mobile/feed', { malformed: true }).ok).toBe(false);

    // 2. /api/v1/projects (synodx-projects-list/2 initial/narrowed/replaced/empty + legacy flat)
    const rawCoreProjects = {
      ok: true,
      schema: 'synodx-projects-list/2',
      revision: 9,
      generated_at: '2026-12-28T00:00:00Z',
      project_scope: { mode: 'all', project_ids: ['proj-a', 'proj-b'], restricted: false },
      viewer_redacted: false,
      data: {
        projects: [
          { project_id: 'proj-a', display_name: 'Alpha', mode: 'active', healthy: true, is_primary: true, target_root: '/secret/a', config_path: '/secret/a/cfg.toml' },
          { project_id: 'proj-b', display_name: 'Beta', mode: 'observe', healthy: true, is_primary: false, target_root: '/secret/b', config_path: '/secret/b/cfg.toml' },
        ],
        total: 2,
        active_project_id: 'proj-a',
      },
      empty_state: null,
    };
    const scopedOwner = filterProjectsResponseForScope(rawCoreProjects, ['proj-b'], false);
    expect(scopedOwner).toEqual({
      ok: true,
      body: {
        ok: true,
        schema: 'synodx-projects-list/2',
        revision: 9,
        generated_at: '2026-12-28T00:00:00Z',
        project_scope: { mode: 'all', project_ids: ['proj-b'], restricted: true },
        viewer_redacted: false,
        data: {
          projects: [
            { project_id: 'proj-b', display_name: 'Beta', mode: 'observe', healthy: true, is_primary: false, target_root: '/secret/b', config_path: '/secret/b/cfg.toml' },
          ],
          total: 1,
          active_project_id: 'proj-b',
        },
        empty_state: null,
      },
    });
    const scopedViewer = filterProjectsResponseForScope(rawCoreProjects, ['proj-b'], true);
    expect(scopedViewer.ok).toBe(true);
    if (scopedViewer.ok) {
      expect(scopedViewer.body.viewer_redacted).toBe(true);
      expect((scopedViewer.body.data as { projects: unknown[] }).projects).toEqual([
        { project_id: 'proj-b', display_name: 'Beta', mode: 'observe', healthy: true, is_primary: false, target_root: null, config_path: null },
      ]);
    }
    const emptyIntersect = filterProjectsResponseForScope(rawCoreProjects, ['proj-z'], false);
    expect(emptyIntersect.ok).toBe(true);
    if (emptyIntersect.ok) {
      expect(emptyIntersect.body.empty_state).toEqual({ code: 'no_visible_projects' });
      expect((emptyIntersect.body.data as { active_project_id: unknown; total: number })).toMatchObject({
        active_project_id: null, total: 0,
      });
    }
    const legacyFlat = filterProjectsResponseForScope(
      { projects: [{ project_id: 'proj-a', target_root: '/secret' }, { project_id: 'proj-b', target_root: '/b' }] },
      ['proj-a'],
      true,
    );
    expect(legacyFlat).toEqual({
      ok: true,
      body: {
        projects: [{
          project_id: 'proj-a', display_name: 'proj-a', mode: 'observe',
          healthy: false, is_primary: false, target_root: null, config_path: null,
        }],
        viewer_redacted: true,
      },
    });
    expect(filterProjectsResponseForScope({ bad: true }, ['proj-a'], false).ok).toBe(false);

    // 3. /api/v1/turns (exact Core parity AFTER intentional omission of non-null owner actor_id)
    const rawTurns = {
      turns: [{
        turn_id: 't-1', project_id: 'proj-a', status: 'completed', mode: 'ask',
        created_at: 100, duration_ms: 42, exit_code: 0,
        prompt: 'TOP SECRET PROMPT', reply_text: 'TOP SECRET REPLY', actor_id: 'owner-secret-id',
      }],
      pending_approvals: [{
        turn_id: 't-2', project_id: 'proj-a', status: 'awaiting_approval', mode: 'work',
        approval_required: true, prompt: 'SECRET APPROVAL', approval_digest: 'sha256:secret',
      }],
      total_turns: 2,
      has_more: false,
      actor_id: 'owner-secret-actor',
      actor_verifiable: true,
      has_unreadable_turns: false,
      key_lookup: {
        k1: { turn_id: 't-1', project_id: 'proj-a', status: 'completed', prompt: 'SECRET' },
        k2: null,
        k3: 'unverifiable',
      },
      key_lookup_truncated: false,
      bridge: {
        running: true, active_turn_id: 't-2', processed_count: 7, executors_configured: true,
        cwd: '/secret/path', pid: 99999, token: 'Bearer secret',
      },
    };
    const turnsProj = projectResponseForViewer('/api/v1/turns', rawTurns);
    expect(turnsProj.ok).toBe(true);
    if (turnsProj.ok) {
      expect('actor_id' in turnsProj.body).toBe(false);
      expect(turnsProj.body).toEqual({
        turns: [{
          turn_id: 't-1', project_id: 'proj-a', status: 'completed', mode: 'ask',
          created_at: 100, duration_ms: 42, exit_code: 0, redacted: true,
        }],
        pending_approvals: [{
          turn_id: 't-2', project_id: 'proj-a', status: 'awaiting_approval', mode: 'work',
          approval_required: true, redacted: true,
        }],
        total_turns: 2,
        has_more: false,
        actor_verifiable: true,
        has_unreadable_turns: false,
        key_lookup: {
          k1: { turn_id: 't-1', project_id: 'proj-a', status: 'completed', redacted: true },
          k2: null,
          k3: 'unverifiable',
        },
        key_lookup_truncated: false,
        bridge: { running: true, active_turn_id: 't-2', processed_count: 7, executors_configured: true },
        viewer: true,
        redacted: true,
      });
    }
    expect(projectResponseForViewer('/api/v1/turns', { ...rawTurns, key_lookup: { bad: 'secret-string' } }).ok).toBe(false);

    // 4. /api/v1/inbox strict Bridge subset
    const inboxProj = projectResponseForViewer('/api/v1/inbox', {
      project_id: 'proj-a',
      dispatch_state: 'awaiting_owner',
      inbox_revision: 3,
      help_requests: [{ help_id: 'h-1', project_id: 'proj-a', status: 'open', title: 'Secret', question: 'Secret Q', created_at: 10 }],
      secret_internal: 'strip-me',
    });
    expect(inboxProj).toEqual({
      ok: true,
      body: {
        project_id: 'proj-a',
        dispatch_state: 'awaiting_owner',
        inbox_revision: 3,
        help_requests: [{
          help_id: 'h-1', project_id: 'proj-a', status: 'open',
          title: '待处理求助（访客只读摘要）', question: '', created_at: 10, redacted: true,
        }],
        viewer: true,
        redacted: true,
      },
    });

    // 5. sanitizeRestrictedErrorBody
    expect(sanitizeRestrictedErrorBody(403, { error: 'project_access_denied', detail: '/secret/root', stack: 'trace' }))
      .toEqual({ error: 'project_access_denied' });
    expect(sanitizeRestrictedErrorBody(500, { error: { code: 'internal_fail', message: 'secret' } }))
      .toEqual({ error: 'internal_fail' });
    expect(sanitizeRestrictedErrorBody(500, { raw: '<html>secret</html>' }))
      .toEqual({ error: 'http_500' });
  });

  it('enforces verified scope provenance in localClient and mobileFeedAdapter (fail-closed on unscoped /inbox & mismatched items)', async () => {
    let inboxBody: Record<string, unknown> = {
      dispatch_state: 'awaiting_owner', inbox_revision: 2, help_requests: [{ help_id: 'h1', status: 'open' }],
    };
    let turnsBody: Record<string, unknown> = {
      turns: [{ turn_id: 't1', project_id: 'proj-a', status: 'running', mode: 'ask' }],
      pending_approvals: [],
      total_turns: 1,
      has_more: false,
    };
    let feedStatus = 200;
    let feedBody: Record<string, unknown> = {
      schema: MOBILE_FEED_SCHEMA, host_id: 'h1', project_id: 'proj-a',
      dispatch_state: 'idle', inbox_revision: 2, pending_approvals: [], active_tasks: [], latest_cursor: 'ep:2',
    };
    const core = await startMockCore((req, res) => {
      res.writeHead(req.url?.startsWith('/api/v1/mobile/feed') ? feedStatus : 200, { 'Content-Type': 'application/json' });
      if (req.url?.startsWith('/api/v1/mobile/feed')) res.end(JSON.stringify(feedBody));
      else if (req.url?.startsWith('/api/v1/inbox')) res.end(JSON.stringify(inboxBody));
      else if (req.url?.startsWith('/api/v1/turns')) res.end(JSON.stringify(turnsBody));
      else res.end('{}');
      return true;
    });
    cleanups.push(() => new Promise<void>((r) => core.server.close(() => r())));
    const client = new LoopbackSynodxClient(core.url, { hostId: 'h1' });

    // Native /mobile/feed matching scope succeeds (even when supplementary /inbox is unscoped -> simply skips resolved_help_ids)
    const okFeed = await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p1', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    );
    expect(okFeed.status).toBe(200);

    // Native /mobile/feed mismatched project_id -> 403 project_scope_forbidden
    feedBody = { ...feedBody, project_id: 'proj-b' };
    expect(await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p2', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    )).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });

    // Direct /inbox without project_id (real Core behavior) -> fail-closed 403 for restricted device!
    expect(await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p3', method: 'GET', path: '/api/v1/inbox', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    )).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });

    // 404-fallback aggregate feed without inbox.project_id -> fail-closed 403!
    feedStatus = 404;
    expect(await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p4', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    )).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });

    // When inbox emits matching project_id, both direct /inbox and 404-fallback succeed!
    inboxBody = { ...inboxBody, project_id: 'proj-a' };
    expect((await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p5', method: 'GET', path: '/api/v1/inbox', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    )).status).toBe(200);
    expect((await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p6', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    )).status).toBe(200);

    // Direct /turns: missing item.project_id -> fail-closed 403; matching item.project_id -> 200
    expect((await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p7', method: 'GET', path: '/api/v1/turns', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    )).status).toBe(200);
    turnsBody = { ...turnsBody, turns: [{ turn_id: 't1', status: 'running' }] };
    expect(await client.executeRpc(
      { schema: RPC_SCHEMA, kind: 'req', req_id: 'p8', method: 'GET', path: '/api/v1/turns', query: { project: 'proj-a' } },
      'tok', { requiredProjectScope: 'proj-a' },
    )).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });
  });

  it('supports /remote/session, /remote/ticket/renew, Phase A->Dispatch->C mid-flight downgrade/scope/token changes, and access_updated', async () => {
    const dir = makeDir();
    const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    cleanups.push(() => relay.close());
    const core = await startMockCore((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url?.startsWith('/api/v1/projects')) {
        res.end(JSON.stringify({
          ok: true,
          schema: 'synodx-projects-list/2',
          revision: 1,
          project_scope: { mode: 'all', project_ids: ['proj-a', 'proj-b'], restricted: false },
          viewer_redacted: false,
          data: {
            projects: [
              { project_id: 'proj-a', display_name: 'A', mode: 'active', healthy: true, is_primary: true, target_root: '/a', config_path: '/a.toml' },
              { project_id: 'proj-b', display_name: 'B', mode: 'active', healthy: true, is_primary: false, target_root: '/b', config_path: '/b.toml' },
            ],
            total: 2,
            active_project_id: 'proj-a',
          },
          empty_state: null,
        }));
        return true;
      }
      if (req.url?.startsWith('/api/v1/mobile/feed')) {
        res.end(JSON.stringify({
          schema: MOBILE_FEED_SCHEMA, host_id: 'host-e2e', project_id: 'proj-a',
          dispatch_state: 'awaiting_owner', inbox_revision: 1,
          pending_approvals: [{ id: 'h1', kind: 'help_request', title: 'Secret', summary: 'Sensitive', status: 'open', expected_revision: 1 }],
          active_tasks: [], latest_cursor: 'ep:1',
        }));
        return true;
      }
      res.end(JSON.stringify({ ok: true }));
      return true;
    });
    cleanups.push(() => new Promise<void>((r) => core.server.close(() => r())));

    const store = await HostBridgeStore.open(dir, 'host-e2e');
    const keys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-m', deviceToken: 'tok-v1', clientPublicKey: keys.publicKey,
      role: 'owner', allowedProjects: ['proj-a', 'proj-b'],
    });
    let phaseCHook: ((rpc: RpcRequestEnvelope) => Promise<void>) | undefined;
    const bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl,
      relayHostSecret: HOST_SECRET,
      relayTicketSecret: TICKET_SECRET,
      localSynodxUrl: core.url,
      store,
      beforePhaseCHook: async (rpc) => { await phaseCHook?.(rpc); },
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();

    const client = await connectE2eeClient(bound.wsUrl, store, 'dev-m', 'owner', keys);
    cleanups.push(() => { if (client.ws.readyState !== WebSocket.CLOSED) client.ws.terminate(); });

    // 1. GET /api/v1/remote/session
    const sess = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 's1', method: 'GET', path: REMOTE_SESSION_PATH,
    });
    expect(sess.status).toBe(200);
    expect(sess.body as RemoteSessionInfoResponse).toMatchObject({
      ok: true, host_id: 'host-e2e', device_id: 'dev-m', role: 'owner',
      allowed_projects: ['proj-a', 'proj-b'], key_epoch: 1, host_key_epoch: 1, ticket_renewal_enabled: true,
    });

    // 2. POST /api/v1/remote/ticket/renew (strict 400 on bad TTL + valid 200)
    expect(await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r-bad', method: 'POST',
      path: REMOTE_TICKET_RENEW_PATH, body: { requested_ttl_sec: 10 },
    })).toMatchObject({ status: 400, body: { error: 'invalid_requested_ttl_sec' } });

    const renewed = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r-ok', method: 'POST',
      path: REMOTE_TICKET_RENEW_PATH, body: { requested_ttl_sec: 3600 },
    });
    expect(renewed.status).toBe(200);
    const renewBody = renewed.body as RemoteTicketRenewResponse;
    expect(renewBody).toMatchObject({
      ok: true, host_id: 'host-e2e', device_id: 'dev-m', role: 'owner',
      allowed_projects: ['proj-a', 'proj-b'], key_epoch: 1, issued_ttl_sec: 3600,
    });
    const verifiedTicket = await verifyRelayTicket(TICKET_SECRET, renewBody.relay_ticket);
    expect(verifiedTicket.key_epoch).toBe(1);
    expect(verifiedTicket.iat).toBeTypeOf('number');

    // 3. Deny-by-default unknown route -> 403 rpc_route_not_allowed
    expect(await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'unk', method: 'GET', path: '/api/v1/admin/secret',
    })).toMatchObject({ status: 403, body: { error: 'rpc_route_not_allowed' } });

    // 4. Mid-flight Phase C: allowedProjects narrowed from [proj-a, proj-b] -> [proj-b] during GET /projects
    phaseCHook = async () => {
      phaseCHook = undefined;
      await store.updateDeviceAccessAsync('dev-m', { allowedProjects: ['proj-b'] });
    };
    const projRes = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'proj-narrow', method: 'GET', path: '/api/v1/projects',
    });
    expect(projRes.status).toBe(200);
    expect((projRes.body as { data: { projects: Array<{ project_id: string }> } }).data.projects.map((p) => p.project_id))
      .toEqual(['proj-b']);
    const accessEvt = await client.collector.next();
    expect(accessEvt.event_type).toBe('access_updated');
    expect(accessEvt.payload as unknown as AccessUpdatedEventPayload).toMatchObject({
      role: 'owner', allowed_projects: ['proj-b'],
    });

    // 5. Mid-flight Phase C: owner -> viewer downgrade during GET /mobile/feed (after restoring proj-a)
    await store.updateDeviceAccessAsync('dev-m', { allowedProjects: ['proj-a'] });
    phaseCHook = async () => {
      phaseCHook = undefined;
      await store.updateDeviceAccessAsync('dev-m', { role: 'viewer' });
    };
    const feedRes = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'feed-dg', method: 'GET',
      path: '/api/v1/mobile/feed', query: { project: 'proj-a' },
    });
    expect(feedRes.status).toBe(200);
    expect(feedRes.body).toMatchObject({ viewer: true, redacted: true });
    expect((feedRes.body as { pending_approvals: Array<{ summary: string }> }).pending_approvals[0]?.summary).toBe('');

    // 6. Mid-flight Phase C: deviceToken change -> 409 on Core RPC, regeneration on /remote/session
    await store.updateDeviceAccessAsync('dev-m', { role: 'owner' });
    phaseCHook = async () => {
      phaseCHook = undefined;
      await store.updateDeviceAccessAsync('dev-m', { deviceToken: 'tok-v2' });
    };
    const tokChangedRes = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'tok-chg', method: 'GET',
      path: '/api/v1/mobile/feed', query: { project: 'proj-a' },
    });
    expect(tokChangedRes).toMatchObject({ status: 409, body: { error: 'device_credential_rotated_retry' } });

    // /remote/session regenerates on mid-flight role change
    phaseCHook = async () => {
      phaseCHook = undefined;
      await store.updateDeviceAccessAsync('dev-m', { role: 'operator' });
    };
    const regenSess = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'sess-regen', method: 'GET', path: REMOTE_SESSION_PATH,
    });
    expect(regenSess.status).toBe(200);
    expect(regenSess.body).toMatchObject({ role: 'operator', ok: true });
  });

  it('scopes SSE/event fan-out and WebPush subscriptions by allowedProjects and purges pendingWebPushPurges', async () => {
    const dir = makeDir();
    const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    cleanups.push(() => relay.close());
    const store = await HostBridgeStore.open(dir, 'host-scope');
    const keysA = await generateX25519KeyPair();
    const keysB = await generateX25519KeyPair();
    const keysAll = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-a', deviceToken: 'tok-a', clientPublicKey: keysA.publicKey, role: 'operator', allowedProjects: ['proj-a'] });
    store.registerDevice({ deviceId: 'dev-b', deviceToken: 'tok-b', clientPublicKey: keysB.publicKey, role: 'viewer', allowedProjects: ['proj-b'] });
    store.registerDevice({ deviceId: 'dev-all', deviceToken: 'tok-all', clientPublicKey: keysAll.publicKey, role: 'owner' });

    const coordinator = new WebPushSubscriptionCoordinator(dir);
    const monitor = new AuthoritativeHostStateMonitor({
      stateFilePath: store.stateFilePath, expectedHostId: 'host-scope', initialState: store.snapshot(),
    });
    const readAuth = () => monitor.read();
    const ua = makeUaKeys();
    await coordinator.upsertSubscription(
      { deviceId: 'dev-a', clientPublicKey: keysA.publicKey, keyEpoch: 1 },
      { endpoint: 'http://127.0.0.1/push/a', keys: ua },
      readAuth,
    );
    await coordinator.upsertSubscription(
      { deviceId: 'dev-b', clientPublicKey: keysB.publicKey, keyEpoch: 1 },
      { endpoint: 'http://127.0.0.1/push/b', keys: ua },
      readAuth,
    );
    await coordinator.upsertSubscription(
      { deviceId: 'dev-all', clientPublicKey: keysAll.publicKey, keyEpoch: 1 },
      { endpoint: 'http://127.0.0.1/push/all', keys: ua },
      readAuth,
    );

    // WebPush scope filtering: missing scope_project_id -> ONLY unrestricted device!
    const unscopedSubs = await coordinator.listActiveSubscriptions(readAuth, {
      severity: 'action_required', project_id: 'unknown-project', title: 'T', summary: 'S',
      action_kind: 'help_request', target_id: 'h1', deep_link_fragment: '#/approvals/h1',
    });
    expect(unscopedSubs.map((s) => s.deviceId)).toEqual(['dev-all']);

    // Scoped to proj-a -> dev-a + dev-all (NOT dev-b)
    const scopedASubs = await coordinator.listActiveSubscriptions(readAuth, {
      severity: 'action_required', project_id: 'proj-a', scope_project_id: 'proj-a', title: 'T', summary: 'S',
      action_kind: 'help_request', target_id: 'h1', deep_link_fragment: '#/approvals/h1',
    });
    expect(scopedASubs.map((s) => s.deviceId).sort()).toEqual(['dev-a', 'dev-all']);

    // Rotate dev-a -> records pendingWebPushPurges['dev-a'] = 1 -> reconcilePendingPurges removes epoch-1 sub & clears pending map
    await store.rotateDeviceKeyEpochAsync('dev-a');
    expect(store.pendingWebPushPurges['dev-a']).toBe(1);
    const purged = await coordinator.reconcilePendingPurges(store, readAuth);
    expect(purged).toEqual({ purged: 1, cleared: 1, pending: 0, failed: 0 });
    expect(store.pendingWebPushPurges['dev-a']).toBeUndefined();

    // Realtime broadcastEvent scoping & viewer redaction
    const bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: 'http://127.0.0.1:8765', store,
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();
    const clientB = await connectE2eeClient(bound.wsUrl, store, 'dev-b', 'viewer', keysB);
    const clientAll = await connectE2eeClient(bound.wsUrl, store, 'dev-all', 'owner', keysAll);
    cleanups.push(() => { clientB.ws.terminate(); clientAll.ws.terminate(); });

    // Unscoped event -> dev-all receives, restricted dev-b does NOT
    const allEvtP = clientAll.collector.next();
    await bridge.broadcastEvent({ cursor_id: 'c1', event_type: 'delta', state_revision: '1', payload: { secret: 'x' } });
    expect((await allEvtP).cursor_id).toBe('c1');
    await new Promise((r) => setTimeout(r, 40));
    expect(clientB.collector.drain()).toHaveLength(0);

    // Event scoped to proj-b -> viewer dev-b receives with redacted payload
    const bEvtP = clientB.collector.next();
    await bridge.broadcastEvent(
      { cursor_id: 'c2', event_type: 'turn_awaiting_approval', state_revision: '2', payload: { project_id: 'proj-b', prompt: 'SECRET' } },
      undefined,
      { scopeProjectId: 'proj-b' },
    );
    const bEvt = await bEvtP;
    expect(bEvt.payload).toEqual({ project_id: 'proj-b', redacted: true });
  });

  it('CLI commands support pair --allowed-projects, update-device, rotate-host-key (+rotation_proof & preflight abort), and rotate-device-key (+preflight abort)', async () => {
    const dir = makeDir();
    const devKeys = await generateX25519KeyPair();
    const devKeys2 = await generateX25519KeyPair();
    const env: NodeJS.ProcessEnv = {
      BRIDGE_STATE_DIR: dir,
      RELAY_WS_URL: 'wss://relay.example.test/ws',
      PWA_BASE_URL: 'https://pwa.example.test/app',
      RELAY_TICKET_SECRET: TICKET_SECRET,
      SYNODX_DEVICE_TOKEN: 'tok-cli-1',
    };

    // 1. pair --allowed-projects
    const pairRes = await runBridgeCliCommand([
      'pair', '--device-id', 'dev-cli', '--client-pubkey', devKeys.publicKey,
      '--role', 'operator', '--allowed-projects', 'proj-b,proj-a', '--state-dir', dir, '--host-id', 'host-cli',
    ], env);
    expect(pairRes.exitCode).toBe(0);
    const pairOut = JSON.parse(pairRes.stdout) as Record<string, unknown>;
    expect(pairOut).toMatchObject({
      ok: true, host_id: 'host-cli', device_id: 'dev-cli', role: 'operator',
      allowed_projects: ['proj-a', 'proj-b'], key_epoch: 1, host_key_epoch: 1,
    });

    // 2. update-device (--role, --allowed-projects, --clear-allowed-projects, conflict rejection)
    const badConflict = await runBridgeCliCommand([
      'update-device', '--device-id', 'dev-cli', '--allowed-projects', 'proj-a', '--clear-allowed-projects', '--state-dir', dir,
    ], env);
    expect(badConflict.exitCode).toBe(1);
    const upd1 = await runBridgeCliCommand([
      'update-device', '--device-id', 'dev-cli', '--role', 'viewer', '--allowed-projects', 'proj-a', '--state-dir', dir,
    ], env);
    expect(upd1.exitCode).toBe(0);
    expect(JSON.parse(upd1.stdout)).toMatchObject({ ok: true, role: 'viewer', allowed_projects: ['proj-a'], changed: true });

    const upd2 = await runBridgeCliCommand([
      'update-device', '--device-id', 'dev-cli', '--clear-allowed-projects', '--state-dir', dir,
    ], env);
    expect(upd2.exitCode).toBe(0);
    expect(JSON.parse(upd2.stdout)).toMatchObject({ ok: true, allowed_projects: null, changed: true });

    // 3. rotate-host-key preflight failure BEFORE commit leaves bridge-state.json untouched!
    const stateFile = path.join(dir, 'bridge-state.json');
    const bytesBeforeFail = readFileSync(stateFile, 'utf-8');
    const failHostRot = await runBridgeCliCommand(['rotate-host-key', '--state-dir', dir], {
      ...env, RELAY_TICKET_SECRET: 'short',
    });
    expect(failHostRot.exitCode).toBe(1);
    expect(readFileSync(stateFile, 'utf-8')).toBe(bytesBeforeFail);

    // 4. rotate-host-key keep-devices emits verified rotation_proof + bumps hostKeyEpoch & device keyEpoch!
    const rotHost = await runBridgeCliCommand(['rotate-host-key', '--state-dir', dir], env);
    expect(rotHost.exitCode).toBe(0);
    const rotHostOut = JSON.parse(rotHost.stdout) as {
      ok: boolean; previous_host_pubkey: string; host_pubkey: string;
      previous_host_key_epoch: number; host_key_epoch: number;
      rotated_devices: string[]; bundles: Array<{ device_id: string; key_epoch: number; pairing_fragment: string }>;
    };
    expect(rotHostOut.ok).toBe(true);
    expect(rotHostOut.previous_host_key_epoch).toBe(1);
    expect(rotHostOut.host_key_epoch).toBe(2);
    expect(rotHostOut.rotated_devices).toEqual(['dev-cli']);
    expect(rotHostOut.bundles).toHaveLength(1);
    const parsedRotBundle = parsePairingInput(rotHostOut.bundles[0]!.pairing_fragment);
    expect(parsedRotBundle.ok).toBe(true);
    if (parsedRotBundle.ok) {
      expect(await verifyHostRotationProof({
        clientPrivateKeyPkcs8: devKeys.privateKeyPkcs8,
        previousHostPubkey: rotHostOut.previous_host_pubkey,
        bundle: parsedRotBundle.bundle,
      })).toBe(true);
    }

    // 5. rotate-device-key preflight failure BEFORE commit leaves bridge-state.json untouched!
    const bytesBeforeDevRot = readFileSync(stateFile, 'utf-8');
    const failDevRot = await runBridgeCliCommand([
      'rotate-device-key', '--device-id', 'dev-cli', '--relay-ws-url', 'http://bad-scheme', '--state-dir', dir,
    ], env);
    expect(failDevRot.exitCode).toBe(1);
    expect(readFileSync(stateFile, 'utf-8')).toBe(bytesBeforeDevRot);

    // 6. rotate-device-key epoch_advance & client_key_replace
    const advRes = await runBridgeCliCommand([
      'rotate-device-key', '--device-id', 'dev-cli', '--state-dir', dir,
    ], env);
    expect(advRes.exitCode).toBe(0);
    expect(JSON.parse(advRes.stdout)).toMatchObject({
      ok: true, mode: 'epoch_advance', previous_key_epoch: 2, key_epoch: 3,
    });

    const repRes = await runBridgeCliCommand([
      'rotate-device-key', '--device-id', 'dev-cli', '--client-pubkey', devKeys2.publicKey, '--state-dir', dir,
    ], env);
    expect(repRes.exitCode).toBe(0);
    expect(JSON.parse(repRes.stdout)).toMatchObject({
      ok: true, mode: 'client_key_replace', previous_key_epoch: 3, key_epoch: 4, client_pubkey: devKeys2.publicKey,
    });

    // 7. rotate-host-key --revoke-all requires no RELAY_TICKET_SECRET and revokes all devices
    const revokeAllRes = await runBridgeCliCommand([
      'rotate-host-key', '--revoke-all', '--state-dir', dir,
    ], { BRIDGE_STATE_DIR: dir });
    expect(revokeAllRes.exitCode).toBe(0);
    expect(JSON.parse(revokeAllRes.stdout)).toMatchObject({
      ok: true, host_key_epoch: 3, revoked_all: true, revoked_devices: ['dev-cli'], bundles: [],
    });
  });

  it('WeComCallbackHandler survives host key rotation via AuthoritativeHostStateMonitor and enforces allowedProjects', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-wc-rot');
    const devKeys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-wc', deviceToken: 'tok-wc', clientPublicKey: devKeys.publicKey,
      role: 'owner', allowedProjects: ['proj-allowed'],
    });
    const token = 'wecom-token-s7';
    const aesKey = Buffer.alloc(32, 7).toString('base64').replace(/=+$/, '');
    const corpId = 'ww-s7-corp';
    const rpcs: RpcRequestEnvelope[] = [];
    const handler = new WeComCallbackHandler({
      token,
      encodingAesKey: aesKey,
      corpId,
      hostId: 'host-wc-rot',
      hostPublicKey: store.hostPublicKey,
      stateFilePath: store.stateFilePath,
      localClient: {
        async executeRpc(req) {
          rpcs.push(req);
          return { schema: RPC_SCHEMA, kind: 'res', req_id: req.req_id, status: 200, body: { ok: true } };
        },
      },
      bindings: [{ userId: 'u-wc', deviceId: 'dev-wc', role: 'owner' }],
      nowMs: () => 1_700_000_000_000,
    });

    // Rotate host key BEFORE any callback arrives -> monitor accepts hostKeyEpoch 2!
    await store.rotateHostKeyAsync();

    const buildReq = (eventId: string, projectId: string): WeComCallbackReqFrame => {
      const eventKey = encodeWeComActionKey({
        hostId: 'host-wc-rot', projectId, targetId: 'h-1', decision: 'approve', expectedRevision: 1,
      });
      const xml = `<xml><ToUserName><![CDATA[${corpId}]]></ToUserName><FromUserName><![CDATA[u-wc]]></FromUserName><CreateTime>1700000000</CreateTime><MsgType><![CDATA[event]]></MsgType><Event><![CDATA[template_card_event]]></Event><EventKey><![CDATA[${eventKey}]]></EventKey><TaskId><![CDATA[${eventId}]]></TaskId><AgentID>1000002</AgentID></xml>`;
      const encrypted = encryptWeComMessage(aesKey, corpId, xml);
      const msgSignature = createHash('sha1').update([token, '1700000000', 'n1', encrypted].sort().join(''), 'utf8').digest('hex');
      return {
        type: 'wecom_callback_req',
        callback_id: `cb-${eventId}`,
        remaining_ms: 2000,
        method: 'POST',
        query: { msg_signature: msgSignature, timestamp: '1700000000', nonce: 'n1' },
        raw_body: `<xml><Encrypt><![CDATA[${encrypted}]]></Encrypt></xml>`,
      };
    };

    // Allowed project succeeds AFTER host key rotation
    const okRes = await handler.handleRequest(buildReq('task-ok', 'proj-allowed'));
    expect(okRes.status).toBe(200);
    expect(rpcs).toHaveLength(1);

    // Disallowed project returns 403 forbidden with zero Core RPCs
    const deniedRes = await handler.handleRequest(buildReq('task-deny', 'proj-other'));
    expect(deniedRes.status).toBe(403);
    expect(rpcs).toHaveLength(1);
  });
});


describe('WP-S7-3 R2 regressions (R2-01..R2-08)', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    for (const fn of cleanups.splice(0).reverse()) {
      await fn();
    }
  });

  function makeDir(prefix = 'synodx-s7-r2-'): string {
    const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
    cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
    return dir;
  }

  function makeUaKeys() {
    const ecdh = createECDH('prime256v1');
    ecdh.generateKeys();
    return {
      p256dh: toBase64Url(ecdh.getPublicKey()),
      auth: toBase64Url(randomBytes(16)),
    };
  }

  async function startMultiSessionFakeRelay() {
    const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    await new Promise<void>((r) => wss.once('listening', () => r()));
    cleanups.push(() => new Promise<void>((r) => wss.close(() => r())));
    const fromHost: Array<Record<string, unknown>> = [];
    const waiters: Array<(msg: Record<string, unknown>) => void> = [];
    const hostSockets: WebSocket[] = [];
    const sessionWaiters: Array<(ws: WebSocket) => void> = [];
    wss.on('connection', (ws) => {
      hostSockets.push(ws);
      const sw = sessionWaiters.shift();
      if (sw) sw(ws);
      ws.send(JSON.stringify({
        type: 'welcome', role: 'host', host_id: 'host-r2',
        host_online: true, max_frame_bytes: 262144, server_time: Date.now(),
      }));
      ws.on('message', (data) => {
        const msg = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
        if (msg.type === 'ping') return;
        const w = waiters.shift();
        if (w) w(msg);
        else fromHost.push(msg);
      });
    });
    const port = (wss.address() as AddressInfo).port;
    return {
      wsUrl: `ws://127.0.0.1:${port}`,
      waitNextHostSocket: (idx: number): Promise<WebSocket> => {
        if (hostSockets[idx]) return Promise.resolve(hostSockets[idx]!);
        return new Promise((resolve) => sessionWaiters.push(resolve));
      },
      sendToLatestHost: (frame: Record<string, unknown>) => {
        hostSockets[hostSockets.length - 1]?.send(JSON.stringify(frame));
      },
      closeLatestHost: () => {
        hostSockets[hostSockets.length - 1]?.close();
      },
      nextFromHost: (): Promise<Record<string, unknown>> => {
        const queued = fromHost.shift();
        if (queued) return Promise.resolve(queued);
        return new Promise((resolve) => waiters.push(resolve));
      },
      drainFromHost: () => fromHost.splice(0),
    };
  }

  it('R2-01: pendingChannelResets clears ONLY on matching reset_id ACK or higher-epoch E2EE frame (never on missing reset_id ACK or re-pair)', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-r2');
    const keys1 = await generateX25519KeyPair();
    const keys2 = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys1.publicKey, role: 'owner' });
    const rot = await store.rotateDeviceKeyEpochAsync('dev-1');
    const resetId = rot.pendingReset.resetId;
    expect(store.pendingChannelResets['dev-1']?.resetId).toBe(resetId);

    // Re-pairing dev-1 to epoch 3 MUST NOT delete the pending channel reset!
    const repaired = await store.registerDeviceAsync({
      deviceId: 'dev-1', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner',
    });
    expect(repaired.keyEpoch).toBe(3);
    expect(store.pendingChannelResets['dev-1']?.resetId).toBe(resetId);

    const fakeRelay = await startMultiSessionFakeRelay();
    const bridge = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      store: await HostBridgeStore.openExisting(dir, 'host-r2'),
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();
    await fakeRelay.waitNextHostSocket(0);
    expect((await fakeRelay.nextFromHost()).type).toBe('revoke_channel');
    // Let initial async WebPush purge settle before asserting revision stability on ignored ACKs.
    await waitFor(() => store.pendingWebPushPurges['dev-1'] === undefined);

    // ACK without reset_id -> MUST NOT clear pending reset or bump revision
    const revBeforeNoIdAck = store.snapshot().revision!;
    fakeRelay.sendToLatestHost({ type: 'revoke_channel_ack', host_id: 'host-r2', channel_id: 'dev-1' });
    await new Promise((r) => setTimeout(r, 40));
    expect(store.pendingChannelResets['dev-1']?.resetId).toBe(resetId);
    expect(store.snapshot().revision).toBe(revBeforeNoIdAck);

    // ACK with wrong reset_id -> MUST NOT clear
    fakeRelay.sendToLatestHost({ type: 'revoke_channel_ack', host_id: 'host-r2', channel_id: 'dev-1', reset_id: 'wrong-id' });
    await new Promise((r) => setTimeout(r, 40));
    expect(store.pendingChannelResets['dev-1']?.resetId).toBe(resetId);
    expect(store.snapshot().revision).toBe(revBeforeNoIdAck);

    // ACK with exact matching reset_id -> clears AND bumps revision!
    fakeRelay.sendToLatestHost({ type: 'revoke_channel_ack', host_id: 'host-r2', channel_id: 'dev-1', reset_id: resetId });
    await waitFor(() => store.pendingChannelResets['dev-1'] === undefined);
    expect(store.snapshot().revision).toBe(revBeforeNoIdAck + 1);

    // Rotate again to epoch 4 -> let WebPush purge settle -> open authenticated epoch-4 E2EE frame -> clears AND bumps revision!
    await store.rotateDeviceKeyEpochAsync('dev-1');
    await bridge.reconcileState();
    await waitFor(() => store.pendingWebPushPurges['dev-1'] === undefined);
    const revBeforeFrame = store.snapshot().revision!;
    expect(store.pendingChannelResets['dev-1']?.upToKeyEpoch).toBe(3);
    const clientE2ee = await deriveE2eeSession({
      hostId: 'host-r2', channelId: 'dev-1', role: 'client',
      localPrivateKeyPkcs8: keys2.privateKeyPkcs8, peerPublicKey: store.hostPublicKey, keyEpoch: 4,
    });
    fakeRelay.sendToLatestHost((await clientE2ee.seal({
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-01-e4', method: 'GET', path: REMOTE_SESSION_PATH,
    })) as unknown as Record<string, unknown>);
    await waitFor(() => store.pendingChannelResets['dev-1'] === undefined);
    expect(store.snapshot().revision).toBe(revBeforeFrame + 1);
  });

  it('R2-02: non-200 2xx statuses (201/202/204) enforce scope provenance, /projects filter, and viewer projection fail-closed', async () => {
    let projectsStatus = 201;
    let projectsBody: unknown = {
      ok: true,
      schema: 'synodx-projects-list/2',
      revision: 1,
      project_scope: { mode: 'all', project_ids: ['proj-a', 'proj-b'], restricted: false },
      viewer_redacted: false,
      data: {
        projects: [
          { project_id: 'proj-a', display_name: 'A', mode: 'active', healthy: true, is_primary: true, target_root: '/secret/a', config_path: '/a.toml' },
          { project_id: 'proj-b', display_name: 'B', mode: 'active', healthy: true, is_primary: false, target_root: '/secret/b', config_path: '/b.toml' },
        ],
        total: 2,
        active_project_id: 'proj-a',
      },
      empty_state: null,
    };
    let feedStatus = 202;
    let feedBody: unknown = {
      schema: MOBILE_FEED_SCHEMA, host_id: 'host-2xx', project_id: 'proj-a',
      dispatch_state: 'idle', inbox_revision: 1,
      pending_approvals: [{ id: 'h1', kind: 'help_request', title: 'Secret', summary: 'Leak', status: 'open', expected_revision: 1 }],
      active_tasks: [], latest_cursor: 'ep:1',
    };
    let turnsStatus = 204;
    let turnsBody: unknown = null;
    const core = await startMockCore((req, res) => {
      if (req.url?.startsWith('/api/v1/projects')) {
        res.writeHead(projectsStatus, { 'Content-Type': 'application/json' });
        res.end(projectsBody === null ? '' : JSON.stringify(projectsBody));
        return true;
      }
      if (req.url?.startsWith('/api/v1/mobile/feed')) {
        res.writeHead(feedStatus, { 'Content-Type': 'application/json' });
        res.end(feedBody === null ? '' : JSON.stringify(feedBody));
        return true;
      }
      if (req.url?.startsWith('/api/v1/turns')) {
        res.writeHead(turnsStatus, { 'Content-Type': 'application/json' });
        res.end(turnsBody === null ? '' : JSON.stringify(turnsBody));
        return true;
      }
      return false;
    });
    cleanups.push(() => new Promise<void>((r) => core.server.close(() => r())));

    const dir = makeDir();
    const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    cleanups.push(() => relay.close());
    const store = await HostBridgeStore.open(dir, 'host-2xx');
    const viewerKeys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-v', deviceToken: 'tok-v', clientPublicKey: viewerKeys.publicKey,
      role: 'viewer', allowedProjects: ['proj-a'],
    });
    const bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET, localSynodxUrl: core.url, store,
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();
    const client = await connectE2eeClient(bound.wsUrl, store, 'dev-v', 'viewer', viewerKeys);
    cleanups.push(() => client.ws.terminate());

    // 201 on /projects -> filtered & viewer-redacted!
    const p201 = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-p201', method: 'GET', path: '/api/v1/projects',
    });
    expect(p201.status).toBe(201);
    expect((p201.body as { viewer_redacted: boolean; data: { projects: Array<{ project_id: string; target_root: unknown }> } }))
      .toMatchObject({ viewer_redacted: true });
    expect((p201.body as { data: { projects: Array<{ project_id: string; target_root: unknown }> } }).data.projects)
      .toEqual([{ project_id: 'proj-a', display_name: 'A', mode: 'active', healthy: true, is_primary: true, target_root: null, config_path: null }]);

    // 202 on /mobile/feed -> scoped & viewer-projected!
    const f202 = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-f202', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'proj-a' },
    });
    expect(f202.status).toBe(202);
    expect(f202.body).toMatchObject({ viewer: true, redacted: true });

    // 202 on /mobile/feed with wrong project_id -> fail-closed 403 project_scope_forbidden!
    feedBody = { ...(feedBody as Record<string, unknown>), project_id: 'proj-b' };
    expect(await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-f202-bad', method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'proj-a' },
    })).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });

    // 204 null body on /turns (restricted viewer) -> fail-closed 403 project_scope_forbidden (provenance fails on null)!
    expect(await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-t204', method: 'GET', path: '/api/v1/turns', query: { project: 'proj-a' },
    })).toMatchObject({ status: 403, body: { error: 'project_scope_forbidden' } });

    // 204 null body on /projects for unrestricted viewer -> fail-closed 502 viewer_projection_failed!
    await store.updateDeviceAccessAsync('dev-v', { clearAllowedProjects: true });
    projectsStatus = 204;
    projectsBody = null;
    expect(await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-p204', method: 'GET', path: '/api/v1/projects',
    })).toMatchObject({ status: 502, body: { error: 'viewer_projection_failed' } });
  });

  it('R2-03: createBridgeDaemonFromEnv shares the exact single AuthoritativeHostStateMonitor across bridge, WeCom, and BOTH env and explicit Feishu configs', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-mon-share');
    const localClient = new LoopbackSynodxClient('http://127.0.0.1:8765');
    const aesKey = Buffer.alloc(32, 9).toString('base64').replace(/=+$/, '');
    const env: NodeJS.ProcessEnv = {
      FEISHU_APP_ID: 'cli_a',
      FEISHU_APP_SECRET: 'sec_a',
      FEISHU_OPENID_BINDINGS_JSON: JSON.stringify([{ openId: 'ou_1', deviceId: 'dev-1', role: 'owner' }]),
      WECOM_CORP_ID: 'ww-corp',
      WECOM_CALLBACK_TOKEN: 'wc-tok',
      WECOM_ENCODING_AES_KEY: aesKey,
      WECOM_USERID_BINDINGS_JSON: JSON.stringify([{ userId: 'u1', deviceId: 'dev-1', role: 'owner' }]),
    };

    // 1. Default env Feishu path
    const daemonEnv = await createBridgeDaemonFromEnv({
      env,
      stateDir: dir,
      explicitHostId: 'host-mon-share',
      localSynodxUrl: 'http://127.0.0.1:8765',
      relayWsUrl: 'ws://127.0.0.1:9/ws',
      relayHostSecret: HOST_SECRET,
    });
    expect(daemonEnv.bridge.authoritativeStateMonitor).toBe(daemonEnv.stateMonitor);
    expect(daemonEnv.feishuLongConn?.authoritativeStateMonitor).toBe(daemonEnv.stateMonitor);
    expect(daemonEnv.wecomCallbackHandler?.authoritativeStateMonitor).toBe(daemonEnv.stateMonitor);

    // 2. Explicit feishuLongConnOptions path MUST override even a foreign stateMonitor with the daemon's single shared monitor!
    const foreignMonitor = new AuthoritativeHostStateMonitor({
      stateFilePath: store.stateFilePath,
      expectedHostId: store.hostId,
      initialState: store.snapshot(),
    });
    const daemonExplicit = await createBridgeDaemonFromEnv({
      env: {},
      stateDir: dir,
      explicitHostId: 'host-mon-share',
      localSynodxUrl: 'http://127.0.0.1:8765',
      relayWsUrl: 'ws://127.0.0.1:9/ws',
      relayHostSecret: HOST_SECRET,
      feishuLongConnOptions: {
        appId: 'cli_exp',
        appSecret: 'sec_exp',
        hostId: store.hostId,
        hostPublicKey: store.hostPublicKey,
        stateFilePath: store.stateFilePath,
        localClient,
        bindings: [{ openId: 'ou_2', deviceId: 'dev-1', role: 'owner' }],
        stateMonitor: foreignMonitor,
      },
    });
    expect(daemonExplicit.bridge.authoritativeStateMonitor).toBe(daemonExplicit.stateMonitor);
    expect(daemonExplicit.feishuLongConn?.authoritativeStateMonitor).toBe(daemonExplicit.bridge.authoritativeStateMonitor);
    expect(daemonExplicit.feishuLongConn?.authoritativeStateMonitor).not.toBe(foreignMonitor);
  });

  it('R2-04: unackedResetAttempts is capped at 3 across a single WS session (even with duplicate welcome frames) and resets only on reconnect', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-r2');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys.publicKey, role: 'owner' });
    await store.rotateDeviceKeyEpochAsync('dev-1');

    const fakeRelay = await startMultiSessionFakeRelay();
    const bridge = new HostOutboundBridge({
      relayWsUrl: fakeRelay.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      initialBackoffMs: 25,
      maxBackoffMs: 50,
      store: await HostBridgeStore.openExisting(dir, 'host-r2'),
    });
    cleanups.push(() => bridge.stop());
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      await bridge.start();
      await fakeRelay.waitNextHostSocket(0);
      expect((await fakeRelay.nextFromHost()).type).toBe('revoke_channel'); // attempt 1 (welcome)
      await bridge.reconcileState(); // attempt 2
      expect((await fakeRelay.nextFromHost()).type).toBe('revoke_channel');
      // Duplicate welcome inside the SAME WS session MUST NOT reset the 3-attempt counter!
      fakeRelay.sendToLatestHost({
        type: 'welcome', role: 'host', host_id: 'host-r2',
        host_online: true, max_frame_bytes: 262144, server_time: Date.now(),
      });
      expect((await fakeRelay.nextFromHost()).type).toBe('revoke_channel'); // attempt 3 (cap reached!)
      // Subsequent welcome or reconcile in same session emits ZERO additional revoke_channel frames
      fakeRelay.sendToLatestHost({
        type: 'welcome', role: 'host', host_id: 'host-r2',
        host_online: true, max_frame_bytes: 262144, server_time: Date.now(),
      });
      await bridge.reconcileState();
      await new Promise((r) => setTimeout(r, 40));
      expect(fakeRelay.drainFromHost().filter((m) => m.type === 'revoke_channel')).toHaveLength(0);

      // Reconnecting (new WS session) resets the counter and flushes again!
      fakeRelay.closeLatestHost();
      await fakeRelay.waitNextHostSocket(1);
      expect((await fakeRelay.nextFromHost()).type).toBe('revoke_channel');
    } finally {
      warnSpy.mockRestore();
    }
  });

  it('R2-05: WebPush cleanup receipt accurately distinguishes cleared vs superseded (pending: true) vs failed (ok: false, pending: true)', async () => {
    const dir = makeDir();
    const store = await HostBridgeStore.open(dir, 'host-wp-rec');
    const keys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-1', deviceToken: 'tok-1', clientPublicKey: keys.publicKey, role: 'owner' });
    const coordinator = new WebPushSubscriptionCoordinator(dir);
    const monitor = new AuthoritativeHostStateMonitor({
      stateFilePath: store.stateFilePath, expectedHostId: 'host-wp-rec', initialState: store.snapshot(),
    });
    const ua = makeUaKeys();
    await coordinator.upsertSubscription(
      { deviceId: 'dev-1', clientPublicKey: keys.publicKey, keyEpoch: 1 },
      { endpoint: 'http://127.0.0.1/push/r2-05', keys: ua },
      () => monitor.read(),
    );

    // Case 1: CLI revoke cleared cleanly -> webpush_cleanup_ok: true, no webpush_cleanup_pending
    const cliCleared = await runBridgeCliCommand(['revoke', '--device-id', 'dev-1', '--state-dir', dir], {});
    expect(cliCleared.exitCode).toBe(0);
    expect(JSON.parse(cliCleared.stdout)).toMatchObject({
      ok: true, revoked: true, webpush_cleanup_ok: true,
    });
    expect(JSON.parse(cliCleared.stdout).webpush_cleanup_pending).toBeUndefined();

    // Case 2: CLI revoke superseded by newer pendingWebPushPurges -> webpush_cleanup_ok: true, webpush_cleanup_pending: true
    const keys2 = await generateX25519KeyPair();
    await store.registerDeviceAsync({ deviceId: 'dev-2', deviceToken: 'tok-2', clientPublicKey: keys2.publicKey, role: 'owner' });
    const spySuperseded = vi
      .spyOn(HostBridgeStore.prototype, 'clearPendingWebPushPurgeStatusAsync')
      .mockResolvedValueOnce('superseded');
    try {
      const cliSuperseded = await runBridgeCliCommand(['revoke', '--device-id', 'dev-2', '--state-dir', dir], {});
      expect(cliSuperseded.exitCode).toBe(0);
      expect(JSON.parse(cliSuperseded.stdout)).toMatchObject({
        ok: true, revoked: true, webpush_cleanup_ok: true, webpush_cleanup_pending: true,
      });
    } finally {
      spySuperseded.mockRestore();
    }

    // Case 3: CLI revoke clear persistence throws -> webpush_cleanup_ok: false, webpush_cleanup_pending: true
    const keys3 = await generateX25519KeyPair();
    await store.registerDeviceAsync({ deviceId: 'dev-3', deviceToken: 'tok-3', clientPublicKey: keys3.publicKey, role: 'owner' });
    const spyFailed = vi
      .spyOn(HostBridgeStore.prototype, 'clearPendingWebPushPurgeStatusAsync')
      .mockRejectedValueOnce(new Error('disk_lock_failed'));
    try {
      const cliFailed = await runBridgeCliCommand(['revoke', '--device-id', 'dev-3', '--state-dir', dir], {});
      expect(cliFailed.exitCode).toBe(0);
      expect(JSON.parse(cliFailed.stdout)).toMatchObject({
        ok: true, revoked: true, webpush_cleanup_ok: false, webpush_cleanup_pending: true,
      });
    } finally {
      spyFailed.mockRestore();
    }

    // Case 4: store missing both clear methods fails closed -> ok: false, pending: true
    const keys4 = await generateX25519KeyPair();
    await store.registerDeviceAsync({ deviceId: 'dev-4', deviceToken: 'tok-4', clientPublicKey: keys4.publicKey, role: 'owner' });
    const resMissingClear = await revokeDeviceAndCleanupWebPush({
      store: { revokeDeviceWithEpochAsync: (id: string) => store.revokeDeviceWithEpochAsync(id) },
      deviceId: 'dev-4',
      coordinator,
      stateDir: dir,
    });
    expect(resMissingClear).toMatchObject({ revoked: true, webpushCleanupOk: false, webpushCleanupPending: true });
  });

  it('R2-06: beforeDispatchHook access loss aborts before calling Core (coreCalls === 0)', async () => {
    let coreCalls = 0;
    const core = await startMockCore((_req, res) => {
      coreCalls += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return true;
    });
    cleanups.push(() => new Promise<void>((r) => core.server.close(() => r())));
    const dir = makeDir();
    const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    cleanups.push(() => relay.close());
    const store = await HostBridgeStore.open(dir, 'host-disp');
    const keys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-d', deviceToken: 'tok-d', clientPublicKey: keys.publicKey,
      role: 'owner', allowedProjects: ['proj-a'],
    });
    const bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: core.url,
      store,
      beforeDispatchHook: async () => {
        await store.updateDeviceAccessAsync('dev-d', { role: 'viewer' });
      },
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();
    const client = await connectE2eeClient(bound.wsUrl, store, 'dev-d', 'owner', keys);
    cleanups.push(() => client.ws.terminate());

    const res = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-06', method: 'POST',
      path: '/api/v1/intents', query: { project: 'proj-a' }, body: { intent_type: 'resolve_help_request' },
    });
    expect(res).toMatchObject({ status: 403, body: { error: 'access_revoked_or_changed' } });
    expect(coreCalls).toBe(0);
  });

  it('R2-07: /remote/ticket/renew mid-flight Phase C access change regenerates response & ticket matching current role/scope/revision', async () => {
    const dir = makeDir();
    const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    cleanups.push(() => relay.close());
    const store = await HostBridgeStore.open(dir, 'host-renew-c');
    const keys = await generateX25519KeyPair();
    store.registerDevice({
      deviceId: 'dev-r', deviceToken: 'tok-r', clientPublicKey: keys.publicKey,
      role: 'owner', allowedProjects: ['proj-a', 'proj-b'],
    });
    let mutated = false;
    const bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl,
      relayHostSecret: HOST_SECRET,
      relayTicketSecret: TICKET_SECRET,
      localSynodxUrl: 'http://127.0.0.1:8765',
      store,
      beforePhaseCHook: async (rpc) => {
        if (!mutated && rpc.path === REMOTE_TICKET_RENEW_PATH) {
          mutated = true;
          await store.updateDeviceAccessAsync('dev-r', { role: 'viewer', allowedProjects: ['proj-b'] });
        }
      },
    });
    cleanups.push(() => bridge.stop());
    await bridge.start();
    const client = await connectE2eeClient(bound.wsUrl, store, 'dev-r', 'owner', keys);
    cleanups.push(() => client.ws.terminate());

    const res = await sendRpc(client.ws, client.session, client.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'r2-07', method: 'POST',
      path: REMOTE_TICKET_RENEW_PATH, body: { requested_ttl_sec: 1800 },
    });
    expect(res.status).toBe(200);
    const body = res.body as RemoteTicketRenewResponse;
    expect(body).toMatchObject({
      ok: true,
      role: 'viewer',
      allowed_projects: ['proj-b'],
      access_revision: store.revision,
      issued_ttl_sec: 1800,
    });
    const verified = await verifyRelayTicket(TICKET_SECRET, body.relay_ticket);
    expect(verified.role).toBe('viewer');
    expect(verified.key_epoch).toBe(1);
  });

  it('R2-08: mint-ticket after rotate-host-key exports ticket and bundle matching rotated key_epoch and host_key_epoch', async () => {
    const dir = makeDir();
    const keys = await generateX25519KeyPair();
    const env: NodeJS.ProcessEnv = {
      BRIDGE_STATE_DIR: dir,
      RELAY_WS_URL: 'wss://relay.example.test/ws',
      PWA_BASE_URL: 'https://pwa.example.test/app',
      RELAY_TICKET_SECRET: TICKET_SECRET,
      SYNODX_DEVICE_TOKEN: 'tok-mt',
    };
    const pair = await runBridgeCliCommand([
      'pair', '--device-id', 'dev-mt', '--client-pubkey', keys.publicKey, '--state-dir', dir, '--host-id', 'host-mt',
    ], env);
    expect(pair.exitCode).toBe(0);

    const rot = await runBridgeCliCommand(['rotate-host-key', '--no-bundles', '--state-dir', dir], env);
    expect(rot.exitCode).toBe(0);
    const rotOut = JSON.parse(rot.stdout) as { host_pubkey: string; host_key_epoch: number };
    expect(rotOut.host_key_epoch).toBe(2);

    const mint = await runBridgeCliCommand([
      'mint-ticket', '--device-id', 'dev-mt', '--ttl-sec', '7200', '--state-dir', dir,
    ], env);
    expect(mint.exitCode).toBe(0);
    const mintOut = JSON.parse(mint.stdout) as {
      ok: boolean; key_epoch: number; host_key_epoch: number; host_pubkey: string; pairing_fragment: string;
    };
    expect(mintOut).toMatchObject({
      ok: true,
      key_epoch: 2,
      host_key_epoch: 2,
      host_pubkey: rotOut.host_pubkey,
    });
    const parsed = parsePairingInput(mintOut.pairing_fragment);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.bundle.key_epoch).toBe(2);
      expect(parsed.bundle.host_key_epoch).toBe(2);
      expect(parsed.bundle.host_pubkey).toBe(rotOut.host_pubkey);
      const verified = await verifyRelayTicket(TICKET_SECRET, parsed.bundle.relay_ticket);
      expect(verified.key_epoch).toBe(2);
      expect(verified.host_id).toBe('host-mt');
      expect(verified.device_id).toBe('dev-mt');
    }
  });
});
