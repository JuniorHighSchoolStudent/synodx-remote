import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import http, { type IncomingHttpHeaders, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  deriveE2eeSession,
  generateX25519KeyPair,
  isValidE2eeWireFrame,
  mintRelayTicket,
  MOBILE_FEED_SCHEMA,
  parsePairingInput,
  RPC_SCHEMA,
  type DeviceRole,
  type E2eeChannelSession,
  type E2eeWireFrame,
  type ExportedX25519KeyPair,
  type NotifySummary,
  type PairingBundleV1,
  type RpcEnvelope,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
} from '@synodx/protocol';
import { NotificationDispatcher, type NotifierChannel } from '@synodx/notifier';
import { createBlindRelayServer, type BlindRelayInstance } from '../../relay/src/index.js';
import { WebSocket } from 'ws';
import {
  HostBridgeStore,
  HostOutboundBridge,
  LoopbackSynodxClient,
  LoopbackSseSubscriber,
  assertLoopbackBaseUrl,
  parseBridgeCliArgs,
  readBridgeStateWithSig,
  resolveBridgeEnvDefaults,
  runBridgeCliCommand,
  setBridgeStateReadHook,
  statSig,
  withStateLock,
  type BridgeCliResult,
} from './index.js';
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
        res.end(JSON.stringify({ role, redacted: role === 'viewer', pending_count: 1 }));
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
    expect(viewerRes.body).toMatchObject({ role: 'viewer', redacted: true });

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
      if (req.url?.startsWith('/api/v1/hang')) {
        hangRes = res;
        hangEntered();
        return true;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, auth: req.headers.authorization ?? '' }));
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'rpc-a-hang', method: 'GET', path: '/api/v1/hang',
    });
    await hangEnteredP;
    const resB = await sendRpc(clientA.ws, clientA.session, clientA.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'rpc-b-fast', method: 'GET', path: '/api/v1/fast',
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'rpc-b-other', method: 'GET', path: '/api/v1/fast',
    });
    expect(resBOther.status).toBe(200);
    hangRes!.writeHead(200, { 'Content-Type': 'application/json' });
    hangRes!.end(JSON.stringify({ ok: true, released: true }));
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
        schema: RPC_SCHEMA, kind: 'req', req_id: reqId, method: 'GET', path: '/api/v1/echo',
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'snap-old', method: 'GET', path: '/api/v1/echo',
    })));
    await waitFor(() => seenAuth.length >= 1);
    await new Promise((r) => setTimeout(r, 60));
    expect(repaired).toBe(true);
    expect(repairOut?.key_epoch).toBe(2);
    expect(seenAuth).toEqual(['Bearer tok-snap-old']);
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
      if (req.url?.startsWith('/api/v1/hang')) {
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'flight-old', method: 'GET', path: '/api/v1/hang',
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'flight-new', method: 'GET', path: '/api/v1/echo',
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'wipe-1', method: 'GET', path: '/api/v1/echo',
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'wipe-2', method: 'GET', path: '/api/v1/echo',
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'keep-1', method: 'GET', path: '/api/v1/echo',
    })).status).toBe(200);
    const paired = await pairViaCli(dir, 'dev-new', newKeys.publicKey, { SYNODX_DEVICE_TOKEN: 'tok-new' });
    expect(paired.out.host_id).toBe('custom-host-s2');
    expect(paired.bundle.host_id).toBe('custom-host-s2');
    const client1 = await connectBundleClient(paired.bundle, newKeys, wsUrl);
    const hostFrames1: Array<Record<string, unknown>> = [];
    client1.ws.on('message', (data) => hostFrames1.push(JSON.parse(data.toString('utf-8')) as Record<string, unknown>));
    const clientFrame1 = await client1.session.seal({
      schema: RPC_SCHEMA, kind: 'req', req_id: 'new-1', method: 'GET', path: '/api/v1/echo',
    });
    const res1P = client1.collector.waitResponse('new-1');
    client1.ws.send(JSON.stringify(clientFrame1));
    expect((await res1P).status).toBe(200);
    const hostResponseFrame1 = hostFrames1.find((f) => isValidE2eeWireFrame(f) && f.recipient === 'client');
    expect(hostResponseFrame1).toBeDefined();
    const reloaded = await connectBundleClient(paired.bundle, newKeys, wsUrl, { initialSendSeq: 1, initialLastRecvSeq: 1 });
    const res2 = await sendRpc(reloaded.ws, reloaded.session, reloaded.collector, {
      schema: RPC_SCHEMA, kind: 'req', req_id: 'new-2', method: 'GET', path: '/api/v1/echo',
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
      schema: RPC_SCHEMA, kind: 'req', req_id: 'new-3', method: 'GET', path: '/api/v1/echo',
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
    const req = (id: string) => ({ schema: RPC_SCHEMA, kind: 'req' as const, req_id: id, method: 'GET' as const, path: '/api/v1/echo' });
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
