import { mkdtempSync, rmSync } from 'node:fs';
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
  RPC_SCHEMA,
  type DeviceRole,
  type E2eeChannelSession,
  type ExportedX25519KeyPair,
  type NotifySummary,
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
