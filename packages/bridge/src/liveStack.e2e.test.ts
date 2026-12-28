import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http, { type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { WebSocket, WebSocketServer } from 'ws';
import { describe, expect, it } from 'vitest';
import {
  channelWatermarkKey,
  deriveE2eeSession,
  generateX25519KeyPair,
  isValidE2eeWireFrame,
  MOBILE_FEED_SCHEMA,
  parsePairingInput,
  RPC_SCHEMA,
  type E2eeChannelSession,
  type ExportedX25519KeyPair,
  type MobileFeedSnapshot,
  type PairingBundleV1,
  type RpcEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
} from '@synodx/protocol';
import { createBlindRelayServer } from '@synodx/relay';
import {
  decodeFeishuFrame as decodePbbp2Frame,
  encodeFeishuFrame as encodePbbp2Frame,
  getFeishuHeader,
  type FeishuOpenIdBinding,
  type FeishuPbFrame,
} from '@synodx/notifier';
import {
  FeishuLongConnClient,
  HostBridgeStore,
  HostOutboundBridge,
  LoopbackSynodxClient,
  runBridgeCliCommand,
} from '@synodx/bridge';

const HOST_SECRET = 'e2e-host-secret-minimum-16-chars';
const TICKET_SECRET = 'e2e-ticket-secret-minimum-16-chars';
const PWA_BASE_URL = 'https://pwa.example/app';
const HOST_ID = 'host-live';
const PROJECT_ID = 'proj-live';
const APPROVAL_ID = 'help:301';
const DEVICE_TOKEN = 'tok-live-owner';

class ResourceBag {
  private readonly cleanups: Array<() => Promise<void> | void> = [];

  add(fn: () => Promise<void> | void): void {
    this.cleanups.push(fn);
  }

  async dispose(): Promise<void> {
    for (const fn of this.cleanups.splice(0).reverse()) await fn();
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

async function pairViaCli(opts: {
  relayWsUrl: string;
  stateDir: string;
  hostId: string;
  deviceId: string;
  clientPublicKey: string;
}): Promise<{ pairingFragment: string; bundle: PairingBundleV1 }> {
  const res = await runBridgeCliCommand([
    'pair',
    '--device-id', opts.deviceId,
    '--client-pubkey', opts.clientPublicKey,
    '--role', 'owner',
    '--device-token', DEVICE_TOKEN,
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

        const client1 = await connectE2eeClient(bag, { bundle: paired.bundle, clientKeys });

        // ---- Scenario 1: live #pair= -> E2EE feed -> 409 CAS conflict -> refresh -> 200 ----
        const feed1 = await rpcRoundTrip(client1, feedRpc('s1-feed-1'));
        expect(feed1.status).toBe(200);
        expect(feed1.body).toMatchObject({
          schema: MOBILE_FEED_SCHEMA,
          host_id: HOST_ID,
          project_id: PROJECT_ID,
          inbox_revision: 1,
          pending_approvals: [{ id: APPROVAL_ID, kind: 'help_request', status: 'open', expected_revision: 1 }],
        });
        const conflict = await rpcRoundTrip(client1, intentRpc('s1-intent-1', 1, 'idem-live-1'));
        expect(conflict.status).toBe(409);
        const feed2 = await rpcRoundTrip(client1, feedRpc('s1-feed-2'));
        expect(feed2.status).toBe(200);
        expect((feed2.body as { inbox_revision: number }).inbox_revision).toBe(2);
        const accepted = await rpcRoundTrip(client1, intentRpc('s1-intent-2', 2, 'idem-live-1'));
        expect(accepted.status).toBe(200);
        expect(core.calls.filter((c) => c.path === '/api/v1/intents').map((c) => c.status)).toEqual([409, 200]);
        expect(core.calls.every((c) => c.authorization === `Bearer ${DEVICE_TOKEN}`)).toBe(true);
        expect(client1.sentSeqs).toEqual([1, 2, 3, 4]);
        expect(client1.receivedSeqs).toEqual([1, 2, 3, 4]);
        expect(client1.decryptErrors).toEqual([]);

        // ---- Scenario 2: stop bridge, reopen stateDir, strict monotonic seq continuity ----
        await bridge1.stop();
        const watermarksBefore = readSeqWatermark({
          stateDir, hostPublicKey: store1.hostPublicKey,
          deviceId: paired.bundle.device_id, clientPublicKey: clientKeys.publicKey,
          keyEpoch: paired.bundle.key_epoch,
        });
        expect(watermarksBefore).toEqual({ sendSeq: 4, lastRecvSeq: 4 });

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

        expect((await rpcRoundTrip(client1, feedRpc('s2-feed-1'))).status).toBe(200);
        expect((await rpcRoundTrip(client1, feedRpc('s2-feed-2'))).status).toBe(200);
        expect(client1.sentSeqs).toEqual([1, 2, 3, 4, 5, 6]);
        expect(client1.receivedSeqs).toEqual([1, 2, 3, 4, 5, 6]);
        const watermarksAfter = readSeqWatermark({
          stateDir, hostPublicKey: store2.hostPublicKey,
          deviceId: paired.bundle.device_id, clientPublicKey: clientKeys.publicKey,
          keyEpoch: paired.bundle.key_epoch,
        });
        expect(watermarksAfter).toEqual({ sendSeq: 6, lastRecvSeq: 6 });
        expect(client1.decryptErrors).toEqual([]);

        // ---- Scenario 3: 1001 drain, restart relay on same port, auto-reconnect ----
        const drained = client1.waitClose();
        await relay1.close({ drainTimeoutMs: 150 });
        expect(await drained).toEqual({ code: 1001, reason: 'relay_shutting_down' });

        const relay2 = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound2 = await relay2.listen(bound1.port, '127.0.0.1');
        expect(bound2.port).toBe(bound1.port);
        bag.add(() => relay2.close({ drainTimeoutMs: 50 }));
        await waitUntil(() => relay2.stats().onlineHosts === 1, 5000, 'bridge_auto_reconnect_timeout');

        const client2 = await connectE2eeClient(bag, {
          bundle: paired.bundle,
          clientKeys,
          initialSendSeq: client1.session.currentSendSeq,
          initialLastRecvSeq: client1.session.currentLastRecvSeq,
        });
        expect((await rpcRoundTrip(client2, feedRpc('s3-feed-1'))).status).toBe(200);
        expect(client2.sentSeqs).toEqual([7]);
        expect(client2.receivedSeqs).toEqual([7]);
        expect(client2.decryptErrors).toEqual([]);
        expect(relay2.metrics().buffered_bytes).toBeGreaterThan(0);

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
        const revokeFrame = client2.waitControl(
          (c) => c.type === 'revoke_channel' && c.channel_id === paired.bundle.device_id,
        );
        const revokedClose = client2.waitClose();
        core.pushSse(
          `id: ep-live:9\nevent: delta\ndata: ${JSON.stringify({
            event_type: 'device_revoked',
            state_revision: '9',
            payload: { device_id: paired.bundle.device_id },
          })}\n\n`,
        );
        expect(await revokeFrame).toMatchObject({
          type: 'revoke_channel', host_id: HOST_ID, channel_id: paired.bundle.device_id,
        });
        expect(await revokedClose).toEqual({ code: 4003, reason: 'channel_revoked' });
        expect(relay2.metrics().buffered_bytes).toBe(0);

        const callsBeforeRejoin = core.calls.length;
        const client3 = await connectE2eeClient(bag, {
          bundle: paired.bundle,
          clientKeys,
          initialSendSeq: client2.session.currentSendSeq,
          initialLastRecvSeq: client2.session.currentLastRecvSeq,
        });
        await client3.sendRpc(feedRpc('s4-revoked-feed'));
        expect(await client3.waitControl((c) => c.type === 'revoke_channel')).toMatchObject({
          type: 'revoke_channel', channel_id: paired.bundle.device_id,
        });
        expect((await client3.waitClose()).code).toBe(4003);
        await new Promise((resolve) => setTimeout(resolve, 100));
        expect(core.calls.length).toBe(callsBeforeRejoin);
        expect(client3.decryptErrors).toEqual([]);
      } finally {
        await bag.dispose();
      }
    },
    45_000,
  );

  it(
    '5. client frame burst yields non-fatal rate_limit_exceeded without E2EE seq desync',
    async () => {
      const bag = new ResourceBag();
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
      } finally {
        await bag.dispose();
      }
    },
    30_000,
  );

  it(
    '6. hermetic loopback FeishuLongConnClient pbbp2 approval flow end-to-end',
    async () => {
      const bag = new ResourceBag();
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
      } finally {
        await bag.dispose();
      }
    },
    30_000,
  );
});
