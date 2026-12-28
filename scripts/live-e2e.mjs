#!/usr/bin/env node
/** Real-socket live E2EE E2E runner (--mock-core default, --real-core mandatory local check). */
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { WebSocket } from 'ws';
import {
  deriveE2eeSession,
  generateX25519KeyPair,
  isValidE2eeWireFrame,
  MOBILE_FEED_SCHEMA,
  parsePairingInput,
  RPC_SCHEMA,
} from '@synodx/protocol';
import { createBlindRelayServer } from '../packages/relay/dist/index.js';
import { HostBridgeStore, HostOutboundBridge, runBridgeCliCommand } from '../packages/bridge/dist/index.js';

const HOST_SECRET = 'e2e-host-secret-minimum-16-chars';
const TICKET_SECRET = 'e2e-ticket-secret-minimum-16-chars';
const PWA_BASE_URL = 'https://pwa.example/app';
const MOCK_HOST_ID = 'host-live-e2e';
const MOCK_PROJECT_ID = 'proj-live-e2e';
const APPROVAL_ID = 'help:301';
const DEVICE_TOKEN = 'tok-live-e2e-owner';
const FALLBACK_PATHS = new Set(['/api/v1/inbox', '/api/v1/turns', '/api/v1/projects']);
const SANITIZED_GIT_ENV_KEYS = [
  'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR',
  'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_PREFIX',
  'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM',
];

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function isRecord(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(probe, timeoutMs = 5000, label = 'live_e2e_wait_timeout') {
  const start = Date.now();
  while (Date.now() - start <= timeoutMs) {
    const value = probe();
    if (value !== undefined) return value;
    await sleep(10);
  }
  throw new Error(label);
}

async function waitUntil(condition, timeoutMs = 5000, label = 'live_e2e_wait_timeout') {
  await waitFor(() => (condition() ? true : undefined), timeoutMs, label);
}

async function disposeCleanups(cleanups) {
  const errors = [];
  for (const fn of cleanups.splice(0).reverse()) {
    try {
      await fn();
    } catch (err) {
      errors.push(err);
    }
  }
  return errors;
}

function createSanitizedChildEnv(overrides = {}) {
  const env = { ...process.env };
  for (const key of SANITIZED_GIT_ENV_KEYS) delete env[key];
  for (const key of Object.keys(env)) {
    if (key.startsWith('FEISHU_') || key.startsWith('WECOM_')) delete env[key];
  }
  return { ...env, ...overrides };
}

function createTempDir(cleanups, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function createRecordingFetch() {
  const calls = [];
  const fetchFn = async (input, init) => {
    const url = typeof input === 'string' ? new URL(input) : new URL(input.url);
    const rawMethod = init?.method ?? (typeof input === 'object' ? input?.method : undefined);
    const method = String(rawMethod ?? 'GET').toUpperCase();
    const response = await globalThis.fetch(input, init);
    calls.push({ method, pathname: url.pathname, search: url.search, status: response.status });
    return response;
  };
  return { fetchFn, calls };
}

/** Fail-closed native feed gate: HTTP 200 native feed, zero fallbacks, strict host provenance. */
function verifyNativeFeedResult(recordedCalls, decryptedBody, opts) {
  try {
    const expectedHostId = String(opts?.expectedHostId ?? '').trim();
    const pairedHostId = String(opts?.pairedHostId ?? '').trim();
    const expectedProjectId = String(opts?.expectedProjectId ?? '').trim();
    const calls = Array.isArray(recordedCalls) ? recordedCalls : [];
    const fallbackRequests = calls.filter((c) => FALLBACK_PATHS.has(c.pathname)).length;
    const nativeFeedHttp200 = calls.some((c) => {
      if (c.pathname !== '/api/v1/mobile/feed' || c.status !== 200) return false;
      if (!expectedProjectId) return true;
      return new URLSearchParams(c.search ?? '').get('project') === expectedProjectId;
    });
    const feed = isRecord(decryptedBody) ? decryptedBody : {};
    const schemaOk = feed.schema === MOBILE_FEED_SCHEMA;
    const projectOk = !!expectedProjectId && feed.project_id === expectedProjectId;
    const hostOk = !!expectedHostId && feed.host_id === expectedHostId && pairedHostId === expectedHostId;
    const ok = nativeFeedHttp200 && fallbackRequests === 0 && schemaOk && projectOk && hostOk;
    return {
      ok,
      native_feed_http_200: nativeFeedHttp200,
      fallback_requests: fallbackRequests,
      schema_ok: schemaOk,
      project_ok: projectOk,
      host_provenance_ok: hostOk,
      reason: ok ? 'ok' : 'native_feed_verification_failed',
    };
  } catch (err) {
    return { ok: false, reason: String(err?.message ?? err) };
  }
}

function runDeterministicNegativeControls(expectedHostId, expectedProjectId) {
  const validFeed = {
    schema: MOBILE_FEED_SCHEMA,
    host_id: expectedHostId,
    project_id: expectedProjectId,
    dispatch_state: 'awaiting_owner',
    inbox_revision: 1,
    pending_approvals: [],
    active_tasks: [],
    latest_cursor: '',
  };
  const query = `?project=${encodeURIComponent(expectedProjectId)}`;
  const fallbackCalls = [
    { method: 'GET', pathname: '/api/v1/mobile/feed', search: query, status: 404 },
    { method: 'GET', pathname: '/api/v1/inbox', search: query, status: 200 },
    { method: 'GET', pathname: '/api/v1/turns', search: `${query}&limit=20`, status: 200 },
  ];
  const fallbackCheck = verifyNativeFeedResult(fallbackCalls, validFeed, {
    expectedHostId, pairedHostId: expectedHostId, expectedProjectId,
  });
  assert(fallbackCheck.ok === false, 'negative_control_404_fallback_failed_open');
  const nativeCalls = [{ method: 'GET', pathname: '/api/v1/mobile/feed', search: query, status: 200 }];
  const mismatchedFeed = { ...validFeed, host_id: `${expectedHostId}-mismatch` };
  const hostCheck = verifyNativeFeedResult(nativeCalls, mismatchedFeed, {
    expectedHostId, pairedHostId: expectedHostId, expectedProjectId,
  });
  assert(hostCheck.ok === false, 'negative_control_mismatched_host_failed_open');
  return true;
}

async function readMockBody(req) {
  if (req.method !== 'POST') return {};
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf-8')) ?? {};
  } catch {
    return {};
  }
}

function buildMockFeed(config, state) {
  return {
    schema: MOBILE_FEED_SCHEMA,
    host_id: config.hostId,
    project_id: config.projectId,
    dispatch_state: 'awaiting_owner',
    inbox_revision: state.inboxRevision,
    pending_approvals: state.resolved ? [] : [{
      id: config.approvalId,
      kind: 'help_request',
      title: 'Live approval',
      summary: '请确认本次操作',
      status: 'open',
      expected_revision: state.inboxRevision,
    }],
    active_tasks: [],
    latest_cursor: `ep-live:${state.inboxRevision}`,
  };
}

function resolveMockIntent(body, state, config) {
  const expectedRevision = body.expected_revision;
  const hasIdempotencyKey = typeof body.idempotency_key === 'string' && body.idempotency_key.length > 0;
  if (config.casConflict && !state.conflictDelivered && expectedRevision === 1) {
    state.conflictDelivered = true;
    state.inboxRevision = 2;
    return { status: 409, payload: { error: 'revision_conflict' } };
  }
  if (hasIdempotencyKey && expectedRevision === state.inboxRevision
    && (!config.casConflict || expectedRevision === 2)) {
    state.resolved = true;
    state.inboxRevision += 1;
    return { status: 200, payload: { ok: true } };
  }
  return { status: 409, payload: { error: 'revision_conflict' } };
}

function handleMockCoreRequest(req, res, state, config) {
  void (async () => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const query = Object.fromEntries(url.searchParams.entries());
    const body = await readMockBody(req);
    if (req.method === 'GET' && url.pathname === '/api/v1/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        'X-Coop-Event-Cursor': 'ep-live:1',
      });
      res.flushHeaders();
      state.sseStreams.add(res);
      res.on('close', () => state.sseStreams.delete(res));
      return;
    }
    let status = 200;
    let payload = { ok: true };
    if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
      payload = buildMockFeed(config, state);
    } else if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
      const outcome = resolveMockIntent(body, state, config);
      status = outcome.status;
      payload = outcome.payload;
    } else if (req.method === 'POST' && url.pathname === '/api/v1/voice/transcribe') {
      payload = { transcript: '部署已确认' };
    } else if (req.method === 'POST' && url.pathname === '/api/v1/voice/intake') {
      payload = { ok: true };
    } else {
      status = 404;
      payload = { error: 'not_found' };
    }
    state.calls.push({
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
}

async function startMockCore(config) {
  const state = {
    calls: [],
    sseStreams: new Set(),
    inboxRevision: 1,
    conflictDelivered: false,
    resolved: false,
  };
  const server = http.createServer((req, res) => handleMockCoreRequest(req, res, state, config));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    calls: state.calls,
    sseConnections: () => state.sseStreams.size,
    pushSse(frame) {
      for (const res of state.sseStreams) res.write(frame);
    },
    close: () => new Promise((resolve) => {
      for (const res of state.sseStreams) res.end();
      state.sseStreams.clear();
      server.close(resolve);
      server.closeAllConnections?.();
    }),
  };
}

function createE2eeClientState() {
  return {
    sentSeqs: [],
    receivedSeqs: [],
    controls: [],
    decryptErrors: [],
    responses: new Map(),
    responseWaiters: new Map(),
    controlWaiters: [],
    closeInfo: undefined,
    closeWaiters: [],
  };
}

function handleClientMessage(state, session, data) {
  let parsed;
  try {
    parsed = JSON.parse(data.toString('utf-8'));
  } catch {
    return;
  }
  if (!isValidE2eeWireFrame(parsed)) {
    const control = parsed;
    state.controls.push(control);
    for (let i = state.controlWaiters.length - 1; i >= 0; i -= 1) {
      const waiter = state.controlWaiters[i];
      if (waiter.pred(control)) {
        state.controlWaiters.splice(i, 1);
        waiter.resolve(control);
      }
    }
    return;
  }
  void session.open(parsed).then((env) => {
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
  }).catch((err) => { state.decryptErrors.push(err); });
}

function buildE2eeClient(ws, session, state, profile) {
  return {
    ws,
    session,
    profile,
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
      return new Promise((resolve, reject) => {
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
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('control_frame_timeout')), timeoutMs);
        state.controlWaiters.push({ pred, resolve: (c) => { clearTimeout(timer); resolve(c); } });
      });
    },
    waitClose(timeoutMs = 5000) {
      if (state.closeInfo) return Promise.resolve(state.closeInfo);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('ws_close_timeout')), timeoutMs);
        state.closeWaiters.push((info) => { clearTimeout(timer); resolve(info); });
      });
    },
  };
}

async function connectE2eeClient(cleanups, opts) {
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
  cleanups.push(() => { if (ws.readyState !== WebSocket.CLOSED) ws.terminate(); });
  const state = createE2eeClientState();
  ws.on('message', (data) => handleClientMessage(state, session, data));
  ws.on('close', (code, reason) => {
    const info = { code, reason: reason.toString('utf-8') };
    state.closeInfo = info;
    for (const waiter of state.closeWaiters.splice(0)) waiter(info);
  });
  const client = buildE2eeClient(ws, session, state, { hostId: bundle.host_id });
  await client.waitControl((c) => c.type === 'welcome');
  return client;
}

function feedRpc(reqId, query) {
  return { schema: RPC_SCHEMA, kind: 'req', req_id: reqId, method: 'GET', path: '/api/v1/mobile/feed', query };
}

function intentRpc(reqId, expectedRevision, idempotencyKey) {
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

function voiceTranscribeRpc(reqId) {
  return {
    schema: RPC_SCHEMA,
    kind: 'req',
    req_id: reqId,
    method: 'POST',
    path: '/api/v1/voice/transcribe',
    body: {
      audio_b64: Buffer.from([1, 2, 3, 4, 5, 6]).toString('base64'),
      filename: 'clip.webm',
      locale: 'zh-CN',
    },
  };
}

function voiceIntakeRpc(reqId, transcript, projectId) {
  return {
    schema: RPC_SCHEMA,
    kind: 'req',
    req_id: reqId,
    method: 'POST',
    path: '/api/v1/voice/intake',
    body: {
      project_id: projectId,
      raw_transcript: transcript,
      source: 'local_stt',
      locale: 'zh-CN',
      submit_as_help_request: true,
      dispatch_turn: true,
      mode: 'ask',
    },
  };
}

async function rpcRoundTrip(client, rpc, timeoutMs = 5000) {
  const response = client.waitResponse(rpc.req_id, timeoutMs);
  await client.sendRpc(rpc);
  return response;
}

async function pairViaCli(opts) {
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
  assert(res.exitCode === 0, `bridge_pair_failed:${res.stderr}`);
  const out = JSON.parse(res.stdout);
  assert(out.ok === true && out.host_id === opts.hostId, 'bridge_pair_output_mismatch');
  const parsed = parsePairingInput(out.pairing_fragment);
  assert(parsed.ok, `pairing_fragment_invalid:${parsed.error}`);
  return { pairingFragment: out.pairing_fragment, bundle: parsed.bundle };
}

async function pairAndStartBridge(opts) {
  const clientKeys = await generateX25519KeyPair();
  const paired = await pairViaCli({
    relayWsUrl: opts.relayWsUrl,
    stateDir: opts.stateDir,
    hostId: opts.hostId,
    deviceId: opts.deviceId,
    clientPublicKey: clientKeys.publicKey,
  });
  const store = await HostBridgeStore.openExisting(opts.stateDir, opts.hostId);
  const bridge = new HostOutboundBridge({
    relayWsUrl: opts.relayWsUrl,
    relayHostSecret: HOST_SECRET,
    localSynodxUrl: opts.coreUrl,
    store,
    fetchFn: opts.fetchFn,
    pingIntervalMs: 60_000,
    enableSseSubscription: true,
  });
  opts.cleanups.push(() => bridge.stop());
  await bridge.start();
  return { bundle: paired.bundle, clientKeys, store };
}

async function runMockCoreCasVoiceFeed(client, core, recording) {
  const feed1 = await rpcRoundTrip(client, feedRpc('m-feed-1', { project: MOCK_PROJECT_ID }));
  assert(feed1.status === 200, 'mock_feed_1_not_200');
  assert(feed1.body?.schema === MOBILE_FEED_SCHEMA, 'mock_feed_1_schema_mismatch');
  assert(feed1.body?.host_id === MOCK_HOST_ID, 'mock_feed_1_host_mismatch');
  assert(feed1.body?.project_id === MOCK_PROJECT_ID, 'mock_feed_1_project_mismatch');
  assert(feed1.body?.inbox_revision === 1, 'mock_feed_1_revision_mismatch');
  const gate = verifyNativeFeedResult(recording.calls, feed1.body, {
    expectedHostId: MOCK_HOST_ID,
    pairedHostId: client.profile.hostId,
    expectedProjectId: MOCK_PROJECT_ID,
  });
  assert(gate.ok === true, `mock_native_feed_gate_failed:${JSON.stringify(gate)}`);
  const conflict = await rpcRoundTrip(client, intentRpc('m-intent-1', 1, 'idem-mock-1'));
  assert(conflict.status === 409, 'mock_intent_cas_conflict_missing');
  const feed2 = await rpcRoundTrip(client, feedRpc('m-feed-2', { project: MOCK_PROJECT_ID }));
  assert(feed2.status === 200 && feed2.body?.inbox_revision === 2, 'mock_feed_2_revision_mismatch');
  const accepted = await rpcRoundTrip(client, intentRpc('m-intent-2', 2, 'idem-mock-1'));
  assert(accepted.status === 200, 'mock_intent_retry_not_200');
  assert(JSON.stringify(core.calls.filter((c) => c.path === '/api/v1/intents').map((c) => c.status))
    === '[409,200]', 'mock_intent_status_sequence_mismatch');
  assert(core.calls.every((c) => c.authorization === `Bearer ${DEVICE_TOKEN}`), 'mock_auth_header_mismatch');
  const transcriptRes = await rpcRoundTrip(client, voiceTranscribeRpc('m-voice-1'));
  assert(transcriptRes.status === 200 && transcriptRes.body?.transcript === '部署已确认', 'mock_voice_transcribe_failed');
  const intakeRes = await rpcRoundTrip(client, voiceIntakeRpc('m-voice-2', transcriptRes.body.transcript, MOCK_PROJECT_ID));
  assert(intakeRes.status === 200 && intakeRes.body?.ok === true, 'mock_voice_intake_failed');
  assert(client.decryptErrors.length === 0, 'mock_e2ee_decrypt_errors');
  return {
    feed_status: feed1.status,
    cas_status_sequence: [conflict.status, accepted.status],
    voice_transcribe_ok: true,
    voice_intake_ok: true,
    native_feed_http_200: gate.native_feed_http_200,
    fallback_requests: gate.fallback_requests,
  };
}

async function runMockCoreDrainReconnect(opts) {
  const drained = opts.client1.waitClose();
  await opts.relay1.close({ drainTimeoutMs: 150 });
  const closeInfo = await drained;
  assert(closeInfo.code === 1001 && closeInfo.reason === 'relay_shutting_down', 'mock_drain_close_mismatch');
  const relay2 = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
  const bound2 = await relay2.listen(opts.bound1.port, '127.0.0.1');
  assert(bound2.port === opts.bound1.port, 'mock_reconnect_port_mismatch');
  opts.cleanups.push(() => relay2.close({ drainTimeoutMs: 50 }));
  await waitUntil(() => relay2.stats().onlineHosts === 1, 5000, 'mock_bridge_auto_reconnect_timeout');
  const client2 = await connectE2eeClient(opts.cleanups, {
    bundle: opts.bundle,
    clientKeys: opts.clientKeys,
    initialSendSeq: opts.client1.session.currentSendSeq,
    initialLastRecvSeq: opts.client1.session.currentLastRecvSeq,
  });
  const feed = await rpcRoundTrip(client2, feedRpc('m-reconnect-feed', { project: MOCK_PROJECT_ID }));
  assert(feed.status === 200, 'mock_reconnect_feed_not_200');
  assert(client2.decryptErrors.length === 0, 'mock_reconnect_decrypt_errors');
  return {
    client: client2,
    assertions: {
      drain_code: closeInfo.code,
      reconnect_feed_status: feed.status,
      buffered_bytes_gt_zero: relay2.metrics().buffered_bytes > 0,
    },
  };
}

async function runMockCoreRevoke(opts) {
  const revokeRes = await runBridgeCliCommand([
    'revoke', '--device-id', opts.bundle.device_id,
    '--state-dir', opts.stateDir, '--host-id', opts.hostId,
  ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
  assert(revokeRes.exitCode === 0, `mock_revoke_failed:${revokeRes.stderr}`);
  await waitUntil(() => opts.core.sseConnections() >= 1, 5000, 'mock_sse_connection_timeout');
  const revokeFrame = opts.client.waitControl(
    (c) => c.type === 'revoke_channel' && c.channel_id === opts.bundle.device_id,
  );
  const revokedClose = opts.client.waitClose();
  opts.core.pushSse(
    `id: ep-live:9\nevent: delta\ndata: ${JSON.stringify({
      event_type: 'device_revoked',
      state_revision: '9',
      payload: { device_id: opts.bundle.device_id },
    })}\n\n`,
  );
  const frame = await revokeFrame;
  assert(frame.host_id === opts.hostId, 'mock_revoke_frame_host_mismatch');
  const closeInfo = await revokedClose;
  assert(closeInfo.code === 4003 && closeInfo.reason === 'channel_revoked', 'mock_revoke_close_mismatch');
  return { revoke_code: closeInfo.code, revoke_reason: closeInfo.reason };
}

async function runMockCoreMode() {
  const cleanups = [];
  let passedResult;
  try {
    const stateDir = createTempDir(cleanups, 'synodx-live-mock-');
    const core = await startMockCore({
      hostId: MOCK_HOST_ID, projectId: MOCK_PROJECT_ID, approvalId: APPROVAL_ID, casConflict: true,
    });
    cleanups.push(() => core.close());
    const relay1 = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound1 = await relay1.listen(0, '127.0.0.1');
    cleanups.push(() => relay1.close({ drainTimeoutMs: 50 }));
    const recording = createRecordingFetch();
    const paired = await pairAndStartBridge({
      cleanups, stateDir, relayWsUrl: bound1.wsUrl, coreUrl: core.url,
      hostId: MOCK_HOST_ID, deviceId: 'mob-live-e2e', fetchFn: recording.fetchFn,
    });
    const client1 = await connectE2eeClient(cleanups, { bundle: paired.bundle, clientKeys: paired.clientKeys });
    const assertions = await runMockCoreCasVoiceFeed(client1, core, recording);
    const drain = await runMockCoreDrainReconnect({
      cleanups, client1, bundle: paired.bundle, clientKeys: paired.clientKeys,
      bound1, coreUrl: core.url, relay1, stateDir, hostId: MOCK_HOST_ID, fetchFn: recording.fetchFn,
    });
    const revoke = await runMockCoreRevoke({
      cleanups, core, client: drain.client, bundle: paired.bundle, stateDir, hostId: MOCK_HOST_ID,
    });
    const negativeControlsPassed = runDeterministicNegativeControls(MOCK_HOST_ID, MOCK_PROJECT_ID);
    passedResult = {
      status: 'passed',
      mode: 'mock_core',
      negative_controls_passed: negativeControlsPassed,
      assertions: { ...assertions, ...drain.assertions, ...revoke },
    };
  } finally {
    const cleanupErrors = await disposeCleanups(cleanups);
    if (cleanupErrors.length > 0) {
      throw new AggregateError(cleanupErrors, 'mock_core_cleanup_failed');
    }
  }
  console.log(JSON.stringify(passedResult, null, 2));
}

function isSynodxPythonAvailable(pythonBin) {
  const result = spawnSync(pythonBin, ['-B', '-c', 'import synodx'], { stdio: 'ignore' });
  return result.status === 0;
}

async function findFreeLoopbackPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

function createIsolatedTempRoot(cleanups, expectedProjectId) {
  const tmpRoot = createTempDir(cleanups, 'synodx-live-real-');
  const tmpProject = path.join(tmpRoot, expectedProjectId);
  const home = path.join(tmpRoot, 'home');
  const stateDir = path.join(tmpRoot, 'bridge-state');
  fs.mkdirSync(tmpProject, { recursive: true });
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(path.join(tmpProject, 'README.md'), '# SynodX Live E2E Isolated Project\n');
  initIsolatedGitRepo(tmpProject, home);
  const childEnv = createSanitizedChildEnv({
    HOME: home,
    USERPROFILE: home,
    SYNODX_REGISTRY_PATH: path.join(tmpRoot, 'registry.json'),
    GIT_CONFIG_GLOBAL: path.join(home, '.gitconfig'),
    GIT_CONFIG_NOSYSTEM: '1',
  });
  return { tmpRoot, tmpProject, stateDir, childEnv };
}

function runIsolatedGit(args, cwd, env) {
  const result = spawnSync('git', args, { cwd, env, encoding: 'utf-8' });
  assert(result.status === 0, `isolated_git_failed:${args.join(' ')}:${result.stderr ?? result.error ?? ''}`);
  return String(result.stdout ?? '').trim();
}

function assertGitTopLevel(tmpProject, env) {
  const toplevel = runIsolatedGit(['rev-parse', '--show-toplevel'], tmpProject, env);
  assert(
    fs.realpathSync(toplevel).toLowerCase() === fs.realpathSync(tmpProject).toLowerCase(),
    `isolated_git_toplevel_mismatch:${toplevel}`,
  );
}

function initIsolatedGitRepo(tmpProject, home) {
  const env = createSanitizedChildEnv({
    HOME: home,
    USERPROFILE: home,
    GIT_CONFIG_GLOBAL: path.join(home, '.gitconfig'),
    GIT_CONFIG_NOSYSTEM: '1',
  });
  runIsolatedGit(['init', '-q'], tmpProject, env);
  assertGitTopLevel(tmpProject, env);
  runIsolatedGit(['add', 'README.md'], tmpProject, env);
  assertGitTopLevel(tmpProject, env);
  runIsolatedGit([
    '-c', 'user.name=live-e2e', '-c', 'user.email=live-e2e@example.invalid',
    'commit', '-q', '-m', 'init',
  ], tmpProject, env);
}

function parseBoundCoreUrl(output, expectedProjectId) {
  const matches = [...String(output).matchAll(/https?:\/\/127\.0\.0\.1:\d+[^\s"'<>)]*/g)];
  for (const raw of matches.reverse()) {
    try {
      const url = new URL(raw[0]);
      const port = Number(url.port);
      if (!(port > 0 && port < 65536)) continue;
      if (url.searchParams.get('project') !== expectedProjectId) continue;
      return `http://127.0.0.1:${port}`;
    } catch {
      // Ignore malformed URL fragments in child output.
    }
  }
  return null;
}

function verifyRegistryBinding(registryPath, expectedProjectId, tmpProject, port) {
  let payload;
  try {
    payload = JSON.parse(fs.readFileSync(registryPath, 'utf-8'));
  } catch (err) {
    throw new Error(`synodx_registry_unreadable:${String(err?.message ?? err)}`);
  }
  const entry = payload?.projects?.[expectedProjectId];
  assert(isRecord(entry), `synodx_registry_missing_project:${expectedProjectId}`);
  assert(entry.project_id === expectedProjectId, 'synodx_registry_project_id_mismatch');
  assert(
    fs.realpathSync(String(entry.target_root)).toLowerCase() === fs.realpathSync(tmpProject).toLowerCase(),
    'synodx_registry_target_root_mismatch',
  );
  assert(Number(entry.dashboard_port) === port, 'synodx_registry_dashboard_port_mismatch');
}

async function probeCoreFeed(url, expectedProjectId) {
  try {
    const target = `${url}/api/v1/mobile/feed?project=${encodeURIComponent(expectedProjectId)}`;
    const res = await fetch(target, { redirect: 'error' });
    if (res.status !== 200) return { status: res.status, body: null };
    return { status: 200, body: await res.json() };
  } catch {
    return null;
  }
}

async function waitForCoreReady(child, getOutput, registryPath, expectedProjectId, tmpProject, timeoutMs = 25000) {
  const start = Date.now();
  let exited = false;
  let exitCode = null;
  child.once('exit', (code) => { exited = true; exitCode = code; });
  while (Date.now() - start < timeoutMs) {
    if (exited || child.exitCode !== null || child.signalCode !== null) {
      throw new Error(`synodx_core_early_exit:${exitCode ?? child.exitCode ?? child.signalCode}`);
    }
    const boundUrl = parseBoundCoreUrl(getOutput(), expectedProjectId);
    if (boundUrl) {
      const port = Number(new URL(boundUrl).port);
      verifyRegistryBinding(registryPath, expectedProjectId, tmpProject, port);
      const probe = await probeCoreFeed(boundUrl, expectedProjectId);
      if (probe && probe.status === 200) {
        assert(
          isRecord(probe.body) && probe.body.project_id === expectedProjectId,
          'real_core_direct_feed_project_mismatch',
        );
        return { url: boundUrl, body: probe.body };
      }
    }
    await sleep(100);
  }
  throw new Error('synodx_core_readiness_timeout');
}

function isProcessGroupGone(pid) {
  try {
    process.kill(-pid, 0);
    return false;
  } catch (err) {
    if (err?.code === 'ESRCH') return true;
    throw err;
  }
}

async function waitForProcessGroupExit(pid, timeoutMs = 3000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (isProcessGroupGone(pid)) return true;
    await sleep(50);
  }
  return isProcessGroupGone(pid);
}

async function terminateProcessTree(child) {
  if (!child || !child.pid) return;
  const pid = child.pid;
  if (process.platform === 'win32') {
    const result = spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { encoding: 'utf-8' });
    if (result.status !== 0 && result.status !== 128) {
      throw new Error(`taskkill_process_tree_failed:${result.status}:${result.stderr ?? result.error ?? ''}`);
    }
    return;
  }
  try {
    process.kill(-pid, 'SIGTERM');
  } catch (err) {
    if (err?.code !== 'ESRCH') throw err;
  }
  await waitForProcessGroupExit(pid, 3000);
  try {
    process.kill(-pid, 'SIGKILL');
  } catch (err) {
    if (err?.code !== 'ESRCH') throw err;
  }
  assert(await waitForProcessGroupExit(pid, 3000), `process_group_survived_teardown:${pid}`);
}

async function spawnRealCoreChild(pythonBin, childEnv, expectedProjectId, tmpProject) {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const port = await findFreeLoopbackPort();
    const child = spawn(pythonBin, [
      '-B', '-m', 'synodx', 'dashboard', '--foreground', '--no-open',
      '--port', String(port), '--project', tmpProject,
    ], {
      detached: process.platform !== 'win32',
      windowsHide: true,
      cwd: tmpProject,
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    child.stdout.on('data', (chunk) => { output += chunk.toString('utf-8'); });
    child.stderr.on('data', (chunk) => { output += chunk.toString('utf-8'); });
    try {
      const ready = await waitForCoreReady(
        child, () => output, childEnv.SYNODX_REGISTRY_PATH, expectedProjectId, tmpProject,
      );
      return { child, url: ready.url, body: ready.body };
    } catch (err) {
      lastError = err;
      await terminateProcessTree(child);
      const bindConflict = /EADDRINUSE|address already in use|WinError 10048|bind|port/i.test(output);
      if (!String(err.message).startsWith('synodx_core_early_exit') || !bindConflict) {
        throw new Error(`${String(err.message)}: ${output.slice(-800)}`);
      }
    }
  }
  throw new Error(`synodx_core_spawn_failed:${String(lastError?.message ?? '')}`);
}

async function runRealCoreE2eeGate(opts) {
  const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
  const bound = await relay.listen(0, '127.0.0.1');
  opts.cleanups.push(() => relay.close({ drainTimeoutMs: 50 }));
  const recording = createRecordingFetch();
  const paired = await pairAndStartBridge({
    cleanups: opts.cleanups,
    stateDir: opts.stateDir,
    relayWsUrl: bound.wsUrl,
    coreUrl: opts.coreUrl,
    hostId: opts.coreHostId,
    deviceId: 'mob-live-real',
    fetchFn: recording.fetchFn,
  });
  const profile = { hostId: paired.bundle.host_id };
  assert(profile.hostId === opts.coreHostId, 'real_core_paired_host_id_mismatch');
  assert(paired.store.hostId === opts.coreHostId, 'real_core_store_host_id_mismatch');
  const client = await connectE2eeClient(opts.cleanups, {
    bundle: paired.bundle, clientKeys: paired.clientKeys,
  });
  const response = await rpcRoundTrip(client, feedRpc('real-feed-1', { project: opts.coreProjectId }), 10000);
  assert(response.status === 200, `real_core_e2ee_feed_not_200:${JSON.stringify(response.body)}`);
  assert(response.body?.project_id === opts.coreProjectId, 'real_core_e2ee_feed_project_mismatch');
  assert(client.decryptErrors.length === 0, 'real_core_e2ee_decrypt_errors');
  const gate = verifyNativeFeedResult(recording.calls, response.body, {
    expectedHostId: opts.coreHostId,
    pairedHostId: profile.hostId,
    expectedProjectId: opts.coreProjectId,
  });
  assert(gate.native_feed_http_200 === true, `real_core_native_feed_not_200:${JSON.stringify(recording.calls)}`);
  assert(gate.fallback_requests === 0, `real_core_fallback_requests:${JSON.stringify(recording.calls)}`);
  assert(gate.ok === true, `real_core_native_feed_gate_failed:${JSON.stringify(gate)}`);
  return gate;
}

async function runRealCoreMode() {
  const pythonBin = process.env.SYNODX_PYTHON || 'python';
  if (!isSynodxPythonAvailable(pythonBin)) {
    console.log(JSON.stringify({
      status: 'not_executed', mode: 'real_synodx_core', reason: 'synodx_python_not_installed',
    }, null, 2));
    process.exitCode = 2;
    return;
  }
  const cleanups = [];
  let passedResult;
  try {
    const expectedProjectId = `s5-realcore-${randomBytes(4).toString('hex')}`;
    const isolated = createIsolatedTempRoot(cleanups, expectedProjectId);
    const core = await spawnRealCoreChild(
      pythonBin, isolated.childEnv, expectedProjectId, isolated.tmpProject,
    );
    cleanups.push(() => terminateProcessTree(core.child));
    const directFeed = core.body;
    assert(isRecord(directFeed) && directFeed.schema === MOBILE_FEED_SCHEMA, 'real_core_direct_feed_schema_mismatch');
    assert(directFeed.project_id === expectedProjectId, 'real_core_direct_feed_project_mismatch');
    const coreHostId = String(directFeed.host_id || '').trim();
    assert(coreHostId.length > 0, 'real_core_direct_feed_missing_host_id');
    const gate = await runRealCoreE2eeGate({
      cleanups,
      stateDir: isolated.stateDir,
      coreUrl: core.url,
      coreHostId,
      coreProjectId: expectedProjectId,
    });
    const negativeControlsPassed = runDeterministicNegativeControls(coreHostId, expectedProjectId);
    passedResult = {
      status: 'passed',
      mode: 'real_synodx_core',
      auth_mode: 'direct_loopback_read',
      host_id: coreHostId,
      project_id: expectedProjectId,
      native_feed_http_200: gate.native_feed_http_200,
      fallback_requests: gate.fallback_requests,
      negative_controls_passed: negativeControlsPassed,
    };
  } finally {
    const cleanupErrors = await disposeCleanups(cleanups);
    if (cleanupErrors.length > 0) {
      throw new AggregateError(cleanupErrors, 'real_core_cleanup_failed');
    }
  }
  console.log(JSON.stringify(passedResult, null, 2));
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--real-core')) await runRealCoreMode();
  else await runMockCoreMode();
}

main().catch((err) => {
  console.error(String(err?.stack ?? err));
  if (Array.isArray(err?.errors)) {
    for (const item of err.errors) console.error(String(item?.stack ?? item));
  }
  process.exitCode = 1;
});
