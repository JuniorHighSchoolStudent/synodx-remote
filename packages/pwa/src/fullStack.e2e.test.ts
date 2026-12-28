import { mkdtempSync, rmSync } from 'node:fs';
import http, { type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { act, createElement, type FunctionComponent } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { WebSocket as NodeWebSocket } from 'ws';
import { describe, expect, it, test } from 'vitest';
import { generateX25519KeyPair, MOBILE_FEED_SCHEMA, type MobileFeedSnapshot } from '@synodx/protocol';
import { createBlindRelayServer, type BlindRelayInstance } from '@synodx/relay';
import { HostBridgeStore, HostOutboundBridge, runBridgeCliCommand } from '@synodx/bridge';
import { App, type AppProps, type WindowLike } from './App.js';
import { loadHostProfileBook } from './lib/hostProfiles.js';
import { loadOrCreateDeviceKeyPair } from './lib/keyStore.js';
import { E2eeWssTransport, type LockManagerLike } from './lib/transport.js';
import {
  clickNode,
  createFakeMediaRecorderEnv,
  createMemoryStorage,
  createNodeWsAdapter,
  findAllByTag,
  findButtonByText,
  findByText,
  installMiniWindow,
  setInputValue,
  type FakeMediaRecorderEnv,
  type MiniNode,
  type MiniWindowFixture,
} from './testDomFixture.js';

const HOST_SECRET = 'e2e-host-secret-minimum-16-chars';
const TICKET_SECRET = 'e2e-ticket-secret-minimum-16-chars';
const PWA_BASE_URL = 'https://pwa.example/app';

interface CoreCall {
  method: string;
  path: string;
  query: Record<string, string>;
  authorization: string;
  body: Record<string, unknown>;
  status: number;
}

interface OneShotFeedDelay {
  arrived: Promise<void>;
  release: () => void;
  httpFinished: Promise<void>;
}

interface ObservedSocket {
  socketId: number;
  url: string;
  hostId: string | null;
  channelId: string | null;
  isOpen: boolean;
  closed: boolean;
  messageCount: number;
}

interface ObservedCloseEvent {
  socketId: number;
  url: string;
  code: number;
  reason: string;
}

interface LoopbackCore {
  url: string;
  calls: CoreCall[];
  delayNextFeed(): OneShotFeedDelay;
  close(): Promise<void>;
}

interface PairCliOutput {
  ok: boolean;
  host_id: string;
  device_id: string;
  pairing_fragment: string;
  pairing_url: string | null;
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

function tick(ms = 20): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function actTick(ms = 20): Promise<void> {
  await act(async () => { await tick(ms); });
}

async function clickAct(node: MiniNode): Promise<void> {
  await act(async () => {
    clickNode(node);
    await tick(20);
  });
}

async function waitForDom(condition: () => boolean, timeoutMs = 15000): Promise<void> {
  const start = Date.now();
  while (!condition()) {
    if (Date.now() - start > timeoutMs) throw new Error('full_stack_e2e_wait_timeout');
    await actTick(20);
  }
}

function requireButton(root: MiniNode, label: string): MiniNode {
  const node = findButtonByText(root, label);
  if (!node) throw new Error(`button not found: ${label}`);
  return node;
}

function requireInput(root: MiniNode, placeholder: string): MiniNode {
  const node = findAllByTag(root, 'INPUT').find((n) => n.getAttribute('placeholder') === placeholder);
  if (!node) throw new Error(`input not found: ${placeholder}`);
  return node;
}

/** MiniNode has no default input.type; React's onChange for text inputs requires it. */
function setReactTextInput(node: MiniNode, value: string): void {
  if (!Object.getOwnPropertyDescriptor(node, 'type')) {
    Object.defineProperty(node, 'type', { value: 'text', configurable: true, writable: true });
  }
  // react-dom loads in vitest's node environment with canUseDOM=false, so it uses
  // the legacy onpropertychange polyfill for text inputs: focusin registers the
  // active element, and keyup runs the value-tracker check that fires onChange.
  const legacy = node as MiniNode & {
    attachEvent?: (name: string, fn: unknown) => void;
    detachEvent?: (name: string, fn: unknown) => void;
  };
  if (!legacy.attachEvent) legacy.attachEvent = () => {};
  if (!legacy.detachEvent) legacy.detachEvent = () => {};
  node.dispatchEvent({ type: 'focusin' });
  setInputValue(node, value);
  node.dispatchEvent({ type: 'keyup' });
}

function isApprovalIntentCall(call: CoreCall): boolean {
  return call.method === 'POST'
    && (call.path === '/api/v1/intents' || call.path.startsWith('/api/v1/mobile/intents'));
}

function isVoiceCall(call: CoreCall): boolean {
  return call.path.endsWith('/voice/transcribe') || call.path.endsWith('/voice/intake');
}

/**
 * REV-009: continuous zero-gap dual-host audit over the ENTIRE slices beginning at the
 * exact UNFILTERED calls.length offsets captured at the dual-host pairing boundary.
 * Never pass a filtered count as a slice index.
 */
function auditDualHostCalls(
  coreACalls: CoreCall[],
  coreBCalls: CoreCall[],
  dualHostCoreACallOffset: number,
  dualHostCoreBCallOffset: number,
): void {
  if (!Number.isInteger(dualHostCoreACallOffset) || dualHostCoreACallOffset < 0
    || dualHostCoreACallOffset > coreACalls.length
    || !Number.isInteger(dualHostCoreBCallOffset) || dualHostCoreBCallOffset < 0
    || dualHostCoreBCallOffset > coreBCalls.length) {
    throw new Error('dual_host_audit_invalid_unfiltered_offset');
  }
  const aSlice = coreACalls.slice(dualHostCoreACallOffset);
  const bSlice = coreBCalls.slice(dualHostCoreBCallOffset);

  const aIntents = aSlice.filter(isApprovalIntentCall);
  if (aIntents.length !== 0) {
    throw new Error(`dual_host_audit_host_a_unexpected_intents: ${JSON.stringify(aIntents)}`);
  }
  const aTranscribe = aSlice.filter((c) => c.path.endsWith('/voice/transcribe'));
  const aIntake = aSlice.filter((c) => c.path.endsWith('/voice/intake'));
  if (aSlice.filter(isVoiceCall).length !== 2
    || aTranscribe.length !== 1 || aTranscribe[0]!.authorization !== 'Bearer tok-a'
    || aIntake.length !== 1 || aIntake[0]!.authorization !== 'Bearer tok-a') {
    throw new Error('dual_host_audit_host_a_unexpected_voice_calls');
  }

  const bIntents = bSlice.filter(isApprovalIntentCall);
  if (bIntents.length !== 1
    || bIntents[0]!.authorization !== 'Bearer tok-b'
    || bIntents[0]!.body.expected_revision !== 1
    || (bIntents[0]!.body.payload as { help_id?: string } | undefined)?.help_id !== 'help:201') {
    throw new Error('dual_host_audit_host_b_unexpected_intents');
  }
  if (bSlice.filter(isVoiceCall).length !== 0) {
    throw new Error('dual_host_audit_host_b_unexpected_voice_calls');
  }
}

/**
 * REV-010 / R4-REV-008: settlement is scoped strictly to `delayedHostASocket.socketId`
 * and BOTH branches (close and delivery) are gated on `httpFinished` settling first.
 * Closure of the exact socket is observed continuously even before `httpFinished`
 * resolves (recorded as `exactSocketClosed`), and any rejection of `httpFinished`
 * propagates instead of allowing `'closed'` to succeed. The delivery message baseline
 * is re-armed at httpFinished so an earlier unrelated message cannot masquerade as the
 * delayed response.
 */
async function waitForDelayedSocketSettlement(config: {
  delayedHostASocket: ObservedSocket;
  observedCloseEvents: ObservedCloseEvent[];
  /** Post-switch messageCount captured right before delayedFeed.release(). */
  delayedMessageBaseline: number;
  httpFinished: Promise<void>;
  tick?: () => Promise<void>;
  timeoutMs?: number;
}): Promise<'closed' | 'delivered'> {
  const {
    delayedHostASocket, observedCloseEvents, delayedMessageBaseline,
    httpFinished, tick = () => actTick(20), timeoutMs = 3000,
  } = config;
  const start = Date.now();
  const isThisSocketClosed = () =>
    delayedHostASocket.closed
    || observedCloseEvents.some((ev) => ev.socketId === delayedHostASocket.socketId);
  // Continuously observe whether the exact delayed socket closed (including before
  // httpFinished resolves) without settling early. A rejected httpFinished is recorded
  // and rethrown below so it can never resolve 'closed'.
  let exactSocketClosed = isThisSocketClosed();
  const httpState: {
    settled: 'pending' | 'resolved' | 'rejected';
    error: unknown;
    postHttpFinishedMessageBaseline: number | null;
  } = { settled: 'pending', error: undefined, postHttpFinishedMessageBaseline: null };
  void Promise.resolve(httpFinished).then(() => {
    httpState.settled = 'resolved';
    // Arm the delivery baseline at the exact moment httpFinished resolves so neither
    // an earlier unrelated message nor a message arriving in the microtask gap can
    // masquerade as the delayed response.
    httpState.postHttpFinishedMessageBaseline = Math.max(
      delayedMessageBaseline,
      delayedHostASocket.messageCount,
    );
  }, (err: unknown) => {
    httpState.settled = 'rejected';
    httpState.error = err;
  });
  for (;;) {
    exactSocketClosed = exactSocketClosed || isThisSocketClosed();
    if (httpState.settled === 'rejected') throw httpState.error;
    if (httpState.settled === 'resolved') break;
    if (Date.now() - start > timeoutMs) throw new Error('delayed_socket_settlement_timeout');
    await tick();
  }
  // httpFinished has resolved: only now may either branch settle.
  // Close branch: ONLY the exact delayed Host A socket closes.
  if (exactSocketClosed || isThisSocketClosed()) return 'closed';
  for (;;) {
    if (isThisSocketClosed()) return 'closed';
    // Delivery branch: message on THAT socket strictly after httpFinished (hence after release).
    if (delayedHostASocket.messageCount > httpState.postHttpFinishedMessageBaseline!) return 'delivered';
    if (Date.now() - start > timeoutMs) throw new Error('delayed_socket_settlement_timeout');
    await tick();
  }
}

/** REV-011: require exactly ONE currently open socket for the host; never pick the oldest. */
function findActiveOpenSocketForHost(observedSockets: ObservedSocket[], hostId: string): ObservedSocket {
  const openSockets = observedSockets.filter((s) => s.hostId === hostId && s.isOpen && !s.closed);
  if (openSockets.length !== 1) {
    throw new Error(
      `expected exactly 1 active open socket for ${hostId}, found ${openSockets.length}`
      + ` (socketIds: ${openSockets.map((s) => s.socketId).join(',')})`,
    );
  }
  return openSockets[0]!;
}

async function switchHostByLabel(root: MiniNode, hostId: string): Promise<void> {
  const select = findAllByTag(root, 'SELECT').find((n) => n.getAttribute('aria-label') === '切换主机');
  if (!select) throw new Error('topbar host switcher not found');
  const option = select.options.find((o) => o.textContent.includes(`(${hostId})`));
  if (!option) throw new Error(`host option not found: ${hostId}`);
  await act(async () => {
    setInputValue(select, option.getAttribute('value') ?? '');
    await tick(30);
  });
}

async function startLoopbackCore(config: {
  hostId: string;
  projectId: string;
  approvalId: string;
  approvalTitle: string;
  casConflict?: boolean;
}): Promise<LoopbackCore> {
  const calls: CoreCall[] = [];
  let inboxRevision = 1;
  let conflictDelivered = false;
  let resolved = false;
  let pendingFeedDelay: {
    signal: () => void;
    wait: Promise<void>;
    attachFinish: (res: ServerResponse) => void;
  } | null = null;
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
      if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
        const snapshot: MobileFeedSnapshot = {
          schema: MOBILE_FEED_SCHEMA,
          host_id: config.hostId,
          project_id: config.projectId,
          dispatch_state: 'awaiting_owner',
          inbox_revision: inboxRevision,
          pending_approvals: resolved ? [] : [{
            id: config.approvalId,
            kind: 'help_request',
            title: config.approvalTitle,
            summary: '请确认本次操作',
            status: 'open',
            expected_revision: inboxRevision,
          }],
          active_tasks: [],
          latest_cursor: `ep-${config.hostId}:${inboxRevision}`,
        };
        payload = snapshot;
      } else if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
        const expectedRevision = body.expected_revision;
        const idempotencyKey = body.idempotency_key;
        const hasIdempotencyKey = typeof idempotencyKey === 'string' && idempotencyKey.length > 0;
        if (config.casConflict && !conflictDelivered && expectedRevision === 1) {
          conflictDelivered = true;
          inboxRevision = 2;
          status = 409;
          payload = { error: 'revision_conflict' };
        } else if (hasIdempotencyKey && expectedRevision === inboxRevision
          && (config.casConflict ? expectedRevision === 2 : expectedRevision === 1)) {
          resolved = true;
          inboxRevision += 1;
          status = 200;
          payload = { ok: true };
        } else {
          status = 409;
          payload = { error: 'revision_conflict' };
        }
      } else if (req.method === 'POST' && url.pathname === '/api/v1/voice/transcribe') {
        payload = { transcript: '部署已确认' };
      } else if (req.method === 'POST' && url.pathname === '/api/v1/voice/intake') {
        payload = { ok: true };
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
      // One-shot hook to hold a Host A feed response while the UI switches hosts.
      if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed' && pendingFeedDelay) {
        const gate = pendingFeedDelay;
        pendingFeedDelay = null;
        gate.signal();
        await gate.wait;
        // REV-006: attach the res 'finish' promise right when the gate is released so the
        // delayed HTTP response completion is observed deterministically.
        gate.attachFinish(res);
      }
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
    delayNextFeed(): OneShotFeedDelay {
      let signal!: () => void;
      let release!: () => void;
      let resolveHttpFinished!: () => void;
      const arrived = new Promise<void>((resolve) => { signal = resolve; });
      const wait = new Promise<void>((resolve) => { release = resolve; });
      const httpFinished = new Promise<void>((resolve) => { resolveHttpFinished = resolve; });
      pendingFeedDelay = {
        signal, wait,
        attachFinish: (res) => { res.once('finish', resolveHttpFinished); },
      };
      return { arrived, release, httpFinished };
    },
    close: () => new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    }),
  };
}

describe('S5 Wave 2A mounted full-stack E2E', () => {
  it(
    'drives pairing import, approval CAS recovery, multi-host switch, two-step voice API, and relay 1001 drain',
    async () => {
      const cores: LoopbackCore[] = [];
      const bridges: HostOutboundBridge[] = [];
      const relays: BlindRelayInstance[] = [];
      const tempDirs: string[] = [];
      let root: Root | null = null;
      let fixture: MiniWindowFixture | null = null;
      let mediaEnv: FakeMediaRecorderEnv | null = null;
      const unhandledRejections: unknown[] = [];
      // REV-006 / REV-007: per-socket transport instrumentation for deterministic
      // delivery/close settlement and active-socket-scoped 1001 drain assertions.
      const observedSockets: ObservedSocket[] = [];
      let nextSocketId = 0;
      const observedCloseEvents: ObservedCloseEvent[] = [];
      const waitForObservedClose = async (
        pred: (ev: ObservedCloseEvent) => boolean,
        baselineIndex: number,
        timeoutMs = 5000,
      ): Promise<ObservedCloseEvent> => {
        const start = Date.now();
        for (;;) {
          const found = observedCloseEvents.slice(baselineIndex).find(pred);
          if (found) return found;
          if (Date.now() - start > timeoutMs) throw new Error('full_stack_e2e_close_wait_timeout');
          await actTick(20);
        }
      };
      const countVoiceAndIntentCalls = (core: LoopbackCore): number =>
        core.calls.filter((c) => c.path.startsWith('/api/v1/voice/') || c.path === '/api/v1/intents').length;
      const onUnhandledRejection = (reason: unknown) => { unhandledRejections.push(reason); };
      process.on('unhandledRejection', onUnhandledRejection);
      // Node 24's global Navigator has getter-only userAgent/locks; provide a plain
      // prototype so createFakeMediaRecorderEnv / installMiniWindow can extend it safely.
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      Object.defineProperty(globalThis, 'navigator', {
        value: { userAgent: 'node' },
        configurable: true,
        writable: true,
      });
      let originalFailure: unknown = null;

      try {
        // ---- Scenario 1: #pair= fragment import -> URL scrub -> live E2EE WSS feed ----
        const coreA = await startLoopbackCore({
          hostId: 'host-a',
          projectId: 'proj-alpha',
          approvalId: 'help:101',
          approvalTitle: 'Deploy approval alpha',
          casConflict: true,
        });
        cores.push(coreA);
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        relays.push(relay);
        const bound = await relay.listen(0, '127.0.0.1');
        const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'synodx-s5-e2e-'));
        tempDirs.push(tempRoot);
        const stateDirA = path.join(tempRoot, 'host-a');
        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };

        // Install fake media env BEFORE mounting App so VoiceBar's effect sees getUserMedia/MediaRecorder.
        mediaEnv = createFakeMediaRecorderEnv(new Uint8Array([1, 2, 3, 4, 5, 6]));
        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);
        const pairResA = await runBridgeCliCommand([
          'pair',
          '--device-id', 'mob-1',
          '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner',
          '--device-token', 'tok-a',
          '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDirA,
          '--host-id', 'host-a',
        ], env);
        expect(pairResA.exitCode).toBe(0);
        const pairA = JSON.parse(pairResA.stdout) as PairCliOutput;
        expect(pairA.ok).toBe(true);
        expect(pairA.host_id).toBe('host-a');
        expect(pairA.pairing_fragment.startsWith('#pair=')).toBe(true);
        expect(pairA.pairing_url?.startsWith(PWA_BASE_URL)).toBe(true);

        const storeA = await HostBridgeStore.openExisting(stateDirA);
        const bridgeA = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: coreA.url,
          store: storeA,
        });
        bridges.push(bridgeA);
        await bridgeA.start();

        fixture = installMiniWindow({ hash: pairA.pairing_fragment, storage });
        root = createRoot(fixture.container as unknown as Element);
        const appProps: AppProps = {
          storage,
          locks,
          windowTarget: fixture.window as unknown as WindowLike,
          transportFactory: (profile) => new E2eeWssTransport(profile, {
            storage,
            locks,
            wsFactory: (url) => {
              const socketId = ++nextSocketId;
              const parsedUrl = new URL(url);
              const hostId = parsedUrl.searchParams.get('host_id');
              const channelId = parsedUrl.searchParams.get('device_id');
              const socket = createNodeWsAdapter(NodeWebSocket as never)(url);
              const record: ObservedSocket = {
                socketId, url, hostId, channelId, isOpen: false, closed: false, messageCount: 0,
              };
              observedSockets.push(record);
              // E2eeWssTransport assigns handlers after wsFactory returns; intercept via
              // accessors so open/message/close are recorded without losing its handlers.
              let transportOnOpen: ((ev: unknown) => void) | null = null;
              Object.defineProperty(socket, 'onopen', {
                configurable: true,
                get: () => transportOnOpen && ((ev: unknown) => {
                  record.isOpen = true;
                  transportOnOpen?.(ev);
                }),
                set: (fn: ((ev: unknown) => void) | null) => { transportOnOpen = fn; },
              });
              let transportOnMessage: ((ev: { data: unknown }) => void) | null = null;
              Object.defineProperty(socket, 'onmessage', {
                configurable: true,
                get: () => transportOnMessage && ((ev: { data: unknown }) => {
                  record.messageCount += 1;
                  transportOnMessage?.(ev);
                }),
                set: (fn: ((ev: { data: unknown }) => void) | null) => { transportOnMessage = fn; },
              });
              let transportOnClose: ((ev: { code?: number; reason?: string }) => void) | null = null;
              Object.defineProperty(socket, 'onclose', {
                configurable: true,
                get: () => transportOnClose && ((ev: { code?: number; reason?: string }) => {
                  record.isOpen = false;
                  record.closed = true;
                  observedCloseEvents.push({
                    socketId, url, code: ev.code ?? 0, reason: ev.reason ?? '',
                  });
                  transportOnClose?.(ev);
                }),
                set: (fn: ((ev: { code?: number; reason?: string }) => void) | null) => {
                  transportOnClose = fn;
                },
              });
              return socket;
            },
            reconnectDelayMs: 50,
          }),
        };
        await act(async () => {
          root!.render(createElement(App as FunctionComponent<AppProps>, appProps));
          await tick(40);
        });

        expect(fixture.replaceStateCalls.some((url) => url === '/app/')).toBe(true);
        expect(String((fixture.window.location as { hash?: string }).hash ?? '').includes('#pair=')).toBe(false);
        await waitForDom(() => loadHostProfileBook(storage).hosts.some((h) => h.profile.hostId === 'host-a'));
        await waitForDom(() => coreA.calls.some((c) => c.method === 'GET' && c.path === '/api/v1/mobile/feed'));
        expect(coreA.calls.find((c) => c.path === '/api/v1/mobile/feed')?.authorization).toBe('Bearer tok-a');
        await waitForDom(() => fixture!.container.textContent.includes('proj-alpha'));
        await waitForDom(() => fixture!.container.textContent.includes('E2EE WSS 已连接')
          || fixture!.container.textContent.includes('宿主机在线'));

        await clickAct(requireButton(fixture.container, '审批'));
        await waitForDom(() => fixture!.container.textContent.includes('Deploy approval alpha'));
        expect(findByText(fixture.container, 'Deploy approval alpha')).not.toBeNull();

        // ---- Scenario 2: approval CAS 409 -> 200 recovery ----
        await clickAct(requireButton(fixture.container, '批准'));
        await waitForDom(() => coreA.calls.some((c) => c.path === '/api/v1/intents' && c.status === 409));
        const conflictCall = coreA.calls.find((c) => c.path === '/api/v1/intents' && c.status === 409)!;
        expect(conflictCall.body.expected_revision).toBe(1);
        expect(typeof conflictCall.body.idempotency_key).toBe('string');
        expect(conflictCall.body.idempotency_key).not.toBe('');

        // Explicit refresh in the feed tab, then retry approval with the advanced revision.
        await clickAct(requireButton(fixture.container, '进度'));
        await clickAct(requireButton(fixture.container, '刷新'));
        await waitForDom(() => coreA.calls.filter((c) => c.path === '/api/v1/mobile/feed').length >= 3);
        await clickAct(requireButton(fixture.container, '审批'));
        await waitForDom(() => findButtonByText(fixture!.container, '批准') !== null);
        await clickAct(requireButton(fixture.container, '批准'));
        await waitForDom(() => coreA.calls.some((c) => c.path === '/api/v1/intents' && c.status === 200));
        const acceptedCall = coreA.calls.find((c) => c.path === '/api/v1/intents' && c.status === 200)!;
        expect(acceptedCall.body.expected_revision).toBe(2);
        expect(typeof acceptedCall.body.idempotency_key).toBe('string');
        expect(acceptedCall.body.idempotency_key).not.toBe('');
        expect(coreA.calls.filter((c) => c.path === '/api/v1/intents').map((c) => c.status)).toEqual([409, 200]);
        // REV-009: exact UNFILTERED calls.length offset for Host A at the dual-host boundary,
        // recorded right after Host A's initial approval CAS 409 -> 200 completed.
        const dualHostCoreACallOffset = coreA.calls.length;

        // ---- Scenario 3: multi-host switch over two live Bridges on one Relay ----
        const coreB = await startLoopbackCore({
          hostId: 'host-b',
          projectId: 'proj-beta',
          approvalId: 'help:201',
          approvalTitle: 'Beta release check',
        });
        cores.push(coreB);
        // REV-009: exact UNFILTERED calls.length offset for Host B at the dual-host boundary,
        // recorded right after Host B's Core exists and BEFORE pairing Host B or starting bridgeB.
        const dualHostCoreBCallOffset = coreB.calls.length;
        const stateDirB = path.join(tempRoot, 'host-b');
        const pairResB = await runBridgeCliCommand([
          'pair',
          '--device-id', 'mob-2',
          '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner',
          '--device-token', 'tok-b',
          '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDirB,
          '--host-id', 'host-b',
        ], env);
        expect(pairResB.exitCode).toBe(0);
        const pairB = JSON.parse(pairResB.stdout) as PairCliOutput;
        expect(pairB.host_id).toBe('host-b');
        expect(pairB.pairing_url).not.toBeNull();

        const storeB = await HostBridgeStore.openExisting(stateDirB);
        const bridgeB = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: coreB.url,
          store: storeB,
        });
        bridges.push(bridgeB);
        await bridgeB.start();
        // REV-007: capture both hosts' call baselines around every action and switch.
        const captureBaselines = () => ({ aBaseline: coreA.calls.length, bBaseline: coreB.calls.length });
        const assertNoCrossHostLeak = (
          label: string,
          baselines: { aBaseline: number; bBaseline: number },
          activeHost: 'host-a' | 'host-b',
        ) => {
          if (activeHost === 'host-a') {
            expect(coreB.calls.length, `${label}: Host B received requests while Host A active`)
              .toBe(baselines.bBaseline);
          } else {
            expect(coreA.calls.length, `${label}: Host A received requests while Host B active`)
              .toBe(baselines.aBaseline);
          }
        };

        let baselines = captureBaselines();
        await clickAct(requireButton(fixture.container, '连接'));
        await act(async () => {
          setReactTextInput(requireInput(fixture!.container, '一键导入配对链接 / 二维码内容'), pairB.pairing_url!);
          await tick(20);
        });
        await clickAct(requireButton(fixture.container, '导入配对'));
        await waitForDom(() => coreB.calls.some((c) => c.method === 'GET' && c.path === '/api/v1/mobile/feed'));
        expect(coreB.calls.find((c) => c.path === '/api/v1/mobile/feed')?.authorization).toBe('Bearer tok-b');
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        assertNoCrossHostLeak('pair import host-b', baselines, 'host-b');
        expect(coreB.calls.length).toBeGreaterThan(baselines.bBaseline);

        baselines = captureBaselines();
        await clickAct(requireButton(fixture.container, '审批'));
        await waitForDom(() => fixture!.container.textContent.includes('Beta release check'));
        assertNoCrossHostLeak('approvals tab host-b', baselines, 'host-b');
        expect(fixture.container.textContent).not.toContain('proj-alpha');
        expect(fixture.container.textContent).not.toContain('Deploy approval alpha');
        expect(loadHostProfileBook(storage).hosts.map((h) => h.profile.hostId).sort()).toEqual(['host-a', 'host-b']);

        // REV-005: exercise Host B's own approval while BOTH hosts are paired and Host A is inactive.
        // Wait for the approval UI acknowledgment (notice + empty pending list), not just the Core call.
        baselines = captureBaselines();
        const aIntentsBeforeBApproval = coreA.calls.filter((c) => c.path === '/api/v1/intents').length;
        await clickAct(requireButton(fixture.container, '批准'));
        await waitForDom(() => fixture!.container.textContent.includes('已提交：批准')
          && fixture!.container.textContent.includes('当前无待审批事项。'));
        assertNoCrossHostLeak('approve host-b while host-a inactive', baselines, 'host-b');
        const bApprovalIntents = coreB.calls.filter((c) => c.path === '/api/v1/intents');
        expect(bApprovalIntents.length).toBeGreaterThan(0);
        const bApprovalIntent = bApprovalIntents[bApprovalIntents.length - 1]!;
        expect(bApprovalIntent.authorization).toBe('Bearer tok-b');
        expect(bApprovalIntent.status).toBe(200);
        expect(bApprovalIntent.body.expected_revision).toBe(1);
        expect(typeof bApprovalIntent.body.idempotency_key).toBe('string');
        expect(bApprovalIntent.body.idempotency_key).not.toBe('');
        expect(coreA.calls.filter((c) => c.path === '/api/v1/intents').length).toBe(aIntentsBeforeBApproval);

        // Both hosts' approvals were resolved, so neither feed has pending approvals now.
        baselines = captureBaselines();
        await switchHostByLabel(fixture.container, 'host-a');
        await waitForDom(() => fixture!.container.textContent.includes('proj-alpha'));
        assertNoCrossHostLeak('switch -> host-a', baselines, 'host-a');
        expect(coreA.calls.length).toBeGreaterThan(baselines.aBaseline);
        expect(fixture.container.textContent).not.toContain('proj-beta');
        expect(fixture.container.textContent).not.toContain('Beta release check');

        baselines = captureBaselines();
        await switchHostByLabel(fixture.container, 'host-b');
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        expect(fixture.container.textContent).not.toContain('Beta release check');
        assertNoCrossHostLeak('switch -> host-b', baselines, 'host-b');
        expect(coreB.calls.length).toBeGreaterThan(baselines.bBaseline);
        expect(fixture.container.textContent).not.toContain('proj-alpha');

        baselines = captureBaselines();
        await switchHostByLabel(fixture.container, 'host-a');
        await waitForDom(() => fixture!.container.textContent.includes('proj-alpha'));
        assertNoCrossHostLeak('switch -> host-a (2)', baselines, 'host-a');
        expect(coreA.calls.length).toBeGreaterThan(baselines.aBaseline);
        expect(fixture.container.textContent).not.toContain('proj-beta');

        // REV-006: stale delayed Host A feed response must never revert the mounted Host B UI.
        await clickAct(requireButton(fixture.container, '进度'));
        const delayedFeed = coreA.delayNextFeed();
        baselines = captureBaselines();
        await clickAct(requireButton(fixture.container, '刷新'));
        await delayedFeed.arrived;
        expect(coreA.calls.length).toBe(baselines.aBaseline + 1);
        assertNoCrossHostLeak('delayed refresh host-a', baselines, 'host-a');
        // REV-010: capture the EXACT delayed Host A socket BEFORE releasing delayedFeed.release().
        const delayedHostASocket = findActiveOpenSocketForHost(observedSockets, 'host-a');
        expect(delayedHostASocket, 'expected the unique active open Host A socket for the delayed feed')
          .toBeDefined();

        baselines = captureBaselines();
        await switchHostByLabel(fixture.container, 'host-b');
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        assertNoCrossHostLeak('switch -> host-b during delayed A response', baselines, 'host-b');
        expect(coreB.calls.length).toBeGreaterThan(baselines.bBaseline);
        const bCallsBeforeRelease = coreB.calls.length;
        // REV-010: post-switch baseline captured AFTER the switch is initiated and
        // immediately BEFORE delayedFeed.release(); settlement is scoped strictly to
        // delayedHostASocket (its own close, or a post-httpFinished message on it).
        const delayedMessageBaseline = delayedHostASocket.messageCount;
        const settlementPromise = waitForDelayedSocketSettlement({
          delayedHostASocket,
          observedCloseEvents,
          delayedMessageBaseline,
          httpFinished: delayedFeed.httpFinished,
        });
        await act(async () => { delayedFeed.release(); });
        await delayedFeed.httpFinished;
        expect(['closed', 'delivered']).toContain(await settlementPromise);
        await act(async () => { await Promise.resolve(); });
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        expect(fixture.container.textContent).toContain('proj-beta');
        expect(fixture.container.textContent).not.toContain('proj-alpha');
        // WP-S6-3: the already in-flight Host A feed RPC performs at most one supplementary
        // GET /api/v1/inbox on coreA after its delayed feed HTTP 200 (for S6 positive
        // resolved_help_ids extraction). That read belongs to the in-flight Host A RPC,
        // not to a new PWA cross-host request; no other coreA traffic is permitted.
        const extraHostACalls = coreA.calls.slice(baselines.aBaseline);
        expect(extraHostACalls.length, 'release stale A response while host-b active: at most 1 supplementary coreA call')
          .toBeLessThanOrEqual(1);
        expect(extraHostACalls.every((c) => c.method === 'GET' && c.path === '/api/v1/inbox'),
          'release stale A response while host-b active: only supplementary GET /api/v1/inbox allowed')
          .toBe(true);
        expect(extraHostACalls.filter((c) => c.path === '/api/v1/mobile/feed')).toEqual([]);
        expect(extraHostACalls.filter((c) => c.method === 'POST' && c.path === '/api/v1/intents')).toEqual([]);
        expect(extraHostACalls.filter((c) => c.method === 'POST' && c.path.startsWith('/api/v1/voice/'))).toEqual([]);
        expect(coreB.calls.length).toBe(bCallsBeforeRelease);

        baselines = captureBaselines();
        await switchHostByLabel(fixture.container, 'host-a');
        await waitForDom(() => fixture!.container.textContent.includes('proj-alpha'));
        assertNoCrossHostLeak('switch -> host-a for voice', baselines, 'host-a');
        expect(coreA.calls.length).toBeGreaterThan(baselines.aBaseline);

        // ---- Scenario 4: two-step Voice API contract ----
        expect(mediaEnv.startedCount).toBe(0);
        await waitForDom(() => findButtonByText(fixture!.container, '录音') !== null);
        baselines = captureBaselines();
        await clickAct(requireButton(fixture.container, '录音'));
        await waitForDom(() => mediaEnv!.startedCount >= 1 && findButtonByText(fixture!.container, '停止') !== null);
        assertNoCrossHostLeak('voice record host-a', baselines, 'host-a');

        // REV-005: capture the inactive host's voice/intent baseline BEFORE triggering transcribe.
        baselines = captureBaselines();
        const bVoiceIntentBaselineTranscribe = countVoiceAndIntentCalls(coreB);
        await clickAct(requireButton(fixture.container, '停止'));
        await waitForDom(() => coreA.calls.some((c) => c.path === '/api/v1/voice/transcribe'));
        const transcribeCall = coreA.calls.find((c) => c.path === '/api/v1/voice/transcribe')!;
        expect(transcribeCall.body.filename).toBe('clip.webm');
        expect(transcribeCall.body.locale).toBe('zh-CN');
        expect(Buffer.from(String(transcribeCall.body.audio_b64), 'base64')).toEqual(Buffer.from([1, 2, 3, 4, 5, 6]));
        // Wait for the completed UI acknowledgment: transcript rendered in VoiceBar.
        await waitForDom(() => requireInput(fixture!.container, '输入法语音口述或输入指令…').value === '部署已确认'
          && fixture!.container.textContent.includes('本机离线 STT 转写完成'));
        assertNoCrossHostLeak('voice transcribe UI ack host-a', baselines, 'host-a');
        expect(countVoiceAndIntentCalls(coreB)).toBe(bVoiceIntentBaselineTranscribe);

        // REV-005: capture the inactive host's voice/intent baseline BEFORE triggering intake.
        baselines = captureBaselines();
        const bVoiceIntentBaselineIntake = countVoiceAndIntentCalls(coreB);
        await clickAct(requireButton(fixture.container, '派活'));
        await waitForDom(() => coreA.calls.some((c) => c.path === '/api/v1/voice/intake'));
        const intakeCall = coreA.calls.find((c) => c.path === '/api/v1/voice/intake')!;
        expect(intakeCall.body).toEqual({
          project_id: 'proj-alpha',
          raw_transcript: '部署已确认',
          source: 'local_stt',
          locale: 'zh-CN',
          submit_as_help_request: true,
          dispatch_turn: true,
          mode: 'ask',
        });
        // Wait for the completed UI acknowledgment: VoiceBar cleared + dispatch notice.
        await waitForDom(() => fixture!.container.textContent.includes('已加密下发指令')
          && requireInput(fixture!.container, '输入法语音口述或输入指令…').value === '');
        assertNoCrossHostLeak('voice intake UI ack host-a', baselines, 'host-a');
        expect(countVoiceAndIntentCalls(coreB)).toBe(bVoiceIntentBaselineIntake);

        // ---- Scenario 5: Relay 1001 graceful drain (REV-007 / REV-008) ----
        // Wait until VoiceBar has fully completed (notice + cleared input) before snapshotting storage.
        await waitForDom(() => fixture!.container.textContent.includes('宿主机在线')
          || fixture!.container.textContent.includes('E2EE WSS 已连接'));
        const writesBeforeDrain = storage.writeLog.length;
        const snapshotBeforeDrain = Object.fromEntries(storage.map.entries());
        // REV-011: prove the active transport socket identity before Relay 1001 drain;
        // a leaked older still-open Host A socket fails loudly instead of being picked.
        const activeDrainSocket = findActiveOpenSocketForHost(observedSockets, 'host-a');
        expect(activeDrainSocket, 'expected the unique active open Host A socket before relay.close()')
          .toBeDefined();
        expect(activeDrainSocket!.isOpen).toBe(true);
        expect(activeDrainSocket!.closed).toBe(false);
        const activeSocketId = activeDrainSocket!.socketId;
        const closeEventBaseline = observedCloseEvents.length;
        await relay.close({ drainTimeoutMs: 150 });
        await waitForDom(() => fixture!.container.textContent.includes('连接中断')
          && !fixture!.container.textContent.includes('宿主机在线')
          && !fixture!.container.textContent.includes('E2EE WSS 已连接'));
        const drainCloseEvent = await waitForObservedClose(
          (ev) => ev.socketId === activeSocketId,
          closeEventBaseline,
        );
        expect(drainCloseEvent).toMatchObject({
          socketId: activeSocketId,
          code: 1001,
          reason: 'relay_shutting_down',
        });
        await actTick(60);
        expect(storage.writeLog.length).toBe(writesBeforeDrain);
        expect(Object.fromEntries(storage.map.entries())).toEqual(snapshotBeforeDrain);
        expect(unhandledRejections).toEqual([]);

        // REV-009: final continuous zero-gap dual-host audit over the ENTIRE slices from the
        // exact unfiltered calls.length offsets (including the delayed-response interval).
        auditDualHostCalls(coreA.calls, coreB.calls, dualHostCoreACallOffset, dualHostCoreBCallOffset);
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        const cleanupErrors: unknown[] = [];
        const disposeStep = async (label: string, fn: () => Promise<void> | void) => {
          try {
            await fn();
          } catch (err) {
            cleanupErrors.push(
              new Error(`${label} cleanup failed: ${err instanceof Error ? err.message : String(err)}`, { cause: err }),
            );
          }
        };
        // Reverse acquisition order; each step is isolated so all resources get disposed.
        await disposeStep('root unmount', async () => {
          if (root) {
            await act(async () => { root!.unmount(); });
            root = null;
          }
        });
        await disposeStep('mini window fixture', () => {
          fixture?.dispose();
          fixture = null;
        });
        await disposeStep('fake media env', () => {
          mediaEnv?.restore();
          mediaEnv = null;
        });
        for (const bridge of bridges.splice(0).reverse()) {
          await disposeStep('bridge stop', () => bridge.stop());
        }
        for (const relay of relays.splice(0).reverse()) {
          await disposeStep('relay close', () => relay.close({ drainTimeoutMs: 50 }));
        }
        for (const core of cores.splice(0).reverse()) {
          await disposeStep('core close', () => core.close());
        }
        for (const dir of tempDirs.splice(0).reverse()) {
          await disposeStep('temp dir removal', () => rmSync(dir, { recursive: true, force: true }));
        }
        await disposeStep('navigator restore', () => {
          if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
          else delete (globalThis as Record<string, unknown>).navigator;
        });
        await disposeStep('unhandledRejection listener removal', () => {
          process.off('unhandledRejection', onUnhandledRejection);
        });
        if (cleanupErrors.length > 0) {
          const aggregate = new AggregateError(cleanupErrors, 'full_stack_e2e_cleanup_failed');
          if (originalFailure !== null) {
            (originalFailure as Error & { cleanupErrors?: AggregateError }).cleanupErrors = aggregate;
          } else {
            throw aggregate;
          }
        }
      }
    },
    60_000,
  );

  describe('S5 Wave 2A remediation audit helpers', () => {
    const syntheticCall = (path: string, overrides: Partial<CoreCall> = {}): CoreCall => ({
      method: 'GET',
      path,
      query: {},
      authorization: 'Bearer tok-a',
      body: {},
      status: 200,
      ...overrides,
    });

    test('auditDualHostCalls detects delayed cross-host intent during unobserved interval', () => {
      const coreACalls: CoreCall[] = [
        // Pre-boundary Host A calls (initial approval CAS 409 -> 200 resolved before pairing B).
        syntheticCall('/api/v1/mobile/feed'),
        syntheticCall('/api/v1/intents', {
          method: 'POST', status: 409, authorization: 'Bearer tok-a',
          body: { expected_revision: 1, payload: { help_id: 'help:101' } },
        }),
        syntheticCall('/api/v1/intents', {
          method: 'POST', status: 200, authorization: 'Bearer tok-a',
          body: { expected_revision: 2, payload: { help_id: 'help:101' } },
        }),
        // ---- dualHostCoreACallOffset = 3 (unfiltered calls.length) ----
        syntheticCall('/api/v1/mobile/feed'),
        syntheticCall('/api/v1/voice/transcribe', { method: 'POST', authorization: 'Bearer tok-a' }),
        // Delayed leaked Host A approval intent arriving during the host-switch interval.
        syntheticCall('/api/v1/intents', {
          method: 'POST', status: 200, authorization: 'Bearer tok-a',
          body: { expected_revision: 2, payload: { help_id: 'help:101' } },
        }),
        syntheticCall('/api/v1/voice/intake', { method: 'POST', authorization: 'Bearer tok-a' }),
        syntheticCall('/api/v1/mobile/feed'),
      ];
      const coreBCalls: CoreCall[] = [
        syntheticCall('/api/v1/mobile/feed', { authorization: 'Bearer tok-b' }),
        // ---- dualHostCoreBCallOffset = 1 (unfiltered calls.length) ----
        syntheticCall('/api/v1/mobile/feed', { authorization: 'Bearer tok-b' }),
        syntheticCall('/api/v1/intents', {
          method: 'POST', status: 200, authorization: 'Bearer tok-b',
          body: { expected_revision: 1, payload: { help_id: 'help:201' } },
        }),
        syntheticCall('/api/v1/mobile/feed', { authorization: 'Bearer tok-b' }),
      ];
      expect(() => auditDualHostCalls(coreACalls, coreBCalls, 3, 1))
        .toThrow(/dual_host_audit_host_a_unexpected_intents/);
      // The same log without the delayed leak passes: proves the failure is the leak itself.
      coreACalls.splice(5, 1);
      expect(() => auditDualHostCalls(coreACalls, coreBCalls, 3, 1)).not.toThrow();
    });

    test('waitForDelayedSocketSettlement ignores unrelated socket close and pre-httpFinished message', async () => {
      const delayedHostASocket: ObservedSocket = {
        socketId: 5,
        url: 'wss://relay.example/ws?host_id=host-a',
        hostId: 'host-a',
        channelId: 'mob-1',
        isOpen: true,
        closed: false,
        messageCount: 0,
      };
      const observedCloseEvents: ObservedCloseEvent[] = [];
      let resolveHttpFinished!: () => void;
      const httpFinished = new Promise<void>((resolve) => { resolveHttpFinished = resolve; });
      let settled = false;
      const settlement = waitForDelayedSocketSettlement({
        delayedHostASocket,
        observedCloseEvents,
        delayedMessageBaseline: 0,
        httpFinished,
        tick: () => tick(5),
        timeoutMs: 1000,
      }).then((result) => { settled = true; return result; });

      // Close of ANY other socketId must not settle.
      observedCloseEvents.push({
        socketId: delayedHostASocket.socketId + 1,
        url: 'wss://relay.example/ws?host_id=host-b',
        code: 1001,
        reason: 'relay_shutting_down',
      });
      // An earlier unrelated message before httpFinished must not settle.
      delayedHostASocket.messageCount += 1;
      await tick(25);
      expect(settled).toBe(false);
      // Even after httpFinished, that earlier message must not be mistaken for the delayed response.
      resolveHttpFinished();
      await tick(25);
      expect(settled).toBe(false);
      // A genuine message on the exact delayed socket after httpFinished settles delivery.
      delayedHostASocket.messageCount += 1;
      expect(await settlement).toBe('delivered');

      // Close branch resolves only on the exact delayed socketId.
      const exactSocket: ObservedSocket = { ...delayedHostASocket, closed: false, messageCount: 0 };
      const closeEvents: ObservedCloseEvent[] = [];
      const closeSettlement = waitForDelayedSocketSettlement({
        delayedHostASocket: exactSocket,
        observedCloseEvents: closeEvents,
        delayedMessageBaseline: 0,
        httpFinished,
        tick: () => tick(5),
        timeoutMs: 1000,
      });
      closeEvents.push({
        socketId: exactSocket.socketId + 1,
        url: 'wss://relay.example/ws?host_id=host-b',
        code: 1001,
        reason: 'relay_shutting_down',
      });
      await tick(25);
      closeEvents.push({
        socketId: exactSocket.socketId,
        url: exactSocket.url,
        code: 1001,
        reason: 'relay_shutting_down',
      });
      expect(await closeSettlement).toBe('closed');
    });

    test('waitForDelayedSocketSettlement stays pending on pre-httpFinished exact socket close until httpFinished resolves', async () => {
      for (const viaSocketFlag of [false, true]) {
        const delayedHostASocket: ObservedSocket = {
          socketId: 9,
          url: 'wss://relay.example/ws?host_id=host-a',
          hostId: 'host-a',
          channelId: 'mob-1',
          isOpen: true,
          closed: false,
          messageCount: 0,
        };
        const observedCloseEvents: ObservedCloseEvent[] = [];
        let resolveHttpFinished!: () => void;
        const httpFinished = new Promise<void>((resolve) => { resolveHttpFinished = resolve; });
        let settled = false;
        const settlement = waitForDelayedSocketSettlement({
          delayedHostASocket,
          observedCloseEvents,
          delayedMessageBaseline: 0,
          httpFinished,
          tick: () => tick(5),
          timeoutMs: 1000,
        }).then((result) => { settled = true; return result; });

        // Close the EXACT delayed socket before httpFinished resolves.
        observedCloseEvents.push({
          socketId: delayedHostASocket.socketId,
          url: delayedHostASocket.url,
          code: 1001,
          reason: 'relay_shutting_down',
        });
        if (viaSocketFlag) {
          delayedHostASocket.isOpen = false;
          delayedHostASocket.closed = true;
        }
        await tick(30);
        expect(settled).toBe(false);
        resolveHttpFinished();
        expect(await settlement).toBe('closed');
      }
    });

    test('waitForDelayedSocketSettlement rejects with HTTP error even after exact socket closed', async () => {
      const delayedHostASocket: ObservedSocket = {
        socketId: 11,
        url: 'wss://relay.example/ws?host_id=host-a',
        hostId: 'host-a',
        channelId: 'mob-1',
        isOpen: false,
        closed: true,
        messageCount: 0,
      };
      const observedCloseEvents: ObservedCloseEvent[] = [{
        socketId: delayedHostASocket.socketId,
        url: delayedHostASocket.url,
        code: 1001,
        reason: 'relay_shutting_down',
      }];
      const httpError = new Error('delayed_feed_http_failed');
      let rejectHttpFinished!: (err: unknown) => void;
      const httpFinished = new Promise<void>((_resolve, reject) => { rejectHttpFinished = reject; });
      const settlement = waitForDelayedSocketSettlement({
        delayedHostASocket,
        observedCloseEvents,
        delayedMessageBaseline: 0,
        httpFinished,
        tick: () => tick(5),
        timeoutMs: 1000,
      });
      // Give the observer time to record the already-closed exact socket before rejecting HTTP.
      await tick(20);
      rejectHttpFinished(httpError);
      await expect(settlement).rejects.toBe(httpError);
    });

    test('findActiveOpenSocketForHost rejects a leaked older open Host A socket', () => {
      const mkSocket = (socketId: number, hostId: string, isOpen: boolean, closed: boolean): ObservedSocket => ({
        socketId,
        url: `wss://relay.example/ws?host_id=${hostId}`,
        hostId,
        channelId: 'mob-1',
        isOpen,
        closed,
        messageCount: 0,
      });
      const olderStillOpenA = mkSocket(1, 'host-a', true, false);
      const closedA = mkSocket(2, 'host-a', false, true);
      const currentOpenA = mkSocket(3, 'host-a', true, false);
      const openB = mkSocket(4, 'host-b', true, false);
      const sockets = [olderStillOpenA, closedA, currentOpenA, openB];
      expect(() => findActiveOpenSocketForHost(sockets, 'host-a'))
        .toThrow(/expected exactly 1 active open socket for host-a, found 2/);
      expect(() => findActiveOpenSocketForHost([closedA, openB], 'host-a'))
        .toThrow(/expected exactly 1 active open socket for host-a, found 0/);
      olderStillOpenA.isOpen = false;
      olderStillOpenA.closed = true;
      expect(findActiveOpenSocketForHost(sockets, 'host-a')).toBe(currentOpenA);
      expect(findActiveOpenSocketForHost(sockets, 'host-b')).toBe(openB);
    });
  });
});

describe('S6 Wave 2C offline freeze & idempotent retry E2E (AC-S6-02a, AC-S6-02b)', () => {
  const S6_HOST = 'host-s6';
  const S6_PROJECT = 'proj-s6';
  const S6_APPROVAL_ID = 'help:901';

  async function startS6Core(config: { failFirstIntent: boolean }) {
    const calls: CoreCall[] = [];
    let inboxRevision = 1;
    let resolved = false;
    let failedKey: string | null = null;
    const server = http.createServer((req, res) => {
      void (async () => {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        const query = Object.fromEntries(url.searchParams.entries());
        let body: Record<string, unknown> = {};
        if (req.method === 'POST') {
          const chunks: Buffer[] = [];
          for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
          try { body = JSON.parse(Buffer.concat(chunks).toString('utf-8')) as Record<string, unknown>; }
          catch { body = {}; }
        }
        let status = 200;
        let payload: unknown = { ok: true };
        if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
          payload = {
            schema: MOBILE_FEED_SCHEMA,
            host_id: S6_HOST,
            project_id: S6_PROJECT,
            dispatch_state: 'awaiting_owner',
            inbox_revision: inboxRevision,
            pending_approvals: resolved ? [] : [{
              id: S6_APPROVAL_ID,
              kind: 'help_request',
              title: 'S6 deploy approval',
              summary: '确认部署',
              status: 'open',
              expected_revision: inboxRevision,
            }],
            active_tasks: [],
            latest_cursor: `ep-${S6_HOST}:${inboxRevision}`,
            ...(resolved ? { resolved_help_ids: [S6_APPROVAL_ID] } : {}),
          } satisfies MobileFeedSnapshot;
        } else if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
          const key = typeof body.idempotency_key === 'string' ? body.idempotency_key : '';
          if (config.failFirstIntent && failedKey === null) {
            failedKey = key;
            status = 500;
            payload = { error: 'injected_server_error' };
          } else if (resolved) {
            status = 409;
            payload = { error: 'help_request_already_resolved' };
          } else if (key && (failedKey === null || key === failedKey)) {
            resolved = true;
            inboxRevision += 1;
            payload = { ok: true, inbox_revision: inboxRevision };
          } else {
            status = 409;
            payload = { error: 'idempotency_key_mismatch' };
          }
        } else {
          status = 404;
          payload = { error: 'not_found' };
        }
        calls.push({
          method: req.method ?? 'GET', path: url.pathname, query,
          authorization: String(req.headers.authorization ?? ''), body, status,
        });
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      })().catch(() => { if (!res.headersSent) res.writeHead(500).end('{}'); else res.end(); });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    return {
      url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
      calls,
      get resolved(): boolean { return resolved; },
      close: () => new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
    };
  }

  it(
    'drives real App <-> Relay <-> Bridge <-> Mock Core offline freeze and 500 idempotent retry',
    async () => {
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      Object.defineProperty(globalThis, 'navigator', {
        value: { userAgent: 'node' }, configurable: true, writable: true,
      });
      let core: Awaited<ReturnType<typeof startS6Core>> | null = null;
      let relay: BlindRelayInstance | null = null;
      let bridge: HostOutboundBridge | null = null;
      let fixture: MiniWindowFixture | null = null;
      let root: Root | null = null;
      let mediaEnv: FakeMediaRecorderEnv | null = null;
      let tempRoot = '';
      try {
        // Only the first POST /api/v1/intents returns 500; the same idempotency_key retry succeeds.
        core = await startS6Core({ failFirstIntent: true });
        relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        tempRoot = mkdtempSync(path.join(os.tmpdir(), 'synodx-s6-e2e-'));
        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };
        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);
        const pairRes = await runBridgeCliCommand([
          'pair', '--device-id', 'mob-s6', '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-s6', '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL, '--state-dir', path.join(tempRoot, S6_HOST),
          '--host-id', S6_HOST,
        ], env);
        expect(pairRes.exitCode).toBe(0);
        const pair = JSON.parse(pairRes.stdout) as PairCliOutput;
        const store = await HostBridgeStore.openExisting(path.join(tempRoot, S6_HOST));
        bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url, store,
        });
        await bridge.start();
        mediaEnv = createFakeMediaRecorderEnv();
        fixture = installMiniWindow({ hash: pair.pairing_fragment, storage });
        root = createRoot(fixture.container as unknown as Element);
        const appProps: AppProps = {
          storage, locks,
          windowTarget: fixture.window as unknown as WindowLike,
          transportFactory: (profile) => new E2eeWssTransport(profile, {
            storage, locks, wsFactory: createNodeWsAdapter(NodeWebSocket as never), reconnectDelayMs: 50,
          }),
        };
        await act(async () => {
          root!.render(createElement(App as FunctionComponent<AppProps>, appProps));
          await tick(40);
        });

        const firstAttr = (name: string): string | null => {
          let found: string | null = null;
          const walk = (node: MiniNode) => {
            const value = node.getAttribute(name);
            if (value !== null) found = value;
            for (const child of node.childNodes) walk(child);
          };
          walk(fixture!.container);
          return found;
        };
        const isDisabled = (node: MiniNode): boolean =>
          (node as unknown as { disabled?: boolean }).disabled === true || node.hasAttribute('disabled');
        const dispatchWindowEvent = (type: string) => {
          (fixture!.window.dispatchEvent as (ev: { type: string }) => void)({ type });
        };

        // 1. Initial E2EE connection loads feed with data-write-frozen="false"
        await waitForDom(() => core!.calls.some((c) => c.method === 'GET' && c.path === '/api/v1/mobile/feed'));
        await waitForDom(() => fixture!.container.textContent.includes(S6_PROJECT)
          && firstAttr('data-write-frozen') === 'false'
          && firstAttr('data-feed-stale') === 'false');
        expect(firstAttr('data-freeze-reason')).toBeNull();
        await clickAct(requireButton(fixture.container, '审批'));
        await waitForDom(() => fixture!.container.textContent.includes('S6 deploy approval')
          && findButtonByText(fixture!.container, '批准') !== null);

        // 2. Browser offline freezes UI, keeps feed visible, disables/blocks approval writes
        const intentsBeforeFreeze = core.calls.filter((c) => c.path === '/api/v1/intents').length;
        await act(async () => { dispatchWindowEvent('offline'); await tick(30); });
        await waitForDom(() => firstAttr('data-write-frozen') === 'true'
          && firstAttr('data-feed-stale') === 'true'
          && firstAttr('data-freeze-reason') === 'browser_offline');
        expect(fixture.container.textContent).toContain('S6 deploy approval');
        expect(isDisabled(requireButton(fixture.container, '批准'))).toBe(true);
        expect(isDisabled(requireButton(fixture.container, '打回'))).toBe(true);
        await clickAct(requireButton(fixture.container, '批准'));
        await actTick(30);
        expect(core.calls.filter((c) => c.path === '/api/v1/intents').length).toBe(intentsBeforeFreeze);

        // 3. Browser online + fresh 200 feed clears freeze (exercises the stale-closure fix)
        const feedsBeforeOnline = core.calls.filter((c) => c.path === '/api/v1/mobile/feed').length;
        await act(async () => { dispatchWindowEvent('online'); await tick(50); });
        await waitForDom(() => core!.calls.filter((c) => c.path === '/api/v1/mobile/feed').length > feedsBeforeOnline
          && firstAttr('data-write-frozen') === 'false'
          && firstAttr('data-feed-stale') === 'false');
        expect(firstAttr('data-freeze-reason')).toBeNull();
        expect(isDisabled(requireButton(fixture.container, '批准'))).toBe(false);

        // 4. First intent POST -> 500 -> reconciling -> retry_eligible_same_decision;
        //    retry reuses exact idempotency_key -> 200 + resolved_help_ids releases lock
        await clickAct(requireButton(fixture.container, '批准'));
        await waitForDom(() => core!.calls.some((c) => c.path === '/api/v1/intents' && c.status === 500));
        const failedCall = core.calls.find((c) => c.path === '/api/v1/intents' && c.status === 500)!;
        expect(typeof failedCall.body.idempotency_key).toBe('string');
        expect(failedCall.body.idempotency_key).not.toBe('');
        await waitForDom(() => isDisabled(requireButton(fixture!.container, '批准')) === false
          && isDisabled(requireButton(fixture!.container, '打回')) === true);
        expect(core.calls.filter((c) => c.path === '/api/v1/intents').length).toBe(1);
        await clickAct(requireButton(fixture.container, '批准'));
        await waitForDom(() => core!.calls.some((c) => c.path === '/api/v1/intents' && c.status === 200));
        const acceptedCall = core.calls.find((c) => c.path === '/api/v1/intents' && c.status === 200)!;
        expect(acceptedCall.body.idempotency_key).toBe(failedCall.body.idempotency_key);
        expect(core.calls.filter((c) => c.path === '/api/v1/intents').map((c) => c.status)).toEqual([500, 200]);
        await waitForDom(() => fixture!.container.textContent.includes('当前无待审批事项。'));
        expect(core.resolved).toBe(true);
        expect(firstAttr('data-write-frozen')).toBe('false');
        expect(firstAttr('data-freeze-reason')).toBeNull();
      } finally {
        if (root) { await act(async () => { root!.unmount(); }); root = null; }
        fixture?.dispose();
        mediaEnv?.restore();
        if (bridge) await bridge.stop();
        if (relay) await relay.close({ drainTimeoutMs: 50 });
        if (core) await core.close();
        if (tempRoot) rmSync(tempRoot, { recursive: true, force: true });
        if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
        else delete (globalThis as Record<string, unknown>).navigator;
      }
    },
    60_000,
  );
});
