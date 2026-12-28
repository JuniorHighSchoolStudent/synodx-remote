import { mkdtempSync, rmSync } from 'node:fs';
import http, { type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { act, createElement, type FunctionComponent } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { WebSocket as NodeWebSocket } from 'ws';
import { describe, expect, it } from 'vitest';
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
      const aIntentCallsWhileBActive: CoreCall[] = [];
      const findOpenSocketForHost = (hostId: string): ObservedSocket | undefined =>
        observedSockets.find((s) => s.hostId === hostId && s.isOpen && !s.closed);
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

        // ---- Scenario 3: multi-host switch over two live Bridges on one Relay ----
        const coreB = await startLoopbackCore({
          hostId: 'host-b',
          projectId: 'proj-beta',
          approvalId: 'help:201',
          approvalTitle: 'Beta release check',
        });
        cores.push(coreB);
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
        // REV-005: dual-host phase begins here (both hosts paired and both Bridges live).
        const dualHostPhaseStart = {
          bVoiceCalls: coreB.calls.filter((c) => c.path.startsWith('/api/v1/voice/')).length,
          bIntents: coreB.calls.filter((c) => c.path === '/api/v1/intents').length,
        };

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
            aIntentCallsWhileBActive.push(
              ...coreA.calls.slice(baselines.aBaseline).filter((c) => c.path === '/api/v1/intents'),
            );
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
        const delayedHostSocket = findOpenSocketForHost('host-a');
        expect(delayedHostSocket, 'expected an open Host A socket for the delayed feed').toBeDefined();
        const delayedSocketMessageBaseline = delayedHostSocket!.messageCount;
        const delayedCloseEventBaseline = observedCloseEvents.length;

        baselines = captureBaselines();
        await switchHostByLabel(fixture.container, 'host-b');
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        assertNoCrossHostLeak('switch -> host-b during delayed A response', baselines, 'host-b');
        expect(coreB.calls.length).toBeGreaterThan(baselines.bBaseline);
        const bCallsBeforeRelease = coreB.calls.length;
        // Deterministic completion signal: the delayed response either reached Host A's
        // socket after release or the socket was definitively closed by the host switch.
        const delayedDeliveryOrCloseSettled = (async () => {
          const start = Date.now();
          for (;;) {
            if (delayedHostSocket!.messageCount > delayedSocketMessageBaseline
              || delayedHostSocket!.closed
              || observedCloseEvents.length > delayedCloseEventBaseline) return;
            if (Date.now() - start > 3000) throw new Error('delayed_delivery_or_close_settled_timeout');
            await actTick(20);
          }
        })();
        await act(async () => { delayedFeed.release(); });
        await Promise.all([delayedFeed.httpFinished, delayedDeliveryOrCloseSettled]);
        await act(async () => { await Promise.resolve(); });
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        expect(fixture.container.textContent).toContain('proj-beta');
        expect(fixture.container.textContent).not.toContain('proj-alpha');
        assertNoCrossHostLeak('release stale A response while host-b active', baselines, 'host-b');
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
        // REV-007: scope the 1001 drain assertion to the currently open active Host A socket.
        const activeDrainSocket = findOpenSocketForHost('host-a');
        expect(activeDrainSocket, 'expected an open active Host A socket before relay.close()').toBeDefined();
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

        // REV-005: final end-of-scenario dual-host audit across the entire dual-host phase.
        expect(coreB.calls.slice(dualHostPhaseStart.bVoiceCalls)
          .filter((c) => c.path.startsWith('/api/v1/voice/')),
        'Host B received unexpected voice calls during dual-host phase').toEqual([]);
        const bAllIntents = coreB.calls.slice(dualHostPhaseStart.bIntents)
          .filter((c) => c.path === '/api/v1/intents');
        expect(bAllIntents.length).toBe(1);
        expect(bAllIntents.every((c) => c.authorization === 'Bearer tok-b'
          && (c.body.payload as { help_id?: string } | undefined)?.help_id === 'help:201')).toBe(true);
        expect(bAllIntents.some((c) => c.authorization.includes('tok-a')
          || JSON.stringify(c.body).includes('help:101'))).toBe(false);
        expect(aIntentCallsWhileBActive, 'Host A leaked intents while Host B was active').toEqual([]);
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
});
