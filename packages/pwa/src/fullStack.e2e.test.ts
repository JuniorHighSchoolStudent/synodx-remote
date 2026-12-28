import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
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

interface LoopbackCore {
  url: string;
  calls: CoreCall[];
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
            wsFactory: createNodeWsAdapter(NodeWebSocket as never),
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

        await clickAct(requireButton(fixture.container, '连接'));
        await act(async () => {
          setReactTextInput(requireInput(fixture!.container, '一键导入配对链接 / 二维码内容'), pairB.pairing_url!);
          await tick(20);
        });
        await clickAct(requireButton(fixture.container, '导入配对'));
        await waitForDom(() => coreB.calls.some((c) => c.method === 'GET' && c.path === '/api/v1/mobile/feed'));
        expect(coreB.calls.find((c) => c.path === '/api/v1/mobile/feed')?.authorization).toBe('Bearer tok-b');
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        await clickAct(requireButton(fixture.container, '审批'));
        await waitForDom(() => fixture!.container.textContent.includes('Beta release check'));
        expect(fixture.container.textContent).not.toContain('proj-alpha');
        expect(fixture.container.textContent).not.toContain('Deploy approval alpha');
        expect(loadHostProfileBook(storage).hosts.map((h) => h.profile.hostId).sort()).toEqual(['host-a', 'host-b']);

        // host-a's approval was resolved in Scenario 2, so its feed has no pending approvals now.
        await switchHostByLabel(fixture.container, 'host-a');
        await waitForDom(() => fixture!.container.textContent.includes('proj-alpha'));
        expect(fixture.container.textContent).not.toContain('proj-beta');
        expect(fixture.container.textContent).not.toContain('Beta release check');

        await switchHostByLabel(fixture.container, 'host-b');
        await waitForDom(() => fixture!.container.textContent.includes('proj-beta'));
        await waitForDom(() => fixture!.container.textContent.includes('Beta release check'));
        expect(fixture.container.textContent).not.toContain('proj-alpha');

        await switchHostByLabel(fixture.container, 'host-a');
        await waitForDom(() => fixture!.container.textContent.includes('proj-alpha'));
        expect(fixture.container.textContent).not.toContain('proj-beta');

        // ---- Scenario 4: two-step Voice API contract ----
        expect(mediaEnv.startedCount).toBe(0);
        await waitForDom(() => findButtonByText(fixture!.container, '录音') !== null);
        await clickAct(requireButton(fixture.container, '录音'));
        await waitForDom(() => mediaEnv!.startedCount >= 1 && findButtonByText(fixture!.container, '停止') !== null);
        await clickAct(requireButton(fixture.container, '停止'));
        await waitForDom(() => coreA.calls.some((c) => c.path === '/api/v1/voice/transcribe'));
        const transcribeCall = coreA.calls.find((c) => c.path === '/api/v1/voice/transcribe')!;
        expect(transcribeCall.body.filename).toBe('clip.webm');
        expect(transcribeCall.body.locale).toBe('zh-CN');
        expect(Buffer.from(String(transcribeCall.body.audio_b64), 'base64')).toEqual(Buffer.from([1, 2, 3, 4, 5, 6]));
        await waitForDom(() => requireInput(fixture!.container, '输入法语音口述或输入指令…').value === '部署已确认');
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

        // ---- Scenario 5: Relay 1001 graceful drain ----
        await waitForDom(() => fixture!.container.textContent.includes('宿主机在线')
          || fixture!.container.textContent.includes('E2EE WSS 已连接'));
        const writesBeforeDrain = storage.writeLog.length;
        await relay.close({ drainTimeoutMs: 150 });
        await waitForDom(() => fixture!.container.textContent.includes('连接中断')
          && !fixture!.container.textContent.includes('宿主机在线')
          && !fixture!.container.textContent.includes('E2EE WSS 已连接'));
        await actTick(60);
        expect(storage.writeLog.length).toBe(writesBeforeDrain);
        expect(unhandledRejections).toEqual([]);
      } finally {
        process.off('unhandledRejection', onUnhandledRejection);
        if (root) {
          await act(async () => { root!.unmount(); });
          root = null;
        }
        if (fixture) {
          fixture.dispose();
          fixture = null;
        }
        if (mediaEnv) {
          mediaEnv.restore();
          mediaEnv = null;
        }
        if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
        else delete (globalThis as Record<string, unknown>).navigator;
        for (const bridge of bridges.splice(0)) {
          await bridge.stop();
        }
        for (const relay of relays.splice(0)) {
          await relay.close({ drainTimeoutMs: 50 });
        }
        for (const core of cores.splice(0)) {
          await core.close();
        }
        for (const dir of tempDirs.splice(0)) {
          rmSync(dir, { recursive: true, force: true });
        }
      }
    },
    60_000,
  );
});
