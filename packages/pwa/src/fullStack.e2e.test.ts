import { createECDH, createPrivateKey, createPublicKey, randomBytes, verify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http, { type IncomingHttpHeaders, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { act, createElement, type FunctionComponent } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { WebSocket as NodeWebSocket } from 'ws';
import { describe, expect, it, test } from 'vitest';
import {
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  fromBase64Url,
  generateX25519KeyPair,
  MOBILE_FEED_SCHEMA,
  parsePairingInput,
  toBase64Url,
  type MobileFeedSnapshot,
} from '@synodx/protocol';
import { createBlindRelayServer, type BlindRelayInstance } from '@synodx/relay';
import {
  HostBridgeStore,
  HostOutboundBridge,
  WebPushSubscriptionCoordinator,
  buildNotifierFromEnv,
  readAuthoritativeHostState,
  runBridgeCliCommand,
} from '@synodx/bridge';
import {
  WebPushNotifier,
  decryptWebPushPayload,
  generateVapidKeyPair,
} from '@synodx/notifier';
import { App, type AppProps, type WindowLike } from './App.js';
import { ACCESS_FENCE_STORAGE_KEY, type BroadcastChannelFactory, type BroadcastChannelLike } from './lib/accessFence.js';
import { loadHostProfileBook } from './lib/hostProfiles.js';
import { loadOrCreateDeviceKeyPair, type StorageLike } from './lib/keyStore.js';
import { createApprovalSubmissionTracker } from './lib/offlineState.js';
import type { WebLockManagerLike, WebLockRequestOptions } from './lib/tabLeadership.js';
import { E2eeWssTransport, type ConnectionProfile, type LockManagerLike, type RemoteTransport } from './lib/transport.js';
import {
  readWebPushOwner,
  type PushRegistrationLike,
  type PushSubscriptionLike,
} from './lib/webpushClient.js';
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

class ResourceBag {
  private readonly cleanups: Array<() => Promise<void> | void> = [];

  add(fn: () => Promise<void> | void): void {
    this.cleanups.push(fn);
  }

  async dispose(originalFailure?: unknown): Promise<void> {
    const cleanupErrors: unknown[] = [];
    for (const fn of this.cleanups.splice(0).reverse()) {
      try {
        await fn();
      } catch (err) {
        cleanupErrors.push(err);
      }
    }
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

interface VapidPushDeliveryLike {
  headers: IncomingHttpHeaders;
}

/**
 * REV-003: verify EVERY captured push delivery end-to-end — VAPID header shape/key,
 * ES256 JWT header/claims (`aud`, `sub`, integer `exp` within the expected lifetime window),
 * cryptographic signature, `aes128gcm` content-encoding, and delivery `TTL`.
 */
function verifyVapidPushDelivery(
  delivery: VapidPushDeliveryLike,
  expected: {
    publicKey: string;
    expectedAudienceOrigin: string;
    expectedSubject: string;
    expectedTtlSec: number;
    expectedJwtTtlSec: number;
    nowSec: number;
  },
): {
  header: { alg?: string; typ?: string };
  claims: { aud?: string; sub?: string; exp?: number };
  exp: number;
  headers: IncomingHttpHeaders;
} {
  const authorization = String(delivery.headers.authorization ?? '');
  const match = /^vapid t=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+), k=([A-Za-z0-9_-]+)$/.exec(
    authorization,
  );
  if (!match) throw new Error(`vapid_authorization_malformed: ${authorization}`);
  expect(match[2]).toBe(expected.publicKey);
  expect(delivery.headers['content-encoding']).toBe('aes128gcm');
  expect(delivery.headers.ttl).toBe(String(expected.expectedTtlSec));
  expect(Number(delivery.headers.ttl)).toBe(expected.expectedTtlSec);

  const [headerSegment, payloadSegment, signatureSegment] = match[1]!.split('.') as [
    string,
    string,
    string,
  ];
  const header = JSON.parse(
    Buffer.from(fromBase64Url(headerSegment)).toString('utf8'),
  ) as { alg?: string; typ?: string };
  expect(header.alg).toBe('ES256');
  expect(header.typ).toBe('JWT');
  const claims = JSON.parse(
    Buffer.from(fromBase64Url(payloadSegment)).toString('utf8'),
  ) as { aud?: string; sub?: string; exp?: number };
  expect(claims.aud).toBe(expected.expectedAudienceOrigin);
  expect(claims.sub).toBe(expected.expectedSubject);
  expect(typeof claims.exp).toBe('number');
  expect(Number.isFinite(claims.exp)).toBe(true);
  expect(Number.isInteger(claims.exp)).toBe(true);
  const exp = claims.exp as number;
  expect(exp).toBeGreaterThanOrEqual(expected.nowSec + expected.expectedJwtTtlSec - 60);
  expect(exp).toBeLessThanOrEqual(expected.nowSec + expected.expectedJwtTtlSec + 60);

  const vapidPublicKeyRaw = Buffer.from(fromBase64Url(expected.publicKey));
  expect(vapidPublicKeyRaw).toHaveLength(65);
  expect(vapidPublicKeyRaw[0]).toBe(0x04);
  const pubKeyObj = createPublicKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      x: vapidPublicKeyRaw.subarray(1, 33).toString('base64url'),
      y: vapidPublicKeyRaw.subarray(33, 65).toString('base64url'),
    },
    format: 'jwk',
  });
  expect(verify(
    'sha256',
    Buffer.from(`${headerSegment}.${payloadSegment}`, 'ascii'),
    { key: pubKeyObj, dsaEncoding: 'ieee-p1363' },
    Buffer.from(fromBase64Url(signatureSegment)),
  )).toBe(true);
  return { header, claims, exp, headers: delivery.headers };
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

        await clickAct(requireButton(fixture.container, '连接'));
        await act(async () => {
          setReactTextInput(requireInput(fixture!.container, '一键导入配对链接 / 二维码内容'), pairB.pairing_url!);
          await tick(20);
        });
        let baselines = captureBaselines();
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

describe('S6 Wave 2D live WebPush delivery & live approval tracker E2E (AC-S6-01b, AC-S6-02a/b)', () => {
  const LIVE_HOST = 'host-s6-live';
  const LIVE_PROJECT = 'proj-s6-live';
  const LIVE_APPROVAL_1 = 'help:701';
  const LIVE_APPROVAL_2 = 'help:702';
  const LIVE_DEVICE_1 = 'mob-s6-live-1';
  const LIVE_DEVICE_2 = 'mob-s6-live-2';
  const LIVE_DEVICE_3 = 'mob-s6-live-3';
  const PUSH_PATH_DEVICE_1 = '/push/dev1-ok';
  const PUSH_PATH_DEVICE_2 = '/push/dev2-gone';
  const PUSH_PATH_DEVICE_3 = '/push/dev3-ok';
  const SECRET_PROMPT = 'SECRET_PROMPT_DO_NOT_LEAK';
  const LIVE_EVENT2_HELP_ID = 'help:s6-live-2';
  // Defaults from packages/notifier/src/webpush.ts (DEFAULT_DELIVERY_TTL_SEC / DEFAULT_JWT_TTL_SEC),
  // which is what the production buildNotifierFromEnv(...) assembly path uses.
  const PRODUCTION_DEFAULT_DELIVERY_TTL_SEC = 300;
  const PRODUCTION_DEFAULT_JWT_TTL_SEC = 43200;

  interface SseLiveCore {
    url: string;
    calls: CoreCall[];
    sseConnections(): number;
    pushSse(frame: string): void;
    close(): Promise<void>;
  }

  interface PushRequest {
    path: string;
    status: number;
    headers: IncomingHttpHeaders;
    body: Buffer;
  }

  async function waitForAsyncCondition(
    condition: () => boolean | Promise<boolean>,
    timeoutMs = 5000,
    label = 'full_stack_s6_live_wait_timeout',
  ): Promise<void> {
    const start = Date.now();
    while (!(await condition())) {
      if (Date.now() - start > timeoutMs) throw new Error(label);
      await tick(10);
    }
  }

  async function startLiveSseCore(config: {
    hostId: string;
    projectId: string;
    approvalIds: readonly string[];
  }): Promise<SseLiveCore> {
    const calls: CoreCall[] = [];
    const sseStreams = new Set<ServerResponse>();
    let inboxRevision = 1;
    const resolvedIds = new Set<string>();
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
            'X-Coop-Event-Cursor': `ep-s6-live:${inboxRevision}`,
          });
          res.flushHeaders();
          sseStreams.add(res);
          res.on('close', () => sseStreams.delete(res));
          return;
        }
        let status = 200;
        let payload: unknown = { ok: true };
        if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
          const pendingApprovals = config.approvalIds
            .filter((id) => !resolvedIds.has(id))
            .map((id) => ({
              id,
              kind: 'help_request' as const,
              title: `S6 approval ${id}`,
              summary: '请确认本次操作',
              status: 'open',
              expected_revision: inboxRevision,
            }));
          const snapshot: MobileFeedSnapshot = {
            schema: MOBILE_FEED_SCHEMA,
            host_id: config.hostId,
            project_id: config.projectId,
            dispatch_state: pendingApprovals.length > 0 ? 'awaiting_owner' : 'idle',
            inbox_revision: inboxRevision,
            pending_approvals: pendingApprovals,
            active_tasks: [],
            latest_cursor: `ep-s6-live:${inboxRevision}`,
          };
          payload = snapshot;
        } else if (req.method === 'GET' && url.pathname === '/api/v1/inbox') {
          payload = {
            inbox_revision: inboxRevision,
            project_id: config.projectId,
            help_requests: config.approvalIds.map((id) => (resolvedIds.has(id)
              ? { help_id: id, status: 'resolved', project_id: config.projectId }
              : {
                help_id: id,
                status: 'open',
                project_id: config.projectId,
                title: `S6 approval ${id}`,
                question: '请确认本次操作',
              })),
          };
        } else if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
          const requestPayload = body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload)
            ? body.payload as Record<string, unknown>
            : {};
          const helpId = requestPayload.help_id;
          const hasIdempotencyKey = typeof body.idempotency_key === 'string'
            && body.idempotency_key.length > 0;
          if (
            typeof helpId === 'string'
            && config.approvalIds.includes(helpId)
            && !resolvedIds.has(helpId)
            && body.expected_revision === inboxRevision
            && hasIdempotencyKey
          ) {
            resolvedIds.add(helpId);
            inboxRevision += 1;
            status = 200;
            payload = { ok: true, inbox_revision: inboxRevision };
          } else if (typeof helpId === 'string' && resolvedIds.has(helpId)) {
            status = 409;
            payload = { error: 'help_request_already_resolved' };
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
        for (const stream of sseStreams) stream.write(frame);
      },
      close: () => new Promise<void>((resolve) => {
        for (const stream of sseStreams) stream.end();
        sseStreams.clear();
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
    };
  }

  async function startLoopbackPushService(decideStatus: (urlPath: string) => number) {
    const requests: PushRequest[] = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const urlPath = req.url ?? '/';
        const status = decideStatus(urlPath);
        requests.push({ path: urlPath, status, headers: req.headers, body: Buffer.concat(chunks) });
        res.writeHead(status).end();
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const port = (server.address() as AddressInfo).port;
    return {
      url: `http://127.0.0.1:${port}`,
      requests,
      close: () => new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
    };
  }

  function makeUaKeys() {
    const scalar = randomBytes(32);
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(scalar);
    const rawPublic = ecdh.getPublicKey();
    const privateKey = createPrivateKey({
      key: {
        kty: 'EC',
        crv: 'P-256',
        d: scalar.toString('base64url'),
        x: rawPublic.subarray(1, 33).toString('base64url'),
        y: rawPublic.subarray(33, 65).toString('base64url'),
      },
      format: 'jwk',
    });
    const auth = randomBytes(16);
    return { p256dh: toBase64Url(rawPublic), auth: toBase64Url(auth), privateKey, rawPublic };
  }

  it(
    'delivers lockscreen-minimal WebPush over App<->Relay<->Bridge, purges 410, revokes, and releases live tracker',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      const originalNotification = Object.getOwnPropertyDescriptor(globalThis, 'Notification');
      try {
        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s6-live-webpush-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startLiveSseCore({
          hostId: LIVE_HOST,
          projectId: LIVE_PROJECT,
          approvalIds: [LIVE_APPROVAL_1, LIVE_APPROVAL_2],
        });
        bag.add(() => core.close());
        const push = await startLoopbackPushService(
          (urlPath) => (urlPath === PUSH_PATH_DEVICE_2 ? 410 : 201),
        );
        bag.add(() => push.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };
        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);
        const pairRes1 = await runBridgeCliCommand([
          'pair',
          '--device-id', LIVE_DEVICE_1,
          '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner',
          '--device-token', 'tok-s6-live-1',
          '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir,
          '--host-id', LIVE_HOST,
        ], env);
        expect(pairRes1.exitCode, pairRes1.stderr).toBe(0);
        const pair1 = JSON.parse(pairRes1.stdout) as PairCliOutput;
        expect(pair1.ok).toBe(true);
        const bundle1Result = parsePairingInput(pair1.pairing_fragment);
        expect(bundle1Result.ok).toBe(true);
        if (!bundle1Result.ok) throw new Error(bundle1Result.error);

        const device2Keys = await generateX25519KeyPair();
        const pairRes2 = await runBridgeCliCommand([
          'pair',
          '--device-id', LIVE_DEVICE_2,
          '--client-pubkey', device2Keys.publicKey,
          '--role', 'owner',
          '--device-token', 'tok-s6-live-2',
          '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir,
          '--host-id', LIVE_HOST,
        ], env);
        expect(pairRes2.exitCode, pairRes2.stderr).toBe(0);
        const pair2 = JSON.parse(pairRes2.stdout) as PairCliOutput;
        expect(pair2.ok).toBe(true);
        const bundle2Result = parsePairingInput(pair2.pairing_fragment);
        expect(bundle2Result.ok).toBe(true);
        if (!bundle2Result.ok) throw new Error(bundle2Result.error);

        const device3Keys = await generateX25519KeyPair();
        const pairRes3 = await runBridgeCliCommand([
          'pair',
          '--device-id', LIVE_DEVICE_3,
          '--client-pubkey', device3Keys.publicKey,
          '--role', 'owner',
          '--device-token', 'tok-s6-live-3',
          '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir,
          '--host-id', LIVE_HOST,
        ], env);
        expect(pairRes3.exitCode, pairRes3.stderr).toBe(0);
        const pair3 = JSON.parse(pairRes3.stdout) as PairCliOutput;
        expect(pair3.ok).toBe(true);
        const bundle3Result = parsePairingInput(pair3.pairing_fragment);
        expect(bundle3Result.ok).toBe(true);
        if (!bundle3Result.ok) throw new Error(bundle3Result.error);

        const store = await HostBridgeStore.openExisting(stateDir, LIVE_HOST);
        const readAuthState = () => readAuthoritativeHostState(
          store.stateFilePath,
          store.hostId,
          store.hostPublicKey,
        );
        const coordinator = new WebPushSubscriptionCoordinator(stateDir);
        const vapidKeys = generateVapidKeyPair();
        const subject = 'mailto:ops@example.com';
        // REV-004: build the Bridge notifier through the REAL production factory so
        // subscription selection, conditional 410 expiration cleanup, and WebPush enablement
        // wiring all execute through the production assembly path (default TTLs: 300s / 43200s).
        const completedDispatches: Array<{ targetId: string; settledAt: number }> = [];
        const innerNotifier = buildNotifierFromEnv({
          env: {},
          pwaBaseUrl: PWA_BASE_URL,
          webPush: {
            vapidKeys,
            subject,
            coordinator,
            readAuthState,
            allowLoopbackEndpoint: true,
          },
        });
        if (!innerNotifier) throw new Error('s6_live_build_notifier_from_env_failed');
        // REV-002: deterministic completion barrier. NotificationDispatcher.dispatch resolves
        // only after WebPushNotifier.send has settled Promise.allSettled across ALL recipients.
        const innerDispatch = innerNotifier.dispatch.bind(innerNotifier);
        innerNotifier.dispatch = async (summary) => {
          const result = await innerDispatch(summary);
          completedDispatches.push({ targetId: summary.target_id, settledAt: Date.now() });
          return result;
        };
        const notifier = innerNotifier;
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url,
          store,
          notifier,
          enableSseSubscription: true,
          sseAuthToken: 'sse-live-secret',
          sseProjectId: LIVE_PROJECT,
          initialBackoffMs: 30,
          maxBackoffMs: 60,
          webPushCoordinator: coordinator,
          webPushVapidPublicKey: vapidKeys.publicKey,
          webPushAllowLoopbackEndpoint: true,
          readAuthoritativeState: readAuthState,
        });
        bag.add(() => bridge.stop());
        await bridge.start();
        await waitForAsyncCondition(() => relay.stats().onlineHosts === 1, 5000, 's6_live_relay_online_timeout');
        await waitForAsyncCondition(() => core.sseConnections() >= 1, 5000, 's6_live_sse_connect_timeout');

        // Device 2 owns an endpoint that the loopback push service will answer 410.
        const storage2 = createMemoryStorage();
        const transport2 = new E2eeWssTransport({
          mode: 'relay_e2ee',
          hostId: LIVE_HOST,
          deviceId: LIVE_DEVICE_2,
          relayWsUrl: bound.wsUrl,
          relayTicket: bundle2Result.bundle.relay_ticket,
          hostPublicKey: bundle2Result.bundle.host_pubkey,
          clientPrivateKeyPkcs8: device2Keys.privateKeyPkcs8,
          clientPublicKey: device2Keys.publicKey,
          keyEpoch: bundle2Result.bundle.key_epoch,
          directBaseUrl: PWA_BASE_URL,
          directToken: 'tok-s6-live-2',
        }, {
          storage: storage2,
          locks: createSerialLockManager(),
          wsFactory: createNodeWsAdapter(NodeWebSocket as never),
          reconnectDelayMs: 50,
        });
        bag.add(() => transport2.close());
        let device2Connected = false;
        const device2EventCursors: string[] = [];
        transport2.onStatus((state) => {
          if (state.connected && state.hostOnline) device2Connected = true;
        });
        transport2.onEvent((event) => {
          device2EventCursors.push(event.cursor_id);
        });
        await transport2.ready();
        await waitForAsyncCondition(() => device2Connected, 5000, 's6_live_device2_connected_timeout');

        // Device 3 is a second healthy device: it survives Device 1 revocation and
        // witnesses the post-revocation notification dispatch.
        const storage3 = createMemoryStorage();
        const transport3 = new E2eeWssTransport({
          mode: 'relay_e2ee',
          hostId: LIVE_HOST,
          deviceId: LIVE_DEVICE_3,
          relayWsUrl: bound.wsUrl,
          relayTicket: bundle3Result.bundle.relay_ticket,
          hostPublicKey: bundle3Result.bundle.host_pubkey,
          clientPrivateKeyPkcs8: device3Keys.privateKeyPkcs8,
          clientPublicKey: device3Keys.publicKey,
          keyEpoch: bundle3Result.bundle.key_epoch,
          directBaseUrl: PWA_BASE_URL,
          directToken: 'tok-s6-live-3',
        }, {
          storage: storage3,
          locks: createSerialLockManager(),
          wsFactory: createNodeWsAdapter(NodeWebSocket as never),
          reconnectDelayMs: 50,
        });
        bag.add(() => transport3.close());
        let device3Connected = false;
        transport3.onStatus((state) => {
          if (state.connected && state.hostOnline) device3Connected = true;
        });
        await transport3.ready();
        await waitForAsyncCondition(() => device3Connected, 5000, 's6_live_device3_connected_timeout');

        // Mount production App for Device 1 over the real relay + bridge.
        if (originalNavigator) Object.defineProperty(globalThis, 'navigator', {
          value: { userAgent: 'node' }, configurable: true, writable: true,
        });
        bag.add(() => {
          if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
          else delete (globalThis as Record<string, unknown>).navigator;
        });
        Object.defineProperty(globalThis, 'Notification', {
          value: { permission: 'granted', requestPermission: async () => 'granted' },
          configurable: true,
          writable: true,
        });
        bag.add(() => {
          if (originalNotification) Object.defineProperty(globalThis, 'Notification', originalNotification);
          else delete (globalThis as Record<string, unknown>).Notification;
        });
        const mediaEnv = createFakeMediaRecorderEnv();
        bag.add(() => mediaEnv.restore());
        const fixture = installMiniWindow({ hash: pair1.pairing_fragment, storage });
        bag.add(() => fixture.dispose());

        const endpoint1 = `${push.url}${PUSH_PATH_DEVICE_1}`;
        const endpoint2 = `${push.url}${PUSH_PATH_DEVICE_2}`;
        const endpoint3 = `${push.url}${PUSH_PATH_DEVICE_3}`;
        const ua1 = makeUaKeys();
        const ua2 = makeUaKeys();
        const ua3 = makeUaKeys();
        const subscribeOptions: Array<{ userVisibleOnly: boolean; applicationServerKey: Uint8Array }> = [];
        let currentSubscription: PushSubscriptionLike | null = null;
        const pushRegistration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => currentSubscription,
            subscribe: async (options) => {
              subscribeOptions.push(options);
              currentSubscription = {
                endpoint: endpoint1,
                options: { applicationServerKey: options.applicationServerKey },
                toJSON: () => ({ endpoint: endpoint1, keys: { p256dh: ua1.p256dh, auth: ua1.auth } }),
                unsubscribe: async () => true,
              };
              return currentSubscription;
            },
          },
        };

        let root: Root | null = null;
        root = createRoot(fixture.container as unknown as Element);
        bag.add(async () => {
          if (root) {
            await act(async () => { root!.unmount(); });
            root = null;
          }
        });
        const appProps: AppProps = {
          storage,
          locks,
          windowTarget: fixture.window as unknown as WindowLike,
          pushRegistration,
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
        const firstAttr = (name: string): string | null => {
          let found: string | null = null;
          const walk = (node: MiniNode) => {
            const value = node.getAttribute(name);
            if (value !== null) found = value;
            for (const child of node.childNodes) walk(child);
          };
          walk(fixture.container);
          return found;
        };
        const isDisabled = (node: MiniNode): boolean =>
          (node as unknown as { disabled?: boolean }).disabled === true || node.hasAttribute('disabled');

        await waitForDom(() => fixture.container.textContent.includes(LIVE_PROJECT)
          && firstAttr('data-write-frozen') === 'false'
          && firstAttr('data-feed-stale') === 'false');

        // Real E2EE GET vapid-key + POST subscribe through mounted App toggle.
        await clickAct(requireButton(fixture.container, '连接'));
        await waitForDom(() => {
          const toggle = findButtonByText(fixture!.container, '开启 WebPush 通知');
          return toggle !== null && !isDisabled(toggle);
        });
        await clickAct(requireButton(fixture.container, '开启 WebPush 通知'));
        await waitForDom(() => findButtonByText(fixture!.container, '关闭 WebPush 通知') !== null);
        await waitForAsyncCondition(async () => {
          const active = await coordinator.listActiveSubscriptions(readAuthState);
          return active.length === 1 && active[0]?.endpoint === endpoint1;
        }, 5000, 's6_live_device1_subscribe_timeout');
        expect(readWebPushOwner(storage)).toMatchObject({
          hostId: LIVE_HOST,
          deviceId: LIVE_DEVICE_1,
          endpoint: endpoint1,
        });
        expect(subscribeOptions).toHaveLength(1);
        expect(subscribeOptions[0]!.userVisibleOnly).toBe(true);
        expect(Buffer.from(subscribeOptions[0]!.applicationServerKey))
          .toEqual(Buffer.from(fromBase64Url(vapidKeys.publicKey)));

        // Device 2 real E2EE vapid-key lookup + subscribe to the 410 endpoint.
        const vapidRes2 = await transport2.request<{ enabled: boolean; public_key: string }>(
          'GET',
          WEBPUSH_VAPID_KEY_PATH,
        );
        expect(vapidRes2).toMatchObject({
          status: 200,
          body: { enabled: true, public_key: vapidKeys.publicKey },
        });
        const subRes2 = await transport2.request('POST', WEBPUSH_SUBSCRIBE_PATH, {
          body: { endpoint: endpoint2, keys: { p256dh: ua2.p256dh, auth: ua2.auth } },
        });
        expect(subRes2.status).toBe(200);
        await waitForAsyncCondition(async () =>
          (await coordinator.listActiveSubscriptions(readAuthState)).length === 2,
        5000, 's6_live_device2_subscribe_timeout');

        // Device 3 real E2EE vapid-key lookup + subscribe to the surviving healthy endpoint.
        const vapidRes3 = await transport3.request<{ enabled: boolean; public_key: string }>(
          'GET',
          WEBPUSH_VAPID_KEY_PATH,
        );
        expect(vapidRes3).toMatchObject({
          status: 200,
          body: { enabled: true, public_key: vapidKeys.publicKey },
        });
        const subRes3 = await transport3.request('POST', WEBPUSH_SUBSCRIBE_PATH, {
          body: { endpoint: endpoint3, keys: { p256dh: ua3.p256dh, auth: ua3.auth } },
        });
        expect(subRes3.status).toBe(200);
        await waitForAsyncCondition(async () =>
          (await coordinator.listActiveSubscriptions(readAuthState)).length === 3,
        5000, 's6_live_device3_subscribe_timeout');

        // Live SSE help_request_opened -> NotificationDispatcher -> WebPushNotifier -> endpoints.
        core.pushSse(
          `id: ep-s6-live:1\nevent: delta\ndata: ${JSON.stringify({
            event_type: 'help_request_opened',
            state_revision: '20',
            cursor_id: 'ep-s6-live:1',
            payload: {
              help_id: 'help:601',
              title: SECRET_PROMPT,
              summary: SECRET_PROMPT,
              question: SECRET_PROMPT,
              project_id: LIVE_PROJECT,
              expected_revision: 1,
            },
          })}\n\n`,
        );
        // REV-002: wait on the deterministic dispatch-completion barrier (all recipients settled).
        await waitForAsyncCondition(
          () => completedDispatches.some((entry) => entry.targetId === 'help:601'),
          5000,
          's6_live_event1_dispatch_settled_timeout',
        );
        await waitForAsyncCondition(() => push.requests.length >= 3, 5000, 's6_live_webpush_delivery_timeout');
        expect(push.requests).toHaveLength(3);
        const device1Push = push.requests.find((entry) => entry.path === PUSH_PATH_DEVICE_1);
        const device2Push = push.requests.find((entry) => entry.path === PUSH_PATH_DEVICE_2);
        const device3Push = push.requests.find((entry) => entry.path === PUSH_PATH_DEVICE_3);
        expect(device1Push).toBeDefined();
        expect(device2Push).toBeDefined();
        expect(device3Push).toBeDefined();
        expect(device1Push!.status).toBe(201);
        expect(device2Push!.status).toBe(410);
        expect(device3Push!.status).toBe(201);
        // REV-003 / REV-004: verify the full ES256 VAPID + TTL contract (production defaults)
        // on EVERY Event 1 delivery: Device 1 (201), Device 2 (410), and Device 3 (201).
        const event1NowSec = Math.floor(Date.now() / 1000);
        for (const entry of [device1Push!, device2Push!, device3Push!]) {
          verifyVapidPushDelivery(entry, {
            publicKey: vapidKeys.publicKey,
            expectedAudienceOrigin: push.url,
            expectedSubject: subject,
            expectedTtlSec: PRODUCTION_DEFAULT_DELIVERY_TTL_SEC,
            expectedJwtTtlSec: PRODUCTION_DEFAULT_JWT_TTL_SEC,
            nowSec: event1NowSec,
          });
        }

        const plainDevice1 = Buffer.from(decryptWebPushPayload(
          device1Push!.body,
          ua1.privateKey,
          ua1.rawPublic,
          fromBase64Url(ua1.auth),
        )).toString('utf8');
        expect(JSON.parse(plainDevice1)).toMatchObject({
          schema: 'synodx-webpush-msg/1',
          severity: 'action_required',
          action_kind: 'help_request',
          project_id: LIVE_PROJECT,
          target_id: 'help:601',
          title: `SynodX · ${LIVE_PROJECT}`,
          summary: '有一项协助请求待处理，请打开控制台查看',
          deep_link_fragment: '#/approvals',
        });
        expect(plainDevice1).not.toContain(SECRET_PROMPT);
        const plainDevice3 = Buffer.from(decryptWebPushPayload(
          device3Push!.body,
          ua3.privateKey,
          ua3.rawPublic,
          fromBase64Url(ua3.auth),
        )).toString('utf8');
        expect(JSON.parse(plainDevice3)).toMatchObject({
          schema: 'synodx-webpush-msg/1',
          target_id: 'help:601',
        });
        expect(plainDevice3).not.toContain(SECRET_PROMPT);
        const plainGone = Buffer.from(decryptWebPushPayload(
          device2Push!.body,
          ua2.privateKey,
          ua2.rawPublic,
          fromBase64Url(ua2.auth),
        )).toString('utf8');
        expect(plainGone).not.toContain(SECRET_PROMPT);

        // 410 conditionally purges only Device 2's endpoint; Device 1 and Device 3 remain intact.
        await waitForAsyncCondition(async () => {
          const active = await coordinator.listActiveSubscriptions(readAuthState);
          return active.length === 2
            && active.some((sub) => sub.endpoint === endpoint1 && sub.deviceId === LIVE_DEVICE_1)
            && active.some((sub) => sub.endpoint === endpoint3 && sub.deviceId === LIVE_DEVICE_3);
        }, 5000, 's6_live_410_purge_timeout');
        const persistedAfter410 = JSON.parse(
          readFileSync(path.join(stateDir, 'webpush-subscriptions.json'), 'utf-8'),
        ) as { subscriptions: Array<{ endpoint: string; deviceId: string }> };
        expect(persistedAfter410.subscriptions).toHaveLength(2);
        expect(persistedAfter410.subscriptions.some(
          (sub) => sub.endpoint === endpoint2 || sub.deviceId === LIVE_DEVICE_2,
        )).toBe(false);
        expect(persistedAfter410.subscriptions.find((sub) => sub.endpoint === endpoint1)?.deviceId)
          .toBe(LIVE_DEVICE_1);
        expect(persistedAfter410.subscriptions.find((sub) => sub.endpoint === endpoint3)?.deviceId)
          .toBe(LIVE_DEVICE_3);

        // Live approval tracker over Device 2 E2EE transport: positive resolved_help_ids releases to idle.
        const feedRes2 = await transport2.request<MobileFeedSnapshot>(
          'GET',
          '/api/v1/mobile/feed',
          { query: { project: LIVE_PROJECT } },
        );
        expect(feedRes2.status).toBe(200);
        const trackedItem = feedRes2.body.pending_approvals.find((item) => item.id === LIVE_APPROVAL_2);
        expect(trackedItem).toBeDefined();
        const tracker = createApprovalSubmissionTracker({
          keyGenerator: () => 'idem-s6-live-tracker-1',
        });
        const trackerEntryId = 'entry-s6-live-tracker';
        const begun = tracker.beginSubmit({
          entryId: trackerEntryId,
          hostId: LIVE_HOST,
          projectId: LIVE_PROJECT,
          itemId: LIVE_APPROVAL_2,
          kind: 'help_request',
          decision: 'approve',
          expectedRevision: trackedItem!.expected_revision ?? feedRes2.body.inbox_revision,
        });
        expect(begun.ok).toBe(true);
        if (!begun.ok) throw new Error(begun.error);
        const trackerIntent = await transport2.request('POST', '/api/v1/intents', {
          query: { project: LIVE_PROJECT },
          body: {
            intent_type: 'resolve_help_request',
            idempotency_key: begun.idempotencyKey,
            expected_revision: feedRes2.body.inbox_revision,
            payload: { help_id: LIVE_APPROVAL_2, decision: 'approve', note: 'live-tracker' },
          },
        });
        expect(trackerIntent.status).toBe(200);
        expect(tracker.recordResult(begun.key, {
          ok: true,
          status: trackerIntent.status,
          body: trackerIntent.body,
        }).state).toBe('confirmed_success_pending_refresh');
        const liveFeedRes = await transport2.request<MobileFeedSnapshot>(
          'GET',
          '/api/v1/mobile/feed',
          { query: { project: LIVE_PROJECT } },
        );
        expect(liveFeedRes.status).toBe(200);
        expect(liveFeedRes.body.inbox_revision).toBe(2);
        expect(liveFeedRes.body.pending_approvals.map((item) => item.id)).toEqual([LIVE_APPROVAL_1]);
        expect(liveFeedRes.body.resolved_help_ids).toEqual([LIVE_APPROVAL_2]);
        const releaseNotices = tracker.reconcileWithFeed(trackerEntryId, liveFeedRes.body, { refreshOk: true });
        expect(releaseNotices).toHaveLength(1);
        expect(tracker.getState(begun.key).state).toBe('idle');

        // Mounted App approval decision also transitions through the live feed to empty approvals.
        await clickAct(requireButton(fixture.container, '进度'));
        const feedsBeforeRefresh = core.calls.filter((call) => call.path === '/api/v1/mobile/feed').length;
        await clickAct(requireButton(fixture.container, '刷新'));
        await waitForDom(() => core.calls.filter((call) => call.path === '/api/v1/mobile/feed').length > feedsBeforeRefresh);
        await clickAct(requireButton(fixture.container, '审批'));
        await waitForDom(() => fixture.container.textContent.includes(`S6 approval ${LIVE_APPROVAL_1}`)
          && !fixture.container.textContent.includes(`S6 approval ${LIVE_APPROVAL_2}`)
          && findButtonByText(fixture!.container, '批准') !== null);
        await clickAct(requireButton(fixture.container, '批准'));
        await waitForDom(() => core.calls.some((call) =>
          call.method === 'POST'
          && call.path === '/api/v1/intents'
          && call.status === 200
          && (call.body.payload as { help_id?: string } | undefined)?.help_id === LIVE_APPROVAL_1));
        const appIntent = core.calls.find((call) =>
          call.method === 'POST'
          && call.path === '/api/v1/intents'
          && call.status === 200
          && (call.body.payload as { help_id?: string } | undefined)?.help_id === LIVE_APPROVAL_1)!;
        expect(appIntent.authorization).toBe('Bearer tok-s6-live-1');
        expect(appIntent.body.expected_revision).toBe(2);
        expect(typeof appIntent.body.idempotency_key).toBe('string');
        expect(appIntent.body.idempotency_key).not.toBe('');
        await waitForDom(() => fixture!.container.textContent.includes('当前无待审批事项。'));
        const appIntentIndex = core.calls.indexOf(appIntent);
        expect(core.calls.slice(appIntentIndex + 1).some((call) =>
          call.method === 'GET' && call.path === '/api/v1/inbox' && call.status === 200)).toBe(true);
        expect(firstAttr('data-write-frozen')).toBe('false');

        // Revoke Device 1 via SSE device_revoked; Device 3's healthy binding must survive.
        const pushCountBeforeRevoke = push.requests.length;
        const device1PushCountBeforeRevoke = push.requests
          .filter((entry) => entry.path === PUSH_PATH_DEVICE_1).length;
        expect(device1PushCountBeforeRevoke).toBe(1);
        core.pushSse(
          `id: ep-s6-live:2\nevent: delta\ndata: ${JSON.stringify({
            event_type: 'device_revoked',
            state_revision: '21',
            payload: { device_id: LIVE_DEVICE_1 },
          })}\n\n`,
        );
        await waitForAsyncCondition(() => store.getDevice(LIVE_DEVICE_1)?.revoked === true,
          5000, 's6_live_device_revoked_timeout');
        const readPersistedSubscriptions = () => (JSON.parse(
          readFileSync(path.join(stateDir, 'webpush-subscriptions.json'), 'utf-8'),
        ) as { subscriptions: Array<{ endpoint: string; deviceId: string }> }).subscriptions;
        await waitForAsyncCondition(() => {
          const subscriptions = readPersistedSubscriptions();
          return subscriptions.length === 1
            && subscriptions[0]?.endpoint === endpoint3
            && subscriptions[0]?.deviceId === LIVE_DEVICE_3;
        }, 5000, 's6_live_revoke_subscription_purge_timeout');
        // REV-004: directly inspect persisted webpush-subscriptions.json to prove Device 1's
        // binding was removed while Device 3's surviving binding remains persisted.
        const persistedAfterRevoke = JSON.parse(
          readFileSync(path.join(stateDir, 'webpush-subscriptions.json'), 'utf-8'),
        ) as { subscriptions: Array<{ endpoint: string; deviceId: string }> };
        expect(persistedAfterRevoke.subscriptions.some(
          (sub) => sub.endpoint === endpoint1 || sub.deviceId === LIVE_DEVICE_1,
        )).toBe(false);
        expect(persistedAfterRevoke.subscriptions).toHaveLength(1);
        expect(persistedAfterRevoke.subscriptions[0]!.endpoint).toBe(endpoint3);
        expect(persistedAfterRevoke.subscriptions[0]!.deviceId).toBe(LIVE_DEVICE_3);
        expect((await coordinator.listActiveSubscriptions(readAuthState)).map((sub) => sub.endpoint))
          .toEqual([endpoint3]);
        core.pushSse(
          `id: ep-s6-live:3\nevent: delta\ndata: ${JSON.stringify({
            event_type: 'help_request_opened',
            state_revision: '22',
            cursor_id: 'ep-s6-live:3',
            payload: {
              help_id: LIVE_EVENT2_HELP_ID,
              title: SECRET_PROMPT,
              summary: SECRET_PROMPT,
              project_id: LIVE_PROJECT,
              expected_revision: 1,
            },
          })}\n\n`,
        );
        // REV-002: deterministic completion barrier — wait until the Event 2 dispatch has
        // completely settled across ALL recipients before asserting final delivery counts.
        await waitForAsyncCondition(
          () => completedDispatches.some((entry) => entry.targetId === LIVE_EVENT2_HELP_ID),
          5000,
          's6_live_event2_dispatch_settled_timeout',
        );
        // REV-004: deterministic positive dispatch witness — Device 3 receives its 2nd 201
        // delivery while revoked Device 1 receives zero post-revocation deliveries.
        await waitForAsyncCondition(
          () => device2EventCursors.includes('ep-s6-live:3')
            && push.requests.filter((entry) =>
              entry.path === PUSH_PATH_DEVICE_3 && entry.status === 201).length >= 2,
          5000,
          's6_live_device3_second_push_timeout',
        );
        const device3DeliveriesAfterRevoke = push.requests
          .filter((entry) => entry.path === PUSH_PATH_DEVICE_3);
        expect(device3DeliveriesAfterRevoke).toHaveLength(2);
        expect(device3DeliveriesAfterRevoke[1]!.status).toBe(201);
        expect(device3DeliveriesAfterRevoke.every((entry) => entry.status === 201)).toBe(true);
        const secondDevice3Push = device3DeliveriesAfterRevoke[1]!;
        // REV-003: Event 2 (post-revocation) -> Device 3 (201) also satisfies the full VAPID contract.
        verifyVapidPushDelivery(secondDevice3Push, {
          publicKey: vapidKeys.publicKey,
          expectedAudienceOrigin: push.url,
          expectedSubject: subject,
          expectedTtlSec: PRODUCTION_DEFAULT_DELIVERY_TTL_SEC,
          expectedJwtTtlSec: PRODUCTION_DEFAULT_JWT_TTL_SEC,
          nowSec: Math.floor(Date.now() / 1000),
        });
        // REV-002: decrypt Device 3's 2nd aes128gcm payload and prove it is the
        // lockscreen_minimal projection of Event 2 (canonical route/target, no secret leak).
        const plainDevice3Second = Buffer.from(decryptWebPushPayload(
          secondDevice3Push.body,
          ua3.privateKey,
          ua3.rawPublic,
          fromBase64Url(ua3.auth),
        )).toString('utf8');
        expect(JSON.parse(plainDevice3Second)).toMatchObject({
          schema: 'synodx-webpush-msg/1',
          severity: 'action_required',
          action_kind: 'help_request',
          project_id: LIVE_PROJECT,
          target_id: LIVE_EVENT2_HELP_ID,
          title: `SynodX · ${LIVE_PROJECT}`,
          summary: '有一项协助请求待处理，请打开控制台查看',
          deep_link_fragment: '#/approvals',
        });
        expect(plainDevice3Second).not.toContain(SECRET_PROMPT);
        const device1DeliveriesAfterRevoke = push.requests
          .filter((entry) => entry.path === PUSH_PATH_DEVICE_1);
        expect(device1DeliveriesAfterRevoke).toHaveLength(device1PushCountBeforeRevoke);
        expect(device1DeliveriesAfterRevoke).toHaveLength(1);
        expect(push.requests.filter((entry) => entry.path === PUSH_PATH_DEVICE_2)).toHaveLength(1);
        expect(push.requests.filter((entry) => entry.path === PUSH_PATH_DEVICE_3)).toHaveLength(2);
        expect(push.requests).toHaveLength(pushCountBeforeRevoke + 1);
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    60_000,
  );

  it('keeps VAPID JWT exp lifetime independent from delivery TTL', async () => {
    const push = await startLoopbackPushService(() => 201);
    try {
      const vapidKeys = generateVapidKeyPair();
      const subject = 'mailto:ops@example.com';
      const ua = makeUaKeys();
      const endpoint = `${push.url}/push/ttl-independent`;
      const summary = {
        severity: 'action_required' as const,
        project_id: 'proj-ttl',
        title: 'TTL independence',
        summary: 'TTL independence',
        action_kind: 'help_request' as const,
        target_id: 'help:ttl-independent',
        deep_link_fragment: '#/approvals',
      };
      const makeNotifier = (deliveryTtlSec: number, jwtTtlSec: number): WebPushNotifier =>
        new WebPushNotifier({
          vapidKeys,
          subject,
          getSubscriptions: async () => [{
            subscriptionId: 'sub-ttl',
            deviceId: 'mob-ttl',
            clientPublicKey: 'client-ttl',
            keyEpoch: 1,
            endpoint,
            keys: { p256dh: ua.p256dh, auth: ua.auth },
          }],
          allowLoopbackEndpoint: true,
          deliveryTtlSec,
          jwtTtlSec,
        });
      const before1 = Math.floor(Date.now() / 1000);
      expect(await makeNotifier(120, 3600).send(summary)).toEqual({ channel: 'webpush', ok: true });
      const after1 = Math.ceil(Date.now() / 1000);
      const before2 = Math.floor(Date.now() / 1000);
      expect(await makeNotifier(600, 3600).send(summary)).toEqual({ channel: 'webpush', ok: true });
      const after2 = Math.ceil(Date.now() / 1000);
      expect(push.requests).toHaveLength(2);
      const [push120, push600] = push.requests as [PushRequest, PushRequest];
      const nowSec = Math.floor(Date.now() / 1000);
      const delivery120 = verifyVapidPushDelivery(push120, {
        publicKey: vapidKeys.publicKey,
        expectedAudienceOrigin: push.url,
        expectedSubject: subject,
        expectedTtlSec: 120,
        expectedJwtTtlSec: 3600,
        nowSec,
      });
      const delivery600 = verifyVapidPushDelivery(push600, {
        publicKey: vapidKeys.publicKey,
        expectedAudienceOrigin: push.url,
        expectedSubject: subject,
        expectedTtlSec: 600,
        expectedJwtTtlSec: 3600,
        nowSec,
      });
      // Changing delivery TTL (120 -> 600) never changes the VAPID JWT exp lifetime (~3600s).
      expect(delivery120.exp).toBeGreaterThanOrEqual(before1 + 3600 - 1);
      expect(delivery120.exp).toBeLessThanOrEqual(after1 + 3600 + 1);
      expect(delivery120.headers.ttl).toBe('120');
      expect(delivery600.exp).toBeGreaterThanOrEqual(before2 + 3600 - 1);
      expect(delivery600.exp).toBeLessThanOrEqual(after2 + 3600 + 1);
      expect(delivery600.headers.ttl).toBe('600');
      expect(delivery120.exp - nowSec).toBeGreaterThan(3000);
      expect(delivery600.exp - nowSec).toBeGreaterThan(3000);
    } finally {
      await push.close();
    }
  });
});

interface SharedWebLockEntry {
  signal?: AbortSignal;
  run: () => void;
  aborted: boolean;
}

function createSharedWebLockManager(): WebLockManagerLike {
  const queues = new Map<string, SharedWebLockEntry[]>();
  const held = new Set<string>();

  const pump = (name: string) => {
    if (held.has(name)) return;
    const queue = queues.get(name);
    while (queue && queue.length > 0) {
      const next = queue.shift()!;
      if (next.aborted) continue;
      held.add(name);
      next.run();
      return;
    }
    if (queue && queue.length === 0) queues.delete(name);
  };

  return {
    request<T>(
      name: string,
      options: WebLockRequestOptions,
      callback: (lock: unknown) => Promise<T>,
    ): Promise<T> {
      if (options.signal?.aborted) {
        return Promise.reject(Object.assign(new Error('lock_aborted'), { name: 'AbortError' }));
      }
      return new Promise<T>((resolve, reject) => {
        const entry: SharedWebLockEntry = {
          signal: options.signal,
          aborted: false,
          run: () => {
            if (options.signal && onAbort) {
              options.signal.removeEventListener('abort', onAbort);
            }
            Promise.resolve()
              .then(() => callback({ name }))
              .then(resolve, reject)
              .finally(() => {
                held.delete(name);
                pump(name);
              });
          },
        };
        const onAbort = options.signal
          ? () => {
              entry.aborted = true;
              const queue = queues.get(name);
              if (queue) {
                const idx = queue.indexOf(entry);
                if (idx >= 0) queue.splice(idx, 1);
              }
              reject(Object.assign(new Error('lock_aborted'), { name: 'AbortError' }));
            }
          : null;
        if (options.signal && onAbort) {
          options.signal.addEventListener('abort', onAbort, { once: true });
        }
        const queue = queues.get(name) ?? [];
        queue.push(entry);
        queues.set(name, queue);
        pump(name);
      });
    },
  };
}

function createSharedBroadcastChannelHub(): {
  factory: BroadcastChannelFactory;
  setThrowOnPost: (flag: boolean) => void;
} {
  const channelsByName = new Map<string, Set<{
    deliver: (msg: unknown) => void;
    closed: boolean;
  }>>();
  let throwOnPost = false;

  const factory: BroadcastChannelFactory = (name) => {
    const listeners = new Set<(ev: { data: unknown }) => void>();
    const peer = {
      closed: false,
      deliver: (msg: unknown) => {
        if (peer.closed) return;
        const ev = { data: JSON.parse(JSON.stringify(msg)) as unknown };
        if (channel.onmessage) channel.onmessage(ev);
        for (const fn of [...listeners]) fn(ev);
      },
    };
    const peers = channelsByName.get(name) ?? new Set();
    peers.add(peer);
    channelsByName.set(name, peers);

    const channel: BroadcastChannelLike = {
      onmessage: null,
      postMessage(message: unknown) {
        if (throwOnPost) throw new Error('broadcast_post_failed');
        for (const other of [...(channelsByName.get(name) ?? [])]) {
          if (other !== peer && !other.closed) other.deliver(message);
        }
      },
      addEventListener(_type, listener) { listeners.add(listener); },
      removeEventListener(_type, listener) { listeners.delete(listener); },
      close() {
        peer.closed = true;
        peers.delete(peer);
        listeners.clear();
      },
    };
    return channel;
  };

  return {
    factory,
    setThrowOnPost(flag: boolean) { throwOnPost = flag; },
  };
}

function createTabWindow(
  baseFixture: MiniWindowFixture,
  options: { hash?: string; locks?: unknown } = {},
): { windowTarget: WindowLike; container: MiniNode } {
  const container = baseFixture.document.createElement('div');
  baseFixture.document.body.appendChild(container);
  const listeners = new Map<string, Set<(ev: Record<string, unknown>) => void>>();
  const location = {
    hash: options.hash ?? '',
    pathname: '/app/',
    search: '',
    protocol: 'https:',
    host: 'pwa.example',
    origin: 'https://pwa.example',
  };
  const windowTarget: WindowLike = {
    location,
    navigator: { onLine: true, locks: options.locks },
    document: baseFixture.document as unknown as WindowLike['document'],
    history: {
      replaceState(_data: unknown, _title: string, url?: string) {
        if (typeof url !== 'string') return;
        const parsed = new URL(url, location.origin);
        location.hash = parsed.hash;
        location.pathname = parsed.pathname;
        location.search = parsed.search;
      },
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type)!.add(fn as unknown as (ev: Record<string, unknown>) => void);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn as unknown as (ev: Record<string, unknown>) => void);
    },
  };
  return { windowTarget, container };
}

function firstAttrIn(root: MiniNode, name: string): string | null {
  let found: string | null = null;
  const walk = (node: MiniNode) => {
    const value = node.getAttribute(name);
    if (value !== null) found = value;
    for (const child of node.childNodes) walk(child);
  };
  walk(root);
  return found;
}

interface S7DynamicCore {
  url: string;
  calls: CoreCall[];
  setVisibleProjects(ids: string[]): void;
  close(): Promise<void>;
}

async function startS7DynamicCore(config: {
  hostId: string;
  initialProjects: string[];
}): Promise<S7DynamicCore> {
  const calls: CoreCall[] = [];
  let visibleProjects = [...config.initialProjects];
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
      const requestedProject = query.project || visibleProjects[0] || 'proj-a';
      let status = 200;
      let payload: unknown = { ok: true };
      if (req.method === 'GET' && url.pathname === '/api/v1/projects') {
        payload = {
          ok: true,
          schema: 'synodx-projects-list/2',
          revision: 1,
          project_scope: { mode: 'all', project_ids: visibleProjects, restricted: false },
          viewer_redacted: false,
          data: {
            projects: visibleProjects.map((id, idx) => ({
              project_id: id,
              display_name: id,
              mode: 'active',
              healthy: true,
              is_primary: idx === 0,
              target_root: `/secret/${id}`,
              config_path: `/secret/${id}/synodx.json`,
            })),
            total: visibleProjects.length,
            active_project_id: visibleProjects[0] ?? null,
          },
          empty_state: visibleProjects.length === 0 ? { code: 'no_visible_projects' } : null,
        };
      } else if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
        const snapshot: MobileFeedSnapshot = {
          schema: MOBILE_FEED_SCHEMA,
          host_id: config.hostId,
          project_id: requestedProject,
          dispatch_state: 'awaiting_owner',
          inbox_revision: 1,
          pending_approvals: [{
            id: `help:${requestedProject}`,
            kind: 'help_request',
            title: `Secret owner approval ${requestedProject}`,
            summary: `Secret owner summary ${requestedProject}`,
            status: 'open',
            expected_revision: 1,
          }],
          active_tasks: [{
            id: `task:${requestedProject}`,
            title: `Secret active task ${requestedProject}`,
            stage: 'work',
            status: 'running',
          }],
          latest_cursor: `ep-${requestedProject}:1`,
        };
        payload = snapshot;
      } else if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
        payload = { ok: true };
      } else if (req.method === 'POST' && url.pathname === '/api/v1/voice/transcribe') {
        payload = { transcript: '语音测试指令' };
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
    setVisibleProjects(ids: string[]) { visibleProjects = [...ids]; },
    close: () => new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    }),
  };
}

describe('S7 mounted dual-tab PWA + live Relay + live Bridge full-stack E2E', () => {
  it(
    '1. dual-tab single-lock leader election (zero 4001), leader close takeover, and cross-tab 4004 & 4003 clear + WebPush cleanup',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      const originalNotification = Object.getOwnPropertyDescriptor(globalThis, 'Notification');
      try {
        if (originalNavigator) {
          Object.defineProperty(globalThis, 'navigator', {
            value: { userAgent: 'node' }, configurable: true, writable: true,
          });
        }
        bag.add(() => {
          if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
          else delete (globalThis as Record<string, unknown>).navigator;
        });
        Object.defineProperty(globalThis, 'Notification', {
          value: { permission: 'granted', requestPermission: async () => 'granted' },
          configurable: true, writable: true,
        });
        bag.add(() => {
          if (originalNotification) Object.defineProperty(globalThis, 'Notification', originalNotification);
          else delete (globalThis as Record<string, unknown>).Notification;
        });
        const mediaEnv = createFakeMediaRecorderEnv();
        bag.add(() => mediaEnv.restore());

        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-dualtab-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startS7DynamicCore({ hostId: 'host-s7-dual', initialProjects: ['proj-dual'] });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const leaderLocks = createSharedWebLockManager();
        const bcHub = createSharedBroadcastChannelHub();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);

        const pairRes = await runBridgeCliCommand([
          'pair', '--device-id', 'mob-dual-1', '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-dual',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir, '--host-id', 'host-s7-dual',
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(pairRes.exitCode, pairRes.stderr).toBe(0);
        const pairOut = JSON.parse(pairRes.stdout) as PairCliOutput;

        const vapidKeys = generateVapidKeyPair();
        const coordinator = new WebPushSubscriptionCoordinator(stateDir);
        const store = await HostBridgeStore.openExisting(stateDir, 'host-s7-dual');
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          relayTicketSecret: TICKET_SECRET,
          localSynodxUrl: core.url,
          store,
          webPushCoordinator: coordinator,
          webPushVapidPublicKey: vapidKeys.publicKey,
          webPushAllowLoopbackEndpoint: true,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const fixture = installMiniWindow({ hash: pairOut.pairing_fragment, storage });
        bag.add(() => fixture.dispose());

        const closeCodes: number[] = [];
        let createdSockets = 0;
        const makeTransport = (profile: ConnectionProfile) => new E2eeWssTransport(profile, {
          storage,
          locks,
          wsFactory: (url) => {
            createdSockets += 1;
            const sock = createNodeWsAdapter(NodeWebSocket as never)(url);
            let origClose: ((ev: { code?: number; reason?: string }) => void) | null = null;
            Object.defineProperty(sock, 'onclose', {
              configurable: true,
              get: () => ((ev: { code?: number; reason?: string }) => {
                closeCodes.push(ev.code ?? 0);
                origClose?.(ev);
              }),
              set: (fn: ((ev: { code?: number; reason?: string }) => void) | null) => { origClose = fn; },
            });
            return sock;
          },
          reconnectDelayMs: 50,
        });

        let unsubscribeCalls = 0;
        let currentSub: PushSubscriptionLike | null = null;
        const dualP256dh = randomBytes(65);
        dualP256dh[0] = 0x04;
        const pushRegistration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => currentSub,
            subscribe: async (opts) => {
              currentSub = {
                endpoint: 'http://127.0.0.1:9999/push/dual-1',
                options: { applicationServerKey: opts.applicationServerKey },
                toJSON: () => ({
                  endpoint: 'http://127.0.0.1:9999/push/dual-1',
                  keys: { p256dh: toBase64Url(dualP256dh), auth: toBase64Url(randomBytes(16)) },
                }),
                unsubscribe: async () => {
                  unsubscribeCalls += 1;
                  currentSub = null;
                  return true;
                },
              };
              return currentSub;
            },
          },
        };

        // Mount Tab 1 (becomes leader) & enable WebPush.
        const tab1 = createTabWindow(fixture, { hash: pairOut.pairing_fragment, locks: leaderLocks });
        const root1 = createRoot(tab1.container as unknown as Element);
        let root1Mounted = true;
        bag.add(async () => {
          if (root1Mounted) {
            root1Mounted = false;
            await act(async () => { root1.unmount(); });
          }
        });
        await act(async () => {
          root1.render(createElement(App as FunctionComponent<AppProps>, {
            storage, locks, leaderLocks,
            broadcastChannelFactory: bcHub.factory,
            windowTarget: tab1.windowTarget,
            pushRegistration,
            transportFactory: makeTransport,
          }));
          await tick(40);
        });
        await waitForDom(() => firstAttrIn(tab1.container, 'data-leadership-role') === 'leader'
          && tab1.container.textContent.includes('proj-dual'));
        expect(createdSockets).toBe(1);

        // Enable WebPush on Tab 1 so we verify terminal fence cleanup.
        await clickAct(requireButton(tab1.container, '连接'));
        await waitForDom(() => {
          const toggle = findButtonByText(tab1.container, '开启 WebPush 通知');
          return toggle !== null
            && !((toggle as unknown as { disabled?: boolean }).disabled === true || toggle.hasAttribute('disabled'));
        });
        await clickAct(requireButton(tab1.container, '开启 WebPush 通知'));
        await waitForDom(() => readWebPushOwner(storage) !== null);

        // Mount Tab 2 on the same storage + Web Locks -> stays standby_other_tab, zero extra sockets, zero 4001!
        const tab2 = createTabWindow(fixture, { locks: leaderLocks });
        const root2 = createRoot(tab2.container as unknown as Element);
        bag.add(async () => { await act(async () => { root2.unmount(); }); });
        await act(async () => {
          root2.render(createElement(App as FunctionComponent<AppProps>, {
            storage, locks, leaderLocks,
            broadcastChannelFactory: bcHub.factory,
            windowTarget: tab2.windowTarget,
            pushRegistration,
            transportFactory: makeTransport,
          }));
          await tick(60);
        });
        await waitForDom(() => firstAttrIn(tab2.container, 'data-leadership-role') === 'standby_other_tab');
        expect(createdSockets).toBe(1);
        expect(closeCodes.includes(4001)).toBe(false);
        expect(relay.stats().onlineClients).toBe(1);

        // Close (unmount) Tab 1 -> Tab 2 instantly takes over leader lock and renders live feed!
        root1Mounted = false;
        await act(async () => { root1.unmount(); await tick(40); });
        await waitForDom(() => firstAttrIn(tab2.container, 'data-leadership-role') === 'leader'
          && tab2.container.textContent.includes('proj-dual'));
        expect(closeCodes.includes(4001)).toBe(false);
        expect(relay.stats().onlineClients).toBe(1);

        // Mount Tab 3 as standby while Tab 2 is leader.
        const tab3 = createTabWindow(fixture, { locks: leaderLocks });
        const root3 = createRoot(tab3.container as unknown as Element);
        bag.add(async () => { await act(async () => { root3.unmount(); }); });
        await act(async () => {
          root3.render(createElement(App as FunctionComponent<AppProps>, {
            storage, locks, leaderLocks,
            broadcastChannelFactory: bcHub.factory,
            windowTarget: tab3.windowTarget,
            pushRegistration,
            transportFactory: makeTransport,
          }));
          await tick(40);
        });
        await waitForDom(() => firstAttrIn(tab3.container, 'data-leadership-role') === 'standby_other_tab');

        // Cross-tab 4004 key_rotation_required: both Tab 2 and Tab 3 immediately clear screen + WebPush cleaned up!
        const rotRes = await runBridgeCliCommand([
          'rotate-host-key', '--state-dir', stateDir, '--host-id', 'host-s7-dual',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(rotRes.exitCode, rotRes.stderr).toBe(0);
        await bridge.reconcileState();
        await waitForDom(() => firstAttrIn(tab2.container, 'data-rotation-required') === 'true'
          && firstAttrIn(tab3.container, 'data-rotation-required') === 'true');
        expect(tab2.container.textContent).not.toContain('Secret active task proj-dual');
        expect(tab3.container.textContent).not.toContain('Secret active task proj-dual');
        await waitForDom(() => readWebPushOwner(storage) === null && unsubscribeCalls >= 1);

        // Cross-tab 4003 channel_revoked on a fresh host + 2 tabs.
        const stateDirRev = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-dualrev-'));
        bag.add(() => rmSync(stateDirRev, { recursive: true, force: true }));
        const storageRev = createMemoryStorage();
        const locksRev = createSerialLockManager();
        const leaderLocksRev = createSharedWebLockManager();
        const bcRev = createSharedBroadcastChannelHub();
        const revKeys = await loadOrCreateDeviceKeyPair(storageRev, locksRev);
        const revPairRes = await runBridgeCliCommand([
          'pair', '--device-id', 'mob-rev-1', '--client-pubkey', revKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-rev',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDirRev, '--host-id', 'host-s7-rev',
        ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
        expect(revPairRes.exitCode).toBe(0);
        const revPairOut = JSON.parse(revPairRes.stdout) as PairCliOutput;
        const coreRev = await startS7DynamicCore({ hostId: 'host-s7-rev', initialProjects: ['proj-rev'] });
        bag.add(() => coreRev.close());
        const storeRev = await HostBridgeStore.openExisting(stateDirRev, 'host-s7-rev');
        const bridgeRev = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl,
          relayHostSecret: HOST_SECRET,
          localSynodxUrl: coreRev.url,
          store: storeRev,
          pingIntervalMs: 60_000,
        });
        bag.add(() => bridgeRev.stop());
        await bridgeRev.start();

        const tabR1 = createTabWindow(fixture, { hash: revPairOut.pairing_fragment, locks: leaderLocksRev });
        const tabR2 = createTabWindow(fixture, { locks: leaderLocksRev });
        const rootR1 = createRoot(tabR1.container as unknown as Element);
        const rootR2 = createRoot(tabR2.container as unknown as Element);
        bag.add(async () => { await act(async () => { rootR1.unmount(); rootR2.unmount(); }); });
        const makeRevTransport = (profile: ConnectionProfile) => new E2eeWssTransport(profile, {
          storage: storageRev, locks: locksRev,
          wsFactory: createNodeWsAdapter(NodeWebSocket as never), reconnectDelayMs: 50,
        });
        await act(async () => {
          rootR1.render(createElement(App as FunctionComponent<AppProps>, {
            storage: storageRev, locks: locksRev, leaderLocks: leaderLocksRev,
            broadcastChannelFactory: bcRev.factory, windowTarget: tabR1.windowTarget,
            transportFactory: makeRevTransport,
          }));
          await tick(40);
        });
        await waitForDom(() => tabR1.container.textContent.includes('Secret active task proj-rev'));
        await act(async () => {
          rootR2.render(createElement(App as FunctionComponent<AppProps>, {
            storage: storageRev, locks: locksRev, leaderLocks: leaderLocksRev,
            broadcastChannelFactory: bcRev.factory, windowTarget: tabR2.windowTarget,
            transportFactory: makeRevTransport,
          }));
          await tick(40);
        });
        await waitForDom(() => firstAttrIn(tabR2.container, 'data-leadership-role') === 'standby_other_tab');

        const revCli = await runBridgeCliCommand([
          'revoke', '--device-id', 'mob-rev-1', '--state-dir', stateDirRev, '--host-id', 'host-s7-rev',
        ], process.env);
        expect(revCli.exitCode).toBe(0);
        await bridgeRev.reconcileState();
        await waitForDom(() => tabR1.container.textContent.includes('设备已被吊销')
          && !tabR1.container.textContent.includes('Secret active task proj-rev')
          && tabR2.container.textContent.includes('设备已被吊销'));
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    60_000,
  );

  it(
    '2. authenticated rotation_proof auto-replacement vs fresh-state user-confirmed retirement UI',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      try {
        if (originalNavigator) {
          Object.defineProperty(globalThis, 'navigator', {
            value: { userAgent: 'node' }, configurable: true, writable: true,
          });
        }
        bag.add(() => {
          if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
          else delete (globalThis as Record<string, unknown>).navigator;
        });
        const mediaEnv = createFakeMediaRecorderEnv();
        bag.add(() => mediaEnv.restore());

        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-cont-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const freshDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-fresh-'));
        bag.add(() => rmSync(freshDir, { recursive: true, force: true }));
        const core = await startS7DynamicCore({ hostId: 'host-cont', initialProjects: ['proj-cont'] });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const leaderLocks = createSharedWebLockManager();
        const bcHub = createSharedBroadcastChannelHub();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);
        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };

        const pair1 = JSON.parse((await runBridgeCliCommand([
          'pair', '--device-id', 'mob-cont-1', '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-cont',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir, '--host-id', 'host-cont',
        ], env)).stdout) as PairCliOutput;

        const store = await HostBridgeStore.openExisting(stateDir, 'host-cont');
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url, store, pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const fixture = installMiniWindow({ hash: pair1.pairing_fragment, storage });
        bag.add(() => fixture.dispose());
        const root = createRoot(fixture.container as unknown as Element);
        bag.add(async () => { await act(async () => { root.unmount(); }); });
        await act(async () => {
          root.render(createElement(App as FunctionComponent<AppProps>, {
            storage, locks, leaderLocks, broadcastChannelFactory: bcHub.factory,
            windowTarget: fixture.window as unknown as WindowLike,
            transportFactory: (p) => new E2eeWssTransport(p, {
              storage, locks, wsFactory: createNodeWsAdapter(NodeWebSocket as never), reconnectDelayMs: 50,
            }),
          }));
          await tick(40);
        });
        await waitForDom(() => fixture.container.textContent.includes('Secret active task proj-cont'));
        const prevHostPub = loadHostProfileBook(storage).hosts[0]!.profile.hostPublicKey;

        // Rotate host key (with rotation_proof) -> 4004 -> paste rotated bundle -> auto-replaced!
        const rotOut = JSON.parse((await runBridgeCliCommand([
          'rotate-host-key', '--state-dir', stateDir, '--host-id', 'host-cont',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
        ], env)).stdout) as { host_pubkey: string; bundles: Array<{ pairing_fragment: string }> };
        await bridge.reconcileState();
        await waitForDom(() => firstAttrIn(fixture.container, 'data-rotation-required') === 'true');

        await clickAct(requireButton(fixture.container, '前往重新配对'));
        const pairInput = requireInput(fixture.container, '一键导入配对链接 / 二维码内容');
        await act(async () => { setReactTextInput(pairInput, rotOut.bundles[0]!.pairing_fragment); await tick(20); });
        await clickAct(requireButton(fixture.container, '导入配对'));

        await waitForDom(() => loadHostProfileBook(storage).hosts.length === 1
          && loadHostProfileBook(storage).hosts[0]!.profile.hostPublicKey === rotOut.host_pubkey);
        expect(rotOut.host_pubkey).not.toBe(prevHostPub);
        expect(firstAttrIn(fixture.container, 'data-pending-retirement')).toBeNull();
        await waitForDom(() => fixture.container.textContent.includes('Secret active task proj-cont'));

        // Fresh-state recovery (new stateDir without rotation_proof) -> preserves old host & prompts confirmation!
        const freshPair = JSON.parse((await runBridgeCliCommand([
          'pair', '--device-id', 'mob-cont-1', '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-cont-fresh',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', freshDir, '--host-id', 'host-cont',
        ], env)).stdout) as PairCliOutput;

        await clickAct(requireButton(fixture.container, '连接'));
        const pairInput2 = requireInput(fixture.container, '一键导入配对链接 / 二维码内容');
        await act(async () => { setReactTextInput(pairInput2, freshPair.pairing_fragment); await tick(20); });
        await clickAct(requireButton(fixture.container, '导入配对'));

        await waitForDom(() => firstAttrIn(fixture.container, 'data-pending-retirement') === 'true'
          && findButtonByText(fixture.container, '确认替换/移除旧主机') !== null);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);

        // User explicitly clicks "确认替换/移除旧主机" -> old entry retired.
        await clickAct(requireButton(fixture.container, '确认替换/移除旧主机'));
        await waitForDom(() => loadHostProfileBook(storage).hosts.length === 1
          && firstAttrIn(fixture.container, 'data-pending-retirement') === null);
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
    '3. intersection-based restricted project selection, empty-intersection recovery UI + retry, and mid-session removal ([A]->[B] and [B]->empty)',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      try {
        if (originalNavigator) {
          Object.defineProperty(globalThis, 'navigator', {
            value: { userAgent: 'node' }, configurable: true, writable: true,
          });
        }
        bag.add(() => {
          if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
          else delete (globalThis as Record<string, unknown>).navigator;
        });
        const mediaEnv = createFakeMediaRecorderEnv();
        bag.add(() => mediaEnv.restore());

        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-proj-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        // Initially Core exposes ONLY proj-x -> empty intersection with allowedProjects [proj-a, proj-b].
        const core = await startS7DynamicCore({ hostId: 'host-proj', initialProjects: ['proj-x'] });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const leaderLocks = createSharedWebLockManager();
        const bcHub = createSharedBroadcastChannelHub();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);
        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };

        const pairOut = JSON.parse((await runBridgeCliCommand([
          'pair', '--device-id', 'mob-proj-1', '--client-pubkey', deviceKeys.publicKey,
          '--role', 'operator', '--allowed-projects', 'proj-a,proj-b',
          '--device-token', 'tok-proj', '--relay-ws-url', bound.wsUrl,
          '--pwa-base-url', PWA_BASE_URL, '--state-dir', stateDir, '--host-id', 'host-proj',
        ], env)).stdout) as PairCliOutput;

        const store = await HostBridgeStore.openExisting(stateDir, 'host-proj');
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url, store, pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const fixture = installMiniWindow({ hash: pairOut.pairing_fragment, storage });
        bag.add(() => fixture.dispose());
        const root = createRoot(fixture.container as unknown as Element);
        bag.add(async () => { await act(async () => { root.unmount(); }); });
        await act(async () => {
          root.render(createElement(App as FunctionComponent<AppProps>, {
            storage, locks, leaderLocks, broadcastChannelFactory: bcHub.factory,
            windowTarget: fixture.window as unknown as WindowLike,
            transportFactory: (p) => new E2eeWssTransport(p, {
              storage, locks, wsFactory: createNodeWsAdapter(NodeWebSocket as never), reconnectDelayMs: 50,
            }),
          }));
          await tick(40);
        });

        // Empty intersection recovery UI shown; zero feed calls; writes frozen.
        await waitForDom(() => firstAttrIn(fixture.container, 'data-empty-intersection') === 'true');
        expect(fixture.container.textContent).toContain(
          '当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员',
        );
        expect(firstAttrIn(fixture.container, 'data-write-frozen')).toBe('true');
        expect(core.calls.filter((c) => c.path === '/api/v1/mobile/feed')).toHaveLength(0);

        // Register proj-a, proj-b, proj-c on Core and click "重新拉取项目列表".
        core.setVisibleProjects(['proj-a', 'proj-b', 'proj-c']);
        await clickAct(requireButton(fixture.container, '重新拉取项目列表'));
        await waitForDom(() => fixture.container.textContent.includes('Secret active task proj-a')
          && firstAttrIn(fixture.container, 'data-write-frozen') === 'false');
        const projSwitcher = findAllByTag(fixture.container, 'SELECT')
          .find((n) => n.getAttribute('aria-label') === '切换项目')!;
        expect(projSwitcher).toBeDefined();
        expect(projSwitcher.options.map((o) => o.textContent)).toEqual(['proj-a', 'proj-b']);

        // Mid-session active project removal ([proj-a, proj-b] -> [proj-b]): immediate clear + manual switch!
        expect((await runBridgeCliCommand([
          'update-device', '--device-id', 'mob-proj-1', '--allowed-projects', 'proj-b',
          '--state-dir', stateDir, '--host-id', 'host-proj',
        ], env)).exitCode).toBe(0);
        await bridge.reconcileState();
        await waitForDom(() => firstAttrIn(fixture.container, 'data-project-removed') === 'true'
          && firstAttrIn(fixture.container, 'data-write-frozen') === 'true');
        expect(fixture.container.textContent).not.toContain('Secret active task proj-a');
        await clickAct(requireButton(fixture.container, 'proj-b'));
        await waitForDom(() => fixture.container.textContent.includes('Secret active task proj-b')
          && firstAttrIn(fixture.container, 'data-write-frozen') === 'false');

        // Mid-session removal to empty intersection ([proj-b] -> [proj-z] while Core has [proj-a, proj-b, proj-c]).
        expect((await runBridgeCliCommand([
          'update-device', '--device-id', 'mob-proj-1', '--allowed-projects', 'proj-z',
          '--state-dir', stateDir, '--host-id', 'host-proj',
        ], env)).exitCode).toBe(0);
        await bridge.reconcileState();
        await waitForDom(() => firstAttrIn(fixture.container, 'data-empty-intersection') === 'true'
          && firstAttrIn(fixture.container, 'data-write-frozen') === 'true');
        expect(fixture.container.textContent).not.toContain('Secret active task proj-b');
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
    '4. same-project owner -> viewer intermediate empty screen -> viewer view -> same-socket owner restoration + deferred feed/decision/voice/renewal discard',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      try {
        if (originalNavigator) {
          Object.defineProperty(globalThis, 'navigator', {
            value: { userAgent: 'node' }, configurable: true, writable: true,
          });
        }
        bag.add(() => {
          if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
          else delete (globalThis as Record<string, unknown>).navigator;
        });
        const mediaEnv = createFakeMediaRecorderEnv();
        bag.add(() => mediaEnv.restore());

        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-downgrade-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startS7DynamicCore({ hostId: 'host-dg', initialProjects: ['proj-dg'] });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const leaderLocks = createSharedWebLockManager();
        const bcHub = createSharedBroadcastChannelHub();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);
        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };

        // Mint a 60s ticket + renewWindowSec=60 so ticket renewal triggers immediately while connected!
        const pairOut = JSON.parse((await runBridgeCliCommand([
          'pair', '--device-id', 'mob-dg-1', '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-dg', '--ttl-sec', '60',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir, '--host-id', 'host-dg',
        ], env)).stdout) as PairCliOutput;

        const store = await HostBridgeStore.openExisting(stateDir, 'host-dg');
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET, relayTicketSecret: TICKET_SECRET,
          localSynodxUrl: core.url, store, pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        // Transport wrapper holding one-shot gates on feed, decision, voice, and ticket renewal!
        interface Gate { arrived: Promise<void>; release: () => void; }
        const makeGate = (): Gate => {
          let arrivedResolve!: () => void;
          let release!: () => void;
          const arrived = new Promise<void>((r) => { arrivedResolve = r; });
          const gatePromise = new Promise<void>((r) => { release = r; });
          return { arrived, release: () => release(), ...({ arrivedResolve, gatePromise } as object) };
        };
        const pendingGates = new Map<string, { arrivedResolve: () => void; wait: Promise<void> }>();
        const armGate = (pathKey: string): Gate => {
          let arrivedResolve!: () => void;
          let release!: () => void;
          const arrived = new Promise<void>((r) => { arrivedResolve = r; });
          const wait = new Promise<void>((r) => { release = r; });
          pendingGates.set(pathKey, { arrivedResolve, wait });
          return { arrived, release };
        };

        let socketCount = 0;
        const fixture = installMiniWindow({ hash: pairOut.pairing_fragment, storage });
        bag.add(() => fixture.dispose());
        const root = createRoot(fixture.container as unknown as Element);
        bag.add(async () => { await act(async () => { root.unmount(); }); });

        const renewGate = armGate(REMOTE_TICKET_RENEW_PATH);
        const fastRenewNowMs = Date.now() + 31_000;
        let capturedDecisionHandler: ((item: MobileFeedSnapshot['pending_approvals'][number], d: 'approve' | 'reject') => Promise<void>) | null = null;
        await act(async () => {
          root.render(createElement(App as FunctionComponent<AppProps>, {
            storage, locks, leaderLocks, broadcastChannelFactory: bcHub.factory,
            renewWindowSec: 60,
            nowMs: () => fastRenewNowMs,
            onDecisionHandlerChange: (fn) => { capturedDecisionHandler = fn; },
            windowTarget: fixture.window as unknown as WindowLike,
            transportFactory: (p) => {
              const inner = new E2eeWssTransport(p, {
                storage, locks,
                wsFactory: (url) => {
                  socketCount += 1;
                  return createNodeWsAdapter(NodeWebSocket as never)(url);
                },
                reconnectDelayMs: 50,
              });
              const wrapped: RemoteTransport = {
                mode: inner.mode,
                capabilities: inner.capabilities,
                onStatus: (fn) => inner.onStatus(fn),
                onEvent: (fn) => inner.onEvent(fn),
                close: () => inner.close(),
                updateRelayTicket: (t, id) => inner.updateRelayTicket(t, id),
                request: async <T,>(method: 'GET' | 'POST', reqPath: string, opts?: { query?: Record<string, string>; body?: Record<string, unknown> }) => {
                  const res = await inner.request<T>(method, reqPath, opts);
                  const gate = pendingGates.get(reqPath);
                  if (gate) {
                    pendingGates.delete(reqPath);
                    gate.arrivedResolve();
                    await gate.wait;
                  }
                  return res;
                },
              };
              return wrapped;
            },
          }));
          await tick(40);
        });

        await waitForDom(() => fixture.container.textContent.includes('Secret active task proj-dg')
          && firstAttrIn(fixture.container, 'data-write-frozen') === 'false');
        await renewGate.arrived;
        expect(socketCount).toBe(1);
        const ticketBeforeDowngrade = loadHostProfileBook(storage).hosts[0]!.profile.relayTicket;

        // Launch 3 more in-flight requests (feed, decision, voice transcribe) BEFORE downgrade and hold them.
        const staleFeedGate = armGate('/api/v1/mobile/feed');
        const staleDecisionGate = armGate('/api/v1/intents');
        const staleVoiceGate = armGate('/api/v1/voice/transcribe');

        const staleDecisionPromise = capturedDecisionHandler!({
          id: 'help:proj-dg', kind: 'help_request', title: 'Secret owner approval proj-dg',
          summary: 'Secret owner summary proj-dg', status: 'open', expected_revision: 1,
        }, 'approve');
        await clickAct(requireButton(fixture.container, '刷新'));
        await clickAct(requireButton(fixture.container, '录音'));
        await clickAct(requireButton(fixture.container, '停止'));
        await Promise.all([staleFeedGate.arrived, staleDecisionGate.arrived, staleVoiceGate.arrived]);

        // Hold the post-downgrade viewer feed briefly so we explicitly observe the intermediate empty screen!
        const viewerFeedGate = armGate('/api/v1/mobile/feed');

        // Downgrade owner -> viewer on Bridge (same project, same socket!).
        expect((await runBridgeCliCommand([
          'update-device', '--device-id', 'mob-dg-1', '--role', 'viewer',
          '--state-dir', stateDir, '--host-id', 'host-dg',
        ], env)).exitCode).toBe(0);
        await bridge.reconcileState();

        // Intermediate empty screen: owner feed immediately cleared, sessionRole = viewer, same single socket!
        await waitForDom(() => firstAttrIn(fixture.container, 'data-session-role') === 'viewer'
          && !fixture.container.textContent.includes('Secret active task proj-dg'));
        expect(socketCount).toBe(1);

        // Release ALL 4 pre-downgrade deferred responses -> ALL 4 MUST be discarded!
        staleFeedGate.release();
        staleDecisionGate.release();
        staleVoiceGate.release();
        renewGate.release();
        await staleDecisionPromise;
        await actTick(60);
        expect(fixture.container.textContent).not.toContain('Secret active task proj-dg');
        expect(fixture.container.textContent).not.toContain('已提交：批准');
        const voiceInput = requireInput(fixture.container, '输入法语音口述或输入指令…');
        expect(voiceInput.value).toBe('');
        expect(loadHostProfileBook(storage).hosts[0]!.profile.relayTicket).toBe(ticketBeforeDowngrade);

        // Now release viewer feed -> redacted viewer view renders on the exact same socket!
        await viewerFeedGate.arrived;
        viewerFeedGate.release();
        await waitForDom(() => fixture.container.textContent.includes('进行中任务（访客只读摘要）'));
        expect(fixture.container.textContent).toContain('访客只读 (viewer)');
        expect(firstAttrIn(fixture.container, 'data-write-frozen')).toBe('true');
        expect(socketCount).toBe(1);

        // Restore viewer -> owner on Bridge -> same-socket restoration, full owner feed returns!
        expect((await runBridgeCliCommand([
          'update-device', '--device-id', 'mob-dg-1', '--role', 'owner',
          '--state-dir', stateDir, '--host-id', 'host-dg',
        ], env)).exitCode).toBe(0);
        await bridge.reconcileState();
        await waitForDom(() => firstAttrIn(fixture.container, 'data-session-role') === 'owner'
          && fixture.container.textContent.includes('Secret active task proj-dg')
          && firstAttrIn(fixture.container, 'data-write-frozen') === 'false');
        expect(socketCount).toBe(1);
        void makeGate;
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    60_000,
  );

  it(
    '5. lockless_single_tab_only mode (manual takeover on 4001 + pre-write /remote/session) and BroadcastChannel / localStorage error fallback',
    async () => {
      const bag = new ResourceBag();
      let originalFailure: unknown = undefined;
      const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      try {
        if (originalNavigator) {
          Object.defineProperty(globalThis, 'navigator', {
            value: { userAgent: 'node' }, configurable: true, writable: true,
          });
        }
        bag.add(() => {
          if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
          else delete (globalThis as Record<string, unknown>).navigator;
        });
        const mediaEnv = createFakeMediaRecorderEnv();
        bag.add(() => mediaEnv.restore());

        const stateDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-s7-lockless-'));
        bag.add(() => rmSync(stateDir, { recursive: true, force: true }));
        const core = await startS7DynamicCore({ hostId: 'host-lockless', initialProjects: ['proj-ll'] });
        bag.add(() => core.close());
        const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
        const bound = await relay.listen(0, '127.0.0.1');
        bag.add(() => relay.close({ drainTimeoutMs: 50 }));

        const storage = createMemoryStorage();
        const locks = createSerialLockManager();
        const bcHub = createSharedBroadcastChannelHub();
        const deviceKeys = await loadOrCreateDeviceKeyPair(storage, locks);
        const env = { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET };

        const pairOut = JSON.parse((await runBridgeCliCommand([
          'pair', '--device-id', 'mob-ll-1', '--client-pubkey', deviceKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-ll',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir, '--host-id', 'host-lockless',
        ], env)).stdout) as PairCliOutput;
        const parsedBundle = parsePairingInput(pairOut.pairing_fragment);
        if (!parsedBundle.ok) throw new Error(parsedBundle.error);

        const store = await HostBridgeStore.openExisting(stateDir, 'host-lockless');
        const bridge = new HostOutboundBridge({
          relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET,
          localSynodxUrl: core.url, store, pingIntervalMs: 60_000,
        });
        bag.add(() => bridge.stop());
        await bridge.start();

        const fixture = installMiniWindow({ hash: pairOut.pairing_fragment, storage });
        bag.add(() => fixture.dispose());
        let remoteSessionChecks = 0;
        const root = createRoot(fixture.container as unknown as Element);
        bag.add(async () => { await act(async () => { root.unmount(); }); });
        await act(async () => {
          root.render(createElement(App as FunctionComponent<AppProps>, {
            storage,
            locks,
            leaderLocks: null,
            broadcastChannelFactory: bcHub.factory,
            windowTarget: fixture.window as unknown as WindowLike,
            transportFactory: (p) => {
              const inner = new E2eeWssTransport(p, {
                storage, locks, wsFactory: createNodeWsAdapter(NodeWebSocket as never), reconnectDelayMs: 50,
              });
              const wrapped: RemoteTransport = {
                mode: inner.mode,
                capabilities: inner.capabilities,
                onStatus: (fn) => inner.onStatus(fn),
                onEvent: (fn) => inner.onEvent(fn),
                close: () => inner.close(),
                updateRelayTicket: (t, id) => inner.updateRelayTicket(t, id),
                request: async <T,>(method: 'GET' | 'POST', reqPath: string, opts?: { query?: Record<string, string>; body?: Record<string, unknown> }) => {
                  if (reqPath === REMOTE_SESSION_PATH) remoteSessionChecks += 1;
                  return inner.request<T>(method, reqPath, opts);
                },
              };
              return wrapped;
            },
          }));
          await tick(40);
        });

        await waitForDom(() => firstAttrIn(fixture.container, 'data-leadership-mode') === 'lockless_single_tab_only'
          && fixture.container.textContent.includes('Secret active task proj-ll'));

        // Open a competing raw client WS with the same ticket -> Relay sends 4001 to mounted App -> manual takeover only!
        const competeUrl = new URL(parsedBundle.bundle.relay_ws_url);
        competeUrl.searchParams.set('role', 'client');
        competeUrl.searchParams.set('host_id', 'host-lockless');
        competeUrl.searchParams.set('device_id', 'mob-ll-1');
        competeUrl.searchParams.set('ticket', parsedBundle.bundle.relay_ticket);
        const competitor = new NodeWebSocket(competeUrl.toString());
        bag.add(() => { if (competitor.readyState !== NodeWebSocket.CLOSED) competitor.terminate(); });
        await new Promise<void>((resolve) => competitor.once('open', () => resolve()));

        await waitForDom(() => firstAttrIn(fixture.container, 'data-standby-reason') === 'ws_replaced_4001'
          && findButtonByText(fixture.container, '接管连接') !== null);
        // Verify zero auto-takeover oscillation while in standby.
        await actTick(120);
        expect(firstAttrIn(fixture.container, 'data-standby-reason')).toBe('ws_replaced_4001');

        // Close competitor and click manual "接管连接" -> reconnects cleanly!
        competitor.close();
        await clickAct(requireButton(fixture.container, '接管连接'));
        await waitForDom(() => firstAttrIn(fixture.container, 'data-leadership-role') === 'leader'
          && firstAttrIn(fixture.container, 'data-write-frozen') === 'false');

        // Pre-write /remote/session check in lockless mode: downgrade device on disk WITHOUT reconciling yet,
        // click "批准" -> pre-write GET /api/v1/remote/session discovers viewer role and blocks POST /api/v1/intents!
        await clickAct(requireButton(fixture.container, '审批'));
        await waitForDom(() => findButtonByText(fixture.container, '批准') !== null);
        expect((await runBridgeCliCommand([
          'update-device', '--device-id', 'mob-ll-1', '--role', 'viewer',
          '--state-dir', stateDir, '--host-id', 'host-lockless',
        ], env)).exitCode).toBe(0);
        const sessionChecksBeforeWrite = remoteSessionChecks;
        const intentsBeforeWrite = core.calls.filter((c) => c.path === '/api/v1/intents').length;
        await clickAct(requireButton(fixture.container, '批准'));
        await waitForDom(() => remoteSessionChecks > sessionChecksBeforeWrite
          && firstAttrIn(fixture.container, 'data-session-role') === 'viewer');
        expect(core.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(intentsBeforeWrite);

        // ---- localStorage + BroadcastChannel error fallback: fail-closed warning banner & in-memory clear ----
        const baseErrStorage = createMemoryStorage();
        const errStorage: StorageLike = {
          getItem: (k) => baseErrStorage.getItem(k),
          setItem: (k, v) => {
            if (k === ACCESS_FENCE_STORAGE_KEY) throw new Error('quota_exceeded');
            baseErrStorage.setItem(k, v);
          },
          removeItem: (k) => baseErrStorage.removeItem(k),
        };
        const errLocks = createSerialLockManager();
        const errBc = createSharedBroadcastChannelHub();
        errBc.setThrowOnPost(true);
        const errKeys = await loadOrCreateDeviceKeyPair(errStorage, errLocks);
        const errPair = JSON.parse((await runBridgeCliCommand([
          'pair', '--device-id', 'mob-err-1', '--client-pubkey', errKeys.publicKey,
          '--role', 'owner', '--device-token', 'tok-err',
          '--relay-ws-url', bound.wsUrl, '--pwa-base-url', PWA_BASE_URL,
          '--state-dir', stateDir, '--host-id', 'host-lockless',
        ], env)).stdout) as PairCliOutput;

        const tabErr = createTabWindow(fixture, { hash: errPair.pairing_fragment });
        const rootErr = createRoot(tabErr.container as unknown as Element);
        bag.add(async () => { await act(async () => { rootErr.unmount(); }); });
        await act(async () => {
          rootErr.render(createElement(App as FunctionComponent<AppProps>, {
            storage: errStorage, locks: errLocks, leaderLocks: createSharedWebLockManager(),
            broadcastChannelFactory: errBc.factory,
            windowTarget: tabErr.windowTarget,
            transportFactory: (p) => new E2eeWssTransport(p, {
              storage: errStorage, locks: errLocks,
              wsFactory: createNodeWsAdapter(NodeWebSocket as never), reconnectDelayMs: 50,
            }),
          }));
          await tick(40);
        });
        await waitForDom(() => tabErr.container.textContent.includes('Secret active task proj-ll'));

        expect((await runBridgeCliCommand([
          'revoke', '--device-id', 'mob-err-1', '--state-dir', stateDir, '--host-id', 'host-lockless',
        ], env)).exitCode).toBe(0);
        await bridge.reconcileState();
        await waitForDom(() => firstAttrIn(tabErr.container, 'data-fence-storage-error') === 'true'
          && !tabErr.container.textContent.includes('Secret active task proj-ll'));
        expect(tabErr.container.textContent).toContain('本地权限隔离存储不可用，已启用内存只读保护');
      } catch (err) {
        originalFailure = err;
        throw err;
      } finally {
        await bag.dispose(originalFailure);
      }
    },
    60_000,
  );
});
