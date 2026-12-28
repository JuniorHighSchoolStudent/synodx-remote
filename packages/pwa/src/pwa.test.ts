import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import React, { createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { renderToString } from 'react-dom/server';
import {
  channelWatermarkKey,
  deriveE2eeSession,
  E2eeChannelSession,
  encodePairingFragment,
  generateX25519KeyPair,
  mintRelayTicket,
  MOBILE_FEED_SCHEMA,
  PAIRING_BUNDLE_SCHEMA,
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  RPC_SCHEMA,
  signHostRotationProof,
  toBase64Url,
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  type AccessUpdatedEventPayload,
  type ExportedX25519KeyPair,
  type MobileApprovalItem,
  type MobileFeedSnapshot,
  type PairingBundleV1,
  type RemoteSessionInfoResponse,
  type RemoteTicketRenewResponse,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
  type E2eeWireFrame,
} from '@synodx/protocol';
import { buildVoiceTranscribePayload, buildVoiceTranscribeRequest } from './lib/voicePayload.js';
import {
  buildApprovalRequest,
  computeEffectiveVisibleProjects,
  createAutoRefreshTracker,
  createProfileGenerationGuard,
  createScopedFeedCache,
  evaluateAutoRefresh,
  extractVisibleProjectIds,
  isAccessUpdatedEvent,
  runGuardedFeedRefresh,
  selectRestrictedActiveProject,
  type ConnectionStatus,
} from './lib/feedState.js';
import {
  createTabLeadershipController,
  leaderLockNameForProfile,
  LOCKLESS_SINGLE_TAB_ADVISORY,
  type TabLeadershipState,
  type WebLockManagerLike,
} from './lib/tabLeadership.js';
import {
  ACCESS_FENCE_LOCK_NAME,
  ACCESS_FENCE_STORAGE_KEY,
  accessFenceKey,
  createAccessFenceCoordinator,
  enforceAccessFenceCap,
  MAX_ACCESS_FENCE_ENTRIES,
  mergeAccessFenceEntry,
  readAccessFenceStoreSync,
  type BroadcastChannelFactory,
  type BroadcastChannelLike,
} from './lib/accessFence.js';
import {
  computeEffectiveRenewWindowSec,
  computeIssuedTtlSec,
  computePostSuccessCooldownSec,
  computeRetryDelayMs,
  createTicketRenewalScheduler,
  MAX_TIMER_DELAY_MS,
} from './lib/ticketRenewal.js';
import {
  bindProfileToDeviceKeys,
  channelSeqStorageKey,
  createDefaultProfile,
  DEVICE_KEYPAIR_STORAGE_KEY,
  DeviceIdentityStorageError,
  executeResetDeviceKeys,
  isHostBookClearPending,
  loadChannelWatermarks,
  loadOrCreateDeviceKeyPair,
  loadSavedProfile,
  markHostBookClearComplete,
  prepareProfileForSave,
  readPersistedDeviceKeyPair,
  reconcileProfileWithDeviceKeys,
  reserveNextClientSendSeq,
  resetDeviceKeyPair,
  rotateDeviceKeyPair,
  saveChannelWatermarks,
  saveProfile,
  WatermarkStorageError,
  type StorageLike,
} from './lib/keyStore.js';
import { consumePairingHash, importPairingBundle } from './lib/pairingImport.js';
import {
  assertFreshBookRevision,
  clearHostProfileBook,
  clearHostProfileBookLocked,
  deriveHostEntryId,
  getActiveHostProfile,
  HOST_BOOK_LOCK_NAME,
  HOST_BOOK_SCHEMA,
  HOST_BOOK_STORAGE_KEY,
  HostBookStorageError,
  importPairingBundleWithContinuity,
  loadHostProfileBook,
  MAX_SAVED_HOSTS,
  mergeRenewedTicket,
  mergeRenewedTicketLocked,
  removeHostProfile,
  saveHostProfileBook,
  switchActiveHost,
  switchActiveHostLocked,
  transportIdentityOf,
  upsertHostProfile,
  type HostProfileBook,
} from './lib/hostProfiles.js';
import {
  buildDeepLinkHash,
  parseDeepLinkHash,
  resolveDeepLinkForHostBook,
} from './lib/deepLink.js';
import {
  App,
  applyDeepLinkHashForBook,
  type AppProps,
  applyHostBookStorageSync,
  applyManualHostSwitch,
  canSubmitApprovalDecision,
  canSubmitDecisionForProject,
  decisionRequestOptions,
  executeGuardedApprovalDecision,
  executeGuardedFeedRefresh,
  projectQueryFor,
  validateFeedProvenance,
  type AmbiguousDeepLink,
  type AppStateSetters,
  type ServiceWorkerMessageTargetLike,
  type Tab,
  type WindowLike,
} from './App.js';
import { VoiceBar } from './components/VoiceBar.js';
import {
  createApprovalSubmissionTracker,
  createRefreshGenerationGuard,
  deriveWriteFreezeState,
  hasPositiveResolvedConfirmation,
  isStructurallyValidFeed,
  submissionKey,
} from './lib/offlineState.js';
import {
  cleanupWebPushOnHostRemoval,
  disableWebPushForProfile,
  enableWebPushForProfile,
  readWebPushOwner,
  reconcileWebPushOwnerOnLoad,
  saveWebPushOwner,
  WEBPUSH_OWNER_STORAGE_KEY,
  type PushRegistrationLike,
  type PushSubscriptionLike,
  type WebPushOwnerRecord,
} from './lib/webpushClient.js';
import {
  E2eeWssTransport,
  type ConnectionProfile,
  type LockManagerLike,
  type RemoteTransport,
  type WebSocketLike,
} from './lib/transport.js';
import {
  createSpeechRecognitionController,
  isBrowserSpeechSupported,
  type SpeechRecognitionErrorEventLike,
  type SpeechRecognitionEventLike,
  type SpeechRecognitionLike,
} from './lib/speechRecognition.js';
import {
  createVoiceRecorderController,
  type MediaRecorderLike,
  type MediaStreamLike,
  type MediaTrackLike,
} from './lib/voiceRecorder.js';

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const ONLINE: ConnectionStatus = { connected: true, hostOnline: true };
const HOST_OFFLINE: ConnectionStatus = { connected: true, hostOnline: false };
const DISCONNECTED: ConnectionStatus = { connected: false, hostOnline: false };

function makeItem(overrides: Partial<MobileApprovalItem> = {}): MobileApprovalItem {
  return {
    id: 'help-1',
    kind: 'help_request',
    title: '需要协助',
    summary: '说明',
    status: 'open',
    ...overrides,
  };
}

describe('buildVoiceTranscribePayload', () => {
  it('emits strict RFC 4648 standard Base64 with +, /, = and no - or _', () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0xfe, 0xfe, 0x01]);
    const payload = buildVoiceTranscribePayload(bytes);
    expect(payload.audio_b64).toBe('+//+/gE=');
    expect(payload.audio_b64).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);
    expect(payload.audio_b64).toContain('+');
    expect(payload.audio_b64).toContain('/');
    expect(payload.audio_b64).toContain('=');
    expect(payload.audio_b64).not.toMatch(/[-_]/);
    expect(atob(payload.audio_b64).length).toBe(bytes.length);

    for (const sample of [new Uint8Array([0x00]), new Uint8Array([0xfb, 0xff]), new Uint8Array([0xfb, 0xff, 0xfe, 0x01])]) {
      const encoded = buildVoiceTranscribePayload(sample).audio_b64;
      expect(encoded).toMatch(/^[A-Za-z0-9+/]*={0,2}$/);
      expect(encoded).not.toMatch(/[-_]/);
    }
  });

  it('preserves filename/locale defaults and overrides', () => {
    expect(buildVoiceTranscribePayload(new Uint8Array([1, 2, 3]))).toEqual({
      audio_b64: 'AQID',
      filename: 'clip.webm',
      locale: 'zh-CN',
    });
    expect(buildVoiceTranscribePayload(new Uint8Array([1, 2, 3]), { filename: 'note.ogg', locale: 'en-US' })).toEqual({
      audio_b64: 'AQID',
      filename: 'note.ogg',
      locale: 'en-US',
    });
  });
});

describe('buildApprovalRequest', () => {
  it('builds resolve_help_request with exact help_id and expected_revision', () => {
    const approve = buildApprovalRequest(makeItem({ expected_revision: 9 }), 'approve', 1, 'idem-1');
    expect(approve).toEqual({
      method: 'POST',
      path: '/api/v1/intents',
      body: {
        intent_type: 'resolve_help_request',
        idempotency_key: 'idem-1',
        expected_revision: 9,
        payload: { help_id: 'help-1', decision: 'approve', note: '移动端批准' },
      },
    });

    const reject = buildApprovalRequest(makeItem({ id: '  help-2  ' }), 'reject', 4, 'idem-2');
    expect(reject?.body.expected_revision).toBe(4);
    expect(reject?.body.payload).toEqual({ help_id: 'help-2', decision: 'reject', note: '移动端打回' });
  });

  it('fails closed for turn_approval and empty/whitespace ids', () => {
    expect(buildApprovalRequest(makeItem({ kind: 'turn_approval', id: 'turn-1' }), 'approve', 1, 'k')).toBeNull();
    expect(buildApprovalRequest(makeItem({ id: '' }), 'approve', 1, 'k')).toBeNull();
    expect(buildApprovalRequest(makeItem({ id: '   ' }), 'reject', 1, 'k')).toBeNull();
  });
});

describe('evaluateAutoRefresh / createAutoRefreshTracker', () => {
  it('evaluates pure online transitions', () => {
    expect(evaluateAutoRefresh(null, ONLINE, false)).toEqual({ shouldRefresh: true, nextAlreadyRefreshed: true });
    expect(evaluateAutoRefresh(ONLINE, ONLINE, true)).toEqual({ shouldRefresh: false, nextAlreadyRefreshed: true });
    expect(evaluateAutoRefresh(ONLINE, HOST_OFFLINE, true)).toEqual({ shouldRefresh: false, nextAlreadyRefreshed: false });
    expect(evaluateAutoRefresh(DISCONNECTED, ONLINE, false)).toEqual({ shouldRefresh: true, nextAlreadyRefreshed: true });
    expect(evaluateAutoRefresh(null, HOST_OFFLINE, false)).toEqual({ shouldRefresh: false, nextAlreadyRefreshed: false });
  });

  it('triggers once for sync DirectHttpTransport initial online and ignores repeats', () => {
    const tracker = createAutoRefreshTracker();
    const lan = { connected: true, hostOnline: true, note: 'LAN/直连模式' };
    expect(tracker.onStatus(lan)).toBe(true);
    expect(tracker.onStatus(lan)).toBe(false);
  });

  it('triggers once for async E2eeWssTransport welcome/presence online', () => {
    const tracker = createAutoRefreshTracker();
    expect(tracker.onStatus({ connected: true, hostOnline: false, note: 'E2EE WSS 已连接' })).toBe(false);
    expect(tracker.onStatus({ connected: true, hostOnline: true, note: '宿主机在线' })).toBe(true);
    expect(tracker.onStatus({ connected: true, hostOnline: true, note: '宿主机在线' })).toBe(false);
  });

  it('re-triggers once after host offline -> online and disconnect -> reconnect', () => {
    const tracker = createAutoRefreshTracker();
    expect(tracker.onStatus(ONLINE)).toBe(true);
    expect(tracker.onStatus(HOST_OFFLINE)).toBe(false);
    expect(tracker.onStatus(ONLINE)).toBe(true);
    expect(tracker.onStatus(ONLINE)).toBe(false);
    expect(tracker.onStatus(DISCONNECTED)).toBe(false);
    expect(tracker.onStatus(ONLINE)).toBe(true);
    expect(tracker.onStatus(ONLINE)).toBe(false);
  });

  it('resets on profile replacement and stays independent of manual refresh', () => {
    const tracker = createAutoRefreshTracker();
    let manualRefreshes = 0;
    const manualRefresh = () => {
      manualRefreshes += 1;
    };

    // A manual refresh before the first status update does not consume the auto-refresh.
    manualRefresh();
    expect(tracker.onStatus(ONLINE)).toBe(true);
    expect(tracker.onStatus(ONLINE)).toBe(false);

    // Manual refresh remains available without making auto-refresh duplicate.
    manualRefresh();
    expect(tracker.onStatus(ONLINE)).toBe(false);
    expect(manualRefreshes).toBe(2);

    // Profile replacement creates a fresh tracker (or calls reset()).
    tracker.reset();
    expect(tracker.onStatus(ONLINE)).toBe(true);
    expect(tracker.onStatus(ONLINE)).toBe(false);
  });
});

describe('createProfileGenerationGuard / runGuardedFeedRefresh', () => {
  it('advances a monotonic generation counter', () => {
    const guard = createProfileGenerationGuard();
    expect(guard.current()).toBe(0);
    expect(guard.advance()).toBe(1);
    expect(guard.current()).toBe(1);
    expect(guard.isCurrent(1)).toBe(true);
    expect(guard.isCurrent(0)).toBe(false);
    expect(guard.advance()).toBe(2);
    expect(guard.isCurrent(1)).toBe(false);
    expect(guard.isCurrent(2)).toBe(true);
  });

  it('keeps profile B feed intact when stale profile A response completes last', async () => {
    const guard = createProfileGenerationGuard();
    let feed: string | null = null;
    let activeTransport: string | null = null;

    const genA = guard.advance();
    activeTransport = 'transport-A';
    const dA = deferred<{ status: number; body: string }>();
    const pA = runGuardedFeedRefresh(guard, genA, () => dA.promise, (body) => {
      feed = body;
    });

    // Profile B replaces A: generation advances, feed and transport are cleared.
    const genB = guard.advance();
    feed = null;
    activeTransport = 'transport-B';
    const dB = deferred<{ status: number; body: string }>();
    const pB = runGuardedFeedRefresh(guard, genB, () => dB.promise, (body) => {
      feed = body;
    });

    dB.resolve({ status: 200, body: 'feed-B' });
    expect(await pB).toBe(true);
    expect(feed).toBe('feed-B');

    dA.resolve({ status: 200, body: 'feed-A' });
    expect(await pA).toBe(false);
    expect(feed).toBe('feed-B');
    expect(activeTransport).toBe('transport-B');
  });

  it('reset invalidates in-flight refresh and prevents stale restoration or transport reuse', async () => {
    const guard = createProfileGenerationGuard();
    const genA = guard.advance();
    const genB = guard.advance();
    let feed: string | null = null;
    const pending = deferred<{ status: number; body: string }>();
    const inFlight = runGuardedFeedRefresh(guard, genB, () => pending.promise, (body) => {
      feed = body;
    });

    // Reset: advance generation, clear feed and drop stale transport.
    const genReset = guard.advance();
    feed = null;
    expect(guard.isCurrent(genA)).toBe(false);
    expect(guard.isCurrent(genB)).toBe(false);
    expect(guard.isCurrent(genReset)).toBe(true);

    pending.resolve({ status: 200, body: 'stale-B' });
    expect(await inFlight).toBe(false);
    expect(feed).toBeNull();

    const staleA = deferred<{ status: number; body: string }>();
    const pStaleA = runGuardedFeedRefresh(guard, genA, () => staleA.promise, (body) => {
      feed = body;
    });
    staleA.resolve({ status: 200, body: 'stale-A' });
    expect(await pStaleA).toBe(false);
    expect(feed).toBeNull();
  });

  it('only applies 200 with body and only reports errors for the current generation', async () => {
    const guard = createProfileGenerationGuard();
    const gen = guard.advance();
    const applied: unknown[] = [];
    const errors: unknown[] = [];
    const apply = (body: unknown) => applied.push(body);
    const onError = (err: unknown) => errors.push(err);

    expect(await runGuardedFeedRefresh(guard, gen, async () => ({ status: 401, body: 'denied' }), apply, onError)).toBe(false);
    expect(await runGuardedFeedRefresh(guard, gen, async () => ({ status: 200, body: null }), apply, onError)).toBe(false);
    expect(applied).toEqual([]);
    expect(errors).toEqual([]);

    expect(await runGuardedFeedRefresh(guard, gen, async () => {
      throw new Error('current-failure');
    }, apply, onError)).toBe(false);
    expect(errors).toHaveLength(1);

    guard.advance();
    expect(await runGuardedFeedRefresh(guard, gen, async () => {
      throw new Error('stale-failure');
    }, apply, onError)).toBe(false);
    expect(errors).toHaveLength(1);
  });
});

function createMemoryStorage(initial: Record<string, string> = {}) {
  const map = new Map<string, string>(Object.entries(initial));
  const writeLog: { key: string; value: string }[] = [];
  return {
    map,
    writeLog,
    getItem(key: string): string | null {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key: string, value: string): void {
      writeLog.push({ key, value });
      map.set(key, value);
    },
    removeItem(key: string): void {
      map.delete(key);
    },
  };
}

function createWatermarkStorage(initial: Record<string, string> = {}) {
  const inner = createMemoryStorage(initial);
  const fail = { getItem: false, setItem: false };
  const storage: StorageLike = {
    getItem(key: string) {
      if (fail.getItem && key.startsWith('synodx_remote_seq_v1:')) throw new Error('storage_read_failed');
      return inner.getItem(key);
    },
    setItem(key: string, value: string) {
      if (fail.setItem && key.startsWith('synodx_remote_seq_v1:')) throw new Error('storage_write_failed');
      inner.setItem(key, value);
    },
    removeItem(key: string): void {
      inner.removeItem(key);
    },
  };
  return { storage, map: inner.map, fail };
}

function makeProfile(overrides: Partial<ConnectionProfile> = {}): ConnectionProfile {
  return {
    mode: 'relay_e2ee',
    hostId: 'host-1',
    deviceId: 'dev-1',
    relayWsUrl: 'wss://relay.example/ws',
    relayTicket: 'abc123.XYZ_-9',
    hostPublicKey: 'host-pub',
    clientPrivateKeyPkcs8: 'client-priv',
    clientPublicKey: 'client-pub',
    keyEpoch: 1,
    directBaseUrl: '',
    directToken: '',
    ...overrides,
  };
}

function makePairingBundle(overrides: Partial<PairingBundleV1> = {}): PairingBundleV1 {
  return {
    schema: PAIRING_BUNDLE_SCHEMA,
    v: 1,
    mode: 'relay_e2ee',
    host_id: 'host-1',
    device_id: 'dev-1',
    key_epoch: 1,
    relay_ws_url: 'wss://relay.example/ws',
    host_pubkey: 'B'.repeat(43),
    relay_ticket: 'abc123.XYZ_-9',
    ...overrides,
  };
}

const flushAsync = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 20));

describe('keyStore persistent device keys and per-channel watermarks', () => {
  it('persists device keypair across loads and rotates to a fresh keypair', async () => {
    const storage = createMemoryStorage();
    const first = await loadOrCreateDeviceKeyPair(storage);
    expect(first.publicKey.length).toBeGreaterThan(0);
    expect(first.privateKeyPkcs8.length).toBeGreaterThan(0);
    const stored = storage.getItem('synodx_remote_device_keypair_v1');
    expect(stored).toBeTruthy();
    expect(JSON.parse(stored!)).toEqual(first);

    const second = await loadOrCreateDeviceKeyPair(storage);
    expect(second).toEqual(first);

    const rotated = await rotateDeviceKeyPair(storage);
    expect(rotated.publicKey).not.toBe(first.publicKey);
    expect(rotated.privateKeyPkcs8).not.toBe(first.privateKeyPkcs8);
    expect(JSON.parse(storage.getItem('synodx_remote_device_keypair_v1')!)).toEqual(rotated);
    expect(await loadOrCreateDeviceKeyPair(storage)).toEqual(rotated);
  });

  it('reconciles legacy profiles and binds manual drafts to device keys', async () => {
    const deviceKeys = await generateX25519KeyPair();
    const otherKeys = await generateX25519KeyPair();

    const missingBoth = reconcileProfileWithDeviceKeys(
      makeProfile({ clientPrivateKeyPkcs8: '', clientPublicKey: undefined }),
      deviceKeys,
    );
    expect(missingBoth.clientPrivateKeyPkcs8).toBe(deviceKeys.privateKeyPkcs8);
    expect(missingBoth.clientPublicKey).toBe(deviceKeys.publicKey);

    const missingPublic = reconcileProfileWithDeviceKeys(
      makeProfile({ clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8, clientPublicKey: undefined }),
      deviceKeys,
    );
    expect(missingPublic.clientPublicKey).toBe(deviceKeys.publicKey);

    const stalePublic = reconcileProfileWithDeviceKeys(
      makeProfile({ clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8, clientPublicKey: 'stale-pub' }),
      deviceKeys,
    );
    expect(stalePublic.clientPublicKey).toBe(deviceKeys.publicKey);

    const legacyProfile = makeProfile({
      clientPrivateKeyPkcs8: otherKeys.privateKeyPkcs8,
      clientPublicKey: undefined,
    });
    const keptLegacy = reconcileProfileWithDeviceKeys(legacyProfile, deviceKeys);
    expect(keptLegacy.clientPrivateKeyPkcs8).toBe(otherKeys.privateKeyPkcs8);
    expect(keptLegacy.clientPublicKey).toBeUndefined();

    const bound = bindProfileToDeviceKeys(legacyProfile, deviceKeys);
    expect(bound.clientPrivateKeyPkcs8).toBe(deviceKeys.privateKeyPkcs8);
    expect(bound.clientPublicKey).toBe(deviceKeys.publicKey);
  });

  it('isolates and monotonically updates per-channel watermarks with reserveNextClientSendSeq', () => {
    const storage = createMemoryStorage();
    expect(channelSeqStorageKey('chan-a')).toBe('synodx_remote_seq_v1:chan-a');
    expect(loadChannelWatermarks('chan-a', storage)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });

    expect(saveChannelWatermarks('chan-a', { sendSeq: 3, lastRecvSeq: 5 }, storage)).toEqual({ sendSeq: 3, lastRecvSeq: 5 });
    expect(saveChannelWatermarks('chan-a', { sendSeq: 2, lastRecvSeq: 4 }, storage)).toEqual({ sendSeq: 3, lastRecvSeq: 5 });
    expect(saveChannelWatermarks('chan-a', { sendSeq: -1, lastRecvSeq: 1.5 }, storage)).toEqual({ sendSeq: 3, lastRecvSeq: 5 });
    expect(saveChannelWatermarks('chan-a', { sendSeq: undefined, lastRecvSeq: undefined }, storage)).toEqual({ sendSeq: 3, lastRecvSeq: 5 });

    expect(reserveNextClientSendSeq('chan-a', storage)).toBe(4);
    expect(loadChannelWatermarks('chan-a', storage)).toEqual({ sendSeq: 4, lastRecvSeq: 5 });
    expect(loadChannelWatermarks('chan-b', storage)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });

    storage.setItem(channelSeqStorageKey('corrupt'), '{not json');
    expect(() => loadChannelWatermarks('corrupt', storage)).toThrow(WatermarkStorageError);
    storage.setItem(channelSeqStorageKey('bad-values'), JSON.stringify({ sendSeq: -1, lastRecvSeq: 2.5 }));
    expect(() => loadChannelWatermarks('bad-values', storage)).toThrow(WatermarkStorageError);
  });

  it('createDefaultProfile populates persistent keys with keyEpoch 1 in Node', async () => {
    const storage = createMemoryStorage();
    const profile = await createDefaultProfile(storage);
    const keys = await loadOrCreateDeviceKeyPair(storage);
    expect(profile.mode).toBe('relay_e2ee');
    expect(profile.clientPrivateKeyPkcs8).toBe(keys.privateKeyPkcs8);
    expect(profile.clientPublicKey).toBe(keys.publicKey);
    expect(profile.keyEpoch).toBe(1);
  });
});

describe('fail-closed device identity storage', () => {
  const DEVICE_KEY = 'synodx_remote_device_keypair_v1';
  const PROFILE_KEY = 'synodx_remote_profile_v1';

  function createControllableStorage(initial: Record<string, string> = {}) {
    const inner = createMemoryStorage(initial);
    const fail = { getItem: false, setItem: false, removeItem: false };
    const calls = { getItem: 0, setItem: 0, removeItem: 0 };
    const storage: StorageLike = {
      getItem(key: string): string | null {
        calls.getItem += 1;
        if (fail.getItem) throw new Error('storage_read_failed');
        return inner.getItem(key);
      },
      setItem(key: string, value: string): void {
        calls.setItem += 1;
        if (fail.setItem) throw new Error('storage_write_failed');
        inner.setItem(key, value);
      },
      removeItem(key: string): void {
        calls.removeItem += 1;
        if (fail.removeItem) throw new Error('storage_remove_failed');
        inner.removeItem(key);
      },
    };
    return { storage, inner, fail, calls };
  }

  async function expectIdentityError(promise: Promise<unknown>, message: string): Promise<void> {
    const err = await promise.then(
      () => null,
      (reason: unknown) => reason,
    );
    expect(err).toBeInstanceOf(DeviceIdentityStorageError);
    expect((err as DeviceIdentityStorageError).code).toBe('device_identity_storage_error');
    expect((err as DeviceIdentityStorageError).message).toBe(message);
  }

  it('throws DeviceIdentityStorageError on getItem failure without regenerating keys', async () => {
    const { storage, inner, fail } = createControllableStorage();
    const seeded = await loadOrCreateDeviceKeyPair(storage);
    const rawBefore = inner.map.get(DEVICE_KEY);
    expect(rawBefore).toBeTruthy();

    fail.getItem = true;
    await expectIdentityError(loadOrCreateDeviceKeyPair(storage), 'device_identity_read_failed');
    expect(inner.map.get(DEVICE_KEY)).toBe(rawBefore);
    expect(JSON.parse(inner.map.get(DEVICE_KEY)!)).toEqual(seeded);
  });

  it('throws DeviceIdentityStorageError on corrupt JSON or invalid structure without overwriting', async () => {
    for (const raw of ['{not json', 'null', '[]', '{"publicKey":"","privateKeyPkcs8":""}', '{"publicKey":"a"}']) {
      const { storage, inner } = createControllableStorage({ [DEVICE_KEY]: raw });
      await expectIdentityError(loadOrCreateDeviceKeyPair(storage), 'device_identity_corrupt');
      expect(inner.map.get(DEVICE_KEY)).toBe(raw);
    }
  });

  it('throws DeviceIdentityStorageError on setItem failure and does not return unpersisted keys', async () => {
    const { storage, inner, fail } = createControllableStorage();
    fail.setItem = true;
    await expectIdentityError(loadOrCreateDeviceKeyPair(storage), 'device_identity_write_failed');
    expect(inner.map.has(DEVICE_KEY)).toBe(false);

    await expectIdentityError(rotateDeviceKeyPair(storage), 'device_identity_write_failed');
    expect(inner.map.has(DEVICE_KEY)).toBe(false);
  });

  it('keeps previous identity and saved profile intact when reset fails, then reloads both', async () => {
    const { storage, inner, fail, calls } = createControllableStorage();
    const originalKeys = await loadOrCreateDeviceKeyPair(storage);
    const originalProfile = makeProfile();
    saveProfile(originalProfile, storage);
    const rawKeysBefore = inner.map.get(DEVICE_KEY);
    const rawProfileBefore = inner.map.get(PROFILE_KEY);

    fail.setItem = true;
    await expectIdentityError(rotateDeviceKeyPair(storage), 'device_identity_write_failed');
    await expectIdentityError(executeResetDeviceKeys({ storage }), 'device_identity_write_failed');
    expect(calls.removeItem).toBe(0);
    expect(inner.map.get(DEVICE_KEY)).toBe(rawKeysBefore);
    expect(inner.map.get(PROFILE_KEY)).toBe(rawProfileBefore);

    const reloadedStorage = createMemoryStorage(Object.fromEntries(inner.map));
    expect(await loadOrCreateDeviceKeyPair(reloadedStorage)).toEqual(originalKeys);
    expect(loadSavedProfile(reloadedStorage)).toEqual(originalProfile);
  });

  it('executeResetDeviceKeys rotates and clears profile only after the write succeeds', async () => {
    const storage = createMemoryStorage();
    const originalKeys = await loadOrCreateDeviceKeyPair(storage);
    const originalProfile = makeProfile();
    saveProfile(originalProfile, storage);

    const { nextKeys, nextDraft } = await executeResetDeviceKeys({ storage });
    expect(nextKeys.publicKey).not.toBe(originalKeys.publicKey);
    expect(JSON.parse(storage.getItem(DEVICE_KEY)!)).toEqual(nextKeys);
    expect(storage.getItem(PROFILE_KEY)).toBeNull();
    expect(nextDraft.clientPrivateKeyPkcs8).toBe(nextKeys.privateKeyPkcs8);
    expect(nextDraft.clientPublicKey).toBe(nextKeys.publicKey);
  });

  it('resets a paired profile to a clean rotated-key draft that survives save and reload', async () => {
    const oldKeys = await generateX25519KeyPair();
    const oldProfile = makeProfile({
      hostId: 'old-host',
      deviceId: 'old-dev',
      relayTicket: 'old.ticket',
      clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
      clientPublicKey: oldKeys.publicKey,
    });
    const storage = createMemoryStorage({
      [DEVICE_KEY]: JSON.stringify(oldKeys),
      [PROFILE_KEY]: JSON.stringify(oldProfile),
    });
    const locks = createSerialLockManager();

    const { nextKeys, nextDraft } = await executeResetDeviceKeys({ storage, locks });
    expect(nextDraft.clientPrivateKeyPkcs8).toBe(nextKeys.privateKeyPkcs8);
    expect(nextDraft.clientPublicKey).toBe(nextKeys.publicKey);
    expect(nextDraft.relayTicket).toBe('');
    expect(nextDraft.clientPrivateKeyPkcs8).not.toBe(oldKeys.privateKeyPkcs8);
    expect(nextDraft.hostId).toBe('pc-home');
    expect(nextDraft.deviceId).toBe('');
    expect(nextDraft.mode).toBe('relay_e2ee');
    expect(nextDraft.keyEpoch).toBe(1);
    expect(nextDraft.hostPublicKey).toBe('');
    expect(nextDraft.directToken).toBe('');
    expect(nextDraft.directBaseUrl).toBe('http://127.0.0.1:8765');
    expect(storage.getItem(PROFILE_KEY)).toBeNull();

    const saved = prepareProfileForSave(nextDraft, nextKeys);
    saveProfile(saved, storage);
    const reloaded = loadSavedProfile(storage)!;
    expect(reloaded.clientPrivateKeyPkcs8).toBe(nextKeys.privateKeyPkcs8);
    expect(reloaded.clientPublicKey).toBe(nextKeys.publicKey);
    expect(reloaded.clientPrivateKeyPkcs8).not.toBe(oldKeys.privateKeyPkcs8);
    expect(reloaded.relayTicket).toBe('');
    expect(reloaded.hostId).toBe('pc-home');
    expect(reloaded.deviceId).toBe('');
  });

  it('fails closed when window.localStorage getter throws and never returns unpersisted keys', async () => {
    const originalWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const mockWindow: Record<string, unknown> = {};
    Object.defineProperty(mockWindow, 'localStorage', {
      get() {
        throw new Error('SecurityError: storage denied');
      },
    });
    try {
      Object.defineProperty(globalThis, 'window', {
        value: mockWindow,
        configurable: true,
        writable: true,
      });
      expect(() => loadSavedProfile()).not.toThrow();
      expect(loadSavedProfile()).toBeNull();
      await expectIdentityError(loadOrCreateDeviceKeyPair(), 'device_identity_storage_unavailable');
      const err = await loadOrCreateDeviceKeyPair().then(
        () => null,
        (reason: unknown) => reason,
      );
      expect(err).toBeInstanceOf(DeviceIdentityStorageError);
      expect((err as DeviceIdentityStorageError).code).toBe('device_identity_storage_error');
      expect((err as DeviceIdentityStorageError).message).toBe('device_identity_storage_unavailable');
    } finally {
      if (originalWindow) {
        Object.defineProperty(globalThis, 'window', originalWindow);
      } else {
        delete (globalThis as { window?: unknown }).window;
      }
    }
  });
});

describe('per-channel interleaved two-context watermarks', () => {
  it('keeps distinct channelKeys isolated and monotonic across interleaved updates', () => {
    const storage = createMemoryStorage();
    const channelA = 'host-1:hostPubA:dev-1:clientA:1';
    const channelB = 'host-1:hostPubB:dev-1:clientB:1';

    expect(reserveNextClientSendSeq(channelA, storage)).toBe(1);
    saveChannelWatermarks(channelA, { lastRecvSeq: 5 }, storage);
    expect(reserveNextClientSendSeq(channelB, storage)).toBe(1);
    saveChannelWatermarks(channelB, { lastRecvSeq: 3 }, storage);
    expect(reserveNextClientSendSeq(channelA, storage)).toBe(2);
    saveChannelWatermarks(channelB, { lastRecvSeq: 7 }, storage);
    expect(saveChannelWatermarks(channelA, { lastRecvSeq: 4 }, storage)).toEqual({ sendSeq: 2, lastRecvSeq: 5 });
    expect(saveChannelWatermarks(channelB, { sendSeq: 0, lastRecvSeq: 6 }, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 7 });

    expect(loadChannelWatermarks(channelA, storage)).toEqual({ sendSeq: 2, lastRecvSeq: 5 });
    expect(loadChannelWatermarks(channelB, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 7 });
    expect(storage.map.has(channelSeqStorageKey(channelA))).toBe(true);
    expect(storage.map.has(channelSeqStorageKey(channelB))).toBe(true);
    expect(channelSeqStorageKey(channelA)).not.toBe(channelSeqStorageKey(channelB));
  });
});

describe('consumePairingHash and importPairingBundle', () => {
  it('consumes valid #pair= fragments, scrubs the URL, and returns the bundle', async () => {
    const hostKeys = await generateX25519KeyPair();
    const bundle = makePairingBundle({ host_pubkey: hostKeys.publicKey });
    const fragment = encodePairingFragment(bundle);
    const replaced: string[] = [];
    const result = consumePairingHash(
      { pathname: '/app/', search: '?tab=connect', hash: fragment },
      (url) => replaced.push(url),
    );
    expect(result).toEqual({ found: true, ok: true, bundle });
    expect(replaced).toEqual(['/app/?tab=connect']);
  });

  it('still scrubs malformed #pair= fragments and leaves saved profile untouched', () => {
    const storage = createMemoryStorage();
    const existing = makeProfile();
    saveProfile(existing, storage);
    const replaced: string[] = [];
    const result = consumePairingHash(
      { pathname: '/app', search: '', hash: '#pair=!!!' },
      (url) => replaced.push(url),
    );
    expect(result.found).toBe(true);
    if (result.found) expect(result.ok).toBe(false);
    expect(replaced).toEqual(['/app']);
    expect(loadSavedProfile(storage)).toEqual(existing);
  });

  it('ignores unrelated route hashes without calling replaceState', () => {
    const replaced: string[] = [];
    const result = consumePairingHash(
      { pathname: '/app', search: '', hash: '#/approvals/t1' },
      (url) => replaced.push(url),
    );
    expect(result).toEqual({ found: false });
    expect(replaced).toEqual([]);
  });

  it('rejects all-zero host keys and #-fragment relay URLs fail-closed without overwriting profile', async () => {
    const deviceKeys = await generateX25519KeyPair();
    const storage = createMemoryStorage();
    const existing = makeProfile();
    saveProfile(existing, storage);

    const zeroKeyBundle = makePairingBundle({ host_pubkey: 'A'.repeat(43) });
    await expect(importPairingBundle(zeroKeyBundle, deviceKeys, existing)).rejects.toMatchObject({
      code: 'invalid_channel_key',
    });
    expect(loadSavedProfile(storage)).toEqual(existing);

    const fragmentUrlBundle = makePairingBundle({ relay_ws_url: 'wss://relay.example/ws#frag' });
    await expect(importPairingBundle(fragmentUrlBundle, deviceKeys, existing)).rejects.toThrow('invalid_relay_ws_url');
    expect(loadSavedProfile(storage)).toEqual(existing);
  });

  it('accepts a valid bundle, preserves device keys, and keeps existing direct settings', async () => {
    const hostKeys = await generateX25519KeyPair();
    const deviceKeys = await generateX25519KeyPair();
    const existing = makeProfile({ directBaseUrl: 'https://host.ts.net', directToken: 'direct-token' });
    const bundle = makePairingBundle({
      host_id: 'host-9',
      device_id: 'dev-9',
      key_epoch: 2,
      host_pubkey: hostKeys.publicKey,
      relay_ticket: 'newticket.sig_1',
    });
    const merged = await importPairingBundle(bundle, deviceKeys, existing);
    expect(merged).toEqual({
      mode: 'relay_e2ee',
      hostId: 'host-9',
      deviceId: 'dev-9',
      keyEpoch: 2,
      relayWsUrl: 'wss://relay.example/ws',
      hostPublicKey: hostKeys.publicKey,
      relayTicket: 'newticket.sig_1',
      clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8,
      clientPublicKey: deviceKeys.publicKey,
      directBaseUrl: 'https://host.ts.net',
      directToken: 'direct-token',
    });
  });
});

interface FakeSocket extends WebSocketLike {
  url: string;
  sent: E2eeWireFrame[];
  closed: boolean;
  deliver(frame: unknown): void;
}

interface HostRelayHarness {
  wsFactory: (url: string) => WebSocketLike;
  sockets: FakeSocket[];
  frames: E2eeWireFrame[];
  responses: E2eeWireFrame[];
  hostErrors: unknown[];
}

function createHostRelayHarness(hostSession: E2eeChannelSession): HostRelayHarness {
  const sockets: FakeSocket[] = [];
  const frames: E2eeWireFrame[] = [];
  const responses: E2eeWireFrame[] = [];
  const hostErrors: unknown[] = [];
  let queue: Promise<void> = Promise.resolve();
  const wsFactory = (url: string): WebSocketLike => {
    const send = (data: string): void => {
      const frame = JSON.parse(data) as E2eeWireFrame;
      socket.sent.push(frame);
      frames.push(frame);
      queue = queue.then(async () => {
        try {
          const opened = await hostSession.open<RpcRequestEnvelope>(frame);
          const response: RpcResponseEnvelope = {
            schema: RPC_SCHEMA,
            kind: 'res',
            req_id: opened.req_id,
            status: 200,
            body: { ok: true, seq: frame.seq, path: opened.path, req_id: opened.req_id },
          };
          const sealed = await hostSession.seal(response);
          responses.push(sealed);
          socket.deliver(sealed);
        } catch (err) {
          hostErrors.push(err);
        }
      });
    };
    const socket: FakeSocket = {
      url,
      readyState: 1,
      sent: [],
      closed: false,
      onmessage: null,
      onclose: null,
      onerror: null,
      onopen: null,
      send,
      close() {
        socket.readyState = 3;
        socket.closed = true;
      },
      deliver(frame: unknown) {
        socket.onmessage?.({ data: JSON.stringify(frame) });
      },
    };
    sockets.push(socket);
    return socket;
  };
  return { wsFactory, sockets, frames, responses, hostErrors };
}

async function deriveHostSession(
  hostKeys: ExportedX25519KeyPair,
  clientKeys: ExportedX25519KeyPair,
  overrides: { hostId?: string; keyEpoch?: number; initialSendSeq?: number; initialLastRecvSeq?: number } = {},
): Promise<E2eeChannelSession> {
  return deriveE2eeSession({
    hostId: overrides.hostId ?? 'host-1',
    channelId: 'dev-1',
    role: 'host',
    localPrivateKeyPkcs8: hostKeys.privateKeyPkcs8,
    peerPublicKey: clientKeys.publicKey,
    keyEpoch: overrides.keyEpoch ?? 1,
    initialSendSeq: overrides.initialSendSeq,
    initialLastRecvSeq: overrides.initialLastRecvSeq,
  });
}

function createSerialLockManager(): LockManagerLike {
  const chains = new Map<string, Promise<void>>();
  return {
    request<T>(name: string, callback: () => Promise<T>): Promise<T> {
      const previous = chains.get(name) ?? Promise.resolve();
      let release!: () => void;
      const current = new Promise<void>((resolve) => {
        release = resolve;
      });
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

function createGatedLockManager() {
  const base = createSerialLockManager();
  let gate: Promise<void> | null = null;
  let releaseGate: (() => void) | null = null;
  const locks: LockManagerLike = {
    request<T>(name: string, callback: () => Promise<T>): Promise<T> {
      if (name === HOST_BOOK_LOCK_NAME && gate) {
        const wait = gate;
        return base.request(name, async () => {
          await wait;
          return callback();
        });
      }
      return base.request(name, callback);
    },
  };
  return {
    locks,
    hold() {
      gate = new Promise<void>((resolve) => { releaseGate = resolve; });
    },
    release() {
      releaseGate?.();
      releaseGate = null;
      gate = null;
    },
  };
}

function watermarkKeyFor(profile: ConnectionProfile): string {
  return channelWatermarkKey({
    hostId: profile.hostId,
    hostPublicKey: profile.hostPublicKey,
    deviceId: profile.deviceId,
    clientPublicKey: profile.clientPublicKey ?? 'legacy',
    keyEpoch: profile.keyEpoch ?? 1,
  });
}

describe('E2eeWssTransport keyEpoch round-trip', () => {
  it('completes encrypted RPC round-trip when keyEpoch > 1', async () => {
    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const storage = createMemoryStorage();
    const profile = makeProfile({
      hostPublicKey: hostKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      keyEpoch: 3,
    });
    const hostSession = await deriveHostSession(hostKeys, clientKeys, { keyEpoch: 3 });
    const relay = createHostRelayHarness(hostSession);
    const transport = new E2eeWssTransport(profile, { storage, wsFactory: relay.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await transport.ready();
      const res = await transport.request<{ ok: boolean; seq: number; path: string; req_id: string }>('GET', '/api/v1/mobile/feed');
      expect(res.status).toBe(200);
      expect(res.body.ok).toBe(true);
      expect(res.body.seq).toBe(1);
      expect(res.body.path).toBe('/api/v1/mobile/feed');
      expect(relay.frames).toHaveLength(1);
      expect(relay.frames[0]?.key_epoch).toBe(3);
      expect(relay.frames[0]?.seq).toBe(1);
      expect(relay.hostErrors).toEqual([]);
    } finally {
      transport.close();
    }
  });

});

describe('E2eeWssTransport same-epoch reload continuity', () => {
  it('continues watermarks across same-epoch reload and rejects replayed old responses', async () => {
    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const storage = createMemoryStorage();
    const profile = makeProfile({
      hostPublicKey: hostKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      keyEpoch: 1,
    });
    const hostSession = await deriveHostSession(hostKeys, clientKeys);
    const relay = createHostRelayHarness(hostSession);
    const channelKey = watermarkKeyFor(profile);
    const t1 = new E2eeWssTransport(profile, { storage, wsFactory: relay.wsFactory, rpcTimeoutMs: 2000 });
    await t1.ready();
    const first = await t1.request<{ ok: boolean; seq: number; req_id: string }>('GET', '/api/v1/mobile/feed');
    expect(first.body.seq).toBe(1);
    t1.close();
    expect(loadChannelWatermarks(channelKey, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });

    const openSpy = vi.spyOn(E2eeChannelSession.prototype, 'open');
    const t2 = new E2eeWssTransport(profile, { storage, wsFactory: relay.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await t2.ready();
      const oldResponse = relay.responses[0]!;
      relay.sockets[1]!.deliver(oldResponse);
      await flushAsync();
      const outcomes = await Promise.all(
        openSpy.mock.results
          .map((result, index) => ({
            role: (openSpy.mock.contexts[index] as E2eeChannelSession).role,
            promise: result.value as Promise<unknown>,
          }))
          .filter((entry) => entry.role === 'client')
          .map((entry) => entry.promise.then(
            () => ({ ok: true as const }),
            (error: unknown) => ({ ok: false as const, error }),
          )),
      );
      expect(outcomes.length).toBeGreaterThan(0);
      for (const outcome of outcomes) {
        expect(outcome.ok).toBe(false);
        if (!outcome.ok) expect(outcome.error).toMatchObject({ code: 'e2ee_replay_detected' });
      }

      const second = await t2.request<{ ok: boolean; seq: number; req_id: string }>('GET', '/api/v1/mobile/feed');
      expect(second.body.seq).toBe(2);
      expect(second.body.req_id).not.toBe('r-1');
      expect(second.body.req_id).not.toBe(first.body.req_id);
      expect(relay.frames.map((frame) => frame.seq)).toEqual([1, 2]);
      expect(loadChannelWatermarks(channelKey, storage)).toEqual({ sendSeq: 2, lastRecvSeq: 2 });
    } finally {
      openSpy.mockRestore();
      t2.close();
    }
  });

});

describe('E2eeWssTransport host-state wipe re-pair isolation', () => {
  it('isolates watermarks after host state wipe and epoch-1 re-pair with new hostPublicKey', async () => {
    const hostAKeys = await generateX25519KeyPair();
    const hostBKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const storage = createMemoryStorage();
    const profileA = makeProfile({
      hostPublicKey: hostAKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      keyEpoch: 1,
    });
    const hostA = await deriveHostSession(hostAKeys, clientKeys, { keyEpoch: 1 });
    const relayA = createHostRelayHarness(hostA);
    const tA = new E2eeWssTransport(profileA, { storage, wsFactory: relayA.wsFactory, rpcTimeoutMs: 2000 });
    await tA.ready();
    const resA = await tA.request<{ seq: number }>('GET', '/api/v1/mobile/feed');
    expect(resA.body.seq).toBe(1);
    tA.close();
    const keyA = watermarkKeyFor(profileA);
    expect(loadChannelWatermarks(keyA, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });

    const bundleB = makePairingBundle({
      host_id: 'host-1',
      device_id: 'dev-1',
      key_epoch: 1,
      host_pubkey: hostBKeys.publicKey,
    });
    const profileB = await importPairingBundle(bundleB, clientKeys, profileA);
    expect(profileB.hostPublicKey).toBe(hostBKeys.publicKey);
    expect(profileB.keyEpoch).toBe(1);
    const keyB = watermarkKeyFor(profileB);
    expect(keyB).not.toBe(keyA);
    expect(loadChannelWatermarks(keyB, storage)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });

    const hostB = await deriveHostSession(hostBKeys, clientKeys, { keyEpoch: 1 });
    const relayB = createHostRelayHarness(hostB);
    const tB = new E2eeWssTransport(profileB, { storage, wsFactory: relayB.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await tB.ready();
      const resB = await tB.request<{ seq: number }>('GET', '/api/v1/mobile/feed');
      expect(resB.body.seq).toBe(1);
      expect(relayB.frames[0]?.seq).toBe(1);
      expect(relayB.frames[0]?.key_epoch).toBe(1);
      expect(loadChannelWatermarks(keyB, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });
      expect(loadChannelWatermarks(keyA, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });
    } finally {
      tB.close();
    }
  });

});

describe('E2eeWssTransport concurrent transport locking', () => {
  it('serializes concurrent outbound and inbound watermarks across two transports', async () => {
    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const storage = createMemoryStorage();
    const profile = makeProfile({
      hostPublicKey: hostKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      keyEpoch: 1,
    });
    const hostSession = await deriveHostSession(hostKeys, clientKeys);
    const relay = createHostRelayHarness(hostSession);
    const locks = createSerialLockManager();
    const gate = deferred<void>();
    let hookCalls = 0;
    const beforeSealHook = async () => {
      hookCalls += 1;
      if (hookCalls === 1) await gate.promise;
    };
    const t1 = new E2eeWssTransport(profile, { storage, wsFactory: relay.wsFactory, locks, beforeSealHook, rpcTimeoutMs: 2000 });
    const t2 = new E2eeWssTransport(profile, { storage, wsFactory: relay.wsFactory, locks, beforeSealHook, rpcTimeoutMs: 2000 });
    try {
      await Promise.all([t1.ready(), t2.ready()]);
      const p1 = t1.request<{ seq: number }>('GET', '/api/v1/mobile/feed');
      const p2 = t2.request<{ seq: number }>('GET', '/api/v1/mobile/feed');
      await flushAsync();
      expect(relay.frames).toHaveLength(0);
      gate.resolve();
      const [r1, r2] = await Promise.all([p1, p2]);
      expect(r1.body.seq).toBe(1);
      expect(r2.body.seq).toBe(2);
      expect(relay.frames.map((frame) => frame.seq)).toEqual([1, 2]);
      expect(relay.hostErrors).toEqual([]);
      const channelKey = watermarkKeyFor(profile);
      expect(loadChannelWatermarks(channelKey, storage)).toEqual({ sendSeq: 2, lastRecvSeq: 2 });

      t1.close();
      const r3 = await t2.request<{ seq: number }>('GET', '/api/v1/mobile/feed');
      expect(r3.body.seq).toBe(3);
      expect(relay.frames.map((frame) => frame.seq)).toEqual([1, 2, 3]);
      expect(loadChannelWatermarks(channelKey, storage)).toEqual({ sendSeq: 3, lastRecvSeq: 3 });
    } finally {
      gate.resolve();
      t1.close();
      t2.close();
    }
  });
});

describe('fail-closed watermark storage primitives', () => {
  function expectWatermarkError(fn: () => unknown, message: string): void {
    try {
      fn();
      throw new Error('expected WatermarkStorageError');
    } catch (err) {
      expect(err).toBeInstanceOf(WatermarkStorageError);
      expect((err as WatermarkStorageError).code).toBe('watermark_storage_error');
      expect((err as WatermarkStorageError).message).toBe(message);
    }
  }

  it('throws WatermarkStorageError on getItem failure, corrupt JSON, and invalid structure', () => {
    const { storage, fail } = createWatermarkStorage();
    expect(loadChannelWatermarks('chan', storage)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });
    expect(loadChannelWatermarks('chan', null)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });

    fail.getItem = true;
    expectWatermarkError(() => loadChannelWatermarks('chan', storage), 'watermark_read_failed');
    expectWatermarkError(() => saveChannelWatermarks('chan', { sendSeq: 1 }, storage), 'watermark_read_failed');
    expectWatermarkError(() => reserveNextClientSendSeq('chan', storage), 'watermark_read_failed');
    fail.getItem = false;

    for (const raw of ['{not json', 'null', '[]', '{"sendSeq":1}', '{"sendSeq":-1,"lastRecvSeq":2.5}']) {
      storage.setItem(channelSeqStorageKey('chan'), raw);
      expectWatermarkError(() => loadChannelWatermarks('chan', storage), 'watermark_corrupt');
    }
    expectWatermarkError(() => reserveNextClientSendSeq('chan', storage), 'watermark_corrupt');

    fail.setItem = true;
    storage.removeItem(channelSeqStorageKey('chan'));
    expectWatermarkError(() => saveChannelWatermarks('chan', { sendSeq: 1 }, storage), 'watermark_write_failed');
    expectWatermarkError(() => reserveNextClientSendSeq('chan', storage), 'watermark_write_failed');
  });
});

describe('fail-closed watermark storage outbound', () => {
  it('rejects request() without sending a frame or advancing sendSeq when setItem throws', async () => {
    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const profile = makeProfile({
      hostPublicKey: hostKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      relayTicket: 'secret-relay-ticket',
    });
    const hostSession = await deriveHostSession(hostKeys, clientKeys);
    const relay = createHostRelayHarness(hostSession);
    const { storage, fail } = createWatermarkStorage();
    fail.setItem = true;
    const transport = new E2eeWssTransport(profile, { storage, wsFactory: relay.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await transport.ready();
      await expect(transport.request('GET', '/api/v1/mobile/feed')).rejects.toBeInstanceOf(WatermarkStorageError);
      expect(relay.frames).toHaveLength(0);
      expect(relay.hostErrors).toEqual([]);
      fail.setItem = false;
      const res = await transport.request<{ seq: number }>('GET', '/api/v1/mobile/feed');
      expect(res.body.seq).toBe(1);
      expect(relay.frames.map((frame) => frame.seq)).toEqual([1]);
    } finally {
      transport.close();
    }
  });
});

describe('fail-closed watermark storage inbound and init', () => {
  it('prevents pending resolution and onEvent dispatch when setItem throws on inbound receive', async () => {
    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const profile = makeProfile({
      hostPublicKey: hostKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      relayTicket: 'secret-relay-ticket',
    });
    const hostSession = await deriveHostSession(hostKeys, clientKeys);
    const relay = createHostRelayHarness(hostSession);
    const { storage, fail } = createWatermarkStorage();
    const wsFactory = (url: string): WebSocketLike => {
      const socket = relay.wsFactory(url) as FakeSocket;
      const baseSend = socket.send;
      socket.send = (data: string): void => {
        baseSend(data);
        fail.setItem = true;
      };
      return socket;
    };
    const transport = new E2eeWssTransport(profile, { storage, wsFactory, rpcTimeoutMs: 2000 });
    try {
      await transport.ready();
      const statuses: ConnectionStatus[] = [];
      const events: RpcEventEnvelope[] = [];
      transport.onStatus((st) => statuses.push(st));
      transport.onEvent((evt) => events.push(evt));
      let settled = false;
      void transport.request('GET', '/api/v1/mobile/feed').then(
        () => { settled = true; },
        () => { settled = true; },
      );
      await flushAsync();
      expect(settled).toBe(false);
      const event: RpcEventEnvelope = {
        schema: RPC_SCHEMA,
        kind: 'event',
        cursor_id: 'c-1',
        event_type: 'feed_updated',
        state_revision: 'r-1',
        payload: { ok: true },
      };
      relay.sockets[0]!.deliver(await hostSession.seal(event));
      await flushAsync();
      expect(events).toEqual([]);
      expect(statuses).toContainEqual({
        connected: false,
        hostOnline: false,
        note: '本地序列号存储不可用，无法安全续接会话',
      });
      expect(JSON.stringify(statuses)).not.toContain('secret-relay-ticket');
    } finally {
      transport.close();
    }
  });

  it('emits safe status and does not connect when watermark storage is unavailable at init', async () => {
    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const profile = makeProfile({
      hostPublicKey: hostKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      relayTicket: 'secret-relay-ticket',
    });
    const { storage, fail } = createWatermarkStorage();
    fail.getItem = true;
    let socketsCreated = 0;
    const wsFactory = (): WebSocketLike => {
      socketsCreated += 1;
      return { readyState: 0, send() {}, close() {}, onmessage: null, onclose: null, onerror: null, onopen: null };
    };
    const transport = new E2eeWssTransport(profile, { storage, wsFactory });
    const statuses: ConnectionStatus[] = [];
    transport.onStatus((st) => statuses.push(st));
    await expect(transport.ready()).rejects.toBeInstanceOf(WatermarkStorageError);
    expect(socketsCreated).toBe(0);
    expect(statuses).toEqual([{
      connected: false,
      hostOnline: false,
      note: '本地序列号存储不可用，无法安全续接会话',
    }]);
    expect(JSON.stringify(statuses)).not.toContain('secret-relay-ticket');
    transport.close();
  });
});

describe('serialized device identity initialization', () => {
  it('returns the exact same keypair to concurrent first-load callers', async () => {
    const storage = createMemoryStorage();
    const locks = createSerialLockManager();
    const results = await Promise.all([
      loadOrCreateDeviceKeyPair(storage, locks),
      loadOrCreateDeviceKeyPair(storage, locks),
      loadOrCreateDeviceKeyPair(storage, locks),
    ]);
    expect(results[0]).toEqual(results[1]);
    expect(results[1]).toEqual(results[2]);
    expect(JSON.parse(storage.getItem('synodx_remote_device_keypair_v1')!)).toEqual(results[0]);
  });

  it('serializes concurrent first-load callers with the in-process mutex fallback', async () => {
    const storage = createMemoryStorage();
    const results = await Promise.all([
      loadOrCreateDeviceKeyPair(storage),
      loadOrCreateDeviceKeyPair(storage),
      loadOrCreateDeviceKeyPair(storage),
    ]);
    expect(results[0]).toEqual(results[1]);
    expect(results[1]).toEqual(results[2]);
    expect(JSON.parse(storage.getItem('synodx_remote_device_keypair_v1')!)).toEqual(results[0]);
  });

  it('serializes rotation against first-time initialization under the same lock', async () => {
    const storage = createMemoryStorage();
    const locks = createSerialLockManager();
    const [initial, rotated] = await Promise.all([
      loadOrCreateDeviceKeyPair(storage, locks),
      rotateDeviceKeyPair(storage, locks),
    ]);
    expect(rotated.publicKey).not.toBe(initial.publicKey);
    expect(JSON.parse(storage.getItem('synodx_remote_device_keypair_v1')!)).toEqual(
      await loadOrCreateDeviceKeyPair(storage, locks),
    );
  });
});

describe('legacy relay private key preservation on unchanged save', () => {
  it('keeps pre-S2 relay private key after reconcile/save/reload and completes encrypted RPC', async () => {
    const hostKeys = await generateX25519KeyPair();
    const legacyKeys = await generateX25519KeyPair();
    const storage = createMemoryStorage();
    const deviceKeys = await loadOrCreateDeviceKeyPair(storage);
    expect(deviceKeys.privateKeyPkcs8).not.toBe(legacyKeys.privateKeyPkcs8);

    const legacyProfile = makeProfile({
      hostPublicKey: hostKeys.publicKey,
      clientPrivateKeyPkcs8: legacyKeys.privateKeyPkcs8,
      clientPublicKey: undefined,
      relayTicket: 'legacy-ticket',
    });
    saveProfile(legacyProfile, storage);
    const seeded = loadSavedProfile(storage)!;
    const reconciled = reconcileProfileWithDeviceKeys(seeded, deviceKeys);
    expect(reconciled.clientPrivateKeyPkcs8).toBe(legacyKeys.privateKeyPkcs8);
    expect(reconciled.clientPublicKey).toBeUndefined();
    saveProfile(prepareProfileForSave(reconciled, deviceKeys), storage);
    const reloaded = loadSavedProfile(storage)!;
    expect(reloaded.clientPrivateKeyPkcs8).toBe(legacyKeys.privateKeyPkcs8);
    expect(reloaded.clientPublicKey).toBeUndefined();

    const hostSession = await deriveHostSession(hostKeys, legacyKeys);
    const relay = createHostRelayHarness(hostSession);
    const transport = new E2eeWssTransport(reloaded, { storage, wsFactory: relay.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await transport.ready();
      const res = await transport.request<{ ok: boolean; seq: number }>('GET', '/api/v1/mobile/feed');
      expect(res.status).toBe(200);
      expect(res.body.ok).toBe(true);
      expect(res.body.seq).toBe(1);
      expect(relay.hostErrors).toEqual([]);
    } finally {
      transport.close();
    }
  });

  it('binds only when private key is absent or already matches device keys', async () => {
    const deviceKeys = await generateX25519KeyPair();
    const otherKeys = await generateX25519KeyPair();
    const empty = prepareProfileForSave(makeProfile({ clientPrivateKeyPkcs8: '', clientPublicKey: undefined }), deviceKeys);
    expect(empty.clientPrivateKeyPkcs8).toBe(deviceKeys.privateKeyPkcs8);
    expect(empty.clientPublicKey).toBe(deviceKeys.publicKey);

    const matching = prepareProfileForSave(makeProfile({
      clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8,
      clientPublicKey: 'stale-pub',
    }), deviceKeys);
    expect(matching.clientPrivateKeyPkcs8).toBe(deviceKeys.privateKeyPkcs8);
    expect(matching.clientPublicKey).toBe(deviceKeys.publicKey);

    const legacy = prepareProfileForSave(makeProfile({
      clientPrivateKeyPkcs8: otherKeys.privateKeyPkcs8,
      clientPublicKey: undefined,
    }), deviceKeys);
    expect(legacy.clientPrivateKeyPkcs8).toBe(otherKeys.privateKeyPkcs8);
    expect(legacy.clientPublicKey).toBeUndefined();

    expect(prepareProfileForSave(makeProfile(), null).clientPrivateKeyPkcs8).toBe('client-priv');
    expect(prepareProfileForSave(makeProfile({ mode: 'direct_http' }), deviceKeys).clientPrivateKeyPkcs8)
      .toBe('client-priv');
  });
});

class FakeSpeechRecognition implements SpeechRecognitionLike {
  static instances: FakeSpeechRecognition[] = [];
  lang = '';
  interimResults = false;
  continuous = false;
  onresult: ((ev: SpeechRecognitionEventLike) => void) | null = null;
  onerror: ((ev: SpeechRecognitionErrorEventLike) => void) | null = null;
  onend: (() => void) | null = null;
  started = false;
  stopCalls = 0;
  abortCalls = 0;
  start(): void {
    this.started = true;
    FakeSpeechRecognition.instances.push(this);
  }
  stop(): void {
    this.stopCalls += 1;
  }
  abort(): void {
    this.abortCalls += 1;
  }
}

describe('speechRecognition controller', () => {
  it('detects unsupported browsers and supports both SpeechRecognition constructors', () => {
    FakeSpeechRecognition.instances = [];
    expect(isBrowserSpeechSupported({})).toBe(false);
    expect(isBrowserSpeechSupported({ SpeechRecognition: 'nope' })).toBe(false);
    expect(isBrowserSpeechSupported({ SpeechRecognition: FakeSpeechRecognition })).toBe(true);
    expect(isBrowserSpeechSupported({ webkitSpeechRecognition: FakeSpeechRecognition })).toBe(true);

    const transcripts: Array<[string, boolean]> = [];
    const controller = createSpeechRecognitionController({
      win: { webkitSpeechRecognition: FakeSpeechRecognition },
      locale: 'en-US',
      onTranscript: (text, isFinal) => transcripts.push([text, isFinal]),
    });
    expect(controller.start()).toBe(true);
    const instance = FakeSpeechRecognition.instances[0]!;
    expect(instance.lang).toBe('en-US');
    expect(instance.interimResults).toBe(true);
    expect(instance.continuous).toBe(false);
    instance.onresult?.({
      resultIndex: 0,
      results: [{ isFinal: false, 0: { transcript: 'hello' } }],
    });
    expect(transcripts).toEqual([['hello', false]]);
    controller.dispose();
  });

  it('maps speech errors to zh-CN notices and keeps abort/dispose idempotent', () => {
    FakeSpeechRecognition.instances = [];
    const errors: string[] = [];
    const state: boolean[] = [];
    const controller = createSpeechRecognitionController({
      win: { SpeechRecognition: FakeSpeechRecognition },
      onTranscript: () => undefined,
      onStateChange: (listening) => state.push(listening),
      onError: (message) => errors.push(message),
    });
    expect(controller.start()).toBe(true);
    const instance = FakeSpeechRecognition.instances[0]!;
    const expectedCodes: Array<[string, string]> = [
      ['not-allowed', '权限'],
      ['no-speech', '未检测到语音'],
      ['network', '网络'],
      ['audio-capture', '麦克风'],
      ['aborted', '取消'],
    ];
    for (const [code, keyword] of expectedCodes) {
      instance.onerror?.({ error: code });
      expect(errors[errors.length - 1]).toContain(keyword);
      expect(errors[errors.length - 1]).toMatch(/[\u4e00-\u9fff]/);
    }
    expect(controller.isListening()).toBe(false);
    expect(() => {
      controller.stop();
      controller.stop();
      controller.abort();
      controller.abort();
      controller.dispose();
      controller.dispose();
    }).not.toThrow();
    expect(controller.start()).toBe(false);
    instance.onresult?.({ resultIndex: 0, results: [{ isFinal: true, 0: { transcript: 'late' } }] });
    instance.onerror?.({ error: 'network' });
    instance.onend?.();
    expect(errors).toHaveLength(expectedCodes.length);
    expect(state.every((value) => typeof value === 'boolean')).toBe(true);
  });
});

class FakeTrack implements MediaTrackLike {
  stopCalls = 0;
  stop(): void {
    this.stopCalls += 1;
  }
}

class FakeStream implements MediaStreamLike {
  constructor(readonly tracks: FakeTrack[]) {}
  getTracks(): MediaTrackLike[] {
    return this.tracks;
  }
}

class FakeRecorder implements MediaRecorderLike {
  mimeType = 'audio/webm';
  ondataavailable: ((ev: { data: { size: number } }) => void) | null = null;
  onstop: (() => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  startCalls = 0;
  stopCalls = 0;
  startShouldThrow = false;
  start(): void {
    this.startCalls += 1;
    if (this.startShouldThrow) throw new Error('recorder_start_failed');
  }
  stop(): void {
    this.stopCalls += 1;
  }
  emitData(size: number): void {
    this.ondataavailable?.({ data: { size } });
  }
  emitStop(): void {
    this.onstop?.();
  }
}

describe('voiceRecorder dispose guards', () => {
  it('stops late-resolved tracks after dispose and never starts the recorder', async () => {
    const pendingMedia = deferred<MediaStreamLike>();
    const stream = new FakeStream([new FakeTrack(), new FakeTrack()]);
    let createCalls = 0;
    let clipCalls = 0;
    const errors: string[] = [];
    const controller = createVoiceRecorderController({
      getUserMedia: () => pendingMedia.promise,
      createRecorder: () => {
        createCalls += 1;
        return new FakeRecorder();
      },
      onClipReady: () => {
        clipCalls += 1;
      },
      onError: (message) => errors.push(message),
    });
    const startPromise = controller.start();
    controller.dispose();
    pendingMedia.resolve(stream);
    await startPromise;
    expect(stream.tracks.map((track) => track.stopCalls)).toEqual([1, 1]);
    expect(createCalls).toBe(0);
    expect(clipCalls).toBe(0);
    expect(errors).toEqual([]);
  });

});

describe('voiceRecorder start failure handling', () => {
  it('releases tracks and emits the zh-CN error when recorder start fails', async () => {
    const stream = new FakeStream([new FakeTrack(), new FakeTrack()]);
    const recorder = new FakeRecorder();
    recorder.startShouldThrow = true;
    const errors: string[] = [];
    const states: boolean[] = [];
    const controller = createVoiceRecorderController({
      getUserMedia: async () => stream,
      createRecorder: () => recorder,
      onClipReady: () => undefined,
      onStateChange: (recording) => states.push(recording),
      onError: (message) => errors.push(message),
    });
    await controller.start();
    expect(stream.tracks.map((track) => track.stopCalls)).toEqual([1, 1]);
    expect(errors).toEqual(['麦克风不可用，请直接使用输入法语音键盘']);
    expect(controller.isRecording()).toBe(false);
    expect(states).not.toContain(true);
  });

});

describe('voiceRecorder onstop suppression', () => {
  it('suppresses onClipReady when disposed before or during onstop processing', async () => {
    const stream1 = new FakeStream([new FakeTrack()]);
    const recorder1 = new FakeRecorder();
    const clips: Uint8Array[] = [];
    const controller1 = createVoiceRecorderController({
      getUserMedia: async () => stream1,
      createRecorder: () => recorder1,
      buildBytes: async () => new Uint8Array([1, 2, 3]),
      onClipReady: (bytes) => {
        clips.push(bytes);
      },
    });
    await controller1.start();
    expect(controller1.isRecording()).toBe(true);
    const savedOnStop1 = recorder1.onstop!;
    controller1.dispose();
    savedOnStop1();
    await flushAsync();
    expect(clips).toEqual([]);
    expect(stream1.tracks[0]?.stopCalls).toBeGreaterThanOrEqual(1);

    const stream2 = new FakeStream([new FakeTrack()]);
    const recorder2 = new FakeRecorder();
    const buildGate = deferred<Uint8Array>();
    let buildStarted = false;
    const controller2 = createVoiceRecorderController({
      getUserMedia: async () => stream2,
      createRecorder: () => recorder2,
      buildBytes: async () => {
        buildStarted = true;
        return buildGate.promise;
      },
      onClipReady: (bytes) => {
        clips.push(bytes);
      },
    });
    await controller2.start();
    const savedOnStop2 = recorder2.onstop!;
    savedOnStop2();
    expect(buildStarted).toBe(true);
    controller2.dispose();
    buildGate.resolve(new Uint8Array([9]));
    await flushAsync();
    expect(clips).toEqual([]);
    expect(stream2.tracks[0]?.stopCalls).toBeGreaterThanOrEqual(1);
  });

});

describe('voiceRecorder normal stop path', () => {
  it('delivers the clip once on the normal stop path', async () => {
    const stream = new FakeStream([new FakeTrack()]);
    const recorder = new FakeRecorder();
    const clips: Array<{ size: number; mimeType: string }> = [];
    const controller = createVoiceRecorderController({
      getUserMedia: async () => stream,
      createRecorder: () => recorder,
      buildBytes: async () => new Uint8Array([7, 8]),
      onClipReady: (bytes, mimeType) => {
        clips.push({ size: bytes.byteLength, mimeType });
      },
    });
    await controller.start();
    recorder.emitData(4);
    controller.stop();
    recorder.emitStop();
    await flushAsync();
    expect(clips).toEqual([{ size: 2, mimeType: 'audio/webm' }]);
    expect(stream.tracks[0]?.stopCalls).toBe(1);
    expect(controller.isRecording()).toBe(false);
  });
});

describe('S3 host profile book storage', () => {
  const emptyBook = (): HostProfileBook => ({ schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] });

  it('migrates legacy profile once while preserving clientPrivateKeyPkcs8 and never resurrecting after authoritative empty', () => {
    const storage = createMemoryStorage();
    const legacyProfile = makeProfile({
      hostId: 'legacy-host',
      hostPublicKey: 'legacy-host-pub',
      clientPrivateKeyPkcs8: 'legacy-private-key-pkcs8',
      clientPublicKey: undefined,
    });
    saveProfile(legacyProfile, storage);
    const book = loadHostProfileBook(storage);
    expect(book.schema).toBe(HOST_BOOK_SCHEMA);
    expect(book.hosts).toHaveLength(1);
    expect(book.activeId).toBe(deriveHostEntryId(legacyProfile));
    expect(book.hosts[0]!.profile).toEqual(legacyProfile);
    expect(book.hosts[0]!.profile.clientPrivateKeyPkcs8).toBe('legacy-private-key-pkcs8');
    expect(getActiveHostProfile(book)?.clientPrivateKeyPkcs8).toBe('legacy-private-key-pkcs8');

    saveHostProfileBook(emptyBook(), storage);
    expect(storage.map.has('synodx_remote_profile_v1')).toBe(true);
    const reloaded = loadHostProfileBook(storage);
    expect(reloaded).toEqual(emptyBook());
    expect(getActiveHostProfile(reloaded)).toBeNull();
  });

  it('falls back safely on corrupt JSON or invalid schema', () => {
    for (const raw of ['{not json', 'null', '[]', JSON.stringify({ schema: 'wrong/1', activeId: null, hosts: [] })]) {
      const storage = createMemoryStorage({ [HOST_BOOK_STORAGE_KEY]: raw });
      expect(loadHostProfileBook(storage)).toEqual(emptyBook());
    }
    const missingActive = createMemoryStorage({
      [HOST_BOOK_STORAGE_KEY]: JSON.stringify({
        schema: HOST_BOOK_SCHEMA,
        activeId: 'missing',
        hosts: [{ id: 'x', label: 'x', profile: makeProfile(), lastUsedAt: 1 }],
      }),
    });
    expect(loadHostProfileBook(missingActive)).toEqual(emptyBook());
  });

  it('upserts, switches, removes, sorts, and caps at MAX_SAVED_HOSTS by evicting oldest inactive', () => {
    const storage = createMemoryStorage();
    let book = emptyBook();
    for (let index = 0; index <= MAX_SAVED_HOSTS; index += 1) {
      const profile = makeProfile({ hostId: `host-${index}`, hostPublicKey: `pub-${index}` });
      book = upsertHostProfile(book, profile, { storage, nowMs: index + 1 });
    }
    expect(book.hosts).toHaveLength(MAX_SAVED_HOSTS);
    expect(book.activeId).toBe(deriveHostEntryId(makeProfile({ hostId: `host-${MAX_SAVED_HOSTS}`, hostPublicKey: `pub-${MAX_SAVED_HOSTS}` })));
    expect(book.hosts.some((entry) => entry.profile.hostId === 'host-0')).toBe(false);
    expect(book.hosts.some((entry) => entry.profile.hostId === 'host-1')).toBe(true);
    expect(loadHostProfileBook(storage)).toEqual(book);

    const targetId = deriveHostEntryId(makeProfile({ hostId: 'host-5', hostPublicKey: 'pub-5' }));
    book = switchActiveHost(book, targetId, storage);
    expect(book.activeId).toBe(targetId);
    expect(book.hosts.find((entry) => entry.id === targetId)!.lastUsedAt).toBeGreaterThan(10);
    expect(loadHostProfileBook(storage).activeId).toBe(targetId);

    const activeBeforeRemoval = book.hosts.find((entry) => entry.id === book.activeId)!;
    expect(activeBeforeRemoval.id).toBe(targetId);
    book = removeHostProfile(book, targetId, storage);
    expect(book.hosts.some((entry) => entry.id === targetId)).toBe(false);
    const expectedMostRecent = [...book.hosts].sort((a, b) => b.lastUsedAt - a.lastUsedAt)[0]!;
    expect(book.activeId).toBe(expectedMostRecent.id);

    const nonActive = book.hosts.find((entry) => entry.id !== book.activeId)!;
    const activeBefore = book.activeId;
    book = removeHostProfile(book, nonActive.id, storage);
    expect(book.activeId).toBe(activeBefore);
    expect(() => switchActiveHost(book, 'missing-entry', storage)).toThrow(HostBookStorageError);
  });

  it('fails closed on throwing setItem without mutating the caller book or prior stored state', () => {
    const inner = createMemoryStorage();
    const original = upsertHostProfile(emptyBook(), makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), {
      storage: inner,
      nowMs: 1,
    });
    const rawBefore = inner.map.get(HOST_BOOK_STORAGE_KEY);
    const failingStorage: StorageLike = {
      getItem: (key) => inner.getItem(key),
      setItem: () => {
        throw new Error('quota');
      },
      removeItem: (key) => inner.removeItem(key),
    };
    const nextProfile = makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' });
    let caught: unknown;
    try {
      upsertHostProfile(original, nextProfile, { storage: failingStorage, nowMs: 2 });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(HostBookStorageError);
    expect((caught as HostBookStorageError).code).toBe('host_book_storage_error');
    expect(original.hosts).toHaveLength(1);
    expect(original.activeId).toBe(deriveHostEntryId(original.hosts[0]!.profile));
    expect(inner.map.get(HOST_BOOK_STORAGE_KEY)).toBe(rawBefore);
    expect(() => saveHostProfileBook(original, failingStorage)).toThrow(HostBookStorageError);
    expect(() => switchActiveHost(original, original.activeId!, failingStorage)).toThrow(HostBookStorageError);
    expect(() => removeHostProfile(original, original.activeId!, failingStorage)).toThrow(HostBookStorageError);
  });

  it('clear and reset persist the authoritative empty book even when legacy removeItem throws', async () => {
    const inner = createMemoryStorage();
    saveProfile(makeProfile({ hostId: 'legacy-host' }), inner);
    let removeCalls = 0;
    const throwingRemoveStorage: StorageLike = {
      getItem: (key) => inner.getItem(key),
      setItem: (key, value) => inner.setItem(key, value),
      removeItem: () => {
        removeCalls += 1;
        throw new Error('remove denied');
      },
    };
    const cleared = clearHostProfileBook(throwingRemoveStorage);
    expect(cleared).toEqual({ ...emptyBook(), revision: 1 });
    expect(JSON.parse(inner.map.get(HOST_BOOK_STORAGE_KEY)!)).toEqual({ ...emptyBook(), revision: 1 });
    expect(removeCalls).toBe(1);
    expect(inner.map.has('synodx_remote_profile_v1')).toBe(true);
    expect(loadHostProfileBook(throwingRemoveStorage)).toEqual({ ...emptyBook(), revision: 1 });

    const resetStorageInner = createMemoryStorage();
    saveProfile(makeProfile({ hostId: 'legacy-host' }), resetStorageInner);
    const resetStorage: StorageLike = {
      getItem: (key) => resetStorageInner.getItem(key),
      setItem: (key, value) => resetStorageInner.setItem(key, value),
      removeItem: () => {
        throw new Error('remove denied');
      },
    };
    const oldKeys = await loadOrCreateDeviceKeyPair(resetStorageInner);
    const { nextKeys } = await executeResetDeviceKeys({ storage: resetStorage });
    expect(nextKeys.publicKey).not.toBe(oldKeys.publicKey);
    expect(loadHostProfileBook(resetStorage)).toEqual({ ...emptyBook(), revision: 1 });
    expect(getActiveHostProfile(loadHostProfileBook(resetStorage))).toBeNull();
  });

  it('clear fails closed before touching legacy storage when authoritative write fails', () => {
    const inner = createMemoryStorage();
    saveProfile(makeProfile({ hostId: 'legacy-host' }), inner);
    let removeCalls = 0;
    const failingStorage: StorageLike = {
      getItem: (key) => inner.getItem(key),
      setItem: () => {
        throw new Error('quota');
      },
      removeItem: () => {
        removeCalls += 1;
      },
    };
    expect(() => clearHostProfileBook(failingStorage)).toThrow(HostBookStorageError);
    expect(removeCalls).toBe(0);
    expect(inner.map.has('synodx_remote_profile_v1')).toBe(true);
  });

  it('loadHostProfileBook never throws when window.localStorage getter throws', () => {
    const originalWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const mockWindow: Record<string, unknown> = {};
    Object.defineProperty(mockWindow, 'localStorage', {
      get() {
        throw new Error('SecurityError: storage denied');
      },
    });
    try {
      Object.defineProperty(globalThis, 'window', {
        value: mockWindow,
        configurable: true,
        writable: true,
      });
      expect(() => loadHostProfileBook()).not.toThrow();
      expect(loadHostProfileBook()).toEqual(emptyBook());
      expect(() => renderToString(createElement(App))).not.toThrow();
      expect(renderToString(createElement(App))).toContain('SynodX Remote');
    } finally {
      if (originalWindow) {
        Object.defineProperty(globalThis, 'window', originalWindow);
      } else {
        delete (globalThis as { window?: unknown }).window;
      }
    }
  });
});

describe('S3 multi-host E2EE transport isolation', () => {
  it('preserves isolated 5-tuple channel watermarks across Host A -> Host B -> Host A', async () => {
    const hostAKeys = await generateX25519KeyPair();
    const hostBKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const storage = createMemoryStorage();
    const profileA = makeProfile({
      hostId: 'host-a',
      hostPublicKey: hostAKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      keyEpoch: 1,
    });
    const profileB = makeProfile({
      hostId: 'host-b',
      hostPublicKey: hostBKeys.publicKey,
      clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      clientPublicKey: clientKeys.publicKey,
      keyEpoch: 1,
    });
    const keyA = watermarkKeyFor(profileA);
    const keyB = watermarkKeyFor(profileB);
    expect(keyA).not.toBe(keyB);

    const hostA = await deriveHostSession(hostAKeys, clientKeys, { hostId: 'host-a' });
    const hostB = await deriveHostSession(hostBKeys, clientKeys, { hostId: 'host-b' });
    const relayA = createHostRelayHarness(hostA);
    const relayB = createHostRelayHarness(hostB);

    const tA1 = new E2eeWssTransport(profileA, { storage, wsFactory: relayA.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await tA1.ready();
      expect((await tA1.request<{ seq: number }>('GET', '/api/v1/mobile/feed')).body.seq).toBe(1);
    } finally {
      tA1.close();
    }
    expect(loadChannelWatermarks(keyA, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });
    expect(loadChannelWatermarks(keyB, storage)).toEqual({ sendSeq: 0, lastRecvSeq: 0 });

    const tB = new E2eeWssTransport(profileB, { storage, wsFactory: relayB.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await tB.ready();
      expect((await tB.request<{ seq: number }>('GET', '/api/v1/mobile/feed')).body.seq).toBe(1);
    } finally {
      tB.close();
    }
    expect(loadChannelWatermarks(keyB, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });
    expect(loadChannelWatermarks(keyA, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });

    const tA2 = new E2eeWssTransport(profileA, { storage, wsFactory: relayA.wsFactory, rpcTimeoutMs: 2000 });
    try {
      await tA2.ready();
      expect((await tA2.request<{ seq: number }>('GET', '/api/v1/mobile/feed')).body.seq).toBe(2);
      expect(relayA.frames.map((frame) => frame.seq)).toEqual([1, 2]);
      expect(relayB.frames.map((frame) => frame.seq)).toEqual([1]);
      expect(loadChannelWatermarks(keyA, storage)).toEqual({ sendSeq: 2, lastRecvSeq: 2 });
      expect(loadChannelWatermarks(keyB, storage)).toEqual({ sendSeq: 1, lastRecvSeq: 1 });
    } finally {
      tA2.close();
    }
  });
});

describe('S3 deep-link parsing and host-aware resolution', () => {
  function twoHostBook(): HostProfileBook {
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    const storage = createMemoryStorage();
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), { storage, nowMs: 2 });
    return book;
  }

  it('parses all supported host/project/target routes strictly', () => {
    expect(parseDeepLinkHash('#/hosts/host-a/projects/proj-b/approvals/help:17')).toEqual({
      tab: 'approvals', hostId: 'host-a', projectId: 'proj-b', targetId: 'help:17',
    });
    expect(parseDeepLinkHash('#/hosts/host-a/projects/proj-b/approvals')).toEqual({
      tab: 'approvals', hostId: 'host-a', projectId: 'proj-b',
    });
    expect(parseDeepLinkHash('#/hosts/host-a/projects/proj-b/feed')).toEqual({
      tab: 'feed', hostId: 'host-a', projectId: 'proj-b',
    });
    expect(parseDeepLinkHash('#/hosts/host-a/approvals/help:17')).toEqual({
      tab: 'approvals', hostId: 'host-a', targetId: 'help:17',
    });
    expect(parseDeepLinkHash('#/hosts/host-a/approvals')).toEqual({ tab: 'approvals', hostId: 'host-a' });
    expect(parseDeepLinkHash('#/hosts/host-a/feed')).toEqual({ tab: 'feed', hostId: 'host-a' });
    expect(parseDeepLinkHash('#/approvals/help:17')).toEqual({ tab: 'approvals', targetId: 'help:17' });
    expect(parseDeepLinkHash('#/approvals')).toEqual({ tab: 'approvals' });
    expect(parseDeepLinkHash('#/feed')).toEqual({ tab: 'feed' });
    expect(parseDeepLinkHash('#/connect')).toEqual({ tab: 'connect' });

    const maxRoute = {
      tab: 'approvals' as const,
      hostId: 'h'.repeat(64),
      projectId: 'p'.repeat(64),
      targetId: 't'.repeat(128),
    };
    const maxHash = buildDeepLinkHash(maxRoute);
    expect(maxHash.length).toBe(285);
    expect(parseDeepLinkHash(maxHash)).toEqual(maxRoute);
    expect(parseDeepLinkHash('#/hosts/host-a/feed')).toEqual(parseDeepLinkHash(buildDeepLinkHash({ tab: 'feed', hostId: 'host-a' })));
  });

  it('rejects #pair=, traversal, oversized, secret-like, malformed, and invalid segments', () => {
    expect(parseDeepLinkHash('')).toBeNull();
    expect(parseDeepLinkHash('#pair=abc')).toBeNull();
    expect(parseDeepLinkHash('#pair=#/feed')).toBeNull();
    expect(parseDeepLinkHash('#/hosts/../feed')).toBeNull();
    expect(parseDeepLinkHash('#/hosts/host-a/approvals/sk-abcdefghijklmnop')).toBeNull();
    expect(parseDeepLinkHash(`#/hosts/${'h'.repeat(64)}/projects/${'p'.repeat(64)}/approvals/${'t'.repeat(129)}`)).toBeNull();
    expect(parseDeepLinkHash('#/hosts/host-a/projects/proj-b/approvals/help:17/extra')).toBeNull();
    expect(parseDeepLinkHash('#/hosts/bad host/feed')).toBeNull();
    expect(parseDeepLinkHash('#/unknown')).toBeNull();
    expect(parseDeepLinkHash('#/connect/extra')).toBeNull();
    expect(parseDeepLinkHash('feed')).toBeNull();
    expect(parseDeepLinkHash(`#/feed/${'x'.repeat(321)}`)).toBeNull();
  });

  it('routes two-host identical target IDs to the requested host and preserves project/target', () => {
    const book = twoHostBook();
    const route = parseDeepLinkHash('#/hosts/host-b/projects/proj-c/approvals/help:17')!;
    const resolved = resolveDeepLinkForHostBook(route, book);
    const entryB = book.hosts.find((entry) => entry.profile.hostId === 'host-b')!;
    expect(resolved).toEqual({
      kind: 'switch_and_highlight',
      entryId: entryB.id,
      hostId: 'host-b',
      projectId: 'proj-c',
      targetId: 'help:17',
      tab: 'approvals',
    });
    expect(resolveDeepLinkForHostBook(parseDeepLinkHash('#/hosts/missing/projects/proj-c/approvals/help:17')!, book)).toEqual({
      kind: 'host_not_found', hostId: 'missing', projectId: 'proj-c', targetId: 'help:17',
    });
  });

  it('requires explicit disambiguation for omitted host with multiple hosts and supports connect', () => {
    const book = twoHostBook();
    const ambiguous = resolveDeepLinkForHostBook(
      { tab: 'approvals', projectId: 'proj-b', targetId: 'help:17' },
      book,
    );
    expect(ambiguous).toEqual({
      kind: 'ambiguous_host',
      candidates: book.hosts,
      projectId: 'proj-b',
      targetId: 'help:17',
      tab: 'approvals',
    });
    const single: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: book.revision, activeId: book.activeId, hosts: [book.hosts[0]!] };
    expect(resolveDeepLinkForHostBook({ tab: 'feed', projectId: 'proj-b' }, single)).toEqual({
      kind: 'active_host', projectId: 'proj-b', tab: 'feed',
    });
    expect(resolveDeepLinkForHostBook({ tab: 'feed' }, book)).toMatchObject({ kind: 'ambiguous_host' });
    expect(resolveDeepLinkForHostBook({ tab: 'connect' }, book)).toEqual({ kind: 'active_host', tab: 'connect' });
  });
});

describe('S3 default-project compatibility and scoped project decisions', () => {
  const defaultFeed: MobileFeedSnapshot = {
    schema: 'synodx-mobile-feed/1',
    host_id: 'host-a',
    project_id: 'default',
    dispatch_state: 'idle',
    inbox_revision: 1,
    pending_approvals: [makeItem({ id: 'help:17' })],
    active_tasks: [],
    latest_cursor: 'c-default',
  };
  const projBFeed: MobileFeedSnapshot = {
    schema: 'synodx-mobile-feed/1',
    host_id: 'host-a',
    project_id: 'proj-b',
    dispatch_state: 'idle',
    inbox_revision: 2,
    pending_approvals: [makeItem({ id: 'help:17' })],
    active_tasks: [],
    latest_cursor: 'c-proj-b',
  };

  it('allows default startup approvals without project scoping and resets scope on manual switch', () => {
    expect(canSubmitDecisionForProject(null, defaultFeed)).toBe(true);
    expect(canSubmitDecisionForProject(null, null)).toBe(true);
    expect(projectQueryFor(null)).toBeUndefined();
    const req = buildApprovalRequest(makeItem({ id: 'help:17' }), 'approve', 1, 'k')!;
    expect(decisionRequestOptions(null, req.body)).toEqual({ query: undefined, body: req.body });
  });

  it('scopes explicit proj-b route to feed+intents, blocks mismatched/stale feeds, and leaves default untouched', async () => {
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    const storage = createMemoryStorage();
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
    const route = parseDeepLinkHash('#/hosts/host-a/projects/proj-b/approvals/help:17')!;
    const resolved = resolveDeepLinkForHostBook(route, book);
    expect(resolved.kind).toBe('switch_and_highlight');
    const activeProjectId = resolved.kind === 'switch_and_highlight' ? resolved.projectId ?? null : null;
    expect(activeProjectId).toBe('proj-b');
    expect(canSubmitDecisionForProject(activeProjectId, defaultFeed)).toBe(false);
    expect(canSubmitDecisionForProject(activeProjectId, projBFeed)).toBe(true);
    expect(canSubmitDecisionForProject(activeProjectId, null)).toBe(false);
    expect(projectQueryFor(activeProjectId)).toEqual({ query: { project: 'proj-b' } });
    const req = buildApprovalRequest(makeItem({ id: 'help:17' }), 'approve', projBFeed.inbox_revision, 'k')!;
    expect(decisionRequestOptions(activeProjectId, req.body)).toEqual({
      query: { project: 'proj-b' },
      body: req.body,
    });

    const calls: Array<{ method: string; path: string; options?: unknown }> = [];
    const defaultInbox = new Map([['help:17', 'open']]);
    const projBInbox = new Map([['help:17', 'open']]);
    const request = async (
      method: string,
      path: string,
      options?: { query?: Record<string, string>; body?: Record<string, unknown> },
    ): Promise<{ status: number; body: MobileFeedSnapshot }> => {
      calls.push({ method, path, options });
      const project = options?.query?.project;
      if (!project) return { status: 200, body: defaultFeed };
      if (project === 'proj-b') return { status: 200, body: projBFeed };
      throw new Error('unexpected project');
    };
    const feed = await request('GET', '/api/v1/mobile/feed', projectQueryFor(activeProjectId));
    expect(feed.body.project_id).toBe('proj-b');
    expect(canSubmitDecisionForProject(activeProjectId, feed.body)).toBe(true);
    const wrongFeed = await request('GET', '/api/v1/mobile/feed', projectQueryFor(null));
    expect(canSubmitDecisionForProject(activeProjectId, wrongFeed.body)).toBe(false);
    const post = await request(req.method, req.path, decisionRequestOptions(activeProjectId, req.body));
    expect(post.status).toBe(200);
    expect(calls[0]!.options).toEqual({ query: { project: 'proj-b' } });
    expect(calls[1]!.options).toBeUndefined();
    expect(calls[2]!.options).toEqual({ query: { project: 'proj-b' }, body: req.body });
    projBInbox.set('help:17', 'approved');
    expect(defaultInbox.get('help:17')).toBe('open');

    const guard = createProfileGenerationGuard();
    let appliedProject: string | null = null;
    const genDefault = guard.advance();
    const pendingDefault = deferred<{ status: number; body: MobileFeedSnapshot }>();
    const pDefault = runGuardedFeedRefresh(guard, genDefault, () => pendingDefault.promise, (body) => {
      appliedProject = body.project_id;
    });
    const genProjB = guard.advance();
    const pendingProjB = deferred<{ status: number; body: MobileFeedSnapshot }>();
    const pProjB = runGuardedFeedRefresh(guard, genProjB, () => pendingProjB.promise, (body) => {
      appliedProject = body.project_id;
    });
    pendingProjB.resolve({ status: 200, body: projBFeed });
    await expect(pProjB).resolves.toBe(true);
    pendingDefault.resolve({ status: 200, body: defaultFeed });
    await expect(pDefault).resolves.toBe(false);
    expect(appliedProject).toBe('proj-b');
  });
});

type MemoryStorage = ReturnType<typeof createMemoryStorage>;

interface RecordedCall {
  hostId: string;
  method: 'GET' | 'POST';
  path: string;
  options?: { query?: Record<string, string>; body?: Record<string, unknown> };
}

function makeFeed(hostId: string, projectId: string, inboxRevision = 1): MobileFeedSnapshot {
  return {
    schema: 'synodx-mobile-feed/1',
    host_id: hostId,
    project_id: projectId,
    dispatch_state: 'idle',
    inbox_revision: inboxRevision,
    pending_approvals: [makeItem({ id: 'help:17' })],
    active_tasks: [],
    latest_cursor: `c-${projectId}`,
  };
}

interface ControllableTransportOptions {
  defaultFeed: MobileFeedSnapshot;
  projBFeed: MobileFeedSnapshot;
  feedOverride?: (project: string | undefined) => MobileFeedSnapshot;
  responseOverride?: (call: RecordedCall) => Promise<{ status: number; body: MobileFeedSnapshot }> | null;
}

type ControllableTransport = RemoteTransport & {
  statusListeners: Set<(st: ConnectionStatus) => void>;
  eventListeners: Set<(evt: RpcEventEnvelope) => void>;
  requests: RecordedCall[];
  attemptedRequests: RecordedCall[];
  successfulRequests: RecordedCall[];
  ready: boolean;
  unsubscribeCount: number;
  closeCount: number;
  emitStatus(st: ConnectionStatus): void;
  emitEvent(evt: RpcEventEnvelope): void;
};

function createControllableTransport(hostId: string, options: ControllableTransportOptions) {
  const attemptedRequests: RecordedCall[] = [];
  const successfulRequests: RecordedCall[] = [];
  const calls = successfulRequests;
  const defaultInbox = new Map<string, string>([['help:17', 'open']]);
  const projBInbox = new Map<string, string>([['help:17', 'open']]);
  const templateFor = (project: string | undefined) => (project === 'proj-b' ? options.projBFeed : options.defaultFeed);
  const statusListeners = new Set<(st: ConnectionStatus) => void>();
  const eventListeners = new Set<(evt: RpcEventEnvelope) => void>();
  const transport: ControllableTransport = {
    mode: 'relay_e2ee',
    requests: successfulRequests,
    attemptedRequests,
    successfulRequests,
    statusListeners,
    eventListeners,
    ready: false,
    unsubscribeCount: 0,
    closeCount: 0,
    emitStatus(st: ConnectionStatus) {
      transport.ready = st.connected && st.hostOnline;
      for (const fn of [...statusListeners]) fn(st);
    },
    emitEvent(evt: RpcEventEnvelope) {
      for (const fn of [...eventListeners]) fn(evt);
    },
    request: async <T = unknown>(method: 'GET' | 'POST', path: string, requestOptions?: {
      query?: Record<string, string>;
      body?: Record<string, unknown>;
    }): Promise<{ status: number; body: T }> => {
      const attempted: RecordedCall = { hostId, method, path, options: requestOptions };
      attemptedRequests.push(attempted);
      if (!transport.ready) throw new Error('relay_not_connected');
      successfulRequests.push(attempted);
      const call = attempted;
      const override = options.responseOverride?.(call);
      if (override) return (await override) as { status: number; body: T };
      const project = requestOptions?.query?.project;
      if (method === 'GET' && path === '/api/v1/mobile/feed') {
        const body = options.feedOverride?.(project) ?? { ...templateFor(project), host_id: hostId };
        return { status: 200, body: body as T };
      }
      if (method === 'POST' && path === '/api/v1/intents') {
        const payload = requestOptions?.body?.payload as Record<string, unknown> | undefined;
        const helpId = String(payload?.help_id ?? '');
        const inbox = project === 'proj-b' ? projBInbox : defaultInbox;
        const existed = inbox.has(helpId);
        if (existed) inbox.set(helpId, 'approved');
        return { status: existed ? 200 : 409, body: { ...templateFor(project), host_id: hostId } as T };
      }
      throw new Error(`unexpected ${method} ${path}`);
    },
    onEvent: (handler) => {
      eventListeners.add(handler);
      return () => { eventListeners.delete(handler); transport.unsubscribeCount += 1; };
    },
    onStatus: (handler) => {
      statusListeners.add(handler);
      return () => { statusListeners.delete(handler); transport.unsubscribeCount += 1; };
    },
    close: () => {
      transport.closeCount += 1;
      transport.ready = false;
    },
  };
  return {
    transport,
    calls,
    requests: successfulRequests,
    attemptedRequests,
    successfulRequests,
    defaultInbox,
    projBInbox,
    statusListeners,
    eventListeners,
    get unsubscribeCount() { return transport.unsubscribeCount; },
    get closeCount() { return transport.closeCount; },
    get ready() { return transport.ready; },
    emitStatus: transport.emitStatus,
    emitEvent: transport.emitEvent,
  };
}

const makeInboxTransport = createControllableTransport;

describe('S3 R1->R2 behavioral PWA routing, provenance, and revision guard', () => {

  function installMockWindow(storage: StorageLike, initialHash: string) {
    const listeners = new Map<string, Set<(event: { type: string; key?: string | null }) => void>>();
    const location = { hash: initialHash, protocol: 'https:', host: 'pwa.example', origin: 'https://pwa.example' };
    const mockWindow = {
      location,
      localStorage: storage,
      addEventListener(type: string, fn: (event: { type: string; key?: string | null }) => void) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type)!.add(fn);
      },
      removeEventListener(type: string, fn: (event: { type: string; key?: string | null }) => void) {
        listeners.get(type)?.delete(fn);
      },
      dispatchEvent(event: { type: string; key?: string | null }) {
        for (const fn of listeners.get(event.type) ?? []) fn(event);
      },
    };
    const previous = Object.getOwnPropertyDescriptor(globalThis, 'window');
    Object.defineProperty(globalThis, 'window', { value: mockWindow, configurable: true, writable: true });
    return {
      window: mockWindow,
      dispose() {
        if (previous) Object.defineProperty(globalThis, 'window', previous);
        else delete (globalThis as { window?: unknown }).window;
      },
    };
  }

  function createHarness(options: {
    storage: MemoryStorage;
    initialHash: string;
    transportFor: (profile: ConnectionProfile) => RemoteTransport;
  }) {
    const state = {
      hostBook: loadHostProfileBook(options.storage),
      profile: null as ConnectionProfile | null,
      transport: null as RemoteTransport | null,
      feed: null as MobileFeedSnapshot | null,
      notice: null as string | null,
      tab: 'feed' as Tab,
      activeProjectId: null as string | null,
      highlightedApprovalId: null as string | null,
      ambiguousDeepLink: null as AmbiguousDeepLink | null,
      generation: 0,
    };
    const transportForReady = (profile: ConnectionProfile): RemoteTransport => {
      const next = options.transportFor(profile);
      (next as RemoteTransport & { emitStatus?: (st: ConnectionStatus) => void }).emitStatus?.(ONLINE);
      return next;
    };
    state.profile = getActiveHostProfile(state.hostBook);
    state.transport = state.profile ? transportForReady(state.profile) : null;
    const guard = {
      current: () => state.generation,
      advance: () => {
        state.generation += 1;
        return state.generation;
      },
      isCurrent: (gen: number) => gen === state.generation,
    };
    const actions: AppStateSetters = {
      setHostBook: (book) => { state.hostBook = book; },
      setProfile: (profile) => {
        state.profile = profile;
        state.transport = profile ? transportForReady(profile) : null;
        guard.advance();
      },
      setDraft: () => undefined,
      setTab: (tab) => { state.tab = tab; },
      setNotice: (notice) => { state.notice = notice; },
      setActiveProjectId: (id) => { state.activeProjectId = id; },
      setHighlightedApprovalId: (id) => { state.highlightedApprovalId = id; },
      setAmbiguousDeepLink: (link) => { state.ambiguousDeepLink = link; },
      advanceGeneration: () => { guard.advance(); },
    };
    const win = installMockWindow(options.storage, options.initialHash);
    const onHashChange = () => {
      void applyDeepLinkHashForBook(win.window.location.hash, state.hostBook, actions, options.storage);
    };
    const onStorage = (event: { key?: string | null }) => {
      if (event.key !== HOST_BOOK_STORAGE_KEY && event.key !== null) return;
      applyHostBookStorageSync(actions, options.storage);
    };
    win.window.addEventListener('hashchange', onHashChange);
    win.window.addEventListener('storage', onStorage);
    onHashChange();
    const refreshFeed = async (gen = guard.current()): Promise<boolean> => {
      if (!state.transport) return false;
      return executeGuardedFeedRefresh({
        transport: state.transport,
        guard,
        gen,
        profile: state.profile,
        activeProjectId: state.activeProjectId,
        onApply: (body) => { state.feed = body; },
        onClear: () => { state.feed = null; },
        onNotice: (notice) => { state.notice = notice; },
      });
    };
    const handleDecision = async (item: MobileApprovalItem, decision: 'approve' | 'reject'): Promise<boolean> => {
      if (!state.transport) return false;
      return executeGuardedApprovalDecision({
        transport: state.transport,
        guard,
        gen: guard.current(),
        item,
        decision,
        feed: state.feed,
        profile: state.profile,
        activeProjectId: state.activeProjectId,
        ambiguousDeepLink: state.ambiguousDeepLink,
        onNotice: (notice) => { state.notice = notice; },
        onRefresh: () => refreshFeed(),
      });
    };
    return {
      state,
      guard,
      refreshFeed,
      handleDecision,
      switchHost: async (entryId: string) =>
        applyManualHostSwitch(entryId, loadHostProfileBook(options.storage), actions, options.storage),
      pickAmbiguousHost: (entryId: string) => {
        const ambiguous = state.ambiguousDeepLink;
        if (!ambiguous) return;
        const nextBook = switchActiveHost(loadHostProfileBook(options.storage), entryId, options.storage);
        const nextProfile = getActiveHostProfile(nextBook);
        actions.setHostBook(nextBook);
        actions.setProfile(nextProfile);
        state.activeProjectId = ambiguous.projectId ?? null;
        state.highlightedApprovalId = ambiguous.targetId ?? null;
        state.ambiguousDeepLink = null;
        state.tab = ambiguous.tab;
        state.notice = '已选择主机，请手动确认审批';
      },
      setHash: async (hash: string) => {
        win.window.location.hash = hash;
        win.window.dispatchEvent({ type: 'hashchange' });
        await flushAsync();
      },
      emitStorage: (key: string | null) => win.window.dispatchEvent({ type: 'storage', key }),
      dispose() {
        win.window.removeEventListener('hashchange', onHashChange);
        win.window.removeEventListener('storage', onStorage);
        win.dispose();
      },
    };
  }

  function twoHostStorage(): { storage: MemoryStorage; entryA: string; entryB: string } {
    const storage = createMemoryStorage();
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), { storage, nowMs: 2 });
    const entryA = book.hosts.find((e) => e.profile.hostId === 'host-a')!.id;
    const entryB = book.hosts.find((e) => e.profile.hostId === 'host-b')!.id;
    book = switchActiveHost(book, entryA, storage);
    return { storage, entryA, entryB };
  }

  function singleHostStorage(hostId: string, hostPublicKey: string): { storage: MemoryStorage; entryId: string } {
    const storage = createMemoryStorage();
    const book = upsertHostProfile(
      { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] },
      makeProfile({ hostId, hostPublicKey }),
      { storage, nowMs: 1 },
    );
    return { storage, entryId: book.activeId! };
  }

  it('mount + hashchange switches Host A -> Host B scoped proj-b with zero default-inbox requests or mutations', async () => {
    const { storage, entryB } = twoHostStorage();
    const feeds = {
      defaultFeed: makeFeed('host-a', 'default', 1),
      projBFeed: makeFeed('host-b', 'proj-b', 2),
    };
    const hostA = makeInboxTransport('host-a', feeds);
    const hostB = makeInboxTransport('host-b', feeds);
    const harness = createHarness({
      storage,
      initialHash: '#/hosts/host-a/feed',
      transportFor: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
    });
    try {
      expect(harness.state.profile?.hostId).toBe('host-a');
      expect(harness.state.activeProjectId).toBeNull();
      expect(await harness.refreshFeed()).toBe(true);
      expect(harness.state.feed?.project_id).toBe('default');
      expect(hostA.calls[0]).toMatchObject({ hostId: 'host-a', method: 'GET', path: '/api/v1/mobile/feed', options: undefined });

      const genBefore = harness.guard.current();
      await harness.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17');
      expect(harness.guard.current()).toBeGreaterThan(genBefore);
      expect(harness.state.hostBook.activeId).toBe(entryB);
      expect(harness.state.profile?.hostId).toBe('host-b');
      expect(harness.state.activeProjectId).toBe('proj-b');
      expect(harness.state.highlightedApprovalId).toBe('help:17');
      expect(harness.state.tab).toBe('approvals');
      expect(harness.state.ambiguousDeepLink).toBeNull();

      expect(await harness.refreshFeed()).toBe(true);
      expect(harness.state.feed?.host_id).toBe('host-b');
      expect(harness.state.feed?.project_id).toBe('proj-b');
      expect(hostB.calls[0]!.options).toEqual({ query: { project: 'proj-b' } });

      expect(await harness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(true);
      const postB = hostB.calls.find((c) => c.method === 'POST' && c.path === '/api/v1/intents');
      expect(postB?.options?.query).toEqual({ project: 'proj-b' });
      expect(hostB.projBInbox.get('help:17')).toBe('approved');
      expect(hostB.defaultInbox.get('help:17')).toBe('open');

      expect(hostA.calls.filter((c) => c.method === 'POST')).toEqual([]);
      expect(hostA.calls.every((c) => c.options?.query?.project === undefined)).toBe(true);
      expect(hostA.defaultInbox.get('help:17')).toBe('open');

      harness.setHash('#pair=ignored');
      expect(harness.state.activeProjectId).toBe('proj-b');
      expect(harness.state.profile?.hostId).toBe('host-b');
    } finally {
      harness.dispose();
    }
  });

  it('blocks decisions under unresolved ambiguity (omitted host + duplicate hostId) until explicit pick', async () => {
    const feeds = {
      defaultFeed: makeFeed('host-a', 'default', 1),
      projBFeed: makeFeed('host-b', 'proj-b', 2),
    };
    const hostA = makeInboxTransport('host-a', feeds);
    const hostB = makeInboxTransport('host-b', feeds);
    const { storage, entryB } = twoHostStorage();
    const harness = createHarness({
      storage,
      initialHash: '#/approvals/help:17',
      transportFor: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
    });
    try {
      expect(harness.state.ambiguousDeepLink?.kind).toBe('ambiguous_host');
      expect(harness.state.ambiguousDeepLink?.candidates).toHaveLength(2);
      expect(harness.state.activeProjectId).toBeNull();
      expect(harness.state.highlightedApprovalId).toBeNull();
      expect(canSubmitApprovalDecision({
        ambiguousDeepLink: harness.state.ambiguousDeepLink,
        feed: makeFeed('host-a', 'default'),
        profile: harness.state.profile,
        activeProjectId: harness.state.activeProjectId,
      })).toEqual({ ok: false, reason: 'ambiguous_host' });

      harness.state.feed = makeFeed('host-a', 'default');
      expect(await harness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(false);
      expect(harness.state.notice).toBe('请先选择目标主机后再审批');
      expect([...hostA.calls, ...hostB.calls].filter((c) => c.method === 'POST')).toEqual([]);

      harness.pickAmbiguousHost(entryB);
      expect(harness.state.ambiguousDeepLink).toBeNull();
      expect(harness.state.profile?.hostId).toBe('host-b');
      expect(harness.state.highlightedApprovalId).toBe('help:17');
      expect(harness.state.tab).toBe('approvals');
      expect(await harness.refreshFeed()).toBe(true);
      expect(await harness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(true);
      expect(hostB.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
      expect(hostA.calls.filter((c) => c.method === 'POST')).toHaveLength(0);
    } finally {
      harness.dispose();
    }

    const dupStorage = createMemoryStorage();
    let dupBook: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    dupBook = upsertHostProfile(dupBook, makeProfile({ hostId: 'pc-home', hostPublicKey: 'pub-primary-1111' }), {
      storage: dupStorage, nowMs: 1,
    });
    dupBook = upsertHostProfile(dupBook, makeProfile({ hostId: 'pc-home', hostPublicKey: 'pub-secondary-2222' }), {
      storage: dupStorage, nowMs: 2,
    });
    const route = parseDeepLinkHash('#/hosts/pc-home/approvals/help:17')!;
    const resolved = resolveDeepLinkForHostBook(route, dupBook);
    expect(resolved.kind).toBe('ambiguous_host');
    if (resolved.kind !== 'ambiguous_host') throw new Error('expected ambiguous_host');
    expect(resolved.candidates.map((c) => c.profile.hostPublicKey)).toEqual(['pub-secondary-2222', 'pub-primary-1111']);
    expect(new Set(resolved.candidates.map((c) => c.profile.hostPublicKey)).size).toBe(2);

    const dupA = makeInboxTransport('pc-home', feeds);
    const dupB = makeInboxTransport('pc-home', feeds);
    let transportIndex = 0;
    const dupHarness = createHarness({
      storage: dupStorage,
      initialHash: '#/hosts/pc-home/approvals/help:17',
      transportFor: () => (++transportIndex === 1 ? dupA.transport : dupB.transport),
    });
    try {
      expect(dupHarness.state.ambiguousDeepLink?.kind).toBe('ambiguous_host');
      expect(dupHarness.state.ambiguousDeepLink?.candidates).toHaveLength(2);
      dupHarness.state.feed = makeFeed('pc-home', 'default');
      expect(await dupHarness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(false);
      expect([...dupA.calls, ...dupB.calls].filter((c) => c.method === 'POST')).toEqual([]);
      dupHarness.pickAmbiguousHost(dupHarness.state.ambiguousDeepLink!.candidates[0]!.id);
      expect(await dupHarness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(true);
      expect([...dupA.calls, ...dupB.calls].filter((c) => c.method === 'POST')).toHaveLength(1);
    } finally {
      dupHarness.dispose();
    }
  });

  it('rejects cross-host feed on refresh and zero POSTs on decision when feed host_id != profile.hostId', async () => {
    const storage = createMemoryStorage();
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    book = upsertHostProfile(book, makeProfile({ hostId: 'alpha', hostPublicKey: 'pub-alpha' }), { storage, nowMs: 1 });
    const foreignFeed = makeFeed('beta', 'proj-b', 2);
    const alpha = makeInboxTransport('alpha', {
      defaultFeed: makeFeed('alpha', 'default', 1),
      projBFeed: makeFeed('alpha', 'proj-b', 2),
      feedOverride: () => foreignFeed,
    });
    const harness = createHarness({
      storage,
      initialHash: '#/hosts/alpha/projects/proj-b/approvals/help:17',
      transportFor: () => alpha.transport,
    });
    try {
      expect(validateFeedProvenance(foreignFeed, harness.state.profile, 'proj-b')).toEqual({ ok: false, reason: 'host_mismatch' });
      expect(validateFeedProvenance(foreignFeed, harness.state.profile, null)).toEqual({ ok: false, reason: 'host_mismatch' });
      expect(validateFeedProvenance(makeFeed('alpha', 'default'), harness.state.profile, 'proj-b')).toEqual({ ok: false, reason: 'project_mismatch' });
      expect(validateFeedProvenance(null, harness.state.profile, null)).toEqual({ ok: false, reason: 'missing_feed' });
      expect(validateFeedProvenance(makeFeed('alpha', 'proj-b'), harness.state.profile, 'proj-b')).toEqual({ ok: true });
      expect(validateFeedProvenance(makeFeed('alpha', 'default'), harness.state.profile, null)).toEqual({ ok: true });

      expect(await harness.refreshFeed()).toBe(false);
      expect(harness.state.feed).toBeNull();
      expect(harness.state.notice).toContain('主机来源不匹配');

      harness.state.feed = foreignFeed;
      expect(await harness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(false);
      expect(harness.state.notice).toBe('主机来源不匹配，已阻止审批');
      expect(alpha.calls.filter((c) => c.method === 'POST')).toEqual([]);
    } finally {
      harness.dispose();
    }
  });

  it('approves default project, resets scope on manual switch back, and ignores stale-generation feed responses', async () => {
    const feeds = {
      defaultFeed: makeFeed('host-a', 'default', 1),
      projBFeed: makeFeed('host-b', 'proj-b', 2),
    };
    const hostA = makeInboxTransport('host-a', feeds);
    const hostB = makeInboxTransport('host-b', feeds);
    const { storage, entryId: entryA } = singleHostStorage('host-a', 'pub-a');
    const harness = createHarness({
      storage,
      initialHash: '#/feed',
      transportFor: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
    });
    try {
      expect(harness.state.activeProjectId).toBeNull();
      expect(await harness.refreshFeed()).toBe(true);
      expect(harness.state.feed?.host_id).toBe('host-a');
      expect(harness.state.feed?.project_id).toBe('default');
      expect(await harness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(true);
      expect(hostA.calls.find((c) => c.method === 'POST')?.options?.query).toBeUndefined();
      expect(hostA.defaultInbox.get('help:17')).toBe('approved');

      upsertHostProfile(loadHostProfileBook(storage), makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), {
        storage, nowMs: 2,
      });
      harness.emitStorage(HOST_BOOK_STORAGE_KEY);
      await harness.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17');
      expect(await harness.refreshFeed()).toBe(true);
      expect(await harness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(true);
      expect(hostB.projBInbox.get('help:17')).toBe('approved');

      expect(await harness.switchHost(entryA), `notice=${harness.state.notice}`).toBe(true);
      expect(harness.state.activeProjectId).toBeNull();
      expect(harness.state.highlightedApprovalId).toBeNull();
      expect(harness.state.ambiguousDeepLink).toBeNull();
      expect(await harness.refreshFeed()).toBe(true);
      expect(harness.state.feed?.project_id).toBe('default');
      expect(await harness.handleDecision(makeItem({ id: 'help:17' }), 'approve')).toBe(true);
      expect(hostA.defaultInbox.get('help:17')).toBe('approved');

      const delayed = deferred<{ status: number; body: MobileFeedSnapshot }>();
      const staleHarnessTransport = makeInboxTransport('host-a', {
        ...feeds,
        responseOverride: (call) => (call.method === 'GET' ? delayed.promise : null),
      });
      const staleHarness = createHarness({
        storage,
        initialHash: '#/hosts/host-a/feed',
        transportFor: () => staleHarnessTransport.transport,
      });
      try {
        const staleGen = staleHarness.guard.current();
        const pendingRefresh = staleHarness.refreshFeed(staleGen);
        await staleHarness.setHash('#/hosts/host-b/projects/proj-b/approvals');
        staleHarness.state.feed = null;
        delayed.resolve({ status: 200, body: makeFeed('host-a', 'default', 9) });
        expect(await pendingRefresh).toBe(false);
        expect(staleHarness.state.feed).toBeNull();
      } finally {
        staleHarness.dispose();
      }
    } finally {
      harness.dispose();
    }
  });

  it('rejects stale-snapshot resurrection after clearHostProfileBook and syncs cross-tab storage events', () => {
    const { storage, entryA } = twoHostStorage();
    const stale = loadHostProfileBook(storage);
    expect(stale.hosts).toHaveLength(2);
    const harness = createHarness({
      storage,
      initialHash: '#/approvals/help:17',
      transportFor: () => makeInboxTransport('host-a', {
        defaultFeed: makeFeed('host-a', 'default'),
        projBFeed: makeFeed('host-b', 'proj-b'),
      }).transport,
    });
    try {
      expect(harness.state.ambiguousDeepLink?.kind).toBe('ambiguous_host');
      assertFreshBookRevision(stale.revision, storage);
      const cleared = clearHostProfileBook(storage);
      expect(cleared.hosts).toEqual([]);
      expect(cleared.revision).toBe(stale.revision + 1);
      expect(loadHostProfileBook(storage).hosts).toEqual([]);

      expect(() => switchActiveHost(stale, entryA, storage)).toThrow(new HostBookStorageError('host_book_stale_revision'));
      expect(() => removeHostProfile(stale, entryA, storage)).toThrow(new HostBookStorageError('host_book_stale_revision'));
      expect(() => upsertHostProfile(stale, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage }))
        .toThrow(new HostBookStorageError('host_book_stale_revision'));
      expect(loadHostProfileBook(storage).hosts).toEqual([]);

      const genBefore = harness.guard.current();
      harness.emitStorage('synodx_remote_device_keypair_v1');
      expect(harness.guard.current()).toBe(genBefore);
      harness.emitStorage(HOST_BOOK_STORAGE_KEY);
      expect(harness.guard.current()).toBeGreaterThan(genBefore);
      expect(harness.state.hostBook.hosts).toEqual([]);
      expect(harness.state.profile).toBeNull();
      expect(harness.state.activeProjectId).toBeNull();
      expect(harness.state.ambiguousDeepLink).toBeNull();
      expect(harness.state.highlightedApprovalId).toBeNull();

      const anotherTab = loadHostProfileBook(storage);
      expect(() => switchActiveHost(anotherTab, entryA, storage)).toThrow(HostBookStorageError);
      expect(loadHostProfileBook(storage).hosts).toEqual([]);
    } finally {
      harness.dispose();
    }
  });
});

describe('S3 R2->R3 mounted production App behavioral regressions', () => {
  type MiniListener = (event: { type: string; key?: string | null }) => void;

  class MiniNode {
    nodeType: number;
    nodeName: string;
    tagName: string;
    childNodes: MiniNode[] = [];
    parentNode: MiniNode | null = null;
    attributes = new Map<string, string>();
    style: Record<string, unknown> = {
      setProperty: (name: string, value: string) => { this.style[name] = value; },
      removeProperty: (name: string) => { delete this.style[name]; },
    };
    listeners = new Map<string, Set<MiniListener>>();
    ownerDocument: MiniDocument | null = null;
    namespaceURI: string | null = null;
    private text = '';
    constructor(nodeName: string, nodeType = 1) {
      this.nodeName = nodeName;
      this.tagName = nodeName.toUpperCase();
      this.nodeType = nodeType;
    }
    get value(): string { return this.attributes.get('value') ?? this.textContent; }
    set value(next: string) { this.attributes.set('value', String(next)); }
    get options(): MiniNode[] {
      const result: MiniNode[] = [];
      const walk = (node: MiniNode) => {
        for (const child of node.childNodes) {
          if (child.tagName === 'OPTION') result.push(child);
          walk(child);
        }
      };
      walk(this);
      return result;
    }
    getAttribute(name: string): string | null { return this.attributes.get(name) ?? null; }
    get nodeValue(): string | null { return this.nodeType === 3 ? this.text : null; }
    set nodeValue(value: string | null) { if (this.nodeType === 3) this.text = value ?? ''; }
    get textContent(): string {
      return this.nodeType === 3 ? this.text : this.childNodes.map((c) => c.textContent).join('');
    }
    set textContent(value: string) {
      this.childNodes = [];
      if (value) {
        const text = new MiniNode('#text', 3);
        text.text = value;
        text.parentNode = this;
        this.childNodes.push(text);
      }
    }
    get firstChild(): MiniNode | null { return this.childNodes[0] ?? null; }
    get lastChild(): MiniNode | null { return this.childNodes[this.childNodes.length - 1] ?? null; }
    get nextSibling(): MiniNode | null {
      if (!this.parentNode) return null;
      const i = this.parentNode.childNodes.indexOf(this);
      return this.parentNode.childNodes[i + 1] ?? null;
    }
    appendChild(child: MiniNode): MiniNode {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    removeChild(child: MiniNode): MiniNode {
      const i = this.childNodes.indexOf(child);
      if (i >= 0) this.childNodes.splice(i, 1);
      child.parentNode = null;
      return child;
    }
    insertBefore(child: MiniNode, ref: MiniNode | null): MiniNode {
      if (child.parentNode) child.parentNode.removeChild(child);
      const i = ref ? this.childNodes.indexOf(ref) : this.childNodes.length;
      child.parentNode = this;
      this.childNodes.splice(i < 0 ? this.childNodes.length : i, 0, child);
      return child;
    }
    setAttribute(name: string, value: string): void { this.attributes.set(name, String(value)); }
    setAttributeNS(_ns: string | null, name: string, value: string): void { this.setAttribute(name, value); }
    removeAttribute(name: string): void { this.attributes.delete(name); }
    removeAttributeNS(_ns: string | null, name: string): void { this.removeAttribute(name); }
    hasAttribute(name: string): boolean { return this.attributes.has(name); }
    addEventListener(type: string, fn: MiniListener): void {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(fn);
    }
    removeEventListener(type: string, fn: MiniListener): void { this.listeners.get(type)?.delete(fn); }
    dispatchEvent(event: { type: string; key?: string | null }): boolean {
      const evt = {
        bubbles: true,
        cancelable: true,
        defaultPrevented: false,
        timeStamp: Date.now(),
        ...event,
        target: this,
        currentTarget: this,
        preventDefault() { evt.defaultPrevented = true; },
        stopPropagation() {},
        persist() {},
        isDefaultPrevented: () => evt.defaultPrevented,
        isPropagationStopped: () => false,
      };
      let current: MiniNode | null = this;
      while (current) {
        for (const fn of [...(current.listeners.get(evt.type) ?? [])]) fn(evt);
        current = current.parentNode;
      }
      return true;
    }
  }

  class MiniDocument extends MiniNode {
    activeElement: MiniNode | null = null;
    defaultView: (Window & typeof globalThis) | null = null;
    constructor() {
      super('#document', 9);
      const html = new MiniNode('html');
      const body = new MiniNode('body');
      const head = new MiniNode('head');
      html.appendChild(head);
      html.appendChild(body);
      this.appendChild(html);
      this.body = body;
      this.documentElement = html;
      this.head = head;
    }
    body: MiniNode;
    documentElement: MiniNode;
    head: MiniNode;
    createElement(tag: string): MiniNode { const n = new MiniNode(tag); n.ownerDocument = this; return n; }
    createElementNS(ns: string, tag: string): MiniNode {
      const n = new MiniNode(tag);
      n.ownerDocument = this;
      n.namespaceURI = ns;
      return n;
    }
    createTextNode(text: string): MiniNode {
      const n = new MiniNode('#text', 3);
      n.ownerDocument = this;
      n.nodeValue = text;
      return n;
    }
    createComment(text: string): MiniNode {
      const n = new MiniNode('#comment', 8);
      n.ownerDocument = this;
      n.nodeValue = text;
      return n;
    }
  }

  function installMiniWindow(storage: StorageLike, initialHash: string, installGlobal = true) {
    const document = new MiniDocument();
    const listeners = new Map<string, Set<MiniListener>>();
    const location = { hash: initialHash, protocol: 'https:', host: 'pwa.example', origin: 'https://pwa.example' };
    const mockWindow = {
      document,
      location,
      localStorage: storage,
      navigator: { userAgent: 'node' },
      history: { replaceState: () => undefined },
      HTMLIFrameElement: class HTMLIFrameElement {},
      addEventListener(type: string, fn: MiniListener) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type)!.add(fn);
      },
      removeEventListener(type: string, fn: MiniListener) { listeners.get(type)?.delete(fn); },
      dispatchEvent(event: { type: string; key?: string | null }) {
        for (const fn of [...(listeners.get(event.type) ?? [])]) fn(event);
      },
    };
    document.defaultView = mockWindow as unknown as Window & typeof globalThis;
    const previous = installGlobal ? Object.getOwnPropertyDescriptor(globalThis, 'window') : undefined;
    const previousActEnv = (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT;
    if (installGlobal) Object.defineProperty(globalThis, 'window', { value: mockWindow, configurable: true, writable: true });
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    return {
      window: mockWindow,
      windowTarget: mockWindow as unknown as WindowLike,
      document,
      setHash(hash: string) { location.hash = hash; mockWindow.dispatchEvent({ type: 'hashchange' }); },
      emitStorage(key: string | null) { mockWindow.dispatchEvent({ type: 'storage', key }); },
      dispose() {
        if (installGlobal) {
          if (previous) Object.defineProperty(globalThis, 'window', previous);
          else delete (globalThis as { window?: unknown }).window;
        }
        (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = previousActEnv;
      },
    };
  }

  function findButtons(root: MiniNode, label: string): MiniNode[] {
    const result: MiniNode[] = [];
    const walk = (node: MiniNode) => {
      if (node.tagName === 'BUTTON' && node.textContent.includes(label)) result.push(node);
      for (const child of node.childNodes) walk(child);
    };
    walk(root);
    return result;
  }

  function clickButton(root: MiniNode, label: string) {
    const button = findButtons(root, label)[0];
    if (!button) throw new Error(`button not found: ${label}`);
    button.dispatchEvent({ type: 'click' });
  }

  function actAsync(fn: () => Promise<void>): Promise<void> {
    return React.act(async () => {
      await fn();
      await flushAsync();
    });
  }

  function mountApp(
    props: AppProps,
    initialHash: string,
    storage: StorageLike,
    existingWin?: ReturnType<typeof installMiniWindow>,
  ) {
    const win = existingWin ?? installMiniWindow(storage, initialHash);
    const container = win.document.createElement('div');
    win.document.body.appendChild(container);
    const root = createRoot(container as unknown as Element);
    return {
      win,
      container,
      render: async () => actAsync(async () => {
        root.render(createElement(App as React.FunctionComponent<AppProps>, props));
      }),
      dispose: async () => {
        await React.act(async () => { root.unmount(); });
        win.dispose();
      },
    };
  }

  function makeTwoHostStorage(): { storage: MemoryStorage; entryA: string; entryB: string } {
    const storage = createMemoryStorage();
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), { storage, nowMs: 2 });
    const entryA = book.hosts.find((e) => e.profile.hostId === 'host-a')!.id;
    const entryB = book.hosts.find((e) => e.profile.hostId === 'host-b')!.id;
    book = switchActiveHost(book, entryA, storage);
    return { storage, entryA, entryB };
  }

  const feeds = {
    defaultFeed: makeFeed('host-a', 'default', 1),
    projBFeed: makeFeed('host-b', 'proj-b', 2),
  };

  it('1. mounts production App on initial same-host deep link and keeps live generation on repeated same-scope hashchange', async () => {
    const { storage } = makeTwoHostStorage();
    const hostA = makeInboxTransport('host-a', feeds);
    const app = mountApp({
      transportFactory: () => hostA.transport,
      storage,
      locks: createSerialLockManager(),
    }, '#/hosts/host-a/approvals/help:17', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      expect(app.container.textContent).toContain('待办与审批（1）');
      expect(hostA.calls.some((c) => c.method === 'GET' && c.path === '/api/v1/mobile/feed')).toBe(true);
      const before = hostA.calls.length;
      await actAsync(async () => { app.win.setHash('#/hosts/host-a/approvals/help:17'); });
      expect(hostA.calls.slice(before).filter((c) => c.method === 'POST')).toEqual([]);
      expect(app.container.textContent).toContain('待办与审批（1）');
      clickButton(app.container, '批准');
      await actAsync(async () => undefined);
      expect(hostA.defaultInbox.get('help:17')).toBe('approved');
      expect(hostA.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    } finally {
      await app.dispose();
    }
  });

  it('2. cross-host + cross-project hashchange replaces transport, scopes GET/POST to proj-b, leaves default inbox untouched', async () => {
    const { storage } = makeTwoHostStorage();
    const hostA = makeInboxTransport('host-a', feeds);
    const hostB = makeInboxTransport('host-b', feeds);
    const app = mountApp({
      transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      storage,
      locks: createSerialLockManager(),
    }, '#/hosts/host-a/feed', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      expect(hostA.calls[0]).toMatchObject({ method: 'GET', path: '/api/v1/mobile/feed', options: undefined });
      await actAsync(async () => {
        app.win.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17');
      });
      await actAsync(async () => { hostB.emitStatus(ONLINE); });
      const getB = hostB.calls.find((c) => c.method === 'GET' && c.path === '/api/v1/mobile/feed');
      expect(getB?.options).toEqual({ query: { project: 'proj-b' } });
      expect(app.container.textContent).toContain('待办与审批（1）');
      clickButton(app.container, '批准');
      await actAsync(async () => undefined);
      const postB = hostB.calls.find((c) => c.method === 'POST' && c.path === '/api/v1/intents');
      expect(postB?.options?.query).toEqual({ project: 'proj-b' });
      expect(hostB.projBInbox.get('help:17')).toBe('approved');
      expect(hostB.defaultInbox.get('help:17')).toBe('open');
      expect(hostA.calls.filter((c) => c.method === 'POST')).toEqual([]);
      expect(hostA.defaultInbox.get('help:17')).toBe('open');
    } finally {
      await app.dispose();
    }
  });

  it('3a. cross-tab storage event preserves blocking ambiguity until the local user picks a host', async () => {
    const { storage, entryB } = makeTwoHostStorage();
    const hostA = makeInboxTransport('host-a', feeds);
    const hostB = makeInboxTransport('host-b', feeds);
    const app = mountApp({
      transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      storage,
      locks: createSerialLockManager(),
    }, '#/approvals/help:17', storage);
    try {
      await app.render();
      expect(app.container.textContent).toContain('检测到多个主机');
      expect(findButtons(app.container, '批准')).toEqual([]);
      // Another tab switches the active host and emits a host-book storage event.
      const reloaded = loadHostProfileBook(storage);
      saveHostProfileBook({ ...reloaded, revision: reloaded.revision + 1, activeId: entryB }, storage);
      await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
      expect(app.container.textContent).toContain('检测到多个主机');
      expect(findButtons(app.container, '批准')).toEqual([]);
      expect([...hostA.calls, ...hostB.calls].filter((c) => c.method === 'POST')).toEqual([]);
      clickButton(app.container, 'host-b · host-b');
      await actAsync(async () => undefined);
      await actAsync(async () => { hostB.emitStatus(ONLINE); });
      expect(app.container.textContent).not.toContain('检测到多个主机');
      clickButton(app.container, '批准');
      await actAsync(async () => undefined);
      expect([...hostA.calls, ...hostB.calls].filter((c) => c.method === 'POST')).toHaveLength(1);
    } finally {
      await app.dispose();
    }
  });

  it('3b. cross-tab storage event preserves explicit project scope and never falls back to default', async () => {
    const { storage, entryB } = makeTwoHostStorage();
    const hostA = makeInboxTransport('host-a', feeds);
    const hostB = makeInboxTransport('host-b', feeds);
    const app = mountApp({
      transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      storage,
      locks: createSerialLockManager(),
    }, '#/hosts/host-a/projects/proj-b/approvals/help:17', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      const getA = hostA.calls.find((c) => c.method === 'GET' && c.path === '/api/v1/mobile/feed');
      expect(getA?.options).toEqual({ query: { project: 'proj-b' } });
      const reloaded = loadHostProfileBook(storage);
      saveHostProfileBook({ ...reloaded, revision: reloaded.revision + 1, activeId: entryB }, storage);
      await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      clickButton(app.container, '批准');
      await actAsync(async () => undefined);
      expect(hostA.calls.every((c) => c.options?.query?.project === 'proj-b')).toBe(true);
      expect(hostA.projBInbox.get('help:17')).toBe('approved');
      expect(hostA.defaultInbox.get('help:17')).toBe('open');
      expect(hostB.calls).toEqual([]);
    } finally {
      await app.dispose();
    }
  });

  it('4. retained stale approval handler after host/project navigation dispatches zero POSTs and zero GETs', async () => {
    const { storage } = makeTwoHostStorage();
    const hostA = makeInboxTransport('host-a', feeds);
    const hostB = makeInboxTransport('host-b', {
      defaultFeed: feeds.defaultFeed,
      projBFeed: {
        ...feeds.projBFeed,
        pending_approvals: [makeItem({ id: 'help:17', title: 'proj-b 需要协助' })],
      },
    });
    const app = mountApp({
      transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      storage,
      locks: createSerialLockManager(),
    }, '#/hosts/host-a/approvals/help:17', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      const staleApprove = findButtons(app.container, '批准')[0]!;
      expect(staleApprove).toBeTruthy();
      await actAsync(async () => {
        app.win.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17');
      });
      await actAsync(async () => { hostB.emitStatus(ONLINE); });
      expect(app.container.textContent).toContain('proj-b 需要协助');
      const callsBefore = [...hostA.calls, ...hostB.calls].length;
      await actAsync(async () => { staleApprove.dispatchEvent({ type: 'click' }); });
      expect([...hostA.calls, ...hostB.calls].length).toBe(callsBefore);
      expect([...hostA.calls, ...hostB.calls].filter((c) => c.method === 'POST')).toEqual([]);
      expect(hostB.projBInbox.get('help:17')).toBe('open');
      expect(hostA.defaultInbox.get('help:17')).toBe('open');
      expect(app.container.textContent).toContain('proj-b 需要协助');
    } finally {
      await app.dispose();
    }
  });

  it('5. concurrent reset vs switch interleaving never overwrites cleared book with stale snapshot (REV-005)', async () => {
    const { storage, entryA } = makeTwoHostStorage();
    const stale = loadHostProfileBook(storage);
    const locks = createSerialLockManager();
    let queuedReset: Promise<HostProfileBook> | null = null;
    const switchAttempt = switchActiveHostLocked(stale, entryA, {
      storage,
      locks,
      beforePersistHook: async () => {
        // Authoritative reset landing inside the switch critical section before persist.
        clearHostProfileBook(storage);
        queuedReset = clearHostProfileBookLocked({ storage, locks });
      },
    });
    await expect(switchAttempt).rejects.toThrow(new HostBookStorageError('host_book_stale_revision'));
    expect(queuedReset).not.toBeNull();
    const cleared = await queuedReset!;
    expect(cleared.hosts).toEqual([]);
    expect(cleared.revision).toBe(stale.revision + 2);
    expect(loadHostProfileBook(storage)).toEqual(cleared);
    await expect(switchActiveHostLocked(stale, entryA, { storage, locks }))
      .rejects.toThrow(new HostBookStorageError('host_book_stale_revision'));
    expect(loadHostProfileBook(storage).hosts).toEqual([]);
  });

  it('6. two mounted tabs sync rotated identity after real executeResetDeviceKeys (REV-006)', async () => {
    const storage = createMemoryStorage();
    const locks = createSerialLockManager();
    const oldKeys = await loadOrCreateDeviceKeyPair(storage, locks);
    const app = mountApp({ storage, locks, transportFactory: () => makeInboxTransport('host-a', feeds).transport },
      '#/connect', storage);
    try {
      await app.render();
      expect(app.container.textContent).toContain(oldKeys.publicKey);
      const { nextKeys } = await executeResetDeviceKeys({ storage, locks });
      expect(nextKeys.publicKey).not.toBe(oldKeys.publicKey);
      await actAsync(async () => {
        app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
        app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
      });
      expect(app.container.textContent).toContain(nextKeys.publicKey);
      expect(app.container.textContent).not.toContain(oldKeys.publicKey);
      expect(loadHostProfileBook(storage).hosts).toEqual([]);
      await actAsync(async () => { clickButton(app.container, '添加主机'); });
      await actAsync(async () => { clickButton(app.container, '保存并连接'); });
      const saved = loadHostProfileBook(storage).hosts;
      expect(saved).toHaveLength(1);
      expect(saved[0]!.profile.clientPublicKey).toBe(nextKeys.publicKey);
      expect(saved[0]!.profile.clientPrivateKeyPkcs8).toBe(nextKeys.privateKeyPkcs8);
    } finally {
      await app.dispose();
    }
  });
});

describe('S3 R3->R4 mounted production App regressions', () => {
  type MiniListener = (event: { type: string; key?: string | null }) => void;

  class MiniNode {
    nodeType: number;
    nodeName: string;
    tagName: string;
    childNodes: MiniNode[] = [];
    parentNode: MiniNode | null = null;
    attributes = new Map<string, string>();
    style: Record<string, unknown> = {
      setProperty: (name: string, value: string) => { this.style[name] = value; },
      removeProperty: (name: string) => { delete this.style[name]; },
    };
    listeners = new Map<string, Set<MiniListener>>();
    ownerDocument: MiniDocument | null = null;
    namespaceURI: string | null = null;
    private text = '';
    constructor(nodeName: string, nodeType = 1) {
      this.nodeName = nodeName;
      this.tagName = nodeName.toUpperCase();
      this.nodeType = nodeType;
    }
    get value(): string { return this.attributes.get('value') ?? this.textContent; }
    set value(next: string) { this.attributes.set('value', String(next)); }
    get options(): MiniNode[] {
      const result: MiniNode[] = [];
      const walk = (node: MiniNode) => {
        for (const child of node.childNodes) {
          if (child.tagName === 'OPTION') result.push(child);
          walk(child);
        }
      };
      walk(this);
      return result;
    }
    getAttribute(name: string): string | null { return this.attributes.get(name) ?? null; }
    get nodeValue(): string | null { return this.nodeType === 3 ? this.text : null; }
    set nodeValue(value: string | null) { if (this.nodeType === 3) this.text = value ?? ''; }
    get textContent(): string {
      return this.nodeType === 3 ? this.text : this.childNodes.map((c) => c.textContent).join('');
    }
    set textContent(value: string) {
      this.childNodes = [];
      if (value) {
        const text = new MiniNode('#text', 3);
        text.text = value;
        text.parentNode = this;
        this.childNodes.push(text);
      }
    }
    get firstChild(): MiniNode | null { return this.childNodes[0] ?? null; }
    get lastChild(): MiniNode | null { return this.childNodes[this.childNodes.length - 1] ?? null; }
    get nextSibling(): MiniNode | null {
      if (!this.parentNode) return null;
      const i = this.parentNode.childNodes.indexOf(this);
      return this.parentNode.childNodes[i + 1] ?? null;
    }
    appendChild(child: MiniNode): MiniNode {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    removeChild(child: MiniNode): MiniNode {
      const i = this.childNodes.indexOf(child);
      if (i >= 0) this.childNodes.splice(i, 1);
      child.parentNode = null;
      return child;
    }
    insertBefore(child: MiniNode, ref: MiniNode | null): MiniNode {
      if (child.parentNode) child.parentNode.removeChild(child);
      const i = ref ? this.childNodes.indexOf(ref) : this.childNodes.length;
      child.parentNode = this;
      this.childNodes.splice(i < 0 ? this.childNodes.length : i, 0, child);
      return child;
    }
    setAttribute(name: string, value: string): void { this.attributes.set(name, String(value)); }
    setAttributeNS(_ns: string | null, name: string, value: string): void { this.setAttribute(name, value); }
    removeAttribute(name: string): void { this.attributes.delete(name); }
    removeAttributeNS(_ns: string | null, name: string): void { this.removeAttribute(name); }
    hasAttribute(name: string): boolean { return this.attributes.has(name); }
    addEventListener(type: string, fn: MiniListener): void {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(fn);
    }
    removeEventListener(type: string, fn: MiniListener): void { this.listeners.get(type)?.delete(fn); }
    dispatchEvent(event: { type: string; key?: string | null }): boolean {
      const evt = {
        bubbles: true,
        cancelable: true,
        defaultPrevented: false,
        timeStamp: Date.now(),
        ...event,
        target: this,
        currentTarget: this,
        preventDefault() { evt.defaultPrevented = true; },
        stopPropagation() {},
        persist() {},
        isDefaultPrevented: () => evt.defaultPrevented,
        isPropagationStopped: () => false,
      };
      let current: MiniNode | null = this;
      while (current) {
        for (const fn of [...(current.listeners.get(evt.type) ?? [])]) fn(evt);
        current = current.parentNode;
      }
      return true;
    }
  }

  class MiniDocument extends MiniNode {
    activeElement: MiniNode | null = null;
    defaultView: (Window & typeof globalThis) | null = null;
    constructor() {
      super('#document', 9);
      const html = new MiniNode('html');
      const body = new MiniNode('body');
      const head = new MiniNode('head');
      html.appendChild(head);
      html.appendChild(body);
      this.appendChild(html);
      this.body = body;
      this.documentElement = html;
      this.head = head;
    }
    body: MiniNode;
    documentElement: MiniNode;
    head: MiniNode;
    createElement(tag: string): MiniNode { const n = new MiniNode(tag); n.ownerDocument = this; return n; }
    createElementNS(ns: string, tag: string): MiniNode {
      const n = new MiniNode(tag);
      n.ownerDocument = this;
      n.namespaceURI = ns;
      return n;
    }
    createTextNode(text: string): MiniNode {
      const n = new MiniNode('#text', 3);
      n.ownerDocument = this;
      n.nodeValue = text;
      return n;
    }
    createComment(text: string): MiniNode {
      const n = new MiniNode('#comment', 8);
      n.ownerDocument = this;
      n.nodeValue = text;
      return n;
    }
  }

  function installMiniWindow(storage: StorageLike, initialHash: string, installGlobal = true) {
    const document = new MiniDocument();
    const listeners = new Map<string, Set<MiniListener>>();
    const location = { hash: initialHash, protocol: 'https:', host: 'pwa.example', origin: 'https://pwa.example', pathname: '/app/', search: '' };
    const mockWindow = {
      document,
      location,
      localStorage: storage,
      navigator: { userAgent: 'node' },
      history: { replaceState: () => undefined },
      HTMLIFrameElement: class HTMLIFrameElement {},
      addEventListener(type: string, fn: MiniListener) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type)!.add(fn);
      },
      removeEventListener(type: string, fn: MiniListener) { listeners.get(type)?.delete(fn); },
      dispatchEvent(event: { type: string; key?: string | null }) {
        for (const fn of [...(listeners.get(event.type) ?? [])]) fn(event);
      },
    };
    document.defaultView = mockWindow as unknown as Window & typeof globalThis;
    const previous = installGlobal ? Object.getOwnPropertyDescriptor(globalThis, 'window') : undefined;
    const previousActEnv = (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT;
    if (installGlobal) Object.defineProperty(globalThis, 'window', { value: mockWindow, configurable: true, writable: true });
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    return {
      window: mockWindow,
      windowTarget: mockWindow as unknown as WindowLike,
      document,
      setHash(hash: string) { location.hash = hash; mockWindow.dispatchEvent({ type: 'hashchange' }); },
      emitStorage(key: string | null) { mockWindow.dispatchEvent({ type: 'storage', key }); },
      dispose() {
        if (installGlobal) {
          if (previous) Object.defineProperty(globalThis, 'window', previous);
          else delete (globalThis as { window?: unknown }).window;
        }
        (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = previousActEnv;
      },
    };
  }

  function findButtons(root: MiniNode, label: string): MiniNode[] {
    const result: MiniNode[] = [];
    const walk = (node: MiniNode) => {
      if (node.tagName === 'BUTTON' && node.textContent.includes(label)) result.push(node);
      for (const child of node.childNodes) walk(child);
    };
    walk(root);
    return result;
  }

  function clickButton(root: MiniNode, label: string) {
    const button = findButtons(root, label)[0];
    if (!button) throw new Error(`button not found: ${label}`);
    button.dispatchEvent({ type: 'click' });
  }

  function actAsync(fn: () => Promise<void>): Promise<void> {
    return React.act(async () => {
      await fn();
      await flushAsync();
    });
  }

  function mountApp(
    props: AppProps,
    initialHash: string,
    storage: StorageLike,
    existingWin?: ReturnType<typeof installMiniWindow>,
  ) {
    const win = existingWin ?? installMiniWindow(storage, initialHash);
    const container = win.document.createElement('div');
    win.document.body.appendChild(container);
    const root = createRoot(container as unknown as Element);
    return {
      win,
      container,
      render: async () => actAsync(async () => {
        root.render(createElement(App as React.FunctionComponent<AppProps>, props));
      }),
      dispose: async () => {
        await React.act(async () => { root.unmount(); });
        win.dispose();
      },
    };
  }

  function makeTwoHostStorage(): { storage: MemoryStorage; entryA: string; entryB: string } {
    const storage = createMemoryStorage();
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), { storage, nowMs: 2 });
    const entryA = book.hosts.find((e) => e.profile.hostId === 'host-a')!.id;
    const entryB = book.hosts.find((e) => e.profile.hostId === 'host-b')!.id;
    book = switchActiveHost(book, entryA, storage);
    return { storage, entryA, entryB };
  }

  const feeds = {
    defaultFeed: makeFeed('host-a', 'default', 1),
    projBFeed: makeFeed('host-b', 'proj-b', 2),
  };

  const FEED_EVENT: RpcEventEnvelope = {
    schema: RPC_SCHEMA,
    kind: 'event',
    cursor_id: 'c-1',
    event_type: 'feed_updated',
    state_revision: 'r-1',
    payload: {},
  };

  it('1. delayed-ready relay transport performs zero premature GETs until genuine online (REV-001)', async () => {
    const { storage } = makeTwoHostStorage();
    const hostA = createControllableTransport('host-a', feeds);
    const app = mountApp({
      transportFactory: () => hostA.transport,
      storage,
      locks: createSerialLockManager(),
    }, '#/hosts/host-a/approvals/help:17', storage);
    try {
      await app.render();
      expect(hostA.ready).toBe(false);
      expect(hostA.attemptedRequests).toEqual([]);
      expect(app.container.textContent).not.toContain('待办与审批（1）');
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      expect(hostA.attemptedRequests).toEqual([
        { hostId: 'host-a', method: 'GET', path: '/api/v1/mobile/feed', options: undefined },
      ]);
      expect(app.container.textContent).toContain('待办与审批（1）');
      await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
      expect(hostA.attemptedRequests.filter((r) => r.method === 'GET')).toHaveLength(2);
    } finally {
      await app.dispose();
      expect(hostA.unsubscribeCount).toBeGreaterThanOrEqual(2);
      expect(hostA.closeCount).toBeGreaterThanOrEqual(1);
    }
  });

  it('2. repeated foreign activeId storage events stay pinned to host-a/proj-b (REV-002)', async () => {
    const { storage, entryB } = makeTwoHostStorage();
    const hostA = createControllableTransport('host-a', feeds);
    const hostB = createControllableTransport('host-b', feeds);
    const app = mountApp({
      transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      storage,
      locks: createSerialLockManager(),
    }, '#/hosts/host-a/projects/proj-b/approvals/help:17', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      expect(hostA.requests[0]?.options).toEqual({ query: { project: 'proj-b' } });
      for (let round = 0; round < 3; round += 1) {
        const reloaded = loadHostProfileBook(storage);
        saveHostProfileBook({ ...reloaded, revision: reloaded.revision + 1, activeId: entryB }, storage);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
      }
      expect(hostB.requests).toEqual([]);
      expect(hostB.statusListeners.size).toBe(0);
      clickButton(app.container, '批准');
      await actAsync(async () => undefined);
      const postA = hostA.requests.find((r) => r.method === 'POST' && r.path === '/api/v1/intents');
      expect(postA?.hostId).toBe('host-a');
      expect(postA?.options?.query).toEqual({ project: 'proj-b' });
      expect(hostA.projBInbox.get('help:17')).toBe('approved');
      expect(hostA.defaultInbox.get('help:17')).toBe('open');
      expect(hostB.defaultInbox.get('help:17')).toBe('open');
      expect(hostB.projBInbox.get('help:17')).toBe('open');
    } finally {
      await app.dispose();
    }
  });

  it('3. explicit deep-link with zero surviving candidates never falls back to host-b (REV-003)', async () => {
    const storage = createMemoryStorage();
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a1' }), { storage, nowMs: 1 });
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a2' }), { storage, nowMs: 2 });
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), { storage, nowMs: 3 });
    const entryA1 = book.hosts.find((h) => h.profile.hostPublicKey === 'pub-a1')!.id;
    const entryA2 = book.hosts.find((h) => h.profile.hostPublicKey === 'pub-a2')!.id;
    const entryB = book.hosts.find((h) => h.profile.hostId === 'host-b')!.id;
    book = switchActiveHost(book, entryA1, storage);
    const hostA1 = createControllableTransport('host-a', feeds);
    const hostA2 = createControllableTransport('host-a', feeds);
    const hostB = createControllableTransport('host-b', feeds);
    const transportFor = (profile: ConnectionProfile) => profile.hostPublicKey === 'pub-a1'
      ? hostA1.transport
      : profile.hostPublicKey === 'pub-a2' ? hostA2.transport : hostB.transport;
    let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
    const app = mountApp({
      transportFactory: transportFor,
      storage,
      locks: createSerialLockManager(),
      onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
    }, '#/hosts/host-a/projects/proj-b/approvals/help:17', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA1.emitStatus(ONLINE); });
      expect(app.container.textContent).toContain('pub-a1');
      expect(app.container.textContent).toContain('pub-a2');
      expect(app.container.textContent).not.toContain('host-b · host-b');
      const surviving = book.hosts.find((h) => h.id === entryB)!;
      const reloaded = loadHostProfileBook(storage);
      saveHostProfileBook({
        ...reloaded,
        revision: reloaded.revision + 1,
        activeId: entryB,
        hosts: [surviving],
      }, storage);
      await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
      expect(app.container.textContent).toContain('目标主机已移除，请重新选择或配对');
      expect(app.container.textContent).not.toContain('host-b · host-b');
      expect(findButtons(app.container, '批准')).toEqual([]);
      expect([entryA1, entryA2].some((id) => loadHostProfileBook(storage).hosts.some((h) => h.id === id))).toBe(false);
      const callsBefore = [...hostA1.requests, ...hostA2.requests, ...hostB.requests].length;
      await actAsync(async () => { await retained!(makeItem({ id: 'help:17' }), 'approve'); });
      expect([...hostA1.requests, ...hostA2.requests, ...hostB.requests].length).toBe(callsBefore);
      expect(hostB.requests).toEqual([]);
    } finally {
      await app.dispose();
    }
  });

  it('4. direct invocation of retained React approval callback during ambiguity (REV-004)', async () => {
    const { storage } = makeTwoHostStorage();
    const hostA = createControllableTransport('host-a', feeds);
    const hostB = createControllableTransport('host-b', feeds);
    let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
    const app = mountApp({
      transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      storage,
      locks: createSerialLockManager(),
      onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
    }, '#/hosts/host-a/approvals/help:17', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      expect(retained).not.toBeNull();
      const staleCallback = retained!;
      const callsBefore = [...hostA.requests, ...hostB.requests].length;
      await actAsync(async () => { app.win.setHash('#/approvals/help:17'); });
      expect(app.container.textContent).toContain('检测到多个主机');
      expect([...hostA.requests, ...hostB.requests].length).toBe(callsBefore);
      await actAsync(async () => { await staleCallback(makeItem({ id: 'help:17' }), 'approve'); });
      expect([...hostA.requests, ...hostB.requests].length).toBe(callsBefore);
      expect([...hostA.requests, ...hostB.requests].filter((r) => r.method === 'POST')).toEqual([]);
      expect(hostA.defaultInbox.get('help:17')).toBe('open');
      expect(hostB.defaultInbox.get('help:17')).toBe('open');
    } finally {
      await app.dispose();
    }
  });

  it('5. mounted hashchange switch cannot resurrect cleared book under lock interleaving (REV-005)', async () => {
    const { storage, entryA } = makeTwoHostStorage();
    const initialRevision = loadHostProfileBook(storage).revision;
    const held = createGatedLockManager();
    const hostA = createControllableTransport('host-a', feeds);
    const hostB = createControllableTransport('host-b', feeds);
    const app = mountApp({
      transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      storage,
      locks: held.locks,
    }, '#/hosts/host-a/feed', storage);
    try {
      await app.render();
      await actAsync(async () => { hostA.emitStatus(ONLINE); });
      held.hold();
      await actAsync(async () => {
        app.win.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17');
      });
      expect(loadHostProfileBook(storage).activeId).toBe(entryA);
      const resetPromise = executeResetDeviceKeys({ storage, locks: held.locks });
      await flushAsync();
      held.release();
      await resetPromise;
      const finalBook = loadHostProfileBook(storage);
      expect(finalBook.hosts).toEqual([]);
      expect(finalBook.activeId).toBeNull();
      expect(finalBook.revision).toBeGreaterThan(initialRevision);
    } finally {
      held.release();
      await app.dispose();
    }
  });

  it('6. two mounted Apps: synchronous identity teardown before delayed host-book clear (REV-006 + REV-007)', async () => {
    const storage = createMemoryStorage();
    const held = createGatedLockManager();
    const oldKeys = await loadOrCreateDeviceKeyPair(storage, held.locks);
    let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
    book = upsertHostProfile(book, makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), { storage, nowMs: 2 });
    const entryA = book.hosts.find((h) => h.profile.hostId === 'host-a')!.id;
    book = switchActiveHost(book, entryA, storage);
    const hostATabA = createControllableTransport('host-a', feeds);
    const hostATabB = createControllableTransport('host-a', feeds);
    let retainedB: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
    const winA = installMiniWindow(storage, '#/connect', false);
    const winB = installMiniWindow(storage, '#/hosts/host-a/approvals/help:17', false);
    const savedWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const savedActEnv = (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT;
    Object.defineProperty(globalThis, 'window', { value: winA.windowTarget, configurable: true, writable: true });
    const tabA = mountApp({
      storage, locks: held.locks, windowTarget: winA.windowTarget,
      transportFactory: () => hostATabA.transport,
    }, '#/connect', storage, winA);
    const tabB = mountApp({
      storage, locks: held.locks, windowTarget: winB.windowTarget,
      transportFactory: () => hostATabB.transport,
      onDecisionHandlerChange: (handler) => { if (handler) retainedB = handler; },
    }, '#/hosts/host-a/approvals/help:17', storage, winB);
    try {
      await tabA.render();
      await tabB.render();
      await actAsync(async () => { hostATabA.emitStatus(ONLINE); hostATabB.emitStatus(ONLINE); });
      expect(tabA.container.textContent).toContain(oldKeys.publicKey);
      expect(tabB.container.textContent).toContain('待办与审批（1）');
      const closeBefore = hostATabB.closeCount;
      const callsBefore = hostATabB.requests.length;
      held.hold();
      await actAsync(async () => { clickButton(tabA.container, '重置密钥'); });
      const rotated = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair;
      expect(rotated.publicKey).not.toBe(oldKeys.publicKey);
      expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
      await actAsync(async () => { winB.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY); });
      expect(hostATabB.closeCount).toBe(closeBefore + 1);
      expect(hostATabB.requests.length).toBe(callsBefore);
      expect(hostATabB.statusListeners.size).toBe(0);
      expect(tabB.container.textContent).toContain(rotated.publicKey);
      expect(tabB.container.textContent).not.toContain(oldKeys.publicKey);
      await actAsync(async () => { await retainedB!(makeItem({ id: 'help:17' }), 'approve'); });
      expect(hostATabB.requests.filter((r) => r.method === 'POST')).toEqual([]);
      expect(hostATabB.requests.length).toBe(callsBefore);
      held.release();
      await flushAsync();
      expect(loadHostProfileBook(storage).hosts).toEqual([]);
      await actAsync(async () => { winB.emitStorage(HOST_BOOK_STORAGE_KEY); });
      expect(loadHostProfileBook(storage).hosts).toEqual([]);
      await actAsync(async () => { clickButton(tabB.container, '添加主机'); });
      await actAsync(async () => { clickButton(tabB.container, '保存并连接'); });
      const saved = loadHostProfileBook(storage).hosts;
      expect(saved).toHaveLength(1);
      expect(saved[0]!.profile.clientPublicKey).toBe(rotated.publicKey);
      expect(saved[0]!.profile.clientPrivateKeyPkcs8).toBe(rotated.privateKeyPkcs8);
    } finally {
      held.release();
      await tabA.dispose();
      await tabB.dispose();
      if (savedWindow) Object.defineProperty(globalThis, 'window', savedWindow);
      else delete (globalThis as { window?: unknown }).window;
    }
  });

  describe('S3 R4->R5 audit remediation regressions', () => {
    const DEVICE_IDENTITY_LOCK_NAME = 'synodx-remote-device-identity';

    function shellAttr(root: MiniNode, name: string): string | null {
      let found: string | null = null;
      const walk = (node: MiniNode) => {
        const value = node.getAttribute(name);
        if (value !== null) found = value;
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return found;
    }

    function createNamedGatedLockManager() {
      const base = createSerialLockManager();
      const gates = new Map<string, Promise<void> | null>();
      const releases = new Map<string, (() => void) | null>();
      const requestedNames: string[] = [];
      const locks: LockManagerLike = {
        request<T>(name: string, callback: () => Promise<T>): Promise<T> {
          requestedNames.push(name);
          const gate = gates.get(name);
          if (gate) return base.request(name, async () => { await gate; return callback(); });
          return base.request(name, callback);
        },
      };
      const release = (name: string) => {
        const resolve = releases.get(name);
        releases.set(name, null);
        gates.set(name, null);
        resolve?.();
      };
      return {
        locks,
        requestedNames,
        hold(name: string) {
          const gate = new Promise<void>((resolve) => { releases.set(name, resolve); });
          gates.set(name, gate);
        },
        release,
        releaseAll() {
          for (const name of [...gates.keys()]) release(name);
        },
      };
    }

    function makeBoundTwoHostStorage(keys: ExportedX25519KeyPair) {
      const storage = createMemoryStorage();
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      const profileA = makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
      });
      const profileB = makeProfile({
        hostId: 'host-b', hostPublicKey: 'pub-b',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
      });
      book = upsertHostProfile(book, profileA, { storage, nowMs: 1 });
      book = upsertHostProfile(book, profileB, { storage, nowMs: 2 });
      const entryA = book.hosts.find((h) => h.profile.hostId === 'host-a')!.id;
      const entryB = book.hosts.find((h) => h.profile.hostId === 'host-b')!.id;
      book = switchActiveHost(book, entryA, storage);
      return { storage, entryA, entryB };
    }

    it('1. persistent missingHostId never falls back across repeated storage events or hashchange (REV-001)', async () => {
      const storage = createMemoryStorage();
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a1' }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a2' }), { storage, nowMs: 2 });
      book = upsertHostProfile(book, makeProfile({ hostId: 'host-b', hostPublicKey: 'pub-b' }), { storage, nowMs: 3 });
      const entryA1 = book.hosts.find((h) => h.profile.hostPublicKey === 'pub-a1')!.id;
      const entryB = book.hosts.find((h) => h.profile.hostId === 'host-b')!.id;
      book = switchActiveHost(book, entryA1, storage);
      const survivingB = book.hosts.find((h) => h.id === entryB)!;
      const hostA1 = createControllableTransport('host-a', feeds);
      const hostA2 = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      const factoryHosts: string[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        transportFactory: (profile) => {
          factoryHosts.push(profile.hostId);
          if (profile.hostPublicKey === 'pub-a1') return hostA1.transport;
          return profile.hostPublicKey === 'pub-a2' ? hostA2.transport : hostB.transport;
        },
        storage,
        locks: createSerialLockManager(),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA1.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(app.container.textContent).toContain('检测到多个主机');
        const captured = retained!;
        const reloaded = loadHostProfileBook(storage);
        saveHostProfileBook({
          ...reloaded, revision: reloaded.revision + 1, activeId: entryB, hosts: [survivingB],
        }, storage);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('host-a');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(findButtons(app.container, '批准')).toEqual([]);
        for (let round = 0; round < 3; round += 1) {
          const current = loadHostProfileBook(storage);
          saveHostProfileBook({ ...current, revision: current.revision + 1, activeId: entryB }, storage);
          await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        }
        expect(factoryHosts).not.toContain('host-b');
        expect(hostB.attemptedRequests).toEqual([]);
        expect(hostB.statusListeners.size).toBe(0);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        await actAsync(async () => { await captured(makeItem({ id: 'help:17' }), 'approve'); });
        expect([hostA1, hostA2, hostB]
          .flatMap((t) => t.attemptedRequests)
          .filter((r) => r.method === 'POST')).toEqual([]);

        await actAsync(async () => { app.win.setHash('#/hosts/nonexistent/approvals/help:1'); });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('nonexistent');
        expect(app.container.textContent).toContain('未找到目标主机：nonexistent');
        const afterHash = loadHostProfileBook(storage);
        saveHostProfileBook({ ...afterHash, revision: afterHash.revision + 1, activeId: entryB }, storage);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('nonexistent');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(hostB.attemptedRequests).toEqual([]);
        expect(hostB.statusListeners.size).toBe(0);
        await actAsync(async () => { await captured(makeItem({ id: 'help:17' }), 'approve'); });
        expect([hostA1, hostA2, hostB]
          .flatMap((t) => t.attemptedRequests)
          .filter((r) => r.method === 'POST')).toEqual([]);
      } finally {
        await app.dispose();
      }
    });

    it('2. pending switch blocks approval and superseded host-b navigation aborts before persist (REV-002)', async () => {
      const { storage, entryA } = makeTwoHostStorage();
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      const held = createGatedLockManager();
      const app = mountApp({
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
        storage,
        locks: held.locks,
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        expect(app.container.textContent).toContain('待办与审批（1）');
        held.hold();
        await actAsync(async () => {
          app.win.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17');
        });
        clickButton(app.container, '批准');
        await actAsync(async () => undefined);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostB.attemptedRequests).toEqual([]);
        expect(loadHostProfileBook(storage).activeId).toBe(entryA);

        await actAsync(async () => { app.win.setHash('#/hosts/host-a/approvals/help:17'); });
        held.release();
        await actAsync(async () => { await flushAsync(); });
        expect(loadHostProfileBook(storage).activeId).toBe(entryA);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
        expect(hostB.attemptedRequests).toEqual([]);
        expect(hostB.statusListeners.size).toBe(0);
        expect(app.container.getAttribute('data-active-entry-id')).not.toBe('');

        clickButton(app.container, '批准');
        await actAsync(async () => undefined);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(hostA.successfulRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostA.defaultInbox.get('help:17')).toBe('approved');
      } finally {
        held.release();
        await app.dispose();
      }
    });

    it('3. retained rev-1 callback after same-session rev-2 empty feed sends zero requests (REV-003)', async () => {
      const { storage } = makeTwoHostStorage();
      let feedRevision = 1;
      const hostA = createControllableTransport('host-a', {
        defaultFeed: feeds.defaultFeed,
        projBFeed: feeds.projBFeed,
        feedOverride: () => (feedRevision === 1
          ? makeFeed('host-a', 'default', 1)
          : { ...makeFeed('host-a', 'default', 2), pending_approvals: [] }),
      });
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        transportFactory: () => hostA.transport,
        storage,
        locks: createSerialLockManager(),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(app.container.textContent).toContain('待办与审批（1）');
        const retainedRev1 = retained!;
        const successfulBeforeRev2 = hostA.successfulRequests.length;
        feedRevision = 2;
        await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
        expect(app.container.textContent).toContain('待办与审批（0）');
        const attemptsAfterRev2 = hostA.attemptedRequests.length;
        const successfulAfterRev2 = hostA.successfulRequests.length;
        expect(successfulAfterRev2).toBeGreaterThan(successfulBeforeRev2);
        await actAsync(async () => { await retainedRev1(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostA.attemptedRequests.length).toBe(attemptsAfterRev2);
        expect(hostA.successfulRequests.length).toBe(successfulAfterRev2);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostA.defaultInbox.get('help:17')).toBe('open');
        expect(app.container.textContent).toContain('待办与审批（0）');
      } finally {
        await app.dispose();
      }
    });

    it('4. in-flight switch writer aborts before persist when identity teardown overlaps (SUP-001)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage, entryA } = makeBoundTwoHostStorage(oldKeys);
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
      const held = createGatedLockManager();
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
        storage,
        locks: held.locks,
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        const captured = retained!;
        held.hold();
        await actAsync(async () => { app.win.setHash('#/hosts/host-b/approvals/help:17'); });
        const writesBeforeTeardown = storage.writeLog.length;
        const rotated = await generateX25519KeyPair();
        storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(rotated));
        await actAsync(async () => { app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY); });
        expect(storage.writeLog.length).toBe(writesBeforeTeardown);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        held.release();
        await actAsync(async () => { await flushAsync(); });
        expect(storage.writeLog.length).toBe(writesBeforeTeardown);
        expect(loadHostProfileBook(storage).activeId).toBe(entryA);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        const requestedBefore = [hostA, hostB].flatMap((t) => t.attemptedRequests).length;
        await actAsync(async () => { await captured(makeItem({ id: 'help:17' }), 'approve'); });
        expect([hostA, hostB].flatMap((t) => t.attemptedRequests).length).toBe(requestedBefore);
        expect([hostA, hostB]
          .flatMap((t) => t.attemptedRequests)
          .filter((r) => r.method === 'POST')).toEqual([]);
      } finally {
        held.release();
        await app.dispose();
      }
    });

    it('5. two mounted Apps dispose transport at identity teardown entry and never resurrect retired keys (REV-004/005/007)', async () => {
      const held = createNamedGatedLockManager();
      const oldKeys = await loadOrCreateDeviceKeyPair(createMemoryStorage(), held.locks);
      const { storage, entryA } = makeBoundTwoHostStorage(oldKeys);
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
      const factoryCallsA: { hostId: string; clientPublicKey?: string; transport: ControllableTransport }[] = [];
      const factoryCallsB: { hostId: string; clientPublicKey?: string; transport: ControllableTransport }[] = [];
      const makeFactory = (list: typeof factoryCallsA) => (profile: ConnectionProfile) => {
        const next = createControllableTransport(profile.hostId, feeds);
        list.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey, transport: next.transport });
        return next.transport;
      };
      let retainedB: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const winA = installMiniWindow(storage, '#/connect', false);
      const winB = installMiniWindow(storage, '#/hosts/host-a/approvals/help:17', false);
      const savedWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      Object.defineProperty(globalThis, 'window', { value: winA.windowTarget, configurable: true, writable: true });
      const tabA = mountApp({
        storage, locks: held.locks, windowTarget: winA.windowTarget, transportFactory: makeFactory(factoryCallsA),
      }, '#/connect', storage, winA);
      const tabB = mountApp({
        storage, locks: held.locks, windowTarget: winB.windowTarget, transportFactory: makeFactory(factoryCallsB),
        onDecisionHandlerChange: (handler) => { if (handler) retainedB = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage, winB);
      try {
        await tabA.render();
        await tabB.render();
        await actAsync(async () => {
          factoryCallsA[0]!.transport.emitStatus(ONLINE);
          factoryCallsB[0]!.transport.emitStatus(ONLINE);
        });
        await actAsync(async () => undefined);
        expect(tabA.container.textContent).toContain(oldKeys.publicKey);
        expect(tabB.container.textContent).toContain('待办与审批（1）');
        const retainedBeforeReset = retainedB!;
        const oldTransportB = factoryCallsB[0]!.transport;
        const closeBefore = oldTransportB.closeCount;
        held.hold(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { clickButton(tabA.container, '重置密钥'); });
        const rotated = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair;
        expect(rotated.publicKey).not.toBe(oldKeys.publicKey);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
        held.hold(DEVICE_IDENTITY_LOCK_NAME);
        await actAsync(async () => { winB.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY); });
        expect(oldTransportB.closeCount).toBeGreaterThanOrEqual(closeBefore + 1);
        expect(tabB.container.textContent).not.toContain(rotated.publicKey);
        await actAsync(async () => { winB.setHash('#/hosts/host-a/approvals/help:17'); });
        expect(factoryCallsB.filter((c) => c.clientPublicKey === oldKeys.publicKey)).toHaveLength(1);
        expect(factoryCallsB).toHaveLength(1);
        const bAttemptsBefore = factoryCallsB
          .flatMap((c) => c.transport.attemptedRequests).length;
        await actAsync(async () => { await retainedBeforeReset(makeItem({ id: 'help:17' }), 'approve'); });
        expect(factoryCallsB.flatMap((c) => c.transport.attemptedRequests).length).toBe(bAttemptsBefore);
        expect(factoryCallsB
          .flatMap((c) => c.transport.attemptedRequests)
          .filter((r) => r.method === 'POST')).toEqual([]);
        held.release(DEVICE_IDENTITY_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); });
        expect(tabB.container.textContent).toContain(rotated.publicKey);
        expect(tabB.container.textContent).not.toContain(oldKeys.publicKey);
        held.release(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); });
        expect(loadHostProfileBook(storage).hosts).toEqual([]);
        await actAsync(async () => { winB.emitStorage(HOST_BOOK_STORAGE_KEY); });
        expect(loadHostProfileBook(storage).hosts).toEqual([]);
        await actAsync(async () => { clickButton(tabB.container, '添加主机'); });
        await actAsync(async () => { clickButton(tabB.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage).hosts;
        expect(saved).toHaveLength(1);
        expect(saved[0]!.profile.clientPublicKey).toBe(rotated.publicKey);
        expect(saved[0]!.profile.clientPrivateKeyPkcs8).toBe(rotated.privateKeyPkcs8);
        expect(loadHostProfileBook(storage).activeId).toBe(saved[0]!.id);
      } finally {
        held.releaseAll();
        await tabA.dispose();
        await tabB.dispose();
        if (savedWindow) Object.defineProperty(globalThis, 'window', savedWindow);
        else delete (globalThis as { window?: unknown }).window;
      }
    });

    it('5b. bootstrap reconciliation racing reset produces zero writes containing retired keys (SUP-001/REV-005)', async () => {
      const held = createNamedGatedLockManager();
      const storage = createMemoryStorage();
      const oldKeys = await loadOrCreateDeviceKeyPair(storage, held.locks);
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      const staleProfile = makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8, clientPublicKey: 'stale-pub',
      });
      book = upsertHostProfile(book, staleProfile, { storage, nowMs: 1 });
      const logStart = storage.writeLog.length;
      const hostA = createControllableTransport('host-a', feeds);
      const win = installMiniWindow(storage, '#/hosts/host-a/approvals/help:17', false);
      const savedWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      Object.defineProperty(globalThis, 'window', { value: win.windowTarget, configurable: true, writable: true });
      held.hold(HOST_BOOK_LOCK_NAME);
      const app = mountApp({
        storage, locks: held.locks, windowTarget: win.windowTarget, transportFactory: () => hostA.transport,
      }, '#/hosts/host-a/approvals/help:17', storage, win);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        for (let i = 0; i < 10 && !held.requestedNames.includes(HOST_BOOK_LOCK_NAME); i += 1) {
          await actAsync(async () => { await flushAsync(); });
        }
        expect(held.requestedNames).toContain(HOST_BOOK_LOCK_NAME);
        const rotated = await rotateDeviceKeyPair(storage, held.locks);
        expect(rotated.publicKey).not.toBe(oldKeys.publicKey);
        await actAsync(async () => { win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY); });
        held.release(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); });
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);
        expect(loadHostProfileBook(storage).hosts[0]!.profile.clientPublicKey).toBe('stale-pub');
        await clearHostProfileBookLocked({ storage, locks: held.locks });
        await actAsync(async () => { win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        const raceWrites = storage.writeLog.slice(logStart);
        const retiredWrites = raceWrites.filter((entry) =>
          entry.value.includes(oldKeys.publicKey) || entry.value.includes(oldKeys.privateKeyPkcs8));
        expect(retiredWrites).toEqual([]);
        expect(raceWrites.some((entry) => entry.key === DEVICE_KEYPAIR_STORAGE_KEY)).toBe(true);
        expect(raceWrites.some((entry) => entry.key === HOST_BOOK_STORAGE_KEY)).toBe(true);
      } finally {
        held.releaseAll();
        await app.dispose();
        if (savedWindow) Object.defineProperty(globalThis, 'window', savedWindow);
        else delete (globalThis as { window?: unknown }).window;
      }
    });

    it('6a. local reset failure before rotation preserves keys and recovers fresh session/feed/approval (REV-006)', async () => {
      const hostStorage = createMemoryStorage();
      const locks = createSerialLockManager();
      const oldKeys = await loadOrCreateDeviceKeyPair(hostStorage, locks);
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
      }), { storage: hostStorage, nowMs: 1 });
      let failDeviceWrite = false;
      const storage = {
        map: hostStorage.map,
        writeLog: hostStorage.writeLog,
        getItem: (key: string) => hostStorage.getItem(key),
        setItem: (key: string, value: string) => {
          if (failDeviceWrite && key === DEVICE_KEYPAIR_STORAGE_KEY) throw new Error('device_identity_write_failed');
          hostStorage.setItem(key, value);
        },
        removeItem: (key: string) => hostStorage.removeItem(key),
      };
      const transports: ReturnType<typeof createControllableTransport>[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        transportFactory: (profile) => {
          const next = createControllableTransport(profile.hostId, feeds);
          transports.push(next);
          return next.transport;
        },
        storage,
        locks,
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { transports[0]!.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(transports[0]!.defaultInbox.get('help:17')).toBe('open');
        const capturedOld = retained!;
        await actAsync(async () => { clickButton(app.container, '连接'); });
        expect(findButtons(app.container, '重置密钥')).toHaveLength(1);
        const oldTransport = transports[0]!.transport;
        const closeBefore = oldTransport.closeCount;
        failDeviceWrite = true;
        await actAsync(async () => { clickButton(app.container, '重置密钥'); });
        expect(app.container.textContent).toContain('重置密钥失败，已保留原配置');
        expect(JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!)).toEqual(oldKeys);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);
        expect(oldTransport.closeCount).toBeGreaterThanOrEqual(closeBefore + 1);
        expect(transports.length).toBeGreaterThanOrEqual(2);
        const fresh = transports[transports.length - 1]!;
        expect(fresh.transport).not.toBe(oldTransport);
        const beforeFreshOnline = fresh.attemptedRequests.length;
        expect(beforeFreshOnline).toBe(0);
        await actAsync(async () => { await capturedOld(makeItem({ id: 'help:17' }), 'approve'); });
        expect(fresh.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        await actAsync(async () => { fresh.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(fresh.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);
        expect(app.container.textContent).toContain('重置密钥失败，已保留原配置');
        await actAsync(async () => { clickButton(app.container, '审批'); });
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(fresh.successfulRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(fresh.defaultInbox.get('help:17')).toBe('approved');
      } finally {
        await app.dispose();
      }
    });

    it('6b. local reset failure after rotation detaches profile and keeps approvals blocked (REV-006)', async () => {
      const hostStorage = createMemoryStorage();
      const locks = createSerialLockManager();
      const oldKeys = await loadOrCreateDeviceKeyPair(hostStorage, locks);
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
      }), { storage: hostStorage, nowMs: 1 });
      let failHostBookWrite = false;
      const storage = {
        map: hostStorage.map,
        writeLog: hostStorage.writeLog,
        getItem: (key: string) => hostStorage.getItem(key),
        setItem: (key: string, value: string) => {
          if (failHostBookWrite && key === HOST_BOOK_STORAGE_KEY) throw new Error('host_book_storage_write_failed');
          hostStorage.setItem(key, value);
        },
        removeItem: (key: string) => hostStorage.removeItem(key),
      };
      const transports: ReturnType<typeof createControllableTransport>[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        transportFactory: (profile) => {
          const next = createControllableTransport(profile.hostId, feeds);
          transports.push(next);
          return next.transport;
        },
        storage,
        locks,
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { transports[0]!.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        const captured = retained!;
        await actAsync(async () => { clickButton(app.container, '连接'); });
        const oldTransport = transports[0]!.transport;
        const closeBefore = oldTransport.closeCount;
        failHostBookWrite = true;
        await actAsync(async () => { clickButton(app.container, '重置密钥'); });
        const rotated = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair;
        expect(rotated.publicKey).not.toBe(oldKeys.publicKey);
        expect(oldTransport.closeCount).toBeGreaterThanOrEqual(closeBefore + 1);
        expect(transports).toHaveLength(1);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(app.container.textContent).toContain('暂无已保存主机');
        expect(app.container.textContent).toContain(rotated.publicKey);
        const requestedBefore = transports.flatMap((t) => t.attemptedRequests).length;
        await actAsync(async () => { await captured(makeItem({ id: 'help:17' }), 'approve'); });
        expect(transports.flatMap((t) => t.attemptedRequests).length).toBe(requestedBefore);
        expect(transports.flatMap((t) => t.attemptedRequests).filter((r) => r.method === 'POST')).toEqual([]);
        expect(transports[0]!.defaultInbox.get('help:17')).toBe('open');
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);
      } finally {
        await app.dispose();
      }
    });
  });

  describe('S3 R5->R6 final convergence regressions', () => {
    const DEVICE_IDENTITY_LOCK_NAME = 'synodx-remote-device-identity';

    function shellAttr(root: MiniNode, name: string): string | null {
      let found: string | null = null;
      const walk = (node: MiniNode) => {
        const value = node.getAttribute(name);
        if (value !== null) found = value;
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return found;
    }

    function findInputByPlaceholder(root: MiniNode, placeholder: string): MiniNode | null {
      let found: MiniNode | null = null;
      const walk = (node: MiniNode) => {
        if (node.tagName === 'INPUT' && node.getAttribute('placeholder') === placeholder) found = node;
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return found;
    }

    function clickRemoveForHost(root: MiniNode, hostId: string) {
      const button = findButtons(root, '移除').find((node) => node.parentNode?.textContent.includes(hostId));
      if (!button) throw new Error(`remove button not found for ${hostId}`);
      button.dispatchEvent({ type: 'click' });
    }

    function makeBoundTwoHostStorage(keys: ExportedX25519KeyPair) {
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-b', hostPublicKey: 'pub-b',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
      }), { storage, nowMs: 2 });
      const entryA = book.hosts.find((h) => h.profile.hostId === 'host-a')!.id;
      const entryB = book.hosts.find((h) => h.profile.hostId === 'host-b')!.id;
      book = switchActiveHost(book, entryA, storage);
      return { storage, entryA, entryB };
    }

    function createToggleStorage(inner: MemoryStorage) {
      const flags = { failDeviceWrite: false, failHostBookWrite: false };
      const storage: StorageLike = {
        getItem: (key: string) => inner.getItem(key),
        setItem: (key: string, value: string) => {
          if (flags.failDeviceWrite && key === DEVICE_KEYPAIR_STORAGE_KEY) {
            throw new Error('device_identity_write_failed');
          }
          if (flags.failHostBookWrite && key === HOST_BOOK_STORAGE_KEY) {
            throw new Error('host_book_storage_write_failed');
          }
          inner.setItem(key, value);
        },
        removeItem: (key: string) => inner.removeItem(key),
      };
      return { storage, flags };
    }

    function createInspectableGatedLockManager() {
      const base = createSerialLockManager();
      const gates = new Map<string, Promise<void> | null>();
      const releases = new Map<string, (() => void) | null>();
      const requestedNames: string[] = [];
      let hook: ((name: string) => void) | null = null;
      const locks: LockManagerLike = {
        request<T>(name: string, callback: () => Promise<T>): Promise<T> {
          requestedNames.push(name);
          hook?.(name);
          const gate = gates.get(name);
          if (gate) return base.request(name, async () => { await gate; return callback(); });
          return base.request(name, callback);
        },
      };
      const hold = (name: string) => {
        const gate = new Promise<void>((resolve) => { releases.set(name, resolve); });
        gates.set(name, gate);
      };
      const release = (name: string) => {
        const resolve = releases.get(name);
        releases.set(name, null);
        gates.set(name, null);
        resolve?.();
      };
      return {
        locks,
        requestedNames,
        setHook(next: ((name: string) => void) | null) { hook = next; },
        hold,
        release,
        releaseAll() {
          for (const name of [...gates.keys()]) release(name);
        },
      };
    }

    it('0. keyStore pendingHostBookClear is atomic, validated, default-storage aware, and expected-key scoped', async () => {
      const storage = createMemoryStorage();
      const locks = createSerialLockManager();
      expect(isHostBookClearPending(storage)).toBe(false);
      expect(readPersistedDeviceKeyPair(storage)).toBeNull();

      const keys = await resetDeviceKeyPair(storage, locks, { pendingHostBookClear: true });
      expect(isHostBookClearPending(storage)).toBe(true);
      expect(JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!)).toEqual({
        ...keys, pendingHostBookClear: true,
      });
      expect(readPersistedDeviceKeyPair(storage)).toEqual(keys);
      await markHostBookClearComplete('wrong-public-key', storage, locks);
      expect(isHostBookClearPending(storage)).toBe(true);
      await markHostBookClearComplete(keys.publicKey, storage, locks);
      expect(isHostBookClearPending(storage)).toBe(false);
      expect(JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!)).toEqual(keys);

      const win = installMiniWindow(storage, '#/connect');
      try {
        storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify({ ...keys, pendingHostBookClear: true }));
        expect(isHostBookClearPending()).toBe(true);
        expect(readPersistedDeviceKeyPair()).toEqual(keys);
      } finally {
        win.dispose();
      }
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, '{corrupt');
      expect(isHostBookClearPending(storage)).toBe(true);
      expect(readPersistedDeviceKeyPair(storage)).toBeNull();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify({ ...keys, pendingHostBookClear: false }));
      expect(isHostBookClearPending(storage)).toBe(false);
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      expect(isHostBookClearPending(storage)).toBe(false);
    });

    it('2a. two Apps Order A: identity reload completes before host-book clear (synchronous teardown hook + writeLog)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage } = makeBoundTwoHostStorage(oldKeys);
      const logStart = storage.writeLog.length;
      const held = createInspectableGatedLockManager();
      const hostATabA = createControllableTransport('host-a', feeds);
      const hostATabB = createControllableTransport('host-a', feeds);
      const factoryCallsB: { hostId: string; clientPublicKey?: string }[] = [];
      const winA = installMiniWindow(storage, '#/connect', false);
      const winB = installMiniWindow(storage, '#/hosts/host-a/approvals/help:17', false);
      const savedWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      Object.defineProperty(globalThis, 'window', { value: winA.windowTarget, configurable: true, writable: true });
      const tabA = mountApp({
        storage, locks: held.locks, windowTarget: winA.windowTarget,
        transportFactory: () => hostATabA.transport,
      }, '#/connect', storage, winA);
      const tabB = mountApp({
        storage, locks: held.locks, windowTarget: winB.windowTarget,
        transportFactory: (profile) => {
          factoryCallsB.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return hostATabB.transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage, winB);
      try {
        await tabA.render();
        await tabB.render();
        await actAsync(async () => { hostATabA.emitStatus(ONLINE); hostATabB.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(tabA.container.textContent).toContain(oldKeys.publicKey);
        expect(tabB.container.textContent).toContain('待办与审批（1）');
        expect(hostATabB.statusListeners.size).toBe(1);
        expect(hostATabB.eventListeners.size).toBe(1);
        const closeBefore = hostATabB.closeCount;

        held.hold(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { clickButton(tabA.container, '重置密钥'); });
        const rotatedRaw = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair & { pendingHostBookClear?: boolean };
        expect(rotatedRaw.publicKey).not.toBe(oldKeys.publicKey);
        expect(rotatedRaw.pendingHostBookClear).toBe(true);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);

        const reloadEntrySnapshots: { closeCount: number; statusListeners: number; eventListeners: number }[] = [];
        let observeIdentity = false;
        held.setHook((name) => {
          if (!observeIdentity || name !== DEVICE_IDENTITY_LOCK_NAME) return;
          reloadEntrySnapshots.push({
            closeCount: hostATabB.closeCount,
            statusListeners: hostATabB.statusListeners.size,
            eventListeners: hostATabB.eventListeners.size,
          });
        });
        held.hold(DEVICE_IDENTITY_LOCK_NAME);
        observeIdentity = true;
        await actAsync(async () => {
          winB.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          expect(reloadEntrySnapshots).toHaveLength(1);
          expect(reloadEntrySnapshots[0]!.closeCount).toBe(closeBefore + 1);
          expect(reloadEntrySnapshots[0]!.statusListeners).toBe(0);
          expect(reloadEntrySnapshots[0]!.eventListeners).toBe(0);
        });
        observeIdentity = false;
        expect(tabB.container.textContent).not.toContain(rotatedRaw.publicKey);

        held.release(DEVICE_IDENTITY_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); });
        expect(tabB.container.textContent).toContain(rotatedRaw.publicKey);
        expect(tabB.container.textContent).not.toContain(oldKeys.publicKey);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
        expect(isHostBookClearPending(storage)).toBe(true);

        held.release(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); });
        expect(loadHostProfileBook(storage).hosts).toEqual([]);
        expect(isHostBookClearPending(storage)).toBe(false);
        await actAsync(async () => { winB.emitStorage(HOST_BOOK_STORAGE_KEY); });
        await actAsync(async () => { clickButton(tabB.container, '添加主机'); });
        await actAsync(async () => { clickButton(tabB.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage).hosts;
        expect(saved).toHaveLength(1);
        expect(saved[0]!.profile.clientPublicKey).toBe(rotatedRaw.publicKey);
        expect(saved[0]!.profile.clientPrivateKeyPkcs8).toBe(rotatedRaw.privateKeyPkcs8);
        expect(factoryCallsB.filter((call) => call.clientPublicKey === oldKeys.publicKey)).toHaveLength(1);
        const operationWrites = storage.writeLog.slice(logStart);
        expect(operationWrites.some((entry) => (
          entry.value.includes(oldKeys.publicKey) || entry.value.includes(oldKeys.privateKeyPkcs8)
        ))).toBe(false);
        const keyWrites = operationWrites.filter((entry) => entry.key === DEVICE_KEYPAIR_STORAGE_KEY);
        expect(keyWrites.length).toBeGreaterThanOrEqual(2);
        expect(JSON.parse(keyWrites[0]!.value).pendingHostBookClear).toBe(true);
        expect(JSON.parse(keyWrites[keyWrites.length - 1]!.value).pendingHostBookClear).toBeUndefined();
      } finally {
        held.releaseAll();
        await tabA.dispose();
        await tabB.dispose();
        if (savedWindow) Object.defineProperty(globalThis, 'window', savedWindow);
        else delete (globalThis as { window?: unknown }).window;
      }
    });

    it('2b. two Apps Order B: host-book clear completes before identity reload; Save rejected while reload pending (REV-001)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage } = makeBoundTwoHostStorage(oldKeys);
      const logStart = storage.writeLog.length;
      const held = createInspectableGatedLockManager();
      const hostATabA = createControllableTransport('host-a', feeds);
      const hostATabB = createControllableTransport('host-a', feeds);
      const factoryCallsB: { hostId: string; clientPublicKey?: string }[] = [];
      const winA = installMiniWindow(storage, '#/connect', false);
      const winB = installMiniWindow(storage, '#/hosts/host-a/approvals/help:17', false);
      const savedWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      Object.defineProperty(globalThis, 'window', { value: winA.windowTarget, configurable: true, writable: true });
      const tabA = mountApp({
        storage, locks: held.locks, windowTarget: winA.windowTarget,
        transportFactory: () => hostATabA.transport,
      }, '#/connect', storage, winA);
      const tabB = mountApp({
        storage, locks: held.locks, windowTarget: winB.windowTarget,
        transportFactory: (profile) => {
          factoryCallsB.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return hostATabB.transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage, winB);
      try {
        await tabA.render();
        await tabB.render();
        await actAsync(async () => { hostATabA.emitStatus(ONLINE); hostATabB.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(tabB.container.textContent).toContain('待办与审批（1）');
        const closeBefore = hostATabB.closeCount;

        held.hold(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { clickButton(tabA.container, '重置密钥'); });
        const rotatedRaw = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair & { pendingHostBookClear?: boolean };
        expect(rotatedRaw.publicKey).not.toBe(oldKeys.publicKey);
        expect(rotatedRaw.pendingHostBookClear).toBe(true);

        const reloadEntrySnapshots: { closeCount: number; statusListeners: number; eventListeners: number }[] = [];
        let observeIdentity = false;
        held.setHook((name) => {
          if (!observeIdentity || name !== DEVICE_IDENTITY_LOCK_NAME) return;
          reloadEntrySnapshots.push({
            closeCount: hostATabB.closeCount,
            statusListeners: hostATabB.statusListeners.size,
            eventListeners: hostATabB.eventListeners.size,
          });
        });
        held.hold(DEVICE_IDENTITY_LOCK_NAME);
        observeIdentity = true;
        await actAsync(async () => {
          winB.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          expect(reloadEntrySnapshots).toHaveLength(1);
          expect(reloadEntrySnapshots[0]!.closeCount).toBe(closeBefore + 1);
          expect(reloadEntrySnapshots[0]!.statusListeners).toBe(0);
          expect(reloadEntrySnapshots[0]!.eventListeners).toBe(0);
        });
        observeIdentity = false;
        expect(shellAttr(tabB.container, 'data-active-entry-id')).toBe('');
        expect(tabB.container.textContent).not.toContain(rotatedRaw.publicKey);

        held.release(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); });
        expect(loadHostProfileBook(storage).hosts).toEqual([]);
        expect(isHostBookClearPending(storage)).toBe(true);
        await actAsync(async () => {
          winB.emitStorage(HOST_BOOK_STORAGE_KEY);
          await flushAsync();
        });
        expect(shellAttr(tabB.container, 'data-active-entry-id')).toBe('');

        const writesBeforeSave = storage.writeLog.length;
        await actAsync(async () => { clickButton(tabB.container, '保存并连接'); });
        expect(storage.writeLog.length).toBe(writesBeforeSave);
        expect(loadHostProfileBook(storage).hosts).toEqual([]);
        expect(factoryCallsB.filter((call) => call.clientPublicKey === oldKeys.publicKey)).toHaveLength(1);
        const writesWhilePending = storage.writeLog.slice(logStart);
        expect(writesWhilePending.some((entry) => (
          entry.value.includes(oldKeys.publicKey) || entry.value.includes(oldKeys.privateKeyPkcs8)
        ))).toBe(false);

        held.release(DEVICE_IDENTITY_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); await flushAsync(); });
        expect(isHostBookClearPending(storage)).toBe(false);
        expect(tabB.container.textContent).toContain(rotatedRaw.publicKey);
        expect(tabB.container.textContent).not.toContain(oldKeys.publicKey);
        await actAsync(async () => { clickButton(tabB.container, '添加主机'); });
        await actAsync(async () => { clickButton(tabB.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage).hosts;
        expect(saved).toHaveLength(1);
        expect(saved[0]!.profile.clientPublicKey).toBe(rotatedRaw.publicKey);
        expect(saved[0]!.profile.clientPrivateKeyPkcs8).toBe(rotatedRaw.privateKeyPkcs8);
        expect(factoryCallsB.filter((call) => call.clientPublicKey === oldKeys.publicKey)).toHaveLength(1);
        const operationWrites = storage.writeLog.slice(logStart);
        expect(operationWrites.some((entry) => (
          entry.value.includes(oldKeys.publicKey) || entry.value.includes(oldKeys.privateKeyPkcs8)
        ))).toBe(false);
      } finally {
        held.releaseAll();
        await tabA.dispose();
        await tabB.dispose();
        if (savedWindow) Object.defineProperty(globalThis, 'window', savedWindow);
        else delete (globalThis as { window?: unknown }).window;
      }
    });

    it('3. post-rotation host-book clear failure survives remount with zero retired transports/approvals (REV-002)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage: inner } = makeBoundTwoHostStorage(oldKeys);
      const { storage, flags } = createToggleStorage(inner);
      const locks = createSerialLockManager();
      const transports1: ReturnType<typeof createControllableTransport>[] = [];
      flags.failHostBookWrite = true;
      let rotatedRaw: ExportedX25519KeyPair & { pendingHostBookClear?: boolean };
      const app1 = mountApp({
        storage, locks,
        transportFactory: (profile) => {
          const next = createControllableTransport(profile.hostId, feeds);
          transports1.push(next);
          return next.transport;
        },
      }, '#/connect', storage);
      try {
        await app1.render();
        await actAsync(async () => undefined);
        await actAsync(async () => { clickButton(app1.container, '重置密钥'); });
        rotatedRaw = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair & { pendingHostBookClear?: boolean };
        expect(rotatedRaw.publicKey).not.toBe(oldKeys.publicKey);
        expect(rotatedRaw.pendingHostBookClear).toBe(true);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
        expect(transports1).toHaveLength(1);
        expect(shellAttr(app1.container, 'data-active-entry-id')).toBe('');
      } finally {
        await app1.dispose();
      }

      const factoryCalls2: { hostId: string; clientPublicKey?: string }[] = [];
      let retained2: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app2 = mountApp({
        storage, locks,
        transportFactory: (profile) => {
          factoryCalls2.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return createControllableTransport(profile.hostId, feeds).transport;
        },
        onDecisionHandlerChange: (handler) => { if (handler) retained2 = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app2.render();
        await actAsync(async () => { await flushAsync(); });
        expect(factoryCalls2).toEqual([]);
        expect(shellAttr(app2.container, 'data-active-entry-id')).toBe('');
        expect(isHostBookClearPending(storage)).toBe(true);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
        expect(findButtons(app2.container, '批准')).toEqual([]);
        await actAsync(async () => { await retained2?.(makeItem({ id: 'help:17' }), 'approve'); });
        expect(factoryCalls2).toEqual([]);
      } finally {
        await app2.dispose();
      }

      flags.failHostBookWrite = false;
      const factoryCalls3: { hostId: string; clientPublicKey?: string }[] = [];
      const app3 = mountApp({
        storage, locks,
        transportFactory: (profile) => {
          factoryCalls3.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return createControllableTransport(profile.hostId, feeds).transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app3.render();
        await actAsync(async () => { await flushAsync(); });
        expect(isHostBookClearPending(storage)).toBe(false);
        expect(loadHostProfileBook(storage).hosts).toEqual([]);
        expect(factoryCalls3).toEqual([]);
        await actAsync(async () => { clickButton(app3.container, '添加主机'); });
        await actAsync(async () => { clickButton(app3.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage).hosts;
        expect(saved).toHaveLength(1);
        expect(saved[0]!.profile.clientPublicKey).toBe(rotatedRaw.publicKey);
        expect(saved[0]!.profile.clientPrivateKeyPkcs8).toBe(rotatedRaw.privateKeyPkcs8);
        expect(factoryCalls3.filter((call) => call.clientPublicKey === oldKeys.publicKey)).toEqual([]);
      } finally {
        await app3.dispose();
      }
    });

    it('4. pending navigation blocks across storage event and switch write failure; same-host project switch blocks synchronous approval (REV-003)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage: inner, entryA } = makeBoundTwoHostStorage(oldKeys);
      const { storage, flags } = createToggleStorage(inner);
      const locks = createInspectableGatedLockManager();
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(app.container.textContent).toContain('待办与审批（1）');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);

        locks.hold(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => {
          app.win.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17');
        });
        saveHostProfileBook({ ...loadHostProfileBook(storage) }, storage);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
        expect(hostB.attemptedRequests).toEqual([]);
        clickButton(app.container, '批准');
        await actAsync(async () => undefined);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);

        flags.failHostBookWrite = true;
        locks.release(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); });
        expect(loadHostProfileBook(storage).activeId).toBe(entryA);
        expect(app.container.textContent).toContain('切换主机失败：本地存储不可用');
        clickButton(app.container, '批准');
        await actAsync(async () => undefined);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostB.attemptedRequests).toEqual([]);

        flags.failHostBookWrite = false;
        await actAsync(async () => { app.win.setHash('#/hosts/host-a/approvals/help:17'); });
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
        expect(retained).not.toBeNull();
        const captured = retained!;
        let decisionPromise: Promise<void> | null = null;
        await actAsync(async () => {
          app.win.setHash('#/hosts/host-a/projects/proj-b/approvals/help:17');
          decisionPromise = captured(makeItem({ id: 'help:17' }), 'approve');
          await decisionPromise;
        });
        expect(decisionPromise).not.toBeNull();
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST' && r.options?.query?.project === undefined)).toEqual([]);
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });

    it('5. delayed bootstrap + newer missing-host navigation never reconciles or activates stale host-a (REV-004)', async () => {
      const held = createInspectableGatedLockManager();
      const oldKeys = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8, clientPublicKey: 'stale-pub',
      }), { storage, nowMs: 1 });
      const logStart = storage.writeLog.length;
      const hostA = createControllableTransport('host-a', feeds);
      const factoryCalls: { hostId: string; clientPublicKey?: string }[] = [];
      const win = installMiniWindow(storage, '#/hosts/host-a/approvals/help:17', false);
      const savedWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      Object.defineProperty(globalThis, 'window', { value: win.windowTarget, configurable: true, writable: true });
      held.hold(DEVICE_IDENTITY_LOCK_NAME);
      const app = mountApp({
        storage, locks: held.locks, windowTarget: win.windowTarget,
        transportFactory: (profile) => {
          factoryCalls.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return hostA.transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage, win);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(factoryCalls).toHaveLength(1);
        expect(factoryCalls[0]!.clientPublicKey).toBe('stale-pub');

        await actAsync(async () => {
          win.setHash('#/hosts/absent/approvals/help:17');
        });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('absent');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');

        held.release(DEVICE_IDENTITY_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); await flushAsync(); });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('absent');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(app.container.textContent).toContain('未找到目标主机：absent');
        expect(loadHostProfileBook(storage).hosts[0]!.profile.clientPublicKey).toBe('stale-pub');
        expect(factoryCalls).toHaveLength(1);
        expect(factoryCalls.filter((call) => call.clientPublicKey === oldKeys.publicKey)).toEqual([]);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(storage.writeLog.slice(logStart).filter((entry) => entry.key === HOST_BOOK_STORAGE_KEY)).toEqual([]);
      } finally {
        held.releaseAll();
        await app.dispose();
        if (savedWindow) Object.defineProperty(globalThis, 'window', savedWindow);
        else delete (globalThis as { window?: unknown }).window;
      }
    });

    it('6a. removing inactive host-b keeps active host-a approvals working (REV-005)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage, entryA } = makeBoundTwoHostStorage(oldKeys);
      const locks = createSerialLockManager();
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      const app = mountApp({
        storage, locks,
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(app.container.textContent).toContain('待办与审批（1）');
        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-b'); });
        const remaining = loadHostProfileBook(storage);
        expect(remaining.hosts).toHaveLength(1);
        expect(remaining.hosts[0]!.profile.hostId).toBe('host-a');
        expect(remaining.activeId).toBe(entryA);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
        expect(hostB.attemptedRequests).toEqual([]);

        await actAsync(async () => { clickButton(app.container, '审批'); });
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(hostA.successfulRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(hostA.defaultInbox.get('help:17')).toBe('approved');
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
      } finally {
        await app.dispose();
      }
    });

    it('6b. removing host-a during missing-host route never activates host-b (REV-005)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage } = makeBoundTwoHostStorage(oldKeys);
      const locks = createSerialLockManager();
      const factoryHosts: string[] = [];
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks,
        transportFactory: (profile) => {
          factoryHosts.push(profile.hostId);
          return profile.hostId === 'host-a' ? hostA.transport : hostB.transport;
        },
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/absent/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('absent');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(factoryHosts).toEqual([]);
        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-a'); });
        const remaining = loadHostProfileBook(storage);
        expect(remaining.hosts).toHaveLength(1);
        expect(remaining.hosts[0]!.profile.hostId).toBe('host-b');
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('absent');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(factoryHosts).toEqual([]);
        await actAsync(async () => { await retained?.(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostB.attemptedRequests).toEqual([]);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(findButtons(app.container, '批准')).toEqual([]);
      } finally {
        await app.dispose();
      }
    });

    it('7a. production-default App (no storage prop) pre-rotation failure recovers cleanly (REV-006)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const base = createMemoryStorage();
      base.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
      }), { storage: base, nowMs: 1 });
      const { storage, flags } = createToggleStorage(base);
      const locks = createSerialLockManager();
      const transports: ReturnType<typeof createControllableTransport>[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        locks,
        transportFactory: (profile) => {
          const next = createControllableTransport(profile.hostId, feeds);
          transports.push(next);
          return next.transport;
        },
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { transports[0]!.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(transports[0]!.defaultInbox.get('help:17')).toBe('open');
        const capturedOld = retained!;
        await actAsync(async () => { clickButton(app.container, '连接'); });
        const oldTransport = transports[0]!.transport;
        const closeBefore = oldTransport.closeCount;
        flags.failDeviceWrite = true;
        await actAsync(async () => { clickButton(app.container, '重置密钥'); });
        expect(app.container.textContent).toContain('重置密钥失败，已保留原配置');
        expect(JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!)).toEqual(oldKeys);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);
        expect(oldTransport.closeCount).toBeGreaterThanOrEqual(closeBefore + 1);
        expect(transports.length).toBeGreaterThanOrEqual(2);
        const fresh = transports[transports.length - 1]!;
        expect(fresh.transport).not.toBe(oldTransport);
        expect(fresh.attemptedRequests).toEqual([]);
        await actAsync(async () => { await capturedOld(makeItem({ id: 'help:17' }), 'approve'); });
        expect(fresh.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        await actAsync(async () => { fresh.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(fresh.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);
        await actAsync(async () => { clickButton(app.container, '审批'); });
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(fresh.successfulRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(fresh.defaultInbox.get('help:17')).toBe('approved');
      } finally {
        await app.dispose();
      }
    });

    it('7b. production-default App (no storage prop) post-rotation clear failure detaches and blocks (REV-006)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const base = createMemoryStorage();
      base.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
      }), { storage: base, nowMs: 1 });
      const { storage, flags } = createToggleStorage(base);
      flags.failHostBookWrite = true;
      const locks = createSerialLockManager();
      const transports: ReturnType<typeof createControllableTransport>[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const factory = (profile: ConnectionProfile) => {
        const next = createControllableTransport(profile.hostId, feeds);
        transports.push(next);
        return next.transport;
      };
      const app = mountApp({
        locks, transportFactory: factory,
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { transports[0]!.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        const captured = retained!;
        await actAsync(async () => { clickButton(app.container, '连接'); });
        const oldTransport = transports[0]!.transport;
        const closeBefore = oldTransport.closeCount;
        await actAsync(async () => { clickButton(app.container, '重置密钥'); });
        const rotatedRaw = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair & { pendingHostBookClear?: boolean };
        expect(rotatedRaw.publicKey).not.toBe(oldKeys.publicKey);
        expect(rotatedRaw.pendingHostBookClear).toBe(true);
        expect(isHostBookClearPending()).toBe(true);
        expect(oldTransport.closeCount).toBeGreaterThanOrEqual(closeBefore + 1);
        expect(transports).toHaveLength(1);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(app.container.textContent).toContain('暂无已保存主机');
        expect(app.container.textContent).toContain(rotatedRaw.publicKey);
        expect(app.container.textContent).toContain('重置密钥失败：主机配置清理失败，已阻止审批');
        const requestedBefore = transports.flatMap((t) => t.attemptedRequests).length;
        await actAsync(async () => { await captured(makeItem({ id: 'help:17' }), 'approve'); });
        expect(transports.flatMap((t) => t.attemptedRequests).length).toBe(requestedBefore);
        expect(transports.flatMap((t) => t.attemptedRequests).filter((r) => r.method === 'POST')).toEqual([]);
        expect(transports[0]!.defaultInbox.get('help:17')).toBe('open');
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);
      } finally {
        await app.dispose();
      }

      const factoryCalls2: { hostId: string; clientPublicKey?: string }[] = [];
      const app2 = mountApp({
        locks,
        transportFactory: (profile) => {
          factoryCalls2.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return createControllableTransport(profile.hostId, feeds).transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app2.render();
        await actAsync(async () => { await flushAsync(); });
        expect(factoryCalls2).toEqual([]);
        expect(shellAttr(app2.container, 'data-active-entry-id')).toBe('');
        expect(isHostBookClearPending()).toBe(true);
      } finally {
        await app2.dispose();
      }
    });

    it('8. cold-start missing-host Connect tab keeps draft, saved-host switches, Add Host, and pairing controls for 0/1/2 hosts (REV-007)', async () => {
      const oldKeys = await generateX25519KeyPair();
      for (const hostCount of [0, 1, 2]) {
        const storage = createMemoryStorage();
        storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
        let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
        if (hostCount >= 1) {
          book = upsertHostProfile(book, makeProfile({
            hostId: 'host-a', hostPublicKey: 'pub-a',
            clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
          }), { storage, nowMs: 1 });
        }
        if (hostCount >= 2) {
          book = upsertHostProfile(book, makeProfile({
            hostId: 'host-b', hostPublicKey: 'pub-b',
            clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
          }), { storage, nowMs: 2 });
        }
        const locks = createSerialLockManager();
        const factoryHosts: string[] = [];
        let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
        const app = mountApp({
          storage, locks,
          transportFactory: (profile) => {
            factoryHosts.push(profile.hostId);
            return createControllableTransport(profile.hostId, feeds).transport;
          },
          onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
        }, '#/hosts/absent/approvals/help:17', storage);
        try {
          await app.render();
          await actAsync(async () => { await flushAsync(); });
          expect(shellAttr(app.container, 'data-missing-host-id')).toBe('absent');
          expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
          expect(factoryHosts).toEqual([]);
          await actAsync(async () => { clickButton(app.container, '连接'); });
          expect(app.container.textContent).toContain('连接与 E2EE 配对');
          expect(app.container.textContent).toContain(`已保存主机（${hostCount}）`);
          expect(findButtons(app.container, '添加主机').length).toBeGreaterThanOrEqual(1);
          expect(findButtons(app.container, '导入配对').length).toBeGreaterThanOrEqual(1);
          expect(findButtons(app.container, '保存并连接').length).toBeGreaterThanOrEqual(1);
          expect(findButtons(app.container, '切换')).toHaveLength(hostCount);
          expect(findInputByPlaceholder(app.container, 'Relay WSS URL')).not.toBeNull();
          expect(findInputByPlaceholder(app.container, '一键导入配对链接 / 二维码内容')).not.toBeNull();
          expect(findButtons(app.container, '批准')).toEqual([]);
          await actAsync(async () => { await retained?.(makeItem({ id: 'help:17' }), 'approve'); });
          expect(factoryHosts).toEqual([]);
          expect(shellAttr(app.container, 'data-missing-host-id')).toBe('absent');
        } finally {
          await app.dispose();
        }
      }
    });
  });

  describe('S3 R6->R7 final convergence regressions', () => {
    const DEVICE_IDENTITY_LOCK_NAME = 'synodx-remote-device-identity';

    function shellAttr(root: MiniNode, name: string): string | null {
      let found: string | null = null;
      const walk = (node: MiniNode) => {
        const value = node.getAttribute(name);
        if (value !== null) found = value;
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return found;
    }

    function clickRemoveForHost(root: MiniNode, hostId: string) {
      const button = findButtons(root, '移除').find((node) => node.parentNode?.textContent.includes(hostId));
      if (!button) throw new Error(`remove button not found for ${hostId}`);
      button.dispatchEvent({ type: 'click' });
    }

    function findSwitchButtonForHost(root: MiniNode, hostId: string) {
      return findButtons(root, '切换').find((node) => node.parentNode?.textContent.includes(hostId));
    }

    function makeBoundTwoHostStorage(keys: ExportedX25519KeyPair, hostAOverrides: Partial<ConnectionProfile> = {}) {
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
        ...hostAOverrides,
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-b', hostPublicKey: 'pub-b',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
      }), { storage, nowMs: 2 });
      const entryA = book.hosts.find((h) => h.profile.hostId === 'host-a')!.id;
      const entryB = book.hosts.find((h) => h.profile.hostId === 'host-b')!.id;
      book = switchActiveHost(book, entryA, storage);
      return { storage, entryA, entryB };
    }

    function createToggleStorage(inner: MemoryStorage) {
      const flags = { failDeviceWrite: false, failHostBookWrite: false };
      const storage: StorageLike = {
        getItem: (key: string) => inner.getItem(key),
        setItem: (key: string, value: string) => {
          if (flags.failDeviceWrite && key === DEVICE_KEYPAIR_STORAGE_KEY) {
            throw new Error('device_identity_write_failed');
          }
          if (flags.failHostBookWrite && key === HOST_BOOK_STORAGE_KEY) {
            throw new Error('host_book_storage_write_failed');
          }
          inner.setItem(key, value);
        },
        removeItem: (key: string) => inner.removeItem(key),
      };
      return { storage, flags };
    }

    function createInspectableGatedLockManager() {
      const base = createSerialLockManager();
      const gates = new Map<string, Promise<void> | null>();
      const releases = new Map<string, (() => void) | null>();
      const requestedNames: string[] = [];
      let hook: ((name: string) => void) | null = null;
      const locks: LockManagerLike = {
        request<T>(name: string, callback: () => Promise<T>): Promise<T> {
          requestedNames.push(name);
          hook?.(name);
          const gate = gates.get(name);
          if (gate) return base.request(name, async () => { await gate; return callback(); });
          return base.request(name, callback);
        },
      };
      const hold = (name: string) => {
        const gate = new Promise<void>((resolve) => { releases.set(name, resolve); });
        gates.set(name, gate);
      };
      const release = (name: string) => {
        const resolve = releases.get(name);
        releases.set(name, null);
        gates.set(name, null);
        resolve?.();
      };
      return {
        locks,
        requestedNames,
        setHook(next: ((name: string) => void) | null) { hook = next; },
        hold,
        release,
        releaseAll() {
          for (const name of [...gates.keys()]) release(name);
        },
      };
    }

    async function waitForCondition(predicate: () => boolean): Promise<void> {
      for (let attempt = 0; attempt < 40; attempt += 1) {
        if (predicate()) return;
        await actAsync(async () => { await flushAsync(); });
      }
    }

    it('1. overlapping reset recovery: superseded 1st recovery never restores keys or clears barrier (REV-001 + SUP-002)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage: inner } = makeBoundTwoHostStorage(oldKeys);
      const { storage, flags } = createToggleStorage(inner);
      const logStart = inner.writeLog.length;
      flags.failHostBookWrite = true;
      const app1 = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => createControllableTransport(profile.hostId, feeds).transport,
      }, '#/connect', storage);
      let firstKey = '';
      try {
        await app1.render();
        await actAsync(async () => undefined);
        await actAsync(async () => { clickButton(app1.container, '重置密钥'); });
        const rotated1 = JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as ExportedX25519KeyPair & { pendingHostBookClear?: boolean };
        firstKey = rotated1.publicKey;
        expect(firstKey).not.toBe(oldKeys.publicKey);
        expect(rotated1.pendingHostBookClear).toBe(true);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
      } finally {
        await app1.dispose();
      }

      const locks = createInspectableGatedLockManager();
      locks.hold(HOST_BOOK_LOCK_NAME);
      const app2Transports: { hostId: string; clientPublicKey?: string }[] = [];
      let retained2: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app2 = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => {
          app2Transports.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return createControllableTransport(profile.hostId, feeds).transport;
        },
        onDecisionHandlerChange: (handler) => { if (handler) retained2 = handler; },
      }, '#/connect', storage);
      let secondReset: Promise<unknown> | null = null;
      try {
        await app2.render();
        await waitForCondition(() => locks.requestedNames.includes(HOST_BOOK_LOCK_NAME));
        expect(locks.requestedNames).toContain(HOST_BOOK_LOCK_NAME);

        secondReset = executeResetDeviceKeys({ storage, locks: locks.locks });
        await waitForCondition(() => {
          const persisted = readPersistedDeviceKeyPair(storage);
          return persisted !== null && persisted.publicKey !== firstKey;
        });
        const secondKeys = readPersistedDeviceKeyPair(storage)!;
        expect(secondKeys.publicKey).not.toBe(firstKey);
        expect(isHostBookClearPending(storage)).toBe(true);

        await actAsync(async () => {
          app2.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          await flushAsync();
        });
        expect(app2.container.textContent).toContain(secondKeys.publicKey);
        expect(shellAttr(app2.container, 'data-active-entry-id')).toBe('');

        locks.release(HOST_BOOK_LOCK_NAME);
        await expect(secondReset).rejects.toBeInstanceOf(HostBookStorageError);
        await actAsync(async () => { await flushAsync(); await flushAsync(); });
        expect(readPersistedDeviceKeyPair(storage)?.publicKey).toBe(secondKeys.publicKey);
        expect(isHostBookClearPending(storage)).toBe(true);
        expect(shellAttr(app2.container, 'data-active-entry-id')).toBe('');
        expect(app2.container.textContent).toContain(secondKeys.publicKey);

        const writesBeforeSave = inner.writeLog.length;
        await actAsync(async () => { clickButton(app2.container, '保存并连接'); });
        expect(inner.writeLog.length).toBe(writesBeforeSave);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
        expect(loadHostProfileBook(storage).hosts.every((host) => host.profile.clientPublicKey === oldKeys.publicKey)).toBe(true);
        const writes = inner.writeLog.slice(logStart);
        expect(writes.filter((entry) =>
          entry.value.includes(oldKeys.publicKey) || entry.value.includes(oldKeys.privateKeyPkcs8))).toEqual([]);
        expect(writes.filter((entry) => entry.key === HOST_BOOK_STORAGE_KEY && entry.value.includes(firstKey))).toEqual([]);
        expect(app2Transports).toEqual([]);
        await actAsync(async () => { await retained2?.(makeItem({ id: 'help:17' }), 'approve'); });
        expect(app2Transports.flatMap((entry) => entry.hostId)).toEqual([]);
      } finally {
        locks.releaseAll();
        if (secondReset) await secondReset.catch(() => undefined);
        await app2.dispose();
      }
    });

    it('2. delayed cross-tab delivery after completed reset + replacement profile releases barrier cleanly (REV-002 + SUP-001)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage } = makeBoundTwoHostStorage(oldKeys);
      const locks = createSerialLockManager();
      const tabBTransports: string[] = [];
      const appB = mountApp({
        storage, locks,
        transportFactory: (profile) => {
          tabBTransports.push(profile.hostId);
          return createControllableTransport(profile.hostId, feeds).transport;
        },
      }, '#/connect', storage);
      try {
        await appB.render();
        await actAsync(async () => { await flushAsync(); });
        expect(appB.container.textContent).toContain(oldKeys.publicKey);

        const { nextKeys } = await executeResetDeviceKeys({ storage, locks });
        const replacement = makeProfile({
          hostId: 'host-replacement', hostPublicKey: 'pub-replacement',
          clientPrivateKeyPkcs8: nextKeys.privateKeyPkcs8, clientPublicKey: nextKeys.publicKey,
        });
        upsertHostProfile(loadHostProfileBook(storage), replacement, { storage, nowMs: 10 });
        expect(isHostBookClearPending(storage)).toBe(false);
        expect(appB.container.textContent).toContain(oldKeys.publicKey);

        await actAsync(async () => {
          appB.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          appB.win.emitStorage(HOST_BOOK_STORAGE_KEY);
          appB.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          appB.win.emitStorage(HOST_BOOK_STORAGE_KEY);
        });
        await actAsync(async () => { await flushAsync(); await flushAsync(); });
        expect(appB.container.textContent).toContain(nextKeys.publicKey);
        expect(appB.container.textContent).not.toContain(oldKeys.publicKey);

        await actAsync(async () => { clickButton(appB.container, '添加主机'); });
        await actAsync(async () => { clickButton(appB.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage);
        expect(saved.hosts.length).toBeGreaterThanOrEqual(2);
        expect(saved.hosts.some((host) => host.profile.clientPublicKey === nextKeys.publicKey)).toBe(true);
        expect(saved.hosts.some((host) => host.profile.clientPublicKey === oldKeys.publicKey)).toBe(false);
        expect(tabBTransports.length).toBeGreaterThanOrEqual(1);
      } finally {
        await appB.dispose();
      }
    });

    it('3. production-default pre-rotation reset failure keeps route-mismatched host blocked (REV-003)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage: inner, entryA } = makeBoundTwoHostStorage(oldKeys);
      const { storage, flags } = createToggleStorage(inner);
      const locks = createSerialLockManager();
      const hostATransports: ReturnType<typeof createControllableTransport>[] = [];
      const factoryHosts: string[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        locks,
        transportFactory: (profile) => {
          factoryHosts.push(profile.hostId);
          const next = createControllableTransport(profile.hostId, feeds);
          hostATransports.push(next);
          return next.transport;
        },
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostATransports[0]!.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(app.container.textContent).toContain('待办与审批（1）');

        flags.failHostBookWrite = true;
        await actAsync(async () => { app.win.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17'); });
        expect(app.container.textContent).toContain('切换主机失败：本地存储不可用');
        expect(loadHostProfileBook(storage).activeId).toBe(entryA);

        flags.failHostBookWrite = false;
        flags.failDeviceWrite = true;
        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickButton(app.container, '重置密钥'); });
        expect(app.container.textContent).toContain('重置密钥失败，已保留原配置');
        expect(JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!)).toEqual(oldKeys);
        expect(app.win.window.location.hash).toBe('#/hosts/host-b/projects/proj-b/approvals/help:17');
        expect(factoryHosts.filter((hostId) => hostId === 'host-b')).toEqual([]);
        expect(hostATransports.length).toBeGreaterThanOrEqual(2);
        const fresh = hostATransports[hostATransports.length - 1]!;
        await actAsync(async () => { fresh.emitStatus(ONLINE); });
        await actAsync(async () => { clickButton(app.container, '审批'); });
        const approveButtons = findButtons(app.container, '批准');
        if (approveButtons.length > 0) approveButtons[0]!.dispatchEvent({ type: 'click' });
        await actAsync(async () => undefined);
        await actAsync(async () => { await retained?.(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostATransports.flatMap((t) => t.attemptedRequests).filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostATransports.every((t) => t.defaultInbox.get('help:17') === 'open')).toBe(true);
      } finally {
        await app.dispose();
      }
    });

    it('4. concurrent host-a removal during pending A->B switch resolves authoritative storage on return (REV-004)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage, entryA } = makeBoundTwoHostStorage(oldKeys);
      const locks = createInspectableGatedLockManager();
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(app.container.textContent).toContain('待办与审批（1）');

        locks.hold(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { app.win.setHash('#/hosts/host-b/approvals/help:17'); });
        const current = loadHostProfileBook(storage);
        removeHostProfile(current, entryA, storage);
        expect(loadHostProfileBook(storage).hosts.map((host) => host.profile.hostId)).toEqual(['host-b']);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        locks.release(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); await flushAsync(); });
        expect(loadHostProfileBook(storage).activeId).not.toBe(entryA);
        expect(hostB.attemptedRequests).toEqual([]);

        await actAsync(async () => { app.win.setHash('#/hosts/host-a/approvals/help:17'); });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('host-a');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(app.container.textContent).toContain('未找到目标主机：host-a');
        await actAsync(async () => { await retained?.(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostA.defaultInbox.get('help:17')).toBe('open');
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });

    it('5. delayed bootstrap + foreign activeId storage change never activates host-b (REV-005)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8, clientPublicKey: 'stale-pub',
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-b', hostPublicKey: 'pub-b',
        clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8, clientPublicKey: oldKeys.publicKey,
      }), { storage, nowMs: 2 });
      const entryA = book.hosts.find((host) => host.profile.hostId === 'host-a')!.id;
      const entryB = book.hosts.find((host) => host.profile.hostId === 'host-b')!.id;
      book = switchActiveHost(book, entryA, storage);
      const locks = createInspectableGatedLockManager();
      locks.hold(DEVICE_IDENTITY_LOCK_NAME);
      const factoryHosts: string[] = [];
      const hostATransports: ReturnType<typeof createControllableTransport>[] = [];
      const hostB = createControllableTransport('host-b', feeds);
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => {
          factoryHosts.push(profile.hostId);
          if (profile.hostId === 'host-b') return hostB.transport;
          const next = createControllableTransport('host-a', feeds);
          hostATransports.push(next);
          return next.transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        const reloaded = loadHostProfileBook(storage);
        saveHostProfileBook({ ...reloaded, revision: reloaded.revision + 1, activeId: entryB }, storage);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
        expect(app.win.window.location.hash).toBe('#/hosts/host-a/approvals/help:17');

        locks.release(DEVICE_IDENTITY_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); await flushAsync(); await flushAsync(); });
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
        expect(app.win.window.location.hash).toBe('#/hosts/host-a/approvals/help:17');
        expect(factoryHosts).not.toContain('host-b');
        expect(hostB.attemptedRequests).toEqual([]);
        expect(loadHostProfileBook(storage).hosts.find((host) => host.id === entryA)!.profile.clientPublicKey)
          .toBe(oldKeys.publicKey);
        const latestA = hostATransports[hostATransports.length - 1]!;
        await actAsync(async () => { latestA.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });

    it('6a. removing inactive host-b keeps active host-a approvals working (REV-006)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage, entryA } = makeBoundTwoHostStorage(oldKeys);
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-b'); });
        expect(loadHostProfileBook(storage).hosts.map((host) => host.profile.hostId)).toEqual(['host-a']);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
        expect(hostB.attemptedRequests).toEqual([]);
        await actAsync(async () => { clickButton(app.container, '审批'); });
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(hostA.defaultInbox.get('help:17')).toBe('approved');
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
      } finally {
        await app.dispose();
      }
    });

    it('6b. removing active host-a on its route detaches and blocks without activating host-b (REV-006)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage } = makeBoundTwoHostStorage(oldKeys);
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      const factoryHosts: string[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          factoryHosts.push(profile.hostId);
          return profile.hostId === 'host-a' ? hostA.transport : hostB.transport;
        },
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-a'); });
        expect(shellAttr(app.container, 'data-missing-host-id')).toBe('host-a');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
        expect(factoryHosts.filter((hostId) => hostId === 'host-b')).toEqual([]);
        await actAsync(async () => { await retained?.(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostB.attemptedRequests).toEqual([]);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
      } finally {
        await app.dispose();
      }
    });

    it('6c. removing active host-a on #/connect switches cleanly to host-b and needs a fresh feed (REV-006)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage, entryB } = makeBoundTwoHostStorage(oldKeys);
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      const factoryHosts: string[] = [];
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          factoryHosts.push(profile.hostId);
          return profile.hostId === 'host-a' ? hostA.transport : hostB.transport;
        },
      }, '#/connect', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-a'); });
        expect(loadHostProfileBook(storage).hosts.map((host) => host.profile.hostId)).toEqual(['host-b']);
        expect(loadHostProfileBook(storage).activeId).toBe(entryB);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryB);
        expect(factoryHosts).toContain('host-b');
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        await actAsync(async () => { clickButton(app.container, '审批'); });
        const beforeOnlineApprovals = findButtons(app.container, '批准');
        if (beforeOnlineApprovals.length > 0) beforeOnlineApprovals[0]!.dispatchEvent({ type: 'click' });
        await actAsync(async () => undefined);
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        await actAsync(async () => { hostB.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
        expect(hostB.defaultInbox.get('help:17')).toBe('approved');
      } finally {
        await app.dispose();
      }
    });

    it('6d. failed A->B/proj-b switch followed by removing host-b stays blocked (REV-006)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage: inner } = makeBoundTwoHostStorage(oldKeys);
      const { storage, flags } = createToggleStorage(inner);
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        flags.failHostBookWrite = true;
        await actAsync(async () => { app.win.setHash('#/hosts/host-b/projects/proj-b/approvals/help:17'); });
        expect(app.container.textContent).toContain('切换主机失败：本地存储不可用');
        flags.failHostBookWrite = false;
        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-b'); });
        expect(loadHostProfileBook(storage).hosts.map((host) => host.profile.hostId)).toEqual(['host-a']);
        await actAsync(async () => { await retained?.(makeItem({ id: 'help:17' }), 'approve'); });
        await actAsync(async () => { await flushAsync(); });
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostA.defaultInbox.get('help:17')).toBe('open');
      } finally {
        await app.dispose();
      }
    });

    it('7. mismatched refresh during pending inactive removal never resurrects feed nonce (REV-007)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage } = makeBoundTwoHostStorage(oldKeys);
      const locks = createInspectableGatedLockManager();
      let mismatch = false;
      const hostA = createControllableTransport('host-a', {
        defaultFeed: feeds.defaultFeed,
        projBFeed: feeds.projBFeed,
        feedOverride: (project) => {
          if (mismatch) return makeFeed('host-b', 'default', 2);
          return makeFeed('host-a', project === 'proj-b' ? 'proj-b' : 'default', 1);
        },
      });
      const hostB = createControllableTransport('host-b', feeds);
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => undefined);
        expect(app.container.textContent).toContain('待办与审批（1）');
        await actAsync(async () => { clickButton(app.container, '连接'); });

        locks.hold(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-b'); });
        await waitForCondition(() => locks.requestedNames.includes(HOST_BOOK_LOCK_NAME));
        mismatch = true;
        await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
        expect(app.container.textContent).toContain('主机来源不匹配，已拒绝显示进度');
        locks.release(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => { await flushAsync(); await flushAsync(); });
        expect(loadHostProfileBook(storage).hosts.map((host) => host.profile.hostId)).toEqual(['host-a']);
        await actAsync(async () => { await retained?.(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostA.defaultInbox.get('help:17')).toBe('open');
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });

    it('8. cold-start missing-host Switch is enabled and connects host-a with a fresh feed gate (REV-008)', async () => {
      const oldKeys = await generateX25519KeyPair();
      for (const hostCount of [0, 1, 2]) {
        const storage = createMemoryStorage();
        storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(oldKeys));
        let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
        if (hostCount >= 1) {
          book = upsertHostProfile(book, makeProfile({
            hostId: 'host-a', hostPublicKey: 'pub-a',
            clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
          }), { storage, nowMs: 1 });
        }
        if (hostCount >= 2) {
          book = upsertHostProfile(book, makeProfile({
            hostId: 'host-b', hostPublicKey: 'pub-b',
            clientPublicKey: oldKeys.publicKey, clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8,
          }), { storage, nowMs: 2 });
        }
        const entryA = book.hosts.find((host) => host.profile.hostId === 'host-a')?.id ?? null;
        const locks = createSerialLockManager();
        const factoryHosts: string[] = [];
        const transports: { hostId: string; transport: ReturnType<typeof createControllableTransport> }[] = [];
        const app = mountApp({
          storage, locks,
          transportFactory: (profile) => {
            factoryHosts.push(profile.hostId);
            const next = createControllableTransport(profile.hostId, feeds);
            transports.push({ hostId: profile.hostId, transport: next });
            return next.transport;
          },
        }, '#/hosts/absent/approvals/help:17', storage);
        try {
          await app.render();
          await actAsync(async () => { await flushAsync(); });
          expect(shellAttr(app.container, 'data-missing-host-id')).toBe('absent');
          expect(shellAttr(app.container, 'data-active-entry-id')).toBe('');
          expect(factoryHosts).toEqual([]);
          await actAsync(async () => { clickButton(app.container, '连接'); });
          const switchButtons = findButtons(app.container, '切换');
          expect(switchButtons).toHaveLength(hostCount);
          for (const button of switchButtons) {
            expect((button as unknown as { disabled?: boolean }).disabled).not.toBe(true);
            expect(button.getAttribute('disabled')).not.toBe('true');
          }
          if (hostCount === 0) continue;
          const switchA = findSwitchButtonForHost(app.container, 'host-a');
          expect(switchA).toBeTruthy();
          await actAsync(async () => { switchA!.dispatchEvent({ type: 'click' }); });
          await actAsync(async () => { await flushAsync(); });
          expect(app.win.window.location.hash).toBe('#/hosts/host-a/feed');
          expect(shellAttr(app.container, 'data-missing-host-id')).toBe('');
          expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
          expect(factoryHosts.filter((hostId) => hostId === 'host-a').length).toBeGreaterThanOrEqual(1);
          expect(factoryHosts).not.toContain('host-b');
          const hostATransports = transports.filter((entry) => entry.hostId === 'host-a');
          const latestA = hostATransports[hostATransports.length - 1]!.transport;
          expect(latestA.attemptedRequests).toEqual([]);
          await actAsync(async () => { clickButton(app.container, '审批'); });
          const beforeFeedApprovals = findButtons(app.container, '批准');
          if (beforeFeedApprovals.length > 0) beforeFeedApprovals[0]!.dispatchEvent({ type: 'click' });
          await actAsync(async () => undefined);
          expect(latestA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
          await actAsync(async () => { latestA.emitStatus(ONLINE); });
          await actAsync(async () => undefined);
          await actAsync(async () => { clickButton(app.container, '批准'); });
          expect(latestA.attemptedRequests.filter((r) => r.method === 'POST')).toHaveLength(1);
          expect(latestA.defaultInbox.get('help:17')).toBe('approved');
        } finally {
          await app.dispose();
        }
      }
    });
  });

  describe('S3 R7->R8 audit remediation regressions', () => {
    const DEVICE_IDENTITY_LOCK_NAME = 'synodx-remote-device-identity';

    function shellAttr(root: MiniNode, name: string): string | null {
      let found: string | null = null;
      const walk = (node: MiniNode) => {
        const value = node.getAttribute(name);
        if (value !== null) found = value;
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return found;
    }

    function clickRemoveForHost(root: MiniNode, hostId: string) {
      const button = findButtons(root, '移除').find((node) => node.parentNode?.textContent.includes(hostId));
      if (!button) throw new Error(`remove button not found for ${hostId}`);
      button.dispatchEvent({ type: 'click' });
    }

    function findSwitchButtonForHost(root: MiniNode, hostId: string) {
      return findButtons(root, '切换').find((node) => node.parentNode?.textContent.includes(hostId));
    }

    function makeBoundTwoHostStorage(keys: ExportedX25519KeyPair) {
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-b', hostPublicKey: 'pub-b',
        clientPublicKey: keys.publicKey, clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
      }), { storage, nowMs: 2 });
      const entryA = book.hosts.find((h) => h.profile.hostId === 'host-a')!.id;
      const entryB = book.hosts.find((h) => h.profile.hostId === 'host-b')!.id;
      book = switchActiveHost(book, entryA, storage);
      return { storage, entryA, entryB };
    }

    function createToggleStorage(inner: MemoryStorage) {
      const flags = { failDeviceWrite: false, failHostBookWrite: false };
      const storage: StorageLike = {
        getItem: (key: string) => inner.getItem(key),
        setItem: (key: string, value: string) => {
          if (flags.failDeviceWrite && key === DEVICE_KEYPAIR_STORAGE_KEY) {
            throw new Error('device_identity_write_failed');
          }
          if (flags.failHostBookWrite && key === HOST_BOOK_STORAGE_KEY) {
            throw new Error('host_book_storage_write_failed');
          }
          inner.setItem(key, value);
        },
        removeItem: (key: string) => inner.removeItem(key),
      };
      return { storage, flags };
    }

    function createInspectableGatedLockManager() {
      const base = createSerialLockManager();
      const gates = new Map<string, Promise<void> | null>();
      const releases = new Map<string, (() => void) | null>();
      const requestedNames: string[] = [];
      const locks: LockManagerLike = {
        request<T>(name: string, callback: () => Promise<T>): Promise<T> {
          requestedNames.push(name);
          const gate = gates.get(name);
          if (gate) return base.request(name, async () => { await gate; return callback(); });
          return base.request(name, callback);
        },
      };
      const hold = (name: string) => {
        const gate = new Promise<void>((resolve) => { releases.set(name, resolve); });
        gates.set(name, gate);
      };
      const release = (name: string) => {
        const resolve = releases.get(name);
        releases.set(name, null);
        gates.set(name, null);
        resolve?.();
      };
      return {
        locks,
        requestedNames,
        hold,
        release,
        releaseAll() {
          for (const name of [...gates.keys()]) release(name);
        },
      };
    }

    function createPostReleaseDelayLockManager() {
      const base = createSerialLockManager();
      const counts = new Map<string, number>();
      const requestedNames: string[] = [];
      let target: { name: string; occurrence: number } | null = null;
      let gate: Promise<void> | null = null;
      let releaseGate: (() => void) | null = null;
      const locks: LockManagerLike = {
        request<T>(name: string, callback: () => Promise<T>): Promise<T> {
          requestedNames.push(name);
          const occurrence = (counts.get(name) ?? 0) + 1;
          counts.set(name, occurrence);
          const inner = base.request(name, callback);
          if (target && target.name === name && target.occurrence === occurrence && gate) {
            const wait = gate;
            target = null;
            return inner.then(async (value) => {
              await wait;
              return value;
            });
          }
          return inner;
        },
      };
      return {
        locks,
        requestedNames,
        count(name: string) { return counts.get(name) ?? 0; },
        arm(name: string, occurrence: number) {
          gate = new Promise<void>((resolve) => { releaseGate = resolve; });
          target = { name, occurrence };
        },
        release() {
          releaseGate?.();
          releaseGate = null;
        },
        releaseAll() {
          gate = null;
          target = null;
          releaseGate?.();
          releaseGate = null;
        },
      };
    }

    async function waitForCondition(predicate: () => boolean): Promise<void> {
      for (let attempt = 0; attempt < 40; attempt += 1) {
        if (predicate()) return;
        await actAsync(async () => { await flushAsync(); });
      }
    }

    it('1. retained host-A handler before React flushes host-B replacement session sends zero host-A requests; post-flush control succeeds (REV-001)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage, entryA, entryB } = makeBoundTwoHostStorage(oldKeys);
      const hostA = createControllableTransport('host-a', feeds);
      const hostB = createControllableTransport('host-b', feeds);
      const factoryHosts: string[] = [];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          factoryHosts.push(profile.hostId);
          return profile.hostId === 'host-a' ? hostA.transport : hostB.transport;
        },
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain('待办与审批（1）');
        const retainedHostA = retained!;
        const hostARequestsBefore = hostA.attemptedRequests.length;

        await actAsync(async () => {
          app.win.setHash('#/hosts/host-b/approvals/help:17');
          for (let attempt = 0; attempt < 40 && loadHostProfileBook(storage).activeId !== entryB; attempt += 1) {
            await flushAsync();
          }
          expect(loadHostProfileBook(storage).activeId).toBe(entryB);
          await flushAsync();
          // React has not flushed host-b's replacement session effect yet.
          expect(factoryHosts).toEqual(['host-a']);
          expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA);
          await retainedHostA(makeItem({ id: 'help:17' }), 'approve');
          expect(hostA.attemptedRequests.length).toBe(hostARequestsBefore);
          expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
          expect(hostA.defaultInbox.get('help:17')).toBe('open');
        });

        // Post-flush control: replacement host-B session is live, stale handler stays inert, new approval works.
        expect(factoryHosts).toContain('host-b');
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryB);
        await actAsync(async () => { await retainedHostA(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostA.attemptedRequests.length).toBe(hostARequestsBefore);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(hostA.defaultInbox.get('help:17')).toBe('open');

        await actAsync(async () => { hostB.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        expect(hostB.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);
        expect(app.container.textContent).toContain('待办与审批（1）');
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(hostB.attemptedRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(hostB.successfulRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(hostB.defaultInbox.get('help:17')).toBe('approved');
        expect(hostA.defaultInbox.get('help:17')).toBe('open');
      } finally {
        await app.dispose();
      }
    });

    it('2. delayed local reset completion after newer peer reset keeps key2 and saves/transports only key2 (REV-002)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage } = makeBoundTwoHostStorage(oldKeys);
      const locks = createPostReleaseDelayLockManager();
      const factoryCalls: { hostId: string; clientPublicKey?: string }[] = [];
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => {
          factoryCalls.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          return createControllableTransport(profile.hostId, feeds).transport;
        },
      }, '#/connect', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain(oldKeys.publicKey);

        const identityCount = locks.count(DEVICE_IDENTITY_LOCK_NAME);
        locks.arm(DEVICE_IDENTITY_LOCK_NAME, identityCount + 2);
        const factoryStart = factoryCalls.length;
        await actAsync(async () => {
          clickButton(app.container, '重置密钥');
          for (let attempt = 0; attempt < 40; attempt += 1) {
            const persisted = readPersistedDeviceKeyPair(storage);
            if (persisted && persisted.publicKey !== oldKeys.publicKey
              && !isHostBookClearPending(storage)
              && loadHostProfileBook(storage).hosts.length === 0) break;
            await flushAsync();
          }
        });
        const key1 = readPersistedDeviceKeyPair(storage)!;
        expect(key1.publicKey).not.toBe(oldKeys.publicKey);
        expect(isHostBookClearPending(storage)).toBe(false);
        expect(loadHostProfileBook(storage).hosts).toEqual([]);

        const peerLocks = createSerialLockManager();
        const { nextKeys: key2 } = await executeResetDeviceKeys({ storage, locks: peerLocks });
        expect(key2.publicKey).not.toBe(key1.publicKey);
        const replacement = makeProfile({
          hostId: 'host-replacement', hostPublicKey: 'pub-replacement',
          clientPrivateKeyPkcs8: key2.privateKeyPkcs8, clientPublicKey: key2.publicKey,
        });
        upsertHostProfile(loadHostProfileBook(storage), replacement, { storage, nowMs: 10 });
        expect(isHostBookClearPending(storage)).toBe(false);

        await actAsync(async () => {
          app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
          app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
          await flushAsync();
          await flushAsync();
        });
        expect(app.container.textContent).toContain(key2.publicKey);
        expect(app.container.textContent).not.toContain(key1.publicKey);
        expect(app.container.textContent).not.toContain(oldKeys.publicKey);

        await actAsync(async () => {
          locks.release();
          await flushAsync();
          await flushAsync();
        });
        expect(app.container.textContent).toContain(key2.publicKey);
        expect(app.container.textContent).not.toContain(key1.publicKey);
        expect(app.container.textContent).not.toContain(oldKeys.publicKey);

        await actAsync(async () => { clickButton(app.container, '添加主机'); });
        await actAsync(async () => { clickButton(app.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage);
        expect(saved.hosts.length).toBeGreaterThanOrEqual(2);
        expect(saved.hosts.every((host) =>
          host.profile.clientPublicKey === key2.publicKey
          && host.profile.clientPrivateKeyPkcs8 === key2.privateKeyPkcs8)).toBe(true);
        expect(saved.hosts.some((host) =>
          host.profile.clientPublicKey === key1.publicKey
          || host.profile.clientPrivateKeyPkcs8 === key1.privateKeyPkcs8)).toBe(false);
        const createdAfterReset = factoryCalls.slice(factoryStart);
        expect(createdAfterReset.length).toBeGreaterThanOrEqual(1);
        expect(createdAfterReset.every((call) => call.clientPublicKey === key2.publicKey)).toBe(true);
        expect(createdAfterReset.some((call) => call.clientPublicKey === key1.publicKey)).toBe(false);
        expect(readPersistedDeviceKeyPair(storage)?.publicKey).toBe(key2.publicKey);
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });

    it('3. delayed bootstrap pending-clear recovery preserves peer replacement host (REV-003)', async () => {
      const key1 = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify({ ...key1, pendingHostBookClear: true }));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-old', hostPublicKey: 'pub-old',
        clientPrivateKeyPkcs8: key1.privateKeyPkcs8, clientPublicKey: key1.publicKey,
      }), { storage, nowMs: 1 });
      expect(isHostBookClearPending(storage)).toBe(true);
      const locks = createInspectableGatedLockManager();
      locks.hold(HOST_BOOK_LOCK_NAME);
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => createControllableTransport(profile.hostId, feeds).transport,
      }, '#/connect', storage);
      try {
        await app.render();
        await waitForCondition(() => locks.requestedNames.includes(HOST_BOOK_LOCK_NAME));
        expect(locks.requestedNames).toContain(HOST_BOOK_LOCK_NAME);
        expect(isHostBookClearPending(storage)).toBe(true);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);

        const peerLocks = createSerialLockManager();
        await clearHostProfileBookLocked({
          storage, locks: peerLocks,
          shouldCommit: () => readPersistedDeviceKeyPair(storage)?.publicKey === key1.publicKey
            && isHostBookClearPending(storage),
        });
        await markHostBookClearComplete(key1.publicKey, storage, peerLocks);
        expect(isHostBookClearPending(storage)).toBe(false);
        const replacement = makeProfile({
          hostId: 'host-replacement', hostPublicKey: 'pub-replacement',
          clientPrivateKeyPkcs8: key1.privateKeyPkcs8, clientPublicKey: key1.publicKey,
        });
        upsertHostProfile(loadHostProfileBook(storage), replacement, { storage, nowMs: 20 });
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);
        expect(loadHostProfileBook(storage).hosts[0]!.profile.hostId).toBe('host-replacement');

        await actAsync(async () => {
          locks.release(HOST_BOOK_LOCK_NAME);
          await flushAsync();
          await flushAsync();
        });
        const finalBook = loadHostProfileBook(storage);
        expect(finalBook.hosts).toHaveLength(1);
        expect(finalBook.hosts[0]!.profile.hostId).toBe('host-replacement');
        expect(isHostBookClearPending(storage)).toBe(false);
        expect(app.container.textContent).toContain('host-replacement');
        expect(app.container.textContent).not.toContain('暂无已保存主机');
        expect(app.container.textContent).toContain(key1.publicKey);
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });

    it('4. queued storage events during held bootstrap identity load release barrier with new keys and persist cleanly (REV-004)', async () => {
      const storage = createMemoryStorage();
      const locks = createInspectableGatedLockManager();
      locks.hold(DEVICE_IDENTITY_LOCK_NAME);
      const peerLocks = createSerialLockManager();
      const factoryProfiles: ConnectionProfile[] = [];
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => {
          factoryProfiles.push(profile);
          return createControllableTransport(profile.hostId, feeds).transport;
        },
      }, '#/connect', storage);
      try {
        await app.render();
        await waitForCondition(() => locks.requestedNames.includes(DEVICE_IDENTITY_LOCK_NAME));
        expect(locks.requestedNames).toContain(DEVICE_IDENTITY_LOCK_NAME);
        expect(readPersistedDeviceKeyPair(storage)).toBeNull();

        const { nextKeys } = await executeResetDeviceKeys({ storage, locks: peerLocks });
        const replacement = makeProfile({
          hostId: 'host-replacement', hostPublicKey: 'pub-replacement',
          clientPrivateKeyPkcs8: nextKeys.privateKeyPkcs8, clientPublicKey: nextKeys.publicKey,
        });
        upsertHostProfile(loadHostProfileBook(storage), replacement, { storage, nowMs: 10 });
        expect(isHostBookClearPending(storage)).toBe(false);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(1);

        await actAsync(async () => {
          app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
          app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
        });
        expect(app.container.textContent).not.toContain(nextKeys.publicKey);

        await actAsync(async () => {
          locks.release(DEVICE_IDENTITY_LOCK_NAME);
          await flushAsync();
          await flushAsync();
          await flushAsync();
        });
        expect(app.container.textContent).toContain(nextKeys.publicKey);
        expect(app.container.textContent).not.toContain('设备密钥尚未就绪');

        await actAsync(async () => { clickButton(app.container, '添加主机'); });
        await actAsync(async () => { clickButton(app.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage);
        expect(saved.hosts.length).toBeGreaterThanOrEqual(2);
        expect(saved.hosts.every((host) =>
          host.profile.clientPublicKey === nextKeys.publicKey
          && host.profile.clientPrivateKeyPkcs8 === nextKeys.privateKeyPkcs8)).toBe(true);
        expect(factoryProfiles.length).toBeGreaterThanOrEqual(1);
        expect(factoryProfiles.every((profile) => profile.clientPublicKey === nextKeys.publicKey)).toBe(true);
        const active = saved.hosts.find((host) => host.id === saved.activeId);
        expect(active?.profile.clientPublicKey).toBe(nextKeys.publicKey);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(saved.activeId);
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });

    it('5. pre-rotation reset write failure rolls back cleanly so Switch B, Save, and Remove B all persist (REV-005)', async () => {
      const oldKeys = await generateX25519KeyPair();
      const { storage: inner, entryA, entryB } = makeBoundTwoHostStorage(oldKeys);
      const { storage, flags } = createToggleStorage(inner);
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => createControllableTransport(profile.hostId, feeds).transport,
      }, '#/connect', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain(oldKeys.publicKey);
        expect(loadHostProfileBook(storage).activeId).toBe(entryA);

        flags.failDeviceWrite = true;
        await actAsync(async () => { clickButton(app.container, '重置密钥'); });
        expect(app.container.textContent).toContain('重置密钥失败，已保留原配置');
        expect(JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!)).toEqual(oldKeys);
        expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
        flags.failDeviceWrite = false;

        const writesBeforeSwitch = inner.writeLog.length;
        const switchB = findSwitchButtonForHost(app.container, 'host-b');
        expect(switchB).toBeTruthy();
        await actAsync(async () => { switchB!.dispatchEvent({ type: 'click' }); });
        expect(inner.writeLog.length).toBeGreaterThan(writesBeforeSwitch);
        expect(inner.writeLog.slice(writesBeforeSwitch).some((entry) => entry.key === HOST_BOOK_STORAGE_KEY)).toBe(true);
        expect(loadHostProfileBook(storage).activeId).toBe(entryB);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryB);

        const writesBeforeSave = inner.writeLog.length;
        await actAsync(async () => { clickButton(app.container, '保存并连接'); });
        expect(inner.writeLog.length).toBeGreaterThan(writesBeforeSave);
        expect(inner.writeLog.slice(writesBeforeSave).some((entry) => entry.key === HOST_BOOK_STORAGE_KEY)).toBe(true);
        expect(app.container.textContent).toContain('连接配置已保存');
        expect(loadHostProfileBook(storage).activeId).toBe(entryB);

        const writesBeforeRemove = inner.writeLog.length;
        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-b'); });
        expect(inner.writeLog.length).toBeGreaterThan(writesBeforeRemove);
        expect(inner.writeLog.slice(writesBeforeRemove).some((entry) => entry.key === HOST_BOOK_STORAGE_KEY)).toBe(true);
        const remaining = loadHostProfileBook(storage);
        expect(remaining.hosts.map((host) => host.profile.hostId)).toEqual(['host-a']);
        expect(remaining.activeId).toBe(entryA);
        expect(app.container.textContent).not.toContain('移除主机失败');
      } finally {
        await app.dispose();
      }
    });

    it('6a. first-ever host saved from #/connect gets fresh feed and approval POST succeeds (REV-006)', async () => {
      const storage = createMemoryStorage();
      const transports: { hostId: string; transport: ReturnType<typeof createControllableTransport> }[] = [];
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          const next = createControllableTransport(profile.hostId, feeds);
          transports.push({ hostId: profile.hostId, transport: next });
          return next.transport;
        },
      }, '#/connect', storage);
      try {
        await app.render();
        await waitForCondition(() => {
          const keys = readPersistedDeviceKeyPair(storage);
          return keys !== null && app.container.textContent.includes(keys.publicKey);
        });
        expect(loadHostProfileBook(storage).hosts).toEqual([]);

        await actAsync(async () => { clickButton(app.container, '保存并连接'); });
        const saved = loadHostProfileBook(storage);
        expect(saved.hosts).toHaveLength(1);
        await waitForCondition(() => transports.length === 1);
        const latest = transports[transports.length - 1]!;
        expect(latest.transport.attemptedRequests).toEqual([]);

        await actAsync(async () => { latest.transport.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        expect(latest.transport.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);
        await actAsync(async () => { clickButton(app.container, '审批'); });
        expect(app.container.textContent).toContain('待办与审批（1）');
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(latest.transport.attemptedRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(latest.transport.successfulRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(latest.transport.defaultInbox.get('help:17')).toBe('approved');
      } finally {
        await app.dispose();
      }
    });

    it('6b. valid #pair= import after pending-clear recovery renders fresh feed and approval POST succeeds (REV-006)', async () => {
      const keys = await generateX25519KeyPair();
      const oldKeys = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify({ ...keys, pendingHostBookClear: true }));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-old', hostPublicKey: 'pub-old',
        clientPrivateKeyPkcs8: oldKeys.privateKeyPkcs8, clientPublicKey: oldKeys.publicKey,
      }), { storage, nowMs: 1 });
      expect(isHostBookClearPending(storage)).toBe(true);
      const hostKeys = await generateX25519KeyPair();
      const bundle = makePairingBundle({
        host_id: 'host-pair', device_id: 'dev-pair',
        key_epoch: 2, host_pubkey: hostKeys.publicKey, relay_ticket: 'pair.ticket_1',
      });
      const fragment = encodePairingFragment(bundle);
      const transports: { hostId: string; transport: ReturnType<typeof createControllableTransport> }[] = [];
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          const next = createControllableTransport(profile.hostId, feeds);
          transports.push({ hostId: profile.hostId, transport: next });
          return next.transport;
        },
      }, fragment, storage);
      try {
        await app.render();
        await waitForCondition(() => {
          const saved = loadHostProfileBook(storage);
          return !isHostBookClearPending(storage)
            && saved.hosts.some((host) => host.profile.hostId === 'host-pair');
        });
        const saved = loadHostProfileBook(storage);
        expect(saved.hosts).toHaveLength(1);
        expect(saved.hosts[0]!.profile.clientPublicKey).toBe(keys.publicKey);
        expect(saved.hosts[0]!.profile.clientPrivateKeyPkcs8).toBe(keys.privateKeyPkcs8);
        expect(isHostBookClearPending(storage)).toBe(false);
        expect((JSON.parse(storage.getItem(DEVICE_KEYPAIR_STORAGE_KEY)!) as { pendingHostBookClear?: boolean }).pendingHostBookClear)
          .toBeUndefined();

        await waitForCondition(() => transports.some((entry) => entry.hostId === 'host-pair'));
        const hostPair = transports.find((entry) => entry.hostId === 'host-pair')!;
        await actAsync(async () => { hostPair.transport.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        expect(hostPair.transport.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);
        await actAsync(async () => { clickButton(app.container, '审批'); });
        expect(app.container.textContent).toContain('待办与审批（1）');
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(hostPair.transport.attemptedRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(hostPair.transport.successfulRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(hostPair.transport.defaultInbox.get('help:17')).toBe('approved');
        expect(isHostBookClearPending(storage)).toBe(false);
      } finally {
        await app.dispose();
      }
    });

    it('7. manual switch to host-b updates URL hash from host/project deep links and approval POSTs to host-b (REV-007)', async () => {
      for (const route of [
        '#/hosts/host-a/approvals/help:17',
        '#/hosts/host-a/projects/proj-b/approvals/help:17',
      ]) {
        const oldKeys = await generateX25519KeyPair();
        const { storage, entryB } = makeBoundTwoHostStorage(oldKeys);
        const hostA = createControllableTransport('host-a', feeds);
        const hostB = createControllableTransport('host-b', feeds);
        const factoryHosts: string[] = [];
        const app = mountApp({
          storage, locks: createSerialLockManager(),
          transportFactory: (profile) => {
            factoryHosts.push(profile.hostId);
            return profile.hostId === 'host-a' ? hostA.transport : hostB.transport;
          },
        }, route, storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await actAsync(async () => { await flushAsync(); });
          expect(hostA.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);

          await actAsync(async () => { clickButton(app.container, '连接'); });
          const switchB = findSwitchButtonForHost(app.container, 'host-b');
          expect(switchB).toBeTruthy();
          await actAsync(async () => { switchB!.dispatchEvent({ type: 'click' }); });
          expect(app.win.window.location.hash).toBe('#/hosts/host-b/feed');
          expect(loadHostProfileBook(storage).activeId).toBe(entryB);
          expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryB);
          expect(factoryHosts).toContain('host-b');

          await actAsync(async () => { hostB.emitStatus(ONLINE); });
          await actAsync(async () => { await flushAsync(); });
          expect(hostB.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);
          await actAsync(async () => { clickButton(app.container, '审批'); });
          expect(app.container.textContent).toContain('待办与审批（1）');
          await actAsync(async () => { clickButton(app.container, '批准'); });
          expect(hostB.attemptedRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
          expect(hostB.successfulRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
          expect(hostB.defaultInbox.get('help:17')).toBe('approved');
          expect(hostA.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
          expect(hostA.defaultInbox.get('help:17')).toBe('open');
          expect(hostA.projBInbox.get('help:17')).toBe('open');
        } finally {
          await app.dispose();
        }
      }
    });

    it('8. duplicate host-a picker dismissal is permanent and manual approval POSTs to chosen pub-a (REV-008)', async () => {
      const keys = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a2',
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
      }), { storage, nowMs: 2 });
      const entryA1 = book.hosts.find((host) => host.profile.hostPublicKey === 'pub-a')!.id;
      const entryA2 = book.hosts.find((host) => host.profile.hostPublicKey === 'pub-a2')!.id;
      book = switchActiveHost(book, entryA2, storage);
      const transportPubA = createControllableTransport('host-a', feeds);
      const transportPubA2 = createControllableTransport('host-a', feeds);
      const factoryKeys: string[] = [];
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          factoryKeys.push(profile.hostPublicKey);
          return profile.hostPublicKey === 'pub-a' ? transportPubA.transport : transportPubA2.transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain('检测到多个主机');
        const candidateButtons = findButtons(app.container, 'host-a · host-a');
        expect(candidateButtons).toHaveLength(2);
        const pubACandidate = candidateButtons.find((button) => button.textContent.endsWith('· pub-a'));
        expect(pubACandidate).toBeTruthy();
        await actAsync(async () => { pubACandidate!.dispatchEvent({ type: 'click' }); });
        expect(app.container.textContent).not.toContain('检测到多个主机');
        expect(findButtons(app.container, 'host-a · host-a')).toEqual([]);
        expect(loadHostProfileBook(storage).activeId).toBe(entryA1);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA1);
        await waitForCondition(() => factoryKeys.includes('pub-a'));

        const current = loadHostProfileBook(storage);
        saveHostProfileBook({ ...current, revision: current.revision + 1 }, storage);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        expect(app.container.textContent).not.toContain('检测到多个主机');
        expect(findButtons(app.container, 'host-a · host-a')).toEqual([]);
        expect(loadHostProfileBook(storage).activeId).toBe(entryA1);

        await actAsync(async () => { transportPubA.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        expect(transportPubA.successfulRequests.some((r) => r.method === 'GET' && r.path === '/api/v1/mobile/feed')).toBe(true);
        expect(app.container.textContent).toContain('待办与审批（1）');
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(transportPubA.attemptedRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(transportPubA.successfulRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(transportPubA.defaultInbox.get('help:17')).toBe('approved');
        expect(transportPubA2.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(transportPubA2.defaultInbox.get('help:17')).toBe('open');
      } finally {
        await app.dispose();
      }
    });
  });

  describe('S3 R8->R9 final polish regressions', () => {
    function shellAttr(root: MiniNode, name: string): string | null {
      let found: string | null = null;
      const walk = (node: MiniNode) => {
        const value = node.getAttribute(name);
        if (value !== null) found = value;
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return found;
    }

    function clickRemoveForHost(root: MiniNode, hostId: string) {
      const button = findButtons(root, '移除').find((node) => node.parentNode?.textContent.includes(hostId));
      if (!button) throw new Error(`remove button not found for ${hostId}`);
      button.dispatchEvent({ type: 'click' });
    }

    function createInspectableGatedLockManager() {
      const base = createSerialLockManager();
      const gates = new Map<string, Promise<void> | null>();
      const releases = new Map<string, (() => void) | null>();
      const requestedNames: string[] = [];
      const locks: LockManagerLike = {
        request<T>(name: string, callback: () => Promise<T>): Promise<T> {
          requestedNames.push(name);
          const gate = gates.get(name);
          if (gate) return base.request(name, async () => { await gate; return callback(); });
          return base.request(name, callback);
        },
      };
      const hold = (name: string) => {
        const gate = new Promise<void>((resolve) => { releases.set(name, resolve); });
        gates.set(name, gate);
      };
      const release = (name: string) => {
        const resolve = releases.get(name);
        releases.set(name, null);
        gates.set(name, null);
        resolve?.();
      };
      return {
        locks,
        requestedNames,
        hold,
        release,
        releaseAll() {
          for (const name of [...gates.keys()]) release(name);
        },
      };
    }

    async function waitForCondition(predicate: () => boolean): Promise<void> {
      for (let attempt = 0; attempt < 40; attempt += 1) {
        if (predicate()) return;
        await actAsync(async () => { await flushAsync(); });
      }
    }

    it('1. REV-001 intermediate K1 book keeps reset barrier closed until every relay profile matches K2', async () => {
      const k0 = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(k0));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPublicKey: k0.publicKey, clientPrivateKeyPkcs8: k0.privateKeyPkcs8,
      }), { storage, nowMs: 1 });
      const factoryCalls: { hostId: string; clientPublicKey?: string }[] = [];
      const transports: ReturnType<typeof createControllableTransport>[] = [];
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          factoryCalls.push({ hostId: profile.hostId, clientPublicKey: profile.clientPublicKey });
          const next = createControllableTransport(profile.hostId, feeds);
          transports.push(next);
          return next.transport;
        },
      }, '#/connect', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain(k0.publicKey);

        const peerLocks = createSerialLockManager();
        const k1 = await resetDeviceKeyPair(storage, peerLocks);
        expect(k1.publicKey).not.toBe(k0.publicKey);
        const { nextKeys: k2 } = await executeResetDeviceKeys({ storage, locks: peerLocks });
        expect(k2.publicKey).not.toBe(k1.publicKey);
        expect(isHostBookClearPending(storage)).toBe(false);
        expect(loadHostProfileBook(storage).hosts).toEqual([]);
        const replacementBase = { hostId: 'host-replacement', hostPublicKey: 'pub-replacement' };
        upsertHostProfile(loadHostProfileBook(storage), makeProfile({
          ...replacementBase,
          clientPublicKey: k1.publicKey, clientPrivateKeyPkcs8: k1.privateKeyPkcs8,
        }), { storage, nowMs: 10 });
        const intermediate = loadHostProfileBook(storage);
        expect(intermediate.hosts).toHaveLength(1);
        expect(intermediate.hosts[0]!.profile.mode).toBe('relay_e2ee');
        expect(intermediate.hosts[0]!.profile.clientPublicKey).toBe(k1.publicKey);
        expect(isHostBookClearPending(storage)).toBe(false);

        await actAsync(async () => {
          app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
          app.win.emitStorage(DEVICE_KEYPAIR_STORAGE_KEY);
          app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
        });
        await waitForCondition(() => app.container.textContent.includes(k2.publicKey));
        await actAsync(async () => { await flushAsync(); await flushAsync(); });
        expect(app.container.textContent).toContain(k2.publicKey);
        expect(app.container.textContent).not.toContain(k0.publicKey);

        const writesBeforeSave = storage.writeLog.length;
        await actAsync(async () => { clickButton(app.container, '保存并连接'); });
        expect(storage.writeLog.length).toBe(writesBeforeSave);
        expect(loadHostProfileBook(storage).hosts[0]!.profile.clientPublicKey).toBe(k1.publicKey);
        expect(factoryCalls.filter((call) => call.clientPublicKey === k1.publicKey)).toEqual([]);
        expect(transports.flatMap((t) => t.attemptedRequests).filter((r) => r.method === 'POST')).toEqual([]);

        upsertHostProfile(loadHostProfileBook(storage), makeProfile({
          ...replacementBase,
          clientPublicKey: k2.publicKey, clientPrivateKeyPkcs8: k2.privateKeyPkcs8,
        }), { storage, nowMs: 20 });
        const k2Book = loadHostProfileBook(storage);
        expect(k2Book.hosts).toHaveLength(1);
        expect(k2Book.hosts[0]!.profile.clientPublicKey).toBe(k2.publicKey);
        await actAsync(async () => {
          app.win.emitStorage(HOST_BOOK_STORAGE_KEY);
          await flushAsync();
          await flushAsync();
        });
        expect(app.container.textContent).toContain('host-replacement');
        expect(app.container.textContent).toContain(k2.publicKey);
        expect(factoryCalls.some((call) => call.clientPublicKey === k2.publicKey)).toBe(true);
        expect(factoryCalls.filter((call) => call.clientPublicKey === k1.publicKey)).toEqual([]);
        const writesBeforeReleaseSave = storage.writeLog.length;
        await actAsync(async () => { clickButton(app.container, '保存并连接'); });
        expect(storage.writeLog.length).toBeGreaterThan(writesBeforeReleaseSave);
        expect(app.container.textContent).toContain('连接配置已保存');
        expect(loadHostProfileBook(storage).hosts.some((host) => host.profile.clientPublicKey === k2.publicKey)).toBe(true);
      } finally {
        await app.dispose();
      }
    });

    it('2. REV-002 removing unrelated host-b preserves duplicate host-a choice A1 and approvals keep using pub-a', async () => {
      const keys = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a2',
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
      }), { storage, nowMs: 2 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-b', hostPublicKey: 'pub-b',
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
      }), { storage, nowMs: 3 });
      const entryA1 = book.hosts.find((host) => host.profile.hostPublicKey === 'pub-a')!.id;
      const entryA2 = book.hosts.find((host) => host.profile.hostPublicKey === 'pub-a2')!.id;
      const entryB = book.hosts.find((host) => host.profile.hostPublicKey === 'pub-b')!.id;
      book = switchActiveHost(book, entryA2, storage);
      const transportPubA = createControllableTransport('host-a', feeds);
      const transportPubA2 = createControllableTransport('host-a', feeds);
      const transportB = createControllableTransport('host-b', feeds);
      const factoryKeys: string[] = [];
      const app = mountApp({
        storage, locks: createSerialLockManager(),
        transportFactory: (profile) => {
          factoryKeys.push(profile.hostPublicKey);
          if (profile.hostPublicKey === 'pub-a') return transportPubA.transport;
          if (profile.hostPublicKey === 'pub-a2') return transportPubA2.transport;
          return transportB.transport;
        },
      }, '#/hosts/host-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain('检测到多个主机');
        const candidateButtons = findButtons(app.container, 'host-a · host-a');
        expect(candidateButtons).toHaveLength(2);
        const pubACandidate = candidateButtons.find((button) => button.textContent.endsWith('· pub-a'));
        expect(pubACandidate).toBeTruthy();
        await actAsync(async () => { pubACandidate!.dispatchEvent({ type: 'click' }); });
        expect(app.container.textContent).not.toContain('检测到多个主机');
        expect(loadHostProfileBook(storage).activeId).toBe(entryA1);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA1);
        await waitForCondition(() => factoryKeys.includes('pub-a'));
        await actAsync(async () => { transportPubA.emitStatus(ONLINE); });
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain('待办与审批（1）');

        await actAsync(async () => { clickButton(app.container, '连接'); });
        await actAsync(async () => { clickRemoveForHost(app.container, 'host-b'); });
        const afterRemove = loadHostProfileBook(storage);
        expect(afterRemove.hosts.map((host) => host.profile.hostId)).toEqual(['host-a', 'host-a']);
        expect(afterRemove.hosts.some((host) => host.id === entryB)).toBe(false);
        expect(afterRemove.activeId).toBe(entryA1);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA1);
        expect(app.container.textContent).not.toContain('检测到多个主机');
        expect(findButtons(app.container, 'host-a · host-a')).toEqual([]);

        saveHostProfileBook({ ...afterRemove, revision: afterRemove.revision + 1 }, storage);
        await actAsync(async () => { app.win.emitStorage(HOST_BOOK_STORAGE_KEY); });
        expect(app.container.textContent).not.toContain('检测到多个主机');
        expect(findButtons(app.container, 'host-a · host-a')).toEqual([]);
        expect(shellAttr(app.container, 'data-active-entry-id')).toBe(entryA1);

        await actAsync(async () => { clickButton(app.container, '审批'); });
        expect(app.container.textContent).toContain('待办与审批（1）');
        await actAsync(async () => { clickButton(app.container, '批准'); });
        expect(transportPubA.attemptedRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(transportPubA.successfulRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toHaveLength(1);
        expect(transportPubA.defaultInbox.get('help:17')).toBe('approved');
        expect(transportPubA2.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(transportPubA2.defaultInbox.get('help:17')).toBe('open');
        expect(transportB.attemptedRequests.filter((r) => r.method === 'POST')).toEqual([]);
        expect(transportB.defaultInbox.get('help:17')).toBe('open');
      } finally {
        await app.dispose();
      }
    });

    it('3. REV-003 delayed proj-a picker selection is rejected on proj-b hash and cannot authorize approval', async () => {
      const keys = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a',
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a2',
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
      }), { storage, nowMs: 2 });
      const entryA2 = book.hosts.find((host) => host.profile.hostPublicKey === 'pub-a2')!.id;
      book = switchActiveHost(book, entryA2, storage);
      const locks = createInspectableGatedLockManager();
      const transportPubA = createControllableTransport('host-a', feeds);
      const transportPubA2 = createControllableTransport('host-a', feeds);
      const allTransports = [transportPubA, transportPubA2];
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        storage, locks: locks.locks,
        transportFactory: (profile) => (
          profile.hostPublicKey === 'pub-a' ? transportPubA.transport : transportPubA2.transport),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/projects/proj-a/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { await flushAsync(); });
        expect(app.container.textContent).toContain('检测到多个主机');
        const candidateButtons = findButtons(app.container, 'host-a · host-a');
        const pubACandidate = candidateButtons.find((button) => button.textContent.endsWith('· pub-a'));
        expect(pubACandidate).toBeTruthy();
        const writesBeforePick = storage.writeLog.length;
        locks.hold(HOST_BOOK_LOCK_NAME);
        await actAsync(async () => {
          pubACandidate!.dispatchEvent({ type: 'click' });
          await flushAsync();
        });
        expect(locks.requestedNames).toContain(HOST_BOOK_LOCK_NAME);
        expect(loadHostProfileBook(storage).activeId).toBe(entryA2);

        await actAsync(async () => {
          app.win.setHash('#/hosts/host-a/projects/proj-b/approvals/help:17');
          await flushAsync();
        });
        expect(app.win.window.location.hash).toBe('#/hosts/host-a/projects/proj-b/approvals/help:17');
        expect(app.container.textContent).toContain('检测到多个主机');
        expect(loadHostProfileBook(storage).activeId).toBe(entryA2);

        await actAsync(async () => {
          locks.release(HOST_BOOK_LOCK_NAME);
          await flushAsync();
          await flushAsync();
          await flushAsync();
        });
        expect(loadHostProfileBook(storage).activeId).toBe(entryA2);
        expect(storage.writeLog.slice(writesBeforePick).filter((entry) => entry.key === HOST_BOOK_STORAGE_KEY)).toEqual([]);
        expect(app.container.textContent).toContain('检测到多个主机');
        expect(findButtons(app.container, '批准')).toEqual([]);
        if (retained) {
          await actAsync(async () => { await retained!(makeItem({ id: 'help:17' }), 'approve'); });
        }
        expect(allTransports.flatMap((t) => t.attemptedRequests).filter((r) => r.method === 'POST')).toEqual([]);
        expect(allTransports.every((t) => t.defaultInbox.get('help:17') === 'open')).toBe(true);
      } finally {
        locks.releaseAll();
        await app.dispose();
      }
    });
  });

  describe('S6 Wave 2C mounted App & VoiceBar regressions', () => {
    function firstAttr(root: MiniNode, name: string): string | null {
      let found: string | null = null;
      const walk = (node: MiniNode) => {
        const value = node.getAttribute(name);
        if (value !== null) found = value;
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return found;
    }

    function findByTag(root: MiniNode, tag: string): MiniNode[] {
      const result: MiniNode[] = [];
      const walk = (node: MiniNode) => {
        if (node.tagName === tag) result.push(node);
        for (const child of node.childNodes) walk(child);
      };
      walk(root);
      return result;
    }

    function isDisabled(node: MiniNode): boolean {
      return (node as unknown as { disabled?: boolean }).disabled === true
        || node.hasAttribute('disabled');
    }

    async function settle(times = 3): Promise<void> {
      for (let i = 0; i < times; i += 1) await actAsync(async () => { await flushAsync(); });
    }

    function setInputText(node: MiniNode, value: string): void {
      const legacy = node as MiniNode & { attachEvent?: unknown; detachEvent?: unknown; type?: string };
      legacy.type = 'text';
      legacy.attachEvent = () => {};
      legacy.detachEvent = () => {};
      node.dispatchEvent({ type: 'focusin' });
      // Bypass React's own value setter (value tracker) so keyup/input fires onChange.
      const protoSetter = Object.getOwnPropertyDescriptor(
        Object.getPrototypeOf(node) as object, 'value',
      )?.set;
      if (protoSetter) protoSetter.call(node, value);
      else node.value = value;
      node.dispatchEvent({ type: 'keyup' });
      node.dispatchEvent({ type: 'input' });
      node.dispatchEvent({ type: 'change' });
    }

    function mountElement(initial: React.ReactElement) {
      const storage = createMemoryStorage();
      const win = installMiniWindow(storage, '');
      const container = win.document.createElement('div');
      win.document.body.appendChild(container);
      const root = createRoot(container as unknown as Element);
      return {
        win,
        container,
        render: async (next: React.ReactElement) => actAsync(async () => { root.render(next); }),
        dispose: async () => {
          await React.act(async () => { root.unmount(); });
          win.dispose();
        },
      };
    }

    it('1. offline / disconnected / host-offline / revoked freeze + held post-reconnect feed (AC-S6-02a)', async () => {
      const { storage } = makeTwoHostStorage();
      const reconnectFeed = deferred<{ status: number; body: MobileFeedSnapshot }>();
      let holdReconnectFeed = false;
      const hostA = createControllableTransport('host-a', {
        ...feeds,
        responseOverride: (call) => (holdReconnectFeed
          && call.method === 'GET' && call.path === '/api/v1/mobile/feed'
          ? reconnectFeed.promise : null),
      });
      let retained: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null = null;
      const app = mountApp({
        transportFactory: () => hostA.transport,
        storage,
        locks: createSerialLockManager(),
        onDecisionHandlerChange: (handler) => { if (handler) retained = handler; },
      }, '#/hosts/host-a/projects/default/approvals/help:17', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await settle();
        console.log('DEBUG T1 FINAL', firstAttr(app.container, 'data-write-frozen'), firstAttr(app.container, 'data-feed-stale'), firstAttr(app.container, 'data-freeze-reason'), hostA.attemptedRequests.map((r) => `${r.method} ${r.path}`));
        expect(firstAttr(app.container, 'data-write-frozen')).toBe('false');
        expect(firstAttr(app.container, 'data-feed-stale')).toBe('false');
        expect(app.container.textContent).toContain('需要协助');
        expect(findButtons(app.container, '批准')).toHaveLength(1);

        const frozenCases: Array<{ label: string; apply: () => void; reason: string }> = [
          { label: 'host offline', apply: () => hostA.emitStatus(HOST_OFFLINE), reason: 'host_offline' },
          { label: 'disconnected', apply: () => hostA.emitStatus(DISCONNECTED), reason: 'disconnected' },
          {
            label: 'revoked',
            apply: () => hostA.emitStatus({ connected: true, hostOnline: false, phase: 'revoked' }),
            reason: 'device_revoked',
          },
          { label: 'browser offline', apply: () => app.win.window.dispatchEvent({ type: 'offline' }), reason: 'browser_offline' },
        ];
        const postsBefore = hostA.attemptedRequests.filter((r) => r.method === 'POST').length;
        for (const current of frozenCases) {
          await actAsync(async () => { current.apply(); });
          await settle(2);
          expect(firstAttr(app.container, 'data-write-frozen'), current.label).toBe('true');
          expect(firstAttr(app.container, 'data-feed-stale'), current.label).toBe('true');
          expect(firstAttr(app.container, 'data-freeze-reason'), current.label).toBe(current.reason);
          expect(app.container.textContent).toContain('需要协助');
          expect(findButtons(app.container, '批准').every(isDisabled)).toBe(true);
          expect(findButtons(app.container, '打回').every(isDisabled)).toBe(true);
          expect(findButtons(app.container, '派活').every(isDisabled)).toBe(true);
          expect(firstAttr(app.container, 'data-frozen')).toBe('true');
        }
        await actAsync(async () => { await retained!(makeItem({ id: 'help:17' }), 'approve'); });
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST').length).toBe(postsBefore);
        expect(hostA.attemptedRequests.filter((r) => r.method === 'POST' && r.path === '/api/v1/intents')).toEqual([]);

        holdReconnectFeed = true;
        await actAsync(async () => {
          hostA.emitStatus(ONLINE);
          app.win.window.dispatchEvent({ type: 'online' });
        });
        await settle(3);
        expect(firstAttr(app.container, 'data-write-frozen')).toBe('true');
        expect(firstAttr(app.container, 'data-freeze-reason')).toBe('syncing_stale');
        expect(app.container.textContent).toContain('连接已恢复，正在同步最新状态…');
        expect(findButtons(app.container, '批准').every(isDisabled)).toBe(true);

        await actAsync(async () => {
          reconnectFeed.resolve({ status: 200, body: makeFeed('host-a', 'default', 2) });
          await flushAsync();
          await flushAsync();
        });
        await settle();
        expect(firstAttr(app.container, 'data-write-frozen')).toBe('false');
        expect(firstAttr(app.container, 'data-feed-stale')).toBe('false');
      } finally {
        await app.dispose();
      }
    });

    it('2. VoiceBar frozen suppression and async late-result discard (AC-S6-02a)', async () => {
      const posted: string[] = [];
      const gate = deferred<{ status: number; body: { ok?: boolean } }>();
      let hold = false;
      const transport: RemoteTransport = {
        mode: 'relay_e2ee',
        request: async <T = unknown>(method: 'GET' | 'POST', path: string): Promise<{ status: number; body: T }> => {
          posted.push(`${method} ${path}`);
          if (hold) return (await gate.promise) as { status: number; body: T };
          return { status: 200, body: { ok: true } as T };
        },
        onEvent: () => () => {},
        onStatus: () => () => {},
        close: () => {},
      };
      const dispatched: string[] = [];
      const onDispatched = (notice: string) => { dispatched.push(notice); };
      const view = mountElement(createElement(VoiceBar, {
        transport, projectId: 'default', onDispatched, frozen: true,
      }));
      try {
        await view.render(createElement(VoiceBar, {
          transport, projectId: 'default', onDispatched, frozen: true,
        }));
        expect(firstAttr(view.container, 'data-frozen')).toBe('true');
        const buttons = findByTag(view.container, 'BUTTON');
        const input = findByTag(view.container, 'INPUT')[0]!;
        expect(buttons.length).toBeGreaterThan(0);
        expect(buttons.every(isDisabled)).toBe(true);
        expect(isDisabled(input)).toBe(true);
        setInputText(input, '部署服务');
        clickButton(view.container, '派活');
        expect(posted).toEqual([]);
        expect(dispatched).toEqual([]);

        await view.render(createElement(VoiceBar, {
          transport, projectId: 'default', onDispatched, frozen: false,
        }));
        expect(firstAttr(view.container, 'data-frozen')).toBe('false');
        setInputText(findByTag(view.container, 'INPUT')[0]!, '部署服务');
        hold = true;
        await actAsync(async () => { clickButton(view.container, '派活'); });
        expect(posted).toEqual(['POST /api/v1/voice/intake']);
        await view.render(createElement(VoiceBar, {
          transport, projectId: 'default', onDispatched, frozen: true,
        }));
        await actAsync(async () => {
          gate.resolve({ status: 200, body: { ok: true } });
          await flushAsync();
        });
        expect(dispatched.filter((n) => n.includes('已加密下发指令'))).toEqual([]);
      } finally {
        await view.dispose();
      }
    });

    it('3. mounted App Service Worker navigation message validation (AC-S6-02b)', async () => {
      const storage = createMemoryStorage();
      const keys = await generateX25519KeyPair();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
      switchActiveHost(book, book.hosts[0]!.id, storage);
      const hostA = createControllableTransport('host-a', feeds);
      const fakeController = { scriptURL: 'https://pwa.example/sw.js', state: 'activated' };
      const listeners: Array<(event: {
        data?: unknown; source?: unknown; origin?: string;
      }) => void> = [];
      const swTarget: ServiceWorkerMessageTargetLike = {
        controller: fakeController,
        addEventListener: (_type, listener) => { listeners.push(listener); },
        removeEventListener: (_type, listener) => {
          const index = listeners.indexOf(listener);
          if (index >= 0) listeners.splice(index, 1);
        },
      };
      const app = mountApp({
        transportFactory: () => hostA.transport,
        storage,
        locks: createSerialLockManager(),
        serviceWorkerTarget: swTarget,
      }, '#/feed', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await settle();
        const origin = app.win.window.location.origin;
        const navData = {
          schema: 'synodx-sw-nav/1',
          type: 'synodx_navigate',
          fragment: '#/approvals/help:17',
        };
        await actAsync(async () => {
          for (const listener of [...listeners]) listener({ source: fakeController, origin, data: navData });
          await flushAsync();
        });
        expect(app.win.window.location.hash).toBe('#/approvals/help:17');
        expect(findButtons(app.container, '批准')).toHaveLength(1);

        await actAsync(async () => {
          for (const listener of [...listeners]) {
            listener({ source: {}, origin, data: { ...navData, fragment: '#/connect' } });
            listener({ source: fakeController, origin: 'https://evil.example', data: { ...navData, fragment: '#/connect' } });
          }
          await flushAsync();
          await flushAsync();
        });
        expect(app.win.window.location.hash).toBe('#/approvals/help:17');
      } finally {
        await app.dispose();
      }
    });

    it('4. mounted App WebPush host-removal cleanup & direct-mode guard (AC-S6-01c)', async () => {
      const keys = await generateX25519KeyPair();
      const storage = createMemoryStorage();
      storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
      let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
      const profileFields = {
        clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
        clientPublicKey: keys.publicKey,
        deviceId: 'dev-1',
        keyEpoch: 1,
      };
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-a', hostPublicKey: 'pub-a', ...profileFields,
      }), { storage, nowMs: 1 });
      book = upsertHostProfile(book, makeProfile({
        hostId: 'host-b', hostPublicKey: 'pub-b', ...profileFields,
      }), { storage, nowMs: 2 });
      const entryA = book.hosts.find((h) => h.profile.hostId === 'host-a')!.id;
      book = switchActiveHost(book, entryA, storage);
      const profileA = loadHostProfileBook(storage).hosts.find((h) => h.id === entryA)!.profile;
      const vapidBytes = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
      const endpoint = 'https://push.example/sub-host-a';
      saveWebPushOwner({
        entryId: entryA,
        hostId: profileA.hostId,
        deviceId: profileA.deviceId ?? 'dev-1',
        clientPublicKey: profileA.clientPublicKey ?? '',
        keyEpoch: profileA.keyEpoch ?? 1,
        applicationServerKey: toBase64Url(vapidBytes),
        endpoint,
      }, storage);
      let unsubscribes = 0;
      const pushRegistration: PushRegistrationLike = {
        pushManager: {
          getSubscription: async () => ({
            endpoint,
            options: { applicationServerKey: vapidBytes },
            unsubscribe: async () => { unsubscribes += 1; return true; },
          }),
          subscribe: async () => { throw new Error('unexpected_push_subscribe'); },
        },
      };
      const unsubscribePost = deferred<{ status: number; body: MobileFeedSnapshot }>();
      const hostA = createControllableTransport('host-a', {
        ...feeds,
        responseOverride: (call) => (call.method === 'POST' && call.path === '/api/v1/remote/webpush/unsubscribe'
          ? unsubscribePost.promise
          : null),
      });
      (hostA.transport as unknown as { capabilities?: { webPushManagement: boolean } }).capabilities = {
        webPushManagement: true,
      };
      const app = mountApp({
        transportFactory: () => hostA.transport,
        storage,
        locks: createSerialLockManager(),
        pushRegistration,
      }, '#/connect', storage);
      try {
        await app.render();
        await actAsync(async () => { hostA.emitStatus(ONLINE); });
        await settle();
        expect(storage.getItem(WEBPUSH_OWNER_STORAGE_KEY)).not.toBeNull();
        const removeA = findButtons(app.container, '移除')
          .find((node) => node.parentNode?.textContent.includes('host-a'));
        expect(removeA).toBeTruthy();
        await actAsync(async () => { removeA!.dispatchEvent({ type: 'click' }); });
        await settle();
        await actAsync(async () => {
          unsubscribePost.resolve({ status: 200, body: makeFeed('host-a', 'default', 1) });
          await flushAsync();
        });
        await settle();
        expect(storage.getItem(WEBPUSH_OWNER_STORAGE_KEY)).toBeNull();
        expect(unsubscribes).toBe(1);
      } finally {
        await app.dispose();
      }

      const { storage: directStorage } = makeTwoHostStorage();
      const directTransport = createControllableTransport('host-a', feeds);
      (directTransport.transport as unknown as { capabilities?: { webPushManagement: boolean } }).capabilities = {
        webPushManagement: false,
      };
      const directApp = mountApp({
        transportFactory: () => directTransport.transport,
        storage: directStorage,
        locks: createSerialLockManager(),
        pushRegistration,
      }, '#/connect', directStorage);
      try {
        await directApp.render();
        await actAsync(async () => { directTransport.emitStatus(ONLINE); });
        await settle();
        const toggle = findButtons(directApp.container, '开启 WebPush 通知')[0]!;
        console.log('DEBUG T4', { disabled: (toggle as unknown as { disabled?: boolean }).disabled, attr: toggle.getAttribute('disabled') });
        expect(toggle).toBeTruthy();
        expect(isDisabled(toggle)).toBe(true);
        expect(directApp.container.textContent).toContain('当前连接不支持 WebPush 管理');
      } finally {
        await directApp.dispose();
      }
    });

    describe('S6-WP4-R1-REV-001..010 targeted regressions', () => {
      const VAPID_1 = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
      const VAPID_2 = Uint8Array.from([9, 10, 11, 12, 13, 14, 15, 16]);
      const VAPID_KEY_1 = toBase64Url(VAPID_1);
      const VAPID_KEY_2 = toBase64Url(VAPID_2);
      const savedNotification = (globalThis as unknown as { Notification?: unknown }).Notification;
      const setNotification = (value: unknown) => {
        (globalThis as unknown as { Notification?: unknown }).Notification = value;
      };
      beforeEach(() => setNotification({ permission: 'granted', requestPermission: async () => 'granted' }));
      afterEach(() => setNotification(savedNotification));

      async function makeActiveBook() {
        const keys = await generateX25519KeyPair();
        const storage = createMemoryStorage();
        storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
        let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
        const profileFields = {
          clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
          clientPublicKey: keys.publicKey,
          deviceId: 'dev-1',
          keyEpoch: 1,
        };
        book = upsertHostProfile(book, makeProfile({
          hostId: 'host-a', hostPublicKey: 'pub-a', ...profileFields,
        }), { storage, nowMs: 1 });
        book = upsertHostProfile(book, makeProfile({
          hostId: 'host-b', hostPublicKey: 'pub-b', ...profileFields,
        }), { storage, nowMs: 2 });
        const entryA = book.hosts.find((h) => h.profile.hostId === 'host-a')!.id;
        const entryB = book.hosts.find((h) => h.profile.hostId === 'host-b')!.id;
        book = switchActiveHost(book, entryA, storage);
        return { storage, entryA, entryB, keys };
      }

      function makePushFixture(options: {
        vapidKey?: string;
        owner?: WebPushOwnerRecord | null;
        storage?: StorageLike;
        existingKey?: Uint8Array;
        existingEndpoint?: string;
        freshKey?: Uint8Array;
        freshEndpoint?: string;
      } = {}) {
        const storage = options.storage ?? createMemoryStorage();
        const requests: Array<{ method: string; path: string; body?: unknown }> = [];
        const subscribeCalls: unknown[] = [];
        const existingUnsubscribes: number[] = [];
        const freshUnsubscribes: number[] = [];
        const localUnsubscribes: number[] = [];
        const vapidKey = options.vapidKey ?? VAPID_KEY_1;
        const profile = makeProfile({ hostId: 'host-1', clientPublicKey: 'client-pub-1', deviceId: 'dev-1' });
        const endpoint = options.existingEndpoint ?? 'https://push.example/sub-1';
        const owner: WebPushOwnerRecord = {
          entryId: 'entry-1',
          hostId: profile.hostId,
          deviceId: profile.deviceId ?? 'dev-1',
          clientPublicKey: profile.clientPublicKey ?? '',
          keyEpoch: profile.keyEpoch ?? 1,
          applicationServerKey: vapidKey,
          endpoint,
        };
        if (options.owner) saveWebPushOwner(options.owner, storage);
        else if (options.owner === undefined && options.storage === undefined) saveWebPushOwner(owner, storage);
        const existing: PushSubscriptionLike = {
          endpoint,
          options: { applicationServerKey: options.existingKey ?? VAPID_1 },
          unsubscribe: async () => { existingUnsubscribes.push(1); localUnsubscribes.push(1); return true; },
          toJSON: () => ({ endpoint, keys: { p256dh: 'p', auth: 'a' } }),
        };
        const freshEndpoint = options.freshEndpoint ?? 'https://push.example/sub-fresh';
        const fresh: PushSubscriptionLike = {
          endpoint: freshEndpoint,
          options: { applicationServerKey: options.freshKey ?? VAPID_1 },
          unsubscribe: async () => { freshUnsubscribes.push(1); localUnsubscribes.push(1); return true; },
          toJSON: () => ({ endpoint: freshEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
        };
        const transport: RemoteTransport = {
          mode: 'relay_e2ee',
          capabilities: { webPushManagement: true },
          async request<T = unknown>(
            method: 'GET' | 'POST',
            path: string,
            init?: { query?: Record<string, string>; body?: Record<string, unknown> },
          ): Promise<{ status: number; body: T }> {
            requests.push({ method, path, body: init?.body });
            if (method === 'GET' && path === WEBPUSH_VAPID_KEY_PATH) {
              return { status: 200, body: { enabled: true, public_key: vapidKey } as T };
            }
            return { status: 200, body: { ok: true } as T };
          },
          onEvent: () => () => {},
          onStatus: () => () => {},
          close: () => {},
        };
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => existing,
            subscribe: async (subscribeOptions) => {
              subscribeCalls.push(subscribeOptions);
              return fresh;
            },
          },
        };
        return {
          storage, transport, registration, requests, subscribeCalls,
          existingUnsubscribes, freshUnsubscribes, localUnsubscribes, owner, profile, existing, fresh,
        };
      }

      function makeWebPushTransport(hostId: string, vapidKey: string) {
        const t = createControllableTransport(hostId, {
          ...feeds,
          responseOverride: (call) => {
            if (call.method === 'GET' && call.path === WEBPUSH_VAPID_KEY_PATH) {
              return Promise.resolve({
                status: 200,
                body: { enabled: true, public_key: vapidKey } as unknown as MobileFeedSnapshot,
              });
            }
            if (
              call.method === 'POST'
              && (call.path === WEBPUSH_UNSUBSCRIBE_PATH || call.path === WEBPUSH_SUBSCRIBE_PATH)
            ) {
              return Promise.resolve({ status: 200, body: makeFeed(hostId, 'default', 1) });
            }
            return null;
          },
        });
        (t.transport as unknown as { capabilities?: { webPushManagement: boolean } }).capabilities = {
          webPushManagement: true,
        };
        return t;
      }

      // REV-001: production default <App /> (no pushRegistration prop) resolves registration from SW ready
      it('REV-001: default App resolves pushRegistration from serviceWorkerTarget.ready and runs reconciliation', async () => {
        const { storage, entryA } = await makeActiveBook();
        const profileA = loadHostProfileBook(storage).hosts.find((h) => h.id === entryA)!.profile;
        const endpoint = 'https://push.example/sub-host-a';
        let localUnsubscribes = 0;
        const pushRegistration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => ({
              endpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { localUnsubscribes += 1; return true; },
            }),
            subscribe: async () => { throw new Error('unexpected_subscribe'); },
          },
        };
        // Owner belongs to a removed host so load reconciliation must clear + unsubscribe it.
        saveWebPushOwner({
          entryId: 'entry-removed',
          hostId: 'host-removed',
          deviceId: 'dev-1',
          clientPublicKey: profileA.clientPublicKey ?? '',
          keyEpoch: 1,
          applicationServerKey: VAPID_KEY_1,
          endpoint,
        }, storage);
        const hostA = createControllableTransport('host-a', feeds);
        (hostA.transport as unknown as { capabilities?: { webPushManagement: boolean } }).capabilities = {
          webPushManagement: true,
        };
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage,
          locks: createSerialLockManager(),
          serviceWorkerTarget: { ready: Promise.resolve(pushRegistration) },
        }, '#/connect', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          const toggle = findButtons(app.container, '开启 WebPush 通知')[0]!;
          expect(toggle).toBeTruthy();
          expect(isDisabled(toggle)).toBe(false);
          expect(readWebPushOwner(storage)).toBeNull();
          expect(localUnsubscribes).toBe(1);
        } finally {
          await app.dispose();
        }
      });

      // REV-002: saved-host removal with matching persisted owner -> single remote POST and single local unsubscribe
      it('REV-002: saved-host removal issues exactly one remote POST and one local unsubscribe (immediate + delayed)', async () => {
        for (const delayed of [false, true]) {
          const { storage, entryA } = await makeActiveBook();
          const profileA = loadHostProfileBook(storage).hosts.find((h) => h.id === entryA)!.profile;
          const endpoint = `https://push.example/sub-${delayed ? 'delayed' : 'immediate'}`;
          saveWebPushOwner({
            entryId: entryA,
            hostId: profileA.hostId,
            deviceId: profileA.deviceId ?? 'dev-1',
            clientPublicKey: profileA.clientPublicKey ?? '',
            keyEpoch: profileA.keyEpoch ?? 1,
            applicationServerKey: VAPID_KEY_1,
            endpoint,
          }, storage);
          let localUnsubscribes = 0;
          const pushRegistration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => ({
                endpoint,
                options: { applicationServerKey: VAPID_1 },
                unsubscribe: async () => { localUnsubscribes += 1; return true; },
              }),
              subscribe: async () => { throw new Error('unexpected_subscribe'); },
            },
          };
          const gate = deferred<{ status: number; body: MobileFeedSnapshot }>();
          const hostA = createControllableTransport('host-a', {
            ...feeds,
            responseOverride: (call) => (call.method === 'POST' && call.path === WEBPUSH_UNSUBSCRIBE_PATH
              ? (delayed ? gate.promise : Promise.resolve({ status: 200, body: makeFeed('host-a', 'default', 1) }))
              : null),
          });
          (hostA.transport as unknown as { capabilities?: { webPushManagement: boolean } }).capabilities = {
            webPushManagement: true,
          };
          const app = mountApp({
            transportFactory: () => hostA.transport,
            storage,
            locks: createSerialLockManager(),
            pushRegistration,
          }, '#/connect', storage);
          try {
            await app.render();
            await actAsync(async () => { hostA.emitStatus(ONLINE); });
            await settle();
            const removeA = findButtons(app.container, '移除')
              .find((node) => node.parentNode?.textContent.includes('host-a'));
            expect(removeA).toBeTruthy();
            await actAsync(async () => { removeA!.dispatchEvent({ type: 'click' }); });
            await settle();
            if (delayed) {
              await actAsync(async () => {
                gate.resolve({ status: 200, body: makeFeed('host-a', 'default', 1) });
                await flushAsync();
              });
              await settle();
            }
            expect(hostA.transport.attemptedRequests.filter(
              (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
            )).toHaveLength(1);
            expect(localUnsubscribes).toBe(1);
            expect(readWebPushOwner(storage)).toBeNull();
          } finally {
            await app.dispose();
          }
        }
      });

      // REV-003: bounded old-host cleanup + exactly one local unsubscribe on integrated takeover
      it('REV-003: bounded old-host cleanup never hangs; App takeover unsubscribes locally once', async () => {
        const f = makePushFixture({
          owner: {
            entryId: 'other-entry', hostId: 'host-other', deviceId: 'dev-1',
            clientPublicKey: 'client-other', keyEpoch: 1,
            applicationServerKey: VAPID_KEY_1, endpoint: 'https://push.example/old',
          },
        });
        const neverResolving = () => new Promise<void>(() => undefined);
        const unit = await enableWebPushForProfile({
          transport: f.transport,
          registration: f.registration,
          entryId: 'entry-1',
          profile: f.profile,
          storage: f.storage,
          unsubscribeOldHost: neverResolving,
          oldHostCleanupTimeoutMs: 25,
        });
        expect(unit.ok).toBe(true);
        expect(f.localUnsubscribes).toHaveLength(1);
        expect(f.subscribeCalls).toHaveLength(1);

        for (const vapidKey of [VAPID_KEY_1, VAPID_KEY_2]) {
          const { storage, entryA, entryB } = await makeActiveBook();
          const book = loadHostProfileBook(storage);
          const profileA = book.hosts.find((h) => h.id === entryA)!.profile;
          const endpointA = 'https://push.example/sub-a';
          const endpointB = 'https://push.example/sub-b';
          saveWebPushOwner({
            entryId: entryA,
            hostId: profileA.hostId,
            deviceId: profileA.deviceId ?? 'dev-1',
            clientPublicKey: profileA.clientPublicKey ?? '',
            keyEpoch: profileA.keyEpoch ?? 1,
            applicationServerKey: VAPID_KEY_1,
            endpoint: endpointA,
          }, storage);
          saveHostProfileBook({ ...book, activeId: entryB }, storage);
          let localUnsubscribes = 0;
          let subscribeCount = 0;
          const pushRegistration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => ({
                endpoint: endpointA,
                options: { applicationServerKey: VAPID_1 },
                unsubscribe: async () => { localUnsubscribes += 1; return true; },
              }),
              subscribe: async () => {
                subscribeCount += 1;
                return {
                  endpoint: endpointB,
                  options: { applicationServerKey: vapidKey === VAPID_KEY_1 ? VAPID_1 : VAPID_2 },
                  unsubscribe: async () => { localUnsubscribes += 1; return true; },
                  toJSON: () => ({ endpoint: endpointB, keys: { p256dh: 'p', auth: 'a' } }),
                };
              },
            },
          };
          const hostA = makeWebPushTransport('host-a', VAPID_KEY_1);
          const hostB = makeWebPushTransport('host-b', vapidKey);
          const app = mountApp({
            transportFactory: (profile) => (profile.hostId === 'host-a' ? hostA.transport : hostB.transport),
            storage,
            locks: createSerialLockManager(),
            pushRegistration,
            oldHostCleanupTimeoutMs: 25,
          }, '#/connect', storage);
          try {
            await app.render();
            await actAsync(async () => { hostA.emitStatus(ONLINE); hostB.emitStatus(ONLINE); });
            await settle();
            expect(readWebPushOwner(storage)?.entryId).toBe(entryA);
            const toggle = findButtons(app.container, '开启 WebPush 通知')[0]!;
            expect(isDisabled(toggle)).toBe(false);
            await actAsync(async () => { toggle.dispatchEvent({ type: 'click' }); });
            await settle();
            await actAsync(async () => { await new Promise((resolve) => setTimeout(resolve, 40)); });
            await settle();
            expect(localUnsubscribes).toBe(1);
            expect(subscribeCount).toBe(1);
            expect(readWebPushOwner(storage)?.entryId).toBe(entryB);
          } finally {
            await app.dispose();
          }
        }
      });

      // REV-004: delayed reconciliation CAS owner check
      it('REV-004: delayed reconciliation preserves owner C persisted while getSubscription was held', async () => {
        const storage = createMemoryStorage();
        let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
        book = upsertHostProfile(book, makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a' }), { storage, nowMs: 1 });
        const ownerB: WebPushOwnerRecord = {
          entryId: 'entry-b', hostId: 'host-b', deviceId: 'dev-1',
          clientPublicKey: 'client-pub-b', keyEpoch: 1,
          applicationServerKey: VAPID_KEY_1, endpoint: 'https://push.example/sub-b',
        };
        saveWebPushOwner(ownerB, storage);
        const ownerC: WebPushOwnerRecord = {
          ...ownerB, entryId: 'entry-c', hostId: 'host-c',
          clientPublicKey: 'client-pub-c', endpoint: 'https://push.example/sub-c',
        };
        const gate = deferred<PushSubscriptionLike>();
        let localUnsubscribes = 0;
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: () => gate.promise,
            subscribe: async () => { throw new Error('unexpected_subscribe'); },
          },
        };
        const pending = reconcileWebPushOwnerOnLoad({ hostBook: book, registration, storage });
        saveWebPushOwner(ownerC, storage);
        gate.resolve({
          endpoint: ownerB.endpoint,
          options: { applicationServerKey: VAPID_1 },
          unsubscribe: async () => { localUnsubscribes += 1; return true; },
        });
        expect(await pending).toEqual({ cleared: false, unsubscribed: false });
        expect(readWebPushOwner(storage)).toEqual(ownerC);
        expect(localUnsubscribes).toBe(0);
      });

      // REV-005: canonical sw.js deep-link parity (warm postMessage and cold openWindow)
      it('REV-005: actual public/sw.js preserves scoped deep links and rejects invalid routes', async () => {
        const swSource = readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');
        type SwListener = (event: {
          data?: { json: () => unknown };
          notification?: { close: () => void; data?: unknown };
          waitUntil: (promise: Promise<unknown>) => void;
        }) => void;
        const listeners = new Map<string, SwListener[]>();
        const notifications: Array<{ options: { data?: { fragment?: string } } }> = [];
        const messages: Array<{ schema: string; type: string; fragment: string }> = [];
        const opened: string[] = [];
        const waits: Promise<unknown>[] = [];
        let windowClients: Array<{
          url: string;
          focus: () => Promise<void>;
          postMessage: (msg: { schema: string; type: string; fragment: string }) => void;
        }> = [];
        const fakeSelf = {
          addEventListener(type: string, listener: SwListener) {
            const arr = listeners.get(type) ?? [];
            arr.push(listener);
            listeners.set(type, arr);
          },
          registration: {
            scope: 'https://pwa.example/app/',
            showNotification: async (_title: string, options: { data?: { fragment?: string } }) => {
              notifications.push({ options });
            },
          },
          clients: {
            matchAll: async () => windowClients,
            openWindow: async (url: string) => { opened.push(url); },
          },
        };
        new Function('self', swSource)(fakeSelf);
        const pushFragment = async (fragment: string) => {
          listeners.get('push')![0]!({
            data: { json: () => ({ title: 'T', summary: 'S', target_id: 'help:901', deep_link_fragment: fragment }) },
            waitUntil: (p) => { waits.push(p); },
          });
          await Promise.all(waits.splice(0));
          return notifications[notifications.length - 1]?.options.data?.fragment;
        };
        const clickFragment = async (fragment: string) => {
          listeners.get('notificationclick')![0]!({
            notification: { close: () => {}, data: { fragment } },
            waitUntil: (p) => { waits.push(p); },
          });
          await Promise.all(waits.splice(0));
          return { messages: messages.splice(0), opened: opened.splice(0) };
        };
        const valid = '#/hosts/pc-home/projects/pr:1/approvals/help:901';
        expect(await pushFragment(valid)).toBe(valid);
        windowClients = [{
          url: 'https://pwa.example/app/#/approvals',
          focus: async () => {},
          postMessage: (m) => { messages.push(m); },
        }];
        const warm = await clickFragment(valid);
        expect(warm.messages).toEqual([{ schema: 'synodx-sw-nav/1', type: 'synodx_navigate', fragment: valid }]);
        expect(warm.opened).toEqual([]);
        windowClients = [];
        const cold = await clickFragment(valid);
        expect(cold.opened).toEqual([`https://pwa.example/app/${valid}`]);
        for (const invalid of [
          '#/tasks', '#/events', '#/feed/123', `#/${'a'.repeat(321)}`, '#pair=abc', '#/hosts/pc-home/../approvals',
        ]) {
          expect(await pushFragment(invalid), invalid).toBe('#/approvals');
        }
        windowClients = [{
          url: 'https://pwa.example/app/#/approvals',
          focus: async () => {},
          postMessage: (m) => { messages.push(m); },
        }];
        expect((await clickFragment('#/tasks')).messages[0]?.fragment).toBe('#/approvals');
      });

      // REV-006: VoiceBar freeze generation invalidation and thaw recovery on SAME transport
      it('REV-006: VoiceBar discards pre-freeze send on thaw and recovers on the same transport', async () => {
        for (const resolveDuringFreeze of [true, false]) {
          const gate = deferred<{ status: number; body: { ok?: boolean } }>();
          let hold = true;
          const transport: RemoteTransport = {
            mode: 'relay_e2ee',
            request: async <T = unknown>(method: 'GET' | 'POST', path: string): Promise<{ status: number; body: T }> => {
              if (method === 'POST' && path === '/api/v1/voice/intake' && hold) {
                return (await gate.promise) as { status: number; body: T };
              }
              return { status: 200, body: { ok: true } as T };
            },
            onEvent: () => () => {},
            onStatus: () => () => {},
            close: () => {},
          };
          const dispatched: string[] = [];
          const onDispatched = (notice: string) => { dispatched.push(notice); };
          const view = mountElement(createElement(VoiceBar, {
            transport, projectId: 'default', onDispatched, frozen: false,
          }));
          try {
            await view.render(createElement(VoiceBar, {
              transport, projectId: 'default', onDispatched, frozen: false,
            }));
            setInputText(findByTag(view.container, 'INPUT')[0]!, '旧指令');
            await actAsync(async () => { clickButton(view.container, '派活'); });
            await view.render(createElement(VoiceBar, {
              transport, projectId: 'default', onDispatched, frozen: true,
            }));
            if (resolveDuringFreeze) {
              await actAsync(async () => {
                gate.resolve({ status: 200, body: { ok: true } });
                await flushAsync();
              });
              hold = false;
              await view.render(createElement(VoiceBar, {
                transport, projectId: 'default', onDispatched, frozen: false,
              }));
              expect(dispatched.filter((n) => n.includes('已加密下发指令'))).toEqual([]);
              expect(isDisabled(findByTag(view.container, 'INPUT')[0]!)).toBe(false);
              expect(isDisabled(findButtons(view.container, '派活')[0]!)).toBe(false);
            } else {
              hold = false;
              await view.render(createElement(VoiceBar, {
                transport, projectId: 'default', onDispatched, frozen: false,
              }));
              await actAsync(async () => {
                gate.resolve({ status: 200, body: { ok: true } });
                await flushAsync();
              });
              expect(dispatched).toEqual([]);
              expect((findByTag(view.container, 'INPUT')[0]! as unknown as { value: string }).value).toBe('旧指令');
              setInputText(findByTag(view.container, 'INPUT')[0]!, '新指令');
              await actAsync(async () => { clickButton(view.container, '派活'); });
              await settle();
              expect(dispatched).toEqual(['已加密下发指令']);
              expect((findByTag(view.container, 'INPUT')[0]! as unknown as { value: string }).value).toBe('');
            }
          } finally {
            await view.dispose();
          }
        }
      });

      // REV-007: State 5 immutable revision/scope check on regressing 7 -> 7 -> 6 feed
      it('REV-007: regressing 7 -> 7 -> 6 feed keeps State 5 locked with zero second POST', async () => {
        let seq = 0;
        const tracker = createApprovalSubmissionTracker({ keyGenerator: () => `idem-rev7-${++seq}` });
        const args = {
          entryId: 'entry-a', hostId: 'host-a', projectId: 'default',
          itemId: 'help:17', kind: 'help_request' as const, decision: 'approve' as const, expectedRevision: 7,
        };
        const begun = tracker.beginSubmit(args);
        expect(begun.ok).toBe(true);
        const key = begun.ok ? begun.key : '';
        const idem = begun.ok ? begun.idempotencyKey : '';
        expect(tracker.recordResult(key, { ok: true, status: 500 }).state).toBe('unknown_outcome_reconciling');
        tracker.reconcileWithFeed('entry-a', makeFeed('host-a', 'default', 7));
        expect(tracker.getState(key).state).toBe('retry_eligible_same_decision');
        tracker.reconcileWithFeed('entry-a', makeFeed('host-a', 'default', 6));
        expect(tracker.getState(key).state).toBe('retry_eligible_same_decision');
        expect(tracker.getState(key).idempotencyKey).toBe(idem);
        const blocked = tracker.beginSubmit({ ...args, expectedRevision: 6 });
        expect(blocked.ok).toBe(false);
        if (!blocked.ok) expect(blocked.error).toBe('submission_locked');
        const retry = tracker.beginSubmit(args);
        expect(retry.ok).toBe(true);
        if (retry.ok) expect(retry.idempotencyKey).toBe(idem);

        const { storage } = await makeActiveBook();
        let feedRev = 7;
        const hostA = createControllableTransport('host-a', {
          ...feeds,
          feedOverride: () => makeFeed('host-a', 'default', feedRev),
          responseOverride: (call) => (call.method === 'POST' && call.path === '/api/v1/intents'
            ? Promise.resolve({ status: 500, body: makeFeed('host-a', 'default', feedRev) })
            : null),
        });
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage,
          locks: createSerialLockManager(),
        }, '#/hosts/host-a/approvals/help:17', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          const approve = () => findButtons(app.container, '批准')[0]!;
          expect(isDisabled(approve())).toBe(false);
          await actAsync(async () => { approve().dispatchEvent({ type: 'click' }); });
          await settle();
          const posts = () => hostA.transport.attemptedRequests.filter(
            (r) => r.method === 'POST' && r.path === '/api/v1/intents',
          );
          expect(posts()).toHaveLength(1);
          feedRev = 6;
          await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
          await settle();
          expect(isDisabled(approve())).toBe(true);
          await actAsync(async () => { approve().dispatchEvent({ type: 'click' }); });
          await settle();
          expect(posts()).toHaveLength(1);
          feedRev = 7;
          await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
          await settle();
          expect(isDisabled(approve())).toBe(false);
        } finally {
          await app.dispose();
        }
      });

      // REV-008: strict HTTP 200 and exclusive body.inbox_revision
      it('REV-008: HTTP 201/202/204 enter State 4 and only body.inbox_revision sets acknowledgedRevision', () => {
        const begin = () => {
          let seq = 0;
          const tracker = createApprovalSubmissionTracker({ keyGenerator: () => `idem-rev8-${++seq}` });
          const begun = tracker.beginSubmit({
            entryId: 'entry-1', hostId: 'host-1', projectId: 'proj-1',
            itemId: 'help:7', kind: 'help_request', decision: 'approve', expectedRevision: 7,
          });
          if (!begun.ok) throw new Error('beginSubmit failed');
          return { tracker, key: begun.key };
        };
        for (const status of [201, 202, 204]) {
          const { tracker, key } = begin();
          const snap = tracker.recordResult(key, { ok: true, status, body: { inbox_revision: 90 } });
          expect(snap.state, String(status)).toBe('unknown_outcome_reconciling');
        }
        for (const body of [{ revision: 90 }, { expected_revision: 90 }, {}]) {
          const { tracker, key } = begin();
          const snap = tracker.recordResult(key, { ok: true, status: 200, body });
          expect(snap.state).toBe('confirmed_success_pending_refresh');
          expect(snap.acknowledgedRevision).toBe(8);
        }
        const { tracker, key } = begin();
        const snap = tracker.recordResult(key, { ok: true, status: 200, body: { inbox_revision: 12 } });
        expect(snap.state).toBe('confirmed_success_pending_refresh');
        expect(snap.acknowledgedRevision).toBe(12);
      });

      // REV-009: failed current-gen refresh freezes UI consistently until a valid 200 refresh
      it('REV-009: failed refresh keeps last feed and freezes Approve/Voice/WebPush until valid 200', async () => {
        const { storage } = await makeActiveBook();
        let failFeed = false;
        const hostA = createControllableTransport('host-a', {
          ...feeds,
          responseOverride: (call) => (call.method === 'GET'
            && call.path === '/api/v1/mobile/feed'
            && failFeed
            ? Promise.resolve({ status: 500, body: makeFeed('host-a', 'default', 1) })
            : null),
        });
        (hostA.transport as unknown as { capabilities?: { webPushManagement: boolean } }).capabilities = {
          webPushManagement: true,
        };
        const pushRegistration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => null,
            subscribe: async () => { throw new Error('unexpected_subscribe'); },
          },
        };
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage,
          locks: createSerialLockManager(),
          pushRegistration,
        }, '#/hosts/host-a/approvals/help:17', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          expect(firstAttr(app.container, 'data-write-frozen')).toBe('false');
          const webPush = () => findButtons(app.container, '开启 WebPush 通知')[0]!;
          const voiceInput = () => findByTag(app.container, 'INPUT')
            .find((n) => n.getAttribute('placeholder')?.includes('输入法语音口述'))!;
          const approve = () => findButtons(app.container, '批准')[0]!;
          expect(isDisabled(approve())).toBe(false);
          expect(isDisabled(voiceInput())).toBe(false);

          failFeed = true;
          await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
          await settle();
          expect(firstAttr(app.container, 'data-write-frozen')).toBe('true');
          expect(firstAttr(app.container, 'data-feed-stale')).toBe('true');
          expect(app.container.textContent).toContain('待办与审批（1）');
          expect(isDisabled(approve())).toBe(true);
          expect(isDisabled(voiceInput())).toBe(true);
          expect(isDisabled(findButtons(app.container, '派活')[0]!)).toBe(true);
          app.win.setHash('#/connect');
          await settle();
          expect(isDisabled(webPush())).toBe(true);
          app.win.setHash('#/hosts/host-a/approvals/help:17');
          await settle();

          failFeed = false;
          await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
          await settle();
          expect(firstAttr(app.container, 'data-write-frozen')).toBe('false');
          expect(firstAttr(app.container, 'data-feed-stale')).toBe('false');
          expect(isDisabled(approve())).toBe(false);
          expect(isDisabled(voiceInput())).toBe(false);
          app.win.setHash('#/connect');
          await settle();
          expect(isDisabled(webPush())).toBe(false);
        } finally {
          await app.dispose();
        }
      });

      // REV-010: saveWebPushOwner failure & compensating cleanup
      it('REV-010: throwing setItem and unavailable storage fail with owner_persist_failed + compensating unsubscribe', async () => {
        const throwingStorage: StorageLike = {
          getItem: () => null,
          setItem: () => { throw new Error('quota_exceeded'); },
          removeItem: () => {},
        };
        const f1 = makePushFixture({ owner: null, storage: throwingStorage });
        const res1 = await enableWebPushForProfile({
          transport: f1.transport, registration: f1.registration,
          entryId: 'entry-1', profile: f1.profile, storage: throwingStorage,
        });
        expect(res1).toEqual({ ok: false, error: 'owner_persist_failed' });
        expect(readWebPushOwner(throwingStorage)).toBeNull();
        expect(f1.requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH)).toHaveLength(1);
        expect(f1.existingUnsubscribes).toHaveLength(0);
        expect(f1.freshUnsubscribes).toHaveLength(1);

        const savedWindow = (globalThis as unknown as { window?: unknown }).window;
        try {
          Object.defineProperty(globalThis, 'window', {
            value: { localStorage: undefined }, configurable: true, writable: true,
          });
          const f2 = makePushFixture({ owner: null });
          const res2 = await enableWebPushForProfile({
            transport: f2.transport, registration: f2.registration,
            entryId: 'entry-1', profile: f2.profile,
          });
          expect(res2).toEqual({ ok: false, error: 'owner_persist_failed' });
          expect(readWebPushOwner()).toBeNull();
          expect(f2.requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH)).toHaveLength(1);
          expect(f2.existingUnsubscribes).toHaveLength(0);
          expect(f2.freshUnsubscribes).toHaveLength(1);
        } finally {
          Object.defineProperty(globalThis, 'window', {
            value: savedWindow, configurable: true, writable: true,
          });
        }
      });
    });

    describe('S6-WP4-R2-REV-001..010 + SUP-001..004 R3 regressions', () => {
      const VAPID_1 = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
      const VAPID_2 = Uint8Array.from([9, 10, 11, 12, 13, 14, 15, 16]);
      const VAPID_KEY_1 = toBase64Url(VAPID_1);
      const VAPID_KEY_2 = toBase64Url(VAPID_2);
      const savedNotification = (globalThis as unknown as { Notification?: unknown }).Notification;
      beforeEach(() => {
        (globalThis as unknown as { Notification?: unknown }).Notification = {
          permission: 'granted', requestPermission: async () => 'granted',
        };
      });
      afterEach(() => {
        (globalThis as unknown as { Notification?: unknown }).Notification = savedNotification;
      });

      async function makeBook(
        hostIds: string[],
        customStorage: ReturnType<typeof createMemoryStorage> = createMemoryStorage(),
      ) {
        const keys = await generateX25519KeyPair();
        const storage = customStorage;
        storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
        let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
        const shared = {
          clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
          deviceId: 'dev-1', keyEpoch: 1,
        };
        for (const hostId of hostIds) {
          book = upsertHostProfile(book, makeProfile({ hostId, hostPublicKey: `pub-${hostId}`, ...shared }), {
            storage, nowMs: 1,
          });
        }
        const entries = Object.fromEntries(book.hosts.map((h) => [h.profile.hostId, h.id])) as Record<string, string>;
        book = switchActiveHost(book, entries[hostIds[0]!]!, storage);
        return { storage, entries, book: loadHostProfileBook(storage) };
      }

      function ownerFor(entryId: string, profile: ConnectionProfile, endpoint: string): WebPushOwnerRecord {
        return {
          entryId, hostId: profile.hostId, deviceId: profile.deviceId ?? 'dev-1',
          clientPublicKey: profile.clientPublicKey ?? '', keyEpoch: profile.keyEpoch ?? 1,
          applicationServerKey: VAPID_KEY_1, endpoint,
        };
      }

      function makeWebPushTransport(
        hostId: string,
        responseOverride?: (call: RecordedCall) => Promise<{ status: number; body: MobileFeedSnapshot }> | null,
        vapidKey = VAPID_KEY_1,
      ) {
        const t = createControllableTransport(hostId, {
          ...feeds,
          responseOverride: (call) => {
            const override = responseOverride?.(call);
            if (override) return override;
            if (call.method === 'GET' && call.path === WEBPUSH_VAPID_KEY_PATH) {
              return Promise.resolve({
                status: 200, body: { enabled: true, public_key: vapidKey } as unknown as MobileFeedSnapshot,
              });
            }
            if (call.method === 'POST' && (call.path === WEBPUSH_UNSUBSCRIBE_PATH || call.path === WEBPUSH_SUBSCRIBE_PATH)) {
              return Promise.resolve({ status: 200, body: makeFeed(hostId, 'default', 1) });
            }
            return null;
          },
        });
        (t.transport as unknown as { capabilities?: { webPushManagement: boolean } }).capabilities = {
          webPushManagement: true,
        };
        return t;
      }

      const remoteUnsubscribeCalls = (t: { attemptedRequests: RecordedCall[] }) => t.attemptedRequests.filter(
        (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
      );

      // R2-REV-001 + R2-SUP-002: FIFO queue preserves removal cleanup while initial reconciliation holds getSubscription.
      it('R2-REV-001 + R2-SUP-002: FIFO queue preserves removal cleanup while initial reconciliation getSubscription is held', async () => {
        const { storage, entries, book } = await makeBook(['host-a']);
        const profileA = book.hosts.find((h) => h.id === entries['host-a'])!.profile;
        const endpoint = 'https://push.example/sub-a';
        saveWebPushOwner(ownerFor(entries['host-a']!, profileA, endpoint), storage);
        const subGate = deferred<PushSubscriptionLike>();
        let localUnsubscribes = 0;
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: () => subGate.promise,
            subscribe: async () => { throw new Error('unexpected_subscribe'); },
          },
        };
        const hostA = makeWebPushTransport('host-a');
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage, locks: createSerialLockManager(), pushRegistration: registration,
        }, '#/connect', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          expect(remoteUnsubscribeCalls(hostA)).toHaveLength(0);
          const removeA = findButtons(app.container, '移除')
            .find((node) => node.parentNode?.textContent.includes('host-a'));
          expect(removeA).toBeTruthy();
          await actAsync(async () => { removeA!.dispatchEvent({ type: 'click' }); });
          await settle();
          expect(remoteUnsubscribeCalls(hostA)).toHaveLength(0);
          expect(localUnsubscribes).toBe(0);
          await actAsync(async () => {
            subGate.resolve({
              endpoint, options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { localUnsubscribes += 1; return true; },
            });
            await flushAsync();
            // The queued removal cleanup may open a temporary transport for the old
            // profile; emit ONLINE so its readiness gate resolves.
            hostA.emitStatus(ONLINE);
            await flushAsync();
          });
          await settle();
          expect(remoteUnsubscribeCalls(hostA)).toHaveLength(1);
          expect(localUnsubscribes).toBe(1);
          expect(readWebPushOwner(storage)).toBeNull();
        } finally {
          await app.dispose();
        }
      });

      // R2-REV-002: removal while serviceWorkerTarget.ready pending defers local unsubscribe, not remote POST.
      it('R2-REV-002: removal while serviceWorkerTarget.ready is pending posts remotely then unsubscribes on ready', async () => {
        const { storage, entries, book } = await makeBook(['host-a']);
        const profileA = book.hosts.find((h) => h.id === entries['host-a'])!.profile;
        const endpoint = 'https://push.example/sub-sw';
        saveWebPushOwner(ownerFor(entries['host-a']!, profileA, endpoint), storage);
        const swReady = deferred<PushRegistrationLike>();
        let unsubscribed = false;
        let localUnsubscribes = 0;
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => ({
              endpoint, options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => {
                if (unsubscribed) return true;
                unsubscribed = true;
                localUnsubscribes += 1;
                return true;
              },
            }),
            subscribe: async () => { throw new Error('unexpected_subscribe'); },
          },
        };
        const hostA = makeWebPushTransport('host-a');
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage, locks: createSerialLockManager(),
          serviceWorkerTarget: { ready: swReady.promise },
          oldHostCleanupTimeoutMs: 25,
        }, '#/connect', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          const removeA = findButtons(app.container, '移除')
            .find((node) => node.parentNode?.textContent.includes('host-a'));
          expect(removeA).toBeTruthy();
          await actAsync(async () => { removeA!.dispatchEvent({ type: 'click' }); });
          await settle();
          expect(remoteUnsubscribeCalls(hostA)).toHaveLength(1);
          expect(localUnsubscribes).toBe(0);
          await actAsync(async () => {
            swReady.resolve(registration);
            await flushAsync();
          });
          await settle();
          expect(localUnsubscribes).toBe(1);
          expect(readWebPushOwner(storage)).toBeNull();
        } finally {
          await app.dispose();
        }
      });

      // R2-REV-003: temporary transport readiness gate, active transport reuse, close on completion and timeout.
      it('R2-REV-003: temporary unsubscribe transport waits for online status, reuses active transport, closes on completion and timeout', async () => {
        const endpointOld = 'https://push.example/old';
        const endpointFresh = 'https://push.example/fresh';
        // Held getSubscription preserves the initial owner through reconciliation;
        // resolving it with the owner's VAPID_1 subscription plus a rotated VAPID_2
        // key on the transport forces a genuine takeover with the old owner intact.
        const makeHeldTakeoverRegistration = () => {
          const gate = deferred<PushSubscriptionLike | null>();
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: () => gate.promise,
              subscribe: async () => ({
                endpoint: endpointFresh, options: { applicationServerKey: VAPID_2 },
                unsubscribe: async () => true,
                toJSON: () => ({ endpoint: endpointFresh, keys: { p256dh: 'p', auth: 'a' } }),
              }),
            },
          };
          const settleReconciliation = async (app: ReturnType<typeof mountApp>) => {
            await actAsync(async () => {
              gate.resolve({
                endpoint: endpointOld, options: { applicationServerKey: VAPID_1 },
                unsubscribe: async () => true,
              });
              await flushAsync();
            });
            await settle();
          };
          return { registration, settleReconciliation };
        };
        const clickEnable = async (app: ReturnType<typeof mountApp>) => {
          const toggle = findButtons(app.container, '开启 WebPush 通知')[0]!;
          expect(isDisabled(toggle)).toBe(false);
          await actAsync(async () => { toggle.dispatchEvent({ type: 'click' }); });
          await settle();
        };

        // (a) matching active online transport scope is reused: no temporary transport created.
        {
          const keys = await generateX25519KeyPair();
          const storage = createMemoryStorage();
          storage.map.set(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
          const shared = {
            clientPrivateKeyPkcs8: keys.privateKeyPkcs8, clientPublicKey: keys.publicKey,
            deviceId: 'dev-1', keyEpoch: 1,
          };
          let book: HostProfileBook = { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
          const profileA1 = makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a1', ...shared });
          const profileA2 = makeProfile({ hostId: 'host-a', hostPublicKey: 'pub-a2', ...shared });
          book = upsertHostProfile(book, profileA1, { storage, nowMs: 1 });
          book = upsertHostProfile(book, profileA2, { storage, nowMs: 2 });
          const entryA1 = deriveHostEntryId(profileA1);
          const entryA2 = deriveHostEntryId(profileA2);
          book = switchActiveHost(book, entryA1, storage);
          saveWebPushOwner(ownerFor(entryA2, profileA2, endpointOld), storage);
          const hostA = makeWebPushTransport('host-a', undefined, VAPID_KEY_2);
          const { registration, settleReconciliation } = makeHeldTakeoverRegistration();
          let factoryCalls = 0;
          // Two same-scope host-a entries make '#/connect' resolve as an ambiguous
          // deep link on mount, which advances the session generation and freezes
          // writes; mount on an empty hash and open the connect tab directly.
          const app = mountApp({
            transportFactory: (profile) => { factoryCalls += 1; expect(profile.hostId).toBe('host-a'); return hostA.transport; },
            storage, locks: createSerialLockManager(), pushRegistration: registration,
          }, '', storage);
          try {
            await app.render();
            await actAsync(async () => { hostA.emitStatus(ONLINE); });
            await settle();
            await settleReconciliation(app);
            await actAsync(async () => {
              findButtons(app.container, '连接')[0]!.dispatchEvent({ type: 'click' });
            });
            await settle();
            await clickEnable(app);
            expect(remoteUnsubscribeCalls(hostA).filter(
              (r) => r.options?.body?.endpoint === endpointOld,
            )).toHaveLength(1);
            expect(factoryCalls).toBe(1);
            expect(readWebPushOwner(storage)?.entryId).toBe(entryA1);
          } finally {
            await app.dispose();
          }
        }

        // (b) temporary transport waits for connected && hostOnline, then closes on completion.
        {
          const { storage, entries, book } = await makeBook(['host-a', 'host-b']);
          const profileB = book.hosts.find((h) => h.id === entries['host-b'])!.profile;
          saveWebPushOwner(ownerFor(entries['host-b']!, profileB, endpointOld), storage);
          const hostA = makeWebPushTransport('host-a', undefined, VAPID_KEY_2);
          const tempB = makeWebPushTransport('host-b');
          const { registration, settleReconciliation } = makeHeldTakeoverRegistration();
          const app = mountApp({
            transportFactory: (profile) => (profile.hostId === 'host-b' ? tempB.transport : hostA.transport),
            storage, locks: createSerialLockManager(), pushRegistration: registration,
          }, '#/connect', storage);
          try {
            await app.render();
            await actAsync(async () => { hostA.emitStatus(ONLINE); });
            await settle();
            await settleReconciliation(app);
            await clickEnable(app);
            expect(remoteUnsubscribeCalls(tempB)).toHaveLength(0);
            expect(tempB.closeCount).toBe(0);
            await actAsync(async () => { tempB.emitStatus(HOST_OFFLINE); });
            await settle();
            expect(remoteUnsubscribeCalls(tempB)).toHaveLength(0);
            expect(tempB.closeCount).toBe(0);
            await actAsync(async () => { tempB.emitStatus(ONLINE); });
            await settle();
            expect(remoteUnsubscribeCalls(tempB)).toHaveLength(1);
            expect(tempB.closeCount).toBe(1);
            expect(readWebPushOwner(storage)?.entryId).toBe(entries['host-a']);
          } finally {
            await app.dispose();
          }
        }

        // (c) temporary transport closes once on timeout without posting.
        {
          const { storage, entries, book } = await makeBook(['host-a', 'host-b']);
          const profileB = book.hosts.find((h) => h.id === entries['host-b'])!.profile;
          saveWebPushOwner(ownerFor(entries['host-b']!, profileB, endpointOld), storage);
          const hostA = makeWebPushTransport('host-a', undefined, VAPID_KEY_2);
          const tempB = makeWebPushTransport('host-b');
          const { registration, settleReconciliation } = makeHeldTakeoverRegistration();
          const app = mountApp({
            transportFactory: (profile) => (profile.hostId === 'host-b' ? tempB.transport : hostA.transport),
            storage, locks: createSerialLockManager(), pushRegistration: registration,
            oldHostCleanupTimeoutMs: 25,
          }, '#/connect', storage);
          try {
            await app.render();
            await actAsync(async () => { hostA.emitStatus(ONLINE); });
            await settle();
            await settleReconciliation(app);
            await clickEnable(app);
            expect(remoteUnsubscribeCalls(tempB)).toHaveLength(0);
            expect(tempB.closeCount).toBe(1);
            expect(readWebPushOwner(storage)?.entryId).toBe(entries['host-a']);
          } finally {
            await app.dispose();
          }
        }
      });

      // R2-REV-004: delayed postSubscribe CAS sees newer owner C and aborts cleanly.
      it('R2-REV-004: delayed postSubscribe vs concurrent newer owner C aborts and preserves owner C', async () => {
        const storage = createMemoryStorage();
        const profile = makeProfile({ hostId: 'host-1', clientPublicKey: 'client-pub-1', deviceId: 'dev-1' });
        const ownerB: WebPushOwnerRecord = {
          entryId: 'entry-b', hostId: 'host-1', deviceId: 'dev-1', clientPublicKey: 'client-pub-1',
          keyEpoch: 1, applicationServerKey: VAPID_KEY_1, endpoint: 'https://push.example/sub-b',
        };
        const ownerC: WebPushOwnerRecord = {
          ...ownerB, entryId: 'entry-c', hostId: 'host-c', clientPublicKey: 'client-pub-c',
          endpoint: 'https://push.example/sub-c',
        };
        saveWebPushOwner(ownerB, storage);
        const postGate = deferred<{ status: number; body: { ok: boolean } }>();
        const subscribeArrived = deferred<void>();
        let freshUnsubscribes = 0;
        const transport: RemoteTransport = {
          mode: 'relay_e2ee', capabilities: { webPushManagement: true },
          request: async <T = unknown>(method: 'GET' | 'POST', path: string): Promise<{ status: number; body: T }> => {
            if (method === 'GET' && path === WEBPUSH_VAPID_KEY_PATH) {
              return { status: 200, body: { enabled: true, public_key: VAPID_KEY_1 } as T };
            }
            if (method === 'POST' && path === WEBPUSH_SUBSCRIBE_PATH) {
              subscribeArrived.resolve();
              return (await postGate.promise) as { status: number; body: T };
            }
            return { status: 200, body: { ok: true } as T };
          },
          onEvent: () => () => {}, onStatus: () => () => {}, close: () => {},
        };
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => null,
            subscribe: async () => ({
              endpoint: ownerB.endpoint, options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { freshUnsubscribes += 1; return true; },
              toJSON: () => ({ endpoint: ownerB.endpoint, keys: { p256dh: 'p', auth: 'a' } }),
            }),
          },
        };
        const pending = enableWebPushForProfile({
          transport, registration, entryId: 'entry-b', profile, storage, oldHostCleanupTimeoutMs: 25,
        });
        await subscribeArrived.promise;
        saveWebPushOwner(ownerC, storage);
        postGate.resolve({ status: 200, body: { ok: true } });
        expect(await pending).toEqual({ ok: false, error: 'operation_aborted' });
        expect(readWebPushOwner(storage)).toEqual(ownerC);
        expect(freshUnsubscribes).toBe(1);
      });

      // R2-REV-005: host-offline freeze during held VAPID GET aborts with zero subscribe.
      it('R2-REV-005: hostOnline false during held VAPID GET aborts toggle with zero subscribe and zero remote subscribe POST', async () => {
        const { storage } = await makeBook(['host-a']);
        const vapidGate = deferred<{ status: number; body: { enabled: boolean; public_key: string } }>();
        const hostA = makeWebPushTransport('host-a', (call) => (call.method === 'GET'
          && call.path === WEBPUSH_VAPID_KEY_PATH
          ? vapidGate.promise as unknown as Promise<{ status: number; body: MobileFeedSnapshot }>
          : null));
        let subscribeCalls = 0;
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => null,
            subscribe: async () => { subscribeCalls += 1; throw new Error('unexpected_subscribe'); },
          },
        };
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage, locks: createSerialLockManager(), pushRegistration: registration,
          oldHostCleanupTimeoutMs: 25,
        }, '#/connect', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          const toggle = findButtons(app.container, '开启 WebPush 通知')[0]!;
          expect(isDisabled(toggle)).toBe(false);
          await actAsync(async () => { toggle.dispatchEvent({ type: 'click' }); });
          await settle();
          expect(hostA.attemptedRequests.some((r) => r.method === 'GET' && r.path === WEBPUSH_VAPID_KEY_PATH)).toBe(true);
          await actAsync(async () => { hostA.emitStatus(HOST_OFFLINE); });
          await settle();
          expect(firstAttr(app.container, 'data-write-frozen')).toBe('true');
          await actAsync(async () => {
            vapidGate.resolve({ status: 200, body: { enabled: true, public_key: VAPID_KEY_1 } });
            await flushAsync();
          });
          await settle();
          expect(subscribeCalls).toBe(0);
          expect(hostA.attemptedRequests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH)).toEqual([]);
          expect(readWebPushOwner(storage)).toBeNull();
        } finally {
          await app.dispose();
        }
      });

      // R2-REV-006 + R2-SUP-001: frozen VoiceBar on same transport suppresses delayed mic/clip and late speech result.
      it('R2-REV-006 + R2-SUP-001: frozen VoiceBar suppresses delayed getUserMedia, recorder clip and pre-freeze speech result after thaw', async () => {
        const posted: string[] = [];
        const transport: RemoteTransport = {
          mode: 'relay_e2ee',
          request: async <T = unknown>(method: 'GET' | 'POST', path: string): Promise<{ status: number; body: T }> => {
            posted.push(`${method} ${path}`);
            return { status: 200, body: { transcript: '过期转写' } as T };
          },
          onEvent: () => () => {}, onStatus: () => () => {}, close: () => {},
        };
        const mediaGate = deferred<MediaStreamLike>();
        const recorders: FakeRecorder[] = [];
        class GlobalFakeRecorder extends FakeRecorder {
          constructor(_stream: unknown) { super(); recorders.push(this); }
        }
        FakeSpeechRecognition.instances = [];
        const savedNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
        const savedMediaRecorder = Object.getOwnPropertyDescriptor(globalThis, 'MediaRecorder');
        const savedSpeech = Object.getOwnPropertyDescriptor(globalThis, 'SpeechRecognition');
        Object.defineProperty(globalThis, 'navigator', {
          value: { mediaDevices: { getUserMedia: () => mediaGate.promise } },
          configurable: true, writable: true,
        });
        Object.defineProperty(globalThis, 'MediaRecorder', { value: GlobalFakeRecorder, configurable: true, writable: true });
        Object.defineProperty(globalThis, 'SpeechRecognition', { value: FakeSpeechRecognition, configurable: true, writable: true });
        const renderVoiceBar = (frozen: boolean) => createElement(VoiceBar, {
          transport, projectId: 'default', onDispatched: () => {}, frozen,
        });
        const view = mountElement(renderVoiceBar(false));
        try {
          await view.render(renderVoiceBar(false));
          clickButton(view.container, '录音');
          await view.render(renderVoiceBar(true));
          await actAsync(async () => {
            mediaGate.resolve(new FakeStream([new FakeTrack()]));
            await flushAsync();
          });
          expect(posted).toEqual([]);
          expect(recorders).toHaveLength(0);

          const immediateStream = new FakeStream([new FakeTrack()]);
          (globalThis.navigator as unknown as { mediaDevices: { getUserMedia: () => Promise<MediaStreamLike> } })
            .mediaDevices.getUserMedia = async () => immediateStream;
          await view.render(renderVoiceBar(false));
          clickButton(view.container, '录音');
          await settle();
          expect(recorders).toHaveLength(1);
          await view.render(renderVoiceBar(true));
          await actAsync(async () => {
            recorders[0]!.emitData(4);
            recorders[0]!.emitStop();
            await flushAsync();
          });
          expect(posted).toEqual([]);

          await view.render(renderVoiceBar(false));
          clickButton(view.container, '口述');
          const staleSpeech = FakeSpeechRecognition.instances[FakeSpeechRecognition.instances.length - 1]!;
          await view.render(renderVoiceBar(true));
          await view.render(renderVoiceBar(false));
          setInputText(findByTag(view.container, 'INPUT')[0]!, '已确认草稿');
          await actAsync(async () => {
            staleSpeech.onresult?.({ resultIndex: 0, results: [{ isFinal: true, 0: { transcript: '过期口述' } }] });
            await flushAsync();
          });
          expect(findByTag(view.container, 'INPUT')[0]!.value).toBe('已确认草稿');
          expect(posted).toEqual([]);
        } finally {
          await view.dispose();
          for (const [name, descriptor] of [
            ['navigator', savedNav], ['MediaRecorder', savedMediaRecorder], ['SpeechRecognition', savedSpeech],
          ] as const) {
            if (descriptor) Object.defineProperty(globalThis, name, descriptor);
            else delete (globalThis as unknown as Record<string, unknown>)[name];
          }
        }
      });

      // R2-REV-007: malformed same-scope HTTP 200 keeps last valid approval read-only, then recovers.
      it('R2-REV-007: malformed same-scope 200 keeps last valid approval frozen read-only then recovers on valid 200', async () => {
        const { storage } = makeTwoHostStorage();
        let malformed: MobileFeedSnapshot | null = null;
        const hostA = createControllableTransport('host-a', {
          ...feeds,
          responseOverride: (call) => (call.method === 'GET' && call.path === '/api/v1/mobile/feed' && malformed
            ? Promise.resolve({ status: 200, body: malformed })
            : null),
        });
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage, locks: createSerialLockManager(),
        }, '#/hosts/host-a/approvals/help:17', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          expect(firstAttr(app.container, 'data-write-frozen')).toBe('false');
          expect(app.container.textContent).toContain('待办与审批（1）');
          const approve = () => findButtons(app.container, '批准')[0]!;
          expect(isDisabled(approve())).toBe(false);

          for (const bad of [
            makeFeed('host-a', 'default', 0),
            { ...makeFeed('host-a', 'default', 1), pending_approvals: [makeItem({ id: 'help:17', expected_revision: 9 })] },
          ]) {
            malformed = bad;
            await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
            await settle();
            expect(firstAttr(app.container, 'data-write-frozen')).toBe('true');
            expect(firstAttr(app.container, 'data-feed-stale')).toBe('true');
            expect(app.container.textContent).toContain('待办与审批（1）');
            expect(isDisabled(approve())).toBe(true);
          }

          malformed = null;
          await actAsync(async () => { hostA.emitEvent(FEED_EVENT); });
          await settle();
          expect(firstAttr(app.container, 'data-write-frozen')).toBe('false');
          expect(firstAttr(app.container, 'data-feed-stale')).toBe('false');
          expect(isDisabled(approve())).toBe(false);
        } finally {
          await app.dispose();
        }
      });

      // R2-REV-008 + R2-SUP-004: quota failure with held compensating remote POST stays bounded.
      it('R2-REV-008 + R2-SUP-004: quota failure with held compensating remote POST clears stale owner and bounds local unsubscribe', async () => {
        const owner: WebPushOwnerRecord = {
          entryId: 'entry-1', hostId: 'host-1', deviceId: 'dev-1', clientPublicKey: 'client-pub-1',
          keyEpoch: 1, applicationServerKey: VAPID_KEY_1, endpoint: 'https://push.example/old',
        };
        const inner = createMemoryStorage({ [WEBPUSH_OWNER_STORAGE_KEY]: JSON.stringify(owner) });
        const storage: StorageLike = {
          getItem: (key) => inner.getItem(key),
          setItem: () => { throw new Error('quota_exceeded'); },
          removeItem: (key) => { inner.removeItem(key); },
        };
        const never = new Promise<{ status: number; body: { ok: boolean } }>(() => undefined);
        let freshUnsubscribes = 0;
        const transport: RemoteTransport = {
          mode: 'relay_e2ee', capabilities: { webPushManagement: true },
          request: async <T = unknown>(method: 'GET' | 'POST', path: string): Promise<{ status: number; body: T }> => {
            if (method === 'GET' && path === WEBPUSH_VAPID_KEY_PATH) {
              return { status: 200, body: { enabled: true, public_key: VAPID_KEY_1 } as T };
            }
            if (method === 'POST' && path === WEBPUSH_UNSUBSCRIBE_PATH) return (await never) as { status: number; body: T };
            return { status: 200, body: { ok: true } as T };
          },
          onEvent: () => () => {}, onStatus: () => () => {}, close: () => {},
        };
        const profile = makeProfile({ hostId: 'host-1', clientPublicKey: 'client-pub-1', deviceId: 'dev-1' });
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => null,
            subscribe: async () => ({
              endpoint: 'https://push.example/fresh', options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { freshUnsubscribes += 1; return true; },
              toJSON: () => ({ endpoint: 'https://push.example/fresh', keys: { p256dh: 'p', auth: 'a' } }),
            }),
          },
        };
        const start = Date.now();
        const res = await enableWebPushForProfile({
          transport, registration, entryId: 'entry-1', profile, storage, oldHostCleanupTimeoutMs: 25,
        });
        expect(res).toEqual({ ok: false, error: 'owner_persist_failed' });
        expect(Date.now() - start).toBeLessThan(500);
        expect(freshUnsubscribes).toBe(1);
        expect(readWebPushOwner(storage)).toBeNull();
      });

      // R2-REV-009: held getSubscription returning null reactively flips owner button and next click enables.
      it('R2-REV-009: held getSubscription returning null flips button label and next click executes enable', async () => {
        const { storage, entries, book } = await makeBook(['host-a']);
        const profileA = book.hosts.find((h) => h.id === entries['host-a'])!.profile;
        const endpoint = 'https://push.example/sub-a';
        saveWebPushOwner(ownerFor(entries['host-a']!, profileA, endpoint), storage);
        const subGate = deferred<PushSubscriptionLike | null>();
        const freshEndpoint = 'https://push.example/sub-fresh';
        let subscribeCalls = 0;
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: () => subGate.promise,
            subscribe: async () => {
              subscribeCalls += 1;
              return {
                endpoint: freshEndpoint, options: { applicationServerKey: VAPID_1 },
                unsubscribe: async () => true,
                toJSON: () => ({ endpoint: freshEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
              };
            },
          },
        };
        const hostA = makeWebPushTransport('host-a');
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage, locks: createSerialLockManager(), pushRegistration: registration,
          oldHostCleanupTimeoutMs: 25,
        }, '#/connect', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          expect(findButtons(app.container, '关闭 WebPush 通知')).toHaveLength(1);
          await actAsync(async () => {
            subGate.resolve(null);
            await flushAsync();
          });
          await settle();
          const toggle = findButtons(app.container, '开启 WebPush 通知')[0]!;
          expect(toggle).toBeTruthy();
          expect(isDisabled(toggle)).toBe(false);
          await actAsync(async () => { toggle.dispatchEvent({ type: 'click' }); });
          await settle();
          expect(subscribeCalls).toBe(1);
          expect(remoteUnsubscribeCalls(hostA)).toEqual([]);
          expect(readWebPushOwner(storage)?.entryId).toBe(entries['host-a']);
          expect(findButtons(app.container, '关闭 WebPush 通知')).toHaveLength(1);
        } finally {
          await app.dispose();
        }
      });

      // R2-REV-010: throwing and ignored removeItem report storageError and surface cleanup failure notice.
      it('R2-REV-010: throwing and ignored removeItem report storageError and surface cleanup failure notice', async () => {
        const endpoint = 'https://push.example/sub-a';
        for (const removeMode of ['throw', 'ignore'] as const) {
          let localUnsubscribes = 0;
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => ({
                endpoint, options: { applicationServerKey: VAPID_1 },
                unsubscribe: async () => { localUnsubscribes += 1; return true; },
              }),
              subscribe: async () => { throw new Error('unexpected_subscribe'); },
            },
          };
          const inner = createMemoryStorage();
          const storage: StorageLike = {
            getItem: (key) => inner.getItem(key),
            setItem: (key, value) => { inner.setItem(key, value); },
            removeItem: (key) => { if (removeMode === 'throw') throw new Error('storage_denied'); },
          };
          const { entries, book } = await makeBook(['host-a'], inner);
          const profile = book.hosts.find((h) => h.id === entries['host-a'])!.profile;
          saveWebPushOwner(ownerFor(entries['host-a']!, profile, endpoint), inner);
          const hostA = makeWebPushTransport('host-a');
          const app = mountApp({
            transportFactory: () => hostA.transport,
            storage, locks: createSerialLockManager(), pushRegistration: registration,
          }, '#/connect', storage);
          try {
            await app.render();
            await actAsync(async () => { hostA.emitStatus(ONLINE); });
            await settle();
            const toggle = findButtons(app.container, '关闭 WebPush 通知')[0]!;
            expect(isDisabled(toggle)).toBe(false);
            await actAsync(async () => { toggle.dispatchEvent({ type: 'click' }); });
            await settle();
            expect(app.container.textContent).toContain('WebPush 状态清理失败，请重试');
            expect(app.container.textContent).not.toContain('已关闭 WebPush 通知');
            expect(remoteUnsubscribeCalls(hostA)).toHaveLength(1);
            expect(localUnsubscribes).toBe(1);
            saveWebPushOwner(ownerFor(entries['host-a']!, profile, endpoint), inner);
            const direct = await disableWebPushForProfile({
              transport: hostA.transport, registration, storage,
              entryId: entries['host-a'], profile,
            });
            expect(direct).toEqual({ cleared: false, unsubscribed: true, storageError: true });
            expect(localUnsubscribes).toBe(2);
          } finally {
            await app.dispose();
          }
        }
      });

      // R2-SUP-003: in-band revoke_channel closes socket, latches revoked phase, ignores later frames and never reconnects.
      it('R2-SUP-003: in-band revoke_channel closes socket, latches revoked phase and never reconnects', async () => {
        const hostKeys = await generateX25519KeyPair();
        const clientKeys = await generateX25519KeyPair();
        const storage = createMemoryStorage();
        const profile = makeProfile({
          hostId: 'host-1', hostPublicKey: hostKeys.publicKey,
          clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
          keyEpoch: 1,
        });
        const relay = createHostRelayHarness(await deriveHostSession(hostKeys, clientKeys));
        const statuses: ConnectionStatus[] = [];
        const transport = new E2eeWssTransport(profile, {
          storage, wsFactory: relay.wsFactory, rpcTimeoutMs: 200, reconnectDelayMs: 20,
        });
        try {
          await transport.ready();
          transport.onStatus((st) => statuses.push(st));
          relay.sockets[0]!.deliver({ type: 'revoke_channel' });
          await flushAsync();
          expect(relay.sockets[0]!.closed).toBe(true);
          expect(statuses).toHaveLength(1);
          expect(statuses[0]).toMatchObject({ connected: false, hostOnline: false, phase: 'revoked' });
          relay.sockets[0]!.deliver({ type: 'welcome', host_online: true });
          relay.sockets[0]!.deliver({ type: 'presence', online: true });
          relay.sockets[0]!.onclose?.({ code: 1006 });
          await actAsync(async () => { await new Promise((resolve) => setTimeout(resolve, 60)); });
          expect(relay.sockets).toHaveLength(1);
          expect(statuses).toHaveLength(1);
          await expect(transport.request('GET', '/api/v1/mobile/feed')).rejects.toThrow('relay_revoked');
        } finally {
          transport.close();
        }
      });

      it('R3-REV-001: deferred removal clears owner when getSubscription resolves null and the connect UI stays clean', async () => {
        const { storage, entries, book } = await makeBook(['host-a']);
        const profileA = book.hosts.find((h) => h.id === entries['host-a'])!.profile;
        const endpoint = 'https://push.example/sub-missing';
        saveWebPushOwner(ownerFor(entries['host-a']!, profileA, endpoint), storage);
        const swReady = deferred<PushRegistrationLike>();
        let localUnsubscribes = 0;
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => null,
            subscribe: async () => { throw new Error('unexpected_subscribe'); },
          },
        };
        const hostA = makeWebPushTransport('host-a');
        const app = mountApp({
          transportFactory: () => hostA.transport,
          storage, locks: createSerialLockManager(),
          serviceWorkerTarget: { ready: swReady.promise },
          oldHostCleanupTimeoutMs: 25,
        }, '#/connect', storage);
        try {
          await app.render();
          await actAsync(async () => { hostA.emitStatus(ONLINE); });
          await settle();
          const removeA = findButtons(app.container, '移除')
            .find((node) => node.parentNode?.textContent.includes('host-a'));
          expect(removeA).toBeTruthy();
          await actAsync(async () => { removeA!.dispatchEvent({ type: 'click' }); });
          await settle();
          expect(remoteUnsubscribeCalls(hostA)).toHaveLength(1);
          expect(localUnsubscribes).toBe(0);
          expect(readWebPushOwner(storage)?.endpoint).toBe(endpoint);
          await actAsync(async () => {
            swReady.resolve(registration);
            await flushAsync();
          });
          await settle();
          expect(localUnsubscribes).toBe(0);
          expect(readWebPushOwner(storage)).toBeNull();
          expect(app.container.textContent).toContain('已移除已保存主机');
          expect(app.container.textContent).toContain('暂无已保存主机');
          expect(findButtons(app.container, '开启 WebPush 通知')).toHaveLength(1);
          expect(findButtons(app.container, '关闭 WebPush 通知')).toHaveLength(0);
          expect(app.container.textContent).not.toContain('WebPush 状态清理失败');
        } finally {
          await app.dispose();
        }
      });

      function takeoverProfile(hostId: string, clientPublicKey: string): ConnectionProfile {
        return makeProfile({ hostId, clientPublicKey, deviceId: 'dev-1', keyEpoch: 1 });
      }

      function takeoverTransport(
        subscribeStatus = 200,
        onSubscribe?: () => Promise<{ status: number; body: { ok: boolean } } | void>,
        vapidKey = VAPID_KEY_1,
      ): { transport: RemoteTransport; requests: Array<{ method: string; path: string; body?: unknown }> } {
        const requests: Array<{ method: string; path: string; body?: unknown }> = [];
        const transport: RemoteTransport = {
          mode: 'relay_e2ee',
          capabilities: { webPushManagement: true },
          async request<T = unknown>(
            method: 'GET' | 'POST',
            path: string,
            init?: { body?: Record<string, unknown> },
          ): Promise<{ status: number; body: T }> {
            requests.push({ method, path, body: init?.body });
            if (method === 'GET' && path === WEBPUSH_VAPID_KEY_PATH) {
              return { status: 200, body: { enabled: true, public_key: vapidKey } as T };
            }
            if (method === 'POST' && path === WEBPUSH_SUBSCRIBE_PATH) {
              const held = await onSubscribe?.();
              if (held) return held as { status: number; body: T };
              return { status: subscribeStatus, body: { ok: subscribeStatus < 300 } as T };
            }
            return { status: 200, body: { ok: true } as T };
          },
          onEvent: () => () => {},
          onStatus: () => () => {},
          close: () => {},
        };
        return { transport, requests };
      }

      it('R3-SUP-001: missing applicationServerKey with a matching stored owner is already owned', async () => {
        const profile = takeoverProfile('host-a', 'client-pub-1');
        const endpoint = 'https://push.example/owned';
        for (const applicationServerKey of [undefined, null] as const) {
          const storage = createMemoryStorage();
          const owner = ownerFor('entry-a', profile, endpoint);
          saveWebPushOwner(owner, storage);
          const existingUnsubscribes: number[] = [];
          const subscribeCalls: unknown[] = [];
          const existing: PushSubscriptionLike = {
            endpoint,
            options: { applicationServerKey },
            unsubscribe: async () => { existingUnsubscribes.push(1); return true; },
          };
          const { transport, requests } = takeoverTransport();
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => existing,
              subscribe: async (options) => { subscribeCalls.push(options); throw new Error('unexpected_subscribe'); },
            },
          };
          const result = await enableWebPushForProfile({
            transport, registration, entryId: 'entry-a', profile, storage,
          });
          expect(result).toEqual({ ok: true, owner });
          expect(existingUnsubscribes).toHaveLength(0);
          expect(subscribeCalls).toHaveLength(0);
          expect(requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH)).toHaveLength(1);
          expect(readWebPushOwner(storage)).toEqual(owner);
        }
      });

      it('R3-SUP-001: failed subscribe or subscribe POST preserves existing and the stored owner', async () => {
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const oldEndpoint = 'https://push.example/old';
        const freshEndpoint = 'https://push.example/fresh';

        const thrown = new Error('network');
        thrown.name = 'NetworkError';
        const storageA = createMemoryStorage();
        const ownerA = ownerFor('entry-old', oldProfile, oldEndpoint);
        saveWebPushOwner(ownerA, storageA);
        const existingUnsubscribesA: number[] = [];
        const unsubscribeOldHostA = vi.fn();
        const { transport: transportA } = takeoverTransport();
        const registrationA: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => ({
              endpoint: oldEndpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { existingUnsubscribesA.push(1); return true; },
            }),
            subscribe: async () => { throw thrown; },
          },
        };
        const failedSubscribe = await enableWebPushForProfile({
          transport: transportA, registration: registrationA, entryId: 'entry-new', profile: nextProfile,
          storage: storageA, unsubscribeOldHost: unsubscribeOldHostA,
        });
        expect(failedSubscribe).toEqual({ ok: false, error: 'subscribe_failed' });
        expect(existingUnsubscribesA).toHaveLength(0);
        expect(unsubscribeOldHostA).not.toHaveBeenCalled();
        expect(readWebPushOwner(storageA)).toEqual(ownerA);

        const storageB = createMemoryStorage();
        const ownerB = ownerFor('entry-old', oldProfile, oldEndpoint);
        saveWebPushOwner(ownerB, storageB);
        const existingUnsubscribesB: number[] = [];
        const freshUnsubscribes: number[] = [];
        const unsubscribeOldHostB = vi.fn();
        const { transport: transportB, requests } = takeoverTransport(500);
        const registrationB: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => ({
              endpoint: oldEndpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { existingUnsubscribesB.push(1); return true; },
            }),
            subscribe: async () => ({
              endpoint: freshEndpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { freshUnsubscribes.push(1); return true; },
              toJSON: () => ({ endpoint: freshEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
            }),
          },
        };
        const failedPost = await enableWebPushForProfile({
          transport: transportB, registration: registrationB, entryId: 'entry-new', profile: nextProfile,
          storage: storageB, unsubscribeOldHost: unsubscribeOldHostB,
        });
        expect(failedPost).toEqual({ ok: false, error: 'subscribe_failed' });
        expect(existingUnsubscribesB).toHaveLength(0);
        expect(freshUnsubscribes).toHaveLength(1);
        expect(unsubscribeOldHostB).not.toHaveBeenCalled();
        expect(readWebPushOwner(storageB)).toEqual(ownerB);
        expect(requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH)).toEqual([
          { method: 'POST', path: WEBPUSH_UNSUBSCRIBE_PATH, body: { endpoint: freshEndpoint } },
        ]);
      });

      it('R3-SUP-001: InvalidStateError unsubscribes existing, retries subscribe, and persists the new owner', async () => {
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const oldEndpoint = 'https://push.example/old';
        const freshEndpoint = 'https://push.example/fresh';
        const storage = createMemoryStorage();
        const owner = ownerFor('entry-old', oldProfile, oldEndpoint);
        saveWebPushOwner(owner, storage);
        const existingUnsubscribes: number[] = [];
        const subscribeCalls: number[] = [];
        const invalid = new Error('push subscription exists');
        invalid.name = 'InvalidStateError';
        const unsubscribeOldHost = vi.fn().mockResolvedValue(undefined);
        const { transport, requests } = takeoverTransport();
        const registration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => ({
              endpoint: oldEndpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { existingUnsubscribes.push(1); return true; },
            }),
            subscribe: async () => {
              subscribeCalls.push(1);
              if (subscribeCalls.length === 1) throw invalid;
              return {
                endpoint: freshEndpoint,
                options: { applicationServerKey: VAPID_1 },
                unsubscribe: async () => true,
                toJSON: () => ({ endpoint: freshEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
              };
            },
          },
        };
        const result = await enableWebPushForProfile({
          transport, registration, entryId: 'entry-new', profile: nextProfile,
          storage, unsubscribeOldHost,
        });
        expect(result.ok).toBe(true);
        expect(existingUnsubscribes).toHaveLength(1);
        expect(subscribeCalls).toHaveLength(2);
        expect(unsubscribeOldHost).toHaveBeenCalledTimes(1);
        expect(unsubscribeOldHost).toHaveBeenCalledWith(owner);
        expect(requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH)).toHaveLength(1);
        expect(readWebPushOwner(storage)?.entryId).toBe('entry-new');
        expect(readWebPushOwner(storage)?.endpoint).toBe(freshEndpoint);
      });

      it('R3-SUP-002: abort during subscribe or POST preserves existing and disable still clears it', async () => {
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const oldEndpoint = 'https://push.example/old';
        const freshEndpoint = 'https://push.example/fresh';

        const runAborted = async (mode: 'subscribe' | 'post') => {
          const storage = createMemoryStorage();
          const owner = ownerFor('entry-old', oldProfile, oldEndpoint);
          saveWebPushOwner(owner, storage);
          const existingUnsubscribes: number[] = [];
          const freshUnsubscribes: number[] = [];
          const unsubscribeOldHost = vi.fn();
          let abort = false;
          const gate = deferred<void>();
          const started = deferred<void>();
          const fresh: PushSubscriptionLike = {
            endpoint: freshEndpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { freshUnsubscribes.push(1); return true; },
            toJSON: () => ({ endpoint: freshEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
          };
          const existing: PushSubscriptionLike = {
            endpoint: oldEndpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { existingUnsubscribes.push(1); return true; },
            toJSON: () => ({ endpoint: oldEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
          };
          const { transport, requests } = takeoverTransport(200, async () => {
            if (mode !== 'post') return undefined;
            started.resolve();
            await gate.promise;
            return { status: 200, body: { ok: true } };
          });
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => existing,
              subscribe: async () => {
                if (mode === 'subscribe') {
                  started.resolve();
                  await gate.promise;
                }
                return fresh;
              },
            },
          };
          const pending = enableWebPushForProfile({
            transport, registration, entryId: 'entry-new', profile: nextProfile, storage,
            unsubscribeOldHost, shouldAbort: () => abort,
          });
          await started.promise;
          abort = true;
          gate.resolve();
          expect(await pending).toEqual({ ok: false, error: 'operation_aborted' });
          expect(existingUnsubscribes).toHaveLength(0);
          expect(freshUnsubscribes).toHaveLength(1);
          expect(unsubscribeOldHost).not.toHaveBeenCalled();
          expect(readWebPushOwner(storage)).toEqual(owner);
          expect(requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH)).toEqual(
            mode === 'post'
              ? [{ method: 'POST', path: WEBPUSH_UNSUBSCRIBE_PATH, body: { endpoint: freshEndpoint } }]
              : [],
          );
          const disabled = await disableWebPushForProfile({
            transport, registration, storage, entryId: 'entry-old', profile: oldProfile,
          });
          expect(disabled).toEqual({ cleared: true, unsubscribed: true });
          expect(existingUnsubscribes).toHaveLength(1);
          expect(readWebPushOwner(storage)).toBeNull();
        };

        await runAborted('subscribe');
        await runAborted('post');
      });

      it('R4-SUP-001: distinct subscriptions sharing an endpoint transfer without local unsubscribe', async () => {
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const endpoint = 'https://push.example/shared';
        const makeCase = (subscribeStatus: number) => {
          const storage = createMemoryStorage();
          const initialOwner = ownerFor('entry-old', oldProfile, endpoint);
          saveWebPushOwner(initialOwner, storage);
          const existingUnsubscribes: number[] = [];
          const activeUnsubscribes: number[] = [];
          const subscribeCalls: unknown[] = [];
          const existing: PushSubscriptionLike = {
            endpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { existingUnsubscribes.push(1); return true; },
          };
          const active: PushSubscriptionLike = {
            endpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { activeUnsubscribes.push(1); return true; },
            toJSON: () => ({ endpoint, keys: { p256dh: 'p', auth: 'a' } }),
          };
          const { transport, requests } = takeoverTransport(subscribeStatus);
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => existing,
              subscribe: async (options) => { subscribeCalls.push(options); return active; },
            },
          };
          return {
            storage, transport, registration, requests, existing, active, initialOwner,
            existingUnsubscribes, activeUnsubscribes, subscribeCalls,
          };
        };

        const okCase = makeCase(200);
        expect(okCase.active).not.toBe(okCase.existing);
        expect(okCase.active.endpoint).toBe(okCase.existing.endpoint);
        const unsubscribeOldHost = vi.fn().mockResolvedValue(undefined);
        const ok = await enableWebPushForProfile({
          transport: okCase.transport, registration: okCase.registration,
          entryId: 'entry-new', profile: nextProfile, storage: okCase.storage,
          unsubscribeOldHost,
        });
        expect(ok.ok).toBe(true);
        expect(unsubscribeOldHost).toHaveBeenCalledTimes(1);
        expect(unsubscribeOldHost).toHaveBeenCalledWith(okCase.initialOwner);
        expect(okCase.subscribeCalls).toHaveLength(1);
        expect(readWebPushOwner(okCase.storage)?.entryId).toBe('entry-new');
        expect(readWebPushOwner(okCase.storage)?.endpoint).toBe(endpoint);
        expect(okCase.existingUnsubscribes).toHaveLength(0);
        expect(okCase.activeUnsubscribes).toHaveLength(0);

        const failCase = makeCase(500);
        const failOldHostCleanup = vi.fn();
        const failed = await enableWebPushForProfile({
          transport: failCase.transport, registration: failCase.registration,
          entryId: 'entry-new', profile: nextProfile, storage: failCase.storage,
          unsubscribeOldHost: failOldHostCleanup,
        });
        expect(failed).toEqual({ ok: false, error: 'subscribe_failed' });
        expect(failCase.existingUnsubscribes).toHaveLength(0);
        expect(failCase.activeUnsubscribes).toHaveLength(0);
        expect(failOldHostCleanup).not.toHaveBeenCalled();
        expect(failCase.requests.filter(
          (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
        )).toEqual([]);
        expect(readWebPushOwner(failCase.storage)).toEqual(failCase.initialOwner);

        const abortStorage = createMemoryStorage();
        const abortOwner = ownerFor('entry-old', oldProfile, endpoint);
        saveWebPushOwner(abortOwner, abortStorage);
        let abort = false;
        const abortExistingUnsubscribes: number[] = [];
        const abortActiveUnsubscribes: number[] = [];
        const abortExisting: PushSubscriptionLike = {
          endpoint,
          options: { applicationServerKey: VAPID_1 },
          unsubscribe: async () => { abortExistingUnsubscribes.push(1); return true; },
        };
        const abortActive: PushSubscriptionLike = {
          endpoint,
          options: { applicationServerKey: VAPID_1 },
          unsubscribe: async () => { abortActiveUnsubscribes.push(1); return true; },
          toJSON: () => ({ endpoint, keys: { p256dh: 'p', auth: 'a' } }),
        };
        const abortTransport = takeoverTransport(200);
        const abortRegistration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => abortExisting,
            subscribe: async () => { abort = true; return abortActive; },
          },
        };
        const aborted = await enableWebPushForProfile({
          transport: abortTransport.transport, registration: abortRegistration,
          entryId: 'entry-new', profile: nextProfile, storage: abortStorage,
          shouldAbort: () => abort,
        });
        expect(aborted).toEqual({ ok: false, error: 'operation_aborted' });
        expect(abortExistingUnsubscribes).toHaveLength(0);
        expect(abortActiveUnsubscribes).toHaveLength(0);
        expect(abortTransport.requests.filter(
          (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
        )).toEqual([]);
        expect(readWebPushOwner(abortStorage)).toEqual(abortOwner);
      });

      it('R4-SUP-002: reused subscriptions compensate remote on abort or persistence failure and skip same-host preexisting endpoint', async () => {
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const endpoint = 'https://push.example/reused';
        const makeReused = (mode: 'same-object' | 'distinct-object') => {
          const storage = createMemoryStorage();
          const initialOwner = ownerFor('entry-old', oldProfile, endpoint);
          saveWebPushOwner(initialOwner, storage);
          const existingUnsubscribes: number[] = [];
          const activeUnsubscribes: number[] = [];
          const existing: PushSubscriptionLike = {
            endpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { existingUnsubscribes.push(1); return true; },
            toJSON: () => ({ endpoint, keys: { p256dh: 'p', auth: 'a' } }),
          };
          const active: PushSubscriptionLike = mode === 'same-object' ? existing : {
            endpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { activeUnsubscribes.push(1); return true; },
            toJSON: () => ({ endpoint, keys: { p256dh: 'p', auth: 'a' } }),
          };
          return {
            storage, initialOwner, existingUnsubscribes, activeUnsubscribes, existing, active,
          };
        };

        for (const mode of ['same-object', 'distinct-object'] as const) {
          const c = makeReused(mode);
          if (mode === 'same-object') expect(c.active).toBe(c.existing);
          else expect(c.active).not.toBe(c.existing);
          let abort = false;
          const gate = deferred<void>();
          const started = deferred<void>();
          const { transport, requests } = takeoverTransport(200, async () => {
            started.resolve();
            await gate.promise;
            return { status: 200, body: { ok: true } };
          });
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => c.existing,
              subscribe: async () => c.active,
            },
          };
          const pending = enableWebPushForProfile({
            transport, registration, entryId: 'entry-new', profile: nextProfile,
            storage: c.storage, shouldAbort: () => abort, oldHostCleanupTimeoutMs: 25,
          });
          await started.promise;
          abort = true;
          gate.resolve();
          expect(await pending).toEqual({ ok: false, error: 'operation_aborted' });
          expect(c.existingUnsubscribes).toHaveLength(0);
          expect(c.activeUnsubscribes).toHaveLength(0);
          expect(readWebPushOwner(c.storage)).toEqual(c.initialOwner);
          expect(requests.filter(
            (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
          )).toEqual([{ method: 'POST', path: WEBPUSH_UNSUBSCRIBE_PATH, body: { endpoint } }]);
        }

        for (const mode of ['same-object', 'distinct-object'] as const) {
          const c = makeReused(mode);
          const inner = createMemoryStorage();
          saveWebPushOwner(c.initialOwner, inner);
          const throwingStorage: StorageLike = {
            getItem: (key) => inner.getItem(key),
            setItem: () => { throw new Error('quota_exceeded'); },
            removeItem: (key) => { inner.removeItem(key); },
          };
          const { transport, requests } = takeoverTransport(200);
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => c.existing,
              subscribe: async () => c.active,
            },
          };
          const failed = await enableWebPushForProfile({
            transport, registration, entryId: 'entry-new', profile: nextProfile,
            storage: throwingStorage, oldHostCleanupTimeoutMs: 25,
          });
          expect(failed).toEqual({ ok: false, error: 'owner_persist_failed' });
          expect(c.existingUnsubscribes).toHaveLength(0);
          expect(c.activeUnsubscribes).toHaveLength(0);
          expect(readWebPushOwner(inner)).toEqual(c.initialOwner);
          expect(requests.filter(
            (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
          )).toEqual([{ method: 'POST', path: WEBPUSH_UNSUBSCRIBE_PATH, body: { endpoint } }]);
        }

        const guardCase = makeReused('distinct-object');
        const guardInner = createMemoryStorage();
        const guardOwner: WebPushOwnerRecord = {
          ...ownerFor('entry-new', nextProfile, endpoint),
          applicationServerKey: VAPID_KEY_1,
        };
        saveWebPushOwner(guardOwner, guardInner);
        const guardStorage: StorageLike = {
          getItem: (key) => guardInner.getItem(key),
          setItem: () => { throw new Error('quota_exceeded'); },
          removeItem: (key) => { guardInner.removeItem(key); },
        };
        const guardTransport = takeoverTransport(200, undefined, VAPID_KEY_2);
        const guardRegistration: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => guardCase.existing,
            subscribe: async () => guardCase.active,
          },
        };
        const guarded = await enableWebPushForProfile({
          transport: guardTransport.transport, registration: guardRegistration,
          entryId: 'entry-new', profile: nextProfile, storage: guardStorage,
        });
        expect(guarded).toEqual({ ok: false, error: 'owner_persist_failed' });
        expect(guardCase.existingUnsubscribes).toHaveLength(0);
        expect(guardCase.activeUnsubscribes).toHaveLength(0);
        expect(readWebPushOwner(guardInner)).toEqual(guardOwner);
        expect(guardTransport.requests.filter(
          (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
        )).toEqual([]);
      });

      it('R4-SUP-003: unconfirmed InvalidStateError fallback preserves owner and does not retry subscribe', async () => {
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const oldEndpoint = 'https://push.example/old';
        const freshEndpoint = 'https://push.example/fresh';
        for (const unsubscribeMode of ['false', 'throw'] as const) {
          for (const getMode of ['existing', 'throw'] as const) {
            for (const abortOnConfirm of [false, true] as const) {
              const label = `${unsubscribeMode}/${getMode}/${abortOnConfirm}`;
              const storage = createMemoryStorage();
              const owner = ownerFor('entry-old', oldProfile, oldEndpoint);
              saveWebPushOwner(owner, storage);
              const unsubscribeAttempts: number[] = [];
              let getCalls = 0;
              let abort = false;
              let subscribeAttempts = 0;
              const invalid = new Error('push subscription exists');
              invalid.name = 'InvalidStateError';
              const existing: PushSubscriptionLike = {
                endpoint: oldEndpoint,
                options: { applicationServerKey: VAPID_1 },
                unsubscribe: async () => {
                  unsubscribeAttempts.push(1);
                  if (unsubscribeMode === 'throw') throw new Error('unsubscribe_failed');
                  return false;
                },
              };
              const { transport, requests } = takeoverTransport(200);
              const registration: PushRegistrationLike = {
                pushManager: {
                  getSubscription: async () => {
                    getCalls += 1;
                    if (getCalls === 1) return existing;
                    if (abortOnConfirm) abort = true;
                    if (getMode === 'throw') throw new Error('get_subscription_failed');
                    return existing;
                  },
                  subscribe: async () => {
                    subscribeAttempts += 1;
                    if (subscribeAttempts === 1) throw invalid;
                    return {
                      endpoint: freshEndpoint,
                      options: { applicationServerKey: VAPID_1 },
                      unsubscribe: async () => true,
                    };
                  },
                },
              };
              const result = await enableWebPushForProfile({
                transport, registration, entryId: 'entry-new', profile: nextProfile,
                storage, shouldAbort: () => abort,
              });
              expect(result, label).toEqual({
                ok: false, error: abortOnConfirm ? 'operation_aborted' : 'subscribe_failed',
              });
              expect(unsubscribeAttempts, label).toHaveLength(1);
              expect(subscribeAttempts, label).toBe(1);
              expect(readWebPushOwner(storage), label).toEqual(owner);
              expect(requests.filter(
                (r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH,
              ), label).toEqual([]);
            }
          }
        }
      });

      it('R5-REV-001a: InvalidStateError fallback with a preserved replacement subscription never locally unsubscribes it on abort or persist failure', async () => {
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const oldEndpoint = 'https://push.example/old';
        const replacementEndpoint = 'https://push.example/replacement-b';

        for (const unsubscribeMode of ['false', 'throw'] as const) {
          for (const abortMode of ['after-subscribe', 'during-post'] as const) {
            const label = `${unsubscribeMode}/${abortMode}`;
            const storage = createMemoryStorage();
            const owner = ownerFor('entry-old', oldProfile, oldEndpoint);
            saveWebPushOwner(owner, storage);
            const existingUnsubscribes: number[] = [];
            const replacementUnsubscribes: number[] = [];
            const activeUnsubscribes: number[] = [];
            let abort = false;
            const invalid = new Error('push subscription exists');
            invalid.name = 'InvalidStateError';
            const existing: PushSubscriptionLike = {
              endpoint: oldEndpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => {
                existingUnsubscribes.push(1);
                if (unsubscribeMode === 'throw') throw new Error('unsubscribe_failed');
                return false;
              },
            };
            const replacement: PushSubscriptionLike = {
              endpoint: replacementEndpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { replacementUnsubscribes.push(1); return true; },
              toJSON: () => ({ endpoint: replacementEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
            };
            const reusedActive: PushSubscriptionLike = {
              endpoint: replacementEndpoint,
              options: { applicationServerKey: VAPID_1 },
              unsubscribe: async () => { activeUnsubscribes.push(1); return true; },
              toJSON: () => ({ endpoint: replacementEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
            };
            expect(reusedActive).not.toBe(replacement);
            let getCalls = 0;
            let subscribeCalls = 0;
            const started = deferred<void>();
            const gate = deferred<void>();
            const { transport } = takeoverTransport(200, async () => {
              started.resolve();
              await gate.promise;
              return { status: 200, body: { ok: true } };
            });
            const registration: PushRegistrationLike = {
              pushManager: {
                getSubscription: async () => {
                  getCalls += 1;
                  return getCalls === 1 ? existing : replacement;
                },
                subscribe: async () => {
                  subscribeCalls += 1;
                  if (subscribeCalls === 1) throw invalid;
                  if (abortMode === 'after-subscribe') abort = true;
                  return reusedActive;
                },
              },
            };
            const pending = enableWebPushForProfile({
              transport, registration, entryId: 'entry-new', profile: nextProfile,
              storage, shouldAbort: () => abort, oldHostCleanupTimeoutMs: 25,
            });
            if (abortMode === 'during-post') {
              await started.promise;
              abort = true;
              gate.resolve();
            }
            expect(await pending, label).toEqual({ ok: false, error: 'operation_aborted' });
            expect(existingUnsubscribes, label).toHaveLength(1);
            expect(subscribeCalls, label).toBe(2);
            expect(replacementUnsubscribes, label).toHaveLength(0);
            expect(activeUnsubscribes, label).toHaveLength(0);
          }
        }

        for (const unsubscribeMode of ['false', 'throw'] as const) {
          const label = unsubscribeMode;
          const inner = createMemoryStorage();
          const owner = ownerFor('entry-old', oldProfile, oldEndpoint);
          saveWebPushOwner(owner, inner);
          const throwingStorage: StorageLike = {
            getItem: (key) => inner.getItem(key),
            setItem: () => { throw new Error('quota_exceeded'); },
            removeItem: (key) => inner.removeItem(key),
          };
          const existingUnsubscribes: number[] = [];
          const replacementUnsubscribes: number[] = [];
          const activeUnsubscribes: number[] = [];
          const invalid = new Error('push subscription exists');
          invalid.name = 'InvalidStateError';
          const existing: PushSubscriptionLike = {
            endpoint: oldEndpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => {
              existingUnsubscribes.push(1);
              if (unsubscribeMode === 'throw') throw new Error('unsubscribe_failed');
              return false;
            },
          };
          const replacement: PushSubscriptionLike = {
            endpoint: replacementEndpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { replacementUnsubscribes.push(1); return true; },
            toJSON: () => ({ endpoint: replacementEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
          };
          const reusedActive: PushSubscriptionLike = {
            endpoint: replacementEndpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => { activeUnsubscribes.push(1); return true; },
            toJSON: () => ({ endpoint: replacementEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
          };
          expect(reusedActive).not.toBe(replacement);
          let getCalls = 0;
          let subscribeCalls = 0;
          const { transport, requests } = takeoverTransport(200);
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => {
                getCalls += 1;
                return getCalls === 1 ? existing : replacement;
              },
              subscribe: async () => {
                subscribeCalls += 1;
                if (subscribeCalls === 1) throw invalid;
                return reusedActive;
              },
            },
          };
          const failed = await enableWebPushForProfile({
            transport, registration, entryId: 'entry-new', profile: nextProfile,
            storage: throwingStorage, oldHostCleanupTimeoutMs: 25,
          });
          expect(failed, label).toEqual({ ok: false, error: 'owner_persist_failed' });
          expect(existingUnsubscribes, label).toHaveLength(1);
          expect(subscribeCalls, label).toBe(2);
          expect(replacementUnsubscribes, label).toHaveLength(0);
          expect(activeUnsubscribes, label).toHaveLength(0);
          expect(requests.filter(
            (r) => r.method === 'POST' && r.path === WEBPUSH_UNSUBSCRIBE_PATH,
          ), label).toEqual([
            { method: 'POST', path: WEBPUSH_UNSUBSCRIBE_PATH, body: { endpoint: replacementEndpoint } },
          ]);
        }
      });

      it('R5-REV-001b: InvalidStateError fallback with confirmed null clears stale owner when retry subscribe rejects', async () => {
        const oldProfile = takeoverProfile('host-old', 'client-old');
        const nextProfile = takeoverProfile('host-new', 'client-new');
        const oldEndpoint = 'https://push.example/old';
        for (const unsubscribeMode of ['false', 'throw'] as const) {
          const label = unsubscribeMode;
          const storage = createMemoryStorage();
          const owner = ownerFor('entry-old', oldProfile, oldEndpoint);
          saveWebPushOwner(owner, storage);
          const unsubscribeAttempts: number[] = [];
          let getCalls = 0;
          let subscribeCalls = 0;
          const invalid = new Error('push subscription exists');
          invalid.name = 'InvalidStateError';
          const existing: PushSubscriptionLike = {
            endpoint: oldEndpoint,
            options: { applicationServerKey: VAPID_1 },
            unsubscribe: async () => {
              unsubscribeAttempts.push(1);
              if (unsubscribeMode === 'throw') throw new Error('unsubscribe_failed');
              return false;
            },
          };
          const { transport, requests } = takeoverTransport(200);
          const registration: PushRegistrationLike = {
            pushManager: {
              getSubscription: async () => {
                getCalls += 1;
                return getCalls === 1 ? existing : null;
              },
              subscribe: async () => {
                subscribeCalls += 1;
                if (subscribeCalls === 1) throw invalid;
                throw new Error('retry_subscribe_failed');
              },
            },
          };
          const result = await enableWebPushForProfile({
            transport, registration, entryId: 'entry-new', profile: nextProfile,
            storage, oldHostCleanupTimeoutMs: 25,
          });
          expect(result, label).toEqual({ ok: false, error: 'subscribe_failed' });
          expect(unsubscribeAttempts, label).toHaveLength(1);
          expect(subscribeCalls, label).toBe(2);
          expect(readWebPushOwner(storage), label).toBeNull();
          expect(requests.filter(
            (r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH,
          ), label).toEqual([]);
        }
      });
    });
  });
});

describe('S6 Wave 2C pure unit contracts (AC-S6-01c, AC-S6-02a, AC-S6-02b)', () => {
  const VAPID_BYTES_1 = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
  const VAPID_BYTES_2 = Uint8Array.from([9, 10, 11, 12, 13, 14, 15, 16]);
  const VAPID_KEY_1 = toBase64Url(VAPID_BYTES_1);
  const VAPID_KEY_2 = toBase64Url(VAPID_BYTES_2);
  const SUB_ENDPOINT = 'https://push.example/sub-1';
  const SUB_ENDPOINT_2 = 'https://push.example/sub-2';

  const savedNotification = (globalThis as unknown as { Notification?: unknown }).Notification;
  function setNotification(value: unknown): void {
    (globalThis as unknown as { Notification?: unknown }).Notification = value;
  }

  beforeEach(() => {
    setNotification({ permission: 'granted', requestPermission: async () => 'granted' });
  });

  afterEach(() => {
    setNotification(savedNotification);
  });

  function makeMemoryStorage(): StorageLike & { data: Map<string, string> } {
    const data = new Map<string, string>();
    return {
      data,
      getItem: (key) => data.get(key) ?? null,
      setItem: (key, value) => { data.set(key, String(value)); },
      removeItem: (key) => { data.delete(key); },
    };
  }

  function makeProfile(overrides: Partial<ConnectionProfile> = {}): ConnectionProfile {
    return {
      mode: 'relay_e2ee',
      hostId: 'host-1',
      deviceId: 'device-1',
      relayWsUrl: 'wss://relay.example/ws',
      relayTicket: 'ticket',
      hostPublicKey: 'host-pub',
      clientPrivateKeyPkcs8: 'priv',
      clientPublicKey: 'client-pub-1',
      keyEpoch: 1,
      directBaseUrl: 'https://host.example',
      directToken: 'tok',
      ...overrides,
    };
  }

  function makeWebPushHarness(options: {
    vapidKey?: string;
    ownerOverrides?: Partial<WebPushOwnerRecord>;
    existingEndpoint?: string;
    existingKey?: Uint8Array | null;
    freshEndpoint?: string;
    freshKey?: Uint8Array;
    capabilities?: { webPushManagement: boolean };
    subscribeStatus?: number;
  } = {}) {
    const storage = makeMemoryStorage();
    const requests: Array<{ method: string; path: string; body?: unknown }> = [];
    const subscribeCalls: Array<{ userVisibleOnly: boolean; applicationServerKey: Uint8Array }> = [];
    const existingUnsubscribes: number[] = [];
    const vapidKey = options.vapidKey ?? VAPID_KEY_1;
    const profile = makeProfile();
    const owner: WebPushOwnerRecord = {
      entryId: 'entry-1',
      hostId: profile.hostId,
      deviceId: profile.deviceId,
      clientPublicKey: profile.clientPublicKey ?? '',
      keyEpoch: profile.keyEpoch ?? 1,
      applicationServerKey: vapidKey,
      endpoint: SUB_ENDPOINT,
      ...options.ownerOverrides,
    };
    saveWebPushOwner(owner, storage);
    const existingEndpoint = options.existingEndpoint ?? SUB_ENDPOINT;
    const existing: PushSubscriptionLike = {
      endpoint: existingEndpoint,
      options: {
        applicationServerKey: options.existingKey === undefined ? VAPID_BYTES_1 : options.existingKey,
      },
      unsubscribe: async () => { existingUnsubscribes.push(1); return true; },
      toJSON: () => ({ endpoint: existingEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
    };
    const freshEndpoint = options.freshEndpoint ?? existingEndpoint;
    const fresh: PushSubscriptionLike = {
      endpoint: freshEndpoint,
      options: { applicationServerKey: options.freshKey ?? VAPID_BYTES_1 },
      toJSON: () => ({ endpoint: freshEndpoint, keys: { p256dh: 'p', auth: 'a' } }),
    };
    const transport: RemoteTransport = {
      mode: 'relay_e2ee',
      capabilities: options.capabilities ?? { webPushManagement: true },
      async request<T = unknown>(
        method: 'GET' | 'POST',
        path: string,
        init?: { query?: Record<string, string>; body?: Record<string, unknown> },
      ): Promise<{ status: number; body: T }> {
        requests.push({ method, path, body: init?.body });
        if (method === 'GET' && path === WEBPUSH_VAPID_KEY_PATH) {
          return { status: 200, body: { enabled: true, public_key: vapidKey } as T };
        }
        return { status: options.subscribeStatus ?? 200, body: { ok: true } as T };
      },
      onEvent: () => () => {},
      onStatus: () => () => {},
      close: () => {},
    };
    const registration: PushRegistrationLike = {
      pushManager: {
        getSubscription: async () => existing,
        subscribe: async (subscribeOptions) => {
          subscribeCalls.push(subscribeOptions);
          return fresh;
        },
      },
    };
    return {
      storage, transport, registration, requests, subscribeCalls, existingUnsubscribes,
      owner, profile, existing, fresh,
    };
  }

  function makeFeed(overrides: Partial<MobileFeedSnapshot> = {}): MobileFeedSnapshot {
    return {
      schema: MOBILE_FEED_SCHEMA,
      host_id: 'host-1',
      project_id: 'proj-1',
      dispatch_state: 'idle',
      inbox_revision: 8,
      pending_approvals: [],
      active_tasks: [],
      latest_cursor: 'cursor-1',
      ...overrides,
    };
  }

  function makeItem(overrides: Partial<MobileApprovalItem> = {}): MobileApprovalItem {
    return {
      id: 'help:7',
      kind: 'help_request',
      title: 'title',
      summary: 'summary',
      status: 'open',
      ...overrides,
    };
  }

  function startSubmission(options: {
    entryId?: string;
    hostId?: string;
    projectId?: string;
    itemId?: string;
    kind?: MobileApprovalItem['kind'];
    decision?: 'approve' | 'reject';
    expectedRevision?: number;
  } = {}) {
    const entryId = options.entryId ?? 'entry-1';
    const hostId = options.hostId ?? 'host-1';
    const projectId = options.projectId ?? 'proj-1';
    const itemId = options.itemId ?? 'help:7';
    const kind = options.kind ?? 'help_request';
    const decision = options.decision ?? 'approve';
    const expectedRevision = options.expectedRevision ?? 7;
    let seq = 0;
    const tracker = createApprovalSubmissionTracker({ keyGenerator: () => `idem-${++seq}` });
    const begin = tracker.beginSubmit({ entryId, hostId, projectId, itemId, kind, decision, expectedRevision });
    if (!begin.ok) throw new Error('beginSubmit unexpectedly failed');
    return {
      tracker, key: begin.key, idempotencyKey: begin.idempotencyKey,
      entryId, hostId, projectId, itemId, kind, decision, expectedRevision,
    };
  }

  // ---------------------------------------------------------------------------
  // 1. webpushClient.ts (AC-S6-01c)
  // ---------------------------------------------------------------------------
  describe('webpushClient.ts (AC-S6-01c)', () => {
    it('enableWebPushForProfile is idempotent when owner tuple, endpoint and VAPID key all match', async () => {
      const h = makeWebPushHarness();
      const unsubscribeOldHost = vi.fn();
      const result = await enableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        entryId: 'entry-1',
        profile: h.profile,
        storage: h.storage,
        unsubscribeOldHost,
      });
      expect(result).toEqual({ ok: true, owner: h.owner });
      const subscribePosts = h.requests.filter(
        (r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH,
      );
      expect(subscribePosts).toHaveLength(1);
      expect(h.subscribeCalls).toHaveLength(0);
      expect(h.existingUnsubscribes).toHaveLength(0);
      expect(unsubscribeOldHost).not.toHaveBeenCalled();
      expect(readWebPushOwner(h.storage)).toEqual(h.owner);
    });

    it('enableWebPushForProfile replaces a subscription with a stale stored endpoint and persists the new owner', async () => {
      const h = makeWebPushHarness({
        ownerOverrides: { endpoint: 'https://push.example/stale' },
        existingEndpoint: SUB_ENDPOINT,
        freshEndpoint: SUB_ENDPOINT_2,
      });
      const result = await enableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        entryId: 'entry-1',
        profile: h.profile,
        storage: h.storage,
      });
      expect(result.ok).toBe(true);
      expect(h.existingUnsubscribes).toHaveLength(1);
      expect(h.subscribeCalls).toHaveLength(1);
      expect(h.requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH)).toHaveLength(1);
      expect(readWebPushOwner(h.storage)?.endpoint).toBe(SUB_ENDPOINT_2);
    });

    it('enableWebPushForProfile calls unsubscribeOldHost and takes over when a different saved host has the identical VAPID key', async () => {
      const h = makeWebPushHarness({
        ownerOverrides: {
          entryId: 'entry-old',
          hostId: 'host-old',
          deviceId: 'device-old',
          clientPublicKey: 'old-pub',
          keyEpoch: 3,
        },
        freshEndpoint: SUB_ENDPOINT_2,
      });
      const unsubscribeOldHost = vi.fn().mockResolvedValue(undefined);
      const result = await enableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        entryId: 'entry-1',
        profile: h.profile,
        storage: h.storage,
        unsubscribeOldHost,
      });
      expect(result.ok).toBe(true);
      expect(unsubscribeOldHost).toHaveBeenCalledTimes(1);
      expect(unsubscribeOldHost).toHaveBeenCalledWith(h.owner);
      expect(h.existingUnsubscribes).toHaveLength(1);
      expect(h.subscribeCalls).toHaveLength(1);
      expect(h.requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH)).toHaveLength(1);
      expect(readWebPushOwner(h.storage)).toEqual(result.ok ? result.owner : null);
      expect(readWebPushOwner(h.storage)?.entryId).toBe('entry-1');
      expect(readWebPushOwner(h.storage)?.hostId).toBe('host-1');
      expect(readWebPushOwner(h.storage)?.endpoint).toBe(SUB_ENDPOINT_2);
    });

    it('enableWebPushForProfile re-subscribes with the rotated VAPID key and persists the new owner', async () => {
      const h = makeWebPushHarness({
        vapidKey: VAPID_KEY_2,
        existingEndpoint: SUB_ENDPOINT,
        existingKey: VAPID_BYTES_1,
        freshEndpoint: SUB_ENDPOINT_2,
        freshKey: VAPID_BYTES_2,
      });
      const result = await enableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        entryId: 'entry-1',
        profile: h.profile,
        storage: h.storage,
      });
      expect(result.ok).toBe(true);
      expect(h.existingUnsubscribes).toHaveLength(1);
      expect(h.subscribeCalls).toHaveLength(1);
      expect(h.subscribeCalls[0]?.applicationServerKey).toEqual(VAPID_BYTES_2);
      expect(h.requests.filter((r) => r.method === 'POST' && r.path === WEBPUSH_SUBSCRIBE_PATH)).toHaveLength(1);
      expect(readWebPushOwner(h.storage)?.applicationServerKey).toBe(VAPID_KEY_2);
      expect(readWebPushOwner(h.storage)?.endpoint).toBe(SUB_ENDPOINT_2);
    });

    it('enableWebPushForProfile never blocks local takeover when unsubscribeOldHost rejects', async () => {
      const h = makeWebPushHarness({
        ownerOverrides: { entryId: 'entry-old', hostId: 'host-old' },
        freshEndpoint: SUB_ENDPOINT_2,
      });
      const unsubscribeOldHost = vi.fn().mockRejectedValue(new Error('old host offline'));
      const result = await enableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        entryId: 'entry-1',
        profile: h.profile,
        storage: h.storage,
        unsubscribeOldHost,
      });
      expect(result.ok).toBe(true);
      expect(unsubscribeOldHost).toHaveBeenCalledTimes(1);
      expect(h.existingUnsubscribes).toHaveLength(1);
      expect(h.subscribeCalls).toHaveLength(1);
      expect(readWebPushOwner(h.storage)?.entryId).toBe('entry-1');
    });

    it('enableWebPushForProfile rejects webPushManagement: false with webpush_unsupported_in_direct_mode', async () => {
      const h = makeWebPushHarness({ capabilities: { webPushManagement: false } });
      await expect(enableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        entryId: 'entry-1',
        profile: h.profile,
        storage: h.storage,
      })).resolves.toEqual({ ok: false, error: 'webpush_unsupported_in_direct_mode' });
      expect(h.requests).toEqual([]);
    });

    it('enableWebPushForProfile rejects denied Notification.permission and restores globalThis.Notification', async () => {
      const h = makeWebPushHarness();
      try {
        setNotification({ permission: 'denied', requestPermission: vi.fn() });
        await expect(enableWebPushForProfile({
          transport: h.transport,
          registration: h.registration,
          entryId: 'entry-1',
          profile: h.profile,
          storage: h.storage,
        })).resolves.toEqual({ ok: false, error: 'notification_permission_denied' });
      } finally {
        setNotification({ permission: 'granted', requestPermission: async () => 'granted' });
      }
      expect(h.existingUnsubscribes).toHaveLength(0);
      expect(h.subscribeCalls).toHaveLength(0);
    });

    it('reconcileWebPushOwnerOnLoad preserves an exact pairing tuple + endpoint + key match', async () => {
      const h = makeWebPushHarness();
      const result = await reconcileWebPushOwnerOnLoad({
        hostBook: { hosts: [{ id: 'entry-1', profile: h.profile }] },
        registration: h.registration,
        storage: h.storage,
      });
      expect(result).toEqual({ cleared: false, unsubscribed: false });
      expect(readWebPushOwner(h.storage)).toEqual(h.owner);
      expect(h.existingUnsubscribes).toHaveLength(0);
    });

    it('reconcileWebPushOwnerOnLoad clears owner without unsubscribing on clientPublicKey or keyEpoch rotation', async () => {
      for (const profileOverride of [{ clientPublicKey: 'client-pub-2' }, { keyEpoch: 2 }]) {
        const h = makeWebPushHarness();
        const result = await reconcileWebPushOwnerOnLoad({
          hostBook: { hosts: [{ id: 'entry-1', profile: makeProfile(profileOverride) }] },
          registration: h.registration,
          storage: h.storage,
        });
        expect(result).toEqual({ cleared: true, unsubscribed: false });
        expect(readWebPushOwner(h.storage)).toBeNull();
        expect(h.existingUnsubscribes).toHaveLength(0);
      }
    });

    it('reconcileWebPushOwnerOnLoad clears owner without unsubscribing on stale stored endpoint', async () => {
      const h = makeWebPushHarness({ ownerOverrides: { endpoint: 'https://push.example/stale' } });
      const result = await reconcileWebPushOwnerOnLoad({
        hostBook: { hosts: [{ id: 'entry-1', profile: h.profile }] },
        registration: h.registration,
        storage: h.storage,
      });
      expect(result).toEqual({ cleared: true, unsubscribed: false });
      expect(readWebPushOwner(h.storage)).toBeNull();
      expect(h.existingUnsubscribes).toHaveLength(0);
    });

    it('reconcileWebPushOwnerOnLoad unsubscribes and clears owner when the saved host is removed', async () => {
      const h = makeWebPushHarness();
      const result = await reconcileWebPushOwnerOnLoad({
        hostBook: { hosts: [] },
        registration: h.registration,
        storage: h.storage,
      });
      expect(result).toEqual({ cleared: true, unsubscribed: true });
      expect(h.existingUnsubscribes).toHaveLength(1);
      expect(readWebPushOwner(h.storage)).toBeNull();
    });

    it('disableWebPushForProfile posts best-effort unsubscribe, unsubscribes locally and clears owner', async () => {
      const h = makeWebPushHarness();
      const result = await disableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        storage: h.storage,
        entryId: 'entry-1',
        profile: h.profile,
      });
      expect(result).toEqual({ cleared: true, unsubscribed: true });
      expect(h.existingUnsubscribes).toHaveLength(1);
      expect(h.requests).toEqual([{
        method: 'POST',
        path: WEBPUSH_UNSUBSCRIBE_PATH,
        body: { endpoint: SUB_ENDPOINT },
      }]);
      expect(readWebPushOwner(h.storage)).toBeNull();
    });

    it('disableWebPushForProfile leaves a non-matching entryId untouched', async () => {
      const h = makeWebPushHarness();
      const result = await disableWebPushForProfile({
        transport: h.transport,
        registration: h.registration,
        storage: h.storage,
        entryId: 'entry-other',
      });
      expect(result).toEqual({ cleared: false, unsubscribed: false });
      expect(h.existingUnsubscribes).toHaveLength(0);
      expect(h.requests).toEqual([]);
      expect(readWebPushOwner(h.storage)).toEqual(h.owner);
    });

    it('cleanupWebPushOnHostRemoval cleans up a matching owner', async () => {
      const h = makeWebPushHarness();
      const result = await cleanupWebPushOnHostRemoval({
        transport: h.transport,
        registration: h.registration,
        storage: h.storage,
        entryId: 'entry-1',
      });
      expect(result).toEqual({ cleared: true, unsubscribed: true });
      expect(h.existingUnsubscribes).toHaveLength(1);
      expect(h.requests).toEqual([{
        method: 'POST',
        path: WEBPUSH_UNSUBSCRIBE_PATH,
        body: { endpoint: SUB_ENDPOINT },
      }]);
      expect(readWebPushOwner(h.storage)).toBeNull();
    });

    it('cleanupWebPushOnHostRemoval leaves a non-matching entryId untouched', async () => {
      const h = makeWebPushHarness();
      const result = await cleanupWebPushOnHostRemoval({
        transport: h.transport,
        registration: h.registration,
        storage: h.storage,
        entryId: 'entry-other',
      });
      expect(result).toEqual({ cleared: false, unsubscribed: false });
      expect(h.existingUnsubscribes).toHaveLength(0);
      expect(h.requests).toEqual([]);
      expect(readWebPushOwner(h.storage)).toEqual(h.owner);
    });
  });

  // ---------------------------------------------------------------------------
  // 2. offlineState.ts write-freeze & refresh guard (AC-S6-02a)
  // ---------------------------------------------------------------------------
  describe('offlineState.ts write-freeze & refresh guard (AC-S6-02a)', () => {
    it('deriveWriteFreezeState covers every reason with exact frozen/stale/banner', () => {
      const base = {
        isBrowserOnline: true,
        connState: { connected: true, hostOnline: true } as ConnectionStatus,
        feedIsStale: false,
        authBlocked: false,
        hasProfile: true,
      };
      const cases: Array<{
        reason: string;
        input: typeof base;
        frozen: boolean;
        stale: boolean;
        banner: boolean;
      }> = [
        { reason: 'no_profile', input: { ...base, hasProfile: false, feedIsStale: true }, frozen: true, stale: true, banner: false },
        { reason: 'browser_offline', input: { ...base, isBrowserOnline: false, feedIsStale: true }, frozen: true, stale: true, banner: true },
        { reason: 'device_revoked', input: { ...base, connState: { connected: true, hostOnline: true, phase: 'revoked' } }, frozen: true, stale: false, banner: true },
        { reason: 'disconnected', input: { ...base, connState: { connected: false, hostOnline: true } }, frozen: true, stale: false, banner: true },
        { reason: 'host_offline', input: { ...base, connState: { connected: true, hostOnline: false } }, frozen: true, stale: false, banner: true },
        { reason: 'auth_blocked', input: { ...base, authBlocked: true }, frozen: true, stale: false, banner: true },
        { reason: 'syncing_stale', input: { ...base, feedIsStale: true }, frozen: true, stale: true, banner: true },
        { reason: 'ready', input: base, frozen: false, stale: false, banner: false },
      ];
      for (const c of cases) {
        const state = deriveWriteFreezeState(c.input);
        expect(state.reason, c.reason).toBe(c.reason);
        expect(state.frozen, c.reason).toBe(c.frozen);
        expect(state.stale, c.reason).toBe(c.stale);
        if (c.banner) {
          expect(typeof state.banner, c.reason).toBe('string');
          expect(state.banner?.trim().length, c.reason).toBeGreaterThan(0);
        } else {
          expect(state.banner, c.reason).toBeNull();
        }
      }
    });

    it('createRefreshGenerationGuard invalidates prior tokens on advanceConn/advanceProfile and beginRefresh supersedes older sequences', () => {
      const guard = createRefreshGenerationGuard();
      const t0 = guard.beginRefresh();
      expect(guard.isCurrent(t0)).toBe(true);
      const t1 = guard.beginRefresh();
      expect(guard.isCurrent(t0)).toBe(false);
      expect(guard.isCurrent(t1)).toBe(true);

      expect(guard.advanceConn()).toBe(1);
      expect(guard.isCurrent(t1)).toBe(false);
      const tc = guard.beginRefresh();
      expect(guard.isCurrent(tc)).toBe(true);
      expect(guard.beginRefresh().refreshSeq).toBe(tc.refreshSeq + 1);
      expect(guard.isCurrent(tc)).toBe(false);

      expect(guard.advanceProfile()).toBe(1);
      expect(guard.isCurrent(tc)).toBe(false);
      const tp = guard.beginRefresh();
      expect(guard.isCurrent(tp)).toBe(true);
      expect(guard.isCurrent(t0)).toBe(false);
    });

    it('isStructurallyValidFeed rejects wrong schema/host/project/revision/conflicting item and accepts a valid feed', () => {
      const valid = makeFeed({ inbox_revision: 8, pending_approvals: [makeItem({ expected_revision: 8 })] });
      expect(isStructurallyValidFeed(valid, 'host-1', 'proj-1')).toBe(true);
      expect(isStructurallyValidFeed(makeFeed({ schema: 'other' as never }), 'host-1', 'proj-1')).toBe(false);
      expect(isStructurallyValidFeed(valid, 'host-2', 'proj-1')).toBe(false);
      expect(isStructurallyValidFeed(valid, 'host-1', 'proj-2')).toBe(false);
      for (const badRevision of [0, -1, 1.5, '8']) {
        expect(isStructurallyValidFeed(makeFeed({ inbox_revision: badRevision as never }), 'host-1', 'proj-1')).toBe(false);
      }
      expect(isStructurallyValidFeed(
        makeFeed({ inbox_revision: 8, pending_approvals: [makeItem({ expected_revision: 7 })] }),
        'host-1', 'proj-1',
      )).toBe(false);
      expect(isStructurallyValidFeed(makeFeed({ pending_approvals: null as never }), 'host-1', 'proj-1')).toBe(false);
      expect(isStructurallyValidFeed(null, 'host-1', 'proj-1')).toBe(false);
    });

    it('hasPositiveResolvedConfirmation is true only for a help_request listed in resolved_help_ids', () => {
      expect(hasPositiveResolvedConfirmation(makeFeed({ resolved_help_ids: ['help:7'] }), 'help:7', 'help_request')).toBe(true);
      expect(hasPositiveResolvedConfirmation(makeFeed(), 'help:7', 'help_request')).toBe(false);
      expect(hasPositiveResolvedConfirmation(makeFeed({ resolved_help_ids: [] }), 'help:7', 'help_request')).toBe(false);
      expect(hasPositiveResolvedConfirmation(makeFeed({ resolved_help_ids: ['help:8'] }), 'help:7', 'help_request')).toBe(false);
      expect(hasPositiveResolvedConfirmation(makeFeed({ resolved_help_ids: ['help:7'] }), 'help:7', 'turn_approval')).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------
  // 3. offlineState.ts 7-state ApprovalSubmissionTracker (AC-S6-02b)
  // ---------------------------------------------------------------------------
  describe('offlineState.ts 7-state ApprovalSubmissionTracker (AC-S6-02b)', () => {
    it('enforces strict 3-step precedence with zero release on refreshOk:false, wrong host/project, malformed feed, conflicting item revision and regressing feed revision', () => {
      const releaseFeed = makeFeed({ inbox_revision: 8, pending_approvals: [], resolved_help_ids: ['help:7'] });
      const cases: Array<{ label: string; feed: unknown; options?: { refreshOk?: boolean } }> = [
        { label: 'refreshOk:false', feed: releaseFeed, options: { refreshOk: false } },
        { label: 'wrong host', feed: makeFeed({ host_id: 'host-other', resolved_help_ids: ['help:7'] }) },
        { label: 'wrong project', feed: makeFeed({ project_id: 'proj-other', resolved_help_ids: ['help:7'] }) },
        { label: 'malformed schema', feed: { ...releaseFeed, schema: 'bad' } },
        { label: 'malformed inbox_revision', feed: makeFeed({ inbox_revision: 0, resolved_help_ids: ['help:7'] }) },
        { label: 'null feed', feed: null },
        {
          label: 'conflicting item.expected_revision',
          feed: makeFeed({ inbox_revision: 8, pending_approvals: [makeItem({ expected_revision: 7 })], resolved_help_ids: ['help:7'] }),
        },
        { label: 'regressing inbox_revision', feed: makeFeed({ inbox_revision: 7, resolved_help_ids: ['help:7'] }) },
      ];
      for (const c of cases) {
        const s = startSubmission();
        const ack = s.tracker.recordResult(s.key, { ok: true, status: 200, body: { inbox_revision: 8 } });
        expect(ack.state, c.label).toBe('confirmed_success_pending_refresh');
        const notices = s.tracker.reconcileWithFeed(s.entryId, c.feed, c.options);
        expect(notices, c.label).toEqual([]);
        expect(s.tracker.getState(s.key).state, c.label).toBe('confirmed_success_pending_refresh');
      }
    });

    it('State 3 honours every (submitted, acknowledged, feedRev, presence, positiveResolved) tuple', () => {
      const tuples: Array<{
        submitted: number;
        acknowledged: number;
        feedRev: number;
        presence: 'open' | 'absent';
        positiveResolved: boolean;
        expected: 'idle' | 'confirmed_success_pending_refresh';
      }> = [
        { submitted: 7, acknowledged: 8, feedRev: 7, presence: 'open', positiveResolved: false, expected: 'confirmed_success_pending_refresh' },
        { submitted: 7, acknowledged: 8, feedRev: 7, presence: 'absent', positiveResolved: true, expected: 'confirmed_success_pending_refresh' },
        { submitted: 7, acknowledged: 8, feedRev: 8, presence: 'absent', positiveResolved: true, expected: 'idle' },
        { submitted: 7, acknowledged: 9, feedRev: 8, presence: 'open', positiveResolved: false, expected: 'confirmed_success_pending_refresh' },
        { submitted: 7, acknowledged: 9, feedRev: 8, presence: 'absent', positiveResolved: true, expected: 'confirmed_success_pending_refresh' },
        { submitted: 7, acknowledged: 8, feedRev: 8, presence: 'absent', positiveResolved: false, expected: 'confirmed_success_pending_refresh' },
      ];
      for (const t of tuples) {
        const s = startSubmission({ expectedRevision: t.submitted });
        const ack = s.tracker.recordResult(s.key, { ok: true, status: 200, body: { inbox_revision: t.acknowledged } });
        expect(ack.state).toBe('confirmed_success_pending_refresh');
        expect(ack.acknowledgedRevision).toBe(t.acknowledged);
        const feed = makeFeed({
          inbox_revision: t.feedRev,
          pending_approvals: t.presence === 'open' ? [makeItem({ status: 'open' })] : [],
          ...(t.positiveResolved ? { resolved_help_ids: ['help:7'] } : {}),
        });
        s.tracker.reconcileWithFeed(s.entryId, feed);
        expect(s.tracker.getState(s.key).state, JSON.stringify(t)).toBe(t.expected);
      }
    });

    it('State 4 (network error / HTTP 500) -> State 5 blocks opposite decision, reuses idempotencyKey, and releases on newer item', () => {
      const unchangedFeed = makeFeed({ inbox_revision: 7, pending_approvals: [makeItem({ status: 'open' })] });
      const newerFeed = makeFeed({ inbox_revision: 8, pending_approvals: [makeItem({ status: 'open' })] });
      for (const unknownResult of [
        { ok: false, error: new Error('network down') },
        { ok: true, status: 500 },
      ] as const) {
        const s = startSubmission();
        const unknown = s.tracker.recordResult(s.key, unknownResult);
        expect(unknown.state).toBe('unknown_outcome_reconciling');
        expect(unknown.needsAutoRefresh).toBe(true);

        expect(s.tracker.reconcileWithFeed(s.entryId, unchangedFeed).length).toBeGreaterThan(0);
        expect(s.tracker.getState(s.key).state).toBe('retry_eligible_same_decision');

        const opposite = s.tracker.beginSubmit({
          entryId: s.entryId, hostId: s.hostId, projectId: s.projectId,
          itemId: s.itemId, kind: s.kind, decision: 'reject', expectedRevision: 7,
        });
        expect(opposite.ok).toBe(false);
        if (!opposite.ok) expect(opposite.error).toBe('opposite_decision_blocked');

        const retry = s.tracker.beginSubmit({
          entryId: s.entryId, hostId: s.hostId, projectId: s.projectId,
          itemId: s.itemId, kind: s.kind, decision: 'approve', expectedRevision: 7,
        });
        expect(retry.ok).toBe(true);
        expect(retry.ok && retry.idempotencyKey).toBe(s.idempotencyKey);
        expect(retry.ok && retry.decision).toBe('approve');
        expect(s.tracker.getState(s.key).state).toBe('submitting');

        s.tracker.recordResult(s.key, { ok: false, error: new Error('network down again') });
        s.tracker.reconcileWithFeed(s.entryId, unchangedFeed);
        expect(s.tracker.getState(s.key).state).toBe('retry_eligible_same_decision');
        s.tracker.reconcileWithFeed(s.entryId, newerFeed);
        expect(s.tracker.getState(s.key).state).toBe('idle');
      }
    });

    it('real-core 409 codes map to exact state, conflictReason/terminalReason, needsAutoRefresh and auto/manual release', () => {
      const cases: Array<{
        code: string;
        state: 'conflict_blocked' | 'terminal_blocked';
        conflictReason?: 'revision_conflict' | 'fenced_or_unknown';
        terminalReason?: 'already_resolved' | 'idempotency_mismatch';
        needsAutoRefresh: boolean;
        autoReleases: boolean;
      }> = [
        { code: 'inbox_revision_conflict', state: 'conflict_blocked', conflictReason: 'revision_conflict', needsAutoRefresh: true, autoReleases: true },
        { code: 'revision_conflict', state: 'conflict_blocked', conflictReason: 'revision_conflict', needsAutoRefresh: true, autoReleases: true },
        { code: 'help_request_already_resolved', state: 'terminal_blocked', terminalReason: 'already_resolved', needsAutoRefresh: true, autoReleases: true },
        { code: 'idempotency_payload_mismatch', state: 'terminal_blocked', terminalReason: 'idempotency_mismatch', needsAutoRefresh: false, autoReleases: false },
        { code: 'runtime_object_fenced', state: 'conflict_blocked', conflictReason: 'fenced_or_unknown', needsAutoRefresh: false, autoReleases: false },
        { code: 'some_unknown_409', state: 'conflict_blocked', conflictReason: 'fenced_or_unknown', needsAutoRefresh: false, autoReleases: false },
      ];
      const absentResolvedFeed = makeFeed({ inbox_revision: 8, pending_approvals: [], resolved_help_ids: ['help:7'] });
      for (const c of cases) {
        const s = startSubmission();
        const snap = s.tracker.recordResult(s.key, { ok: true, status: 409, body: { error: c.code } });
        expect(snap.state, c.code).toBe(c.state);
        expect(snap.conflictReason, c.code).toBe(c.conflictReason);
        expect(snap.terminalReason, c.code).toBe(c.terminalReason);
        expect(snap.needsAutoRefresh, c.code).toBe(c.needsAutoRefresh);
        expect(snap.idempotencyKey, c.code).toBeUndefined();

        s.tracker.reconcileWithFeed(s.entryId, absentResolvedFeed, { manual: false });
        expect(s.tracker.getState(s.key).state, `${c.code} auto`).toBe(
          c.autoReleases ? 'idle' : c.state,
        );
        if (!c.autoReleases) {
          s.tracker.reconcileWithFeed(s.entryId, absentResolvedFeed, { manual: true });
          expect(s.tracker.getState(s.key).state, `${c.code} manual`).toBe('idle');
        }
      }
    });

    it('terminal 400/403/404 set terminal_http_error with needsAutoRefresh:false and release only on manual refresh', () => {
      for (const status of [400, 403, 404]) {
        const s = startSubmission();
        const snap = s.tracker.recordResult(s.key, { ok: true, status, body: { error: 'denied' } });
        expect(snap.state).toBe('terminal_blocked');
        expect(snap.terminalReason).toBe('terminal_http_error');
        expect(snap.needsAutoRefresh).toBe(false);
        expect(snap.idempotencyKey).toBeUndefined();

        const outdatedFeed = makeFeed({
          inbox_revision: 8,
          pending_approvals: [makeItem({ expected_revision: 8 })],
          resolved_help_ids: ['help:7'],
        });
        s.tracker.reconcileWithFeed(s.entryId, outdatedFeed, { manual: false });
        expect(s.tracker.getState(s.key).state).toBe('terminal_blocked');
        s.tracker.reconcileWithFeed(s.entryId, makeFeed({ inbox_revision: 8, resolved_help_ids: ['help:7'] }), { manual: true });
        expect(s.tracker.getState(s.key).state).toBe('idle');
      }
    });

    it('resetAll clears all tracked submissions and submissionKey matches the expected composite key', () => {
      const tracker = createApprovalSubmissionTracker({ keyGenerator: () => 'idem-reset' });
      const first = tracker.beginSubmit({
        entryId: 'entry-1', hostId: 'host-1', projectId: 'proj-1',
        itemId: 'help:7', kind: 'help_request', decision: 'approve', expectedRevision: 7,
      });
      expect(first.ok).toBe(true);
      if (!first.ok) return;
      expect(first.key).toBe(submissionKey({
        entryId: 'entry-1', projectId: 'proj-1', itemId: 'help:7', kind: 'help_request',
      }));
      const second = tracker.beginSubmit({
        entryId: 'entry-1', hostId: 'host-1', projectId: 'proj-1',
        itemId: 'help:8', kind: 'help_request', decision: 'reject', expectedRevision: 7,
      });
      expect(second.ok).toBe(true);
      expect(tracker.getState(first.key).state).toBe('submitting');
      tracker.resetAll();
      expect(tracker.getState(first.key).state).toBe('idle');
      if (second.ok) expect(tracker.getState(second.key).state).toBe('idle');
      expect(tracker.reconcileWithFeed('entry-1', makeFeed({ resolved_help_ids: ['help:7'] }))).toEqual([]);
    });
  });
});

// =============================================================================
// Slice S7 Wave 2C (WP-S7-4): Unit & Mounted App Tests (AC-S7-02 / AC-S7-03)
// =============================================================================
describe('S7 Wave 2C (WP-S7-4): tabLeadership, accessFence, ticketRenewal, continuity, VoiceBar & App', () => {
  const S7_SECRET = 's7-test-ticket-secret-minimum-16-chars';

  function createS7MemoryStorage(initial: Record<string, string> = {}) {
    const map = new Map<string, string>(Object.entries(initial));
    let failWrites = false;
    let failReads = false;
    const storage: StorageLike & {
      map: Map<string, string>;
      setFailWrites(v: boolean): void;
      setFailReads(v: boolean): void;
    } = {
      map,
      setFailWrites(v: boolean) { failWrites = v; },
      setFailReads(v: boolean) { failReads = v; },
      getItem(key: string) {
        if (failReads) throw new Error('storage_read_denied');
        return map.has(key) ? map.get(key)! : null;
      },
      setItem(key: string, value: string) {
        if (failWrites) throw new Error('storage_quota_exceeded');
        map.set(key, value);
      },
      removeItem(key: string) {
        if (failWrites) throw new Error('storage_quota_exceeded');
        map.delete(key);
      },
    };
    return storage;
  }

  function createMockWebLocks() {
    interface LockWaiter {
      signal?: AbortSignal;
      callback: (lock: unknown) => Promise<unknown>;
      resolve: (value: unknown) => void;
      reject: (err: unknown) => void;
      aborted: boolean;
    }
    const queues = new Map<string, LockWaiter[]>();
    const active = new Map<string, boolean>();
    const requestLog: Array<{ name: string; hasSignal: boolean; ifAvailable?: boolean }> = [];

    const pump = (name: string) => {
      if (active.get(name)) return;
      const q = queues.get(name);
      while (q && q.length > 0) {
        const next = q.shift()!;
        if (next.aborted || next.signal?.aborted) continue;
        active.set(name, true);
        void Promise.resolve()
          .then(() => next.callback({ name, mode: 'exclusive' }))
          .then(
            (val) => { active.set(name, false); next.resolve(val); pump(name); },
            (err) => { active.set(name, false); next.reject(err); pump(name); },
          );
        return;
      }
    };

    const locks: WebLockManagerLike = {
      request<T>(
        name: string,
        options: { signal?: AbortSignal; mode?: 'exclusive' | 'shared'; ifAvailable?: boolean },
        callback: (lock: unknown) => Promise<T>,
      ): Promise<T> {
        requestLog.push({ name, hasSignal: Boolean(options?.signal), ifAvailable: options?.ifAvailable });
        return new Promise<T>((resolve, reject) => {
          if (options?.signal?.aborted) {
            reject(new Error('AbortError'));
            return;
          }
          const waiter: LockWaiter = {
            signal: options?.signal,
            callback: callback as (lock: unknown) => Promise<unknown>,
            resolve: resolve as (v: unknown) => void,
            reject,
            aborted: false,
          };
          options?.signal?.addEventListener('abort', () => {
            waiter.aborted = true;
            reject(new Error('AbortError'));
          });
          if (!queues.has(name)) queues.set(name, []);
          queues.get(name)!.push(waiter);
          pump(name);
        });
      },
    };
    return { locks, requestLog };
  }

  function createMockBroadcastHub(): BroadcastChannelFactory {
    const channels = new Map<string, Set<{
      listeners: Set<(ev: { data: unknown }) => void>;
      onmessage: ((ev: { data: unknown }) => void) | null;
      closed: boolean;
    }>>();
    return (name: string): BroadcastChannelLike => {
      const peer = {
        listeners: new Set<(ev: { data: unknown }) => void>(),
        onmessage: null as ((ev: { data: unknown }) => void) | null,
        closed: false,
      };
      if (!channels.has(name)) channels.set(name, new Set());
      channels.get(name)!.add(peer);
      return {
        postMessage(message: unknown) {
          for (const target of [...(channels.get(name) ?? [])]) {
            if (target === peer || target.closed) continue;
            for (const fn of [...target.listeners]) fn({ data: message });
            target.onmessage?.({ data: message });
          }
        },
        addEventListener(_type, listener) { peer.listeners.add(listener); },
        removeEventListener(_type, listener) { peer.listeners.delete(listener); },
        get onmessage() { return peer.onmessage; },
        set onmessage(fn) { peer.onmessage = fn; },
        close() {
          peer.closed = true;
          channels.get(name)?.delete(peer);
        },
      };
    };
  }

  async function flushMicrotasks(rounds = 6): Promise<void> {
    for (let i = 0; i < rounds; i += 1) {
      await Promise.resolve();
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  describe('tabLeadership.ts', () => {
    it('uses ONE single queued navigator.locks.request with { signal } and zero ifAvailable probes; promotes standby on stop', async () => {
      const { locks, requestLog } = createMockWebLocks();
      const lockName = leaderLockNameForProfile({
        hostId: 'host-s7', deviceId: 'dev-1', hostPublicKey: 'pk-1', keyEpoch: 2,
      });
      const statesA: TabLeadershipState[] = [];
      const statesB: TabLeadershipState[] = [];
      const ctrlA = createTabLeadershipController({ lockName, locks, onChange: (s) => statesA.push(s) });
      const ctrlB = createTabLeadershipController({ lockName, locks, onChange: (s) => statesB.push(s) });

      ctrlA.start();
      ctrlB.start();
      await flushMicrotasks();

      expect(requestLog).toHaveLength(2);
      expect(requestLog.every((r) => r.name === lockName && r.hasSignal && r.ifAvailable === undefined)).toBe(true);
      expect(statesA[0]?.role).toBe('standby_other_tab');
      expect(ctrlA.getState().role).toBe('leader');
      expect(ctrlB.getState().role).toBe('standby_other_tab');
      expect(ctrlB.getState().standbyReason).toBe('other_tab_active');

      ctrlA.stop();
      await flushMicrotasks();

      expect(ctrlA.getState().role).toBe('stopped');
      expect(ctrlB.getState().role).toBe('leader');
      expect(ctrlB.getState().standbyReason).toBeNull();
      ctrlB.stop();
    });

    it('enters lockless_single_tab_only when navigator.locks is unavailable, stands by on 4001, and requires manualTakeover', () => {
      const states: TabLeadershipState[] = [];
      const ctrl = createTabLeadershipController({
        lockName: 'synodx-remote-leader:h:d:pk:1',
        locks: null,
        onChange: (s) => states.push(s),
      });
      ctrl.start();
      expect(ctrl.getState().mode).toBe('lockless_single_tab_only');
      expect(ctrl.getState().role).toBe('leader');
      expect(ctrl.getState().advisoryBanner).toBe(LOCKLESS_SINGLE_TAB_ADVISORY);

      ctrl.onWsReplaced4001();
      expect(ctrl.getState().role).toBe('standby_other_tab');
      expect(ctrl.getState().standbyReason).toBe('ws_replaced_4001');

      ctrl.manualTakeover();
      expect(ctrl.getState().role).toBe('leader');
      expect(ctrl.getState().standbyReason).toBeNull();
      ctrl.stop();
    });
  });

  describe('accessFence.ts', () => {
    it('enforces precedence revoked > key_rotation_required > non-terminal, clearScreen:true, and pendingReconcile restoration', async () => {
      const storage = createS7MemoryStorage();
      const hub = createMockBroadcastHub();
      const tabA = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
      const tabB = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
      const bEvents: Array<{ key: string; kind: string | null }> = [];
      tabB.subscribe((key, entry) => bEvents.push({ key, kind: entry?.kind ?? null }));

      const key = accessFenceKey({ hostId: 'h1', deviceId: 'd1', hostPublicKey: 'pk1', keyEpoch: 1 });
      const r1 = await tabA.recordFence({
        key, kind: 'project_forbidden', projectId: 'proj-x', pendingReconcile: true, accessRevision: 2, nowMs: 100,
      }, key);
      expect(r1.entry.clearScreen).toBe(true);
      expect(r1.entry.pendingReconcile).toBe(true);
      expect(r1.entry.forbiddenProjects).toEqual(['proj-x']);
      expect(bEvents.at(-1)).toEqual({ key, kind: 'project_forbidden' });

      const rec = await tabA.reconcileAuthoritativeSession(key, {
        role: 'operator', allowedProjects: ['proj-x'], accessRevision: 3,
      }, key);
      expect(rec.fence).toBeNull();
      expect(tabB.readEffectiveFence(key).fence).toBeNull();

      await tabA.recordFence({ key, kind: 'role_downgraded', role: 'viewer', accessRevision: 4, nowMs: 200 }, key);
      await tabA.recordFence({ key, kind: 'key_rotation_required', nowMs: 210 }, key);
      expect(tabA.readEffectiveFence(key).fence?.kind).toBe('key_rotation_required');
      const blockedRestore = await tabA.reconcileAuthoritativeSession(key, {
        role: 'owner', allowedProjects: null, accessRevision: 99,
      }, key);
      expect(blockedRestore.fence?.kind).toBe('key_rotation_required');

      await tabA.recordFence({ key, kind: 'revoked', nowMs: 220 }, key);
      expect(tabA.readEffectiveFence(key).fence?.kind).toBe('revoked');
      await tabA.recordFence({ key, kind: 'key_rotation_required', nowMs: 230 }, key);
      expect(tabA.readEffectiveFence(key).fence?.kind).toBe('revoked');

      tabA.dispose();
      tabB.dispose();
    });

    it('evicts oldest non-active non-terminal first, then oldest non-active terminal, never active entry (cap 64)', () => {
      const entries: Record<string, ReturnType<typeof mergeAccessFenceEntry>> = {};
      entries['active-key'] = {
        key: 'active-key', kind: 'role_downgraded', clearScreen: true,
        pendingReconcile: false, forbiddenProjects: [], updatedAt: 1,
      };
      for (let i = 0; i < 40; i += 1) {
        entries[`term-${i}`] = {
          key: `term-${i}`, kind: 'revoked', clearScreen: true,
          pendingReconcile: false, forbiddenProjects: [], updatedAt: 100 + i,
        };
      }
      for (let i = 0; i < 30; i += 1) {
        entries[`nonterm-${i}`] = {
          key: `nonterm-${i}`, kind: 'project_forbidden', clearScreen: true,
          pendingReconcile: false, forbiddenProjects: ['p'], updatedAt: 200 + i,
        };
      }
      const capped = enforceAccessFenceCap(entries, 'active-key', MAX_ACCESS_FENCE_ENTRIES);
      expect(Object.keys(capped)).toHaveLength(64);
      expect(capped['active-key']).toBeDefined();
      for (let i = 0; i < 7; i += 1) expect(capped[`nonterm-${i}`]).toBeUndefined();
      expect(capped['nonterm-7']).toBeDefined();
      expect(capped['term-0']).toBeDefined();

      const termOnly: Record<string, ReturnType<typeof mergeAccessFenceEntry>> = {
        'active-key': entries['active-key']!,
      };
      for (let i = 0; i < 70; i += 1) {
        termOnly[`t-${i}`] = {
          key: `t-${i}`, kind: 'revoked', clearScreen: true,
          pendingReconcile: false, forbiddenProjects: [], updatedAt: 10 + i,
        };
      }
      const cappedTerm = enforceAccessFenceCap(termOnly, 'active-key', MAX_ACCESS_FENCE_ENTRIES);
      expect(Object.keys(cappedTerm)).toHaveLength(64);
      expect(cappedTerm['active-key']).toBeDefined();
      for (let i = 0; i < 7; i += 1) expect(cappedTerm[`t-${i}`]).toBeUndefined();
      expect(cappedTerm['t-7']).toBeDefined();
    });

    it('falls back to in-memory fence + BroadcastChannel on localStorage write failure and fails closed on corrupt storage', async () => {
      const storage = createS7MemoryStorage();
      const hub = createMockBroadcastHub();
      const tabA = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
      const tabB = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
      storage.setFailWrites(true);

      const key = accessFenceKey({ hostId: 'h2', deviceId: 'd2', hostPublicKey: 'pk2', keyEpoch: 1 });
      const res = await tabA.recordFence({ key, kind: 'revoked', nowMs: 500 }, key);
      expect(res.storageWriteFailed).toBe(true);
      expect(res.broadcastSent).toBe(true);
      expect(tabA.readEffectiveFence(key).fence?.kind).toBe('revoked');
      expect(tabA.readEffectiveFence(key).storageWriteFailed).toBe(true);
      expect(tabB.readEffectiveFence(key).fence?.kind).toBe('revoked');

      storage.setFailWrites(false);
      storage.setItem(ACCESS_FENCE_STORAGE_KEY, '{corrupt json');
      expect(readAccessFenceStoreSync(storage).corruptOrUnreadable).toBe(true);
      expect(tabA.readEffectiveFence(key).corruptOrUnreadable).toBe(true);

      tabA.dispose();
      tabB.dispose();
    });
  });

  describe('ticketRenewal.ts', () => {
    function createFakeClock(startSec: number) {
      let currentMs = startSec * 1000;
      let nextId = 1;
      const timers = new Map<number, { dueMs: number; delayMs: number; fn: () => void }>();
      const scheduledDelays: number[] = [];
      return {
        nowMs: () => currentMs,
        scheduledDelays,
        setTimeoutFn(fn: () => void, delayMs: number): number {
          const id = nextId++;
          scheduledDelays.push(delayMs);
          timers.set(id, { dueMs: currentMs + Math.max(0, delayMs), delayMs, fn });
          return id;
        },
        clearTimeoutFn(handle: unknown) {
          timers.delete(handle as number);
        },
        async advanceByMs(deltaMs: number) {
          const targetMs = currentMs + deltaMs;
          while (true) {
            let earliestId: number | null = null;
            let earliestDue = Infinity;
            for (const [id, t] of timers.entries()) {
              if (t.dueMs <= targetMs && t.dueMs < earliestDue) {
                earliestDue = t.dueMs;
                earliestId = id;
              }
            }
            if (earliestId === null) break;
            const entry = timers.get(earliestId)!;
            timers.delete(earliestId);
            currentMs = entry.dueMs;
            entry.fn();
            await Promise.resolve();
            await Promise.resolve();
          }
          currentMs = targetMs;
        },
      };
    }

    function makeLegacyTicketWithoutIat(expSec: number): string {
      const payload = { v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', exp: expSec };
      return `${toBase64Url(new TextEncoder().encode(JSON.stringify(payload)))}.legacySig`;
    }

    it('schedules accurately for 60s, 7d, 30d, and 90d (chunked <= 2_000_000_000ms) with cooldown', async () => {
      const cases = [
        { label: '60s', ttlSec: 60, expectedFirstRenewSec: 30, expectChunks: false },
        { label: '7d', ttlSec: 7 * 86400, expectedFirstRenewSec: 3.5 * 86400, expectChunks: false },
        { label: '30d', ttlSec: 30 * 86400, expectedFirstRenewSec: 23 * 86400, expectChunks: false },
        { label: '90d', ttlSec: 90 * 86400, expectedFirstRenewSec: 83 * 86400, expectChunks: true },
      ];
      for (const c of cases) {
        const t0 = 1_700_000_000;
        const clock = createFakeClock(t0);
        const ticket = await mintRelayTicket(S7_SECRET, {
          hostId: 'h1', deviceId: 'd1', role: 'owner', ttlSec: c.ttlSec, nowSec: t0, keyEpoch: 1,
        });
        const renewAtSecs: number[] = [];
        const scheduler = createTicketRenewalScheduler({
          initialTicket: ticket,
          nowMs: clock.nowMs,
          setTimeoutFn: clock.setTimeoutFn,
          clearTimeoutFn: clock.clearTimeoutFn,
          renew: async () => {
            const nowSec = Math.floor(clock.nowMs() / 1000);
            renewAtSecs.push(nowSec - t0);
            const nextTicket = await mintRelayTicket(S7_SECRET, {
              hostId: 'h1', deviceId: 'd1', role: 'owner', ttlSec: c.ttlSec, nowSec, keyEpoch: 1,
            });
            return {
              kind: 'renewed',
              response: {
                ok: true, relay_ticket: nextTicket, host_id: 'h1', device_id: 'd1', role: 'owner',
                allowed_projects: null, key_epoch: 1, access_revision: 1,
                expires_at: nowSec + c.ttlSec, issued_ttl_sec: c.ttlSec,
              },
            };
          },
        });
        scheduler.start();
        await clock.advanceByMs((c.expectedFirstRenewSec - 1) * 1000);
        expect(renewAtSecs, `${c.label} before window`).toEqual([]);
        await clock.advanceByMs(1000);
        expect(renewAtSecs, `${c.label} at window`).toEqual([c.expectedFirstRenewSec]);
        expect(clock.scheduledDelays.every((d) => d <= MAX_TIMER_DELAY_MS), c.label).toBe(true);
        if (c.expectChunks) {
          expect(clock.scheduledDelays.filter((d) => d === MAX_TIMER_DELAY_MS).length).toBeGreaterThanOrEqual(3);
        }
        scheduler.stop();
      }
      expect(computeEffectiveRenewWindowSec(60)).toBe(30);
      expect(computePostSuccessCooldownSec(60)).toBe(20);
      expect(computePostSuccessCooldownSec(30)).toBe(15);
    });

    it('handles partial-lifetime legacy imports (no iat), persistedIssuedTtlSec reload, >=5s retry floor, and expiry termination', async () => {
      const t0 = 1_700_000_000;
      const legacyTicket = makeLegacyTicketWithoutIat(t0 + 1000);
      expect(computeIssuedTtlSec({ exp: t0 + 1000 }, t0, null)).toBe(1000);
      expect(computeIssuedTtlSec({ exp: t0 + 1000 }, t0, 7200)).toBe(7200);
      expect(computeRetryDelayMs(4_000)).toBe(5_000);
      expect(computeRetryDelayMs(40_000)).toBe(10_000);
      expect(computeRetryDelayMs(100_000_000)).toBe(3_600_000);

      const clock = createFakeClock(t0);
      const attempts: number[] = [];
      const expiredEvents: Array<{ exp: number; nowSec: number }> = [];
      const scheduler = createTicketRenewalScheduler({
        initialTicket: legacyTicket,
        persistedIssuedTtlSec: 7200,
        nowMs: clock.nowMs,
        setTimeoutFn: clock.setTimeoutFn,
        clearTimeoutFn: clock.clearTimeoutFn,
        renew: async () => {
          attempts.push(Math.floor(clock.nowMs() / 1000) - t0);
          return { kind: 'retryable_error', error: 'transient_503' };
        },
        onExpired: (info) => expiredEvents.push(info),
      });
      scheduler.start();
      await clock.advanceByMs(0);
      expect(attempts).toEqual([0]);
      await clock.advanceByMs(1000 * 1000);
      expect(expiredEvents).toHaveLength(1);
      expect(expiredEvents[0]!.nowSec).toBe(t0 + 1000);
      expect(scheduler.isRunning()).toBe(false);
      for (let i = 1; i < attempts.length; i += 1) {
        expect(attempts[i]! - attempts[i - 1]!).toBeGreaterThanOrEqual(5);
      }
    });
  });

  describe('hostProfiles.ts S7 continuity & CAS ticket merge', () => {
    it('auto-replaces unique predecessor ONLY with verified rotation_proof + monotonic epochs + collision guard; preserves old on fresh recovery', async () => {
      const storage = createS7MemoryStorage();
      const clientKeys = await generateX25519KeyPair();
      const oldHostKeys = await generateX25519KeyPair();
      const newHostKeys = await generateX25519KeyPair();
      const freshHostKeys = await generateX25519KeyPair();
      const relayUrl = 'wss://relay.example/ws';

      const initialTicket = await mintRelayTicket(S7_SECRET, {
        hostId: 'pc-alpha', deviceId: 'dev-1', role: 'owner', ttlSec: 3600, keyEpoch: 1,
      });
      let book = loadHostProfileBook(storage);
      book = upsertHostProfile(book, {
        mode: 'relay_e2ee',
        hostId: 'pc-alpha',
        deviceId: 'dev-1',
        keyEpoch: 1,
        hostKeyEpoch: 1,
        issuedTtlSec: 3600,
        role: 'owner',
        allowedProjects: null,
        accessRevision: 1,
        relayWsUrl: relayUrl,
        relayTicket: initialTicket,
        hostPublicKey: oldHostKeys.publicKey,
        clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
        clientPublicKey: clientKeys.publicKey,
        directBaseUrl: '',
        directToken: '',
      }, { label: 'My Workstation', storage, nowMs: 100 });
      const prevEntryId = book.activeId!;

      const reloaded = loadHostProfileBook(storage);
      expect(reloaded.hosts[0]!.profile.hostKeyEpoch).toBe(1);
      expect(reloaded.hosts[0]!.profile.issuedTtlSec).toBe(3600);
      expect(reloaded.hosts[0]!.profile.role).toBe('owner');

      const nextTicket = await mintRelayTicket(S7_SECRET, {
        hostId: 'pc-alpha', deviceId: 'dev-1', role: 'owner', ttlSec: 7200, keyEpoch: 2,
      });
      const proof = await signHostRotationProof({
        previousHostPrivateKeyPkcs8: oldHostKeys.privateKeyPkcs8,
        clientPublicKey: clientKeys.publicKey,
        hostId: 'pc-alpha',
        deviceId: 'dev-1',
        previousHostPubkey: oldHostKeys.publicKey,
        nextHostPubkey: newHostKeys.publicKey,
        nextHostKeyEpoch: 2,
        nextDeviceKeyEpoch: 2,
        relayWsUrl: relayUrl,
      });
      const validRotatedBundle: PairingBundleV1 = {
        schema: PAIRING_BUNDLE_SCHEMA,
        v: 1,
        mode: 'relay_e2ee',
        host_id: 'pc-alpha',
        device_id: 'dev-1',
        key_epoch: 2,
        host_key_epoch: 2,
        previous_host_pubkey: oldHostKeys.publicKey,
        rotation_proof: proof,
        relay_ws_url: relayUrl,
        host_pubkey: newHostKeys.publicKey,
        relay_ticket: nextTicket,
      };

      const forged = await importPairingBundleWithContinuity({
        bundle: { ...validRotatedBundle, rotation_proof: toBase64Url(new Uint8Array(32).fill(7)) },
        deviceKeys: clientKeys,
        storage,
      });
      expect(forged).toEqual({ ok: false, error: 'invalid_rotation_proof' });
      expect(loadHostProfileBook(storage).hosts.map((h) => h.id)).toEqual([prevEntryId]);

      const replaced = await importPairingBundleWithContinuity({
        bundle: validRotatedBundle,
        deviceKeys: clientKeys,
        storage,
        nowMs: 200,
      });
      expect(replaced.ok).toBe(true);
      if (replaced.ok) {
        expect(replaced.mode).toBe('verified_rotation_replaced');
        expect(replaced.replacedEntryId).toBe(prevEntryId);
        expect(replaced.book.hosts).toHaveLength(1);
        expect(replaced.book.hosts[0]!.label).toBe('My Workstation');
        expect(replaced.book.hosts[0]!.profile.hostKeyEpoch).toBe(2);
        expect(replaced.book.hosts[0]!.profile.keyEpoch).toBe(2);
      }

      const freshTicket = await mintRelayTicket(S7_SECRET, {
        hostId: 'pc-alpha', deviceId: 'dev-1', role: 'owner', ttlSec: 3600, keyEpoch: 1,
      });
      const freshRes = await importPairingBundleWithContinuity({
        bundle: {
          schema: PAIRING_BUNDLE_SCHEMA,
          v: 1,
          mode: 'relay_e2ee',
          host_id: 'pc-alpha',
          device_id: 'dev-1',
          key_epoch: 1,
          relay_ws_url: relayUrl,
          host_pubkey: freshHostKeys.publicKey,
          relay_ticket: freshTicket,
        },
        deviceKeys: clientKeys,
        storage,
        nowMs: 300,
      });
      expect(freshRes.ok).toBe(true);
      if (freshRes.ok) {
        expect(freshRes.mode).toBe('fresh_recovery_pending_retirement');
        expect(freshRes.unresolvedPredecessors).toHaveLength(1);
        expect(freshRes.book.hosts).toHaveLength(2);
      }
    });

    it('mergeRenewedTicketLocked performs atomic CAS by immutable transport identity without clobbering concurrent edits', async () => {
      const storage = createS7MemoryStorage();
      const profileA: ConnectionProfile = {
        mode: 'relay_e2ee', hostId: 'h-a', deviceId: 'd-1', keyEpoch: 2,
        relayWsUrl: 'wss://r.example/ws', relayTicket: 't-old', hostPublicKey: 'pk-a',
        clientPrivateKeyPkcs8: 'priv', clientPublicKey: 'pub', directBaseUrl: '', directToken: '',
      };
      const profileB: ConnectionProfile = {
        ...profileA, hostId: 'h-b', hostPublicKey: 'pk-b', relayTicket: 't-b',
      };
      let book = upsertHostProfile(loadHostProfileBook(storage), profileA, { storage, nowMs: 1 });
      book = upsertHostProfile(book, profileB, { storage, nowMs: 2 });

      const merged = await mergeRenewedTicketLocked({
        identity: transportIdentityOf(profileA),
        relayTicket: 't-renewed',
        issuedTtlSec: 86400,
        role: 'operator',
        allowedProjects: ['proj-1'],
        accessRevision: 5,
      }, { storage });
      expect(merged.updated).toBe(true);
      expect(merged.book.activeId).toBe(deriveHostEntryId(profileB));
      expect(merged.book.hosts.find((h) => h.profile.hostId === 'h-a')?.profile.relayTicket).toBe('t-renewed');
      expect(merged.book.hosts.find((h) => h.profile.hostId === 'h-b')?.profile.relayTicket).toBe('t-b');

      const miss = mergeRenewedTicket(merged.book, {
        identity: { ...transportIdentityOf(profileA), keyEpoch: 99 },
        relayTicket: 't-wrong',
      });
      expect(miss.updated).toBe(false);
    });
  });

  describe('transport.ts S7 close codes, hot-swap ticket & expiry', () => {
    it('treats WS 4004 as terminal key_rotation_required (zero reconnect) and hot-swaps relayTicket without teardown', async () => {
      const clientKeys = await generateX25519KeyPair();
      const hostKeys = await generateX25519KeyPair();
      const ticket1 = await mintRelayTicket(S7_SECRET, {
        hostId: 'h-t', deviceId: 'd-t', role: 'owner', ttlSec: 3600, keyEpoch: 1,
      });
      const ticket2 = await mintRelayTicket(S7_SECRET, {
        hostId: 'h-t', deviceId: 'd-t', role: 'owner', ttlSec: 7200, keyEpoch: 1,
      });
      const urls: string[] = [];
      const sockets: WebSocketLike[] = [];
      const statuses: ConnectionStatus[] = [];
      const profile: ConnectionProfile = {
        mode: 'relay_e2ee', hostId: 'h-t', deviceId: 'd-t', keyEpoch: 1,
        relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket1, hostPublicKey: hostKeys.publicKey,
        clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
        directBaseUrl: '', directToken: '',
      };
      const transport = new E2eeWssTransport(profile, {
        storage: createS7MemoryStorage(),
        reconnectDelayMs: 10,
        wsFactory: (url) => {
          urls.push(url);
          const ws: WebSocketLike = {
            readyState: 1, send: () => undefined, close: () => { ws.readyState = 3; },
            onmessage: null, onclose: null, onerror: null, onopen: null,
          };
          sockets.push(ws);
          return ws;
        },
      });
      transport.onStatus((st) => statuses.push(st));
      await transport.ready();
      expect(urls).toHaveLength(1);
      expect(urls[0]).toContain(encodeURIComponent(ticket1));

      expect(transport.updateRelayTicket(ticket2, transportIdentityOf(profile))).toBe(true);
      expect(transport.updateRelayTicket(ticket2, { ...transportIdentityOf(profile), keyEpoch: 2 })).toBe(false);
      expect(sockets).toHaveLength(1);

      sockets[0]!.onclose?.({ code: 1006, reason: '' });
      await new Promise((r) => setTimeout(r, 30));
      expect(sockets).toHaveLength(2);
      expect(urls[1]).toContain(encodeURIComponent(ticket2));

      sockets[1]!.onclose?.({ code: 4004, reason: 'key_rotation_required' });
      await new Promise((r) => setTimeout(r, 30));
      expect(sockets).toHaveLength(2);
      expect(statuses.at(-1)?.phase).toBe('key_rotation_required');
      expect(statuses.at(-1)?.closeCode).toBe(4004);
      transport.close();
    });
  });

  describe('voicePayload.ts & VoiceBar.tsx project scoping', () => {
    it('propagates projectId in query.project and body.project_id on POST /api/v1/voice/transcribe and blocks writes when readOnly/projectLocked', () => {
      const req = buildVoiceTranscribeRequest(new Uint8Array([1, 2, 3]), { projectId: 'proj-sec' });
      expect(req).toEqual({
        query: { project: 'proj-sec' },
        body: { audio_b64: 'AQID', filename: 'clip.webm', locale: 'zh-CN', project_id: 'proj-sec' },
      });
      expect(buildVoiceTranscribePayload(new Uint8Array([1, 2, 3]))).toEqual({
        audio_b64: 'AQID', filename: 'clip.webm', locale: 'zh-CN',
      });

      const htmlViewer = renderToString(createElement(VoiceBar, {
        transport: {
          mode: 'relay_e2ee',
          request: async <T = unknown>() => ({ status: 200, body: {} as T }),
          onEvent: () => () => undefined,
          onStatus: () => () => undefined,
          close: () => undefined,
        },
        projectId: 'proj-sec',
        onDispatched: () => undefined,
        readOnly: true,
      }));
      expect(htmlViewer).toContain('data-frozen="true"');
      expect(htmlViewer).toContain('disabled=""');
    });
  });

  describe('feedState.ts S7 project intersection & access_updated helpers', () => {
    it('extracts both synodx-projects-list/2 and flat projects, computes Core ∩ Bridge intersection, and handles mid-session removal', () => {
      const v2 = extractVisibleProjectIds({
        ok: true,
        schema: 'synodx-projects-list/2',
        data: { active_project_id: 'proj-b', projects: [{ project_id: 'proj-b' }, { project_id: 'proj-a' }, { project_id: 'proj-c' }] },
      });
      expect(v2).toEqual({ ok: true, projectIds: ['proj-a', 'proj-b', 'proj-c'], activeProjectId: 'proj-b' });

      const flat = extractVisibleProjectIds({ projects: [{ project_id: 'proj-z' }, { id: 'proj-a' }] });
      expect(flat).toEqual({ ok: true, projectIds: ['proj-a', 'proj-z'], activeProjectId: null });

      const effective = computeEffectiveVisibleProjects(['proj-a', 'proj-b', 'proj-c'], ['proj-c', 'proj-a']);
      expect(effective).toEqual(['proj-a', 'proj-c']);

      expect(selectRestrictedActiveProject({
        currentActiveProjectId: null, coreActiveProjectId: 'proj-b', effectiveVisibleProjects: effective,
      })).toEqual({ nextProjectId: 'proj-a', activeRemoved: false, emptyIntersection: false });

      expect(selectRestrictedActiveProject({
        currentActiveProjectId: 'proj-a', coreActiveProjectId: 'proj-c', effectiveVisibleProjects: ['proj-c'],
      })).toEqual({ nextProjectId: null, activeRemoved: true, emptyIntersection: false });

      expect(selectRestrictedActiveProject({
        currentActiveProjectId: 'proj-a', coreActiveProjectId: null, effectiveVisibleProjects: [],
      })).toEqual({ nextProjectId: null, activeRemoved: true, emptyIntersection: true });

      expect(isAccessUpdatedEvent({
        schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c1', event_type: 'access_updated', state_revision: '2',
        payload: { role: 'viewer', allowed_projects: ['proj-a'], access_revision: 2, host_key_epoch: 1 },
      })).toBe(true);

      const cache = createScopedFeedCache();
      const snap: MobileFeedSnapshot = {
        schema: MOBILE_FEED_SCHEMA, host_id: 'h1', project_id: 'proj-a', dispatch_state: 'idle',
        inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
      };
      cache.set('e1', 'proj-a', snap);
      expect(cache.get('e1', 'proj-a')).toEqual(snap);
      expect(cache.get('e1', 'proj-b')).toBeNull();
      cache.clearEntry('e1');
      expect(cache.get('e1', 'proj-a')).toBeNull();
    });
  });

  describe('Mounted App S7 integration (intersection RBAC, authGenRef same-socket restore, 4004, 404 legacy, fresh recovery)', () => {
    function createS7MiniEnv(storage: StorageLike, initialHash = '#/approvals', installGlobal = true) {
      const listeners = new Map<string, Set<(ev: Record<string, unknown>) => void>>();
      const docListeners = new Map<string, Set<(ev: Record<string, unknown>) => void>>();
      const { document, container } = (() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const elem = (tag: string, nodeType = 1): Record<string, any> => {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const n: Record<string, any> = {
            nodeType,
            nodeName: tag,
            tagName: tag.toUpperCase(),
            childNodes: [] as unknown[],
            parentNode: null as unknown,
            attributes: new Map<string, string>(),
            style: { setProperty: () => undefined, removeProperty: () => undefined },
            listeners: new Map<string, Set<(e: unknown) => void>>(),
            ownerDocument: null as unknown,
            namespaceURI: null as unknown,
            _text: '',
            get value(): string { return (n.attributes as Map<string, string>).get('value') ?? n.textContent; },
            set value(v: string) { (n.attributes as Map<string, string>).set('value', String(v)); },
            get options() {
              const out: unknown[] = [];
              const walk = (node: Record<string, unknown>) => {
                for (const ch of (node.childNodes as Array<Record<string, unknown>>)) {
                  if (ch.tagName === 'OPTION') out.push(ch);
                  walk(ch);
                }
              };
              walk(n);
              return out;
            },
            get nodeValue(): string | null { return nodeType === 3 ? String(n._text) : null; },
            set nodeValue(v: string | null) { if (nodeType === 3) n._text = v ?? ''; },
            get textContent(): string {
              return nodeType === 3
                ? String(n._text)
                : (n.childNodes as Array<{ textContent: string }>).map((c) => c.textContent).join('');
            },
            set textContent(v: string) {
              n.childNodes = [];
              if (v) {
                const t = elem('#text', 3);
                t._text = v;
                t.parentNode = n;
                (n.childNodes as unknown[]).push(t);
              }
            },
            get firstChild() { return (n.childNodes as unknown[])[0] ?? null; },
            get lastChild() { const arr = n.childNodes as unknown[]; return arr[arr.length - 1] ?? null; },
            get nextSibling() {
              const p = n.parentNode as { childNodes: unknown[] } | null;
              if (!p) return null;
              const i = p.childNodes.indexOf(n);
              return p.childNodes[i + 1] ?? null;
            },
            appendChild(c: Record<string, unknown>) {
              if (c.parentNode) (c.parentNode as { removeChild: (x: unknown) => void }).removeChild(c);
              c.parentNode = n;
              (n.childNodes as unknown[]).push(c);
              return c;
            },
            removeChild(c: Record<string, unknown>) {
              const arr = n.childNodes as unknown[];
              const i = arr.indexOf(c);
              if (i >= 0) arr.splice(i, 1);
              c.parentNode = null;
              return c;
            },
            insertBefore(c: Record<string, unknown>, ref: Record<string, unknown> | null) {
              if (c.parentNode) (c.parentNode as { removeChild: (x: unknown) => void }).removeChild(c);
              const arr = n.childNodes as unknown[];
              const i = ref ? arr.indexOf(ref) : arr.length;
              c.parentNode = n;
              arr.splice(i < 0 ? arr.length : i, 0, c);
              return c;
            },
            getAttribute(k: string) { return (n.attributes as Map<string, string>).get(k) ?? null; },
            setAttribute(k: string, v: string) { (n.attributes as Map<string, string>).set(k, String(v)); },
            removeAttribute(k: string) { (n.attributes as Map<string, string>).delete(k); },
            hasAttribute(k: string) { return (n.attributes as Map<string, string>).has(k); },
            addEventListener(type: string, fn: (e: unknown) => void) {
              const map = n.listeners as Map<string, Set<(e: unknown) => void>>;
              if (!map.has(type)) map.set(type, new Set());
              map.get(type)!.add(fn);
            },
            removeEventListener(type: string, fn: (e: unknown) => void) {
              (n.listeners as Map<string, Set<(e: unknown) => void>>).get(type)?.delete(fn);
            },
            focus() {},
            blur() {},
            select() {},
            contains(other: unknown) {
              let cur = other as Record<string, unknown> | null;
              while (cur) { if (cur === n) return true; cur = cur.parentNode as Record<string, unknown> | null; }
              return false;
            },
            dispatchEvent(ev: Record<string, unknown>) {
              const e: Record<string, unknown> = {
                bubbles: true, cancelable: true, defaultPrevented: false, timeStamp: Date.now(), ...ev,
                target: n, currentTarget: n,
                preventDefault() { e.defaultPrevented = true; },
                stopPropagation() {}, persist() {},
                isDefaultPrevented: () => e.defaultPrevented, isPropagationStopped: () => false,
              };
              let cur: Record<string, unknown> | null = n;
              while (cur) {
                for (const fn of [...((cur.listeners as Map<string, Set<(x: unknown) => void>>).get(String(e.type)) ?? [])]) fn(e);
                cur = cur.parentNode as Record<string, unknown> | null;
              }
              return true;
            },
          };
          return n;
        };
        const doc = elem('#document', 9);
        const html = elem('html');
        const body = elem('body');
        doc.appendChild(html);
        html.appendChild(body);
        doc.body = body;
        doc.documentElement = html;
        doc.createElement = (tag: string) => { const x = elem(tag); x.ownerDocument = doc; return x; };
        doc.createTextNode = (t: string) => { const x = elem('#text', 3); x.ownerDocument = doc; x._text = t; return x; };
        doc.createComment = (t: string) => { const x = elem('#comment', 8); x.ownerDocument = doc; x._text = t; return x; };
        doc.addEventListener = (type: string, fn: (ev: Record<string, unknown>) => void) => {
          if (!docListeners.has(type)) docListeners.set(type, new Set());
          docListeners.get(type)!.add(fn);
        };
        doc.removeEventListener = (type: string, fn: (ev: Record<string, unknown>) => void) => {
          docListeners.get(type)?.delete(fn);
        };
        const c = (doc.createElement as (t: string) => Record<string, unknown>)('div');
        body.appendChild(c);
        return { document: doc, container: c };
      })();
      const location = { hash: initialHash, pathname: '/app/', search: '', protocol: 'https:', host: 'pwa.example', origin: 'https://pwa.example' };
      const MockIFrame = class HTMLIFrameElement {};
      const win: WindowLike & { HTMLIFrameElement: unknown } = {
        location,
        history: { replaceState: () => undefined },
        navigator: { onLine: true },
        document: document as unknown as WindowLike['document'],
        HTMLIFrameElement: MockIFrame,
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, new Set());
          listeners.get(type)!.add(fn as unknown as (ev: Record<string, unknown>) => void);
        },
        removeEventListener(type, fn) {
          listeners.get(type)?.delete(fn as unknown as (ev: Record<string, unknown>) => void);
        },
      };
      document.defaultView = win;
      const prevWin = installGlobal ? Object.getOwnPropertyDescriptor(globalThis, 'window') : undefined;
      const prevDoc = installGlobal ? Object.getOwnPropertyDescriptor(globalThis, 'document') : undefined;
      const prevIFrame = installGlobal ? Object.getOwnPropertyDescriptor(globalThis, 'HTMLIFrameElement') : undefined;
      const prevAct = installGlobal ? (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT : undefined;
      if (installGlobal) {
        Object.defineProperty(globalThis, 'window', { value: win, configurable: true, writable: true });
        Object.defineProperty(globalThis, 'document', { value: document, configurable: true, writable: true });
        Object.defineProperty(globalThis, 'HTMLIFrameElement', { value: MockIFrame, configurable: true, writable: true });
        (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
      }
      const root = createRoot(container as unknown as Element);
      const findButtons = (label: string) => {
        const out: Array<Record<string, unknown>> = [];
        const walk = (node: Record<string, unknown>) => {
          if (node.tagName === 'BUTTON' && String(node.textContent ?? '').includes(label)) out.push(node);
          for (const ch of (node.childNodes as Array<Record<string, unknown>>)) walk(ch);
        };
        walk(container);
        return out;
      };
      return {
        win,
        container,
        findButtons,
        setHash(nextHash: string) {
          location.hash = nextHash;
          for (const fn of [...(listeners.get('hashchange') ?? [])]) fn({ type: 'hashchange' });
        },
        clickButton(label: string) {
          const btn = findButtons(label)[0];
          if (!btn) throw new Error(`button_not_found:${label}`);
          (btn.dispatchEvent as (e: Record<string, unknown>) => void)({ type: 'click', button: 0 });
        },
        async render(props: AppProps) {
          await React.act(async () => {
            root.render(createElement(App as React.FunctionComponent<AppProps>, { windowTarget: win, storage, ...props }));
            await flushMicrotasks();
          });
        },
        async renderElement(el: React.ReactElement) {
          await React.act(async () => {
            root.render(el);
            await flushMicrotasks();
          });
        },
        async unmountOnly() {
          await React.act(async () => { root.unmount(); });
        },
        async dispose() {
          await React.act(async () => { root.unmount(); });
          if (!installGlobal) return;
          if (prevWin) Object.defineProperty(globalThis, 'window', prevWin);
          else delete (globalThis as Record<string, unknown>).window;
          if (prevDoc) Object.defineProperty(globalThis, 'document', prevDoc);
          else delete (globalThis as Record<string, unknown>).document;
          if (prevIFrame) Object.defineProperty(globalThis, 'HTMLIFrameElement', prevIFrame);
          else delete (globalThis as Record<string, unknown>).HTMLIFrameElement;
          (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = prevAct;
        },
      };
    }

    function createS7RemoteTransport(
      handler: (method: 'GET' | 'POST', path: string, opts?: { query?: Record<string, string>; body?: Record<string, unknown> }) => Promise<{ status: number; body: unknown }>,
    ) {
      const statusListeners = new Set<(st: ConnectionStatus) => void>();
      const eventListeners = new Set<(evt: RpcEventEnvelope) => void>();
      const calls: Array<{ method: string; path: string; query?: Record<string, string>; body?: Record<string, unknown> }> = [];
      let closeCount = 0;
      const transport: RemoteTransport = {
        mode: 'relay_e2ee',
        capabilities: { webPushManagement: true, remoteSession: true },
        async request<T = unknown>(method: 'GET' | 'POST', path: string, opts?: { query?: Record<string, string>; body?: Record<string, unknown> }) {
          calls.push({ method, path, query: opts?.query, body: opts?.body });
          const res = await handler(method, path, opts);
          return res as { status: number; body: T };
        },
        onEvent(fn) { eventListeners.add(fn); return () => eventListeners.delete(fn); },
        onStatus(fn) { statusListeners.add(fn); return () => statusListeners.delete(fn); },
        close() { closeCount += 1; },
      };
      return {
        transport,
        calls,
        get closeCount() { return closeCount; },
        emitStatus(st: ConnectionStatus) { for (const fn of [...statusListeners]) fn(st); },
        emitEvent(evt: RpcEventEnvelope) { for (const fn of [...eventListeners]) fn(evt); },
      };
    }

    async function seedS7Storage() {
      const storage = createS7MemoryStorage();
      const clientKeys = await generateX25519KeyPair();
      const hostKeys = await generateX25519KeyPair();
      storage.setItem(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(clientKeys));
      const ticket = await mintRelayTicket(S7_SECRET, {
        hostId: 'host-s7', deviceId: 'dev-s7', role: 'owner', ttlSec: 3600, keyEpoch: 1,
      });
      const profile: ConnectionProfile = {
        mode: 'relay_e2ee', hostId: 'host-s7', deviceId: 'dev-s7', keyEpoch: 1, hostKeyEpoch: 1,
        relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket, hostPublicKey: hostKeys.publicKey,
        clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
        directBaseUrl: '', directToken: '',
      };
      upsertHostProfile(loadHostProfileBook(storage), profile, { storage, nowMs: 1 });
      return { storage, clientKeys, hostKeys, profile };
    }

    it('intersection-based restricted project selection, empty-intersection recovery UI + retry, and mid-session removal', async () => {
      const { storage } = await seedS7Storage();
      let coreProjects: string[] = [];
      let allowedProjects: string[] = ['proj-a', 'proj-b'];
      const mock = createS7RemoteTransport(async (method, path, opts) => {
        if (method === 'GET' && path === REMOTE_SESSION_PATH) {
          const body: RemoteSessionInfoResponse = {
            ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
            allowed_projects: allowedProjects, key_epoch: 1, host_key_epoch: 1,
            access_revision: 1, ticket_renewal_enabled: false,
          };
          return { status: 200, body };
        }
        if (method === 'GET' && path === '/api/v1/projects') {
          return {
            status: 200,
            body: {
              ok: true, schema: 'synodx-projects-list/2',
              data: { active_project_id: coreProjects[0] ?? null, projects: coreProjects.map((project_id) => ({ project_id })) },
            },
          };
        }
        if (method === 'GET' && path === '/api/v1/mobile/feed') {
          const pid = opts?.query?.project ?? 'proj-a';
          const feed: MobileFeedSnapshot = {
            schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'running',
            inbox_revision: 1,
            pending_approvals: [makeItem({ id: `help-${pid}`, title: `审批-${pid}`, expected_revision: 1 })],
            active_tasks: [], latest_cursor: '1',
          };
          return { status: 200, body: feed };
        }
        return { status: 404, body: { error: 'not_found' } };
      });

      const env = createS7MiniEnv(storage, '#/approvals');
      try {
        await env.render({ transportFactory: () => mock.transport });
        await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });

        expect(mock.calls.filter((c) => c.path === '/api/v1/mobile/feed')).toHaveLength(0);
        expect(String(env.container.textContent)).toContain(
          '当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员',
        );
        expect(env.findButtons('重新拉取项目列表')).toHaveLength(1);

        coreProjects = ['proj-a', 'proj-b'];
        await React.act(async () => { env.clickButton('重新拉取项目列表'); await flushMicrotasks(); });
        expect(mock.calls.some((c) => c.path === '/api/v1/mobile/feed' && c.query?.project === 'proj-a')).toBe(true);
        expect(String(env.container.textContent)).toContain('审批-proj-a');

        allowedProjects = ['proj-b'];
        coreProjects = ['proj-b'];
        await React.act(async () => {
          mock.emitEvent({
            schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c2', event_type: 'access_updated', state_revision: '2',
            payload: { role: 'operator', allowed_projects: ['proj-b'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
          });
          await flushMicrotasks();
        });
        expect(String(env.container.textContent)).not.toContain('审批-proj-a');
        expect(String(env.container.textContent)).toContain('当前项目权限已移除');

        await React.act(async () => { env.clickButton('proj-b'); await flushMicrotasks(); });
        expect(mock.calls.some((c) => c.path === '/api/v1/mobile/feed' && c.query?.project === 'proj-b')).toBe(true);
        expect(String(env.container.textContent)).toContain('审批-proj-b');
      } finally {
        await env.dispose();
      }
    });

    it('separates authGenRef vs generationRef: owner -> viewer -> owner clears screen and restores on the SAME socket', async () => {
      const { storage } = await seedS7Storage();
      let currentRole: 'owner' | 'viewer' = 'owner';
      let factoryCalls = 0;
      const mock = createS7RemoteTransport(async (method, path) => {
        if (method === 'GET' && path === REMOTE_SESSION_PATH) {
          return {
            status: 200,
            body: {
              ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: currentRole,
              allowed_projects: null, key_epoch: 1, host_key_epoch: 1, access_revision: 1,
              ticket_renewal_enabled: false,
            } satisfies RemoteSessionInfoResponse,
          };
        }
        if (method === 'GET' && path === '/api/v1/mobile/feed') {
          return {
            status: 200,
            body: {
              schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
              inbox_revision: 1,
              pending_approvals: [makeItem({
                id: 'help-1',
                title: currentRole === 'viewer' ? '待处理求助（访客只读摘要）' : '敏感审批详情',
                expected_revision: 1,
              })],
              active_tasks: [], latest_cursor: '1',
            } satisfies MobileFeedSnapshot,
          };
        }
        return { status: 404, body: {} };
      });

      const env = createS7MiniEnv(storage, '#/approvals');
      try {
        await env.render({
          transportFactory: () => { factoryCalls += 1; return mock.transport; },
        });
        await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
        expect(factoryCalls).toBe(1);
        expect(String(env.container.textContent)).toContain('敏感审批详情');
        expect((env.findButtons('批准')[0]?.hasAttribute as (k: string) => boolean)('disabled')).toBe(false);

        currentRole = 'viewer';
        await React.act(async () => {
          mock.emitEvent({
            schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c2', event_type: 'access_updated', state_revision: '2',
            payload: { role: 'viewer', allowed_projects: null, access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
          });
          await flushMicrotasks();
        });
        expect(factoryCalls).toBe(1);
        expect(mock.closeCount).toBe(0);
        expect(String(env.container.textContent)).toContain('访客只读 (viewer)');
        expect(String(env.container.textContent)).toContain('待处理求助（访客只读摘要）');
        expect(String(env.container.textContent)).not.toContain('敏感审批详情');
        expect((env.findButtons('批准')[0]?.hasAttribute as (k: string) => boolean)('disabled')).toBe(true);

        currentRole = 'owner';
        await React.act(async () => {
          mock.emitEvent({
            schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c3', event_type: 'access_updated', state_revision: '3',
            payload: { role: 'owner', allowed_projects: null, access_revision: 3, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
          });
          await flushMicrotasks();
        });
        expect(factoryCalls).toBe(1);
        expect(mock.closeCount).toBe(0);
        expect(String(env.container.textContent)).toContain('敏感审批详情');
        expect((env.findButtons('批准')[0]?.hasAttribute as (k: string) => boolean)('disabled')).toBe(false);
      } finally {
        await env.dispose();
      }
    });

    it('handles 4004 key_rotation_required terminal fence, 404 legacy Bridge degradation, and 4001 manual takeover', async () => {
      const { storage } = await seedS7Storage();
      let transportCount = 0;
      const transports: Array<ReturnType<typeof createS7RemoteTransport>> = [];
      const env = createS7MiniEnv(storage, '#/approvals');
      try {
        await env.render({
          transportFactory: () => {
            transportCount += 1;
            const t = createS7RemoteTransport(async (method, path) => {
              if (method === 'GET' && path === REMOTE_SESSION_PATH) return { status: 404, body: { error: 'not_found' } };
              if (method === 'GET' && path === '/api/v1/mobile/feed') {
                return {
                  status: 200,
                  body: {
                    schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                    inbox_revision: 1, pending_approvals: [makeItem({ id: 'h-legacy', title: 'Legacy Feed Item', expected_revision: 1 })],
                    active_tasks: [], latest_cursor: '1',
                  } satisfies MobileFeedSnapshot,
                };
              }
              return { status: 404, body: {} };
            });
            transports.push(t);
            return t.transport;
          },
        });
        await React.act(async () => { transports[0]!.emitStatus(ONLINE); await flushMicrotasks(); });
        expect(String(env.container.textContent)).toContain('Legacy Feed Item');
        expect(transports[0]!.calls.filter((c) => c.path === REMOTE_TICKET_RENEW_PATH)).toHaveLength(0);

        await React.act(async () => {
          transports[0]!.emitStatus({ connected: false, hostOnline: false, phase: 'replaced', closeCode: 4001 });
          await flushMicrotasks();
        });
        expect(transportCount).toBe(1);
        expect(env.findButtons('接管连接')).toHaveLength(1);
        await React.act(async () => { env.clickButton('接管连接'); await flushMicrotasks(); });
        expect(transportCount).toBe(2);

        await React.act(async () => { transports[1]!.emitStatus(ONLINE); await flushMicrotasks(); });
        expect(String(env.container.textContent)).toContain('Legacy Feed Item');
        await React.act(async () => {
          transports[1]!.emitStatus({ connected: false, hostOnline: false, phase: 'key_rotation_required', closeCode: 4004 });
          await flushMicrotasks();
        });
        expect(String(env.container.textContent)).not.toContain('Legacy Feed Item');
        expect(String(env.container.textContent)).toContain('宿主机密钥已轮换（4004）');
        expect(transports[1]!.closeCount).toBeGreaterThanOrEqual(1);
      } finally {
        await env.dispose();
      }
    });

    it('enforces single-lock leader election across two mounted Apps and renders fresh-state retirement confirmation', async () => {
      const { storage } = await seedS7Storage();
      const { locks } = createMockWebLocks();
      let callsA = 0;
      let callsB = 0;
      const envB = createS7MiniEnv(storage, '#/feed', true);
      const envA = createS7MiniEnv(storage, '#/feed', false);
      try {
        await envA.render({
          leaderLocks: locks,
          transportFactory: () => {
            callsA += 1;
            return createS7RemoteTransport(async () => ({ status: 404, body: {} })).transport;
          },
        });
        await envB.render({
          leaderLocks: locks,
          transportFactory: () => {
            callsB += 1;
            return createS7RemoteTransport(async () => ({ status: 404, body: {} })).transport;
          },
        });
        expect(callsA).toBe(1);
        expect(callsB).toBe(0);
        expect(String(envB.container.textContent)).toContain('其他标签页正在保持连接');

        await envA.dispose();
        await React.act(async () => { await flushMicrotasks(10); });
        expect(callsB).toBe(1);

        const freshHostKeys = await generateX25519KeyPair();
        const freshTicket = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'owner', ttlSec: 3600, keyEpoch: 1,
        });
        const frag = encodePairingFragment({
          schema: PAIRING_BUNDLE_SCHEMA, v: 1, mode: 'relay_e2ee',
          host_id: 'host-s7', device_id: 'dev-s7', key_epoch: 1,
          relay_ws_url: 'wss://relay.example/ws', host_pubkey: freshHostKeys.publicKey,
          relay_ticket: freshTicket,
        });
        const envC = createS7MiniEnv(storage, frag, false);
        try {
          await envC.render({
            transportFactory: () => createS7RemoteTransport(async () => ({ status: 404, body: {} })).transport,
          });
          await React.act(async () => { await flushMicrotasks(10); });
          expect(loadHostProfileBook(storage).hosts).toHaveLength(2);
          expect(envC.findButtons('确认替换/移除旧主机')).toHaveLength(1);
          await React.act(async () => { envC.clickButton('确认替换/移除旧主机'); await flushMicrotasks(10); });
          expect(loadHostProfileBook(storage).hosts).toHaveLength(1);
          expect(loadHostProfileBook(storage).hosts[0]!.profile.hostPublicKey).toBe(freshHostKeys.publicKey);
        } finally {
          await envC.dispose();
        }
      } finally {
        await envB.dispose();
      }
    });

    // -------------------------------------------------------------------------
    // Shared mini-DOM inspection helpers for S7 audit regressions
    // -------------------------------------------------------------------------
    function findFirstAttr(root: Record<string, unknown>, attr: string): string | null {
      const val = (root.getAttribute as ((k: string) => string | null) | undefined)?.(attr);
      if (val !== null && val !== undefined) return val;
      for (const ch of ((root.childNodes as Array<Record<string, unknown>>) ?? [])) {
        const found = findFirstAttr(ch, attr);
        if (found !== null) return found;
      }
      return null;
    }

    function findInputs(root: Record<string, unknown>, placeholder: string): Array<Record<string, unknown>> {
      const out: Array<Record<string, unknown>> = [];
      const walk = (n: Record<string, unknown>) => {
        if (n.tagName === 'INPUT' && (n.getAttribute as (k: string) => string | null)('placeholder') === placeholder) {
          out.push(n);
        }
        for (const ch of ((n.childNodes as Array<Record<string, unknown>>) ?? [])) walk(ch);
      };
      walk(root);
      return out;
    }

    function setMiniInput(node: Record<string, unknown>, val: string) {
      if (!Object.getOwnPropertyDescriptor(node, 'type')) {
        Object.defineProperty(node, 'type', { value: 'text', configurable: true, writable: true });
      }
      if (!node.attachEvent) node.attachEvent = () => undefined;
      if (!node.detachEvent) node.detachEvent = () => undefined;
      (node.dispatchEvent as (e: Record<string, unknown>) => void)({ type: 'focusin' });
      node.value = val;
      (node.dispatchEvent as (e: Record<string, unknown>) => void)({ type: 'keyup' });
    }

    // -------------------------------------------------------------------------
    // R1 -> R2 Audit Remediation Regressions (R1-01..R1-07, SUP-01, SUP-02)
    // -------------------------------------------------------------------------
    describe('S7 R1->R2 audit regressions (R1-01..R1-07, SUP-01, SUP-02)', () => {

      it('R1-01: delayed local Web Lock fence callback does NOT double-advance authGenRef or drop in-flight /projects', async () => {
        const { storage } = await seedS7Storage();
        let fenceLockGate = deferred<void>();
        let holdFenceLock = false;
        const serialLocks: LockManagerLike = {
          async request<T>(name: string, cb: () => Promise<T>): Promise<T> {
            if (name === ACCESS_FENCE_LOCK_NAME && holdFenceLock) {
              await fenceLockGate.promise;
            }
            return cb();
          },
        };
        let projectsGate: ReturnType<typeof deferred<void>> | null = null;
        let allowed: string[] = ['proj-a', 'proj-b'];
        let coreProjects: string[] = ['proj-a', 'proj-b'];
        const mock = createS7RemoteTransport(async (method, path, opts) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: 1, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            if (projectsGate) await projectsGate.promise;
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: coreProjects[0] ?? null, projects: coreProjects.map((project_id) => ({ project_id })) },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = opts?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'running',
                inbox_revision: 1, pending_approvals: [makeItem({ id: `h-${pid}`, title: `Item-${pid}`, expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 404, body: {} };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ locks: serialLocks, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          expect(String(env.container.textContent)).toContain('Item-proj-a');

          // Hold BOTH the local fence Web Lock AND the /projects RPC so local fence finishes while /projects is in flight!
          holdFenceLock = true;
          fenceLockGate = deferred<void>();
          projectsGate = deferred<void>();
          allowed = ['proj-b'];
          coreProjects = ['proj-b'];
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c2', event_type: 'access_updated', state_revision: '2',
              payload: { role: 'operator', allowed_projects: ['proj-b'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks();
          });
          // Release fence lock FIRST (while /projects is still in flight), then release /projects!
          await React.act(async () => {
            fenceLockGate.resolve();
            await flushMicrotasks();
            projectsGate!.resolve();
            await flushMicrotasks();
          });
          // /projects MUST NOT be dropped: manual switch button for proj-b MUST render!
          expect(env.findButtons('proj-b')).toHaveLength(1);
        } finally {
          await env.dispose();
        }
      });

      it('R1-02: switching manually from removed project A to valid project B unfreezes approvals and VoiceBar and executes writes', async () => {
        const { storage } = await seedS7Storage();
        const { locks } = createMockWebLocks();
        let allowed: string[] = ['proj-a', 'proj-b'];
        let coreProjects: string[] = ['proj-a', 'proj-b'];
        const mock = createS7RemoteTransport(async (method, path, opts) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: 1, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: coreProjects[0] ?? null, projects: coreProjects.map((project_id) => ({ project_id })) },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = opts?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'running',
                inbox_revision: 2, pending_approvals: [makeItem({ id: `help-${pid}`, title: `Approval-${pid}`, expected_revision: 2 })],
                active_tasks: [], latest_cursor: '2',
              } satisfies MobileFeedSnapshot,
            };
          }
          if (method === 'POST' && path === '/api/v1/intents') {
            return { status: 200, body: { ok: true, inbox_revision: 3 } };
          }
          if (method === 'POST' && path === '/api/v1/voice/intake') {
            return { status: 200, body: { ok: true } };
          }
          return { status: 404, body: {} };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: locks, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          expect(String(env.container.textContent)).toContain('Approval-proj-a');

          // Remove proj-a -> screen cleared & writes frozen
          allowed = ['proj-b'];
          coreProjects = ['proj-b'];
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c2', event_type: 'access_updated', state_revision: '2',
              payload: { role: 'operator', allowed_projects: ['proj-b'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks();
          });
          expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('true');

          // Manually switch to valid proj-b -> feed loads, writeFreeze unfreezes, BOTH Approval & VoiceBar execute!
          await React.act(async () => { env.clickButton('proj-b'); await flushMicrotasks(); });
          expect(String(env.container.textContent)).toContain('Approval-proj-b');
          expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('false');
          expect((env.findButtons('批准')[0]?.hasAttribute as (k: string) => boolean)('disabled')).toBe(false);

          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(); });
          expect(mock.calls.some((c) => c.method === 'POST' && c.path === '/api/v1/intents' && c.query?.project === 'proj-b')).toBe(true);

          const voiceInput = findInputs(env.container, '输入法语音口述或输入指令…')[0]!;
          await React.act(async () => { setMiniInput(voiceInput, '继续构建'); await flushMicrotasks(); });
          await React.act(async () => { env.clickButton('派活'); await flushMicrotasks(); });
          expect(mock.calls.some((c) => c.method === 'POST' && c.path === '/api/v1/voice/intake' && c.query?.project === 'proj-b')).toBe(true);
        } finally {
          await env.dispose();
        }
      });

      it('R1-03: non-terminal auth change during in-flight ticket renewal discards stale result WITHOUT stopping scheduler', async () => {
        const storage = createS7MemoryStorage();
        const clientKeys = await generateX25519KeyPair();
        const hostKeys = await generateX25519KeyPair();
        storage.setItem(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(clientKeys));
        const nowSec = Math.floor(Date.now() / 1000);
        // Short-remaining ticket so renewal triggers immediately at t=0
        const ticket0 = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'owner', ttlSec: 60, nowSec: nowSec - 35, keyEpoch: 1,
        });
        const staleTicket = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'owner', ttlSec: 60, nowSec, keyEpoch: 1,
        });
        const freshTicket = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'viewer', ttlSec: 600, nowSec, keyEpoch: 1,
        });
        upsertHostProfile(loadHostProfileBook(storage), {
          mode: 'relay_e2ee', hostId: 'host-s7', deviceId: 'dev-s7', keyEpoch: 1, hostKeyEpoch: 1,
          relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket0, hostPublicKey: hostKeys.publicKey,
          clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
          directBaseUrl: '', directToken: '',
        }, { storage, nowMs: 1 });

        const { locks } = createMockWebLocks();
        const firstRenewGate = deferred<void>();
        let renewAttempt = 0;
        const hotSwapped: string[] = [];
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                access_revision: 1, ticket_renewal_enabled: true,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'POST' && path === REMOTE_TICKET_RENEW_PATH) {
            renewAttempt += 1;
            if (renewAttempt === 1) {
              await firstRenewGate.promise;
              return {
                status: 200,
                body: {
                  ok: true, relay_ticket: staleTicket, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                  allowed_projects: null, key_epoch: 1, access_revision: 1, expires_at: nowSec + 60, issued_ttl_sec: 60,
                } satisfies RemoteTicketRenewResponse,
              };
            }
            return {
              status: 200,
              body: {
                ok: true, relay_ticket: freshTicket, host_id: 'host-s7', device_id: 'dev-s7', role: 'viewer',
                allowed_projects: null, key_epoch: 1, access_revision: 2, expires_at: nowSec + 600, issued_ttl_sec: 600,
              } satisfies RemoteTicketRenewResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 404, body: {} };
        });
        mock.transport.updateRelayTicket = (nextTicket) => { hotSwapped.push(nextTicket); return true; };

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({ leaderLocks: locks, transportFactory: () => mock.transport });
          vi.useFakeTimers();
          await React.act(async () => {
            mock.emitStatus(ONLINE);
            await Promise.resolve();
            await Promise.resolve();
          });
          await React.act(async () => {
            await vi.advanceTimersByTimeAsync(50);
          });
          expect(renewAttempt).toBe(1);

          // Non-terminal access_updated arrives while renew #1 is in flight!
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c2', event_type: 'access_updated', state_revision: '2',
              payload: { role: 'viewer', allowed_projects: null, access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await Promise.resolve();
            firstRenewGate.resolve();
            await vi.advanceTimersByTimeAsync(50);
          });
          // Stale renew #1 MUST be discarded (NOT hot-swapped, NOT persisted!)
          expect(hotSwapped).toEqual([]);
          expect(loadHostProfileBook(storage).hosts[0]!.profile.relayTicket).toBe(ticket0);

          // Advance past retry delay (>= 5s) -> scheduler MUST STILL BE ALIVE and fire renew #2 on same socket!
          await React.act(async () => {
            await vi.advanceTimersByTimeAsync(8_000);
          });
          expect(renewAttempt).toBeGreaterThanOrEqual(2);
          expect(hotSwapped).toEqual([freshTicket]);
          expect(loadHostProfileBook(storage).hosts[0]!.profile.relayTicket).toBe(freshTicket);
        } finally {
          vi.useRealTimers();
          await env.dispose();
        }
      });

      it('R1-04: approval 403 releases submitting state so after role restore + refresh the same approval succeeds at same revision', async () => {
        const { storage } = await seedS7Storage();
        const { locks } = createMockWebLocks();
        let role: 'owner' | 'viewer' = 'owner';
        let accessRev = 1;
        let firstIntentReturns403 = true;
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role,
                allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                access_revision: accessRev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                inbox_revision: 5,
                pending_approvals: [makeItem({ id: 'help-403', title: '待重试审批', expected_revision: 5 })],
                active_tasks: [], latest_cursor: '5',
              } satisfies MobileFeedSnapshot,
            };
          }
          if (method === 'POST' && path === '/api/v1/intents') {
            if (firstIntentReturns403) {
              firstIntentReturns403 = false;
              role = 'viewer';
              accessRev = 2;
              return { status: 403, body: { error: 'role_forbidden_write' } };
            }
            return { status: 200, body: { ok: true, inbox_revision: 6 } };
          }
          return { status: 404, body: {} };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: locks, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          expect(String(env.container.textContent)).toContain('待重试审批');

          // Click approve -> returns 403 -> triggers fence & session reconcile (viewer)
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(); });
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(1);
          expect(String(env.container.textContent)).toContain('访客只读 (viewer)');

          // Restore role to owner via access_updated -> same inbox_revision=5 -> button MUST NOT be stuck in submitting!
          role = 'owner';
          accessRev = 4;
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c4', event_type: 'access_updated', state_revision: '4',
              payload: { role: 'owner', allowed_projects: null, access_revision: 4, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks();
          });
          expect((env.findButtons('批准')[0]?.hasAttribute as (k: string) => boolean)('disabled')).toBe(false);
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(); });
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(2);
          expect(String(env.container.textContent)).toContain('已提交：批准');
        } finally {
          await env.dispose();
        }
      });

      it('R1-05: fresh-state import at 20-host capacity preserves unresolved predecessor or returns host_book_capacity_full without evicting it', async () => {
        const storage = createS7MemoryStorage();
        const clientKeys = await generateX25519KeyPair();
        const oldTargetHostKeys = await generateX25519KeyPair();
        const freshTargetHostKeys = await generateX25519KeyPair();
        const ticket = await mintRelayTicket(S7_SECRET, {
          hostId: 'pc-target', deviceId: 'dev-1', role: 'owner', ttlSec: 3600, keyEpoch: 1,
        });

        // Case A: 20 hosts where the OLDEST entry (nowMs=1) is the unresolved predecessor for pc-target
        let book = loadHostProfileBook(storage);
        book = upsertHostProfile(book, {
          mode: 'relay_e2ee', hostId: 'pc-target', deviceId: 'dev-1', keyEpoch: 1,
          relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket, hostPublicKey: oldTargetHostKeys.publicKey,
          clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
          directBaseUrl: '', directToken: '',
        }, { storage, nowMs: 1 });
        const oldestPredId = book.activeId!;
        for (let i = 1; i < MAX_SAVED_HOSTS; i += 1) {
          book = upsertHostProfile(book, {
            mode: 'relay_e2ee', hostId: `other-${i}`, deviceId: 'dev-1', keyEpoch: 1,
            relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket, hostPublicKey: `pk-other-${i}`,
            clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
            directBaseUrl: '', directToken: '',
          }, { storage, nowMs: 10 + i });
        }
        expect(loadHostProfileBook(storage).hosts).toHaveLength(MAX_SAVED_HOSTS);

        const resA = await importPairingBundleWithContinuity({
          bundle: {
            schema: PAIRING_BUNDLE_SCHEMA, v: 1, mode: 'relay_e2ee',
            host_id: 'pc-target', device_id: 'dev-1', key_epoch: 1,
            relay_ws_url: 'wss://relay.example/ws', host_pubkey: freshTargetHostKeys.publicKey,
            relay_ticket: ticket,
          },
          deviceKeys: clientKeys,
          storage,
          nowMs: 1000,
        });
        expect(resA.ok).toBe(true);
        if (resA.ok) {
          expect(resA.mode).toBe('fresh_recovery_pending_retirement');
          expect(resA.book.hosts).toHaveLength(MAX_SAVED_HOSTS);
          // Unresolved predecessor MUST be preserved (an unrelated oldest other-1 was evicted instead)!
          expect(resA.book.hosts.some((h) => h.id === oldestPredId)).toBe(true);
          expect(resA.book.hosts.some((h) => h.profile.hostId === 'other-1')).toBe(false);
        }

        // Case B: ALL 20 entries are unresolved predecessors for pc-full -> returns host_book_capacity_full without evicting any!
        const storageFull = createS7MemoryStorage();
        let fullBook = loadHostProfileBook(storageFull);
        for (let i = 0; i < MAX_SAVED_HOSTS; i += 1) {
          fullBook = upsertHostProfile(fullBook, {
            mode: 'relay_e2ee', hostId: 'pc-full', deviceId: 'dev-1', keyEpoch: 1,
            relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket, hostPublicKey: `pk-full-${i}`,
            clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
            directBaseUrl: '', directToken: '',
          }, { storage: storageFull, nowMs: i + 1 });
        }
        const beforeIds = loadHostProfileBook(storageFull).hosts.map((h) => h.id);
        const resB = await importPairingBundleWithContinuity({
          bundle: {
            schema: PAIRING_BUNDLE_SCHEMA, v: 1, mode: 'relay_e2ee',
            host_id: 'pc-full', device_id: 'dev-1', key_epoch: 1,
            relay_ws_url: 'wss://relay.example/ws', host_pubkey: freshTargetHostKeys.publicKey,
            relay_ticket: ticket,
          },
          deviceKeys: clientKeys,
          storage: storageFull,
          nowMs: 2000,
        });
        expect(resB.ok).toBe(false);
        if (!resB.ok) {
          expect(resB.error).toBe('host_book_capacity_full');
          expect(resB.unresolvedPredecessors).toHaveLength(MAX_SAVED_HOSTS);
        }
        expect(loadHostProfileBook(storageFull).hosts.map((h) => h.id)).toEqual(beforeIds);
      });

      it('R1-06: standby tab removing WebPush-owned host opens ZERO temporary transports (transportFactory calls === 0)', async () => {
        const { storage, profile } = await seedS7Storage();
        const entryId = deriveHostEntryId(profile);
        saveWebPushOwner({
          entryId, hostId: profile.hostId, deviceId: profile.deviceId,
          clientPublicKey: profile.clientPublicKey!, keyEpoch: 1,
          applicationServerKey: toBase64Url(new Uint8Array(65).fill(4)),
          endpoint: 'https://push.example/sub-standby',
        }, storage);
        let unsubscribedLocal = 0;
        const fakeSub: PushSubscriptionLike = {
          endpoint: 'https://push.example/sub-standby',
          unsubscribe: async () => { unsubscribedLocal += 1; return true; },
        };
        const fakeReg: PushRegistrationLike = {
          pushManager: {
            getSubscription: async () => fakeSub,
            subscribe: async () => fakeSub,
          },
        };
        const { locks } = createMockWebLocks();
        let tabACalls = 0;
        let tabBCalls = 0;
        const envB = createS7MiniEnv(storage, '#/connect', true);
        const envA = createS7MiniEnv(storage, '#/feed', false);
        try {
          await envA.render({
            leaderLocks: locks,
            transportFactory: () => {
              tabACalls += 1;
              return createS7RemoteTransport(async () => ({ status: 404, body: {} })).transport;
            },
          });
          await envB.render({
            leaderLocks: locks,
            pushRegistration: fakeReg,
            transportFactory: () => {
              tabBCalls += 1;
              return createS7RemoteTransport(async () => ({ status: 404, body: {} })).transport;
            },
          });
          expect(tabACalls).toBe(1);
          expect(tabBCalls).toBe(0);

          // Standby Tab B removes the WebPush-owned host -> MUST open ZERO temporary transports!
          await React.act(async () => { envB.clickButton('移除'); await flushMicrotasks(10); });
          expect(tabBCalls).toBe(0);
          expect(unsubscribedLocal).toBe(1);
          expect(readWebPushOwner(storage)).toBeNull();
        } finally {
          await envA.dispose();
          await envB.dispose();
        }
      });

      it('R1-07/SUP-01: lockless_single_tab_only verifies authoritative GET /api/v1/remote/session before EVERY write path (approval, VoiceBar intake/transcribe, WebPush)', async () => {
        const { storage } = await seedS7Storage();
        let preWriteRole: 'owner' | 'viewer' = 'owner';
        let sessionCheckCount = 0;
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            sessionCheckCount += 1;
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: preWriteRole,
                allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                access_revision: sessionCheckCount, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: 'h-lockless', title: 'Lockless Item', expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          if (method === 'GET' && path === WEBPUSH_VAPID_KEY_PATH) {
            return { status: 200, body: { enabled: true, public_key: toBase64Url(new Uint8Array(65).fill(5)) } };
          }
          return { status: 200, body: { ok: true, transcript: 'should_not_run' } };
        });
        const fakeSub: PushSubscriptionLike = {
          endpoint: 'https://push.example/lockless',
          toJSON: () => ({ endpoint: 'https://push.example/lockless', keys: { p256dh: 'k1', auth: 'a1' } }),
          unsubscribe: async () => true,
        };
        const fakeReg: PushRegistrationLike = {
          pushManager: { getSubscription: async () => null, subscribe: async () => fakeSub },
        };

        // Test 1: Approval blocked when pre-write /remote/session reports viewer
        const env1 = createS7MiniEnv(storage, '#/approvals');
        try {
          await env1.render({ leaderLocks: null, pushRegistration: fakeReg, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          const checksBeforeApprove = sessionCheckCount;
          preWriteRole = 'viewer';
          await React.act(async () => { env1.clickButton('批准'); await flushMicrotasks(); });
          expect(sessionCheckCount).toBeGreaterThan(checksBeforeApprove);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
        } finally {
          await env1.dispose();
        }

        // Test 2: VoiceBar intake blocked when pre-write /remote/session reports viewer
        const storage2 = (await seedS7Storage()).storage;
        preWriteRole = 'owner';
        const env2 = createS7MiniEnv(storage2, '#/feed');
        try {
          await env2.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          const voiceInput = findInputs(env2.container, '输入法语音口述或输入指令…')[0]!;
          await React.act(async () => { setMiniInput(voiceInput, '部署生产'); await flushMicrotasks(); });
          const checksBeforeVoice = sessionCheckCount;
          preWriteRole = 'viewer';
          await React.act(async () => { env2.clickButton('派活'); await flushMicrotasks(); });
          expect(sessionCheckCount).toBeGreaterThan(checksBeforeVoice);
          expect(mock.calls.filter((c) => c.path === '/api/v1/voice/intake')).toHaveLength(0);
        } finally {
          await env2.dispose();
        }

        // Test 3: VoiceBar transcribe blocked when pre-write /remote/session reports viewer
        const storage3 = (await seedS7Storage()).storage;
        preWriteRole = 'owner';
        const prevNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
        const prevRec = Object.getOwnPropertyDescriptor(globalThis, 'MediaRecorder');
        const fakeNav = Object.create((globalThis as { navigator?: unknown }).navigator ?? {}) as Record<string, unknown>;
        fakeNav.mediaDevices = { getUserMedia: async () => ({ getTracks: () => [{ stop: () => undefined }] }) };
        class FakeRec {
          ondataavailable: ((ev: { data: Blob }) => void) | null = null;
          onstop: (() => void) | null = null;
          start() {}
          stop() {
            this.ondataavailable?.({ data: new Blob([new Uint8Array([1, 2, 3])], { type: 'audio/webm' }) });
            this.onstop?.();
          }
        }
        Object.defineProperty(globalThis, 'navigator', { value: fakeNav, configurable: true, writable: true });
        Object.defineProperty(globalThis, 'MediaRecorder', { value: FakeRec, configurable: true, writable: true });
        const env3 = createS7MiniEnv(storage3, '#/feed');
        try {
          await env3.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          await React.act(async () => { env3.clickButton('录音'); await flushMicrotasks(); });
          const checksBeforeStt = sessionCheckCount;
          preWriteRole = 'viewer';
          await React.act(async () => { env3.clickButton('停止'); await flushMicrotasks(); });
          expect(sessionCheckCount).toBeGreaterThan(checksBeforeStt);
          expect(mock.calls.filter((c) => c.path === '/api/v1/voice/transcribe')).toHaveLength(0);
        } finally {
          await env3.dispose();
          if (prevNav) Object.defineProperty(globalThis, 'navigator', prevNav);
          if (prevRec) Object.defineProperty(globalThis, 'MediaRecorder', prevRec);
        }

        // Test 4: WebPush toggle blocked when pre-write /remote/session reports viewer
        const storage4 = (await seedS7Storage()).storage;
        preWriteRole = 'owner';
        const env4 = createS7MiniEnv(storage4, '#/connect');
        try {
          await env4.render({ leaderLocks: null, pushRegistration: fakeReg, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          const checksBeforePush = sessionCheckCount;
          preWriteRole = 'viewer';
          await React.act(async () => { env4.clickButton('开启 WebPush 通知'); await flushMicrotasks(); });
          expect(sessionCheckCount).toBeGreaterThan(checksBeforePush);
          expect(mock.calls.filter((c) => c.path === WEBPUSH_SUBSCRIBE_PATH)).toHaveLength(0);
        } finally {
          await env4.dispose();
        }
      });

      it('SUP-02: CAS rejection of late RemoteTicketRenewResponse with stale access_revision does NOT rewind role, allowedProjects, or ticket', async () => {
        const storage = createS7MemoryStorage();
        const clientKeys = await generateX25519KeyPair();
        const hostKeys = await generateX25519KeyPair();
        storage.setItem(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(clientKeys));
        const nowSec = Math.floor(Date.now() / 1000);
        const ticket0 = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'viewer', ttlSec: 60, nowSec: nowSec - 35, keyEpoch: 1,
        });
        const staleOwnerTicket = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'owner', ttlSec: 3600, nowSec, keyEpoch: 1,
        });
        upsertHostProfile(loadHostProfileBook(storage), {
          mode: 'relay_e2ee', hostId: 'host-s7', deviceId: 'dev-s7', keyEpoch: 1, hostKeyEpoch: 1,
          role: 'viewer', allowedProjects: ['proj-b'], accessRevision: 5,
          relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket0, hostPublicKey: hostKeys.publicKey,
          clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
          directBaseUrl: '', directToken: '',
        }, { storage, nowMs: 1 });

        const { locks } = createMockWebLocks();
        const hotSwapped: string[] = [];
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'viewer',
                allowed_projects: ['proj-b'], key_epoch: 1, host_key_epoch: 1,
                access_revision: 5, ticket_renewal_enabled: true,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            return {
              status: 200,
              body: { ok: true, schema: 'synodx-projects-list/2', data: { active_project_id: 'proj-b', projects: [{ project_id: 'proj-b' }] } },
            };
          }
          if (method === 'POST' && path === REMOTE_TICKET_RENEW_PATH) {
            // Late/stale renewal response claiming owner + unrestricted at OLD access_revision=2!
            return {
              status: 200,
              body: {
                ok: true, relay_ticket: staleOwnerTicket, host_id: 'host-s7', device_id: 'dev-s7',
                role: 'owner', allowed_projects: null, key_epoch: 1, access_revision: 2,
                expires_at: nowSec + 3600, issued_ttl_sec: 3600,
              } satisfies RemoteTicketRenewResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-b', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 404, body: {} };
        });
        mock.transport.updateRelayTicket = (t) => { hotSwapped.push(t); return true; };

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({ leaderLocks: locks, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(10); });
          expect(mock.calls.some((c) => c.path === REMOTE_TICKET_RENEW_PATH)).toBe(true);
          // CAS rejected stale access_revision=2 (< 5): MUST NOT rewind role, allowedProjects, or ticket!
          expect(hotSwapped).toEqual([]);
          expect(loadHostProfileBook(storage).hosts[0]!.profile.relayTicket).toBe(ticket0);
          expect(loadHostProfileBook(storage).hosts[0]!.profile.accessRevision).toBe(5);
          expect(String(env.container.textContent)).toContain('访客只读 (viewer)');
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('viewer');
        } finally {
          await env.dispose();
        }
      });
    });

    describe('S7 R2->R3 audit regressions (R2-01..R2-03, SUP-01a/b, SUP-R2-REG)', () => {
      it('R2-01: delayed host-book lock during ticket renewal + newer access_updated aborts persistence via shouldCommit with 0 hot swaps', async () => {
        const storage = createS7MemoryStorage();
        const clientKeys = await generateX25519KeyPair();
        const hostKeys = await generateX25519KeyPair();
        storage.setItem(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(clientKeys));
        const nowSec = Math.floor(Date.now() / 1000);
        const ticket0 = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'owner', ttlSec: 60, nowSec: nowSec - 35, keyEpoch: 1,
        });
        const staleTicket = await mintRelayTicket(S7_SECRET, {
          hostId: 'host-s7', deviceId: 'dev-s7', role: 'owner', ttlSec: 600, nowSec, keyEpoch: 1,
        });
        upsertHostProfile(loadHostProfileBook(storage), {
          mode: 'relay_e2ee', hostId: 'host-s7', deviceId: 'dev-s7', keyEpoch: 1, hostKeyEpoch: 1,
          role: 'owner', allowedProjects: null, accessRevision: 1,
          relayWsUrl: 'wss://relay.example/ws', relayTicket: ticket0, hostPublicKey: hostKeys.publicKey,
          clientPrivateKeyPkcs8: clientKeys.privateKeyPkcs8, clientPublicKey: clientKeys.publicKey,
          directBaseUrl: '', directToken: '',
        }, { storage, nowMs: 1 });

        const { locks: leaderLocks } = createMockWebLocks();
        const hostLockEntered = deferred<void>();
        const hostLockRelease = deferred<void>();
        let holdNextHostBookLock = false;
        const baseHostLocks = createSerialLockManager();
        const gatedHostLocks: LockManagerLike = {
          request<T>(name: string, callback: () => Promise<T>): Promise<T> {
            if (name === HOST_BOOK_LOCK_NAME && holdNextHostBookLock) {
              holdNextHostBookLock = false;
              return baseHostLocks.request(name, async () => {
                hostLockEntered.resolve();
                await hostLockRelease.promise;
                return callback();
              });
            }
            return baseHostLocks.request(name, callback);
          },
        };

        const hotSwapped: string[] = [];
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                access_revision: 1, ticket_renewal_enabled: true,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'POST' && path === REMOTE_TICKET_RENEW_PATH) {
            // Hold the host-book lock that applyS7RenewedMetadata is about to acquire
            holdNextHostBookLock = true;
            return {
              status: 200,
              body: {
                ok: true, relay_ticket: staleTicket, host_id: 'host-s7', device_id: 'dev-s7',
                role: 'owner', allowed_projects: null, key_epoch: 1, access_revision: 1,
                expires_at: nowSec + 600, issued_ttl_sec: 600,
              } satisfies RemoteTicketRenewResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 404, body: {} };
        });
        mock.transport.updateRelayTicket = (nextTicket) => { hotSwapped.push(nextTicket); return true; };

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({
            locks: gatedHostLocks,
            leaderLocks,
            transportFactory: () => mock.transport,
          });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(10); });
          await hostLockEntered.promise;

          // Newer access_updated arrives BEFORE host-book lock is released!
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-r2-01', event_type: 'access_updated', state_revision: '2',
              payload: { role: 'viewer', allowed_projects: null, access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks(6);
          });

          // Release host-book lock -> shouldCommit MUST abort persistence of staleTicket!
          await React.act(async () => {
            hostLockRelease.resolve();
            await flushMicrotasks(10);
          });

          expect(loadHostProfileBook(storage).hosts[0]!.profile.relayTicket).toBe(ticket0);
          expect(hotSwapped).toEqual([]);
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('viewer');
        } finally {
          hostLockRelease.resolve();
          await env.dispose();
        }
      });

      it('R2-02/SUP-01a: delayed revision-2 viewer /remote/session pre-write response after revision-3 owner restoration is discarded fail-closed', async () => {
        const { storage } = await seedS7Storage();
        const delayedPreWriteSession = deferred<{ status: number; body: RemoteSessionInfoResponse }>();
        let sessionCalls = 0;
        let currentSessionRole: 'owner' | 'viewer' = 'owner';
        let currentSessionRev = 1;
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            sessionCalls += 1;
            if (sessionCalls === 2) {
              return await delayedPreWriteSession.promise;
            }
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: currentSessionRole,
                allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                access_revision: currentSessionRev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                inbox_revision: 1,
                pending_approvals: [makeItem({ id: 'help-r2-02', title: 'R2-02 审批', expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          if (method === 'POST' && path === '/api/v1/intents') {
            return { status: 200, body: { ok: true, inbox_revision: 2 } };
          }
          return { status: 404, body: {} };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
          expect(sessionCalls).toBe(1);
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('owner');
          expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('false');

          // Click approve -> starts pre-write GET /api/v1/remote/session (call #2, delayed)
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(2); });
          expect(sessionCalls).toBe(2);

          // Meanwhile, revision 2 viewer then revision 3 owner restoration arrive via access_updated!
          currentSessionRole = 'owner';
          currentSessionRev = 3;
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-v2', event_type: 'access_updated', state_revision: '2',
              payload: { role: 'viewer', allowed_projects: null, access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks(4);
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-o3', event_type: 'access_updated', state_revision: '3',
              payload: { role: 'owner', allowed_projects: null, access_revision: 3, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks(6);
          });
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('owner');
          expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('false');

          // Now the stale revision-2 viewer pre-write response finally resolves!
          await React.act(async () => {
            delayedPreWriteSession.resolve({
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'viewer',
                allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                access_revision: 2, ticket_renewal_enabled: false,
              },
            });
            await flushMicrotasks(6);
          });

          // Superseded click MUST fail closed (0 POSTs sent), AND role/writes MUST stay owner & unfrozen!
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('owner');
          expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('false');

          // A fresh click now proceeds cleanly against revision 3 owner session!
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(1);
        } finally {
          await env.dispose();
        }
      });

      it('R2-03: lockless pre-write project removal reconciles /projects and shows Project B switch OR empty-intersection recovery while suppressing write POST', async () => {
        // Subcase A: Project A removed, valid Project B remains
        {
          const { storage } = await seedS7Storage();
          let allowed = ['proj-a', 'proj-b'];
          let rev = 1;
          let projectsFetches = 0;
          const mock = createS7RemoteTransport(async (method, path, init) => {
            if (method === 'GET' && path === REMOTE_SESSION_PATH) {
              return {
                status: 200,
                body: {
                  ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                  allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                  access_revision: rev, ticket_renewal_enabled: false,
                } satisfies RemoteSessionInfoResponse,
              };
            }
            if (method === 'GET' && path === '/api/v1/projects') {
              projectsFetches += 1;
              return {
                status: 200,
                body: {
                  ok: true, schema: 'synodx-projects-list/2',
                  data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }, { project_id: 'proj-b' }] },
                },
              };
            }
            if (method === 'GET' && path === '/api/v1/mobile/feed') {
              const pid = init?.query?.project ?? 'proj-a';
              return {
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                  inbox_revision: 1, pending_approvals: [makeItem({ id: `h-${pid}`, title: `Item-${pid}`, expected_revision: 1 })],
                  active_tasks: [], latest_cursor: '1',
                } satisfies MobileFeedSnapshot,
              };
            }
            return { status: 200, body: { ok: true, inbox_revision: 2 } };
          });

          const env = createS7MiniEnv(storage, '#/approvals');
          try {
            await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
            await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
            expect(String(env.container.textContent)).toContain('Item-proj-a');
            const projectsBefore = projectsFetches;

            // Remove proj-a on server before user clicks Approve (no WS event pushed)
            allowed = ['proj-b'];
            rev = 2;
            await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(8); });

            expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
            expect(projectsFetches).toBeGreaterThan(projectsBefore);
            expect(env.findButtons('proj-b').length).toBeGreaterThan(0);
            expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('true');

            // User clicks manual Project B switch -> loads proj-b and unfreezes writes!
            await React.act(async () => { env.clickButton('proj-b'); await flushMicrotasks(8); });
            expect(String(env.container.textContent)).toContain('Item-proj-b');
            expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('false');
          } finally {
            await env.dispose();
          }
        }

        // Subcase B: Project A removed -> empty intersection with Core visible projects
        {
          const { storage } = await seedS7Storage();
          let allowed = ['proj-a'];
          let rev = 1;
          let projectsFetches = 0;
          const mock = createS7RemoteTransport(async (method, path) => {
            if (method === 'GET' && path === REMOTE_SESSION_PATH) {
              return {
                status: 200,
                body: {
                  ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                  allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                  access_revision: rev, ticket_renewal_enabled: false,
                } satisfies RemoteSessionInfoResponse,
              };
            }
            if (method === 'GET' && path === '/api/v1/projects') {
              projectsFetches += 1;
              return {
                status: 200,
                body: {
                  ok: true, schema: 'synodx-projects-list/2',
                  data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
                },
              };
            }
            if (method === 'GET' && path === '/api/v1/mobile/feed') {
              return {
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-a', dispatch_state: 'idle',
                  inbox_revision: 1, pending_approvals: [makeItem({ id: 'h-empty', title: 'Item-empty', expected_revision: 1 })],
                  active_tasks: [], latest_cursor: '1',
                } satisfies MobileFeedSnapshot,
              };
            }
            return { status: 200, body: { ok: true } };
          });

          const env = createS7MiniEnv(storage, '#/approvals');
          try {
            await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
            await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
            const projectsBefore = projectsFetches;

            allowed = ['proj-orphan'];
            rev = 2;
            await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(8); });

            expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
            expect(projectsFetches).toBeGreaterThan(projectsBefore);
            expect(String(env.container.textContent)).toContain('当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员');
            expect(env.findButtons('重新拉取项目列表').length).toBeGreaterThan(0);
          } finally {
            await env.dispose();
          }
        }
      });

      it('SUP-01b: VoiceBar beforeWrite receives exact target projectId and aborts intake/transcribe if authGenRef advances during await', async () => {
        // Part A: Direct VoiceBar verifies exact target projectId passed and aborts when authResetKey/projectId changes mid-await
        {
          const posted: Array<{ method: string; path: string; query?: Record<string, string>; body?: Record<string, unknown> }> = [];
          const transport: RemoteTransport = {
            mode: 'relay_e2ee',
            request: async <T = unknown>(method: 'GET' | 'POST', path: string, init?: { query?: Record<string, string>; body?: Record<string, unknown> }) => {
              posted.push({ method, path, query: init?.query, body: init?.body });
              return { status: 200, body: { ok: true, transcript: 'hello' } as T };
            },
            onEvent: () => () => {},
            onStatus: () => () => {},
            close: () => {},
          };
          const seenGuards: Array<{ kind: string; projectId: string }> = [];
          const gate = deferred<boolean>();
          const beforeWrite = async (kind: 'voice_intake' | 'voice_transcribe', projectId: string) => {
            seenGuards.push({ kind, projectId });
            return gate.promise;
          };

          const storage = createS7MemoryStorage();
          const env = createS7MiniEnv(storage, '#/feed');
          try {
            await env.renderElement(createElement(VoiceBar, {
              transport, projectId: 'proj-target', authResetKey: 1, beforeWrite, onDispatched: () => undefined,
            }));
            const voiceInput = findInputs(env.container, '输入法语音口述或输入指令…')[0]!;
            await React.act(async () => { setMiniInput(voiceInput, '执行任务'); await flushMicrotasks(); });
            await React.act(async () => {
              env.clickButton('派活');
              await flushMicrotasks(2);
            });
            expect(seenGuards).toEqual([{ kind: 'voice_intake', projectId: 'proj-target' }]);

            // Advance authResetKey (simulating authGenRef bump) while beforeWrite is awaiting!
            await env.renderElement(createElement(VoiceBar, {
              transport, projectId: 'proj-target', authResetKey: 2, beforeWrite, onDispatched: () => undefined,
            }));
            await React.act(async () => {
              gate.resolve(true);
              await flushMicrotasks(4);
            });
            expect(posted).toEqual([]);
          } finally {
            await env.dispose();
          }
        }

        // Part B: Mounted App in lockless mode verifies authGenRef bump during pre-write await aborts BOTH voice_intake and voice_transcribe
        {
          const { storage } = await seedS7Storage();
          let intakeGate = deferred<{ status: number; body: RemoteSessionInfoResponse }>();
          let transcribeGate = deferred<{ status: number; body: RemoteSessionInfoResponse }>();
          let sessionCalls = 0;
          const mock = createS7RemoteTransport(async (method, path) => {
            if (method === 'GET' && path === REMOTE_SESSION_PATH) {
              sessionCalls += 1;
              if (sessionCalls === 2) return await intakeGate.promise;
              if (sessionCalls === 3) return await transcribeGate.promise;
              return {
                status: 200,
                body: {
                  ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                  allowed_projects: ['proj-target'], key_epoch: 1, host_key_epoch: 1,
                  access_revision: 1, ticket_renewal_enabled: false,
                } satisfies RemoteSessionInfoResponse,
              };
            }
            if (method === 'GET' && path === '/api/v1/projects') {
              return {
                status: 200,
                body: { ok: true, schema: 'synodx-projects-list/2', data: { active_project_id: 'proj-target', projects: [{ project_id: 'proj-target' }] } },
              };
            }
            if (method === 'GET' && path === '/api/v1/mobile/feed') {
              return {
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-target', dispatch_state: 'idle',
                  inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
                } satisfies MobileFeedSnapshot,
              };
            }
            return { status: 200, body: { ok: true, transcript: 'ignored' } };
          });

          const prevNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
          const prevRec = Object.getOwnPropertyDescriptor(globalThis, 'MediaRecorder');
          const fakeNav = Object.create((globalThis as { navigator?: unknown }).navigator ?? {}) as Record<string, unknown>;
          fakeNav.mediaDevices = { getUserMedia: async () => ({ getTracks: () => [{ stop: () => undefined }] }) };
          class FakeRec {
            ondataavailable: ((ev: { data: Blob }) => void) | null = null;
            onstop: (() => void) | null = null;
            start() {}
            stop() {
              this.ondataavailable?.({ data: new Blob([new Uint8Array([1, 2, 3])], { type: 'audio/webm' }) });
              this.onstop?.();
            }
          }
          Object.defineProperty(globalThis, 'navigator', { value: fakeNav, configurable: true, writable: true });
          Object.defineProperty(globalThis, 'MediaRecorder', { value: FakeRec, configurable: true, writable: true });

          const env = createS7MiniEnv(storage, '#/feed');
          try {
            await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
            await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });

            // 1. Voice intake: authGenRef advances during beforeWrite await
            const voiceInput = findInputs(env.container, '输入法语音口述或输入指令…')[0]!;
            await React.act(async () => { setMiniInput(voiceInput, '构建版本'); await flushMicrotasks(); });
            await React.act(async () => { env.clickButton('派活'); await flushMicrotasks(2); });
            expect(sessionCalls).toBe(2);
            await React.act(async () => {
              mock.emitEvent({
                schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-voice-1', event_type: 'access_updated', state_revision: '2',
                payload: { role: 'owner', allowed_projects: ['proj-target'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
              });
              await flushMicrotasks(4);
              intakeGate.resolve({
                status: 200,
                body: {
                  ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                  allowed_projects: ['proj-target'], key_epoch: 1, host_key_epoch: 1,
                  access_revision: 2, ticket_renewal_enabled: false,
                },
              });
              await flushMicrotasks(6);
            });
            expect(mock.calls.filter((c) => c.path === '/api/v1/voice/intake')).toHaveLength(0);

            // 2. Voice transcribe: authGenRef advances during beforeWrite await
            await React.act(async () => { env.clickButton('录音'); await flushMicrotasks(); });
            await React.act(async () => { env.clickButton('停止'); await flushMicrotasks(2); });
            expect(sessionCalls).toBe(3);
            await React.act(async () => {
              mock.emitEvent({
                schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-voice-2', event_type: 'access_updated', state_revision: '3',
                payload: { role: 'owner', allowed_projects: ['proj-target'], access_revision: 3, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
              });
              await flushMicrotasks(4);
              transcribeGate.resolve({
                status: 200,
                body: {
                  ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                  allowed_projects: ['proj-target'], key_epoch: 1, host_key_epoch: 1,
                  access_revision: 3, ticket_renewal_enabled: false,
                },
              });
              await flushMicrotasks(6);
            });
            expect(mock.calls.filter((c) => c.path === '/api/v1/voice/transcribe')).toHaveLength(0);
          } finally {
            await env.dispose();
            if (prevNav) Object.defineProperty(globalThis, 'navigator', prevNav);
            if (prevRec) Object.defineProperty(globalThis, 'MediaRecorder', prevRec);
          }
        }
      });

      it('SUP-R2-REG: submitTrackedDecision losing authGenRef after 409 or 500 does NOT record ok:true and releases cleanly on same-revision feed', async () => {
        for (const non2xxStatus of [409, 500] as const) {
          const { storage } = await seedS7Storage();
          const { locks } = createMockWebLocks();
          const postGate = deferred<{ status: number; body: Record<string, unknown> }>();
          let intentCalls = 0;
          let holdNextFeed = false;
          const nextFeedGate = deferred<{ status: number; body: MobileFeedSnapshot }>();
          const mock = createS7RemoteTransport(async (method, path) => {
            if (method === 'GET' && path === REMOTE_SESSION_PATH) {
              return {
                status: 200,
                body: {
                  ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                  allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                  access_revision: 1, ticket_renewal_enabled: false,
                } satisfies RemoteSessionInfoResponse,
              };
            }
            if (method === 'GET' && path === '/api/v1/mobile/feed') {
              if (holdNextFeed) {
                holdNextFeed = false;
                return await nextFeedGate.promise;
              }
              return {
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                  inbox_revision: 7,
                  pending_approvals: [makeItem({ id: `help-${non2xxStatus}`, title: `待办-${non2xxStatus}`, expected_revision: 7 })],
                  active_tasks: [], latest_cursor: '7',
                } satisfies MobileFeedSnapshot,
              };
            }
            if (method === 'POST' && path === '/api/v1/intents') {
              intentCalls += 1;
              if (intentCalls === 1) return await postGate.promise;
              return { status: 200, body: { ok: true, inbox_revision: 8 } };
            }
            return { status: 404, body: {} };
          });

          const env = createS7MiniEnv(storage, '#/approvals');
          try {
            await env.render({ leaderLocks: locks, transportFactory: () => mock.transport });
            await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(); });
            expect(String(env.container.textContent)).toContain(`待办-${non2xxStatus}`);

            // Click Approve -> POST /api/v1/intents is in flight
            await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(2); });
            expect(intentCalls).toBe(1);

            // Advance authGenRef while POST is in flight (hold subsequent feed so we resolve POST first)
            holdNextFeed = true;
            await React.act(async () => {
              mock.emitEvent({
                schema: RPC_SCHEMA, kind: 'event', cursor_id: `c-${non2xxStatus}`, event_type: 'access_updated', state_revision: '2',
                payload: { role: 'owner', allowed_projects: null, access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
              });
              await flushMicrotasks(4);
            });

            // Stale POST now resolves with 409 or 500 -> MUST NOT record ok:true (confirmed_success / conflict_blocked)!
            await React.act(async () => {
              postGate.resolve({ status: non2xxStatus, body: { error: `err_${non2xxStatus}` } });
              await flushMicrotasks(4);
            });
            expect(String(env.container.textContent)).not.toContain('已提交：批准');

            // Deliver refreshed feed at the SAME inbox_revision=7 -> if tracker wrongly recorded ok:true (200/409),
            // button would stay locked; recording { ok: false } transitions to retry_eligible_same_decision -> ENABLED!
            await React.act(async () => {
              nextFeedGate.resolve({
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                  inbox_revision: 7,
                  pending_approvals: [makeItem({ id: `help-${non2xxStatus}`, title: `待办-${non2xxStatus}`, expected_revision: 7 })],
                  active_tasks: [], latest_cursor: '7',
                },
              });
              await flushMicrotasks(6);
            });
            expect((env.findButtons('批准')[0]?.hasAttribute as (k: string) => boolean)('disabled')).toBe(false);

            // Retrying same decision succeeds cleanly!
            await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });
            expect(intentCalls).toBe(2);
            expect(String(env.container.textContent)).toContain('已提交：批准');
          } finally {
            await env.dispose();
          }
        }
      });
    });

    describe('S7 R3->R4 audit regressions (R3-01a, R3-01b, R3-02)', () => {
      it('R3-01a: deferred /projects resolving AFTER React commits cleared project state on [A]->[B] still renders Project B switch and suppresses approval POST', async () => {
        const { storage } = await seedS7Storage();
        let allowed = ['proj-a'];
        let rev = 1;
        let holdProjects = false;
        const projectsGate = deferred<void>();
        let projectsFetches = 0;
        const mock = createS7RemoteTransport(async (method, path, init) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            if (holdProjects) {
              holdProjects = false;
              await projectsGate.promise;
            }
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }, { project_id: 'proj-b' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = init?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: `h-r301a-${pid}`, title: `R301A-${pid}`, expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(String(env.container.textContent)).toContain('R301A-proj-a');
          expect(projectsFetches).toBe(1);

          // Server removes proj-a -> [proj-b], AND defer the reconciliation GET /api/v1/projects!
          allowed = ['proj-b'];
          rev = 2;
          holdProjects = true;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });
          // React has now committed activeProjectId=null and run useSessionProjectRebindEffect!
          expect(projectsFetches).toBe(2);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);

          // Resolve the deferred /projects AFTER rebind effect has run -> Project B switch MUST render!
          await React.act(async () => {
            projectsGate.resolve();
            await flushMicrotasks(8);
          });
          expect(env.findButtons('proj-b').length).toBeGreaterThan(0);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);

          // Manual switch to proj-b loads feed cleanly
          await React.act(async () => { env.clickButton('proj-b'); await flushMicrotasks(8); });
          expect(String(env.container.textContent)).toContain('R301A-proj-b');
          expect(findFirstAttr(env.container, 'data-write-frozen')).toBe('false');
        } finally {
          projectsGate.resolve();
          await env.dispose();
        }
      });

      it('R3-01b: deferred /projects resolving AFTER React commits cleared project state on [A]->empty intersection still renders recovery banner and suppresses approval POST', async () => {
        const { storage } = await seedS7Storage();
        let allowed = ['proj-a'];
        let rev = 1;
        let holdProjects = false;
        const projectsGate = deferred<void>();
        let projectsFetches = 0;
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            if (holdProjects) {
              holdProjects = false;
              await projectsGate.promise;
            }
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-a', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: 'h-r301b', title: 'R301B-proj-a', expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(String(env.container.textContent)).toContain('R301B-proj-a');
          expect(projectsFetches).toBe(1);

          // Server restricts to proj-orphan (empty intersection with Core's [proj-a]) with deferred /projects!
          allowed = ['proj-orphan'];
          rev = 2;
          holdProjects = true;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(2);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);

          // Resolve deferred /projects AFTER React commits cleared project -> recovery banner & retry button MUST render!
          await React.act(async () => {
            projectsGate.resolve();
            await flushMicrotasks(8);
          });
          expect(String(env.container.textContent)).toContain('当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员');
          expect(env.findButtons('重新拉取项目列表').length).toBeGreaterThan(0);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
        } finally {
          projectsGate.resolve();
          await env.dispose();
        }
      });

      it('R3-02: lockless same-project owner->viewer downgrade suppresses approval POST and automatically triggers replacement viewer feed GET (2 total feed GETs)', async () => {
        const { storage } = await seedS7Storage();
        let role: 'owner' | 'viewer' = 'owner';
        let rev = 1;
        let feedGets = 0;
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role,
                allowed_projects: null, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            feedGets += 1;
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'default', dispatch_state: 'idle',
                inbox_revision: feedGets,
                pending_approvals: [makeItem({
                  id: `h-feed-${feedGets}`,
                  title: feedGets === 1 ? 'Owner初始待办' : 'Viewer替换只读待办',
                  expected_revision: feedGets,
                })],
                active_tasks: [], latest_cursor: String(feedGets),
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(feedGets).toBe(1);
          expect(String(env.container.textContent)).toContain('Owner初始待办');
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('owner');

          // Downgrade to viewer on server with NO WS event pushed, then user clicks Approve!
          role = 'viewer';
          rev = 2;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(8); });

          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
          expect(feedGets).toBe(2);
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('viewer');
          expect(String(env.container.textContent)).toContain('访客只读 (viewer)');
          expect(String(env.container.textContent)).toContain('Viewer替换只读待办');
          expect(String(env.container.textContent)).not.toContain('Owner初始待办');
        } finally {
          await env.dispose();
        }
      });
    });

    describe('S7 R4->R5 audit regressions (R4-01a, R4-01b)', () => {
      it('R4-01a: during pending deferred /projects on [A]->[B], zero stale Project A switch buttons/options render and reconciliation completes with Project B switch', async () => {
        const { storage } = await seedS7Storage();
        let allowed = ['proj-a'];
        let rev = 1;
        let holdProjects = false;
        const projectsGate = deferred<void>();
        const mock = createS7RemoteTransport(async (method, path, init) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            if (holdProjects) {
              holdProjects = false;
              await projectsGate.promise;
            }
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }, { project_id: 'proj-b' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = init?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: `h-r401a-${pid}`, title: `R401A-${pid}`, expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(String(env.container.textContent)).toContain('R401A-proj-a');

          // Server removes proj-a -> [proj-b] and defers /projects
          allowed = ['proj-b'];
          rev = 2;
          holdProjects = true;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });

          // While /projects is pending: ZERO stale proj-a buttons, NO empty-intersection failure banner, reconciling banner shown!
          expect(env.findButtons('proj-a')).toHaveLength(0);
          expect(env.findButtons('proj-b')).toHaveLength(0);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBeNull();
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);

          // Resolve deferred /projects -> Project B switch renders cleanly and approval POST stays 0!
          await React.act(async () => {
            projectsGate.resolve();
            await flushMicrotasks(8);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(env.findButtons('proj-a')).toHaveLength(0);
          expect(env.findButtons('proj-b').length).toBeGreaterThan(0);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
        } finally {
          projectsGate.resolve();
          await env.dispose();
        }
      });

      it('R4-01b: during pending deferred /projects on [A]->empty Core intersection, zero stale Project A buttons render and recovery banner appears on settlement', async () => {
        const { storage } = await seedS7Storage();
        let allowed = ['proj-a'];
        let rev = 1;
        let holdProjects = false;
        const projectsGate = deferred<void>();
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            if (holdProjects) {
              holdProjects = false;
              await projectsGate.promise;
            }
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-a', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: 'h-r401b', title: 'R401B-proj-a', expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(String(env.container.textContent)).toContain('R401B-proj-a');

          // Server restricts to proj-orphan (empty intersection) and defers /projects
          allowed = ['proj-orphan'];
          rev = 2;
          holdProjects = true;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });

          // While /projects is pending: ZERO stale proj-a buttons, NO premature empty-intersection banner!
          expect(env.findButtons('proj-a')).toHaveLength(0);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBeNull();
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);

          // Resolve deferred /projects -> empty-intersection recovery banner & retry button render, 0 approval POSTs!
          await React.act(async () => {
            projectsGate.resolve();
            await flushMicrotasks(8);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBe('true');
          expect(String(env.container.textContent)).toContain('当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员');
          expect(env.findButtons('重新拉取项目列表').length).toBeGreaterThan(0);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
        } finally {
          projectsGate.resolve();
          await env.dispose();
        }
      });
    });

    describe('S7 R5->R6 audit regressions (R5-01a, R5-01b, R5-01c)', () => {
      it('R5-01a: [A]->[B] deferred /projects interrupted by peer BroadcastChannel non-terminal fence launches replacement /projects and settles to Project B switch', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        let allowed = ['proj-a'];
        let rev = 1;
        let projectsFetches = 0;
        const gate2 = deferred<void>();
        const gate3 = deferred<void>();
        const mock = createS7RemoteTransport(async (method, path, init) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            const callNum = projectsFetches;
            if (callNum === 2) {
              await gate2.promise;
              // Stale response that must be ignored once superseded by replacement #3!
              return {
                status: 200,
                body: { ok: true, schema: 'synodx-projects-list/2', data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] } },
              };
            }
            if (callNum === 3) {
              await gate3.promise;
            }
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }, { project_id: 'proj-b' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = init?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: `h-r501a-${pid}`, title: `R501A-${pid}`, expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, broadcastChannelFactory: hub, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(1);

          // Server removes proj-a -> [proj-b]; user clicks Approve -> starts deferred /projects #2
          allowed = ['proj-b'];
          rev = 2;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(2);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

          // Peer tab broadcasts a cross-tab non-terminal fence carrying the same access_revision & allowedProjects
          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'project_forbidden',
              projectId: 'proj-a',
              role: 'operator',
              allowedProjects: ['proj-b'],
              accessRevision: 2,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(6);
          });
          // Replacement /projects #3 MUST have been scheduled!
          expect(projectsFetches).toBe(3);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

          // Resolving old superseded /projects #2 FIRST must NOT prematurely clear reconciling or apply stale data!
          await React.act(async () => {
            gate2.resolve();
            await flushMicrotasks(6);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');
          expect(env.findButtons('proj-a')).toHaveLength(0);

          // Resolving replacement /projects #3 settles reconciling latch and renders Project B switch!
          await React.act(async () => {
            gate3.resolve();
            await flushMicrotasks(8);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(env.findButtons('proj-b').length).toBeGreaterThan(0);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
        } finally {
          gate2.resolve();
          gate3.resolve();
          peerFence.dispose();
          await env.dispose();
        }
      });

      it('R5-01b: [A]->empty Core intersection deferred /projects interrupted by peer BroadcastChannel non-terminal fence settles to recovery banner', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        let allowed = ['proj-a'];
        let rev = 1;
        let projectsFetches = 0;
        const gate2 = deferred<void>();
        const gate3 = deferred<void>();
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            const callNum = projectsFetches;
            if (callNum === 2) await gate2.promise;
            if (callNum === 3) await gate3.promise;
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-a', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: 'h-r501b', title: 'R501B-proj-a', expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, broadcastChannelFactory: hub, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(1);

          allowed = ['proj-orphan'];
          rev = 2;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(2);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'project_forbidden',
              projectId: 'proj-a',
              role: 'operator',
              allowedProjects: ['proj-orphan'],
              accessRevision: 2,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(6);
          });
          expect(projectsFetches).toBe(3);

          await React.act(async () => {
            gate2.resolve();
            await flushMicrotasks(4);
            gate3.resolve();
            await flushMicrotasks(8);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBe('true');
          expect(String(env.container.textContent)).toContain('当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员');
          expect(env.findButtons('重新拉取项目列表').length).toBeGreaterThan(0);
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
        } finally {
          gate2.resolve();
          gate3.resolve();
          peerFence.dispose();
          await env.dispose();
        }
      });

      it('R5-01c: cross-tab non-terminal fence arriving while transport is offline settles projectsReconciling to null instead of hanging', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        let allowed = ['proj-a'];
        let rev = 1;
        let projectsFetches = 0;
        const gate2 = deferred<void>();
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: allowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: rev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            if (projectsFetches === 2) await gate2.promise;
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }, { project_id: 'proj-b' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-a', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [makeItem({ id: 'h-r501c', title: 'R501C-proj-a', expected_revision: 1 })],
                active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/approvals');
        try {
          await env.render({ leaderLocks: null, broadcastChannelFactory: hub, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });

          allowed = ['proj-b'];
          rev = 2;
          await React.act(async () => { env.clickButton('批准'); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(2);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

          // Transport drops offline before cross-tab fence arrives!
          await React.act(async () => {
            mock.emitStatus({ connected: false, hostOnline: false, note: '已断开', phase: 'disconnected' });
            await flushMicrotasks(4);
          });

          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'project_forbidden',
              projectId: 'proj-a',
              role: 'operator',
              allowedProjects: ['proj-b'],
              accessRevision: 2,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(6);
          });

          // No replacement /projects could run while offline, AND latch MUST settle to null (never hang!)
          expect(projectsFetches).toBe(2);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          await React.act(async () => { gate2.resolve(); await flushMicrotasks(6); });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(mock.calls.filter((c) => c.path === '/api/v1/intents')).toHaveLength(0);
        } finally {
          gate2.resolve();
          peerFence.dispose();
          await env.dispose();
        }
      });
    });

    describe('S7 R6->R7 audit regressions (R6-01, R6-02a, R6-02b)', () => {
      function findOptionValues(root: Record<string, unknown>): string[] {
        const out: string[] = [];
        const walk = (n: Record<string, unknown>) => {
          if (n.tagName === 'OPTION') {
            const raw = n.value ?? (n.getAttribute as ((k: string) => string | null) | undefined)?.('value') ?? n.textContent ?? '';
            out.push(String(raw));
          }
          for (const ch of ((n.childNodes as Array<Record<string, unknown>>) ?? [])) walk(ch);
        };
        walk(root);
        return out;
      }

      it('R6-01: superseded handleS7AccessUpdated rev 2 fence-lock continuation does NOT launch /projects or overwrite rev 3 [B] reconciliation', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        const rev2FenceLockEntered = deferred<void>();
        const rev2FenceLockRelease = deferred<void>();
        let holdNextFenceLock = false;
        const baseLocks = createSerialLockManager();
        const gatedLocks: LockManagerLike = {
          request<T>(name: string, callback: () => Promise<T>): Promise<T> {
            if (name === ACCESS_FENCE_LOCK_NAME && holdNextFenceLock) {
              holdNextFenceLock = false;
              return baseLocks.request(name, async () => {
                rev2FenceLockEntered.resolve();
                await rev2FenceLockRelease.promise;
                return callback();
              });
            }
            return baseLocks.request(name, callback);
          },
        };

        let coreProjects = ['proj-a'];
        let projectsFetches = 0;
        const mock = createS7RemoteTransport(async (method, path, init) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: ['proj-a'], key_epoch: 1, host_key_epoch: 1,
                access_revision: 1, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: coreProjects[0] ?? null, projects: coreProjects.map((project_id) => ({ project_id })) },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = init?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({
            locks: gatedLocks,
            leaderLocks: null,
            broadcastChannelFactory: hub,
            transportFactory: () => mock.transport,
          });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(1);

          // Receive rev 2 [proj-a] with delayed fence-lock callback in handleS7AccessUpdated
          holdNextFenceLock = true;
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-r601-2', event_type: 'access_updated', state_revision: '2',
              payload: { role: 'operator', allowed_projects: ['proj-a'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks(4);
          });
          await rev2FenceLockEntered.promise;
          expect(projectsFetches).toBe(1);

          // Peer project_forbidden rev 3 [proj-b] arrives and replacement /projects completes with [proj-b]
          coreProjects = ['proj-b'];
          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'project_forbidden',
              projectId: 'proj-a',
              role: 'operator',
              allowedProjects: ['proj-b'],
              accessRevision: 3,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(8);
          });
          expect(projectsFetches).toBe(2);
          expect(env.findButtons('proj-b')).toHaveLength(1);
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBeNull();

          // Release superseded rev 2 fence-lock callback -> MUST NOT start /projects #3 or clobber rev 3 [proj-b]!
          await React.act(async () => {
            rev2FenceLockRelease.resolve();
            await flushMicrotasks(8);
          });
          expect(projectsFetches).toBe(2);
          expect(env.findButtons('proj-b')).toHaveLength(1);
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBeNull();
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
        } finally {
          rev2FenceLockRelease.resolve();
          peerFence.dispose();
          await env.dispose();
        }
      });

      it('R6-02a: offline external fence removing [A] and supplying [B] prunes stale Project A buttons & options and settles reconciling to null', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        const mock = createS7RemoteTransport(async (method, path) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: ['proj-a'], key_epoch: 1, host_key_epoch: 1,
                access_revision: 1, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: 'proj-a', dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({ leaderLocks: null, broadcastChannelFactory: hub, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(findOptionValues(env.container)).toContain('proj-a');

          // Disconnect transport, then peer broadcasts project_forbidden removing proj-a -> [proj-b]
          await React.act(async () => {
            mock.emitStatus({ connected: false, hostOnline: false, note: '已断开', phase: 'disconnected' });
            await flushMicrotasks(4);
          });
          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'project_forbidden',
              projectId: 'proj-a',
              role: 'operator',
              allowedProjects: ['proj-b'],
              accessRevision: 2,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(6);
          });

          expect(env.findButtons('proj-a')).toHaveLength(0);
          expect(findOptionValues(env.container)).not.toContain('proj-a');
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBe('true');
          expect(env.findButtons('重新拉取项目列表').length).toBeGreaterThan(0);
        } finally {
          peerFence.dispose();
          await env.dispose();
        }
      });

      it('R6-02b: online external role_downgraded narrowing [A, B] -> [A] triggers replacement /projects and prunes B from <option> list', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        let projectsFetches = 0;
        const mock = createS7RemoteTransport(async (method, path, init) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: ['proj-a', 'proj-b'], key_epoch: 1, host_key_epoch: 1,
                access_revision: 1, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }, { project_id: 'proj-b' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = init?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({ leaderLocks: null, broadcastChannelFactory: hub, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(1);
          expect(findOptionValues(env.container)).toEqual(['proj-a', 'proj-b']);

          // Online peer role_downgraded narrows allowedProjects from [proj-a, proj-b] -> [proj-a]
          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'role_downgraded',
              role: 'viewer',
              allowedProjects: ['proj-a'],
              accessRevision: 2,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(8);
          });

          expect(projectsFetches).toBe(2);
          expect(findOptionValues(env.container)).toEqual(['proj-a']);
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('viewer');
        } finally {
          peerFence.dispose();
          await env.dispose();
        }
      });

      it('R7-01: reconnect /remote/session narrowing to [A] marks projectsReconciling before fence await so peer viewer [A] fence still runs /projects and renders empty-intersection recovery', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        const reconnectFenceEntered = deferred<void>();
        const reconnectFenceRelease = deferred<void>();
        let holdNextFenceLock = false;
        const baseLocks = createSerialLockManager();
        const gatedLocks: LockManagerLike = {
          request<T>(name: string, callback: () => Promise<T>): Promise<T> {
            if (name === ACCESS_FENCE_LOCK_NAME && holdNextFenceLock) {
              holdNextFenceLock = false;
              return baseLocks.request(name, async () => {
                reconnectFenceEntered.resolve();
                await reconnectFenceRelease.promise;
                return callback();
              });
            }
            return baseLocks.request(name, callback);
          },
        };

        let sessionAllowed = ['proj-a', 'proj-b'];
        let sessionRev = 1;
        let coreProjects = ['proj-a', 'proj-b'];
        let projectsFetches = 0;
        const mock = createS7RemoteTransport(async (method, path, init) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                allowed_projects: sessionAllowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: sessionRev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            projectsFetches += 1;
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: coreProjects[0] ?? null, projects: coreProjects.map((project_id) => ({ project_id })) },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = init?.query?.project ?? 'proj-a';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({
            locks: gatedLocks,
            leaderLocks: null,
            broadcastChannelFactory: hub,
            transportFactory: () => mock.transport,
          });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
          expect(projectsFetches).toBe(1);
          expect(findOptionValues(env.container)).toEqual(['proj-a', 'proj-b']);

          // Reconnect: /remote/session narrows allowed_projects to [proj-a] (rev 2), while Core now only exposes [proj-b]
          sessionAllowed = ['proj-a'];
          sessionRev = 2;
          coreProjects = ['proj-b'];
          await React.act(async () => {
            mock.emitStatus(HOST_OFFLINE);
            await flushMicrotasks(4);
          });
          holdNextFenceLock = true;
          await React.act(async () => {
            mock.emitStatus(ONLINE);
            await flushMicrotasks(4);
          });
          await reconnectFenceEntered.promise;
          expect(projectsFetches).toBe(1);
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

          // Peer broadcasts role_downgraded viewer fence retaining [proj-a] (rev 3) while reconnect fence await is in flight!
          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'role_downgraded',
              role: 'viewer',
              allowedProjects: ['proj-a'],
              accessRevision: 3,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(8);
          });

          // Release delayed rev 2 fence lock -> superseded continuation returns cleanly!
          await React.act(async () => {
            reconnectFenceRelease.resolve();
            await flushMicrotasks(8);
          });

          expect(projectsFetches).toBe(2);
          expect(findOptionValues(env.container)).toEqual([]);
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBe('true');
          expect(String(env.container.textContent)).toContain('当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员');
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('viewer');
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
        } finally {
          reconnectFenceRelease.resolve();
          peerFence.dispose();
          await env.dispose();
        }
      });

      it('SUP-R7-01 & SUP-R7-02 (R8-02): unrestricted peer fence & unrestricted reconnect /remote/session supersede pending restricted reconcile cleanly', async () => {
        const { storage, profile } = await seedS7Storage();
        const hub = createMockBroadcastHub();
        const peerFence = createAccessFenceCoordinator({ storage, locks: null, broadcastChannelFactory: hub });
        let sessionAllowed: string[] | null = ['proj-a'];
        let sessionRev = 1;
        let holdProjects = false;
        const projectsGate = deferred<void>();
        const projectsGate2 = deferred<void>();
        let activeProjectsGate = projectsGate;
        const mock = createS7RemoteTransport(async (method, path, init) => {
          if (method === 'GET' && path === REMOTE_SESSION_PATH) {
            return {
              status: 200,
              body: {
                ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'owner',
                allowed_projects: sessionAllowed, key_epoch: 1, host_key_epoch: 1,
                access_revision: sessionRev, ticket_renewal_enabled: false,
              } satisfies RemoteSessionInfoResponse,
            };
          }
          if (method === 'GET' && path === '/api/v1/projects') {
            if (holdProjects) {
              holdProjects = false;
              await activeProjectsGate.promise;
            }
            return {
              status: 200,
              body: {
                ok: true, schema: 'synodx-projects-list/2',
                data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
              },
            };
          }
          if (method === 'GET' && path === '/api/v1/mobile/feed') {
            const pid = init?.query?.project ?? 'default';
            return {
              status: 200,
              body: {
                schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
              } satisfies MobileFeedSnapshot,
            };
          }
          return { status: 200, body: { ok: true } };
        });

        const env = createS7MiniEnv(storage, '#/feed');
        try {
          await env.render({ leaderLocks: null, broadcastChannelFactory: hub, transportFactory: () => mock.transport });
          await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });

          // Part 1 (SUP-R7-01): Start a deferred restricted reconcile, then peer broadcasts unrestricted fence (allowedProjects: null)
          holdProjects = true;
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-sup-1', event_type: 'access_updated', state_revision: '2',
              payload: { role: 'operator', allowed_projects: ['proj-b'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks(4);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

          const fenceKey = accessFenceKey(profile);
          await React.act(async () => {
            await peerFence.recordFence({
              key: fenceKey,
              kind: 'role_downgraded',
              role: 'viewer',
              allowedProjects: null,
              accessRevision: 3,
              nowMs: Date.now() + 500,
            }, fenceKey);
            await flushMicrotasks(6);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBeNull();

          // Part 2 (SUP-R7-02 / R8-02): Start another genuinely deferred restricted reconcile wired to projectsGate2,
          // assert data-projects-reconciling === 'true' BEFORE reconnect, then reconnect unrestricted and release projectsGate2!
          projectsGate.resolve();
          activeProjectsGate = projectsGate2;
          sessionAllowed = null;
          sessionRev = 5;
          holdProjects = true;
          await React.act(async () => {
            mock.emitEvent({
              schema: RPC_SCHEMA, kind: 'event', cursor_id: 'c-sup-2', event_type: 'access_updated', state_revision: '4',
              payload: { role: 'owner', allowed_projects: ['proj-b'], access_revision: 4, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
            });
            await flushMicrotasks(4);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

          await React.act(async () => {
            mock.emitStatus(HOST_OFFLINE);
            await flushMicrotasks(4);
            mock.emitStatus(ONLINE);
            await flushMicrotasks(8);
          });
          await React.act(async () => {
            projectsGate2.resolve();
            await flushMicrotasks(6);
          });
          expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
          expect(findFirstAttr(env.container, 'data-empty-intersection')).toBeNull();
          expect(findFirstAttr(env.container, 'data-session-role')).toBe('owner');
        } finally {
          projectsGate.resolve();
          projectsGate2.resolve();
          peerFence.dispose();
          await env.dispose();
        }
      });

      it('R8-01: delayed /remote/session 503, malformed 200, or rejected Promise NEVER cancels or clears a newer access_updated /projects reconciliation', async () => {
        for (const failureMode of ['http_503', 'malformed_200', 'rejected_promise'] as const) {
          const { storage } = await seedS7Storage();
          const sessionGate = deferred<void>();
          const projectsGate = deferred<void>();
          let sessionCalls = 0;
          const mock = createS7RemoteTransport(async (method, path, init) => {
            if (method === 'GET' && path === REMOTE_SESSION_PATH) {
              sessionCalls += 1;
              await sessionGate.promise;
              if (failureMode === 'http_503') return { status: 503, body: { error: 'unavailable' } };
              if (failureMode === 'malformed_200') return { status: 200, body: { ok: true, garbage: true } };
              throw new Error('session_network_failure');
            }
            if (method === 'GET' && path === '/api/v1/projects') {
              await projectsGate.promise;
              return {
                status: 200,
                body: {
                  ok: true, schema: 'synodx-projects-list/2',
                  data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
                },
              };
            }
            if (method === 'GET' && path === '/api/v1/mobile/feed') {
              const pid = init?.query?.project ?? 'proj-a';
              return {
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                  inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
                } satisfies MobileFeedSnapshot,
              };
            }
            return { status: 200, body: { ok: true } };
          });

          const env = createS7MiniEnv(storage, '#/feed');
          try {
            await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
            // Initial connect starts GET /api/v1/remote/session (deferred on sessionGate)
            await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(4); });
            expect(sessionCalls).toBe(1);

            // Newer access_updated arrives while /remote/session is still pending -> starts deferred /projects reconciliation!
            await React.act(async () => {
              mock.emitEvent({
                schema: RPC_SCHEMA, kind: 'event', cursor_id: `c-r801-${failureMode}`, event_type: 'access_updated', state_revision: '2',
                payload: { role: 'operator', allowed_projects: ['proj-a'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
              });
              await flushMicrotasks(4);
            });
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

            // Delayed /remote/session now fails (503 / malformed 200 / reject) -> MUST NOT cancel /projects or clear latch!
            await React.act(async () => {
              sessionGate.resolve();
              await flushMicrotasks(6);
            });
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

            // Now /projects resolves -> MUST NOT have been cancelled; final <option>s equal ['proj-a']!
            await React.act(async () => {
              projectsGate.resolve();
              await flushMicrotasks(8);
            });
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
            expect(findOptionValues(env.container)).toEqual(['proj-a']);
          } finally {
            sessionGate.resolve();
            projectsGate.resolve();
            await env.dispose();
          }
        }
      });

      it('R9-01: reconnect /remote/session failing (503, malformed 200, rejected Promise) NEVER clears an independently pending access_updated /projects reconciliation', async () => {
        for (const failureMode of ['http_503', 'malformed_200', 'rejected_promise'] as const) {
          const { storage } = await seedS7Storage();
          let sessionCalls = 0;
          let holdProjects = false;
          const projectsGate = deferred<void>();
          const mock = createS7RemoteTransport(async (method, path, init) => {
            if (method === 'GET' && path === REMOTE_SESSION_PATH) {
              sessionCalls += 1;
              if (sessionCalls === 1) {
                return {
                  status: 200,
                  body: {
                    ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                    allowed_projects: ['proj-a'], key_epoch: 1, host_key_epoch: 1,
                    access_revision: 1, ticket_renewal_enabled: false,
                  } satisfies RemoteSessionInfoResponse,
                };
              }
              if (failureMode === 'http_503') return { status: 503, body: { error: 'unavailable' } };
              if (failureMode === 'malformed_200') return { status: 200, body: { ok: true, garbage: true } };
              throw new Error('reconnect_session_network_error');
            }
            if (method === 'GET' && path === '/api/v1/projects') {
              if (holdProjects) {
                holdProjects = false;
                await projectsGate.promise;
              }
              return {
                status: 200,
                body: {
                  ok: true, schema: 'synodx-projects-list/2',
                  data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }, { project_id: 'proj-b' }] },
                },
              };
            }
            if (method === 'GET' && path === '/api/v1/mobile/feed') {
              const pid = init?.query?.project ?? 'proj-a';
              return {
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                  inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
                } satisfies MobileFeedSnapshot,
              };
            }
            return { status: 200, body: { ok: true } };
          });

          const env = createS7MiniEnv(storage, '#/feed');
          try {
            await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
            await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
            expect(sessionCalls).toBe(1);
            expect(findOptionValues(env.container)).toEqual(['proj-a']);

            // Receive access_updated expanding to [proj-a, proj-b] and defer /projects
            holdProjects = true;
            await React.act(async () => {
              mock.emitEvent({
                schema: RPC_SCHEMA, kind: 'event', cursor_id: `c-r901-${failureMode}`, event_type: 'access_updated', state_revision: '2',
                payload: { role: 'operator', allowed_projects: ['proj-a', 'proj-b'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
              });
              await flushMicrotasks(4);
            });
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

            // Emit HOST_OFFLINE -> ONLINE triggering reconnect /remote/session which fails while /projects is still pending!
            await React.act(async () => {
              mock.emitStatus(HOST_OFFLINE);
              await flushMicrotasks(4);
              mock.emitStatus(ONLINE);
              await flushMicrotasks(6);
            });
            expect(sessionCalls).toBe(2);
            // Unowned /remote/session failure MUST NOT clear projectsReconciling!
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

            // Release deferred /projects -> expected options restore cleanly!
            await React.act(async () => {
              projectsGate.resolve();
              await flushMicrotasks(8);
            });
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
            expect(findOptionValues(env.container)).toEqual(['proj-a', 'proj-b']);
          } finally {
            projectsGate.resolve();
            await env.dispose();
          }
        }
      });

      it('R9-02: abandoned deferred /projects completion (both 200 resolve and reject) after same-host project navigation settles to actionable empty-intersection recovery UI', async () => {
        for (const outcome of ['resolve_200', 'reject_error'] as const) {
          const { storage } = await seedS7Storage();
          let holdProjects = false;
          const projectsGate = deferred<void>();
          const mock = createS7RemoteTransport(async (method, path, init) => {
            if (method === 'GET' && path === REMOTE_SESSION_PATH) {
              return {
                status: 200,
                body: {
                  ok: true, host_id: 'host-s7', device_id: 'dev-s7', role: 'operator',
                  allowed_projects: ['proj-a'], key_epoch: 1, host_key_epoch: 1,
                  access_revision: 1, ticket_renewal_enabled: false,
                } satisfies RemoteSessionInfoResponse,
              };
            }
            if (method === 'GET' && path === '/api/v1/projects') {
              if (holdProjects) {
                holdProjects = false;
                await projectsGate.promise;
                if (outcome === 'reject_error') throw new Error('projects_abandoned_network_error');
              }
              return {
                status: 200,
                body: {
                  ok: true, schema: 'synodx-projects-list/2',
                  data: { active_project_id: 'proj-a', projects: [{ project_id: 'proj-a' }] },
                },
              };
            }
            if (method === 'GET' && path === '/api/v1/mobile/feed') {
              const pid = init?.query?.project ?? 'proj-a';
              return {
                status: 200,
                body: {
                  schema: MOBILE_FEED_SCHEMA, host_id: 'host-s7', project_id: pid, dispatch_state: 'idle',
                  inbox_revision: 1, pending_approvals: [], active_tasks: [], latest_cursor: '1',
                } satisfies MobileFeedSnapshot,
              };
            }
            return { status: 200, body: { ok: true } };
          });

          const env = createS7MiniEnv(storage, '#/hosts/host-s7/projects/proj-a/feed');
          try {
            await env.render({ leaderLocks: null, transportFactory: () => mock.transport });
            await React.act(async () => { mock.emitStatus(ONLINE); await flushMicrotasks(6); });
            expect(findOptionValues(env.container)).toEqual(['proj-a']);

            // Start deferred /projects via access_updated
            holdProjects = true;
            await React.act(async () => {
              mock.emitEvent({
                schema: RPC_SCHEMA, kind: 'event', cursor_id: `c-r902-${outcome}`, event_type: 'access_updated', state_revision: '2',
                payload: { role: 'operator', allowed_projects: ['proj-a'], access_revision: 2, host_key_epoch: 1 } satisfies AccessUpdatedEventPayload,
              });
              await flushMicrotasks(4);
            });
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBe('true');

            // Perform same-host project navigation advancing transport generation while /projects is pending!
            await React.act(async () => {
              env.setHash('#/hosts/host-s7/projects/proj-b/feed');
              await flushMicrotasks(6);
            });

            // Complete deferred /projects (200 or rejected) -> MUST settle projectsReconciling to null and expose empty-intersection recovery UI!
            await React.act(async () => {
              projectsGate.resolve();
              await flushMicrotasks(8);
            });
            expect(findFirstAttr(env.container, 'data-projects-reconciling')).toBeNull();
            expect(findFirstAttr(env.container, 'data-empty-intersection')).toBe('true');
            expect(env.findButtons('重新拉取项目列表').length).toBeGreaterThan(0);
          } finally {
            projectsGate.resolve();
            await env.dispose();
          }
        }
      });
    });
  });
});
