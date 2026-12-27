import { describe, expect, it } from 'vitest';
import type { MobileApprovalItem } from '@synodx/protocol';
import { buildVoiceTranscribePayload } from './lib/voicePayload.js';
import {
  buildApprovalRequest,
  createAutoRefreshTracker,
  createProfileGenerationGuard,
  evaluateAutoRefresh,
  runGuardedFeedRefresh,
  type ConnectionStatus,
} from './lib/feedState.js';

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
