import { describe, expect, it, vi } from 'vitest';
import {
  assertUsableX25519PublicKey,
  assertValidRelayWsUrl,
  authorizeRpcRequest,
  buildPairingUrl,
  buildWeComMessageBody,
  buildWeComTaskId,
  channelWatermarkKey,
  classifyRpcRoute,
  decodeRelayTicketPayloadUnsafe,
  decodeWeComActionKey,
  deriveE2eeSession,
  E2eeSecurityError,
  encodePairingFragment,
  encodeWeComActionKey,
  generateX25519KeyPair,
  isProjectAllowed,
  isSafeHostId,
  isSafeProjectScopeId,
  isSafeTargetId,
  isValidWeComTaskId,
  MAX_ALLOWED_PROJECTS,
  MAX_DEEP_LINK_FRAGMENT_LENGTH,
  MAX_PAIRING_INPUT_LENGTH,
  MAX_WECOM_ACTION_KEY_BYTES,
  MAX_WECOM_CALLBACK_RAW_BODY_BYTES,
  MAX_WECOM_CALLBACK_RESPONSE_BODY_BYTES,
  MAX_WECOM_CALLBACK_REMAINING_MS,
  mintRelayTicket,
  normalizeAllowedProjects,
  PAIRING_BUNDLE_SCHEMA,
  parsePairingInput,
  PATH_OR_SECRET_TEST_RE,
  projectExternalNotifySummary,
  PROTOCOL_COMPAT_MATRIX,
  REMOTE_ALLOWED_RPC_ROUTES,
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  SAFE_HOST_ID_RE,
  SAFE_PROJECT_ID_RE,
  SAFE_TARGET_ID_RE,
  sanitizeNotifySummary,
  signHostRotationProof,
  toBase64,
  toBase64Url,
  utf8Encode,
  validatePairingBundle,
  verifyHostRotationProof,
  verifyRelayTicket,
  verifyRelayTicketWithMeta,
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  WECOM_TASK_ID_RE,
  type AccessUpdatedEventPayload,
  type MobileFeedSnapshot,
  type NotifySummary,
  type PairingBundleV1,
  type ProtocolCompatMatrix,
  type RelayControlFrame,
  type RemoteSessionInfoResponse,
  type RemoteTicketRenewRequest,
  type RemoteTicketRenewResponse,
  type RevokeChannelReason,
  type WeComActionKeyPayload,
  type WeComEgressPayload,
  type WebPushLockscreenPayload,
} from './index.js';

describe('@synodx/protocol E2EE', () => {
  it('performs X25519 + HKDF + AES-256-GCM bidirectional exchange and rejects replay/tamper', async () => {
    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const hostSession = await deriveE2eeSession({
      hostId: 'host-1',
      channelId: 'dev-1',
      role: 'host',
      localPrivateKeyPkcs8: hostKeys.privateKeyPkcs8,
      peerPublicKey: clientKeys.publicKey,
    });
    const clientSession = await deriveE2eeSession({
      hostId: 'host-1',
      channelId: 'dev-1',
      role: 'client',
      localPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      peerPublicKey: hostKeys.publicKey,
    });

    const frame1 = await clientSession.seal({ kind: 'req', req_id: 'r1', path: '/api/v1/mobile/feed' });
    const opened1 = await hostSession.open<{ req_id: string; path: string }>(frame1);
    expect(opened1.req_id).toBe('r1');
    expect(opened1.path).toBe('/api/v1/mobile/feed');

    // Replay must fail closed
    await expect(hostSession.open(frame1)).rejects.toMatchObject({ code: 'e2ee_replay_detected' });

    // Tampered routing metadata (AAD mismatch) must fail closed
    const frame2 = await hostSession.seal({ kind: 'res', req_id: 'r1', status: 200 });
    const tampered = { ...frame2, seq: frame2.seq + 1 };
    await expect(clientSession.open(tampered)).rejects.toBeInstanceOf(E2eeSecurityError);

    // Valid response decrypts cleanly
    const opened2 = await clientSession.open<{ status: number }>(frame2);
    expect(opened2.status).toBe(200);
  });

  it('mints and verifies stateless HMAC relay tickets', async () => {
    const secret = 'super-secret-relay-ticket-key-2026';
    const ticket = await mintRelayTicket(secret, {
      hostId: 'pc-home',
      deviceId: 'dev-abc',
      role: 'owner',
      ttlSec: 300,
      nowSec: 1000,
    });
    const verified = await verifyRelayTicket(secret, ticket, {
      expectedHostId: 'pc-home',
      expectedDeviceId: 'dev-abc',
      nowSec: 1200,
    });
    expect(verified.role).toBe('owner');
    await expect(verifyRelayTicket(secret, ticket, { nowSec: 1301 })).rejects.toThrow('ticket_expired');
    await expect(verifyRelayTicket(secret, ticket, { expectedDeviceId: 'dev-other', nowSec: 1100 })).rejects.toThrow('ticket_device_mismatch');
  });

  it('strictly sanitizes NotifySummary against paths, code blocks, and secrets', () => {
    const clean = sanitizeNotifySummary({
      severity: 'action_required',
      project_id: 'synodx',
      title: '审批 D:\\project\\secret\\app.py',
      summary: 'Token Bearer abc1234567890 and ```const x = 1``` leaked',
      action_kind: 'turn_approval',
      target_id: 'turn-1',
      deep_link_fragment: 'javascript:alert(1)',
    });
    expect(clean.title).not.toContain('D:\\project');
    expect(clean.summary).not.toContain('abc1234567890');
    expect(clean.summary).not.toContain('const x = 1');
    expect(clean.deep_link_fragment).toBe('#/feed');
  });
});

describe('@synodx/protocol RFC 4648 standard Base64', () => {
  it('emits +, /, and = padding without URL-safe substitutions', () => {
    const withSlashAndPadding = new Uint8Array([0xfb, 0xff, 0xfe, 0xfe, 0x01]);
    const encoded = toBase64(withSlashAndPadding);
    expect(encoded).toBe('+//+/gE=');
    expect(encoded).toContain('+');
    expect(encoded).toContain('/');
    expect(encoded).toContain('=');
    expect(encoded).not.toMatch(/[-_]/);

    const withDoublePadding = toBase64(new Uint8Array([0xfb, 0xff, 0xfe, 0x01]));
    expect(withDoublePadding).toBe('+//+AQ==');
    expect(withDoublePadding).not.toMatch(/[-_]/);

    expect(toBase64(new Uint8Array())).toBe('');
    for (const bytes of [
      new Uint8Array([0x00]),
      new Uint8Array([0x00, 0x00]),
      withSlashAndPadding,
      new Uint8Array([0xfb, 0xff, 0xfe, 0x01]),
    ]) {
      const out = toBase64(bytes);
      expect(out).toMatch(/^[A-Za-z0-9+/]*={0,2}$/);
      expect(atob(out).length).toBe(bytes.length);
    }
  });
});

async function makeKeyPairSet() {
  const hostKeys = await generateX25519KeyPair();
  const clientKeys = await generateX25519KeyPair();
  const paramsFor = (
    role: 'host' | 'client',
    extra: { initialSendSeq?: number; initialLastRecvSeq?: number } = {},
  ) => ({
    hostId: 'host-1',
    channelId: 'dev-1',
    role,
    localPrivateKeyPkcs8: role === 'host' ? hostKeys.privateKeyPkcs8 : clientKeys.privateKeyPkcs8,
    peerPublicKey: role === 'host' ? clientKeys.publicKey : hostKeys.publicKey,
    ...extra,
  });
  return { hostKeys, clientKeys, paramsFor };
}

describe('@synodx/protocol E2EE watermarks & X25519 validation', () => {
  it('continues send/recv sequence monotonically across simulated reload and keeps replay protection', async () => {
    const { paramsFor } = await makeKeyPairSet();
    const hostA = await deriveE2eeSession(paramsFor('host'));
    const clientA = await deriveE2eeSession(paramsFor('client'));

    const f1 = await clientA.seal({ n: 1 });
    await hostA.open(f1);
    const f2 = await hostA.seal({ n: 2 });
    await clientA.open(f2);
    const f3 = await clientA.seal({ n: 3 });
    await hostA.open(f3);

    expect(hostA.currentSendSeq).toBe(1);
    expect(hostA.currentLastRecvSeq).toBe(2);
    expect(clientA.currentSendSeq).toBe(2);
    expect(clientA.currentLastRecvSeq).toBe(1);

    const hostB = await deriveE2eeSession(
      paramsFor('host', { initialSendSeq: hostA.currentSendSeq, initialLastRecvSeq: hostA.currentLastRecvSeq }),
    );
    const clientB = await deriveE2eeSession(
      paramsFor('client', { initialSendSeq: clientA.currentSendSeq, initialLastRecvSeq: clientA.currentLastRecvSeq }),
    );
    expect(hostB.currentSendSeq).toBe(1);
    expect(hostB.currentLastRecvSeq).toBe(2);
    expect(clientB.currentSendSeq).toBe(2);
    expect(clientB.currentLastRecvSeq).toBe(1);

    const f4 = await hostB.seal({ n: 4 });
    expect(f4.seq).toBe(2);
    expect((await clientB.open<{ n: number }>(f4)).n).toBe(4);
    await expect(clientB.open(f4)).rejects.toMatchObject({ code: 'e2ee_replay_detected' });
    await expect(hostB.open(f3)).rejects.toMatchObject({ code: 'e2ee_replay_detected' });
  });

  it('rejects negative, fractional, NaN, and unsafe initial watermarks', async () => {
    const { paramsFor } = await makeKeyPairSet();
    for (const bad of [-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
      await expect(deriveE2eeSession(paramsFor('host', { initialSendSeq: bad }))).rejects.toMatchObject({
        code: 'invalid_channel_params',
      });
      await expect(deriveE2eeSession(paramsFor('client', { initialLastRecvSeq: bad }))).rejects.toMatchObject({
        code: 'invalid_channel_params',
      });
    }
    const zero = await deriveE2eeSession(paramsFor('host', { initialSendSeq: 0, initialLastRecvSeq: 0 }));
    expect(zero.currentSendSeq).toBe(0);
    expect(zero.currentLastRecvSeq).toBe(0);
  });

  it('syncWatermarks raises only provided watermarks and never decreases them', async () => {
    const { paramsFor } = await makeKeyPairSet();
    const session = await deriveE2eeSession(paramsFor('host'));

    session.syncWatermarks(undefined, 5);
    expect(session.currentSendSeq).toBe(0);
    expect(session.currentLastRecvSeq).toBe(5);

    session.syncWatermarks(3, undefined);
    expect(session.currentSendSeq).toBe(3);
    expect(session.currentLastRecvSeq).toBe(5);

    session.syncWatermarks(1, 2);
    expect(session.currentSendSeq).toBe(3);
    expect(session.currentLastRecvSeq).toBe(5);

    session.syncWatermarks(10, 20);
    expect(session.currentSendSeq).toBe(10);
    expect(session.currentLastRecvSeq).toBe(20);

    for (const bad of [-1, 0.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() => session.syncWatermarks(bad)).toThrowError(E2eeSecurityError);
      expect(() => session.syncWatermarks(bad)).toThrow('invalid_channel_params');
      expect(() => session.syncWatermarks(undefined, bad)).toThrowError(E2eeSecurityError);
      expect(() => session.syncWatermarks(undefined, bad)).toThrow('invalid_channel_params');
    }
    expect(session.currentSendSeq).toBe(10);
    expect(session.currentLastRecvSeq).toBe(20);
  });

  it('channelWatermarkKey distinguishes hostPublicKey, clientPublicKey, and keyEpoch', () => {
    const base = {
      hostId: 'host-1',
      hostPublicKey: 'host-pub-1',
      deviceId: 'dev-1',
      clientPublicKey: 'client-pub-1',
      keyEpoch: 1,
    };
    const key = channelWatermarkKey(base);
    expect(key).toBe('host-1:host-pub-1:dev-1:client-pub-1:1');
    expect(channelWatermarkKey(base)).toBe(key);
    expect(channelWatermarkKey({ ...base, hostPublicKey: 'host-pub-2' })).not.toBe(key);
    expect(channelWatermarkKey({ ...base, clientPublicKey: 'client-pub-2' })).not.toBe(key);
    expect(channelWatermarkKey({ ...base, keyEpoch: 2 })).not.toBe(key);
  });

  it('assertUsableX25519PublicKey accepts valid keys and rejects low-order/all-zero and wrong-length keys', async () => {
    const { hostKeys, clientKeys } = await makeKeyPairSet();
    await expect(assertUsableX25519PublicKey(hostKeys.privateKeyPkcs8, clientKeys.publicKey)).resolves.toBeUndefined();

    const allZero32 = 'A'.repeat(43);
    await expect(assertUsableX25519PublicKey(hostKeys.privateKeyPkcs8, allZero32)).rejects.toMatchObject({
      name: 'E2eeSecurityError',
      code: 'invalid_channel_key',
    });
    await expect(assertUsableX25519PublicKey(hostKeys.privateKeyPkcs8, toBase64Url(new Uint8Array(16)))).rejects.toMatchObject({
      name: 'E2eeSecurityError',
      code: 'invalid_channel_key',
    });
  });
});

function makeBundle(overrides: Partial<PairingBundleV1> = {}): PairingBundleV1 {
  return {
    schema: PAIRING_BUNDLE_SCHEMA,
    v: 1,
    mode: 'relay_e2ee',
    host_id: 'host-1',
    device_id: 'dev-1',
    key_epoch: 1,
    relay_ws_url: 'wss://relay.example/ws',
    host_pubkey: toBase64Url(new Uint8Array(32).fill(7)),
    relay_ticket: 'abc123.XYZ_-9',
    ...overrides,
  };
}

describe('@synodx/protocol fragment-only pairing bundle', () => {
  it('assertValidRelayWsUrl accepts ws/wss URLs and rejects unsafe forms', () => {
    expect(assertValidRelayWsUrl('ws://127.0.0.1:8787/ws')).toBe('ws://127.0.0.1:8787/ws');
    expect(assertValidRelayWsUrl('wss://relay.example/ws?tag=a%23b')).toBe('wss://relay.example/ws?tag=a%23b');
    for (const bad of [
      'http://relay.example/ws',
      'https://relay.example/ws',
      'wss://user:pass@relay.example/ws',
      'wss://relay.example/ws#frag',
      'wss://relay.example/#',
      '',
      '   ',
      'not-a-url',
    ]) {
      expect(() => assertValidRelayWsUrl(bad)).toThrow('invalid_relay_ws_url');
    }
  });

  it('validatePairingBundle is fail-closed and strips unexpected fields', () => {
    const clean = validatePairingBundle({ ...makeBundle(), relay_secret: 'do-not-keep', extra: 1 });
    expect(Object.keys(clean).sort()).toEqual(
      ['schema', 'v', 'mode', 'host_id', 'device_id', 'key_epoch', 'relay_ws_url', 'host_pubkey', 'relay_ticket'].sort(),
    );
    expect('relay_secret' in clean).toBe(false);
    expect(() => validatePairingBundle(null)).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle([])).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), schema: 'wrong' })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), v: 2 })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), mode: 'other' })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), host_id: '../bad' })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), key_epoch: 0 })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), host_pubkey: toBase64Url(new Uint8Array(16)) })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), relay_ticket: 'not-a-ticket' })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...makeBundle(), relay_ws_url: 'https://relay.example/ws' })).toThrow('invalid_relay_ws_url');
  });

  it('round-trips full URL, #pair=..., pair=..., and raw base64url inputs', () => {
    const bundle = makeBundle({ relay_ws_url: 'wss://relay.example/ws?tag=a%23b' });
    const fragment = encodePairingFragment(bundle);
    expect(fragment.startsWith('#pair=')).toBe(true);
    const rawB64 = fragment.slice('#pair='.length);
    const fullUrl = buildPairingUrl('https://h.example/synodx/', bundle);

    for (const input of [fullUrl, fragment, `pair=${rawB64}`, rawB64]) {
      expect(parsePairingInput(input)).toEqual({ ok: true, bundle });
    }
  });

  it('buildPairingUrl normalizes dev HTTP and trailing slashes without double slashes', () => {
    const bundle = makeBundle();
    const devUrl = buildPairingUrl('http://127.0.0.1:4173/', bundle);
    expect(devUrl.startsWith('http://127.0.0.1:4173/#pair=')).toBe(true);
    expect(devUrl).not.toContain('//#pair=');
    expect(parsePairingInput(devUrl)).toEqual({ ok: true, bundle });

    const prodUrl = buildPairingUrl('https://h.example/synodx/', bundle);
    expect(prodUrl.startsWith('https://h.example/synodx/#pair=')).toBe(true);
    expect(prodUrl).not.toContain('//synodx//#pair=');
    expect(prodUrl).not.toContain('/#pair=//');
  });

  it('buildPairingUrl rejects unsafe base URLs', () => {
    for (const bad of ['javascript:alert(1)', 'ws://h.example/', 'file:///tmp/x', 'https://u:p@h.example/']) {
      expect(() => buildPairingUrl(bad, makeBundle())).toThrow('invalid_pwa_base_url');
    }
  });

  it('enforces the 8192-character boundary for fragments, full URLs, and inputs', () => {
    const hugeUrl = 'wss://relay.example/ws?tag=' + 'a'.repeat(9000);
    expect(() => encodePairingFragment(makeBundle({ relay_ws_url: hugeUrl }))).toThrow('pairing_payload_too_large');

    const base = 'https://h.example/synodx/';
    let pad = 5000;
    const urlFor = (n: number) => 'wss://relay.example/ws?tag=' + 'a'.repeat(n);
    while (encodePairingFragment(makeBundle({ relay_ws_url: urlFor(pad) })).length <= MAX_PAIRING_INPUT_LENGTH - base.length) {
      pad += 1;
    }
    const boundaryUrl = urlFor(pad);
    expect(encodePairingFragment(makeBundle({ relay_ws_url: boundaryUrl })).length).toBeLessThanOrEqual(MAX_PAIRING_INPUT_LENGTH);
    expect(() => buildPairingUrl(base, makeBundle({ relay_ws_url: boundaryUrl }))).toThrow('pairing_payload_too_large');

    expect(parsePairingInput('x'.repeat(MAX_PAIRING_INPUT_LENGTH + 1))).toEqual({
      ok: false,
      error: 'pairing_input_too_large',
    });
  });

  it('parsePairingInput fails closed on malformed and invalid bundles', () => {
    expect(parsePairingInput('')).toEqual({ ok: false, error: 'pairing_input_empty' });
    expect(parsePairingInput('   ')).toEqual({ ok: false, error: 'pairing_input_empty' });
    expect(parsePairingInput('!!!not-base64url!!!').ok).toBe(false);
    expect(parsePairingInput(toBase64Url(utf8Encode('{bad json'))).ok).toBe(false);

    const rawJson = (overrides: Record<string, unknown>) =>
      toBase64Url(utf8Encode(JSON.stringify({ ...makeBundle(), ...overrides })));
    expect(parsePairingInput(rawJson({ schema: 'wrong-schema' })).ok).toBe(false);
    expect(parsePairingInput(rawJson({ key_epoch: 0 })).ok).toBe(false);
    expect(parsePairingInput(rawJson({ host_pubkey: toBase64Url(new Uint8Array(10)) })).ok).toBe(false);
    expect(parsePairingInput(rawJson({ relay_ticket: 'invalid-ticket' })).ok).toBe(false);
  });
});

describe('@synodx/protocol S3 multi-host deep-link sanitization', () => {
  const SECRET = 'sk-secret123456789012345';

  it('keeps project_id required with unknown-project default and redacts sk- tokens and paths', () => {
    expect(sanitizeNotifySummary({}).project_id).toBe('unknown-project');
    expect(sanitizeNotifySummary({ project_id: 123 }).project_id).toBe('unknown-project');
    expect(sanitizeNotifySummary({ project_id: '   ' }).project_id).toBe('unknown-project');

    const clean = sanitizeNotifySummary({
      project_id: `proj ${SECRET} /Users/june/secret.txt`,
      action_kind: 'help_request',
    });
    expect(clean.project_id).toBe('proj [redacted] [redacted]');
    expect(clean.project_id).not.toContain(SECRET);
    expect(clean.project_id).not.toContain('/Users/june/secret.txt');
  });

  it('never oscillates on regex lastIndex across repeated and interleaved valid/secret calls', () => {
    expect(PATH_OR_SECRET_TEST_RE.global).toBe(false);
    for (let i = 0; i < 6; i += 1) {
      expect(isSafeProjectScopeId(SECRET)).toBe(false);
      expect(isSafeProjectScopeId('proj-scope-1')).toBe(true);
      expect(isSafeHostId(SECRET)).toBe(false);
      expect(isSafeHostId('host-1')).toBe(true);
      expect(isSafeTargetId(SECRET)).toBe(false);
      expect(isSafeTargetId('help:17')).toBe(true);

      const clean = sanitizeNotifySummary({
        action_kind: 'help_request',
        host_id: SECRET,
        scope_project_id: SECRET,
        target_id: SECRET,
        expected_revision: 3,
      });
      expect(clean.host_id).toBeUndefined();
      expect(clean.scope_project_id).toBeUndefined();
      expect(clean.target_id).toBe('');
      expect(clean.expected_revision).toBeUndefined();
    }
    // Four+ consecutive secret calls to each guard must all deterministically reject.
    for (let i = 0; i < 5; i += 1) {
      expect(isSafeProjectScopeId(SECRET)).toBe(false);
    }
    for (let i = 0; i < 5; i += 1) {
      expect(isSafeHostId(SECRET)).toBe(false);
    }
    for (let i = 0; i < 5; i += 1) {
      expect(isSafeTargetId(SECRET)).toBe(false);
      expect(sanitizeNotifySummary({ action_kind: 'turn_approval', target_id: SECRET }).target_id).toBe('');
    }
  });

  it('exports stateless identifier/fragment constants and guards', () => {
    expect(SAFE_HOST_ID_RE.test('host-1')).toBe(true);
    expect(SAFE_HOST_ID_RE.test('host:1')).toBe(false);
    expect(SAFE_PROJECT_ID_RE.test('team:proj-1')).toBe(true);
    expect(SAFE_TARGET_ID_RE.test('help:17')).toBe(true);
    expect(MAX_DEEP_LINK_FRAGMENT_LENGTH).toBe(320);
    expect(isSafeHostId(' host-1 ')).toBe(true);
    expect(isSafeProjectScopeId(' proj:1 ')).toBe(true);
    expect(isSafeTargetId(' help:17 ')).toBe(true);
    expect(isSafeHostId('')).toBe(false);
    expect(isSafeHostId('a'.repeat(65))).toBe(false);
    expect(isSafeProjectScopeId('a'.repeat(65))).toBe(false);
    expect(isSafeTargetId('a'.repeat(129))).toBe(false);
  });

  it('preserves valid host_id, scope_project_id, and expected_revision on help_request', () => {
    const clean = sanitizeNotifySummary({
      action_kind: 'help_request',
      project_id: 'synodx',
      host_id: '  pc-home  ',
      scope_project_id: '  org:project-7  ',
      target_id: '  help:17  ',
      expected_revision: 42,
    });
    expect(clean.host_id).toBe('pc-home');
    expect(clean.scope_project_id).toBe('org:project-7');
    expect(clean.target_id).toBe('help:17');
    expect(clean.expected_revision).toBe(42);
  });

  it('omits invalid/secret host_id and scope_project_id', () => {
    const clean = sanitizeNotifySummary({
      action_kind: 'help_request',
      host_id: 'bad/host',
      scope_project_id: 'Bearer abc1234567890',
      target_id: 'help:17',
      expected_revision: 5,
    });
    expect('host_id' in clean).toBe(false);
    expect('scope_project_id' in clean).toBe(false);
    expect(clean.expected_revision).toBe(5);
  });

  it('strips expected_revision on turn_approval, view_only, and invalid numbers', () => {
    for (const action_kind of ['turn_approval', 'view_only'] as const) {
      const clean = sanitizeNotifySummary({
        action_kind,
        target_id: 'help:17',
        expected_revision: 9,
      });
      expect(clean.expected_revision).toBeUndefined();
    }
    for (const bad of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1, '9', null]) {
      const clean = sanitizeNotifySummary({
        action_kind: 'help_request',
        target_id: 'help:17',
        expected_revision: bad,
      });
      expect(clean.expected_revision).toBeUndefined();
    }
    const noTarget = sanitizeNotifySummary({
      action_kind: 'help_request',
      target_id: '',
      expected_revision: 3,
    });
    expect(noTarget.expected_revision).toBeUndefined();
  });

  it('preserves colon target ID identically in target_id and deep_link_fragment', () => {
    const fragment = '#/hosts/pc-home/projects/org:proj/approvals/help:17';
    const clean = sanitizeNotifySummary({
      action_kind: 'help_request',
      host_id: 'pc-home',
      scope_project_id: 'org:proj',
      target_id: 'help:17',
      deep_link_fragment: fragment,
      expected_revision: 2,
    });
    expect(clean.target_id).toBe('help:17');
    expect(clean.deep_link_fragment).toBe(fragment);
    expect(clean.expected_revision).toBe(2);
  });

  it('survives the max-length 64/64/128 multi-host approval route intact', () => {
    const hostId = 'h'.repeat(64);
    const scopeProjectId = 'p'.repeat(64);
    const targetId = 't'.repeat(128);
    const fragment = `#/hosts/${hostId}/projects/${scopeProjectId}/approvals/${targetId}`;
    expect(fragment.length).toBe(285);
    expect(fragment.length).toBeLessThanOrEqual(MAX_DEEP_LINK_FRAGMENT_LENGTH);

    const clean = sanitizeNotifySummary({
      action_kind: 'help_request',
      host_id: hostId,
      scope_project_id: scopeProjectId,
      target_id: targetId,
      deep_link_fragment: fragment,
      expected_revision: 7,
    });
    expect(clean.host_id).toBe(hostId);
    expect(clean.scope_project_id).toBe(scopeProjectId);
    expect(clean.target_id).toBe(targetId);
    expect(clean.deep_link_fragment).toBe(fragment);
    expect(clean.expected_revision).toBe(7);
  });

  it('fails closed on 129-char actionable target_id and secret-like target/fragment', () => {
    const overLimit = sanitizeNotifySummary({
      action_kind: 'help_request',
      target_id: 't'.repeat(129),
      deep_link_fragment: '#/feed',
      expected_revision: 4,
    });
    expect(overLimit.target_id).toBe('');
    expect(overLimit.expected_revision).toBeUndefined();

    const secretTarget = sanitizeNotifySummary({
      action_kind: 'turn_approval',
      target_id: SECRET,
      deep_link_fragment: `#/hosts/pc-home/projects/${SECRET}/approvals/1`,
      expected_revision: 4,
    });
    expect(secretTarget.target_id).toBe('');
    expect(secretTarget.deep_link_fragment).toBe('#/feed');
    expect(secretTarget.expected_revision).toBeUndefined();
  });

  it('rejects .. traversal and oversized deep_link_fragment to #/feed', () => {
    for (const bad of [
      '#/hosts/a/../b/approvals/1',
      '#/hosts/a/%2e%2e/b',
      '#/feed?' + 'a'.repeat(400),
      '#/feed\n#/other',
      'javascript:alert(1)',
      '',
    ]) {
      expect(sanitizeNotifySummary({ deep_link_fragment: bad }).deep_link_fragment).toBe('#/feed');
    }
    expect(sanitizeNotifySummary({ deep_link_fragment: '#/hosts/a/projects/b/approvals/1' }).deep_link_fragment).toBe(
      '#/hosts/a/projects/b/approvals/1',
    );
  });
});

describe('@synodx/protocol S6 shared contract constants', () => {
  it('exports WeCom callback tunnel byte/range constants and WebPush RPC routes', () => {
    expect(MAX_WECOM_CALLBACK_RAW_BODY_BYTES).toBe(32768);
    expect(MAX_WECOM_CALLBACK_RESPONSE_BODY_BYTES).toBe(16384);
    expect(MAX_WECOM_CALLBACK_REMAINING_MS).toBe(4000);
    expect(WEBPUSH_VAPID_KEY_PATH).toBe('/api/v1/remote/webpush/vapid-key');
    expect(WEBPUSH_SUBSCRIBE_PATH).toBe('/api/v1/remote/webpush/subscribe');
    expect(WEBPUSH_UNSUBSCRIBE_PATH).toBe('/api/v1/remote/webpush/unsubscribe');
    expect(MAX_WECOM_ACTION_KEY_BYTES).toBe(320);
  });

  it('type-checks the new RelayControlFrame, MobileFeedSnapshot, and shared egress/payload contracts', () => {
    const callbackReq: RelayControlFrame = {
      type: 'wecom_callback_req',
      callback_id: 'cb-1',
      remaining_ms: 2000,
      method: 'GET',
      query: { msg_signature: 'sig', timestamp: '1', nonce: 'n', echostr: 'echo' },
    };
    const callbackRes: RelayControlFrame = {
      type: 'wecom_callback_res',
      callback_id: 'cb-1',
      status: 200,
      content_type: 'text/plain',
      body: 'echo',
    };
    expect(callbackReq.type).toBe('wecom_callback_req');
    expect(callbackRes.type).toBe('wecom_callback_res');

    const feed: MobileFeedSnapshot = {
      schema: 'synodx-mobile-feed/1',
      host_id: 'pc-home',
      project_id: 'synodx',
      dispatch_state: 'idle',
      inbox_revision: 7,
      pending_approvals: [],
      active_tasks: [],
      latest_cursor: 'c1',
      resolved_help_ids: ['help:101'],
    };
    expect(feed.resolved_help_ids).toEqual(['help:101']);

    const egress: WeComEgressPayload = {
      corp_id: 'corp',
      corp_secret: 'secret',
      agent_id: 1,
      to_user: 'user',
      summary: sanitizeNotifySummary({ project_id: 'synodx' }),
      url: 'https://pwa.example/#/approvals',
      interactive_buttons: true,
      task_id: 'sx_0123456789abcdef',
    };
    const lockscreen: WebPushLockscreenPayload = {
      schema: 'synodx-webpush-msg/1',
      severity: 'action_required',
      action_kind: 'help_request',
      project_id: 'project',
      target_id: 'help:101',
      title: 'SynodX · project',
      summary: '有一项协助请求待处理，请打开控制台查看',
      deep_link_fragment: '#/approvals',
    };
    expect(egress.interactive_buttons).toBe(true);
    expect(lockscreen.schema).toBe('synodx-webpush-msg/1');
  });
});

describe('@synodx/protocol S6 external notification projection', () => {
  const LOCKSCREEN_TEXT: Record<NotifySummary['action_kind'], string> = {
    help_request: '有一项协助请求待处理，请打开控制台查看',
    turn_approval: '有一项操作审批待确认，请打开控制台查看',
    view_only: '有一条状态提醒，请打开控制台查看',
  };

  it('lockscreen_minimal emits fixed localized text and strips user-authored title/summary/prompt/question', () => {
    for (const action_kind of ['help_request', 'turn_approval', 'view_only'] as const) {
      const out = projectExternalNotifySummary(
        {
          severity: 'action_required',
          project_id: 'synodx',
          title: 'RAW_TITLE_SECRET',
          summary: 'RAW_SUMMARY_SECRET',
          prompt: 'RAW_PROMPT_SECRET',
          question: 'RAW_QUESTION_SECRET',
          action_kind,
          target_id: 'help:101',
          deep_link_fragment: '#/approvals',
        },
        'lockscreen_minimal',
      );
      expect(out.title).toBe('SynodX · synodx');
      expect(out.summary).toBe(LOCKSCREEN_TEXT[action_kind]);
      expect(JSON.stringify(out)).not.toContain('RAW_');
      expect(out.severity).toBe('action_required');
      expect(out.action_kind).toBe(action_kind);
    }
  });

  it('lockscreen_minimal rejects free-text or unsafe project_id and falls back to project', () => {
    // Absent/blank/non-string/unsafe and pre-sanitized 'unknown-project' all fall back to 'project'.
    for (const project_id of [undefined, null, 123, '   ', 'unknown-project']) {
      const out = projectExternalNotifySummary({ project_id, action_kind: 'help_request' }, 'lockscreen_minimal');
      expect(out.project_id).toBe('project');
      expect(out.title).toBe('SynodX · project');
    }
    for (const project_id of [
      'free text project',
      'proj /Users/june/secret.txt',
      'Bearer abc1234567890',
      'sk-secret123456789012345',
      'bad|project',
    ]) {
      const out = projectExternalNotifySummary({ project_id, action_kind: 'help_request' }, 'lockscreen_minimal');
      expect(out.project_id).toBe('project');
      expect(out.title).toBe('SynodX · project');
    }
    // An already-sanitized NotifySummary with the 'unknown-project' default also falls back.
    const preSanitized = sanitizeNotifySummary({ action_kind: 'help_request' });
    expect(preSanitized.project_id).toBe('unknown-project');
    const projected = projectExternalNotifySummary(preSanitized, 'lockscreen_minimal');
    expect(projected.project_id).toBe('project');
    expect(projected.title).toBe('SynodX · project');
    const preSanitizedSafe = sanitizeNotifySummary({ project_id: 'synodx', action_kind: 'help_request' });
    expect(projectExternalNotifySummary(preSanitizedSafe, 'lockscreen_minimal').project_id).toBe('synodx');
    // Safe scope_project_id takes precedence, even when project_id is free text.
    const scoped = projectExternalNotifySummary(
      { project_id: 'free text', scope_project_id: 'org:proj:alpha', action_kind: 'help_request' },
      'lockscreen_minimal',
    );
    expect(scoped.project_id).toBe('org:proj:alpha');
    expect(scoped.title).toBe('SynodX · org:proj:alpha');
    expect(scoped.scope_project_id).toBe('org:proj:alpha');
  });

  it('lockscreen_minimal rejects unsafe target_id and keeps safe target_id', () => {
    const unsafe = projectExternalNotifySummary(
      { action_kind: 'help_request', target_id: 'sk-secret123456789012345' },
      'lockscreen_minimal',
    );
    expect(unsafe.target_id).toBe('');
    const tooLong = projectExternalNotifySummary(
      { action_kind: 'help_request', target_id: 't'.repeat(129) },
      'lockscreen_minimal',
    );
    expect(tooLong.target_id).toBe('');
    const safe = projectExternalNotifySummary(
      { action_kind: 'help_request', target_id: '  help:101  ' },
      'lockscreen_minimal',
    );
    expect(safe.target_id).toBe('help:101');
  });

  it('lockscreen_minimal allows only canonical route fragments and otherwise falls back by action_kind', () => {
    for (const deep_link_fragment of ['#/approvals', '#/feed', '#/tasks/1', '#/events/42', '#/approvals/help:101']) {
      const out = projectExternalNotifySummary(
        { action_kind: 'help_request', deep_link_fragment, project_id: 'synodx' },
        'lockscreen_minimal',
      );
      expect(out.deep_link_fragment).toBe(deep_link_fragment);
    }
    const nonCanonical = '#/hosts/pc-home/projects/org:proj/approvals/help:17';
    for (const action_kind of ['help_request', 'turn_approval'] as const) {
      const out = projectExternalNotifySummary({ action_kind, deep_link_fragment: nonCanonical }, 'lockscreen_minimal');
      expect(out.deep_link_fragment).toBe('#/approvals');
    }
    expect(
      projectExternalNotifySummary({ action_kind: 'view_only', deep_link_fragment: nonCanonical }, 'lockscreen_minimal')
        .deep_link_fragment,
    ).toBe('#/feed');
    // Missing fragment is normalized to '#/feed' by sanitizeNotifySummary, which is canonical.
    expect(projectExternalNotifySummary({ action_kind: 'help_request' }, 'lockscreen_minimal').deep_link_fragment).toBe(
      '#/feed',
    );
  });

  it('lockscreen_minimal preserves only safe optional host_id, scope_project_id, and expected_revision', () => {
    const out = projectExternalNotifySummary(
      {
        action_kind: 'help_request',
        project_id: 'synodx',
        host_id: ' pc-home ',
        scope_project_id: ' org:proj:alpha ',
        target_id: 'help:101',
        expected_revision: 9,
      },
      'lockscreen_minimal',
    );
    expect(out.host_id).toBe('pc-home');
    expect(out.scope_project_id).toBe('org:proj:alpha');
    expect(out.expected_revision).toBe(9);

    const stripped = projectExternalNotifySummary(
      {
        action_kind: 'help_request',
        project_id: 'synodx',
        host_id: 'sk-secret123456789012345',
        scope_project_id: 'Bearer abc1234567890',
        target_id: 'help:101',
        expected_revision: 9,
      },
      'lockscreen_minimal',
    );
    expect('host_id' in stripped).toBe(false);
    expect('scope_project_id' in stripped).toBe(false);
    // expected_revision is already valid on sanitized, so it is preserved.
    expect(stripped.expected_revision).toBe(9);
  });

  it('sanitized_card delegates to sanitizeNotifySummary and strips paths, tokens, and code fences', () => {
    const raw = {
      severity: 'action_required',
      project_id: 'synodx',
      title: '审批 D:\\project\\secret\\app.py',
      summary: 'Token Bearer abc1234567890 and ```const x = 1``` leaked',
      action_kind: 'turn_approval',
      target_id: 'turn-1',
      deep_link_fragment: '#/approvals/turn-1',
    };
    const projected = projectExternalNotifySummary(raw, 'sanitized_card');
    expect(projected).toEqual(sanitizeNotifySummary(raw));
    expect(projected.title).not.toContain('D:\\project');
    expect(projected.summary).not.toContain('abc1234567890');
    expect(projected.summary).not.toContain('const x = 1');
  });
});

describe('@synodx/protocol S6 WeCom action-key codec', () => {
  it('round-trips approve and reject with colon-bearing targetId and projectId', () => {
    for (const decision of ['approve', 'reject'] as const) {
      const payload: WeComActionKeyPayload = {
        decision,
        hostId: 'pc-home',
        projectId: 'org:proj:alpha',
        expectedRevision: 7,
        targetId: 'help:101',
      };
      const encoded = encodeWeComActionKey(payload);
      expect(encoded).not.toBeNull();
      expect(encoded!.startsWith(`sx1|${decision === 'approve' ? 'a' : 'r'}|`)).toBe(true);
      expect(encoded!.split('|')).toHaveLength(6);
      expect(encoded!.split('|')[1]).not.toContain(':');
      expect(utf8Encode(encoded!).byteLength).toBeLessThanOrEqual(MAX_WECOM_ACTION_KEY_BYTES);
      expect(decodeWeComActionKey(encoded)).toEqual(payload);
    }
  });

  it('round-trips positive safe integer revisions up to Number.MAX_SAFE_INTEGER', () => {
    const base: WeComActionKeyPayload = {
      decision: 'approve',
      hostId: 'pc-home',
      projectId: 'org:proj:alpha',
      expectedRevision: 7,
      targetId: 'help:101',
    };
    for (const expectedRevision of [999999999999999, 1000000000000000, Number.MAX_SAFE_INTEGER]) {
      const encoded = encodeWeComActionKey({ ...base, expectedRevision });
      expect(encoded).not.toBeNull();
      expect(decodeWeComActionKey(encoded)).toEqual({ ...base, expectedRevision });
    }
    expect(decodeWeComActionKey('sx1|a|pc-home|org:proj:alpha|9007199254740992|help:101')).toBeNull();
  });

  it('rejects invalid decisions, unsafe identifiers, and non-positive/non-integer revisions', () => {
    const base: WeComActionKeyPayload = {
      decision: 'approve',
      hostId: 'pc-home',
      projectId: 'org:proj:alpha',
      expectedRevision: 7,
      targetId: 'help:101',
    };
    expect(encodeWeComActionKey({ ...base, decision: 'maybe' as 'approve' })).toBeNull();
    expect(encodeWeComActionKey({ ...base, hostId: 'bad|host' })).toBeNull();
    expect(encodeWeComActionKey({ ...base, hostId: 'sk-secret123456789012345' })).toBeNull();
    expect(encodeWeComActionKey({ ...base, projectId: 'bad|project' })).toBeNull();
    expect(encodeWeComActionKey({ ...base, targetId: 'bad|target' })).toBeNull();
    expect(encodeWeComActionKey({ ...base, targetId: 'bad target' })).toBeNull();
    for (const expectedRevision of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
      expect(encodeWeComActionKey({ ...base, expectedRevision })).toBeNull();
    }
    expect(encodeWeComActionKey(null as unknown as WeComActionKeyPayload)).toBeNull();
  });

  it('decodeWeComActionKey fails closed on bad prefix, segment count, unsafe chars, revisions, and >320-byte keys', () => {
    const valid = encodeWeComActionKey({
      decision: 'approve',
      hostId: 'pc-home',
      projectId: 'org:proj:alpha',
      expectedRevision: 7,
      targetId: 'help:101',
    })!;
    expect(decodeWeComActionKey(valid)).not.toBeNull();

    for (const bad of [
      '',
      null,
      123,
      valid.replace('sx1', 'sx2'),
      valid.replace('|a|', '|x|'),
      valid.split('|').slice(0, 5).join('|'),
      `${valid}|extra`,
      'sx1|a|bad host|proj|1|help:1',
      'sx1|a|host|../proj|1|help:1',
      'sx1|a|host|proj|1|bad target',
      'sx1|a|host|proj|1|sk-secret123456789012345',
      'sx1|a|host|proj|0|help:1',
      'sx1|a|host|proj|-1|help:1',
      'sx1|a|host|proj|1.5|help:1',
      'sx1|a|host|proj|01|help:1',
      'sx1|a|host|proj|9007199254740992|help:1',
      `sx1|a|host|proj|1|${'t'.repeat(320)}`,
      `${valid}${'x'.repeat(400)}`,
    ]) {
      expect(decodeWeComActionKey(bad)).toBeNull();
    }
  });
});

describe('@synodx/protocol S6 WeCom task_id helpers', () => {
  it('buildWeComTaskId is deterministic with an explicit nonce and always matches WECOM_TASK_ID_RE', () => {
    const args = {
      hostId: 'pc-home',
      projectId: 'org:proj:alpha',
      targetId: 'help:101',
      expectedRevision: 7,
      attemptNonce: 'attempt-1',
    };
    const first = buildWeComTaskId(args);
    expect(first).toBe(buildWeComTaskId(args));
    expect(first).not.toBe(buildWeComTaskId({ ...args, attemptNonce: 'attempt-2' }));
    expect(WECOM_TASK_ID_RE.test(first)).toBe(true);
    expect(isValidWeComTaskId(first)).toBe(true);
    expect(isValidWeComTaskId(buildWeComTaskId({ ...args, attemptNonce: undefined }))).toBe(true);
  });

  it('produces distinct default task_ids within the same millisecond while explicit nonces stay deterministic', () => {
    const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(1700000000000);
    try {
      const args = {
        hostId: 'pc-home',
        projectId: 'org:proj:alpha',
        targetId: 'help:101',
        expectedRevision: 7,
      };
      const first = buildWeComTaskId(args);
      const second = buildWeComTaskId(args);
      expect(first).not.toBe(second);
      expect(isValidWeComTaskId(first)).toBe(true);
      expect(isValidWeComTaskId(second)).toBe(true);
      const explicit = { ...args, attemptNonce: 'retry-1' };
      expect(buildWeComTaskId(explicit)).toBe(buildWeComTaskId(explicit));
    } finally {
      nowSpy.mockRestore();
    }
  });

  it('isValidWeComTaskId rejects unsafe chars, empty values, and >128-char strings', () => {
    for (const good of ['a', 'A_b-9', 'sx_0123456789abcdef', 'a'.repeat(128)]) {
      expect(isValidWeComTaskId(good)).toBe(true);
    }
    for (const bad of ['', 'bad/id', 'bad|id', 'bad id', '中文', 'a'.repeat(129), null, undefined, 42]) {
      expect(isValidWeComTaskId(bad)).toBe(false);
    }
  });
});

describe('@synodx/protocol S6 WeCom message body builder', () => {
  const baseArgs = {
    toUser: 'alice',
    agentId: 1000002,
    url: 'https://pwa.example/#/approvals/help:101',
    summary: {
      severity: 'action_required',
      project_id: 'synodx',
      title: 'Approval title',
      summary: 'Approval summary',
      action_kind: 'help_request',
      target_id: 'help:101',
      host_id: 'pc-home',
      scope_project_id: 'org:proj:alpha',
      expected_revision: 7,
      deep_link_fragment: '#/approvals/help:101',
    } satisfies NotifySummary,
  };

  it('emits interactive template_card with decodable approve/reject keys when eligible', () => {
    const body = buildWeComMessageBody({ ...baseArgs, enableInteractiveButtons: true });
    expect(body.touser).toBe('alice');
    expect(body.agentid).toBe(1000002);
    expect(body.msgtype).toBe('template_card');
    const card = body.template_card as Record<string, unknown>;
    expect(card.card_type).toBe('button_interaction');
    expect(isValidWeComTaskId(card.task_id)).toBe(true);
    expect(card.main_title).toEqual({ title: '[SynodX · synodx] Approval title' });
    expect(card.sub_title_text).toBe('Approval summary');
    expect(card.card_action).toEqual({ type: 1, url: baseArgs.url });
    const buttons = card.button_list as Array<{ text: string; style: number; key: string }>;
    expect(buttons).toHaveLength(2);
    expect(buttons[0]).toMatchObject({ text: '批准', style: 1 });
    expect(buttons[1]).toMatchObject({ text: '打回', style: 3 });
    expect(decodeWeComActionKey(buttons[0]!.key)).toEqual({
      decision: 'approve',
      hostId: 'pc-home',
      projectId: 'org:proj:alpha',
      expectedRevision: 7,
      targetId: 'help:101',
    });
    expect(decodeWeComActionKey(buttons[1]!.key)).toEqual({
      decision: 'reject',
      hostId: 'pc-home',
      projectId: 'org:proj:alpha',
      expectedRevision: 7,
      targetId: 'help:101',
    });

    const explicit = buildWeComMessageBody({ ...baseArgs, enableInteractiveButtons: true, taskId: 'custom_task-1' });
    expect((explicit.template_card as Record<string, unknown>).task_id).toBe('custom_task-1');
  });

  it('falls back to textcard when buttons disabled, action kind ineligible, scope/revision missing, or taskId invalid', () => {
    const fallbackCases = [
      baseArgs,
      { ...baseArgs, enableInteractiveButtons: false },
      { ...baseArgs, enableInteractiveButtons: true, summary: { ...baseArgs.summary, action_kind: 'turn_approval' as const } },
      { ...baseArgs, enableInteractiveButtons: true, summary: { ...baseArgs.summary, action_kind: 'view_only' as const } },
      { ...baseArgs, enableInteractiveButtons: true, summary: { ...baseArgs.summary, host_id: undefined } },
      { ...baseArgs, enableInteractiveButtons: true, summary: { ...baseArgs.summary, scope_project_id: undefined } },
      { ...baseArgs, enableInteractiveButtons: true, summary: { ...baseArgs.summary, expected_revision: undefined } },
      { ...baseArgs, enableInteractiveButtons: true, summary: { ...baseArgs.summary, target_id: '' } },
      { ...baseArgs, enableInteractiveButtons: true, taskId: 'bad/task' },
    ];
    for (const args of fallbackCases) {
      const body = buildWeComMessageBody(args);
      expect(body.msgtype).toBe('textcard');
      expect(body.textcard).toEqual({
        title: '[SynodX · synodx] Approval title',
        description: 'Approval summary',
        url: baseArgs.url,
        btntxt: args.summary.action_kind === 'view_only' ? '查看详情' : '前往审批',
      });
    }
  });

});

describe('@synodx/protocol S7 ticket rollover, metadata & compatibility matrix', () => {
  const secretCurrent = 'current-relay-ticket-secret-2026';
  const secretPrev = 'previous-relay-ticket-secret-2025';

  it('exposes PROTOCOL_COMPAT_MATRIX and S7 route/frame contracts', () => {
    const matrix: ProtocolCompatMatrix = PROTOCOL_COMPAT_MATRIX;
    expect(matrix.protocol_package_version).toBe('0.2.0');
    expect(matrix.pairing_bundle_schema).toBe(PAIRING_BUNDLE_SCHEMA);
    expect(matrix.supported_ticket_versions).toEqual([1]);
    expect(matrix.min_node_major).toBe(22);
    expect(matrix.ws_close_codes).toEqual({
      replaced: 4001,
      revoked: 4003,
      key_rotation_required: 4004,
      shutting_down: 1001,
    });
    expect(REMOTE_TICKET_RENEW_PATH).toBe('/api/v1/remote/ticket/renew');
    expect(REMOTE_SESSION_PATH).toBe('/api/v1/remote/session');

    const reason: RevokeChannelReason = 'key_rotation_required';
    const revokeFrame: RelayControlFrame = {
      type: 'revoke_channel',
      host_id: 'pc-1',
      channel_id: 'dev-1',
      reason,
      up_to_key_epoch: 2,
      reset_id: 'reset-1',
    };
    const ackFrame: RelayControlFrame = {
      type: 'revoke_channel_ack',
      host_id: 'pc-1',
      channel_id: 'dev-1',
      reset_id: 'reset-1',
    };
    const renewReq: RemoteTicketRenewRequest = { requested_ttl_sec: 3600 };
    const renewRes: RemoteTicketRenewResponse = {
      ok: true,
      relay_ticket: 'a.b',
      host_id: 'pc-1',
      device_id: 'dev-1',
      role: 'operator',
      allowed_projects: ['proj-a'],
      key_epoch: 2,
      access_revision: 4,
      expires_at: 2000,
      issued_ttl_sec: 3600,
    };
    const sessionRes: RemoteSessionInfoResponse = {
      ok: true,
      host_id: 'pc-1',
      device_id: 'dev-1',
      role: 'viewer',
      allowed_projects: null,
      key_epoch: 1,
      host_key_epoch: 1,
      access_revision: 1,
      ticket_renewal_enabled: true,
    };
    const accessEvt: AccessUpdatedEventPayload = {
      role: 'operator',
      allowed_projects: ['proj-a'],
      access_revision: 5,
      host_key_epoch: 2,
    };
    expect([
      revokeFrame.type,
      ackFrame.type,
      renewReq.requested_ttl_sec,
      renewRes.host_id,
      renewRes.device_id,
      renewRes.expires_at,
      renewRes.issued_ttl_sec,
      sessionRes.ticket_renewal_enabled,
      accessEvt.access_revision,
    ]).toEqual([
      'revoke_channel',
      'revoke_channel_ack',
      3600,
      'pc-1',
      'dev-1',
      2000,
      3600,
      true,
      5,
    ]);
  });

  it('embeds iat and optional key_epoch and verifies across primary/previous secrets', async () => {
    const tCurrent = await mintRelayTicket(secretCurrent, {
      hostId: 'pc-home',
      deviceId: 'dev-1',
      role: 'operator',
      ttlSec: 600,
      nowSec: 1000,
      keyEpoch: 3,
    });
    const tPrev = await mintRelayTicket(secretPrev, {
      hostId: 'pc-home',
      deviceId: 'dev-1',
      role: 'viewer',
      ttlSec: 600,
      nowSec: 1000,
    });

    const resCurrent = await verifyRelayTicketWithMeta([secretCurrent, secretPrev], tCurrent, {
      expectedHostId: 'pc-home',
      expectedDeviceId: 'dev-1',
      nowSec: 1100,
    });
    expect(resCurrent.matchedSecretIndex).toBe(0);
    expect(resCurrent.payload).toEqual({
      v: 1,
      host_id: 'pc-home',
      device_id: 'dev-1',
      role: 'operator',
      iat: 1000,
      exp: 1600,
      key_epoch: 3,
    });

    const resPrev = await verifyRelayTicketWithMeta([secretCurrent, secretPrev], tPrev, { nowSec: 1100 });
    expect(resPrev.matchedSecretIndex).toBe(1);
    expect(resPrev.payload.iat).toBe(1000);
    expect(resPrev.payload.key_epoch).toBeUndefined();

    const single = await verifyRelayTicket([secretCurrent, secretPrev], tPrev, { nowSec: 1100 });
    expect(single.role).toBe('viewer');

    await expect(verifyRelayTicketWithMeta(['another-unused-secret-2026'], tCurrent, { nowSec: 1100 })).rejects.toThrow('invalid_ticket_signature');
    await expect(verifyRelayTicketWithMeta([], tCurrent, { nowSec: 1100 })).rejects.toThrow('relay_ticket_secret_too_short');
    await expect(verifyRelayTicketWithMeta([secretCurrent, 'short'], tCurrent, { nowSec: 1100 })).rejects.toThrow('relay_ticket_secret_too_short');
    await expect(mintRelayTicket(secretCurrent, { hostId: 'h', deviceId: 'd', role: 'owner', keyEpoch: 0 })).rejects.toThrow('invalid_ticket_params');
    await expect(mintRelayTicket(secretCurrent, { hostId: 'h', deviceId: 'd', role: 'owner', ttlSec: 0 })).rejects.toThrow('invalid_ticket_params');
    await expect(mintRelayTicket(secretCurrent, { hostId: 'h', deviceId: 'd', role: 'owner', nowSec: Number.MAX_SAFE_INTEGER, ttlSec: 1 })).rejects.toThrow('invalid_ticket_params');
    await expect(mintRelayTicket(secretCurrent, { hostId: 'h', deviceId: 'd', role: 'owner', nowSec: Number.MAX_SAFE_INTEGER - 10, ttlSec: 11 })).rejects.toThrow('invalid_ticket_params');
  });

  it('keeps legacy v1 tickets without iat/key_epoch valid and rejects malformed iat/key_epoch claims', async () => {
    const signRaw = async (secret: string, obj: Record<string, unknown>): Promise<string> => {
      const body = toBase64Url(utf8Encode(JSON.stringify(obj)));
      const secretBuf = new Uint8Array(utf8Encode(secret)).buffer;
      const bodyBuf = new Uint8Array(utf8Encode(body)).buffer;
      const key = await globalThis.crypto.subtle.importKey('raw', secretBuf, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const sig = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, bodyBuf));
      return `${body}.${toBase64Url(sig)}`;
    };

    const legacy = await signRaw(secretCurrent, { v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', exp: 2000 });
    const verifiedLegacy = await verifyRelayTicketWithMeta(secretCurrent, legacy, { nowSec: 1500 });
    expect(verifiedLegacy.matchedSecretIndex).toBe(0);
    expect(verifiedLegacy.payload).toEqual({ v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', exp: 2000 });

    const badIat = await signRaw(secretCurrent, { v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', iat: 2000, exp: 2000 });
    const badEpoch = await signRaw(secretCurrent, { v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', exp: 2000, key_epoch: 0 });
    await expect(verifyRelayTicket(secretCurrent, badIat, { nowSec: 1500 })).rejects.toThrow('invalid_ticket_payload');
    await expect(verifyRelayTicket(secretCurrent, badEpoch, { nowSec: 1500 })).rejects.toThrow('invalid_ticket_payload');

    expect(decodeRelayTicketPayloadUnsafe(legacy)).toEqual({ v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', exp: 2000 });
    expect(decodeRelayTicketPayloadUnsafe(badIat)).toBeNull();
    expect(decodeRelayTicketPayloadUnsafe(badEpoch)).toBeNull();
    expect(decodeRelayTicketPayloadUnsafe('not-a-ticket')).toBeNull();
    expect(decodeRelayTicketPayloadUnsafe('a.b.c')).toBeNull();
  });
});

describe('@synodx/protocol S7 host rotation proof & pairing continuity', () => {
  it('signs and verifies host rotation proof with URL normalization and rejects any tampering', async () => {
    const prevHost = await generateX25519KeyPair();
    const nextHost = await generateX25519KeyPair();
    const client = await generateX25519KeyPair();
    const wrongClient = await generateX25519KeyPair();

    const proof = await signHostRotationProof({
      previousHostPrivateKeyPkcs8: prevHost.privateKeyPkcs8,
      clientPublicKey: client.publicKey,
      hostId: 'pc-home',
      deviceId: 'dev-1',
      previousHostPubkey: prevHost.publicKey,
      nextHostPubkey: nextHost.publicKey,
      nextHostKeyEpoch: 2,
      nextDeviceKeyEpoch: 2,
      relayWsUrl: '  wss://relay.example.com/ws  ',
    });

    const bundle: PairingBundleV1 = validatePairingBundle({
      schema: PAIRING_BUNDLE_SCHEMA,
      v: 1,
      mode: 'relay_e2ee',
      host_id: 'pc-home',
      device_id: 'dev-1',
      key_epoch: 2,
      host_key_epoch: 2,
      relay_ws_url: 'wss://relay.example.com/ws',
      host_pubkey: nextHost.publicKey,
      previous_host_pubkey: prevHost.publicKey,
      rotation_proof: proof,
      relay_ticket: 'abc.def',
    });

    expect(await verifyHostRotationProof({
      clientPrivateKeyPkcs8: client.privateKeyPkcs8,
      previousHostPubkey: prevHost.publicKey,
      bundle,
    })).toBe(true);

    // Wrong client private key or wrong pinned previous host pubkey must fail closed.
    expect(await verifyHostRotationProof({
      clientPrivateKeyPkcs8: wrongClient.privateKeyPkcs8,
      previousHostPubkey: prevHost.publicKey,
      bundle,
    })).toBe(false);
    expect(await verifyHostRotationProof({
      clientPrivateKeyPkcs8: client.privateKeyPkcs8,
      previousHostPubkey: nextHost.publicKey,
      bundle,
    })).toBe(false);

    // Any tampered field in the bundle must fail verification.
    const tamperedCases: PairingBundleV1[] = [
      { ...bundle, host_id: 'pc-other' },
      { ...bundle, device_id: 'dev-2' },
      { ...bundle, key_epoch: 3 },
      { ...bundle, host_key_epoch: 3 },
      { ...bundle, relay_ws_url: 'wss://relay.example.com/ws2' },
      { ...bundle, host_pubkey: wrongClient.publicKey },
      { ...bundle, rotation_proof: undefined },
    ];
    for (const bad of tamperedCases) {
      expect(await verifyHostRotationProof({
        clientPrivateKeyPkcs8: client.privateKeyPkcs8,
        previousHostPubkey: prevHost.publicKey,
        bundle: bad,
      })).toBe(false);
    }

    // Continuity validation rejects malformed or incomplete rotation metadata.
    expect(() => validatePairingBundle({ ...bundle, previous_host_pubkey: nextHost.publicKey })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...bundle, host_key_epoch: 1 })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...bundle, previous_host_pubkey: undefined })).toThrow('invalid_pairing_bundle');
    expect(() => validatePairingBundle({ ...bundle, host_key_epoch: 0, previous_host_pubkey: undefined, rotation_proof: undefined })).toThrow('invalid_pairing_bundle');

    await expect(signHostRotationProof({
      previousHostPrivateKeyPkcs8: prevHost.privateKeyPkcs8,
      clientPublicKey: client.publicKey,
      hostId: 'pc-home',
      deviceId: 'dev-1',
      previousHostPubkey: prevHost.publicKey,
      nextHostPubkey: prevHost.publicKey,
      nextHostKeyEpoch: 2,
      nextDeviceKeyEpoch: 2,
      relayWsUrl: 'wss://relay.example.com/ws',
    })).rejects.toThrow('invalid_rotation_proof_params');

    await expect(signHostRotationProof({
      previousHostPrivateKeyPkcs8: prevHost.privateKeyPkcs8,
      clientPublicKey: client.publicKey,
      hostId: 'pc-home',
      deviceId: 'dev-1',
      previousHostPubkey: prevHost.publicKey,
      nextHostPubkey: nextHost.publicKey,
      nextHostKeyEpoch: 1,
      nextDeviceKeyEpoch: 2,
      relayWsUrl: 'wss://relay.example.com/ws',
    })).rejects.toThrow('invalid_rotation_proof_params');
  });
});

describe('@synodx/protocol S7 RBAC & strict deny-by-default RPC authorization', () => {
  it('normalizes and checks allowed_projects fail-closed', () => {
    expect(normalizeAllowedProjects(undefined)).toBeUndefined();
    expect(normalizeAllowedProjects(null)).toBeUndefined();
    expect(normalizeAllowedProjects([' proj-b ', 'proj-a', 'proj-b'])).toEqual(['proj-a', 'proj-b']);
    expect(() => normalizeAllowedProjects([])).toThrow('invalid_allowed_projects');
    expect(() => normalizeAllowedProjects('proj-a')).toThrow('invalid_allowed_projects');
    expect(() => normalizeAllowedProjects(['../escape'])).toThrow('invalid_allowed_projects');
    expect(() => normalizeAllowedProjects(['sk-secret1234567890'])).toThrow('invalid_allowed_projects');
    expect(() => normalizeAllowedProjects(Array.from({ length: MAX_ALLOWED_PROJECTS + 1 }, (_, i) => `p${i}`))).toThrow('invalid_allowed_projects');

    expect(isProjectAllowed('proj-a', undefined)).toBe(true);
    expect(isProjectAllowed(undefined, null)).toBe(true);
    expect(isProjectAllowed('proj-a', [])).toBe(false);
    expect(isProjectAllowed(' proj-a ', ['proj-a', 'proj-b'])).toBe(true);
    expect(isProjectAllowed('proj-c', ['proj-a', 'proj-b'])).toBe(false);
    expect(isProjectAllowed('', ['proj-a'])).toBe(false);
    expect(isProjectAllowed(undefined, ['proj-a'])).toBe(false);
  });

  it('classifies all 17 allowed routes and denies all other method/path combinations by default', () => {
    expect(REMOTE_ALLOWED_RPC_ROUTES).toHaveLength(17);
    for (const spec of REMOTE_ALLOWED_RPC_ROUTES) {
      expect(classifyRpcRoute(spec.method, spec.path)).toBe(spec.kind);
    }
    for (const [method, path] of [
      ['DELETE', '/api/v1/projects'],
      ['POST', '/api/v1/projects'],
      ['GET', '/api/v1/intents'],
      ['GET', '/api/v1/admin/secrets'],
      ['POST', '/api/v1/unknown'],
    ] as const) {
      expect(classifyRpcRoute(method, path)).toBe('unknown');
      expect(authorizeRpcRequest('owner', undefined, { method: method as 'GET' | 'POST', path })).toEqual({
        allowed: false,
        status: 403,
        error: 'rpc_route_not_allowed',
      });
    }
  });

  it('enforces role and project-scope rules across bridge_local, admin_only, projects_list, scoped_read, and scoped_write', () => {
    // bridge_local allowed for all roles & scopes
    expect(authorizeRpcRequest('viewer', ['proj-a'], { method: 'GET', path: REMOTE_SESSION_PATH })).toEqual({
      allowed: true,
      routeKind: 'bridge_local',
    });
    expect(authorizeRpcRequest('viewer', ['proj-a'], { method: 'POST', path: REMOTE_TICKET_RENEW_PATH })).toEqual({
      allowed: true,
      routeKind: 'bridge_local',
    });

    // admin_only strictly requires unrestricted owner
    expect(authorizeRpcRequest('owner', undefined, { method: 'POST', path: '/api/v1/devices/revoke' })).toEqual({
      allowed: true,
      routeKind: 'admin_only',
    });
    expect(authorizeRpcRequest('owner', ['proj-a'], { method: 'POST', path: '/api/v1/devices/revoke' })).toEqual({
      allowed: false,
      status: 403,
      error: 'role_forbidden_admin',
    });
    expect(authorizeRpcRequest('operator', undefined, { method: 'POST', path: '/api/v1/pair/challenge' })).toEqual({
      allowed: false,
      status: 403,
      error: 'role_forbidden_admin',
    });
    expect(authorizeRpcRequest('viewer', undefined, { method: 'POST', path: '/api/v1/pair/complete' })).toEqual({
      allowed: false,
      status: 403,
      error: 'role_forbidden_admin',
    });

    // projects_list fails closed on empty allowlist []
    expect(authorizeRpcRequest('viewer', ['proj-a'], { method: 'GET', path: '/api/v1/projects' })).toEqual({
      allowed: true,
      routeKind: 'projects_list',
    });
    expect(authorizeRpcRequest('owner', [], { method: 'GET', path: '/api/v1/projects' })).toEqual({
      allowed: false,
      status: 403,
      error: 'project_scope_forbidden',
    });

    // scoped_read
    expect(authorizeRpcRequest('viewer', undefined, { method: 'GET', path: '/api/v1/mobile/feed' })).toEqual({
      allowed: true,
      routeKind: 'scoped_read',
    });
    expect(authorizeRpcRequest('viewer', ['proj-a'], { method: 'GET', path: '/api/v1/mobile/feed' })).toEqual({
      allowed: false,
      status: 403,
      error: 'project_scope_forbidden',
    });
    expect(authorizeRpcRequest('viewer', ['proj-a'], { method: 'GET', path: '/api/v1/mobile/feed', query: { project: 'proj-b' } })).toEqual({
      allowed: false,
      status: 403,
      error: 'project_scope_forbidden',
    });
    expect(authorizeRpcRequest('viewer', ['proj-a'], { method: 'GET', path: '/api/v1/turns', query: { project: 'proj-a' } })).toEqual({
      allowed: true,
      routeKind: 'scoped_read',
      resolvedProjectId: 'proj-a',
    });

    // scoped_write
    expect(authorizeRpcRequest('viewer', undefined, { method: 'POST', path: '/api/v1/intents', body: { project_id: 'proj-a' } })).toEqual({
      allowed: false,
      status: 403,
      error: 'role_forbidden_write',
    });
    expect(authorizeRpcRequest('operator', undefined, {
      method: 'POST',
      path: '/api/v1/intents',
      query: { project: 'proj-a' },
      body: { project_id: 'proj-b' },
    })).toEqual({
      allowed: false,
      status: 400,
      error: 'project_scope_conflict',
    });
    expect(authorizeRpcRequest('operator', ['proj-a'], { method: 'POST', path: '/api/v1/intents', body: {} })).toEqual({
      allowed: false,
      status: 403,
      error: 'project_scope_forbidden',
    });
    expect(authorizeRpcRequest('operator', ['proj-a'], { method: 'POST', path: '/api/v1/intents', body: { project_id: 'proj-b' } })).toEqual({
      allowed: false,
      status: 403,
      error: 'project_scope_forbidden',
    });
    expect(authorizeRpcRequest('operator', ['proj-a'], { method: 'POST', path: '/api/v1/intents', body: { project_id: 'proj-a' } })).toEqual({
      allowed: true,
      routeKind: 'scoped_write',
      resolvedProjectId: 'proj-a',
    });
    expect(authorizeRpcRequest('operator', ['proj-a'], {
      method: 'POST',
      path: '/api/v1/turns/cancel',
      query: { project: 'proj-a' },
      body: { project_id: 'proj-a' },
    })).toEqual({
      allowed: true,
      routeKind: 'scoped_write',
      resolvedProjectId: 'proj-a',
    });
    expect(authorizeRpcRequest('owner', undefined, { method: 'POST', path: '/api/v1/voice/transcribe' })).toEqual({
      allowed: true,
      routeKind: 'scoped_write',
    });
  });
});
