import { describe, expect, it } from 'vitest';
import {
  assertUsableX25519PublicKey,
  assertValidRelayWsUrl,
  buildPairingUrl,
  channelWatermarkKey,
  deriveE2eeSession,
  E2eeSecurityError,
  encodePairingFragment,
  generateX25519KeyPair,
  MAX_PAIRING_INPUT_LENGTH,
  mintRelayTicket,
  PAIRING_BUNDLE_SCHEMA,
  parsePairingInput,
  sanitizeNotifySummary,
  toBase64,
  toBase64Url,
  utf8Encode,
  validatePairingBundle,
  verifyRelayTicket,
  type PairingBundleV1,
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
