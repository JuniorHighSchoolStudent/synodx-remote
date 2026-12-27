import { describe, expect, it } from 'vitest';
import {
  deriveE2eeSession,
  E2eeSecurityError,
  generateX25519KeyPair,
  mintRelayTicket,
  sanitizeNotifySummary,
  toBase64,
  verifyRelayTicket,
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
