import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  E2EE_FRAME_SCHEMA,
  deriveE2eeSession,
  generateX25519KeyPair,
  mintRelayTicket,
  type E2eeWireFrame,
  type RelayTicketPayload,
} from '@synodx/protocol';
import { WebSocket } from 'ws';
import { resolveRelayCliConfig } from './cli.js';
import { RelayMetricsCollector } from './metrics.js';
import {
  DEFAULT_RELAY_RATE_LIMITS,
  TokenBucketRateLimiter,
  canonicalizeIpAddress,
  parseTrustedProxiesEnv,
  resolveClientAddress,
} from './rateLimiter.js';
import { CiphertextRingBuffer } from './ringBuffer.js';
import { createBlindRelayServer, type BlindRelayInstance, type BlindRelayOptions } from './server.js';

const HOST_SECRET = 'relay-host-secret-minimum-16-chars';
const TICKET_SECRET = 'relay-ticket-secret-minimum-16-chars';

interface BufferedWs {
  queue: Record<string, unknown>[];
  waiters: Array<(msg: Record<string, unknown>) => void>;
}

const wsBuffers = new WeakMap<WebSocket, BufferedWs>();

function attachBuffer(ws: WebSocket): void {
  const state: BufferedWs = { queue: [], waiters: [] };
  wsBuffers.set(ws, state);
  ws.on('message', (data) => {
    const msg = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
    const waiter = state.waiters.shift();
    if (waiter) waiter(msg);
    else state.queue.push(msg);
  });
}

function nextJson(ws: WebSocket): Promise<Record<string, unknown>> {
  const state = wsBuffers.get(ws);
  if (!state) return Promise.reject(new Error('ws_not_tracked'));
  const queued = state.queue.shift();
  if (queued) return Promise.resolve(queued);
  return new Promise((resolve) => state.waiters.push(resolve));
}

function openWs(url: string, headers?: Record<string, string>): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    attachBuffer(ws);
    ws.once('open', () => resolve(ws));
    ws.once('unexpected-response', (_req, res) => reject(new Error(`ws_http_${res.statusCode}`)));
    ws.once('error', reject);
  });
}

function fakeReq(remoteAddress: string | undefined, headers: Record<string, string> = {}): IncomingMessage {
  const normalized: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) normalized[key.toLowerCase()] = value;
  return { socket: { remoteAddress }, headers: normalized } as unknown as IncomingMessage;
}

interface RawUpgrade {
  socket: net.Socket;
  response: Promise<string>;
}

function startRawUpgrade(
  port: number,
  target: string,
  headers: Record<string, string> = {},
): Promise<RawUpgrade> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      const lines = [
        `GET ${target} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        'Connection: Upgrade',
        'Upgrade: websocket',
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
        'Sec-WebSocket-Version: 13',
        ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
        '',
        '',
      ];
      socket.write(lines.join('\r\n'));
    });
    let buf = '';
    let done = false;
    let finish!: (text: string) => void;
    const response = new Promise<string>((res) => { finish = res; });
    const settle = () => {
      if (!done && buf.includes('\r\n\r\n')) {
        done = true;
        finish(buf);
      }
    };
    socket.setEncoding('utf8');
    socket.on('data', (chunk: string) => {
      buf += chunk;
      settle();
    });
    socket.on('error', reject);
    socket.on('close', settle);
    resolve({ socket, response });
  });
}

interface RawWsClient {
  socket: net.Socket;
  closeFrameCodes: number[];
  nextFrame(): Promise<{ opcode: number; payload: Buffer }>;
  sendClose(code?: number): void;
}

function connectRawWs(
  port: number,
  target: string,
  headers: Record<string, string>,
): Promise<RawWsClient> {
  return new Promise((resolveClient, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      socket.write([
        `GET ${target} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        'Connection: Upgrade',
        'Upgrade: websocket',
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==',
        'Sec-WebSocket-Version: 13',
        ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
        '',
        '',
      ].join('\r\n'));
    });
    let pending = Buffer.alloc(0);
    let handshakeDone = false;
    const frames: Array<{ opcode: number; payload: Buffer }> = [];
    const waiters: Array<(frame: { opcode: number; payload: Buffer }) => void> = [];
    const closeFrameCodes: number[] = [];
    const deliver = (frame: { opcode: number; payload: Buffer }) => {
      const waiter = waiters.shift();
      if (waiter) waiter(frame);
      else frames.push(frame);
    };
    const client: RawWsClient = {
      socket,
      closeFrameCodes,
      nextFrame: () => {
        const queued = frames.shift();
        return queued ? Promise.resolve(queued) : new Promise((res) => waiters.push(res));
      },
      sendClose: (code = 1000) => {
        const masked = Buffer.alloc(8);
        masked[0] = 0x88;
        masked[1] = 0x82;
        masked.writeUInt16BE(code, 6);
        socket.write(masked);
      },
    };
    socket.on('data', (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      if (!handshakeDone) {
        const idx = pending.indexOf('\r\n\r\n');
        if (idx < 0) return;
        pending = pending.subarray(idx + 4);
        handshakeDone = true;
        resolveClient(client);
      }
      while (pending.length >= 2) {
        const opcode = pending[0]! & 0x0f;
        let len = pending[1]! & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (pending.length < 4) return;
          len = pending.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (pending.length < 10) return;
          len = Number(pending.readBigUInt64BE(2));
          offset = 10;
        }
        if (pending.length < offset + len) return;
        const payload = pending.subarray(offset, offset + len);
        pending = pending.subarray(offset + len);
        if (opcode === 8 && payload.length >= 2) closeFrameCodes.push(payload.readUInt16BE(0));
        deliver({ opcode, payload });
      }
    });
    socket.on('error', reject);
  });
}

function testFrame(seq: number, overrides: Partial<E2eeWireFrame> = {}): E2eeWireFrame {
  return {
    schema: E2EE_FRAME_SCHEMA,
    type: 'e2ee_frame',
    host_id: 'h1',
    channel_id: 'd1',
    sender: 'client',
    recipient: 'host',
    key_epoch: 1,
    seq,
    nonce: 'n'.repeat(16),
    ciphertext: 'c'.repeat(24),
    ...overrides,
  };
}

function frameBytes(frame: E2eeWireFrame): number {
  return Buffer.byteLength(JSON.stringify(frame), 'utf-8');
}

describe('@synodx/relay', () => {
  let relay: BlindRelayInstance | null = null;
  let tempPwaDir: string | null = null;
  const openSockets: net.Socket[] = [];

  afterEach(async () => {
    if (relay) {
      await relay.close({ drainTimeoutMs: 100 });
      relay = null;
    }
    for (const socket of openSockets.splice(0)) {
      if (!socket.destroyed) socket.destroy();
    }
    if (tempPwaDir) {
      fs.rmSync(tempPwaDir, { recursive: true, force: true });
      tempPwaDir = null;
    }
  });

  it('routes opaque E2EE frames, replays missed frames, and enforces channel revocation', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');

    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const hostE2ee = await deriveE2eeSession({
      hostId: 'host-a',
      channelId: 'dev-1',
      role: 'host',
      localPrivateKeyPkcs8: hostKeys.privateKeyPkcs8,
      peerPublicKey: clientKeys.publicKey,
    });
    const clientE2ee = await deriveE2eeSession({
      hostId: 'host-a',
      channelId: 'dev-1',
      role: 'client',
      localPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      peerPublicKey: hostKeys.publicKey,
    });

    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=host-a`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    const hostWelcome = await nextJson(hostWs);
    expect(hostWelcome.type).toBe('welcome');

    const ticket = await mintRelayTicket(TICKET_SECRET, { hostId: 'host-a', deviceId: 'dev-1', role: 'owner' });
    const clientWs = await openWs(`${bound.wsUrl}?role=client&host_id=host-a&device_id=dev-1&ticket=${encodeURIComponent(ticket)}`);
    const clientWelcome = await nextJson(clientWs);
    expect(clientWelcome.host_online).toBe(true);

    const reqFrame = await clientE2ee.seal({ kind: 'req', req_id: 'r1' });
    const hostGotPromise = nextJson(hostWs);
    clientWs.send(JSON.stringify(reqFrame));
    const routedToHost = await hostGotPromise;
    expect((await hostE2ee.open<{ req_id: string }>(routedToHost)).req_id).toBe('r1');

    const firstDown = await hostE2ee.seal({ kind: 'event', seq_test: 1 });
    const cGot1 = nextJson(clientWs);
    hostWs.send(JSON.stringify(firstDown));
    expect((await clientE2ee.open<{ seq_test: number }>(await cGot1)).seq_test).toBe(1);

    clientWs.close();
    await new Promise((r) => setTimeout(r, 40));
    const missed = await hostE2ee.seal({ kind: 'event', seq_test: 2 });
    hostWs.send(JSON.stringify(missed));
    await new Promise((r) => setTimeout(r, 40));

    const clientWs2 = await openWs(`${bound.wsUrl}?role=client&host_id=host-a&device_id=dev-1&after_seq=1&ticket=${encodeURIComponent(ticket)}`);
    const welcome2 = await nextJson(clientWs2);
    const replayed2 = await nextJson(clientWs2);
    expect(welcome2.type).toBe('welcome');
    expect((await clientE2ee.open<{ seq_test: number }>(replayed2)).seq_test).toBe(2);

    const closedCode = new Promise<number>((resolve) => clientWs2.once('close', (code) => resolve(code)));
    hostWs.send(JSON.stringify({ type: 'revoke_channel', host_id: 'host-a', channel_id: 'dev-1' }));
    expect(await closedCode).toBe(4003);
    hostWs.close();
  });

  it('rejects unauthorized WeCom egress and proxies only to qyapi.weixin.qq.com', async () => {
    const calledUrls: string[] = [];
    const mockFetch = (async (input: string | URL | Request) => {
      const url = String(input);
      calledUrls.push(url);
      if (url.includes('gettoken')) {
        return new Response(JSON.stringify({ errcode: 0, access_token: 'tok-123' }), { status: 200 });
      }
      return new Response(JSON.stringify({ errcode: 0, errmsg: 'ok' }), { status: 200 });
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn: mockFetch,
    });
    const bound = await relay.listen(0, '127.0.0.1');

    const unauth = await fetch(`${bound.httpUrl}/egress/wecom`, { method: 'POST', body: '{}' });
    expect(unauth.status).toBe(401);

    const okRes = await fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1',
        corp_secret: 'sec1',
        agent_id: 100001,
        to_user: 'user1',
        url: 'https://www.example.com/synodx/#/approvals/t1',
        summary: { severity: 'action_required', project_id: 'synodx', title: '审批', summary: '确认发布' },
      }),
    });
    expect(okRes.status).toBe(200);
    expect(calledUrls.every((u) => u.startsWith('https://qyapi.weixin.qq.com/'))).toBe(true);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(1);
  });

  it('serves built PWA static files under /pwa/ and blocks path traversal', async () => {
    tempPwaDir = fs.mkdtempSync(path.join(os.tmpdir(), 'synodx-relay-pwa-'));
    fs.writeFileSync(path.join(tempPwaDir, 'index.html'), '<!doctype html><title>SynodX Remote</title>', 'utf-8');
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET, pwaDistDir: tempPwaDir });
    const bound = await relay.listen(0, '127.0.0.1');

    const indexRes = await fetch(`${bound.httpUrl}/pwa/`);
    expect(indexRes.status).toBe(200);
    expect(await indexRes.text()).toContain('SynodX Remote');

    const escapeRes = await fetch(`${bound.httpUrl}/pwa/%2e%2e/package.json`);
    expect(escapeRes.status).toBe(404);
  });
});

describe('rateLimiter', () => {
  it('enforces refill math and retry-after hints with injected clock', () => {
    let now = 1000;
    const limiter = new TokenBucketRateLimiter({ capacity: 4, refillPerSec: 10, nowMs: () => now });
    for (let i = 0; i < 4; i += 1) {
      expect(limiter.consume('k')).toEqual({ allowed: true, retryAfterSec: 0 });
    }
    expect(limiter.consume('k')).toEqual({ allowed: false, retryAfterSec: 1 });
    now += 200;
    expect(limiter.consume('k')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('k')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('k', 3)).toEqual({ allowed: false, retryAfterSec: 1 });
    now += 5000;
    expect(limiter.consume('k', 4)).toEqual({ allowed: true, retryAfterSec: 0 });
  });

  it('caps tracked keys, evicting idle full buckets and failing closed when all are active', () => {
    let now = 0;
    const limiter = new TokenBucketRateLimiter({ capacity: 2, refillPerSec: 1, maxKeys: 2, nowMs: () => now });
    expect(limiter.consume('a')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('a')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('b')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('b')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('c')).toEqual({ allowed: false, retryAfterSec: 1 });
    now += 2000;
    expect(limiter.consume('b')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('b')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('c')).toEqual({ allowed: true, retryAfterSec: 0 });
    expect(limiter.consume('b')).toEqual({ allowed: false, retryAfterSec: 1 });
    expect(limiter.consume('a')).toEqual({ allowed: false, retryAfterSec: 1 });
  });

  it('exports default relay rate limits', () => {
    expect(DEFAULT_RELAY_RATE_LIMITS).toEqual({
      upgradeRefillPerSec: 10,
      upgradeCapacity: 30,
      frameRefillPerSec: 60,
      frameCapacity: 120,
      egressRefillPerSec: 5,
      egressCapacity: 20,
      maxTrackedKeys: 4096,
    });
  });
});

describe('trusted proxies and client address resolution', () => {
  it('canonicalizes IPv4, IPv4-mapped IPv6 and IPv6, rejecting invalid input', () => {
    expect(canonicalizeIpAddress(' ::FFFF:10.0.0.1 ')).toBe('10.0.0.1');
    expect(canonicalizeIpAddress('::ffff:7f00:1')).toBe('127.0.0.1');
    expect(canonicalizeIpAddress('0:0:0:0:0:ffff:c0a8:0101')).toBe('192.168.1.1');
    expect(canonicalizeIpAddress('2001:DB8::1')).toBe('2001:db8::1');
    expect(canonicalizeIpAddress('not-an-ip')).toBeNull();
    expect(canonicalizeIpAddress('')).toBeNull();
  });

  it('parses trusted proxy env entries and rejects malformed values', () => {
    expect(parseTrustedProxiesEnv()).toEqual([]);
    expect(parseTrustedProxiesEnv('')).toEqual([]);
    expect(parseTrustedProxiesEnv('   ')).toEqual([]);
    expect(parseTrustedProxiesEnv('10.0.0.0/8, ::1, ::ffff:10.0.0.0/104, ::ffff:192.168.1.1')).toEqual([
      '10.0.0.0/8', '::1', '10.0.0.0/8', '192.168.1.1',
    ]);
    for (const bad of [
      '10.0.0.1,', ',10.0.0.1', '10.0.0.1,,10.0.0.2',
      '999.0.0.1', '10.0.0.1/33', '10.0.0.1/-1', '::1/129',
      '::ffff:10.0.0.0/95', '::ffff:10.0.0.1/abc', '1.2.3.4/8/8',
    ]) {
      expect(() => parseTrustedProxiesEnv(bad)).toThrow('invalid_relay_trusted_proxies');
    }
  });

  it('ignores spoofed headers on direct TCP and fails closed without remoteAddress', () => {
    expect(resolveClientAddress(fakeReq('203.0.113.7', {
      'X-Forwarded-For': '1.2.3.4',
      'X-Real-IP': '5.6.7.8',
    }))).toBe('203.0.113.7');
    expect(resolveClientAddress(fakeReq(undefined, { 'X-Forwarded-For': '1.2.3.4' }))).toBeNull();
  });

  it('honors IPv4, IPv6 and dual-stack mapped CIDR proxies with rightmost-trusted-hop XFF', () => {
    expect(resolveClientAddress(
      fakeReq('::ffff:10.1.2.3', { 'X-Forwarded-For': '198.51.100.9, 10.2.3.4, 203.0.113.5' }),
      ['10.0.0.0/8'],
    )).toBe('203.0.113.5');
    expect(resolveClientAddress(
      fakeReq('2001:db8::1', { 'X-Forwarded-For': '203.0.113.5, 2001:db8::2' }),
      ['2001:db8::/32'],
    )).toBe('203.0.113.5');
    expect(resolveClientAddress(
      fakeReq('10.9.9.9', { 'X-Forwarded-For': '10.1.1.1, 10.2.2.2', 'X-Real-IP': '198.51.100.42' }),
      parseTrustedProxiesEnv('::ffff:10.0.0.0/104'),
    )).toBe('198.51.100.42');
    expect(resolveClientAddress(
      fakeReq('10.9.9.9', { 'X-Forwarded-For': 'bad-hop, 10.1.1.1' }),
      ['10.0.0.0/8'],
    )).toBe('10.9.9.9');
  });

  it('classifies IPv4-mapped IPv6 strictly by numeric 128-bit prefix', () => {
    expect(canonicalizeIpAddress('0000:0000:0000:0000:0000:ffff:c000:0201')).toBe('192.0.2.1');
    expect(canonicalizeIpAddress('::ffff:1:2:3')).toBe('::ffff:1:2:3');
    expect(parseTrustedProxiesEnv('0000:0000:0000:0000:0000:ffff:c000:0200/120')).toEqual(['192.0.2.0/24']);
    expect(parseTrustedProxiesEnv('0:0:0:0:0:ffff:192.0.2.1/120')).toEqual(['192.0.2.1/24']);
    expect(parseTrustedProxiesEnv('::ffff:192.0.2.1/120')).toEqual(['192.0.2.1/24']);
    expect(parseTrustedProxiesEnv('::ffff:1:2:3/64')).toEqual(['::ffff:1:2:3/64']);
    expect(() => parseTrustedProxiesEnv('::ffff:1:2:3/64')).not.toThrow();
    expect(() => parseTrustedProxiesEnv('0000:0000:0000:0000:0000:ffff:c000:0200/95'))
      .toThrow('invalid_relay_trusted_proxies');
    expect(() => parseTrustedProxiesEnv('0000:0000:0000:0000:0000:ffff:c000:0200/129'))
      .toThrow('invalid_relay_trusted_proxies');
    expect(resolveClientAddress(
      fakeReq('0000:0000:0000:0000:0000:ffff:c000:0201', { 'X-Forwarded-For': '198.51.100.7' }),
      parseTrustedProxiesEnv('0000:0000:0000:0000:0000:ffff:c000:0200/120'),
    )).toBe('198.51.100.7');
  });
});

describe('resolveRelayCliConfig', () => {
  it('uses safe defaults and parses custom numeric/proxy env vars', () => {
    const defaults = resolveRelayCliConfig({});
    expect(defaults.host).toBe('0.0.0.0');
    expect(defaults.port).toBe(8790);
    expect(defaults.drainTimeoutMs).toBe(3000);
    expect(defaults.maxHosts).toBe(64);
    expect(defaults.maxClientsPerHost).toBe(32);
    expect(defaults.upgradeRatePerSec).toBe(10);
    expect(defaults.upgradeBurst).toBe(30);
    expect(defaults.frameRatePerSec).toBe(60);
    expect(defaults.frameBurst).toBe(120);
    expect(defaults.egressRatePerSec).toBe(5);
    expect(defaults.egressBurst).toBe(20);
    expect(defaults.trustedProxies).toEqual([]);

    const custom = resolveRelayCliConfig({
      RELAY_HOST: '127.0.0.1',
      RELAY_PORT: '0',
      RELAY_HOST_SECRET: HOST_SECRET,
      RELAY_TICKET_SECRET: TICKET_SECRET,
      PWA_DIST_DIR: '/tmp/pwa',
      ENABLE_WECOM_EGRESS: 'true',
      RELAY_DRAIN_TIMEOUT_MS: '1250',
      RELAY_MAX_HOSTS: '3',
      RELAY_MAX_CLIENTS_PER_HOST: '4',
      RELAY_UPGRADE_RATE_PER_SEC: '7',
      RELAY_UPGRADE_BURST: '21',
      RELAY_FRAME_RATE_PER_SEC: '11',
      RELAY_FRAME_BURST: '22',
      RELAY_EGRESS_RATE_PER_SEC: '2',
      RELAY_EGRESS_BURST: '8',
      RELAY_TRUSTED_PROXIES: '10.0.0.0/8, ::ffff:192.168.0.0/112',
    });
    expect(custom).toMatchObject({
      host: '127.0.0.1',
      port: 0,
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      pwaDistDir: '/tmp/pwa',
      enableWeComEgress: true,
      drainTimeoutMs: 1250,
      maxHosts: 3,
      maxClientsPerHost: 4,
      upgradeRatePerSec: 7,
      upgradeBurst: 21,
      frameRatePerSec: 11,
      frameBurst: 22,
      egressRatePerSec: 2,
      egressBurst: 8,
      trustedProxies: ['10.0.0.0/8', '192.168.0.0/16'],
    });
  });

  it('fails closed on invalid non-empty integer env vars and invalid trusted proxies', () => {
    const badEnvs: NodeJS.ProcessEnv[] = [
      { RELAY_PORT: '65536' },
      { RELAY_PORT: '-1' },
      { RELAY_PORT: '1.5' },
      { RELAY_PORT: 'abc' },
      { RELAY_MAX_HOSTS: '0' },
      { RELAY_UPGRADE_BURST: '1.5' },
      { RELAY_DRAIN_TIMEOUT_MS: '-5' },
      { RELAY_TRUSTED_PROXIES: '10.0.0.1,' },
    ];
    for (const env of badEnvs) {
      expect(() => resolveRelayCliConfig(env)).toThrow();
    }
  });

  it('treats empty or whitespace-only env vars as unset and falls back to defaults', () => {
    expect(resolveRelayCliConfig({
      RELAY_PORT: '',
      RELAY_DRAIN_TIMEOUT_MS: '',
      RELAY_UPGRADE_BURST: '',
      RELAY_TRUSTED_PROXIES: '  ',
    })).toMatchObject({
      port: 8790,
      drainTimeoutMs: 3000,
      upgradeBurst: 30,
      trustedProxies: [],
    });
    expect(resolveRelayCliConfig({
      RELAY_PORT: '   ',
      RELAY_MAX_HOSTS: '  ',
    })).toMatchObject({ port: 8790, maxHosts: 64 });
  });
});

describe('relay hardening', () => {
  let relay: BlindRelayInstance | null = null;
  const openSockets: net.Socket[] = [];

  afterEach(async () => {
    if (relay) {
      await relay.close({ drainTimeoutMs: 100 });
      relay = null;
    }
    for (const socket of openSockets.splice(0)) {
      if (!socket.destroyed) socket.destroy();
    }
  });

  it('returns 429 with Retry-After on upgrade rate limit before ticket verification', async () => {
    let verifyCalls = 0;
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      rateLimits: { upgradeRefillPerSec: 1, upgradeCapacity: 1 },
      verifyTicketFn: async () => {
        verifyCalls += 1;
        throw new Error('auth_failed');
      },
    });
    const bound = await relay.listen(0, '127.0.0.1');

    const first = await startRawUpgrade(bound.port, '/ws?role=client&host_id=h1&device_id=d1&ticket=whatever');
    openSockets.push(first.socket);
    expect(await first.response).toContain('401 Unauthorized');
    expect(verifyCalls).toBe(1);

    const limited = await startRawUpgrade(bound.port, '/ws?role=client&host_id=h1&device_id=d1&ticket=whatever');
    openSockets.push(limited.socket);
    const limitedText = await limited.response;
    expect(limitedText).toContain('429 Too Many Requests');
    expect(limitedText).toMatch(/Retry-After: 1\r\n/i);
    expect(verifyCalls).toBe(1);
    expect(relay.metrics().counters.rate_limited_upgrades).toBe(1);
    expect(relay.metrics().counters.auth_rejected_count).toBe(1);
  });

  it('rejects upgrades fail-closed with 403 when remoteAddress is invalid', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');

    const written: string[] = [];
    const destroy = vi.fn();
    const socket = new EventEmitter() as unknown as Duplex;
    Object.assign(socket, {
      writable: true,
      destroyed: false,
      write: (chunk: string) => { written.push(chunk); return true; },
      destroy,
    });
    relay.server.emit('upgrade', fakeReq(undefined), socket, Buffer.alloc(0));
    expect(written.join('')).toContain('403 Forbidden');
    expect(destroy).toHaveBeenCalledTimes(1);
    expect(relay.metrics().counters.rate_limited_upgrades).toBe(0);

    const bad = await startRawUpgrade(bound.port, '/ws?role=host&host_id=h1', {
      'X-Synodx-Relay-Auth': 'Bearer wrong-secret-value-1234',
    });
    openSockets.push(bad.socket);
    expect(await bad.response).toContain('401 Unauthorized');
    expect(relay.metrics().counters.auth_rejected_count).toBe(1);
  });

  it('fails closed on malformed programmatic trustedProxies', () => {
    for (const trustedProxies of [['10.0.0.1,'], ['not-an-ip'], ['::1/129']]) {
      expect(() => createBlindRelayServer({
        hostSecret: HOST_SECRET,
        ticketSecret: TICKET_SECRET,
        trustedProxies,
      })).toThrow('invalid_relay_trusted_proxies');
    }
  });

  it('frame rate limit is non-fatal and recovers after refill', async () => {
    let clock = Date.now();
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      nowMs: () => clock,
      rateLimits: { frameRefillPerSec: 1, frameCapacity: 1 },
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const ticket = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner' });

    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=h1`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    await nextJson(hostWs);
    const clientWs = await openWs(`${bound.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(ticket)}`);
    await nextJson(clientWs);

    const firstHost = nextJson(hostWs);
    clientWs.send(JSON.stringify(testFrame(1)));
    expect((await firstHost).seq).toBe(1);

    const errPromise = nextJson(clientWs);
    clientWs.send(JSON.stringify(testFrame(2)));
    const denied = await errPromise;
    expect(denied).toMatchObject({ type: 'error', code: 'rate_limit_exceeded' });
    expect(clientWs.readyState).toBe(WebSocket.OPEN);
    expect(relay.metrics().counters.rate_limited_frames).toBe(1);

    clock += 2000;
    const secondHost = nextJson(hostWs);
    clientWs.send(JSON.stringify(testFrame(3)));
    expect((await secondHost).seq).toBe(3);
    expect(relay.metrics().counters.routed_frames).toBe(2);
    hostWs.close();
    clientWs.close();
  });

  it('applies a relay-wide WeCom egress rate limit without calling fetchFn', async () => {
    let calls = 0;
    const fetchFn = (async () => {
      calls += 1;
      return new Response(JSON.stringify({ errcode: 0, access_token: 'tok' }), { status: 200 });
    }) as typeof fetch;
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
      rateLimits: { egressRefillPerSec: 1, egressCapacity: 1 },
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const body = JSON.stringify({
      corp_id: 'ww1',
      corp_secret: 'sec1',
      agent_id: 100001,
      to_user: 'user1',
      url: 'https://example.com/x',
      summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
    });
    const headers = { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` };
    const first = await fetch(`${bound.httpUrl}/egress/wecom`, { method: 'POST', headers, body });
    expect(first.status).toBe(200);
    expect(calls).toBe(2);

    const limited = await fetch(`${bound.httpUrl}/egress/wecom`, { method: 'POST', headers, body });
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toBe('1');
    expect(await limited.json()).toMatchObject({ ok: false, error: 'rate_limit_exceeded', retry_after_sec: 1 });
    expect(calls).toBe(2);
    expect(relay.metrics().counters.rate_limited_egress).toBe(1);
  });

  it('enforces maxHosts across online hosts and offline-host clients, plus maxClientsPerHost replacements', async () => {
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      maxHosts: 1,
      maxClientsPerHost: 1,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const ticket = (hostId: string, deviceId: string) =>
      mintRelayTicket(TICKET_SECRET, { hostId, deviceId, role: 'owner' });
    const clientUrl = (hostId: string, deviceId: string, t: string) =>
      `${bound.wsUrl}?role=client&host_id=${hostId}&device_id=${deviceId}&ticket=${encodeURIComponent(t)}`;
    const hostHeaders = { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` };

    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=h1`, hostHeaders);
    await nextJson(hostWs);
    const t11 = await ticket('h1', 'd1');
    const clientWs = await openWs(clientUrl('h1', 'd1', t11));
    await nextJson(clientWs);

    const t12 = await ticket('h1', 'd2');
    await expect(openWs(clientUrl('h1', 'd2', t12))).rejects.toThrow('ws_http_503');
    const h2 = await startRawUpgrade(bound.port, '/ws?role=host&host_id=h2', hostHeaders);
    openSockets.push(h2.socket);
    expect(await h2.response).toContain('503 Service Unavailable');
    const t21 = await ticket('h2', 'd3');
    await expect(openWs(clientUrl('h2', 'd3', t21))).rejects.toThrow('ws_http_503');
    expect(relay.metrics().counters.connection_cap_rejected).toBe(3);

    const oldClose = new Promise<number>((resolve) => clientWs.once('close', (code) => resolve(code)));
    const replacement = await openWs(clientUrl('h1', 'd1', t11));
    await nextJson(replacement);
    expect(await oldClose).toBe(4001);
    replacement.close();
    hostWs.close();
  });

  it('enforces maxHosts for an offline-host client namespace and allows same-ID replacement', async () => {
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      maxHosts: 1,
      maxClientsPerHost: 1,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const ticket = (hostId: string, deviceId: string) =>
      mintRelayTicket(TICKET_SECRET, { hostId, deviceId, role: 'owner' });
    const clientUrl = (hostId: string, deviceId: string, t: string) =>
      `${bound.wsUrl}?role=client&host_id=${hostId}&device_id=${deviceId}&ticket=${encodeURIComponent(t)}`;
    const hostHeaders = { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` };

    const tOffline = await ticket('h-offline', 'd-offline');
    const offlineClient = await openWs(clientUrl('h-offline', 'd-offline', tOffline));
    await nextJson(offlineClient);

    const otherHost = await startRawUpgrade(bound.port, '/ws?role=host&host_id=h-other', hostHeaders);
    openSockets.push(otherHost.socket);
    expect(await otherHost.response).toContain('503 Service Unavailable');
    const tOther = await ticket('h-other', 'd-other');
    await expect(openWs(clientUrl('h-other', 'd-other', tOther))).rejects.toThrow('ws_http_503');
    expect(relay.metrics().counters.connection_cap_rejected).toBe(2);

    const oldClose = new Promise<number>((resolve) => offlineClient.once('close', (code) => resolve(code)));
    const replacement = await openWs(clientUrl('h-offline', 'd-offline', tOffline));
    await nextJson(replacement);
    expect(await oldClose).toBe(4001);
    replacement.close();
  });

  it('admits the matching host over an offline-host client namespace without exceeding maxHosts', async () => {
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      maxHosts: 1,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const hostHeaders = { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` };
    const t1 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner' });

    const offlineClient = await openWs(
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(t1)}`,
    );
    expect((await nextJson(offlineClient)).type).toBe('welcome');

    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=h1`, hostHeaders);
    expect((await nextJson(hostWs)).type).toBe('welcome');
    expect(await nextJson(offlineClient)).toMatchObject({ type: 'presence', host_id: 'h1', online: true });

    const otherHost = await startRawUpgrade(bound.port, '/ws?role=host&host_id=h2', hostHeaders);
    openSockets.push(otherHost.socket);
    expect(await otherHost.response).toContain('503 Service Unavailable');
    expect(relay.stats()).toEqual({ onlineHosts: 1, onlineClients: 1, routedFrames: 0 });
    hostWs.close();
    offlineClient.close();
  });

  it('keys frame rate limits by principal rather than socket', async () => {
    let clock = Date.now();
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      nowMs: () => clock,
      rateLimits: { frameRefillPerSec: 1, frameCapacity: 1 },
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const t1 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner' });
    const t2 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd2', role: 'owner' });
    const clientUrl = (deviceId: string, ticket: string) =>
      `${bound.wsUrl}?role=client&host_id=h1&device_id=${deviceId}&ticket=${encodeURIComponent(ticket)}`;

    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=h1`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    await nextJson(hostWs);
    const d1Ws1 = await openWs(clientUrl('d1', t1));
    await nextJson(d1Ws1);

    const firstHost = nextJson(hostWs);
    d1Ws1.send(JSON.stringify(testFrame(1)));
    expect((await firstHost).seq).toBe(1);

    const denied1 = nextJson(d1Ws1);
    d1Ws1.send(JSON.stringify(testFrame(2)));
    expect(await denied1).toMatchObject({ type: 'error', code: 'rate_limit_exceeded' });

    const d1Closed = new Promise<number>((resolve) => d1Ws1.once('close', (code) => resolve(code)));
    const d1Ws2 = await openWs(clientUrl('d1', t1));
    await nextJson(d1Ws2);
    expect(await d1Closed).toBe(4001);

    const denied2 = nextJson(d1Ws2);
    d1Ws2.send(JSON.stringify(testFrame(3)));
    expect(await denied2).toMatchObject({ type: 'error', code: 'rate_limit_exceeded' });

    const d2Ws = await openWs(clientUrl('d2', t2));
    await nextJson(d2Ws);
    const d2Host = nextJson(hostWs);
    d2Ws.send(JSON.stringify(testFrame(4, { channel_id: 'd2' })));
    expect((await d2Host).seq).toBe(4);

    clock += 2000;
    const recoveredHost = nextJson(hostWs);
    d1Ws2.send(JSON.stringify(testFrame(5)));
    expect((await recoveredHost).seq).toBe(5);
    expect(relay.metrics().counters.rate_limited_frames).toBe(2);
    hostWs.close();
    d1Ws2.close();
    d2Ws.close();
  });

  it('GET /metrics requires host auth and exposes zero-PII aggregate counters', async () => {
    const hostId = 'pii-host-identifier-xyz';
    const deviceId = 'pii-device-identifier-abc';
    const clock = Date.now();
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      nowMs: () => clock,
      trustedProxies: [],
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const ticket = await mintRelayTicket(TICKET_SECRET, { hostId, deviceId, role: 'owner' });
    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=${hostId}`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    await nextJson(hostWs);
    const clientWs = await openWs(
      `${bound.wsUrl}?role=client&host_id=${hostId}&device_id=${deviceId}&ticket=${encodeURIComponent(ticket)}`,
    );
    await nextJson(clientWs);
    const hostGot = nextJson(hostWs);
    clientWs.send(JSON.stringify(testFrame(1, {
      host_id: hostId,
      channel_id: deviceId,
      nonce: 'SENSITIVE_NONCE_VALUE_1234',
      ciphertext: 'SENSITIVE_CIPHERTEXT_VALUE_1234567890',
    })));
    await hostGot;

    const unauth = await fetch(`${bound.httpUrl}/metrics`);
    expect(unauth.status).toBe(401);
    expect(relay.metrics().counters.auth_rejected_count).toBe(1);

    const res = await fetch(`${bound.httpUrl}/metrics`, {
      headers: { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
    });
    expect(res.status).toBe(200);
    const text = await res.text();
    const snapshot = JSON.parse(text) as Record<string, unknown>;
    expect(snapshot.schema).toBe('synodx-relay-metrics/1');
    expect(snapshot.mode).toBe('zero_knowledge_blind_relay');
    expect(snapshot.draining).toBe(false);
    expect(snapshot.online_hosts).toBe(1);
    expect(snapshot.online_clients).toBe(1);
    expect((snapshot.counters as Record<string, unknown>).routed_frames).toBe(1);
    for (const secret of [
      hostId, deviceId, HOST_SECRET, TICKET_SECRET, ticket,
      '127.0.0.1', 'SENSITIVE_NONCE_VALUE_1234', 'SENSITIVE_CIPHERTEXT_VALUE_1234567890',
    ]) {
      expect(text).not.toContain(secret);
    }
    hostWs.close();
    clientWs.close();
  });
});

describe('CiphertextRingBuffer', () => {
  it('tracks exact bytes and enforces maxTotalBytes and maxBuckets FIFO eviction', () => {
    const size = frameBytes(testFrame(1));
    const rb = new CiphertextRingBuffer({ maxPerKey: 100, maxTotalBytes: size * 3, maxBuckets: 2, ttlMs: 600_000 });
    for (let seq = 1; seq <= 5; seq += 1) rb.push(testFrame(seq), 1000);
    expect(rb.stats()).toEqual({ totalBytes: size * 3, bucketCount: 1 });
    expect(rb.pullAfter('h1', 'd1', 'host', 2, 1000)).toMatchObject({
      mode: 'replay',
      frames: [3, 4, 5].map((seq) => testFrame(seq)),
      latestSeq: 5,
    });

    const multi = new CiphertextRingBuffer({ maxPerKey: 100, maxTotalBytes: size * 20, maxBuckets: 2, ttlMs: 600_000 });
    multi.push(testFrame(1, { channel_id: 'd1' }), 1000);
    multi.push(testFrame(2, { channel_id: 'd2' }), 1000);
    multi.push(testFrame(3, { channel_id: 'd3' }), 1000);
    expect(multi.stats()).toEqual({ totalBytes: size * 2, bucketCount: 2 });
    expect(multi.pullAfter('h1', 'd1', 'host', 1, 1000).mode).toBe('resync_required');
    expect(multi.pullAfter('h1', 'd2', 'host', 1, 1000)).toMatchObject({
      mode: 'replay', frames: [testFrame(2, { channel_id: 'd2' })], latestSeq: 2,
    });
    multi.purgeChannel('h1', 'd2');
    expect(multi.stats()).toEqual({ totalBytes: size, bucketCount: 1 });
  });

  it('preserves replay at afterSeq === evictedSeqWatermark under per-key eviction', () => {
    const rb = new CiphertextRingBuffer({ maxPerKey: 2, ttlMs: 600_000 });
    for (let seq = 1; seq <= 5; seq += 1) rb.push(testFrame(seq), 1000);
    expect(rb.pullAfter('h1', 'd1', 'host', 2, 1000)).toEqual({ mode: 'resync_required', frames: [], latestSeq: 5 });
    expect(rb.pullAfter('h1', 'd1', 'host', 3, 1000)).toEqual({
      mode: 'replay', frames: [testFrame(4), testFrame(5)], latestSeq: 5,
    });
    expect(rb.pullAfter('h1', 'd1', 'host', 4, 1000)).toEqual({
      mode: 'replay', frames: [testFrame(5)], latestSeq: 5,
    });
    expect(rb.pullAfter('h1', 'd1', 'host', 5, 1000)).toEqual({ mode: 'up_to_date', frames: [], latestSeq: 5 });
    expect(rb.pullAfter('h1', 'd1', 'host', 6, 1000)).toEqual({ mode: 'resync_required', frames: [], latestSeq: 5 });
  });

  it('preserves replay at afterSeq === evictedSeqWatermark under global byte eviction', () => {
    const size = frameBytes(testFrame(1));
    const rb = new CiphertextRingBuffer({ maxPerKey: 100, maxTotalBytes: size * 3, ttlMs: 600_000 });
    for (let seq = 1; seq <= 5; seq += 1) rb.push(testFrame(seq), 1000);
    expect(rb.stats().totalBytes).toBe(size * 3);
    expect(rb.pullAfter('h1', 'd1', 'host', 1, 1000)).toEqual({ mode: 'resync_required', frames: [], latestSeq: 5 });
    expect(rb.pullAfter('h1', 'd1', 'host', 2, 1000)).toEqual({
      mode: 'replay', frames: [testFrame(3), testFrame(4), testFrame(5)], latestSeq: 5,
    });
    expect(rb.pullAfter('h1', 'd1', 'host', 3, 1000)).toEqual({
      mode: 'replay', frames: [testFrame(4), testFrame(5)], latestSeq: 5,
    });
    expect(rb.pullAfter('h1', 'd1', 'host', 5, 1000)).toEqual({ mode: 'up_to_date', frames: [], latestSeq: 5 });
  });

  it('purgeChannel subtracts bytes for both client and host buckets', () => {
    const rb = new CiphertextRingBuffer({ maxPerKey: 100, ttlMs: 600_000 });
    rb.push(testFrame(1, { recipient: 'client' }), 1000);
    rb.push(testFrame(2, { recipient: 'host' }), 1000);
    expect(rb.stats().bucketCount).toBe(2);
    expect(rb.stats().totalBytes).toBeGreaterThan(0);
    rb.purgeChannel('h1', 'd1');
    expect(rb.stats()).toEqual({ totalBytes: 0, bucketCount: 0 });
  });

  it('evicts buckets in strict FIFO insertion order rather than LRU', () => {
    const rb = new CiphertextRingBuffer({ maxPerKey: 100, maxBuckets: 2, ttlMs: 600_000 });
    rb.push(testFrame(1, { channel_id: 'A' }), 1000);
    rb.push(testFrame(1, { channel_id: 'B' }), 1000);
    rb.push(testFrame(2, { channel_id: 'A' }), 1000);
    rb.push(testFrame(1, { channel_id: 'C' }), 1000);
    expect(rb.pullAfter('h1', 'A', 'host', 1, 1000).mode).toBe('resync_required');
    expect(rb.pullAfter('h1', 'B', 'host', 0, 1000)).toMatchObject({
      mode: 'replay', frames: [testFrame(1, { channel_id: 'B' })], latestSeq: 1,
    });
    expect(rb.pullAfter('h1', 'C', 'host', 0, 1000)).toMatchObject({
      mode: 'replay', frames: [testFrame(1, { channel_id: 'C' })], latestSeq: 1,
    });
  });

  it('honors exact positive maxTotalBytes and evicts a single oversized frame', () => {
    for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => new CiphertextRingBuffer({ maxTotalBytes: bad })).toThrow('invalid_max_total_bytes');
    }
    const rb = new CiphertextRingBuffer({ maxTotalBytes: 64, ttlMs: 600_000 });
    const oversized = testFrame(1, { nonce: '中文🔐'.repeat(10) });
    expect(frameBytes(oversized)).toBeGreaterThan(64);
    rb.push(oversized, 1000);
    expect(rb.stats().totalBytes).toBeLessThanOrEqual(64);
    expect(rb.stats().totalBytes).toBe(0);
    expect(rb.pullAfter('h1', 'd1', 'host', 0, 1000).mode).toBe('resync_required');
  });

  it('accounts exact UTF-8 byte lengths for multibyte frames', () => {
    const text = '中文🔐';
    expect(Buffer.byteLength(text, 'utf-8')).toBeGreaterThan(text.length);
    const f1 = testFrame(1, { nonce: text });
    const f2 = testFrame(2, { nonce: text });
    const f3 = testFrame(3, { nonce: text });
    const b1 = frameBytes(f1);
    const b2 = frameBytes(f2);
    const b3 = frameBytes(f3);
    const rb = new CiphertextRingBuffer({ maxTotalBytes: b1 + b2, maxPerKey: 100, ttlMs: 600_000 });
    rb.push(f1, 1000);
    expect(rb.stats().totalBytes).toBe(b1);
    rb.push(f2, 1000);
    expect(rb.stats().totalBytes).toBe(b1 + b2);
    rb.push(f3, 1000);
    expect(rb.stats().totalBytes).toBe(b2 + b3);
    expect(rb.pullAfter('h1', 'd1', 'host', 1, 1000)).toMatchObject({ mode: 'replay', frames: [f2, f3] });
    rb.purgeChannel('h1', 'd1');
    expect(rb.stats().totalBytes).toBe(0);
  });
});

describe('metrics collector', () => {
  it('reports aggregate counters and uptime only', () => {
    const collector = new RelayMetricsCollector(() => 5000);
    collector.inc('routed_frames', 3);
    const snapshot = collector.snapshot({
      draining: false,
      onlineHosts: 1,
      onlineClients: 2,
      bufferedBytes: 128,
      bufferedBuckets: 1,
      nowMs: () => 9500,
    });
    expect(snapshot).toEqual({
      schema: 'synodx-relay-metrics/1',
      mode: 'zero_knowledge_blind_relay',
      draining: false,
      uptime_sec: 4,
      online_hosts: 1,
      online_clients: 2,
      buffered_bytes: 128,
      buffered_buckets: 1,
      counters: {
        routed_frames: 3,
        replayed_frames: 0,
        resync_required_count: 0,
        revoked_channels: 0,
        auth_rejected_count: 0,
        rate_limited_upgrades: 0,
        rate_limited_frames: 0,
        rate_limited_egress: 0,
        connection_cap_rejected: 0,
        schema_violations: 0,
        identity_mismatches: 0,
        wecom_egress_ok: 0,
        wecom_egress_err: 0,
      },
    });
  });
});

describe('deterministic graceful shutdown', () => {
  let relay: BlindRelayInstance | null = null;
  const openSockets: net.Socket[] = [];

  afterEach(async () => {
    if (relay) {
      await relay.close({ drainTimeoutMs: 50 });
      relay = null;
    }
    for (const socket of openSockets.splice(0)) {
      if (!socket.destroyed) socket.destroy();
    }
  });

  it('destroys pending async-auth upgrade sockets at deadline with zero late admission', async () => {
    let resolveVerify!: (payload: RelayTicketPayload) => void;
    let verifyCalls = 0;
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      verifyTicketFn: () => {
        verifyCalls += 1;
        return new Promise<RelayTicketPayload>((resolve) => {
          resolveVerify = resolve;
        });
      },
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const pending = await startRawUpgrade(bound.port, '/ws?role=client&host_id=h1&device_id=d1&ticket=pending');
    openSockets.push(pending.socket);
    await new Promise<void>((resolve) => {
      const poll = () => (verifyCalls > 0 ? resolve() : setTimeout(poll, 5));
      poll();
    });

    const socketClosed = new Promise<void>((resolve) => {
      if (pending.socket.destroyed) resolve();
      else pending.socket.once('close', () => resolve());
    });
    const started = Date.now();
    await relay.close({ drainTimeoutMs: 120 });
    expect(Date.now() - started).toBeLessThan(1200);
    await Promise.race([
      socketClosed,
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('socket_not_destroyed')), 500)),
    ]);
    expect(pending.socket.destroyed).toBe(true);
    expect(relay.wss.clients.size).toBe(0);

    resolveVerify({ v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', exp: 9_999_999_999 });
    await new Promise((r) => setTimeout(r, 30));
    expect(relay.wss.clients.size).toBe(0);
  });

  it('exposes 503 /health, closes held peer once, and finishes early on peer close', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET, drainTimeoutMs: 3000 });
    const bound = await relay.listen(0, '127.0.0.1');
    const peer = await connectRawWs(bound.port, '/ws?role=host&host_id=h1', {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    openSockets.push(peer.socket);
    const welcome = await peer.nextFrame();
    expect(welcome.opcode).toBe(1);
    expect(JSON.parse(welcome.payload.toString('utf-8'))).toMatchObject({ type: 'welcome' });

    const started = Date.now();
    const closing = relay.close();
    const health = await fetch(`${bound.httpUrl}/health`);
    expect(health.status).toBe(503);
    expect(await health.json()).toMatchObject({ ok: false, draining: true });
    const closeFrame = await peer.nextFrame();
    expect(closeFrame.opcode).toBe(8);
    expect(closeFrame.payload.readUInt16BE(0)).toBe(1001);
    expect(peer.closeFrameCodes).toEqual([1001]);
    peer.sendClose(1000);
    await closing;
    expect(peer.closeFrameCodes).toEqual([1001]);
    expect(Date.now() - started).toBeLessThan(1500);
  });

  it('aborts in-flight WeCom egress fetch at deadline and resolves cleanly', async () => {
    let fetchStarted!: () => void;
    const startedPromise = new Promise<void>((resolve) => { fetchStarted = resolve; });
    let seenSignal: AbortSignal | undefined;
    const fetchFn = ((_input: string | URL | Request, init?: RequestInit) => {
      seenSignal = init?.signal ?? undefined;
      fetchStarted();
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted_by_shutdown')), { once: true });
      });
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
      drainTimeoutMs: 150,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const egressPromise = fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    });
    await startedPromise;
    const started = Date.now();
    await relay.close();
    const egressRes = await egressPromise;
    expect(Date.now() - started).toBeLessThan(1200);
    expect(seenSignal?.aborted).toBe(true);
    expect(egressRes.status).toBe(503);
    expect(relay.metrics().counters.wecom_egress_err).toBe(1);
  });

  it('makes overlapping close() calls share one idempotent shutdown', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    await relay.listen(0, '127.0.0.1');
    const first = relay.close();
    const second = relay.close({ drainTimeoutMs: 5000 });
    const third = relay.close();
    expect(first).toBe(second);
    expect(second).toBe(third);
    await Promise.all([first, second, third]);
    expect(relay.server.listening).toBe(false);
    expect(relay.wss.clients.size).toBe(0);
  });

  it('never awaits an un-abortable injected fetchFn past the drain deadline', async () => {
    let seenSignal: AbortSignal | undefined;
    let fetchStarted!: () => void;
    const startedPromise = new Promise<void>((resolve) => { fetchStarted = resolve; });
    const fetchFn = ((_input: string | URL | Request, init?: RequestInit) => {
      seenSignal = init?.signal;
      fetchStarted();
      return new Promise<Response>(() => {});
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
      drainTimeoutMs: 3000,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    void fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    }).catch(() => {});
    await startedPromise;

    const started = Date.now();
    await relay.close({ drainTimeoutMs: 100 });
    expect(Date.now() - started).toBeLessThan(500);
    expect(seenSignal?.aborted).toBe(true);
    expect(relay.server.listening).toBe(false);
  });

  it('rejects late admissions when shutdown starts during async upgrade verification', async () => {
    let verifyStarted!: () => void;
    const verifyStartedPromise = new Promise<void>((resolve) => { verifyStarted = resolve; });
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      verifyTicketFn: async () => {
        verifyStarted();
        void relay!.close({ drainTimeoutMs: 80 });
        return { v: 1, host_id: 'h1', device_id: 'd1', role: 'owner', exp: 9_999_999_999 };
      },
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const pending = await startRawUpgrade(bound.port, '/ws?role=client&host_id=h1&device_id=d1&ticket=pending');
    openSockets.push(pending.socket);
    await verifyStartedPromise;
    const started = Date.now();
    await relay.close();
    expect(Date.now() - started).toBeLessThan(500);
    expect(await pending.response).toContain('503 Service Unavailable');
    expect(relay.stats()).toEqual({ onlineHosts: 0, onlineClients: 0, routedFrames: 0 });
    expect(relay.wss.clients.size).toBe(0);
  });

  it('admits zero late connections when shutdown flips inside handleUpgrade callback', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    const originalHandleUpgrade = relay.wss.handleUpgrade.bind(relay.wss);
    relay.wss.handleUpgrade = ((req, socket, head, cb) => {
      void relay!.close({ drainTimeoutMs: 80 });
      originalHandleUpgrade(req, socket, head, cb);
    }) as typeof relay.wss.handleUpgrade;

    const pending = await startRawUpgrade(bound.port, '/ws?role=host&host_id=h1', {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    openSockets.push(pending.socket);
    const started = Date.now();
    await relay.close();
    expect(Date.now() - started).toBeLessThan(500);
    expect(relay.stats()).toEqual({ onlineHosts: 0, onlineClients: 0, routedFrames: 0 });
    expect(relay.wss.clients.size).toBe(0);
  });

  it('aborts an incomplete egress request body at the drain deadline', async () => {
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const socket = net.createConnection({ host: '127.0.0.1', port: bound.port }, () => {
      socket.write([
        'POST /egress/wecom HTTP/1.1',
        `Host: 127.0.0.1:${bound.port}`,
        `X-Synodx-Relay-Auth: Bearer ${HOST_SECRET}`,
        'Content-Type: application/json',
        'Content-Length: 512',
        'Connection: close',
        '',
        '{"corp_id":',
      ].join('\r\n'));
    });
    openSockets.push(socket);
    await new Promise((r) => setTimeout(r, 30));
    const started = Date.now();
    await relay.close({ drainTimeoutMs: 80 });
    expect(Date.now() - started).toBeLessThan(500);
    expect(relay.server.listening).toBe(false);
    expect(relay.wss.clients.size).toBe(0);
  });

  it('aborts a stalled second WeCom fetch and bounds close()', async () => {
    let secondSignal: AbortSignal | undefined;
    let secondStarted!: () => void;
    const secondStartedPromise = new Promise<void>((resolve) => { secondStarted = resolve; });
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      if (String(input).includes('gettoken')) {
        return Promise.resolve(new Response(JSON.stringify({ errcode: 0, access_token: 'tok' }), { status: 200 }));
      }
      secondSignal = init?.signal;
      secondStarted();
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      });
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
      drainTimeoutMs: 3000,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    void fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    }).catch(() => {});
    await secondStartedPromise;

    const started = Date.now();
    await relay.close({ drainTimeoutMs: 80 });
    expect(Date.now() - started).toBeLessThan(500);
    expect(secondSignal?.aborted).toBe(true);
    expect(relay.server.listening).toBe(false);
  });

  it('forcibly terminates a WS peer that never acknowledges the 1001 close frame', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET, drainTimeoutMs: 3000 });
    const bound = await relay.listen(0, '127.0.0.1');
    const peer = await connectRawWs(bound.port, '/ws?role=host&host_id=h1', {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    openSockets.push(peer.socket);
    const welcome = await peer.nextFrame();
    expect(JSON.parse(welcome.payload.toString('utf-8'))).toMatchObject({ type: 'welcome' });

    const socketClosed = new Promise<void>((resolve) => {
      if (peer.socket.destroyed) resolve();
      else peer.socket.once('close', () => resolve());
    });
    const started = Date.now();
    await relay.close({ drainTimeoutMs: 80 });
    const closeFrame = await peer.nextFrame();
    expect(closeFrame.opcode).toBe(8);
    expect(closeFrame.payload.readUInt16BE(0)).toBe(1001);
    await Promise.race([
      socketClosed,
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('peer_not_terminated')), 500)),
    ]);
    expect(Date.now() - started).toBeLessThan(500);
    expect(peer.closeFrameCodes).toEqual([1001]);
    expect(relay.wss.clients.size).toBe(0);
  });

  it('lets in-flight WeCom egress finish during the grace period with no premature abort', async () => {
    let firstFetchStarted!: () => void;
    const firstFetchStartedPromise = new Promise<void>((resolve) => { firstFetchStarted = resolve; });
    const seenAborted: boolean[] = [];
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      seenAborted.push(init?.signal?.aborted === true);
      const body = String(input).includes('gettoken')
        ? JSON.stringify({ errcode: 0, access_token: 'tok' })
        : JSON.stringify({ errcode: 0, errmsg: 'ok' });
      if (String(input).includes('gettoken')) firstFetchStarted();
      return new Promise<Response>((resolve) => {
        setTimeout(() => resolve(new Response(body, { status: 200 })), 40);
      });
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const egressPromise = fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    });
    await firstFetchStartedPromise;
    const started = Date.now();
    const closePromise = relay.close({ drainTimeoutMs: 300 });
    const egressRes = await egressPromise;
    await closePromise;
    expect(Date.now() - started).toBeLessThan(250);
    expect(egressRes.status).toBe(200);
    expect(await egressRes.json()).toEqual({ ok: true });
    expect(seenAborted).toEqual([false, false]);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(1);
    expect(relay.metrics().counters.wecom_egress_err).toBe(0);
  });

  it('aborts a stalled WeCom fetch only after the grace period with 503 relay_draining', async () => {
    let fetchStarted!: () => void;
    const fetchStartedPromise = new Promise<void>((resolve) => { fetchStarted = resolve; });
    let seenSignal: AbortSignal | undefined;
    let abortAt = 0;
    const fetchFn = ((_input: string | URL | Request, init?: RequestInit) => {
      seenSignal = init?.signal;
      fetchStarted();
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          abortAt = Date.now();
          reject(new Error('aborted_by_shutdown'));
        }, { once: true });
      });
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
      drainTimeoutMs: 3000,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const egressPromise = fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    });
    await fetchStartedPromise;
    const started = Date.now();
    const closePromise = relay.close({ drainTimeoutMs: 120 });
    expect(seenSignal?.aborted).toBe(false);
    const egressRes = await egressPromise;
    await closePromise;
    const elapsed = Date.now() - started;
    expect(abortAt - started).toBeGreaterThanOrEqual(110);
    expect(abortAt - started).toBeLessThan(450);
    expect(elapsed).toBeGreaterThanOrEqual(60);
    expect(elapsed).toBeLessThan(400);
    expect(seenSignal?.aborted).toBe(true);
    expect(egressRes.status).toBe(503);
    expect(await egressRes.json()).toEqual({ ok: false, error: 'relay_draining' });
    expect(relay.metrics().counters.wecom_egress_err).toBe(1);
  });

  it('admits zero connections when shutdown starts inside the handleUpgrade callback', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    const orig = relay.wss.handleUpgrade.bind(relay.wss);
    let callbackHits = 0;
    let connectionEvents = 0;
    let closePromise: Promise<void> | null = null;
    let closeStarted = 0;
    let callbackReached!: () => void;
    const callbackReachedPromise = new Promise<void>((resolve) => { callbackReached = resolve; });
    const sentFrames: string[] = [];
    relay.wss.on('connection', () => { connectionEvents += 1; });
    relay.wss.handleUpgrade = ((req, socket, head, cb) => {
      orig(req, socket, head, (ws, upgradeReq) => {
        callbackHits += 1;
        const origSend = ws.send.bind(ws);
        ws.send = ((data: unknown, ...rest: unknown[]) => {
          sentFrames.push(String(data));
          return (origSend as (...a: unknown[]) => unknown)(data, ...rest);
        }) as typeof ws.send;
        closeStarted = Date.now();
        closePromise = relay!.close({ drainTimeoutMs: 100 });
        callbackReached();
        cb(ws, upgradeReq);
      });
    }) as typeof relay.wss.handleUpgrade;

    const pending = await startRawUpgrade(bound.port, '/ws?role=host&host_id=h1', {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    openSockets.push(pending.socket);
    await callbackReachedPromise;
    await closePromise;
    expect(Date.now() - closeStarted).toBeLessThan(500);
    expect(sentFrames).toEqual([]);
    expect(callbackHits).toBe(1);
    expect(connectionEvents).toBe(0);
    expect(relay.stats().onlineHosts).toBe(0);
    expect(relay.stats().onlineClients).toBe(0);
    expect(relay.wss.clients.size).toBe(0);
  });

  it('drains an incomplete WeCom egress body with 503 relay_draining and zero fetches', async () => {
    let fetchCalls = 0;
    const fetchFn = (async () => {
      fetchCalls += 1;
      return new Response(JSON.stringify({ errcode: 0, access_token: 'tok' }), { status: 200 });
    }) as typeof fetch;
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    let partialBodyReceived!: () => void;
    const partialBodyPromise = new Promise<void>((resolve) => { partialBodyReceived = resolve; });
    relay.server.prependListener('request', (req) => {
      if (req.method === 'POST' && req.url === '/egress/wecom') {
        req.once('data', () => partialBodyReceived());
      }
    });
    let rawResponse = '';
    let socketClosed!: () => void;
    const socketClosedPromise = new Promise<void>((resolve) => { socketClosed = resolve; });
    const socket = net.createConnection({ host: '127.0.0.1', port: bound.port }, () => {
      socket.write([
        'POST /egress/wecom HTTP/1.1',
        `Host: 127.0.0.1:${bound.port}`,
        `X-Synodx-Relay-Auth: Bearer ${HOST_SECRET}`,
        'Content-Type: application/json',
        'Content-Length: 512',
        'Connection: close',
        '',
        '{"corp_id":"ww1"',
      ].join('\r\n'));
    });
    openSockets.push(socket);
    socket.setEncoding('utf8');
    socket.on('data', (chunk: string) => { rawResponse += chunk; });
    socket.on('close', () => socketClosed());
    await partialBodyPromise;
    expect(rawResponse).toBe('');
    const started = Date.now();
    const closePromise = relay.close({ drainTimeoutMs: 120 });
    await new Promise((r) => setTimeout(r, 30));
    expect(rawResponse).toBe('');
    await closePromise;
    await Promise.race([
      socketClosedPromise,
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('socket_not_closed')), 500)),
    ]);
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(60);
    expect(elapsed).toBeLessThan(500);
    expect(rawResponse).toContain('503 Service Unavailable');
    expect(rawResponse).toContain('relay_draining');
    expect(fetchCalls).toBe(0);
    expect(relay.metrics().counters.wecom_egress_err).toBe(1);
  });

  it('lets a cooperative WeCom egress finish inside the final 20 ms of the grace interval', async () => {
    let tokenFetchStarted!: () => void;
    const tokenFetchStartedPromise = new Promise<void>((resolve) => { tokenFetchStarted = resolve; });
    let resolveToken!: (res: Response) => void;
    const seenAborted: boolean[] = [];
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      seenAborted.push(init?.signal?.aborted === true);
      if (String(input).includes('gettoken')) {
        tokenFetchStarted();
        return new Promise<Response>((resolve) => { resolveToken = resolve; });
      }
      return Promise.resolve(new Response(JSON.stringify({ errcode: 0, errmsg: 'ok' }), { status: 200 }));
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
      drainTimeoutMs: 3000,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    const egressPromise = fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    });
    await tokenFetchStartedPromise;
    const started = Date.now();
    const closePromise = relay.close({ drainTimeoutMs: 120 });
    setTimeout(() => resolveToken(
      new Response(JSON.stringify({ errcode: 0, access_token: 'tok' }), { status: 200 }),
    ), 104);
    const egressRes = await egressPromise;
    await closePromise;
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(100);
    expect(elapsed).toBeLessThan(450);
    expect(egressRes.status).toBe(200);
    expect(await egressRes.json()).toEqual({ ok: true });
    expect(seenAborted).toEqual([false, false]);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(1);
    expect(relay.metrics().counters.wecom_egress_err).toBe(0);
  });

  it('never invokes message/send when a non-cooperative gettoken resolves after shutdown', async () => {
    let tokenCalls = 0;
    let sendCalls = 0;
    let seenSignal: AbortSignal | undefined;
    let resolveToken!: (res: Response) => void;
    let tokenCalled!: () => void;
    const tokenCalledPromise = new Promise<void>((resolve) => { tokenCalled = resolve; });
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      seenSignal = init?.signal;
      if (String(input).includes('gettoken')) {
        tokenCalls += 1;
        tokenCalled();
        return new Promise<Response>((resolve) => { resolveToken = resolve; });
      }
      sendCalls += 1;
      return Promise.resolve(new Response(JSON.stringify({ errcode: 0, errmsg: 'ok' }), { status: 200 }));
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn,
      drainTimeoutMs: 3000,
    });
    const bound = await relay.listen(0, '127.0.0.1');
    void fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    }).catch(() => {});
    await tokenCalledPromise;
    expect(tokenCalls).toBe(1);

    const started = Date.now();
    await relay.close({ drainTimeoutMs: 80 });
    expect(Date.now() - started).toBeLessThan(450);
    expect(seenSignal?.aborted).toBe(true);
    expect(sendCalls).toBe(0);

    resolveToken(new Response(JSON.stringify({ errcode: 0, access_token: 'late-tok' }), { status: 200 }));
    await new Promise((r) => setTimeout(r, 20));
    expect(sendCalls).toBe(0);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(0);
  });
});
