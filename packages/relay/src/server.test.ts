import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http, { type IncomingMessage } from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { Duplex } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  E2EE_FRAME_SCHEMA,
  decodeWeComActionKey,
  deriveE2eeSession,
  generateX25519KeyPair,
  mintRelayTicket,
  verifyRelayTicket,
  verifyRelayTicketWithMeta,
  type E2eeWireFrame,
  type RelayTicketPayload,
} from '@synodx/protocol';
import { WebSocket } from 'ws';
import { buildRelayStartupLog, resolveRelayCliConfig } from './cli.js';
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
import { WeComCallbackTunnel } from './wecomCallbackTunnel.js';
import { WeComTokenCache, validateWeComUrl } from './wecomEgress.js';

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

const CALLBACK_HOST_ID = 'host-cb';
const CALLBACK_QUERY = 'msg_signature=5a1234&timestamp=1700000000&nonce=nonce123';
const CALLBACK_GET_PATH = `/callback/wecom?${CALLBACK_QUERY}&echostr=echo-value`;
const CALLBACK_POST_PATH = `/callback/wecom?${CALLBACK_QUERY}`;

function callbackOptions(overrides: Partial<BlindRelayOptions> = {}): BlindRelayOptions {
  return {
    hostSecret: HOST_SECRET,
    ticketSecret: TICKET_SECRET,
    enableWeComCallback: true,
    wecomCallbackHostId: CALLBACK_HOST_ID,
    wecomCallbackTimeoutMs: 3000,
    callbackRateLimit: { capacity: 1000, refillPerSec: 1000 },
    ...overrides,
  };
}

function attachFrameCollector(ws: WebSocket): Record<string, unknown>[] {
  const frames: Record<string, unknown>[] = [];
  ws.on('message', (data) => {
    frames.push(JSON.parse(data.toString('utf-8')) as Record<string, unknown>);
  });
  return frames;
}

function callbackReqFrames(frames: Record<string, unknown>[]): Record<string, unknown>[] {
  return frames.filter((f) => f.type === 'wecom_callback_req');
}

async function waitUntil(check: () => boolean, timeoutMs = 1000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() >= deadline) throw new Error('wait_until_timeout');
    await new Promise((r) => setTimeout(r, 5));
  }
}

function sendSlowPost(port: number, path: string, beforeBody: () => void): Promise<{
  status: number; headers: http.IncomingHttpHeaders; body: string;
}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path, method: 'POST', headers: { 'Content-Length': '7' } },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf-8'),
        }));
      },
    );
    req.on('error', reject);
    req.write('<x>');
    setTimeout(() => {
      beforeBody();
      req.end('</x>');
    }, 25);
  });
}

function createHashSha256(raw: string): string {
  return createHash('sha256').update(raw, 'utf8').digest('hex');
}

interface PartialPost {
  socket: net.Socket;
  response(): string;
  closed: Promise<void>;
}

function openPartialPost(
  port: number,
  target: string,
  headers: Record<string, string>,
  initialBody: string,
  contentLength: number,
): PartialPost {
  let raw = '';
  let closedResolve!: () => void;
  const closed = new Promise<void>((resolve) => { closedResolve = resolve; });
  const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
    socket.write([
      `POST ${target} HTTP/1.1`,
      `Host: 127.0.0.1:${port}`,
      ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
      `Content-Length: ${contentLength}`,
      'Connection: close',
      '',
      initialBody,
    ].join('\r\n'));
  });
  socket.setEncoding('utf8');
  socket.on('data', (chunk: string) => { raw += chunk; });
  socket.on('close', () => closedResolve());
  socket.on('error', () => closedResolve());
  return { socket, response: () => raw, closed };
}

function settleWithin(promise: Promise<void>, timeoutMs = 1000): Promise<void> {
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => setTimeout(() => reject(new Error('settlement_timeout')), timeoutMs)),
  ]);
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
        rotated_channels: 0,
        prev_host_secret_auths: 0,
        prev_ticket_secret_auths: 0,
        auth_rejected_count: 0,
        rate_limited_upgrades: 0,
        rate_limited_frames: 0,
        rate_limited_egress: 0,
        connection_cap_rejected: 0,
        schema_violations: 0,
        identity_mismatches: 0,
        wecom_egress_ok: 0,
        wecom_egress_err: 0,
        wecom_callback_ok: 0,
        wecom_callback_err: 0,
        wecom_callback_timeout: 0,
        rate_limited_callbacks: 0,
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

describe('WeCom callback tunnel local admission guards (AC-S6-03b)', () => {
  let relay: BlindRelayInstance | null = null;
  const openWsList: WebSocket[] = [];
  const rawSockets: net.Socket[] = [];

  afterEach(async () => {
    if (relay) {
      await relay.close({ drainTimeoutMs: 100 });
      relay = null;
    }
    for (const ws of openWsList.splice(0)) {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) ws.terminate();
    }
    for (const socket of rawSockets.splice(0)) {
      if (!socket.destroyed) socket.destroy();
    }
  });

  async function connectHost(instance: BlindRelayInstance, bound: Awaited<ReturnType<BlindRelayInstance['listen']>>) {
    const ws = await openWs(`${bound.wsUrl}?role=host&host_id=${CALLBACK_HOST_ID}`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    openWsList.push(ws);
    await nextJson(ws);
    return { ws, frames: attachFrameCollector(ws) };
  }

  it('returns 404 with no-store/nosniff when callback support is disabled', async () => {
    relay = createBlindRelayServer(callbackOptions({ enableWeComCallback: false }));
    const bound = await relay.listen(0, '127.0.0.1');
    const res = await fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    expect(res.status).toBe(404);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(relay.metrics().counters.wecom_callback_err).toBe(0);
  });

  it('returns 503 relay_draining when draining with zero host forwarding', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const rawHost = await connectRawWs(bound.port, `/ws?role=host&host_id=${CALLBACK_HOST_ID}`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    rawSockets.push(rawHost.socket);
    expect(JSON.parse((await rawHost.nextFrame()).payload.toString('utf-8'))).toMatchObject({ type: 'welcome' });
    const closePromise = relay.close({ drainTimeoutMs: 200 });

    const res = await fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ ok: false, error: 'relay_draining' });
    await closePromise;
  });

  it('returns 405 with Allow: GET, POST for PUT and DELETE with zero host forwarding', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);

    for (const method of ['PUT', 'DELETE']) {
      const res = await fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`, { method });
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe('GET, POST');
    }
    expect(callbackReqFrames(frames)).toHaveLength(0);
  });

  it('returns 429 with Retry-After and increments rate_limited_callbacks', async () => {
    relay = createBlindRelayServer(callbackOptions({
      callbackRateLimit: { capacity: 1, refillPerSec: 0.001 },
    }));
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames, ws } = await connectHost(relay, bound);

    const firstPromise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    await waitUntil(() => callbackReqFrames(frames).length === 1);
    const firstFrame = callbackReqFrames(frames)[0]!;
    ws.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: firstFrame.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'ok',
    }));
    const first = await firstPromise;
    expect(first.status).toBe(200);
    expect(await first.text()).toBe('ok');

    const before = callbackReqFrames(frames).length;
    const second = await fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    expect(second.status).toBe(429);
    expect(Number(second.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    expect(await second.json()).toMatchObject({ ok: false, error: 'rate_limit_exceeded' });
    expect(callbackReqFrames(frames)).toHaveLength(before);
    expect(relay.metrics().counters.rate_limited_callbacks).toBe(1);
  });

  it('returns 400 on missing or malformed query params with zero host forwarding', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);
    const badPaths = [
      '/callback/wecom',
      `/callback/wecom?${CALLBACK_QUERY}`,
      '/callback/wecom?msg_signature=5a1234&timestamp=1&echostr=e',
      `/callback/wecom?${CALLBACK_QUERY}&echostr=a&echostr=b`,
      `/callback/wecom?${CALLBACK_QUERY}&echostr=`,
      '/callback/wecom?msg_signature=s&timestamp=1&nonce=&echostr=e',
    ];
    for (const badPath of badPaths) {
      const res = await fetch(`${bound.httpUrl}${badPath}`);
      expect(res.status).toBe(400);
    }
    const postBad = await fetch(`${bound.httpUrl}/callback/wecom?msg_signature=s&timestamp=1`, {
      method: 'POST', body: '<xml/>',
    });
    expect(postBad.status).toBe(400);
    expect(callbackReqFrames(frames)).toHaveLength(0);
    expect(relay.metrics().counters.wecom_callback_err).toBe(badPaths.length + 1);
  });

  it('returns 413 for POST body > 32768 UTF-8 bytes with zero host forwarding', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);

    const oversize = await fetch(`${bound.httpUrl}${CALLBACK_POST_PATH}`, {
      method: 'POST', body: 'x'.repeat(32769),
    });
    expect(oversize.status).toBe(413);
    expect(callbackReqFrames(frames)).toHaveLength(0);
    expect(relay.metrics().counters.wecom_callback_err).toBe(1);

    const exactPromise = fetch(`${bound.httpUrl}${CALLBACK_POST_PATH}`, {
      method: 'POST', body: 'x'.repeat(32768),
    });
    await waitUntil(() => callbackReqFrames(frames).length === 1);
    const exactFrame = callbackReqFrames(frames)[0]!;
    expect(exactFrame.raw_body).toHaveLength(32768);
    openWsList[0]!.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: exactFrame.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'ok',
    }));
    expect((await exactPromise).status).toBe(200);
  });

  it('returns 503 when pending map is saturated at 64', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);

    const inflight: Promise<Response>[] = [];
    for (let i = 0; i < 64; i += 1) inflight.push(fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`));
    await waitUntil(() => callbackReqFrames(frames).length === 64);

    const rejected = await fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    expect(rejected.status).toBe(503);
    expect(await rejected.json()).toMatchObject({ ok: false, error: 'callback_capacity_exceeded' });
    expect(callbackReqFrames(frames)).toHaveLength(64);
    expect(relay.metrics().counters.wecom_callback_err).toBe(1);

    for (const frame of callbackReqFrames(frames)) {
      const hostWs = openWsList[0]!;
      hostWs.send(JSON.stringify({
        type: 'wecom_callback_res', callback_id: frame.callback_id,
        status: 200, content_type: 'text/plain; charset=utf-8', body: 'ok',
      }));
    }
    for (const pending of inflight) expect((await pending).status).toBe(200);
  });

  it('returns 503 when the target host is offline', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const res = await fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    expect(res.status).toBe(503);
    expect(relay.metrics().counters.wecom_callback_err).toBe(1);
  });

  it('returns 504 when post-body-read remainingMs floors fractional 0.5ms to 0', async () => {
    let now = 1000;
    relay = createBlindRelayServer(callbackOptions({ nowMs: () => now }));
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);

    const result = await sendSlowPost(bound.port, CALLBACK_POST_PATH, () => {
      now += 2999.5;
    });
    expect(result.status).toBe(504);
    expect(callbackReqFrames(frames)).toHaveLength(0);
    expect(relay.metrics().counters.wecom_callback_timeout).toBe(1);
  });

  it('rejects malformed wire-level query values with 400 and zero host forwarding', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);
    const badQueries = [
      'msg_signature=%20%20&timestamp=1700000000&nonce=nonce123&echostr=echo-value',
      'msg_signature=5a1234&timestamp=abc&nonce=nonce123&echostr=echo-value',
      'msg_signature=bad!&timestamp=1700000000&nonce=nonce123&echostr=echo-value',
      'msg_signature=5a1234&timestamp=1700000000&nonce=bad%20nonce&echostr=echo-value',
      'msg_signature=5a1234&timestamp=1700000000&nonce=nonce123&echostr=bad%20echo',
    ];
    for (let i = 0; i < badQueries.length; i += 1) {
      const res = await fetch(`${bound.httpUrl}/callback/wecom?${badQueries[i]}`);
      expect(res.status).toBe(400);
      expect(relay.metrics().counters.wecom_callback_err).toBe(i + 1);
    }
    expect(callbackReqFrames(frames)).toHaveLength(0);
  });

  it('bounds a held partial POST body by the deadline with 504 and zero host forwards', async () => {
    relay = createBlindRelayServer(callbackOptions({ wecomCallbackTimeoutMs: 90 }));
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);
    const partial = openPartialPost(
      bound.port, CALLBACK_POST_PATH,
      { 'Content-Type': 'application/xml' }, '<xml><Encrypt>', 128,
    );
    rawSockets.push(partial.socket);
    await settleWithin(partial.closed);
    expect(partial.response()).toContain('504 Gateway Timeout');
    expect(partial.response()).toContain('wecom_callback_timeout');
    expect(callbackReqFrames(frames)).toHaveLength(0);
    expect(relay.metrics().counters.wecom_callback_timeout).toBe(1);
    expect(relay.metrics().counters.wecom_callback_err).toBe(0);
  });

  it('settles a held partial POST body with 503 relay_draining on shutdown', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { frames } = await connectHost(relay, bound);
    const partial = openPartialPost(
      bound.port, CALLBACK_POST_PATH,
      { 'Content-Type': 'application/xml' }, '<xml><Encrypt>', 128,
    );
    rawSockets.push(partial.socket);
    await new Promise((r) => setTimeout(r, 30));
    expect(partial.response()).toBe('');

    const started = Date.now();
    const closePromise = relay.close({ drainTimeoutMs: 120 });
    await settleWithin(partial.closed);
    await closePromise;
    expect(Date.now() - started).toBeLessThan(600);
    expect(partial.response()).toContain('503 Service Unavailable');
    expect(partial.response()).toContain('relay_draining');
    expect(callbackReqFrames(frames)).toHaveLength(0);
    expect(relay.metrics().counters.wecom_callback_timeout).toBe(0);
  });

  it('emits all four Node 24 req.complete / res.writableEnded close-state transitions', async () => {
    const states: Array<[boolean, boolean]> = [[true, true], [false, true], [true, false], [false, false]];
    for (const [complete, writableEnded] of states) {
      const shutdownController = new AbortController();
      const metrics = new RelayMetricsCollector(() => 1000);
      const hosts = new Map<string, { ws: WebSocket; since: number }>();
      const fakeWs = { readyState: WebSocket.OPEN, send: vi.fn() } as unknown as WebSocket;
      hosts.set(CALLBACK_HOST_ID, { ws: fakeWs, since: 1 });
      const tunnel = new WeComCallbackTunnel(
        { enableWeComCallback: true, wecomCallbackHostId: CALLBACK_HOST_ID, callbackTimeoutMs: 3000 },
        { draining: false, hosts, metrics, shutdownController, nowMs: () => 1000, notifyDrainWaiters: vi.fn() },
      );
      const pending = (tunnel as unknown as { pending: Map<string, unknown> }).pending;
      const req = new EventEmitter() as unknown as IncomingMessage;
      Object.assign(req, { complete, url: CALLBACK_GET_PATH, method: 'GET' });
      const res = new EventEmitter() as unknown as import('node:http').ServerResponse;
      Object.assign(res, { headersSent: false, writableEnded, destroyed: false, writeHead: vi.fn(), end: vi.fn() });

      const promise = tunnel.handle(req, res);
      await waitUntil(() => pending.size === 1);
      expect(req.listenerCount('close')).toBe(1);
      expect(res.listenerCount('close')).toBe(1);
      req.emit('close');
      res.emit('close');
      if (complete && writableEnded) {
        expect(pending.size).toBe(1);
        tunnel.abortAll();
        expect(await promise).toBe(503);
      } else {
        expect(await promise).toBe(0);
      }
      expect(pending.size).toBe(0);
      expect(req.listenerCount('close')).toBe(0);
      expect(res.listenerCount('close')).toBe(0);
      shutdownController.abort();
    }
  });
});

describe('WeCom callback tunnel forwarding and socket ownership (AC-S6-03b)', () => {
  let relay: BlindRelayInstance | null = null;
  const openWsList: WebSocket[] = [];

  afterEach(async () => {
    if (relay) {
      await relay.close({ drainTimeoutMs: 100 });
      relay = null;
    }
    for (const ws of openWsList.splice(0)) {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) ws.terminate();
    }
  });

  async function connectHost(bound: Awaited<ReturnType<BlindRelayInstance['listen']>>, hostId = CALLBACK_HOST_ID) {
    const ws = await openWs(`${bound.wsUrl}?role=host&host_id=${hostId}`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    openWsList.push(ws);
    await nextJson(ws);
    return { ws, frames: attachFrameCollector(ws) };
  }

  it('forwards GET challenge and POST encrypted XML with allowlisted relayed responses', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { ws, frames } = await connectHost(bound);

    const getPromise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    await waitUntil(() => callbackReqFrames(frames).length === 1);
    const getReq = callbackReqFrames(frames)[0]!;
    expect(getReq).toMatchObject({
      type: 'wecom_callback_req', method: 'GET',
      query: { msg_signature: '5a1234', timestamp: '1700000000', nonce: 'nonce123', echostr: 'echo-value' },
    });
    expect(getReq.raw_body).toBeUndefined();
    expect(typeof getReq.callback_id).toBe('string');
    expect(getReq.remaining_ms).toBeGreaterThan(0);
    ws.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: getReq.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'echo-value',
    }));
    const getRes = await getPromise;
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get('content-type')).toBe('text/plain; charset=utf-8');
    expect(getRes.headers.get('cache-control')).toBe('no-store');
    expect(getRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(await getRes.text()).toBe('echo-value');
    expect(relay.metrics().counters.wecom_callback_ok).toBe(1);

    const postPromise = fetch(`${bound.httpUrl}${CALLBACK_POST_PATH}`, {
      method: 'POST', body: '<xml><Encrypt>abc</Encrypt></xml>',
    });
    await waitUntil(() => callbackReqFrames(frames).length === 2);
    const postReq = callbackReqFrames(frames)[1]!;
    expect(postReq).toMatchObject({ method: 'POST', raw_body: '<xml><Encrypt>abc</Encrypt></xml>' });
    expect(postReq.query).toEqual({ msg_signature: '5a1234', timestamp: '1700000000', nonce: 'nonce123' });
    ws.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: postReq.callback_id,
      status: 400, content_type: 'application/xml; charset=utf-8', body: '<xml>err</xml>',
    }));
    const postRes = await postPromise;
    expect(postRes.status).toBe(400);
    expect(postRes.headers.get('content-type')).toBe('application/xml; charset=utf-8');
    expect(postRes.headers.get('cache-control')).toBe('no-store');
    expect(await postRes.text()).toBe('<xml>err</xml>');
    expect(relay.metrics().counters.wecom_callback_err).toBe(1);
  });

  it('maps host response allowlist violations to 502 with zero body leakage', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { ws, frames } = await connectHost(bound);

    const badResponses = [
      { status: 302, content_type: 'text/plain; charset=utf-8', body: 'SECRET_REDIRECT' },
      { status: 200, content_type: 'text/html', body: 'SECRET_HTML' },
      { status: 200, content_type: 'text/plain; charset=utf-8', body: 'A'.repeat(16385) },
    ];
    for (let i = 0; i < badResponses.length; i += 1) {
      const promise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
      await waitUntil(() => callbackReqFrames(frames).length === i + 1);
      const req = callbackReqFrames(frames)[i]!;
      ws.send(JSON.stringify({ type: 'wecom_callback_res', callback_id: req.callback_id, ...badResponses[i] }));
      const res = await promise;
      expect(res.status).toBe(502);
      expect(res.headers.get('content-type')).toBe('text/plain; charset=utf-8');
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(await res.text()).toBe('wecom_callback_bad_response');
    }
    expect(relay.metrics().counters.wecom_callback_err).toBe(3);
  });

  it('rejects non-string host body and content_type fail-closed with 502', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { ws, frames } = await connectHost(bound);
    const badResponses: Record<string, unknown>[] = [
      { body: null },
      { body: 123 },
      { body: {} },
      { body: ['a'] },
      { content_type: 123 },
      { content_type: '', body: 'ok' },
      { content_type: 'text/html', body: 'ok' },
    ];
    for (let i = 0; i < badResponses.length; i += 1) {
      const promise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
      await waitUntil(() => callbackReqFrames(frames).length === i + 1);
      const req = callbackReqFrames(frames)[i]!;
      ws.send(JSON.stringify({ type: 'wecom_callback_res', callback_id: req.callback_id, status: 200, ...badResponses[i] }));
      const res = await promise;
      expect(res.status).toBe(502);
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(await res.text()).toBe('wecom_callback_bad_response');
      expect(relay.metrics().counters.wecom_callback_err).toBe(i + 1);
      ws.send(JSON.stringify({
        type: 'wecom_callback_res', callback_id: req.callback_id,
        status: 200, content_type: 'text/plain; charset=utf-8', body: 'LATE',
      }));
    }
    expect(relay.metrics().counters.wecom_callback_ok).toBe(0);
    expect(relay.metrics().counters.wecom_callback_err).toBe(badResponses.length);
  });

  it('times out host callbacks with 504 and cleans pending state', async () => {
    relay = createBlindRelayServer(callbackOptions({ wecomCallbackTimeoutMs: 60 }));
    const bound = await relay.listen(0, '127.0.0.1');
    await connectHost(bound);

    const res = await fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    expect(res.status).toBe(504);
    expect(relay.metrics().counters.wecom_callback_timeout).toBe(1);
  });

  it('preserves overlapping callbacks and concurrent egress while settling one callback exactly once', async () => {
    let releaseEgress!: () => void;
    const egressGate = new Promise<void>((resolve) => { releaseEgress = resolve; });
    let egressHeld!: () => void;
    const egressHeldPromise = new Promise<void>((resolve) => { egressHeld = resolve; });
    const fetchFn = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes('gettoken')) return new Response(JSON.stringify({ errcode: 0, access_token: 'tok' }), { status: 200 });
      egressHeld();
      await egressGate;
      return new Response(JSON.stringify({ errcode: 0, errmsg: 'ok' }), { status: 200 });
    }) as typeof fetch;

    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn }));
    const bound = await relay.listen(0, '127.0.0.1');
    const { ws, frames } = await connectHost(bound);

    const callbackPath = (nonce: string) =>
      `/callback/wecom?msg_signature=5a1234&timestamp=1700000000&nonce=${nonce}&echostr=echo-value`;
    const aPromise = fetch(`${bound.httpUrl}${callbackPath('a')}`);
    const bPromise = fetch(`${bound.httpUrl}${callbackPath('b')}`);
    const egressPromise = fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    });
    await waitUntil(() => callbackReqFrames(frames).length === 2);
    await settleWithin(egressHeldPromise);
    const aReq = callbackReqFrames(frames).find((f) => f.query && (f.query as Record<string, unknown>).nonce === 'a');
    const bReq = callbackReqFrames(frames).find((f) => f.query && (f.query as Record<string, unknown>).nonce === 'b');
    expect(aReq).toBeDefined();
    expect(bReq).toBeDefined();

    let aDone = false;
    let bDone = false;
    let egressDone = false;
    void aPromise.then(() => { aDone = true; });
    void bPromise.then(() => { bDone = true; });
    void egressPromise.then(() => { egressDone = true; });

    ws.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: aReq!.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'A',
    }));
    await waitUntil(() => aDone);
    await expect((await aPromise).text()).resolves.toBe('A');
    expect(bDone).toBe(false);
    expect(egressDone).toBe(false);

    ws.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: bReq!.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'B',
    }));
    await waitUntil(() => bDone);
    await expect((await bPromise).text()).resolves.toBe('B');
    expect(egressDone).toBe(false);

    releaseEgress();
    expect((await egressPromise).status).toBe(200);
    expect(relay.metrics().counters.wecom_callback_ok).toBe(2);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(1);

    // Fast quiescent close proves activeHttpRequests (and pending callback/token maps) are drained.
    const closeStart = Date.now();
    await relay.close({ drainTimeoutMs: 200 });
    expect(Date.now() - closeStart).toBeLessThan(100);
    relay = null;
  });

  it('aborts ONLY callbacks bound to the replaced host socket on 4001', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const oldHost = await connectHost(bound);

    const oldPromise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    await waitUntil(() => callbackReqFrames(oldHost.frames).length === 1);

    const newHost = await connectHost(bound);
    const oldRes = await oldPromise;
    expect(oldRes.status).toBe(503);
    expect(await oldRes.json()).toEqual({ ok: false, error: 'relay_draining' });
    expect(callbackReqFrames(newHost.frames)).toHaveLength(0);

    const newPromise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    await waitUntil(() => callbackReqFrames(newHost.frames).length === 1);
    const newReq = callbackReqFrames(newHost.frames)[0]!;
    newHost.ws.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: newReq.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'new-host',
    }));
    const newRes = await newPromise;
    expect(newRes.status).toBe(200);
    expect(await newRes.text()).toBe('new-host');
    expect(relay.metrics().counters.wecom_callback_ok).toBe(1);
  });

  it('rejects client-role wecom_callback_res spoofing without settling pending callback', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    const { ws, frames } = await connectHost(bound);
    const ticket = await mintRelayTicket(TICKET_SECRET, { hostId: CALLBACK_HOST_ID, deviceId: 'dev-1', role: 'owner' });
    const clientWs = await openWs(`${bound.wsUrl}?role=client&host_id=${CALLBACK_HOST_ID}&device_id=dev-1&ticket=${encodeURIComponent(ticket)}`);
    openWsList.push(clientWs);
    await nextJson(clientWs);
    const clientFrames = attachFrameCollector(clientWs);

    let settled = false;
    const callbackPromise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`).then((res) => {
      settled = true;
      return res;
    });
    await waitUntil(() => callbackReqFrames(frames).length === 1);
    const req = callbackReqFrames(frames)[0]!;
    clientWs.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: req.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'SPOOFED',
    }));
    await waitUntil(() => clientFrames.some((f) => f.type === 'error'));
    expect(clientFrames.find((f) => f.type === 'error')).toMatchObject({ code: 'callback_identity_mismatch' });
    expect(relay.metrics().counters.identity_mismatches).toBe(1);
    expect(settled).toBe(false);

    ws.send(JSON.stringify({
      type: 'wecom_callback_res', callback_id: req.callback_id,
      status: 200, content_type: 'text/plain; charset=utf-8', body: 'REAL',
    }));
    const realRes = await callbackPromise;
    expect(await realRes.text()).toBe('REAL');
  });

  it('aborts in-flight callbacks with 503 relay_draining on shutdown', async () => {
    relay = createBlindRelayServer(callbackOptions());
    const bound = await relay.listen(0, '127.0.0.1');
    await connectHost(bound);

    const callbackPromise = fetch(`${bound.httpUrl}${CALLBACK_GET_PATH}`);
    await new Promise((r) => setTimeout(r, 30));
    const closePromise = relay.close({ drainTimeoutMs: 200 });
    const res = await callbackPromise;
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ ok: false, error: 'relay_draining' });
    await closePromise;
  });

  it('removes exactly its own pending entry and listeners on settle', async () => {
    const now = 1000;
    const shutdownController = new AbortController();
    const metrics = new RelayMetricsCollector(() => now);
    const hosts = new Map<string, { ws: WebSocket; since: number }>();
    const fakeWs = { readyState: WebSocket.OPEN, send: vi.fn() } as unknown as WebSocket;
    hosts.set(CALLBACK_HOST_ID, { ws: fakeWs, since: 1 });
    const tunnel = new WeComCallbackTunnel(
      { enableWeComCallback: true, wecomCallbackHostId: CALLBACK_HOST_ID, callbackTimeoutMs: 3000 },
      {
        draining: false,
        hosts,
        metrics,
        shutdownController,
        nowMs: () => now,
        notifyDrainWaiters: vi.fn(),
      },
    );
    const pending = (tunnel as unknown as { pending: Map<string, unknown> }).pending;
    const req = new EventEmitter() as unknown as IncomingMessage;
    (req as unknown as { complete: boolean }).complete = true;
    const res = new EventEmitter() as unknown as import('node:http').ServerResponse;
    Object.assign(res, { headersSent: false, writableEnded: false, destroyed: false, writeHead: vi.fn(), end: vi.fn() });
    (req as unknown as { url: string; method: string }).url = CALLBACK_GET_PATH;
    (req as unknown as { url: string; method: string }).method = 'GET';

    const promise = tunnel.handle(req, res);
    await waitUntil(() => pending.size === 1);
    const callbackId = Array.from(pending.keys())[0]!;
    expect(req.listenerCount('close')).toBe(1);
    expect(res.listenerCount('close')).toBe(1);
    tunnel.handleHostResponse(fakeWs, CALLBACK_HOST_ID, {
      callback_id: callbackId, status: 200, content_type: 'text/plain; charset=utf-8', body: 'ok',
    });
    expect(await promise).toBe(200);
    expect(pending.size).toBe(0);
    expect(req.listenerCount('close')).toBe(0);
    expect(res.listenerCount('close')).toBe(0);

    tunnel.abortAll();
    expect(metrics.snapshot({ draining: false, onlineHosts: 0, onlineClients: 0, bufferedBytes: 0, bufferedBuckets: 0 }).counters.wecom_callback_err).toBe(0);
    shutdownController.abort();
  });
});

describe('WeCom egress hardening (AC-S6-03b)', () => {
  let relay: BlindRelayInstance | null = null;

  afterEach(async () => {
    if (relay) {
      await relay.close({ drainTimeoutMs: 100 });
      relay = null;
    }
  });

  const interactiveSummary = {
    severity: 'action_required',
    project_id: 'synodx',
    title: '审批请求',
    summary: '请确认',
    action_kind: 'help_request',
    host_id: 'host-a',
    scope_project_id: 'proj-1',
    target_id: 'target-1',
    expected_revision: 7,
    deep_link_fragment: '#/approvals/target-1',
  };

  function egressRequest(overrides: Record<string, unknown> = {}): string {
    return JSON.stringify({
      corp_id: 'ww1',
      corp_secret: 'SUPER_SECRET_CORP_123',
      agent_id: 100001,
      to_user: 'user1',
      url: 'https://pwa.example.com/#/approvals/target-1',
      summary: interactiveSummary,
      ...overrides,
    });
  }

  async function postEgress(httpUrl: string, body: string): Promise<Response> {
    return await fetch(`${httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body,
    });
  }

  it('builds template_card with interactive_buttons and reuses exact task_id across 40014/42001 refresh', async () => {
    let tokenCalls = 0;
    const sends: Record<string, unknown>[] = [];
    const redirectModes: (RequestRedirect | undefined)[] = [];
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      redirectModes.push(init?.redirect);
      const url = String(input);
      if (url.includes('gettoken')) {
        tokenCalls += 1;
        return Promise.resolve(new Response(JSON.stringify({
          errcode: 0, access_token: `tok-${tokenCalls}`, expires_in: 7200,
        }), { status: 200 }));
      }
      sends.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      const errcode = sends.length === 1 ? 40014 : 0;
      return Promise.resolve(new Response(JSON.stringify({ errcode, errmsg: 'SUPER_SECRET_CORP_123 tok-1' }), { status: 200 }));
    }) as typeof fetch;

    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn }));
    const bound = await relay.listen(0, '127.0.0.1');
    const res = await postEgress(bound.httpUrl, egressRequest({
      interactive_buttons: true, task_id: 'sx_fixed_task-1',
    }));
    expect(res.status).toBe(200);
    expect(await res.text()).not.toContain('SUPER_SECRET_CORP_123');
    expect(tokenCalls).toBe(2);
    expect(sends).toHaveLength(2);
    expect(sends[0]).toEqual(sends[1]);
    expect(sends[0]).toMatchObject({
      msgtype: 'template_card',
      template_card: { task_id: 'sx_fixed_task-1', card_type: 'button_interaction' },
    });
    expect(redirectModes.every((mode) => mode === 'error')).toBe(true);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(1);
  });

  it('generates a valid task_id once per egress request and refreshes on 42001', async () => {
    let tokenCalls = 0;
    const sends: Record<string, unknown>[] = [];
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('gettoken')) {
        tokenCalls += 1;
        return Promise.resolve(new Response(JSON.stringify({ errcode: 0, access_token: `t${tokenCalls}`, expires_in: 7200 }), { status: 200 }));
      }
      sends.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return Promise.resolve(new Response(JSON.stringify({ errcode: sends.length === 1 ? 42001 : 0 }), { status: 200 }));
    }) as typeof fetch;

    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn }));
    const bound = await relay.listen(0, '127.0.0.1');
    const res = await postEgress(bound.httpUrl, egressRequest({ interactive_buttons: true }));
    expect(res.status).toBe(200);
    expect(tokenCalls).toBe(2);
    expect(sends).toHaveLength(2);
    const taskId = (sends[0]!.template_card as Record<string, unknown>).task_id;
    expect(typeof taskId).toBe('string');
    expect(taskId).toMatch(/^[A-Za-z0-9_-]{1,128}$/);
    expect((sends[1]!.template_card as Record<string, unknown>).task_id).toBe(taskId);
  });

  it('falls back to legacy textcard when interactive_buttons is absent or false', async () => {
    const sends: Record<string, unknown>[] = [];
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      if (String(input).includes('gettoken')) {
        return Promise.resolve(new Response(JSON.stringify({ errcode: 0, access_token: 't', expires_in: 7200 }), { status: 200 }));
      }
      sends.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return Promise.resolve(new Response(JSON.stringify({ errcode: 0 }), { status: 200 }));
    }) as typeof fetch;

    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn }));
    const bound = await relay.listen(0, '127.0.0.1');
    expect((await postEgress(bound.httpUrl, egressRequest())).status).toBe(200);
    expect((await postEgress(bound.httpUrl, egressRequest({ interactive_buttons: false }))).status).toBe(200);
    expect(sends).toHaveLength(2);
    for (const body of sends) {
      expect(body.msgtype).toBe('textcard');
      expect(body.template_card).toBeUndefined();
    }
  });

  it('enforces allowedPwaOrigins, URL credentials, https-only, and closed sanitized errors', async () => {
    let tokenCalls = 0;
    const fetchFn = ((input: string | URL | Request) => {
      if (String(input).includes('gettoken')) {
        tokenCalls += 1;
        return Promise.resolve(new Response(JSON.stringify({
          errcode: 40001, errmsg: 'invalid corpsecret SUPER_SECRET_CORP_123',
        }), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify({ errcode: 0 }), { status: 200 }));
    }) as typeof fetch;

    relay = createBlindRelayServer(callbackOptions({
      enableWeComEgress: true,
      fetchFn,
      wecomAllowedPwaOrigins: ['https://pwa.example.com'],
    }));
    const bound = await relay.listen(0, '127.0.0.1');

    const cases: Array<[string, string]> = [
      ['https://evil.example.com/x', 'wecom_url_origin_not_allowed'],
      ['https://user:pw@pwa.example.com/x', 'wecom_url_credentials_forbidden'],
      ['http://pwa.example.com/x', 'wecom_url_scheme_invalid'],
      ['ftp://pwa.example.com/x', 'wecom_url_scheme_invalid'],
    ];
    for (const [url, code] of cases) {
      const res = await postEgress(bound.httpUrl, egressRequest({ url }));
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ ok: false, error: code });
    }
    expect(tokenCalls).toBe(0);

    const badButtons = await postEgress(bound.httpUrl, egressRequest({ interactive_buttons: 'yes' }));
    expect(badButtons.status).toBe(400);
    expect(await badButtons.json()).toEqual({ ok: false, error: 'invalid_interactive_buttons' });
    const badTask = await postEgress(bound.httpUrl, egressRequest({ task_id: 'bad id!' }));
    expect(badTask.status).toBe(400);
    expect(await badTask.json()).toEqual({ ok: false, error: 'invalid_wecom_task_id' });

    const tokenErr = await postEgress(bound.httpUrl, egressRequest());
    expect(tokenErr.status).toBe(502);
    expect(await tokenErr.json()).toEqual({ ok: false, error: 'wecom_token_error_40001' });
    const metricsRes = await fetch(`${bound.httpUrl}/metrics`, {
      headers: { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
    });
    expect(await metricsRes.text()).not.toContain('SUPER_SECRET_CORP_123');
  });

  it('allows loopback http only when allowLoopbackWeComUrl is enabled', async () => {
    const fetchFn = ((input: string | URL | Request) => {
      if (String(input).includes('gettoken')) {
        return Promise.resolve(new Response(JSON.stringify({ errcode: 0, access_token: 't', expires_in: 7200 }), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify({ errcode: 0 }), { status: 200 }));
    }) as typeof fetch;
    expect(() => validateWeComUrl('http://127.0.0.1:9000/x')).toThrow('wecom_url_scheme_invalid');
    expect(validateWeComUrl('http://127.0.0.1:9000/x', { allowLoopbackUrl: true })).toBe('http://127.0.0.1:9000/x');

    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn, allowLoopbackWeComUrl: true }));
    const bound = await relay.listen(0, '127.0.0.1');
    expect((await postEgress(bound.httpUrl, egressRequest({ url: 'http://127.0.0.1:9000/x' }))).status).toBe(200);
  });

  it('caches tokens in a bounded hashed-key LRU with strict expires_in cap and generation invalidation', async () => {
    let now = 10_000;
    let tokenCalls = 0;
    let expiresIn = 10000;
    const fetchFn = ((input: string | URL | Request) => {
      expect(String(input)).toMatch(/^https:\/\/qyapi\.weixin\.qq\.com\/cgi-bin\/gettoken\?/);
      tokenCalls += 1;
      return Promise.resolve(new Response(JSON.stringify({
        errcode: 0, access_token: `tok-${tokenCalls}`, expires_in: expiresIn,
      }), { status: 200 }));
    }) as typeof fetch;
    const cache = new WeComTokenCache(fetchFn, () => now);
    const signal = new AbortController().signal;
    const deadline = now + 8000;
    const expectedKey = `ww1:${createHashSha256('s1')}`;

    const first = await cache.getToken('ww1', 's1', signal, deadline);
    expect(first.token).toBe('tok-1');
    expect(first.expiresAt).toBe(now + 7_200_000);
    expect(await cache.getToken('ww1', 's1', signal, deadline)).toBe(first);
    expect(tokenCalls).toBe(1);

    cache.invalidate('ww1', 's1', first.generation + 1);
    expect(await cache.getToken('ww1', 's1', signal, deadline)).toBe(first);
    cache.invalidate('ww1', 's1', first.generation);
    const second = await cache.getToken('ww1', 's1', signal, deadline);
    expect(second.token).toBe('tok-2');
    expect(tokenCalls).toBe(2);

    expiresIn = 120;
    const short = await cache.getToken('ww1', 's2', signal, deadline);
    expect(short.expiresAt).toBe(now + 60_000);
    expiresIn = 60;
    const zero = await cache.getToken('ww1', 's3', signal, deadline);
    expect(zero.expiresAt).toBe(now);

    for (let i = 0; i < 70; i += 1) {
      await cache.getToken('ww1', `secret-${i}`, signal, deadline);
    }
    expect((cache as unknown as { entries: Map<string, unknown> }).entries.has(expectedKey)).toBe(false);
    const entries = (cache as unknown as { entries: Map<string, { token: string }> }).entries;
    expect(entries.size).toBeLessThanOrEqual(64);
    expect([...entries.keys()].every((k) => /^ww1:[a-f0-9]{64}$/.test(k))).toBe(true);
    expect([...entries.keys()].every((k) => !k.includes('SUPER_SECRET_CORP_123'))).toBe(true);
  });

  it('bounds settlement when a non-cooperative fetch ignores the AbortSignal', async () => {
    let sendCalls = 0;
    let resolveSend!: (res: Response) => void;
    const fetchFn = ((input: string | URL | Request) => {
      if (String(input).includes('gettoken')) {
        return Promise.resolve(new Response(JSON.stringify({ errcode: 0, access_token: 'tok', expires_in: 7200 }), { status: 200 }));
      }
      sendCalls += 1;
      return new Promise<Response>((resolve) => { resolveSend = resolve; });
    }) as typeof fetch;
    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn, wecomEgressTimeoutMs: 60 }));
    const bound = await relay.listen(0, '127.0.0.1');
    const started = Date.now();
    const res = await postEgress(bound.httpUrl, egressRequest());
    expect(Date.now() - started).toBeLessThan(400);
    expect(res.status).toBe(504);
    expect(await res.json()).toEqual({ ok: false, error: 'wecom_egress_timeout' });
    resolveSend(new Response(JSON.stringify({ errcode: 0 }), { status: 200 }));
    await new Promise((r) => setTimeout(r, 30));
    expect(sendCalls).toBe(1);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(0);
    expect(relay.metrics().counters.wecom_egress_err).toBe(1);
  });

  it('bounds settlement when res.json() resolves after the operation deadline', async () => {
    let jsonCalls = 0;
    let resolveJson!: (value: { errcode?: number }) => void;
    let jsonStarted!: () => void;
    const jsonStartedPromise = new Promise<void>((resolve) => { jsonStarted = resolve; });
    const fetchFn = ((input: string | URL | Request) => {
      if (String(input).includes('gettoken')) {
        return Promise.resolve(new Response(JSON.stringify({ errcode: 0, access_token: 'tok', expires_in: 7200 }), { status: 200 }));
      }
      jsonCalls += 1;
      jsonStarted();
      return Promise.resolve({
        ok: true, status: 200,
        json: () => new Promise<{ errcode?: number }>((resolve) => { resolveJson = resolve; }),
      } as unknown as Response);
    }) as typeof fetch;
    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn, wecomEgressTimeoutMs: 60 }));
    const bound = await relay.listen(0, '127.0.0.1');
    const started = Date.now();
    const res = await postEgress(bound.httpUrl, egressRequest());
    await settleWithin(jsonStartedPromise);
    expect(Date.now() - started).toBeLessThan(400);
    expect(res.status).toBe(504);
    expect(await res.json()).toEqual({ ok: false, error: 'wecom_egress_timeout' });
    resolveJson({ errcode: 0 });
    await new Promise((r) => setTimeout(r, 30));
    expect(jsonCalls).toBe(1);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(0);
  });

  it('bounds settlement when the deadline expires during a 42001 retry attempt', async () => {
    let tokenCalls = 0;
    let sendCalls = 0;
    let resolveRetry!: (res: Response) => void;
    const fetchFn = ((input: string | URL | Request) => {
      if (String(input).includes('gettoken')) {
        tokenCalls += 1;
        return Promise.resolve(new Response(JSON.stringify({ errcode: 0, access_token: `tok-${tokenCalls}`, expires_in: 7200 }), { status: 200 }));
      }
      sendCalls += 1;
      if (sendCalls === 1) return Promise.resolve(new Response(JSON.stringify({ errcode: 42001 }), { status: 200 }));
      return new Promise<Response>((resolve) => { resolveRetry = resolve; });
    }) as typeof fetch;
    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn, wecomEgressTimeoutMs: 80 }));
    const bound = await relay.listen(0, '127.0.0.1');
    const started = Date.now();
    const res = await postEgress(bound.httpUrl, egressRequest());
    expect(Date.now() - started).toBeLessThan(400);
    expect(res.status).toBe(504);
    expect(await res.json()).toEqual({ ok: false, error: 'wecom_egress_timeout' });
    resolveRetry(new Response(JSON.stringify({ errcode: 0 }), { status: 200 }));
    await new Promise((r) => setTimeout(r, 30));
    expect(sendCalls).toBe(2);
    expect(relay.metrics().counters.wecom_egress_ok).toBe(0);
  });

  it('tracks staggered token waiter deadlines, departures, last-waiter cancellation, and zero leaked timers', async () => {
    let now = 1000;
    let resolveFetch!: (res: Response) => void;
    let fetchStarted!: () => void;
    const fetchStartedPromise = new Promise<void>((resolve) => { fetchStarted = resolve; });
    const fetchFn = (async () => {
      fetchStarted();
      return await new Promise<Response>((resolve) => { resolveFetch = resolve; });
    }) as typeof fetch;
    const cache = new WeComTokenCache(fetchFn, () => now);
    const inflight = (cache as unknown as { inflight: Map<string, {
      deadlineAt: number; maxLifetimeAt: number; timer: unknown;
      waiters: Map<symbol, number>; controller: AbortController;
    }> }).inflight;
    const entries = (cache as unknown as { entries: Map<string, unknown> }).entries;
    const c1 = new AbortController();
    const c2 = new AbortController();
    const c3 = new AbortController();

    const p1 = cache.getToken('ww1', 's1', c1.signal, now + 1000);
    await settleWithin(fetchStartedPromise);
    const p2 = cache.getToken('ww1', 's1', c2.signal, now + 1500);
    const p3 = cache.getToken('ww1', 's1', c3.signal, now + 5000);
    const entry = [...inflight.values()][0]!;
    expect(entry.maxLifetimeAt).toBe(3000);
    expect(entry.deadlineAt).toBe(3000);
    expect(entry.waiters.size).toBe(3);
    const firstTimer = entry.timer;

    c3.abort();
    await expect(p3).rejects.toThrow('wecom_timeout');
    expect(entry.waiters.size).toBe(2);
    expect(entry.deadlineAt).toBe(2500);
    expect(entry.timer).not.toBe(firstTimer);

    c1.abort();
    await expect(p1).rejects.toThrow('wecom_timeout');
    expect(entry.waiters.size).toBe(1);
    c2.abort();
    await expect(p2).rejects.toThrow('wecom_timeout');
    expect(entry.controller.signal.aborted).toBe(true);
    expect(entry.timer).toBeUndefined();
    expect(inflight.size).toBe(0);

    resolveFetch(new Response(JSON.stringify({ errcode: 0, access_token: 'late-tok', expires_in: 7200 }), { status: 200 }));
    await new Promise((r) => setTimeout(r, 20));
    expect(entries.size).toBe(0);
  });

  it('recovers after a stalled signal-ignoring refresh and settles with zero active timers', async () => {
    let now = 1000;
    let phase = 0;
    let resolveStalled!: (res: Response) => void;
    const fetchFn = (async () => {
      phase += 1;
      if (phase === 1) return await new Promise<Response>((resolve) => { resolveStalled = resolve; });
      return new Response(JSON.stringify({ errcode: 0, access_token: `tok-${phase}`, expires_in: 7200 }), { status: 200 });
    }) as typeof fetch;
    const cache = new WeComTokenCache(fetchFn, () => now);
    const inflight = (cache as unknown as { inflight: Map<string, { timer: unknown; controller: AbortController }> }).inflight;
    const c1 = new AbortController();
    const stale = cache.getToken('ww1', 's1', c1.signal, now + 1000);
    await waitUntil(() => phase === 1);
    c1.abort();
    await expect(stale).rejects.toThrow('wecom_timeout');
    expect(inflight.size).toBe(0);

    const c2 = new AbortController();
    const c3 = new AbortController();
    const [first, second] = await Promise.all([
      cache.getToken('ww1', 's1', c2.signal, now + 1000),
      cache.getToken('ww1', 's1', c3.signal, now + 2000),
    ]);
    expect(first.token).toBe('tok-2');
    expect(second.token).toBe('tok-2');
    expect(inflight.size).toBe(0);
    expect([...inflight.values()].every((e) => e.timer === undefined)).toBe(true);
    resolveStalled(new Response(JSON.stringify({ errcode: 0, access_token: 'late-tok', expires_in: 7200 }), { status: 200 }));
    await new Promise((r) => setTimeout(r, 20));
    expect((cache as unknown as { entries: Map<string, { token: string }> }).entries.get(`ww1:${createHashSha256('s1')}`)?.token)
      .toBe('tok-2');
  });

  it('completes a successful shared token refresh across staggered waiters and clears the replacement timer', async () => {
    const now = 1000;
    let resolveFetch!: (res: Response) => void;
    let fetchStarted!: () => void;
    const fetchStartedPromise = new Promise<void>((resolve) => { fetchStarted = resolve; });
    const fetchFn = (async () => {
      fetchStarted();
      return await new Promise<Response>((resolve) => { resolveFetch = resolve; });
    }) as typeof fetch;
    const cache = new WeComTokenCache(fetchFn, () => now);
    const inflight = (cache as unknown as {
      inflight: Map<string, {
        timer: ReturnType<typeof setTimeout> | undefined;
        waiters: Map<symbol, number>;
      }>;
    }).inflight;
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout');
    try {
      const caller1 = new AbortController();
      const p1 = cache.getToken('ww1', 's1', caller1.signal, now + 1000);
      await settleWithin(fetchStartedPromise);
      const retainedEntry = [...inflight.values()][0]!;

      const caller2 = new AbortController();
      const p2 = cache.getToken('ww1', 's1', caller2.signal, now + 5000);
      const replacementTimer = retainedEntry.timer;
      expect(replacementTimer).toBeDefined();

      resolveFetch(new Response(JSON.stringify({ errcode: 0, access_token: 'tok_ok', expires_in: 7200 }), { status: 200 }));
      const [first, second] = await Promise.all([p1, p2]);
      expect(first.token).toBe('tok_ok');
      expect(second.token).toBe('tok_ok');
      expect(retainedEntry.timer).toBeUndefined();
      expect(retainedEntry.waiters.size).toBe(0);
      expect(inflight.size).toBe(0);
      expect(clearSpy).toHaveBeenCalledWith(replacementTimer);
    } finally {
      clearSpy.mockRestore();
    }
  });

  it('distinguishes operation timeout, shutdown, and malformed JSON on incomplete egress bodies with clean listeners', async () => {
    let fetchCalls = 0;
    const fetchFn = (async () => {
      fetchCalls += 1;
      return new Response(JSON.stringify({ errcode: 0, errmsg: 'ok' }), { status: 200 });
    }) as typeof fetch;
    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn, wecomEgressTimeoutMs: 300 }));
    const bound = await relay.listen(0, '127.0.0.1');
    let capturedReq: IncomingMessage | undefined;
    relay.server.prependListener('request', (req) => {
      if (req.method === 'POST' && req.url === '/egress/wecom') capturedReq = req;
    });

    const partial = openPartialPost(
      bound.port, '/egress/wecom',
      { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`, 'Content-Type': 'application/json' },
      '{"corp_id":', 512,
    );
    await settleWithin(partial.closed);
    expect(partial.response()).toContain('504 Gateway Timeout');
    expect(partial.response()).toContain('wecom_egress_timeout');
    expect(fetchCalls).toBe(0);
    // Node's http server may attach its own internal 'clearIncoming' end listener; zero readable listeners leak.
    const assertNoReadableListeners = () => {
      expect(capturedReq!.listenerCount('data')).toBe(0);
      expect(capturedReq!.listenerCount('error')).toBe(0);
      expect(capturedReq!.listeners('end').every((fn) => fn.name === 'clearIncoming')).toBe(true);
    };
    assertNoReadableListeners();

    const malformed = await postEgress(bound.httpUrl, '{"corp_id":');
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toEqual({ ok: false, error: 'invalid_json' });
    assertNoReadableListeners();

    const shutdownPartial = openPartialPost(
      bound.port, '/egress/wecom',
      { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`, 'Content-Type': 'application/json' },
      '{"corp_id":', 512,
    );
    await new Promise((r) => setTimeout(r, 20));
    const closePromise = relay.close({ drainTimeoutMs: 60 });
    await settleWithin(shutdownPartial.closed);
    await closePromise;
    expect(shutdownPartial.response()).toContain('503 Service Unavailable');
    expect(shutdownPartial.response()).toContain('relay_draining');
    assertNoReadableListeners();
    expect(fetchCalls).toBe(0);
  });

  it('decodes both approve and reject action keys on the interactive wire fixture across 42001 refresh', async () => {
    let tokenCalls = 0;
    const sends: Record<string, unknown>[] = [];
    const fetchFn = ((input: string | URL | Request, init?: RequestInit) => {
      if (String(input).includes('gettoken')) {
        tokenCalls += 1;
        return Promise.resolve(new Response(JSON.stringify({
          errcode: 0, access_token: `tok-${tokenCalls}`, expires_in: 7200,
        }), { status: 200 }));
      }
      sends.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return Promise.resolve(new Response(JSON.stringify({ errcode: sends.length === 1 ? 42001 : 0 }), { status: 200 }));
    }) as typeof fetch;

    relay = createBlindRelayServer(callbackOptions({ enableWeComEgress: true, fetchFn }));
    const bound = await relay.listen(0, '127.0.0.1');
    const res = await postEgress(bound.httpUrl, egressRequest({ interactive_buttons: true }));
    expect(res.status).toBe(200);
    expect(tokenCalls).toBe(2);
    expect(sends).toHaveLength(2);

    const firstCard = sends[0]!.template_card as Record<string, unknown>;
    const secondCard = sends[1]!.template_card as Record<string, unknown>;
    expect(firstCard.task_id).toBe(secondCard.task_id);
    expect(firstCard.card_type).toBe('button_interaction');
    for (const card of [firstCard, secondCard]) {
      const buttons = card.button_list as Array<{ key: string }>;
      expect(buttons).toHaveLength(2);
      const approve = decodeWeComActionKey(buttons[0]!.key);
      const reject = decodeWeComActionKey(buttons[1]!.key);
      expect(approve).toEqual({
        decision: 'approve', hostId: 'host-a', projectId: 'proj-1',
        expectedRevision: 7, targetId: 'target-1',
      });
      expect(reject).toEqual({
        decision: 'reject', hostId: 'host-a', projectId: 'proj-1',
        expectedRevision: 7, targetId: 'target-1',
      });
    }
  });
});

describe('resolveRelayCliConfig Relay S6 env vars (AC-S6-03b)', () => {
  it('uses safe fail-closed defaults for all 7 Relay S6 env vars', () => {
    expect(resolveRelayCliConfig({})).toMatchObject({
      enableWeComCallback: false,
      wecomCallbackHostId: undefined,
      wecomCallbackTimeoutMs: 3000,
      wecomAllowedPwaOrigins: [],
      wecomEgressTimeoutMs: 8000,
      callbackRatePerSec: 10,
      callbackBurst: 30,
    });
  });

  it('parses all 7 Relay S6 env vars with strict https origins', () => {
    const config = resolveRelayCliConfig({
      ENABLE_WECOM_CALLBACK: 'true',
      RELAY_WECOM_CALLBACK_HOST_ID: 'host-cb',
      RELAY_WECOM_CALLBACK_TIMEOUT_MS: '1500',
      RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://pwa.example.com, https://alt.example.com:8443',
      RELAY_WECOM_EGRESS_TIMEOUT_MS: '4500',
      RELAY_CALLBACK_RATE_PER_SEC: '7',
      RELAY_CALLBACK_BURST: '21',
    });
    expect(config).toMatchObject({
      enableWeComCallback: true,
      wecomCallbackHostId: 'host-cb',
      wecomCallbackTimeoutMs: 1500,
      wecomAllowedPwaOrigins: ['https://pwa.example.com', 'https://alt.example.com:8443'],
      wecomEgressTimeoutMs: 4500,
      callbackRatePerSec: 7,
      callbackBurst: 21,
    });
    expect(resolveRelayCliConfig({ ENABLE_WECOM_CALLBACK: 'false', RELAY_CALLBACK_RATE_PER_SEC: '4' }))
      .toMatchObject({ enableWeComCallback: false, callbackBurst: 12 });
  });

  it('fails closed on invalid or missing Relay S6 env vars', () => {
    const badEnvs: NodeJS.ProcessEnv[] = [
      { ENABLE_WECOM_CALLBACK: 'true' },
      { ENABLE_WECOM_CALLBACK: 'true', RELAY_WECOM_CALLBACK_HOST_ID: 'bad host!' },
      { ENABLE_WECOM_CALLBACK: 'yes' },
      { ENABLE_WECOM_CALLBACK: '1' },
      { RELAY_WECOM_CALLBACK_HOST_ID: '../evil' },
      { RELAY_WECOM_CALLBACK_TIMEOUT_MS: '0' },
      { RELAY_WECOM_CALLBACK_TIMEOUT_MS: '4001' },
      { RELAY_WECOM_CALLBACK_TIMEOUT_MS: 'abc' },
      { RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'http://pwa.example.com' },
      { RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://pwa.example.com/path' },
      { RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://pwa.example.com/' },
      { RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://pwa.example.com?a=1' },
      { RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://pwa.example.com#frag' },
      { RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://u:p@pwa.example.com' },
      { RELAY_WECOM_ALLOWED_PWA_ORIGINS: 'https://pwa.example.com,' },
      { RELAY_WECOM_EGRESS_TIMEOUT_MS: '0' },
      { RELAY_WECOM_EGRESS_TIMEOUT_MS: '-1' },
      { RELAY_CALLBACK_RATE_PER_SEC: '0' },
      { RELAY_CALLBACK_RATE_PER_SEC: '1.5' },
      { RELAY_CALLBACK_BURST: '0' },
      { RELAY_CALLBACK_BURST: 'nope' },
    ];
    for (const env of badEnvs) {
      expect(() => resolveRelayCliConfig(env)).toThrow();
    }
  });

  it('caps RELAY_WECOM_EGRESS_TIMEOUT_MS at the Node 32-bit setTimeout maximum', () => {
    expect(resolveRelayCliConfig({ RELAY_WECOM_EGRESS_TIMEOUT_MS: '2147483647' }).wecomEgressTimeoutMs)
      .toBe(2147483647);
    expect(() => resolveRelayCliConfig({ RELAY_WECOM_EGRESS_TIMEOUT_MS: '2147483648' }))
      .toThrow('invalid_relay_wecom_egress_timeout_ms');
  });
});

describe('S7 per-epoch CiphertextRingBuffer isolation (WP-S7-2)', () => {
  it('isolates epochs on pullAfter and never leaks another epoch when exact keyEpoch bucket is absent', () => {
    const rb = new CiphertextRingBuffer({ maxPerKey: 100, ttlMs: 600_000 });
    const e1f1 = testFrame(1, { recipient: 'client', key_epoch: 1 });
    const e1f2 = testFrame(2, { recipient: 'client', key_epoch: 1 });
    const e2f1 = testFrame(1, { recipient: 'client', key_epoch: 2 });
    rb.push(e1f1, 1000);
    rb.push(e1f2, 1000);

    // Exact epoch 2 absent while epoch 1 exists: NEVER fall through to epoch 1
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000, 2)).toEqual({
      mode: 'up_to_date', frames: [], latestSeq: 0,
    });
    expect(rb.pullAfter('h1', 'd1', 'client', 1, 1000, 2)).toEqual({
      mode: 'resync_required', frames: [], latestSeq: 0,
    });

    // Exact epoch 1 replays only epoch 1
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000, 1)).toEqual({
      mode: 'replay', frames: [e1f1, e1f2], latestSeq: 2,
    });

    // Push epoch 2 frame -> both epochs coexist independently
    rb.push(e2f1, 1000);
    expect(rb.stats().bucketCount).toBe(2);
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000, 2)).toEqual({
      mode: 'replay', frames: [e2f1], latestSeq: 1,
    });
    expect(rb.pullAfter('h1', 'd1', 'client', 1, 1000, 1)).toEqual({
      mode: 'replay', frames: [e1f2], latestSeq: 2,
    });
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000, 3)).toEqual({
      mode: 'up_to_date', frames: [], latestSeq: 0,
    });
    expect(rb.pullAfter('h1', 'd1', 'client', 1, 1000, 3)).toEqual({
      mode: 'resync_required', frames: [], latestSeq: 0,
    });
  });

  it('handles legacy keyEpoch === undefined with 0, 1, and >1 matching buckets fail-closed', () => {
    const rb = new CiphertextRingBuffer({ maxPerKey: 100, ttlMs: 600_000 });
    // 0 matching buckets
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000)).toEqual({
      mode: 'up_to_date', frames: [], latestSeq: 0,
    });
    expect(rb.pullAfter('h1', 'd1', 'client', 1, 1000)).toEqual({
      mode: 'resync_required', frames: [], latestSeq: 0,
    });

    // 1 matching bucket -> normal replay
    const e1f1 = testFrame(1, { recipient: 'client', key_epoch: 1 });
    rb.push(e1f1, 1000);
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000)).toEqual({
      mode: 'replay', frames: [e1f1], latestSeq: 1,
    });
    expect(rb.pullAfter('h1', 'd1', 'client', 1, 1000)).toEqual({
      mode: 'up_to_date', frames: [], latestSeq: 1,
    });

    // >1 matching buckets -> fail-closed resync_required even at afterSeq === 0
    rb.push(testFrame(1, { recipient: 'client', key_epoch: 2 }), 1000);
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000)).toEqual({
      mode: 'resync_required', frames: [], latestSeq: 0,
    });
    expect(rb.pullAfter('h1', 'd1', 'client', 1, 1000)).toEqual({
      mode: 'resync_required', frames: [], latestSeq: 0,
    });
  });

  it('purges channels up to upToKeyEpoch or completely with exact totalBytes accounting', () => {
    const rb = new CiphertextRingBuffer({ maxPerKey: 100, ttlMs: 600_000 });
    const c1 = testFrame(1, { recipient: 'client', key_epoch: 1 });
    const h1 = testFrame(1, { recipient: 'host', key_epoch: 1 });
    const c2 = testFrame(1, { recipient: 'client', key_epoch: 2 });
    const h2 = testFrame(1, { recipient: 'host', key_epoch: 2 });
    const c3 = testFrame(1, { recipient: 'client', key_epoch: 3 });
    const other = testFrame(1, { channel_id: 'd2', recipient: 'client', key_epoch: 1 });
    for (const f of [c1, h1, c2, h2, c3, other]) rb.push(f, 1000);

    const expectedAll = [c1, h1, c2, h2, c3, other].reduce((sum, f) => sum + frameBytes(f), 0);
    expect(rb.stats()).toEqual({ totalBytes: expectedAll, bucketCount: 6 });

    // Purge d1 up to epoch 2 -> deletes c1, h1, c2, h2; keeps c3 and d2
    rb.purgeChannel('h1', 'd1', 2);
    expect(rb.stats()).toEqual({ totalBytes: frameBytes(c3) + frameBytes(other), bucketCount: 2 });
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000, 1).mode).toBe('up_to_date');
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000, 2).mode).toBe('up_to_date');
    expect(rb.pullAfter('h1', 'd1', 'client', 0, 1000, 3)).toEqual({
      mode: 'replay', frames: [c3], latestSeq: 1,
    });
    expect(rb.pullAfter('h1', 'd2', 'client', 0, 1000, 1)).toEqual({
      mode: 'replay', frames: [other], latestSeq: 1,
    });

    // Full purge of d1 -> deletes remaining epoch 3; d2 untouched
    rb.purgeChannel('h1', 'd1');
    expect(rb.stats()).toEqual({ totalBytes: frameBytes(other), bucketCount: 1 });
    rb.purgeChannel('h1', 'd2');
    expect(rb.stats()).toEqual({ totalBytes: 0, bucketCount: 0 });
  });
});

describe('S7 generation-safe revoke_channel, stale-epoch guard, and per-epoch WS resume (WP-S7-2)', () => {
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

  it('closes old-epoch client with 4004, emits revoke_channel_ack online/offline, and leaves newer-epoch client intact', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=h1`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    await nextJson(hostWs);

    const tEpoch1 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 1 });
    const tEpoch2 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 2 });
    const clientUrl = (ticket: string, afterSeq = 0) =>
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d1&after_seq=${afterSeq}&ticket=${encodeURIComponent(ticket)}`;

    const client1 = await openWs(clientUrl(tEpoch1));
    await nextJson(client1);

    // Route an epoch-1 downlink frame so it enters the epoch-1 ring bucket
    const f1 = testFrame(1, { sender: 'host', recipient: 'client', key_epoch: 1 });
    const gotF1 = nextJson(client1);
    hostWs.send(JSON.stringify(f1));
    expect((await gotF1).seq).toBe(1);
    expect(relay.metrics().buffered_buckets).toBe(1);

    // Send generation-scoped key_rotation_required reset up_to_key_epoch=1
    const c1Notice = nextJson(client1);
    const c1Close = new Promise<{ code: number; reason: string }>((resolve) =>
      client1.once('close', (code, reason) => resolve({ code, reason: reason.toString('utf-8') })),
    );
    const hostAck1 = nextJson(hostWs);
    hostWs.send(JSON.stringify({
      type: 'revoke_channel',
      host_id: 'h1',
      channel_id: 'd1',
      reason: 'key_rotation_required',
      up_to_key_epoch: 1,
      reset_id: 'rst-001',
    }));

    expect(await c1Notice).toEqual({
      type: 'revoke_channel',
      host_id: 'h1',
      channel_id: 'd1',
      reason: 'key_rotation_required',
      up_to_key_epoch: 1,
      reset_id: 'rst-001',
    });
    expect(await c1Close).toEqual({ code: 4004, reason: 'key_rotation_required' });
    expect(await hostAck1).toEqual({
      type: 'revoke_channel_ack',
      host_id: 'h1',
      channel_id: 'd1',
      reset_id: 'rst-001',
    });
    expect(relay.metrics().buffered_buckets).toBe(0);
    expect(relay.metrics().counters.rotated_channels).toBe(1);
    expect(relay.metrics().counters.revoked_channels).toBe(0);

    // Offline target still produces revoke_channel_ack
    const offlineAck = nextJson(hostWs);
    hostWs.send(JSON.stringify({
      type: 'revoke_channel',
      host_id: 'h1',
      channel_id: 'd-offline',
      reason: 'channel_revoked',
      reset_id: 'rst-off',
    }));
    expect(await offlineAck).toEqual({
      type: 'revoke_channel_ack',
      host_id: 'h1',
      channel_id: 'd-offline',
      reset_id: 'rst-off',
    });
    expect(relay.metrics().counters.revoked_channels).toBe(1);

    // Newer-epoch client connects at epoch 2; delayed reset for up_to_key_epoch=1 must NOT close it
    const client2 = await openWs(clientUrl(tEpoch2));
    await nextJson(client2);
    const f2 = testFrame(1, { sender: 'host', recipient: 'client', key_epoch: 2 });
    const gotF2 = nextJson(client2);
    hostWs.send(JSON.stringify(f2));
    expect((await gotF2).key_epoch).toBe(2);

    let closedClient2 = false;
    client2.once('close', () => { closedClient2 = true; });
    const hostAck2 = nextJson(hostWs);
    hostWs.send(JSON.stringify({
      type: 'revoke_channel',
      host_id: 'h1',
      channel_id: 'd1',
      reason: 'key_rotation_required',
      up_to_key_epoch: 1,
      reset_id: 'rst-stale',
    }));
    expect(await hostAck2).toEqual({
      type: 'revoke_channel_ack',
      host_id: 'h1',
      channel_id: 'd1',
      reset_id: 'rst-stale',
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(closedClient2).toBe(false);
    expect(client2.readyState).toBe(WebSocket.OPEN);
    expect(relay.stats().onlineClients).toBe(1);
    expect(relay.metrics().buffered_buckets).toBe(1);
    expect(relay.metrics().counters.rotated_channels).toBe(2);

    // Still routes live frames on epoch-2 client
    const f2b = testFrame(2, { sender: 'host', recipient: 'client', key_epoch: 2 });
    const gotF2b = nextJson(client2);
    hostWs.send(JSON.stringify(f2b));
    expect((await gotF2b).seq).toBe(2);

    // Invalid revoke_channel fields are rejected without ack or closing target
    const badFrames = [
      { type: 'revoke_channel', host_id: 'h1', channel_id: 'd1', reason: 'unknown_reason' },
      { type: 'revoke_channel', host_id: 'h1', channel_id: 'd1', up_to_key_epoch: 0 },
      { type: 'revoke_channel', host_id: 'h1', channel_id: 'd1', up_to_key_epoch: 1.5 },
      { type: 'revoke_channel', host_id: 'h1', channel_id: 'd1', reset_id: '   ' },
      { type: 'revoke_channel', host_id: 'h1', channel_id: 'd1', reset_id: 'x'.repeat(129) },
    ];
    for (const bad of badFrames) {
      const err = nextJson(hostWs);
      hostWs.send(JSON.stringify(bad));
      expect(await err).toMatchObject({ type: 'error', code: 'invalid_revoke_channel' });
    }
    const wrongHostErr = nextJson(hostWs);
    hostWs.send(JSON.stringify({ type: 'revoke_channel', host_id: 'other-host', channel_id: 'd1' }));
    expect(await wrongHostErr).toMatchObject({ type: 'error', code: 'routing_identity_mismatch' });
    expect(client2.readyState).toBe(WebSocket.OPEN);

    client2.close();
    hostWs.close();
  });

  it('rejects stale-epoch client upgrades with HTTP 401 stale_ticket_key_epoch without evicting active higher-epoch client', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');

    const t1 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 1 });
    const t2 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 2 });
    const t3 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 3 });

    const client2 = await openWs(
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(t2)}`,
    );
    await nextJson(client2);

    let client2Closed = false;
    client2.once('close', () => { client2Closed = true; });

    const stale = await startRawUpgrade(
      bound.port,
      `/ws?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(t1)}`,
    );
    openSockets.push(stale.socket);
    const staleResp = await stale.response;
    expect(staleResp).toContain('401 stale_ticket_key_epoch');
    expect(staleResp).toContain('stale_ticket_key_epoch');
    expect(client2Closed).toBe(false);
    expect(client2.readyState).toBe(WebSocket.OPEN);
    expect(relay.stats().onlineClients).toBe(1);
    expect(relay.metrics().counters.auth_rejected_count).toBe(1);

    // Higher-epoch upgrade IS allowed and replaces epoch-2 client with 4001
    const c2CloseCode = new Promise<number>((resolve) => client2.once('close', (code) => resolve(code)));
    const client3 = await openWs(
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(t3)}`,
    );
    await nextJson(client3);
    expect(await c2CloseCode).toBe(4001);
    expect(relay.stats().onlineClients).toBe(1);

    client3.close();
  });

  it('scopes client resume pullAfter strictly to ticketKeyEpoch and never replays cross-epoch frames', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');
    const hostWs = await openWs(`${bound.wsUrl}?role=host&host_id=h1`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    await nextJson(hostWs);

    // Buffer epoch-1 frames while client is offline
    hostWs.send(JSON.stringify(testFrame(1, { sender: 'host', recipient: 'client', key_epoch: 1 })));
    hostWs.send(JSON.stringify(testFrame(2, { sender: 'host', recipient: 'client', key_epoch: 1 })));
    await new Promise((r) => setTimeout(r, 30));

    // Epoch-2 client resumes with after_seq=1 -> must receive resync_required (NOT epoch-1 frame 2)
    const t2 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 2 });
    const c2 = await openWs(
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d1&after_seq=1&ticket=${encodeURIComponent(t2)}`,
    );
    expect((await nextJson(c2)).type).toBe('welcome');
    expect(await nextJson(c2)).toEqual({ type: 'resync_required', reason: 'buffer_evicted', latest_seq: 0 });
    expect(relay.metrics().counters.resync_required_count).toBe(1);
    expect(relay.metrics().counters.replayed_frames).toBe(0);

    // Buffer epoch-2 frames, reconnect at epoch-2 with after_seq=1 -> replays only epoch-2 seq=2
    c2.close();
    await new Promise((r) => setTimeout(r, 30));
    hostWs.send(JSON.stringify(testFrame(1, { sender: 'host', recipient: 'client', key_epoch: 2 })));
    hostWs.send(JSON.stringify(testFrame(2, { sender: 'host', recipient: 'client', key_epoch: 2 })));
    await new Promise((r) => setTimeout(r, 30));

    const c2b = await openWs(
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d1&after_seq=1&ticket=${encodeURIComponent(t2)}`,
    );
    expect((await nextJson(c2b)).type).toBe('welcome');
    const replayed = await nextJson(c2b);
    expect(replayed.key_epoch).toBe(2);
    expect(replayed.seq).toBe(2);
    expect(relay.metrics().counters.replayed_frames).toBe(1);

    c2b.close();
    hostWs.close();
  });
});

describe('S7 4-phase dual-secret rollover, verifyTicketFn seam, and zero-secret startup log (WP-S7-2)', () => {
  const HOST_SECRET_NEXT = 'relay-host-secret-next-minimum-16-chars';
  const TICKET_SECRET_NEXT = 'relay-ticket-secret-next-minimum-16-chars';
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

  it('validates previousHostSecret and previousTicketSecret in createBlindRelayServer and resolveRelayCliConfig', () => {
    expect(() => createBlindRelayServer({
      hostSecret: HOST_SECRET,
      previousHostSecret: 'too-short',
      ticketSecret: TICKET_SECRET,
    })).toThrow('relay_previous_host_secret_too_short');
    expect(() => createBlindRelayServer({
      hostSecret: HOST_SECRET,
      previousHostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
    })).toThrow('relay_previous_host_secret_matches_primary');
    expect(() => createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      previousTicketSecret: 'too-short',
    })).toThrow('relay_previous_ticket_secret_too_short');
    expect(() => createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      previousTicketSecret: TICKET_SECRET,
    })).toThrow('relay_previous_ticket_secret_matches_primary');

    expect(() => resolveRelayCliConfig({
      RELAY_HOST_SECRET: HOST_SECRET,
      RELAY_HOST_SECRET_PREVIOUS: 'short',
    })).toThrow('relay_previous_host_secret_too_short');
    expect(() => resolveRelayCliConfig({
      RELAY_HOST_SECRET: HOST_SECRET,
      RELAY_HOST_SECRET_PREVIOUS: HOST_SECRET,
    })).toThrow('relay_previous_host_secret_matches_primary');
    expect(() => resolveRelayCliConfig({
      RELAY_TICKET_SECRET: TICKET_SECRET,
      RELAY_TICKET_SECRET_PREVIOUS: 'short',
    })).toThrow('relay_previous_ticket_secret_too_short');
    expect(() => resolveRelayCliConfig({
      RELAY_TICKET_SECRET: TICKET_SECRET,
      RELAY_TICKET_SECRET_PREVIOUS: TICKET_SECRET,
    })).toThrow('relay_previous_ticket_secret_matches_primary');

    const emptyPrev = resolveRelayCliConfig({
      RELAY_HOST_SECRET: HOST_SECRET,
      RELAY_HOST_SECRET_PREVIOUS: '',
      RELAY_TICKET_SECRET: TICKET_SECRET,
      RELAY_TICKET_SECRET_PREVIOUS: '',
    });
    expect(emptyPrev.previousHostSecret).toBeUndefined();
    expect(emptyPrev.previousTicketSecret).toBeUndefined();

    const dual = resolveRelayCliConfig({
      RELAY_HOST_SECRET: HOST_SECRET_NEXT,
      RELAY_HOST_SECRET_PREVIOUS: HOST_SECRET,
      RELAY_TICKET_SECRET: TICKET_SECRET_NEXT,
      RELAY_TICKET_SECRET_PREVIOUS: TICKET_SECRET,
    });
    expect(dual.previousHostSecret).toBe(HOST_SECRET);
    expect(dual.previousTicketSecret).toBe(TICKET_SECRET);

    const logSingle = JSON.stringify(buildRelayStartupLog(emptyPrev, { host: '127.0.0.1', port: 8790 }));
    expect(JSON.parse(logSingle)).toMatchObject({
      dual_host_secret_active: false,
      dual_ticket_secret_active: false,
    });
    const logDual = JSON.stringify(buildRelayStartupLog(dual, { host: '127.0.0.1', port: 8790 }));
    expect(JSON.parse(logDual)).toMatchObject({
      dual_host_secret_active: true,
      dual_ticket_secret_active: true,
    });
    for (const secret of [HOST_SECRET, HOST_SECRET_NEXT, TICKET_SECRET, TICKET_SECRET_NEXT]) {
      expect(logDual).not.toContain(secret);
    }
  });

  it('executes 4-phase dual-secret rollover across WS, /metrics, and /egress/wecom with prev_* counters', async () => {
    const ticketOld = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 1 });
    const ticketNew = await mintRelayTicket(TICKET_SECRET_NEXT, { hostId: 'h1', deviceId: 'd2', role: 'owner', keyEpoch: 1 });
    const mockFetch = (async (input: string | URL | Request) => {
      if (String(input).includes('gettoken')) {
        return new Response(JSON.stringify({ errcode: 0, access_token: 'tok', expires_in: 7200 }), { status: 200 });
      }
      return new Response(JSON.stringify({ errcode: 0, errmsg: 'ok' }), { status: 200 });
    }) as typeof fetch;

    // Phase 2/3 (Overlap after cutover: primary=NEXT, previous=OLD)
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET_NEXT,
      previousHostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET_NEXT,
      previousTicketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn: mockFetch,
    });
    const bound = await relay.listen(0, '127.0.0.1');

    // Old host secret succeeds on WS, /metrics, and /egress/wecom -> increments prev_host_secret_auths
    const hostOld = await openWs(`${bound.wsUrl}?role=host&host_id=h1`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    await nextJson(hostOld);
    const metricsOld = await fetch(`${bound.httpUrl}/metrics`, {
      headers: { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
    });
    expect(metricsOld.status).toBe(200);
    const egressOld = await fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1', corp_secret: 'sec1', agent_id: 1, to_user: 'u1',
        url: 'https://example.com/x',
        summary: { severity: 'info', project_id: 'p', title: 't', summary: 's' },
      }),
    });
    expect(egressOld.status).toBe(200);
    expect(relay.metrics().counters.prev_host_secret_auths).toBe(3);

    // Primary host secret succeeds without incrementing prev_host_secret_auths
    const hostNew = await openWs(`${bound.wsUrl}?role=host&host_id=h2`, {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET_NEXT}`,
    });
    await nextJson(hostNew);
    expect(relay.metrics().counters.prev_host_secret_auths).toBe(3);

    // Old ticket succeeds -> increments prev_ticket_secret_auths; new ticket does not
    const clientOld = await openWs(
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(ticketOld)}`,
    );
    await nextJson(clientOld);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(1);

    const clientNew = await openWs(
      `${bound.wsUrl}?role=client&host_id=h1&device_id=d2&ticket=${encodeURIComponent(ticketNew)}`,
    );
    await nextJson(clientNew);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(1);

    // Graceful restart drains with 1001 before Phase 4 retire
    const oldCloseCode = new Promise<number>((resolve) => clientOld.once('close', (code) => resolve(code)));
    await relay.close({ drainTimeoutMs: 100 });
    expect(await oldCloseCode).toBe(1001);
    relay = null;

    // Phase 4 (Retire: primary=NEXT only; OLD secrets rejected with 401)
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET_NEXT,
      ticketSecret: TICKET_SECRET_NEXT,
    });
    const boundRetired = await relay.listen(0, '127.0.0.1');

    const badHost = await startRawUpgrade(boundRetired.port, '/ws?role=host&host_id=h1', {
      'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}`,
    });
    openSockets.push(badHost.socket);
    expect(await badHost.response).toContain('401 Unauthorized');

    const badClient = await startRawUpgrade(
      boundRetired.port,
      `/ws?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(ticketOld)}`,
    );
    openSockets.push(badClient.socket);
    expect(await badClient.response).toContain('401 Unauthorized');

    const goodClient = await openWs(
      `${boundRetired.wsUrl}?role=client&host_id=h1&device_id=d2&ticket=${encodeURIComponent(ticketNew)}`,
    );
    await nextJson(goodClient);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(0);
    expect(relay.metrics().counters.auth_rejected_count).toBe(2);
    goodClient.close();
  });

  it('supports backward-compatible verifyTicketFn returning plain RelayTicketPayload or VerifyRelayTicketResult under single and dual secrets', async () => {
    // Plain RelayTicketPayload seam (single secret)
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      verifyTicketFn: async (secret: string, _ticket: string) => {
        expect(typeof secret).toBe('string');
        expect(secret).toBe(TICKET_SECRET);
        return { v: 1 as const, host_id: 'h1', device_id: 'd1', role: 'owner' as const, exp: 9_999_999_999, key_epoch: 2 };
      },
    });
    const bound1 = await relay.listen(0, '127.0.0.1');
    const c1 = await openWs(`${bound1.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=plain-seam`);
    await nextJson(c1);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(0);
    c1.close();
    await relay.close({ drainTimeoutMs: 100 });
    relay = null;

    // Legacy string-only RelayTicketPayload verifier under DUAL secrets (R1-01 regression):
    // must receive a string (never string[]) for every candidate and accurately attribute prev_ticket_secret_auths.
    const seenSecrets: string[] = [];
    const oldTicket = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 1 });
    const newTicket = await mintRelayTicket(TICKET_SECRET_NEXT, { hostId: 'h1', deviceId: 'd2', role: 'owner', keyEpoch: 2 });
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET_NEXT,
      previousTicketSecret: TICKET_SECRET,
      verifyTicketFn: (secret, ticket, opts) => {
        expect(typeof secret).toBe('string');
        seenSecrets.push(secret);
        return verifyRelayTicket(secret, ticket, opts);
      },
    });
    const boundLegacyDual = await relay.listen(0, '127.0.0.1');
    const cOld = await openWs(
      `${boundLegacyDual.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(oldTicket)}`,
    );
    await nextJson(cOld);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(1);
    expect(seenSecrets).toEqual([TICKET_SECRET_NEXT, TICKET_SECRET]);
    cOld.close();

    const cNew = await openWs(
      `${boundLegacyDual.wsUrl}?role=client&host_id=h1&device_id=d2&ticket=${encodeURIComponent(newTicket)}`,
    );
    await nextJson(cNew);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(1);
    cNew.close();
    await relay.close({ drainTimeoutMs: 100 });
    relay = null;

    // VerifyRelayTicketResult seam delegating to verifyRelayTicketWithMeta under dual secrets (unannotated params verify contextual typing)
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET_NEXT,
      previousTicketSecret: TICKET_SECRET,
      verifyTicketFn: (secret, ticket, opts) => verifyRelayTicketWithMeta(secret, ticket, opts),
    });
    const bound2 = await relay.listen(0, '127.0.0.1');
    const c2 = await openWs(
      `${bound2.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(oldTicket)}`,
    );
    await nextJson(c2);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(1);
    c2.close();
    await relay.close({ drainTimeoutMs: 100 });
    relay = null;

    // R2-01 regression: synchronous throw on primary secret must not short-circuit previous secret evaluation.
    const syncEvaluated: string[] = [];
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET_NEXT,
      previousTicketSecret: TICKET_SECRET,
      verifyTicketFn: (secret, ticket, opts) => {
        syncEvaluated.push(secret);
        if (secret === TICKET_SECRET_NEXT) {
          throw new Error('sync_primary_mismatch');
        }
        return verifyRelayTicket(secret, ticket, opts);
      },
    });
    const boundSync = await relay.listen(0, '127.0.0.1');
    const cSync = await openWs(
      `${boundSync.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(oldTicket)}`,
    );
    await nextJson(cSync);
    expect(syncEvaluated).toEqual([TICKET_SECRET_NEXT, TICKET_SECRET]);
    expect(relay.metrics().counters.prev_ticket_secret_auths).toBe(1);
    cSync.close();
  });

  it('derives ring bucket epoch exclusively from frame.key_epoch and prevents cross-epoch insertion (R1-02)', () => {
    const ring = new CiphertextRingBuffer({ maxPerKey: 10, ttlMs: 60_000 });
    const frameEpoch1 = testFrame(1, { host_id: 'h1', channel_id: 'd1', recipient: 'client', key_epoch: 1 });
    // Even if an untyped JS caller passes a 3rd argument, push ignores it and buckets strictly by frame.key_epoch.
    (ring.push as (frame: E2eeWireFrame, nowMs?: number, ignored?: number) => void)(frameEpoch1, 1000, 2);
    expect(ring.pullAfter('h1', 'd1', 'client', 0, 1000, 1)).toMatchObject({ mode: 'replay', latestSeq: 1 });
    expect(ring.pullAfter('h1', 'd1', 'client', 0, 1000, 2)).toEqual({ mode: 'up_to_date', frames: [], latestSeq: 0 });
    expect(() => ring.push(testFrame(1, { host_id: 'h1', channel_id: 'd1', recipient: 'client', key_epoch: 0 }), 1000)).toThrow(
      'invalid_key_epoch',
    );
  });

  it('guards concurrent stale-epoch upgrade completing after higher-epoch admission without evicting the newer client', async () => {
    let releaseStale!: () => void;
    let markStaleEntered!: () => void;
    const staleEntered = new Promise<void>((resolve) => {
      markStaleEntered = resolve;
    });
    const staleGate = new Promise<void>((resolve) => {
      releaseStale = resolve;
    });
    const t1 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 1 });
    const t2 = await mintRelayTicket(TICKET_SECRET, { hostId: 'h1', deviceId: 'd1', role: 'owner', keyEpoch: 2 });
    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      verifyTicketFn: async (secret, ticket, opts) => {
        const res = await verifyRelayTicketWithMeta(secret, ticket, opts);
        if (res.payload.key_epoch === 1) {
          markStaleEntered();
          await staleGate;
        }
        return res;
      },
    });
    const bound = await relay.listen(0, '127.0.0.1');

    // Start epoch-1 upgrade first; it pauses inside verifyTicketFn before admission.
    const stale = await startRawUpgrade(
      bound.port,
      `/ws?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(t1)}`,
    );
    openSockets.push(stale.socket);
    await staleEntered;

    // Admit epoch-2 while epoch-1 is still awaiting verification.
    const newerWs = await openWs(`${bound.wsUrl}?role=client&host_id=h1&device_id=d1&ticket=${encodeURIComponent(t2)}`);
    await nextJson(newerWs);
    let newerClosed = false;
    newerWs.once('close', () => {
      newerClosed = true;
    });

    // Release epoch-1; upgrade guard must reject it with 401 stale_ticket_key_epoch without evicting epoch-2.
    releaseStale();
    const staleResp = await stale.response;
    expect(staleResp).toContain('401 stale_ticket_key_epoch');
    expect(newerClosed).toBe(false);
    expect(newerWs.readyState).toBe(WebSocket.OPEN);
    expect(relay.stats().onlineClients).toBe(1);

    newerWs.close();
  });
});
