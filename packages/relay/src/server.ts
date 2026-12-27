import { timingSafeEqual } from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  isValidE2eeWireFrame,
  verifyRelayTicket,
  type E2eeWireFrame,
  type PeerSide,
  type RelayControlFrame,
} from '@synodx/protocol';
import { WebSocket, WebSocketServer } from 'ws';
import { CiphertextRingBuffer } from './ringBuffer.js';
import { serveStaticPwa } from './staticPwa.js';
import { handleWeComEgress } from './wecomEgress.js';

export interface BlindRelayOptions {
  hostSecret: string;
  ticketSecret: string;
  pwaDistDir?: string;
  enableWeComEgress?: boolean;
  maxFrameBytes?: number;
  maxBufferedFramesPerChannel?: number;
  bufferTtlMs?: number;
  fetchFn?: typeof fetch;
}

export interface BlindRelayInstance {
  readonly server: http.Server;
  readonly wss: WebSocketServer;
  listen(port?: number, host?: string): Promise<{ host: string; port: number; wsUrl: string; httpUrl: string }>;
  close(): Promise<void>;
  stats(): { onlineHosts: number; onlineClients: number; routedFrames: number };
}

interface AuthedMeta {
  role: PeerSide;
  hostId: string;
  deviceId?: string;
  afterSeq: number;
}

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf-8');
  const bb = Buffer.from(b, 'utf-8');
  return ab.byteLength === bb.byteLength && timingSafeEqual(ab, bb);
}

function bearerHeader(req: IncomingMessage, name: string): string {
  const raw = req.headers[name.toLowerCase()];
  const text = Array.isArray(raw) ? raw[0] ?? '' : raw ?? '';
  return text.toLowerCase().startsWith('bearer ') ? text.slice(7).trim() : '';
}

function sendJson(res: ServerResponse, status: number, payload: Record<string, unknown>): void {
  const raw = Buffer.from(JSON.stringify(payload), 'utf-8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(raw.byteLength),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(raw);
}

function sendFrame(ws: WebSocket | undefined, frame: RelayControlFrame | E2eeWireFrame): boolean {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  ws.send(JSON.stringify(frame));
  return true;
}

export function createBlindRelayServer(options: BlindRelayOptions): BlindRelayInstance {
  if (!options.hostSecret || options.hostSecret.length < 16) throw new Error('relay_host_secret_too_short');
  if (!options.ticketSecret || options.ticketSecret.length < 16) throw new Error('relay_ticket_secret_too_short');
  const maxFrameBytes = options.maxFrameBytes ?? 512 * 1024;
  const ring = new CiphertextRingBuffer({
    maxPerKey: options.maxBufferedFramesPerChannel ?? 256,
    ttlMs: options.bufferTtlMs ?? 10 * 60 * 1000,
  });
  const hosts = new Map<string, { ws: WebSocket; since: number }>();
  const clients = new Map<string, WebSocket>();
  let routedFrames = 0;

  const clientKey = (hostId: string, deviceId: string) => `${hostId}::${deviceId}`;

  const broadcastPresence = (hostId: string, online: boolean, since: number) => {
    const prefix = `${hostId}::`;
    for (const [key, ws] of clients.entries()) {
      if (key.startsWith(prefix)) sendFrame(ws, { type: 'presence', host_id: hostId, online, since });
    }
  };

  const server = http.createServer((req, res) => {
    const parsed = new URL(req.url ?? '/', 'http://relay.local');
    if (req.method === 'GET' && parsed.pathname === '/health') {
      sendJson(res, 200, {
        ok: true,
        mode: 'zero_knowledge_blind_relay',
        online_hosts: hosts.size,
        online_clients: clients.size,
        routed_frames: routedFrames,
      });
      return;
    }
    if (req.method === 'POST' && parsed.pathname === '/egress/wecom') {
      if (!options.enableWeComEgress) {
        sendJson(res, 404, { ok: false, error: 'wecom_egress_disabled' });
        return;
      }
      const token = bearerHeader(req, 'x-synodx-relay-auth');
      if (!token || !safeEqual(token, options.hostSecret)) {
        sendJson(res, 401, { ok: false, error: 'unauthorized' });
        return;
      }
      void handleWeComEgress(req, res, { fetchFn: options.fetchFn });
      return;
    }
    if (req.method === 'GET' && (parsed.pathname === '/pwa' || parsed.pathname.startsWith('/pwa/'))) {
      serveStaticPwa(options.pwaDistDir, parsed.pathname, res);
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload: maxFrameBytes });

  const authenticateUpgrade = async (req: IncomingMessage): Promise<AuthedMeta> => {
    const parsed = new URL(req.url ?? '/', 'http://relay.local');
    if (parsed.pathname !== '/ws') throw new Error('not_found');
    const role = parsed.searchParams.get('role');
    const hostId = (parsed.searchParams.get('host_id') ?? '').trim();
    const afterSeq = Math.max(0, Number.parseInt(parsed.searchParams.get('after_seq') ?? '0', 10) || 0);
    if (!hostId || !/^[A-Za-z0-9._-]{1,64}$/.test(hostId)) throw new Error('invalid_host_id');
    if (role === 'host') {
      const supplied = bearerHeader(req, 'x-synodx-relay-auth');
      if (!supplied || !safeEqual(supplied, options.hostSecret)) throw new Error('unauthorized_host');
      return { role: 'host', hostId, afterSeq };
    }
    if (role === 'client') {
      const deviceId = (parsed.searchParams.get('device_id') ?? '').trim();
      const ticket = (parsed.searchParams.get('ticket') ?? '').trim() || bearerHeader(req, 'authorization');
      if (!deviceId || !ticket) throw new Error('unauthorized_client');
      await verifyRelayTicket(options.ticketSecret, ticket, { expectedHostId: hostId, expectedDeviceId: deviceId });
      return { role: 'client', hostId, deviceId, afterSeq };
    }
    throw new Error('invalid_role');
  };

  server.on('upgrade', (req, socket, head) => {
    authenticateUpgrade(req)
      .then((meta) => {
        wss.handleUpgrade(req, socket, head, (ws) => {
          wss.emit('connection', ws, req, meta);
        });
      })
      .catch(() => {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
        socket.destroy();
      });
  });

  const handleMessage = (ws: WebSocket, meta: AuthedMeta, rawData: string) => {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(rawData) as Record<string, unknown>;
    } catch {
      sendFrame(ws, { type: 'error', code: 'invalid_json', message: 'Expected JSON object' });
      return;
    }
    if (msg.type === 'ping') {
      sendFrame(ws, { type: 'pong', ts: typeof msg.ts === 'number' ? msg.ts : Date.now() });
      return;
    }
    if (msg.type === 'revoke_channel' && meta.role === 'host' && typeof msg.channel_id === 'string') {
      const targetKey = clientKey(meta.hostId, msg.channel_id);
      const targetWs = clients.get(targetKey);
      if (targetWs) {
        sendFrame(targetWs, { type: 'revoke_channel', host_id: meta.hostId, channel_id: msg.channel_id });
        targetWs.close(4003, 'channel_revoked');
        clients.delete(targetKey);
      }
      ring.purgeChannel(meta.hostId, msg.channel_id);
      return;
    }
    if (!isValidE2eeWireFrame(msg)) {
      sendFrame(ws, { type: 'error', code: 'blind_envelope_schema_violation', message: 'Invalid E2EE frame' });
      return;
    }
    const senderOk =
      msg.host_id === meta.hostId &&
      msg.sender === meta.role &&
      (meta.role === 'host' || msg.channel_id === meta.deviceId);
    if (!senderOk) {
      sendFrame(ws, { type: 'error', code: 'routing_identity_mismatch', message: 'Frame identity mismatch' });
      return;
    }
    ring.push(msg);
    routedFrames += 1;
    if (msg.recipient === 'host') {
      sendFrame(hosts.get(msg.host_id)?.ws, msg);
    } else {
      sendFrame(clients.get(clientKey(msg.host_id, msg.channel_id)), msg);
    }
  };

  wss.on('connection', (ws: WebSocket, _req: IncomingMessage, meta: AuthedMeta) => {
    const nowSec = Math.floor(Date.now() / 1000);
    if (meta.role === 'host') {
      const prev = hosts.get(meta.hostId);
      if (prev && prev.ws !== ws) prev.ws.close(4001, 'replaced_by_newer_host');
      hosts.set(meta.hostId, { ws, since: nowSec });
      sendFrame(ws, { type: 'welcome', role: 'host', host_id: meta.hostId, host_online: true, max_frame_bytes: maxFrameBytes, server_time: nowSec });
      broadcastPresence(meta.hostId, true, nowSec);
    } else {
      const key = clientKey(meta.hostId, meta.deviceId!);
      const prev = clients.get(key);
      if (prev && prev !== ws) prev.close(4001, 'replaced_by_newer_client');
      clients.set(key, ws);
      const hostEntry = hosts.get(meta.hostId);
      sendFrame(ws, { type: 'welcome', role: 'client', host_id: meta.hostId, host_online: Boolean(hostEntry), max_frame_bytes: maxFrameBytes, server_time: nowSec });
      if (meta.afterSeq > 0) {
        const pull = ring.pullAfter(meta.hostId, meta.deviceId!, 'client', meta.afterSeq);
        if (pull.mode === 'resync_required') {
          sendFrame(ws, { type: 'resync_required', reason: 'buffer_evicted', latest_seq: pull.latestSeq });
        } else {
          for (const frame of pull.frames) sendFrame(ws, frame);
        }
      }
    }

    ws.on('message', (data) => handleMessage(ws, meta, data.toString('utf-8')));
    ws.on('close', () => {
      if (meta.role === 'host' && hosts.get(meta.hostId)?.ws === ws) {
        hosts.delete(meta.hostId);
        broadcastPresence(meta.hostId, false, Math.floor(Date.now() / 1000));
      } else if (meta.role === 'client') {
        const key = clientKey(meta.hostId, meta.deviceId!);
        if (clients.get(key) === ws) clients.delete(key);
      }
    });
  });

  return {
    server,
    wss,
    listen(port = 8790, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.off('error', reject);
          const addr = server.address() as AddressInfo;
          resolve({
            host: addr.address,
            port: addr.port,
            wsUrl: `ws://${addr.address}:${addr.port}/ws`,
            httpUrl: `http://${addr.address}:${addr.port}`,
          });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        for (const ws of wss.clients) ws.terminate();
        wss.close(() => server.close(() => resolve()));
      });
    },
    stats() {
      return { onlineHosts: hosts.size, onlineClients: clients.size, routedFrames };
    },
  };
}
