import { createHash, timingSafeEqual } from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Duplex } from 'node:stream';
import {
  isValidE2eeWireFrame,
  verifyRelayTicketWithMeta,
  type E2eeWireFrame,
  type PeerSide,
  type RelayControlFrame,
  type RelayTicketPayload,
  type RevokeChannelReason,
  type VerifyRelayTicketOptions,
  type VerifyRelayTicketResult,
} from '@synodx/protocol';
import { WebSocket, WebSocketServer, type RawData } from 'ws';
import { RelayMetricsCollector, type RelayMetricsSnapshot } from './metrics.js';
import {
  DEFAULT_RELAY_RATE_LIMITS,
  TokenBucketRateLimiter,
  parseTrustedProxiesEnv,
  resolveClientAddress,
  type RelayRateLimitConfig,
} from './rateLimiter.js';
import { CiphertextRingBuffer } from './ringBuffer.js';
import { serveStaticPwa } from './staticPwa.js';
import { WeComCallbackTunnel, type CallbackTunnelRuntime } from './wecomCallbackTunnel.js';
import { WeComTokenCache, handleWeComEgress } from './wecomEgress.js';

export type VerifyRelayTicketSeam =
  | ((
      secretOrSecrets: string | readonly string[],
      ticket: string,
      options?: VerifyRelayTicketOptions,
    ) => Promise<RelayTicketPayload | VerifyRelayTicketResult>)
  | ((
      secret: string,
      ticket: string,
      options?: VerifyRelayTicketOptions,
    ) => Promise<RelayTicketPayload | VerifyRelayTicketResult>);

export interface BlindRelayOptions {
  hostSecret: string;
  previousHostSecret?: string;
  ticketSecret: string;
  previousTicketSecret?: string;
  pwaDistDir?: string;
  enableWeComEgress?: boolean;
  enableWeComCallback?: boolean;
  wecomCallbackHostId?: string;
  wecomCallbackTimeoutMs?: number;
  wecomAllowedPwaOrigins?: string[];
  wecomEgressTimeoutMs?: number;
  allowLoopbackWeComUrl?: boolean;
  callbackRateLimit?: { capacity: number; refillPerSec: number };
  maxFrameBytes?: number;
  maxBufferedFramesPerChannel?: number;
  bufferTtlMs?: number;
  fetchFn?: typeof fetch;
  maxHosts?: number;
  maxClientsPerHost?: number;
  maxBufferedBytes?: number;
  maxBufferedBuckets?: number;
  rateLimits?: Partial<RelayRateLimitConfig>;
  trustedProxies?: string[];
  drainTimeoutMs?: number;
  nowMs?: () => number;
  verifyTicketFn?: VerifyRelayTicketSeam;
}

export interface BlindRelayInstance {
  readonly server: http.Server;
  readonly wss: WebSocketServer;
  listen(port?: number, host?: string): Promise<{ host: string; port: number; wsUrl: string; httpUrl: string }>;
  close(options?: { drainTimeoutMs?: number }): Promise<void>;
  stats(): { onlineHosts: number; onlineClients: number; routedFrames: number };
  metrics(): RelayMetricsSnapshot;
}

interface AuthedMeta {
  role: PeerSide;
  hostId: string;
  deviceId?: string;
  afterSeq: number;
  ticketKeyEpoch?: number;
}

interface ClientEntry {
  ws: WebSocket;
  ticketKeyEpoch?: number;
}

interface RelayRuntime {
  options: BlindRelayOptions;
  nowMs: () => number;
  maxFrameBytes: number;
  maxHosts: number;
  maxClientsPerHost: number;
  drainTimeoutMs: number;
  trustedProxies: string[];
  metrics: RelayMetricsCollector;
  upgradeLimiter: TokenBucketRateLimiter;
  frameLimiter: TokenBucketRateLimiter;
  egressLimiter: TokenBucketRateLimiter;
  ring: CiphertextRingBuffer;
  wecomTokenCache: WeComTokenCache;
  wecomCallbackTunnel: WeComCallbackTunnel;
  hosts: Map<string, { ws: WebSocket; since: number }>;
  clients: Map<string, ClientEntry>;
  routedFrames: number;
  draining: boolean;
  shutdownController: AbortController;
  activeHttpRequests: Set<Promise<unknown>>;
  pendingUpgradeSockets: Set<Duplex>;
  pendingCloseListeners: Map<Duplex, () => void>;
  drainClosedSockets: WeakSet<WebSocket>;
  closePromise: Promise<void> | null;
  server: http.Server;
  wss: WebSocketServer;
  clientKey: (hostId: string, deviceId: string) => string;
  onDrainWaiter: (fn: () => void) => void;
  offDrainWaiter: (fn: () => void) => void;
  notifyDrainWaiters: () => void;
  isDrained: () => boolean;
}

const DRAIN_STATUS_LINE = 'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n';
const FORBIDDEN_STATUS_LINE = 'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n';
const UNAUTHORIZED_STATUS_LINE = 'HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n';
const STALE_EPOCH_BODY = JSON.stringify({ ok: false, error: 'stale_ticket_key_epoch' });
const STALE_EPOCH_STATUS_LINE =
  `HTTP/1.1 401 stale_ticket_key_epoch\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(STALE_EPOCH_BODY, 'utf-8')}\r\nConnection: close\r\n\r\n${STALE_EPOCH_BODY}`;
const MAX_RESET_ID_LENGTH = 128;

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf-8');
  const bb = Buffer.from(b, 'utf-8');
  const ah = createHash('sha256').update(ab).digest();
  const bh = createHash('sha256').update(bb).digest();
  const digestEqual = timingSafeEqual(ah, bh);
  return digestEqual && ab.byteLength === bb.byteLength;
}

function bearerHeader(req: IncomingMessage, name: string): string {
  const raw = req.headers[name.toLowerCase()];
  const text = Array.isArray(raw) ? raw[0] ?? '' : raw ?? '';
  return text.toLowerCase().startsWith('bearer ') ? text.slice(7).trim() : '';
}

function authorizedHost(ctx: RelayRuntime, req: IncomingMessage): boolean {
  const token = bearerHeader(req, 'x-synodx-relay-auth');
  if (!token) return false;
  const matchedPrimary = safeEqual(token, ctx.options.hostSecret);
  const matchedPrevious = ctx.options.previousHostSecret !== undefined
    ? safeEqual(token, ctx.options.previousHostSecret)
    : false;
  if (matchedPrimary) return true;
  if (matchedPrevious) {
    ctx.metrics.inc('prev_host_secret_auths');
    return true;
  }
  return false;
}

function extractVerifiedPayload(
  result: RelayTicketPayload | VerifyRelayTicketResult,
): RelayTicketPayload {
  if ('payload' in result && result.payload && typeof result.matchedSecretIndex === 'number') {
    return result.payload;
  }
  return result as RelayTicketPayload;
}

async function verifyClientTicket(
  ctx: RelayRuntime,
  ticket: string,
  hostId: string,
  deviceId: string,
): Promise<VerifyRelayTicketResult> {
  const secrets = ctx.options.previousTicketSecret !== undefined
    ? [ctx.options.ticketSecret, ctx.options.previousTicketSecret]
    : [ctx.options.ticketSecret];
  const verifyOptions: VerifyRelayTicketOptions = {
    expectedHostId: hostId,
    expectedDeviceId: deviceId,
  };
  if (!ctx.options.verifyTicketFn) {
    return verifyRelayTicketWithMeta(secrets, ticket, verifyOptions);
  }
  const verifyFn = ctx.options.verifyTicketFn as (
    secret: string,
    rawTicket: string,
    opts?: VerifyRelayTicketOptions,
  ) => Promise<RelayTicketPayload | VerifyRelayTicketResult>;
  // Evaluate every configured candidate secret as a single string so both legacy
  // `(secret: string) => RelayTicketPayload` and metadata-returning verifiers work
  // seamlessly under single-secret and dual-secret rollover with exact attribution.
  const outcomes = await Promise.allSettled(
    secrets.map((secret) => verifyFn(secret, ticket, verifyOptions)),
  );
  for (let i = 0; i < outcomes.length; i += 1) {
    const outcome = outcomes[i]!;
    if (outcome.status === 'fulfilled') {
      return { payload: extractVerifiedPayload(outcome.value), matchedSecretIndex: i };
    }
  }
  const firstRejected = outcomes[0] as PromiseRejectedResult;
  throw firstRejected.reason;
}

function isStaleClientUpgrade(ctx: RelayRuntime, meta: AuthedMeta): boolean {
  if (meta.role !== 'client' || !meta.deviceId || meta.ticketKeyEpoch === undefined) return false;
  const active = ctx.clients.get(ctx.clientKey(meta.hostId, meta.deviceId));
  if (!active || active.ticketKeyEpoch === undefined) return false;
  return meta.ticketKeyEpoch < active.ticketKeyEpoch;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (res.headersSent || res.writableEnded) return;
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

function sendDrainCloseOnce(ctx: RelayRuntime, ws: WebSocket): void {
  if (ctx.drainClosedSockets.has(ws)) return;
  ctx.drainClosedSockets.add(ws);
  if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
    try {
      ws.close(1001, 'relay_shutting_down');
    } catch {
      // socket already closing
    }
  }
}

function releasePendingSocket(ctx: RelayRuntime, socket: Duplex): void {
  const onClose = ctx.pendingCloseListeners.get(socket);
  if (onClose) {
    socket.off('close', onClose);
    ctx.pendingCloseListeners.delete(socket);
  }
  const existed = ctx.pendingUpgradeSockets.delete(socket);
  if (existed) ctx.notifyDrainWaiters();
}

function rejectUpgradeSocket(ctx: RelayRuntime, socket: Duplex, statusLine: string): void {
  if (!socket.destroyed && socket.writable) {
    try {
      socket.write(statusLine);
    } catch {
      // socket already torn down
    }
  }
  releasePendingSocket(ctx, socket);
  socket.destroy();
}

function buildMetricsSnapshot(ctx: RelayRuntime): RelayMetricsSnapshot {
  const buffered = ctx.ring.stats();
  return ctx.metrics.snapshot({
    draining: ctx.draining,
    onlineHosts: ctx.hosts.size,
    onlineClients: ctx.clients.size,
    bufferedBytes: buffered.totalBytes,
    bufferedBuckets: buffered.bucketCount,
    nowMs: ctx.nowMs,
  });
}

function handleHealthRequest(ctx: RelayRuntime, res: ServerResponse): void {
  sendJson(res, ctx.draining ? 503 : 200, {
    ok: !ctx.draining,
    draining: ctx.draining,
    mode: 'zero_knowledge_blind_relay',
    online_hosts: ctx.hosts.size,
    online_clients: ctx.clients.size,
    routed_frames: ctx.routedFrames,
  });
}

function handleMetricsRequest(ctx: RelayRuntime, req: IncomingMessage, res: ServerResponse): void {
  if (!authorizedHost(ctx, req)) {
    ctx.metrics.inc('auth_rejected_count');
    sendJson(res, 401, { ok: false, error: 'unauthorized' });
    return;
  }
  sendJson(res, 200, buildMetricsSnapshot(ctx));
}

function handleEgressRequest(ctx: RelayRuntime, req: IncomingMessage, res: ServerResponse): void {
  if (ctx.draining) {
    sendJson(res, 503, { ok: false, error: 'relay_draining' });
    return;
  }
  if (!ctx.options.enableWeComEgress) {
    sendJson(res, 404, { ok: false, error: 'wecom_egress_disabled' });
    return;
  }
  if (!authorizedHost(ctx, req)) {
    ctx.metrics.inc('auth_rejected_count');
    sendJson(res, 401, { ok: false, error: 'unauthorized' });
    return;
  }
  const limit = ctx.egressLimiter.consume('egress:wecom');
  if (!limit.allowed) {
    ctx.metrics.inc('rate_limited_egress');
    res.setHeader('Retry-After', String(limit.retryAfterSec));
    sendJson(res, 429, { ok: false, error: 'rate_limit_exceeded', retry_after_sec: limit.retryAfterSec });
    return;
  }
  let tracked: Promise<unknown>;
  tracked = handleWeComEgress(req, res, {
    fetchFn: ctx.options.fetchFn,
    signal: ctx.shutdownController.signal,
    tokenCache: ctx.wecomTokenCache,
    timeoutMs: ctx.options.wecomEgressTimeoutMs,
    allowedPwaOrigins: ctx.options.wecomAllowedPwaOrigins,
    allowLoopbackUrl: ctx.options.allowLoopbackWeComUrl,
    nowMs: ctx.nowMs,
  })
    .then((status) => {
      ctx.metrics.inc(status === 200 ? 'wecom_egress_ok' : 'wecom_egress_err');
    })
    .catch(() => {
      ctx.metrics.inc('wecom_egress_err');
    })
    .finally(() => {
      ctx.activeHttpRequests.delete(tracked);
      ctx.notifyDrainWaiters();
    });
  ctx.activeHttpRequests.add(tracked);
}

function createHttpHandler(ctx: RelayRuntime): (req: IncomingMessage, res: ServerResponse) => void {
  return (req, res) => {
    const parsed = new URL(req.url ?? '/', 'http://relay.local');
    if (req.method === 'GET' && parsed.pathname === '/health') {
      handleHealthRequest(ctx, res);
      return;
    }
    if (req.method === 'GET' && parsed.pathname === '/metrics') {
      handleMetricsRequest(ctx, req, res);
      return;
    }
    if (req.method === 'POST' && parsed.pathname === '/egress/wecom') {
      handleEgressRequest(ctx, req, res);
      return;
    }
    if (parsed.pathname === '/callback/wecom') {
      const tracked = ctx.wecomCallbackTunnel.handle(req, res)
        .finally(() => {
          ctx.activeHttpRequests.delete(tracked);
          ctx.notifyDrainWaiters();
        });
      ctx.activeHttpRequests.add(tracked);
      return;
    }
    if (req.method === 'GET' && (parsed.pathname === '/pwa' || parsed.pathname.startsWith('/pwa/'))) {
      serveStaticPwa(ctx.options.pwaDistDir, parsed.pathname, res);
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  };
}

async function authenticateUpgrade(ctx: RelayRuntime, req: IncomingMessage): Promise<AuthedMeta> {
  const parsed = new URL(req.url ?? '/', 'http://relay.local');
  if (parsed.pathname !== '/ws') throw new Error('not_found');
  const role = parsed.searchParams.get('role');
  const hostId = (parsed.searchParams.get('host_id') ?? '').trim();
  const afterSeq = Math.max(0, Number.parseInt(parsed.searchParams.get('after_seq') ?? '0', 10) || 0);
  if (!hostId || !/^[A-Za-z0-9._-]{1,64}$/.test(hostId)) throw new Error('invalid_host_id');
  if (role === 'host') {
    if (!authorizedHost(ctx, req)) throw new Error('unauthorized_host');
    return { role: 'host', hostId, afterSeq };
  }
  if (role === 'client') {
    const deviceId = (parsed.searchParams.get('device_id') ?? '').trim();
    const ticket = (parsed.searchParams.get('ticket') ?? '').trim() || bearerHeader(req, 'authorization');
    if (!deviceId || !ticket) throw new Error('unauthorized_client');
    const verified = await verifyClientTicket(ctx, ticket, hostId, deviceId);
    if (verified.matchedSecretIndex > 0) ctx.metrics.inc('prev_ticket_secret_auths');
    return {
      role: 'client',
      hostId,
      deviceId,
      afterSeq,
      ticketKeyEpoch: verified.payload.key_epoch,
    };
  }
  throw new Error('invalid_role');
}

function computeUniqueHostIds(ctx: RelayRuntime): Set<string> {
  const ids = new Set(ctx.hosts.keys());
  for (const key of ctx.clients.keys()) {
    const sep = key.indexOf('::');
    if (sep > 0) ids.add(key.slice(0, sep));
  }
  return ids;
}

function withinConnectionCaps(ctx: RelayRuntime, meta: AuthedMeta): boolean {
  const uniqueHostIds = computeUniqueHostIds(ctx);
  if (meta.role === 'host') {
    if (uniqueHostIds.has(meta.hostId)) return true;
    return uniqueHostIds.size < ctx.maxHosts;
  }
  const key = ctx.clientKey(meta.hostId, meta.deviceId!);
  if (ctx.clients.has(key)) return true;
  if (!uniqueHostIds.has(meta.hostId) && uniqueHostIds.size >= ctx.maxHosts) return false;
  let count = 0;
  for (const existing of ctx.clients.keys()) {
    if (existing.startsWith(`${meta.hostId}::`)) count += 1;
  }
  return count < ctx.maxClientsPerHost;
}

function admitConnection(
  ctx: RelayRuntime,
  req: IncomingMessage,
  socket: Duplex,
  head: Buffer,
  meta: AuthedMeta,
): void {
  if (ctx.draining || socket.destroyed) {
    if (!socket.destroyed && socket.writable) {
      try {
        socket.write(DRAIN_STATUS_LINE);
      } catch {
        // socket already torn down
      }
    }
    releasePendingSocket(ctx, socket);
    socket.destroy();
    return;
  }
  if (isStaleClientUpgrade(ctx, meta)) {
    ctx.metrics.inc('auth_rejected_count');
    rejectUpgradeSocket(ctx, socket, STALE_EPOCH_STATUS_LINE);
    return;
  }
  if (!withinConnectionCaps(ctx, meta)) {
    ctx.metrics.inc('connection_cap_rejected');
    rejectUpgradeSocket(ctx, socket, DRAIN_STATUS_LINE);
    return;
  }
  ctx.wss.handleUpgrade(req, socket, head, (ws) => {
    releasePendingSocket(ctx, socket);
    if (ctx.draining) {
      ws.once('close', ctx.notifyDrainWaiters);
      sendDrainCloseOnce(ctx, ws);
      ctx.notifyDrainWaiters();
      return;
    }
    ctx.wss.emit('connection', ws, req, meta);
  });
}

function handleUpgradeRequest(ctx: RelayRuntime, req: IncomingMessage, socket: Duplex, head: Buffer): void {
  const onClose = () => releasePendingSocket(ctx, socket);
  ctx.pendingUpgradeSockets.add(socket);
  ctx.pendingCloseListeners.set(socket, onClose);
  socket.once('close', onClose);
  if (ctx.draining) {
    rejectUpgradeSocket(ctx, socket, DRAIN_STATUS_LINE);
    return;
  }
  const clientIp = resolveClientAddress(req, ctx.trustedProxies);
  if (!clientIp) {
    rejectUpgradeSocket(ctx, socket, FORBIDDEN_STATUS_LINE);
    return;
  }
  const limit = ctx.upgradeLimiter.consume(clientIp);
  if (!limit.allowed) {
    ctx.metrics.inc('rate_limited_upgrades');
    rejectUpgradeSocket(ctx, socket, `HTTP/1.1 429 Too Many Requests\r\nRetry-After: ${limit.retryAfterSec}\r\nConnection: close\r\n\r\n`);
    return;
  }
  void authenticateUpgrade(ctx, req)
    .then((meta) => admitConnection(ctx, req, socket, head, meta))
    .catch(() => {
      ctx.metrics.inc('auth_rejected_count');
      rejectUpgradeSocket(ctx, socket, UNAUTHORIZED_STATUS_LINE);
    });
}

interface ParsedRevokeChannel {
  channelId: string;
  reason?: RevokeChannelReason;
  upToKeyEpoch?: number;
  resetId?: string;
}

function parseRevokeChannelMessage(msg: Record<string, unknown>): ParsedRevokeChannel | null {
  if (typeof msg.channel_id !== 'string' || !msg.channel_id.trim()) return null;
  let reason: RevokeChannelReason | undefined;
  if (msg.reason !== undefined) {
    if (msg.reason !== 'channel_revoked' && msg.reason !== 'key_rotation_required') return null;
    reason = msg.reason;
  }
  let upToKeyEpoch: number | undefined;
  if (msg.up_to_key_epoch !== undefined) {
    if (typeof msg.up_to_key_epoch !== 'number' || !Number.isSafeInteger(msg.up_to_key_epoch) || msg.up_to_key_epoch < 1) {
      return null;
    }
    upToKeyEpoch = msg.up_to_key_epoch;
  }
  let resetId: string | undefined;
  if (msg.reset_id !== undefined) {
    if (
      typeof msg.reset_id !== 'string' ||
      msg.reset_id.trim().length === 0 ||
      msg.reset_id.length > MAX_RESET_ID_LENGTH
    ) {
      return null;
    }
    resetId = msg.reset_id;
  }
  return { channelId: msg.channel_id, reason, upToKeyEpoch, resetId };
}

function handleRevokeChannel(ctx: RelayRuntime, ws: WebSocket, meta: AuthedMeta, msg: Record<string, unknown>): void {
  if (meta.role !== 'host' || (msg.host_id !== undefined && msg.host_id !== meta.hostId)) {
    ctx.metrics.inc('identity_mismatches');
    sendFrame(ws, { type: 'error', code: 'routing_identity_mismatch', message: 'Revoke channel identity mismatch' });
    return;
  }
  const parsed = parseRevokeChannelMessage(msg);
  if (!parsed) {
    ctx.metrics.inc('schema_violations');
    sendFrame(ws, { type: 'error', code: 'invalid_revoke_channel', message: 'Invalid revoke_channel control frame' });
    return;
  }
  ctx.ring.purgeChannel(meta.hostId, parsed.channelId, parsed.upToKeyEpoch);
  const targetKey = ctx.clientKey(meta.hostId, parsed.channelId);
  const entry = ctx.clients.get(targetKey);
  const shouldCloseTarget = Boolean(
    entry &&
    (parsed.upToKeyEpoch === undefined || entry.ticketKeyEpoch === undefined || entry.ticketKeyEpoch <= parsed.upToKeyEpoch),
  );
  if (entry && shouldCloseTarget) {
    sendFrame(entry.ws, {
      type: 'revoke_channel',
      host_id: meta.hostId,
      channel_id: parsed.channelId,
      ...(parsed.reason !== undefined ? { reason: parsed.reason } : {}),
      ...(parsed.upToKeyEpoch !== undefined ? { up_to_key_epoch: parsed.upToKeyEpoch } : {}),
      ...(parsed.resetId !== undefined ? { reset_id: parsed.resetId } : {}),
    });
    if (parsed.reason === 'key_rotation_required') entry.ws.close(4004, 'key_rotation_required');
    else entry.ws.close(4003, 'channel_revoked');
    if (ctx.clients.get(targetKey)?.ws === entry.ws) ctx.clients.delete(targetKey);
  }
  ctx.metrics.inc(parsed.reason === 'key_rotation_required' ? 'rotated_channels' : 'revoked_channels');
  sendFrame(ws, {
    type: 'revoke_channel_ack',
    host_id: meta.hostId,
    channel_id: parsed.channelId,
    ...(parsed.resetId !== undefined ? { reset_id: parsed.resetId } : {}),
  });
}

function createMessageHandler(ctx: RelayRuntime, ws: WebSocket, meta: AuthedMeta): (data: RawData) => void {
  return (data) => {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(data.toString('utf-8')) as Record<string, unknown>;
    } catch {
      ctx.metrics.inc('schema_violations');
      sendFrame(ws, { type: 'error', code: 'invalid_json', message: 'Expected JSON object' });
      return;
    }
    if (msg.type === 'ping') {
      sendFrame(ws, { type: 'pong', ts: typeof msg.ts === 'number' ? msg.ts : Date.now() });
      return;
    }
    if (msg.type === 'wecom_callback_res') {
      if (meta.role !== 'host') {
        ctx.metrics.inc('identity_mismatches');
        sendFrame(ws, { type: 'error', code: 'callback_identity_mismatch', message: 'Callback identity mismatch' });
        return;
      }
      ctx.wecomCallbackTunnel.handleHostResponse(ws, meta.hostId, msg);
      return;
    }
    if (msg.type === 'revoke_channel') {
      handleRevokeChannel(ctx, ws, meta, msg);
      return;
    }
    if (!isValidE2eeWireFrame(msg)) {
      ctx.metrics.inc('schema_violations');
      sendFrame(ws, { type: 'error', code: 'blind_envelope_schema_violation', message: 'Invalid E2EE frame' });
      return;
    }
    const senderOk =
      msg.host_id === meta.hostId &&
      msg.sender === meta.role &&
      (meta.role === 'host' || msg.channel_id === meta.deviceId);
    if (!senderOk) {
      ctx.metrics.inc('identity_mismatches');
      sendFrame(ws, { type: 'error', code: 'routing_identity_mismatch', message: 'Frame identity mismatch' });
      return;
    }
    const principal = meta.role === 'client' ? `${meta.hostId}:client:${meta.deviceId}` : `${meta.hostId}:host`;
    const limit = ctx.frameLimiter.consume(principal);
    if (!limit.allowed) {
      ctx.metrics.inc('rate_limited_frames');
      sendFrame(ws, { type: 'error', code: 'rate_limit_exceeded', message: 'Frame rate limit exceeded' });
      return;
    }
    ctx.ring.push(msg, ctx.nowMs());
    ctx.routedFrames += 1;
    ctx.metrics.inc('routed_frames');
    if (msg.recipient === 'host') {
      sendFrame(ctx.hosts.get(msg.host_id)?.ws, msg);
    } else {
      sendFrame(ctx.clients.get(ctx.clientKey(msg.host_id, msg.channel_id))?.ws, msg);
    }
  };
}

function broadcastPresence(ctx: RelayRuntime, hostId: string, online: boolean, since: number): void {
  const prefix = `${hostId}::`;
  for (const [key, entry] of ctx.clients.entries()) {
    if (key.startsWith(prefix)) sendFrame(entry.ws, { type: 'presence', host_id: hostId, online, since });
  }
}

function handleClientConnect(ctx: RelayRuntime, ws: WebSocket, meta: AuthedMeta, nowSec: number): boolean {
  if (isStaleClientUpgrade(ctx, meta)) {
    ctx.metrics.inc('auth_rejected_count');
    ws.close(4004, 'key_rotation_required');
    return false;
  }
  const key = ctx.clientKey(meta.hostId, meta.deviceId!);
  const prev = ctx.clients.get(key);
  if (prev && prev.ws !== ws) prev.ws.close(4001, 'replaced_by_newer_client');
  ctx.clients.set(key, { ws, ticketKeyEpoch: meta.ticketKeyEpoch });
  const hostEntry = ctx.hosts.get(meta.hostId);
  sendFrame(ws, {
    type: 'welcome',
    role: 'client',
    host_id: meta.hostId,
    host_online: Boolean(hostEntry),
    max_frame_bytes: ctx.maxFrameBytes,
    server_time: nowSec,
  });
  if (meta.afterSeq > 0) {
    const pull = ctx.ring.pullAfter(
      meta.hostId,
      meta.deviceId!,
      'client',
      meta.afterSeq,
      ctx.nowMs(),
      meta.ticketKeyEpoch,
    );
    if (pull.mode === 'resync_required') {
      ctx.metrics.inc('resync_required_count');
      sendFrame(ws, { type: 'resync_required', reason: 'buffer_evicted', latest_seq: pull.latestSeq });
    } else {
      for (const frame of pull.frames) {
        if (sendFrame(ws, frame)) ctx.metrics.inc('replayed_frames');
      }
    }
  }
  return true;
}

function handleConnection(ctx: RelayRuntime, ws: WebSocket, _req: IncomingMessage, meta: AuthedMeta): void {
  ws.once('close', ctx.notifyDrainWaiters);
  if (ctx.draining) {
    sendDrainCloseOnce(ctx, ws);
    ctx.notifyDrainWaiters();
    return;
  }
  const nowSec = Math.floor(ctx.nowMs() / 1000);
  if (meta.role === 'host') {
    const prev = ctx.hosts.get(meta.hostId);
    if (prev && prev.ws !== ws) {
      ctx.wecomCallbackTunnel.abortForHostSocket(prev.ws);
      prev.ws.close(4001, 'replaced_by_newer_host');
    }
    ctx.hosts.set(meta.hostId, { ws, since: nowSec });
    sendFrame(ws, { type: 'welcome', role: 'host', host_id: meta.hostId, host_online: true, max_frame_bytes: ctx.maxFrameBytes, server_time: nowSec });
    broadcastPresence(ctx, meta.hostId, true, nowSec);
  } else if (!handleClientConnect(ctx, ws, meta, nowSec)) {
    return;
  }
  ws.on('message', createMessageHandler(ctx, ws, meta));
  ws.on('close', () => {
    if (meta.role === 'host') ctx.wecomCallbackTunnel.abortForHostSocket(ws);
    if (meta.role === 'host' && ctx.hosts.get(meta.hostId)?.ws === ws) {
      ctx.hosts.delete(meta.hostId);
      broadcastPresence(ctx, meta.hostId, false, Math.floor(ctx.nowMs() / 1000));
    } else if (meta.role === 'client') {
      const key = ctx.clientKey(meta.hostId, meta.deviceId!);
      if (ctx.clients.get(key)?.ws === ws) ctx.clients.delete(key);
    }
    ctx.notifyDrainWaiters();
  });
}

function waitForDrain(ctx: RelayRuntime, deadlineMs: number): Promise<void> {
  return new Promise((resolve) => {
    let done = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = () => {
      if (done) return;
      done = true;
      if (timer !== undefined) clearTimeout(timer);
      ctx.offDrainWaiter(check);
      resolve();
    };
    const check = () => {
      if (ctx.isDrained() || Date.now() >= deadlineMs) finish();
    };
    ctx.onDrainWaiter(check);
    timer = setTimeout(finish, Math.max(0, deadlineMs - Date.now()));
    check();
  });
}

async function finalizeShutdown(ctx: RelayRuntime): Promise<void> {
  ctx.shutdownController.abort();
  const serverClosePromise = ctx.server.listening
    ? new Promise<void>((resolve) => ctx.server.close(() => resolve()))
    : Promise.resolve();
  for (const socket of Array.from(ctx.pendingUpgradeSockets)) {
    releasePendingSocket(ctx, socket);
    socket.destroy();
  }
  for (const ws of Array.from(ctx.wss.clients)) {
    sendDrainCloseOnce(ctx, ws);
    ws.terminate();
  }
  if (ctx.activeHttpRequests.size > 0) {
    await Promise.race([
      Promise.allSettled(Array.from(ctx.activeHttpRequests)),
      new Promise<void>((resolve) => setTimeout(resolve, 20)),
    ]);
  }
  if (typeof ctx.server.closeAllConnections === 'function') ctx.server.closeAllConnections();
  for (const ws of Array.from(ctx.wss.clients)) ws.terminate();
  const wssClosePromise = new Promise<void>((resolve) => ctx.wss.close(() => resolve()));
  await Promise.all([wssClosePromise, serverClosePromise]);
}

function gracefulClose(ctx: RelayRuntime, closeOptions?: { drainTimeoutMs?: number }): Promise<void> {
  if (ctx.closePromise) return ctx.closePromise;
  let resolveClose!: () => void;
  ctx.closePromise = new Promise<void>((resolve) => {
    resolveClose = resolve;
  });
  ctx.draining = true;
  const effectiveTimeoutMs = closeOptions?.drainTimeoutMs ?? ctx.drainTimeoutMs;
  const deadlineMs = Date.now() + effectiveTimeoutMs;
  void (async () => {
    try {
      for (const ws of ctx.wss.clients) sendDrainCloseOnce(ctx, ws);
      await waitForDrain(ctx, deadlineMs);
      await finalizeShutdown(ctx);
    } finally {
      resolveClose();
    }
  })();
  return ctx.closePromise;
}

function validateRelaySecrets(options: BlindRelayOptions): void {
  if (!options.hostSecret || options.hostSecret.length < 16) throw new Error('relay_host_secret_too_short');
  if (!options.ticketSecret || options.ticketSecret.length < 16) throw new Error('relay_ticket_secret_too_short');
  if (options.previousHostSecret !== undefined) {
    if (options.previousHostSecret.length < 16) throw new Error('relay_previous_host_secret_too_short');
    if (options.previousHostSecret === options.hostSecret) {
      throw new Error('relay_previous_host_secret_matches_primary');
    }
  }
  if (options.previousTicketSecret !== undefined) {
    if (options.previousTicketSecret.length < 16) throw new Error('relay_previous_ticket_secret_too_short');
    if (options.previousTicketSecret === options.ticketSecret) {
      throw new Error('relay_previous_ticket_secret_matches_primary');
    }
  }
}

function createRelayRuntime(options: BlindRelayOptions): RelayRuntime {
  validateRelaySecrets(options);
  const limits: RelayRateLimitConfig = { ...DEFAULT_RELAY_RATE_LIMITS, ...options.rateLimits };
  const nowMs = options.nowMs ?? Date.now;
  const maxFrameBytes = options.maxFrameBytes ?? 512 * 1024;
  const drainWaiters = new Set<() => void>();
  const clientKey = (hostId: string, deviceId: string) => `${hostId}::${deviceId}`;
  const trustedProxies =
    options.trustedProxies && options.trustedProxies.length > 0
      ? parseTrustedProxiesEnv(options.trustedProxies.join(','))
      : [];
  const wss = new WebSocketServer({ noServer: true, maxPayload: maxFrameBytes });
  const wecomTokenCache = new WeComTokenCache(options.fetchFn ?? globalThis.fetch, nowMs);
  const callbackRuntime: CallbackTunnelRuntime = {
    get draining() { return ctx.draining; },
    get hosts() { return ctx.hosts; },
    get metrics() { return ctx.metrics; },
    get shutdownController() { return ctx.shutdownController; },
    get nowMs() { return ctx.nowMs; },
    notifyDrainWaiters: () => ctx.notifyDrainWaiters(),
  };
  const wecomCallbackTunnel = new WeComCallbackTunnel({
    enableWeComCallback: options.enableWeComCallback,
    wecomCallbackHostId: options.wecomCallbackHostId,
    callbackTimeoutMs: options.wecomCallbackTimeoutMs,
    callbackRateLimit: options.callbackRateLimit,
  }, callbackRuntime);
  const ctx: RelayRuntime = {
    options,
    nowMs,
    maxFrameBytes,
    maxHosts: Math.max(1, options.maxHosts ?? 64),
    maxClientsPerHost: Math.max(1, options.maxClientsPerHost ?? 32),
    drainTimeoutMs: Math.max(0, options.drainTimeoutMs ?? 3000),
    trustedProxies,
    metrics: new RelayMetricsCollector(nowMs),
    upgradeLimiter: new TokenBucketRateLimiter({
      capacity: limits.upgradeCapacity,
      refillPerSec: limits.upgradeRefillPerSec,
      maxKeys: limits.maxTrackedKeys,
      nowMs,
    }),
    frameLimiter: new TokenBucketRateLimiter({
      capacity: limits.frameCapacity,
      refillPerSec: limits.frameRefillPerSec,
      maxKeys: limits.maxTrackedKeys,
      nowMs,
    }),
    egressLimiter: new TokenBucketRateLimiter({
      capacity: limits.egressCapacity,
      refillPerSec: limits.egressRefillPerSec,
      maxKeys: 1,
      nowMs,
    }),
    ring: new CiphertextRingBuffer({
      maxPerKey: options.maxBufferedFramesPerChannel ?? 256,
      ttlMs: options.bufferTtlMs ?? 10 * 60 * 1000,
      maxTotalBytes: options.maxBufferedBytes ?? 32 * 1024 * 1024,
      maxBuckets: options.maxBufferedBuckets ?? 512,
    }),
    wecomTokenCache,
    wecomCallbackTunnel,
    hosts: new Map(),
    clients: new Map(),
    routedFrames: 0,
    draining: false,
    shutdownController: new AbortController(),
    activeHttpRequests: new Set(),
    pendingUpgradeSockets: new Set(),
    pendingCloseListeners: new Map(),
    drainClosedSockets: new WeakSet(),
    closePromise: null,
    server: http.createServer(),
    wss,
    clientKey,
    onDrainWaiter: (fn) => drainWaiters.add(fn),
    offDrainWaiter: (fn) => drainWaiters.delete(fn),
    notifyDrainWaiters: () => {
      for (const fn of drainWaiters) fn();
    },
    isDrained: () =>
      ctx.wss.clients.size === 0 && ctx.activeHttpRequests.size === 0 && ctx.pendingUpgradeSockets.size === 0,
  };
  wecomCallbackTunnel.attachShutdown();
  ctx.server.on('request', createHttpHandler(ctx));
  ctx.server.on('upgrade', (req, socket, head) => handleUpgradeRequest(ctx, req, socket, head));
  wss.on('connection', (ws: WebSocket, req: IncomingMessage, meta: AuthedMeta) =>
    handleConnection(ctx, ws, req, meta));
  return ctx;
}

export function createBlindRelayServer(options: BlindRelayOptions): BlindRelayInstance {
  const ctx = createRelayRuntime(options);
  return {
    server: ctx.server,
    wss: ctx.wss,
    listen(port = 8790, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        ctx.server.once('error', reject);
        ctx.server.listen(port, host, () => {
          ctx.server.off('error', reject);
          const addr = ctx.server.address() as AddressInfo;
          resolve({
            host: addr.address,
            port: addr.port,
            wsUrl: `ws://${addr.address}:${addr.port}/ws`,
            httpUrl: `http://${addr.address}:${addr.port}`,
          });
        });
      });
    },
    close(closeOptions) {
      return gracefulClose(ctx, closeOptions);
    },
    stats() {
      return { onlineHosts: ctx.hosts.size, onlineClients: ctx.clients.size, routedFrames: ctx.routedFrames };
    },
    metrics() {
      return buildMetricsSnapshot(ctx);
    },
  };
}
