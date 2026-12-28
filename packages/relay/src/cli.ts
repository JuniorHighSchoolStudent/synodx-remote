import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isSafeHostId } from '@synodx/protocol';
import { parseTrustedProxiesEnv } from './rateLimiter.js';
import { createBlindRelayServer } from './server.js';

export interface RelayCliConfig {
  host: string;
  port: number;
  hostSecret: string;
  previousHostSecret?: string;
  ticketSecret: string;
  previousTicketSecret?: string;
  pwaDistDir?: string;
  enableWeComEgress: boolean;
  enableWeComCallback: boolean;
  wecomCallbackHostId?: string;
  wecomCallbackTimeoutMs: number;
  wecomAllowedPwaOrigins: string[];
  wecomEgressTimeoutMs: number;
  callbackRatePerSec: number;
  callbackBurst: number;
  drainTimeoutMs: number;
  maxHosts: number;
  maxClientsPerHost: number;
  upgradeRatePerSec: number;
  upgradeBurst: number;
  frameRatePerSec: number;
  frameBurst: number;
  egressRatePerSec: number;
  egressBurst: number;
  trustedProxies: string[];
}

function parsePortEnv(env: NodeJS.ProcessEnv): number {
  const raw = env.RELAY_PORT;
  if (raw === undefined || raw.trim() === '') return 8790;
  if (!/^\d+$/.test(raw.trim())) throw new Error('invalid_relay_port');
  const value = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(value) || value < 0 || value > 65535) throw new Error('invalid_relay_port');
  return value;
}

function parsePositiveIntEnv(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  if (!/^\d+$/.test(raw.trim())) throw new Error(`invalid_${name.toLowerCase()}`);
  const value = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(`invalid_${name.toLowerCase()}`);
  return value;
}

function parseBooleanEnv(env: NodeJS.ProcessEnv, name: string): boolean {
  const raw = env[name]?.trim() ?? '';
  if (raw === '') return false;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  throw new Error(`invalid_${name.toLowerCase()}`);
}

function parseCallbackTimeoutEnv(env: NodeJS.ProcessEnv): number {
  const value = parsePositiveIntEnv(env, 'RELAY_WECOM_CALLBACK_TIMEOUT_MS', 3000);
  if (value > 4000) throw new Error('invalid_relay_wecom_callback_timeout_ms');
  return value;
}

function parseEgressTimeoutEnv(env: NodeJS.ProcessEnv): number {
  const value = parsePositiveIntEnv(env, 'RELAY_WECOM_EGRESS_TIMEOUT_MS', 8000);
  if (value > 2147483647) throw new Error('invalid_relay_wecom_egress_timeout_ms');
  return value;
}

function parseAllowedPwaOriginsEnv(env: NodeJS.ProcessEnv): string[] {
  const raw = env.RELAY_WECOM_ALLOWED_PWA_ORIGINS;
  if (raw === undefined || raw.trim() === '') return [];
  const origins: string[] = [];
  for (const token of raw.split(',')) {
    const entry = token.trim();
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new Error('invalid_relay_wecom_allowed_pwa_origins');
    }
    if (
      parsed.protocol !== 'https:' || parsed.username || parsed.password ||
      parsed.pathname !== '/' || parsed.search || parsed.hash || parsed.origin !== entry
    ) {
      throw new Error('invalid_relay_wecom_allowed_pwa_origins');
    }
    origins.push(parsed.origin);
  }
  return origins;
}

function parseOptionalPreviousSecretEnv(
  env: NodeJS.ProcessEnv,
  name: string,
  primary: string,
  tooShortError: string,
  sameAsPrimaryError: string,
): string | undefined {
  const raw = env[name];
  if (raw === undefined || raw === '') return undefined;
  if (raw.length < 16) throw new Error(tooShortError);
  if (primary && raw === primary) throw new Error(sameAsPrimaryError);
  return raw;
}

export function resolveRelayCliConfig(env: NodeJS.ProcessEnv = process.env): RelayCliConfig {
  const hostSecret = env.RELAY_HOST_SECRET || '';
  const ticketSecret = env.RELAY_TICKET_SECRET || '';
  const previousHostSecret = parseOptionalPreviousSecretEnv(
    env,
    'RELAY_HOST_SECRET_PREVIOUS',
    hostSecret,
    'relay_previous_host_secret_too_short',
    'relay_previous_host_secret_matches_primary',
  );
  const previousTicketSecret = parseOptionalPreviousSecretEnv(
    env,
    'RELAY_TICKET_SECRET_PREVIOUS',
    ticketSecret,
    'relay_previous_ticket_secret_too_short',
    'relay_previous_ticket_secret_matches_primary',
  );
  const port = parsePortEnv(env);
  const drainTimeoutMs = parsePositiveIntEnv(env, 'RELAY_DRAIN_TIMEOUT_MS', 3000);
  const maxHosts = parsePositiveIntEnv(env, 'RELAY_MAX_HOSTS', 64);
  const maxClientsPerHost = parsePositiveIntEnv(env, 'RELAY_MAX_CLIENTS_PER_HOST', 32);
  const upgradeRatePerSec = parsePositiveIntEnv(env, 'RELAY_UPGRADE_RATE_PER_SEC', 10);
  const upgradeBurst = parsePositiveIntEnv(env, 'RELAY_UPGRADE_BURST', Math.max(upgradeRatePerSec * 3, 1));
  const frameRatePerSec = parsePositiveIntEnv(env, 'RELAY_FRAME_RATE_PER_SEC', 60);
  const frameBurst = parsePositiveIntEnv(env, 'RELAY_FRAME_BURST', Math.max(frameRatePerSec * 2, 1));
  const egressRatePerSec = parsePositiveIntEnv(env, 'RELAY_EGRESS_RATE_PER_SEC', 5);
  const egressBurst = parsePositiveIntEnv(env, 'RELAY_EGRESS_BURST', Math.max(egressRatePerSec * 4, 1));
  const enableWeComEgress = parseBooleanEnv(env, 'ENABLE_WECOM_EGRESS');
  const enableWeComCallback = parseBooleanEnv(env, 'ENABLE_WECOM_CALLBACK');
  const rawHostId = env.RELAY_WECOM_CALLBACK_HOST_ID?.trim() ?? '';
  if (rawHostId && !isSafeHostId(rawHostId)) throw new Error('invalid_relay_wecom_callback_host_id');
  if (enableWeComCallback && !rawHostId) throw new Error('missing_relay_wecom_callback_host_id');
  const callbackRatePerSec = parsePositiveIntEnv(env, 'RELAY_CALLBACK_RATE_PER_SEC', 10);
  const callbackBurst = parsePositiveIntEnv(env, 'RELAY_CALLBACK_BURST', Math.max(callbackRatePerSec * 3, 1));
  return {
    host: env.RELAY_HOST?.trim() || '0.0.0.0',
    port,
    hostSecret,
    previousHostSecret,
    ticketSecret,
    previousTicketSecret,
    pwaDistDir: env.PWA_DIST_DIR || undefined,
    enableWeComEgress,
    enableWeComCallback,
    wecomCallbackHostId: rawHostId || undefined,
    wecomCallbackTimeoutMs: parseCallbackTimeoutEnv(env),
    wecomAllowedPwaOrigins: parseAllowedPwaOriginsEnv(env),
    wecomEgressTimeoutMs: parseEgressTimeoutEnv(env),
    callbackRatePerSec,
    callbackBurst,
    drainTimeoutMs,
    maxHosts,
    maxClientsPerHost,
    upgradeRatePerSec,
    upgradeBurst,
    frameRatePerSec,
    frameBurst,
    egressRatePerSec,
    egressBurst,
    trustedProxies: parseTrustedProxiesEnv(env.RELAY_TRUSTED_PROXIES),
  };
}

export function buildRelayStartupLog(
  config: RelayCliConfig,
  bound: { host: string; port: number },
): Record<string, unknown> {
  return {
    ok: true,
    mode: 'zero_knowledge_blind_relay',
    listen: `${bound.host}:${bound.port}`,
    pwa: Boolean(config.pwaDistDir),
    wecom_egress: config.enableWeComEgress,
    wecom_callback: config.enableWeComCallback,
    dual_host_secret_active: Boolean(config.previousHostSecret),
    dual_ticket_secret_active: Boolean(config.previousTicketSecret),
  };
}

export function isMainEntry(): boolean {
  return Boolean(process.argv[1]) && path.resolve(process.argv[1]!) === fileURLToPath(import.meta.url);
}

async function main(): Promise<void> {
  const config = resolveRelayCliConfig();
  const relay = createBlindRelayServer({
    hostSecret: config.hostSecret,
    previousHostSecret: config.previousHostSecret,
    ticketSecret: config.ticketSecret,
    previousTicketSecret: config.previousTicketSecret,
    pwaDistDir: config.pwaDistDir,
    enableWeComEgress: config.enableWeComEgress,
    enableWeComCallback: config.enableWeComCallback,
    wecomCallbackHostId: config.wecomCallbackHostId,
    wecomCallbackTimeoutMs: config.wecomCallbackTimeoutMs,
    wecomAllowedPwaOrigins: config.wecomAllowedPwaOrigins,
    wecomEgressTimeoutMs: config.wecomEgressTimeoutMs,
    allowLoopbackWeComUrl: false,
    callbackRateLimit: { capacity: config.callbackBurst, refillPerSec: config.callbackRatePerSec },
    drainTimeoutMs: config.drainTimeoutMs,
    maxHosts: config.maxHosts,
    maxClientsPerHost: config.maxClientsPerHost,
    trustedProxies: config.trustedProxies,
    rateLimits: {
      upgradeRefillPerSec: config.upgradeRatePerSec,
      upgradeCapacity: config.upgradeBurst,
      frameRefillPerSec: config.frameRatePerSec,
      frameCapacity: config.frameBurst,
      egressRefillPerSec: config.egressRatePerSec,
      egressCapacity: config.egressBurst,
    },
  });
  const bound = await relay.listen(config.port, config.host);
  console.log(JSON.stringify(buildRelayStartupLog(config, bound)));
  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    void relay.close({ drainTimeoutMs: config.drainTimeoutMs }).then(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (isMainEntry()) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
