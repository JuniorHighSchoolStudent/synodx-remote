import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseTrustedProxiesEnv } from './rateLimiter.js';
import { createBlindRelayServer } from './server.js';

export interface RelayCliConfig {
  host: string;
  port: number;
  hostSecret: string;
  ticketSecret: string;
  pwaDistDir?: string;
  enableWeComEgress: boolean;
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

export function resolveRelayCliConfig(env: NodeJS.ProcessEnv = process.env): RelayCliConfig {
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
  return {
    host: env.RELAY_HOST?.trim() || '0.0.0.0',
    port,
    hostSecret: env.RELAY_HOST_SECRET || '',
    ticketSecret: env.RELAY_TICKET_SECRET || '',
    pwaDistDir: env.PWA_DIST_DIR || undefined,
    enableWeComEgress: env.ENABLE_WECOM_EGRESS === 'true',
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

export function isMainEntry(): boolean {
  return Boolean(process.argv[1]) && path.resolve(process.argv[1]!) === fileURLToPath(import.meta.url);
}

async function main(): Promise<void> {
  const config = resolveRelayCliConfig();
  const relay = createBlindRelayServer({
    hostSecret: config.hostSecret,
    ticketSecret: config.ticketSecret,
    pwaDistDir: config.pwaDistDir,
    enableWeComEgress: config.enableWeComEgress,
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
  console.log(JSON.stringify({
    ok: true,
    mode: 'zero_knowledge_blind_relay',
    listen: `${bound.host}:${bound.port}`,
    pwa: Boolean(config.pwaDistDir),
    wecom_egress: config.enableWeComEgress,
  }));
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
