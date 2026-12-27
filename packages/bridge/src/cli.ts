import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  FeishuAppNotifier,
  FeishuWebhookNotifier,
  NotificationDispatcher,
  WeComNotifier,
  parseFeishuBindingsJson,
  type FeishuAppNotifierConfig,
  type FeishuReceiveIdType,
  type NotifierChannel,
} from '@synodx/notifier';
import { HostOutboundBridge } from './bridge.js';
import { resolveBridgeEnvDefaults, runBridgeCliCommand } from './cliCommands.js';
import { FeishuLongConnClient, type FeishuLongConnClientOptions } from './feishuLongConn.js';
import { HostBridgeStore, type HostBridgeState } from './hostStore.js';
import { LoopbackSynodxClient } from './localClient.js';

const RECEIVE_ID_TYPES = new Set<FeishuReceiveIdType>(['chat_id', 'open_id', 'user_id', 'union_id', 'email']);

export interface FeishuLongConnEnvDeps {
  stateDir?: string;
  stateFilePath?: string;
  store?: { hostId: string; hostPublicKey: string };
  hostId?: string;
  hostPublicKey?: string;
  localClient: LoopbackSynodxClient;
  sseProjectId?: string;
  projectId?: string;
  apiBaseUrl?: string;
  wsEndpointUrl?: string;
  allowLoopbackPlainWs?: boolean;
  callbackDeadlineMs?: number;
  maxFrameBytes?: number;
  maxInFlight?: number;
  maxSkewSec?: number;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  fetchFn?: typeof fetch;
  nowMs?: () => number;
  readAuthoritativeState?: () => Promise<HostBridgeState | null>;
}

function optionalPositiveInt(raw?: string): number | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  if (!/^[1-9]\d*$/.test(trimmed)) throw new Error('invalid_feishu_numeric_env');
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value)) throw new Error('invalid_feishu_numeric_env');
  return value;
}

export function resolveFeishuAppNotifierEnv(
  env: NodeJS.ProcessEnv,
  pwaBaseUrl?: string,
): FeishuAppNotifierConfig | undefined {
  const appId = env.FEISHU_APP_ID?.trim() || '';
  const appSecret = env.FEISHU_APP_SECRET?.trim() || '';
  const receiveId = env.FEISHU_RECEIVE_ID?.trim() || '';
  if (!appId || !appSecret || !receiveId) return undefined;
  const rawType = env.FEISHU_RECEIVE_ID_TYPE?.trim() || 'open_id';
  if (!RECEIVE_ID_TYPES.has(rawType as FeishuReceiveIdType)) throw new Error('invalid_feishu_receive_id_type');
  return {
    appId,
    appSecret,
    receiveId,
    receiveIdType: rawType as FeishuReceiveIdType,
    pwaBaseUrl: pwaBaseUrl || env.PWA_BASE_URL || 'https://localhost/synodx',
    apiBaseUrl: env.FEISHU_API_BASE_URL?.trim() || undefined,
    enableInteractiveButtons: true,
  };
}

export function resolveFeishuLongConnEnv(
  env: NodeJS.ProcessEnv,
  deps: FeishuLongConnEnvDeps,
): FeishuLongConnClientOptions | undefined {
  const appId = env.FEISHU_APP_ID?.trim() || '';
  const appSecret = env.FEISHU_APP_SECRET?.trim() || '';
  const bindingsRaw = env.FEISHU_OPENID_BINDINGS_JSON?.trim() || '';
  if (!appId || !appSecret || !bindingsRaw) return undefined;
  const bindings = parseFeishuBindingsJson(bindingsRaw);
  const stateDir = deps.stateDir ?? resolveBridgeEnvDefaults(env).stateDir;
  const stateFilePath = deps.stateFilePath ?? path.join(stateDir, 'bridge-state.json');
  const hostId = deps.store?.hostId ?? deps.hostId ?? '';
  const hostPublicKey = deps.store?.hostPublicKey ?? deps.hostPublicKey ?? '';
  if (!hostId || !hostPublicKey) throw new Error('feishu_host_identity_missing');
  return {
    appId,
    appSecret,
    hostId,
    hostPublicKey,
    stateFilePath,
    localClient: deps.localClient,
    bindings,
    projectId: deps.sseProjectId ?? deps.projectId,
    verificationToken: env.FEISHU_VERIFICATION_TOKEN?.trim() || undefined,
    apiBaseUrl: env.FEISHU_API_BASE_URL?.trim() || deps.apiBaseUrl,
    wsEndpointUrl: env.FEISHU_WS_ENDPOINT_URL?.trim() || deps.wsEndpointUrl,
    allowLoopbackPlainWs:
      env.FEISHU_ALLOW_LOOPBACK_PLAIN_WS === 'true' ||
      env.FEISHU_ALLOW_LOOPBACK_PLAIN_WS === '1' ||
      deps.allowLoopbackPlainWs === true,
    callbackDeadlineMs: optionalPositiveInt(env.FEISHU_CALLBACK_DEADLINE_MS) ?? deps.callbackDeadlineMs,
    maxFrameBytes: optionalPositiveInt(env.FEISHU_MAX_FRAME_BYTES) ?? deps.maxFrameBytes,
    maxInFlight: optionalPositiveInt(env.FEISHU_MAX_IN_FLIGHT) ?? deps.maxInFlight,
    maxSkewSec: optionalPositiveInt(env.FEISHU_MAX_SKEW_SEC) ?? deps.maxSkewSec,
    initialBackoffMs: optionalPositiveInt(env.FEISHU_INITIAL_BACKOFF_MS) ?? deps.initialBackoffMs,
    maxBackoffMs: optionalPositiveInt(env.FEISHU_MAX_BACKOFF_MS) ?? deps.maxBackoffMs,
    fetchFn: deps.fetchFn,
    nowMs: deps.nowMs,
    readAuthoritativeState: deps.readAuthoritativeState,
  };
}

function buildNotifierFromEnv(pwaBaseUrl?: string): NotificationDispatcher | undefined {
  const channels: NotifierChannel[] = [];
  const baseUrl = pwaBaseUrl || process.env.PWA_BASE_URL || 'https://localhost/synodx';
  const feishuApp = resolveFeishuAppNotifierEnv(process.env, baseUrl);
  if (feishuApp) channels.push(new FeishuAppNotifier(feishuApp));
  if (process.env.FEISHU_WEBHOOK_URL) {
    channels.push(
      new FeishuWebhookNotifier({
        webhookUrl: process.env.FEISHU_WEBHOOK_URL,
        signingSecret: process.env.FEISHU_WEBHOOK_SECRET || undefined,
        pwaBaseUrl: baseUrl,
      }),
    );
  }
  if (process.env.WECOM_CORP_ID && process.env.WECOM_CORP_SECRET && process.env.WECOM_AGENT_ID && process.env.WECOM_TO_USER) {
    channels.push(
      new WeComNotifier({
        corpId: process.env.WECOM_CORP_ID,
        corpSecret: process.env.WECOM_CORP_SECRET,
        agentId: Number.parseInt(process.env.WECOM_AGENT_ID, 10),
        toUser: process.env.WECOM_TO_USER,
        pwaBaseUrl: baseUrl,
        relayEgressUrl: process.env.RELAY_WECOM_EGRESS_URL || undefined,
        relayAuthToken: process.env.RELAY_HOST_SECRET || undefined,
      }),
    );
  }
  return channels.length > 0 ? new NotificationDispatcher(channels) : undefined;
}

export function isMainEntry(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    const self = path.resolve(fileURLToPath(import.meta.url));
    const target = path.resolve(entry);
    return process.platform === 'win32'
      ? self.toLowerCase() === target.toLowerCase()
      : self === target;
  } catch {
    return false;
  }
}

async function main(): Promise<void> {
  const result = await runBridgeCliCommand(process.argv.slice(2), process.env);
  if (!result.runDaemon || result.exitCode !== 0) {
    if (result.stdout) process.stdout.write(result.stdout);
    if (result.stderr) process.stderr.write(result.stderr);
    process.exit(result.exitCode);
  }
  const cfg = result.daemonConfig ?? resolveBridgeEnvDefaults(process.env);
  const relayWsUrl = cfg.relayWsUrl || '';
  const relayHostSecret = process.env.RELAY_HOST_SECRET || '';
  if (!relayWsUrl || !relayHostSecret) {
    throw new Error('RELAY_WS_URL and RELAY_HOST_SECRET are required');
  }
  const store = await HostBridgeStore.open(cfg.stateDir, undefined, {
    explicitHostId: cfg.explicitHostId,
    fallbackHostId: cfg.fallbackHostId,
  });
  const enableSse = process.env.SYNODX_ENABLE_SSE === 'true' || process.env.SYNODX_ENABLE_SSE === '1';
  const sseProjectId = process.env.SYNODX_PROJECT_ID || undefined;
  const localClient = new LoopbackSynodxClient(cfg.localSynodxUrl, { hostId: store.hostId });
  const feishuLongConnOptions = resolveFeishuLongConnEnv(process.env, {
    stateDir: cfg.stateDir,
    store,
    localClient,
    sseProjectId,
  });
  const feishuLongConn = feishuLongConnOptions ? new FeishuLongConnClient(feishuLongConnOptions) : undefined;
  const bridge = new HostOutboundBridge({
    relayWsUrl,
    relayHostSecret,
    localSynodxUrl: cfg.localSynodxUrl,
    store,
    notifier: buildNotifierFromEnv(cfg.pwaBaseUrl),
    enableSseSubscription: enableSse,
    sseAuthToken: process.env.SYNODX_SSE_TOKEN || undefined,
    sseAuthMode: process.env.SYNODX_SSE_AUTH_MODE === 'session_token' ? 'session_token' : 'bearer',
    sseProjectId,
    feishuLongConn,
  });
  await bridge.start();
  console.log(JSON.stringify({ ok: true, host_id: store.hostId, host_pubkey: store.hostPublicKey, relay: relayWsUrl }));

  const shutdown = () => {
    void bridge.stop().then(() => process.exit(0));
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
