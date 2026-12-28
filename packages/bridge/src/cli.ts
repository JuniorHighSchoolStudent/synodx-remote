import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  FeishuAppNotifier,
  FeishuWebhookNotifier,
  NotificationDispatcher,
  WebPushNotifier,
  WeComNotifier,
  parseFeishuBindingsJson,
  parseWeComBindingsJson,
  validateVapidConfig,
  type WeComUserIdBinding,
  type FeishuAppNotifierConfig,
  type FeishuReceiveIdType,
  type NotifierChannel,
  type WebPushLookupFn,
  type WebPushVapidKeyPair,
} from '@synodx/notifier';
import { HostOutboundBridge } from './bridge.js';
import { resolveBridgeEnvDefaults, runBridgeCliCommand } from './cliCommands.js';
import { FeishuLongConnClient, type FeishuLongConnClientOptions } from './feishuLongConn.js';
import {
  AuthoritativeHostStateMonitor,
  HostBridgeStore,
  type HostBridgeState,
} from './hostStore.js';
import { LoopbackSynodxClient } from './localClient.js';
import {
  WebPushSubscriptionCoordinator,
  type ReadAuthStateFn,
} from './webpushStore.js';
import {
  WeComCallbackHandler,
  type WeComCallbackHandlerConfig,
} from './wecomCallbackHandler.js';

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
  stateMonitor?: AuthoritativeHostStateMonitor;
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
    stateMonitor: deps.stateMonitor,
    readAuthoritativeState: deps.readAuthoritativeState,
  };
}

export interface ResolvedWebPushEnv {
  vapidKeys: WebPushVapidKeyPair;
  subject: string;
}

function loadExistingVapidKeys(stateDir: string, subject: string): WebPushVapidKeyPair {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path.join(stateDir, 'vapid-keys.json'), 'utf-8'));
  } catch {
    throw new Error('missing_webpush_vapid_keys');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('missing_webpush_vapid_keys');
  }
  const rec = parsed as Record<string, unknown>;
  if (typeof rec.publicKey !== 'string' || typeof rec.privateKey !== 'string') {
    throw new Error('missing_webpush_vapid_keys');
  }
  const vapidKeys = { publicKey: rec.publicKey, privateKey: rec.privateKey };
  try {
    validateVapidConfig(vapidKeys, subject);
  } catch {
    throw new Error('missing_webpush_vapid_keys');
  }
  return vapidKeys;
}

export function resolveWebPushEnv(
  env: NodeJS.ProcessEnv,
  stateDir: string,
): ResolvedWebPushEnv | undefined {
  const subject = env.WEBPUSH_VAPID_SUBJECT?.trim() || '';
  const publicKey = env.WEBPUSH_VAPID_PUBLIC_KEY?.trim() || '';
  const privateKey = env.WEBPUSH_VAPID_PRIVATE_KEY?.trim() || '';
  if (!subject && !publicKey && !privateKey) return undefined;
  if (!subject) throw new Error('missing_webpush_vapid_subject');
  if (Boolean(publicKey) !== Boolean(privateKey)) throw new Error('incomplete_webpush_vapid_env');
  const vapidKeys = publicKey && privateKey
    ? (() => {
      const keys = { publicKey, privateKey };
      validateVapidConfig(keys, subject);
      return keys;
    })()
    : loadExistingVapidKeys(stateDir, subject);
  return { vapidKeys, subject };
}

/** Side-effect-free validity check shared with `bridge info`. */
export function isWebPushConfigValid(env: NodeJS.ProcessEnv, stateDir: string): boolean {
  try {
    return resolveWebPushEnv(env, stateDir) !== undefined;
  } catch {
    return false;
  }
}

interface ValidatedWeComCallbackCredentials {
  token: string;
  aesKey: string;
  bindings: readonly WeComUserIdBinding[];
  corpId: string;
  expectedAgentId?: number;
  callbackDeadlineMs: number;
  maxSkewSec: number;
}

function isValidWeComAesKey(aesKey: string): boolean {
  if (!/^[A-Za-z0-9+/]{43}$/.test(aesKey)) return false;
  const raw = Buffer.from(`${aesKey}=`, 'base64');
  return raw.length === 32 && raw.toString('base64').replace(/=+$/, '') === aesKey;
}

function parseStrictDeadlineMs(raw: string): number {
  if (!/^[1-9]\d*$/.test(raw)) throw new Error('invalid_wecom_callback_deadline_ms');
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1 || value > 2500) {
    throw new Error('invalid_wecom_callback_deadline_ms');
  }
  return value;
}

function parseStrictPositiveInt(raw: string, errorCode: string): number {
  if (!/^[1-9]\d*$/.test(raw)) throw new Error(errorCode);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(errorCode);
  return value;
}

export interface WeComCallbackEnvDeps {
  stateDir?: string;
  stateFilePath?: string;
  store?: { hostId: string; hostPublicKey: string };
  hostId?: string;
  hostPublicKey?: string;
  localClient: Pick<LoopbackSynodxClient, 'executeRpc'>;
  nowMs?: () => number;
  stateMonitor?: AuthoritativeHostStateMonitor;
  readAuthoritativeState?: ReadAuthStateFn;
}

function validateWeComCallbackCredentials(
  env: NodeJS.ProcessEnv,
): ValidatedWeComCallbackCredentials | undefined {
  const token = env.WECOM_CALLBACK_TOKEN?.trim() || '';
  const aesKey = env.WECOM_ENCODING_AES_KEY?.trim() || '';
  const bindingsRaw = env.WECOM_USERID_BINDINGS_JSON?.trim() || '';
  if (!token && !aesKey && !bindingsRaw) return undefined;
  const corpId = env.WECOM_CORP_ID?.trim() || '';
  if (!token || !aesKey || !bindingsRaw || !corpId) throw new Error('incomplete_wecom_callback_env');
  if (!isValidWeComAesKey(aesKey)) throw new Error('invalid_wecom_encoding_aes_key');
  const bindings = parseWeComBindingsJson(bindingsRaw);
  if (bindings.length === 0) throw new Error('invalid_wecom_bindings');
  const deadlineRaw = env.WECOM_CALLBACK_DEADLINE_MS?.trim() || '';
  const callbackDeadlineMs = deadlineRaw ? parseStrictDeadlineMs(deadlineRaw) : 2200;
  const skewRaw = env.WECOM_MAX_SKEW_SEC?.trim() || '';
  const maxSkewSec = skewRaw ? parseStrictPositiveInt(skewRaw, 'invalid_wecom_max_skew_sec') : 300;
  const agentRaw = env.WECOM_AGENT_ID?.trim() || '';
  const expectedAgentId = agentRaw
    ? parseStrictPositiveInt(agentRaw, 'invalid_wecom_agent_id')
    : undefined;
  return { token, aesKey, bindings, corpId, expectedAgentId, callbackDeadlineMs, maxSkewSec };
}

/** Side-effect-free validity check shared with `bridge info`. */
export function isWeComCallbackConfigValid(env: NodeJS.ProcessEnv): boolean {
  try {
    return validateWeComCallbackCredentials(env) !== undefined;
  } catch {
    return false;
  }
}

export function resolveWeComCallbackEnv(
  env: NodeJS.ProcessEnv,
  deps: WeComCallbackEnvDeps,
): WeComCallbackHandlerConfig | undefined {
  const creds = validateWeComCallbackCredentials(env);
  if (!creds) return undefined;
  const stateDir = deps.stateDir ?? resolveBridgeEnvDefaults(env).stateDir;
  const stateFilePath = deps.stateFilePath ?? path.join(stateDir, 'bridge-state.json');
  const hostId = deps.store?.hostId ?? deps.hostId ?? '';
  const hostPublicKey = deps.store?.hostPublicKey ?? deps.hostPublicKey ?? '';
  if (!hostId || !hostPublicKey) throw new Error('wecom_callback_host_identity_missing');
  return {
    token: creds.token,
    encodingAesKey: creds.aesKey,
    corpId: creds.corpId,
    hostId,
    hostPublicKey,
    stateFilePath,
    localClient: deps.localClient,
    bindings: creds.bindings,
    ...(creds.expectedAgentId !== undefined ? { expectedAgentId: creds.expectedAgentId } : {}),
    callbackDeadlineMs: creds.callbackDeadlineMs,
    maxSkewSec: creds.maxSkewSec,
    nowMs: deps.nowMs,
    stateMonitor: deps.stateMonitor,
    readAuthoritativeState: deps.readAuthoritativeState,
  };
}

export interface BuildNotifierFromEnvOptions {
  env: NodeJS.ProcessEnv;
  pwaBaseUrl?: string;
  webPush?: {
    vapidKeys: WebPushVapidKeyPair;
    subject: string;
    coordinator: WebPushSubscriptionCoordinator;
    readAuthState: ReadAuthStateFn;
    allowLoopbackEndpoint?: boolean;
    fetchFn?: typeof fetch;
    lookupFn?: WebPushLookupFn;
  };
}

export function buildNotifierFromEnv(options: BuildNotifierFromEnvOptions): NotificationDispatcher | undefined {
  const env = options.env;
  const channels: NotifierChannel[] = [];
  const baseUrl = options.pwaBaseUrl || env.PWA_BASE_URL || 'https://localhost/synodx';
  const feishuApp = resolveFeishuAppNotifierEnv(env, baseUrl);
  if (feishuApp) channels.push(new FeishuAppNotifier(feishuApp));
  if (env.FEISHU_WEBHOOK_URL) {
    channels.push(
      new FeishuWebhookNotifier({
        webhookUrl: env.FEISHU_WEBHOOK_URL,
        signingSecret: env.FEISHU_WEBHOOK_SECRET || undefined,
        pwaBaseUrl: baseUrl,
      }),
    );
  }
  if (env.WECOM_CORP_ID && env.WECOM_CORP_SECRET && env.WECOM_AGENT_ID && env.WECOM_TO_USER) {
    channels.push(
      new WeComNotifier({
        corpId: env.WECOM_CORP_ID,
        corpSecret: env.WECOM_CORP_SECRET,
        agentId: Number.parseInt(env.WECOM_AGENT_ID, 10),
        toUser: env.WECOM_TO_USER,
        pwaBaseUrl: baseUrl,
        relayEgressUrl: env.RELAY_WECOM_EGRESS_URL || undefined,
        relayAuthToken: env.RELAY_HOST_SECRET || undefined,
        enableInteractiveButtons: env.WECOM_ENABLE_INTERACTIVE_BUTTONS === 'true',
      }),
    );
  }
  if (options.webPush) {
    const wp = options.webPush;
    channels.push(new WebPushNotifier({
      vapidKeys: wp.vapidKeys,
      subject: wp.subject,
      getSubscriptions: (summary) => wp.coordinator.listActiveSubscriptions(wp.readAuthState, summary),
      onSubscriptionExpired: async (info) => { await wp.coordinator.removeIfMatching(info); },
      allowLoopbackEndpoint: wp.allowLoopbackEndpoint,
      fetchFn: wp.fetchFn,
      lookupFn: wp.lookupFn,
    }));
  }
  return channels.length > 0 ? new NotificationDispatcher(channels) : undefined;
}

export interface CreateBridgeDaemonFromEnvArgs {
  env?: NodeJS.ProcessEnv;
  stateDir: string;
  explicitHostId?: string;
  fallbackHostId?: string;
  localSynodxUrl: string;
  relayWsUrl: string;
  relayHostSecret: string;
  relayTicketSecret?: string;
  pwaBaseUrl?: string;
  enableSseSubscription?: boolean;
  sseAuthToken?: string;
  sseAuthMode?: 'bearer' | 'session_token';
  sseProjectId?: string;
  sseTelemetryThrottleMs?: number;
  sseMaxEventBytes?: number;
  pingIntervalMs?: number;
  reconcileIntervalMs?: number;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  fetchFn?: typeof fetch;
  feishuLongConnOptions?: FeishuLongConnClientOptions;
  readAuthoritativeState?: ReadAuthStateFn;
  nowMs?: () => number;
  webPushAllowLoopbackEndpoint?: boolean;
  webPushLookupFn?: WebPushLookupFn;
  webPushFetchFn?: typeof fetch;
}

export interface BridgeDaemonFromEnv {
  bridge: HostOutboundBridge;
  store: HostBridgeStore;
  stateMonitor: AuthoritativeHostStateMonitor;
  localClient: LoopbackSynodxClient;
  webPushCoordinator: WebPushSubscriptionCoordinator;
  webPushEnv: ResolvedWebPushEnv | undefined;
  wecomCallbackHandler: WeComCallbackHandler | undefined;
  notifier: NotificationDispatcher | undefined;
  feishuLongConn: FeishuLongConnClient | undefined;
}

export async function createBridgeDaemonFromEnv(
  args: CreateBridgeDaemonFromEnvArgs,
): Promise<BridgeDaemonFromEnv> {
  const env = args.env ?? process.env;
  const store = await HostBridgeStore.open(args.stateDir, undefined, {
    explicitHostId: args.explicitHostId,
    fallbackHostId: args.fallbackHostId,
  });
  const stateMonitor = new AuthoritativeHostStateMonitor({
    stateFilePath: store.stateFilePath,
    expectedHostId: store.hostId,
    initialState: store.snapshot(),
  });
  const localClient = new LoopbackSynodxClient(args.localSynodxUrl, {
    hostId: store.hostId,
    fetchFn: args.fetchFn,
  });
  const readAuthState: ReadAuthStateFn = args.readAuthoritativeState ?? (() => stateMonitor.read());
  const webPushCoordinator = new WebPushSubscriptionCoordinator(args.stateDir);
  const webPushEnv = resolveWebPushEnv(env, args.stateDir);
  const wecomCallbackConfig = resolveWeComCallbackEnv(env, {
    stateDir: args.stateDir,
    store,
    localClient,
    nowMs: args.nowMs,
    stateMonitor,
    readAuthoritativeState: args.readAuthoritativeState,
  });
  const wecomCallbackHandler = wecomCallbackConfig
    ? new WeComCallbackHandler(wecomCallbackConfig)
    : undefined;
  const notifier = buildNotifierFromEnv({
    env,
    pwaBaseUrl: args.pwaBaseUrl,
    webPush: webPushEnv ? {
      vapidKeys: webPushEnv.vapidKeys,
      subject: webPushEnv.subject,
      coordinator: webPushCoordinator,
      readAuthState,
      allowLoopbackEndpoint: args.webPushAllowLoopbackEndpoint,
      fetchFn: args.webPushFetchFn,
      lookupFn: args.webPushLookupFn,
    } : undefined,
  });
  const effectiveFeishuOpts = args.feishuLongConnOptions
    ? {
        ...args.feishuLongConnOptions,
        stateMonitor: args.feishuLongConnOptions.stateMonitor ?? stateMonitor,
      }
    : resolveFeishuLongConnEnv(env, {
        stateDir: args.stateDir,
        store,
        localClient,
        sseProjectId: args.sseProjectId,
        stateMonitor,
      });
  const feishuLongConn = effectiveFeishuOpts
    ? new FeishuLongConnClient(effectiveFeishuOpts)
    : undefined;
  const relayTicketSecret = args.relayTicketSecret ?? (env.RELAY_TICKET_SECRET?.trim() || undefined);
  const bridge = new HostOutboundBridge({
    relayWsUrl: args.relayWsUrl,
    relayHostSecret: args.relayHostSecret,
    relayTicketSecret,
    localSynodxUrl: args.localSynodxUrl,
    store,
    stateMonitor,
    notifier,
    pingIntervalMs: args.pingIntervalMs,
    reconcileIntervalMs: args.reconcileIntervalMs,
    initialBackoffMs: args.initialBackoffMs,
    maxBackoffMs: args.maxBackoffMs,
    fetchFn: args.fetchFn,
    enableSseSubscription: args.enableSseSubscription,
    sseAuthToken: args.sseAuthToken,
    sseAuthMode: args.sseAuthMode,
    sseProjectId: args.sseProjectId,
    sseTelemetryThrottleMs: args.sseTelemetryThrottleMs,
    sseMaxEventBytes: args.sseMaxEventBytes,
    feishuLongConn,
    webPushCoordinator,
    webPushVapidPublicKey: webPushEnv?.vapidKeys.publicKey,
    webPushAllowLoopbackEndpoint: args.webPushAllowLoopbackEndpoint,
    webPushLookupFn: args.webPushLookupFn,
    wecomCallbackHandler,
    readAuthoritativeState: args.readAuthoritativeState,
  });
  return {
    bridge, store, stateMonitor, localClient, webPushCoordinator, webPushEnv,
    wecomCallbackHandler, notifier, feishuLongConn,
  };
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
  const enableSse = process.env.SYNODX_ENABLE_SSE === 'true' || process.env.SYNODX_ENABLE_SSE === '1';
  const sseProjectId = process.env.SYNODX_PROJECT_ID || undefined;
  const daemon = await createBridgeDaemonFromEnv({
    env: process.env,
    stateDir: cfg.stateDir,
    explicitHostId: cfg.explicitHostId,
    fallbackHostId: cfg.fallbackHostId,
    localSynodxUrl: cfg.localSynodxUrl,
    relayWsUrl,
    relayHostSecret,
    relayTicketSecret: process.env.RELAY_TICKET_SECRET?.trim() || undefined,
    pwaBaseUrl: cfg.pwaBaseUrl,
    enableSseSubscription: enableSse,
    sseAuthToken: process.env.SYNODX_SSE_TOKEN || undefined,
    sseAuthMode: process.env.SYNODX_SSE_AUTH_MODE === 'session_token' ? 'session_token' : 'bearer',
    sseProjectId,
  });
  const { bridge, store } = daemon;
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
