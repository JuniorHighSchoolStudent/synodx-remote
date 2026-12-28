import os from 'node:os';
import path from 'node:path';
import {
  assertUsableX25519PublicKey,
  assertValidRelayWsUrl,
  buildPairingUrl,
  encodePairingFragment,
  mintRelayTicket,
  normalizeAllowedProjects,
  PAIRING_BUNDLE_SCHEMA,
  parsePairingInput,
  signHostRotationProof,
  validatePairingBundle,
  type DeviceRole,
} from '@synodx/protocol';
import {
  AuthoritativeHostStateMonitor,
  effectiveHostKeyEpoch,
  HostBridgeStore,
} from './hostStore.js';
import {
  loadOrCreateVapidKeys,
  revokeDeviceAndCleanupWebPush,
  WebPushSubscriptionCoordinator,
} from './webpushStore.js';

export type BridgeCliSubcommand =
  | 'run'
  | 'info'
  | 'list-devices'
  | 'pair'
  | 'mint-ticket'
  | 'revoke'
  | 'vapid-keygen'
  | 'rotate-host-key'
  | 'rotate-device-key'
  | 'update-device';

export interface BridgeEnvDefaults {
  explicitHostId?: string;
  fallbackHostId: string;
  stateDir: string;
  localSynodxUrl: string;
  relayWsUrl?: string;
  pwaBaseUrl?: string;
}

export interface ResolvedDaemonRunConfig {
  stateDir: string;
  explicitHostId?: string;
  fallbackHostId: string;
  localSynodxUrl: string;
  relayWsUrl?: string;
  pwaBaseUrl?: string;
}

export interface ParsedBridgeCliArgs {
  command: BridgeCliSubcommand;
  deviceId?: string;
  clientPubkey?: string;
  role?: string;
  allowedProjects?: string;
  clearAllowedProjects?: boolean;
  deviceToken?: string;
  deviceTokenEnv?: string;
  ttlSec?: number;
  relayWsUrl?: string;
  pwaBaseUrl?: string;
  stateDir?: string;
  hostId?: string;
  force?: boolean;
  showPrivateKey?: boolean;
  revokeAll?: boolean;
  noBundles?: boolean;
  flags: Record<string, string>;
  errors: string[];
}

export interface BridgeCliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  runDaemon?: boolean;
  daemonConfig?: ResolvedDaemonRunConfig;
}

const COMMANDS = new Set<BridgeCliSubcommand>([
  'run',
  'info',
  'list-devices',
  'pair',
  'mint-ticket',
  'revoke',
  'vapid-keygen',
  'rotate-host-key',
  'rotate-device-key',
  'update-device',
]);

const FLAG_NAMES = new Set([
  '--device-id',
  '--client-pubkey',
  '--role',
  '--allowed-projects',
  '--clear-allowed-projects',
  '--device-token',
  '--device-token-env',
  '--ttl-sec',
  '--relay-ws-url',
  '--pwa-base-url',
  '--state-dir',
  '--host-id',
  '--force',
  '--show-private-key',
  '--revoke-all',
  '--no-bundles',
]);

const BOOLEAN_FLAGS = new Set([
  '--force',
  '--show-private-key',
  '--revoke-all',
  '--no-bundles',
  '--clear-allowed-projects',
]);

const RUN_ALLOWED_FLAGS = new Set([
  '--state-dir',
  '--host-id',
  '--relay-ws-url',
  '--pwa-base-url',
]);

const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);
const DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const MIN_TTL_SEC = 60;
const MAX_TTL_SEC = 7_776_000;
const DEFAULT_TTL_SEC = 2_592_000;

export function resolveBridgeEnvDefaults(env: NodeJS.ProcessEnv): BridgeEnvDefaults {
  const hostname = os.hostname().replace(/[^A-Za-z0-9._-]/g, '-');
  return {
    explicitHostId: env.SYNODX_HOST_ID?.trim() || undefined,
    fallbackHostId: hostname || 'synodx-host',
    stateDir: env.BRIDGE_STATE_DIR?.trim() || path.join(os.homedir(), '.synodx-bridge'),
    localSynodxUrl: env.SYNODX_LOCAL_URL?.trim() || 'http://127.0.0.1:8765',
    relayWsUrl: env.RELAY_WS_URL?.trim() || undefined,
    pwaBaseUrl: env.PWA_BASE_URL?.trim() || undefined,
  };
}

function assignBooleanFlag(result: ParsedBridgeCliArgs, flag: string): void {
  result.flags[flag] = 'true';
  result.flags[flag.slice(2)] = 'true';
  if (flag === '--force') result.force = true;
  else if (flag === '--show-private-key') result.showPrivateKey = true;
  else if (flag === '--revoke-all') result.revokeAll = true;
  else if (flag === '--no-bundles') result.noBundles = true;
  else if (flag === '--clear-allowed-projects') result.clearAllowedProjects = true;
}

function assignFlagValue(result: ParsedBridgeCliArgs, flag: string, value: string): void {
  switch (flag) {
    case '--device-id':
      result.deviceId = value;
      break;
    case '--client-pubkey':
      result.clientPubkey = value;
      break;
    case '--role':
      result.role = value;
      break;
    case '--allowed-projects':
      result.allowedProjects = value;
      break;
    case '--device-token':
      result.deviceToken = value;
      break;
    case '--device-token-env':
      result.deviceTokenEnv = value;
      break;
    case '--ttl-sec': {
      const trimmed = value.trim();
      if (!/^\d+$/.test(trimmed)) {
        result.errors.push('invalid_ttl_sec');
        break;
      }
      result.ttlSec = Number.parseInt(trimmed, 10);
      break;
    }
    case '--relay-ws-url':
      result.relayWsUrl = value;
      break;
    case '--pwa-base-url':
      result.pwaBaseUrl = value;
      break;
    case '--state-dir':
      result.stateDir = value;
      break;
    case '--host-id':
      result.hostId = value;
      break;
    default:
      break;
  }
}

export function parseBridgeCliArgs(argv: string[]): ParsedBridgeCliArgs {
  const result: ParsedBridgeCliArgs = { command: 'run', flags: {}, errors: [] };
  let index = 0;
  const first = argv[0];
  if (first !== undefined && !first.startsWith('--')) {
    if (COMMANDS.has(first as BridgeCliSubcommand)) {
      result.command = first as BridgeCliSubcommand;
    } else {
      result.errors.push('unknown_command');
    }
    index = 1;
  }
  while (index < argv.length) {
    const token = argv[index] ?? '';
    index += 1;
    if (!token.startsWith('--')) {
      result.errors.push('unexpected_argument');
      continue;
    }
    const eq = token.indexOf('=');
    const flag = eq >= 0 ? token.slice(0, eq) : token;
    if (BOOLEAN_FLAGS.has(flag)) {
      if (eq >= 0) {
        result.errors.push(`invalid_boolean_flag:${flag}`);
        continue;
      }
      assignBooleanFlag(result, flag);
      continue;
    }
    let value: string | undefined;
    if (eq >= 0) {
      value = token.slice(eq + 1);
    } else {
      const next = argv[index];
      if (next !== undefined && !next.startsWith('--')) {
        value = next;
        index += 1;
      }
    }
    if (!FLAG_NAMES.has(flag)) {
      result.errors.push(`unknown_flag:${flag}`);
      continue;
    }
    if (value === undefined) {
      result.errors.push(`missing_flag_value:${flag}`);
      continue;
    }
    result.flags[flag] = value;
    result.flags[flag.slice(2)] = value;
    assignFlagValue(result, flag, value);
  }
  return result;
}

function okOutput(payload: Record<string, unknown>): BridgeCliResult {
  return { exitCode: 0, stdout: JSON.stringify(payload) + '\n', stderr: '' };
}

function errorOutput(message: string): BridgeCliResult {
  return { exitCode: 1, stdout: '', stderr: JSON.stringify({ ok: false, error: message }) + '\n' };
}

function redactSecrets(message: string, env: NodeJS.ProcessEnv, args: ParsedBridgeCliArgs): string {
  const secretValues = [
    args.deviceToken,
    args.deviceTokenEnv ? env[args.deviceTokenEnv] : undefined,
    env.SYNODX_DEVICE_TOKEN,
    env.RELAY_HOST_SECRET,
    env.RELAY_HOST_SECRET_PREVIOUS,
    env.RELAY_TICKET_SECRET,
    env.RELAY_TICKET_SECRET_PREVIOUS,
    env.WEBPUSH_VAPID_PRIVATE_KEY,
    env.WECOM_CALLBACK_TOKEN,
    env.WECOM_ENCODING_AES_KEY,
    env.WECOM_USERID_BINDINGS_JSON,
  ].filter((value): value is string => typeof value === 'string' && value.length >= 4);
  let redacted = message;
  for (const secret of secretValues) {
    redacted = redacted.split(secret).join('[redacted]');
  }
  return redacted;
}

function validateDeviceId(raw?: string): string {
  const deviceId = raw?.trim() ?? '';
  if (!DEVICE_ID_RE.test(deviceId)) throw new Error('invalid_device_id');
  return deviceId;
}

function parseRole(raw?: string): DeviceRole {
  const role = (raw?.trim() || 'owner') as DeviceRole;
  if (!VALID_ROLES.has(role)) throw new Error('invalid_role');
  return role;
}

function parseOptionalRole(raw?: string): DeviceRole | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!VALID_ROLES.has(trimmed as DeviceRole)) throw new Error('invalid_role');
  return trimmed as DeviceRole;
}

function parseAllowedProjectsFlag(raw?: string): string[] | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('invalid_allowed_projects');
  const parts = trimmed.split(',').map((item) => item.trim());
  if (parts.some((item) => item.length === 0)) throw new Error('invalid_allowed_projects');
  return normalizeAllowedProjects(parts);
}

function parseTtlSec(ttlSec?: number): number {
  const value = ttlSec ?? DEFAULT_TTL_SEC;
  if (!Number.isInteger(value) || value < MIN_TTL_SEC || value > MAX_TTL_SEC) {
    throw new Error('invalid_ttl_sec');
  }
  return value;
}

function requireTicketSecret(env: NodeJS.ProcessEnv): string {
  const secret = env.RELAY_TICKET_SECRET;
  if (typeof secret !== 'string' || secret.length < 16) {
    throw new Error('relay_ticket_secret_too_short');
  }
  return secret;
}

function resolveDeviceToken(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): string {
  const fromEnvName = args.deviceTokenEnv ? env[args.deviceTokenEnv] : undefined;
  for (const candidate of [fromEnvName, args.deviceToken, env.SYNODX_DEVICE_TOKEN]) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) return candidate.trim();
  }
  throw new Error('missing_device_token');
}

function resolveOptionalDeviceToken(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): string | undefined {
  if (args.deviceToken === undefined && args.deviceTokenEnv === undefined) return undefined;
  const fromEnvName = args.deviceTokenEnv ? env[args.deviceTokenEnv] : undefined;
  for (const candidate of [fromEnvName, args.deviceToken]) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) return candidate.trim();
  }
  throw new Error('missing_device_token');
}

function normalizeOptionalPwaBaseUrl(raw?: string): string | undefined {
  if (raw === undefined) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('invalid_pwa_base_url');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('invalid_pwa_base_url');
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new Error('invalid_pwa_base_url');
  }
  return trimmed;
}

interface PairingArtifacts {
  pairing_fragment: string;
  pairing_url: string | null;
  expires_at: number;
}

interface BuildPairingArtifactsParams {
  hostId: string;
  deviceId: string;
  keyEpoch: number;
  hostKeyEpoch?: number;
  previousHostPubkey?: string;
  rotationProof?: string;
  relayWsUrl: string;
  hostPubkey: string;
  ticketSecret: string;
  role: DeviceRole;
  ttlSec: number;
  pwaBaseUrl?: string;
}

async function buildPairingArtifacts(params: BuildPairingArtifactsParams): Promise<PairingArtifacts> {
  const nowSec = Math.floor(Date.now() / 1000);
  const relayTicket = await mintRelayTicket(params.ticketSecret, {
    hostId: params.hostId,
    deviceId: params.deviceId,
    role: params.role,
    ttlSec: params.ttlSec,
    nowSec,
    keyEpoch: params.keyEpoch,
  });
  const bundle = validatePairingBundle({
    schema: PAIRING_BUNDLE_SCHEMA,
    v: 1,
    mode: 'relay_e2ee',
    host_id: params.hostId,
    device_id: params.deviceId,
    key_epoch: params.keyEpoch,
    relay_ws_url: params.relayWsUrl,
    host_pubkey: params.hostPubkey,
    relay_ticket: relayTicket,
    ...(params.hostKeyEpoch !== undefined ? { host_key_epoch: params.hostKeyEpoch } : {}),
    ...(params.previousHostPubkey !== undefined ? { previous_host_pubkey: params.previousHostPubkey } : {}),
    ...(params.rotationProof !== undefined ? { rotation_proof: params.rotationProof } : {}),
  });
  const pairingFragment = encodePairingFragment(bundle);
  const parsedFragment = parsePairingInput(pairingFragment);
  if (!parsedFragment.ok) throw new Error(parsedFragment.error || 'invalid_pairing_fragment');
  let pairingUrl: string | null = null;
  if (params.pwaBaseUrl) {
    pairingUrl = buildPairingUrl(params.pwaBaseUrl, bundle);
    const parsedUrl = parsePairingInput(pairingUrl);
    if (!parsedUrl.ok) throw new Error(parsedUrl.error || 'invalid_pairing_url');
  }
  return {
    pairing_fragment: pairingFragment,
    pairing_url: pairingUrl,
    expires_at: nowSec + params.ttlSec,
  };
}

function resolveCommandContext(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): {
  stateDir: string;
  explicitHostId?: string;
  defaults: BridgeEnvDefaults;
} {
  const defaults = resolveBridgeEnvDefaults(env);
  const stateDir = args.stateDir?.trim() || defaults.stateDir;
  const explicitHostId = (args.hostId ?? defaults.explicitHostId)?.trim() || undefined;
  return { stateDir, explicitHostId, defaults };
}

function resolveDaemonRunConfig(
  args: ParsedBridgeCliArgs,
  env: NodeJS.ProcessEnv,
): ResolvedDaemonRunConfig {
  for (const flag of Object.keys(args.flags)) {
    const canonical = flag.startsWith('--') ? flag : `--${flag}`;
    if (!RUN_ALLOWED_FLAGS.has(canonical)) throw new Error(`unsupported_run_flag:${canonical}`);
  }
  const { stateDir, explicitHostId, defaults } = resolveCommandContext(args, env);
  const relayWsUrl = args.relayWsUrl ?? defaults.relayWsUrl;
  return {
    stateDir,
    explicitHostId,
    fallbackHostId: defaults.fallbackHostId,
    localSynodxUrl: defaults.localSynodxUrl,
    relayWsUrl: relayWsUrl === undefined ? undefined : assertValidRelayWsUrl(relayWsUrl),
    pwaBaseUrl: normalizeOptionalPwaBaseUrl(args.pwaBaseUrl ?? defaults.pwaBaseUrl),
  };
}

async function reconcileCliWebPushPurges(
  store: HostBridgeStore,
  stateDir: string,
): Promise<{ webpushCleanupOk: boolean; webpushCleanupPending: boolean }> {
  try {
    const coordinator = new WebPushSubscriptionCoordinator(stateDir);
    const monitor = new AuthoritativeHostStateMonitor({
      stateFilePath: store.stateFilePath,
      expectedHostId: store.hostId,
      initialState: store.snapshot(),
    });
    const res = await coordinator.reconcilePendingPurges(store, () => monitor.read());
    return {
      webpushCleanupOk: res.failed === 0,
      webpushCleanupPending: res.pending > 0 || res.failed > 0,
    };
  } catch {
    return { webpushCleanupOk: false, webpushCleanupPending: true };
  }
}

async function runInfoCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId } = resolveCommandContext(args, env);
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const all = store.listAllDevices();
  const active = all.filter((device) => !device.revoked).length;
  const { isWebPushConfigValid, isWeComCallbackConfigValid } = await import('./cli.js');
  return okOutput({
    ok: true,
    host_id: store.hostId,
    host_pubkey: store.hostPublicKey,
    host_key_epoch: store.hostKeyEpoch,
    revision: store.revision,
    active_devices: active,
    total_devices: all.length,
    webpush_enabled: isWebPushConfigValid(env, stateDir),
    wecom_callback_enabled: isWeComCallbackConfigValid(env),
  });
}

function runVapidKeygenCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): BridgeCliResult {
  const { stateDir } = resolveCommandContext(args, env);
  const loaded = loadOrCreateVapidKeys(stateDir, { force: args.force === true });
  const output: Record<string, unknown> = {
    ok: true,
    public_key: loaded.publicKey,
    vapid_keys_file: loaded.filePath,
  };
  if (args.showPrivateKey === true) output.private_key = loaded.privateKey;
  return okOutput(output);
}

async function runListDevicesCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId } = resolveCommandContext(args, env);
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const devices = store.listAllDevices().map((device) => ({
    device_id: device.deviceId,
    role: device.role,
    allowed_projects: device.allowedProjects ?? null,
    key_epoch: device.keyEpoch,
    revoked: device.revoked,
    paired_at: device.pairedAt,
    client_pubkey: device.clientPublicKey,
  }));
  return okOutput({ ok: true, host_id: store.hostId, host_key_epoch: store.hostKeyEpoch, devices });
}

async function runPairCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId, defaults } = resolveCommandContext(args, env);
  const deviceId = validateDeviceId(args.deviceId);
  const clientPubkey = args.clientPubkey?.trim() ?? '';
  if (!clientPubkey) throw new Error('invalid_client_pubkey');
  const role = parseRole(args.role);
  const allowedProjects = parseAllowedProjectsFlag(args.allowedProjects);
  const ttlSec = parseTtlSec(args.ttlSec);
  const ticketSecret = requireTicketSecret(env);
  const deviceToken = resolveDeviceToken(args, env);
  const relayWsUrl = assertValidRelayWsUrl(args.relayWsUrl ?? defaults.relayWsUrl ?? '');
  const pwaBaseUrl = normalizeOptionalPwaBaseUrl(args.pwaBaseUrl ?? defaults.pwaBaseUrl);
  const ctx = await HostBridgeStore.preparePairContext(
    stateDir,
    deviceId,
    explicitHostId,
    defaults.fallbackHostId,
  );
  await assertUsableX25519PublicKey(ctx.hostPrivateKeyPkcs8, clientPubkey);
  const artifacts = await buildPairingArtifacts({
    hostId: ctx.hostId,
    deviceId,
    keyEpoch: ctx.nextKeyEpoch,
    hostKeyEpoch: ctx.hostKeyEpoch,
    relayWsUrl,
    hostPubkey: ctx.hostPublicKey,
    ticketSecret,
    role,
    ttlSec,
    pwaBaseUrl,
  });
  const committed = await HostBridgeStore.commitPairedDevice(stateDir, {
    ctx,
    deviceId,
    deviceToken,
    clientPublicKey: clientPubkey,
    role,
    expectedKeyEpoch: ctx.nextKeyEpoch,
    allowedProjects,
  });
  return okOutput({
    ok: true,
    host_id: ctx.hostId,
    device_id: committed.deviceId,
    role: committed.role,
    allowed_projects: committed.allowedProjects ?? null,
    key_epoch: committed.keyEpoch,
    host_key_epoch: ctx.hostKeyEpoch,
    host_pubkey: ctx.hostPublicKey,
    relay_ws_url: relayWsUrl,
    expires_at: artifacts.expires_at,
    pairing_fragment: artifacts.pairing_fragment,
    pairing_url: artifacts.pairing_url,
  });
}

async function runMintTicketCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId, defaults } = resolveCommandContext(args, env);
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const deviceId = validateDeviceId(args.deviceId);
  const device = store.getDevice(deviceId);
  if (!device) throw new Error('device_not_found');
  if (device.revoked) throw new Error('device_revoked');
  const ttlSec = parseTtlSec(args.ttlSec);
  const ticketSecret = requireTicketSecret(env);
  const relayWsUrl = assertValidRelayWsUrl(args.relayWsUrl ?? defaults.relayWsUrl ?? '');
  const pwaBaseUrl = normalizeOptionalPwaBaseUrl(args.pwaBaseUrl ?? defaults.pwaBaseUrl);
  const artifacts = await buildPairingArtifacts({
    hostId: store.hostId,
    deviceId,
    keyEpoch: device.keyEpoch,
    hostKeyEpoch: store.hostKeyEpoch,
    relayWsUrl,
    hostPubkey: store.hostPublicKey,
    ticketSecret,
    role: device.role,
    ttlSec,
    pwaBaseUrl,
  });
  return okOutput({
    ok: true,
    host_id: store.hostId,
    device_id: device.deviceId,
    role: device.role,
    allowed_projects: device.allowedProjects ?? null,
    key_epoch: device.keyEpoch,
    host_key_epoch: store.hostKeyEpoch,
    host_pubkey: store.hostPublicKey,
    relay_ws_url: relayWsUrl,
    expires_at: artifacts.expires_at,
    pairing_fragment: artifacts.pairing_fragment,
    pairing_url: artifacts.pairing_url,
  });
}

async function runRotateHostKeyCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId, defaults } = resolveCommandContext(args, env);
  const revokeAll = args.revokeAll === true;
  const noBundles = args.noBundles === true;
  const needBundles = !revokeAll && !noBundles;
  const ticketSecret = needBundles ? requireTicketSecret(env) : undefined;
  const relayWsUrl = needBundles ? assertValidRelayWsUrl(args.relayWsUrl ?? defaults.relayWsUrl ?? '') : undefined;
  const pwaBaseUrl = needBundles ? normalizeOptionalPwaBaseUrl(args.pwaBaseUrl ?? defaults.pwaBaseUrl) : undefined;
  const ttlSec = needBundles ? parseTtlSec(args.ttlSec) : undefined;
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const bundles: Array<Record<string, unknown>> = [];
  const rotated = await store.rotateHostKeyAsync({
    revokeAllDevices: revokeAll,
    beforeCommit: async (draft) => {
      if (!needBundles) return;
      const nextHostEpoch = effectiveHostKeyEpoch(draft.nextState);
      for (const dev of draft.rotatedDevices) {
        const rotationProof = await signHostRotationProof({
          previousHostPrivateKeyPkcs8: draft.previousHostKeyPair.privateKeyPkcs8,
          clientPublicKey: dev.clientPublicKey,
          hostId: draft.nextState.hostId,
          deviceId: dev.deviceId,
          previousHostPubkey: draft.previousHostKeyPair.publicKey,
          nextHostPubkey: draft.nextState.hostKeyPair.publicKey,
          nextHostKeyEpoch: nextHostEpoch,
          nextDeviceKeyEpoch: dev.keyEpoch,
          relayWsUrl: relayWsUrl!,
        });
        const artifacts = await buildPairingArtifacts({
          hostId: draft.nextState.hostId,
          deviceId: dev.deviceId,
          keyEpoch: dev.keyEpoch,
          hostKeyEpoch: nextHostEpoch,
          previousHostPubkey: draft.previousHostKeyPair.publicKey,
          rotationProof,
          relayWsUrl: relayWsUrl!,
          hostPubkey: draft.nextState.hostKeyPair.publicKey,
          ticketSecret: ticketSecret!,
          role: dev.role,
          ttlSec: ttlSec!,
          pwaBaseUrl,
        });
        bundles.push({
          device_id: dev.deviceId,
          role: dev.role,
          allowed_projects: dev.allowedProjects ?? null,
          key_epoch: dev.keyEpoch,
          host_key_epoch: nextHostEpoch,
          previous_host_pubkey: draft.previousHostKeyPair.publicKey,
          rotation_proof: rotationProof,
          relay_ws_url: relayWsUrl!,
          expires_at: artifacts.expires_at,
          pairing_fragment: artifacts.pairing_fragment,
          pairing_url: artifacts.pairing_url,
        });
      }
    },
  });
  const webpush = await reconcileCliWebPushPurges(store, stateDir);
  return okOutput({
    ok: true,
    host_id: rotated.hostId,
    previous_host_pubkey: rotated.previousHostKeyPair.publicKey,
    host_pubkey: rotated.hostKeyPair.publicKey,
    previous_host_key_epoch: rotated.previousHostKeyEpoch,
    host_key_epoch: rotated.hostKeyEpoch,
    revision: rotated.revision,
    revoked_all: rotated.revokedAll,
    rotated_devices: rotated.rotatedDevices.map((d) => d.deviceId),
    revoked_devices: rotated.revokedDevices.map((d) => d.deviceId),
    bundles,
    webpush_cleanup_ok: webpush.webpushCleanupOk,
    ...(webpush.webpushCleanupPending ? { webpush_cleanup_pending: true } : {}),
  });
}

async function runRotateDeviceKeyCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId, defaults } = resolveCommandContext(args, env);
  const deviceId = validateDeviceId(args.deviceId);
  const ttlSec = parseTtlSec(args.ttlSec);
  const ticketSecret = requireTicketSecret(env);
  const relayWsUrl = assertValidRelayWsUrl(args.relayWsUrl ?? defaults.relayWsUrl ?? '');
  const pwaBaseUrl = normalizeOptionalPwaBaseUrl(args.pwaBaseUrl ?? defaults.pwaBaseUrl);
  const deviceToken = resolveOptionalDeviceToken(args, env);
  const clientPubkey = args.clientPubkey !== undefined ? args.clientPubkey.trim() : undefined;
  if (args.clientPubkey !== undefined && !clientPubkey) throw new Error('invalid_client_pubkey');
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const existing = store.getDevice(deviceId);
  if (!existing) throw new Error('device_not_found');
  if (existing.revoked) throw new Error('device_revoked');
  if (clientPubkey) await assertUsableX25519PublicKey(store.hostPrivateKeyPkcs8, clientPubkey);
  let artifacts!: PairingArtifacts;
  const rotated = await store.rotateDeviceKeyEpochAsync(deviceId, {
    clientPublicKey: clientPubkey,
    deviceToken,
    beforeCommit: async (draft) => {
      artifacts = await buildPairingArtifacts({
        hostId: draft.nextState.hostId,
        deviceId: draft.nextDevice.deviceId,
        keyEpoch: draft.nextDevice.keyEpoch,
        hostKeyEpoch: effectiveHostKeyEpoch(draft.nextState),
        relayWsUrl,
        hostPubkey: draft.nextState.hostKeyPair.publicKey,
        ticketSecret,
        role: draft.nextDevice.role,
        ttlSec,
        pwaBaseUrl,
      });
    },
  });
  const webpush = await reconcileCliWebPushPurges(store, stateDir);
  return okOutput({
    ok: true,
    host_id: rotated.hostId,
    device_id: rotated.device.deviceId,
    mode: rotated.mode,
    role: rotated.device.role,
    allowed_projects: rotated.device.allowedProjects ?? null,
    previous_key_epoch: rotated.previousKeyEpoch,
    key_epoch: rotated.device.keyEpoch,
    host_key_epoch: rotated.hostKeyEpoch,
    host_pubkey: store.hostPublicKey,
    client_pubkey: rotated.device.clientPublicKey,
    revision: rotated.revision,
    relay_ws_url: relayWsUrl,
    expires_at: artifacts.expires_at,
    pairing_fragment: artifacts.pairing_fragment,
    pairing_url: artifacts.pairing_url,
    webpush_cleanup_ok: webpush.webpushCleanupOk,
    ...(webpush.webpushCleanupPending ? { webpush_cleanup_pending: true } : {}),
  });
}

async function runUpdateDeviceCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId } = resolveCommandContext(args, env);
  const deviceId = validateDeviceId(args.deviceId);
  const role = parseOptionalRole(args.role);
  if (args.allowedProjects !== undefined && args.clearAllowedProjects === true) {
    throw new Error('invalid_allowed_projects');
  }
  const allowedProjects = parseAllowedProjectsFlag(args.allowedProjects);
  const deviceToken = resolveOptionalDeviceToken(args, env);
  if (
    role === undefined &&
    allowedProjects === undefined &&
    args.clearAllowedProjects !== true &&
    deviceToken === undefined
  ) {
    throw new Error('no_update_fields');
  }
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const updated = await store.updateDeviceAccessAsync(deviceId, {
    role,
    allowedProjects,
    clearAllowedProjects: args.clearAllowedProjects === true,
    deviceToken,
  });
  return okOutput({
    ok: true,
    host_id: store.hostId,
    device_id: updated.device.deviceId,
    role: updated.device.role,
    allowed_projects: updated.device.allowedProjects ?? null,
    key_epoch: updated.device.keyEpoch,
    revision: updated.revision,
    changed: updated.changed,
  });
}

async function runRevokeCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId } = resolveCommandContext(args, env);
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const deviceId = validateDeviceId(args.deviceId);
  const before = store.getDevice(deviceId);
  if (!before) throw new Error('device_not_found');
  const alreadyRevoked = before.revoked === true;
  const result = await revokeDeviceAndCleanupWebPush({
    store,
    deviceId,
    coordinator: new WebPushSubscriptionCoordinator(stateDir),
    stateDir,
  });
  if (!result.revoked) throw new Error('device_not_found');
  return okOutput({
    ok: true,
    host_id: store.hostId,
    device_id: deviceId,
    revoked: true,
    already_revoked: alreadyRevoked,
    webpush_cleanup_ok: result.webpushCleanupOk,
    ...(result.webpushCleanupPending ? { webpush_cleanup_pending: true } : {}),
  });
}

export async function runBridgeCliCommand(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<BridgeCliResult> {
  const args = parseBridgeCliArgs(argv);
  if (args.errors.length > 0) return errorOutput(args.errors[0] ?? 'invalid_cli_args');
  try {
    switch (args.command) {
      case 'run': {
        const daemonConfig = resolveDaemonRunConfig(args, env);
        return { exitCode: 0, stdout: '', stderr: '', runDaemon: true, daemonConfig };
      }
      case 'info':
        return await runInfoCommand(args, env);
      case 'list-devices':
        return await runListDevicesCommand(args, env);
      case 'pair':
        return await runPairCommand(args, env);
      case 'mint-ticket':
        return await runMintTicketCommand(args, env);
      case 'rotate-host-key':
        return await runRotateHostKeyCommand(args, env);
      case 'rotate-device-key':
        return await runRotateDeviceKeyCommand(args, env);
      case 'update-device':
        return await runUpdateDeviceCommand(args, env);
      case 'revoke':
        return await runRevokeCommand(args, env);
      case 'vapid-keygen':
        return runVapidKeygenCommand(args, env);
      default:
        return errorOutput('unknown_command');
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'cli_error';
    return errorOutput(redactSecrets(message, env, args));
  }
}
