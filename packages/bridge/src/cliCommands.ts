import { readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assertUsableX25519PublicKey,
  assertValidRelayWsUrl,
  buildPairingUrl,
  encodePairingFragment,
  mintRelayTicket,
  PAIRING_BUNDLE_SCHEMA,
  parsePairingInput,
  validatePairingBundle,
  type DeviceRole,
} from '@synodx/protocol';
import { HostBridgeStore } from './hostStore.js';
import { loadOrCreateVapidKeys, WebPushSubscriptionCoordinator } from './webpushStore.js';

export type BridgeCliSubcommand =
  | 'run' | 'info' | 'list-devices' | 'pair' | 'mint-ticket' | 'revoke' | 'vapid-keygen';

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
  deviceToken?: string;
  deviceTokenEnv?: string;
  ttlSec?: number;
  relayWsUrl?: string;
  pwaBaseUrl?: string;
  stateDir?: string;
  hostId?: string;
  force?: boolean;
  showPrivateKey?: boolean;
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
]);

const FLAG_NAMES = new Set([
  '--device-id',
  '--client-pubkey',
  '--role',
  '--device-token',
  '--device-token-env',
  '--ttl-sec',
  '--relay-ws-url',
  '--pwa-base-url',
  '--state-dir',
  '--host-id',
  '--force',
  '--show-private-key',
]);

const BOOLEAN_FLAGS = new Set(['--force', '--show-private-key']);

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
      result.flags[flag] = 'true';
      result.flags[flag.slice(2)] = 'true';
      if (flag === '--force') result.force = true;
      if (flag === '--show-private-key') result.showPrivateKey = true;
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
    env.RELAY_TICKET_SECRET,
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

function computeWebPushEnabled(stateDir: string, env: NodeJS.ProcessEnv): boolean {
  const subject = env.WEBPUSH_VAPID_SUBJECT?.trim() || '';
  const publicKey = env.WEBPUSH_VAPID_PUBLIC_KEY?.trim() || '';
  const privateKey = env.WEBPUSH_VAPID_PRIVATE_KEY?.trim() || '';
  if (!subject) return false;
  if (publicKey && privateKey) return true;
  if (publicKey || privateKey) return false;
  try {
    const parsed: unknown = JSON.parse(readFileSync(path.join(stateDir, 'vapid-keys.json'), 'utf-8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false;
    const rec = parsed as Record<string, unknown>;
    return typeof rec.publicKey === 'string' && typeof rec.privateKey === 'string';
  } catch {
    return false;
  }
}

function computeWeComCallbackEnabled(env: NodeJS.ProcessEnv): boolean {
  const token = env.WECOM_CALLBACK_TOKEN?.trim() || '';
  const aesKey = env.WECOM_ENCODING_AES_KEY?.trim() || '';
  const bindings = env.WECOM_USERID_BINDINGS_JSON?.trim() || '';
  const corpId = env.WECOM_CORP_ID?.trim() || '';
  return Boolean(token && aesKey && bindings && corpId);
}

async function runInfoCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId } = resolveCommandContext(args, env);
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const all = store.listAllDevices();
  const active = all.filter((device) => !device.revoked).length;
  return okOutput({
    ok: true,
    host_id: store.hostId,
    host_pubkey: store.hostPublicKey,
    active_devices: active,
    total_devices: all.length,
    webpush_enabled: computeWebPushEnabled(stateDir, env),
    wecom_callback_enabled: computeWeComCallbackEnabled(env),
  });
}

function runVapidKeygenCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): BridgeCliResult {
  const { stateDir } = resolveCommandContext(args, env);
  const loaded = loadOrCreateVapidKeys(stateDir, { force: args.force === true });
  const output: Record<string, unknown> = {
    ok: true,
    public_key: loaded.publicKey,
    vapid_keys_file: loaded.filePath,
    created: loaded.created,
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
    key_epoch: device.keyEpoch,
    revoked: device.revoked,
    paired_at: device.pairedAt,
    client_pubkey: device.clientPublicKey,
  }));
  return okOutput({ ok: true, host_id: store.hostId, devices });
}

async function runPairCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId, defaults } = resolveCommandContext(args, env);
  const deviceId = validateDeviceId(args.deviceId);
  const clientPubkey = args.clientPubkey?.trim() ?? '';
  if (!clientPubkey) throw new Error('invalid_client_pubkey');
  const role = parseRole(args.role);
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
  });
  return okOutput({
    ok: true,
    host_id: ctx.hostId,
    device_id: committed.deviceId,
    role: committed.role,
    key_epoch: committed.keyEpoch,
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
    key_epoch: device.keyEpoch,
    host_pubkey: store.hostPublicKey,
    relay_ws_url: relayWsUrl,
    expires_at: artifacts.expires_at,
    pairing_fragment: artifacts.pairing_fragment,
    pairing_url: artifacts.pairing_url,
  });
}

async function runRevokeCommand(args: ParsedBridgeCliArgs, env: NodeJS.ProcessEnv): Promise<BridgeCliResult> {
  const { stateDir, explicitHostId } = resolveCommandContext(args, env);
  const store = await HostBridgeStore.openExisting(stateDir, explicitHostId);
  const deviceId = validateDeviceId(args.deviceId);
  const before = store.getDevice(deviceId);
  if (!before) throw new Error('device_not_found');
  const alreadyRevoked = before.revoked === true;
  const revoked = await store.revokeDeviceAsync(deviceId);
  if (!revoked) throw new Error('device_not_found');
  await new WebPushSubscriptionCoordinator(stateDir)
    .removeSubscriptionsUpToEpoch(deviceId, before.keyEpoch)
    .catch(() => undefined);
  return okOutput({
    ok: true,
    host_id: store.hostId,
    device_id: deviceId,
    revoked: true,
    already_revoked: alreadyRevoked,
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
