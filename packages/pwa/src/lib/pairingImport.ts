import {
  assertUsableX25519PublicKey,
  assertValidRelayWsUrl,
  parsePairingInput,
  type ExportedX25519KeyPair,
  type PairingBundleV1,
} from '@synodx/protocol';
import type { ConnectionProfile } from './transport.js';

export interface LocationLike {
  pathname: string;
  search: string;
  hash: string;
}

export type ConsumePairingHashResult =
  | { found: false }
  | { found: true; ok: true; bundle: PairingBundleV1 }
  | { found: true; ok: false; error: string };

export function consumePairingHash(
  locationLike: LocationLike,
  replaceState: (url: string) => void,
): ConsumePairingHashResult {
  if (!locationLike.hash.startsWith('#pair=')) return { found: false };
  const rawHash = locationLike.hash;
  replaceState(`${locationLike.pathname}${locationLike.search}`);
  const parsed = parsePairingInput(rawHash);
  if (parsed.ok) return { found: true, ok: true, bundle: parsed.bundle };
  return { found: true, ok: false, error: parsed.error };
}

export async function importPairingBundle(
  bundle: PairingBundleV1,
  deviceKeys: ExportedX25519KeyPair,
  existingProfile?: ConnectionProfile | null,
): Promise<ConnectionProfile> {
  const normalizedRelayUrl = assertValidRelayWsUrl(bundle.relay_ws_url);
  await assertUsableX25519PublicKey(deviceKeys.privateKeyPkcs8, bundle.host_pubkey);
  return {
    mode: 'relay_e2ee',
    hostId: bundle.host_id,
    deviceId: bundle.device_id,
    keyEpoch: bundle.key_epoch,
    relayWsUrl: normalizedRelayUrl,
    hostPublicKey: bundle.host_pubkey,
    relayTicket: bundle.relay_ticket,
    clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8,
    clientPublicKey: deviceKeys.publicKey,
    directBaseUrl: existingProfile?.directBaseUrl ?? '',
    directToken: existingProfile?.directToken ?? '',
  };
}
