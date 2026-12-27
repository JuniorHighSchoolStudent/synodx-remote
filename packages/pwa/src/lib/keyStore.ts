import { generateX25519KeyPair } from '@synodx/protocol';
import type { ConnectionProfile } from './transport.js';

const STORAGE_KEY = 'synodx_remote_profile_v1';

export function loadSavedProfile(): ConnectionProfile | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as ConnectionProfile;
  } catch {
    return null;
  }
}

export function saveProfile(profile: ConnectionProfile): void {
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(profile));
}

export function clearProfile(): void {
  window.localStorage.removeItem(STORAGE_KEY);
}

export async function createDefaultProfile(): Promise<ConnectionProfile> {
  const keys = await generateX25519KeyPair();
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return {
    mode: 'relay_e2ee',
    hostId: 'pc-home',
    deviceId: '',
    relayWsUrl: `${proto}//${window.location.host}/synodx-relay/ws`,
    relayTicket: '',
    hostPublicKey: '',
    clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
    directBaseUrl: window.location.origin,
    directToken: '',
  };
}
