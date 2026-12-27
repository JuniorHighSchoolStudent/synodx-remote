import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  generateX25519KeyPair,
  type DeviceRole,
  type ExportedX25519KeyPair,
} from '@synodx/protocol';

export interface PairedRemoteDevice {
  deviceId: string;
  deviceToken: string;
  clientPublicKey: string;
  role: DeviceRole;
  keyEpoch: number;
  revoked: boolean;
  pairedAt: number;
}

export interface HostBridgeState {
  schema: 'synodx-bridge-state/1';
  hostId: string;
  hostKeyPair: ExportedX25519KeyPair;
  devices: Record<string, PairedRemoteDevice>;
}

export class HostBridgeStore {
  private readonly filePath: string;
  private state: HostBridgeState;

  private constructor(filePath: string, state: HostBridgeState) {
    this.filePath = filePath;
    this.state = state;
  }

  static async open(stateDir: string, hostId: string): Promise<HostBridgeStore> {
    mkdirSync(stateDir, { recursive: true });
    const filePath = path.join(stateDir, 'bridge-state.json');
    try {
      const raw = JSON.parse(readFileSync(filePath, 'utf-8')) as HostBridgeState;
      if (raw.schema === 'synodx-bridge-state/1' && raw.hostKeyPair?.publicKey && raw.hostKeyPair?.privateKeyPkcs8) {
        return new HostBridgeStore(filePath, {
          ...raw,
          hostId: hostId || raw.hostId,
          devices: raw.devices ?? {},
        });
      }
    } catch {
      // Fresh state initialization below
    }
    const hostKeyPair = await generateX25519KeyPair();
    const fresh: HostBridgeState = {
      schema: 'synodx-bridge-state/1',
      hostId,
      hostKeyPair,
      devices: {},
    };
    const store = new HostBridgeStore(filePath, fresh);
    store.persist();
    return store;
  }

  get hostId(): string {
    return this.state.hostId;
  }

  get hostPublicKey(): string {
    return this.state.hostKeyPair.publicKey;
  }

  get hostPrivateKeyPkcs8(): string {
    return this.state.hostKeyPair.privateKeyPkcs8;
  }

  getDevice(deviceId: string): PairedRemoteDevice | undefined {
    return this.state.devices[deviceId];
  }

  listActiveDevices(): PairedRemoteDevice[] {
    return Object.values(this.state.devices).filter((d) => !d.revoked);
  }

  registerDevice(params: {
    deviceId: string;
    deviceToken: string;
    clientPublicKey: string;
    role: DeviceRole;
  }): PairedRemoteDevice {
    const existing = this.state.devices[params.deviceId];
    const record: PairedRemoteDevice = {
      deviceId: params.deviceId,
      deviceToken: params.deviceToken,
      clientPublicKey: params.clientPublicKey,
      role: params.role,
      keyEpoch: existing ? existing.keyEpoch + 1 : 1,
      revoked: false,
      pairedAt: Math.floor(Date.now() / 1000),
    };
    this.state.devices[params.deviceId] = record;
    this.persist();
    return record;
  }

  revokeDevice(deviceId: string): boolean {
    const record = this.state.devices[deviceId];
    if (!record) return false;
    record.revoked = true;
    this.persist();
    return true;
  }

  private persist(): void {
    const tmp = `${this.filePath}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state, null, 2) + '\n', { encoding: 'utf-8', mode: 0o600 });
    renameSync(tmp, this.filePath);
  }
}
