import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  deriveE2eeSession,
  generateX25519KeyPair,
  mintRelayTicket,
  RPC_SCHEMA,
  type RpcEventEnvelope,
  type RpcResponseEnvelope,
} from '@synodx/protocol';
import { NotificationDispatcher, type NotifierChannel } from '@synodx/notifier';
import { createBlindRelayServer, type BlindRelayInstance } from '../../relay/src/index.js';
import { WebSocket } from 'ws';
import { HostBridgeStore, HostOutboundBridge, assertLoopbackBaseUrl } from './index.js';

const HOST_SECRET = 'e2e-host-secret-minimum-16-chars';
const TICKET_SECRET = 'e2e-ticket-secret-minimum-16-chars';

function nextMessage(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    ws.once('message', (data) => resolve(JSON.parse(data.toString('utf-8'))));
    ws.once('error', reject);
  });
}

describe('@synodx/bridge end-to-end', () => {
  let relay: BlindRelayInstance | null = null;
  let bridge: HostOutboundBridge | null = null;
  let mockCore: http.Server | null = null;
  let tmpDir: string | null = null;

  afterEach(async () => {
    if (bridge) {
      await bridge.stop();
      bridge = null;
    }
    if (relay) {
      await relay.close();
      relay = null;
    }
    if (mockCore) {
      await new Promise<void>((r) => mockCore!.close(() => r()));
      mockCore = null;
    }
    if (tmpDir) {
      rmSync(tmpDir, { recursive: true, force: true });
      tmpDir = null;
    }
  });

  it('rejects non-loopback local synodx URLs fail-closed', () => {
    expect(() => assertLoopbackBaseUrl('http://192.168.1.50:8765')).toThrow('local_url_must_be_loopback');
    expect(assertLoopbackBaseUrl('http://127.0.0.1:8765').hostname).toBe('127.0.0.1');
  });

  it('runs full E2EE RPC, multi-device isolation, event broadcast, notification dispatch, and single-device revocation', async () => {
    // 1. Mock local synodx on 127.0.0.1
    mockCore = http.createServer((req, res) => {
      const auth = req.headers.authorization ?? '';
      const role = auth === 'Bearer tok-owner' ? 'owner' : auth === 'Bearer tok-viewer' ? 'viewer' : 'denied';
      if (role === 'denied') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      if (req.url?.startsWith('/api/v1/mobile/feed')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ role, redacted: role === 'viewer', pending_count: 1 }));
        return;
      }
      res.writeHead(404).end();
    });
    await new Promise<void>((r) => mockCore!.listen(0, '127.0.0.1', () => r()));
    const corePort = (mockCore.address() as AddressInfo).port;

    // 2. Start blind relay
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');

    // 3. Init host store & pair two independent devices (owner + viewer)
    tmpDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-bridge-'));
    const store = await HostBridgeStore.open(tmpDir, 'host-pc');
    const ownerKeys = await generateX25519KeyPair();
    const viewerKeys = await generateX25519KeyPair();
    store.registerDevice({ deviceId: 'dev-owner', deviceToken: 'tok-owner', clientPublicKey: ownerKeys.publicKey, role: 'owner' });
    store.registerDevice({ deviceId: 'dev-viewer', deviceToken: 'tok-viewer', clientPublicKey: viewerKeys.publicKey, role: 'viewer' });

    const notified: string[] = [];
    const mockNotifier: NotifierChannel = {
      name: 'mock',
      async send(summary) {
        notified.push(`${summary.project_id}:${summary.title}`);
        return { channel: 'mock', ok: true };
      },
    };

    bridge = new HostOutboundBridge({
      relayWsUrl: bound.wsUrl,
      relayHostSecret: HOST_SECRET,
      localSynodxUrl: `http://127.0.0.1:${corePort}`,
      store,
      notifier: new NotificationDispatcher([mockNotifier]),
    });
    await bridge.start();

    // 4. Connect both mobile clients over E2EE WSS
    const ownerE2ee = await deriveE2eeSession({
      hostId: 'host-pc',
      channelId: 'dev-owner',
      role: 'client',
      localPrivateKeyPkcs8: ownerKeys.privateKeyPkcs8,
      peerPublicKey: store.hostPublicKey,
    });
    const viewerE2ee = await deriveE2eeSession({
      hostId: 'host-pc',
      channelId: 'dev-viewer',
      role: 'client',
      localPrivateKeyPkcs8: viewerKeys.privateKeyPkcs8,
      peerPublicKey: store.hostPublicKey,
    });

    const ownerTicket = await mintRelayTicket(TICKET_SECRET, { hostId: 'host-pc', deviceId: 'dev-owner', role: 'owner' });
    const viewerTicket = await mintRelayTicket(TICKET_SECRET, { hostId: 'host-pc', deviceId: 'dev-viewer', role: 'viewer' });
    const ownerWs = new WebSocket(`${bound.wsUrl}?role=client&host_id=host-pc&device_id=dev-owner&ticket=${encodeURIComponent(ownerTicket)}`);
    const viewerWs = new WebSocket(`${bound.wsUrl}?role=client&host_id=host-pc&device_id=dev-viewer&ticket=${encodeURIComponent(viewerTicket)}`);
    expect((await nextMessage(ownerWs)).type).toBe('welcome');
    expect((await nextMessage(viewerWs)).type).toBe('welcome');

    // 5. Verify per-device token binding & role isolation
    const ownerResP = nextMessage(ownerWs);
    ownerWs.send(JSON.stringify(await ownerE2ee.seal({ schema: RPC_SCHEMA, kind: 'req', req_id: 'r1', method: 'GET', path: '/api/v1/mobile/feed' })));
    const ownerRes = await ownerE2ee.open<RpcResponseEnvelope>(await ownerResP);
    expect(ownerRes.status).toBe(200);
    expect(ownerRes.body).toMatchObject({ role: 'owner', redacted: false });

    const viewerResP = nextMessage(viewerWs);
    viewerWs.send(JSON.stringify(await viewerE2ee.seal({ schema: RPC_SCHEMA, kind: 'req', req_id: 'r2', method: 'GET', path: '/api/v1/mobile/feed' })));
    const viewerRes = await viewerE2ee.open<RpcResponseEnvelope>(await viewerResP);
    expect(viewerRes.body).toMatchObject({ role: 'viewer', redacted: true });

    // 6. Broadcast event + sanitized notification
    const ownerEvtP = nextMessage(ownerWs);
    const viewerEvtP = nextMessage(viewerWs);
    await bridge.broadcastEvent(
      { cursor_id: 'ep-1:1', event_type: 'turn_awaiting_approval', state_revision: '2', payload: { turn_id: 't1' } },
      { severity: 'action_required', project_id: 'synodx', title: '审批确认', summary: '待批准', action_kind: 'turn_approval', target_id: 't1', deep_link_fragment: '#/approvals/t1' },
    );
    expect((await ownerE2ee.open<RpcEventEnvelope>(await ownerEvtP)).event_type).toBe('turn_awaiting_approval');
    expect((await viewerE2ee.open<RpcEventEnvelope>(await viewerEvtP)).event_type).toBe('turn_awaiting_approval');
    expect(notified).toEqual(['synodx:审批确认']);

    // 7. Revoke viewer only -> viewer kicked (4003), owner continues working seamlessly
    const viewerClosed = new Promise<number>((r) => viewerWs.once('close', (code) => r(code)));
    bridge.revokeDevice('dev-viewer');
    expect(await viewerClosed).toBe(4003);

    const ownerRes2P = nextMessage(ownerWs);
    ownerWs.send(JSON.stringify(await ownerE2ee.seal({ schema: RPC_SCHEMA, kind: 'req', req_id: 'r3', method: 'GET', path: '/api/v1/mobile/feed' })));
    expect((await ownerE2ee.open<RpcResponseEnvelope>(await ownerRes2P)).status).toBe(200);
    ownerWs.close();
  });
});
