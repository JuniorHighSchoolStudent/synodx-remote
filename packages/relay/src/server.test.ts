import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { deriveE2eeSession, generateX25519KeyPair, mintRelayTicket } from '@synodx/protocol';
import { WebSocket } from 'ws';
import { createBlindRelayServer, type BlindRelayInstance } from './index.js';

const HOST_SECRET = 'relay-host-secret-minimum-16-chars';
const TICKET_SECRET = 'relay-ticket-secret-minimum-16-chars';

function nextJson(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    ws.once('message', (data) => resolve(JSON.parse(data.toString('utf-8'))));
    ws.once('error', reject);
  });
}

describe('@synodx/relay', () => {
  let relay: BlindRelayInstance | null = null;

  afterEach(async () => {
    if (relay) {
      await relay.close();
      relay = null;
    }
  });

  it('routes opaque E2EE frames, replays missed frames, and enforces channel revocation', async () => {
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound = await relay.listen(0, '127.0.0.1');

    const hostKeys = await generateX25519KeyPair();
    const clientKeys = await generateX25519KeyPair();
    const hostE2ee = await deriveE2eeSession({
      hostId: 'host-a',
      channelId: 'dev-1',
      role: 'host',
      localPrivateKeyPkcs8: hostKeys.privateKeyPkcs8,
      peerPublicKey: clientKeys.publicKey,
    });
    const clientE2ee = await deriveE2eeSession({
      hostId: 'host-a',
      channelId: 'dev-1',
      role: 'client',
      localPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
      peerPublicKey: hostKeys.publicKey,
    });

    const hostWs = new WebSocket(`${bound.wsUrl}?role=host&host_id=host-a`, {
      headers: { 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
    });
    const hostWelcome = await nextJson(hostWs);
    expect(hostWelcome.type).toBe('welcome');

    const ticket = await mintRelayTicket(TICKET_SECRET, { hostId: 'host-a', deviceId: 'dev-1', role: 'owner' });
    const clientWs = new WebSocket(`${bound.wsUrl}?role=client&host_id=host-a&device_id=dev-1&ticket=${encodeURIComponent(ticket)}`);
    const clientWelcome = await nextJson(clientWs);
    expect(clientWelcome.host_online).toBe(true);

    // Client -> Host opaque frame
    const reqFrame = await clientE2ee.seal({ kind: 'req', req_id: 'r1' });
    const hostGotPromise = nextJson(hostWs);
    clientWs.send(JSON.stringify(reqFrame));
    const routedToHost = await hostGotPromise;
    expect((await hostE2ee.open<{ req_id: string }>(routedToHost)).req_id).toBe('r1');

    // Host sends frame while client is briefly disconnected -> client reconnects with after_seq=1
    const firstDown = await hostE2ee.seal({ kind: 'event', seq_test: 1 });
    const cGot1 = nextJson(clientWs);
    hostWs.send(JSON.stringify(firstDown));
    expect((await clientE2ee.open<{ seq_test: number }>(await cGot1)).seq_test).toBe(1);

    clientWs.close();
    await new Promise((r) => setTimeout(r, 40));
    const missed = await hostE2ee.seal({ kind: 'event', seq_test: 2 });
    hostWs.send(JSON.stringify(missed));
    await new Promise((r) => setTimeout(r, 40));

    const clientWs2 = new WebSocket(`${bound.wsUrl}?role=client&host_id=host-a&device_id=dev-1&after_seq=1&ticket=${encodeURIComponent(ticket)}`);
    const frames: Record<string, unknown>[] = [];
    await new Promise<void>((resolve) => {
      clientWs2.on('message', (d) => {
        frames.push(JSON.parse(d.toString('utf-8')));
        if (frames.length === 2) resolve();
      });
    });
    expect(frames[0]!.type).toBe('welcome');
    expect((await clientE2ee.open<{ seq_test: number }>(frames[1])).seq_test).toBe(2);

    // Host revokes channel -> client receives revoke_channel and closes with 4003
    const closedCode = new Promise<number>((resolve) => clientWs2.once('close', (code) => resolve(code)));
    hostWs.send(JSON.stringify({ type: 'revoke_channel', host_id: 'host-a', channel_id: 'dev-1' }));
    expect(await closedCode).toBe(4003);
    hostWs.close();
  });

  it('rejects unauthorized WeCom egress and proxies only to qyapi.weixin.qq.com', async () => {
    const calledUrls: string[] = [];
    const mockFetch = (async (input: string | URL | Request) => {
      const url = String(input);
      calledUrls.push(url);
      if (url.includes('gettoken')) {
        return new Response(JSON.stringify({ errcode: 0, access_token: 'tok-123' }), { status: 200 });
      }
      return new Response(JSON.stringify({ errcode: 0, errmsg: 'ok' }), { status: 200 });
    }) as typeof fetch;

    relay = createBlindRelayServer({
      hostSecret: HOST_SECRET,
      ticketSecret: TICKET_SECRET,
      enableWeComEgress: true,
      fetchFn: mockFetch,
    });
    const bound = await relay.listen(0, '127.0.0.1');

    const unauth = await fetch(`${bound.httpUrl}/egress/wecom`, { method: 'POST', body: '{}' });
    expect(unauth.status).toBe(401);

    const okRes = await fetch(`${bound.httpUrl}/egress/wecom`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Synodx-Relay-Auth': `Bearer ${HOST_SECRET}` },
      body: JSON.stringify({
        corp_id: 'ww1',
        corp_secret: 'sec1',
        agent_id: 100001,
        to_user: 'user1',
        url: 'https://www.example.com/synodx/#/approvals/t1',
        summary: { severity: 'action_required', project_id: 'synodx', title: '审批', summary: '确认发布' },
      }),
    });
    expect(okRes.status).toBe(200);
    expect(calledUrls.every((u) => u.startsWith('https://qyapi.weixin.qq.com/'))).toBe(true);
  });

  it('serves built PWA static files under /pwa/ and blocks path traversal', async () => {
    const pwaDist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../pwa/dist');
    relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET, pwaDistDir: pwaDist });
    const bound = await relay.listen(0, '127.0.0.1');

    const indexRes = await fetch(`${bound.httpUrl}/pwa/`);
    expect(indexRes.status).toBe(200);
    expect(await indexRes.text()).toContain('SynodX Remote');

    const escapeRes = await fetch(`${bound.httpUrl}/pwa/%2e%2e/package.json`);
    expect(escapeRes.status).toBe(404);
  });
});
