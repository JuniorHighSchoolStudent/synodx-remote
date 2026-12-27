import os from 'node:os';
import path from 'node:path';
import {
  FeishuWebhookNotifier,
  NotificationDispatcher,
  WeComNotifier,
  type NotifierChannel,
} from '@synodx/notifier';
import { HostOutboundBridge } from './bridge.js';
import { HostBridgeStore } from './hostStore.js';

function buildNotifierFromEnv(): NotificationDispatcher | undefined {
  const channels: NotifierChannel[] = [];
  const pwaBaseUrl = process.env.PWA_BASE_URL || 'https://localhost/synodx';
  if (process.env.FEISHU_WEBHOOK_URL) {
    channels.push(
      new FeishuWebhookNotifier({
        webhookUrl: process.env.FEISHU_WEBHOOK_URL,
        signingSecret: process.env.FEISHU_WEBHOOK_SECRET || undefined,
        pwaBaseUrl,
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
        pwaBaseUrl,
        relayEgressUrl: process.env.RELAY_WECOM_EGRESS_URL || undefined,
        relayAuthToken: process.env.RELAY_HOST_SECRET || undefined,
      }),
    );
  }
  return channels.length > 0 ? new NotificationDispatcher(channels) : undefined;
}

async function main(): Promise<void> {
  const hostId = process.env.SYNODX_HOST_ID || os.hostname().replace(/[^A-Za-z0-9._-]/g, '-');
  const stateDir = process.env.BRIDGE_STATE_DIR || path.join(os.homedir(), '.synodx-bridge');
  const localSynodxUrl = process.env.SYNODX_LOCAL_URL || 'http://127.0.0.1:8765';
  const relayWsUrl = process.env.RELAY_WS_URL || '';
  const relayHostSecret = process.env.RELAY_HOST_SECRET || '';
  if (!relayWsUrl || !relayHostSecret) {
    throw new Error('RELAY_WS_URL and RELAY_HOST_SECRET are required');
  }
  const store = await HostBridgeStore.open(stateDir, hostId);
  const enableSse = process.env.SYNODX_ENABLE_SSE === 'true' || process.env.SYNODX_ENABLE_SSE === '1';
  const bridge = new HostOutboundBridge({
    relayWsUrl,
    relayHostSecret,
    localSynodxUrl,
    store,
    notifier: buildNotifierFromEnv(),
    enableSseSubscription: enableSse,
    sseAuthToken: process.env.SYNODX_SSE_TOKEN || undefined,
    sseAuthMode: process.env.SYNODX_SSE_AUTH_MODE === 'session_token' ? 'session_token' : 'bearer',
    sseProjectId: process.env.SYNODX_PROJECT_ID || undefined,
  });
  await bridge.start();
  console.log(JSON.stringify({ ok: true, host_id: store.hostId, host_pubkey: store.hostPublicKey, relay: relayWsUrl }));

  const shutdown = () => {
    void bridge.stop().then(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
