import {
  FeishuWebhookNotifier,
  NotificationDispatcher,
  WeComNotifier,
  type NotifierChannel,
} from '@synodx/notifier';
import { HostOutboundBridge } from './bridge.js';
import { resolveBridgeEnvDefaults, runBridgeCliCommand } from './cliCommands.js';
import { HostBridgeStore } from './hostStore.js';

function buildNotifierFromEnv(pwaBaseUrl?: string): NotificationDispatcher | undefined {
  const channels: NotifierChannel[] = [];
  const baseUrl = pwaBaseUrl || process.env.PWA_BASE_URL || 'https://localhost/synodx';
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
  const bridge = new HostOutboundBridge({
    relayWsUrl,
    relayHostSecret,
    localSynodxUrl: cfg.localSynodxUrl,
    store,
    notifier: buildNotifierFromEnv(cfg.pwaBaseUrl),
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
