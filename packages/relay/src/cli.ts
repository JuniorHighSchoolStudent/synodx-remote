import { createBlindRelayServer } from './server.js';

async function main(): Promise<void> {
  const host = process.env.RELAY_HOST || '0.0.0.0';
  const port = Number.parseInt(process.env.RELAY_PORT || '8790', 10);
  const hostSecret = process.env.RELAY_HOST_SECRET || '';
  const ticketSecret = process.env.RELAY_TICKET_SECRET || '';
  const pwaDistDir = process.env.PWA_DIST_DIR || undefined;
  const enableWeComEgress = process.env.ENABLE_WECOM_EGRESS === 'true';

  const relay = createBlindRelayServer({
    hostSecret,
    ticketSecret,
    pwaDistDir,
    enableWeComEgress,
  });
  const bound = await relay.listen(port, host);
  console.log(JSON.stringify({ ok: true, mode: 'zero_knowledge_blind_relay', listen: `${bound.host}:${bound.port}`, pwa: Boolean(pwaDistDir), wecom_egress: enableWeComEgress }));

  const shutdown = () => {
    void relay.close().then(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
