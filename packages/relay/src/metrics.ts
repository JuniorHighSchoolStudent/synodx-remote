export interface RelayMetricsCounters {
  routed_frames: number;
  replayed_frames: number;
  resync_required_count: number;
  revoked_channels: number;
  rotated_channels: number;
  prev_host_secret_auths: number;
  prev_ticket_secret_auths: number;
  auth_rejected_count: number;
  rate_limited_upgrades: number;
  rate_limited_frames: number;
  rate_limited_egress: number;
  connection_cap_rejected: number;
  schema_violations: number;
  identity_mismatches: number;
  wecom_egress_ok: number;
  wecom_egress_err: number;
  wecom_callback_ok: number;
  wecom_callback_err: number;
  wecom_callback_timeout: number;
  rate_limited_callbacks: number;
}

export interface RelayMetricsSnapshot {
  schema: 'synodx-relay-metrics/1';
  mode: 'zero_knowledge_blind_relay';
  draining: boolean;
  uptime_sec: number;
  online_hosts: number;
  online_clients: number;
  buffered_bytes: number;
  buffered_buckets: number;
  counters: RelayMetricsCounters;
}

export interface RelayMetricsLiveState {
  draining: boolean;
  onlineHosts: number;
  onlineClients: number;
  bufferedBytes: number;
  bufferedBuckets: number;
  nowMs?: () => number;
}

function emptyCounters(): RelayMetricsCounters {
  return {
    routed_frames: 0,
    replayed_frames: 0,
    resync_required_count: 0,
    revoked_channels: 0,
    rotated_channels: 0,
    prev_host_secret_auths: 0,
    prev_ticket_secret_auths: 0,
    auth_rejected_count: 0,
    rate_limited_upgrades: 0,
    rate_limited_frames: 0,
    rate_limited_egress: 0,
    connection_cap_rejected: 0,
    schema_violations: 0,
    identity_mismatches: 0,
    wecom_egress_ok: 0,
    wecom_egress_err: 0,
    wecom_callback_ok: 0,
    wecom_callback_err: 0,
    wecom_callback_timeout: 0,
    rate_limited_callbacks: 0,
  };
}

export class RelayMetricsCollector {
  private readonly startedAtMs: number;
  private readonly counters: RelayMetricsCounters = emptyCounters();

  constructor(nowMs: () => number = Date.now) {
    this.startedAtMs = nowMs();
  }

  inc(key: keyof RelayMetricsCounters, by = 1): void {
    this.counters[key] += by;
  }

  snapshot(live: RelayMetricsLiveState): RelayMetricsSnapshot {
    const now = (live.nowMs ?? Date.now)();
    return {
      schema: 'synodx-relay-metrics/1',
      mode: 'zero_knowledge_blind_relay',
      draining: live.draining,
      uptime_sec: Math.max(0, Math.floor((now - this.startedAtMs) / 1000)),
      online_hosts: live.onlineHosts,
      online_clients: live.onlineClients,
      buffered_bytes: live.bufferedBytes,
      buffered_buckets: live.bufferedBuckets,
      counters: { ...this.counters },
    };
  }
}
