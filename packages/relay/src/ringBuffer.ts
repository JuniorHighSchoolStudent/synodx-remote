import type { E2eeWireFrame, PeerSide } from '@synodx/protocol';

interface StoredEntry {
  frame: E2eeWireFrame;
  storedAtMs: number;
}

export interface PullResult {
  mode: 'up_to_date' | 'replay' | 'resync_required';
  frames: E2eeWireFrame[];
  latestSeq: number;
}

export class CiphertextRingBuffer {
  private readonly maxPerKey: number;
  private readonly ttlMs: number;
  private readonly buckets = new Map<string, { items: StoredEntry[]; latestSeq: number }>();

  constructor(options?: { maxPerKey?: number; ttlMs?: number }) {
    this.maxPerKey = Math.max(4, options?.maxPerKey ?? 256);
    this.ttlMs = Math.max(5_000, options?.ttlMs ?? 10 * 60 * 1000);
  }

  private static key(hostId: string, channelId: string, recipient: PeerSide): string {
    return `${hostId}::${channelId}::${recipient}`;
  }

  private prune(bucket: { items: StoredEntry[]; latestSeq: number }, nowMs: number): void {
    const cutoff = nowMs - this.ttlMs;
    while (bucket.items.length > 0 && bucket.items[0]!.storedAtMs < cutoff) {
      bucket.items.shift();
    }
  }

  push(frame: E2eeWireFrame, nowMs = Date.now()): void {
    const k = CiphertextRingBuffer.key(frame.host_id, frame.channel_id, frame.recipient);
    let bucket = this.buckets.get(k);
    if (!bucket) {
      bucket = { items: [], latestSeq: 0 };
      this.buckets.set(k, bucket);
    }
    this.prune(bucket, nowMs);
    bucket.items.push({ frame: { ...frame }, storedAtMs: nowMs });
    if (bucket.items.length > this.maxPerKey) {
      bucket.items.shift();
    }
    if (frame.seq > bucket.latestSeq) {
      bucket.latestSeq = frame.seq;
    }
  }

  pullAfter(hostId: string, channelId: string, recipient: PeerSide, afterSeq: number, nowMs = Date.now()): PullResult {
    const k = CiphertextRingBuffer.key(hostId, channelId, recipient);
    const bucket = this.buckets.get(k);
    if (!bucket) {
      return afterSeq === 0
        ? { mode: 'up_to_date', frames: [], latestSeq: 0 }
        : { mode: 'resync_required', frames: [], latestSeq: 0 };
    }
    this.prune(bucket, nowMs);
    if (afterSeq > bucket.latestSeq) {
      return { mode: 'resync_required', frames: [], latestSeq: bucket.latestSeq };
    }
    if (afterSeq === bucket.latestSeq) {
      return { mode: 'up_to_date', frames: [], latestSeq: bucket.latestSeq };
    }
    const oldest = bucket.items[0]?.frame.seq;
    if (oldest === undefined || afterSeq < oldest - 1) {
      return { mode: 'resync_required', frames: [], latestSeq: bucket.latestSeq };
    }
    const frames = bucket.items.filter((entry) => entry.frame.seq > afterSeq).map((entry) => ({ ...entry.frame }));
    return { mode: 'replay', frames, latestSeq: bucket.latestSeq };
  }

  purgeChannel(hostId: string, channelId: string): void {
    this.buckets.delete(CiphertextRingBuffer.key(hostId, channelId, 'client'));
    this.buckets.delete(CiphertextRingBuffer.key(hostId, channelId, 'host'));
  }
}
