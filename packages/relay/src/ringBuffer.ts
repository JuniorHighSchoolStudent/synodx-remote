import type { E2eeWireFrame, PeerSide } from '@synodx/protocol';

interface StoredEntry {
  frame: E2eeWireFrame;
  storedAtMs: number;
  bytes: number;
  orderId: number;
}

interface RingBucket {
  hostId: string;
  channelId: string;
  recipient: PeerSide;
  keyEpoch: number;
  items: StoredEntry[];
  latestSeq: number;
  evictedSeqWatermark: number;
  totalBytes: number;
}

export interface PullResult {
  mode: 'up_to_date' | 'replay' | 'resync_required';
  frames: E2eeWireFrame[];
  latestSeq: number;
}

export interface CiphertextRingBufferOptions {
  maxPerKey?: number;
  ttlMs?: number;
  maxTotalBytes?: number;
  maxBuckets?: number;
}

export class CiphertextRingBuffer {
  private readonly maxPerKey: number;
  private readonly ttlMs: number;
  private readonly maxTotalBytes: number;
  private readonly maxBuckets: number;
  private readonly buckets = new Map<string, RingBucket>();
  private totalBytes = 0;
  private seqOrder = 0;

  constructor(options?: CiphertextRingBufferOptions) {
    this.maxPerKey = Math.max(1, options?.maxPerKey ?? 256);
    this.ttlMs = Math.max(1_000, options?.ttlMs ?? 10 * 60 * 1000);
    const maxTotalBytes = options?.maxTotalBytes ?? 32 * 1024 * 1024;
    if (!Number.isFinite(maxTotalBytes) || maxTotalBytes < 1) throw new Error('invalid_max_total_bytes');
    this.maxTotalBytes = Math.floor(maxTotalBytes);
    this.maxBuckets = Math.max(1, options?.maxBuckets ?? 512);
  }

  private static key(hostId: string, channelId: string, recipient: PeerSide, keyEpoch: number): string {
    return `${hostId}::${channelId}::${recipient}::${keyEpoch}`;
  }

  private dropEntry(bucket: RingBucket, entry: StoredEntry): void {
    bucket.evictedSeqWatermark = Math.max(bucket.evictedSeqWatermark, entry.frame.seq);
    bucket.totalBytes -= entry.bytes;
    this.totalBytes -= entry.bytes;
  }

  private pruneBucket(bucket: RingBucket, nowMs: number): void {
    const cutoff = nowMs - this.ttlMs;
    while (bucket.items.length > 0 && bucket.items[0]!.storedAtMs < cutoff) {
      this.dropEntry(bucket, bucket.items.shift()!);
    }
  }

  private pruneExpired(nowMs: number): void {
    for (const bucket of this.buckets.values()) {
      this.pruneBucket(bucket, nowMs);
    }
  }

  private oldestBucketKey(): string | null {
    return this.buckets.keys().next().value ?? null;
  }

  private enforceGlobalBytes(): void {
    while (this.totalBytes > this.maxTotalBytes) {
      let victimKey: string | null = null;
      let victim: StoredEntry | null = null;
      for (const [k, bucket] of this.buckets) {
        const first = bucket.items[0];
        if (first && (!victim || first.orderId < victim.orderId)) {
          victim = first;
          victimKey = k;
        }
      }
      if (!victim || !victimKey) break;
      const bucket = this.buckets.get(victimKey)!;
      bucket.items.shift();
      this.dropEntry(bucket, victim);
    }
  }

  push(frame: E2eeWireFrame, nowMs = Date.now(), keyEpoch?: number): void {
    const epoch = keyEpoch ?? frame.key_epoch;
    if (!Number.isSafeInteger(epoch) || epoch < 1) throw new Error('invalid_key_epoch');
    const k = CiphertextRingBuffer.key(frame.host_id, frame.channel_id, frame.recipient, epoch);
    this.pruneExpired(nowMs);
    let bucket = this.buckets.get(k);
    if (!bucket) {
      while (this.buckets.size >= this.maxBuckets) {
        const oldestKey = this.oldestBucketKey();
        if (oldestKey === null) break;
        const old = this.buckets.get(oldestKey)!;
        this.totalBytes -= old.totalBytes;
        this.buckets.delete(oldestKey);
      }
      bucket = {
        hostId: frame.host_id,
        channelId: frame.channel_id,
        recipient: frame.recipient,
        keyEpoch: epoch,
        items: [],
        latestSeq: 0,
        evictedSeqWatermark: 0,
        totalBytes: 0,
      };
      this.buckets.set(k, bucket);
    }
    const orderId = ++this.seqOrder;
    const bytes = Buffer.byteLength(JSON.stringify(frame), 'utf-8');
    bucket.items.push({ frame: { ...frame }, storedAtMs: nowMs, bytes, orderId });
    bucket.latestSeq = Math.max(bucket.latestSeq, frame.seq);
    bucket.totalBytes += bytes;
    this.totalBytes += bytes;
    while (bucket.items.length > this.maxPerKey) {
      this.dropEntry(bucket, bucket.items.shift()!);
    }
    this.enforceGlobalBytes();
  }

  private pullFromBucket(bucket: RingBucket, afterSeq: number, nowMs: number): PullResult {
    this.pruneBucket(bucket, nowMs);
    if (afterSeq > bucket.latestSeq) {
      return { mode: 'resync_required', frames: [], latestSeq: bucket.latestSeq };
    }
    if (afterSeq < bucket.evictedSeqWatermark) {
      return { mode: 'resync_required', frames: [], latestSeq: bucket.latestSeq };
    }
    if (afterSeq === bucket.latestSeq) {
      return { mode: 'up_to_date', frames: [], latestSeq: bucket.latestSeq };
    }
    const oldest = bucket.items[0]?.frame.seq;
    if (oldest === undefined || afterSeq < oldest - 1) {
      return { mode: 'resync_required', frames: [], latestSeq: bucket.latestSeq };
    }
    return {
      mode: 'replay',
      frames: bucket.items.filter((entry) => entry.frame.seq > afterSeq).map((entry) => ({ ...entry.frame })),
      latestSeq: bucket.latestSeq,
    };
  }

  pullAfter(
    hostId: string,
    channelId: string,
    recipient: PeerSide,
    afterSeq: number,
    nowMs = Date.now(),
    keyEpoch?: number,
  ): PullResult {
    const emptyResult: PullResult = afterSeq === 0
      ? { mode: 'up_to_date', frames: [], latestSeq: 0 }
      : { mode: 'resync_required', frames: [], latestSeq: 0 };
    if (keyEpoch !== undefined) {
      const k = CiphertextRingBuffer.key(hostId, channelId, recipient, keyEpoch);
      const bucket = this.buckets.get(k);
      if (!bucket) return emptyResult;
      return this.pullFromBucket(bucket, afterSeq, nowMs);
    }
    const matching: RingBucket[] = [];
    for (const bucket of this.buckets.values()) {
      if (bucket.hostId === hostId && bucket.channelId === channelId && bucket.recipient === recipient) {
        matching.push(bucket);
      }
    }
    if (matching.length === 0) return emptyResult;
    if (matching.length > 1) return { mode: 'resync_required', frames: [], latestSeq: 0 };
    return this.pullFromBucket(matching[0]!, afterSeq, nowMs);
  }

  purgeChannel(hostId: string, channelId: string, upToKeyEpoch?: number): void {
    for (const [key, bucket] of this.buckets) {
      if (bucket.hostId !== hostId || bucket.channelId !== channelId) continue;
      if (bucket.recipient !== 'client' && bucket.recipient !== 'host') continue;
      if (upToKeyEpoch !== undefined && bucket.keyEpoch > upToKeyEpoch) continue;
      this.totalBytes -= bucket.totalBytes;
      this.buckets.delete(key);
    }
  }

  stats(): { totalBytes: number; bucketCount: number } {
    return { totalBytes: this.totalBytes, bucketCount: this.buckets.size };
  }
}
