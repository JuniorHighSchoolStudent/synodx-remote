import type { IncomingMessage } from 'node:http';
import { isIPv4, isIPv6 } from 'node:net';

export interface RelayRateLimitConfig {
  upgradeRefillPerSec: number;
  upgradeCapacity: number;
  frameRefillPerSec: number;
  frameCapacity: number;
  egressRefillPerSec: number;
  egressCapacity: number;
  maxTrackedKeys: number;
}

export const DEFAULT_RELAY_RATE_LIMITS: RelayRateLimitConfig = {
  upgradeRefillPerSec: 10,
  upgradeCapacity: 30,
  frameRefillPerSec: 60,
  frameCapacity: 120,
  egressRefillPerSec: 5,
  egressCapacity: 20,
  maxTrackedKeys: 4096,
};

interface BucketEntry {
  tokens: number;
  lastRefillMs: number;
}

const INVALID_TRUSTED_PROXIES = 'invalid_relay_trusted_proxies';
const MAPPED_PREFIX_RE = /^(?:::ffff:|0:0:0:0:0:ffff:)(.+)$/i;

export class TokenBucketRateLimiter {
  private readonly capacity: number;
  private readonly refillPerSec: number;
  private readonly maxKeys: number;
  private readonly nowMs: () => number;
  private readonly buckets = new Map<string, BucketEntry>();

  constructor(options: { capacity: number; refillPerSec: number; maxKeys?: number; nowMs?: () => number }) {
    this.capacity = Math.max(1, options.capacity);
    this.refillPerSec = Math.max(1e-6, options.refillPerSec);
    this.maxKeys = Math.max(1, options.maxKeys ?? 4096);
    this.nowMs = options.nowMs ?? Date.now;
  }

  private refilled(entry: BucketEntry, now: number): number {
    const elapsedSec = Math.max(0, now - entry.lastRefillMs) / 1000;
    return Math.min(this.capacity, entry.tokens + elapsedSec * this.refillPerSec);
  }

  consume(key: string, cost = 1): { allowed: boolean; retryAfterSec: number } {
    const now = this.nowMs();
    let entry = this.buckets.get(key);
    if (!entry) {
      if (this.buckets.size >= this.maxKeys) {
        let idleKey: string | null = null;
        for (const [candidateKey, candidate] of this.buckets) {
          if (this.refilled(candidate, now) >= this.capacity - 1e-9) {
            idleKey = candidateKey;
            break;
          }
        }
        if (idleKey === null) return { allowed: false, retryAfterSec: 1 };
        this.buckets.delete(idleKey);
      }
      entry = { tokens: this.capacity, lastRefillMs: now };
      this.buckets.set(key, entry);
    }
    const tokens = this.refilled(entry, now);
    entry.lastRefillMs = now;
    if (tokens >= cost) {
      entry.tokens = tokens - cost;
      return { allowed: true, retryAfterSec: 0 };
    }
    entry.tokens = tokens;
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((cost - tokens) / this.refillPerSec)) };
  }
}

export function canonicalizeIpAddress(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const mapped = MAPPED_PREFIX_RE.exec(trimmed);
  if (mapped) {
    const tail = mapped[1]!;
    if (isIPv4(tail)) return tail;
    const parts = tail.split(':');
    if (parts.length === 2 && /^[0-9a-f]{1,4}$/i.test(parts[0]!) && /^[0-9a-f]{1,4}$/i.test(parts[1]!)) {
      const value = (Number.parseInt(parts[0]!, 16) << 16) | Number.parseInt(parts[1]!, 16);
      const ipv4 = `${(value >>> 24) & 0xff}.${(value >>> 16) & 0xff}.${(value >>> 8) & 0xff}.${value & 0xff}`;
      return isIPv4(ipv4) ? ipv4 : null;
    }
    return null;
  }
  if (isIPv4(trimmed)) return trimmed;
  if (isIPv6(trimmed)) return trimmed.toLowerCase();
  return null;
}

function parseProxyEntry(raw: string): { ip: string; mapped: boolean; prefix?: number } {
  const segments = raw.split('/');
  if (segments.length > 2) throw new Error(INVALID_TRUSTED_PROXIES);
  const rawIp = segments[0]!.trim();
  const ip = canonicalizeIpAddress(rawIp);
  if (!ip) throw new Error(INVALID_TRUSTED_PROXIES);
  const mapped = MAPPED_PREFIX_RE.test(rawIp);
  if (segments.length === 1) return { ip, mapped };
  const rawPrefix = segments[1]!;
  if (!/^\d+$/.test(rawPrefix)) throw new Error(INVALID_TRUSTED_PROXIES);
  return { ip, mapped, prefix: Number.parseInt(rawPrefix, 10) };
}

export function parseTrustedProxiesEnv(raw?: string): string[] {
  if (raw === undefined || raw.trim() === '') return [];
  const result: string[] = [];
  for (const token of raw.split(',')) {
    const entry = token.trim();
    if (!entry) throw new Error(INVALID_TRUSTED_PROXIES);
    const parsed = parseProxyEntry(entry);
    const bits = isIPv4(parsed.ip) ? 32 : 128;
    if (parsed.prefix === undefined) {
      result.push(parsed.ip);
      continue;
    }
    if (parsed.mapped) {
      if (parsed.prefix < 96 || parsed.prefix > 128) throw new Error(INVALID_TRUSTED_PROXIES);
      result.push(`${parsed.ip}/${parsed.prefix - 96}`);
      continue;
    }
    if (parsed.prefix < 0 || parsed.prefix > bits) throw new Error(INVALID_TRUSTED_PROXIES);
    result.push(`${parsed.ip}/${parsed.prefix}`);
  }
  return result;
}

function ipv4ToBigInt(raw: string): bigint | null {
  if (!isIPv4(raw)) return null;
  let value = 0n;
  for (const part of raw.split('.')) value = (value << 8n) | BigInt(Number.parseInt(part, 10));
  return value;
}

function ipv6ToBigInt(raw: string): bigint | null {
  let text = raw.toLowerCase();
  const lastColon = text.lastIndexOf(':');
  const tail = text.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!isIPv4(tail)) return null;
    const octets = tail.split('.').map((p) => Number.parseInt(p, 10));
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    text = `${text.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const end = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - head.length - end.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array<string>(missing).fill('0'), ...end];
  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    value = (value << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return value;
}

function ipToBigInt(ip: string, family: 4 | 6): bigint | null {
  return family === 4 ? ipv4ToBigInt(ip) : ipv6ToBigInt(ip);
}

interface TrustedProxyRule {
  family: 4 | 6;
  network: bigint;
  mask: bigint;
}

function compileTrustedRule(entry: string): TrustedProxyRule | null {
  try {
    const canonical = parseTrustedProxiesEnv(entry)[0];
    if (!canonical) return null;
    const [rawIp, rawPrefix] = canonical.split('/');
    const ip = canonicalizeIpAddress(rawIp!);
    if (!ip) return null;
    const family: 4 | 6 = isIPv4(ip) ? 4 : 6;
    const bits = family === 4 ? 32 : 128;
    const prefix = rawPrefix === undefined ? bits : Number.parseInt(rawPrefix, 10);
    const value = ipToBigInt(ip, family);
    if (value === null || prefix < 0 || prefix > bits) return null;
    const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(bits - prefix);
    return { family, network: value & mask, mask };
  } catch {
    return null;
  }
}

function matchesTrustedProxy(ip: string, rules: readonly TrustedProxyRule[]): boolean {
  const family: 4 | 6 = isIPv4(ip) ? 4 : 6;
  const value = ipToBigInt(ip, family);
  if (value === null) return false;
  for (const rule of rules) {
    if (rule.family !== family) continue;
    if ((value & rule.mask) === rule.network) return true;
  }
  return false;
}

function firstHeader(req: IncomingMessage, name: string): string {
  const raw = req.headers[name.toLowerCase()];
  return Array.isArray(raw) ? raw.join(',') : raw ?? '';
}

export function resolveClientAddress(req: IncomingMessage, trustedProxies?: readonly string[]): string | null {
  const remote = canonicalizeIpAddress(req.socket?.remoteAddress ?? '');
  if (!remote) return null;
  const rules = (trustedProxies ?? []).map(compileTrustedRule).filter((r): r is TrustedProxyRule => r !== null);
  if (rules.length === 0 || !matchesTrustedProxy(remote, rules)) return remote;
  const hops = firstHeader(req, 'x-forwarded-for')
    .split(',')
    .map((hop) => canonicalizeIpAddress(hop))
    .filter((hop): hop is string => hop !== null);
  for (let i = hops.length - 1; i >= 0; i -= 1) {
    if (!matchesTrustedProxy(hops[i]!, rules)) return hops[i]!;
  }
  const realIp = canonicalizeIpAddress(firstHeader(req, 'x-real-ip'));
  if (realIp && !matchesTrustedProxy(realIp, rules)) return realIp;
  return remote;
}
