import { createHash, timingSafeEqual } from 'node:crypto';
import { isSafeHostId, isSafeProjectScopeId } from '@synodx/protocol';
import { parseFeishuCardAction } from './feishu.js';
import type {
  FeishuActionOutcome,
  FeishuCardActionToast,
  FeishuCardCallbackResult,
  FeishuOpenIdBinding,
} from './types.js';

const EVENT_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const TOAST_TYPES = new Set<FeishuCardActionToast['type']>(['info', 'success', 'warning', 'error']);
const ROLES = new Set<FeishuOpenIdBinding['role']>(['owner', 'operator', 'viewer']);

export interface FeishuCardCallbackOptions {
  verificationToken?: string;
  nowSec?: number;
  maxSkewSec?: number;
  requireTimestamp?: boolean;
  requireHostId?: boolean;
  expectedHostId?: string;
  requireProjectId?: boolean;
  expectedProjectId?: string;
}

export type BoundedEventBeginResult<TOutcome = FeishuActionOutcome> =
  | { status: 'committed'; outcome: TOutcome }
  | { status: 'in_flight' }
  | { status: 'saturated' }
  | { status: 'acquired'; attemptId: number };

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function readString(value: unknown): string | undefined {
  return typeof value === 'string' ? value.trim() : undefined;
}

function safeEqualToken(actual: string, expected: string): boolean {
  const a = createHash('sha256').update(actual, 'utf-8').digest();
  const b = createHash('sha256').update(expected, 'utf-8').digest();
  return timingSafeEqual(a, b);
}

export function sanitizeToastContent(content: string): string {
  const clean = content
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
  return clean.slice(0, 200);
}

export function buildFeishuCardActionToast(
  type: FeishuCardActionToast['type'],
  content: string,
): { toast: FeishuCardActionToast } {
  return { toast: { type: TOAST_TYPES.has(type) ? type : 'info', content: sanitizeToastContent(content) } };
}

function validateCallbackTimestamp(
  raw: Record<string, unknown>,
  header: Record<string, unknown> | undefined,
  options: FeishuCardCallbackOptions,
): string | undefined {
  if (options.requireTimestamp === false) return undefined;
  const createTimeRaw = header?.create_time ?? raw.create_time;
  let numericVal: number | undefined;
  if (typeof createTimeRaw === 'string' && /^\d+$/.test(createTimeRaw)) {
    numericVal = Number(createTimeRaw);
  } else if (
    typeof createTimeRaw === 'number' &&
    Number.isSafeInteger(createTimeRaw) &&
    createTimeRaw >= 0
  ) {
    numericVal = createTimeRaw;
  }
  if (numericVal === undefined || !Number.isSafeInteger(numericVal)) return 'invalid_feishu_timestamp';
  const tsSec = numericVal >= 1e12 ? Math.floor(numericVal / 1000) : numericVal;
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const maxSkewSec = options.maxSkewSec ?? 300;
  return Math.abs(nowSec - tsSec) <= maxSkewSec ? undefined : 'feishu_event_expired';
}

export function parseFeishuCardCallback(
  rawFrame: unknown,
  bindings: readonly FeishuOpenIdBinding[],
  options?: FeishuCardCallbackOptions,
): FeishuCardCallbackResult {
  if (!isRecord(rawFrame)) return { ok: false, error: 'invalid_feishu_event' };
  const raw = rawFrame;
  const header = isRecord(raw.header) ? raw.header : undefined;
  const event = isRecord(raw.event) ? raw.event : raw;
  const opts = options ?? {};
  const eventId = readString(header?.event_id) ?? readString(raw.event_id);
  if (!eventId || !EVENT_ID_RE.test(eventId)) return { ok: false, error: 'invalid_feishu_event_id' };
  const eventType = readString(header?.event_type) ?? readString(raw.event_type);
  if (eventType !== undefined && eventType !== 'card.action.trigger') {
    return { ok: false, eventId, error: 'unsupported_feishu_event_type' };
  }
  const token = readString(header?.token) ?? readString(raw.token) ?? '';
  if (opts.verificationToken && !safeEqualToken(token, opts.verificationToken)) {
    return { ok: false, eventId, error: 'invalid_feishu_token' };
  }
  const timestampError = validateCallbackTimestamp(raw, header, opts);
  if (timestampError) return { ok: false, eventId, error: timestampError };

  const operator = isRecord(event.operator) ? event.operator : undefined;
  const openId = readString(operator?.open_id) ?? readString(event.open_id) ?? readString(raw.open_id) ?? '';
  const action = isRecord(event.action) ? event.action : isRecord(raw.action) ? raw.action : undefined;
  const actionValue = isRecord(action?.value) ? action.value : {};

  const rawHostId = actionValue.host_id;
  const requireHostId = opts.requireHostId !== false;
  if (requireHostId && !isSafeHostId(rawHostId)) {
    return { ok: false, eventId, error: 'invalid_feishu_host_id' };
  }
  const hostId = isSafeHostId(rawHostId) ? rawHostId.trim() : '';
  if (opts.expectedHostId && hostId !== opts.expectedHostId) {
    return { ok: false, eventId, error: 'feishu_host_mismatch' };
  }

  const rawProjectId = actionValue.project_id;
  const requireProjectId = opts.requireProjectId !== false;
  if (requireProjectId && !isSafeProjectScopeId(rawProjectId)) {
    return { ok: false, eventId, error: 'invalid_feishu_project_id' };
  }
  const projectId = isSafeProjectScopeId(rawProjectId) ? rawProjectId.trim() : '';
  if (opts.expectedProjectId && projectId !== opts.expectedProjectId) {
    return { ok: false, eventId, error: 'feishu_project_mismatch' };
  }

  try {
    const parsed = parseFeishuCardAction({ open_id: openId, action }, bindings);
    return {
      ok: true,
      eventId,
      targetId: parsed.targetId,
      hostId,
      projectId,
      decision: parsed.decision,
      expectedRevision: parsed.expectedRevision,
      actorDeviceId: parsed.actorDeviceId,
      actorRole: parsed.actorRole,
      openId,
      note: parsed.note,
    };
  } catch (err) {
    return { ok: false, eventId, error: err instanceof Error ? err.message : 'invalid_feishu_action_payload' };
  }
}

interface CommittedEntry<TOutcome> {
  outcome: TOutcome;
  committedAtMs: number;
}

interface InFlightEntry {
  attemptId: number;
  startedAtMs: number;
}

export interface BoundedEventDeduperOptions<TOutcome> {
  maxEntries?: number;
  maxInFlight?: number;
  ttlMs?: number;
  inFlightTtlMs?: number;
  sanitizeOutcome?: (outcome: TOutcome) => TOutcome;
}

function defaultSanitizeOutcome<TOutcome>(outcome: TOutcome): TOutcome {
  if (!isRecord(outcome) || !isRecord(outcome.toast)) return outcome;
  const toast = outcome.toast;
  const safeToast = {
    type: TOAST_TYPES.has(toast.type as FeishuCardActionToast['type']) ? toast.type : 'info',
    content: sanitizeToastContent(typeof toast.content === 'string' ? toast.content : ''),
  };
  return { ...outcome, toast: safeToast } as TOutcome;
}

export class BoundedEventDeduper<TOutcome = FeishuActionOutcome> {
  private readonly committed = new Map<string, CommittedEntry<TOutcome>>();
  private readonly inFlight = new Map<string, InFlightEntry>();
  private readonly maxEntries: number;
  private readonly maxInFlight: number;
  private readonly ttlMs: number;
  private readonly inFlightTtlMs: number;
  private readonly sanitizeOutcome: (outcome: TOutcome) => TOutcome;
  private nextAttemptId = 1;

  constructor(options?: BoundedEventDeduperOptions<TOutcome>) {
    this.maxEntries = positiveInt(options?.maxEntries, 1024);
    this.maxInFlight = positiveInt(options?.maxInFlight, 64);
    this.ttlMs = positiveInt(options?.ttlMs, 600_000);
    this.inFlightTtlMs = positiveInt(options?.inFlightTtlMs, 30_000);
    this.sanitizeOutcome = options?.sanitizeOutcome ?? defaultSanitizeOutcome;
  }

  get inFlightCount(): number {
    return this.inFlight.size;
  }

  get committedCount(): number {
    return this.committed.size;
  }

  private prune(nowMs: number): void {
    for (const [id, entry] of this.committed) {
      if (nowMs - entry.committedAtMs > this.ttlMs) this.committed.delete(id);
    }
    for (const [id, entry] of this.inFlight) {
      if (nowMs - entry.startedAtMs > this.inFlightTtlMs) this.inFlight.delete(id);
    }
  }

  begin(eventId: string, nowMs: number = Date.now()): BoundedEventBeginResult<TOutcome> {
    this.prune(nowMs);
    const done = this.committed.get(eventId);
    if (done) return { status: 'committed', outcome: done.outcome };
    if (this.inFlight.has(eventId)) return { status: 'in_flight' };
    if (this.inFlight.size >= this.maxInFlight) return { status: 'saturated' };
    const attemptId = this.nextAttemptId++;
    this.inFlight.set(eventId, { attemptId, startedAtMs: nowMs });
    return { status: 'acquired', attemptId };
  }

  private ownsActiveAttempt(eventId: string, attemptId: number, nowMs: number): boolean {
    const active = this.inFlight.get(eventId);
    if (!active || typeof attemptId !== 'number' || active.attemptId !== attemptId) return false;
    return nowMs - active.startedAtMs <= this.inFlightTtlMs;
  }

  commit(eventId: string, outcome: TOutcome, attemptId: number, nowMs: number = Date.now()): boolean {
    if (!this.ownsActiveAttempt(eventId, attemptId, nowMs)) return false;
    this.inFlight.delete(eventId);
    const safeOutcome = this.sanitizeOutcome(outcome);
    if (this.committed.size >= this.maxEntries) {
      const oldest = this.committed.keys().next().value;
      if (oldest !== undefined) this.committed.delete(oldest);
    }
    this.committed.set(eventId, { outcome: safeOutcome, committedAtMs: nowMs });
    return true;
  }

  abort(eventId: string, attemptId: number, nowMs?: number): boolean {
    const now = nowMs ?? Date.now();
    this.prune(now);
    if (!this.ownsActiveAttempt(eventId, attemptId, now)) return false;
    return this.inFlight.delete(eventId);
  }
}

function positiveInt(value: number | undefined, fallback: number): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? value : fallback;
}

export function parseFeishuBindingsJson(raw: string): FeishuOpenIdBinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('invalid_feishu_bindings');
  }
  if (!Array.isArray(parsed)) throw new Error('invalid_feishu_bindings');
  const bindings: FeishuOpenIdBinding[] = [];
  for (const item of parsed) {
    if (!isRecord(item)) throw new Error('invalid_feishu_bindings');
    const openId = readString(item.openId);
    const deviceId = readString(item.deviceId);
    const role = readString(item.role);
    if (!openId || !deviceId || !role || !ROLES.has(role as FeishuOpenIdBinding['role'])) {
      throw new Error('invalid_feishu_bindings');
    }
    bindings.push({ openId, deviceId, role: role as FeishuOpenIdBinding['role'] });
  }
  return bindings;
}
