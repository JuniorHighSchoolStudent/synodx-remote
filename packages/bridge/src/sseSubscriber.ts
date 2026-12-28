import {
  isSafeProjectScopeId,
  sanitizeNotifySummary,
  type NotifySummary,
  type RpcEventEnvelope,
} from '@synodx/protocol';
import { assertLoopbackBaseUrl } from './localClient.js';

export const SERVER_CURSOR_RE = /^[A-Za-z0-9_-]+:\d+$/;
const MAX_NOTIFY_DEDUPE = 256;

function isServerCursor(value: string): boolean {
  return SERVER_CURSOR_RE.test(value) && !value.startsWith('telemetry:');
}

export interface SseEventMeta {
  scopeProjectId?: string;
}

export interface LoopbackSseSubscriberOptions {
  localSynodxUrl: string;
  authToken?: string;
  authMode?: 'bearer' | 'session_token';
  projectId?: string;
  hostId?: string;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  maxEventBytes?: number;
  telemetryThrottleMs?: number;
  fetchFn?: typeof fetch;
  onEvent: (
    event: Omit<RpcEventEnvelope, 'schema' | 'kind'>,
    notifySummary?: NotifySummary,
    meta?: SseEventMeta,
  ) => Promise<void> | void;
  onDeviceRevoked?: (deviceId: string) => void | Promise<void>;
  onAuthError?: (status: number) => void;
}

interface SseFrame {
  id: string;
  event: string;
  data: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string {
  return typeof value === 'string' && value.trim() ? value : '';
}

function extractSafeEventProjectId(
  data: Record<string, unknown>,
  payload: Record<string, unknown>,
): string | undefined {
  const rawProject = payload.project_id ?? data.project_id ?? payload.project ?? data.project;
  return isSafeProjectScopeId(rawProject) ? rawProject.trim() : undefined;
}

/** Accepts only positive safe-integer numbers (>0) or strictly positive base-10 integer strings. */
export function parsePositiveIntRevision(val: unknown): number | undefined {
  let parsed: number;
  if (typeof val === 'number') {
    if (!Number.isSafeInteger(val) || val < 1) return undefined;
    parsed = val;
  } else if (typeof val === 'string' && /^[1-9]\d*$/.test(val)) {
    parsed = Number(val);
  } else {
    return undefined;
  }
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : undefined;
}

function readJsonObject(text: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(text);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Bounded W3C SSE frame parser: handles chunk splits, \r\n/\n, multi-line data, comments. */
export class SseFrameParser {
  private lineBuffer = '';
  private current = { id: '', event: '', data: [] as string[], bytes: 0 };
  private discardingLine = false;
  private discardingEvent = false;

  constructor(private readonly maxEventBytes: number) {}

  push(chunk: string): SseFrame[] {
    const frames: SseFrame[] = [];
    while (chunk.length > 0) {
      if (this.discardingLine) {
        const nl = chunk.indexOf('\n');
        if (nl === -1) return frames;
        this.discardingLine = false;
        this.lineBuffer = '';
        chunk = chunk.slice(nl + 1);
        continue;
      }
      if ((this.lineBuffer.length === 0 && chunk[0] === ':') || this.lineBuffer.startsWith(':')) {
        const nl = chunk.indexOf('\n');
        this.lineBuffer = '';
        if (nl === -1) {
          this.discardingLine = true;
          return frames;
        }
        chunk = chunk.slice(nl + 1);
        continue;
      }
      const nl = chunk.indexOf('\n');
      const combined = this.lineBuffer + (nl === -1 ? chunk : chunk.slice(0, nl + 1));
      let line = nl === -1 ? combined : combined.slice(0, -1);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      if (utf8Bytes(line) + (nl === -1 ? 0 : 1) > this.maxEventBytes) {
        this.lineBuffer = '';
        this.resetCurrentEvent();
        this.discardingEvent = true;
        if (nl === -1) {
          this.discardingLine = true;
          return frames;
        }
        chunk = chunk.slice(nl + 1);
        continue;
      }
      if (nl === -1) {
        this.lineBuffer = combined;
        return frames;
      }
      this.lineBuffer = '';
      const frame = this.processLine(line);
      if (frame) frames.push(frame);
      chunk = chunk.slice(nl + 1);
    }
    return frames;
  }

  private processLine(line: string): SseFrame | null {
    if (this.discardingEvent) {
      if (line === '') {
        this.discardingEvent = false;
        this.resetCurrentEvent();
      }
      return null;
    }
    if (line === '') return this.flush();
    if (line.startsWith(':')) return null;
    const lineBytes = utf8Bytes(line) + 1;
    if (this.current.bytes + lineBytes > this.maxEventBytes) {
      this.discardingEvent = true;
      this.resetCurrentEvent();
      return null;
    }
    this.current.bytes += lineBytes;
    const colon = line.indexOf(':');
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'data') this.current.data.push(value);
    else if (field === 'id' && !value.includes('\0')) this.current.id = value;
    else if (field === 'event') this.current.event = value;
    return null;
  }

  flush(): SseFrame | null {
    if (this.discardingLine) {
      this.discardingLine = false;
      this.lineBuffer = '';
    }
    if (this.discardingEvent) {
      this.resetCurrentEvent();
      this.discardingEvent = false;
      return null;
    }
    if (this.lineBuffer.length > 0) {
      let finalLine = this.lineBuffer;
      this.lineBuffer = '';
      if (finalLine.endsWith('\r')) finalLine = finalLine.slice(0, -1);
      const tail = this.processLine(finalLine);
      if (tail) return tail;
      if (this.discardingEvent) {
        this.resetCurrentEvent();
        this.discardingEvent = false;
        return null;
      }
    }
    const cur = this.current;
    this.resetCurrentEvent();
    return cur.data.length ? { id: cur.id, event: cur.event, data: cur.data.join('\n') } : null;
  }

  private resetCurrentEvent(): void {
    this.current = { id: '', event: '', data: [], bytes: 0 };
  }
}

function utf8Bytes(value: string): number {
  return Buffer.byteLength(value, 'utf8');
}

export class LoopbackSseSubscriber {
  private readonly options: LoopbackSseSubscriberOptions;
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;
  private readonly initialBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly maxEventBytes: number;
  private readonly seenNotifications = new Set<string>();
  private advertisedHeadCursor = '';
  private lastProcessedCursor = '';
  private backoffMs: number;
  private stopped = false;
  private authErrorNotified = false;
  private lastTelemetryEmitAt = 0;
  private abortController: AbortController | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private loopPromise: Promise<void> | null = null;

  constructor(options: LoopbackSseSubscriberOptions) {
    this.baseUrl = assertLoopbackBaseUrl(options.localSynodxUrl);
    this.options = options;
    this.fetchImpl = options.fetchFn ?? globalThis.fetch;
    this.initialBackoffMs = options.initialBackoffMs ?? 500;
    this.maxBackoffMs = options.maxBackoffMs ?? 30_000;
    this.maxEventBytes = options.maxEventBytes ?? 512 * 1024;
    this.backoffMs = this.initialBackoffMs;
  }

  getLatestCursor(): string {
    return this.lastProcessedCursor || this.advertisedHeadCursor || '';
  }

  start(): void {
    if (this.stopped || this.loopPromise) return;
    this.abortController = new AbortController();
    this.loopPromise = this.runLoop();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.abortController?.abort();
    if (this.loopPromise) {
      await this.loopPromise;
      this.loopPromise = null;
    }
  }

  private async runLoop(): Promise<void> {
    while (!this.stopped) {
      let outcome: 'ok' | 'auth' | 'error' = 'ok';
      try {
        outcome = await this.connectOnce();
      } catch {
        outcome = 'error';
      }
      if (this.stopped || this.abortController?.signal.aborted) return;
      let delay: number;
      if (outcome === 'auth') {
        this.backoffMs = this.maxBackoffMs;
        delay = this.maxBackoffMs;
      } else if (outcome === 'ok') {
        this.backoffMs = this.initialBackoffMs;
        delay = this.initialBackoffMs;
      } else {
        delay = this.backoffMs;
        this.backoffMs = Math.min(this.maxBackoffMs, this.backoffMs * 2);
      }
      await this.waitBackoff(delay);
    }
  }

  private waitBackoff(delay: number): Promise<void> {
    if (this.stopped) return Promise.resolve();
    return new Promise((resolve) => {
      let timer: ReturnType<typeof setTimeout>;
      const onAbort = () => {
        clearTimeout(timer);
        this.reconnectTimer = null;
        resolve();
      };
      timer = setTimeout(() => {
        this.reconnectTimer = null;
        this.abortController?.signal.removeEventListener('abort', onAbort);
        resolve();
      }, delay);
      this.reconnectTimer = timer;
      this.abortController?.signal.addEventListener('abort', onAbort, { once: true });
    });
  }

  private buildEventUrl(): string {
    const url = new URL('/api/v1/events', this.baseUrl);
    url.searchParams.set('cursor', '1');
    if (this.options.projectId) url.searchParams.set('project', this.options.projectId);
    return url.toString();
  }

  private buildHeaders(): Record<string, string> {
    const headers: Record<string, string> = { Accept: 'text/event-stream' };
    if (this.options.authToken) {
      if (this.options.authMode === 'session_token') {
        headers['X-Coop-Session-Token'] = this.options.authToken;
      } else {
        headers.Authorization = `Bearer ${this.options.authToken}`;
      }
    }
    if (isServerCursor(this.lastProcessedCursor)) {
      headers['Last-Event-ID'] = this.lastProcessedCursor;
    }
    return headers;
  }

  private async connectOnce(): Promise<'ok' | 'auth' | 'error'> {
    const controller = this.abortController;
    if (!controller || this.stopped) return 'ok';
    let res: Response;
    try {
      res = await this.fetchImpl(this.buildEventUrl(), {
        method: 'GET',
        headers: this.buildHeaders(),
        redirect: 'error',
        signal: controller.signal,
      });
    } catch {
      return controller.signal.aborted ? 'ok' : 'error';
    }
    if (this.stopped || controller.signal.aborted) {
      void res.body?.cancel().catch(() => undefined);
      return 'ok';
    }
    if (res.status === 401 || res.status === 403) {
      await res.body?.cancel().catch(() => undefined);
      if (!this.authErrorNotified) {
        this.authErrorNotified = true;
        this.options.onAuthError?.(res.status);
      }
      return 'auth';
    }
    this.authErrorNotified = false;
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => undefined);
      return 'error';
    }
    if (!res.ok || !res.body) {
      await res.body?.cancel().catch(() => undefined);
      return 'error';
    }
    const head = res.headers.get('X-Coop-Event-Cursor');
    if (head && head.trim()) this.advertisedHeadCursor = head.trim();
    await this.consumeStream(res.body, controller.signal);
    return 'ok';
  }

  private async consumeStream(body: ReadableStream<Uint8Array>, signal: AbortSignal): Promise<void> {
    const reader = body.getReader();
    let cancelPromise: Promise<void> | null = null;
    const cancelReader = (): Promise<void> => {
      if (!cancelPromise) {
        cancelPromise = reader.cancel().then(() => undefined, () => undefined);
      }
      return cancelPromise;
    };
    const decoder = new TextDecoder('utf-8');
    const parser = new SseFrameParser(this.maxEventBytes);
    const onAbort = () => { void cancelReader(); };
    signal.addEventListener('abort', onAbort, { once: true });
    try {
      if (this.stopped || signal.aborted) return;
      while (!this.stopped && !signal.aborted) {
        const { value, done } = await reader.read();
        if (done || this.stopped || signal.aborted) break;
        if (!value) continue;
        for (const frame of parser.push(decoder.decode(value, { stream: true }))) {
          if (this.stopped || signal.aborted) break;
          await this.handleFrame(frame);
        }
      }
      for (const frame of parser.push(decoder.decode())) {
        if (this.stopped || signal.aborted) break;
        await this.handleFrame(frame);
      }
    } finally {
      signal.removeEventListener('abort', onAbort);
      cancelReader();
      reader.releaseLock();
    }
  }

  private async handleFrame(frame: SseFrame): Promise<void> {
    const event = frame.event || 'message';
    if (event === 'delta') await this.handleDelta(frame);
    else if (event === 'resync_required') await this.handleResync(frame);
    else if (event === 'snapshot' || event === 'caught_up') {
      if (isServerCursor(frame.id)) this.lastProcessedCursor = frame.id;
    }
  }

  private async handleDelta(frame: SseFrame): Promise<void> {
    const data = readJsonObject(frame.data);
    if (!data) return;
    const eventType = nonEmptyString(data.event_type) || 'delta';
    const rawRevision = data.state_revision ?? data.revision ?? '';
    const stateRevision = rawRevision === '' || rawRevision == null ? '' : String(rawRevision);
    const rawCursor = frame.id || nonEmptyString(data.cursor_id);
    const rawPayload = isRecord(data.payload) ? data.payload : {};
    const eventProjectId = extractSafeEventProjectId(data, rawPayload);
    if (eventProjectId && this.options.projectId && eventProjectId !== this.options.projectId) {
      if (isServerCursor(rawCursor)) this.lastProcessedCursor = rawCursor;
      return;
    }
    const meta = eventProjectId ? { scopeProjectId: eventProjectId } : undefined;
    if (eventType === 'telemetry_updated') {
      await this.handleTelemetry(rawCursor, stateRevision, meta);
      return;
    }
    if (eventType === 'device_revoked') {
      const deviceId = nonEmptyString(rawPayload.device_id).trim();
      if (deviceId) await this.options.onDeviceRevoked?.(deviceId);
      await this.emitEvent(
        { cursor_id: rawCursor, event_type: eventType, state_revision: stateRevision, payload: {} },
        rawCursor,
        undefined,
        meta,
      );
      return;
    }
    const notifySummary = eventType === 'help_request_opened' || eventType === 'turn_awaiting_approval'
      ? this.takeNotifySummary(eventType, data, rawPayload, eventProjectId)
      : undefined;
    await this.emitEvent(
      { cursor_id: rawCursor, event_type: eventType, state_revision: stateRevision, payload: {} },
      rawCursor,
      notifySummary,
      meta,
    );
  }

  private async handleTelemetry(
    rawCursor: string,
    stateRevision: string,
    meta?: SseEventMeta,
  ): Promise<void> {
    const throttle = this.options.telemetryThrottleMs ?? 1000;
    const now = Date.now();
    if (now - this.lastTelemetryEmitAt < throttle) return;
    this.lastTelemetryEmitAt = now;
    const cursorId = rawCursor || this.lastProcessedCursor || `telemetry:${stateRevision || '0'}`;
    await this.emitEvent(
      { cursor_id: cursorId, event_type: 'telemetry_updated', state_revision: stateRevision, payload: {} },
      rawCursor,
      undefined,
      meta,
    );
  }

  private async handleResync(frame: SseFrame): Promise<void> {
    const cursorId = frame.id || this.getLatestCursor() || 'resync';
    const meta = isSafeProjectScopeId(this.options.projectId)
      ? { scopeProjectId: this.options.projectId.trim() }
      : undefined;
    await this.emitEvent(
      { cursor_id: cursorId, event_type: 'resync_required', state_revision: '', payload: {} },
      frame.id,
      undefined,
      meta,
    );
  }

  private takeNotifySummary(
    eventType: string,
    data: Record<string, unknown>,
    payload: Record<string, unknown>,
    eventProjectId?: string,
  ): NotifySummary | undefined {
    const scopeProjectId = eventProjectId ?? extractSafeEventProjectId(data, payload);
    if (scopeProjectId && this.options.projectId && scopeProjectId !== this.options.projectId) return undefined;
    const rawTarget = payload.target_id ?? payload.help_id ?? payload.turn_id ?? data.target_id;
    const targetId = nonEmptyString(rawTarget).trim();
    const dedupeKey = JSON.stringify([eventType, scopeProjectId ?? null, targetId]);
    if (!targetId || !this.markNotificationSeen(dedupeKey)) return undefined;
    const rawRev = payload.expected_revision ?? payload.inbox_revision ?? data.inbox_revision ?? data.expected_revision;
    const expectedRevision =
      eventType === 'help_request_opened' && scopeProjectId
        ? parsePositiveIntRevision(rawRev)
        : undefined;
    const deepLinkFragment = this.options.hostId
      ? scopeProjectId
        ? `#/hosts/${this.options.hostId}/projects/${scopeProjectId}/approvals/${targetId}`
        : `#/hosts/${this.options.hostId}/approvals/${targetId}`
      : `#/approvals/${targetId}`;
    const rawTitle = payload.title ?? data.title;
    const rawSummary = payload.summary ?? payload.question ?? payload.prompt ?? data.summary;
    return sanitizeNotifySummary({
      severity: 'action_required',
      project_id: scopeProjectId ?? 'unknown-project',
      title: nonEmptyString(rawTitle) || (eventType === 'help_request_opened' ? '待处理求助' : '待审批回合'),
      summary: nonEmptyString(rawSummary) || '请打开控制台查看详情',
      action_kind: eventType === 'help_request_opened' ? 'help_request' : 'turn_approval',
      target_id: targetId,
      deep_link_fragment: deepLinkFragment,
      host_id: this.options.hostId,
      scope_project_id: scopeProjectId,
      expected_revision: expectedRevision,
    });
  }

  private markNotificationSeen(key: string): boolean {
    if (this.seenNotifications.has(key)) return false;
    if (this.seenNotifications.size >= MAX_NOTIFY_DEDUPE) {
      const oldest = this.seenNotifications.values().next().value;
      if (oldest !== undefined) this.seenNotifications.delete(oldest);
    }
    this.seenNotifications.add(key);
    return true;
  }

  private async emitEvent(
    event: Omit<RpcEventEnvelope, 'schema' | 'kind'>,
    commitCursor: string,
    notifySummary?: NotifySummary,
    meta?: SseEventMeta,
  ): Promise<void> {
    await this.options.onEvent(event, notifySummary, meta);
    if (isServerCursor(commitCursor)) this.lastProcessedCursor = commitCursor;
  }
}
