import {
  decodeRelayTicketPayloadUnsafe,
  type RelayTicketPayload,
  type RemoteTicketRenewResponse,
} from '@synodx/protocol';

export const MAX_TIMER_DELAY_MS = 2_000_000_000;
export const DEFAULT_RENEW_WINDOW_SEC = 7 * 24 * 3600;
export const MIN_ISSUED_TTL_SEC = 60;
export const MAX_FALLBACK_TTL_SEC = 2_592_000;
export const MIN_RETRY_DELAY_MS = 5_000;
export const MAX_RETRY_DELAY_MS = 3_600_000;

export function computeIssuedTtlSec(
  payload: Pick<RelayTicketPayload, 'exp' | 'iat'>,
  nowSec: number,
  persistedIssuedTtlSec?: number | null,
): number {
  if (typeof payload.iat === 'number' && Number.isSafeInteger(payload.iat) && payload.exp > payload.iat) {
    return payload.exp - payload.iat;
  }
  if (
    typeof persistedIssuedTtlSec === 'number'
    && Number.isSafeInteger(persistedIssuedTtlSec)
    && persistedIssuedTtlSec > 0
  ) {
    return persistedIssuedTtlSec;
  }
  const remainingSec = Math.max(0, payload.exp - nowSec);
  return Math.max(MIN_ISSUED_TTL_SEC, Math.min(MAX_FALLBACK_TTL_SEC, remainingSec));
}

export function computeEffectiveRenewWindowSec(
  issuedTtlSec: number,
  renewWindowSec = DEFAULT_RENEW_WINDOW_SEC,
): number {
  return Math.min(renewWindowSec, Math.floor(issuedTtlSec / 2));
}

export function computePostSuccessCooldownSec(issuedTtlSec: number): number {
  return Math.max(15, Math.floor(issuedTtlSec / 3));
}

export function computeRetryDelayMs(remainingMs: number): number {
  return Math.max(MIN_RETRY_DELAY_MS, Math.min(MAX_RETRY_DELAY_MS, Math.floor(remainingMs / 4)));
}

export type TicketRenewAttemptResult =
  | { kind: 'renewed'; response: RemoteTicketRenewResponse }
  | { kind: 'stale_discarded' }
  | { kind: 'unsupported_404' }
  | { kind: 'terminal_error'; status?: number; error: string }
  | { kind: 'retryable_error'; error: string };

export interface TicketRenewalSchedulerOptions {
  initialTicket: string;
  persistedIssuedTtlSec?: number | null;
  renewWindowSec?: number;
  nowMs?: () => number;
  setTimeoutFn?: (fn: () => void, delayMs: number) => unknown;
  clearTimeoutFn?: (handle: unknown) => void;
  renew: () => Promise<TicketRenewAttemptResult>;
  onRenewed?: (response: RemoteTicketRenewResponse) => void;
  onExpired?: (info: { exp: number; nowSec: number }) => void;
  onUnsupported?: () => void;
  onTerminalError?: (info: { status?: number; error: string }) => void;
}

export interface TicketRenewalScheduler {
  start(): void;
  stop(): void;
  updateTicket(nextTicket: string, nextIssuedTtlSec?: number | null): void;
  isRunning(): boolean;
}

class TicketRenewalSchedulerImpl implements TicketRenewalScheduler {
  private readonly options: TicketRenewalSchedulerOptions;
  private readonly nowMs: () => number;
  private readonly setTimer: (fn: () => void, delayMs: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;
  private readonly renewWindowSec: number;
  private currentTicket: string;
  private currentPersistedTtl: number | null;
  private running = false;
  private inFlight = false;
  private timerHandle: unknown = null;
  private nextAllowedRenewSec = 0;

  constructor(options: TicketRenewalSchedulerOptions) {
    this.options = options;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.setTimer = options.setTimeoutFn ?? ((fn, delayMs) => globalThis.setTimeout(fn, delayMs));
    this.clearTimer = options.clearTimeoutFn ?? ((handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>));
    this.renewWindowSec = options.renewWindowSec ?? DEFAULT_RENEW_WINDOW_SEC;
    this.currentTicket = options.initialTicket;
    this.currentPersistedTtl = options.persistedIssuedTtlSec ?? null;
  }

  private cancelTimer(): void {
    if (this.timerHandle !== null) {
      this.clearTimer(this.timerHandle);
      this.timerHandle = null;
    }
  }

  private scheduleChunkedAtMs(targetMs: number, onDue: () => void): void {
    this.cancelTimer();
    if (!this.running) return;
    const remaining = Math.max(0, targetMs - this.nowMs());
    if (remaining > MAX_TIMER_DELAY_MS) {
      this.timerHandle = this.setTimer(() => {
        this.timerHandle = null;
        if (this.running) this.scheduleChunkedAtMs(targetMs, onDue);
      }, MAX_TIMER_DELAY_MS);
      return;
    }
    this.timerHandle = this.setTimer(() => {
      this.timerHandle = null;
      if (this.running) onDue();
    }, remaining);
  }

  private triggerExpired(exp: number): void {
    const nowSec = Math.floor(this.nowMs() / 1000);
    this.stop();
    this.options.onExpired?.({ exp, nowSec });
  }

  private scheduleNextCycle(): void {
    if (!this.running) return;
    const payload = decodeRelayTicketPayloadUnsafe(this.currentTicket);
    if (!payload) {
      this.stop();
      return;
    }
    const nowSec = Math.floor(this.nowMs() / 1000);
    if (nowSec >= payload.exp) {
      this.triggerExpired(payload.exp);
      return;
    }
    const issuedTtlSec = computeIssuedTtlSec(payload, nowSec, this.currentPersistedTtl);
    const effectiveWindowSec = computeEffectiveRenewWindowSec(issuedTtlSec, this.renewWindowSec);
    const targetSec = Math.max(payload.exp - effectiveWindowSec, this.nextAllowedRenewSec);
    if (targetSec >= payload.exp) {
      this.scheduleChunkedAtMs(payload.exp * 1000, () => this.triggerExpired(payload.exp));
      return;
    }
    this.scheduleChunkedAtMs(targetSec * 1000, () => { void this.runAttempt(); });
  }

  private handleRenewOutcome(outcome: TicketRenewAttemptResult, prevExp: number): void {
    if (!this.running) return;
    if (outcome.kind === 'unsupported_404') {
      this.stop();
      this.options.onUnsupported?.();
      return;
    }
    if (outcome.kind === 'terminal_error') {
      this.stop();
      this.options.onTerminalError?.({ status: outcome.status, error: outcome.error });
      return;
    }
    if (outcome.kind === 'renewed') {
      const doneNowSec = Math.floor(this.nowMs() / 1000);
      this.currentTicket = outcome.response.relay_ticket;
      this.currentPersistedTtl = outcome.response.issued_ttl_sec;
      const nextPayload = decodeRelayTicketPayloadUnsafe(this.currentTicket);
      const nextIssuedTtl = nextPayload
        ? computeIssuedTtlSec(nextPayload, doneNowSec, this.currentPersistedTtl)
        : outcome.response.issued_ttl_sec;
      this.nextAllowedRenewSec = doneNowSec + computePostSuccessCooldownSec(nextIssuedTtl);
      this.options.onRenewed?.(outcome.response);
      this.scheduleNextCycle();
      return;
    }
    const postNowMs = this.nowMs();
    if (Math.floor(postNowMs / 1000) >= prevExp) {
      this.triggerExpired(prevExp);
      return;
    }
    const nextTryMs = postNowMs + computeRetryDelayMs(prevExp * 1000 - postNowMs);
    if (nextTryMs >= prevExp * 1000) {
      this.scheduleChunkedAtMs(prevExp * 1000, () => this.triggerExpired(prevExp));
      return;
    }
    this.scheduleChunkedAtMs(nextTryMs, () => { void this.runAttempt(); });
  }

  private async runAttempt(): Promise<void> {
    if (!this.running || this.inFlight) return;
    const payload = decodeRelayTicketPayloadUnsafe(this.currentTicket);
    if (!payload) {
      this.stop();
      return;
    }
    if (Math.floor(this.nowMs() / 1000) >= payload.exp) {
      this.triggerExpired(payload.exp);
      return;
    }
    this.inFlight = true;
    let outcome: TicketRenewAttemptResult;
    try {
      outcome = await this.options.renew();
    } catch (err) {
      outcome = { kind: 'retryable_error', error: err instanceof Error ? err.message : 'renew_failed' };
    } finally {
      this.inFlight = false;
    }
    this.handleRenewOutcome(outcome, payload.exp);
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.scheduleNextCycle();
  }

  stop(): void {
    this.running = false;
    this.cancelTimer();
  }

  updateTicket(nextTicket: string, nextIssuedTtlSec?: number | null): void {
    this.currentTicket = nextTicket;
    if (nextIssuedTtlSec !== undefined) this.currentPersistedTtl = nextIssuedTtlSec;
    if (this.running && !this.inFlight) this.scheduleNextCycle();
  }

  isRunning(): boolean {
    return this.running;
  }
}

export function createTicketRenewalScheduler(
  options: TicketRenewalSchedulerOptions,
): TicketRenewalScheduler {
  return new TicketRenewalSchedulerImpl(options);
}
