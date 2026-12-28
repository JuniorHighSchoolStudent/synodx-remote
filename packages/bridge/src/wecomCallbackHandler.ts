import {
  BoundedEventDeduper,
  extractWeComXmlFields,
  parseWeComCardCallback,
  verifyAndDecryptWeComMessage,
  verifyWeComUrlChallenge,
  type WeComCardCallbackResult,
  type WeComUserIdBinding,
} from '@synodx/notifier';
import { RPC_SCHEMA, type RpcRequestEnvelope } from '@synodx/protocol';
import { readAuthoritativeHostState, type AuthoritativeHostStateResult } from './hostStore.js';
import type { LoopbackSynodxClient } from './localClient.js';
import type { ReadAuthStateFn } from './webpushStore.js';

const TEXT_CONTENT_TYPE = 'text/plain; charset=utf-8';

export interface WeComCallbackReqFrame {
  type: 'wecom_callback_req';
  callback_id: string;
  remaining_ms: number;
  method: string;
  query: { msg_signature: string; timestamp: string; nonce: string; echostr?: string };
  raw_body?: string;
}

export interface WeComCallbackResFrame {
  type: 'wecom_callback_res';
  callback_id: string;
  status: number;
  content_type: string;
  body: string;
}

export interface WeComCachedHttpOutcome {
  status: number;
  contentType: string;
  body: string;
}

export interface WeComCallbackHandlerConfig {
  token: string;
  encodingAesKey: string;
  corpId: string;
  hostId: string;
  hostPublicKey: string;
  stateFilePath: string;
  localClient: Pick<LoopbackSynodxClient, 'executeRpc'>;
  bindings: readonly WeComUserIdBinding[];
  expectedAgentId?: number;
  expectedProjectId?: string;
  callbackDeadlineMs?: number;
  maxSkewSec?: number;
  /** Wall-clock source for WeCom CreateTime skew validation. */
  nowMs?: () => number;
  /** Monotonic elapsed clock for receipt-relative deadline accounting. */
  monotonicNowMs?: () => number;
  readAuthoritativeState?: ReadAuthStateFn;
}

type AuthorizedCallback = Extract<WeComCardCallbackResult, { ok: true }>;

interface AttemptSettlement {
  readonly settled: boolean;
  commit(outcome: WeComCachedHttpOutcome): boolean;
  abort(): boolean;
}

const SUCCESS_OUTCOME: WeComCachedHttpOutcome = {
  status: 200,
  contentType: TEXT_CONTENT_TYPE,
  body: 'success',
};

const FORBIDDEN_OUTCOME: WeComCachedHttpOutcome = {
  status: 403,
  contentType: TEXT_CONTENT_TYPE,
  body: 'forbidden',
};

function reply(callbackId: string, status: number, body: string): WeComCallbackResFrame {
  return {
    type: 'wecom_callback_res',
    callback_id: callbackId,
    status,
    content_type: TEXT_CONTENT_TYPE,
    body,
  };
}

function fromOutcome(callbackId: string, outcome: WeComCachedHttpOutcome): WeComCallbackResFrame {
  return {
    type: 'wecom_callback_res',
    callback_id: callbackId,
    status: outcome.status,
    content_type: outcome.contentType,
    body: outcome.body,
  };
}

function isRetryableRpcStatus(status: number): boolean {
  return status === 401 || status === 408 || status === 429 || status >= 500;
}

/** Relay-facing WeCom callback handler with strict owner RBAC and exactly-once dedupe. */
export class WeComCallbackHandler {
  private readonly config: WeComCallbackHandlerConfig;
  private readonly nowMs: () => number;
  private readonly monotonicNowMs: () => number;
  private readonly callbackDeadlineMs: number;
  private readonly deduper = new BoundedEventDeduper<WeComCachedHttpOutcome>();

  constructor(config: WeComCallbackHandlerConfig) {
    this.config = config;
    this.nowMs = config.nowMs ?? (() => Date.now());
    this.monotonicNowMs = config.monotonicNowMs ?? (() => performance.now());
    this.callbackDeadlineMs = config.callbackDeadlineMs ?? 2200;
  }

  async handleRequest(req: WeComCallbackReqFrame): Promise<WeComCallbackResFrame> {
    const receivedAtMonoMs = this.monotonicNowMs();
    if (!Number.isSafeInteger(req.remaining_ms) || req.remaining_ms < 1) {
      return reply(req.callback_id, 503, 'retry_later');
    }
    const deadlineMonoMs = receivedAtMonoMs + Math.min(this.callbackDeadlineMs, req.remaining_ms);
    if (req.method === 'GET') return this.handleGetChallenge(req);
    if (req.method !== 'POST') return reply(req.callback_id, 405, 'method_not_allowed');
    return this.handlePost(req, deadlineMonoMs);
  }

  private handleGetChallenge(req: WeComCallbackReqFrame): WeComCallbackResFrame {
    const challenge = verifyWeComUrlChallenge({
      token: this.config.token,
      encodingAesKey: this.config.encodingAesKey,
      corpId: this.config.corpId,
      msgSignature: req.query?.msg_signature ?? '',
      timestamp: req.query?.timestamp ?? '',
      nonce: req.query?.nonce ?? '',
      echostr: req.query?.echostr ?? '',
    });
    if (!challenge.ok) return reply(req.callback_id, 403, 'forbidden');
    return {
      type: 'wecom_callback_res',
      callback_id: req.callback_id,
      status: 200,
      content_type: TEXT_CONTENT_TYPE,
      body: challenge.echostr,
    };
  }

  private parseCallback(req: WeComCallbackReqFrame): AuthorizedCallback | null {
    let outer: Record<string, string>;
    try {
      outer = extractWeComXmlFields(req.raw_body ?? '');
    } catch {
      return null;
    }
    const encrypted = outer.Encrypt;
    if (!encrypted) return null;
    const decrypted = verifyAndDecryptWeComMessage({
      token: this.config.token,
      encodingAesKey: this.config.encodingAesKey,
      corpId: this.config.corpId,
      msgSignature: req.query?.msg_signature ?? '',
      timestamp: req.query?.timestamp ?? '',
      nonce: req.query?.nonce ?? '',
      encrypted,
    });
    if (!decrypted.ok) return null;
    const parsed = parseWeComCardCallback(decrypted.plaintext, this.config.bindings, {
      expectedAgentId: this.config.expectedAgentId,
      expectedHostId: this.config.hostId,
      expectedProjectId: this.config.expectedProjectId,
      nowSec: Math.floor(this.nowMs() / 1000),
      maxSkewSec: this.config.maxSkewSec,
    });
    return parsed.ok ? parsed : null;
  }

  private async handlePost(
    req: WeComCallbackReqFrame,
    deadlineMonoMs: number,
  ): Promise<WeComCallbackResFrame> {
    const parsed = this.parseCallback(req);
    if (!parsed) return reply(req.callback_id, 403, 'forbidden');
    if (deadlineMonoMs - this.monotonicNowMs() <= 0) return reply(req.callback_id, 503, 'retry_later');
    const began = this.deduper.begin(parsed.eventId, this.monotonicNowMs());
    if (began.status === 'committed') return fromOutcome(req.callback_id, began.outcome);
    if (began.status !== 'acquired') return reply(req.callback_id, 503, 'retry_later');
    return this.executeAuthorized(req, parsed, began.attemptId, deadlineMonoMs);
  }

  private beginSettlement(eventId: string, attemptId: number): AttemptSettlement {
    let settled = false;
    return {
      get settled() { return settled; },
      commit: (outcome) => {
        const committed = this.deduper.commit(eventId, outcome, attemptId, this.monotonicNowMs());
        if (committed) settled = true;
        return committed;
      },
      abort: () => {
        settled = true;
        return this.deduper.abort(eventId, attemptId, this.monotonicNowMs());
      },
    };
  }

  private async executeAuthorized(
    req: WeComCallbackReqFrame,
    parsed: AuthorizedCallback,
    attemptId: number,
    deadlineMonoMs: number,
  ): Promise<WeComCallbackResFrame> {
    const settlement = this.beginSettlement(parsed.eventId, attemptId);
    const remainingForAuthMs = deadlineMonoMs - this.monotonicNowMs();
    if (remainingForAuthMs <= 0) {
      settlement.abort();
      return reply(req.callback_id, 503, 'retry_later');
    }
    let expired = false;
    let authTimer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<null>((resolve) => {
      authTimer = setTimeout(() => {
        expired = true;
        resolve(null);
      }, remainingForAuthMs);
    });
    try {
      const authPromise = this.config.readAuthoritativeState
        ? this.config.readAuthoritativeState()
        : readAuthoritativeHostState(
          this.config.stateFilePath,
          this.config.hostId,
          this.config.hostPublicKey,
        );
      void authPromise.catch(() => undefined);
      const auth = await Promise.race([authPromise, deadline]);
      if (expired || auth === null || !auth.ok || deadlineMonoMs - this.monotonicNowMs() <= 0) {
        settlement.abort();
        return reply(req.callback_id, 503, 'retry_later');
      }
      const dev = auth.state.devices[parsed.actorDeviceId];
      if (!dev || dev.revoked || dev.role !== 'owner') {
        if (!settlement.commit(FORBIDDEN_OUTCOME)) {
          settlement.abort();
          return reply(req.callback_id, 503, 'retry_later');
        }
        return fromOutcome(req.callback_id, FORBIDDEN_OUTCOME);
      }
      return await this.executeIntentRpc(req, parsed, dev.deviceToken, deadlineMonoMs, settlement);
    } catch {
      settlement.abort();
      return reply(req.callback_id, 503, 'retry_later');
    } finally {
      if (authTimer !== undefined) clearTimeout(authTimer);
      if (!settlement.settled) settlement.abort();
    }
  }

  private async executeIntentRpc(
    req: WeComCallbackReqFrame,
    parsed: AuthorizedCallback,
    deviceToken: string,
    deadlineMonoMs: number,
    settlement: AttemptSettlement,
  ): Promise<WeComCallbackResFrame> {
    const rpcReq: RpcRequestEnvelope = {
      schema: RPC_SCHEMA,
      kind: 'req',
      req_id: `wecom-${parsed.eventId}`,
      method: 'POST',
      path: '/api/v1/intents',
      query: { project: parsed.projectId },
      body: {
        intent_type: 'resolve_help_request',
        idempotency_key: `wecom:${parsed.actorDeviceId}:${parsed.eventId}`,
        expected_revision: parsed.expectedRevision,
        payload: {
          help_id: parsed.targetId,
          decision: parsed.decision,
          note: parsed.note,
        },
      },
    };
    // Final pre-dispatch deadline check on the monotonic clock: never call executeRpc past deadline.
    if (deadlineMonoMs - this.monotonicNowMs() <= 0) {
      settlement.abort();
      return reply(req.callback_id, 503, 'retry_later');
    }
    const controller = new AbortController();
    // Sample the timer delay right before scheduling so AbortController prep never extends the deadline.
    const timerDelayMs = deadlineMonoMs - this.monotonicNowMs();
    if (timerDelayMs <= 0) {
      settlement.abort();
      return reply(req.callback_id, 503, 'retry_later');
    }
    let expired = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let resolveDeadline: ((value: null) => void) | undefined;
    const armTimer = (delayMs: number): void => {
      if (timer !== undefined) clearTimeout(timer);
      timer = setTimeout(() => {
        expired = true;
        controller.abort();
        resolveDeadline?.(null);
      }, delayMs);
    };
    const deadline = new Promise<null>((resolve) => {
      resolveDeadline = resolve;
      armTimer(timerDelayMs);
    });
    // Re-observe immediately before dispatch: any scheduling delay must not extend deadlineMonoMs.
    const remainingBeforeDispatch = deadlineMonoMs - this.monotonicNowMs();
    if (remainingBeforeDispatch <= 0) {
      clearTimeout(timer);
      settlement.abort();
      return reply(req.callback_id, 503, 'retry_later');
    }
    if (remainingBeforeDispatch < timerDelayMs) armTimer(remainingBeforeDispatch);
    try {
      const rpcPromise = this.config.localClient.executeRpc(rpcReq, deviceToken, {
        signal: controller.signal,
      }).catch(() => null);
      const res = await Promise.race([rpcPromise, deadline]);
      if (expired || !res || res.kind !== 'res' || !Number.isSafeInteger(res.status)) {
        settlement.abort();
        return reply(req.callback_id, 503, 'retry_later');
      }
      if (deadlineMonoMs - this.monotonicNowMs() <= 0) {
        settlement.abort();
        return reply(req.callback_id, 503, 'retry_later');
      }
      const terminal = res.status >= 200 && res.status < 300
        || (res.status >= 400 && res.status < 500 && !isRetryableRpcStatus(res.status));
      if (!terminal) {
        settlement.abort();
        return reply(req.callback_id, 503, 'retry_later');
      }
      if (!settlement.commit(SUCCESS_OUTCOME)) {
        settlement.abort();
        return reply(req.callback_id, 500, 'commit_failed');
      }
      return fromOutcome(req.callback_id, SUCCESS_OUTCOME);
    } finally {
      clearTimeout(timer);
    }
  }
}
