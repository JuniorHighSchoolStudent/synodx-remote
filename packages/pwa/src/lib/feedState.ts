import type { MobileApprovalItem } from '@synodx/protocol';

export type ConnectionPhase = 'connecting' | 'connected' | 'disconnected' | 'revoked';

export type ConnectionStatus = { connected: boolean; hostOnline: boolean; note?: string; phase?: ConnectionPhase };

export type AutoRefreshDecision = { shouldRefresh: boolean; nextAlreadyRefreshed: boolean };

export function evaluateAutoRefresh(
  prev: ConnectionStatus | null,
  next: ConnectionStatus,
  alreadyRefreshed: boolean,
): AutoRefreshDecision {
  const online = next.connected && next.hostOnline;
  if (!online) return { shouldRefresh: false, nextAlreadyRefreshed: false };
  if (alreadyRefreshed) return { shouldRefresh: false, nextAlreadyRefreshed: true };
  return { shouldRefresh: true, nextAlreadyRefreshed: true };
}

export interface AutoRefreshTracker {
  onStatus(next: ConnectionStatus): boolean;
  reset(): void;
}

export function createAutoRefreshTracker(): AutoRefreshTracker {
  let prev: ConnectionStatus | null = null;
  let alreadyRefreshed = false;
  return {
    onStatus(next: ConnectionStatus): boolean {
      const decision = evaluateAutoRefresh(prev, next, alreadyRefreshed);
      prev = next;
      alreadyRefreshed = decision.nextAlreadyRefreshed;
      return decision.shouldRefresh;
    },
    reset(): void {
      prev = null;
      alreadyRefreshed = false;
    },
  };
}

export interface ProfileGenerationGuard {
  current(): number;
  advance(): number;
  isCurrent(gen: number): boolean;
}

export function createProfileGenerationGuard(): ProfileGenerationGuard {
  let generation = 0;
  return {
    current: () => generation,
    advance: () => {
      generation += 1;
      return generation;
    },
    isCurrent: (gen: number) => gen === generation,
  };
}

export async function runGuardedFeedRefresh<T>(
  guard: ProfileGenerationGuard,
  gen: number,
  requestFn: () => Promise<{ status: number; body: T }>,
  onApply: (body: T) => void,
  onError?: (err: unknown) => void,
): Promise<boolean> {
  try {
    const res = await requestFn();
    if (guard.isCurrent(gen) && res.status === 200 && res.body) {
      onApply(res.body);
      return true;
    }
    return false;
  } catch (err) {
    if (guard.isCurrent(gen) && onError) onError(err);
    return false;
  }
}

export type ApprovalRequest = {
  method: 'POST';
  path: '/api/v1/intents';
  body: {
    intent_type: 'resolve_help_request';
    idempotency_key: string;
    expected_revision: number;
    payload: { help_id: string; decision: 'approve' | 'reject'; note: string };
  };
};

export function buildApprovalRequest(
  item: MobileApprovalItem,
  decision: 'approve' | 'reject',
  fallbackRevision: number,
  idempotencyKey: string,
): ApprovalRequest | null {
  if (item.kind !== 'help_request') return null;
  const helpId = item.id.trim();
  if (!helpId) return null;
  return {
    method: 'POST' as const,
    path: '/api/v1/intents',
    body: {
      intent_type: 'resolve_help_request',
      idempotency_key: idempotencyKey,
      expected_revision: item.expected_revision ?? fallbackRevision,
      payload: {
        help_id: helpId,
        decision,
        note: decision === 'approve' ? '移动端批准' : '移动端打回',
      },
    },
  };
}
