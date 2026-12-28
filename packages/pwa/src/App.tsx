import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  parsePairingInput,
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  type AccessUpdatedEventPayload,
  type DeviceRole,
  type ExportedX25519KeyPair,
  type MobileApprovalItem,
  type MobileFeedSnapshot,
  type RemoteSessionInfoResponse,
  type RemoteTicketRenewResponse,
} from '@synodx/protocol';
import { VoiceBar } from './components/VoiceBar.js';
import {
  bindProfileToDeviceKeys,
  buildDefaultProfileForKeys,
  createDefaultProfile,
  DEVICE_KEYPAIR_STORAGE_KEY,
  DeviceIdentityStorageError,
  executeResetDeviceKeys,
  isHostBookClearPending,
  loadOrCreateDeviceKeyPair,
  markHostBookClearComplete,
  prepareProfileForSave,
  readPersistedDeviceKeyPair,
  reconcileProfileWithDeviceKeys,
  type StorageLike,
} from './lib/keyStore.js';
import {
  deriveHostEntryId,
  getActiveHostProfile,
  HOST_BOOK_SCHEMA,
  HOST_BOOK_STORAGE_KEY,
  HostBookStorageError,
  clearHostProfileBookLocked,
  importPairingBundleWithContinuity,
  loadHostProfileBook,
  mergeRenewedTicketLocked,
  removeHostProfileLocked,
  switchActiveHostLocked,
  transportIdentityOf,
  upsertHostProfileLocked,
  type HostProfileBook,
  type ImportPairingContinuityResult,
  type SavedHostEntry,
} from './lib/hostProfiles.js';
import {
  parseDeepLinkHash,
  resolveDeepLinkForHostBook,
  type ResolvedDeepLink,
} from './lib/deepLink.js';
import {
  consumePairingHash,
  type ConsumePairingHashResult,
} from './lib/pairingImport.js';
import {
  buildApprovalRequest,
  computeEffectiveVisibleProjects,
  createAutoRefreshTracker,
  createProfileGenerationGuard,
  extractVisibleProjectIds,
  isAccessUpdatedEvent,
  runGuardedFeedRefresh,
  selectRestrictedActiveProject,
  type ConnectionStatus,
  type ProfileGenerationGuard,
} from './lib/feedState.js';
import {
  createApprovalSubmissionTracker,
  createRefreshGenerationGuard,
  deriveWriteFreezeState,
  effectiveItemRevision,
  isStructurallyValidFeed,
  submissionKey,
  type ApprovalSubmissionSnapshot,
  type ApprovalSubmissionTracker,
  type RefreshGenerationGuard,
  type RefreshGenerationToken,
  type WriteFreezeState,
} from './lib/offlineState.js';
import {
  clearWebPushOwnerIfMatching,
  disableWebPushForProfile,
  enableWebPushForProfile,
  getExistingSubscription,
  readWebPushOwner,
  reconcileWebPushOwnerOnLoad,
  safeUnsubscribe,
  type EnableWebPushResult,
  type PushRegistrationLike,
  type PushSubscriptionLike,
  type WebPushOwnerRecord,
} from './lib/webpushClient.js';
import {
  DirectHttpTransport,
  E2eeWssTransport,
  type ConnectionProfile,
  type LockManagerLike,
  type RemoteTransport,
} from './lib/transport.js';
import {
  createTabLeadershipController,
  leaderLockNameForProfile,
  resolveNavigatorWebLocks,
  type TabLeadershipController,
  type TabLeadershipState,
  type WebLockManagerLike,
} from './lib/tabLeadership.js';
import {
  accessFenceKey,
  createAccessFenceCoordinator,
  isTerminalAccessFence,
  type AccessFenceCoordinator,
  type AccessFenceEntry,
  type BroadcastChannelFactory,
} from './lib/accessFence.js';
import {
  createTicketRenewalScheduler,
  type TicketRenewalScheduler,
  type TicketRenewAttemptResult,
} from './lib/ticketRenewal.js';

export type Tab = 'feed' | 'approvals' | 'connect';

export type AmbiguousDeepLink = Extract<ResolvedDeepLink, { kind: 'ambiguous_host' }> & {
  explicitHostId?: string;
};

export interface WindowStorageEventLike {
  type: string;
  key?: string | null;
}

export interface WindowLike {
  location?: {
    hash?: string;
    pathname?: string;
    search?: string;
    protocol?: string;
    host?: string;
    origin?: string;
  };
  history?: { replaceState?: (data: unknown, title: string, url?: string) => void };
  navigator?: { onLine?: boolean; locks?: unknown };
  document?: {
    visibilityState?: string;
    addEventListener?: (type: string, listener: (event: WindowStorageEventLike) => void) => void;
    removeEventListener?: (type: string, listener: (event: WindowStorageEventLike) => void) => void;
  };
  addEventListener?: (type: string, listener: (event: WindowStorageEventLike) => void) => void;
  removeEventListener?: (type: string, listener: (event: WindowStorageEventLike) => void) => void;
}

export interface ServiceWorkerMessageEventLike {
  data?: unknown;
  source?: unknown;
  origin?: string;
}

export interface ServiceWorkerMessageTargetLike {
  controller?: unknown;
  ready?: unknown;
  getRegistration?: () => Promise<{ active?: unknown } | null | undefined>;
  addEventListener?: (type: 'message', listener: (event: ServiceWorkerMessageEventLike) => void) => void;
  removeEventListener?: (type: 'message', listener: (event: ServiceWorkerMessageEventLike) => void) => void;
}

export interface DecisionAuthState {
  blocked: boolean;
  generation: number;
  feedGeneration: number | null;
  liveFeedNonce: number | null;
  entryId: string | null;
  hostId: string | null;
  projectId: string | null;
}

const BLOCKED_DECISION_AUTH: DecisionAuthState = {
  blocked: true,
  generation: -1,
  feedGeneration: null,
  liveFeedNonce: null,
  entryId: null,
  hostId: null,
  projectId: null,
};

export interface PendingNav {
  epoch: number;
  hostId?: string;
  projectId?: string | null;
}

export interface DisambiguatedChoice {
  hash: string;
  entryId: string;
  hostId: string;
  projectId: string | null;
}

export interface PendingIdentityReset {
  epoch: number;
  retiredPublicKey: string | null;
  reloadDone: boolean;
}

export interface NavTarget {
  hostId?: string;
  entryId?: string | null;
  projectId?: string | null;
}

export interface AppMutationGuard {
  identityEpochRef: React.RefObject<number>;
  navigationEpochRef: React.RefObject<number>;
  identityResetBarrierRef: React.RefObject<boolean>;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  pendingNavRef: React.RefObject<PendingNav | null>;
  missingHostIdRef: React.RefObject<string | null>;
  ambiguousDeepLinkRef: React.RefObject<AmbiguousDeepLink | null>;
  localActiveEntryIdRef: React.RefObject<string | null>;
  deviceKeysRef: React.RefObject<ExportedX25519KeyPair | null>;
  liveFeedRef: React.RefObject<BoundFeedState | null>;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  setBlocked: (blocked: boolean) => void;
  invalidateLiveFeedForNav: (target?: NavTarget) => void;
  beginPendingNav: (target?: NavTarget) => number;
  completePendingNav: (epoch: number) => void;
  syncDerivedDecisionBlock: () => void;
}

interface GuardedWriterStart {
  startIdentityEpoch: number;
  navEpoch: number;
}

function beginGuardedWriter(
  guard?: AppMutationGuard,
  options: { incrementNav?: boolean; block?: boolean } = {},
): GuardedWriterStart {
  if (!guard) return { startIdentityEpoch: 0, navEpoch: 0 };
  const startIdentityEpoch = guard.identityEpochRef.current;
  const navEpoch = options.incrementNav === false
    ? guard.navigationEpochRef.current
    : guard.navigationEpochRef.current + 1;
  if (options.incrementNav !== false) guard.navigationEpochRef.current = navEpoch;
  if (options.block !== false) guard.setBlocked(true);
  return { startIdentityEpoch, navEpoch };
}

function makeShouldCommit(
  guard: AppMutationGuard | undefined,
  startIdentityEpoch: number,
  navEpoch: number,
): (() => boolean) | undefined {
  if (!guard) return undefined;
  return () => !guard.identityResetBarrierRef.current
    && guard.identityEpochRef.current === startIdentityEpoch
    && guard.navigationEpochRef.current === navEpoch;
}

function isMutationStale(
  guard: AppMutationGuard | undefined,
  startIdentityEpoch: number,
  navEpoch: number,
): boolean {
  if (!guard) return false;
  return guard.identityResetBarrierRef.current
    || guard.identityEpochRef.current !== startIdentityEpoch
    || guard.navigationEpochRef.current !== navEpoch;
}

function restoreFailedWriterBlock(guard: AppMutationGuard | undefined): void {
  // Never unblock ad-hoc: the single derived predicate owns decisionAuthRef.blocked.
  guard?.syncDerivedDecisionBlock();
}

function emptyInvalidatedBook(): HostProfileBook {
  return { schema: HOST_BOOK_SCHEMA, revision: -1, activeId: null, hosts: [] };
}

function routeAgreesWithLocalScope(
  hash: string,
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
): boolean {
  const route = parseDeepLinkHash(hash);
  if (!route) return true;
  if (route.hostId !== undefined && route.hostId !== profile?.hostId) return false;
  if (route.projectId !== undefined && route.projectId !== activeProjectId) return false;
  if (route.projectId === undefined && activeProjectId !== null && route.hostId !== undefined) return false;
  return true;
}

function sameConnectionProfile(a: ConnectionProfile | null, b: ConnectionProfile | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return a.mode === b.mode
    && a.hostId === b.hostId
    && a.deviceId === b.deviceId
    && a.relayWsUrl === b.relayWsUrl
    && a.relayTicket === b.relayTicket
    && a.hostPublicKey === b.hostPublicKey
    && a.clientPrivateKeyPkcs8 === b.clientPrivateKeyPkcs8
    && (a.clientPublicKey ?? null) === (b.clientPublicKey ?? null)
    && (a.keyEpoch ?? null) === (b.keyEpoch ?? null)
    && a.directBaseUrl === b.directBaseUrl
    && a.directToken === b.directToken;
}

export function isDeliberateDisambiguation(
  choice: DisambiguatedChoice | null | undefined,
  rawHash: string,
  localEntryId: string | null,
  activeProjectId: string | null,
  candidates: SavedHostEntry[],
): boolean {
  if (!choice || choice.hash !== rawHash || choice.entryId !== localEntryId) return false;
  const route = parseDeepLinkHash(rawHash);
  if (!route) return false;
  const selectedCandidate = candidates.find((entry) => entry.id === localEntryId);
  if (!selectedCandidate || choice.hostId !== selectedCandidate.profile.hostId) return false;
  if (route.hostId && choice.hostId !== route.hostId) return false;
  return (route.projectId ?? null) === choice.projectId
    && (route.projectId ?? null) === activeProjectId;
}

function disambiguatedCandidateMatches(
  choice: DisambiguatedChoice | null,
  rawHash: string,
  book: HostProfileBook,
  localEntryId: string | null,
  activeProjectId: string | null,
): boolean {
  const parsed = parseDeepLinkHash(rawHash);
  if (!parsed) return false;
  const candidates = parsed.hostId
    ? book.hosts.filter((entry) => entry.profile.hostId === parsed.hostId)
    : parsed.tab !== 'connect' && book.hosts.length > 1 ? book.hosts : [];
  return candidates.length > 1
    && isDeliberateDisambiguation(choice, rawHash, localEntryId, activeProjectId, candidates);
}

export function doesSelectionAgreeWithCurrentRoute(
  rawHash: string,
  book: HostProfileBook,
  localEntryId: string | null,
  activeProjectId: string | null,
  missingHostId: string | null,
  ambiguousDeepLink: AmbiguousDeepLink | null,
  disambiguatedChoice?: DisambiguatedChoice | null,
): boolean {
  if (missingHostId !== null || ambiguousDeepLink !== null || !localEntryId) return false;
  if (!book.hosts.some((entry) => entry.id === localEntryId)) return false;
  const route = parseDeepLinkHash(rawHash);
  if (!route) return true;
  if (route.hostId) {
    const matches = book.hosts.filter((entry) => entry.profile.hostId === route.hostId);
    if (matches.length > 1) {
      const selectedCandidate = matches.find((entry) => entry.id === localEntryId);
      return selectedCandidate !== undefined
        && isDeliberateDisambiguation(disambiguatedChoice, rawHash, localEntryId, activeProjectId, matches);
    }
    return matches.length === 1
      && matches[0]!.id === localEntryId
      && (route.projectId ?? null) === activeProjectId;
  }
  if (route.tab !== 'connect' && book.hosts.length > 1) {
    return isDeliberateDisambiguation(disambiguatedChoice, rawHash, localEntryId, activeProjectId, book.hosts)
      || book.activeId === localEntryId;
  }
  return true;
}

const MISSING_HOST_NOTICE = '目标主机已移除，请重新选择或配对';

const INITIAL_CONN_STATE: ConnectionStatus = { connected: false, hostOnline: false, note: '未配对' };

function resolveWindowTarget(explicit?: WindowLike): WindowLike | undefined {
  if (explicit) return explicit;
  return typeof globalThis.window !== 'undefined'
    ? (globalThis.window as unknown as WindowLike)
    : undefined;
}

function readBrowserOnline(windowTarget?: WindowLike): boolean {
  const nav = windowTarget?.navigator ?? (typeof navigator !== 'undefined' ? navigator : null);
  return typeof nav?.onLine === 'boolean' ? nav.onLine : true;
}

function resolveServiceWorkerTarget(
  explicit?: ServiceWorkerMessageTargetLike | null,
): ServiceWorkerMessageTargetLike | null {
  if (explicit !== undefined) return explicit;
  const nav = typeof navigator !== 'undefined' ? navigator : null;
  return (nav?.serviceWorker as unknown as ServiceWorkerMessageTargetLike | undefined) ?? null;
}

function isPushRegistrationLike(value: unknown): value is PushRegistrationLike {
  return Boolean(value && typeof value === 'object' && 'pushManager' in value
    && (value as PushRegistrationLike).pushManager);
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return Boolean(value && (typeof value === 'object' || typeof value === 'function')
    && typeof (value as PromiseLike<unknown>).then === 'function');
}

function useResolvedPushRegistration(
  explicit: PushRegistrationLike | null | undefined,
  swTarget: ServiceWorkerMessageTargetLike | null,
): { registration: PushRegistrationLike | null; readySettled: boolean } {
  const [resolved, setResolved] = useState<{ registration: PushRegistrationLike | null; readySettled: boolean }>({
    registration: null, readySettled: false,
  });
  const navReady = (globalThis as unknown as {
    navigator?: { serviceWorker?: { ready?: unknown } };
  }).navigator?.serviceWorker?.ready;
  const ready = swTarget?.ready ?? navReady;
  useEffect(() => {
    if (explicit !== undefined) return;
    let cancelled = false;
    if (!isThenable(ready)) {
      setResolved({ registration: null, readySettled: true });
      return;
    }
    void Promise.resolve(ready).then((value) => {
      if (!cancelled) setResolved({
        registration: isPushRegistrationLike(value) ? value : null, readySettled: true,
      });
    }).catch(() => {
      if (!cancelled) setResolved({ registration: null, readySettled: true });
    });
    return () => { cancelled = true; };
  }, [explicit, ready]);
  return explicit !== undefined
    ? { registration: explicit, readySettled: true }
    : resolved;
}

function useWebPushOpQueue() {
  const reconcileSeqRef = useRef(0);
  const tailRef = useRef<Promise<unknown>>(Promise.resolve());
  const enqueueWebPushOp = useCallback(<T,>(op: (seq: number) => Promise<T>): Promise<T | undefined> => {
    const run = tailRef.current.then(() => op(reconcileSeqRef.current));
    tailRef.current = run.then(() => undefined, () => undefined);
    return run;
  }, []);
  const coalesceReconcile = useCallback(<T,>(op: (seq: number) => Promise<T>): Promise<T | undefined> => {
    const seq = ++reconcileSeqRef.current;
    const run = tailRef.current.then(() => (seq === reconcileSeqRef.current ? op(seq) : undefined));
    tailRef.current = run.then(() => undefined, () => undefined);
    return run;
  }, []);
  return { reconcileSeqRef, enqueueWebPushOp, coalesceReconcile };
}

type WebPushOpQueue = ReturnType<typeof useWebPushOpQueue>;

function useWebPushRuntime(
  explicitRegistration: PushRegistrationLike | null | undefined,
  serviceWorkerTarget: ServiceWorkerMessageTargetLike | null | undefined,
  storage?: StorageLike,
) {
  const swTarget = resolveServiceWorkerTarget(serviceWorkerTarget);
  const pushRegistrationState = useResolvedPushRegistration(explicitRegistration, swTarget);
  const queue = useWebPushOpQueue();
  const [webPushOwner, setWebPushOwner] = useState<WebPushOwnerRecord | null>(() => readWebPushOwner(storage));
  const [webPushBusy, setWebPushBusy] = useState<boolean>(!pushRegistrationState.readySettled);
  const pendingRemovalCleanupsRef = useRef<PendingRemovalCleanup[]>([]);
  const syncWebPushOwner = useCallback(() => {
    setWebPushOwner(readWebPushOwner(storage));
  }, [storage]);
  return {
    swTarget, pushRegistrationState, queue, webPushOwner, webPushBusy, setWebPushBusy,
    pendingRemovalCleanupsRef, syncWebPushOwner,
  };
}

function isValidSwNavData(data: unknown): data is { fragment: string } {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  const rec = data as Record<string, unknown>;
  return rec.schema === 'synodx-sw-nav/1'
    && rec.type === 'synodx_navigate'
    && typeof rec.fragment === 'string';
}

async function isAuthorizedSwSender(
  event: ServiceWorkerMessageEventLike,
  swTarget: ServiceWorkerMessageTargetLike,
  windowTarget?: WindowLike,
): Promise<boolean> {
  if (typeof event.origin === 'string' && event.origin.length > 0
    && event.origin !== windowTarget?.location?.origin) return false;
  if (!event.source) return false;
  if (swTarget.controller && event.source === swTarget.controller) return true;
  if (typeof swTarget.getRegistration !== 'function') return false;
  try {
    const reg = await swTarget.getRegistration();
    return Boolean(reg?.active && event.source === reg.active);
  } catch {
    return false;
  }
}

function decisionDisabledByTracker(
  tracker: ApprovalSubmissionTracker,
  args: {
    entryId: string | null;
    projectId: string;
    feed?: MobileFeedSnapshot | null;
    item: MobileApprovalItem;
    decision: 'approve' | 'reject';
  },
): boolean {
  if (!args.entryId) return false;
  const snapshot = tracker.getState(submissionKey({
    entryId: args.entryId,
    projectId: args.projectId,
    itemId: args.item.id,
    kind: args.item.kind,
  }));
  if (snapshot.state === 'idle') return false;
  if (snapshot.state === 'retry_eligible_same_decision') {
    if (args.feed && effectiveItemRevision(args.item, args.feed) !== snapshot.submittedRevision) return true;
    return snapshot.decision !== args.decision;
  }
  return true;
}

function hashForWindow(target: WindowLike | undefined): string {
  return typeof target?.location?.hash === 'string' ? target.location.hash : '';
}

export interface FreezeCoordinator {
  isBrowserOnline: boolean;
  isBrowserOnlineRef: React.RefObject<boolean>;
  setBrowserOnline: (online: boolean) => void;
  feedIsStale: boolean;
  feedIsStaleRef: React.RefObject<boolean>;
  setFeedIsStale: (stale: boolean) => void;
  refreshGenRef: React.RefObject<RefreshGenerationGuard>;
  approvalTrackerRef: React.RefObject<ApprovalSubmissionTracker>;
  writeFreezeRef: React.RefObject<WriteFreezeState>;
  primaryAuthBlockedRef: React.RefObject<boolean>;
  bumpTracker: () => void;
  onProfileScopeChange: () => void;
  onConnFreezeChange: () => void;
}

function useFreezeCoordinator(windowTarget?: WindowLike): FreezeCoordinator {
  const [isBrowserOnline, setBrowserOnlineState] = useState(() => readBrowserOnline(windowTarget));
  const isBrowserOnlineRef = useRef(isBrowserOnline);
  isBrowserOnlineRef.current = isBrowserOnline;
  const [feedIsStale, setFeedIsStaleState] = useState(false);
  const feedIsStaleRef = useRef(false);
  const refreshGenRef = useRef(createRefreshGenerationGuard());
  const approvalTrackerRef = useRef(createApprovalSubmissionTracker());
  const writeFreezeRef = useRef<WriteFreezeState>({
    frozen: true, stale: false, reason: 'no_profile', banner: null,
  });
  const primaryAuthBlockedRef = useRef(false);
  const [, setTrackerVersion] = useState(0);
  const setBrowserOnline = (online: boolean) => {
    isBrowserOnlineRef.current = online;
    setBrowserOnlineState((prev) => (prev === online ? prev : online));
  };
  const setFeedIsStale = (stale: boolean) => {
    feedIsStaleRef.current = stale;
    setFeedIsStaleState((prev) => (prev === stale ? prev : stale));
  };
  const bumpTracker = () => setTrackerVersion((v) => v + 1);
  const onProfileScopeChange = () => {
    refreshGenRef.current.advanceProfile();
    approvalTrackerRef.current.resetAll();
    setFeedIsStale(true);
    bumpTracker();
  };
  const onConnFreezeChange = () => {
    refreshGenRef.current.advanceConn();
    setFeedIsStale(true);
  };
  return {
    isBrowserOnline, isBrowserOnlineRef, setBrowserOnline,
    feedIsStale, feedIsStaleRef, setFeedIsStale,
    refreshGenRef, approvalTrackerRef, writeFreezeRef, primaryAuthBlockedRef, bumpTracker,
    onProfileScopeChange, onConnFreezeChange,
  };
}

export function projectQueryFor(projectId: string | null): { query: { project: string } } | undefined {
  return projectId ? { query: { project: projectId } } : undefined;
}

export function canSubmitDecisionForProject(
  activeProjectId: string | null,
  feed: Pick<MobileFeedSnapshot, 'project_id'> | null,
): boolean;
export function canSubmitDecisionForProject(
  feed: Pick<MobileFeedSnapshot, 'project_id'> | null,
  activeProjectId: string | null,
): boolean;
export function canSubmitDecisionForProject(
  first: string | null | Pick<MobileFeedSnapshot, 'project_id'>,
  second: string | null | Pick<MobileFeedSnapshot, 'project_id'>,
): boolean {
  let activeProjectId: string | null;
  let feedArg: Pick<MobileFeedSnapshot, 'project_id'> | null;
  if (first !== null && typeof first === 'object') {
    activeProjectId = second as string | null;
    feedArg = first;
  } else if (second !== null && typeof second === 'object') {
    activeProjectId = first as string | null;
    feedArg = second;
  } else if (typeof second === 'string') {
    activeProjectId = second;
    feedArg = null;
  } else {
    activeProjectId = first as string | null;
    feedArg = null;
  }
  if (activeProjectId === null) return true;
  return feedArg !== null && feedArg.project_id === activeProjectId;
}

export function decisionRequestOptions(
  activeProjectId: string | null,
  body: Record<string, unknown>,
): { query: { project: string } | undefined; body: Record<string, unknown> } {
  return { query: projectQueryFor(activeProjectId)?.query, body };
}

export type FeedProvenanceResult =
  | { ok: true }
  | { ok: false; reason: 'missing_feed' | 'host_mismatch' | 'project_mismatch' };

export function validateFeedProvenance(
  feed: MobileFeedSnapshot | null,
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
): FeedProvenanceResult {
  if (!feed || !profile) return { ok: false, reason: 'missing_feed' };
  if (feed.host_id !== profile.hostId) return { ok: false, reason: 'host_mismatch' };
  if (activeProjectId !== null && feed.project_id !== activeProjectId) return { ok: false, reason: 'project_mismatch' };
  return { ok: true };
}

export type ApprovalDecisionBlockReason = 'ambiguous_host' | 'missing_feed' | 'host_mismatch' | 'project_mismatch';

export function canSubmitApprovalDecision(args: {
  ambiguousDeepLink: AmbiguousDeepLink | null;
  feed: MobileFeedSnapshot | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
}): { ok: true } | { ok: false; reason: ApprovalDecisionBlockReason } {
  if (args.ambiguousDeepLink) return { ok: false, reason: 'ambiguous_host' };
  const provenance = validateFeedProvenance(args.feed, args.profile, args.activeProjectId);
  return provenance.ok ? { ok: true } : { ok: false, reason: provenance.reason };
}

function noticeForDecisionBlock(reason: ApprovalDecisionBlockReason): string {
  if (reason === 'ambiguous_host') return '请先选择目标主机后再审批';
  if (reason === 'missing_feed') return '当前无有效进度，已阻止审批';
  if (reason === 'host_mismatch') return '主机来源不匹配，已阻止审批';
  return '项目不匹配，已阻止审批';
}

export interface BoundFeedState {
  feed: MobileFeedSnapshot;
  generation: number;
  feedNonce: number;
  hostId: string;
  entryId: string | null;
  projectId: string | null;
}

export interface AppStateSetters {
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setLocalActiveEntryId?: (entryId: string | null) => void;
  syncDerivedDecisionBlock?: () => void;
  onHostBookClearedDuringSync?: () => void;
  pendingNavRef?: React.RefObject<PendingNav | null>;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (link: AmbiguousDeepLink | null) => void;
  setMissingHostId?: (hostId: string | null) => void;
  isIdentityResetBlocked?: () => boolean;
  clearIdentityResetBarrier?: () => void;
  getLocalScope?: () => { profile: ConnectionProfile | null; activeProjectId: string | null };
  routeAgreesWithLocalScope?: () => boolean;
  deferredStorageSyncRef?: React.RefObject<boolean>;
  refreshBookFromStorage?: () => HostProfileBook;
  advanceGeneration: () => void;
  clearFeedState?: () => void;
  clearDisambiguatedChoice?: () => void;
}

interface DeepLinkHostSwitchContext {
  trimmed: string;
  resolved: Extract<ResolvedDeepLink, { kind: 'switch_and_highlight' }>;
  book: HostProfileBook;
  actions: AppStateSetters;
  storage?: StorageLike;
  locks?: LockManagerLike;
  guard?: AppMutationGuard;
  navEpoch: number;
  hostChanged: boolean;
  projectChanged: boolean;
  deferPendingCompletion: boolean;
}

async function applyDeepLinkHostSwitch(ctx: DeepLinkHostSwitchContext): Promise<void> {
  const { trimmed, resolved, book, actions, storage, locks, guard, navEpoch } = ctx;
  const start = beginGuardedWriter(guard, { incrementNav: false, block: false });
  try {
    if (book.activeId !== resolved.entryId) {
      const nextBook = await switchActiveHostLocked(book, resolved.entryId, {
        storage, locks,
        shouldCommit: makeShouldCommit(guard, start.startIdentityEpoch, start.navEpoch),
      });
      if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
      const nextProfile = getActiveHostProfile(nextBook);
      actions.setHostBook(nextBook);
      actions.setProfile(nextProfile);
      actions.setDraft(nextProfile);
    } else {
      actions.setProfile(getActiveHostProfile(book));
    }
    actions.setActiveProjectId(resolved.projectId ?? null);
    actions.setHighlightedApprovalId(resolved.targetId ?? null);
    actions.setAmbiguousDeepLink(null);
    actions.setMissingHostId?.(null);
    actions.setTab(resolved.tab);
    if (!ctx.deferPendingCompletion) guard?.completePendingNav(navEpoch);
    actions.syncDerivedDecisionBlock?.();
  } catch {
    if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
    restoreFailedWriterBlock(guard);
    actions.setNotice('切换主机失败：本地存储不可用');
    const localScope = actions.getLocalScope?.();
    if (guard && (!localScope || routeAgreesWithLocalScope(trimmed, localScope.profile, localScope.activeProjectId))) {
      guard.completePendingNav(navEpoch);
    }
    actions.refreshBookFromStorage?.();
    actions.syncDerivedDecisionBlock?.();
  }
}

export async function applyDeepLinkHashForBook(
  rawHash: string,
  book: HostProfileBook,
  actions: AppStateSetters,
  storage?: StorageLike,
  locks?: LockManagerLike,
  guard?: AppMutationGuard,
): Promise<void> {
  const trimmed = typeof rawHash === 'string' ? rawHash.trim() : '';
  if (!trimmed || trimmed.startsWith('#pair=')) return;
  if (guard?.identityResetBarrierRef.current) return;
  const authoritativeBook = actions.refreshBookFromStorage?.() ?? book;
  const route = parseDeepLinkHash(trimmed);
  if (!route) return;
  const resolved = resolveDeepLinkForHostBook(route, authoritativeBook);
  const localScope = actions.getLocalScope?.();
  const nextHostId = resolved.kind === 'switch_and_highlight'
    ? resolved.hostId
    : resolved.kind === 'active_host' ? (resolved.hostId ?? localScope?.profile?.hostId) : undefined;
  const nextProjectId = resolved.kind === 'host_not_found' ? null : (resolved.projectId ?? null);
  const hostChanged = resolved.kind === 'switch_and_highlight'
    ? authoritativeBook.activeId !== resolved.entryId
    : nextHostId !== undefined && nextHostId !== localScope?.profile?.hostId;
  const projectChanged = nextProjectId !== (localScope?.activeProjectId ?? null);
  const targetEntryId = resolved.kind === 'switch_and_highlight'
    ? resolved.entryId
    : resolved.kind === 'host_not_found' || resolved.kind === 'ambiguous_host'
      ? null
      : undefined;
  guard?.invalidateLiveFeedForNav({ hostId: nextHostId, entryId: targetEntryId, projectId: nextProjectId });
  const needsNavBlock = hostChanged || projectChanged
    || resolved.kind === 'host_not_found' || resolved.kind === 'ambiguous_host'
    || guard?.pendingNavRef.current !== null;
  const deferPendingCompletion = projectChanged && !hostChanged
    && resolved.kind !== 'host_not_found' && resolved.kind !== 'ambiguous_host';
  const navEpoch = needsNavBlock ? (guard?.beginPendingNav({
    hostId: nextHostId, entryId: targetEntryId, projectId: nextProjectId,
  }) ?? 0) : 0;
  if (resolved.kind === 'switch_and_highlight') {
    await applyDeepLinkHostSwitch({
      trimmed, resolved, book: authoritativeBook, actions, storage, locks, guard, navEpoch,
      hostChanged, projectChanged, deferPendingCompletion,
    });
    return;
  }
  if (resolved.kind === 'host_not_found') {
    actions.setMissingHostId?.(resolved.hostId);
    actions.setProfile(null);
    actions.setLocalActiveEntryId?.(null);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setAmbiguousDeepLink(null);
    actions.clearFeedState?.();
    actions.setNotice(`未找到目标主机：${resolved.hostId}`);
    guard?.completePendingNav(navEpoch);
    actions.syncDerivedDecisionBlock?.();
    return;
  }
  if (resolved.kind === 'ambiguous_host') {
    actions.setMissingHostId?.(null);
    actions.setAmbiguousDeepLink({ ...resolved, explicitHostId: route.hostId });
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setTab(resolved.tab);
    actions.setNotice('检测到多个主机，请选择要打开的主机');
    guard?.completePendingNav(navEpoch);
    actions.syncDerivedDecisionBlock?.();
    return;
  }
  actions.setAmbiguousDeepLink(null);
  actions.setMissingHostId?.(null);
  actions.setActiveProjectId(resolved.projectId ?? null);
  actions.setHighlightedApprovalId(resolved.targetId ?? null);
  actions.setTab(resolved.tab);
  if (!deferPendingCompletion) guard?.completePendingNav(navEpoch);
  actions.syncDerivedDecisionBlock?.();
}

export interface HostBookStorageSyncContext {
  activeEntryId?: string | null;
  activeProjectId?: string | null;
  ambiguousDeepLink?: AmbiguousDeepLink | null;
  locationHash?: string;
  missingHostId?: string | null;
  retiredPublicKey?: string | null;
  disambiguatedChoice?: DisambiguatedChoice | null;
}

function reresolveAmbiguousDeepLink(
  prev: AmbiguousDeepLink,
  reloaded: HostProfileBook,
  currentHash: string,
): AmbiguousDeepLink | { kind: 'host_not_found'; hostId: string } {
  const explicitHostId = prev.explicitHostId ?? parseDeepLinkHash(currentHash)?.hostId;
  if (explicitHostId !== undefined) {
    const matching = reloaded.hosts.filter((host) => host.profile.hostId === explicitHostId);
    if (matching.length === 0) return { kind: 'host_not_found', hostId: explicitHostId };
    return { ...prev, explicitHostId, candidates: matching };
  }
  const byId = new Map(reloaded.hosts.map((entry) => [entry.id, entry]));
  const candidates = prev.candidates
    .map((candidate) => byId.get(candidate.id))
    .filter((entry): entry is SavedHostEntry => Boolean(entry));
  return { ...prev, candidates: candidates.length > 0 ? candidates : reloaded.hosts };
}

function clearMissingHostSync(actions: AppStateSetters, reloaded: HostProfileBook, notice: string): void {
  actions.setHostBook(reloaded);
  actions.setProfile(null);
  actions.setLocalActiveEntryId?.(null);
  actions.setActiveProjectId(null);
  actions.setHighlightedApprovalId(null);
  actions.setAmbiguousDeepLink(null);
  actions.clearFeedState?.();
  actions.setNotice(notice);
  actions.syncDerivedDecisionBlock?.();
  actions.advanceGeneration();
}

export function applyHostBookStorageSync(
  actions: AppStateSetters,
  storage?: StorageLike,
  context: HostBookStorageSyncContext = {},
): void {
  if (actions.pendingNavRef?.current !== null && actions.pendingNavRef?.current !== undefined) {
    if (actions.deferredStorageSyncRef) actions.deferredStorageSyncRef.current = true;
    return;
  }
  const reloaded = loadHostProfileBook(storage);
  if (reloaded.hosts.length === 0) actions.onHostBookClearedDuringSync?.();
  if (context.disambiguatedChoice
    && !reloaded.hosts.some((host) => host.id === context.disambiguatedChoice!.entryId)) {
    actions.clearDisambiguatedChoice?.();
  }
  if (actions.isIdentityResetBlocked?.()) {
    const retired = context.retiredPublicKey ?? null;
    const stillRetired = reloaded.hosts.length > 0
      && (retired === null || reloaded.hosts.some((entry) => entry.profile.clientPublicKey === retired));
    if (stillRetired) {
      actions.setHostBook(emptyInvalidatedBook());
      actions.setProfile(null);
      actions.setLocalActiveEntryId?.(null);
      actions.setActiveProjectId(null);
      actions.setHighlightedApprovalId(null);
      actions.setAmbiguousDeepLink(null);
      actions.clearFeedState?.();
      actions.syncDerivedDecisionBlock?.();
      return;
    }
    actions.clearIdentityResetBarrier?.();
  }
  const hash = context.locationHash ?? hashForWindow(resolveWindowTarget());
  const route = parseDeepLinkHash(hash);
  const hashResolution = route ? resolveDeepLinkForHostBook(route, reloaded) : null;
  const explicitMissing: string | null = hashResolution?.kind === 'host_not_found'
    ? (route?.hostId ?? null)
    : (context.missingHostId ?? null);
  if (explicitMissing !== null) {
    actions.setMissingHostId?.(explicitMissing);
    clearMissingHostSync(actions, { ...reloaded, activeId: null }, MISSING_HOST_NOTICE);
    return;
  }
  const localAmbiguous = context.ambiguousDeepLink ?? null;
  if (reloaded.hosts.length === 0) {
    clearMissingHostSync(actions, reloaded, '当前主机已在其他标签页移除，已阻止审批');
    return;
  }
  const deliberatelyDisambiguated = hashResolution?.kind === 'ambiguous_host'
    && disambiguatedCandidateMatches(
      context.disambiguatedChoice ?? null, hash, reloaded,
      context.activeEntryId ?? null, context.activeProjectId ?? null,
    );
  if (localAmbiguous || (hashResolution?.kind === 'ambiguous_host' && !deliberatelyDisambiguated)) {
    const preserved = hashResolution?.kind === 'ambiguous_host'
      ? { ...hashResolution, explicitHostId: route?.hostId }
      : reresolveAmbiguousDeepLink(localAmbiguous!, reloaded, hash);
    if (preserved.kind === 'host_not_found') {
      actions.setMissingHostId?.(preserved.hostId);
      clearMissingHostSync(actions, { ...reloaded, activeId: null }, MISSING_HOST_NOTICE);
      return;
    }
    actions.setHostBook(reloaded);
    actions.setAmbiguousDeepLink(preserved);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.clearFeedState?.();
    actions.syncDerivedDecisionBlock?.();
    return;
  }
  const hasLocalScope = (context.activeProjectId !== null && context.activeProjectId !== undefined)
    || Boolean(context.activeEntryId);
  if (hasLocalScope) {
    const retainedLocalEntryId = context.activeEntryId ?? null;
    const entry = retainedLocalEntryId
      ? reloaded.hosts.find((host) => host.id === retainedLocalEntryId) ?? null
      : null;
    if (entry) {
      actions.setHostBook({ ...reloaded, activeId: retainedLocalEntryId });
      actions.setProfile(entry.profile);
      actions.setLocalActiveEntryId?.(retainedLocalEntryId);
      actions.setAmbiguousDeepLink(null);
      actions.syncDerivedDecisionBlock?.();
      return;
    }
    clearMissingHostSync(actions, { ...reloaded, activeId: null }, '当前主机已在其他标签页移除，已阻止审批');
    return;
  }
  const active = getActiveHostProfile(reloaded);
  actions.setHostBook(reloaded);
  actions.setProfile(active);
  actions.setLocalActiveEntryId?.(reloaded.activeId);
  actions.setDraft(active);
  actions.syncDerivedDecisionBlock?.();
  actions.advanceGeneration();
}

export async function applyManualHostSwitch(
  entryId: string,
  book: HostProfileBook,
  actions: AppStateSetters,
  storage?: StorageLike,
  locks?: LockManagerLike,
  guard?: AppMutationGuard,
): Promise<boolean> {
  if (guard?.identityResetBarrierRef.current || guard?.deviceKeysRef.current === null) return false;
  const navEpoch = guard?.beginPendingNav({
    hostId: book.hosts.find((h) => h.id === entryId)?.profile.hostId, entryId, projectId: null,
  }) ?? 0;
  const start = beginGuardedWriter(guard, { incrementNav: false, block: false });
  try {
    const nextBook = await switchActiveHostLocked(book, entryId, {
      storage, locks,
      shouldCommit: makeShouldCommit(guard, start.startIdentityEpoch, start.navEpoch),
    });
    if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return false;
    const nextProfile = getActiveHostProfile(nextBook);
    actions.setHostBook(nextBook);
    actions.setProfile(nextProfile);
    actions.setDraft(nextProfile);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setAmbiguousDeepLink(null);
    actions.setMissingHostId?.(null);
    const entry = nextBook.hosts.find((host) => host.id === entryId);
    actions.setNotice(`已切换到主机：${entry?.label ?? entryId}`);
    guard?.completePendingNav(navEpoch);
    actions.syncDerivedDecisionBlock?.();
    return true;
  } catch {
    if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return false;
    restoreFailedWriterBlock(guard);
    actions.setNotice('切换主机失败：本地存储不可用');
    if (actions.routeAgreesWithLocalScope?.() ?? true) {
      guard?.completePendingNav(navEpoch);
    }
    actions.refreshBookFromStorage?.();
    actions.syncDerivedDecisionBlock?.();
    return false;
  }
}

export interface GuardedFeedRefreshArgs {
  transport: RemoteTransport;
  guard: ProfileGenerationGuard;
  gen: number;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  onApply: (feed: MobileFeedSnapshot) => void;
  onClear: () => void;
  onNotice: (notice: string) => void;
}

export async function executeGuardedFeedRefresh(args: GuardedFeedRefreshArgs): Promise<boolean> {
  let provenanceOk = false;
  const applied = await runGuardedFeedRefresh<MobileFeedSnapshot>(
    args.guard,
    args.gen,
    () => args.transport.request<MobileFeedSnapshot>('GET', '/api/v1/mobile/feed', projectQueryFor(args.activeProjectId)),
    (body) => {
      const check = validateFeedProvenance(body, args.profile, args.activeProjectId);
      if (!check.ok) {
        args.onClear();
        args.onNotice(check.reason === 'host_mismatch' ? '主机来源不匹配，已拒绝显示进度' : '进度来源不匹配，已拒绝显示进度');
        return;
      }
      provenanceOk = true;
      args.onApply(body);
    },
    (err) => args.onNotice(err instanceof Error ? err.message : '拉取进度失败'),
  );
  return applied && provenanceOk;
}

function resolveValidRefreshFeed(
  body: unknown,
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
): { ok: true; feed: MobileFeedSnapshot }
  | { ok: false; reason: 'host_mismatch' | 'project_mismatch' | 'invalid' | 'missing_profile' } {
  if (!profile) return { ok: false, reason: 'missing_profile' };
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { ok: false, reason: 'invalid' };
  const candidate = body as Record<string, unknown>;
  const expectedHostId = profile.hostId;
  if (candidate.host_id !== expectedHostId) return { ok: false, reason: 'host_mismatch' };
  if (activeProjectId !== null && candidate.project_id !== activeProjectId) {
    return { ok: false, reason: 'project_mismatch' };
  }
  const expectedProjectId = activeProjectId ?? (typeof candidate.project_id === 'string' ? candidate.project_id : '');
  if (!isStructurallyValidFeed(body, expectedHostId, expectedProjectId)) return { ok: false, reason: 'invalid' };
  const provenance = validateFeedProvenance(body as MobileFeedSnapshot, profile, activeProjectId);
  if (!provenance.ok) {
    return { ok: false, reason: provenance.reason === 'host_mismatch' ? 'host_mismatch' : 'project_mismatch' };
  }
  return { ok: true, feed: body as MobileFeedSnapshot };
}

interface FreezeGuardedRefreshArgs {
  transport: RemoteTransport;
  profileGenGuard: ProfileGenerationGuard;
  profileGen: number;
  authGenGuard?: ProfileGenerationGuard;
  refreshGen: RefreshGenerationGuard;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  onApply: (body: MobileFeedSnapshot) => void;
  onClear: () => void;
  onNotice: (notice: string) => void;
  onForbidden403?: (body: unknown) => void;
  onSettled: (token: RefreshGenerationToken, ok: boolean, feed: MobileFeedSnapshot | null) => void;
}

async function executeFreezeGuardedFeedRefresh(args: FreezeGuardedRefreshArgs): Promise<boolean> {
  const token = args.refreshGen.beginRefresh();
  const capturedAuthGen = args.authGenGuard?.current() ?? 0;
  const isCurrent = () => args.refreshGen.isCurrent(token)
    && args.profileGenGuard.isCurrent(args.profileGen)
    && (!args.authGenGuard || args.authGenGuard.isCurrent(capturedAuthGen));
  let appliedFeed: MobileFeedSnapshot | null = null;
  try {
    const res = await args.transport.request<unknown>('GET', '/api/v1/mobile/feed', projectQueryFor(args.activeProjectId));
    if (!isCurrent()) return false;
    if (res.status === 403 && args.onForbidden403) {
      args.onForbidden403(res.body);
      return false;
    }
    if (res.status !== 200 || !res.body) {
      args.onNotice('拉取进度失败');
      return false;
    }
    const resolved = resolveValidRefreshFeed(res.body, args.profile, args.activeProjectId);
    if (!resolved.ok) {
      if (resolved.reason === 'host_mismatch' || resolved.reason === 'project_mismatch'
        || resolved.reason === 'missing_profile') {
        args.onClear();
        args.onNotice(resolved.reason === 'host_mismatch'
          ? '主机来源不匹配，已拒绝显示进度'
          : '进度来源不匹配，已拒绝显示进度');
      } else {
        // Malformed current-gen feed: keep last valid same-scope feed read-only and freeze writes.
        args.onNotice('进度数据无效，已拒绝显示进度');
      }
      return false;
    }
    appliedFeed = resolved.feed;
    args.onApply(resolved.feed);
    return true;
  } catch (err) {
    if (isCurrent()) args.onNotice(err instanceof Error ? err.message : '拉取进度失败');
    return false;
  } finally {
    if (isCurrent()) args.onSettled(token, appliedFeed !== null, appliedFeed);
  }
}

export function isLiveDecisionAuthorized(args: {
  live: DecisionAuthState;
  guard: ProfileGenerationGuard;
  gen: number;
  entryId: string | null;
  hostId: string | null;
  projectId: string | null;
  feedState: BoundFeedState | null;
  feed: MobileFeedSnapshot | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
}): boolean {
  const { live } = args;
  if (live.blocked) return false;
  if (!args.guard.isCurrent(args.gen) || live.generation !== args.gen) return false;
  if (live.feedGeneration !== args.gen) return false;
  if (live.entryId !== args.entryId || live.hostId !== args.hostId || live.projectId !== args.projectId) return false;
  const bound = args.feedState;
  if (bound === null) return false;
  if (
    bound.generation !== args.gen
    || bound.feed !== args.feed
    || bound.feed.host_id !== args.profile?.hostId
    || (args.activeProjectId !== null && bound.feed.project_id !== args.activeProjectId)
  ) return false;
  return live.liveFeedNonce !== null && live.liveFeedNonce === bound.feedNonce;
}

export interface GuardedApprovalDecisionArgs {
  transport: RemoteTransport;
  guard: ProfileGenerationGuard;
  gen: number;
  item: MobileApprovalItem;
  decision: 'approve' | 'reject';
  feed: MobileFeedSnapshot | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  routeAgreement?: boolean;
  onNotice: (notice: string) => void;
  onRefresh: () => Promise<boolean>;
  feedState?: BoundFeedState | null;
  hasAmbiguousDeepLink?: boolean;
  writeFrozen?: boolean;
  liveAuth?: {
    live: DecisionAuthState;
    entryId: string | null;
    hostId: string | null;
    projectId: string | null;
  };
}

function decisionStillBoundToLiveFeed(args: GuardedApprovalDecisionArgs): boolean {
  if (args.feedState === undefined) return true;
  const bound = args.feedState;
  if (!bound) return false;
  if (!bound.feed.pending_approvals.some((approval) => approval.id === args.item.id && approval.kind === args.item.kind)) {
    return false;
  }
  if (args.liveAuth) {
    const live = args.liveAuth.live;
    if (live.liveFeedNonce === null || live.liveFeedNonce !== bound.feedNonce) return false;
  }
  return true;
}

function canDispatchGuardedDecision(args: GuardedApprovalDecisionArgs): boolean {
  // Generation must already be current before any dispatch or side effect.
  if (args.writeFrozen) return false;
  if (!args.guard.isCurrent(args.gen)) return false;
  if (args.routeAgreement === false) return false;
  const eligibility = canSubmitApprovalDecision({
    ambiguousDeepLink: args.ambiguousDeepLink,
    feed: args.feed,
    profile: args.profile,
    activeProjectId: args.activeProjectId,
  });
  if (!eligibility.ok) {
    args.onNotice(noticeForDecisionBlock(eligibility.reason));
    return false;
  }
  if (args.hasAmbiguousDeepLink) return false;
  if (args.feedState !== undefined) {
    const bound = args.feedState;
    const boundOk = bound !== null
      && bound.generation === args.gen
      && bound.feed === args.feed
      && bound.feed.host_id === args.profile?.hostId
      && (args.activeProjectId === null || bound.feed.project_id === args.activeProjectId);
    if (!boundOk) return false;
  }
  if (args.liveAuth && !isLiveDecisionAuthorized({
    ...args.liveAuth,
    guard: args.guard,
    gen: args.gen,
    feedState: args.feedState ?? null,
    feed: args.feed,
    profile: args.profile,
    activeProjectId: args.activeProjectId,
  })) return false;
  return decisionStillBoundToLiveFeed(args);
}

export async function executeGuardedApprovalDecision(args: GuardedApprovalDecisionArgs): Promise<boolean> {
  if (!canDispatchGuardedDecision(args)) return false;
  const req = buildApprovalRequest(args.item, args.decision, args.feed!.inbox_revision ?? 1, `pwa-${args.item.id}-${Date.now()}`);
  if (!req || !decisionStillBoundToLiveFeed(args)) return false;
  try {
    const res = await args.transport.request(req.method, req.path, decisionRequestOptions(args.activeProjectId, req.body));
    if (!args.guard.isCurrent(args.gen)) return false;
    args.onNotice(res.status === 200 ? `已提交：${args.decision === 'approve' ? '批准' : '打回'}` : `审批失败 (${res.status})`);
    await args.onRefresh();
    return res.status === 200;
  } catch (err) {
    if (args.guard.isCurrent(args.gen)) args.onNotice(err instanceof Error ? err.message : '审批失败');
    return false;
  }
}

interface TrackedDecisionArgs {
  active: RemoteTransport;
  capturedGen: number;
  guard: ProfileGenerationGuard;
  authGenGuard?: ProfileGenerationGuard;
  tracker: ApprovalSubmissionTracker;
  entryId: string | null;
  bumpTracker: () => void;
  item: MobileApprovalItem;
  decision: 'approve' | 'reject';
  feed: MobileFeedSnapshot;
  activeProjectId: string | null;
  onNotice: (text: string) => void;
  onForbidden403?: (body: unknown) => void;
  onRefresh: () => Promise<boolean>;
}

async function submitTrackedDecision(args: TrackedDecisionArgs): Promise<boolean> {
  const capturedAuthGen = args.authGenGuard?.current() ?? 0;
  const stillAuthorized = () => args.guard.isCurrent(args.capturedGen)
    && (!args.authGenGuard || args.authGenGuard.isCurrent(capturedAuthGen));
  const begun = args.tracker.beginSubmit({
    entryId: args.entryId ?? '',
    hostId: args.feed.host_id,
    projectId: args.feed.project_id,
    itemId: args.item.id,
    kind: args.item.kind,
    decision: args.decision,
    expectedRevision: effectiveItemRevision(args.item, args.feed),
  });
  if (!begun.ok) {
    args.bumpTracker();
    args.onNotice(begun.notice);
    return false;
  }
  const req = buildApprovalRequest(args.item, args.decision, args.feed.inbox_revision, begun.idempotencyKey);
  if (!req) return false;
  args.bumpTracker();
  try {
    const res = await args.active.request(req.method, req.path, decisionRequestOptions(args.activeProjectId, req.body));
    if (!stillAuthorized()) {
      if (res.status >= 200 && res.status < 300) {
        args.tracker.recordResult(begun.key, { ok: true, status: res.status, body: res.body });
      } else if (res.status === 403) {
        args.tracker.abandonSubmitting(begun.key);
      } else {
        args.tracker.recordResult(begun.key, { ok: false, error: new Error(`http_${res.status}`) });
      }
      args.bumpTracker();
      return false;
    }
    if (res.status === 403 && args.onForbidden403) {
      args.tracker.abandonSubmitting(begun.key);
      args.bumpTracker();
      args.onForbidden403(res.body);
      return false;
    }
    const snap = args.tracker.recordResult(begun.key, { ok: true, status: res.status, body: res.body });
    args.bumpTracker();
    if (res.status === 200) {
      args.onNotice(`已提交：${args.decision === 'approve' ? '批准' : '打回'}`);
    } else if (snap.notice) args.onNotice(snap.notice);
    if (snap.needsAutoRefresh) void args.onRefresh();
    return res.status === 200;
  } catch (err) {
    const snap = args.tracker.recordResult(begun.key, { ok: false, error: err });
    args.bumpTracker();
    if (stillAuthorized()) {
      args.onNotice(snap.notice ?? (err instanceof Error ? err.message : '审批失败'));
      if (snap.needsAutoRefresh) void args.onRefresh();
    }
    return false;
  }
}

function FeedPanel({ feed, approvalsCount, onRefresh }: {
  feed: MobileFeedSnapshot | null;
  approvalsCount: number;
  onRefresh: () => void;
}) {
  const tasks = feed?.active_tasks ?? [];
  return (
    <div className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <strong>活跃进度</strong>
        <button className="btn" onClick={onRefresh}>刷新</button>
      </div>
      <div style={{ fontSize: 13, color: 'var(--muted)' }}>
        调度状态：{feed?.dispatch_state ?? '未知'} · 待审批：{approvalsCount}
      </div>
      {tasks.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--muted)' }}>暂无活跃任务，可在底部语音或文字派活。</div>
      ) : (
        tasks.map((t) => (
          <div key={t.id} style={{ padding: 10, borderRadius: 10, background: 'var(--surface-alt)' }}>
            <div style={{ fontWeight: 600, fontSize: 14 }}>{t.title}</div>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 4 }}>阶段：{t.stage} · {t.status}</div>
          </div>
        ))
      )}
    </div>
  );
}

function ApprovalsPanel({ approvals, highlightedApprovalId, onDecision, isDecisionDisabled }: {
  approvals: MobileApprovalItem[];
  highlightedApprovalId?: string | null;
  onDecision: (item: MobileApprovalItem, decision: 'approve' | 'reject') => void;
  isDecisionDisabled: (item: MobileApprovalItem, decision: 'approve' | 'reject') => boolean;
}) {
  return (
    <div className="card">
      <strong>待办与审批（{approvals.length}）</strong>
      {approvals.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--muted)' }}>当前无待审批事项。</div>
      ) : (
        approvals.map((item) => (
          <div
            key={item.id}
            style={{
              padding: 12,
              borderRadius: 10,
              background: 'var(--surface-alt)',
              border: item.id === highlightedApprovalId ? '1px solid var(--accent)' : '1px solid transparent',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ fontWeight: 600 }}>{item.title}</div>
            <div style={{ fontSize: 13, color: 'var(--muted)' }}>{item.summary}</div>
            {item.kind === 'help_request' && (
              <div style={{ display: 'flex', gap: 8 }}>
                <button
                  className="btn btn-primary"
                  disabled={isDecisionDisabled(item, 'approve')}
                  onClick={() => onDecision(item, 'approve')}
                >批准</button>
                <button
                  className="btn btn-danger"
                  disabled={isDecisionDisabled(item, 'reject')}
                  onClick={() => onDecision(item, 'reject')}
                >打回</button>
              </div>
            )}
            {item.kind === 'turn_approval' && (
              <div style={{ fontSize: 12, color: 'var(--muted)' }}>请在宿主机控制台确认执行</div>
            )}
          </div>
        ))
      )}
    </div>
  );
}

function DeviceKeyRow({ deviceKey, onCopy }: { deviceKey: string; onCopy: () => void }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <strong style={{ fontSize: 13 }}>设备 X25519 公钥（只读）</strong>
      <div className="input" style={{ fontFamily: 'monospace', fontSize: 11, wordBreak: 'break-all', userSelect: 'all' }}>
        {deviceKey || '尚未生成'}
      </div>
      <button className="btn" disabled={!deviceKey} onClick={onCopy}>复制公钥</button>
    </div>
  );
}

function PairingImportBox({ onImport }: { onImport: (raw: string) => Promise<void> }) {
  const [pairInput, setPairInput] = useState('');
  const [importing, setImporting] = useState(false);
  const handleImport = async () => {
    if (!pairInput.trim() || importing) return;
    setImporting(true);
    try {
      await onImport(pairInput);
    } finally {
      setImporting(false);
    }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <input
        className="input"
        placeholder="一键导入配对链接 / 二维码内容"
        value={pairInput}
        disabled={importing}
        onChange={(e) => setPairInput(e.target.value)}
      />
      <button className="btn btn-primary" disabled={importing || !pairInput.trim()} onClick={() => void handleImport()}>
        导入配对
      </button>
    </div>
  );
}

function SavedHostsPanel({ hosts, activeId, onSwitch, onRemove, onAddHost }: {
  hosts: SavedHostEntry[];
  activeId: string | null;
  onSwitch: (entryId: string) => void;
  onRemove: (entryId: string) => void;
  onAddHost: () => void;
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <strong style={{ fontSize: 13 }}>已保存主机（{hosts.length}）</strong>
        <button className="btn" onClick={onAddHost}>添加主机</button>
      </div>
      {hosts.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--muted)' }}>暂无已保存主机。</div>
      ) : (
        hosts.map((host) => (
          <div key={host.id} style={{ display: 'flex', gap: 8, alignItems: 'center', padding: 8, borderRadius: 10, background: 'var(--surface-alt)' }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{host.label}{host.id === activeId ? '（当前）' : ''}</div>
              <div style={{ fontSize: 11, color: 'var(--muted)' }}>{host.profile.mode} · {host.profile.hostId}</div>
            </div>
            <button className="btn" disabled={host.id === activeId} onClick={() => onSwitch(host.id)}>切换</button>
            <button className="btn btn-danger" onClick={() => onRemove(host.id)}>移除</button>
          </div>
        ))
      )}
    </div>
  );
}

function ConnectPanel({ draft, deviceKey, savedHosts, activeHostId, onDraftChange, onApply, onImportPairing, onCopyPublicKey, onResetKeys, onSwitchHost, onRemoveHost, onAddHost, webPushEnabled, webPushDisabled, webPushHint, onToggleWebPush }: {
  draft: ConnectionProfile;
  deviceKey: string;
  savedHosts: SavedHostEntry[];
  activeHostId: string | null;
  onDraftChange: (next: ConnectionProfile) => void;
  onApply: () => void;
  onImportPairing: (raw: string) => Promise<void>;
  onCopyPublicKey: () => void;
  onResetKeys: () => void;
  onSwitchHost: (entryId: string) => void;
  onRemoveHost: (entryId: string) => void;
  onAddHost: () => void;
  webPushEnabled: boolean;
  webPushDisabled: boolean;
  webPushHint: string | null;
  onToggleWebPush: () => void;
}) {
  return (
    <div className="card">
      <strong>连接与 E2EE 配对</strong>
      <SavedHostsPanel
        hosts={savedHosts}
        activeId={activeHostId}
        onSwitch={onSwitchHost}
        onRemove={onRemoveHost}
        onAddHost={onAddHost}
      />
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <button className="btn" disabled={webPushDisabled} onClick={onToggleWebPush}>
          {webPushEnabled ? '关闭 WebPush 通知' : '开启 WebPush 通知'}
        </button>
        {webPushHint && <div style={{ fontSize: 12, color: 'var(--muted)' }}>{webPushHint}</div>}
      </div>
      <DeviceKeyRow deviceKey={deviceKey} onCopy={onCopyPublicKey} />
      <PairingImportBox onImport={onImportPairing} />
      <select
        className="input"
        value={draft.mode}
        onChange={(e) => onDraftChange({ ...draft, mode: e.target.value as ConnectionProfile['mode'] })}
      >
        <option value="relay_e2ee">公网零知识 E2EE WSS 中继</option>
        <option value="direct_http">局域网 / Tailscale 直连</option>
      </select>
      {draft.mode === 'relay_e2ee' ? (
        <>
          <input className="input" placeholder="Relay WSS URL" value={draft.relayWsUrl} onChange={(e) => onDraftChange({ ...draft, relayWsUrl: e.target.value })} />
          <input className="input" placeholder="Host ID" value={draft.hostId} onChange={(e) => onDraftChange({ ...draft, hostId: e.target.value })} />
          <input className="input" placeholder="Device ID" value={draft.deviceId} onChange={(e) => onDraftChange({ ...draft, deviceId: e.target.value })} />
          <input className="input" placeholder="Host X25519 公钥" value={draft.hostPublicKey} onChange={(e) => onDraftChange({ ...draft, hostPublicKey: e.target.value })} />
          <input className="input" placeholder="Relay Ticket" value={draft.relayTicket} onChange={(e) => onDraftChange({ ...draft, relayTicket: e.target.value })} />
        </>
      ) : (
        <>
          <input className="input" placeholder="直连基地址 (如 https://host.ts.net)" value={draft.directBaseUrl} onChange={(e) => onDraftChange({ ...draft, directBaseUrl: e.target.value })} />
          <input className="input" placeholder="Device Bearer Token" value={draft.directToken} onChange={(e) => onDraftChange({ ...draft, directToken: e.target.value })} />
        </>
      )}
      <div style={{ display: 'flex', gap: 8 }}>
        <button className="btn btn-primary" onClick={onApply}>保存并连接</button>
        <button className="btn btn-danger" onClick={onResetKeys}>重置密钥</button>
      </div>
    </div>
  );
}

function TopbarHostSwitcher({ hosts, activeId, onSwitch }: {
  hosts: SavedHostEntry[];
  activeId: string | null;
  onSwitch: (entryId: string) => void;
}) {
  if (hosts.length <= 1) return null;
  return (
    <select
      className="input"
      aria-label="切换主机"
      value={activeId ?? ''}
      style={{ maxWidth: 150, fontSize: 12 }}
      onChange={(e) => onSwitch(e.target.value)}
    >
      {hosts.map((host) => (
        <option key={host.id} value={host.id}>{host.label} ({host.profile.hostId})</option>
      ))}
    </select>
  );
}

function ambiguousCandidateLabel(host: SavedHostEntry): string {
  const endpoint = host.profile.mode === 'direct_http' ? host.profile.directBaseUrl : host.profile.relayWsUrl;
  const fingerprint = host.profile.hostPublicKey ? host.profile.hostPublicKey.slice(0, 8) : '无公钥';
  return `${host.label} · ${host.profile.hostId} · ${host.profile.mode} · ${endpoint} · ${fingerprint}`;
}

function AmbiguousHostPicker({ ambiguous, onPick }: {
  ambiguous: AmbiguousDeepLink;
  onPick: (entryId: string) => void;
}) {
  return (
    <div className="card" style={{ borderColor: 'var(--warn)', padding: '8px 12px', display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ fontSize: 13 }}>检测到多个主机，请选择要打开的主机（需手动确认，不会自动审批）</div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {ambiguous.candidates.map((host) => (
          <button key={host.id} className="btn" onClick={() => onPick(host.id)}>
            {ambiguousCandidateLabel(host)}
          </button>
        ))}
      </div>
    </div>
  );
}

function LeadershipBanners({
  leadership,
  onManualTakeover,
}: {
  leadership: TabLeadershipState | null;
  onManualTakeover: () => void;
}) {
  if (!leadership) return null;
  const showAdvisory = leadership.mode === 'lockless_single_tab_only' && Boolean(leadership.advisoryBanner);
  const showStandby = leadership.role === 'standby_other_tab';
  if (!showAdvisory && !showStandby) return null;
  return (
    <>
      {showAdvisory && (
        <div
          className="card advisory-banner"
          data-leadership-mode="lockless_single_tab_only"
          style={{ borderColor: 'var(--warn)', padding: '8px 12px', fontSize: 12 }}
        >
          {leadership.advisoryBanner}
        </div>
      )}
      {showStandby && (
        <div
          className="card standby-banner"
          data-standby-reason={leadership.standbyReason ?? ''}
          style={{ borderColor: 'var(--warn)', padding: '8px 12px', fontSize: 13, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}
        >
          <span>
            {leadership.standbyReason === 'ws_replaced_4001'
              ? '连接已被其他标签页接管（4001），当前处于只读待机状态'
              : '其他标签页正在保持连接，当前标签页处于只读待机状态'}
          </span>
          {leadership.standbyReason === 'ws_replaced_4001' && (
            <button className="btn btn-primary" onClick={onManualTakeover}>接管连接</button>
          )}
        </div>
      )}
    </>
  );
}

interface AccessGuidanceProps {
  fenceStorageError: boolean;
  activeFence: AccessFenceEntry | null;
  connState: ConnectionStatus;
  allowedProjects: string[] | null;
  effectiveVisibleProjects: string[];
  projectsReconciling: boolean;
  emptyIntersection: boolean;
  pendingManualProjectSwitch: boolean;
  pendingRetirementEntries: SavedHostEntry[];
  onGoConnect: () => void;
  onRetryProjects: () => void;
  onSelectProject: (projectId: string) => void;
  onConfirmRetireHost: (entryId: string) => void;
  onDismissRetireHost: () => void;
  onBeforeVoiceWrite?: (kind: 'voice_intake' | 'voice_transcribe', projectId: string) => Promise<boolean>;
}

function AccessGuidanceBanners(props: AccessGuidanceProps) {
  const showRotation4004 = props.activeFence?.kind === 'key_rotation_required'
    || props.connState.phase === 'key_rotation_required';
  const showProjectsReconciling = props.allowedProjects !== null && props.projectsReconciling;
  const showEmptyIntersection = props.allowedProjects !== null && !props.projectsReconciling && props.emptyIntersection;
  const showManualSwitch = props.allowedProjects !== null
    && !props.projectsReconciling
    && !props.emptyIntersection
    && props.pendingManualProjectSwitch
    && props.effectiveVisibleProjects.length > 0;
  return (
    <>
      {props.fenceStorageError && (
        <div className="card fence-warning" data-fence-storage-error="true" style={{ borderColor: 'var(--danger)', padding: '8px 12px', fontSize: 12 }}>
          本地权限隔离存储不可用，已启用内存只读保护
        </div>
      )}
      {showRotation4004 && (
        <div className="card rotation-banner" data-rotation-required="true" style={{ borderColor: 'var(--warn)', padding: '8px 12px', fontSize: 13, display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
          <span>宿主机密钥已轮换（4004），当前会话已终止，请重新导入配对链接</span>
          <button className="btn btn-primary" onClick={props.onGoConnect}>前往重新配对</button>
        </div>
      )}
      {showProjectsReconciling && (
        <div className="card project-reconciling-banner" data-projects-reconciling="true" style={{ borderColor: 'var(--accent)', padding: '8px 12px', fontSize: 13 }}>
          正在同步授权项目列表…
        </div>
      )}
      {showEmptyIntersection && (
        <div className="card project-recovery-banner" data-empty-intersection="true" style={{ borderColor: 'var(--warn)', padding: '8px 12px', fontSize: 13, display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div>当前无可用授权项目（宿主机未注册或无可见项目），请检查宿主机项目配置或联系管理员</div>
          <div>
            <button className="btn" onClick={props.onRetryProjects}>重新拉取项目列表</button>
          </div>
        </div>
      )}
      {showManualSwitch && (
        <div className="card project-switch-banner" data-project-removed="true" style={{ borderColor: 'var(--warn)', padding: '8px 12px', fontSize: 13, display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div>当前项目权限已移除，已清空屏幕并冻结写操作，请手动切换至其他授权项目：</div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {props.effectiveVisibleProjects.map((pid) => (
              <button key={pid} className="btn" onClick={() => props.onSelectProject(pid)}>{pid}</button>
            ))}
          </div>
        </div>
      )}
      {props.pendingRetirementEntries.length > 0 && (
        <div className="card retirement-banner" data-pending-retirement="true" style={{ borderColor: 'var(--warn)', padding: '8px 12px', fontSize: 13, display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div>检测到无轮换证明的新主机配对（全新恢复），已保留旧主机记录与权限隔离，请确认是否替换/移除旧主机：</div>
          {props.pendingRetirementEntries.map((entry) => (
            <div key={entry.id} style={{ display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: 12 }}>
                {entry.label} ({entry.profile.hostId} · {(entry.profile.hostPublicKey || '').slice(0, 8)})
              </span>
              <button className="btn btn-danger" onClick={() => props.onConfirmRetireHost(entry.id)}>
                确认替换/移除旧主机
              </button>
            </div>
          ))}
          <div>
            <button className="btn" onClick={props.onDismissRetireHost}>暂不移除</button>
          </div>
        </div>
      )}
    </>
  );
}

function RestrictedProjectSwitcher({
  allowedProjects,
  effectiveVisibleProjects,
  projectsReconciling,
  activeProjectId,
  onSelectProject,
}: {
  allowedProjects: string[] | null;
  effectiveVisibleProjects: string[];
  projectsReconciling: boolean;
  activeProjectId: string | null;
  onSelectProject: (projectId: string) => void;
}) {
  if (allowedProjects === null || projectsReconciling || effectiveVisibleProjects.length === 0) return null;
  return (
    <select
      className="input"
      aria-label="切换项目"
      value={activeProjectId ?? ''}
      style={{ maxWidth: 140, fontSize: 12 }}
      onChange={(e) => {
        if (e.target.value) onSelectProject(e.target.value);
      }}
    >
      {!activeProjectId && <option value="">选择授权项目</option>}
      {effectiveVisibleProjects.map((pid) => (
        <option key={pid} value={pid}>{pid}</option>
      ))}
    </select>
  );
}

interface AppViewProps {
  tab: Tab;
  setTab: (tab: Tab) => void;
  localActiveEntryId: string | null;
  missingHostId?: string | null;
  title: string;
  connState: ConnectionStatus;
  notice: string | null;
  feed: MobileFeedSnapshot | null;
  approvalsCount: number;
  onRefresh: () => void;
  onDecision: (item: MobileApprovalItem, decision: 'approve' | 'reject') => void;
  draft: ConnectionProfile;
  onDraftChange: (next: ConnectionProfile) => void;
  onApply: () => void;
  deviceKey: string;
  onCopyPublicKey: () => void;
  onImportPairing: (raw: string) => Promise<void>;
  onResetKeys: () => void;
  transport: RemoteTransport | null;
  onNotice: (notice: string) => void;
  hostBook: HostProfileBook;
  highlightedApprovalId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  onPickAmbiguousHost: (entryId: string) => void;
  onSwitchHost: (entryId: string) => void;
  onRemoveHost: (entryId: string) => void;
  onAddHost: () => void;
  writeFreeze: WriteFreezeState;
  isDecisionDisabled: (item: MobileApprovalItem, decision: 'approve' | 'reject') => boolean;
  webPushEnabled: boolean;
  webPushDisabled: boolean;
  webPushHint: string | null;
  onToggleWebPush: () => void;
  sessionRole: DeviceRole | null;
  leadershipState: TabLeadershipState | null;
  onManualTakeover: () => void;
  fenceStorageError: boolean;
  activeFence: AccessFenceEntry | null;
  allowedProjects: string[] | null;
  effectiveVisibleProjects: string[];
  projectsReconciling: boolean;
  activeProjectId: string | null;
  emptyIntersection: boolean;
  pendingManualProjectSwitch: boolean;
  pendingRetirementEntries: SavedHostEntry[];
  authResetKey: number;
  onRetryProjects: () => void;
  onSelectProject: (projectId: string) => void;
  onConfirmRetireHost: (entryId: string) => void;
  onDismissRetireHost: () => void;
  onBeforeVoiceWrite?: (kind: 'voice_intake' | 'voice_transcribe', projectId: string) => Promise<boolean>;
}

function TopbarHeader(props: {
  title: string;
  hostBook: HostProfileBook;
  onSwitchHost: (entryId: string) => void;
  allowedProjects: string[] | null;
  effectiveVisibleProjects: string[];
  projectsReconciling: boolean;
  activeProjectId: string | null;
  onSelectProject: (projectId: string) => void;
  sessionRole: DeviceRole | null;
  connState: ConnectionStatus;
}) {
  return (
    <header className="topbar">
      <div>
        <strong style={{ fontSize: 16 }}>SynodX Remote</strong>
        <div style={{ fontSize: 11, color: 'var(--muted)' }}>{props.title}</div>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <TopbarHostSwitcher hosts={props.hostBook.hosts} activeId={props.hostBook.activeId} onSwitch={props.onSwitchHost} />
        <RestrictedProjectSwitcher
          allowedProjects={props.allowedProjects}
          effectiveVisibleProjects={props.effectiveVisibleProjects}
          projectsReconciling={props.projectsReconciling}
          activeProjectId={props.activeProjectId}
          onSelectProject={props.onSelectProject}
        />
        {props.sessionRole === 'viewer' && (
          <span className="badge" data-role="viewer">访客只读 (viewer)</span>
        )}
        <span className="badge">
          <span style={{ color: props.connState.connected && props.connState.hostOnline ? 'var(--success)' : 'var(--warn)' }}>●</span>
          {props.connState.note}
        </span>
      </div>
    </header>
  );
}

function AppMainContent(props: AppViewProps) {
  const { tab, setTab, connState, notice, feed, approvalsCount } = props;
  return (
    <main style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 12 }}>
      {notice && (
        <div className="card" style={{ borderColor: 'var(--accent)', padding: '8px 12px', fontSize: 13 }}>
          {notice}
        </div>
      )}
      <LeadershipBanners leadership={props.leadershipState} onManualTakeover={props.onManualTakeover} />
      <AccessGuidanceBanners
        fenceStorageError={props.fenceStorageError}
        activeFence={props.activeFence}
        connState={connState}
        allowedProjects={props.allowedProjects}
        effectiveVisibleProjects={props.effectiveVisibleProjects}
        projectsReconciling={props.projectsReconciling}
        emptyIntersection={props.emptyIntersection}
        pendingManualProjectSwitch={props.pendingManualProjectSwitch}
        pendingRetirementEntries={props.pendingRetirementEntries}
        onGoConnect={() => setTab('connect')}
        onRetryProjects={props.onRetryProjects}
        onSelectProject={props.onSelectProject}
        onConfirmRetireHost={props.onConfirmRetireHost}
        onDismissRetireHost={props.onDismissRetireHost}
      />
      {props.writeFreeze.banner && (
        <div role="status" className="freeze-banner" data-freeze-reason={props.writeFreeze.reason}>
          {props.writeFreeze.banner}
        </div>
      )}
      {props.ambiguousDeepLink && (
        <AmbiguousHostPicker ambiguous={props.ambiguousDeepLink} onPick={props.onPickAmbiguousHost} />
      )}
      {tab === 'feed' && (
        <FeedPanel feed={feed} approvalsCount={approvalsCount} onRefresh={props.onRefresh} />
      )}
      {tab === 'approvals' && !props.ambiguousDeepLink && (
        <ApprovalsPanel
          approvals={feed?.pending_approvals ?? []}
          highlightedApprovalId={props.highlightedApprovalId}
          onDecision={props.onDecision}
          isDecisionDisabled={props.isDecisionDisabled}
        />
      )}
      {tab === 'connect' && (
        <ConnectPanel
          draft={props.draft}
          deviceKey={props.deviceKey}
          savedHosts={props.hostBook.hosts}
          activeHostId={props.localActiveEntryId}
          onDraftChange={props.onDraftChange}
          onApply={props.onApply}
          onImportPairing={props.onImportPairing}
          onCopyPublicKey={props.onCopyPublicKey}
          onResetKeys={props.onResetKeys}
          onSwitchHost={props.onSwitchHost}
          onRemoveHost={props.onRemoveHost}
          onAddHost={props.onAddHost}
          webPushEnabled={props.webPushEnabled}
          webPushDisabled={props.webPushDisabled}
          webPushHint={props.webPushHint}
          onToggleWebPush={props.onToggleWebPush}
        />
      )}
    </main>
  );
}

function AppView(props: AppViewProps) {
  const { tab, setTab, title, connState, feed, approvalsCount } = props;
  const voiceProjectId = props.allowedProjects !== null
    ? (props.activeProjectId ?? '')
    : (feed?.project_id ?? props.activeProjectId ?? 'default');
  return (
    <div
      className="app-shell"
      data-active-entry-id={props.localActiveEntryId ?? ''}
      data-missing-host-id={props.missingHostId ?? ''}
      data-write-frozen={props.writeFreeze.frozen ? 'true' : 'false'}
      data-feed-stale={props.writeFreeze.stale ? 'true' : 'false'}
      data-session-role={props.sessionRole ?? ''}
      data-leadership-role={props.leadershipState?.role ?? ''}
    >
      <TopbarHeader
        title={title}
        hostBook={props.hostBook}
        onSwitchHost={props.onSwitchHost}
        allowedProjects={props.allowedProjects}
        effectiveVisibleProjects={props.effectiveVisibleProjects}
        projectsReconciling={props.projectsReconciling}
        activeProjectId={props.activeProjectId}
        onSelectProject={props.onSelectProject}
        sessionRole={props.sessionRole}
        connState={connState}
      />
      <AppMainContent {...props} />
      <VoiceBar
        transport={props.transport}
        projectId={voiceProjectId}
        onDispatched={props.onNotice}
        frozen={props.writeFreeze.frozen}
        readOnly={props.sessionRole === 'viewer'}
        projectLocked={props.allowedProjects !== null && (props.projectsReconciling || props.emptyIntersection || props.pendingManualProjectSwitch || !props.activeProjectId)}
        authResetKey={props.authResetKey}
        beforeWrite={props.onBeforeVoiceWrite}
      />
      <nav className="bottom-nav">
        <div className="bottom-nav-inner">
          <button className={`nav-tab ${tab === 'feed' ? 'active' : ''}`} onClick={() => setTab('feed')}>进度</button>
          <button className={`nav-tab ${tab === 'approvals' ? 'active' : ''}`} onClick={() => setTab('approvals')}>
            审批{approvalsCount > 0 ? ` (${approvalsCount})` : ''}
          </button>
          <button className={`nav-tab ${tab === 'connect' ? 'active' : ''}`} onClick={() => setTab('connect')}>连接</button>
        </div>
      </nav>
    </div>
  );
}

const VALID_SESSION_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);

function parseRemoteSessionInfo(body: unknown): RemoteSessionInfoResponse | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const r = body as Record<string, unknown>;
  if (r.ok !== true || typeof r.host_id !== 'string' || typeof r.device_id !== 'string') return null;
  if (!VALID_SESSION_ROLES.has(r.role as DeviceRole)) return null;
  if (r.allowed_projects !== null && !Array.isArray(r.allowed_projects)) return null;
  if (!Number.isSafeInteger(r.key_epoch) || !Number.isSafeInteger(r.host_key_epoch) || !Number.isSafeInteger(r.access_revision)) {
    return null;
  }
  return {
    ok: true,
    host_id: r.host_id,
    device_id: r.device_id,
    role: r.role as DeviceRole,
    allowed_projects: r.allowed_projects === null
      ? null
      : (r.allowed_projects as unknown[]).filter((v): v is string => typeof v === 'string'),
    key_epoch: r.key_epoch as number,
    host_key_epoch: r.host_key_epoch as number,
    access_revision: r.access_revision as number,
    ticket_renewal_enabled: Boolean(r.ticket_renewal_enabled),
  };
}

function parseRenewResponse(body: unknown): RemoteTicketRenewResponse | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const r = body as Record<string, unknown>;
  if (r.ok !== true || typeof r.relay_ticket !== 'string' || !r.relay_ticket) return null;
  if (typeof r.host_id !== 'string' || typeof r.device_id !== 'string') return null;
  if (!VALID_SESSION_ROLES.has(r.role as DeviceRole)) return null;
  if (r.allowed_projects !== null && !Array.isArray(r.allowed_projects)) return null;
  if (
    !Number.isSafeInteger(r.key_epoch)
    || !Number.isSafeInteger(r.access_revision)
    || !Number.isSafeInteger(r.expires_at)
    || !Number.isSafeInteger(r.issued_ttl_sec)
  ) return null;
  return {
    ok: true,
    relay_ticket: r.relay_ticket,
    host_id: r.host_id,
    device_id: r.device_id,
    role: r.role as DeviceRole,
    allowed_projects: r.allowed_projects === null
      ? null
      : (r.allowed_projects as unknown[]).filter((v): v is string => typeof v === 'string'),
    key_epoch: r.key_epoch as number,
    access_revision: r.access_revision as number,
    expires_at: r.expires_at as number,
    issued_ttl_sec: r.issued_ttl_sec as number,
  };
}

function extract403ErrorCode(body: unknown): string {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return '';
  const rec = body as Record<string, unknown>;
  if (typeof rec.error === 'string') return rec.error;
  if (typeof rec.code === 'string') return rec.code;
  return '';
}

function isRemoteSessionTransport(transport: RemoteTransport | null | undefined): boolean {
  return transport?.capabilities?.remoteSession === true;
}

interface S7SessionBridge {
  authGenRef: React.RefObject<ProfileGenerationGuard>;
  authResetKey: number;
  bumpAuthGen: () => number;
  fenceCoordinator: AccessFenceCoordinator;
  activeFence: AccessFenceEntry | null;
  activeFenceRef: React.RefObject<AccessFenceEntry | null>;
  fenceStorageError: boolean;
  leadershipState: TabLeadershipState | null;
  leadershipStateRef: React.RefObject<TabLeadershipState | null>;
  leadershipCtrlRef: React.RefObject<TabLeadershipController | null>;
  canOpenTransport: boolean;
  takeoverEpoch: number;
  manualTakeover: () => void;
  sessionRole: DeviceRole | null;
  sessionRoleRef: React.RefObject<DeviceRole | null>;
  allowedProjects: string[] | null;
  allowedProjectsRef: React.RefObject<string[] | null>;
  effectiveVisibleProjects: string[];
  effectiveVisibleProjectsRef: React.RefObject<string[]>;
  projectsReconciling: boolean;
  projectsReconcilingRef: React.RefObject<boolean>;
  emptyIntersection: boolean;
  emptyIntersectionRef: React.RefObject<boolean>;
  pendingManualProjectSwitch: boolean;
  pendingManualProjectSwitchRef: React.RefObject<boolean>;
  accessRevisionRef: React.RefObject<number | null>;
  ticketRenewalEnabled: boolean;
  pendingRetirementEntries: SavedHostEntry[];
  setPendingRetirementEntries: (entries: SavedHostEntry[]) => void;
  isProjectScopeAllowed: (projectId: string | null) => boolean;
  applyTerminalFence: (kind: 'revoked' | 'key_rotation_required', reason?: string) => void;
  applyNonTerminalFence: (args: {
    kind: 'role_downgraded' | 'project_forbidden';
    projectId?: string | null;
    role?: DeviceRole;
    allowedProjects?: string[] | null;
    accessRevision?: number;
    pendingReconcile?: boolean;
    reason?: string;
  }) => void;
  onOnlineSessionReady: (transport: RemoteTransport, gen: number, triggerFeed: (projectId?: string | null) => void) => Promise<void>;
  onAccessUpdated: (transport: RemoteTransport, gen: number, payload: AccessUpdatedEventPayload, triggerFeed: (projectId?: string | null) => void) => Promise<void>;
  onForbidden403: (transport: RemoteTransport, gen: number, body: unknown, projectId: string | null, triggerFeed: (projectId?: string | null) => void) => void;
  retryProjects: (transport: RemoteTransport | null, gen: number, triggerFeed: (projectId?: string | null) => void) => Promise<void>;
  selectRestrictedProject: (projectId: string, triggerFeed: (projectId: string) => void) => void;
  checkPreWriteAllowed: (profile: ConnectionProfile | null, projectId: string | null) => boolean;
  verifyPreWriteAuthorization: (args: {
    transport: RemoteTransport | null;
    profile: ConnectionProfile | null;
    projectId: string | null;
    writeKind: 'approval' | 'voice_intake' | 'voice_transcribe' | 'webpush_manage';
  }) => Promise<{ ok: true } | { ok: false; notice: string }>;
  resetForProfile: (profile: ConnectionProfile | null) => void;
  onTransportReset: () => void;
  applyRenewedMetadata: (
    res: RemoteTicketRenewResponse,
    profile: ConnectionProfile,
    transport: RemoteTransport,
    guards: { capturedGen: number; capturedAuthGen: number },
  ) => Promise<boolean>;
}

interface RemoteSessionOptions {
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  storage?: StorageLike;
  locks?: LockManagerLike;
  windowTarget?: WindowLike;
  freeze: FreezeCoordinator;
  writeFreezeRef: React.RefObject<WriteFreezeState>;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  liveFeedRef: React.RefObject<BoundFeedState | null>;
  localActiveEntryIdRef?: React.RefObject<string | null>;
  activeProjectIdRef?: React.RefObject<string | null>;
  profileRef?: React.RefObject<ConnectionProfile | null>;
  navSettledHandlerRef?: React.RefObject<(() => void) | null>;
  syncDerivedDecisionBlock?: () => void;
  routeAgreement?: () => boolean;
  disposeLiveTransportRef?: React.RefObject<(() => void) | null>;
  identityResetBarrierRef?: React.RefObject<boolean>;
  onSessionEstablished?: () => void;
  onDecisionHandlerChange?: (handler: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null) => void;
  s7?: S7SessionBridge;
}

function createSessionTransportForProfile(
  profile: ConnectionProfile,
  transportFactory: ((profile: ConnectionProfile) => RemoteTransport) | undefined,
  storage?: StorageLike,
  locks?: LockManagerLike,
): RemoteTransport {
  if (transportFactory) return transportFactory(profile);
  return profile.mode === 'direct_http'
    ? new DirectHttpTransport(profile.directBaseUrl, profile.directToken)
    : new E2eeWssTransport(profile, { storage, locks });
}

function createSessionTransport(profile: ConnectionProfile, options: RemoteSessionOptions): RemoteTransport {
  return createSessionTransportForProfile(profile, options.transportFactory, options.storage, options.locks);
}

function syncSessionDecisionAuth(
  decisionAuthRef: React.RefObject<DecisionAuthState>,
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
  gen: number,
): void {
  decisionAuthRef.current = {
    blocked: decisionAuthRef.current.blocked,
    generation: gen,
    feedGeneration: null,
    liveFeedNonce: null,
    entryId: profile ? deriveHostEntryId(profile) : null,
    hostId: profile?.hostId ?? null,
    projectId: activeProjectId,
  };
}

function acceptBoundFeed(args: {
  body: MobileFeedSnapshot;
  gen: number;
  projectId: string | null;
  profile: ConnectionProfile | null;
  feedAcceptNonceRef: React.MutableRefObject<number>;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  liveFeedRef: React.RefObject<BoundFeedState | null>;
  setFeedState: (state: BoundFeedState | null) => void;
}): void {
  const nonce = args.feedAcceptNonceRef.current + 1;
  args.feedAcceptNonceRef.current = nonce;
  const bound: BoundFeedState = {
    feed: args.body,
    generation: args.gen,
    feedNonce: nonce,
    hostId: args.profile?.hostId ?? args.body.host_id,
    entryId: args.profile ? deriveHostEntryId(args.profile) : null,
    projectId: args.projectId,
  };
  args.liveFeedRef.current = bound;
  if (args.decisionAuthRef.current.generation === args.gen) {
    args.decisionAuthRef.current.liveFeedNonce = nonce;
    args.decisionAuthRef.current.feedGeneration = args.gen;
  }
  args.setFeedState(bound);
}

function clearBoundFeed(
  decisionAuthRef: React.RefObject<DecisionAuthState>,
  liveFeedRef: React.RefObject<BoundFeedState | null>,
  setFeedState: (state: BoundFeedState | null) => void,
): void {
  liveFeedRef.current = null;
  setFeedState(null);
  decisionAuthRef.current.feedGeneration = null;
  decisionAuthRef.current.liveFeedNonce = null;
}

function startSessionTransportBinding(args: {
  profile: ConnectionProfile | null;
  gen: number;
  options: RemoteSessionOptions;
  setTab: (tab: Tab) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setConnState: (state: ConnectionStatus) => void;
  setSessionBinding: (binding: { transport: RemoteTransport; gen: number } | null) => void;
  refresh: (active: RemoteTransport, gen: number, projectId?: string | null) => void;
}): () => void {
  if (!args.profile) {
    args.setTab('connect');
    return () => undefined;
  }
  if (args.options.identityResetBarrierRef?.current) return () => undefined;
  const s7 = args.options.s7;
  if (s7 && s7.activeFenceRef.current && isTerminalAccessFence(s7.activeFenceRef.current.kind)) {
    const kind = s7.activeFenceRef.current.kind;
    args.setConnState(
      kind === 'key_rotation_required'
        ? { connected: false, hostOnline: false, note: '宿主机密钥已轮换，请重新配对', phase: 'key_rotation_required', closeCode: 4004 }
        : { connected: false, hostOnline: false, note: '设备已被吊销', phase: 'revoked', closeCode: 4003 },
    );
    return () => undefined;
  }
  if (s7 && args.profile.mode === 'relay_e2ee' && !s7.canOpenTransport) {
    args.setDraft(args.profile);
    args.setConnState({
      connected: false,
      hostOnline: false,
      note: '其他标签页正在保持连接（待机中）',
      phase: 'standby_other_tab',
    });
    return () => undefined;
  }
  args.setDraft(args.profile);
  const next = createSessionTransport(args.profile, args.options);
  const unsub = subscribeSessionTransport({
    transport: next,
    gen: args.gen,
    guard: args.options.generationRef.current,
    setConnState: args.setConnState,
    s7,
    refresh: (projectId) => { args.refresh(next, args.gen, projectId); },
  });
  let disposed = false;
  const dispose = () => {
    if (disposed) return;
    disposed = true;
    unsub();
    next.close();
    const disposeRef = args.options.disposeLiveTransportRef;
    if (disposeRef && disposeRef.current === dispose) disposeRef.current = null;
  };
  if (args.options.disposeLiveTransportRef) args.options.disposeLiveTransportRef.current = dispose;
  args.setSessionBinding({ transport: next, gen: args.gen });
  return dispose;
}

function subscribeSessionTransport(args: {
  transport: RemoteTransport;
  gen: number;
  guard: ProfileGenerationGuard;
  refresh: (projectId?: string | null) => void;
  setConnState: (state: ConnectionStatus) => void;
  s7?: S7SessionBridge;
}): () => void {
  const tracker = createAutoRefreshTracker();
  let disposed = false;
  const triggerRefresh = (projectId?: string | null) => {
    if (!disposed && args.guard.isCurrent(args.gen)) args.refresh(projectId);
  };
  const unStatus = args.transport.onStatus((st) => {
    if (!args.guard.isCurrent(args.gen)) return;
    args.setConnState(st);
    if (args.s7) {
      if (st.phase === 'revoked' && isRemoteSessionTransport(args.transport)) {
        args.s7.applyTerminalFence('revoked', 'ws_4003');
        return;
      }
      if (st.phase === 'key_rotation_required') {
        args.s7.applyTerminalFence('key_rotation_required', 'ws_4004');
        return;
      }
      if (st.phase === 'replaced') {
        args.s7.leadershipCtrlRef.current?.onWsReplaced4001();
        return;
      }
    }
    if (tracker.onStatus(st)) {
      if (args.s7 && isRemoteSessionTransport(args.transport)) {
        void args.s7.onOnlineSessionReady(args.transport, args.gen, triggerRefresh);
      } else {
        triggerRefresh();
      }
    }
  });
  const unEvent = args.transport.onEvent((evt) => {
    if (!args.guard.isCurrent(args.gen)) return;
    if (args.s7 && isAccessUpdatedEvent(evt)) {
      void args.s7.onAccessUpdated(args.transport, args.gen, evt.payload, triggerRefresh);
      return;
    }
    triggerRefresh();
  });
  return () => {
    disposed = true;
    unStatus();
    unEvent();
  };
}

async function dispatchSessionDecision(args: {
  active: RemoteTransport;
  capturedGen: number;
  guard: ProfileGenerationGuard;
  s7?: S7SessionBridge;
  item: MobileApprovalItem;
  decision: 'approve' | 'reject';
  feedState: BoundFeedState | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  routeAgreement?: boolean;
  currentRouteAgreement?: () => boolean;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  liveFeedRef: React.RefObject<BoundFeedState | null>;
  localActiveEntryIdRef: React.RefObject<string | null>;
  activeProjectIdRef: React.RefObject<string | null>;
  writeFreezeRef: React.RefObject<WriteFreezeState>;
  tracker: ApprovalSubmissionTracker;
  bumpTracker: () => void;
  onNotice: (text: string) => void;
  onRefresh: () => Promise<boolean>;
}): Promise<boolean> {
  const live = args.liveFeedRef.current;
  const bound = args.feedState;
  const localEntryId = args.localActiveEntryIdRef.current;
  const activeProjectId = args.activeProjectIdRef.current;
  if (args.s7 && !args.s7.checkPreWriteAllowed(args.profile, activeProjectId)) return false;
  if (
    args.writeFreezeRef.current.frozen
    || args.decisionAuthRef.current.blocked
    || live === null || bound === null
    || live.feedNonce !== bound.feedNonce
    || live.generation !== bound.generation
    || live.entryId !== localEntryId
    || bound.entryId !== localEntryId
    || live.projectId !== activeProjectId
    || bound.projectId !== activeProjectId
    || args.routeAgreement === false
    || !(args.currentRouteAgreement?.() ?? true)
  ) return false;
  const decisionArgs: GuardedApprovalDecisionArgs = {
    transport: args.active,
    guard: args.guard,
    gen: args.capturedGen,
    item: args.item,
    decision: args.decision,
    feed: bound.feed,
    profile: args.profile,
    activeProjectId: args.activeProjectId,
    ambiguousDeepLink: args.ambiguousDeepLink,
    routeAgreement: args.routeAgreement,
    feedState: bound,
    hasAmbiguousDeepLink: Boolean(args.ambiguousDeepLink),
    writeFrozen: args.writeFreezeRef.current.frozen,
    liveAuth: {
      live: args.decisionAuthRef.current,
      entryId: args.profile ? deriveHostEntryId(args.profile) : null,
      hostId: args.profile?.hostId ?? null,
      projectId: args.activeProjectId,
    },
    onNotice: args.onNotice,
    onRefresh: args.onRefresh,
  };
  if (!canDispatchGuardedDecision(decisionArgs)) return false;
  if (args.s7) {
    const preAuthGen = args.s7.authGenRef.current.current();
    const verified = await args.s7.verifyPreWriteAuthorization({
      transport: args.active,
      profile: args.profile,
      projectId: activeProjectId ?? bound.feed.project_id,
      writeKind: 'approval',
    });
    if (!verified.ok) {
      args.onNotice(verified.notice);
      return false;
    }
    if (!args.guard.isCurrent(args.capturedGen) || !args.s7.authGenRef.current.isCurrent(preAuthGen)) {
      return false;
    }
  }
  return submitTrackedDecision({
    active: args.active, capturedGen: args.capturedGen, guard: args.guard,
    authGenGuard: args.s7?.authGenRef.current,
    tracker: args.tracker, entryId: localEntryId, bumpTracker: args.bumpTracker,
    item: args.item, decision: args.decision, feed: bound.feed,
    activeProjectId: args.activeProjectId, onNotice: args.onNotice,
    onForbidden403: args.s7 && isRemoteSessionTransport(args.active)
      ? (body) => args.s7!.onForbidden403(
        args.active, args.capturedGen, body, args.activeProjectId, () => { void args.onRefresh(); },
      )
      : undefined,
    onRefresh: args.onRefresh,
  });
}

function createSessionDecisionHandler(args: {
  sessionBinding: { transport: RemoteTransport; gen: number } | null;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  options: RemoteSessionOptions;
  feedState: BoundFeedState | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  setNotice: (notice: string | null) => void;
  refreshFeed: (active: RemoteTransport | null, gen?: number, projectId?: string | null, manual?: boolean) => Promise<boolean>;
}): (item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void> {
  return async (item, decision) => {
    const active = args.sessionBinding?.transport ?? null;
    const capturedGen = args.sessionBinding?.gen ?? 0;
    if (!active || !args.generationRef.current.isCurrent(capturedGen)) return;
    const routeAgreement = args.options.routeAgreement?.() ?? true;
    if (!routeAgreement) return;
    await dispatchSessionDecision({
      active, capturedGen, guard: args.generationRef.current, s7: args.options.s7,
      item, decision, feedState: args.feedState,
      profile: args.profile, activeProjectId: args.activeProjectId, ambiguousDeepLink: args.ambiguousDeepLink,
      routeAgreement, currentRouteAgreement: args.options.routeAgreement,
      decisionAuthRef: args.options.decisionAuthRef, liveFeedRef: args.options.liveFeedRef,
      localActiveEntryIdRef: args.options.localActiveEntryIdRef ?? { current: null },
      activeProjectIdRef: args.options.activeProjectIdRef ?? { current: args.activeProjectId },
      writeFreezeRef: args.options.writeFreezeRef,
      tracker: args.options.freeze.approvalTrackerRef.current,
      bumpTracker: args.options.freeze.bumpTracker,
      onNotice: (text) => args.setNotice(text),
      onRefresh: () => args.refreshFeed(active, capturedGen, args.activeProjectId, false),
    });
  };
}

function rebindSessionGeneration(args: {
  sessionBinding: { transport: RemoteTransport; gen: number } | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  options: RemoteSessionOptions;
  setSessionBinding: (binding: { transport: RemoteTransport; gen: number } | null) => void;
  refreshFeed: (active: RemoteTransport | null, gen?: number, projectId?: string | null) => Promise<boolean>;
}): void {
  const active = args.sessionBinding?.transport ?? null;
  if (!active || args.options.freeze.primaryAuthBlockedRef.current) return;
  const currentProfile = args.options.profileRef?.current ?? args.profile;
  if (!sameConnectionProfile(currentProfile, args.profile)
    || (args.options.activeProjectIdRef?.current ?? args.activeProjectId) !== args.activeProjectId) return;
  const gen = args.generationRef.current.current();
  syncSessionDecisionAuth(args.options.decisionAuthRef, args.profile, args.activeProjectId, gen);
  args.setSessionBinding({ transport: active, gen });
  args.options.syncDerivedDecisionBlock?.();
  void args.refreshFeed(active, gen, args.activeProjectId);
}

interface ConnStatusSinkArgs {
  freeze: FreezeCoordinator;
  writeFreezeRef: React.RefObject<WriteFreezeState>;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  liveFeedRef: React.RefObject<BoundFeedState | null>;
  profile: ConnectionProfile | null;
  connStateRef: React.RefObject<ConnectionStatus>;
  setConnState: (state: ConnectionStatus) => void;
  syncDerivedDecisionBlock?: () => void;
}

function applySessionConnStatus(args: ConnStatusSinkArgs, next: ConnectionStatus): void {
  const prev = args.connStateRef.current;
  args.setConnState(next);
  args.connStateRef.current = next;
  const wasOnline = prev.connected && prev.hostOnline && prev.phase !== 'revoked';
  const isOnline = next.connected && next.hostOnline && next.phase !== 'revoked';
  const freezeTrigger = !next.connected || !next.hostOnline || next.phase === 'revoked'
    || (!wasOnline && isOnline);
  if (!freezeTrigger) return;
  args.freeze.onConnFreezeChange();
  args.liveFeedRef.current = null;
  args.decisionAuthRef.current.liveFeedNonce = null;
  args.decisionAuthRef.current.feedGeneration = null;
  args.writeFreezeRef.current = deriveWriteFreezeState({
    isBrowserOnline: args.freeze.isBrowserOnlineRef.current,
    connState: next,
    feedIsStale: args.freeze.feedIsStaleRef.current,
    authBlocked: args.freeze.primaryAuthBlockedRef.current,
    hasProfile: args.profile !== null,
  });
  args.syncDerivedDecisionBlock?.();
}

function useBrowserOnlineFreeze(args: {
  windowTarget?: WindowLike;
  freeze: FreezeCoordinator;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  liveFeedRef: React.RefObject<BoundFeedState | null>;
  onOnline: () => void;
  onOffline?: () => void;
}): void {
  const onOnlineRef = useRef(args.onOnline);
  onOnlineRef.current = args.onOnline;
  const onOfflineRef = useRef(args.onOffline);
  onOfflineRef.current = args.onOffline;
  useEffect(() => {
    if (!args.windowTarget?.addEventListener) return;
    const onOnline = () => {
      args.freeze.setBrowserOnline(true);
      args.freeze.onConnFreezeChange();
      args.liveFeedRef.current = null;
      args.decisionAuthRef.current.liveFeedNonce = null;
      onOnlineRef.current();
    };
    const onOffline = () => {
      args.freeze.setBrowserOnline(false);
      args.freeze.onConnFreezeChange();
      args.liveFeedRef.current = null;
      args.decisionAuthRef.current.liveFeedNonce = null;
      onOfflineRef.current?.();
    };
    args.windowTarget.addEventListener('online', onOnline);
    args.windowTarget.addEventListener('offline', onOffline);
    return () => {
      args.windowTarget?.removeEventListener?.('online', onOnline);
      args.windowTarget?.removeEventListener?.('offline', onOffline);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [args.windowTarget]);
}

interface SessionRefreshArgs {
  transport: RemoteTransport | null;
  gen: number;
  projectId: string | null;
  manual: boolean;
  profile: ConnectionProfile | null;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  options: RemoteSessionOptions;
  feedAcceptNonceRef: React.MutableRefObject<number>;
  feedState: BoundFeedState | null;
  setFeedState: (state: BoundFeedState | null) => void;
  setNotice: (notice: string) => void;
  syncFreezeState: (nextConn?: ConnectionStatus) => void;
}

function settleSessionFeedRefresh(
  args: SessionRefreshArgs,
  token: RefreshGenerationToken,
  refreshOk: boolean,
  feed: MobileFeedSnapshot | null,
): void {
  const freeze = args.options.freeze;
  if (!freeze.refreshGenRef.current.isCurrent(token)) return;
  if (refreshOk) {
    freeze.setFeedIsStale(false);
  } else {
    args.options.liveFeedRef.current = null;
    args.options.decisionAuthRef.current.feedGeneration = null;
    args.options.decisionAuthRef.current.liveFeedNonce = null;
    freeze.setFeedIsStale(true);
    args.syncFreezeState();
  }
  const notices = freeze.approvalTrackerRef.current.reconcileWithFeed(
    args.options.localActiveEntryIdRef?.current ?? '',
    feed ?? args.feedState?.feed ?? null,
    { manual: args.manual, refreshOk },
  );
  if (notices.length > 0) {
    freeze.bumpTracker();
    const text = notices.find((n) => n.notice)?.notice;
    if (text && args.generationRef.current.isCurrent(args.gen)) args.setNotice(text);
  }
  args.syncFreezeState();
}

async function runSessionFeedRefresh(args: SessionRefreshArgs): Promise<boolean> {
  if (!args.transport) return false;
  const s7 = args.options.s7;
  if (s7 && !s7.isProjectScopeAllowed(args.projectId)) return false;
  if (s7 && s7.activeFenceRef.current && isTerminalAccessFence(s7.activeFenceRef.current.kind)) return false;
  return executeFreezeGuardedFeedRefresh({
    transport: args.transport,
    profileGenGuard: args.generationRef.current,
    profileGen: args.gen,
    authGenGuard: s7?.authGenRef.current,
    refreshGen: args.options.freeze.refreshGenRef.current,
    profile: args.profile,
    activeProjectId: args.projectId,
    onApply: (body) => acceptBoundFeed({
      body, gen: args.gen, projectId: args.projectId, profile: args.profile,
      feedAcceptNonceRef: args.feedAcceptNonceRef,
      decisionAuthRef: args.options.decisionAuthRef,
      liveFeedRef: args.options.liveFeedRef,
      setFeedState: args.setFeedState,
    }),
    onClear: () => clearBoundFeed(args.options.decisionAuthRef, args.options.liveFeedRef, args.setFeedState),
    onNotice: (text) => { if (args.generationRef.current.isCurrent(args.gen)) args.setNotice(text); },
    onForbidden403: s7 && isRemoteSessionTransport(args.transport)
      ? (body) => s7.onForbidden403(
        args.transport!, args.gen, body, args.projectId,
        (nextProj) => { void runSessionFeedRefresh({ ...args, projectId: nextProj ?? args.projectId }); },
      )
      : undefined,
    onSettled: (token, ok, feed) => settleSessionFeedRefresh(args, token, ok, feed),
  });
}

function deriveSessionWriteFreeze(
  freeze: FreezeCoordinator,
  connState: ConnectionStatus,
  profile: ConnectionProfile | null,
  s7?: S7SessionBridge,
  activeProjectId?: string | null,
): WriteFreezeState {
  const restrictedBlocked = s7
    ? !s7.isProjectScopeAllowed(activeProjectId ?? null) || s7.emptyIntersectionRef.current || s7.pendingManualProjectSwitchRef.current
    : false;
  const standby = s7?.leadershipStateRef.current?.role === 'standby_other_tab';
  return deriveWriteFreezeState({
    isBrowserOnline: freeze.isBrowserOnlineRef.current,
    connState,
    feedIsStale: freeze.feedIsStaleRef.current,
    authBlocked: freeze.primaryAuthBlockedRef.current || Boolean(s7?.fenceStorageError),
    hasProfile: profile !== null,
    role: s7?.sessionRoleRef.current ?? null,
    accessFenceKind: s7?.activeFenceRef.current?.kind ?? null,
    activeProjectId: activeProjectId ?? null,
    forbiddenProjects: s7?.activeFenceRef.current?.forbiddenProjects ?? null,
    projectScopeBlocked: restrictedBlocked,
    standbyOtherTab: standby,
  });
}

function useSessionProjectRebindEffect(args: {
  activeProjectId: string | null;
  transport: RemoteTransport | null;
  profile: ConnectionProfile | null;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  connStateRef: React.RefObject<ConnectionStatus>;
  options: RemoteSessionOptions;
  setFeedState: (state: BoundFeedState | null) => void;
  setSessionBinding: (binding: { transport: RemoteTransport; gen: number } | null) => void;
  syncFreezeState: () => void;
  refreshFeed: (active: RemoteTransport | null, gen?: number, projectId?: string | null) => Promise<boolean>;
}): void {
  const prevProfileRef = useRef<ConnectionProfile | null>(args.profile);
  const prevProjectRef = useRef<string | null>(args.activeProjectId);
  useEffect(() => {
    const profileChanged = prevProfileRef.current !== args.profile;
    const projectChanged = prevProjectRef.current !== args.activeProjectId;
    prevProfileRef.current = args.profile;
    prevProjectRef.current = args.activeProjectId;
    if (profileChanged || !projectChanged) return;
    if (!args.transport) {
      args.options.onSessionEstablished?.();
      return;
    }
    const gen = args.generationRef.current.current();
    args.options.s7?.bumpAuthGen();
    args.options.freeze.onProfileScopeChange();
    syncSessionDecisionAuth(args.options.decisionAuthRef, args.profile, args.activeProjectId, gen);
    args.options.liveFeedRef.current = null;
    args.setFeedState(null);
    args.setSessionBinding({ transport: args.transport, gen });
    args.options.onSessionEstablished?.();
    args.syncFreezeState();
    if (args.connStateRef.current.connected && args.connStateRef.current.hostOnline) {
      void args.refreshFeed(args.transport, gen, args.activeProjectId);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [args.profile, args.activeProjectId]);
}

function useRemoteSession(
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
  sessionEpoch: number,
  ambiguousDeepLink: AmbiguousDeepLink | null,
  options: RemoteSessionOptions,
  setTab: (tab: Tab) => void,
  setDraft: (profile: ConnectionProfile | null) => void,
) {
  const [sessionBinding, setSessionBinding] = useState<{ transport: RemoteTransport; gen: number } | null>(null);
  const [connState, setConnState] = useState<ConnectionStatus>(INITIAL_CONN_STATE);
  const connStateRef = useRef(connState);
  connStateRef.current = connState;
  const [feedState, setFeedState] = useState<BoundFeedState | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const feedAcceptNonceRef = useRef(0);
  const generationRef = options.generationRef;
  const transport = sessionBinding?.transport ?? null;
  const sessionGen = sessionBinding?.gen ?? 0;
  const s7 = options.s7;
  const syncFreezeState = (nextConn: ConnectionStatus = connStateRef.current) => {
    options.writeFreezeRef.current = deriveSessionWriteFreeze(
      options.freeze, nextConn, profile, s7, options.activeProjectIdRef?.current ?? activeProjectId,
    );
    options.syncDerivedDecisionBlock?.();
  };
  const applyConnStatus = (next: ConnectionStatus) => applySessionConnStatus({
    freeze: options.freeze, writeFreezeRef: options.writeFreezeRef,
    decisionAuthRef: options.decisionAuthRef, liveFeedRef: options.liveFeedRef,
    profile, connStateRef, setConnState, syncDerivedDecisionBlock: options.syncDerivedDecisionBlock,
  }, next);
  const refreshFeed = (
    active: RemoteTransport | null = transport,
    gen = generationRef.current.current(),
    projectId: string | null = options.activeProjectIdRef?.current ?? activeProjectId,
    manual = false,
  ): Promise<boolean> => runSessionFeedRefresh({
    transport: active, gen, projectId, manual, profile, generationRef, options,
    feedAcceptNonceRef, feedState, setFeedState, setNotice, syncFreezeState,
  });
  const refreshFeedWithOptions = (opts: { manual?: boolean } = {}) =>
    refreshFeed(undefined, undefined, undefined, opts.manual ?? false);
  useBrowserOnlineFreeze({
    windowTarget: options.windowTarget, freeze: options.freeze,
    decisionAuthRef: options.decisionAuthRef, liveFeedRef: options.liveFeedRef,
    onOnline: () => { syncFreezeState(); void refreshFeed(); },
    onOffline: () => { syncFreezeState(); },
  });
  const canOpen = s7 ? s7.canOpenTransport : true;
  const takeoverEpoch = s7 ? s7.takeoverEpoch : 0;
  useEffect(() => {
    const gen = generationRef.current.advance();
    options.freeze.onProfileScopeChange();
    syncSessionDecisionAuth(options.decisionAuthRef, profile, options.activeProjectIdRef?.current ?? activeProjectId, gen);
    setConnState(INITIAL_CONN_STATE);
    connStateRef.current = INITIAL_CONN_STATE;
    syncFreezeState(INITIAL_CONN_STATE);
    options.liveFeedRef.current = null;
    setFeedState(null);
    setSessionBinding(null);
    const dispose = startSessionTransportBinding({
      profile, gen, options, setTab, setDraft, setConnState: applyConnStatus, setSessionBinding,
      refresh: (active, activeGen, proj) => {
        void refreshFeed(active, activeGen, proj !== undefined ? proj : (options.activeProjectIdRef?.current ?? activeProjectId));
      },
    });
    options.onSessionEstablished?.();
    return () => {
      generationRef.current.advance();
      options.s7?.onTransportReset();
      dispose();
      options.liveFeedRef.current = null;
      setSessionBinding(null);
      if (options.decisionAuthRef.current.generation === gen) options.decisionAuthRef.current.liveFeedNonce = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile, sessionEpoch, canOpen, takeoverEpoch]);
  useSessionProjectRebindEffect({
    activeProjectId, transport, profile, generationRef, connStateRef,
    options, setFeedState, setSessionBinding, syncFreezeState, refreshFeed,
  });
  if (options.navSettledHandlerRef) {
    options.navSettledHandlerRef.current = () => rebindSessionGeneration({
      sessionBinding, profile, activeProjectId, generationRef, options, setSessionBinding, refreshFeed,
    });
  }
  const handleDecision = createSessionDecisionHandler({
    sessionBinding, generationRef, options, feedState, profile, activeProjectId, ambiguousDeepLink, setNotice, refreshFeed,
  });
  useEffect(() => {
    options.onDecisionHandlerChange?.(handleDecision);
    return () => options.onDecisionHandlerChange?.(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [handleDecision, options.onDecisionHandlerChange]);
  return {
    transport, sessionGen, connState, connStateRef, feedState, setFeedState, notice, setNotice,
    generationRef, refreshFeed, refreshFeedWithOptions, handleDecision, applyConnStatus, syncFreezeState,
  };
}

interface DeviceBootstrapArgs {
  storage?: StorageLike;
  locks?: LockManagerLike;
  windowTarget?: WindowLike;
  identityEpochRef?: React.RefObject<number>;
  mutationGuard: AppMutationGuard;
  s7?: S7SessionBridge;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  syncDerivedDecisionBlock: () => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
  setMissingHostId?: (hostId: string | null) => void;
  setDeviceKeys: (keys: ExportedX25519KeyPair | null) => void;
}

interface BootstrapCommitGuard {
  mutationGuard: AppMutationGuard;
  isStale: () => boolean;
  shouldCommit: () => boolean;
}

interface PendingClearStart {
  startIdentityEpoch: number;
  startBootGen: number;
  startedWithPendingClear: boolean;
  isStale: () => boolean;
}

async function finishPendingHostBookClear(
  args: DeviceBootstrapArgs,
  keys: ExportedX25519KeyPair,
  start: PendingClearStart,
): Promise<boolean> {
  const { storage, locks, mutationGuard: guard } = args;
  const epochMatches = () => !start.isStale() && guard.identityEpochRef.current === start.startIdentityEpoch;
  const keysMatch = () => readPersistedDeviceKeyPair(storage)?.publicKey === keys.publicKey;
  const canCommit = () => epochMatches() && keysMatch() && isHostBookClearPending(storage);
  const completeIdempotently = () => {
    args.setDeviceKeys(keys);
    args.setDraft(buildDefaultProfileForKeys(keys));
    args.setHostBook(loadHostProfileBook(storage));
    guard.identityResetBarrierRef.current = false;
    args.syncDerivedDecisionBlock();
    return true;
  };
  const completedExternally = () => epochMatches() && keysMatch() && !isHostBookClearPending(storage);
  if (start.startedWithPendingClear && completedExternally()) return completeIdempotently();
  if (!isHostBookClearPending(storage)) return false;
  try {
    const cleared = await clearHostProfileBookLocked({ storage, locks, shouldCommit: canCommit });
    if (start.isStale() || guard.identityEpochRef.current !== start.startIdentityEpoch) return false;
    const completed = await markHostBookClearComplete(keys.publicKey, storage, locks);
    if (!completed || start.isStale() || guard.identityEpochRef.current !== start.startIdentityEpoch) return false;
    const persisted = readPersistedDeviceKeyPair(storage);
    if (!persisted || persisted.publicKey !== keys.publicKey || isHostBookClearPending(storage)) return false;
    args.setDeviceKeys(keys);
    args.setDraft(buildDefaultProfileForKeys(keys));
    args.setHostBook(cleared);
    guard.identityResetBarrierRef.current = false;
    args.syncDerivedDecisionBlock();
    return true;
  } catch {
    if (!epochMatches()) return false;
    if (completedExternally()) return completeIdempotently();
    guard.identityResetBarrierRef.current = true;
    args.setDeviceKeys(keys);
    args.setProfile(null);
    args.syncDerivedDecisionBlock();
    return true;
  }
}

async function reconcileBootstrapActiveProfile(args: {
  book: HostProfileBook;
  keys: ExportedX25519KeyPair;
  storage?: StorageLike;
  locks?: LockManagerLike;
  commit: BootstrapCommitGuard;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setNotice: (notice: string | null) => void;
}): Promise<void> {
  const guard = args.commit.mutationGuard;
  const localEntryId = guard.localActiveEntryIdRef.current;
  if (localEntryId === null) return;
  const localEntry = args.book.hosts.find((host) => host.id === localEntryId);
  if (!localEntry) return;
  if (guard.missingHostIdRef.current !== null || guard.ambiguousDeepLinkRef.current !== null
    || guard.pendingNavRef.current !== null || !args.commit.shouldCommit()) return;
  const reconciled = reconcileProfileWithDeviceKeys(localEntry.profile, args.keys);
  if (reconciled === localEntry.profile) return;
  const start = beginGuardedWriter(guard, { incrementNav: false, block: false });
  try {
    const nextBook = await upsertHostProfileLocked(args.book, reconciled, {
      storage: args.storage,
      locks: args.locks,
      shouldCommit: () => args.commit.shouldCommit()
        && makeShouldCommit(guard, start.startIdentityEpoch, start.navEpoch)!(),
    });
    if (args.commit.isStale() || !args.commit.shouldCommit()
      || isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
    args.setHostBook(nextBook);
    // Never activate a foreign persisted activeId; only the pinned local entry is normalized.
    args.setProfile(reconciled);
    guard.syncDerivedDecisionBlock();
  } catch {
    if (args.commit.isStale() || isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
    restoreFailedWriterBlock(guard);
    args.setNotice('保存主机配置失败：本地存储不可用');
  }
}

function continuityErrorNotice(error: Extract<ImportPairingContinuityResult, { ok: false }>['error']): string {
  if (error === 'invalid_rotation_proof') return '配对导入失败：密钥轮换证明验证失败，已拒绝替换旧主机';
  if (error === 'rotation_destination_collision') return '配对导入失败：目标主机冲突，已拒绝自动替换';
  if (error === 'host_book_capacity_full') return '已保存主机数量已达上限（20），请先确认替换/移除旧主机后再导入';
  return '配对导入已取消';
}

function handleContinuityPostImport(
  result: Extract<ImportPairingContinuityResult, { ok: true }>,
  s7: S7SessionBridge | undefined,
): string {
  if (result.mode === 'verified_rotation_replaced') {
    if (s7) {
      void s7.fenceCoordinator.removeFence(accessFenceKey(result.replacedProfile));
      s7.setPendingRetirementEntries([]);
    }
    return '已验证密钥轮换证明并自动替换旧主机';
  }
  if (result.mode === 'fresh_recovery_pending_retirement') {
    s7?.setPendingRetirementEntries(result.unresolvedPredecessors);
    return '已导入新主机配置（无轮换证明），请确认是否替换/移除旧主机';
  }
  s7?.setPendingRetirementEntries([]);
  return '已通过配对链接导入配置';
}

async function importBootstrapPendingBundle(args: {
  bundle: NonNullable<Extract<ConsumePairingHashResult, { found: true; ok: true }>['bundle']>;
  keys: ExportedX25519KeyPair;
  storage?: StorageLike;
  locks?: LockManagerLike;
  commit: BootstrapCommitGuard;
  s7?: S7SessionBridge;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
  setMissingHostId?: (hostId: string | null) => void;
}): Promise<void> {
  const guard = args.commit.mutationGuard;
  if (!args.commit.shouldCommit()) return;
  const start = beginGuardedWriter(guard, { incrementNav: false, block: false });
  try {
    const result = await importPairingBundleWithContinuity({
      bundle: args.bundle,
      deviceKeys: args.keys,
      storage: args.storage,
      locks: args.locks,
      shouldCommit: () => args.commit.shouldCommit()
        && makeShouldCommit(guard, start.startIdentityEpoch, start.navEpoch)!(),
    });
    if (args.commit.isStale() || !args.commit.shouldCommit()
      || isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
    if (!result.ok) {
      restoreFailedWriterBlock(guard);
      if (result.error === 'host_book_capacity_full' && result.unresolvedPredecessors?.length) {
        args.s7?.setPendingRetirementEntries(result.unresolvedPredecessors);
      }
      args.setNotice(continuityErrorNotice(result.error));
      return;
    }
    args.setHostBook(result.book);
    args.setProfile(result.profile);
    args.setDraft(result.profile);
    args.setActiveProjectId(null);
    args.setHighlightedApprovalId(null);
    args.setAmbiguousDeepLink(null);
    args.setMissingHostId?.(null);
    args.setTab('feed');
    args.setNotice(handleContinuityPostImport(result, args.s7));
    guard.syncDerivedDecisionBlock();
  } catch (err) {
    if (args.commit.isStale() || isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
    restoreFailedWriterBlock(guard);
    args.setNotice(`配对导入失败：${err instanceof Error ? err.message : '未知错误'}`);
  }
}

function useDeviceBootstrap(args: DeviceBootstrapArgs): void {
  const { storage, locks, windowTarget, identityEpochRef, mutationGuard } = args;
  const pairingRef = useRef<ConsumePairingHashResult | null>(null);
  const bootGenRef = useRef(0);
  useEffect(() => {
    let cancelled = false;
    const bootGen = ++bootGenRef.current;
    const startNavEpoch = mutationGuard.navigationEpochRef.current;
    const startIdentityEpoch = identityEpochRef?.current ?? mutationGuard.identityEpochRef.current;
    const startedWithPendingClear = isHostBookClearPending(storage);
    const isStale = () => cancelled || bootGenRef.current !== bootGen
      || (mutationGuard.identityResetBarrierRef.current && !startedWithPendingClear)
      || (identityEpochRef?.current ?? mutationGuard.identityEpochRef.current) !== startIdentityEpoch;
    const shouldCommit = () => !isStale()
      && mutationGuard.navigationEpochRef.current === startNavEpoch
      && mutationGuard.pendingNavRef.current === null
      && mutationGuard.missingHostIdRef.current === null
      && mutationGuard.ambiguousDeepLinkRef.current === null;
    const commit: BootstrapCommitGuard = { mutationGuard, isStale, shouldCommit };
    if (pairingRef.current === null) {
      const loc = windowTarget?.location;
      pairingRef.current = loc
        ? consumePairingHash(
          { pathname: loc.pathname ?? '/', search: loc.search ?? '', hash: loc.hash ?? '' },
          (url) => windowTarget.history?.replaceState?.(null, '', url),
        )
        : { found: false };
    }
    const pairing = pairingRef.current;
    if (pairing.found && !pairing.ok) args.setNotice(`配对链接无效：${pairing.error}`);
    const pendingBundle = pairing.found && pairing.ok ? pairing.bundle : null;
    void (async () => {
      let keys: ExportedX25519KeyPair;
      try {
        keys = await loadOrCreateDeviceKeyPair(storage, locks);
      } catch {
        if (!isStale()) args.setNotice('本机密钥存储不可用，无法初始化配对身份');
        return;
      }
      if (isStale()) return;
      const clearedPending = await finishPendingHostBookClear(args, keys, {
        startIdentityEpoch, startBootGen: bootGen, startedWithPendingClear, isStale,
      });
      if (isStale()) return;
      if (clearedPending) {
        if (!pendingBundle || mutationGuard.identityResetBarrierRef.current || !shouldCommit()) return;
        await importBootstrapPendingBundle({
          ...args, bundle: pendingBundle, keys, storage, locks, commit,
        });
        return;
      }
      if (mutationGuard.identityResetBarrierRef.current) return;
      args.setDeviceKeys(keys);
      const book = loadHostProfileBook(storage);
      const active = getActiveHostProfile(book);
      if (active || mutationGuard.localActiveEntryIdRef.current !== null) {
        await reconcileBootstrapActiveProfile({
          ...args, book, keys, storage, locks, commit,
        });
      } else {
        const created = bindProfileToDeviceKeys(await createDefaultProfile(storage), keys);
        if (isStale() || !shouldCommit()) return;
        args.setDraft(created);
      }
      if (!pendingBundle || isStale() || !shouldCommit()) return;
      await importBootstrapPendingBundle({
        ...args, bundle: pendingBundle, keys, storage, locks, commit,
      });
    })();
    return () => {
      cancelled = true;
      bootGenRef.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

interface ProfileActionsArgs {
  storage?: StorageLike;
  locks?: LockManagerLike;
  draft: ConnectionProfile | null;
  profile: ConnectionProfile | null;
  deviceKeys: ExportedX25519KeyPair | null;
  generationRef: { current: ProfileGenerationGuard };
  hostBook: HostProfileBook;
  mutationGuard: AppMutationGuard;
  s7?: S7SessionBridge;
  disposeLiveTransportRef: React.RefObject<(() => void) | null>;
  retiredPublicKeyRef: React.RefObject<string | null>;
  setDeviceKeys: (keys: ExportedX25519KeyPair) => void;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setLocalActiveEntryId: (entryId: string | null) => void;
  syncDerivedDecisionBlock: () => void;
  blockIdentityReset: () => void;
  clearFeedState: () => void;
  setSessionEpoch: (update: (epoch: number) => number) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
  setMissingHostId: (hostId: string | null) => void;
}

function copyDevicePublicKey(deviceKeys: ExportedX25519KeyPair | null, setNotice: (notice: string | null) => void) {
  const key = deviceKeys?.publicKey;
  if (!key) return;
  const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined;
  if (!clipboard) {
    setNotice('当前环境不支持自动复制，请手动复制公钥');
    return;
  }
  void clipboard.writeText(key)
    .then(() => setNotice('设备公钥已复制'))
    .catch(() => setNotice('复制失败，请手动复制公钥'));
}

async function importPairingIntoBook(args: {
  raw: string;
  storage?: StorageLike;
  locks?: LockManagerLike;
  deviceKeys: ExportedX25519KeyPair | null;
  generationRef: { current: ProfileGenerationGuard };
  mutationGuard: AppMutationGuard;
  s7?: S7SessionBridge;
  onNotice: (notice: string) => void;
  onApplied: (profile: ConnectionProfile, book: HostProfileBook, notice: string) => void;
}): Promise<void> {
  if (args.mutationGuard.identityResetBarrierRef.current
    || args.mutationGuard.deviceKeysRef.current === null || !args.deviceKeys) {
    args.onNotice('设备密钥尚未就绪');
    return;
  }
  const parsed = parsePairingInput(args.raw);
  if (!parsed.ok) {
    args.onNotice(`配对链接无效：${parsed.error}`);
    return;
  }
  const gen = args.generationRef.current.current();
  const start = beginGuardedWriter(args.mutationGuard);
  try {
    const result = await importPairingBundleWithContinuity({
      bundle: parsed.bundle,
      deviceKeys: args.deviceKeys,
      storage: args.storage,
      locks: args.locks,
      shouldCommit: makeShouldCommit(args.mutationGuard, start.startIdentityEpoch, start.navEpoch),
    });
    if (!args.generationRef.current.isCurrent(gen)
      || isMutationStale(args.mutationGuard, start.startIdentityEpoch, start.navEpoch)) return;
    if (!result.ok) {
      restoreFailedWriterBlock(args.mutationGuard);
      if (result.error === 'host_book_capacity_full' && result.unresolvedPredecessors?.length) {
        args.s7?.setPendingRetirementEntries(result.unresolvedPredecessors);
      }
      args.onNotice(continuityErrorNotice(result.error));
      return;
    }
    args.onApplied(result.profile, result.book, handleContinuityPostImport(result, args.s7));
  } catch (err) {
    if (isMutationStale(args.mutationGuard, start.startIdentityEpoch, start.navEpoch)) return;
    restoreFailedWriterBlock(args.mutationGuard);
    if (args.generationRef.current.isCurrent(gen)) {
      args.onNotice(`配对导入失败：${err instanceof Error ? err.message : '未知错误'}`);
    }
  }
}

async function performLocalDeviceKeyReset(args: ProfileActionsArgs): Promise<void> {
  const {
    storage, locks, profile, deviceKeys, generationRef, mutationGuard,
    disposeLiveTransportRef, retiredPublicKeyRef, setDeviceKeys, setHostBook,
    setProfile, setLocalActiveEntryId, blockIdentityReset, clearFeedState,
    setSessionEpoch, setDraft, setNotice,
  } = args;
  const previousKeys = deviceKeys;
  const previousProfile = profile;
  const clearScope = () => {
    args.setActiveProjectId(null);
    args.setHighlightedApprovalId(null);
    args.setAmbiguousDeepLink(null);
    args.setMissingHostId(null);
  };
  blockIdentityReset();
  const resetEpoch = mutationGuard.identityEpochRef.current;
  try {
    const { nextKeys, nextDraft } = await executeResetDeviceKeys({ storage, locks });
    if (mutationGuard.identityEpochRef.current !== resetEpoch) return;
    const persisted = readPersistedDeviceKeyPair(storage);
    if (!persisted || persisted.publicKey !== nextKeys.publicKey || isHostBookClearPending(storage)) return;
    setDeviceKeys(nextKeys);
    setDraft(nextDraft);
    setProfile(null);
    setLocalActiveEntryId(null);
    clearFeedState();
    const book = loadHostProfileBook(storage);
    setHostBook(book);
    clearScope();
    if (book.hosts.length === 0) {
      mutationGuard.identityResetBarrierRef.current = false;
      retiredPublicKeyRef.current = null;
    }
    mutationGuard.syncDerivedDecisionBlock();
    setSessionEpoch((epoch) => epoch + 1);
    setNotice('已重置本机密钥，请重新配对');
  } catch (err) {
    if (mutationGuard.identityEpochRef.current !== resetEpoch) return;
    const persisted = readPersistedDeviceKeyPair(storage);
    const rotationFailedBeforeWrite = err instanceof DeviceIdentityStorageError
      && previousKeys !== null && persisted !== null
      && persisted.publicKey === previousKeys.publicKey
      && persisted.privateKeyPkcs8 === previousKeys.privateKeyPkcs8
      && !isHostBookClearPending(storage);
    if (rotationFailedBeforeWrite) {
      setDeviceKeys(previousKeys);
      mutationGuard.identityResetBarrierRef.current = false;
      retiredPublicKeyRef.current = null;
      mutationGuard.decisionAuthRef.current = {
        ...mutationGuard.decisionAuthRef.current,
        liveFeedNonce: null,
        feedGeneration: null,
      };
      mutationGuard.syncDerivedDecisionBlock();
      setSessionEpoch((epoch) => epoch + 1);
      setNotice('重置密钥失败，已保留原配置');
      return;
    }
    retiredPublicKeyRef.current = previousKeys?.publicKey ?? previousProfile?.clientPublicKey ?? null;
    mutationGuard.identityResetBarrierRef.current = true;
    disposeLiveTransportRef.current?.();
    mutationGuard.decisionAuthRef.current = { ...BLOCKED_DECISION_AUTH };
    generationRef.current.advance();
    if (persisted) {
      setDeviceKeys(persisted);
      setDraft(buildDefaultProfileForKeys(persisted));
    }
    setHostBook(emptyInvalidatedBook());
    setProfile(null);
    setLocalActiveEntryId(null);
    clearFeedState();
    clearScope();
    setSessionEpoch((epoch) => epoch + 1);
    setNotice(err instanceof HostBookStorageError
      ? '重置密钥失败：主机配置清理失败，已阻止审批'
      : '重置密钥失败：已阻止审批，请重新配对');
  }
}

function useProfileActions(args: ProfileActionsArgs) {
  const {
    storage, locks, draft, deviceKeys, generationRef, hostBook, mutationGuard,
    setHostBook, setProfile, syncDerivedDecisionBlock, setDraft, setTab, setNotice,
    setActiveProjectId, setHighlightedApprovalId, setAmbiguousDeepLink, setMissingHostId,
  } = args;
  const clearDeepLinkScope = () => {
    setActiveProjectId(null);
    setHighlightedApprovalId(null);
    setAmbiguousDeepLink(null);
    setMissingHostId(null);
  };
  const applyDraft = async () => {
    if (!draft || mutationGuard.identityResetBarrierRef.current || mutationGuard.deviceKeysRef.current === null) return;
    const start = beginGuardedWriter(mutationGuard);
    try {
      const next = prepareProfileForSave(draft, deviceKeys);
      const nextBook = await upsertHostProfileLocked(hostBook, next, {
        storage, locks,
        shouldCommit: makeShouldCommit(mutationGuard, start.startIdentityEpoch, start.navEpoch),
      });
      if (isMutationStale(mutationGuard, start.startIdentityEpoch, start.navEpoch)) return;
      setHostBook(nextBook);
      setProfile(next);
      setDraft(next);
      clearDeepLinkScope();
      setTab('feed');
      setNotice('连接配置已保存');
      syncDerivedDecisionBlock();
    } catch {
      if (isMutationStale(mutationGuard, start.startIdentityEpoch, start.navEpoch)) return;
      restoreFailedWriterBlock(mutationGuard);
      setNotice('保存配置失败：本地存储不可用，已保留现有配置');
    }
  };
  const importPairingInput = (raw: string) => importPairingIntoBook({
    raw, storage, locks, deviceKeys, generationRef, mutationGuard, s7: args.s7, onNotice: setNotice,
    onApplied: (next, nextBook, appliedNotice) => {
      setHostBook(nextBook);
      setProfile(next);
      setDraft(next);
      clearDeepLinkScope();
      setTab('feed');
      setNotice(appliedNotice);
      syncDerivedDecisionBlock();
    },
  });
  const resetDeviceKeys = () => performLocalDeviceKeyReset(args);
  const addHostDraft = () => {
    if (!deviceKeys) {
      setNotice('设备密钥尚未就绪');
      return;
    }
    setDraft(buildDefaultProfileForKeys(deviceKeys));
    setTab('connect');
    setNotice('请填写新主机配置后保存');
  };

  return {
    applyDraft,
    importPairingInput,
    resetDeviceKeys,
    addHostDraft,
    copyDevicePublicKey: () => copyDevicePublicKey(deviceKeys, setNotice),
  };
}

interface PendingRemovalCleanup {
  owner: WebPushOwnerRecord;
  endpoint: string;
}

interface OldHostCleanupContext {
  hostBook: HostProfileBook;
  activeTransport: RemoteTransport | null;
  activeEntryId: string | null;
  activeProfile: ConnectionProfile | null;
  connStateRef: React.RefObject<ConnectionStatus>;
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  storage?: StorageLike;
  locks?: LockManagerLike;
  oldHostCleanupTimeoutMs?: number;
  isStandby?: boolean;
}

async function runAppBounded<T>(promise: Promise<T>, timeoutMs: number): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), timeoutMs);
      }),
    ]);
  } catch {
    return undefined;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function sameTransportScope(a: ConnectionProfile, b: ConnectionProfile): boolean {
  return a.hostId === b.hostId
    && a.deviceId === b.deviceId
    && (a.keyEpoch ?? 1) === (b.keyEpoch ?? 1);
}

function canReuseActiveTransport(ctx: OldHostCleanupContext, entry: SavedHostEntry): boolean {
  const conn = ctx.connStateRef.current;
  if (!ctx.activeTransport || !conn.connected || !conn.hostOnline) return false;
  if (ctx.activeEntryId === entry.id) return true;
  return ctx.activeProfile !== null && sameTransportScope(ctx.activeProfile, entry.profile);
}

async function postViaTemporaryTransport(
  ctx: OldHostCleanupContext,
  entry: SavedHostEntry,
  endpoint: string,
): Promise<void> {
  const timeoutMs = ctx.oldHostCleanupTimeoutMs ?? 1500;
  const deadline = Date.now() + timeoutMs;
  const temp = createSessionTransportForProfile(
    entry.profile, ctx.transportFactory, ctx.storage, ctx.locks,
  );
  let offStatus: (() => void) | undefined;
  try {
    const ready = await new Promise<boolean>((resolve) => {
      let done = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const finish = (ok: boolean) => {
        if (done) return;
        done = true;
        if (timer !== undefined) clearTimeout(timer);
        offStatus?.();
        resolve(ok);
      };
      timer = setTimeout(() => finish(false), timeoutMs);
      offStatus = temp.onStatus((status) => {
        if (status.connected && status.hostOnline) finish(true);
      });
    });
    if (!ready) return;
    await runAppBounded(
      temp.request('POST', WEBPUSH_UNSUBSCRIBE_PATH, { body: { endpoint } }),
      Math.max(1, deadline - Date.now()),
    );
  } catch {
    // Best-effort cleanup on an offline or removed old host.
  } finally {
    offStatus?.();
    temp.close();
  }
}

async function postRemoteUnsubscribeForEntry(
  ctx: OldHostCleanupContext,
  entry: SavedHostEntry | undefined,
  endpoint: string,
): Promise<void> {
  if (!entry || ctx.isStandby) return;
  if (canReuseActiveTransport(ctx, entry)) {
    await runAppBounded(
      Promise.resolve().then(() => ctx.activeTransport!.request(
        'POST', WEBPUSH_UNSUBSCRIBE_PATH, { body: { endpoint } },
      )),
      ctx.oldHostCleanupTimeoutMs ?? 1500,
    );
    return;
  }
  await postViaTemporaryTransport(ctx, entry, endpoint);
}

async function postRemoteOldHostUnsubscribe(
  ctx: OldHostCleanupContext,
  owner: { entryId: string; endpoint: string },
): Promise<void> {
  const entry = ctx.hostBook.hosts.find((h) => h.id === owner.entryId);
  await postRemoteUnsubscribeForEntry(ctx, entry, owner.endpoint);
}

async function flushPendingRemovalCleanup(
  registration: PushRegistrationLike | null | undefined,
  storage: StorageLike | undefined,
  pending: PendingRemovalCleanup,
): Promise<void> {
  const existing = await getExistingSubscription(registration ?? null);
  if (existing?.endpoint === pending.endpoint) {
    await safeUnsubscribe(existing);
  }
  clearWebPushOwnerIfMatching(pending.owner, storage);
}

async function cleanupWebPushForRemovedHost(args: {
  entryId: string;
  hostBook: HostProfileBook;
  cleanupCtx: OldHostCleanupContext;
  registration?: PushRegistrationLike | null;
  storage?: StorageLike;
  pendingRemovalCleanupsRef?: React.RefObject<PendingRemovalCleanup[]>;
  syncWebPushOwner?: () => void;
}): Promise<void> {
  const owner = readWebPushOwner(args.storage);
  if (!owner || owner.entryId !== args.entryId) return;
  const pending: PendingRemovalCleanup = { owner, endpoint: owner.endpoint };
  await postRemoteOldHostUnsubscribe(args.cleanupCtx, { entryId: owner.entryId, endpoint: pending.endpoint });
  if (args.registration) {
    const existing = await getExistingSubscription(args.registration);
    if (existing?.endpoint === pending.endpoint) await safeUnsubscribe(existing);
    clearWebPushOwnerIfMatching(owner, args.storage);
  } else {
    args.pendingRemovalCleanupsRef?.current.push(pending);
  }
  args.syncWebPushOwner?.();
}

interface HostControlsArgs {
  storage?: StorageLike;
  locks?: LockManagerLike;
  windowTarget?: WindowLike;
  oldHostCleanupTimeoutMs?: number;
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  activeTransport?: RemoteTransport | null;
  activeProfile?: ConnectionProfile | null;
  connStateRef?: React.RefObject<ConnectionStatus>;
  isStandby?: boolean;
  pendingRemovalCleanupsRef?: React.RefObject<PendingRemovalCleanup[]>;
  syncWebPushOwner?: () => void;
  pushRegistration?: PushRegistrationLike | null;
  webPushOpQueue: WebPushOpQueue;
  hostBook: HostProfileBook;
  activeProjectId: string | null;
  activeProjectIdRef: React.RefObject<string | null>;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  deviceKeys: ExportedX25519KeyPair | null;
  mutationGuard: AppMutationGuard;
  disambiguatedChoiceRef: React.RefObject<DisambiguatedChoice | null>;
  missingHostIdRef: React.RefObject<string | null>;
  refreshBookFromStorage?: () => HostProfileBook;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setLocalActiveEntryId: (entryId: string | null) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
  setMissingHostId: (hostId: string | null) => void;
  routeAgreesWithLocalScope?: () => boolean;
}

async function runGuardedHostSwitch(
  args: HostControlsArgs,
  entryId: string,
  scope: {
    projectId: string | null;
    highlightedApprovalId: string | null;
    tab?: Tab;
    notice: string;
  },
): Promise<boolean> {
  const guard = args.mutationGuard;
  if (guard.identityResetBarrierRef.current || guard.deviceKeysRef.current === null) return false;
  const navEpoch = guard.beginPendingNav({
    hostId: args.hostBook.hosts.find((h) => h.id === entryId)?.profile.hostId,
    entryId, projectId: scope.projectId,
  });
  const start = beginGuardedWriter(guard, { incrementNav: false, block: false });
  try {
    const nextBook = await switchActiveHostLocked(args.hostBook, entryId, {
      storage: args.storage, locks: args.locks,
      shouldCommit: makeShouldCommit(guard, start.startIdentityEpoch, start.navEpoch),
    });
    if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return false;
    const nextProfile = getActiveHostProfile(nextBook);
    const currentRoute = parseDeepLinkHash(hashForWindow(args.windowTarget));
    if (args.windowTarget?.location && nextProfile
      && (args.missingHostIdRef.current !== null || currentRoute?.hostId || currentRoute?.projectId)) {
      args.windowTarget.location.hash = `#/hosts/${nextProfile.hostId}/feed`;
    }
    args.setHostBook(nextBook);
    args.setProfile(nextProfile);
    args.setDraft(nextProfile);
    args.setActiveProjectId(scope.projectId);
    args.setHighlightedApprovalId(scope.highlightedApprovalId);
    args.setAmbiguousDeepLink(null);
    args.setMissingHostId(null);
    args.disambiguatedChoiceRef.current = null;
    if (scope.tab) args.setTab(scope.tab);
    args.setNotice(scope.notice);
    guard.completePendingNav(navEpoch);
    guard.syncDerivedDecisionBlock();
    return true;
  } catch {
    if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return false;
    restoreFailedWriterBlock(guard);
    args.setNotice('切换主机失败：本地存储不可用');
    if (args.routeAgreesWithLocalScope?.() ?? true) guard.completePendingNav(navEpoch);
    args.refreshBookFromStorage?.();
    guard.syncDerivedDecisionBlock();
    return false;
  }
}

function applyRemovedHostState(
  args: HostControlsArgs,
  entryId: string,
  freshBook: HostProfileBook,
  hadPendingNav: boolean,
): void {
  const guard = args.mutationGuard;
  const localEntryId = guard.localActiveEntryIdRef.current;
  const rawHash = hashForWindow(args.windowTarget);
  const route = parseDeepLinkHash(rawHash);
  const removedEntry = args.hostBook.hosts.find((host) => host.id === entryId);
  const removedHostId = removedEntry?.profile.hostId ?? null;
  const routeHostGone = route?.hostId !== undefined
    && !freshBook.hosts.some((host) => host.profile.hostId === route.hostId);
  const urlTargetsRemoved = removedHostId !== null && route?.hostId === removedHostId;
  const wasActive = localEntryId === entryId;
  const detachActive = () => {
    guard.liveFeedRef.current = null;
    guard.decisionAuthRef.current.liveFeedNonce = null;
    guard.decisionAuthRef.current.feedGeneration = null;
    args.setProfile(null);
    args.setLocalActiveEntryId(null);
  };
  if (hadPendingNav || args.missingHostIdRef.current !== null) {
    args.setHostBook(freshBook);
    if (wasActive || !localEntryId || !freshBook.hosts.some((host) => host.id === localEntryId)) detachActive();
    if (routeHostGone && route?.hostId) args.setMissingHostId(route.hostId);
  } else if (!wasActive && doesSelectionAgreeWithCurrentRoute(
    rawHash, freshBook, localEntryId, args.activeProjectIdRef.current,
    args.missingHostIdRef.current, args.ambiguousDeepLink, args.disambiguatedChoiceRef.current,
  )) {
    args.setHostBook({ ...freshBook, activeId: localEntryId });
  } else if (urlTargetsRemoved || routeHostGone) {
    args.setHostBook({ ...freshBook, activeId: null });
    detachActive();
    args.setMissingHostId(route?.hostId ?? removedHostId);
  } else {
    const nextProfile = getActiveHostProfile(freshBook);
    guard.liveFeedRef.current = null;
    guard.decisionAuthRef.current.liveFeedNonce = null;
    guard.decisionAuthRef.current.feedGeneration = null;
    args.setHostBook(freshBook);
    args.setProfile(nextProfile);
    args.setDraft(nextProfile ?? (args.deviceKeys ? buildDefaultProfileForKeys(args.deviceKeys) : null));
    args.setActiveProjectId(null);
    args.setHighlightedApprovalId(null);
    args.setAmbiguousDeepLink(null);
  }
  guard.syncDerivedDecisionBlock();
}

async function pickAmbiguousHostEntry(args: HostControlsArgs, entryId: string): Promise<void> {
  const guard = args.mutationGuard;
  const chosen = args.hostBook.hosts.find((host) => host.id === entryId);
  const ambiguous = args.ambiguousDeepLink;
  if (!chosen || !ambiguous || guard.identityResetBarrierRef.current || guard.deviceKeysRef.current === null) return;
  const nextProjectId = ambiguous.projectId ?? null;
  const originHash = hashForWindow(args.windowTarget);
  const navEpoch = guard.beginPendingNav({
    hostId: chosen.profile.hostId, entryId: chosen.id, projectId: nextProjectId,
  });
  const start = beginGuardedWriter(guard, { incrementNav: false, block: false });
  try {
    const baseShouldCommit = makeShouldCommit(guard, start.startIdentityEpoch, start.navEpoch);
    const nextBook = await switchActiveHostLocked(args.hostBook, entryId, {
      storage: args.storage, locks: args.locks,
      shouldCommit: () => (baseShouldCommit?.() ?? false)
        && hashForWindow(args.windowTarget) === originHash,
    });
    if (hashForWindow(args.windowTarget) !== originHash) return;
    if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
    args.disambiguatedChoiceRef.current = {
      hash: originHash, entryId: chosen.id,
      hostId: chosen.profile.hostId, projectId: nextProjectId,
    };
    guard.liveFeedRef.current = null;
    guard.decisionAuthRef.current.liveFeedNonce = null;
    guard.decisionAuthRef.current.feedGeneration = null;
    args.setHostBook(nextBook);
    args.setProfile(chosen.profile);
    args.setLocalActiveEntryId(chosen.id);
    args.setDraft(chosen.profile);
    args.setActiveProjectId(nextProjectId);
    args.setHighlightedApprovalId(ambiguous.targetId ?? null);
    args.setAmbiguousDeepLink(null);
    args.setMissingHostId(null);
    if (ambiguous.tab) args.setTab(ambiguous.tab);
    args.setNotice('已选择主机，请手动确认审批');
    guard.completePendingNav(navEpoch);
    guard.syncDerivedDecisionBlock();
  } catch {
    if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
    restoreFailedWriterBlock(guard);
    args.setNotice('切换主机失败：本地存储不可用');
    if (args.routeAgreesWithLocalScope?.() ?? true) guard.completePendingNav(navEpoch);
    args.refreshBookFromStorage?.();
    guard.syncDerivedDecisionBlock();
  }
}

function useHostBookControls(args: HostControlsArgs) {
  const {
    storage, locks, hostBook, mutationGuard, setNotice,
  } = args;
  const guard = mutationGuard;
  const switchHost = async (entryId: string) => {
    const entry = hostBook.hosts.find((host) => host.id === entryId);
    const succeeded = await runGuardedHostSwitch(args, entryId, {
      projectId: null, highlightedApprovalId: null,
      notice: `已切换到主机：${entry?.label ?? entryId}`,
    });
    if (succeeded) args.disambiguatedChoiceRef.current = null;
  };

  const removeHost = async (entryId: string) => {
    if (guard.identityResetBarrierRef.current || guard.deviceKeysRef.current === null) return;
    const hadPendingNav = guard.pendingNavRef.current !== null;
    const start = beginGuardedWriter(guard, { incrementNav: false, block: true });
    const cleanupCtx: OldHostCleanupContext = {
      hostBook, activeTransport: args.activeTransport ?? null,
      activeEntryId: guard.localActiveEntryIdRef.current,
      activeProfile: args.activeProfile ?? null,
      connStateRef: args.connStateRef ?? { current: INITIAL_CONN_STATE },
      transportFactory: args.transportFactory, storage, locks,
      oldHostCleanupTimeoutMs: args.oldHostCleanupTimeoutMs,
      isStandby: args.isStandby,
    };
    try {
      await removeHostProfileLocked(hostBook, entryId, {
        storage, locks,
        shouldCommit: makeShouldCommit(guard, start.startIdentityEpoch, start.navEpoch),
      });
      if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
      const nextBook = loadHostProfileBook(storage);
      applyRemovedHostState(args, entryId, nextBook, hadPendingNav);
      const choice = args.disambiguatedChoiceRef.current;
      if (choice && (
        entryId === choice.entryId
        || !nextBook.hosts.some((host) => host.id === choice.entryId)
        || hashForWindow(args.windowTarget) !== choice.hash
      )) {
        args.disambiguatedChoiceRef.current = null;
      }
      setNotice('已移除已保存主机');
      void args.webPushOpQueue.enqueueWebPushOp(() => cleanupWebPushForRemovedHost({
        entryId, hostBook, cleanupCtx, registration: args.pushRegistration, storage,
        pendingRemovalCleanupsRef: args.pendingRemovalCleanupsRef,
        syncWebPushOwner: args.syncWebPushOwner,
      }));
    } catch {
      if (isMutationStale(guard, start.startIdentityEpoch, start.navEpoch)) return;
      restoreFailedWriterBlock(guard);
      setNotice('移除主机失败：本地存储不可用');
    }
  };

  const pickAmbiguousHost = (entryId: string) => pickAmbiguousHostEntry(args, entryId);
  return { switchHost, removeHost, pickAmbiguousHost };
}

function useDeepLinkRouting(
  windowTarget: WindowLike | undefined,
  hostBook: HostProfileBook,
  actions: AppStateSetters,
  disambiguatedChoiceRef: React.RefObject<DisambiguatedChoice | null>,
  storage?: StorageLike,
  locks?: LockManagerLike,
  guard?: AppMutationGuard,
) {
  const actionsRef = useRef(actions);
  actionsRef.current = actions;
  const hostBookRef = useRef(hostBook);
  hostBookRef.current = hostBook;
  const guardRef = useRef(guard);
  guardRef.current = guard;

  useEffect(() => {
    if (!windowTarget?.addEventListener) return;
    const onHashChange = () => {
      disambiguatedChoiceRef.current = null;
      void applyDeepLinkHashForBook(
        hashForWindow(windowTarget),
        hostBookRef.current,
        actionsRef.current,
        storage,
        locks,
        guardRef.current,
      );
    };
    onHashChange();
    windowTarget.addEventListener('hashchange', onHashChange);
    return () => windowTarget.removeEventListener?.('hashchange', onHashChange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

interface CrossTabSyncArgs {
  identityReloadSeq: React.RefObject<number>;
  identityEpochRef: React.RefObject<number>;
  deviceKeysRef: React.RefObject<ExportedX25519KeyPair | null>;
  pendingIdentityResetRef: React.RefObject<PendingIdentityReset | null>;
  windowTarget?: WindowLike;
  storage?: StorageLike;
  locks?: LockManagerLike;
  actions: AppStateSetters;
  getContext: () => HostBookStorageSyncContext;
  tryReleaseIdentityResetBarrier: (target?: StorageLike) => void;
  onDeviceKeysReloaded: (keys: ExportedX25519KeyPair) => void;
  onIdentityTeardown: () => void;
  onIdentityReloadFailed: () => void;
}

function useCrossTabStorageSync(args: CrossTabSyncArgs) {
  const argsRef = useRef(args);
  argsRef.current = args;
  const reloadTargetRef = useRef<string | null>(null);
  useEffect(() => {
    if (!args.windowTarget?.addEventListener) return;
    const onStorage = (event: WindowStorageEventLike) => {
      const current = argsRef.current;
      if (event.key !== HOST_BOOK_STORAGE_KEY && event.key !== DEVICE_KEYPAIR_STORAGE_KEY && event.key !== null) return;
      if (event.key === DEVICE_KEYPAIR_STORAGE_KEY || event.key === null) {
        const persisted = readPersistedDeviceKeyPair(current.storage);
        const liveKeys = current.deviceKeysRef.current;
        const pendingReset = current.pendingIdentityResetRef.current;
        const sameKeyCompletion = event.key === DEVICE_KEYPAIR_STORAGE_KEY && persisted !== null && (
          (liveKeys !== null && persisted.publicKey === liveKeys.publicKey)
          || (liveKeys === null && pendingReset !== null && !pendingReset.reloadDone
            && reloadTargetRef.current === persisted.publicKey)
        );
        if (!sameKeyCompletion) {
          const seq = ++current.identityReloadSeq.current;
          // Synchronous teardown before awaiting the identity reload.
          current.onIdentityTeardown();
          reloadTargetRef.current = persisted?.publicKey ?? null;
          const startEpoch = current.identityEpochRef.current;
          void (async () => {
            try {
              const keys = await loadOrCreateDeviceKeyPair(current.storage, current.locks);
              if (current.identityReloadSeq.current !== seq) return;
              if (current.identityEpochRef.current !== startEpoch) return;
              reloadTargetRef.current = null;
              current.onDeviceKeysReloaded(keys);
            } catch {
              if (current.identityReloadSeq.current === seq && current.identityEpochRef.current === startEpoch) {
                reloadTargetRef.current = null;
                current.onIdentityReloadFailed();
              }
            }
          })();
        }
        if (event.key === DEVICE_KEYPAIR_STORAGE_KEY) {
          current.tryReleaseIdentityResetBarrier(current.storage);
          applyHostBookStorageSync(current.actions, current.storage, current.getContext());
        }
      }
      if (event.key === HOST_BOOK_STORAGE_KEY || event.key === null) {
        current.tryReleaseIdentityResetBarrier(current.storage);
        applyHostBookStorageSync(current.actions, current.storage, current.getContext());
      }
    };
    args.windowTarget.addEventListener('storage', onStorage);
    return () => args.windowTarget?.removeEventListener?.('storage', onStorage);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

interface AppSyncArgs {
  identityReloadSeq: React.RefObject<number>;
  identityEpochRef: React.RefObject<number>;
  windowTarget?: WindowLike;
  storage?: StorageLike;
  locks?: LockManagerLike;
  hostBook: HostProfileBook;
  localActiveEntryId: string | null;
  localActiveEntryIdRef: React.RefObject<string | null>;
  missingHostIdRef: React.RefObject<string | null>;
  retiredPublicKeyRef: React.RefObject<string | null>;
  pendingIdentityResetRef: React.RefObject<PendingIdentityReset | null>;
  activeProjectId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  disambiguatedChoiceRef: React.RefObject<DisambiguatedChoice | null>;
  appActions: AppStateSetters;
  mutationGuard: AppMutationGuard;
  setDraft: (profile: ConnectionProfile | null) => void;
  teardownIdentity: () => void;
  setDeviceKeys: (keys: ExportedX25519KeyPair | null) => void;
  tryReleaseIdentityResetBarrier: (target?: StorageLike) => void;
  clearNotice: () => void;
}

function useAppCrossTabSync(args: AppSyncArgs) {
  useDeepLinkRouting(
    args.windowTarget, args.hostBook, args.appActions, args.disambiguatedChoiceRef,
    args.storage, args.locks, args.mutationGuard,
  );
  useCrossTabStorageSync({
    identityReloadSeq: args.identityReloadSeq,
    identityEpochRef: args.identityEpochRef,
    deviceKeysRef: args.mutationGuard.deviceKeysRef,
    pendingIdentityResetRef: args.pendingIdentityResetRef,
    windowTarget: args.windowTarget,
    storage: args.storage,
    locks: args.locks,
    actions: args.appActions,
    getContext: () => ({
      activeEntryId: args.localActiveEntryIdRef.current,
      activeProjectId: args.activeProjectId,
      ambiguousDeepLink: args.ambiguousDeepLink,
      locationHash: hashForWindow(args.windowTarget),
      missingHostId: args.missingHostIdRef.current,
      retiredPublicKey: args.retiredPublicKeyRef.current,
      disambiguatedChoice: args.disambiguatedChoiceRef.current,
    }),
    tryReleaseIdentityResetBarrier: args.tryReleaseIdentityResetBarrier,
    onDeviceKeysReloaded: (keys) => {
      args.setDeviceKeys(keys);
      args.setDraft(buildDefaultProfileForKeys(keys));
      const pending = args.pendingIdentityResetRef.current;
      if (!pending || pending.epoch !== args.identityEpochRef.current) return;
      pending.reloadDone = true;
      args.tryReleaseIdentityResetBarrier();
    },
    onIdentityTeardown: () => {
      args.teardownIdentity();
      args.clearNotice();
    },
    onIdentityReloadFailed: () => {
      args.mutationGuard.decisionAuthRef.current = { ...BLOCKED_DECISION_AUTH };
      args.mutationGuard.identityResetBarrierRef.current = true;
      args.mutationGuard.syncDerivedDecisionBlock();
      args.appActions.setProfile(null);
      args.appActions.setLocalActiveEntryId?.(null);
      args.appActions.clearFeedState?.();
      args.appActions.setNotice('设备密钥重载失败，已阻止审批');
    },
  });
}

interface AppControllerArgs {
  windowTarget?: WindowLike;
  storage?: StorageLike;
  locks?: LockManagerLike;
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  freeze: FreezeCoordinator;
  connStateRef?: React.RefObject<ConnectionStatus>;
  pendingRemovalCleanupsRef?: React.RefObject<PendingRemovalCleanup[]>;
  syncWebPushOwner?: () => void;
  pushRegistration?: PushRegistrationLike | null;
  webPushOpQueue: WebPushOpQueue;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  disposeLiveTransportRef: React.RefObject<(() => void) | null>;
  retiredPublicKeyRef: React.RefObject<string | null>;
  pendingIdentityResetRef: React.RefObject<PendingIdentityReset | null>;
  deferredStorageSyncRef: React.RefObject<boolean>;
  mutationGuard: AppMutationGuard;
  onDecisionHandlerChange?: AppProps['onDecisionHandlerChange'];
  s7?: S7SessionBridge;
  hostBook: HostProfileBook;
  hostBookRef: React.RefObject<HostProfileBook>;
  profile: ConnectionProfile | null;
  profileRef: React.RefObject<ConnectionProfile | null>;
  draft: ConnectionProfile | null;
  deviceKeys: ExportedX25519KeyPair | null;
  localActiveEntryId: string | null;
  localActiveEntryIdRef: React.RefObject<string | null>;
  missingHostIdRef: React.RefObject<string | null>;
  activeProjectId: string | null;
  activeProjectIdRef: React.RefObject<string | null>;
  ambiguousDeepLinkRef: React.RefObject<AmbiguousDeepLink | null>;
  disambiguatedChoiceRef: React.RefObject<DisambiguatedChoice | null>;
  highlightedApprovalId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  sessionEpoch: number;
  identityReloadSeq: React.RefObject<number>;
  identityEpochRef: React.RefObject<number>;
  navSettledRef: React.RefObject<(() => void) | null>;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setLocalActiveEntryId: (entryId: string | null) => void;
  syncDerivedDecisionBlock: () => void;
  setDeviceKeys: (keys: ExportedX25519KeyPair | null) => void;
  tryReleaseIdentityResetBarrier: (target?: StorageLike) => void;
  reconcileBookFromStorage: () => HostProfileBook;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (link: AmbiguousDeepLink | null) => void;
  setMissingHostId: (hostId: string | null) => void;
  setSessionEpoch: (update: (epoch: number) => number) => void;
}

function runIdentityTeardown(
  args: AppControllerArgs,
  options: { setFeedState: (state: BoundFeedState | null) => void },
): void {
  const prevKeys = args.deviceKeys ?? args.mutationGuard.deviceKeysRef.current;
  const retiredPublicKey = args.mutationGuard.deviceKeysRef.current?.publicKey
    ?? args.profileRef.current?.clientPublicKey
    ?? args.pendingIdentityResetRef.current?.retiredPublicKey
    ?? null;
  args.mutationGuard.identityEpochRef.current += 1;
  args.pendingIdentityResetRef.current = {
    epoch: args.mutationGuard.identityEpochRef.current,
    retiredPublicKey,
    reloadDone: false,
  };
  args.retiredPublicKeyRef.current = args.profileRef.current?.clientPublicKey
    ?? prevKeys?.publicKey ?? null;
  args.mutationGuard.identityResetBarrierRef.current = true;
  args.mutationGuard.navigationEpochRef.current += 1;
  args.mutationGuard.pendingNavRef.current = null;
  args.disambiguatedChoiceRef.current = null;
  args.mutationGuard.deviceKeysRef.current = null;
  args.mutationGuard.liveFeedRef.current = null;
  args.decisionAuthRef.current = { ...BLOCKED_DECISION_AUTH };
  args.generationRef.current.advance();
  args.disposeLiveTransportRef.current?.();
  args.setDeviceKeys(null);
  args.setDraft(null);
  args.setHostBook(emptyInvalidatedBook());
  args.setProfile(null);
  args.setLocalActiveEntryId(null);
  options.setFeedState(null);
  args.setActiveProjectId(null);
  args.setHighlightedApprovalId(null);
  args.setAmbiguousDeepLink(null);
  args.setMissingHostId(null);
  args.setSessionEpoch((epoch) => epoch + 1);
  args.syncDerivedDecisionBlock();
}

function makeAppActions(
  args: AppControllerArgs,
  common: Omit<AppStateSetters, 'advanceGeneration' | 'setNotice'>,
  setNotice: (notice: string | null) => void,
  clearFeedState: () => void,
): AppStateSetters {
  return {
    ...common, setNotice,
    pendingNavRef: args.mutationGuard.pendingNavRef,
    deferredStorageSyncRef: args.deferredStorageSyncRef,
    refreshBookFromStorage: args.reconcileBookFromStorage,
    getLocalScope: () => ({ profile: args.profile, activeProjectId: args.activeProjectId }),
    routeAgreesWithLocalScope: () => routeAgreesWithLocalScope(
      hashForWindow(args.windowTarget),
      args.profile,
      args.activeProjectId,
    ),
    isIdentityResetBlocked: () => args.mutationGuard.identityResetBarrierRef.current,
    clearIdentityResetBarrier: () => args.tryReleaseIdentityResetBarrier(args.storage),
    onHostBookClearedDuringSync: () => args.tryReleaseIdentityResetBarrier(args.storage),
    advanceGeneration: () => args.setSessionEpoch((epoch) => epoch + 1),
    clearFeedState,
    clearDisambiguatedChoice: () => { args.disambiguatedChoiceRef.current = null; },
  };
}

function blockAppIdentityReset(args: AppControllerArgs): void {
  args.mutationGuard.identityResetBarrierRef.current = true;
  args.mutationGuard.identityEpochRef.current += 1;
  args.mutationGuard.navigationEpochRef.current += 1;
  args.pendingIdentityResetRef.current = null;
  args.disambiguatedChoiceRef.current = null;
  args.mutationGuard.deviceKeysRef.current = null;
  args.mutationGuard.liveFeedRef.current = null;
  args.decisionAuthRef.current = { ...BLOCKED_DECISION_AUTH };
  args.generationRef.current.advance();
  args.disposeLiveTransportRef.current?.();
  args.syncDerivedDecisionBlock();
}

function buildRemoteSessionOptions(args: AppControllerArgs): RemoteSessionOptions {
  return {
    transportFactory: args.transportFactory, storage: args.storage, locks: args.locks,
    windowTarget: args.windowTarget, freeze: args.freeze, writeFreezeRef: args.freeze.writeFreezeRef,
    generationRef: args.generationRef, decisionAuthRef: args.decisionAuthRef,
    liveFeedRef: args.mutationGuard.liveFeedRef,
    localActiveEntryIdRef: args.localActiveEntryIdRef,
    activeProjectIdRef: args.activeProjectIdRef,
    profileRef: args.profileRef,
    navSettledHandlerRef: args.navSettledRef,
    syncDerivedDecisionBlock: args.syncDerivedDecisionBlock,
    routeAgreement: () => doesSelectionAgreeWithCurrentRoute(
      hashForWindow(args.windowTarget),
      args.hostBookRef.current,
      args.localActiveEntryIdRef.current,
      args.activeProjectIdRef.current,
      args.missingHostIdRef.current,
      args.ambiguousDeepLinkRef.current,
      args.disambiguatedChoiceRef.current,
    ),
    disposeLiveTransportRef: args.disposeLiveTransportRef,
    identityResetBarrierRef: args.mutationGuard.identityResetBarrierRef,
    onSessionEstablished: () => {
      const pending = args.mutationGuard.pendingNavRef.current;
      if (!pending || pending.projectId === undefined) return;
      if (pending.hostId !== undefined && pending.hostId !== args.profile?.hostId) return;
      if (pending.projectId !== args.activeProjectId) return;
      args.mutationGuard.completePendingNav(pending.epoch);
    },
    onDecisionHandlerChange: args.onDecisionHandlerChange,
    s7: args.s7,
  };
}

function useAppController(args: AppControllerArgs) {
  const common = {
    setHostBook: args.setHostBook,
    setProfile: args.setProfile,
    setLocalActiveEntryId: args.setLocalActiveEntryId,
    syncDerivedDecisionBlock: args.syncDerivedDecisionBlock,
    setDraft: args.setDraft,
    setTab: args.setTab,
    setActiveProjectId: args.setActiveProjectId,
    setHighlightedApprovalId: args.setHighlightedApprovalId,
    setAmbiguousDeepLink: args.setAmbiguousDeepLink,
    setMissingHostId: args.setMissingHostId,
  };
  const session = useRemoteSession(
    args.profile, args.activeProjectId, args.sessionEpoch, args.ambiguousDeepLink,
    buildRemoteSessionOptions(args),
    args.setTab, args.setDraft,
  );
  useDeviceBootstrap({
    ...common, storage: args.storage, locks: args.locks, windowTarget: args.windowTarget,
    setNotice: session.setNotice, identityEpochRef: args.identityEpochRef,
    mutationGuard: args.mutationGuard, s7: args.s7, setDeviceKeys: args.setDeviceKeys,
  });
  const blockIdentityReset = () => blockAppIdentityReset(args);
  const clearFeedState = () => {
    args.mutationGuard.liveFeedRef.current = null;
    session.setFeedState(null);
    args.decisionAuthRef.current.feedGeneration = null;
    args.decisionAuthRef.current.liveFeedNonce = null;
  };
  const actions = useProfileActions({
    ...common, storage: args.storage, locks: args.locks,
    draft: args.draft, profile: args.profile, deviceKeys: args.deviceKeys,
    generationRef: args.generationRef, hostBook: args.hostBook,
    mutationGuard: args.mutationGuard, s7: args.s7, disposeLiveTransportRef: args.disposeLiveTransportRef,
    retiredPublicKeyRef: args.retiredPublicKeyRef, setDeviceKeys: args.setDeviceKeys,
    blockIdentityReset, clearFeedState, setSessionEpoch: args.setSessionEpoch,
    setNotice: session.setNotice,
  });
  const appActions = makeAppActions(args, common, session.setNotice, clearFeedState);
  const isStandby = Boolean(
    args.s7 && (
      args.s7.leadershipStateRef.current?.role === 'standby_other_tab'
      || (args.profile?.mode === 'relay_e2ee' && !args.s7.canOpenTransport)
    ),
  );
  const controls = useHostBookControls({
    ...common, storage: args.storage, locks: args.locks, windowTarget: args.windowTarget,
    transportFactory: args.transportFactory, activeTransport: session.transport,
    activeProfile: args.profile, connStateRef: args.connStateRef ?? session.connStateRef,
    isStandby,
    pendingRemovalCleanupsRef: args.pendingRemovalCleanupsRef,
    syncWebPushOwner: args.syncWebPushOwner,
    pushRegistration: args.pushRegistration, webPushOpQueue: args.webPushOpQueue,
    hostBook: args.hostBook, activeProjectId: args.activeProjectId,
    activeProjectIdRef: args.activeProjectIdRef,
    ambiguousDeepLink: args.ambiguousDeepLink, deviceKeys: args.deviceKeys,
    mutationGuard: args.mutationGuard, disambiguatedChoiceRef: args.disambiguatedChoiceRef,
    missingHostIdRef: args.missingHostIdRef,
    refreshBookFromStorage: args.reconcileBookFromStorage,
    setNotice: session.setNotice, routeAgreesWithLocalScope: appActions.routeAgreesWithLocalScope,
  });
  const teardownIdentity = () => runIdentityTeardown(args, { setFeedState: session.setFeedState });
  useAppCrossTabSync({
    identityReloadSeq: args.identityReloadSeq,
    identityEpochRef: args.identityEpochRef,
    windowTarget: args.windowTarget, storage: args.storage, locks: args.locks,
    hostBook: args.hostBook, localActiveEntryId: args.localActiveEntryId,
    localActiveEntryIdRef: args.localActiveEntryIdRef,
    missingHostIdRef: args.missingHostIdRef,
    retiredPublicKeyRef: args.retiredPublicKeyRef,
    pendingIdentityResetRef: args.pendingIdentityResetRef,
    activeProjectId: args.activeProjectId, ambiguousDeepLink: args.ambiguousDeepLink,
    disambiguatedChoiceRef: args.disambiguatedChoiceRef,
    appActions, mutationGuard: args.mutationGuard, setDraft: args.setDraft,
    teardownIdentity, setDeviceKeys: args.setDeviceKeys,
    tryReleaseIdentityResetBarrier: args.tryReleaseIdentityResetBarrier,
    clearNotice: () => session.setNotice(null),
  });
  return { session, actions, controls, appActions };
}

export interface AppProps {
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  storage?: StorageLike;
  locks?: LockManagerLike;
  leaderLocks?: WebLockManagerLike | null;
  broadcastChannelFactory?: BroadcastChannelFactory;
  nowMs?: () => number;
  renewWindowSec?: number;
  windowTarget?: WindowLike;
  serviceWorkerTarget?: ServiceWorkerMessageTargetLike | null;
  pushRegistration?: PushRegistrationLike | null;
  onDecisionHandlerChange?: (handler: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null) => void;
  oldHostCleanupTimeoutMs?: number;
}

interface InitialDeepLinkState {
  tab: Tab;
  entryId: string | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  highlightedApprovalId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  missingHostId: string | null;
}

function deriveInitialDeepLinkState(book: HostProfileBook, rawHash: string): InitialDeepLinkState {
  const profile = getActiveHostProfile(book);
  const state: InitialDeepLinkState = {
    tab: 'feed',
    entryId: book.activeId,
    profile,
    activeProjectId: null,
    highlightedApprovalId: null,
    ambiguousDeepLink: null,
    missingHostId: null,
  };
  const route = parseDeepLinkHash(typeof rawHash === 'string' ? rawHash.trim() : '');
  if (!route) return state;
  const resolved = resolveDeepLinkForHostBook(route, book);
  if (resolved.kind === 'switch_and_highlight') {
    const entry = book.hosts.find((host) => host.id === resolved.entryId);
    return {
      tab: resolved.tab,
      entryId: resolved.entryId,
      profile: entry?.profile ?? profile,
      activeProjectId: resolved.projectId ?? null,
      highlightedApprovalId: resolved.targetId ?? null,
      ambiguousDeepLink: null,
      missingHostId: null,
    };
  }
  if (resolved.kind === 'ambiguous_host') {
    return {
      tab: resolved.tab, entryId: null, profile,
      activeProjectId: null, highlightedApprovalId: null,
      ambiguousDeepLink: { ...resolved, explicitHostId: route.hostId },
      missingHostId: null,
    };
  }
  if (resolved.kind === 'host_not_found') {
    return {
      ...state, profile: null, entryId: null, activeProjectId: null,
      highlightedApprovalId: null, ambiguousDeepLink: null, missingHostId: resolved.hostId,
    };
  }
  return {
    tab: resolved.tab,
    entryId: book.activeId,
    profile,
    activeProjectId: resolved.projectId ?? null,
    highlightedApprovalId: resolved.targetId ?? null,
    ambiguousDeepLink: null,
    missingHostId: null,
  };
}

function loadInitialAppState(storage?: StorageLike, windowTarget?: WindowLike) {
  const clearPending = isHostBookClearPending(storage);
  const book = clearPending ? emptyInvalidatedBook() : loadHostProfileBook(storage);
  const state = clearPending
    ? {
      tab: 'connect' as Tab, entryId: null, profile: null, activeProjectId: null,
      highlightedApprovalId: null, ambiguousDeepLink: null, missingHostId: null,
    }
    : deriveInitialDeepLinkState(book, hashForWindow(windowTarget));
  return { book, state, clearPending };
}

interface DerivedDecisionBlockRefs {
  missingHostIdRef: React.RefObject<string | null>;
  ambiguousDeepLinkRef: React.RefObject<AmbiguousDeepLink | null>;
  localActiveEntryIdRef: React.RefObject<string | null>;
  hostBookRef: React.RefObject<HostProfileBook>;
  activeProjectIdRef: React.RefObject<string | null>;
  disambiguatedChoiceRef: React.RefObject<DisambiguatedChoice | null>;
  writeFreezeRef: React.RefObject<WriteFreezeState>;
  primaryAuthBlockedRef: React.RefObject<boolean>;
  windowTarget?: WindowLike;
}

function derivePrimaryDecisionBlocked(
  refs: DerivedDecisionBlockRefs,
  guards: { identityResetBarrier: boolean; pendingNav: boolean },
): boolean {
  const routeAgrees = doesSelectionAgreeWithCurrentRoute(
    hashForWindow(refs.windowTarget),
    refs.hostBookRef.current,
    refs.localActiveEntryIdRef.current,
    refs.activeProjectIdRef.current,
    refs.missingHostIdRef.current,
    refs.ambiguousDeepLinkRef.current,
    refs.disambiguatedChoiceRef.current,
  );
  return guards.identityResetBarrier
    || guards.pendingNav
    || refs.missingHostIdRef.current !== null
    || refs.ambiguousDeepLinkRef.current !== null
    || refs.localActiveEntryIdRef.current === null
    || !routeAgrees;
}

function deriveDecisionBlocked(
  refs: DerivedDecisionBlockRefs,
  guards: { identityResetBarrier: boolean; pendingNav: boolean },
): boolean {
  return derivePrimaryDecisionBlocked(refs, guards) || refs.writeFreezeRef.current.frozen;
}

function useDecisionAuthGuard(
  initialBlocked: boolean,
  refs: DerivedDecisionBlockRefs & {
    deviceKeysRef: React.RefObject<ExportedX25519KeyPair | null>;
    liveFeedRef: React.RefObject<BoundFeedState | null>;
    onNavTransition?: () => void;
    onNavSettled?: () => void;
  },
  initialIdentityResetBlocked = false,
) {
  const identityEpochRef = useRef(0);
  const navigationEpochRef = useRef(0);
  const identityResetBarrierRef = useRef(initialIdentityResetBlocked);
  const pendingNavRef = useRef<PendingNav | null>(null);
  const pendingIdentityResetRef = useRef<PendingIdentityReset | null>(null);
  const disposeLiveTransportRef = useRef<(() => void) | null>(null);
  const retiredPublicKeyRef = useRef<string | null>(null);
  const generationRef = useRef(createProfileGenerationGuard());
  const decisionAuthRef = useRef<DecisionAuthState>({
    ...BLOCKED_DECISION_AUTH,
    blocked: initialBlocked || initialIdentityResetBlocked,
  });
  const deriveCurrentPrimaryBlocked = () => derivePrimaryDecisionBlocked(refs, {
    identityResetBarrier: identityResetBarrierRef.current,
    pendingNav: pendingNavRef.current !== null,
  });
  refs.primaryAuthBlockedRef.current = deriveCurrentPrimaryBlocked();
  const syncDerivedDecisionBlock = () => {
    const primaryBlocked = deriveCurrentPrimaryBlocked();
    refs.primaryAuthBlockedRef.current = primaryBlocked;
    const blocked = primaryBlocked || refs.writeFreezeRef.current.frozen;
    decisionAuthRef.current = { ...decisionAuthRef.current, blocked };
  };
  const invalidateLiveFeedForNav = (target?: NavTarget) => {
    const targetEntryId = target?.entryId !== undefined
      ? target.entryId
      : target?.hostId !== undefined
        ? (refs.hostBookRef.current.hosts.find((host) => host.profile.hostId === target.hostId)?.id ?? null)
        : undefined;
    const entryChanged = targetEntryId !== undefined && targetEntryId !== refs.localActiveEntryIdRef.current;
    const projectChanged = target?.projectId !== undefined && target.projectId !== refs.activeProjectIdRef.current;
    if (!entryChanged && !projectChanged) return;
    refs.liveFeedRef.current = null;
    decisionAuthRef.current.liveFeedNonce = null;
    decisionAuthRef.current.feedGeneration = null;
    generationRef.current.advance();
  };
  const beginPendingNav = (target?: NavTarget) => {
    const epoch = ++navigationEpochRef.current;
    pendingNavRef.current = { epoch, hostId: target?.hostId, projectId: target?.projectId };
    decisionAuthRef.current = { ...decisionAuthRef.current, blocked: true };
    invalidateLiveFeedForNav(target);
    refs.onNavTransition?.();
    return epoch;
  };
  const completePendingNav = (epoch: number) => {
    if (pendingNavRef.current?.epoch !== epoch) return;
    pendingNavRef.current = null;
    refs.onNavTransition?.();
    syncDerivedDecisionBlock();
    if (decisionAuthRef.current.generation !== generationRef.current.current()) refs.onNavSettled?.();
  };
  const mutationGuardRef = useRef<AppMutationGuard | null>(null);
  if (mutationGuardRef.current === null) {
    const {
      onNavTransition: _ignored, onNavSettled: _ignoredSettled,
      disambiguatedChoiceRef: _ignoredChoice, ...guardRefs
    } = refs;
    mutationGuardRef.current = {
      identityEpochRef, navigationEpochRef, identityResetBarrierRef, decisionAuthRef,
      pendingNavRef, ...guardRefs, generationRef,
      setBlocked: (blocked) => {
        if (blocked) decisionAuthRef.current = { ...decisionAuthRef.current, blocked: true };
        else syncDerivedDecisionBlock();
      },
      invalidateLiveFeedForNav, beginPendingNav, completePendingNav, syncDerivedDecisionBlock,
    };
  }
  return {
    identityEpochRef, navigationEpochRef, identityResetBarrierRef, pendingNavRef,
    pendingIdentityResetRef, disposeLiveTransportRef, retiredPublicKeyRef, generationRef,
    decisionAuthRef, syncDerivedDecisionBlock,
    mutationGuard: mutationGuardRef.current,
  };
}

function useAppLocalState(storage?: StorageLike, windowTarget?: WindowLike) {
  const initialRef = useRef<ReturnType<typeof loadInitialAppState> | null>(null);
  if (initialRef.current === null) initialRef.current = loadInitialAppState(storage, windowTarget);
  const { book: initialBook, state: initialDeepLink, clearPending } = initialRef.current;
  const [tab, setTab] = useState<Tab>(initialDeepLink.tab);
  const [hostBook, setHostBook] = useState<HostProfileBook>(initialBook);
  const hostBookRef = useRef<HostProfileBook>(initialBook);
  hostBookRef.current = hostBook;
  const commitHostBook = (nextBook: HostProfileBook) => {
    hostBookRef.current = nextBook;
    setHostBook(nextBook);
  };
  const disambiguatedChoiceRef = useRef<DisambiguatedChoice | null>(null);
  const [profile, setProfileState] = useState<ConnectionProfile | null>(initialDeepLink.profile);
  const profileRef = useRef<ConnectionProfile | null>(initialDeepLink.profile);
  profileRef.current = profile;
  const [localActiveEntryId, setLocalActiveEntryIdState] = useState<string | null>(initialDeepLink.entryId);
  const localActiveEntryIdRef = useRef<string | null>(initialDeepLink.entryId);
  const [draft, setDraft] = useState<ConnectionProfile | null>(null);
  const [deviceKeys, setDeviceKeysState] = useState<ExportedX25519KeyPair | null>(null);
  const deviceKeysRef = useRef<ExportedX25519KeyPair | null>(null);
  const liveFeedRef = useRef<BoundFeedState | null>(null);
  const deferredStorageSyncRef = useRef(false);
  const clearFeedUiRef = useRef<(() => void) | null>(null);
  const triggerFeedRef = useRef<((transport: RemoteTransport, gen: number, projectId?: string | null) => void) | null>(null);
  const activeSessionRef = useRef<{
    transport: RemoteTransport | null;
    gen: number;
    connStateRef: React.RefObject<ConnectionStatus> | null;
  }>({ transport: null, gen: 0, connStateRef: null });
  const [activeProjectId, setActiveProjectIdState] = useState<string | null>(initialDeepLink.activeProjectId);
  const activeProjectIdRef = useRef<string | null>(initialDeepLink.activeProjectId);
  const [highlightedApprovalId, setHighlightedApprovalId] = useState<string | null>(initialDeepLink.highlightedApprovalId);
  const [ambiguousDeepLink, setAmbiguousDeepLinkState] = useState<AmbiguousDeepLink | null>(initialDeepLink.ambiguousDeepLink);
  const ambiguousDeepLinkRef = useRef<AmbiguousDeepLink | null>(initialDeepLink.ambiguousDeepLink);
  const [missingHostId, setMissingHostIdState] = useState<string | null>(initialDeepLink.missingHostId);
  const missingHostIdRef = useRef<string | null>(initialDeepLink.missingHostId);
  const [sessionEpoch, setSessionEpoch] = useState(0);
  const identityReloadSeq = useRef(0);
  const navSettledRef = useRef<(() => void) | null>(null);
  return {
    initialDeepLink, clearPending, tab, setTab, hostBook, setHostBook: commitHostBook,
    commitHostBook, hostBookRef, disambiguatedChoiceRef,
    profile, profileRef, setProfileState, localActiveEntryId, setLocalActiveEntryIdState,
    localActiveEntryIdRef, draft, setDraft, deviceKeys, setDeviceKeysState, deviceKeysRef,
    liveFeedRef, deferredStorageSyncRef, clearFeedUiRef, triggerFeedRef, activeSessionRef, activeProjectId, setActiveProjectIdState,
    activeProjectIdRef, highlightedApprovalId, setHighlightedApprovalId,
    ambiguousDeepLink, setAmbiguousDeepLinkState, ambiguousDeepLinkRef,
    missingHostId, setMissingHostIdState, missingHostIdRef, sessionEpoch, setSessionEpoch,
    identityReloadSeq, navSettledRef,
  };
}

function reconcileAppBookFromStorage(args: {
  local: ReturnType<typeof useAppLocalState>;
  guard: AppMutationGuard;
  storage?: StorageLike;
  windowTarget?: WindowLike;
}): HostProfileBook {
  const { local, guard, storage, windowTarget } = args;
  const {
    hostBookRef, deferredStorageSyncRef, localActiveEntryIdRef, liveFeedRef,
    clearFeedUiRef, ambiguousDeepLinkRef, activeProjectIdRef, disambiguatedChoiceRef,
    commitHostBook, setMissingHostIdState, setAmbiguousDeepLinkState,
    setActiveProjectIdState, setHighlightedApprovalId, setProfileState,
  } = local;
  const freshBook = loadHostProfileBook(storage);
  commitHostBook(freshBook);
  deferredStorageSyncRef.current = false;
  const rawHash = hashForWindow(windowTarget);
  const route = parseDeepLinkHash(rawHash);
  let routeHostMissing = false;
  if (route?.hostId && !disambiguatedCandidateMatches(
    disambiguatedChoiceRef.current, rawHash, freshBook,
    localActiveEntryIdRef.current, activeProjectIdRef.current,
  )) {
    const resolved = resolveDeepLinkForHostBook(route, freshBook);
    if (resolved.kind === 'host_not_found') {
      routeHostMissing = true;
      setMissingHostIdState(route.hostId);
    } else if (resolved.kind === 'ambiguous_host') {
      setAmbiguousDeepLinkState({ ...resolved, explicitHostId: route.hostId });
    }
  }
  const localEntryId = localActiveEntryIdRef.current;
  const localEntryDeleted = localEntryId !== null
    && !freshBook.hosts.some((host) => host.id === localEntryId);
  if (disambiguatedChoiceRef.current
    && !freshBook.hosts.some((host) => host.id === disambiguatedChoiceRef.current!.entryId)) {
    disambiguatedChoiceRef.current = null;
  }
  if (routeHostMissing) {
    setActiveProjectIdState(null);
    setHighlightedApprovalId(null);
    setAmbiguousDeepLinkState(null);
  }
  if (routeHostMissing || localEntryDeleted) {
    liveFeedRef.current = null;
    guard.decisionAuthRef.current.liveFeedNonce = null;
    guard.decisionAuthRef.current.feedGeneration = null;
    clearFeedUiRef.current?.();
    setProfileState(null);
  }
  guard.syncDerivedDecisionBlock();
  return freshBook;
}

function useAppGuardAndHandlers(
  local: ReturnType<typeof useAppLocalState>,
  freeze: FreezeCoordinator,
  storage?: StorageLike,
  windowTarget?: WindowLike,
) {
  const {
    initialDeepLink, clearPending, hostBookRef,
    localActiveEntryIdRef, deviceKeysRef, activeProjectIdRef, profileRef,
    missingHostIdRef, ambiguousDeepLinkRef, disambiguatedChoiceRef,
    navSettledRef, setMissingHostIdState, setAmbiguousDeepLinkState,
    setActiveProjectIdState, setDeviceKeysState, setProfileState, setLocalActiveEntryIdState,
    setSessionEpoch,
  } = local;
  const guard = useDecisionAuthGuard(
    clearPending || initialDeepLink.missingHostId !== null
      || initialDeepLink.ambiguousDeepLink !== null || initialDeepLink.entryId === null,
    {
      ...local, writeFreezeRef: freeze.writeFreezeRef,
      primaryAuthBlockedRef: freeze.primaryAuthBlockedRef, windowTarget,
      onNavTransition: () => { reconcileAppBookFromStorage({ local, guard: guard.mutationGuard, storage, windowTarget }); },
      onNavSettled: () => {
        if (guard.decisionAuthRef.current.generation !== guard.generationRef.current.current()) {
          if (navSettledRef.current) navSettledRef.current(); else setSessionEpoch((epoch) => epoch + 1);
        }
      },
    },
    clearPending,
  );
  const reconcileBookFromStorage = (): HostProfileBook =>
    reconcileAppBookFromStorage({ local, guard: guard.mutationGuard, storage, windowTarget });
  const setActiveProjectId = (projectId: string | null) => {
    if (activeProjectIdRef.current !== projectId) freeze.onProfileScopeChange();
    activeProjectIdRef.current = projectId;
    setActiveProjectIdState(projectId);
    guard.syncDerivedDecisionBlock();
  };
  const setDeviceKeys = (keys: ExportedX25519KeyPair | null) => {
    deviceKeysRef.current = keys; setDeviceKeysState(keys);
  };
  const setMissingHostId = (hostId: string | null) => {
    missingHostIdRef.current = hostId; setMissingHostIdState(hostId); guard.syncDerivedDecisionBlock();
  };
  const setAmbiguousDeepLink = (link: AmbiguousDeepLink | null) => {
    ambiguousDeepLinkRef.current = link; setAmbiguousDeepLinkState(link); guard.syncDerivedDecisionBlock();
  };
  const setLocalActiveEntryId = (entryId: string | null) => {
    localActiveEntryIdRef.current = entryId; setLocalActiveEntryIdState(entryId); guard.syncDerivedDecisionBlock();
  };
  const setProfile = (next: ConnectionProfile | null) => {
    const same = sameConnectionProfile(profileRef.current, next);
    profileRef.current = next;
    if (same) {
      const nextEntryId = next ? deriveHostEntryId(next) : null;
      if (localActiveEntryIdRef.current !== nextEntryId) setLocalActiveEntryId(nextEntryId);
      return;
    }
    freeze.onProfileScopeChange();
    setLocalActiveEntryId(next ? deriveHostEntryId(next) : null);
    setProfileState(next);
    guard.syncDerivedDecisionBlock();
  };
  return {
    guard, reconcileBookFromStorage, setActiveProjectId, setDeviceKeys,
    setMissingHostId, setAmbiguousDeepLink, setLocalActiveEntryId, setProfile,
  };
}

function useAppIdentityResetRelease(
  local: ReturnType<typeof useAppLocalState>,
  guardHandlers: ReturnType<typeof useAppGuardAndHandlers>,
  storage?: StorageLike,
  windowTarget?: WindowLike,
) {
  const {
    hostBookRef, commitHostBook, localActiveEntryIdRef, missingHostIdRef,
    ambiguousDeepLinkRef, profileRef, setSessionEpoch,
  } = local;
  const { guard, setMissingHostId, setProfile } = guardHandlers;
  const tryReleaseIdentityResetBarrier = (target?: StorageLike) => {
    const pending = guard.pendingIdentityResetRef.current;
    if (!pending || pending.epoch !== guard.identityEpochRef.current || !pending.reloadDone) return;
    const keys = guard.mutationGuard.deviceKeysRef.current;
    if (!keys) return;
    const effectiveStorage = target ?? storage;
    const persisted = readPersistedDeviceKeyPair(effectiveStorage);
    if (!persisted || persisted.publicKey !== keys.publicKey || isHostBookClearPending(effectiveStorage)) return;
    const currentBook = loadHostProfileBook(effectiveStorage);
    const allRelayMatchNewKey = currentBook.hosts.every(
      (h) => h.profile.mode !== 'relay_e2ee' || h.profile.clientPublicKey === keys.publicKey,
    );
    const canRelease = currentBook.hosts.length === 0 || allRelayMatchNewKey;
    if (!canRelease) return;
    guard.pendingIdentityResetRef.current = null;
    guard.identityResetBarrierRef.current = false;
    guard.retiredPublicKeyRef.current = null;
    commitHostBook(currentBook);
    const route = parseDeepLinkHash(hashForWindow(windowTarget));
    if (route?.hostId && !currentBook.hosts.some((host) => host.profile.hostId === route.hostId)) {
      setMissingHostId(route.hostId);
    } else if (localActiveEntryIdRef.current === null
      && missingHostIdRef.current === null && ambiguousDeepLinkRef.current === null) {
      const active = getActiveHostProfile(currentBook);
      if (active) setProfile(active);
    }
    if (profileRef.current !== null) setSessionEpoch((epoch) => epoch + 1);
    guard.syncDerivedDecisionBlock();
  };
  return tryReleaseIdentityResetBarrier;
}

function useServiceWorkerNavigation(args: {
  target: ServiceWorkerMessageTargetLike | null;
  windowTarget?: WindowLike;
  hostBook: HostProfileBook;
  actions: AppStateSetters;
  storage?: StorageLike;
  locks?: LockManagerLike;
  guard?: AppMutationGuard;
}): void {
  const argsRef = useRef(args);
  argsRef.current = args;
  useEffect(() => {
    const target = args.target;
    if (!target?.addEventListener) return;
    const onMessage = (event: ServiceWorkerMessageEventLike) => {
      if (!isValidSwNavData(event.data)) return;
      const { fragment } = event.data;
      void (async () => {
        const current = argsRef.current;
        if (!(await isAuthorizedSwSender(event, target, current.windowTarget))) return;
        if (!parseDeepLinkHash(fragment)) return;
        if (current.windowTarget?.location) current.windowTarget.location.hash = fragment;
        await applyDeepLinkHashForBook(
          fragment, current.hostBook, current.actions,
          current.storage, current.locks, current.guard,
        );
      })();
    };
    target.addEventListener('message', onMessage);
    return () => target.removeEventListener?.('message', onMessage);
  }, [args.target]);
}

function useWebPushOwnerReconciliation(args: {
  hostBook: HostProfileBook;
  registration?: PushRegistrationLike | null;
  storage?: StorageLike;
  webPushOpQueue: WebPushOpQueue;
  onBusyChange: (busy: boolean) => void;
  syncWebPushOwner: () => void;
}): void {
  const { coalesceReconcile, reconcileSeqRef } = args.webPushOpQueue;
  const { onBusyChange, syncWebPushOwner, storage, registration, hostBook } = args;
  useEffect(() => {
    if (!registration) {
      onBusyChange(false);
      syncWebPushOwner();
      return;
    }
    onBusyChange(true);
    let cancelled = false;
    void coalesceReconcile((seq) => reconcileWebPushOwnerOnLoad({
      hostBook, registration, storage,
    }).finally(() => {
      if (!cancelled && seq === reconcileSeqRef.current) {
        syncWebPushOwner();
        onBusyChange(false);
      }
    })).catch(() => undefined);
    return () => { cancelled = true; };
  }, [hostBook, registration, storage, coalesceReconcile, reconcileSeqRef, onBusyChange, syncWebPushOwner]);
}

function usePendingWebPushRemovalCleanup(args: {
  registration: PushRegistrationLike | null;
  readySettled: boolean;
  pendingRemovalCleanupsRef: React.RefObject<PendingRemovalCleanup[]>;
  storage?: StorageLike;
  webPushOpQueue: WebPushOpQueue;
  onBusyChange: (busy: boolean) => void;
  syncWebPushOwner: () => void;
}): void {
  const enqueue = args.webPushOpQueue.enqueueWebPushOp;
  const { pendingRemovalCleanupsRef, onBusyChange, syncWebPushOwner, storage, registration } = args;
  useEffect(() => {
    if (!args.readySettled || pendingRemovalCleanupsRef.current.length === 0) return;
    const pending = pendingRemovalCleanupsRef.current.splice(0);
    void enqueue(async () => {
      onBusyChange(true);
      try {
        for (const item of pending) await flushPendingRemovalCleanup(registration, storage, item);
      } finally {
        onBusyChange(false);
        syncWebPushOwner();
      }
    });
  }, [args.readySettled, registration, storage, enqueue, pendingRemovalCleanupsRef, onBusyChange, syncWebPushOwner]);
}

function webPushErrorNotice(error: Extract<EnableWebPushResult, { ok: false }>['error']): string {
  if (error === 'webpush_unsupported_in_direct_mode') return '直连模式不支持 WebPush，请使用 E2EE Relay 模式';
  if (error === 'notification_permission_denied') return '浏览器通知权限被拒绝，无法启用 WebPush';
  if (error === 'vapid_key_unavailable') return '宿主机未启用 WebPush 或 VAPID 公钥不可用';
  if (error === 'registration_unavailable') return '当前浏览器不支持 Service Worker Push 管理';
  if (error === 'owner_persist_failed') return 'WebPush 状态保存失败，请稍后重试';
  if (error === 'operation_aborted') return 'WebPush 操作已中断，请重试';
  return 'WebPush 订阅失败，请稍后重试';
}

interface WebPushToggleArgs extends OldHostCleanupContext {
  registration?: PushRegistrationLike | null;
  readySettled: boolean;
  pendingRemovalCleanupsRef: React.RefObject<PendingRemovalCleanup[]>;
  profile: ConnectionProfile | null;
  entryId: string | null;
  activeProjectId?: string | null;
  s7?: S7SessionBridge;
  webPushOpQueue: WebPushOpQueue;
  webPushOwner: WebPushOwnerRecord | null;
  webPushBusy: boolean;
  frozen: boolean;
  writeFreezeRef: React.RefObject<WriteFreezeState>;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  bump: () => void;
  setNotice: (notice: string) => void;
  onBusyChange: (busy: boolean) => void;
  syncWebPushOwner: () => void;
}

async function runWebPushToggle(args: WebPushToggleArgs, intent: 'disable' | 'enable'): Promise<void> {
  const transport = args.activeTransport;
  if (args.writeFreezeRef.current.frozen || !transport || transport.capabilities?.webPushManagement !== true) return;
  if (!args.registration || !args.profile || !args.entryId) return;
  const startGen = args.generationRef.current.current();
  const isCurrent = () => !args.writeFreezeRef.current.frozen
    && args.generationRef.current.current() === startGen;
  if (args.s7) {
    const preAuthGen = args.s7.authGenRef.current.current();
    const verified = await args.s7.verifyPreWriteAuthorization({
      transport,
      profile: args.profile,
      projectId: args.activeProjectId ?? null,
      writeKind: 'webpush_manage',
    });
    if (!verified.ok) {
      args.setNotice(verified.notice);
      return;
    }
    if (!isCurrent() || !args.s7.authGenRef.current.isCurrent(preAuthGen)) return;
  }
  if (intent === 'disable') {
    const res = await disableWebPushForProfile({
      transport, registration: args.registration, storage: args.storage,
      entryId: args.entryId, profile: args.profile,
    });
    if (!isCurrent()) return;
    args.bump();
    args.setNotice(res.cleared ? '已关闭 WebPush 通知' : res.storageError
      ? 'WebPush 状态清理失败，请重试' : 'WebPush 通知未启用');
    return;
  }
  const res = await enableWebPushForProfile({
    transport, registration: args.registration, entryId: args.entryId,
    profile: args.profile, storage: args.storage,
    unsubscribeOldHost: (oldOwner) => postRemoteOldHostUnsubscribe(args, oldOwner),
    shouldAbort: () => args.writeFreezeRef.current.frozen
      || args.generationRef.current.current() !== startGen,
  });
  if (!isCurrent()) return;
  args.bump();
  args.setNotice(res.ok ? '已开启 WebPush 通知' : webPushErrorNotice(res.error));
}

function useWebPushToggle(args: WebPushToggleArgs) {
  const argsRef = useRef(args);
  argsRef.current = args;
  const enabled = Boolean(args.webPushOwner && args.entryId && args.webPushOwner.entryId === args.entryId);
  const managed = args.activeTransport?.capabilities?.webPushManagement === true;
  const disabled = args.frozen || args.webPushBusy || !managed
    || !args.registration || !args.profile || !args.entryId;
  const hint = args.activeTransport?.mode === 'direct_http' || args.profile?.mode === 'direct_http'
    ? '直连模式不支持 WebPush，请使用 E2EE Relay 模式'
    : !managed ? '当前连接不支持 WebPush 管理'
      : args.frozen ? '连接已冻结，暂不可管理 WebPush' : null;
  const enqueue = args.webPushOpQueue.enqueueWebPushOp;
  return {
    enabled, disabled, hint,
    toggle: () => {
      if (disabled) return;
      const intent: 'disable' | 'enable' = enabled ? 'disable' : 'enable';
      args.onBusyChange(true);
      void enqueue(async () => {
        const current = argsRef.current;
        try {
          await runWebPushToggle(current, intent);
        } finally {
          current.onBusyChange(false);
          current.syncWebPushOwner();
        }
      });
    },
  };
}

function usePwaExtras(args: WebPushToggleArgs & {
  windowTarget?: WindowLike;
  serviceWorkerTarget?: ServiceWorkerMessageTargetLike | null;
  actions: AppStateSetters;
  guard?: AppMutationGuard;
}) {
  useServiceWorkerNavigation({
    target: resolveServiceWorkerTarget(args.serviceWorkerTarget),
    windowTarget: args.windowTarget, hostBook: args.hostBook,
    actions: args.actions, storage: args.storage, locks: args.locks, guard: args.guard,
  });
  useWebPushOwnerReconciliation({
    hostBook: args.hostBook, registration: args.registration,
    storage: args.storage, webPushOpQueue: args.webPushOpQueue,
    onBusyChange: args.onBusyChange, syncWebPushOwner: args.syncWebPushOwner,
  });
  usePendingWebPushRemovalCleanup({
    registration: args.registration ?? null, readySettled: args.readySettled,
    pendingRemovalCleanupsRef: args.pendingRemovalCleanupsRef,
    storage: args.storage, webPushOpQueue: args.webPushOpQueue,
    onBusyChange: args.onBusyChange, syncWebPushOwner: args.syncWebPushOwner,
  });
  return useWebPushToggle(args);
}

function makeDecisionDisabled(
  frozen: boolean,
  tracker: ApprovalSubmissionTracker,
  entryId: string | null,
  projectId: string,
  feed: MobileFeedSnapshot | null,
): (item: MobileApprovalItem, decision: 'approve' | 'reject') => boolean {
  return (item, decision) => frozen || decisionDisabledByTracker(tracker, {
    entryId, projectId, feed, item, decision,
  });
}

interface S7CoreRefs {
  authGenRef: React.RefObject<ProfileGenerationGuard>;
  authResetKey: number;
  setAuthResetKey: React.Dispatch<React.SetStateAction<number>>;
  fenceCoordinator: AccessFenceCoordinator;
  activeFence: AccessFenceEntry | null;
  activeFenceRef: React.RefObject<AccessFenceEntry | null>;
  setActiveFence: (entry: AccessFenceEntry | null) => void;
  fenceStorageError: boolean;
  setFenceStorageError: (err: boolean) => void;
  leadershipState: TabLeadershipState | null;
  leadershipStateRef: React.RefObject<TabLeadershipState | null>;
  setLeadershipState: (state: TabLeadershipState | null) => void;
  leadershipCtrlRef: React.RefObject<TabLeadershipController | null>;
  takeoverEpoch: number;
  setTakeoverEpoch: React.Dispatch<React.SetStateAction<number>>;
  sessionRole: DeviceRole | null;
  sessionRoleRef: React.RefObject<DeviceRole | null>;
  setSessionRole: (role: DeviceRole | null) => void;
  allowedProjects: string[] | null;
  allowedProjectsRef: React.RefObject<string[] | null>;
  setAllowedProjects: (projects: string[] | null) => void;
  effectiveVisibleProjects: string[];
  effectiveVisibleProjectsRef: React.RefObject<string[]>;
  setEffectiveVisibleProjects: (projects: string[]) => void;
  projectsReconciling: boolean;
  projectsReconcilingRef: React.RefObject<boolean>;
  setProjectsReconciling: (reconciling: boolean) => void;
  emptyIntersection: boolean;
  emptyIntersectionRef: React.RefObject<boolean>;
  setEmptyIntersection: (empty: boolean) => void;
  pendingManualProjectSwitch: boolean;
  pendingManualProjectSwitchRef: React.RefObject<boolean>;
  setPendingManualProjectSwitch: (pending: boolean) => void;
  accessRevisionRef: React.RefObject<number | null>;
  ticketRenewalEnabled: boolean;
  setTicketRenewalEnabled: (enabled: boolean) => void;
  pendingRetirementEntries: SavedHostEntry[];
  setPendingRetirementEntries: (entries: SavedHostEntry[]) => void;
  inFlightReconcileRef: React.RefObject<Promise<void> | null>;
  projectReconcileGenRef: React.RefObject<ProfileGenerationGuard>;
}

function useS7CoreState(props: AppProps): S7CoreRefs {
  const authGenRef = useRef(createProfileGenerationGuard());
  const projectReconcileGenRef = useRef(createProfileGenerationGuard());
  const [authResetKey, setAuthResetKey] = useState(0);
  const fenceRef = useRef<AccessFenceCoordinator | null>(null);
  if (fenceRef.current === null) {
    fenceRef.current = createAccessFenceCoordinator({
      storage: props.storage,
      locks: props.locks ?? undefined,
      broadcastChannelFactory: props.broadcastChannelFactory,
      nowMs: props.nowMs,
    });
  }
  useEffect(() => () => { fenceRef.current?.dispose(); }, []);
  const [activeFence, setActiveFenceState] = useState<AccessFenceEntry | null>(null);
  const activeFenceRef = useRef<AccessFenceEntry | null>(null);
  const setActiveFence = (entry: AccessFenceEntry | null) => {
    activeFenceRef.current = entry;
    setActiveFenceState(entry);
  };
  const [fenceStorageError, setFenceStorageError] = useState(false);
  const [leadershipState, setLeadershipStateRaw] = useState<TabLeadershipState | null>(null);
  const leadershipStateRef = useRef<TabLeadershipState | null>(null);
  const setLeadershipState = (st: TabLeadershipState | null) => {
    leadershipStateRef.current = st;
    setLeadershipStateRaw(st);
  };
  const leadershipCtrlRef = useRef<TabLeadershipController | null>(null);
  const [takeoverEpoch, setTakeoverEpoch] = useState(0);
  const [sessionRole, setSessionRoleRaw] = useState<DeviceRole | null>(null);
  const sessionRoleRef = useRef<DeviceRole | null>(null);
  const setSessionRole = (role: DeviceRole | null) => {
    sessionRoleRef.current = role;
    setSessionRoleRaw(role);
  };
  const [allowedProjects, setAllowedProjectsRaw] = useState<string[] | null>(null);
  const allowedProjectsRef = useRef<string[] | null>(null);
  const setAllowedProjects = (projects: string[] | null) => {
    allowedProjectsRef.current = projects;
    setAllowedProjectsRaw(projects);
  };
  const [effectiveVisibleProjects, setEffectiveVisibleRaw] = useState<string[]>([]);
  const effectiveVisibleProjectsRef = useRef<string[]>([]);
  const setEffectiveVisibleProjects = (projects: string[]) => {
    effectiveVisibleProjectsRef.current = projects;
    setEffectiveVisibleRaw(projects);
  };
  const [projectsReconciling, setProjectsReconcilingRaw] = useState(false);
  const projectsReconcilingRef = useRef(false);
  const setProjectsReconciling = (reconciling: boolean) => {
    projectsReconcilingRef.current = reconciling;
    setProjectsReconcilingRaw(reconciling);
  };
  const [emptyIntersection, setEmptyIntersectionRaw] = useState(false);
  const emptyIntersectionRef = useRef(false);
  const setEmptyIntersection = (empty: boolean) => {
    emptyIntersectionRef.current = empty;
    setEmptyIntersectionRaw(empty);
  };
  const [pendingManualProjectSwitch, setPendingSwitchRaw] = useState(false);
  const pendingManualProjectSwitchRef = useRef(false);
  const setPendingManualProjectSwitch = (pending: boolean) => {
    pendingManualProjectSwitchRef.current = pending;
    setPendingSwitchRaw(pending);
  };
  const accessRevisionRef = useRef<number | null>(null);
  const [ticketRenewalEnabled, setTicketRenewalEnabled] = useState(false);
  const [pendingRetirementEntries, setPendingRetirementEntries] = useState<SavedHostEntry[]>([]);
  const inFlightReconcileRef = useRef<Promise<void> | null>(null);
  return {
    authGenRef, authResetKey, setAuthResetKey, fenceCoordinator: fenceRef.current,
    activeFence, activeFenceRef, setActiveFence, fenceStorageError, setFenceStorageError,
    leadershipState, leadershipStateRef, setLeadershipState, leadershipCtrlRef,
    takeoverEpoch, setTakeoverEpoch, sessionRole, sessionRoleRef, setSessionRole,
    allowedProjects, allowedProjectsRef, setAllowedProjects,
    effectiveVisibleProjects, effectiveVisibleProjectsRef, setEffectiveVisibleProjects,
    projectsReconciling, projectsReconcilingRef, setProjectsReconciling,
    emptyIntersection, emptyIntersectionRef, setEmptyIntersection,
    pendingManualProjectSwitch, pendingManualProjectSwitchRef, setPendingManualProjectSwitch,
    accessRevisionRef, ticketRenewalEnabled, setTicketRenewalEnabled,
    pendingRetirementEntries, setPendingRetirementEntries, inFlightReconcileRef, projectReconcileGenRef,
  };
}

interface S7BridgeEnv {
  props: AppProps;
  windowTarget: WindowLike | undefined;
  freeze: FreezeCoordinator;
  local: ReturnType<typeof useAppLocalState>;
  guardHandlers: ReturnType<typeof useAppGuardAndHandlers>;
  runtime: ReturnType<typeof useWebPushRuntime>;
  core: S7CoreRefs;
}

function enqueueTerminalWebPushCleanup(env: S7BridgeEnv, profile: ConnectionProfile | null): void {
  if (!profile) return;
  const entryId = deriveHostEntryId(profile);
  const owner = readWebPushOwner(env.props.storage);
  if (!owner || owner.entryId !== entryId) return;
  const pending: PendingRemovalCleanup = { owner, endpoint: owner.endpoint };
  void env.runtime.queue.enqueueWebPushOp(async () => {
    if (env.runtime.pushRegistrationState.registration) {
      await flushPendingRemovalCleanup(env.runtime.pushRegistrationState.registration, env.props.storage, pending);
    } else {
      env.runtime.pendingRemovalCleanupsRef.current.push(pending);
    }
    env.runtime.syncWebPushOwner();
  });
}

function clearLiveScreenForFence(env: S7BridgeEnv): void {
  env.local.liveFeedRef.current = null;
  env.guardHandlers.guard.decisionAuthRef.current.liveFeedNonce = null;
  env.guardHandlers.guard.decisionAuthRef.current.feedGeneration = null;
  env.local.clearFeedUiRef.current?.();
}

async function reconcileS7RestrictedProjects(
  env: S7BridgeEnv,
  transport: RemoteTransport,
  gen: number,
  allowed: string[],
  triggerFeed: (projectId?: string | null) => void,
  recordNonTerminal: S7SessionBridge['applyNonTerminalFence'],
): Promise<void> {
  const { core, local, guardHandlers } = env;
  const capturedReconcileGen = core.projectReconcileGenRef.current.advance();
  core.setEffectiveVisibleProjects([]);
  core.setEmptyIntersection(false);
  core.setProjectsReconciling(true);
  const stillValid = () =>
    guardHandlers.guard.generationRef.current.isCurrent(gen)
    && core.projectReconcileGenRef.current.isCurrent(capturedReconcileGen);
  let res: { status: number; body: unknown };
  try {
    res = await transport.request<unknown>('GET', '/api/v1/projects');
  } catch {
    if (!stillValid()) return;
    core.setProjectsReconciling(false);
    clearLiveScreenForFence(env);
    core.setEffectiveVisibleProjects([]);
    core.setEmptyIntersection(true);
    guardHandlers.guard.syncDerivedDecisionBlock();
    return;
  }
  if (!stillValid()) return;
  core.setProjectsReconciling(false);
  if (res.status !== 200) {
    clearLiveScreenForFence(env);
    core.setEffectiveVisibleProjects([]);
    core.setEmptyIntersection(true);
    guardHandlers.guard.syncDerivedDecisionBlock();
    return;
  }
  const parsed = extractVisibleProjectIds(res.body);
  const visibleCore = parsed.ok ? parsed.projectIds : [];
  const effective = computeEffectiveVisibleProjects(visibleCore, allowed);
  core.setEffectiveVisibleProjects(effective);
  const selection = selectRestrictedActiveProject({
    currentActiveProjectId: local.activeProjectIdRef.current,
    coreActiveProjectId: parsed.ok ? parsed.activeProjectId : null,
    effectiveVisibleProjects: effective,
  });
  if (selection.emptyIntersection) {
    clearLiveScreenForFence(env);
    if (local.activeProjectIdRef.current !== null) guardHandlers.setActiveProjectId(null);
    core.setEmptyIntersection(true);
    core.setPendingManualProjectSwitch(false);
    guardHandlers.guard.syncDerivedDecisionBlock();
    return;
  }
  core.setEmptyIntersection(false);
  if (selection.activeRemoved) {
    const removed = local.activeProjectIdRef.current;
    recordNonTerminal({
      kind: 'project_forbidden',
      projectId: removed,
      allowedProjects: allowed,
      accessRevision: core.accessRevisionRef.current ?? undefined,
      reason: 'active_project_removed',
    });
    guardHandlers.setActiveProjectId(null);
    core.setPendingManualProjectSwitch(true);
    guardHandlers.guard.syncDerivedDecisionBlock();
    return;
  }
  if (core.pendingManualProjectSwitchRef.current && local.activeProjectIdRef.current === null) {
    return;
  }
  if (selection.nextProjectId && selection.nextProjectId !== local.activeProjectIdRef.current) {
    guardHandlers.setActiveProjectId(selection.nextProjectId);
    return;
  }
  if (selection.nextProjectId) {
    triggerFeed(selection.nextProjectId);
  }
}

function beginRestrictedReconcileLatch(core: S7CoreRefs, allowed: string[] | null): number {
  const gen = core.projectReconcileGenRef.current.advance();
  if (allowed !== null) {
    core.setEffectiveVisibleProjects([]);
    core.setEmptyIntersection(false);
    core.setProjectsReconciling(true);
  } else {
    core.setProjectsReconciling(false);
    core.setEmptyIntersection(false);
    core.setPendingManualProjectSwitch(false);
  }
  return gen;
}

function settleAbandonedRestrictedLatch(core: S7CoreRefs, capturedGen: number): void {
  if (!core.projectReconcileGenRef.current.isCurrent(capturedGen)) return;
  if (core.allowedProjectsRef.current !== null && core.effectiveVisibleProjectsRef.current.length === 0) {
    core.setEmptyIntersection(true);
    core.setPendingManualProjectSwitch(false);
  }
  core.setProjectsReconciling(false);
}

function handleNonOkRemoteSessionResponse(
  env: S7BridgeEnv,
  res: { status: number; body: unknown },
  capturedPreFetchReconcileGen: number,
  triggerFeed: (projectId?: string | null) => void,
  recordNonTerminal: S7SessionBridge['applyNonTerminalFence'],
): RemoteSessionInfoResponse | null {
  const { core, local } = env;
  const ownsReconcile = () => core.projectReconcileGenRef.current.isCurrent(capturedPreFetchReconcileGen);
  if (res.status === 404) {
    if (!ownsReconcile()) return null;
    beginRestrictedReconcileLatch(core, null);
    core.setTicketRenewalEnabled(false);
    core.setSessionRole(null);
    core.setAllowedProjects(null);
    core.setEffectiveVisibleProjects([]);
    triggerFeed();
    return null;
  }
  if (res.status === 403) {
    if (!ownsReconcile()) return null;
    core.setProjectsReconciling(false);
    recordNonTerminal({
      kind: extract403ErrorCode(res.body) === 'project_scope_forbidden' ? 'project_forbidden' : 'role_downgraded',
      projectId: local.activeProjectIdRef.current,
      pendingReconcile: false,
      reason: extract403ErrorCode(res.body) || 'session_forbidden',
    });
    return null;
  }
  const info = res.status === 200 ? parseRemoteSessionInfo(res.body) : null;
  if (!info && ownsReconcile()) {
    core.setProjectsReconciling(false);
    triggerFeed();
  }
  return info;
}

async function runSingleFlightRemoteSession(
  env: S7BridgeEnv,
  transport: RemoteTransport,
  gen: number,
  triggerFeed: (projectId?: string | null) => void,
  recordNonTerminal: S7SessionBridge['applyNonTerminalFence'],
): Promise<void> {
  const { core, local, guardHandlers } = env;
  const profile = local.profileRef.current;
  if (!profile) return;
  const capturedPreFetchReconcileGen = core.projectReconcileGenRef.current.current();
  let res: { status: number; body: unknown };
  try {
    res = await transport.request<unknown>('GET', REMOTE_SESSION_PATH);
  } catch {
    if (
      guardHandlers.guard.generationRef.current.isCurrent(gen)
      && core.projectReconcileGenRef.current.isCurrent(capturedPreFetchReconcileGen)
    ) {
      core.setProjectsReconciling(false);
    }
    return;
  }
  if (!guardHandlers.guard.generationRef.current.isCurrent(gen)) return;
  const info = handleNonOkRemoteSessionResponse(env, res, capturedPreFetchReconcileGen, triggerFeed, recordNonTerminal);
  if (!info) return;
  if (core.accessRevisionRef.current !== null && info.access_revision < core.accessRevisionRef.current) {
    return;
  }
  const capturedSessionReconcileGen = beginRestrictedReconcileLatch(core, info.allowed_projects);
  core.accessRevisionRef.current = info.access_revision;
  core.setSessionRole(info.role);
  core.setAllowedProjects(info.allowed_projects);
  core.setTicketRenewalEnabled(info.ticket_renewal_enabled);
  const fenceKey = accessFenceKey(profile);
  const reconciled = await core.fenceCoordinator.reconcileAuthoritativeSession(
    fenceKey,
    { role: info.role, allowedProjects: info.allowed_projects, accessRevision: info.access_revision },
    fenceKey,
  );
  if (!guardHandlers.guard.generationRef.current.isCurrent(gen)) {
    settleAbandonedRestrictedLatch(core, capturedSessionReconcileGen);
    return;
  }
  if (
    !core.projectReconcileGenRef.current.isCurrent(capturedSessionReconcileGen)
    || (core.accessRevisionRef.current !== null && info.access_revision < core.accessRevisionRef.current)
  ) {
    return;
  }
  if (reconciled.storageWriteFailed) core.setFenceStorageError(true);
  core.setActiveFence(reconciled.fence);
  void mergeRenewedTicketLocked(
    {
      identity: transportIdentityOf(profile),
      role: info.role,
      allowedProjects: info.allowed_projects,
      accessRevision: info.access_revision,
      hostKeyEpoch: info.host_key_epoch,
    },
    {
      storage: env.props.storage,
      locks: env.props.locks,
      shouldCommit: () => guardHandlers.guard.generationRef.current.isCurrent(gen)
        && (core.accessRevisionRef.current === null || info.access_revision >= core.accessRevisionRef.current),
    },
  ).then((merged) => {
    if (merged.updated) local.setHostBook(merged.book);
  }).catch(() => undefined);
  if (info.allowed_projects !== null) {
    await reconcileS7RestrictedProjects(env, transport, gen, info.allowed_projects, triggerFeed, recordNonTerminal);
    return;
  }
  core.setProjectsReconciling(false);
  core.setEffectiveVisibleProjects([]);
  core.setEmptyIntersection(false);
  core.setPendingManualProjectSwitch(false);
  triggerFeed();
}

async function handleS7AccessUpdated(
  env: S7BridgeEnv,
  transport: RemoteTransport,
  gen: number,
  payload: AccessUpdatedEventPayload,
  triggerFeed: (projectId?: string | null) => void,
  recordNonTerminal: S7SessionBridge['applyNonTerminalFence'],
  targetProjectId?: string | null,
): Promise<void> {
  const { core, local, guardHandlers, freeze } = env;
  const profile = local.profileRef.current;
  if (!profile || !guardHandlers.guard.generationRef.current.isCurrent(gen)) return;
  if (core.accessRevisionRef.current !== null && payload.access_revision < core.accessRevisionRef.current) {
    return;
  }
  const capturedAccessReconcileGen = beginRestrictedReconcileLatch(core, payload.allowed_projects);
  const prevRole = core.sessionRoleRef.current;
  core.accessRevisionRef.current = payload.access_revision;
  const downgradedToViewer = payload.role === 'viewer' && prevRole !== 'viewer';
  const activeProj = local.activeProjectIdRef.current ?? targetProjectId ?? null;
  const activeProjForbidden = payload.allowed_projects !== null
    && activeProj !== null
    && !payload.allowed_projects.includes(activeProj);
  if (downgradedToViewer) {
    recordNonTerminal({
      kind: 'role_downgraded',
      role: 'viewer',
      allowedProjects: payload.allowed_projects,
      accessRevision: payload.access_revision,
      reason: 'access_updated_viewer',
    });
  } else if (activeProjForbidden) {
    recordNonTerminal({
      kind: 'project_forbidden',
      projectId: activeProj,
      role: payload.role,
      allowedProjects: payload.allowed_projects,
      accessRevision: payload.access_revision,
      reason: 'access_updated_project_removed',
    });
    guardHandlers.setActiveProjectId(null);
    core.setPendingManualProjectSwitch(true);
  } else {
    core.authGenRef.current.advance();
    core.setAuthResetKey((k) => k + 1);
    freeze.refreshGenRef.current.advanceProfile();
    clearLiveScreenForFence(env);
    const fenceKey = accessFenceKey(profile);
    const reconciled = await core.fenceCoordinator.reconcileAuthoritativeSession(
      fenceKey,
      { role: payload.role, allowedProjects: payload.allowed_projects, accessRevision: payload.access_revision },
      fenceKey,
    );
    if (!guardHandlers.guard.generationRef.current.isCurrent(gen)) {
      settleAbandonedRestrictedLatch(core, capturedAccessReconcileGen);
      return;
    }
    if (
      !core.projectReconcileGenRef.current.isCurrent(capturedAccessReconcileGen)
      || (core.accessRevisionRef.current !== null && payload.access_revision < core.accessRevisionRef.current)
    ) {
      return;
    }
    if (reconciled.storageWriteFailed) core.setFenceStorageError(true);
    core.setActiveFence(reconciled.fence);
  }
  core.setSessionRole(payload.role);
  core.setAllowedProjects(payload.allowed_projects);
  guardHandlers.guard.syncDerivedDecisionBlock();
  if (payload.allowed_projects !== null) {
    await reconcileS7RestrictedProjects(
      env, transport, gen, payload.allowed_projects, triggerFeed, recordNonTerminal,
    );
    return;
  }
  core.setEffectiveVisibleProjects([]);
  core.setEmptyIntersection(false);
  core.setPendingManualProjectSwitch(false);
  triggerFeed();
}

function createS7FenceActions(env: S7BridgeEnv) {
  const { core, local, guardHandlers, freeze } = env;
  const bumpAuthGen = () => {
    const next = core.authGenRef.current.advance();
    core.setAuthResetKey((k) => k + 1);
    return next;
  };
  const applyTerminalFence = (kind: 'revoked' | 'key_rotation_required', reason?: string) => {
    const profile = local.profileRef.current;
    guardHandlers.guard.generationRef.current.advance();
    core.projectReconcileGenRef.current.advance();
    core.setProjectsReconciling(false);
    bumpAuthGen();
    freeze.onProfileScopeChange();
    clearLiveScreenForFence(env);
    guardHandlers.guard.disposeLiveTransportRef.current?.();
    core.leadershipCtrlRef.current?.stop();
    if (profile) {
      const key = accessFenceKey(profile);
      const now = env.props.nowMs?.() ?? Date.now();
      core.setActiveFence({
        key, kind, clearScreen: true, pendingReconcile: false, forbiddenProjects: [], updatedAt: now, reason,
      });
      void core.fenceCoordinator.recordFence({ key, kind, reason, nowMs: now }, key).then((res) => {
        core.setActiveFence(res.entry);
        if (res.storageWriteFailed) core.setFenceStorageError(true);
      });
      enqueueTerminalWebPushCleanup(env, profile);
    }
    guardHandlers.guard.syncDerivedDecisionBlock();
  };
  const applyNonTerminalFence: S7SessionBridge['applyNonTerminalFence'] = (input) => {
    const profile = local.profileRef.current;
    bumpAuthGen();
    freeze.refreshGenRef.current.advanceProfile();
    freeze.setFeedIsStale(true);
    clearLiveScreenForFence(env);
    if (input.role !== undefined) core.setSessionRole(input.role);
    if (input.allowedProjects !== undefined) core.setAllowedProjects(input.allowedProjects);
    if (profile) {
      const key = accessFenceKey(profile);
      const now = env.props.nowMs?.() ?? Date.now();
      const prevForbidden = core.activeFenceRef.current?.forbiddenProjects ?? [];
      const nextForbidden = input.projectId
        ? Array.from(new Set([...prevForbidden, input.projectId])).sort()
        : prevForbidden;
      core.setActiveFence({
        key,
        kind: input.kind,
        clearScreen: true,
        pendingReconcile: Boolean(input.pendingReconcile),
        forbiddenProjects: nextForbidden,
        ...(input.role !== undefined ? { role: input.role } : {}),
        ...(input.allowedProjects !== undefined ? { allowedProjects: input.allowedProjects } : {}),
        ...(input.accessRevision !== undefined ? { accessRevision: input.accessRevision } : {}),
        updatedAt: now,
        ...(input.reason ? { reason: input.reason } : {}),
      });
      void core.fenceCoordinator.recordFence({
        key,
        kind: input.kind,
        projectId: input.projectId,
        role: input.role,
        allowedProjects: input.allowedProjects,
        accessRevision: input.accessRevision,
        pendingReconcile: input.pendingReconcile,
        reason: input.reason,
        nowMs: now,
      }, key).then((res) => {
        core.setActiveFence(res.entry);
        if (res.storageWriteFailed) core.setFenceStorageError(true);
      });
    }
    guardHandlers.guard.syncDerivedDecisionBlock();
  };
  return { bumpAuthGen, applyTerminalFence, applyNonTerminalFence };
}

function useS7TabLeadershipEffect(env: S7BridgeEnv): boolean {
  const { props, windowTarget, local, core, guardHandlers } = env;
  const profile = local.profile;
  const terminalFenced = Boolean(core.activeFence && isTerminalAccessFence(core.activeFence.kind));
  const identityBlocked = guardHandlers.guard.identityResetBarrierRef.current;
  const lockIdentity = profile && profile.mode === 'relay_e2ee'
    ? leaderLockNameForProfile(profile)
    : null;
  const webLocks = resolveNavigatorWebLocks(props.leaderLocks, windowTarget?.navigator);
  useEffect(() => {
    if (!lockIdentity || terminalFenced || identityBlocked) {
      core.leadershipCtrlRef.current?.stop();
      core.leadershipCtrlRef.current = null;
      core.setLeadershipState(null);
      return;
    }
    const ctrl = createTabLeadershipController({
      lockName: lockIdentity,
      locks: webLocks,
      onChange: (next) => {
        core.setLeadershipState(next);
        if (next.role === 'standby_other_tab' && next.standbyReason === 'ws_replaced_4001') {
          guardHandlers.guard.disposeLiveTransportRef.current?.();
        }
      },
    });
    core.leadershipCtrlRef.current = ctrl;
    ctrl.start();
    return () => {
      ctrl.stop();
      if (core.leadershipCtrlRef.current === ctrl) core.leadershipCtrlRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lockIdentity, terminalFenced, identityBlocked]);
  if (!profile) return false;
  if (profile.mode === 'direct_http') return true;
  if (terminalFenced || identityBlocked) return false;
  if (core.leadershipState && core.leadershipState.lockName === lockIdentity) {
    return core.leadershipState.role === 'leader';
  }
  return webLocks === null;
}

function sameProjectList(a: readonly string[] | null, b: readonly string[] | null): boolean {
  if (a === b) return true;
  if (a === null || b === null || a.length !== b.length) return false;
  const sortedA = [...a].sort();
  const sortedB = [...b].sort();
  return sortedA.every((v, i) => v === sortedB[i]);
}

function handleExternalNonTerminalFence(
  env: S7BridgeEnv,
  actions: ReturnType<typeof createS7FenceActions>,
  entry: AccessFenceEntry,
  wasReconciling: boolean,
): void {
  const { core, local, guardHandlers, freeze } = env;
  const prevAllowed = core.allowedProjectsRef.current;
  core.projectReconcileGenRef.current.advance();
  actions.bumpAuthGen();
  freeze.refreshGenRef.current.advanceProfile();
  clearLiveScreenForFence(env);
  if (
    entry.accessRevision !== undefined
    && (core.accessRevisionRef.current === null || entry.accessRevision > core.accessRevisionRef.current)
  ) {
    core.accessRevisionRef.current = entry.accessRevision;
  }
  if (entry.role !== undefined) core.setSessionRole(entry.role);
  if (entry.allowedProjects !== undefined) core.setAllowedProjects(entry.allowedProjects);
  const nextAllowed = core.allowedProjectsRef.current;
  const scopeChanged = !sameProjectList(prevAllowed, nextAllowed);
  if (nextAllowed !== null) {
    const pruned = core.effectiveVisibleProjectsRef.current.filter(
      (id) => nextAllowed.includes(id) && !entry.forbiddenProjects.includes(id),
    );
    core.setEffectiveVisibleProjects(pruned);
  } else {
    core.setEmptyIntersection(false);
    core.setPendingManualProjectSwitch(false);
  }
  const activeProj = local.activeProjectIdRef.current;
  const activeExcluded = activeProj !== null
    && ((nextAllowed !== null && !nextAllowed.includes(activeProj))
      || (entry.kind === 'project_forbidden' && entry.forbiddenProjects.includes(activeProj)));
  if (activeExcluded) {
    guardHandlers.setActiveProjectId(null);
    core.setPendingManualProjectSwitch(true);
  }
  guardHandlers.guard.syncDerivedDecisionBlock();
  const sess = local.activeSessionRef.current;
  const activeOpen = Boolean(
    sess.transport
    && sess.connStateRef?.current.connected
    && sess.connStateRef?.current.hostOnline
    && guardHandlers.guard.generationRef.current.isCurrent(sess.gen),
  );
  const needsReconcile = nextAllowed !== null && (
    scopeChanged
    || wasReconciling
    || entry.kind === 'project_forbidden'
    || local.activeProjectIdRef.current === null
    || !nextAllowed.includes(local.activeProjectIdRef.current)
  );
  if (needsReconcile && activeOpen && sess.transport) {
    const activeTransport = sess.transport;
    const activeGen = sess.gen;
    void reconcileS7RestrictedProjects(
      env,
      activeTransport,
      activeGen,
      nextAllowed,
      (proj) => { local.triggerFeedRef.current?.(activeTransport, activeGen, proj); },
      actions.applyNonTerminalFence,
    );
    return;
  }
  if (nextAllowed !== null && core.effectiveVisibleProjectsRef.current.length === 0) {
    core.setEmptyIntersection(true);
    core.setPendingManualProjectSwitch(false);
  }
  core.setProjectsReconciling(false);
}

function useS7FenceSyncEffect(
  env: S7BridgeEnv,
  actions: ReturnType<typeof createS7FenceActions>,
): void {
  const { core, local, windowTarget } = env;
  const profile = local.profile;
  const fenceKey = profile ? accessFenceKey(profile) : null;
  const actionsRef = useRef(actions);
  actionsRef.current = actions;
  const enforceRead = useCallback((key: string) => {
    const read = core.fenceCoordinator.readEffectiveFence(key);
    if (read.corruptOrUnreadable || read.storageWriteFailed) core.setFenceStorageError(true);
    if (read.corruptOrUnreadable) {
      core.projectReconcileGenRef.current.advance();
      core.setProjectsReconciling(false);
      clearLiveScreenForFence(env);
      return;
    }
    const entry = read.fence;
    if (!entry) {
      if (core.activeFenceRef.current) core.setActiveFence(null);
      return;
    }
    const prev = core.activeFenceRef.current;
    const wasReconciling = core.projectsReconcilingRef.current;
    core.setActiveFence(entry);
    if (isTerminalAccessFence(entry.kind)) {
      if (!prev || prev.kind !== entry.kind) {
        actionsRef.current.applyTerminalFence(entry.kind, entry.reason);
      }
      return;
    }
    if (!prev || prev.updatedAt < entry.updatedAt || prev.kind !== entry.kind) {
      handleExternalNonTerminalFence(env, actionsRef.current, entry, wasReconciling);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [core]);

  useEffect(() => {
    if (!fenceKey) {
      core.setActiveFence(null);
      return;
    }
    enforceRead(fenceKey);
    const unsub = core.fenceCoordinator.subscribe((key, entry, origin) => {
      if (key !== fenceKey) return;
      if (origin === 'local') {
        core.setActiveFence(entry);
        env.guardHandlers.guard.syncDerivedDecisionBlock();
        return;
      }
      if (entry === null) {
        core.setActiveFence(null);
        env.guardHandlers.guard.syncDerivedDecisionBlock();
        return;
      }
      enforceRead(fenceKey);
    });
    const onWake = () => enforceRead(fenceKey);
    windowTarget?.addEventListener?.('pageshow', onWake);
    windowTarget?.document?.addEventListener?.('visibilitychange', onWake);
    return () => {
      unsub();
      windowTarget?.removeEventListener?.('pageshow', onWake);
      windowTarget?.document?.removeEventListener?.('visibilitychange', onWake);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fenceKey, windowTarget]);
}

async function applyLocklessPreWriteSession(
  env: S7BridgeEnv,
  actions: ReturnType<typeof createS7FenceActions>,
  args: {
    transport: RemoteTransport;
    profile: ConnectionProfile | null;
    projectId: string | null;
    writeKind: 'approval' | 'voice_intake' | 'voice_transcribe' | 'webpush_manage';
  },
  capturedGen: number,
  isStillCurrent: () => boolean,
  info: RemoteSessionInfoResponse,
  checkLocal: (profile: ConnectionProfile | null, projectId: string | null) => boolean,
): Promise<{ ok: true } | { ok: false; notice: string }> {
  const { core } = env;
  if (core.accessRevisionRef.current !== null && info.access_revision < core.accessRevisionRef.current) {
    return { ok: false, notice: '收到过期权限快照，已阻止写操作' };
  }
  const payload: AccessUpdatedEventPayload = {
    role: info.role,
    allowed_projects: info.allowed_projects,
    access_revision: info.access_revision,
    host_key_epoch: info.host_key_epoch,
  };
  const triggerFeed = (proj?: string | null) => {
    env.local.triggerFeedRef.current?.(args.transport, capturedGen, proj);
  };
  if (info.role === 'viewer') {
    await handleS7AccessUpdated(
      env, args.transport, capturedGen, payload, triggerFeed, actions.applyNonTerminalFence, args.projectId,
    );
    return { ok: false, notice: '当前设备已降级为只读访客（viewer），已阻止写操作' };
  }
  if (info.allowed_projects !== null) {
    const scopedDenied = args.writeKind === 'webpush_manage'
      ? (info.allowed_projects.length === 0 || (args.projectId !== null && !info.allowed_projects.includes(args.projectId)))
      : (!args.projectId || !info.allowed_projects.includes(args.projectId));
    if (scopedDenied) {
      await handleS7AccessUpdated(
        env, args.transport, capturedGen, payload, triggerFeed, actions.applyNonTerminalFence, args.projectId,
      );
      return { ok: false, notice: '当前项目无写权限，已阻止操作' };
    }
  }
  core.accessRevisionRef.current = info.access_revision;
  core.setSessionRole(info.role);
  core.setAllowedProjects(info.allowed_projects);
  if (info.allowed_projects !== null && args.projectId && !core.effectiveVisibleProjectsRef.current.includes(args.projectId)) {
    await reconcileS7RestrictedProjects(
      env, args.transport, capturedGen, info.allowed_projects, () => undefined, actions.applyNonTerminalFence,
    );
    if (!isStillCurrent()) return { ok: false, notice: '权限状态已变更，已取消写操作' };
  }
  return checkLocal(args.profile, args.projectId)
    ? { ok: true }
    : { ok: false, notice: '当前权限状态禁止写操作' };
}

async function verifyLocklessPreWriteSession(
  env: S7BridgeEnv,
  actions: ReturnType<typeof createS7FenceActions>,
  args: {
    transport: RemoteTransport | null;
    profile: ConnectionProfile | null;
    projectId: string | null;
    writeKind: 'approval' | 'voice_intake' | 'voice_transcribe' | 'webpush_manage';
  },
  checkLocal: (profile: ConnectionProfile | null, projectId: string | null) => boolean,
): Promise<{ ok: true } | { ok: false; notice: string }> {
  const { core, props, windowTarget, guardHandlers } = env;
  if (!checkLocal(args.profile, args.projectId)) {
    return { ok: false, notice: '当前权限状态禁止写操作' };
  }
  const hasWebLocks = resolveNavigatorWebLocks(props.leaderLocks, windowTarget?.navigator) !== null;
  if (hasWebLocks || !isRemoteSessionTransport(args.transport) || !args.transport) {
    return { ok: true };
  }
  const capturedGen = guardHandlers.guard.generationRef.current.current();
  const capturedAuthGen = core.authGenRef.current.current();
  const isStillCurrent = () =>
    guardHandlers.guard.generationRef.current.isCurrent(capturedGen)
    && core.authGenRef.current.isCurrent(capturedAuthGen);
  let res: { status: number; body: unknown };
  try {
    res = await args.transport.request<unknown>('GET', REMOTE_SESSION_PATH);
  } catch {
    return { ok: false, notice: '无法确认最新权限状态，已阻止写操作' };
  }
  if (!isStillCurrent()) {
    return { ok: false, notice: '权限状态已变更，已取消写操作' };
  }
  if (res.status === 404) {
    return checkLocal(args.profile, args.projectId) ? { ok: true } : { ok: false, notice: '当前权限状态禁止写操作' };
  }
  if (res.status === 403) {
    const code = extract403ErrorCode(res.body);
    actions.applyNonTerminalFence({
      kind: code === 'project_scope_forbidden' ? 'project_forbidden' : 'role_downgraded',
      projectId: args.projectId,
      reason: code || 'prewrite_session_403',
    });
    return { ok: false, notice: '权限已变更或受限，已阻止写操作' };
  }
  const info = res.status === 200 ? parseRemoteSessionInfo(res.body) : null;
  if (!info) return { ok: false, notice: '权限校验失败，已阻止写操作' };
  return applyLocklessPreWriteSession(
    env,
    actions,
    { ...args, transport: args.transport },
    capturedGen,
    isStillCurrent,
    info,
    checkLocal,
  );
}

async function applyS7RenewedMetadata(
  env: S7BridgeEnv,
  res: RemoteTicketRenewResponse,
  profile: ConnectionProfile,
  transport: RemoteTransport,
  guards: { capturedGen: number; capturedAuthGen: number },
): Promise<boolean> {
  const { core, props, local, guardHandlers } = env;
  const isStillFresh = () =>
    guardHandlers.guard.generationRef.current.isCurrent(guards.capturedGen)
    && core.authGenRef.current.isCurrent(guards.capturedAuthGen)
    && (core.accessRevisionRef.current === null || res.access_revision >= core.accessRevisionRef.current);
  if (!isStillFresh()) return false;
  let merged: Awaited<ReturnType<typeof mergeRenewedTicketLocked>>;
  try {
    merged = await mergeRenewedTicketLocked(
      {
        identity: transportIdentityOf(profile),
        relayTicket: res.relay_ticket,
        issuedTtlSec: res.issued_ttl_sec,
        role: res.role,
        allowedProjects: res.allowed_projects,
        accessRevision: res.access_revision,
      },
      { storage: props.storage, locks: props.locks, shouldCommit: isStillFresh },
    );
  } catch {
    return false;
  }
  if (!merged.updated || !merged.profile || !isStillFresh()) return false;
  transport.updateRelayTicket?.(res.relay_ticket, transportIdentityOf(profile));
  local.profileRef.current = merged.profile;
  local.setHostBook(merged.book);
  core.accessRevisionRef.current = res.access_revision;
  core.setSessionRole(res.role);
  core.setAllowedProjects(res.allowed_projects);
  return true;
}

function createS7BridgeMethods(
  env: S7BridgeEnv,
  actions: ReturnType<typeof createS7FenceActions>,
) {
  const { core, local, guardHandlers } = env;
  const isProjectScopeAllowed = (projectId: string | null) => {
    const allowed = core.allowedProjectsRef.current;
    if (allowed === null) return true;
    return projectId !== null
      && allowed.includes(projectId)
      && core.effectiveVisibleProjectsRef.current.includes(projectId);
  };
  const runSessionSingleFlight = (
    transport: RemoteTransport,
    gen: number,
    triggerFeed: (projectId?: string | null) => void,
  ): Promise<void> => {
    if (core.inFlightReconcileRef.current) return core.inFlightReconcileRef.current;
    const promise = runSingleFlightRemoteSession(
      env, transport, gen, triggerFeed, actions.applyNonTerminalFence,
    ).finally(() => {
      if (core.inFlightReconcileRef.current === promise) core.inFlightReconcileRef.current = null;
    });
    core.inFlightReconcileRef.current = promise;
    return promise;
  };
  const checkPreWriteAllowed = (profile: ConnectionProfile | null, projectId: string | null): boolean => {
    if (!profile) return false;
    const read = core.fenceCoordinator.readEffectiveFence(accessFenceKey(profile));
    if (read.corruptOrUnreadable) {
      core.setFenceStorageError(true);
      clearLiveScreenForFence(env);
      return false;
    }
    if (read.fence) {
      core.setActiveFence(read.fence);
      if (isTerminalAccessFence(read.fence.kind)) {
        actions.applyTerminalFence(read.fence.kind, read.fence.reason);
        return false;
      }
      if (read.fence.kind === 'role_downgraded') return false;
      if (read.fence.kind === 'project_forbidden' && (!projectId || read.fence.forbiddenProjects.includes(projectId))) {
        return false;
      }
    }
    if (core.sessionRoleRef.current === 'viewer') return false;
    return isProjectScopeAllowed(projectId);
  };
  const verifyPreWriteAuthorization: S7SessionBridge['verifyPreWriteAuthorization'] = (args) =>
    verifyLocklessPreWriteSession(env, actions, args, checkPreWriteAllowed);
  const applyRenewedMetadata: S7SessionBridge['applyRenewedMetadata'] = (res, profile, transport, guards) =>
    applyS7RenewedMetadata(env, res, profile, transport, guards);
  const selectRestrictedProject = (projectId: string, triggerFeed: (projectId: string) => void) => {
    const allowed = core.allowedProjectsRef.current;
    if (
      core.projectsReconcilingRef.current
      || !core.effectiveVisibleProjectsRef.current.includes(projectId)
      || (allowed !== null && !allowed.includes(projectId))
    ) return;
    core.projectReconcileGenRef.current.advance();
    const sameProject = local.activeProjectIdRef.current === projectId;
    core.setPendingManualProjectSwitch(false);
    guardHandlers.setActiveProjectId(projectId);
    const profile = local.profileRef.current;
    if (profile && core.activeFenceRef.current?.kind === 'project_forbidden') {
      void core.fenceCoordinator.reconcileAuthoritativeSession(
        accessFenceKey(profile),
        {
          role: core.sessionRoleRef.current ?? 'operator',
          allowedProjects: core.allowedProjectsRef.current,
          accessRevision: core.accessRevisionRef.current ?? 0,
        },
        accessFenceKey(profile),
      ).then((r) => core.setActiveFence(r.fence));
    }
    if (sameProject) triggerFeed(projectId);
  };
  return {
    isProjectScopeAllowed, runSessionSingleFlight, checkPreWriteAllowed,
    verifyPreWriteAuthorization, applyRenewedMetadata, selectRestrictedProject,
  };
}

function useS7SessionBridge(args: Omit<S7BridgeEnv, 'core'>): S7SessionBridge {
  const core = useS7CoreState(args.props);
  const env: S7BridgeEnv = { ...args, core };
  const actions = createS7FenceActions(env);
  const canOpenTransport = useS7TabLeadershipEffect(env);
  useS7FenceSyncEffect(env, actions);
  const methods = createS7BridgeMethods(env, actions);
  return {
    authGenRef: core.authGenRef,
    authResetKey: core.authResetKey,
    bumpAuthGen: actions.bumpAuthGen,
    fenceCoordinator: core.fenceCoordinator,
    activeFence: core.activeFence,
    activeFenceRef: core.activeFenceRef,
    fenceStorageError: core.fenceStorageError,
    leadershipState: core.leadershipState,
    leadershipStateRef: core.leadershipStateRef,
    leadershipCtrlRef: core.leadershipCtrlRef,
    canOpenTransport,
    takeoverEpoch: core.takeoverEpoch,
    manualTakeover: () => {
      core.leadershipCtrlRef.current?.manualTakeover();
      core.setTakeoverEpoch((e) => e + 1);
    },
    sessionRole: core.sessionRole,
    sessionRoleRef: core.sessionRoleRef,
    allowedProjects: core.allowedProjects,
    allowedProjectsRef: core.allowedProjectsRef,
    effectiveVisibleProjects: core.effectiveVisibleProjects,
    effectiveVisibleProjectsRef: core.effectiveVisibleProjectsRef,
    projectsReconciling: core.projectsReconciling,
    projectsReconcilingRef: core.projectsReconcilingRef,
    emptyIntersection: core.emptyIntersection,
    emptyIntersectionRef: core.emptyIntersectionRef,
    pendingManualProjectSwitch: core.pendingManualProjectSwitch,
    pendingManualProjectSwitchRef: core.pendingManualProjectSwitchRef,
    accessRevisionRef: core.accessRevisionRef,
    ticketRenewalEnabled: core.ticketRenewalEnabled,
    pendingRetirementEntries: core.pendingRetirementEntries,
    setPendingRetirementEntries: core.setPendingRetirementEntries,
    isProjectScopeAllowed: methods.isProjectScopeAllowed,
    applyTerminalFence: actions.applyTerminalFence,
    applyNonTerminalFence: actions.applyNonTerminalFence,
    onOnlineSessionReady: methods.runSessionSingleFlight,
    onAccessUpdated: (transport, gen, payload, triggerFeed) =>
      handleS7AccessUpdated(env, transport, gen, payload, triggerFeed, actions.applyNonTerminalFence),
    onForbidden403: (transport, gen, body, projectId, triggerFeed) => {
      const code = extract403ErrorCode(body);
      actions.applyNonTerminalFence({
        kind: code === 'role_forbidden_write' ? 'role_downgraded' : 'project_forbidden',
        projectId,
        pendingReconcile: true,
        reason: code || 'http_403',
      });
      void methods.runSessionSingleFlight(transport, gen, triggerFeed);
    },
    retryProjects: async (transport, gen, triggerFeed) => {
      if (!transport || core.allowedProjectsRef.current === null) return;
      await reconcileS7RestrictedProjects(
        env, transport, gen, core.allowedProjectsRef.current, triggerFeed, actions.applyNonTerminalFence,
      );
    },
    selectRestrictedProject: methods.selectRestrictedProject,
    checkPreWriteAllowed: methods.checkPreWriteAllowed,
    verifyPreWriteAuthorization: methods.verifyPreWriteAuthorization,
    resetForProfile: () => {
      core.projectReconcileGenRef.current.advance();
      core.setProjectsReconciling(false);
      core.setSessionRole(null);
      core.setAllowedProjects(null);
      core.setEffectiveVisibleProjects([]);
      core.setEmptyIntersection(false);
      core.setPendingManualProjectSwitch(false);
      core.setTicketRenewalEnabled(false);
      core.accessRevisionRef.current = null;
      core.inFlightReconcileRef.current = null;
    },
    onTransportReset: () => {
      core.projectReconcileGenRef.current.advance();
      core.setProjectsReconciling(false);
    },
    applyRenewedMetadata: methods.applyRenewedMetadata,
  };
}

function useS7TicketRenewalEffect(args: {
  props: AppProps;
  profile: ConnectionProfile | null;
  profileRef: React.RefObject<ConnectionProfile | null>;
  session: ReturnType<typeof useAppController>['session'];
  s7: S7SessionBridge;
  generationRef: React.RefObject<ProfileGenerationGuard>;
}): void {
  const { props, profile, profileRef, session, s7, generationRef } = args;
  const transport = session.transport;
  const active = Boolean(
    profile
    && profile.mode === 'relay_e2ee'
    && transport
    && isRemoteSessionTransport(transport)
    && s7.ticketRenewalEnabled
    && s7.canOpenTransport
    && session.connState.connected
    && session.connState.hostOnline
    && !(s7.activeFence && isTerminalAccessFence(s7.activeFence.kind)),
  );
  useEffect(() => {
    if (!active || !transport || !profile) return;
    const capturedGen = generationRef.current.current();
    const scheduler: TicketRenewalScheduler = createTicketRenewalScheduler({
      initialTicket: profileRef.current?.relayTicket ?? profile.relayTicket,
      persistedIssuedTtlSec: profileRef.current?.issuedTtlSec ?? profile.issuedTtlSec ?? null,
      renewWindowSec: props.renewWindowSec,
      nowMs: props.nowMs,
      renew: async (): Promise<TicketRenewAttemptResult> => {
        const capturedAuthGen = s7.authGenRef.current.current();
        const res = await transport.request<unknown>('POST', REMOTE_TICKET_RENEW_PATH, { body: {} });
        if (!generationRef.current.isCurrent(capturedGen)) {
          return { kind: 'terminal_error', error: 'stale_transport_gen' };
        }
        if (!s7.authGenRef.current.isCurrent(capturedAuthGen)) {
          return { kind: 'stale_discarded' };
        }
        if (res.status === 404) return { kind: 'unsupported_404' };
        if (res.status === 401 || res.status === 403) {
          return { kind: 'terminal_error', status: res.status, error: extract403ErrorCode(res.body) || 'renew_forbidden' };
        }
        if (res.status === 200) {
          const parsed = parseRenewResponse(res.body);
          if (parsed) {
            const currentProfile = profileRef.current ?? profile;
            const applied = await s7.applyRenewedMetadata(parsed, currentProfile, transport, {
              capturedGen,
              capturedAuthGen,
            });
            if (!applied) return { kind: 'stale_discarded' };
            if (!generationRef.current.isCurrent(capturedGen) || !s7.authGenRef.current.isCurrent(capturedAuthGen)) {
              return { kind: 'stale_discarded' };
            }
            return { kind: 'renewed', response: parsed };
          }
        }
        return { kind: 'retryable_error', error: `http_${res.status}` };
      },
      onExpired: () => {
        session.applyConnStatus({
          connected: false,
          hostOnline: false,
          note: '中继凭证已过期，请重新配对',
          phase: 'ticket_expired',
        });
        transport.close();
      },
    });
    scheduler.start();
    return () => { scheduler.stop(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, transport, profile]);
}

interface AppControllerWiring {
  props: AppProps;
  windowTarget: WindowLike | undefined;
  freeze: ReturnType<typeof useFreezeCoordinator>;
  local: ReturnType<typeof useAppLocalState>;
  guardHandlers: ReturnType<typeof useAppGuardAndHandlers>;
  runtime: ReturnType<typeof useWebPushRuntime>;
  tryReleaseIdentityResetBarrier: ReturnType<typeof useAppIdentityResetRelease>;
  s7: S7SessionBridge;
}

function useAppControllerForApp(args: AppControllerWiring) {
  const { props, windowTarget, freeze, local, guardHandlers, runtime, s7 } = args;
  const guard = guardHandlers.guard;
  return useAppController({
    windowTarget, storage: props.storage, locks: props.locks,
    transportFactory: props.transportFactory, freeze,
    pendingRemovalCleanupsRef: runtime.pendingRemovalCleanupsRef,
    syncWebPushOwner: runtime.syncWebPushOwner,
    pushRegistration: runtime.pushRegistrationState.registration,
    webPushOpQueue: runtime.queue,
    generationRef: guard.generationRef, decisionAuthRef: guard.decisionAuthRef,
    disposeLiveTransportRef: guard.disposeLiveTransportRef,
    retiredPublicKeyRef: guard.retiredPublicKeyRef, pendingIdentityResetRef: guard.pendingIdentityResetRef,
    deferredStorageSyncRef: local.deferredStorageSyncRef, mutationGuard: guard.mutationGuard,
    onDecisionHandlerChange: props.onDecisionHandlerChange, s7,
    hostBook: local.hostBook, hostBookRef: local.hostBookRef,
    profile: local.profile, profileRef: local.profileRef, draft: local.draft, deviceKeys: local.deviceKeys,
    localActiveEntryId: local.localActiveEntryId, localActiveEntryIdRef: local.localActiveEntryIdRef,
    missingHostIdRef: local.missingHostIdRef, activeProjectId: local.activeProjectId,
    activeProjectIdRef: local.activeProjectIdRef,
    highlightedApprovalId: local.highlightedApprovalId,
    ambiguousDeepLink: local.ambiguousDeepLink, ambiguousDeepLinkRef: local.ambiguousDeepLinkRef,
    disambiguatedChoiceRef: local.disambiguatedChoiceRef,
    sessionEpoch: local.sessionEpoch, identityReloadSeq: local.identityReloadSeq,
    navSettledRef: local.navSettledRef, identityEpochRef: guard.identityEpochRef,
    setHostBook: local.setHostBook, setProfile: guardHandlers.setProfile,
    setLocalActiveEntryId: guardHandlers.setLocalActiveEntryId,
    syncDerivedDecisionBlock: guard.syncDerivedDecisionBlock,
    setDeviceKeys: guardHandlers.setDeviceKeys,
    tryReleaseIdentityResetBarrier: args.tryReleaseIdentityResetBarrier,
    reconcileBookFromStorage: guardHandlers.reconcileBookFromStorage,
    setDraft: local.setDraft, setTab: local.setTab,
    setActiveProjectId: guardHandlers.setActiveProjectId,
    setHighlightedApprovalId: local.setHighlightedApprovalId,
    setAmbiguousDeepLink: guardHandlers.setAmbiguousDeepLink,
    setMissingHostId: guardHandlers.setMissingHostId, setSessionEpoch: local.setSessionEpoch,
  });
}

interface AppWebPushExtrasWiring extends AppControllerWiring {
  session: ReturnType<typeof useAppController>['session'];
  appActions: ReturnType<typeof useAppController>['appActions'];
  writeFreeze: WriteFreezeState;
}

function useAppWebPushExtras(args: AppWebPushExtrasWiring) {
  const { props, windowTarget, freeze, local, guardHandlers, runtime, session, s7 } = args;
  const guard = guardHandlers.guard;
  const isStandby = Boolean(
    s7.leadershipStateRef.current?.role === 'standby_other_tab'
    || (local.profile?.mode === 'relay_e2ee' && !s7.canOpenTransport),
  );
  return usePwaExtras({
    storage: props.storage, locks: props.locks,
    oldHostCleanupTimeoutMs: props.oldHostCleanupTimeoutMs,
    registration: runtime.pushRegistrationState.registration,
    readySettled: runtime.pushRegistrationState.readySettled,
    webPushOpQueue: runtime.queue, transportFactory: props.transportFactory,
    activeTransport: session.transport, hostBook: local.hostBook,
    profile: local.profile, entryId: local.localActiveEntryId,
    activeEntryId: local.localActiveEntryId, activeProfile: local.profile,
    activeProjectId: local.activeProjectId, s7, isStandby,
    connStateRef: session.connStateRef,
    pendingRemovalCleanupsRef: runtime.pendingRemovalCleanupsRef,
    syncWebPushOwner: runtime.syncWebPushOwner, onBusyChange: runtime.setWebPushBusy,
    writeFreezeRef: freeze.writeFreezeRef, generationRef: guard.generationRef,
    webPushOwner: runtime.webPushOwner, webPushBusy: runtime.webPushBusy,
    frozen: args.writeFreeze.frozen, bump: freeze.bumpTracker, setNotice: session.setNotice,
    windowTarget, serviceWorkerTarget: runtime.swTarget, actions: args.appActions,
    guard: guard.mutationGuard,
  });
}

function makeBeforeVoiceWrite(
  s7: S7SessionBridge,
  session: ReturnType<typeof useAppController>['session'],
  local: ReturnType<typeof useAppLocalState>,
  generationRef: React.RefObject<ProfileGenerationGuard>,
) {
  return async (kind: 'voice_intake' | 'voice_transcribe', projectId: string): Promise<boolean> => {
    const targetProjectId = projectId.trim() || null;
    if (local.activeProjectIdRef.current !== null && targetProjectId !== local.activeProjectIdRef.current) {
      session.setNotice('目标项目与当前活动项目不一致，已阻止语音写操作');
      return false;
    }
    const capturedGen = generationRef.current.current();
    const capturedAuthGen = s7.authGenRef.current.current();
    const res = await s7.verifyPreWriteAuthorization({
      transport: session.transport,
      profile: local.profileRef.current,
      projectId: targetProjectId,
      writeKind: kind,
    });
    if (!res.ok) {
      session.setNotice(res.notice);
      return false;
    }
    if (!generationRef.current.isCurrent(capturedGen) || !s7.authGenRef.current.isCurrent(capturedAuthGen)) {
      session.setNotice('权限状态已变更，已取消语音写操作');
      return false;
    }
    if (local.activeProjectIdRef.current !== null && targetProjectId !== local.activeProjectIdRef.current) {
      session.setNotice('当前活动项目已变更，已取消语音写操作');
      return false;
    }
    return true;
  };
}

export function App(props: AppProps = {}) {
  const { storage, windowTarget: explicitWindowTarget } = props;
  const windowTarget = resolveWindowTarget(explicitWindowTarget);
  const runtime = useWebPushRuntime(props.pushRegistration, props.serviceWorkerTarget, storage);
  const freeze = useFreezeCoordinator(windowTarget);
  const local = useAppLocalState(storage, windowTarget);
  const guardHandlers = useAppGuardAndHandlers(local, freeze, storage, windowTarget);
  const tryReleaseIdentityResetBarrier = useAppIdentityResetRelease(local, guardHandlers, storage, windowTarget);
  const s7 = useS7SessionBridge({ props, windowTarget, freeze, local, guardHandlers, runtime });
  const prevProfileRef = useRef(local.profile);
  if (prevProfileRef.current !== local.profile) {
    prevProfileRef.current = local.profile;
    s7.resetForProfile(local.profile);
  }
  const wiring = {
    props, windowTarget, freeze, local, guardHandlers, runtime, tryReleaseIdentityResetBarrier, s7,
  };
  const { session, actions, controls, appActions } = useAppControllerForApp(wiring);
  useS7TicketRenewalEffect({
    props, profile: local.profile, profileRef: local.profileRef,
    session, s7, generationRef: guardHandlers.guard.generationRef,
  });
  const { tab, setTab, hostBook, profile, localActiveEntryId, draft, deviceKeys,
    highlightedApprovalId, ambiguousDeepLink, missingHostId } = local;
  const writeFreeze = deriveSessionWriteFreeze(freeze, session.connState, profile, s7, local.activeProjectId);
  freeze.writeFreezeRef.current = writeFreeze;
  useEffect(() => { guardHandlers.guard.syncDerivedDecisionBlock(); });
  local.clearFeedUiRef.current = () => { session.setFeedState(null); };
  local.triggerFeedRef.current = (t, gen, proj) => {
    void session.refreshFeed(t, gen, proj !== undefined ? proj : local.activeProjectIdRef.current);
  };
  local.activeSessionRef.current = {
    transport: session.transport,
    gen: session.sessionGen,
    connStateRef: session.connStateRef,
  };
  const webPush = useAppWebPushExtras({ ...wiring, session, appActions, writeFreeze });
  const effectiveDraft = draft ?? buildDefaultProfileForKeys(deviceKeys ?? { publicKey: '', privateKeyPkcs8: '' });
  const isDecisionDisabled = makeDecisionDisabled(
    writeFreeze.frozen || s7.sessionRole === 'viewer',
    freeze.approvalTrackerRef.current, localActiveEntryId,
    session.feedState?.feed.project_id ?? effectiveDraft.hostId, session.feedState?.feed ?? null,
  );
  const confirmRetireHost = (entryId: string) => {
    const entry = hostBook.hosts.find((h) => h.id === entryId);
    s7.setPendingRetirementEntries(s7.pendingRetirementEntries.filter((h) => h.id !== entryId));
    if (entry) void s7.fenceCoordinator.removeFence(accessFenceKey(entry.profile));
    void controls.removeHost(entryId);
  };
  return (
    <AppView
      tab={tab} setTab={setTab} localActiveEntryId={localActiveEntryId} missingHostId={missingHostId}
      title={session.feedState?.feed.project_id ?? profile?.hostId ?? '未连接'}
      connState={session.connState} notice={session.notice}
      feed={session.feedState?.feed ?? null}
      approvalsCount={session.feedState?.feed.pending_approvals?.length ?? 0}
      onRefresh={() => void session.refreshFeedWithOptions({ manual: true })}
      onDecision={(item, decision) => void session.handleDecision(item, decision)}
      draft={effectiveDraft} onDraftChange={local.setDraft} onApply={() => void actions.applyDraft()}
      deviceKey={deviceKeys?.publicKey ?? ''} onCopyPublicKey={actions.copyDevicePublicKey}
      onImportPairing={actions.importPairingInput} onResetKeys={() => void actions.resetDeviceKeys()}
      transport={session.transport} onNotice={session.setNotice} hostBook={hostBook}
      highlightedApprovalId={highlightedApprovalId} ambiguousDeepLink={ambiguousDeepLink}
      onPickAmbiguousHost={(entryId) => void controls.pickAmbiguousHost(entryId)}
      onSwitchHost={(entryId) => void controls.switchHost(entryId)}
      onRemoveHost={(entryId) => void controls.removeHost(entryId)}
      onAddHost={actions.addHostDraft} writeFreeze={writeFreeze} isDecisionDisabled={isDecisionDisabled}
      webPushEnabled={webPush.enabled} webPushDisabled={webPush.disabled}
      webPushHint={webPush.hint} onToggleWebPush={webPush.toggle}
      sessionRole={s7.sessionRole} leadershipState={s7.leadershipState}
      onManualTakeover={s7.manualTakeover} fenceStorageError={s7.fenceStorageError}
      activeFence={s7.activeFence} allowedProjects={s7.allowedProjects}
      effectiveVisibleProjects={s7.effectiveVisibleProjects} projectsReconciling={s7.projectsReconciling}
      activeProjectId={local.activeProjectId}
      emptyIntersection={s7.emptyIntersection} pendingManualProjectSwitch={s7.pendingManualProjectSwitch}
      pendingRetirementEntries={s7.pendingRetirementEntries} authResetKey={s7.authResetKey}
      onRetryProjects={() => void s7.retryProjects(session.transport, session.sessionGen, (p) => { void session.refreshFeed(session.transport, session.sessionGen, p); })}
      onSelectProject={(pid) => s7.selectRestrictedProject(pid, (p) => { void session.refreshFeed(session.transport, session.sessionGen, p); })}
      onConfirmRetireHost={confirmRetireHost}
      onDismissRetireHost={() => s7.setPendingRetirementEntries([])}
      onBeforeVoiceWrite={makeBeforeVoiceWrite(s7, session, local, guardHandlers.guard.generationRef)}
    />
  );
}
