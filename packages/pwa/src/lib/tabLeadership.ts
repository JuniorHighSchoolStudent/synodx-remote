export type TabLeadershipMode = 'web_locks' | 'lockless_single_tab_only';
export type TabLeadershipRole = 'leader' | 'standby_other_tab' | 'stopped';
export type TabStandbyReason = 'other_tab_active' | 'ws_replaced_4001' | null;

export const LOCKLESS_SINGLE_TAB_ADVISORY =
  '当前浏览器不支持 Web Locks，已降级为单标签页模式（禁止后台多标签自动抢占，若被其他标签页挤占请手动点击“接管连接”）';

export interface WebLockRequestOptions {
  signal?: AbortSignal;
  mode?: 'exclusive' | 'shared';
  ifAvailable?: boolean;
}

export interface WebLockManagerLike {
  request<T>(
    name: string,
    options: WebLockRequestOptions,
    callback: (lock: unknown) => Promise<T>,
  ): Promise<T>;
}

export interface TabLeadershipState {
  mode: TabLeadershipMode;
  role: TabLeadershipRole;
  lockName: string;
  advisoryBanner: string | null;
  standbyReason: TabStandbyReason;
}

export interface TabLeadershipController {
  start(): void;
  stop(): void;
  onWsReplaced4001(): void;
  manualTakeover(): void;
  getState(): TabLeadershipState;
}

export interface TabLeadershipProfileIdentity {
  hostId: string;
  deviceId: string;
  hostPublicKey: string;
  keyEpoch?: number;
}

export function leaderLockNameForProfile(profile: TabLeadershipProfileIdentity): string {
  return `synodx-remote-leader:${profile.hostId}:${profile.deviceId}:${profile.hostPublicKey || 'none'}:${profile.keyEpoch ?? 1}`;
}

export function resolveNavigatorWebLocks(
  explicit?: WebLockManagerLike | null,
  navLike?: { locks?: unknown } | null,
): WebLockManagerLike | null {
  if (explicit !== undefined) return explicit;
  try {
    const candidate = navLike !== undefined && navLike !== null
      ? navLike.locks
      : (globalThis as unknown as { navigator?: { locks?: unknown } }).navigator?.locks;
    if (candidate && typeof (candidate as WebLockManagerLike).request === 'function') {
      return candidate as WebLockManagerLike;
    }
  } catch {
    return null;
  }
  return null;
}

export interface CreateTabLeadershipOptions {
  lockName: string;
  locks?: WebLockManagerLike | null;
  onChange: (state: TabLeadershipState) => void;
}

class TabLeadershipControllerImpl implements TabLeadershipController {
  private readonly lockManager: WebLockManagerLike | null;
  private readonly mode: TabLeadershipMode;
  private readonly lockName: string;
  private readonly advisoryBanner: string | null;
  private readonly onChange: (state: TabLeadershipState) => void;
  private state: TabLeadershipState;
  private started = false;
  private stopped = false;
  private abortController: AbortController | null = null;
  private releaseHold: (() => void) | null = null;
  private requestEpoch = 0;

  constructor(options: CreateTabLeadershipOptions) {
    this.lockManager = resolveNavigatorWebLocks(options.locks);
    this.mode = this.lockManager ? 'web_locks' : 'lockless_single_tab_only';
    this.lockName = options.lockName;
    this.advisoryBanner = this.mode === 'lockless_single_tab_only' ? LOCKLESS_SINGLE_TAB_ADVISORY : null;
    this.onChange = options.onChange;
    this.state = {
      mode: this.mode,
      role: 'stopped',
      lockName: this.lockName,
      advisoryBanner: this.advisoryBanner,
      standbyReason: null,
    };
  }

  private emit(role: TabLeadershipRole, standbyReason: TabStandbyReason): void {
    this.state = {
      mode: this.mode,
      role,
      lockName: this.lockName,
      advisoryBanner: this.advisoryBanner,
      standbyReason,
    };
    this.onChange(this.state);
  }

  private releaseCurrentLock(): void {
    if (this.abortController) {
      this.abortController.abort();
      this.abortController = null;
    }
    if (this.releaseHold) {
      const done = this.releaseHold;
      this.releaseHold = null;
      done();
    }
  }

  private requestQueuedWebLock(epoch: number): void {
    if (!this.lockManager) return;
    const ac = new AbortController();
    this.abortController = ac;
    this.emit('standby_other_tab', 'other_tab_active');
    const manager = this.lockManager;
    void Promise.resolve()
      .then(() =>
        manager.request(this.lockName, { signal: ac.signal }, async () => {
          if (this.stopped || epoch !== this.requestEpoch || ac.signal.aborted) return;
          this.emit('leader', null);
          await new Promise<void>((resolve) => {
            if (this.stopped || epoch !== this.requestEpoch || ac.signal.aborted) {
              resolve();
              return;
            }
            this.releaseHold = resolve;
          });
        }),
      )
      .catch(() => {
        // AbortError on unmount/stop is expected.
      });
  }

  start(): void {
    if (this.started || this.stopped) return;
    this.started = true;
    this.requestEpoch += 1;
    if (this.mode === 'web_locks') {
      this.requestQueuedWebLock(this.requestEpoch);
      return;
    }
    this.emit('leader', null);
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    this.requestEpoch += 1;
    this.releaseCurrentLock();
    this.emit('stopped', null);
  }

  onWsReplaced4001(): void {
    if (this.stopped || !this.started) return;
    if (this.mode === 'web_locks') {
      this.requestEpoch += 1;
      this.releaseCurrentLock();
    }
    this.emit('standby_other_tab', 'ws_replaced_4001');
  }

  manualTakeover(): void {
    if (this.stopped || !this.started || this.state.role === 'leader') return;
    if (this.mode === 'lockless_single_tab_only') {
      this.emit('leader', null);
      return;
    }
    if (this.state.standbyReason === 'ws_replaced_4001') {
      this.requestEpoch += 1;
      this.releaseCurrentLock();
      this.requestQueuedWebLock(this.requestEpoch);
    }
  }

  getState(): TabLeadershipState {
    return this.state;
  }
}

export function createTabLeadershipController(
  options: CreateTabLeadershipOptions,
): TabLeadershipController {
  return new TabLeadershipControllerImpl(options);
}
