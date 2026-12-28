import { utf8Encode } from './base64url.js';
import { isSafeHostId, isSafeProjectScopeId, isSafeTargetId, sanitizeNotifySummary } from './sanitize.js';
import type { NotifyActionKind, NotifySummary } from './types.js';

export type ExternalNotifyProjectionMode = 'lockscreen_minimal' | 'sanitized_card';

const CANONICAL_LOCKSCREEN_FRAGMENT_RE = /^#\/(?:approvals|feed|tasks|events)(?:\/[A-Za-z0-9._:-]{1,128})?$/;

const LOCKSCREEN_SUMMARY_TEXT: Record<NotifyActionKind, string> = {
  help_request: '有一项协助请求待处理，请打开控制台查看',
  turn_approval: '有一项操作审批待确认，请打开控制台查看',
  view_only: '有一条状态提醒，请打开控制台查看',
};

function isValidExpectedRevision(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

/**
 * Resolve a strictly validated scope identifier for `lockscreen_minimal` from the
 * raw input before `sanitizeNotifySummary`'s `'unknown-project'` default can mask it.
 */
function resolveLockscreenProjectId(raw: unknown): string {
  const rawObj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const scopeId = isSafeProjectScopeId(rawObj.scope_project_id) ? rawObj.scope_project_id.trim() : '';
  if (scopeId && scopeId !== 'unknown-project') return scopeId;
  const projectId = isSafeProjectScopeId(rawObj.project_id) ? rawObj.project_id.trim() : '';
  if (projectId && projectId !== 'unknown-project') return projectId;
  return 'project';
}

/**
 * Project a raw notification for an external channel.
 * `lockscreen_minimal` never leaks user-authored title/summary/prompt/question:
 * only a strictly validated scope identifier, canonical route, and fixed localized text.
 */
export function projectExternalNotifySummary(raw: unknown, mode: ExternalNotifyProjectionMode): NotifySummary {
  const sanitized = sanitizeNotifySummary(raw);
  if (mode === 'sanitized_card') return sanitized;

  const safeProjectId = resolveLockscreenProjectId(raw);
  const safeTargetId = isSafeTargetId(sanitized.target_id) ? sanitized.target_id.trim() : '';
  const deepLinkFragment = CANONICAL_LOCKSCREEN_FRAGMENT_RE.test(sanitized.deep_link_fragment)
    ? sanitized.deep_link_fragment
    : sanitized.action_kind === 'view_only'
      ? '#/feed'
      : '#/approvals';

  const out: NotifySummary = {
    severity: sanitized.severity,
    project_id: safeProjectId,
    title: `SynodX · ${safeProjectId}`,
    summary: LOCKSCREEN_SUMMARY_TEXT[sanitized.action_kind],
    action_kind: sanitized.action_kind,
    target_id: safeTargetId,
    deep_link_fragment: deepLinkFragment,
  };
  if (isSafeHostId(sanitized.host_id)) out.host_id = sanitized.host_id.trim();
  if (isSafeProjectScopeId(sanitized.scope_project_id)) out.scope_project_id = sanitized.scope_project_id.trim();
  if (isValidExpectedRevision(sanitized.expected_revision)) out.expected_revision = sanitized.expected_revision;
  return out;
}

export interface WeComActionKeyPayload {
  decision: 'approve' | 'reject';
  hostId: string;
  projectId: string;
  expectedRevision: number;
  targetId: string;
}

export const MAX_WECOM_ACTION_KEY_BYTES = 320 as const;

function isValidActionKeyPart(value: unknown): value is string {
  return typeof value === 'string' && !value.includes('|');
}

/** Pipe-delimited action key (never truncated: oversize or invalid input yields null). */
export function encodeWeComActionKey(payload: WeComActionKeyPayload): string | null {
  if (!payload || typeof payload !== 'object') return null;
  const decisionCode = payload.decision === 'approve' ? 'a' : payload.decision === 'reject' ? 'r' : null;
  if (!decisionCode) return null;
  if (!isSafeHostId(payload.hostId) || !isSafeProjectScopeId(payload.projectId) || !isSafeTargetId(payload.targetId)) {
    return null;
  }
  if (!isValidExpectedRevision(payload.expectedRevision)) return null;
  const hostId = payload.hostId.trim();
  const projectId = payload.projectId.trim();
  const targetId = payload.targetId.trim();
  if (!isValidActionKeyPart(hostId) || !isValidActionKeyPart(projectId) || !isValidActionKeyPart(targetId)) return null;
  const encoded = `sx1|${decisionCode}|${hostId}|${projectId}|${payload.expectedRevision}|${targetId}`;
  return utf8Encode(encoded).byteLength <= MAX_WECOM_ACTION_KEY_BYTES ? encoded : null;
}

export function decodeWeComActionKey(raw: unknown): WeComActionKeyPayload | null {
  if (typeof raw !== 'string' || !raw) return null;
  if (utf8Encode(raw).byteLength > MAX_WECOM_ACTION_KEY_BYTES) return null;
  const parts = raw.split('|');
  if (parts.length !== 6) return null;
  const [prefix, code, hostId, projectId, revStr, targetId] = parts;
  if (prefix !== 'sx1' || (code !== 'a' && code !== 'r')) return null;
  if (!isSafeHostId(hostId) || !isSafeProjectScopeId(projectId) || !isSafeTargetId(targetId)) return null;
  if (!revStr || !/^[1-9]\d{0,15}$/.test(revStr)) return null;
  const expectedRevision = Number(revStr);
  if (!Number.isSafeInteger(expectedRevision)) return null;
  return {
    decision: code === 'a' ? 'approve' : 'reject',
    hostId: hostId.trim(),
    projectId: projectId.trim(),
    expectedRevision,
    targetId: targetId.trim(),
  };
}

export const WECOM_TASK_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export function isValidWeComTaskId(value: unknown): value is string {
  return typeof value === 'string' && WECOM_TASK_ID_RE.test(value);
}

function fnv1aHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

let taskIdSeq = 0;

function defaultTaskNonce(): string {
  taskIdSeq += 1;
  const time = Date.now().toString(36);
  const counter = taskIdSeq.toString(36);
  const webCrypto = globalThis.crypto;
  if (webCrypto && typeof webCrypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(4);
    webCrypto.getRandomValues(bytes);
    const rand = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `${time}-${counter}-${rand}`;
  }
  return `${time}-${counter}-${fnv1aHex(`${time}:${counter}`)}`;
}

export function buildWeComTaskId(args: {
  hostId?: string;
  projectId?: string;
  targetId?: string;
  expectedRevision?: number;
  attemptNonce?: string;
}): string {
  const nonce = args.attemptNonce ?? defaultTaskNonce();
  const seed = `${args.hostId ?? ''}|${args.projectId ?? ''}|${args.targetId ?? ''}|${args.expectedRevision ?? 0}|${nonce}`;
  return `sx_${fnv1aHex(seed)}${fnv1aHex(`salt:${seed}`)}`;
}

export interface BuildWeComMessageBodyArgs {
  toUser: string;
  agentId: number;
  summary: NotifySummary;
  url: string;
  enableInteractiveButtons?: boolean;
  taskId?: string;
}

interface InteractiveKeyMaterial {
  taskId: string;
  approveKey: string;
  rejectKey: string;
}

function resolveInteractiveKeyMaterial(args: BuildWeComMessageBodyArgs, s: NotifySummary): InteractiveKeyMaterial | null {
  if (args.enableInteractiveButtons !== true || s.action_kind !== 'help_request') return null;
  if (!isSafeHostId(s.host_id) || !isSafeProjectScopeId(s.scope_project_id) || !isSafeTargetId(s.target_id)) return null;
  if (!isValidExpectedRevision(s.expected_revision)) return null;
  const action = {
    hostId: s.host_id.trim(),
    projectId: s.scope_project_id.trim(),
    expectedRevision: s.expected_revision,
    targetId: s.target_id.trim(),
  };
  const approveKey = encodeWeComActionKey({ ...action, decision: 'approve' });
  const rejectKey = encodeWeComActionKey({ ...action, decision: 'reject' });
  if (!approveKey || !rejectKey) return null;
  const taskId = args.taskId ?? buildWeComTaskId(action);
  return isValidWeComTaskId(taskId) ? { taskId, approveKey, rejectKey } : null;
}

export function buildWeComMessageBody(args: BuildWeComMessageBodyArgs): Record<string, unknown> {
  const s = projectExternalNotifySummary(args.summary, 'sanitized_card');
  const title = `[SynodX · ${s.project_id}] ${s.title}`;
  const interactive = resolveInteractiveKeyMaterial(args, s);
  if (interactive) {
    return {
      touser: args.toUser,
      msgtype: 'template_card',
      agentid: args.agentId,
      template_card: {
        card_type: 'button_interaction',
        task_id: interactive.taskId,
        main_title: { title },
        sub_title_text: s.summary,
        card_action: { type: 1, url: args.url },
        button_list: [
          { text: '批准', style: 1, key: interactive.approveKey },
          { text: '打回', style: 3, key: interactive.rejectKey },
        ],
      },
    };
  }
  return {
    touser: args.toUser,
    msgtype: 'textcard',
    agentid: args.agentId,
    textcard: {
      title,
      description: s.summary,
      url: args.url,
      btntxt: s.action_kind === 'view_only' ? '查看详情' : '前往审批',
    },
  };
}
