import type { NotifyActionKind, NotifySeverity, NotifySummary } from './types.js';

const SEVERITIES = new Set<NotifySeverity>(['action_required', 'warning', 'info']);
const ACTION_KINDS = new Set<NotifyActionKind>(['turn_approval', 'help_request', 'view_only']);
const PATH_OR_SECRET_RE = /(?:[A-Za-z]:\\[^\s]+|\/(?:Users|home|etc|var|root)\/[^\s]+|Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{12,}|```[\s\S]*```)/g;

/** Stateless (non-global) companion to PATH_OR_SECRET_RE for .test() checks. */
export const PATH_OR_SECRET_TEST_RE = new RegExp(
  PATH_OR_SECRET_RE.source,
  PATH_OR_SECRET_RE.flags.replace('g', ''),
);

export const SAFE_HOST_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const SAFE_PROJECT_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
export const SAFE_TARGET_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const MAX_DEEP_LINK_FRAGMENT_LENGTH = 320;

export function isSafeHostId(value: unknown): value is string {
  return typeof value === 'string' && SAFE_HOST_ID_RE.test(value.trim()) && !PATH_OR_SECRET_TEST_RE.test(value.trim());
}

export function isSafeProjectScopeId(value: unknown): value is string {
  return typeof value === 'string' && SAFE_PROJECT_ID_RE.test(value.trim()) && !PATH_OR_SECRET_TEST_RE.test(value.trim());
}

export function isSafeTargetId(value: unknown): value is string {
  return typeof value === 'string' && SAFE_TARGET_ID_RE.test(value.trim()) && !PATH_OR_SECRET_TEST_RE.test(value.trim());
}

function cleanSafeLine(value: unknown, maxLen: number, fallback: string): string {
  if (typeof value !== 'string') return fallback;
  const singleLine = value
    .replace(PATH_OR_SECRET_RE, '[redacted]')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!singleLine) return fallback;
  return singleLine.length > maxLen ? singleLine.slice(0, maxLen - 1) + '…' : singleLine;
}

function cleanFragment(value: unknown): string {
  if (typeof value !== 'string') return '#/feed';
  const trimmed = value.trim();
  if (
    !trimmed ||
    trimmed.includes('..') ||
    trimmed.length > MAX_DEEP_LINK_FRAGMENT_LENGTH ||
    PATH_OR_SECRET_TEST_RE.test(trimmed) ||
    !/^#\/[A-Za-z0-9/._:-]{1,318}$/.test(trimmed)
  ) {
    return '#/feed';
  }
  return trimmed;
}

/**
 * Strictly extract and sanitize a NotifySummary using a closed whitelist.
 * Guarantees no source code blocks, local file paths, or bearer tokens leave the host.
 */
export function sanitizeNotifySummary(raw: unknown): NotifySummary {
  const input = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const severity: NotifySeverity = SEVERITIES.has(input.severity as NotifySeverity)
    ? (input.severity as NotifySeverity)
    : 'info';
  const actionKind: NotifyActionKind = ACTION_KINDS.has(input.action_kind as NotifyActionKind)
    ? (input.action_kind as NotifyActionKind)
    : 'view_only';

  let targetId: string;
  if (actionKind === 'help_request' || actionKind === 'turn_approval') {
    targetId = isSafeTargetId(input.target_id) ? input.target_id.trim() : '';
  } else {
    targetId = cleanSafeLine(input.target_id, 128, '');
  }

  const summary: NotifySummary = {
    severity,
    project_id: cleanSafeLine(input.project_id, 64, 'unknown-project'),
    title: cleanSafeLine(input.title, 100, 'SynodX 状态提醒'),
    summary: cleanSafeLine(input.summary, 200, '请打开控制台查看详情'),
    action_kind: actionKind,
    target_id: targetId,
    deep_link_fragment: cleanFragment(input.deep_link_fragment),
  };

  if (isSafeHostId(input.host_id)) summary.host_id = input.host_id.trim();
  if (isSafeProjectScopeId(input.scope_project_id)) summary.scope_project_id = input.scope_project_id.trim();
  if (
    actionKind === 'help_request' &&
    targetId.length > 0 &&
    typeof input.expected_revision === 'number' &&
    Number.isSafeInteger(input.expected_revision) &&
    input.expected_revision >= 1
  ) {
    summary.expected_revision = input.expected_revision;
  }
  return summary;
}
