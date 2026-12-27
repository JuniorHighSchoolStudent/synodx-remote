import type { NotifyActionKind, NotifySeverity, NotifySummary } from './types.js';

const SEVERITIES = new Set<NotifySeverity>(['action_required', 'warning', 'info']);
const ACTION_KINDS = new Set<NotifyActionKind>(['turn_approval', 'help_request', 'view_only']);
const PATH_OR_SECRET_RE = /(?:[A-Za-z]:\\[^\s]+|\/(?:Users|home|etc|var|root)\/[^\s]+|Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{12,}|```[\s\S]*```)/g;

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
  return /^#\/[A-Za-z0-9/_-]{1,120}$/.test(trimmed) ? trimmed : '#/feed';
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
  return {
    severity,
    project_id: cleanSafeLine(input.project_id, 64, 'unknown-project'),
    title: cleanSafeLine(input.title, 100, 'SynodX 状态提醒'),
    summary: cleanSafeLine(input.summary, 200, '请打开控制台查看详情'),
    action_kind: actionKind,
    target_id: cleanSafeLine(input.target_id, 64, ''),
    deep_link_fragment: cleanFragment(input.deep_link_fragment),
  };
}
