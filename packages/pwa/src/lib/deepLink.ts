import {
  isSafeHostId,
  isSafeProjectScopeId,
  isSafeTargetId,
  MAX_DEEP_LINK_FRAGMENT_LENGTH,
  PATH_OR_SECRET_TEST_RE,
} from '@synodx/protocol';
import type { HostProfileBook, SavedHostEntry } from './hostProfiles.js';

export interface DeepLinkRoute {
  tab: 'approvals' | 'feed' | 'connect';
  hostId?: string;
  projectId?: string;
  targetId?: string;
}

export type ResolvedDeepLink =
  | { kind: 'switch_and_highlight'; entryId: string; hostId: string; projectId?: string; tab: 'approvals' | 'feed'; targetId?: string }
  | { kind: 'active_host'; hostId?: string; projectId?: string; tab: 'approvals' | 'feed' | 'connect'; targetId?: string }
  | { kind: 'host_not_found'; hostId: string; projectId?: string; targetId?: string }
  | { kind: 'ambiguous_host'; candidates: SavedHostEntry[]; projectId?: string; tab: 'approvals' | 'feed'; targetId?: string };

function isStrictSafeHostId(value: unknown): value is string {
  return typeof value === 'string' && value === value.trim() && isSafeHostId(value);
}

function isStrictSafeProjectId(value: unknown): value is string {
  return typeof value === 'string' && value === value.trim() && isSafeProjectScopeId(value);
}

function isStrictSafeTargetId(value: unknown): value is string {
  return typeof value === 'string' && value === value.trim() && isSafeTargetId(value);
}

export function parseDeepLinkHash(rawHash: string): DeepLinkRoute | null {
  const trimmed = typeof rawHash === 'string' ? rawHash.trim() : '';
  if (!trimmed) return null;
  if (trimmed.startsWith('#pair=')) return null;
  if (trimmed.includes('..')) return null;
  if (trimmed.length > MAX_DEEP_LINK_FRAGMENT_LENGTH) return null;
  if (!trimmed.startsWith('#/')) return null;
  if (PATH_OR_SECRET_TEST_RE.test(trimmed)) return null;
  const segments = trimmed.slice(2).split('/');
  if (segments.some((segment) => segment.length === 0)) return null;
  const [first, second, third, fourth, fifth, sixth] = segments;
  if (first === 'feed') return segments.length === 1 ? { tab: 'feed' } : null;
  if (first === 'connect') return segments.length === 1 ? { tab: 'connect' } : null;
  if (first === 'approvals') {
    if (segments.length === 1) return { tab: 'approvals' };
    if (segments.length === 2 && isStrictSafeTargetId(second)) return { tab: 'approvals', targetId: second };
    return null;
  }
  if (first !== 'hosts' || !isStrictSafeHostId(second)) return null;
  const hostId = second;
  if (third === 'feed' && segments.length === 3) return { tab: 'feed', hostId };
  if (third === 'approvals') {
    if (segments.length === 3) return { tab: 'approvals', hostId };
    if (segments.length === 4 && isStrictSafeTargetId(fourth)) {
      return { tab: 'approvals', hostId, targetId: fourth };
    }
    return null;
  }
  if (third === 'projects' && isStrictSafeProjectId(fourth)) {
    const projectId = fourth;
    if (fifth === 'approvals' && segments.length === 5) return { tab: 'approvals', hostId, projectId };
    if (fifth === 'feed' && segments.length === 5) return { tab: 'feed', hostId, projectId };
    if (fifth === 'approvals' && segments.length === 6 && isStrictSafeTargetId(sixth)) {
      return { tab: 'approvals', hostId, projectId, targetId: sixth };
    }
  }
  return null;
}

export function resolveDeepLinkForHostBook(route: DeepLinkRoute, book: HostProfileBook): ResolvedDeepLink {
  const projectPart = route.projectId !== undefined ? { projectId: route.projectId } : {};
  const targetPart = route.targetId !== undefined ? { targetId: route.targetId } : {};
  if (route.hostId !== undefined) {
    if (route.tab === 'connect') {
      return { kind: 'active_host', hostId: route.hostId, ...projectPart, ...targetPart, tab: 'connect' };
    }
    const matches = book.hosts.filter((entry) => entry.profile.hostId === route.hostId);
    if (matches.length === 0) {
      return { kind: 'host_not_found', hostId: route.hostId, ...projectPart, ...targetPart };
    }
    const resolvedTab = route.tab === 'feed' ? 'feed' : 'approvals';
    if (matches.length > 1) {
      return {
        kind: 'ambiguous_host',
        candidates: matches,
        ...projectPart,
        tab: resolvedTab,
        ...targetPart,
      };
    }
    return {
      kind: 'switch_and_highlight',
      entryId: matches[0]!.id,
      hostId: route.hostId,
      ...projectPart,
      ...targetPart,
      tab: resolvedTab,
    };
  }
  if (route.tab === 'connect') {
    return { kind: 'active_host', ...projectPart, ...targetPart, tab: 'connect' };
  }
  if (book.hosts.length > 1) {
    return {
      kind: 'ambiguous_host',
      candidates: book.hosts,
      ...projectPart,
      ...targetPart,
      tab: route.tab,
    };
  }
  return { kind: 'active_host', ...projectPart, ...targetPart, tab: route.tab };
}

export function buildDeepLinkHash(route: DeepLinkRoute): string {
  if (route.tab === 'connect') return '#/connect';
  const parts: string[] = [];
  if (route.hostId) {
    parts.push('hosts', route.hostId);
    if (route.projectId) parts.push('projects', route.projectId);
    parts.push(route.tab);
    if (route.tab === 'approvals' && route.targetId) parts.push(route.targetId);
    return `#/${parts.join('/')}`;
  }
  parts.push(route.tab);
  if (route.tab === 'approvals' && route.targetId) parts.push(route.targetId);
  return `#/${parts.join('/')}`;
}
