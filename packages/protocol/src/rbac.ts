import { isSafeProjectScopeId } from './sanitize.js';
import {
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  type DeviceRole,
  type RpcRequestEnvelope,
} from './types.js';

export const MAX_ALLOWED_PROJECTS = 64 as const;

export type RpcRouteKind =
  | 'bridge_local'
  | 'projects_list'
  | 'scoped_read'
  | 'scoped_write'
  | 'admin_only'
  | 'unknown';

export type AllowedRpcRouteKind = Exclude<RpcRouteKind, 'unknown'>;

export interface AllowedRpcRouteSpec {
  readonly method: 'GET' | 'POST';
  readonly path: string;
  readonly kind: AllowedRpcRouteKind;
}

export const REMOTE_ALLOWED_RPC_ROUTES: readonly AllowedRpcRouteSpec[] = Object.freeze([
  { method: 'GET', path: REMOTE_SESSION_PATH, kind: 'bridge_local' },
  { method: 'POST', path: REMOTE_TICKET_RENEW_PATH, kind: 'bridge_local' },
  { method: 'GET', path: WEBPUSH_VAPID_KEY_PATH, kind: 'bridge_local' },
  { method: 'POST', path: WEBPUSH_SUBSCRIBE_PATH, kind: 'bridge_local' },
  { method: 'POST', path: WEBPUSH_UNSUBSCRIBE_PATH, kind: 'bridge_local' },
  { method: 'GET', path: '/api/v1/projects', kind: 'projects_list' },
  { method: 'GET', path: '/api/v1/mobile/feed', kind: 'scoped_read' },
  { method: 'GET', path: '/api/v1/inbox', kind: 'scoped_read' },
  { method: 'GET', path: '/api/v1/turns', kind: 'scoped_read' },
  { method: 'POST', path: '/api/v1/intents', kind: 'scoped_write' },
  { method: 'POST', path: '/api/v1/turns', kind: 'scoped_write' },
  { method: 'POST', path: '/api/v1/turns/cancel', kind: 'scoped_write' },
  { method: 'POST', path: '/api/v1/voice/intake', kind: 'scoped_write' },
  { method: 'POST', path: '/api/v1/voice/transcribe', kind: 'scoped_write' },
  { method: 'POST', path: '/api/v1/pair/challenge', kind: 'admin_only' },
  { method: 'POST', path: '/api/v1/pair/complete', kind: 'admin_only' },
  { method: 'POST', path: '/api/v1/devices/revoke', kind: 'admin_only' },
]);

const ROUTE_INDEX = new Map<string, AllowedRpcRouteKind>(
  REMOTE_ALLOWED_RPC_ROUTES.map((entry) => [`${entry.method} ${entry.path}`, entry.kind]),
);

export type AuthorizeRpcErrorCode =
  | 'rpc_route_not_allowed'
  | 'role_forbidden_write'
  | 'role_forbidden_admin'
  | 'project_scope_conflict'
  | 'project_scope_forbidden';

export type AuthorizeRpcResult =
  | { allowed: true; routeKind: AllowedRpcRouteKind; resolvedProjectId?: string }
  | { allowed: false; status: 400 | 403; error: AuthorizeRpcErrorCode };

export function normalizeAllowedProjects(raw: unknown): string[] | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_ALLOWED_PROJECTS) {
    throw new Error('invalid_allowed_projects');
  }
  const unique = new Set<string>();
  for (const item of raw) {
    if (!isSafeProjectScopeId(item)) throw new Error('invalid_allowed_projects');
    unique.add(item.trim());
  }
  if (unique.size === 0 || unique.size > MAX_ALLOWED_PROJECTS) {
    throw new Error('invalid_allowed_projects');
  }
  return Array.from(unique).sort();
}

export function isProjectAllowed(
  projectId: string | null | undefined,
  allowedProjects?: readonly string[] | null,
): boolean {
  if (allowedProjects === undefined || allowedProjects === null) return true;
  if (allowedProjects.length === 0) return false;
  if (typeof projectId !== 'string') return false;
  const trimmed = projectId.trim();
  return trimmed.length > 0 && allowedProjects.includes(trimmed);
}

export function classifyRpcRoute(method: string, apiPath: string): RpcRouteKind {
  return ROUTE_INDEX.get(`${method} ${apiPath}`) ?? 'unknown';
}

function readOptionalTrimmed(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function authorizeScopedRead(
  allowedProjects: readonly string[] | null | undefined,
  queryProject: string,
): AuthorizeRpcResult {
  if (allowedProjects !== undefined && allowedProjects !== null) {
    if (!queryProject || !isSafeProjectScopeId(queryProject) || !isProjectAllowed(queryProject, allowedProjects)) {
      return { allowed: false, status: 403, error: 'project_scope_forbidden' };
    }
    return { allowed: true, routeKind: 'scoped_read', resolvedProjectId: queryProject };
  }
  return queryProject
    ? { allowed: true, routeKind: 'scoped_read', resolvedProjectId: queryProject }
    : { allowed: true, routeKind: 'scoped_read' };
}

function authorizeScopedWrite(
  role: DeviceRole,
  allowedProjects: readonly string[] | null | undefined,
  queryProject: string,
  bodyProject: string,
): AuthorizeRpcResult {
  if (role === 'viewer') return { allowed: false, status: 403, error: 'role_forbidden_write' };
  if (queryProject && bodyProject && queryProject !== bodyProject) {
    return { allowed: false, status: 400, error: 'project_scope_conflict' };
  }
  const resolved = queryProject || bodyProject;
  if (allowedProjects !== undefined && allowedProjects !== null) {
    if (!resolved || !isSafeProjectScopeId(resolved) || !isProjectAllowed(resolved, allowedProjects)) {
      return { allowed: false, status: 403, error: 'project_scope_forbidden' };
    }
    return { allowed: true, routeKind: 'scoped_write', resolvedProjectId: resolved };
  }
  return resolved
    ? { allowed: true, routeKind: 'scoped_write', resolvedProjectId: resolved }
    : { allowed: true, routeKind: 'scoped_write' };
}

export function authorizeRpcRequest(
  role: DeviceRole,
  allowedProjects: readonly string[] | null | undefined,
  req: Pick<RpcRequestEnvelope, 'method' | 'path' | 'query' | 'body'>,
): AuthorizeRpcResult {
  const routeKind = classifyRpcRoute(req.method, req.path);
  if (routeKind === 'unknown') {
    return { allowed: false, status: 403, error: 'rpc_route_not_allowed' };
  }
  if (routeKind === 'bridge_local') {
    return { allowed: true, routeKind };
  }
  if (routeKind === 'admin_only') {
    if (role !== 'owner' || (allowedProjects !== undefined && allowedProjects !== null)) {
      return { allowed: false, status: 403, error: 'role_forbidden_admin' };
    }
    return { allowed: true, routeKind };
  }
  if (routeKind === 'projects_list') {
    if (Array.isArray(allowedProjects) && allowedProjects.length === 0) {
      return { allowed: false, status: 403, error: 'project_scope_forbidden' };
    }
    return { allowed: true, routeKind };
  }
  const queryProject = readOptionalTrimmed(req.query?.project);
  if (routeKind === 'scoped_read') {
    return authorizeScopedRead(allowedProjects, queryProject);
  }
  const bodyProject = readOptionalTrimmed(req.body?.project_id);
  return authorizeScopedWrite(role, allowedProjects, queryProject, bodyProject);
}
