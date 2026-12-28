import { isProjectAllowed, MOBILE_FEED_SCHEMA } from '@synodx/protocol';

export type ProjectionResult<T = Record<string, unknown>> =
  | { ok: true; body: T }
  | { ok: false; reason: string };

const PROJECTS_LIST_SCHEMA = 'synodx-projects-list/2';
const SAFE_ERROR_CODE_RE = /^[a-z0-9_.-]{1,64}$/i;

export const TURN_SAFE_FIELDS = [
  'turn_id',
  'project_id',
  'session_id',
  'status',
  'mode',
  'created_at',
  'started_at',
  'finished_at',
  'updated_at',
  'approval_required',
  'cancel_requested',
  'paused_deferred',
  'duration_ms',
  'exit_code',
] as const;

const SAFE_BRIDGE_META_FIELDS = [
  'running',
  'active_turn_id',
  'processed_count',
  'executors_configured',
  'connected',
  'online',
  'status',
  'mode',
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function isSafeIntNonNeg(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isScalar(value: unknown): value is string | number | boolean | null {
  return (
    value === null ||
    typeof value === 'string' ||
    typeof value === 'boolean' ||
    (typeof value === 'number' && Number.isFinite(value))
  );
}

function projectProjectEntry(
  raw: unknown,
  isViewer: boolean,
): Record<string, unknown> | null {
  if (!isRecord(raw) || typeof raw.project_id !== 'string' || !raw.project_id.trim()) {
    return null;
  }
  const projectId = raw.project_id.trim();
  if (!isViewer) return { ...raw, project_id: projectId };
  const displayName =
    typeof raw.display_name === 'string' && raw.display_name ? raw.display_name : projectId;
  const mode = typeof raw.mode === 'string' && raw.mode ? raw.mode : 'observe';
  return {
    project_id: projectId,
    display_name: displayName,
    mode,
    healthy: typeof raw.healthy === 'boolean' ? raw.healthy : false,
    is_primary: Boolean(raw.is_primary),
    target_root: null,
    config_path: null,
  };
}

function filterProjectsArray(
  rawProjects: unknown[],
  allowedProjects: readonly string[] | null | undefined,
  isViewer: boolean,
): Record<string, unknown>[] | null {
  const restricted = allowedProjects !== undefined && allowedProjects !== null;
  const filtered: Record<string, unknown>[] = [];
  for (const entry of rawProjects) {
    if (!isRecord(entry) || typeof entry.project_id !== 'string' || !entry.project_id.trim()) {
      return null;
    }
    const projectId = entry.project_id.trim();
    if (restricted && !isProjectAllowed(projectId, allowedProjects)) continue;
    const projected = projectProjectEntry(entry, isViewer);
    if (!projected) return null;
    filtered.push(projected);
  }
  return filtered;
}

/**
 * Unconditional project scope filter + viewer redaction for BOTH real Core
 * `synodx-projects-list/2` envelopes and legacy flat `{ projects: [...] }` payloads.
 */
export function filterProjectsResponseForScope(
  body: unknown,
  allowedProjects: readonly string[] | null | undefined,
  isViewer: boolean,
): ProjectionResult {
  if (!isRecord(body)) return { ok: false, reason: 'malformed_projects_response' };
  const restricted = allowedProjects !== undefined && allowedProjects !== null;

  if (
    body.ok === true &&
    body.schema === PROJECTS_LIST_SCHEMA &&
    isRecord(body.data) &&
    Array.isArray(body.data.projects)
  ) {
    const filtered = filterProjectsArray(body.data.projects, allowedProjects, isViewer);
    if (!filtered) return { ok: false, reason: 'malformed_projects_response' };
    const visibleIds = new Set(filtered.map((p) => String(p.project_id)));
    const rawActive =
      typeof body.data.active_project_id === 'string' ? body.data.active_project_id.trim() : null;
    const activeProjectId =
      rawActive && visibleIds.has(rawActive)
        ? rawActive
        : (filtered[0]?.project_id as string | undefined) ?? null;
    const rawScope = isRecord(body.project_scope) ? body.project_scope : undefined;
    const scopeMode =
      typeof rawScope?.mode === 'string' && rawScope.mode ? rawScope.mode : 'all';
    const projectScope = {
      mode: scopeMode,
      project_ids: filtered.map((p) => String(p.project_id)),
      restricted: restricted || Boolean(rawScope?.restricted),
    };
    const emptyState = filtered.length === 0 ? { code: 'no_visible_projects' } : null;
    const out: Record<string, unknown> = {
      ok: true,
      schema: PROJECTS_LIST_SCHEMA,
      ...('revision' in body ? { revision: body.revision } : {}),
      ...('generated_at' in body ? { generated_at: body.generated_at } : {}),
      project_scope: projectScope,
      viewer_redacted: isViewer ? true : Boolean(body.viewer_redacted),
      data: {
        projects: filtered,
        total: filtered.length,
        active_project_id: activeProjectId,
      },
      empty_state: emptyState,
    };
    return { ok: true, body: out };
  }

  if (Array.isArray(body.projects)) {
    const filtered = filterProjectsArray(body.projects, allowedProjects, isViewer);
    if (!filtered) return { ok: false, reason: 'malformed_projects_response' };
    if (isViewer) {
      return { ok: true, body: { projects: filtered, viewer_redacted: true } };
    }
    return { ok: true, body: { ...body, projects: filtered } };
  }

  return { ok: false, reason: 'malformed_projects_response' };
}

function projectMobileFeedForViewer(body: unknown): ProjectionResult {
  if (!isRecord(body) || body.schema !== MOBILE_FEED_SCHEMA) {
    return { ok: false, reason: 'malformed_mobile_feed' };
  }
  if (
    typeof body.host_id !== 'string' ||
    typeof body.project_id !== 'string' ||
    typeof body.dispatch_state !== 'string' ||
    !isSafeIntNonNeg(body.inbox_revision) ||
    !Array.isArray(body.pending_approvals) ||
    !Array.isArray(body.active_tasks) ||
    typeof body.latest_cursor !== 'string'
  ) {
    return { ok: false, reason: 'malformed_mobile_feed' };
  }
  const pendingApprovals: Record<string, unknown>[] = [];
  for (const item of body.pending_approvals) {
    if (!isRecord(item) || typeof item.id !== 'string' || typeof item.status !== 'string') {
      return { ok: false, reason: 'malformed_mobile_feed' };
    }
    if (item.kind === 'help_request') {
      const projected: Record<string, unknown> = {
        id: item.id,
        kind: 'help_request',
        title: '待处理求助（访客只读摘要）',
        summary: '',
        status: item.status,
      };
      if (isSafeIntNonNeg(item.expected_revision)) projected.expected_revision = item.expected_revision;
      if (typeof item.created_at === 'number' && Number.isFinite(item.created_at)) {
        projected.created_at = item.created_at;
      }
      pendingApprovals.push(projected);
    } else if (item.kind === 'turn_approval') {
      const projected: Record<string, unknown> = {
        id: item.id,
        kind: 'turn_approval',
        title: '待审批回合（访客只读摘要）',
        summary: '',
        status: item.status,
      };
      if (typeof item.created_at === 'number' && Number.isFinite(item.created_at)) {
        projected.created_at = item.created_at;
      }
      pendingApprovals.push(projected);
    } else {
      return { ok: false, reason: 'malformed_mobile_feed' };
    }
  }
  const activeTasks: Record<string, unknown>[] = [];
  for (const task of body.active_tasks) {
    if (
      !isRecord(task) ||
      typeof task.id !== 'string' ||
      typeof task.stage !== 'string' ||
      typeof task.status !== 'string'
    ) {
      return { ok: false, reason: 'malformed_mobile_feed' };
    }
    activeTasks.push({
      id: task.id,
      title: '进行中任务（访客只读摘要）',
      stage: task.stage,
      status: task.status,
    });
  }
  let resolvedHelpIds: string[] | undefined;
  if (body.resolved_help_ids !== undefined) {
    if (!Array.isArray(body.resolved_help_ids) || !body.resolved_help_ids.every((x) => typeof x === 'string')) {
      return { ok: false, reason: 'malformed_mobile_feed' };
    }
    resolvedHelpIds = [...body.resolved_help_ids];
  }
  return {
    ok: true,
    body: {
      schema: body.schema,
      host_id: body.host_id,
      project_id: body.project_id,
      dispatch_state: body.dispatch_state,
      inbox_revision: body.inbox_revision,
      pending_approvals: pendingApprovals,
      active_tasks: activeTasks,
      latest_cursor: body.latest_cursor,
      ...(resolvedHelpIds !== undefined ? { resolved_help_ids: resolvedHelpIds } : {}),
      viewer: true,
      redacted: true,
    },
  };
}

function projectTurnRowForViewer(row: unknown): Record<string, unknown> | null {
  if (!isRecord(row)) return null;
  const safe: Record<string, unknown> = {};
  for (const field of TURN_SAFE_FIELDS) {
    if (field in row) safe[field] = row[field];
  }
  safe.redacted = true;
  return safe;
}

function projectBridgeMetaForViewer(raw: unknown): Record<string, unknown> | null {
  if (raw === undefined) return {};
  if (!isRecord(raw)) return null;
  const safe: Record<string, unknown> = {};
  for (const field of SAFE_BRIDGE_META_FIELDS) {
    if (field in raw && isScalar(raw[field])) safe[field] = raw[field];
  }
  return safe;
}

function projectTurnsForViewer(body: unknown): ProjectionResult {
  if (
    !isRecord(body) ||
    !Array.isArray(body.turns) ||
    !Array.isArray(body.pending_approvals) ||
    !isSafeIntNonNeg(body.total_turns) ||
    typeof body.has_more !== 'boolean'
  ) {
    return { ok: false, reason: 'malformed_turns_response' };
  }
  const turns: Record<string, unknown>[] = [];
  for (const item of body.turns) {
    const projected = projectTurnRowForViewer(item);
    if (!projected) return { ok: false, reason: 'malformed_turns_response' };
    turns.push(projected);
  }
  const pendingApprovals: Record<string, unknown>[] = [];
  for (const item of body.pending_approvals) {
    const projected = projectTurnRowForViewer(item);
    if (!projected) return { ok: false, reason: 'malformed_turns_response' };
    pendingApprovals.push(projected);
  }
  let keyLookup: Record<string, unknown> | undefined;
  if (body.key_lookup !== undefined) {
    if (!isRecord(body.key_lookup)) return { ok: false, reason: 'malformed_turns_key_lookup' };
    keyLookup = {};
    for (const [key, val] of Object.entries(body.key_lookup)) {
      if (isRecord(val)) {
        keyLookup[key] = projectTurnRowForViewer(val);
      } else if (val === null || val === 'unverifiable') {
        keyLookup[key] = val;
      } else {
        return { ok: false, reason: 'malformed_turns_key_lookup' };
      }
    }
  }
  const bridge = projectBridgeMetaForViewer(body.bridge);
  if (!bridge) return { ok: false, reason: 'malformed_turns_bridge' };
  // `actor_id` is intentionally omitted so an upstream owner's identity is never leaked to a viewer.
  return {
    ok: true,
    body: {
      turns,
      pending_approvals: pendingApprovals,
      total_turns: body.total_turns,
      has_more: body.has_more,
      ...(typeof body.actor_verifiable === 'boolean' ? { actor_verifiable: body.actor_verifiable } : {}),
      ...(typeof body.has_unreadable_turns === 'boolean'
        ? { has_unreadable_turns: body.has_unreadable_turns }
        : {}),
      ...(keyLookup !== undefined ? { key_lookup: keyLookup } : {}),
      ...(typeof body.key_lookup_truncated === 'boolean'
        ? { key_lookup_truncated: body.key_lookup_truncated }
        : {}),
      bridge,
      viewer: true,
      redacted: true,
    },
  };
}

function projectInboxForViewer(body: unknown): ProjectionResult {
  if (!isRecord(body) || !isSafeIntNonNeg(body.inbox_revision) || !Array.isArray(body.help_requests)) {
    return { ok: false, reason: 'malformed_inbox_response' };
  }
  const helpRequests: Record<string, unknown>[] = [];
  for (const item of body.help_requests) {
    if (!isRecord(item) || typeof item.help_id !== 'string' || typeof item.status !== 'string') {
      return { ok: false, reason: 'malformed_inbox_response' };
    }
    const projected: Record<string, unknown> = {
      help_id: item.help_id,
      ...(typeof item.project_id === 'string' ? { project_id: item.project_id } : {}),
      status: item.status,
      title: '待处理求助（访客只读摘要）',
      question: '',
      ...(typeof item.created_at === 'number' && Number.isFinite(item.created_at)
        ? { created_at: item.created_at }
        : {}),
      ...(typeof item.updated_at === 'number' && Number.isFinite(item.updated_at)
        ? { updated_at: item.updated_at }
        : {}),
      redacted: true,
    };
    helpRequests.push(projected);
  }
  return {
    ok: true,
    body: {
      ...(typeof body.project_id === 'string' ? { project_id: body.project_id } : {}),
      ...(typeof body.dispatch_state === 'string' ? { dispatch_state: body.dispatch_state } : {}),
      inbox_revision: body.inbox_revision,
      help_requests: helpRequests,
      viewer: true,
      redacted: true,
    },
  };
}

/** Exact per-route defense-in-depth viewer projection matching Core oracles + strict Bridge `/inbox`. */
export function projectResponseForViewer(
  routePath: string,
  body: unknown,
  allowedProjects?: readonly string[] | null,
): ProjectionResult {
  switch (routePath) {
    case '/api/v1/projects':
      return filterProjectsResponseForScope(body, allowedProjects, true);
    case '/api/v1/mobile/feed':
      return projectMobileFeedForViewer(body);
    case '/api/v1/turns':
      return projectTurnsForViewer(body);
    case '/api/v1/inbox':
      return projectInboxForViewer(body);
    default:
      return { ok: false, reason: 'unsupported_viewer_route' };
  }
}

/** Strips arbitrary upstream error body details on non-2xx restricted/viewer routes. */
export function sanitizeRestrictedErrorBody(status: number, body: unknown): { error: string } {
  const fallback = `http_${status}`;
  if (!isRecord(body)) return { error: fallback };
  if (typeof body.error === 'string' && SAFE_ERROR_CODE_RE.test(body.error.trim())) {
    return { error: body.error.trim() };
  }
  if (isRecord(body.error) && typeof body.error.code === 'string' && SAFE_ERROR_CODE_RE.test(body.error.code.trim())) {
    return { error: body.error.code.trim() };
  }
  return { error: fallback };
}
