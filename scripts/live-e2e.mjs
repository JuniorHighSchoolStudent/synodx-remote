#!/usr/bin/env node
/** Real-socket live E2EE E2E runner (--mock-core default, --real-core mandatory local check). */
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { WebSocket } from 'ws';
import {
  deriveE2eeSession,
  generateX25519KeyPair,
  isValidE2eeWireFrame,
  MOBILE_FEED_SCHEMA,
  parsePairingInput,
  RPC_SCHEMA,
} from '@synodx/protocol';
import { createBlindRelayServer } from '../packages/relay/dist/index.js';
import { HostBridgeStore, HostOutboundBridge, runBridgeCliCommand } from '../packages/bridge/dist/index.js';

const HOST_SECRET = 'e2e-host-secret-minimum-16-chars';
const TICKET_SECRET = 'e2e-ticket-secret-minimum-16-chars';
const PWA_BASE_URL = 'https://pwa.example/app';
const MOCK_HOST_ID = 'host-live-e2e';
const MOCK_PROJECT_ID = 'proj-live-e2e';
const APPROVAL_ID = 'help:301';
const DEVICE_TOKEN = 'tok-live-e2e-owner';
const CONTROLLED_GIT_ENV_KEYS = new Set(['GIT_TEMPLATE_DIR', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL']);

const WINDOWS_JOB_SUPERVISOR_PY = String.raw`
import ctypes, json, msvcrt, os, subprocess, sys, time
from ctypes import wintypes

k32 = ctypes.WinDLL('kernel32', use_last_error=True)

class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in (
        'ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
        'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount')]

class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('PerProcessUserTimeLimit', ctypes.c_int64),
        ('PerJobUserTimeLimit', ctypes.c_int64),
        ('LimitFlags', ctypes.c_uint32),
        ('MinimumWorkingSetSize', ctypes.c_size_t),
        ('MaximumWorkingSetSize', ctypes.c_size_t),
        ('ActiveProcessLimit', ctypes.c_uint32),
        ('Affinity', ctypes.c_size_t),
        ('PriorityClass', ctypes.c_uint32),
        ('SchedulingClass', ctypes.c_uint32),
    ]

class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BasicLimitInformation', JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ('IoInfo', IO_COUNTERS),
        ('ProcessMemoryLimit', ctypes.c_size_t),
        ('JobMemoryLimit', ctypes.c_size_t),
        ('PeakProcessMemoryUsed', ctypes.c_size_t),
        ('PeakJobMemoryUsed', ctypes.c_size_t),
    ]

class JOBOBJECT_BASIC_PROCESS_ID_LIST(ctypes.Structure):
    _fields_ = [
        ('NumberOfAssignedProcesses', ctypes.c_uint32),
        ('NumberOfProcessIdsInList', ctypes.c_uint32),
        ('ProcessIdList', ctypes.c_size_t * 1),
    ]

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ('cb', wintypes.DWORD), ('lpReserved', wintypes.LPWSTR),
        ('lpDesktop', wintypes.LPWSTR), ('lpTitle', wintypes.LPWSTR),
        ('dwX', wintypes.DWORD), ('dwY', wintypes.DWORD),
        ('dwXSize', wintypes.DWORD), ('dwYSize', wintypes.DWORD),
        ('dwXCountChars', wintypes.DWORD), ('dwYCountChars', wintypes.DWORD),
        ('dwFillAttribute', wintypes.DWORD), ('dwFlags', wintypes.DWORD),
        ('wShowWindow', wintypes.WORD), ('cbReserved2', wintypes.WORD),
        ('lpReserved2', ctypes.c_void_p), ('hStdInput', wintypes.HANDLE),
        ('hStdOutput', wintypes.HANDLE), ('hStdError', wintypes.HANDLE),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('hProcess', wintypes.HANDLE), ('hThread', wintypes.HANDLE),
        ('dwProcessId', wintypes.DWORD), ('dwThreadId', wintypes.DWORD),
    ]

k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR]
k32.CreateJobObjectW.restype = wintypes.HANDLE
k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_uint32, ctypes.c_void_p, wintypes.DWORD]
k32.SetInformationJobObject.restype = wintypes.BOOL
k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
k32.AssignProcessToJobObject.restype = wintypes.BOOL
k32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                               wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                               ctypes.c_void_p, ctypes.c_void_p]
k32.CreateProcessW.restype = wintypes.BOOL
k32.ResumeThread.argtypes = [wintypes.HANDLE]
k32.ResumeThread.restype = wintypes.DWORD
k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
k32.TerminateProcess.restype = wintypes.BOOL
k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
k32.TerminateJobObject.restype = wintypes.BOOL
k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_uint32, ctypes.c_void_p,
                                          wintypes.DWORD, ctypes.c_void_p]
k32.QueryInformationJobObject.restype = wintypes.BOOL
k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
k32.GetExitCodeProcess.restype = wintypes.BOOL
k32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
k32.SetHandleInformation.restype = wintypes.BOOL
k32.GetStdHandle.argtypes = [wintypes.DWORD]
k32.GetStdHandle.restype = wintypes.HANDLE
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.CloseHandle.restype = wintypes.BOOL
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

def clear_inherit(handle):
    if not handle or handle == INVALID_HANDLE_VALUE:
        return
    if not k32.SetHandleInformation(handle, 1, 0):
        raise OSError('SetHandleInformation(clear) failed: %d' % ctypes.get_last_error())

def require_inherit(handle):
    if not handle or handle == INVALID_HANDLE_VALUE:
        raise OSError('invalid_handle_for_inheritance')
    if not k32.SetHandleInformation(handle, 1, 1):
        raise OSError('SetHandleInformation(set) failed: %d' % ctypes.get_last_error())

def emit(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()

def close_once(handles, key):
    handle = handles.get(key)
    if not handle:
        return
    handles[key] = None
    if not k32.CloseHandle(handle):
        raise OSError('CloseHandle failed: %d' % ctypes.get_last_error())

def job_pids(h_job):
    capacity = 64
    max_capacity = 65536
    slot_size = ctypes.sizeof(ctypes.c_size_t)
    offset = JOBOBJECT_BASIC_PROCESS_ID_LIST.ProcessIdList.offset
    while True:
        buf_size = offset + capacity * slot_size
        buf = ctypes.create_string_buffer(buf_size)
        info = ctypes.cast(buf, ctypes.POINTER(JOBOBJECT_BASIC_PROCESS_ID_LIST)).contents
        if not k32.QueryInformationJobObject(h_job, 3, buf, buf_size, None):
            err = ctypes.get_last_error()
            if err == 234 and capacity < max_capacity:
                capacity *= 2
                continue
            raise RuntimeError('QueryInformationJobObject failed: %d' % err)
        count = int(info.NumberOfProcessIdsInList)
        if info.NumberOfAssignedProcesses > count:
            if capacity >= max_capacity:
                raise RuntimeError('QueryInformationJobObject pid capacity exceeded')
            capacity *= 2
            continue
        if count == 0:
            return []
        pids = (ctypes.c_size_t * count).from_buffer(buf, offset)
        return [int(pids[i] & 0xFFFFFFFF) for i in range(count)]

def terminate_job(handles):
    h_job = handles['h_job']
    if not k32.TerminateJobObject(h_job, 1):
        err = ctypes.get_last_error()
        close_once(handles, 'h_process')
        close_once(handles, 'h_job')
        return {'terminated': False, 'error': 'TerminateJobObject failed: %d' % err}
    deadline = time.monotonic() + 5.0
    remaining = None
    error = None
    while True:
        try:
            remaining = job_pids(h_job)
        except RuntimeError as exc:
            error = str(exc)
            remaining = []
            break
        if not remaining:
            break
        if time.monotonic() >= deadline:
            error = 'job_pids still reported processes after deadline'
            break
        time.sleep(0.02)
    close_once(handles, 'h_process')
    close_once(handles, 'h_job')
    if error is not None or remaining:
        return {'terminated': False, 'error': error or 'job processes remained',
                'remaining_pids': remaining or []}
    return {'terminated': True, 'remaining_pids': []}

def main():
    log_path = sys.argv[1]
    command_args = sys.argv[2:]
    log_fd = os.open(log_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND)
    nul_fd = os.open(os.devnull, os.O_RDONLY)
    log_handle = msvcrt.get_osfhandle(log_fd)
    nul_handle = msvcrt.get_osfhandle(nul_fd)
    require_inherit(log_handle)
    require_inherit(nul_handle)
    handles = {'h_job': k32.CreateJobObjectW(None, None)}
    if not handles['h_job']:
        raise OSError('CreateJobObjectW failed: %d' % ctypes.get_last_error())
    clear_inherit(handles['h_job'])
    limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = 0x2000
    if not k32.SetInformationJobObject(handles['h_job'], 9, ctypes.byref(limits), ctypes.sizeof(limits)):
        raise OSError('SetInformationJobObject failed: %d' % ctypes.get_last_error())
    env_block = '\0'.join('%s=%s' % (k, v) for k, v in os.environ.items()) + '\0\0'
    env_buf = ctypes.create_unicode_buffer(env_block)
    cmd_buf = ctypes.create_unicode_buffer(subprocess.list2cmdline([sys.executable] + command_args))
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(si)
    si.dwFlags = 0x00000100
    si.hStdInput = nul_handle
    si.hStdOutput = log_handle
    si.hStdError = log_handle
    base_flags = 0x00000004 | 0x00000400 | 0x08000000
    for std_id in (-10, -11, -12):
        clear_inherit(k32.GetStdHandle(std_id))
    for fd in (0, 1, 2):
        try:
            os.set_inheritable(fd, False)
        except OSError:
            pass
    leader_pid = None
    for flags in (base_flags, base_flags | 0x01000000):
        candidate = PROCESS_INFORMATION()
        ok = k32.CreateProcessW(None, cmd_buf, None, None, True, flags,
                                ctypes.cast(env_buf, ctypes.c_void_p),
                                None, ctypes.byref(si), ctypes.byref(candidate))
        if not ok:
            raise OSError('CreateProcessW failed: %d' % ctypes.get_last_error())
        if k32.AssignProcessToJobObject(handles['h_job'], candidate.hProcess):
            handles['h_process'] = candidate.hProcess
            handles['h_thread'] = candidate.hThread
            leader_pid = candidate.dwProcessId
            break
        k32.TerminateProcess(candidate.hProcess, 1)
        k32.CloseHandle(candidate.hProcess)
        k32.CloseHandle(candidate.hThread)
    if leader_pid is None:
        raise OSError('AssignProcessToJobObject failed')
    k32.ResumeThread(handles['h_thread'])
    close_once(handles, 'h_thread')
    os.close(log_fd)
    os.close(nul_fd)
    emit({'event': 'ready', 'leader_pid': leader_pid})
    while True:
        raw = sys.stdin.readline()
        if not raw:
            break
        cmd = raw.strip()
        if cmd == 'PIDS':
            pids = job_pids(handles['h_job'])
            code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(handles['h_process'], ctypes.byref(code)):
                raise RuntimeError('GetExitCodeProcess failed: %d' % ctypes.get_last_error())
            alive = code.value == 259
            emit({'pids': pids, 'leader_alive': alive,
                  'leader_exit_code': None if alive else int(code.value)})
        elif cmd == 'TERMINATE':
            emit(terminate_job(handles))
            break
    close_once(handles, 'h_process')
    close_once(handles, 'h_job')

main()
`;

const ORPHAN_LEADER_PY = [
  'import os, subprocess, sys',
  'g = subprocess.Popen([sys.executable, "-B", "-c", "import time; time.sleep(60)"])',
  'sys.stdout.write(str(g.pid) + "\\n")',
  'sys.stdout.flush()',
  'os._exit(0)',
].join('\n');

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function isRecord(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(probe, timeoutMs = 5000, label = 'live_e2e_wait_timeout') {
  const start = Date.now();
  while (Date.now() - start <= timeoutMs) {
    const value = probe();
    if (value !== undefined) return value;
    await sleep(10);
  }
  throw new Error(label);
}

async function waitUntil(condition, timeoutMs = 5000, label = 'live_e2e_wait_timeout') {
  await waitFor(() => (condition() ? true : undefined), timeoutMs, label);
}

async function disposeCleanups(cleanups) {
  const errors = [];
  for (const fn of cleanups.splice(0).reverse()) {
    try {
      await fn();
    } catch (err) {
      errors.push(err);
    }
  }
  return errors;
}

async function runWithManagedCleanup(runFn, cleanupTasks) {
  let hasPrimaryError = false;
  let primaryError;
  let payload = null;
  try {
    payload = await runFn();
  } catch (err) {
    hasPrimaryError = true;
    primaryError = err;
  }
  const cleanupErrors = await disposeCleanups(cleanupTasks);
  if (hasPrimaryError) {
    appendCleanupErrors(primaryError, cleanupErrors);
    throw primaryError;
  }
  if (cleanupErrors.length > 0) {
    throw new AggregateError(cleanupErrors, `Teardown failed with ${cleanupErrors.length} error(s)`);
  }
  return payload;
}

function canAttachProperties(value) {
  return value !== null && (typeof value === 'object' || typeof value === 'function');
}

function safeSetErrorProperty(err, key, value) {
  try {
    if (canAttachProperties(err)) err[key] = value;
  } catch {
    // Non-extensible / frozen errors must never mask the primary error.
  }
}

function appendCleanupErrors(target, errors) {
  if (!canAttachProperties(target) || !Array.isArray(errors)) return target;
  try {
    const safe = errors.filter((e) => e !== target);
    if (safe.length === 0) return target;
    if (!Array.isArray(target.cleanupErrors)) target.cleanupErrors = [];
    target.cleanupErrors.push(...safe);
  } catch {
    // Non-extensible / frozen errors must never mask the primary error.
  }
  return target;
}

function assertNoSelfCleanupError(err) {
  if (!canAttachProperties(err) || !Array.isArray(err.cleanupErrors)) return;
  assert(!err.cleanupErrors.includes(err), 'error_contains_itself_in_cleanupErrors');
  for (const item of err.cleanupErrors) assertNoSelfCleanupError(item);
}

function createSanitizedChildEnv(overrides = {}, options = {}) {
  const sourceEnv = options.env ?? process.env;
  const gitTemplateDir = options.gitTemplateDir;
  assert(typeof gitTemplateDir === 'string' && gitTemplateDir.length > 0, 'git_template_dir_required');
  fs.mkdirSync(gitTemplateDir, { recursive: true });
  assert(fs.readdirSync(gitTemplateDir).length === 0, 'git_template_dir_not_empty');
  const env = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (/^git_/i.test(key)) continue;
    if (key.startsWith('FEISHU_') || key.startsWith('WECOM_')) continue;
    env[key] = value;
  }
  for (const key of Object.keys(overrides)) {
    if (/^git_/i.test(key) && !CONTROLLED_GIT_ENV_KEYS.has(key)) {
      throw new Error(`unsanitized_git_override:${key}`);
    }
  }
  return {
    ...env,
    ...overrides,
    GIT_TEMPLATE_DIR: gitTemplateDir,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
  };
}

async function removeTempDirWithRetry(dir) {
  const deadline = Date.now() + 3000;
  while (true) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      return;
    } catch (err) {
      if (!['EPERM', 'EBUSY'].includes(err?.code) || Date.now() >= deadline) throw err;
      await sleep(50);
    }
  }
}

function createTempDir(cleanups, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  cleanups.push(() => removeTempDirWithRetry(dir));
  return dir;
}

function createRecordingFetch() {
  const calls = [];
  const fetchFn = async (input, init) => {
    const url = typeof input === 'string' ? new URL(input) : new URL(input.url);
    const rawMethod = init?.method ?? (typeof input === 'object' ? input?.method : undefined);
    const method = String(rawMethod ?? 'GET').toUpperCase();
    const response = await globalThis.fetch(input, init);
    calls.push({ method, pathname: url.pathname, search: url.search, status: response.status });
    return response;
  };
  return { fetchFn, calls };
}

/** Fail-closed native feed gate: HTTP 200 native feed, zero fallbacks, strict host provenance. */
function verifyNativeFeedResult(recordedCalls, decryptedBody, opts) {
  try {
    const expectedHostId = String(opts?.expectedHostId ?? '').trim();
    const pairedHostId = String(opts?.pairedHostId ?? '').trim();
    const expectedProjectId = String(opts?.expectedProjectId ?? '').trim();
    const calls = Array.isArray(recordedCalls) ? recordedCalls : [];
    let nativeFeed200Count = 0;
    let nativeFeed404Count = 0;
    let fallbackRequests = 0;
    let supplementaryInboxRequests = 0;
    let allowance = 0;
    let expectedInboxProject = '';
    for (const call of calls) {
      const method = String(call?.method ?? '').toUpperCase();
      if (call?.pathname === '/api/v1/turns' || call?.pathname === '/api/v1/projects') {
        fallbackRequests += 1;
      } else if (call?.pathname === '/api/v1/mobile/feed') {
        if (call.status === 404) {
          nativeFeed404Count += 1;
          allowance = 0;
        } else if (method === 'GET' && call.status === 200) {
          const callProject = new URLSearchParams(call.search ?? '').get('project') ?? '';
          if (!expectedProjectId || callProject === expectedProjectId) {
            nativeFeed200Count += 1;
            allowance = 1;
            expectedInboxProject = expectedProjectId || callProject;
          }
        }
      } else if (call?.pathname === '/api/v1/inbox') {
        const callProject = new URLSearchParams(call.search ?? '').get('project') ?? '';
        const matchesScope = expectedInboxProject
          ? callProject === expectedInboxProject
          : callProject === '';
        if (allowance > 0 && method === 'GET' && call.status === 200 && matchesScope) {
          allowance -= 1;
          supplementaryInboxRequests += 1;
        } else {
          fallbackRequests += 1;
        }
      }
    }
    const nativeFeedHttp200 = nativeFeed200Count > 0;
    const feed = isRecord(decryptedBody) ? decryptedBody : {};
    const schemaOk = feed.schema === MOBILE_FEED_SCHEMA;
    const projectOk = !!expectedProjectId && feed.project_id === expectedProjectId;
    const hostOk = !!expectedHostId && feed.host_id === expectedHostId && pairedHostId === expectedHostId;
    const ok = nativeFeedHttp200
      && nativeFeed404Count === 0
      && fallbackRequests === 0
      && schemaOk
      && projectOk
      && hostOk;
    return {
      ok,
      native_feed_http_200: nativeFeedHttp200,
      fallback_requests: fallbackRequests,
      supplementary_inbox_requests: supplementaryInboxRequests,
      schema_ok: schemaOk,
      project_ok: projectOk,
      host_provenance_ok: hostOk,
      reason: ok ? 'ok' : 'native_feed_verification_failed',
    };
  } catch (err) {
    return { ok: false, reason: String(err?.message ?? err) };
  }
}

function runNativeFeedControl(validFeed, expectedHostId, expectedProjectId, calls) {
  return verifyNativeFeedResult(calls, validFeed, {
    expectedHostId,
    pairedHostId: expectedHostId,
    expectedProjectId,
  });
}

function runDeterministicNegativeControls(expectedHostId, expectedProjectId) {
  const validFeed = {
    schema: MOBILE_FEED_SCHEMA,
    host_id: expectedHostId,
    project_id: expectedProjectId,
    dispatch_state: 'awaiting_owner',
    inbox_revision: 1,
    pending_approvals: [],
    active_tasks: [],
    latest_cursor: '',
  };
  const query = `?project=${encodeURIComponent(expectedProjectId)}`;
  const feedOk = { method: 'GET', pathname: '/api/v1/mobile/feed', search: query, status: 200 };
  const feed404 = { method: 'GET', pathname: '/api/v1/mobile/feed', search: query, status: 404 };
  const inboxOk = { method: 'GET', pathname: '/api/v1/inbox', search: query, status: 200 };
  const turnsOk = { method: 'GET', pathname: '/api/v1/turns', search: `${query}&limit=20`, status: 200 };
  const check = (calls) => runNativeFeedControl(validFeed, expectedHostId, expectedProjectId, calls);
  const fallbackCheck = check([feed404, inboxOk, turnsOk]);
  assert(fallbackCheck.ok === false, 'negative_control_404_fallback_failed_open');
  const mismatchedFeed = { ...validFeed, host_id: `${expectedHostId}-mismatch` };
  const hostCheck = verifyNativeFeedResult([feedOk], mismatchedFeed, {
    expectedHostId, pairedHostId: expectedHostId, expectedProjectId,
  });
  assert(hostCheck.ok === false, 'negative_control_mismatched_host_failed_open');
  const supplementaryWithTurns = check([feedOk, inboxOk, turnsOk]);
  assert(
    supplementaryWithTurns.ok === false && supplementaryWithTurns.fallback_requests > 0,
    'negative_control_supplementary_inbox_plus_turns_failed_open',
  );
  const inboxBeforeFeed = check([inboxOk, feedOk]);
  assert(
    inboxBeforeFeed.ok === false && inboxBeforeFeed.fallback_requests > 0,
    'negative_control_inbox_before_native_feed_failed_open',
  );
  const duplicateInbox = check([feedOk, inboxOk, inboxOk, feedOk]);
  assert(
    duplicateInbox.ok === false && duplicateInbox.fallback_requests === 1,
    'negative_control_duplicate_inbox_failed_open',
  );
  const mismatchedInbox = check([feedOk, { ...inboxOk, search: '?project=other' }]);
  assert(
    mismatchedInbox.ok === false && mismatchedInbox.fallback_requests === 1,
    'negative_control_mismatched_inbox_project_failed_open',
  );
  const nonGetInbox = check([feedOk, { ...inboxOk, method: 'POST' }]);
  assert(
    nonGetInbox.ok === false && nonGetInbox.fallback_requests === 1,
    'negative_control_non_get_inbox_failed_open',
  );
  const non200Inbox = check([feedOk, { ...inboxOk, status: 500 }]);
  assert(
    non200Inbox.ok === false && non200Inbox.fallback_requests === 1,
    'negative_control_non_200_inbox_failed_open',
  );
  const mixedNative = check([feedOk, feed404]);
  assert(mixedNative.ok === false, 'negative_control_mixed_native_200_404_failed_open');
  const positive = check([feedOk, inboxOk]);
  assert(
    positive.ok === true
      && positive.fallback_requests === 0
      && positive.supplementary_inbox_requests === 1,
    'positive_control_native_feed_with_scoped_inbox_failed',
  );
  return true;
}

async function readMockBody(req) {
  if (req.method !== 'POST') return {};
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf-8')) ?? {};
  } catch {
    return {};
  }
}

function buildMockFeed(config, state) {
  return {
    schema: MOBILE_FEED_SCHEMA,
    host_id: config.hostId,
    project_id: config.projectId,
    dispatch_state: 'awaiting_owner',
    inbox_revision: state.inboxRevision,
    pending_approvals: state.resolved ? [] : [{
      id: config.approvalId,
      kind: 'help_request',
      title: 'Live approval',
      summary: '请确认本次操作',
      status: 'open',
      expected_revision: state.inboxRevision,
    }],
    active_tasks: [],
    latest_cursor: `ep-live:${state.inboxRevision}`,
  };
}

function resolveMockIntent(body, state, config) {
  const expectedRevision = body.expected_revision;
  const hasIdempotencyKey = typeof body.idempotency_key === 'string' && body.idempotency_key.length > 0;
  if (config.casConflict && !state.conflictDelivered && expectedRevision === 1) {
    state.conflictDelivered = true;
    state.inboxRevision = 2;
    return { status: 409, payload: { error: 'revision_conflict' } };
  }
  if (hasIdempotencyKey && expectedRevision === state.inboxRevision
    && (!config.casConflict || expectedRevision === 2)) {
    state.resolved = true;
    state.inboxRevision += 1;
    return { status: 200, payload: { ok: true } };
  }
  return { status: 409, payload: { error: 'revision_conflict' } };
}

function handleMockCoreRequest(req, res, state, config) {
  void (async () => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const query = Object.fromEntries(url.searchParams.entries());
    const body = await readMockBody(req);
    if (req.method === 'GET' && url.pathname === '/api/v1/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        'X-Coop-Event-Cursor': 'ep-live:1',
      });
      res.flushHeaders();
      state.sseStreams.add(res);
      res.on('close', () => state.sseStreams.delete(res));
      return;
    }
    let status = 200;
    let payload = { ok: true };
    if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
      payload = buildMockFeed(config, state);
    } else if (req.method === 'GET' && url.pathname === '/api/v1/inbox') {
      payload = {
        project_id: config.projectId,
        inbox_revision: state.inboxRevision,
        help_requests: [],
      };
    } else if (req.method === 'POST' && url.pathname === '/api/v1/intents') {
      const outcome = resolveMockIntent(body, state, config);
      status = outcome.status;
      payload = outcome.payload;
    } else if (req.method === 'POST' && url.pathname === '/api/v1/voice/transcribe') {
      payload = { transcript: '部署已确认' };
    } else if (req.method === 'POST' && url.pathname === '/api/v1/voice/intake') {
      payload = { ok: true };
    } else {
      status = 404;
      payload = { error: 'not_found' };
    }
    state.calls.push({
      method: req.method ?? 'GET',
      path: url.pathname,
      query,
      authorization: String(req.headers.authorization ?? ''),
      body,
      status,
    });
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(payload));
  })().catch(() => {
    if (!res.headersSent) res.writeHead(500).end('{}');
    else res.end();
  });
}

async function startMockCore(config) {
  const state = {
    calls: [],
    sseStreams: new Set(),
    inboxRevision: 1,
    conflictDelivered: false,
    resolved: false,
  };
  const server = http.createServer((req, res) => handleMockCoreRequest(req, res, state, config));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    calls: state.calls,
    sseConnections: () => state.sseStreams.size,
    pushSse(frame) {
      for (const res of state.sseStreams) res.write(frame);
    },
    close: () => new Promise((resolve) => {
      for (const res of state.sseStreams) res.end();
      state.sseStreams.clear();
      server.close(resolve);
      server.closeAllConnections?.();
    }),
  };
}

function createE2eeClientState() {
  return {
    sentSeqs: [],
    receivedSeqs: [],
    controls: [],
    decryptErrors: [],
    responses: new Map(),
    responseWaiters: new Map(),
    controlWaiters: [],
    closeInfo: undefined,
    closeWaiters: [],
  };
}

function handleClientMessage(state, session, data) {
  let parsed;
  try {
    parsed = JSON.parse(data.toString('utf-8'));
  } catch {
    return;
  }
  if (!isValidE2eeWireFrame(parsed)) {
    const control = parsed;
    state.controls.push(control);
    for (let i = state.controlWaiters.length - 1; i >= 0; i -= 1) {
      const waiter = state.controlWaiters[i];
      if (waiter.pred(control)) {
        state.controlWaiters.splice(i, 1);
        waiter.resolve(control);
      }
    }
    return;
  }
  void session.open(parsed).then((env) => {
    state.receivedSeqs.push(parsed.seq);
    if (env.kind === 'res') {
      const waiter = state.responseWaiters.get(env.req_id);
      if (waiter) {
        state.responseWaiters.delete(env.req_id);
        waiter(env);
      } else {
        state.responses.set(env.req_id, env);
      }
    }
  }).catch((err) => { state.decryptErrors.push(err); });
}

function buildE2eeClient(ws, session, state, profile) {
  return {
    ws,
    session,
    profile,
    get sentSeqs() { return state.sentSeqs; },
    get receivedSeqs() { return state.receivedSeqs; },
    get controls() { return state.controls; },
    get decryptErrors() { return state.decryptErrors; },
    async sendRpc(rpc) {
      const sealed = await session.seal(rpc);
      state.sentSeqs.push(sealed.seq);
      ws.send(JSON.stringify(sealed));
    },
    waitResponse(reqId, timeoutMs = 5000) {
      const cached = state.responses.get(reqId);
      if (cached) {
        state.responses.delete(reqId);
        return Promise.resolve(cached);
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          state.responseWaiters.delete(reqId);
          reject(new Error(`e2ee_response_timeout:${reqId}`));
        }, timeoutMs);
        state.responseWaiters.set(reqId, (res) => {
          clearTimeout(timer);
          resolve(res);
        });
      });
    },
    waitControl(pred, timeoutMs = 5000) {
      const found = state.controls.find(pred);
      if (found) return Promise.resolve(found);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('control_frame_timeout')), timeoutMs);
        state.controlWaiters.push({ pred, resolve: (c) => { clearTimeout(timer); resolve(c); } });
      });
    },
    waitClose(timeoutMs = 5000) {
      if (state.closeInfo) return Promise.resolve(state.closeInfo);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('ws_close_timeout')), timeoutMs);
        state.closeWaiters.push((info) => { clearTimeout(timer); resolve(info); });
      });
    },
  };
}

async function connectE2eeClient(cleanups, opts) {
  const { bundle, clientKeys } = opts;
  const session = await deriveE2eeSession({
    hostId: bundle.host_id,
    channelId: bundle.device_id,
    role: 'client',
    localPrivateKeyPkcs8: clientKeys.privateKeyPkcs8,
    peerPublicKey: bundle.host_pubkey,
    keyEpoch: bundle.key_epoch,
    initialSendSeq: opts.initialSendSeq,
    initialLastRecvSeq: opts.initialLastRecvSeq,
  });
  const url = new URL(bundle.relay_ws_url);
  url.searchParams.set('role', 'client');
  url.searchParams.set('host_id', bundle.host_id);
  url.searchParams.set('device_id', bundle.device_id);
  url.searchParams.set('ticket', bundle.relay_ticket);
  const ws = new WebSocket(url.toString());
  ws.on('error', () => {});
  cleanups.push(() => { if (ws.readyState !== WebSocket.CLOSED) ws.terminate(); });
  const state = createE2eeClientState();
  ws.on('message', (data) => handleClientMessage(state, session, data));
  ws.on('close', (code, reason) => {
    const info = { code, reason: reason.toString('utf-8') };
    state.closeInfo = info;
    for (const waiter of state.closeWaiters.splice(0)) waiter(info);
  });
  const client = buildE2eeClient(ws, session, state, { hostId: bundle.host_id });
  await client.waitControl((c) => c.type === 'welcome');
  return client;
}

function feedRpc(reqId, query) {
  return { schema: RPC_SCHEMA, kind: 'req', req_id: reqId, method: 'GET', path: '/api/v1/mobile/feed', query };
}

function intentRpc(reqId, expectedRevision, idempotencyKey) {
  return {
    schema: RPC_SCHEMA,
    kind: 'req',
    req_id: reqId,
    method: 'POST',
    path: '/api/v1/intents',
    body: {
      intent_type: 'resolve_help_request',
      idempotency_key: idempotencyKey,
      expected_revision: expectedRevision,
      payload: { help_id: APPROVAL_ID, decision: 'approve', note: 'live-e2e' },
    },
  };
}

function voiceTranscribeRpc(reqId) {
  return {
    schema: RPC_SCHEMA,
    kind: 'req',
    req_id: reqId,
    method: 'POST',
    path: '/api/v1/voice/transcribe',
    body: {
      audio_b64: Buffer.from([1, 2, 3, 4, 5, 6]).toString('base64'),
      filename: 'clip.webm',
      locale: 'zh-CN',
    },
  };
}

function voiceIntakeRpc(reqId, transcript, projectId) {
  return {
    schema: RPC_SCHEMA,
    kind: 'req',
    req_id: reqId,
    method: 'POST',
    path: '/api/v1/voice/intake',
    body: {
      project_id: projectId,
      raw_transcript: transcript,
      source: 'local_stt',
      locale: 'zh-CN',
      submit_as_help_request: true,
      dispatch_turn: true,
      mode: 'ask',
    },
  };
}

async function rpcRoundTrip(client, rpc, timeoutMs = 5000) {
  const response = client.waitResponse(rpc.req_id, timeoutMs);
  await client.sendRpc(rpc);
  return response;
}

async function pairViaCli(opts) {
  const args = [
    'pair',
    '--device-id', opts.deviceId,
    '--client-pubkey', opts.clientPublicKey,
    '--role', opts.role ?? 'owner',
    '--device-token', opts.deviceToken ?? DEVICE_TOKEN,
    '--relay-ws-url', opts.relayWsUrl,
    '--pwa-base-url', PWA_BASE_URL,
    '--state-dir', opts.stateDir,
    '--host-id', opts.hostId,
  ];
  if (Array.isArray(opts.allowedProjects) && opts.allowedProjects.length > 0) {
    args.push('--allowed-projects', opts.allowedProjects.join(','));
  }
  const res = await runBridgeCliCommand(args, { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
  assert(res.exitCode === 0, `bridge_pair_failed:${res.stderr}`);
  const out = JSON.parse(res.stdout);
  assert(out.ok === true && out.host_id === opts.hostId, 'bridge_pair_output_mismatch');
  const parsed = parsePairingInput(out.pairing_fragment);
  assert(parsed.ok, `pairing_fragment_invalid:${parsed.error}`);
  return { pairingFragment: out.pairing_fragment, bundle: parsed.bundle };
}

async function pairAndStartBridge(opts) {
  const clientKeys = await generateX25519KeyPair();
  const paired = await pairViaCli({
    relayWsUrl: opts.relayWsUrl,
    stateDir: opts.stateDir,
    hostId: opts.hostId,
    deviceId: opts.deviceId,
    clientPublicKey: clientKeys.publicKey,
  });
  const store = await HostBridgeStore.openExisting(opts.stateDir, opts.hostId);
  const bridge = new HostOutboundBridge({
    relayWsUrl: opts.relayWsUrl,
    relayHostSecret: HOST_SECRET,
    localSynodxUrl: opts.coreUrl,
    store,
    fetchFn: opts.fetchFn,
    pingIntervalMs: 60_000,
    enableSseSubscription: true,
  });
  opts.cleanups.push(() => bridge.stop());
  await bridge.start();
  return { bundle: paired.bundle, clientKeys, store };
}

async function runMockCoreCasVoiceFeed(client, core, recording) {
  const feed1 = await rpcRoundTrip(client, feedRpc('m-feed-1', { project: MOCK_PROJECT_ID }));
  assert(feed1.status === 200, 'mock_feed_1_not_200');
  assert(feed1.body?.schema === MOBILE_FEED_SCHEMA, 'mock_feed_1_schema_mismatch');
  assert(feed1.body?.host_id === MOCK_HOST_ID, 'mock_feed_1_host_mismatch');
  assert(feed1.body?.project_id === MOCK_PROJECT_ID, 'mock_feed_1_project_mismatch');
  assert(feed1.body?.inbox_revision === 1, 'mock_feed_1_revision_mismatch');
  const gate = verifyNativeFeedResult(recording.calls, feed1.body, {
    expectedHostId: MOCK_HOST_ID,
    pairedHostId: client.profile.hostId,
    expectedProjectId: MOCK_PROJECT_ID,
  });
  assert(gate.ok === true, `mock_native_feed_gate_failed:${JSON.stringify(gate)}`);
  const conflict = await rpcRoundTrip(client, intentRpc('m-intent-1', 1, 'idem-mock-1'));
  assert(conflict.status === 409, 'mock_intent_cas_conflict_missing');
  const feed2 = await rpcRoundTrip(client, feedRpc('m-feed-2', { project: MOCK_PROJECT_ID }));
  assert(feed2.status === 200 && feed2.body?.inbox_revision === 2, 'mock_feed_2_revision_mismatch');
  const accepted = await rpcRoundTrip(client, intentRpc('m-intent-2', 2, 'idem-mock-1'));
  assert(accepted.status === 200, 'mock_intent_retry_not_200');
  assert(JSON.stringify(core.calls.filter((c) => c.path === '/api/v1/intents').map((c) => c.status))
    === '[409,200]', 'mock_intent_status_sequence_mismatch');
  assert(core.calls.every((c) => c.authorization === `Bearer ${DEVICE_TOKEN}`), 'mock_auth_header_mismatch');
  const transcriptRes = await rpcRoundTrip(client, voiceTranscribeRpc('m-voice-1'));
  assert(transcriptRes.status === 200 && transcriptRes.body?.transcript === '部署已确认', 'mock_voice_transcribe_failed');
  const intakeRes = await rpcRoundTrip(client, voiceIntakeRpc('m-voice-2', transcriptRes.body.transcript, MOCK_PROJECT_ID));
  assert(intakeRes.status === 200 && intakeRes.body?.ok === true, 'mock_voice_intake_failed');
  assert(client.decryptErrors.length === 0, 'mock_e2ee_decrypt_errors');
  return {
    feed_status: feed1.status,
    cas_status_sequence: [conflict.status, accepted.status],
    voice_transcribe_ok: true,
    voice_intake_ok: true,
    native_feed_http_200: gate.native_feed_http_200,
    fallback_requests: gate.fallback_requests,
  };
}

async function runMockCoreDrainReconnect(opts) {
  const drained = opts.client1.waitClose();
  await opts.relay1.close({ drainTimeoutMs: 150 });
  const closeInfo = await drained;
  assert(closeInfo.code === 1001 && closeInfo.reason === 'relay_shutting_down', 'mock_drain_close_mismatch');
  const relay2 = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
  const bound2 = await relay2.listen(opts.bound1.port, '127.0.0.1');
  assert(bound2.port === opts.bound1.port, 'mock_reconnect_port_mismatch');
  opts.cleanups.push(() => relay2.close({ drainTimeoutMs: 50 }));
  await waitUntil(() => relay2.stats().onlineHosts === 1, 5000, 'mock_bridge_auto_reconnect_timeout');
  const client2 = await connectE2eeClient(opts.cleanups, {
    bundle: opts.bundle,
    clientKeys: opts.clientKeys,
    initialSendSeq: opts.client1.session.currentSendSeq,
    initialLastRecvSeq: opts.client1.session.currentLastRecvSeq,
  });
  const feed = await rpcRoundTrip(client2, feedRpc('m-reconnect-feed', { project: MOCK_PROJECT_ID }));
  assert(feed.status === 200, 'mock_reconnect_feed_not_200');
  assert(client2.decryptErrors.length === 0, 'mock_reconnect_decrypt_errors');
  return {
    client: client2,
    assertions: {
      drain_code: closeInfo.code,
      reconnect_feed_status: feed.status,
      buffered_bytes_gt_zero: relay2.metrics().buffered_bytes > 0,
    },
  };
}

async function runMockCoreRevoke(opts) {
  const revokeRes = await runBridgeCliCommand([
    'revoke', '--device-id', opts.bundle.device_id,
    '--state-dir', opts.stateDir, '--host-id', opts.hostId,
  ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
  assert(revokeRes.exitCode === 0, `mock_revoke_failed:${revokeRes.stderr}`);
  await waitUntil(() => opts.core.sseConnections() >= 1, 5000, 'mock_sse_connection_timeout');
  const revokeFrame = opts.client.waitControl(
    (c) => c.type === 'revoke_channel' && c.channel_id === opts.bundle.device_id,
  );
  const revokedClose = opts.client.waitClose();
  opts.core.pushSse(
    `id: ep-live:9\nevent: delta\ndata: ${JSON.stringify({
      event_type: 'device_revoked',
      state_revision: '9',
      payload: { device_id: opts.bundle.device_id },
    })}\n\n`,
  );
  const frame = await revokeFrame;
  assert(frame.host_id === opts.hostId, 'mock_revoke_frame_host_mismatch');
  const closeInfo = await revokedClose;
  assert(closeInfo.code === 4003 && closeInfo.reason === 'channel_revoked', 'mock_revoke_close_mismatch');
  return { revoke_code: closeInfo.code, revoke_reason: closeInfo.reason };
}

async function runMockCoreMode() {
  const cleanups = [];
  const passedResult = await runWithManagedCleanup(async () => {
    await runNegativeSelfChecks({ cleanups });
    const stateDir = createTempDir(cleanups, 'synodx-live-mock-');
    const core = await startMockCore({
      hostId: MOCK_HOST_ID, projectId: MOCK_PROJECT_ID, approvalId: APPROVAL_ID, casConflict: true,
    });
    cleanups.push(() => core.close());
    const relay1 = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
    const bound1 = await relay1.listen(0, '127.0.0.1');
    cleanups.push(() => relay1.close({ drainTimeoutMs: 50 }));
    const recording = createRecordingFetch();
    const paired = await pairAndStartBridge({
      cleanups, stateDir, relayWsUrl: bound1.wsUrl, coreUrl: core.url,
      hostId: MOCK_HOST_ID, deviceId: 'mob-live-e2e', fetchFn: recording.fetchFn,
    });
    const client1 = await connectE2eeClient(cleanups, { bundle: paired.bundle, clientKeys: paired.clientKeys });
    const assertions = await runMockCoreCasVoiceFeed(client1, core, recording);
    const drain = await runMockCoreDrainReconnect({
      cleanups, client1, bundle: paired.bundle, clientKeys: paired.clientKeys,
      bound1, coreUrl: core.url, relay1, stateDir, hostId: MOCK_HOST_ID, fetchFn: recording.fetchFn,
    });
    const revoke = await runMockCoreRevoke({
      cleanups, core, client: drain.client, bundle: paired.bundle, stateDir, hostId: MOCK_HOST_ID,
    });
    const s7Rbac = await runMockCoreS7RbacSuite(cleanups);
    const negativeControlsPassed = runDeterministicNegativeControls(MOCK_HOST_ID, MOCK_PROJECT_ID);
    return {
      status: 'passed',
      mode: 'mock_core',
      negative_controls_passed: negativeControlsPassed,
      assertions: { ...assertions, ...drain.assertions, ...revoke, s7_rbac: s7Rbac },
    };
  }, cleanups);
  console.log(JSON.stringify(passedResult, null, 2));
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (isRecord(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function assertDeepEqualJson(actual, expected, label) {
  const left = canonicalJson(actual);
  const right = canonicalJson(expected);
  assert(left === right, `${label}\nactual:   ${left}\nexpected: ${right}`);
}

function normalizeProjectsForCompare(body) {
  if (!isRecord(body)) return body;
  const copy = { ...body };
  delete copy.generated_at;
  return copy;
}

const S7_SAFE_BRIDGE_KEYS = new Set([
  'running', 'active_turn_id', 'processed_count', 'executors_configured',
  'connected', 'online', 'status', 'mode',
]);

function stripTurnsVolatileFields(body) {
  if (!isRecord(body)) return body;
  const copy = { ...body };
  delete copy.actor_id;
  delete copy.bridge;
  return copy;
}

function assertS7TurnsBridgeParity(actualBridge, expectedBridge) {
  assert(isRecord(actualBridge) && Object.keys(actualBridge).length > 0,
    's7_viewer_turns_bridge_metadata_empty');
  assert(isRecord(expectedBridge), 's7_expected_turns_bridge_not_object');
  for (const [key, val] of Object.entries(actualBridge)) {
    assert(S7_SAFE_BRIDGE_KEYS.has(key), `s7_viewer_turns_bridge_unexpected_key:${key}`);
    if (key === 'processed_count') {
      assert(typeof val === 'number' && Number.isSafeInteger(val) && val >= 0,
        's7_viewer_turns_bridge_processed_count_invalid');
      if (typeof expectedBridge.processed_count === 'number') {
        assert(val >= expectedBridge.processed_count, 's7_viewer_turns_bridge_processed_count_regressed');
      }
    } else {
      assertDeepEqualJson(val, expectedBridge[key], `s7_viewer_turns_bridge_field_mismatch:${key}`);
    }
  }
  for (const key of S7_SAFE_BRIDGE_KEYS) {
    if (key in expectedBridge && (expectedBridge[key] === null || typeof expectedBridge[key] !== 'object')) {
      assert(key in actualBridge, `s7_viewer_turns_bridge_missing_safe_key:${key}`);
    }
  }
}

function assertNoSecretsInJson(payload, secrets, label) {
  const text = JSON.stringify(payload);
  for (const secret of secrets) {
    assert(!text.includes(secret), `${label}_leaked_secret:${secret}`);
  }
}

const S7_MOCK_SECRETS = [
  'S7-MOCK-SECRET-HELP-TITLE',
  'S7-MOCK-SECRET-HELP-QUESTION',
  'S7-MOCK-SECRET-TURN-PROMPT',
  'S7-MOCK-SECRET-DIGEST',
  '/secret/s7/alpha',
  '/secret/s7/bridge-cwd',
  's7-owner-core-actor-77',
];

function buildS7MockPayloads(hostId, projectId, state) {
  const projects = [
    {
      project_id: 'proj-s7-a', display_name: 'S7 Alpha', mode: 'active', healthy: true,
      is_primary: true, target_root: '/secret/s7/alpha', config_path: '/secret/s7/alpha/synodx.json',
    },
    {
      project_id: 'proj-s7-b', display_name: 'S7 Beta', mode: 'observe', healthy: true,
      is_primary: false, target_root: '/secret/s7/beta', config_path: '/secret/s7/beta/synodx.json',
    },
  ];
  const turnRow = {
    turn_id: 'turn-s7-1', project_id: projectId, session_id: 'sess-s7-1', status: 'running',
    mode: 'ask', created_at: 1760001000, started_at: 1760001001, finished_at: null,
    updated_at: 1760001002, approval_required: false, cancel_requested: false,
    paused_deferred: false, duration_ms: 15, exit_code: null,
    prompt: 'S7-MOCK-SECRET-TURN-PROMPT', output: 'S7-MOCK-SECRET-TURN-PROMPT',
    cwd: '/secret/s7/bridge-cwd', created_actor_id: 's7-owner-core-actor-77',
  };
  return {
    projects: {
      ok: true, schema: 'synodx-projects-list/2', revision: 3, generated_at: '2026-12-28T00:00:00Z',
      project_scope: { mode: 'all', project_ids: projects.map((p) => p.project_id), restricted: false },
      viewer_redacted: false,
      data: { projects, total: projects.length, active_project_id: 'proj-s7-a' },
      empty_state: null,
    },
    feed: {
      schema: MOBILE_FEED_SCHEMA, host_id: hostId, project_id: projectId, dispatch_state: 'awaiting_owner',
      inbox_revision: 5, latest_cursor: 'ep-s7:5',
      pending_approvals: [
        {
          id: 'help:s7-1', kind: 'help_request', title: 'S7-MOCK-SECRET-HELP-TITLE',
          summary: 'S7-MOCK-SECRET-HELP-QUESTION', status: 'open', expected_revision: 5, created_at: 1760001000,
        },
        {
          id: 'turn-s7-2', kind: 'turn_approval', title: 'S7-MOCK-SECRET-TURN-PROMPT',
          summary: 'S7-MOCK-SECRET-TURN-PROMPT', status: 'awaiting_approval',
          approval_digest: 'S7-MOCK-SECRET-DIGEST', created_at: 1760001010,
        },
      ],
      active_tasks: [{ id: 'turn-s7-1', title: 'S7-MOCK-SECRET-TURN-PROMPT', stage: 'ask', status: 'running' }],
    },
    turns: {
      turns: [turnRow],
      pending_approvals: [{ ...turnRow, turn_id: 'turn-s7-2', status: 'awaiting_approval', approval_required: true }],
      total_turns: 2, has_more: false, actor_id: 's7-owner-core-actor-77',
      actor_verifiable: true, has_unreadable_turns: false,
      key_lookup: { 'k-1': turnRow, 'k-none': null, 'k-unv': 'unverifiable' },
      key_lookup_truncated: false,
      bridge: {
        running: true, active_turn_id: 'turn-s7-1', processed_count: 5, executors_configured: true,
        cwd: '/secret/s7/bridge-cwd', pid: 43210, token: 'secret-bridge-tok',
      },
    },
    inbox: {
      ...(state.scopedInbox ? { project_id: projectId } : {}),
      dispatch_state: 'awaiting_owner', inbox_revision: 5,
      help_requests: [{
        help_id: 'help:s7-1', ...(state.scopedInbox ? { project_id: projectId } : {}),
        status: 'open', title: 'S7-MOCK-SECRET-HELP-TITLE',
        question: 'S7-MOCK-SECRET-HELP-QUESTION', created_at: 1760001000, updated_at: 1760001005,
      }],
    },
  };
}

function buildS7MockViewerOracles(hostId, projectId) {
  const safeTurn = {
    turn_id: 'turn-s7-1', project_id: projectId, session_id: 'sess-s7-1', status: 'running',
    mode: 'ask', created_at: 1760001000, started_at: 1760001001, finished_at: null,
    updated_at: 1760001002, approval_required: false, cancel_requested: false,
    paused_deferred: false, duration_ms: 15, exit_code: null, redacted: true,
  };
  return {
    feed: {
      schema: MOBILE_FEED_SCHEMA, host_id: hostId, project_id: projectId, dispatch_state: 'awaiting_owner',
      inbox_revision: 5, latest_cursor: 'ep-s7:5', viewer: true, redacted: true,
      pending_approvals: [
        {
          id: 'help:s7-1', kind: 'help_request', title: '待处理求助（访客只读摘要）',
          summary: '', status: 'open', expected_revision: 5, created_at: 1760001000,
        },
        {
          id: 'turn-s7-2', kind: 'turn_approval', title: '待审批回合（访客只读摘要）',
          summary: '', status: 'awaiting_approval', created_at: 1760001010,
        },
      ],
      active_tasks: [{ id: 'turn-s7-1', title: '进行中任务（访客只读摘要）', stage: 'ask', status: 'running' }],
    },
    projects: {
      ok: true, schema: 'synodx-projects-list/2', revision: 3,
      project_scope: { mode: 'all', project_ids: ['proj-s7-a', 'proj-s7-b'], restricted: false },
      viewer_redacted: true,
      data: {
        projects: [
          {
            project_id: 'proj-s7-a', display_name: 'S7 Alpha', mode: 'active',
            healthy: true, is_primary: true, target_root: null, config_path: null,
          },
          {
            project_id: 'proj-s7-b', display_name: 'S7 Beta', mode: 'observe',
            healthy: true, is_primary: false, target_root: null, config_path: null,
          },
        ],
        total: 2, active_project_id: 'proj-s7-a',
      },
      empty_state: null,
    },
    turns: {
      turns: [safeTurn],
      pending_approvals: [{ ...safeTurn, turn_id: 'turn-s7-2', status: 'awaiting_approval', approval_required: true }],
      total_turns: 2, has_more: false, actor_id: 's7-owner-core-actor-77',
      actor_verifiable: true, has_unreadable_turns: false,
      key_lookup: { 'k-1': safeTurn, 'k-none': null, 'k-unv': 'unverifiable' },
      key_lookup_truncated: false,
      bridge: { running: true, active_turn_id: 'turn-s7-1', processed_count: 5, executors_configured: true },
      viewer: true, redacted: true,
    },
  };
}

async function startS7MockCore(hostId) {
  const state = { feed404: false, scopedInbox: true };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const projectId = url.searchParams.get('project') || 'proj-s7-a';
    const data = buildS7MockPayloads(hostId, projectId, state);
    let status = 200;
    let payload = { ok: true };
    if (req.method === 'GET' && url.pathname === '/api/v1/projects') payload = data.projects;
    else if (req.method === 'GET' && url.pathname === '/api/v1/mobile/feed') {
      if (state.feed404) { status = 404; payload = { error: 'not_found' }; }
      else payload = data.feed;
    } else if (req.method === 'GET' && url.pathname === '/api/v1/turns') payload = data.turns;
    else if (req.method === 'GET' && url.pathname === '/api/v1/inbox') payload = data.inbox;
    else if (req.method === 'POST' && (url.pathname === '/api/v1/intents' || url.pathname === '/api/v1/turns')) {
      payload = { ok: true };
    } else { status = 404; payload = { error: 'not_found' }; }
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(payload));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    state,
    close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections?.(); }),
  };
}

const S7_VIEWER_INBOX_TOP_KEYS = new Set([
  'project_id',
  'dispatch_state',
  'inbox_revision',
  'help_requests',
  'viewer',
  'redacted',
]);

const S7_VIEWER_INBOX_ITEM_KEYS = new Set([
  'help_id',
  'project_id',
  'status',
  'title',
  'question',
  'created_at',
  'updated_at',
  'redacted',
]);

function assertS7ViewerInboxStrictSubset(body, secrets) {
  assert(body && typeof body === 'object' && !Array.isArray(body), 's7_viewer_inbox_not_object');
  const unexpectedTop = Object.keys(body).filter((k) => !S7_VIEWER_INBOX_TOP_KEYS.has(k));
  assert(unexpectedTop.length === 0, `s7_viewer_inbox_unexpected_top_keys:${unexpectedTop.join(',')}`);
  assert(body.viewer === true && body.redacted === true, 's7_viewer_inbox_flags_missing');
  assert(typeof body.inbox_revision === 'number', 's7_viewer_inbox_revision_missing');
  assert(Array.isArray(body.help_requests) && body.help_requests.length > 0, 's7_viewer_inbox_empty_help_requests');
  for (const h of body.help_requests) {
    assert(h && typeof h === 'object' && !Array.isArray(h), 's7_viewer_inbox_item_not_object');
    const unexpectedItem = Object.keys(h).filter((k) => !S7_VIEWER_INBOX_ITEM_KEYS.has(k));
    assert(unexpectedItem.length === 0, `s7_viewer_inbox_unexpected_item_keys:${unexpectedItem.join(',')}`);
    assert(typeof h.help_id === 'string' && h.help_id.length > 0, 's7_viewer_inbox_help_id_missing');
    assert(h.title === '待处理求助（访客只读摘要）', `s7_viewer_inbox_unexpected_title:${String(h.title)}`);
    assert(h.question === '' && h.redacted === true, 's7_viewer_inbox_not_redacted');
  }
  assertNoSecretsInJson(body, secrets, 's7_viewer_inbox_unrest');
}

function assertS7ViewerInboxNegativeFixtures() {
  const validFixture = {
    inbox_revision: 1,
    viewer: true,
    redacted: true,
    help_requests: [
      {
        help_id: 'help-1',
        status: 'open',
        title: '待处理求助（访客只读摘要）',
        question: '',
        redacted: true,
      },
    ],
  };
  assertS7ViewerInboxStrictSubset(validFixture, []);
  let rejectedTop = false;
  try {
    assertS7ViewerInboxStrictSubset({ ...validFixture, actor_id: 'owner-leak' }, []);
  } catch (err) {
    rejectedTop = String(err.message).includes('s7_viewer_inbox_unexpected_top_keys:actor_id');
  }
  assert(rejectedTop, 's7_viewer_inbox_top_allowlist_negative_failed');
  let rejectedItem = false;
  try {
    assertS7ViewerInboxStrictSubset({
      ...validFixture,
      help_requests: [{ ...validFixture.help_requests[0], raw_prompt: 'secret-leak' }],
    }, []);
  } catch (err) {
    rejectedItem = String(err.message).includes('s7_viewer_inbox_unexpected_item_keys:raw_prompt');
  }
  assert(rejectedItem, 's7_viewer_inbox_item_allowlist_negative_failed');
}

async function assertS7ViewerParity(opts) {
  const {
    clientUnrest, clientRest, allowedProject, coreViewerFeed,
    coreViewerProjects, coreOwnerTurns, coreViewerTurns, secrets,
  } = opts;
  assert(typeof coreOwnerTurns?.actor_id === 'string' && coreOwnerTurns.actor_id.length > 0,
    's7_upstream_owner_actor_id_must_be_non_null');
  const feedRes = await rpcRoundTrip(clientUnrest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-v-feed', method: 'GET',
    path: '/api/v1/mobile/feed', query: { project: allowedProject },
  }, 10000);
  assert(feedRes.status === 200, `s7_viewer_feed_not_200:${JSON.stringify(feedRes.body)}`);
  assert(feedRes.body?.viewer === true && feedRes.body?.redacted === true, 's7_viewer_feed_flags_missing');
  assert(Array.isArray(feedRes.body?.pending_approvals) && feedRes.body.pending_approvals.length > 0,
    's7_viewer_feed_empty_approvals');
  assertDeepEqualJson(feedRes.body, coreViewerFeed, 's7_viewer_feed_core_parity_mismatch');
  assertNoSecretsInJson(feedRes.body, secrets, 's7_viewer_feed');

  const projUnrest = await rpcRoundTrip(clientUnrest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-v-proj-u', method: 'GET', path: '/api/v1/projects',
  }, 10000);
  assert(projUnrest.status === 200, `s7_viewer_projects_unrest_not_200:${JSON.stringify(projUnrest.body)}`);
  assert(projUnrest.body?.viewer_redacted === true, 's7_viewer_projects_flag_missing');
  assertDeepEqualJson(
    normalizeProjectsForCompare(projUnrest.body),
    normalizeProjectsForCompare(coreViewerProjects),
    's7_viewer_projects_core_parity_mismatch',
  );
  assertNoSecretsInJson(projUnrest.body, secrets, 's7_viewer_projects_unrest');

  const projRest = await rpcRoundTrip(clientRest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-v-proj-r', method: 'GET', path: '/api/v1/projects',
  }, 10000);
  assert(projRest.status === 200, `s7_viewer_projects_rest_not_200:${JSON.stringify(projRest.body)}`);
  assert(projRest.body?.viewer_redacted === true, 's7_restricted_projects_viewer_flag_missing');
  assert(projRest.body?.project_scope?.restricted === true, 's7_restricted_projects_scope_flag_missing');
  assert(projRest.body?.data?.total === 1, `s7_restricted_projects_total_mismatch:${JSON.stringify(projRest.body)}`);
  assert(projRest.body?.data?.projects?.[0]?.project_id === allowedProject, 's7_restricted_projects_id_mismatch');
  assert(projRest.body?.data?.projects?.[0]?.target_root === null, 's7_restricted_projects_target_root_not_null');

  const turnsRes = await rpcRoundTrip(clientUnrest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-v-turns', method: 'GET',
    path: '/api/v1/turns', query: { project: allowedProject },
  }, 10000);
  assert(turnsRes.status === 200, `s7_viewer_turns_not_200:${JSON.stringify(turnsRes.body)}`);
  assert(!('actor_id' in turnsRes.body), 's7_viewer_turns_must_omit_actor_id');
  assertS7TurnsBridgeParity(turnsRes.body?.bridge, coreViewerTurns?.bridge);
  assertDeepEqualJson(
    stripTurnsVolatileFields(turnsRes.body),
    stripTurnsVolatileFields(coreViewerTurns),
    's7_viewer_turns_core_parity_mismatch',
  );
  assertNoSecretsInJson(turnsRes.body, secrets, 's7_viewer_turns');

  const inboxUnrest = await rpcRoundTrip(clientUnrest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-v-inbox-u', method: 'GET',
    path: '/api/v1/inbox', query: { project: allowedProject },
  }, 10000);
  assert(inboxUnrest.status === 200, `s7_viewer_inbox_unrest_not_200:${JSON.stringify(inboxUnrest.body)}`);
  assertS7ViewerInboxStrictSubset(inboxUnrest.body, secrets);
  assertS7ViewerInboxNegativeFixtures();
}

async function assertS7NegativeRejections(opts) {
  const { clientUnrest, clientRest, allowedProject, disallowedProject } = opts;
  const restInbox = await rpcRoundTrip(clientRest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-neg-inbox', method: 'GET',
    path: '/api/v1/inbox', query: { project: allowedProject },
  }, 10000);
  assert(restInbox.status === 403 && restInbox.body?.error === 'project_scope_forbidden',
    `s7_unscoped_inbox_failed_open:${JSON.stringify(restInbox)}`);

  const writeIntent = await rpcRoundTrip(clientUnrest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-neg-intent', method: 'POST',
    path: '/api/v1/intents', query: { project: allowedProject },
    body: { intent_type: 'resolve_help_request', idempotency_key: 'k', expected_revision: 1, payload: {} },
  }, 10000);
  assert(writeIntent.status === 403 && writeIntent.body?.error === 'role_forbidden_write',
    `s7_viewer_write_intent_failed_open:${JSON.stringify(writeIntent)}`);

  const writeTurn = await rpcRoundTrip(clientRest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-neg-turn', method: 'POST',
    path: '/api/v1/turns', query: { project: allowedProject },
    body: { project_id: allowedProject, prompt: 'forbidden', mode: 'ask' },
  }, 10000);
  assert(writeTurn.status === 403 && writeTurn.body?.error === 'role_forbidden_write',
    `s7_viewer_write_turn_failed_open:${JSON.stringify(writeTurn)}`);

  const disallowedFeed = await rpcRoundTrip(clientRest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-neg-scope', method: 'GET',
    path: '/api/v1/mobile/feed', query: { project: disallowedProject },
  }, 10000);
  assert(disallowedFeed.status === 403 && disallowedFeed.body?.error === 'project_scope_forbidden',
    `s7_disallowed_project_failed_open:${JSON.stringify(disallowedFeed)}`);
}

async function runMockCoreS7RbacSuite(cleanups) {
  const hostId = 'host-s7-mock';
  const stateDir = createTempDir(cleanups, 'synodx-live-s7-mock-');
  const core = await startS7MockCore(hostId);
  cleanups.push(() => core.close());
  const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
  const bound = await relay.listen(0, '127.0.0.1');
  cleanups.push(() => relay.close({ drainTimeoutMs: 50 }));

  const keysU = await generateX25519KeyPair();
  const keysR = await generateX25519KeyPair();
  const pairU = await pairViaCli({
    relayWsUrl: bound.wsUrl, stateDir, hostId, deviceId: 'mob-s7-u',
    clientPublicKey: keysU.publicKey, role: 'viewer', deviceToken: DEVICE_TOKEN,
  });
  const pairR = await pairViaCli({
    relayWsUrl: bound.wsUrl, stateDir, hostId, deviceId: 'mob-s7-r',
    clientPublicKey: keysR.publicKey, role: 'viewer', deviceToken: DEVICE_TOKEN,
    allowedProjects: ['proj-s7-a'],
  });
  const store = await HostBridgeStore.openExisting(stateDir, hostId);
  const bridge = new HostOutboundBridge({
    relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET, relayTicketSecret: TICKET_SECRET,
    localSynodxUrl: core.url, store, pingIntervalMs: 60_000,
  });
  cleanups.push(() => bridge.stop());
  await bridge.start();

  const clientUnrest = await connectE2eeClient(cleanups, { bundle: pairU.bundle, clientKeys: keysU });
  const clientRest = await connectE2eeClient(cleanups, { bundle: pairR.bundle, clientKeys: keysR });
  const oracles = buildS7MockViewerOracles(hostId, 'proj-s7-a');
  const ownerTurns = buildS7MockPayloads(hostId, 'proj-s7-a', core.state).turns;

  await assertS7ViewerParity({
    clientUnrest, clientRest, allowedProject: 'proj-s7-a',
    coreViewerFeed: oracles.feed, coreViewerProjects: oracles.projects,
    coreOwnerTurns: ownerTurns, coreViewerTurns: oracles.turns, secrets: S7_MOCK_SECRETS,
  });

  // Positive restricted scoped /inbox & 404-fallback aggregate feed when mock Core emits inbox.project_id.
  core.state.scopedInbox = true;
  const scopedInboxRes = await rpcRoundTrip(clientRest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-m-inbox-ok', method: 'GET',
    path: '/api/v1/inbox', query: { project: 'proj-s7-a' },
  });
  assert(scopedInboxRes.status === 200 && scopedInboxRes.body?.viewer === true && scopedInboxRes.body?.redacted === true,
    `s7_mock_scoped_inbox_failed:${JSON.stringify(scopedInboxRes)}`);
  core.state.feed404 = true;
  const fallbackRes = await rpcRoundTrip(clientRest, {
    schema: RPC_SCHEMA, kind: 'req', req_id: 's7-m-fb-ok', method: 'GET',
    path: '/api/v1/mobile/feed', query: { project: 'proj-s7-a' },
  });
  assert(fallbackRes.status === 200 && fallbackRes.body?.viewer === true && fallbackRes.body?.redacted === true,
    `s7_mock_404_fallback_failed:${JSON.stringify(fallbackRes)}`);
  assertNoSecretsInJson(fallbackRes.body, S7_MOCK_SECRETS, 's7_mock_404_fallback');

  // Negative fail-closed checks (unscoped /inbox, viewer writes, disallowed project).
  core.state.feed404 = false;
  core.state.scopedInbox = false;
  await assertS7NegativeRejections({
    clientUnrest, clientRest, allowedProject: 'proj-s7-a', disallowedProject: 'proj-s7-b',
  });
  return {
    viewer_parity_ok: true,
    turns_actor_id_omitted: true,
    restricted_scoped_inbox_ok: true,
    restricted_404_fallback_ok: true,
    fail_closed_rejections_ok: true,
  };
}

function isSynodxPythonAvailable(pythonBin) {
  const result = spawnSync(pythonBin, ['-B', '-c', 'import synodx'], { stdio: 'ignore' });
  return result.status === 0;
}

async function findFreeLoopbackPort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

function createIsolatedTempRoot(cleanups, expectedProjectId) {
  const tmpRoot = createTempDir(cleanups, 'synodx-live-real-');
  const tmpProject = path.join(tmpRoot, expectedProjectId);
  const home = path.join(tmpRoot, 'home');
  const stateDir = path.join(tmpRoot, 'bridge-state');
  const gitTemplateDir = path.join(tmpRoot, 'empty-git-template');
  fs.mkdirSync(tmpProject, { recursive: true });
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  fs.mkdirSync(gitTemplateDir, { recursive: true });
  fs.writeFileSync(path.join(tmpProject, 'README.md'), '# SynodX Live E2E Isolated Project\n');
  initIsolatedGitRepo(tmpProject, home, gitTemplateDir);
  const childEnv = createSanitizedChildEnv({
    HOME: home,
    USERPROFILE: home,
    SYNODX_REGISTRY_PATH: path.join(tmpRoot, 'registry.json'),
  }, { gitTemplateDir });
  return { tmpRoot, tmpProject, stateDir, gitTemplateDir, childEnv };
}

function runIsolatedGit(args, cwd, env) {
  const result = spawnSync('git', args, { cwd, env, encoding: 'utf-8' });
  assert(result.status === 0, `isolated_git_failed:${args.join(' ')}:${result.stderr ?? result.error ?? ''}`);
  return String(result.stdout ?? '').trim();
}

function assertPathInsideRealRoot(candidatePath, rootPath, platform = process.platform, realpath = fs.realpathSync) {
  const pathModule = platform === 'win32' ? path.win32 : path.posix;
  const normalize = (value) => (platform === 'win32' ? String(value).toLowerCase() : String(value));
  const normRoot = normalize(rootPath);
  const normCandidate = normalize(realpath(candidatePath));
  const rel = pathModule.relative(normRoot, normCandidate);
  assert(
    rel === '' || !(rel.startsWith('..') || pathModule.isAbsolute(rel)),
    `isolated_git_path_outside_root:${candidatePath}`,
  );
}

function assertGitIsolation(tmpProject, env) {
  const realRoot = fs.realpathSync(tmpProject);
  const toplevel = runIsolatedGit(['rev-parse', '--show-toplevel'], tmpProject, env);
  const absoluteGitDir = runIsolatedGit(['rev-parse', '--absolute-git-dir'], tmpProject, env);
  assertPathInsideRealRoot(toplevel, realRoot);
  assertPathInsideRealRoot(absoluteGitDir, realRoot);
}

function initIsolatedGitRepo(tmpProject, home, gitTemplateDir) {
  const env = createSanitizedChildEnv({ HOME: home, USERPROFILE: home }, { gitTemplateDir });
  runIsolatedGit(['init', '-q'], tmpProject, env);
  assertGitIsolation(tmpProject, env);
  runIsolatedGit(['add', 'README.md'], tmpProject, env);
  assertGitIsolation(tmpProject, env);
  runIsolatedGit([
    '-c', 'user.name=live-e2e', '-c', 'user.email=live-e2e@example.invalid',
    'commit', '-q', '-m', 'init',
  ], tmpProject, env);
}

function parseBoundCoreUrl(output, expectedProjectId) {
  const matches = [...String(output).matchAll(/https?:\/\/127\.0\.0\.1:\d+[^\s"'<>)]*/g)];
  for (const raw of matches.reverse()) {
    try {
      const url = new URL(raw[0]);
      const port = Number(url.port);
      if (!(port > 0 && port < 65536)) continue;
      if (url.searchParams.get('project') !== expectedProjectId) continue;
      return `http://127.0.0.1:${port}`;
    } catch {
      // Ignore malformed URL fragments in child output.
    }
  }
  return null;
}

function verifyRegistryBinding(registryPath, expectedProjectId, tmpProject, port) {
  let payload;
  try {
    payload = JSON.parse(fs.readFileSync(registryPath, 'utf-8'));
  } catch (err) {
    throw new Error(`synodx_registry_unreadable:${String(err?.message ?? err)}`);
  }
  const entry = payload?.projects?.[expectedProjectId];
  assert(isRecord(entry), `synodx_registry_missing_project:${expectedProjectId}`);
  assert(entry.project_id === expectedProjectId, 'synodx_registry_project_id_mismatch');
  assert(
    fs.realpathSync(String(entry.target_root)).toLowerCase() === fs.realpathSync(tmpProject).toLowerCase(),
    'synodx_registry_target_root_mismatch',
  );
  assert(Number(entry.dashboard_port) === port, 'synodx_registry_dashboard_port_mismatch');
}

async function probeCoreFeed(url, expectedProjectId) {
  try {
    const target = `${url}/api/v1/mobile/feed?project=${encodeURIComponent(expectedProjectId)}`;
    const res = await fetch(target, { redirect: 'error' });
    if (res.status !== 200) return { status: res.status, body: null };
    return { status: 200, body: await res.json() };
  } catch {
    return null;
  }
}

function normalizeBoundAddress(host, family) {
  const lower = String(host ?? '').toLowerCase();
  if (lower === '*') return family === 'ipv6' ? '::' : '0.0.0.0';
  if (family === 'ipv4') return lower;
  if (lower === '0:0:0:0:0:0:0:0') return '::';
  if (lower === '0:0:0:0:0:0:0:1') return '::1';
  if (lower.startsWith('::ffff:')) return lower.slice(7);
  return lower;
}

function parseEndpointAddressPort(raw, familyHint = null) {
  const text = String(raw ?? '').trim();
  let host;
  let portText;
  let family;
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    if (close < 0) return null;
    host = text.slice(1, close);
    portText = text.slice(close + 1).replace(/^:/, '');
    family = 'ipv6';
  } else {
    const colon = text.lastIndexOf(':');
    if (colon < 0) return null;
    host = text.slice(0, colon);
    portText = text.slice(colon + 1);
    family = familyHint ?? (host.includes(':') ? 'ipv6' : 'ipv4');
  }
  host = host.split('%')[0].toLowerCase();
  const port = Number(portText);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
  const resolvedFamily = family === 'ipv6' && host.startsWith('::ffff:') ? 'ipv4' : family;
  return { address: normalizeBoundAddress(host, family), family: resolvedFamily, port };
}

function parseNetstatListeningEndpoints(output, port) {
  const endpoints = [];
  for (const line of String(output).split(/\r?\n/)) {
    const m = /^\s*TCP\s+(\S+)\s+(\S+)\s+LISTENING\s+(\d+)\s*$/i.exec(line);
    if (!m) continue;
    const parsed = parseEndpointAddressPort(m[1]);
    if (!parsed || parsed.port !== Number(port)) continue;
    endpoints.push({ ...parsed, pid: Number(m[3]) });
  }
  return endpoints;
}

function parseLsofFieldModeEndpoints(output, port) {
  const endpoints = [];
  let pid = null;
  for (const line of String(output).split(/\r?\n/)) {
    const tag = line.slice(0, 1);
    const value = line.slice(1).trim();
    if (tag === 'p') pid = /^\d+$/.test(value) ? Number(value) : null;
    else if (tag === 'n' && pid !== null) {
      const addr = value.replace(/\s*\(LISTEN\)\s*$/i, '').trim();
      const parsed = parseEndpointAddressPort(addr);
      if (parsed && parsed.port === Number(port)) endpoints.push({ ...parsed, pid });
    }
  }
  return endpoints;
}

function parseLsofListeningEndpoints(output, port) {
  const text = String(output);
  if (/^\s*p\d+\s*$/m.test(text) && !/\bIPv[46]\b/i.test(text)) {
    return parseLsofFieldModeEndpoints(text, port);
  }
  const endpoints = [];
  for (const line of text.split(/\r?\n/)) {
    const tokens = line.trim().split(/\s+/);
    const ipIdx = tokens.findIndex((t) => /^IPv[46]$/i.test(t));
    if (ipIdx < 0) continue;
    const tcpIdx = tokens.findIndex((t, i) => i > ipIdx && /^TCP$/i.test(t));
    if (tcpIdx < 0) continue;
    const listenIdx = tokens.findIndex((t, i) => i > tcpIdx && /^\(LISTEN\)$/i.test(t));
    if (listenIdx < 0) continue;
    const parsed = parseEndpointAddressPort(tokens[listenIdx - 1],
      tokens[ipIdx].toLowerCase() === 'ipv6' ? 'ipv6' : 'ipv4');
    const pid = Number(tokens[1]);
    if (!parsed || parsed.port !== Number(port) || !Number.isInteger(pid) || pid <= 0) continue;
    endpoints.push({ ...parsed, pid });
  }
  return endpoints;
}

function parseSsListeningEndpoints(output, port, status = 0) {
  if (status !== 0) return [];
  const endpoints = [];
  for (const line of String(output).split(/\r?\n/)) {
    if (!/^\s*LISTEN\b/.test(line)) continue;
    const tokens = line.trim().split(/\s+/);
    const parsed = parseEndpointAddressPort(tokens[3]);
    if (!parsed || parsed.port !== Number(port)) continue;
    const pids = [...line.matchAll(/pid=(\d+)/g)].map((pm) => Number(pm[1]));
    if (pids.length === 0) endpoints.push({ ...parsed, pid: null });
    else for (const pid of pids) endpoints.push({ ...parsed, pid });
  }
  return endpoints;
}

function getListeningEndpointsForPort(port) {
  if (process.platform === 'win32') {
    const result = spawnSync('netstat', ['-ano', '-p', 'TCP'], { encoding: 'utf-8' });
    assert(result.status === 0, `netstat_failed:${result.stderr ?? result.error ?? ''}`);
    return parseNetstatListeningEndpoints(result.stdout, port);
  }
  const lsof = spawnSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN'], { encoding: 'utf-8' });
  if (lsof.status === 0 && !lsof.error) return parseLsofListeningEndpoints(lsof.stdout, port);
  const ss = spawnSync('ss', ['-ltnp'], { encoding: 'utf-8' });
  return ss.status === 0 && !ss.error ? parseSsListeningEndpoints(ss.stdout, port, ss.status) : [];
}

function listenerMatchesTarget(listener, target) {
  if (Number(listener.port) !== Number(target.port)) return false;
  const host = String(target.host ?? '127.0.0.1').toLowerCase();
  if (host === '127.0.0.1') {
    return listener.family === 'ipv4' && (listener.address === '127.0.0.1' || listener.address === '0.0.0.0');
  }
  if (host === '::1') {
    return listener.family === 'ipv6' && (listener.address === '::1' || listener.address === '::');
  }
  if (listener.address === host) return true;
  return listener.address === (listener.family === 'ipv4' ? '0.0.0.0' : '::');
}

function verifyListenerOwnership(listeners, ownedPids, target = null) {
  const owned = new Set([...ownedPids].map(Number));
  const entries = Array.isArray(listeners) ? listeners : [];
  const resolvedTarget = target ?? { host: '127.0.0.1', port: entries[0]?.port ?? 0 };
  const matchingListeners = entries.filter((listener) => listenerMatchesTarget(listener, resolvedTarget));
  const host = resolvedTarget.host ?? '127.0.0.1';
  const port = resolvedTarget.port;
  assert(matchingListeners.length > 0, `core_listener_missing:${port}:host=${host}`);
  const unowned = matchingListeners.filter((listener) => (
    listener.pid === null || !owned.has(Number(listener.pid))
  ));
  assert(
    unowned.length === 0,
    `core_listener_not_owned:${port}:listeners=${matchingListeners.map((l) => `${l.address}:${l.pid}`).join(',')}`,
  );
  return { port, host, matchingListeners, ownedListeners: matchingListeners };
}

async function assertCoreLivenessAndOwnership(
  tree, port, label, listeners = null, getListeners = getListeningEndpointsForPort,
) {
  const state = await tree.getTreeState();
  assert(state.leader_alive === true, `${label}_leader_not_alive`);
  const endpoints = listeners ?? getListeners(port);
  verifyListenerOwnership(endpoints, state.pids, { host: '127.0.0.1', port });
  return state;
}

async function assertPreProbeListenerOwnership(
  tree, port, before = null, getListeners = getListeningEndpointsForPort,
) {
  const state = before ?? await tree.getTreeState();
  assert(state.leader_alive === true, `synodx_core_early_exit:${state.leader_exit_code}`);
  const listeners = getListeners(port);
  const target = { host: '127.0.0.1', port };
  const matching = listeners.filter((listener) => listenerMatchesTarget(listener, target));
  if (matching.length === 0) return { ready: false, listeners, state };
  verifyListenerOwnership(listeners, state.pids, target);
  return { ready: true, listeners, state };
}

async function waitForCoreReady(tree, registryPath, expectedProjectId, tmpProject, timeoutMs = 25000, deps = {}) {
  const getListeners = deps.getListeningEndpointsForPort ?? getListeningEndpointsForPort;
  const probe = deps.probeCoreFeed ?? probeCoreFeed;
  const sleepFn = deps.sleepFn ?? sleep;
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const before = await tree.getTreeState();
    assert(before.leader_alive === true, `synodx_core_early_exit:${before.leader_exit_code}`);
    const boundUrl = parseBoundCoreUrl(tree.getOutput(), expectedProjectId);
    if (boundUrl) {
      const port = Number(new URL(boundUrl).port);
      verifyRegistryBinding(registryPath, expectedProjectId, tmpProject, port);
      const pre = await assertPreProbeListenerOwnership(tree, port, before, getListeners);
      if (pre.ready) {
        const probeResult = await probe(boundUrl, expectedProjectId);
        await assertCoreLivenessAndOwnership(tree, port, 'real_core_post_probe', null, getListeners);
        if (probeResult && probeResult.status === 200) {
          assert(
            isRecord(probeResult.body) && probeResult.body.project_id === expectedProjectId,
            'real_core_direct_feed_project_mismatch',
          );
          await assertCoreLivenessAndOwnership(tree, port, 'real_core_pre_accept', null, getListeners);
          return { url: boundUrl, body: probeResult.body, port, tree };
        }
      }
    }
    await sleepFn(100);
  }
  throw new Error('synodx_core_readiness_timeout');
}

function isProcessGroupGone(pid) {
  try {
    process.kill(-pid, 0);
    return false;
  } catch (err) {
    if (err?.code === 'ESRCH') return true;
    throw err;
  }
}

async function waitForProcessGroupExit(pid, timeoutMs = 3000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (isProcessGroupGone(pid)) return true;
    await sleep(50);
  }
  return isProcessGroupGone(pid);
}

function getProcessGroupPids(pgid) {
  const result = spawnSync('ps', ['-o', 'pid=', '-g', String(pgid)], { encoding: 'utf-8' });
  const pids = new Set();
  if (result.status !== 0) return pids;
  for (const token of String(result.stdout ?? '').split(/\s+/)) {
    if (/^\d+$/.test(token)) pids.add(Number(token));
  }
  return pids;
}

async function killProcessGroup(pgid, signal, timeoutMs) {
  try {
    process.kill(-pgid, signal);
  } catch (err) {
    if (err?.code !== 'ESRCH') throw err;
  }
  await waitForProcessGroupExit(pgid, timeoutMs);
}

function createPosixTree(proc, logFile) {
  const pgid = proc.pid;
  let terminated = false;
  return {
    leaderPid: pgid,
    getOutput: () => (fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf-8') : ''),
    async getTreeState() {
      const pids = [...getProcessGroupPids(pgid)];
      const leaderAlive = proc.exitCode === null && proc.signalCode === null;
      if (leaderAlive && !pids.includes(pgid)) pids.unshift(pgid);
      return { pids, leader_alive: leaderAlive, leader_exit_code: leaderAlive ? null : proc.exitCode };
    },
    async terminate() {
      if (terminated) return { terminated: true, remaining_pids: [] };
      await killProcessGroup(pgid, 'SIGTERM', 3000);
      if (!isProcessGroupGone(pgid)) await killProcessGroup(pgid, 'SIGKILL', 3000);
      const remaining = [...getProcessGroupPids(pgid)];
      assert(isProcessGroupGone(pgid) && remaining.length === 0, `process_group_survived_teardown:${pgid}`);
      terminated = true;
      return { terminated: true, remaining_pids: remaining };
    },
  };
}

function spawnPosixSupervisedTree(pythonExe, commandArgs, options) {
  const logFile = options.logFile;
  assert(typeof logFile === 'string' && logFile.length > 0, 'supervised_tree_log_file_required');
  const fd = fs.openSync(logFile, 'a');
  try {
    const proc = spawn(pythonExe, commandArgs, {
      detached: true,
      cwd: options.cwd,
      env: options.env ?? process.env,
      stdio: ['ignore', fd, fd],
    });
    proc.on('error', () => {});
    return Promise.resolve(createPosixTree(proc, logFile));
  } finally {
    fs.closeSync(fd);
  }
}

function parseSupervisorStdoutLine(line, failChannel) {
  try {
    return JSON.parse(line);
  } catch (parseErr) {
    failChannel(new Error(`supervisor_malformed_json:${String(parseErr?.message ?? parseErr)}:${line.slice(0, 200)}`));
    return undefined;
  }
}

function rejectSupervisorWaiters(waiters, err) {
  for (const waiter of waiters.splice(0)) {
    clearTimeout(waiter.timer);
    waiter.reject(err);
  }
}

function registerFreshWaiter(state, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const entry = { resolve, reject };
    entry.timer = setTimeout(() => {
      const idx = state.waiters.indexOf(entry);
      if (idx >= 0) state.waiters.splice(idx, 1);
      reject(new Error(`supervisor_reply_timeout:${state.getStderr().slice(-600)}`));
    }, timeoutMs);
    state.waiters.push(entry);
  });
}

function createSupervisorChannelApi(state) {
  const { proc, queue, waiters, getStderr, failFatal } = state;
  return {
    getStderr,
    nextLine(timeoutMs = 10000) {
      if (state.fatalError) return Promise.reject(state.fatalError);
      if (queue.length > 0) return Promise.resolve(queue.shift());
      if (state.closedError) return Promise.reject(state.closedError);
      return registerFreshWaiter(state, timeoutMs);
    },
    send(cmd, timeoutMs = 15000) {
      if (state.fatalError) return Promise.reject(state.fatalError);
      if (state.closedError) return Promise.reject(state.closedError);
      const replyPromise = registerFreshWaiter(state, timeoutMs);
      try {
        proc.stdin.write(`${cmd}\n`, (writeErr) => {
          if (writeErr) failFatal(writeErr);
        });
      } catch (writeErr) {
        failFatal(writeErr);
        return replyPromise;
      }
      if (queue.length > 0) {
        failFatal(new Error('supervisor_unsolicited_queued_reply'));
      }
      return replyPromise;
    },
  };
}

function createSupervisorChannel(proc) {
  const queue = [];
  const waiters = [];
  let buffer = '';
  let stderr = '';
  let fatalError = null;
  let closedError = null;
  let stdoutEnded = false;
  const failFatal = (err) => {
    fatalError = fatalError ?? err;
    queue.length = 0;
    rejectSupervisorWaiters(waiters, fatalError);
  };
  const deliverLine = (line) => {
    const parsed = parseSupervisorStdoutLine(line, failFatal);
    if (fatalError) return;
    const entry = waiters.shift();
    if (entry) { clearTimeout(entry.timer); entry.resolve(parsed); }
    else queue.push(parsed);
  };
  const flushTrailingLine = () => {
    if (fatalError) return;
    const line = buffer.trim();
    buffer = '';
    if (line) deliverLine(line);
  };
  const onStdoutData = (chunk) => {
    if (fatalError) return;
    buffer += chunk;
    let idx;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line) deliverLine(line);
      if (fatalError) return;
    }
  };
  const onClose = () => {
    if (!stdoutEnded) flushTrailingLine();
    stdoutEnded = true;
    if (fatalError) { queue.length = 0; return; }
    closedError = closedError ?? new Error(`supervisor_exit:${stderr.slice(-600)}`);
    if (queue.length === 0) rejectSupervisorWaiters(waiters, closedError);
  };
  proc.stdout.setEncoding('utf-8');
  proc.stderr.setEncoding('utf-8');
  proc.stderr.on('data', (chunk) => { stderr += chunk; });
  proc.stdout.on('data', onStdoutData);
  proc.stdout.once('end', () => { flushTrailingLine(); stdoutEnded = true; });
  proc.stdout.on('error', failFatal);
  proc.stdin.on('error', failFatal);
  proc.once('error', failFatal);
  proc.once('close', onClose);
  return createSupervisorChannelApi({
    proc, queue, waiters, failFatal,
    getStderr: () => stderr,
    get fatalError() { return fatalError; },
    get closedError() { return closedError; },
  });
}

async function waitForChildExit(proc, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null || proc.signalCode !== null) return true;
    await sleep(25);
  }
  return proc.exitCode !== null || proc.signalCode !== null;
}

async function emergencyCleanupChild(proc) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
  try {
    proc.stdin?.end();
  } catch {
    // Emergency cleanup must never mask the primary assertion error.
  }
  try {
    proc.kill();
  } catch {
    // Emergency cleanup must never mask the primary assertion error.
  }
  await waitForChildExit(proc, 2000);
}

async function terminateStalledSupervisor(proc) {
  const cleanupErrors = [];
  try {
    proc.stdin?.end();
  } catch (err) {
    cleanupErrors.push(err);
  }
  try {
    proc.kill();
    await waitForChildExit(proc, 2000);
    if (isPidAlive(proc.pid)) {
      const result = spawnSync('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { encoding: 'utf-8' });
      if (result.status !== 0) {
        cleanupErrors.push(new Error(`taskkill_failed:${result.status}:${result.stderr ?? result.error ?? ''}`));
      }
    }
  } catch (err) {
    cleanupErrors.push(err);
  }
  return cleanupErrors;
}

async function awaitSupervisorReady(proc, channel, timeoutMs = 15000) {
  try {
    const ready = await channel.nextLine(timeoutMs);
    assert(
      ready?.event === 'ready' && Number.isInteger(ready.leader_pid),
      `supervisor_not_ready:${channel.getStderr()}`,
    );
    return ready;
  } catch (handshakeErr) {
    const cleanupErrors = await terminateStalledSupervisor(proc);
    appendCleanupErrors(handshakeErr, cleanupErrors);
    throw handshakeErr;
  }
}

function supervisorResponseDiagnostics(res) {
  return {
    terminated: Boolean(res?.terminated),
    error: typeof res?.error === 'string' ? res.error : null,
    remaining_pids: Array.isArray(res?.remaining_pids) ? [...res.remaining_pids] : [],
  };
}

async function terminateSupervisorViaChannel(channel, proc) {
  let response = null;
  let channelFailure = null;
  try {
    response = await channel.send('TERMINATE', 10000);
  } catch (err) {
    channelFailure = err;
  }
  const valid = !!response && response.terminated === true && !response.error
    && Array.isArray(response.remaining_pids) && response.remaining_pids.length === 0;
  if (valid) return response;
  const fallbackErrors = await terminateStalledSupervisor(proc);
  const err = new Error(`supervisor_terminate_channel_failed:${channelFailure?.message ?? 'invalid_response'}`);
  const diag = supervisorResponseDiagnostics(response);
  safeSetErrorProperty(err, 'channelErrorMessage', channelFailure ? String(channelFailure.message ?? channelFailure) : null);
  safeSetErrorProperty(err, 'channelErrorName', channelFailure && typeof channelFailure === 'object'
    && typeof channelFailure.name === 'string' ? channelFailure.name : null);
  safeSetErrorProperty(err, 'supervisorError', diag.error);
  safeSetErrorProperty(err, 'remainingPids', [...diag.remaining_pids]);
  safeSetErrorProperty(err, 'supervisorResponse', diag);
  appendCleanupErrors(err, fallbackErrors);
  throw err;
}

async function spawnWindowsSupervisedTree(pythonExe, commandArgs, options) {
  const logFile = options.logFile;
  assert(typeof logFile === 'string' && logFile.length > 0, 'supervised_tree_log_file_required');
  const args = ['-B', '-u', '-c', WINDOWS_JOB_SUPERVISOR_PY, logFile, ...commandArgs];
  const spawnProc = options.spawnProc ?? spawn;
  const proc = spawnProc(pythonExe, args, {
    windowsHide: true,
    cwd: options.cwd,
    env: options.env ?? process.env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const channel = createSupervisorChannel(proc);
  const ready = await awaitSupervisorReady(proc, channel, 15000);
  let terminated = false;
  return {
    leaderPid: ready.leader_pid,
    getOutput: () => (fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf-8') : ''),
    async getTreeState() {
      assert(!terminated, 'supervised_tree_already_terminated');
      return channel.send('PIDS', 10000);
    },
    async terminate() {
      if (terminated) return { terminated: true, remaining_pids: [] };
      const result = await terminateSupervisorViaChannel(channel, proc);
      terminated = true;
      return result;
    },
  };
}

function spawnSupervisedTree(pythonExe, commandArgs, options = {}) {
  if (process.platform === 'win32') return spawnWindowsSupervisedTree(pythonExe, commandArgs, options);
  return spawnPosixSupervisedTree(pythonExe, commandArgs, options);
}

async function terminateProcessTree(tree) {
  if (!tree) return { terminated: true, remaining_pids: [] };
  if (tree.terminated === true) return { terminated: true, remaining_pids: [] };
  const result = await tree.terminate();
  const ok = !!result && result.terminated === true && !result.error
    && Array.isArray(result.remaining_pids) && result.remaining_pids.length === 0;
  if (!ok) {
    if (canAttachProperties(tree)) tree.terminated = false;
    const err = new Error(`process_tree_teardown_failed:${JSON.stringify(result)}`);
    err.supervisorError = result?.error;
    err.remainingPids = result?.remaining_pids;
    throw err;
  }
  if (canAttachProperties(tree)) tree.terminated = true;
  return result;
}

function readStartupOutputSafely(tree) {
  try {
    return { output: tree.getOutput(), error: null };
  } catch (diagErr) {
    return { output: '', error: diagErr };
  }
}

async function spawnRealCoreChild(pythonBin, childEnv, expectedProjectId, tmpProject, logFile, deps = {}) {
  const findPort = deps.findFreeLoopbackPort ?? findFreeLoopbackPort;
  const spawnTree = deps.spawnSupervisedTree ?? spawnSupervisedTree;
  const waitReady = deps.waitForCoreReady ?? waitForCoreReady;
  const terminateTree = deps.terminateProcessTree ?? terminateProcessTree;
  const maxAttempts = 3;
  let lastError;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    const port = await findPort();
    const tree = await spawnTree(pythonBin, [
      '-B', '-m', 'synodx', 'dashboard', '--foreground', '--no-open',
      '--port', String(port), '--project', tmpProject,
    ], { env: childEnv, cwd: tmpProject, logFile });
    try {
      const ready = await waitReady(tree, childEnv.SYNODX_REGISTRY_PATH, expectedProjectId, tmpProject);
      return { tree, url: ready.url, body: ready.body, port: ready.port };
    } catch (err) {
      lastError = err;
      const { output, error: diagErr } = readStartupOutputSafely(tree);
      safeSetErrorProperty(err, 'startupDiagnostics', output.slice(-800));
      if (diagErr) appendCleanupErrors(err, [diagErr]);
      let teardownFailed = false;
      try {
        await terminateTree(tree);
      } catch (teardownErr) {
        teardownFailed = true;
        appendCleanupErrors(err, [teardownErr]);
      }
      if (teardownFailed) throw err;
      const bindConflict = /EADDRINUSE|address already in use|WinError 10048|bind|port/i.test(output);
      const retryable = String(err?.message).startsWith('synodx_core_early_exit') && bindConflict;
      if (!retryable || attempt === maxAttempts - 1) throw err;
    }
  }
  throw lastError;
}

async function runRealCoreE2eeGate(opts) {
  const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
  const bound = await relay.listen(0, '127.0.0.1');
  opts.cleanups.push(() => relay.close({ drainTimeoutMs: 50 }));
  const recording = createRecordingFetch();
  const paired = await pairAndStartBridge({
    cleanups: opts.cleanups,
    stateDir: opts.stateDir,
    relayWsUrl: bound.wsUrl,
    coreUrl: opts.coreUrl,
    hostId: opts.coreHostId,
    deviceId: 'mob-live-real',
    fetchFn: recording.fetchFn,
  });
  const profile = { hostId: paired.bundle.host_id };
  assert(profile.hostId === opts.coreHostId, 'real_core_paired_host_id_mismatch');
  assert(paired.store.hostId === opts.coreHostId, 'real_core_store_host_id_mismatch');
  const client = await connectE2eeClient(opts.cleanups, {
    bundle: paired.bundle, clientKeys: paired.clientKeys,
  });
  const response = await rpcRoundTrip(client, feedRpc('real-feed-1', { project: opts.coreProjectId }), 10000);
  assert(response.status === 200, `real_core_e2ee_feed_not_200:${JSON.stringify(response.body)}`);
  assert(response.body?.project_id === opts.coreProjectId, 'real_core_e2ee_feed_project_mismatch');
  assert(client.decryptErrors.length === 0, 'real_core_e2ee_decrypt_errors');
  await assertCoreLivenessAndOwnership(opts.tree, opts.port, 'real_core_e2ee_feed');
  const gate = verifyNativeFeedResult(recording.calls, response.body, {
    expectedHostId: opts.coreHostId,
    pairedHostId: profile.hostId,
    expectedProjectId: opts.coreProjectId,
  });
  assert(gate.native_feed_http_200 === true, `real_core_native_feed_not_200:${JSON.stringify(recording.calls)}`);
  assert(gate.fallback_requests === 0, `real_core_fallback_requests:${JSON.stringify(recording.calls)}`);
  assert(gate.ok === true, `real_core_native_feed_gate_failed:${JSON.stringify(gate)}`);
  return gate;
}

function checkSanitizedGitEnv(gitTemplateDir) {
  const simulated = {
    PATH: process.env.PATH ?? '',
    git_dir: 'D:\\polluted\\.git',
    Git_Work_Tree: 'D:\\polluted',
    GIT_INDEX_FILE: 'D:\\polluted\\index',
    Git_Template_Dir: 'D:\\polluted\\templates',
    GIT_CONFIG_PARAMETERS: "'core.hooksPath=D:/polluted'",
    FEISHU_APP_SECRET: 'leak',
  };
  const env = createSanitizedChildEnv({}, { env: simulated, gitTemplateDir });
  for (const key of Object.keys(simulated).filter((k) => /^git_/i.test(k) || k.startsWith('FEISHU_'))) {
    assert(!(key in env), `sanitized_git_env_leak:${key}`);
  }
  assert(env.GIT_TEMPLATE_DIR === gitTemplateDir, 'sanitized_git_template_dir_mismatch');
  assert(env.GIT_CONFIG_NOSYSTEM === '1', 'sanitized_git_config_nosystem_mismatch');
  assert(
    env.GIT_CONFIG_GLOBAL === (process.platform === 'win32' ? 'NUL' : '/dev/null'),
    'sanitized_git_config_global_mismatch',
  );
  assert(fs.readdirSync(gitTemplateDir).length === 0, 'sanitized_git_template_dir_not_empty');
  return true;
}

async function checkListenerOwnershipNegative(cleanups) {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  cleanups.push(() => new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections?.();
  }));
  const listeners = getListeningEndpointsForPort(port);
  assert(
    listeners.some((l) => listenerMatchesTarget(l, { host: '127.0.0.1', port })),
    'negative_control_listener_not_detected',
  );
  let rejected = false;
  try {
    verifyListenerOwnership(listeners, new Set(), { host: '127.0.0.1', port });
  } catch (err) {
    rejected = String(err?.message ?? '').includes('core_listener_not_owned');
  }
  assert(rejected, 'negative_control_unowned_listener_failed_open');
  const probe = await probeCoreFeed(`http://127.0.0.1:${port}`, 'neg-control-project');
  assert(probe && probe.status === 200, 'negative_control_http_200_missing');
  const deadTree = { async getTreeState() { return { pids: [process.pid], leader_alive: false, leader_exit_code: 0 }; } };
  let livenessRejected = false;
  try {
    await assertCoreLivenessAndOwnership(deadTree, port, 'negative_control');
  } catch (err) {
    livenessRejected = String(err?.message ?? '').includes('negative_control_leader_not_alive');
  }
  assert(livenessRejected, 'negative_control_dead_leader_failed_open');
  return true;
}

async function checkManagedCleanupNegative() {
  const primaryError = new Error('primary_execution_failure');
  const order = [];
  let caught = null;
  try {
    await runWithManagedCleanup(async () => {
      order.push('run');
      throw primaryError;
    }, [
      async () => { order.push('first'); throw new Error('cleanup_first_failure'); },
      async () => { order.push('second'); throw new Error('cleanup_second_failure'); },
    ]);
  } catch (err) {
    caught = err;
  }
  assert(caught === primaryError, 'managed_cleanup_primary_error_lost');
  assert(caught.message === 'primary_execution_failure', 'managed_cleanup_primary_message_lost');
  assert(String(caught.stack).includes('primary_execution_failure'), 'managed_cleanup_primary_stack_lost');
  assert(Array.isArray(caught.cleanupErrors) && caught.cleanupErrors.length === 2, 'managed_cleanup_errors_missing');
  assert(JSON.stringify(order) === JSON.stringify(['run', 'second', 'first']), 'managed_cleanup_order_mismatch');
  let returnedPayload = null;
  let aggregate = null;
  try {
    returnedPayload = await runWithManagedCleanup(async () => 'payload', [
      async () => { throw new Error('teardown_only_failure'); },
    ]);
  } catch (err) {
    aggregate = err;
  }
  assert(returnedPayload === null, 'managed_cleanup_returned_on_teardown_failure');
  assert(aggregate instanceof AggregateError && aggregate.errors.length === 1, 'managed_cleanup_aggregate_missing');
  return true;
}

function checkListenerOwnershipMatrix() {
  const port = 45999;
  const ownedPid = 4242;
  const otherPid = 9999;
  const target = { host: '127.0.0.1', port };
  const mk = (address, family, pid) => ({ address, family, port, pid });
  const expectReject = (listeners, code, label) => {
    let message = '';
    try {
      verifyListenerOwnership(listeners, [ownedPid], target);
    } catch (err) {
      message = String(err?.message ?? '');
    }
    assert(message.includes(code), label);
  };
  expectReject([mk('::1', 'ipv6', ownedPid), mk('127.0.0.1', 'ipv4', otherPid)],
    'core_listener_not_owned', 'listener_ownership_mixed_family_failed_open');
  expectReject([mk('127.0.0.1', 'ipv4', ownedPid), mk('0.0.0.0', 'ipv4', otherPid)],
    'core_listener_not_owned', 'listener_ownership_mixed_same_family_failed_open');
  expectReject([mk('::1', 'ipv6', ownedPid)], 'core_listener_missing',
    'listener_ownership_ipv6_only_failed_open');
  expectReject([], 'core_listener_missing', 'listener_ownership_empty_failed_open');
  verifyListenerOwnership([
    mk('::1', 'ipv6', otherPid), mk('127.0.0.1', 'ipv4', ownedPid), mk('0.0.0.0', 'ipv4', ownedPid),
  ], [ownedPid], target);
  return true;
}

async function checkPreProbeOwnershipNegative(cleanups) {
  let probeCount = 0;
  const server = http.createServer((req, res) => {
    probeCount += 1;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  cleanups.push(() => new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections?.();
  }));
  const unownedTree = { async getTreeState() { return { pids: [], leader_alive: true, leader_exit_code: null }; } };
  let rejected = false;
  try {
    const pre = await assertPreProbeListenerOwnership(unownedTree, port);
    if (pre.ready) await probeCoreFeed(`http://127.0.0.1:${port}`, 'neg-control-project');
  } catch (err) {
    rejected = String(err?.message ?? '').includes('core_listener_not_owned');
  }
  assert(rejected, 'pre_probe_unowned_listener_failed_open');
  assert(probeCount === 0, 'pre_probe_sent_http_request_to_unowned_endpoint');
  return true;
}

async function checkAsyncRejectionManagedCleanup() {
  const cleanups = [];
  const order = [];
  const asyncError = new Error('async_handshake_rejection');
  cleanups.push(async () => { order.push('cleanup1'); });
  cleanups.push(async () => { order.push('cleanup2'); });
  let passedPayload = null;
  let caught = null;
  try {
    passedPayload = await runWithManagedCleanup(async () => {
      await Promise.reject(asyncError);
      return { status: 'passed' };
    }, cleanups);
  } catch (err) {
    caught = err;
  }
  assert(caught === asyncError, 'async_rejection_identity_lost');
  assert(passedPayload === null, 'async_rejection_produced_passed_payload');
  assert(JSON.stringify(order) === JSON.stringify(['cleanup2', 'cleanup1']), 'async_rejection_cleanups_not_run');
  return true;
}

async function checkManagedCleanupFalsyRejections() {
  for (const falsy of [0, '', false, null, undefined]) {
    for (const withFailingCleanup of [false, true]) {
      const order = [];
      let caught;
      let returned = false;
      try {
        await runWithManagedCleanup(async () => {
          order.push('run');
          throw falsy;
        }, [
          async () => {
            order.push('first');
            if (withFailingCleanup) throw new Error('cleanup_first_failure');
          },
          async () => {
            order.push('second');
            if (withFailingCleanup) throw new Error('cleanup_second_failure');
          },
        ]);
        returned = true;
      } catch (err) {
        caught = err;
      }
      assert(!returned && caught === falsy, `managed_cleanup_falsy_value_lost:${String(falsy)}`);
      assert(order.join(',') === 'run,second,first', 'managed_cleanup_falsy_order_mismatch');
    }
  }
  return true;
}

function checkPathInsideRealRootNegative() {
  const identity = (value) => String(value);
  let threw = false;
  try {
    assertPathInsideRealRoot('/tmp/Project/repo', '/tmp/project', 'linux', identity);
  } catch (err) {
    threw = String(err?.message ?? '').includes('isolated_git_path_outside_root');
  }
  assert(threw, 'path_root_case_sensitivity_failed_open');
  assertPathInsideRealRoot('/tmp/project/repo', '/tmp/project', 'linux', identity);
  assertPathInsideRealRoot('/tmp/Project/repo', '/tmp/project', 'win32', identity);
  return true;
}

async function checkReadinessErrorPreservedNegative() {
  const originalError = new Error('readiness_broken_pipe');
  const teardownError = new Error('teardown_failed');
  const fakeTree = { getOutput: () => 'startup log without bind conflict' };
  let caught = null;
  try {
    await spawnRealCoreChild('python', {}, 'proj', '/tmp', '/tmp/log', {
      findFreeLoopbackPort: async () => 45123,
      spawnSupervisedTree: async () => fakeTree,
      waitForCoreReady: async () => { throw originalError; },
      terminateProcessTree: async () => { throw teardownError; },
    });
  } catch (err) {
    caught = err;
  }
  assert(caught === originalError, 'readiness_error_identity_lost');
  assert(String(caught.stack).includes('readiness_broken_pipe'), 'readiness_error_stack_lost');
  assert(Array.isArray(caught.cleanupErrors) && caught.cleanupErrors.includes(teardownError),
    'readiness_teardown_error_missing');
  assert(typeof caught.startupDiagnostics === 'string', 'readiness_startup_diagnostics_missing');
  return true;
}

async function checkDiagnosticsFailurePreservesReadinessError() {
  const originalErr = new Error('startup_readiness_original_failure');
  const diagErr = new Error('getOutput_exploded');
  let teardownCalls = 0;
  const fakeTree = { getOutput: () => { throw diagErr; } };
  let caught = null;
  try {
    await spawnRealCoreChild('python', {}, 'proj', '/tmp', '/tmp/log', {
      findFreeLoopbackPort: async () => 45123,
      spawnSupervisedTree: async () => fakeTree,
      waitForCoreReady: async () => { throw originalErr; },
      terminateProcessTree: async () => {
        teardownCalls += 1;
        return { terminated: true, remaining_pids: [] };
      },
    });
  } catch (err) {
    caught = err;
  }
  assert(teardownCalls === 1, 'diagnostics_failure_skipped_teardown');
  assert(caught === originalErr, 'diagnostics_failure_masked_original_error');
  assert(String(caught.stack).includes('startup_readiness_original_failure'), 'diagnostics_failure_lost_stack');
  assert(Array.isArray(caught.cleanupErrors) && caught.cleanupErrors.includes(diagErr),
    'diagnostics_failure_diag_err_not_captured');
  assertNoSelfCleanupError(caught);
  const frozenErr = Object.freeze(new Error('frozen_readiness_failure'));
  let frozenTeardownCalls = 0;
  const frozenDiagErr = new Error('frozen_getOutput_exploded');
  const frozenTree = { getOutput: () => { throw frozenDiagErr; } };
  let frozenCaught = null;
  try {
    await spawnRealCoreChild('python', {}, 'proj', '/tmp', '/tmp/log', {
      findFreeLoopbackPort: async () => 45123,
      spawnSupervisedTree: async () => frozenTree,
      waitForCoreReady: async () => { throw frozenErr; },
      terminateProcessTree: async () => {
        frozenTeardownCalls += 1;
        return { terminated: true, remaining_pids: [] };
      },
    });
  } catch (err) {
    frozenCaught = err;
  }
  assert(frozenTeardownCalls === 1 && frozenCaught === frozenErr, 'frozen_error_annotation_broke_teardown');
  return true;
}

async function checkStalledHandshakeNegative(pythonBin) {
  if (spawnSync(pythonBin, ['-B', '-c', 'pass'], { stdio: 'ignore' }).status !== 0) return false;
  const proc = spawn(pythonBin, ['-B', '-u', '-c', 'import time; time.sleep(60)'], {
    windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
  });
  try {
    proc.on('error', () => {});
    const channel = createSupervisorChannel(proc);
    let rejected = false;
    try {
      await awaitSupervisorReady(proc, channel, 250);
    } catch (err) {
      rejected = String(err?.message ?? '').includes('supervisor_reply_timeout');
    }
    assert(rejected, 'stalled_handshake_failed_open');
    assert(await waitForChildExit(proc, 2000)
      && (proc.exitCode !== null || proc.signalCode !== null),
    'stalled_supervisor_survived_handshake_cleanup');
    return true;
  } finally {
    await emergencyCleanupChild(proc);
  }
}

function isPidAlive(pid) {
  if (process.platform !== 'win32') {
    try {
      process.kill(pid, 0);
      return true;
    } catch (err) {
      if (err?.code === 'ESRCH') return false;
      throw err;
    }
  }
  const result = spawnSync('tasklist', ['/FI', `PID eq ${pid}`, '/NH'], { encoding: 'utf-8' });
  return String(result.stdout ?? '').split(/\r?\n/).some((line) => (
    /\.exe\s/i.test(line) && line.trim().split(/\s+/).includes(String(pid))
  ));
}

async function waitForPidDeath(pid, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) return true;
    await sleep(25);
  }
  return !isPidAlive(pid);
}

function checkWindowsSupervisorHandleInheritanceSource() {
  assert(WINDOWS_JOB_SUPERVISOR_PY.includes('for std_id in (-10, -11, -12):'),
    'supervisor_std_handle_ids_missing');
  assert(WINDOWS_JOB_SUPERVISOR_PY.includes('clear_inherit(k32.GetStdHandle(std_id))'),
    'supervisor_get_std_handle_clear_missing');
  assert(WINDOWS_JOB_SUPERVISOR_PY.includes('os.set_inheritable(fd, False)'),
    'supervisor_os_set_inheritable_missing');
  assert(WINDOWS_JOB_SUPERVISOR_PY.includes("clear_inherit(handles['h_job'])"),
    'supervisor_job_handle_clear_missing');
  return true;
}

async function checkSupervisorStdinEofJobCleanup(pythonBin, tempDir) {
  if (process.platform !== 'win32') return true;
  if (spawnSync(pythonBin, ['-B', '-c', 'pass'], { stdio: 'ignore' }).status !== 0) return false;
  const logFile = path.join(tempDir, 'supervisor-stdin-eof.log');
  let supervisorProc = null;
  const spawnProc = (exe, args, opts) => {
    supervisorProc = spawn(exe, args, opts);
    supervisorProc.on('error', () => {});
    return supervisorProc;
  };
  try {
    const tree = await spawnWindowsSupervisedTree(
      pythonBin, ['-B', '-u', '-c', 'import time; time.sleep(60)'], { logFile, spawnProc },
    );
    let closed = false;
    supervisorProc.once('close', () => { closed = true; });
    supervisorProc.stdin.end();
    assert(await waitForChildExit(supervisorProc, 5000), 'supervisor_stdin_eof_exited');
    assert(supervisorProc.exitCode === 0, `supervisor_stdin_eof_clean_exit:${supervisorProc.exitCode}`);
    await waitFor(() => (closed ? true : undefined), 3000, 'supervisor_stdio_not_drained_after_eof');
    assert(await waitForPidDeath(tree.leaderPid, 5000), `supervisor_stdin_eof_child_survived:${tree.leaderPid}`);
    return true;
  } finally {
    await emergencyCleanupChild(supervisorProc);
  }
}

async function runSupervisedTreeSelfCheck(options) {
  const { pythonBin, childEnv, logFile } = options;
  const tree = await spawnSupervisedTree(pythonBin, ['-B', '-u', '-c', ORPHAN_LEADER_PY], {
    env: childEnv, logFile,
  });
  try {
    const grandchildPid = await waitFor(() => {
      const m = /^\s*(\d+)\s*$/m.exec(tree.getOutput());
      return m ? Number(m[1]) : undefined;
    }, 10000, 'orphan_grandchild_pid_timeout');
    let state;
    for (let i = 0; i < 200; i += 1) {
      state = await tree.getTreeState();
      if (state.leader_alive === false && state.pids.includes(grandchildPid)) break;
      await sleep(50);
    }
    assert(state.leader_alive === false, 'orphan_leader_still_alive');
    assert(state.pids.includes(grandchildPid), 'orphan_grandchild_missing_from_tree');
    const result = await terminateProcessTree(tree);
    assert(result.remaining_pids.length === 0, 'orphan_teardown_remaining_pids');
    assert(await waitForPidDeath(grandchildPid), `orphan_grandchild_survived:${grandchildPid}`);
    return true;
  } finally {
    await terminateProcessTree(tree).catch(() => {});
  }
}

function checkLsofParserFixtures() {
  const port = 45999;
  const linuxLsof = [
    'COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME',
    'python3   421 june   4u  IPv4 12345      0t0  TCP 127.0.0.1:45999 (LISTEN)',
    'python3   421 june   5u  IPv6 12346      0t0  TCP [::1]:45999 (LISTEN)',
    'python3   421 june   6u  IPv4 12347      0t0  TCP *:45999 (LISTEN)',
    'python3   421 june   7u  IPv6 12348      0t0  TCP [::]:45999 (LISTEN)',
    'python3   421 june   8u  IPv6 12349      0t0  TCP *:45999 (LISTEN)',
    'python3   421 june   9u  IPv4 12350      0t0  TCP 127.0.0.1:45998 (LISTEN)',
  ].join('\n');
  const macosLsof = [
    'COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME',
    'Python    421 june   4u  IPv4 0x1234567890      0t0  TCP 127.0.0.1:45999 (LISTEN)',
    'Python    421 june   5u  IPv6 0x1234567891      0t0  TCP [::1]:45999 (LISTEN)',
    'Python    421 june   6u  IPv4 0x1234567892      0t0  TCP *:45999 (LISTEN)',
  ].join('\n');
  const expected = [
    { address: '127.0.0.1', family: 'ipv4', port, pid: 421 },
    { address: '::1', family: 'ipv6', port, pid: 421 },
    { address: '0.0.0.0', family: 'ipv4', port, pid: 421 },
    { address: '::', family: 'ipv6', port, pid: 421 },
    { address: '::', family: 'ipv6', port, pid: 421 },
  ];
  assert(JSON.stringify(parseLsofListeningEndpoints(linuxLsof, port)) === JSON.stringify(expected),
    'lsof_linux_parser_fixture_mismatch');
  assert(JSON.stringify(parseLsofListeningEndpoints(macosLsof, port)) === JSON.stringify(expected.slice(0, 3)),
    'lsof_macos_parser_fixture_mismatch');
  const fieldMode = 'p421\nP421\nn127.0.0.1:45999\nn[::1]:45999\n';
  assert(parseLsofFieldModeEndpoints(fieldMode, port).length === 2, 'lsof_field_mode_parser_fixture_mismatch');
  return true;
}

function checkSsParserFixtures() {
  const port = 45999;
  const target = { host: '127.0.0.1', port };
  const ssRaw = [
    'State   Recv-Q Send-Q Local Address:Port  Peer Address:Port  Process',
    'LISTEN  0      511    0.0.0.0:45999      0.0.0.0:*          users:(("python3",pid=421,fd=4))',
    'LISTEN  0      511    127.0.0.1:45999    0.0.0.0:*',
  ].join('\n');
  const ssEndpoints = parseSsListeningEndpoints(ssRaw, port);
  assert(ssEndpoints.length === 2, 'ss_unattributed_listener_dropped');
  assert(ssEndpoints.some((e) => e.address === '0.0.0.0' && e.pid === 421), 'ss_owned_listener_missing');
  assert(ssEndpoints.some((e) => e.address === '127.0.0.1' && e.pid === null), 'ss_unknown_pid_not_null');
  assert(parseSsListeningEndpoints(ssRaw, port, 1).length === 0, 'ss_nonzero_status_accepted');
  const expectOwnershipReject = (listeners, label) => {
    let message = '';
    try {
      verifyListenerOwnership(listeners, new Set([421]), target);
    } catch (err) {
      message = String(err?.message ?? '');
    }
    assert(message.includes('core_listener_not_owned'), label);
  };
  expectOwnershipReject(ssEndpoints, 'ss_unattributed_listener_failed_open');
  const ssMixed = 'LISTEN 0 511 127.0.0.1:45999 0.0.0.0:* users:(("a",pid=421,fd=4),("b",pid=999,fd=5))';
  const mixed = parseSsListeningEndpoints(ssMixed, port);
  assert(mixed.length === 2 && mixed.some((e) => e.pid === 999), 'ss_multiple_pids_missing');
  expectOwnershipReject(mixed, 'ss_unowned_pid_failed_open');
  return true;
}

function checkPosixListenerParserFixtures() {
  checkLsofParserFixtures();
  checkSsParserFixtures();
  return true;
}

async function checkFreshPostProbeOwnershipNegative(cleanups) {
  const port = 45999;
  const projectId = 'post-probe-project';
  const tmpRoot = createTempDir(cleanups, 'synodx-live-post-probe-');
  const registryPath = path.join(tmpRoot, 'registry.json');
  fs.writeFileSync(registryPath, JSON.stringify({
    projects: { [projectId]: { project_id: projectId, target_root: tmpRoot, dashboard_port: port } },
  }));
  const tree = {
    getOutput: () => `http://127.0.0.1:${port}/?project=${projectId}\n`,
    async getTreeState() { return { pids: [421], leader_alive: true, leader_exit_code: null }; },
  };
  let enumerateCalls = 0;
  const getListeners = () => {
    enumerateCalls += 1;
    const pid = enumerateCalls === 1 ? 421 : 999;
    return [{ address: '127.0.0.1', family: 'ipv4', port, pid }];
  };
  let probeCalls = 0;
  let sleepCalls = 0;
  let caught = null;
  try {
    await waitForCoreReady(tree, registryPath, projectId, tmpRoot, 2000, {
      getListeningEndpointsForPort: getListeners,
      probeCoreFeed: async () => {
        probeCalls += 1;
        return { status: 503, body: null };
      },
      sleepFn: async () => {
        sleepCalls += 1;
        throw new Error('unexpected_second_poll_iteration');
      },
    });
  } catch (err) {
    caught = err;
  }
  assert(probeCalls === 1, 'post_probe_expected_single_probe');
  assert(enumerateCalls === 2, 'post_probe_expected_two_enumerations');
  assert(sleepCalls === 0, 'post_probe_reentered_polling_loop');
  assert(String(caught?.message ?? '').includes('core_listener_not_owned'), 'post_probe_ownership_change_failed_open');
  return true;
}

async function checkTerminateProcessTreeStrict() {
  const cases = [
    { terminated: false, error: 'QueryInformationJobObject failed: 6', remaining_pids: [] },
    { terminated: false, error: 'TerminateJobObject failed: 5', remaining_pids: [999] },
    { terminated: true, remaining_pids: [999] },
  ];
  for (const response of cases) {
    let calls = 0;
    const tree = {
      terminated: false,
      async terminate() { calls += 1; return response; },
    };
    let caught = null;
    try {
      await terminateProcessTree(tree);
    } catch (err) {
      caught = err;
    }
    assert(caught instanceof Error, `terminate_tree_accepted:${JSON.stringify(response)}`);
    assert(tree.terminated === false, 'terminate_tree_cached_failure_as_success');
    if (response.error) {
      assert(String(caught.message).includes(response.error), 'terminate_tree_supervisor_error_lost');
      assert(caught.supervisorError === response.error, 'terminate_tree_supervisor_error_field_lost');
    }
    if (response.remaining_pids.length > 0) {
      assert(Array.isArray(caught.remainingPids) && caught.remainingPids.includes(response.remaining_pids[0]),
        'terminate_tree_remaining_pids_lost');
    }
    let repeated = null;
    try {
      await terminateProcessTree(tree);
    } catch (err) {
      repeated = err;
    }
    assert(repeated instanceof Error && calls === 2, 'terminate_tree_repeat_returned_synthetic_success');
  }
  const okTree = { terminated: false, async terminate() { return { terminated: true, remaining_pids: [] }; } };
  const okResult = await terminateProcessTree(okTree);
  assert(okResult.terminated === true && okTree.terminated === true, 'terminate_tree_success_not_cached');
  return true;
}

async function checkSupervisorHandshakeFailure(payload, expectedCode) {
  const start = Date.now();
  const proc = spawn(process.execPath, [
    '-e', `process.stdout.write(${JSON.stringify(payload)}); setInterval(() => {}, 1000);`,
  ], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  try {
    proc.on('error', () => {});
    const channel = createSupervisorChannel(proc);
    let caught = null;
    try {
      await awaitSupervisorReady(proc, channel, 3000);
    } catch (err) {
      caught = err;
    }
    assert(String(caught?.message ?? '').includes(expectedCode), `handshake_failure_not_detected:${expectedCode}`);
    assert(Date.now() - start < 2800, `handshake_failure_dangling_timer:${expectedCode}`);
    assert(await waitForChildExit(proc, 2000)
      && (proc.exitCode !== null || proc.signalCode !== null),
    `handshake_failure_child_survived:${expectedCode}`);
    let nextRejected = false;
    try {
      await channel.nextLine(50);
    } catch (err) {
      nextRejected = String(err?.message ?? '').includes(expectedCode)
        || String(err?.message ?? '').includes('supervisor_exit');
    }
    assert(nextRejected, 'handshake_channel_error_not_terminal');
    return true;
  } finally {
    await emergencyCleanupChild(proc);
  }
}

async function checkSupervisorChannelMalformedJson() {
  await checkSupervisorHandshakeFailure('not-json\n', 'supervisor_malformed_json');
  await checkSupervisorHandshakeFailure('{"event":"wrong"}\n', 'supervisor_not_ready');
  return true;
}

const SUPERVISOR_CHANNEL_FAST_EXIT_STUB = [
  "process.stdout.write(JSON.stringify({event:'ready',leader_pid:process.pid})+'\\n');",
  "process.stdin.setEncoding('utf8');",
  "let buf='';",
  "process.stdin.on('data', (c) => {",
  "  buf += c; let i;",
  "  while ((i = buf.indexOf('\\n')) >= 0) {",
  "    const cmd = buf.slice(0, i).trim(); buf = buf.slice(i + 1);",
  "    if (cmd === 'TERMINATE') {",
  "      process.stdout.write(JSON.stringify({terminated:true,remaining_pids:[]})+'\\n');",
  "      process.exit(0);",
  "    }",
  "  }",
  "});",
].join('\n');

const SUPERVISOR_CHANNEL_FAILURE_STUB = [
  "process.stdout.write(JSON.stringify({event:'ready',leader_pid:process.pid})+'\\n');",
  "process.stdin.setEncoding('utf8');",
  "let buf='';",
  "process.stdin.on('data', (c) => {",
  "  buf += c; let i;",
  "  while ((i = buf.indexOf('\\n')) >= 0) {",
  "    const cmd = buf.slice(0, i).trim(); buf = buf.slice(i + 1);",
  "    if (cmd === 'PIDS') process.stdout.write('corrupt-pids\\n');",
  "  }",
  "});",
  "setInterval(() => {}, 1000);",
].join('\n');

const SUPERVISOR_CHANNEL_TERMINATE_FAILURE_STUB = [
  "process.stdout.write(JSON.stringify({event:'ready',leader_pid:process.pid})+'\\n');",
  "process.stdin.setEncoding('utf8');",
  "let buf='';",
  "process.stdin.on('data', (c) => {",
  "  buf += c; let i;",
  "  while ((i = buf.indexOf('\\n')) >= 0) {",
  "    const cmd = buf.slice(0, i).trim(); buf = buf.slice(i + 1);",
  "    if (cmd === 'TERMINATE') process.stdout.write(JSON.stringify({terminated:false,error:'job_pids still reported processes after deadline',remaining_pids:[999]})+'\\n');",
  "  }",
  "});",
  "setInterval(() => {}, 1000);",
].join('\n');

function spawnSupervisorStubProc(code) {
  const proc = spawn(process.execPath, ['-e', code], {
    windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
  });
  proc.on('error', () => {});
  return proc;
}

async function checkSupervisorChannelTeardownFallback(logFile) {
  let supervisorProc = null;
  const spawnProc = () => {
    supervisorProc = spawnSupervisorStubProc(SUPERVISOR_CHANNEL_FAILURE_STUB);
    return supervisorProc;
  };
  const tree = await spawnWindowsSupervisedTree(process.execPath, [], { logFile, spawnProc });
  try {
    let channelErr = null;
    try {
      await tree.getTreeState();
    } catch (err) {
      channelErr = err;
    }
    assert(String(channelErr?.message ?? '').includes('supervisor_malformed_json'),
      'post_handshake_channel_error_not_detected');
    let teardownErr = null;
    try {
      await terminateProcessTree(tree);
    } catch (err) {
      teardownErr = err;
    }
    assert(teardownErr instanceof Error, 'post_handshake_teardown_failure_missing');
    assert(teardownErr !== channelErr, 'post_handshake_channel_error_returned_as_teardown_result');
    assert(!Object.prototype.hasOwnProperty.call(teardownErr, 'channelError'),
      'post_handshake_raw_channel_error_attached');
    assert(String(teardownErr.channelErrorMessage ?? '').includes('supervisor_malformed_json'),
      'post_handshake_channel_error_message_lost');
    assert(teardownErr.channelErrorName === 'Error', 'post_handshake_channel_error_name_lost');
    assert(await waitForChildExit(supervisorProc, 2000)
      && (supervisorProc.exitCode !== null || supervisorProc.signalCode !== null),
    'post_handshake_supervisor_survived_teardown');
    assert(supervisorProc.stdin.writableEnded === true, 'post_handshake_supervisor_stdin_not_closed');
    assertNoSelfCleanupError(channelErr);
    assertNoSelfCleanupError(teardownErr);
  } finally {
    await emergencyCleanupChild(supervisorProc);
  }
  await checkMalformedPidsAcyclicDiagnostics(logFile);
  return true;
}

async function checkSupervisorChannelStructuredFailure(logFile) {
  let supervisorProc = null;
  const spawnProc = () => {
    supervisorProc = spawnSupervisorStubProc(SUPERVISOR_CHANNEL_TERMINATE_FAILURE_STUB);
    return supervisorProc;
  };
  const tree = await spawnWindowsSupervisedTree(process.execPath, [], { logFile, spawnProc });
  try {
    let caught = null;
    try {
      await terminateProcessTree(tree);
    } catch (err) {
      caught = err;
    }
    assert(caught instanceof Error, 'structured_terminate_failure_missing');
    assert(caught.supervisorError === 'job_pids still reported processes after deadline',
      'structured_supervisor_error_lost');
    assert(JSON.stringify(caught.remainingPids) === '[999]', 'structured_remaining_pids_lost');
    assert(caught.supervisorResponse?.terminated === false
      && caught.supervisorResponse?.error === 'job_pids still reported processes after deadline'
      && JSON.stringify(caught.supervisorResponse?.remaining_pids) === '[999]',
    'structured_supervisor_response_lost');
    assert(await waitForChildExit(supervisorProc, 2000)
      && (supervisorProc.exitCode !== null || supervisorProc.signalCode !== null),
    'structured_failure_stub_survived_teardown');
    assertNoSelfCleanupError(caught);
  } finally {
    await emergencyCleanupChild(supervisorProc);
  }
  return true;
}

async function checkSupervisorChannelExitBeforeStdoutDrain(logFile) {
  let supervisorProc = null;
  const spawnProc = () => {
    supervisorProc = spawnSupervisorStubProc(SUPERVISOR_CHANNEL_FAST_EXIT_STUB);
    return supervisorProc;
  };
  try {
    const tree = await spawnWindowsSupervisedTree(process.execPath, [], { logFile, spawnProc });
    const result = await tree.terminate();
    assert(result.terminated === true && Array.isArray(result.remaining_pids)
      && result.remaining_pids.length === 0, 'fast_exit_terminate_reply_invalid');
    assert(await waitForChildExit(supervisorProc, 2000)
      && supervisorProc.exitCode === 0, 'fast_exit_stub_did_not_exit_cleanly');
    return true;
  } finally {
    await emergencyCleanupChild(supervisorProc);
  }
}

function createFakeSupervisorProc() {
  const proc = new EventEmitter();
  proc.stdout = new EventEmitter();
  proc.stderr = new EventEmitter();
  proc.stdin = new EventEmitter();
  proc.stdout.setEncoding = () => {};
  proc.stderr.setEncoding = () => {};
  proc.stdin.writableEnded = false;
  proc.stdin.write = () => true;
  proc.stdin.end = () => { proc.stdin.writableEnded = true; };
  proc.killed = false;
  proc.kill = () => { proc.killed = true; proc.exitCode = 0; return true; };
  proc.exitCode = null;
  proc.signalCode = null;
  proc.pid = 999999999;
  return proc;
}

async function checkSupervisorChannelFatalClearsQueuedReplies() {
  const proc = createFakeSupervisorProc();
  const epipe = Object.assign(new Error('write EPIPE'), { code: 'EPIPE' });
  try {
    const channel = createSupervisorChannel(proc);
    proc.stdout.emit('data', `${JSON.stringify({ event: 'ready', leader_pid: 1234 })}\n`);
    const ready = await channel.nextLine(100);
    assert(ready?.event === 'ready' && ready.leader_pid === 1234, 'fatal_queue_ready_line_lost');
    proc.stdout.emit('data', `${JSON.stringify({ terminated: true, remaining_pids: [] })}\n`);
    proc.stdin.emit('error', epipe);
    proc.stdout.emit('data', 'malformed-json\n');
    proc.stdout.emit('end');
    proc.emit('close', 0, null);
    let caught = null;
    try {
      await terminateSupervisorViaChannel(channel, proc);
    } catch (err) {
      caught = err;
    }
    assert(caught instanceof Error, 'fatal_queue_terminate_failure_missing');
    assert(String(caught.message).includes('supervisor_terminate_channel_failed'),
      'fatal_queue_false_positive_terminate_success');
    assert(String(caught.channelErrorMessage ?? '').includes('EPIPE'),
      'fatal_queue_channel_error_lost');
    assert(proc.stdin.writableEnded === true && proc.killed === true,
      'fatal_queue_fallback_cleanup_not_invoked');
    assertNoSelfCleanupError(caught);
    let nextErr = null;
    try {
      await channel.nextLine(50);
    } catch (err) {
      nextErr = err;
    }
    assert(nextErr === epipe, 'fatal_queue_nextline_returned_stale_reply');
    return true;
  } finally {
    await emergencyCleanupChild(proc);
  }
}

async function checkSupervisorChannelFatalAfterClose() {
  const proc = createFakeSupervisorProc();
  try {
    const channel = createSupervisorChannel(proc);
    proc.stdout.emit('data', `${JSON.stringify({ event: 'ready', leader_pid: 5678 })}\n`);
    assert((await channel.nextLine(100))?.leader_pid === 5678, 'close_first_ready_line_lost');
    proc.stdout.emit('data', `${JSON.stringify({ terminated: true, remaining_pids: [] })}\n`);
    proc.stdout.emit('end');
    proc.emit('close', 0, null);
    let sendErr = null;
    try {
      await channel.send('TERMINATE', 50);
    } catch (err) {
      sendErr = err;
    }
    assert(String(sendErr?.message ?? '').includes('supervisor_exit'),
      'send_after_close_consumed_unsolicited_reply');
    const queued = await channel.nextLine(50);
    assert(queued?.terminated === true, 'close_first_valid_queued_reply_lost');
    const epipe = Object.assign(new Error('write EPIPE after close'), { code: 'EPIPE' });
    proc.stdin.emit('error', epipe);
    let nextErr = null;
    try {
      await channel.nextLine(50);
    } catch (err) {
      nextErr = err;
    }
    assert(nextErr === epipe, 'fatal_after_close_failed_to_override_closed_error');
    return true;
  } finally {
    await emergencyCleanupChild(proc);
  }
}

async function checkSupervisorChannelSendEpipeWithQueuedReply() {
  const epipeErr = Object.assign(new Error('write EPIPE'), { code: 'EPIPE' });
  const proc = createFakeSupervisorProc();
  proc.stdin.write = () => { throw epipeErr; };
  const unhandled = [];
  const onUnhandled = (err) => unhandled.push(err);
  process.on('unhandledRejection', onUnhandled);
  try {
    const channel = createSupervisorChannel(proc);
    proc.stdout.emit('data', `${JSON.stringify({ event: 'ready', leader_pid: 1234 })}\n`);
    assert((await channel.nextLine(100))?.leader_pid === 1234, 'send_epipe_ready_line_lost');
    proc.stdout.emit('data', `${JSON.stringify({ terminated: true, remaining_pids: [] })}\n`);
    let sendErr = null;
    try {
      await channel.send('TERMINATE');
    } catch (err) {
      sendErr = err;
    }
    assert(sendErr === epipeErr, 'send_epipe_did_not_reject_with_original_error');
    let terminateErr = null;
    try {
      await terminateSupervisorViaChannel(channel, proc);
    } catch (err) {
      terminateErr = err;
    }
    assert(terminateErr instanceof Error, 'send_epipe_terminate_failure_missing');
    assert(String(terminateErr.message).includes('write EPIPE')
      && String(terminateErr.channelErrorMessage ?? '').includes('EPIPE'),
    'send_epipe_terminate_channel_error_lost');
    assert(proc.stdin.writableEnded === true && proc.killed === true,
      'send_epipe_fallback_cleanup_not_invoked');
    assertNoSelfCleanupError(terminateErr);
    let nextErr = null;
    try {
      await channel.nextLine(50);
    } catch (err) {
      nextErr = err;
    }
    assert(nextErr === epipeErr, 'send_epipe_nextline_returned_stale_reply');
    await sleep(20);
    assert(unhandled.length === 0, 'send_epipe_orphaned_unhandled_rejection');
    return true;
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await emergencyCleanupChild(proc);
  }
}

async function checkSupervisorChannelSendRejectsUnsolicitedQueuedReply() {
  const proc = createFakeSupervisorProc();
  const unhandled = [];
  const onUnhandled = (err) => unhandled.push(err);
  process.on('unhandledRejection', onUnhandled);
  try {
    const channel = createSupervisorChannel(proc);
    proc.stdout.emit('data', `${JSON.stringify({ event: 'ready', leader_pid: 1234 })}\n`);
    assert((await channel.nextLine(100))?.leader_pid === 1234, 'send_unsolicited_ready_line_lost');
    proc.stdout.emit('data', `${JSON.stringify({ terminated: true, remaining_pids: [] })}\n`);
    let sendErr = null;
    try {
      await channel.send('TERMINATE');
    } catch (err) {
      sendErr = err;
    }
    assert(String(sendErr?.message ?? '').includes('supervisor_unsolicited_queued_reply'),
      'send_consumed_unsolicited_queued_reply_as_ack');
    let nextErr = null;
    try {
      await channel.nextLine(50);
    } catch (err) {
      nextErr = err;
    }
    assert(nextErr === sendErr, 'send_unsolicited_fatal_not_latched');
    await sleep(20);
    assert(unhandled.length === 0, 'send_unsolicited_orphaned_unhandled_rejection');
    return true;
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await emergencyCleanupChild(proc);
  }
}

async function checkMalformedPidsAcyclicDiagnostics(logFile) {
  let supervisorProc = null;
  const spawnProc = () => {
    supervisorProc = spawnSupervisorStubProc(SUPERVISOR_CHANNEL_FAILURE_STUB);
    return supervisorProc;
  };
  try {
    let caughtErr = null;
    try {
      await spawnRealCoreChild('python', {}, 'proj', '/tmp', logFile, {
        findFreeLoopbackPort: async () => 45123,
        spawnSupervisedTree: (_pythonExe, commandArgs, options) => spawnWindowsSupervisedTree(
          process.execPath, commandArgs, { ...options, spawnProc },
        ),
        waitForCoreReady: async (tree) => {
          await tree.getTreeState();
          throw new Error('unexpected_malformed_pids_ready');
        },
      });
    } catch (err) {
      caughtErr = err;
    }
    assert(String(caughtErr?.message ?? '').includes('supervisor_malformed_json'),
      'malformed_pids_primary_error_lost');
    assert(Array.isArray(caughtErr?.cleanupErrors) && caughtErr.cleanupErrors.length > 0,
      'malformed_pids_fallback_error_missing');
    assertNoSelfCleanupError(caughtErr);
    for (const item of caughtErr.cleanupErrors) {
      assert(!Object.prototype.hasOwnProperty.call(item, 'channelError'), 'detached_channel_error_leaked');
    }
    const serialized = JSON.stringify(caughtErr, (_k, v) => (
      v instanceof Error ? { name: v.name, message: v.message, ...v } : v
    ));
    assert(typeof serialized === 'string', 'malformed_pids_diagnostics_not_serializable');
    assert(await waitForChildExit(supervisorProc, 2000)
      && (supervisorProc.exitCode !== null || supervisorProc.signalCode !== null),
    'malformed_pids_stub_survived_teardown');
  } finally {
    await emergencyCleanupChild(supervisorProc);
  }
  return true;
}

async function checkFalsyTeardownRejections() {
  for (const falsy of [false, null, undefined, 0, '']) {
    const originalError = new Error('synodx_core_early_exit:1');
    let spawns = 0;
    let teardowns = 0;
    let caught = null;
    try {
      await spawnRealCoreChild('python', {}, 'proj', '/tmp', '/tmp/log', {
        findFreeLoopbackPort: async () => 45123,
        spawnSupervisedTree: async () => {
          spawns += 1;
          return { getOutput: () => 'EADDRINUSE address already in use' };
        },
        waitForCoreReady: async () => { throw originalError; },
        terminateProcessTree: async () => { teardowns += 1; throw falsy; },
      });
    } catch (err) {
      caught = err;
    }
    assert(caught === originalError, `falsy_teardown_original_error_lost:${String(falsy)}`);
    assert(spawns === 1 && teardowns === 1, `falsy_teardown_retry_abort_failed:${String(falsy)}`);
    assert(Array.isArray(caught.cleanupErrors) && caught.cleanupErrors.includes(falsy),
      `falsy_teardown_value_missing:${String(falsy)}`);
  }
  return true;
}

async function checkSpawnRetryDiagnostics() {
  const teardownError = new Error('supervisor_teardown_failed');
  const readinessError = new Error('synodx_core_early_exit:1');
  let spawnCount = 0;
  const fakeTree = { getOutput: () => 'EADDRINUSE address already in use' };
  let caught = null;
  try {
    await spawnRealCoreChild('python', {}, 'proj', '/tmp', '/tmp/log', {
      findFreeLoopbackPort: async () => 45123,
      spawnSupervisedTree: async () => { spawnCount += 1; return fakeTree; },
      waitForCoreReady: async () => { throw readinessError; },
      terminateProcessTree: async () => { throw teardownError; },
    });
  } catch (err) {
    caught = err;
  }
  assert(caught === readinessError, 'teardown_failure_retry_identity_lost');
  assert(spawnCount === 1, 'teardown_failure_aborted_retry_expected');
  assert(Array.isArray(caught.cleanupErrors) && caught.cleanupErrors.includes(teardownError),
    'teardown_failure_cleanup_error_missing');
  assert(typeof caught.startupDiagnostics === 'string', 'teardown_failure_diagnostics_missing');
  const attemptErrors = [
    new Error('synodx_core_early_exit:1'),
    new Error('synodx_core_early_exit:2'),
    new Error('synodx_core_early_exit:3'),
  ];
  const thirdOriginalError = attemptErrors[2];
  let spawns = 0;
  let teardowns = 0;
  let exhausted = null;
  try {
    await spawnRealCoreChild('python', {}, 'proj', '/tmp', '/tmp/log', {
      findFreeLoopbackPort: async () => 45123,
      spawnSupervisedTree: async () => {
        spawns += 1;
        return { getOutput: () => 'EADDRINUSE address already in use' };
      },
      waitForCoreReady: async () => { throw attemptErrors[spawns - 1]; },
      terminateProcessTree: async () => {
        teardowns += 1;
        return { terminated: true, remaining_pids: [] };
      },
    });
  } catch (err) {
    exhausted = err;
  }
  assert(spawns === 3 && teardowns === 3, 'retry_exhaustion_attempt_count_mismatch');
  assert(exhausted === thirdOriginalError, 'retry_exhaustion_final_error_lost');
  assert(String(exhausted.stack).includes('synodx_core_early_exit:3'), 'retry_exhaustion_stack_lost');
  assert(typeof exhausted.startupDiagnostics === 'string', 'retry_exhaustion_diagnostics_lost');
  return true;
}

async function checkNestedCleanupErrorsAppended() {
  const innerCleanupErr = new Error('inner_cleanup_failure');
  const extraCleanupErr = new Error('inner_extra_cleanup_failure');
  const outerCleanupErr = new Error('outer_cleanup_failure');
  const primaryError = new Error('nested_primary_failure');
  primaryError.cleanupErrors = [innerCleanupErr];
  let thrown = null;
  try {
    await runWithManagedCleanup(async () => {
      await runWithManagedCleanup(async () => {
        throw primaryError;
      }, [async () => { throw extraCleanupErr; }]);
    }, [async () => { throw outerCleanupErr; }]);
  } catch (err) {
    thrown = err;
  }
  assert(thrown === primaryError, 'nested_cleanup_primary_error_lost');
  assert(Array.isArray(thrown.cleanupErrors), 'nested_cleanup_errors_missing');
  assert(thrown.cleanupErrors.includes(innerCleanupErr), 'nested_cleanup_inner_error_lost');
  assert(thrown.cleanupErrors.includes(extraCleanupErr), 'nested_cleanup_extra_error_lost');
  assert(thrown.cleanupErrors.includes(outerCleanupErr), 'nested_cleanup_outer_error_lost');
  return true;
}

async function runNegativeSelfChecks(options = {}) {
  const cleanups = options.cleanups ?? [];
  const tempDir = createTempDir(cleanups, 'synodx-live-negative-');
  const gitTemplateDir = path.join(tempDir, 'empty-git-template');
  fs.mkdirSync(gitTemplateDir, { recursive: true });
  checkSanitizedGitEnv(gitTemplateDir);
  checkListenerOwnershipMatrix();
  checkPathInsideRealRootNegative();
  checkPosixListenerParserFixtures();
  await checkListenerOwnershipNegative(cleanups);
  await checkPreProbeOwnershipNegative(cleanups);
  await checkFreshPostProbeOwnershipNegative(cleanups);
  await checkManagedCleanupNegative();
  await checkAsyncRejectionManagedCleanup();
  await checkManagedCleanupFalsyRejections();
  await checkNestedCleanupErrorsAppended();
  await checkReadinessErrorPreservedNegative();
  await checkDiagnosticsFailurePreservesReadinessError();
  await checkTerminateProcessTreeStrict();
  await checkSpawnRetryDiagnostics();
  await checkFalsyTeardownRejections();
  await checkSupervisorChannelMalformedJson();
  await checkSupervisorChannelTeardownFallback(path.join(tempDir, 'supervisor-channel-failure.log'));
  await checkSupervisorChannelStructuredFailure(path.join(tempDir, 'supervisor-channel-structured-failure.log'));
  await checkSupervisorChannelExitBeforeStdoutDrain(path.join(tempDir, 'supervisor-channel-fast-exit.log'));
  await checkSupervisorChannelFatalClearsQueuedReplies();
  await checkSupervisorChannelFatalAfterClose();
  await checkSupervisorChannelSendEpipeWithQueuedReply();
  await checkSupervisorChannelSendRejectsUnsolicitedQueuedReply();
  checkWindowsSupervisorHandleInheritanceSource();
  const pythonBin = options.pythonBin ?? process.env.SYNODX_PYTHON ?? 'python';
  await checkSupervisorStdinEofJobCleanup(pythonBin, tempDir);
  await checkStalledHandshakeNegative(pythonBin);
  if (options.pythonBin) {
    await runSupervisedTreeSelfCheck({
      pythonBin: options.pythonBin,
      childEnv: options.childEnv ?? process.env,
      logFile: path.join(tempDir, 'selfcheck-child.log'),
    });
  }
  return true;
}

const SEED_REAL_CORE_S7_PY = String.raw`
import json, sys
from pathlib import Path
from synodx.orchestration.mobile.mobile_task_turn_store import cancel_task_turn, create_task_turn
from synodx.orchestration.scheduler.owner_intent_gateway import submit_owner_help_request
from synodx.policy.lifecycle.device_pairing_policy import (
    complete_device_pairing, create_pairing_challenge, default_device_ledger_path,
)

primary_root = Path(sys.argv[1])
other_root = Path(sys.argv[2])
other_id = sys.argv[3]
registry_path = Path(sys.argv[4])

reg = json.loads(registry_path.read_text(encoding='utf-8'))
reg.setdefault('projects', {})[other_id] = {
    'project_id': other_id,
    'display_name': 'S7 Other Project',
    'target_root': str(other_root),
    'mode': 'observe',
    'healthy': True,
}
registry_path.write_text(json.dumps(reg, indent=2), encoding='utf-8')

ledger = default_device_ledger_path(primary_root)
c_owner = create_pairing_challenge(ledger, role='owner', endpoint_url='http://127.0.0.1:8765', ttl_sec=600)
p_owner = complete_device_pairing(
    ledger, challenge_id=c_owner['challenge_id'], one_time_code=c_owner['one_time_code'], device_label='s7-owner',
)
c_viewer = create_pairing_challenge(ledger, role='viewer', endpoint_url='http://127.0.0.1:8765', ttl_sec=600)
p_viewer = complete_device_pairing(
    ledger, challenge_id=c_viewer['challenge_id'], one_time_code=c_viewer['one_time_code'], device_label='s7-viewer',
)
submit_owner_help_request(
    primary_root,
    work_ref='work-s7-1',
    role_id='dev',
    title='S7-REAL-SECRET-HELP-TITLE',
    question='S7-REAL-SECRET-HELP-QUESTION',
    options=['approve', 'reject'],
    severity='awaiting_owner',
)
turn = create_task_turn(
    primary_root,
    prompt='S7-REAL-SECRET-TURN-PROMPT',
    mode='work',
    actor_id=p_owner['device_id'],
    initial_status='awaiting_approval',
    extra_fields={'approval_digest': 'S7-REAL-SECRET-DIGEST'},
)
cancel_task_turn(primary_root, turn['turn_id'], reason='s7_fixture_settled')
print(json.dumps({
    'owner_token': p_owner['device_token'],
    'owner_device_id': p_owner['device_id'],
    'viewer_token': p_viewer['device_token'],
    'viewer_device_id': p_viewer['device_id'],
}))
`;

function seedRealCoreS7Fixtures(opts) {
  const otherProjectId = `s7-other-${randomBytes(3).toString('hex')}`;
  const otherProjectRoot = path.join(opts.tmpRoot, otherProjectId);
  fs.mkdirSync(otherProjectRoot, { recursive: true });
  fs.writeFileSync(path.join(otherProjectRoot, 'README.md'), '# S7 Other Isolated Project\n');
  initIsolatedGitRepo(otherProjectRoot, path.join(opts.tmpRoot, 'home'), opts.gitTemplateDir);
  const res = spawnSync(opts.pythonBin, [
    '-B', '-c', SEED_REAL_CORE_S7_PY,
    opts.primaryProjectRoot, otherProjectRoot, otherProjectId, opts.childEnv.SYNODX_REGISTRY_PATH,
  ], { env: opts.childEnv, encoding: 'utf-8' });
  assert(res.status === 0, `seed_real_core_s7_failed:${res.stderr ?? res.error ?? ''}`);
  const seeded = JSON.parse(String(res.stdout ?? '').trim());
  assert(typeof seeded.owner_token === 'string' && seeded.owner_token.length > 0, 'seed_owner_token_missing');
  assert(typeof seeded.viewer_token === 'string' && seeded.viewer_token.length > 0, 'seed_viewer_token_missing');
  return {
    otherProjectId,
    ownerToken: seeded.owner_token,
    ownerDeviceId: seeded.owner_device_id,
    viewerToken: seeded.viewer_token,
    secrets: [
      'S7-REAL-SECRET-HELP-TITLE',
      'S7-REAL-SECRET-HELP-QUESTION',
      'S7-REAL-SECRET-TURN-PROMPT',
      'S7-REAL-SECRET-DIGEST',
      seeded.owner_device_id,
      opts.primaryProjectRoot,
    ],
  };
}

async function fetchCoreJson(url, headers = {}) {
  const res = await fetch(url, { headers, redirect: 'error' });
  assert(res.status === 200, `real_core_direct_fetch_failed:${url}:${res.status}`);
  return res.json();
}

async function runRealCoreS7RbacSuite(opts) {
  const seeded = seedRealCoreS7Fixtures(opts);
  const s7StateDir = createTempDir(opts.cleanups, 'synodx-live-real-s7-');
  const relay = createBlindRelayServer({ hostSecret: HOST_SECRET, ticketSecret: TICKET_SECRET });
  const bound = await relay.listen(0, '127.0.0.1');
  opts.cleanups.push(() => relay.close({ drainTimeoutMs: 50 }));

  const keysU = await generateX25519KeyPair();
  const keysR = await generateX25519KeyPair();
  const pairU = await pairViaCli({
    relayWsUrl: bound.wsUrl, stateDir: s7StateDir, hostId: opts.coreHostId,
    deviceId: 'mob-real-s7-u', clientPublicKey: keysU.publicKey,
    role: 'viewer', deviceToken: seeded.ownerToken,
  });
  const pairR = await pairViaCli({
    relayWsUrl: bound.wsUrl, stateDir: s7StateDir, hostId: opts.coreHostId,
    deviceId: 'mob-real-s7-r', clientPublicKey: keysR.publicKey,
    role: 'viewer', deviceToken: seeded.ownerToken, allowedProjects: [opts.coreProjectId],
  });
  const store = await HostBridgeStore.openExisting(s7StateDir, opts.coreHostId);
  const bridge = new HostOutboundBridge({
    relayWsUrl: bound.wsUrl, relayHostSecret: HOST_SECRET, relayTicketSecret: TICKET_SECRET,
    localSynodxUrl: opts.coreUrl, store, pingIntervalMs: 60_000,
  });
  opts.cleanups.push(() => bridge.stop());
  await bridge.start();

  const clientUnrest = await connectE2eeClient(opts.cleanups, { bundle: pairU.bundle, clientKeys: keysU });
  const clientRest = await connectE2eeClient(opts.cleanups, { bundle: pairR.bundle, clientKeys: keysR });
  const q = `?project=${encodeURIComponent(opts.coreProjectId)}`;
  const ownerHeaders = { Authorization: `Bearer ${seeded.ownerToken}` };
  // X-Forwarded-For disables direct-loopback owner bypass so live Core enforces viewer_token redaction.
  const viewerHeaders = { Authorization: `Bearer ${seeded.viewerToken}`, 'X-Forwarded-For': '127.0.0.1' };
  const coreOwnerTurns = await fetchCoreJson(`${opts.coreUrl}/api/v1/turns${q}`, ownerHeaders);
  const coreViewerFeed = await fetchCoreJson(`${opts.coreUrl}/api/v1/mobile/feed${q}`, viewerHeaders);
  const coreViewerProjects = await fetchCoreJson(`${opts.coreUrl}/api/v1/projects`, viewerHeaders);
  const coreViewerTurns = await fetchCoreJson(`${opts.coreUrl}/api/v1/turns${q}`, viewerHeaders);

  await assertS7ViewerParity({
    clientUnrest, clientRest, allowedProject: opts.coreProjectId,
    coreViewerFeed, coreViewerProjects, coreOwnerTurns, coreViewerTurns, secrets: seeded.secrets,
  });
  await assertS7NegativeRejections({
    clientUnrest, clientRest, allowedProject: opts.coreProjectId, disallowedProject: seeded.otherProjectId,
  });
  return {
    viewer_parity_ok: true,
    turns_actor_id_omitted: true,
    unrestricted_inbox_viewer_ok: true,
    restricted_unscoped_inbox_403: true,
    viewer_write_403: true,
    disallowed_project_403: true,
  };
}

async function runRealCoreMode() {
  const pythonBin = process.env.SYNODX_PYTHON || 'python';
  if (!isSynodxPythonAvailable(pythonBin)) {
    console.log(JSON.stringify({
      status: 'not_executed', mode: 'real_synodx_core', reason: 'synodx_python_not_installed',
    }, null, 2));
    process.exitCode = 2;
    return;
  }
  const cleanups = [];
  const passedResult = await runWithManagedCleanup(async () => {
    const expectedProjectId = `s5-realcore-${randomBytes(4).toString('hex')}`;
    const isolated = createIsolatedTempRoot(cleanups, expectedProjectId);
    await runNegativeSelfChecks({
      cleanups, pythonBin, childEnv: isolated.childEnv,
    });
    const logFile = path.join(isolated.tmpRoot, 'core-child.log');
    const core = await spawnRealCoreChild(
      pythonBin, isolated.childEnv, expectedProjectId, isolated.tmpProject, logFile,
    );
    cleanups.push(() => terminateProcessTree(core.tree));
    const directFeed = core.body;
    assert(isRecord(directFeed) && directFeed.schema === MOBILE_FEED_SCHEMA, 'real_core_direct_feed_schema_mismatch');
    assert(directFeed.project_id === expectedProjectId, 'real_core_direct_feed_project_mismatch');
    const coreHostId = String(directFeed.host_id || '').trim();
    assert(coreHostId.length > 0, 'real_core_direct_feed_missing_host_id');
    const gate = await runRealCoreE2eeGate({
      cleanups,
      stateDir: isolated.stateDir,
      coreUrl: core.url,
      coreHostId,
      coreProjectId: expectedProjectId,
      tree: core.tree,
      port: core.port,
    });
    const s7Rbac = await runRealCoreS7RbacSuite({
      cleanups,
      pythonBin,
      childEnv: isolated.childEnv,
      tmpRoot: isolated.tmpRoot,
      gitTemplateDir: isolated.gitTemplateDir,
      primaryProjectRoot: isolated.tmpProject,
      coreUrl: core.url,
      coreHostId,
      coreProjectId: expectedProjectId,
    });
    await assertCoreLivenessAndOwnership(core.tree, core.port, 'real_core_pre_accept');
    const negativeControlsPassed = runDeterministicNegativeControls(coreHostId, expectedProjectId);
    return {
      status: 'passed',
      mode: 'real_synodx_core',
      auth_mode: 'direct_loopback_read',
      host_id: coreHostId,
      project_id: expectedProjectId,
      native_feed_http_200: gate.native_feed_http_200,
      fallback_requests: gate.fallback_requests,
      negative_controls_passed: negativeControlsPassed,
      s7_rbac: s7Rbac,
    };
  }, cleanups);
  console.log(JSON.stringify(passedResult, null, 2));
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('--real-core')) await runRealCoreMode();
  else await runMockCoreMode();
}

main().catch((err) => {
  console.error(String(err?.stack ?? err));
  if (Array.isArray(err?.errors)) {
    for (const item of err.errors) console.error(String(item?.stack ?? item));
  }
  process.exitCode = 1;
});
