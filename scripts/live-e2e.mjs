#!/usr/bin/env node
/** Real-socket live E2EE E2E runner (--mock-core default, --real-core mandatory local check). */
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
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
const FALLBACK_PATHS = new Set(['/api/v1/inbox', '/api/v1/turns', '/api/v1/projects']);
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
        ('ProcessIdList', ctypes.c_size_t * 2048),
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
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.CloseHandle.restype = wintypes.BOOL

def emit(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()

def job_pids(h_job):
    ids = JOBOBJECT_BASIC_PROCESS_ID_LIST()
    if not k32.QueryInformationJobObject(h_job, 3, ctypes.byref(ids), ctypes.sizeof(ids), None):
        return None
    return [int(ids.ProcessIdList[i] & 0xFFFFFFFF) for i in range(ids.NumberOfProcessIdsInList)]

def main():
    log_path = sys.argv[1]
    command_args = sys.argv[2:]
    log_fd = os.open(log_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND)
    nul_fd = os.open(os.devnull, os.O_RDONLY)
    log_handle = msvcrt.get_osfhandle(log_fd)
    nul_handle = msvcrt.get_osfhandle(nul_fd)
    k32.SetHandleInformation(log_handle, 1, 1)
    k32.SetHandleInformation(nul_handle, 1, 1)
    h_job = k32.CreateJobObjectW(None, None)
    if not h_job:
        raise OSError('CreateJobObjectW failed: %d' % ctypes.get_last_error())
    limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = 0x2000
    if not k32.SetInformationJobObject(h_job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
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
    pi = None
    for flags in (base_flags, base_flags | 0x01000000):
        candidate = PROCESS_INFORMATION()
        ok = k32.CreateProcessW(None, cmd_buf, None, None, True, flags,
                                ctypes.cast(env_buf, ctypes.c_void_p),
                                None, ctypes.byref(si), ctypes.byref(candidate))
        if not ok:
            raise OSError('CreateProcessW failed: %d' % ctypes.get_last_error())
        if k32.AssignProcessToJobObject(h_job, candidate.hProcess):
            pi = candidate
            break
        k32.TerminateProcess(candidate.hProcess, 1)
        k32.CloseHandle(candidate.hProcess)
        k32.CloseHandle(candidate.hThread)
    if pi is None:
        raise OSError('AssignProcessToJobObject failed')
    k32.ResumeThread(pi.hThread)
    k32.CloseHandle(pi.hThread)
    os.close(log_fd)
    os.close(nul_fd)
    emit({'event': 'ready', 'leader_pid': pi.dwProcessId})
    while True:
        raw = sys.stdin.readline()
        if not raw:
            break
        cmd = raw.strip()
        if cmd == 'PIDS':
            pids = job_pids(h_job) or []
            code = wintypes.DWORD()
            k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
            alive = code.value == 259
            emit({'pids': pids, 'leader_alive': alive,
                  'leader_exit_code': None if alive else int(code.value)})
        elif cmd == 'TERMINATE':
            k32.TerminateJobObject(h_job, 1)
            deadline = time.monotonic() + 5.0
            remaining = job_pids(h_job) or []
            while remaining and time.monotonic() < deadline:
                time.sleep(0.02)
                remaining = job_pids(h_job) or []
            k32.CloseHandle(pi.hProcess)
            k32.CloseHandle(h_job)
            emit({'terminated': True, 'remaining_pids': remaining})
            break
    k32.CloseHandle(pi.hProcess)
    k32.CloseHandle(h_job)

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
  let primaryError = null;
  let payload = null;
  try {
    payload = await runFn();
  } catch (err) {
    primaryError = err;
  }
  const cleanupErrors = await disposeCleanups(cleanupTasks);
  if (primaryError) {
    if (cleanupErrors.length > 0 && primaryError !== null && typeof primaryError === 'object') {
      primaryError.cleanupErrors = cleanupErrors;
    }
    throw primaryError;
  }
  if (cleanupErrors.length > 0) {
    throw new AggregateError(cleanupErrors, `Teardown failed with ${cleanupErrors.length} error(s)`);
  }
  return payload;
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
    const fallbackRequests = calls.filter((c) => FALLBACK_PATHS.has(c.pathname)).length;
    const nativeFeedHttp200 = calls.some((c) => {
      if (c.pathname !== '/api/v1/mobile/feed' || c.status !== 200) return false;
      if (!expectedProjectId) return true;
      return new URLSearchParams(c.search ?? '').get('project') === expectedProjectId;
    });
    const feed = isRecord(decryptedBody) ? decryptedBody : {};
    const schemaOk = feed.schema === MOBILE_FEED_SCHEMA;
    const projectOk = !!expectedProjectId && feed.project_id === expectedProjectId;
    const hostOk = !!expectedHostId && feed.host_id === expectedHostId && pairedHostId === expectedHostId;
    const ok = nativeFeedHttp200 && fallbackRequests === 0 && schemaOk && projectOk && hostOk;
    return {
      ok,
      native_feed_http_200: nativeFeedHttp200,
      fallback_requests: fallbackRequests,
      schema_ok: schemaOk,
      project_ok: projectOk,
      host_provenance_ok: hostOk,
      reason: ok ? 'ok' : 'native_feed_verification_failed',
    };
  } catch (err) {
    return { ok: false, reason: String(err?.message ?? err) };
  }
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
  const fallbackCalls = [
    { method: 'GET', pathname: '/api/v1/mobile/feed', search: query, status: 404 },
    { method: 'GET', pathname: '/api/v1/inbox', search: query, status: 200 },
    { method: 'GET', pathname: '/api/v1/turns', search: `${query}&limit=20`, status: 200 },
  ];
  const fallbackCheck = verifyNativeFeedResult(fallbackCalls, validFeed, {
    expectedHostId, pairedHostId: expectedHostId, expectedProjectId,
  });
  assert(fallbackCheck.ok === false, 'negative_control_404_fallback_failed_open');
  const nativeCalls = [{ method: 'GET', pathname: '/api/v1/mobile/feed', search: query, status: 200 }];
  const mismatchedFeed = { ...validFeed, host_id: `${expectedHostId}-mismatch` };
  const hostCheck = verifyNativeFeedResult(nativeCalls, mismatchedFeed, {
    expectedHostId, pairedHostId: expectedHostId, expectedProjectId,
  });
  assert(hostCheck.ok === false, 'negative_control_mismatched_host_failed_open');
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
  const res = await runBridgeCliCommand([
    'pair',
    '--device-id', opts.deviceId,
    '--client-pubkey', opts.clientPublicKey,
    '--role', 'owner',
    '--device-token', DEVICE_TOKEN,
    '--relay-ws-url', opts.relayWsUrl,
    '--pwa-base-url', PWA_BASE_URL,
    '--state-dir', opts.stateDir,
    '--host-id', opts.hostId,
  ], { ...process.env, RELAY_TICKET_SECRET: TICKET_SECRET });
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
    runNegativeSelfChecks({ cleanups });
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
    const negativeControlsPassed = runDeterministicNegativeControls(MOCK_HOST_ID, MOCK_PROJECT_ID);
    return {
      status: 'passed',
      mode: 'mock_core',
      negative_controls_passed: negativeControlsPassed,
      assertions: { ...assertions, ...drain.assertions, ...revoke },
    };
  }, cleanups);
  console.log(JSON.stringify(passedResult, null, 2));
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

function assertPathInsideRealRoot(candidate, realRoot) {
  const normalizedRoot = realRoot.toLowerCase();
  const normalizedCandidate = fs.realpathSync(candidate).toLowerCase();
  assert(
    normalizedCandidate === normalizedRoot || normalizedCandidate.startsWith(`${normalizedRoot}${path.sep.toLowerCase()}`),
    `isolated_git_path_outside_root:${candidate}`,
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

function parseNetstatListeningPids(output, port) {
  const pids = new Set();
  const loopbackHosts = new Set(['127.0.0.1', '0.0.0.0', '::1', '::']);
  for (const line of String(output).split(/\r?\n/)) {
    const m = /^\s*TCP\s+(\S+)\s+(\S+)\s+LISTENING\s+(\d+)\s*$/i.exec(line);
    if (!m) continue;
    const local = m[1];
    const colon = local.lastIndexOf(':');
    if (colon < 0) continue;
    const host = local.slice(0, colon).replace(/^\[|\]$/g, '').toLowerCase();
    if (Number(local.slice(colon + 1)) !== port || !loopbackHosts.has(host)) continue;
    pids.add(Number(m[3]));
  }
  return pids;
}

function parsePosixListeningPids(port) {
  const lsof = spawnSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-t'], { encoding: 'utf-8' });
  if (lsof.status === 0) {
    const pids = new Set();
    for (const token of String(lsof.stdout ?? '').split(/\s+/)) {
      if (/^\d+$/.test(token)) pids.add(Number(token));
    }
    return pids;
  }
  const ss = spawnSync('ss', ['-ltnp'], { encoding: 'utf-8' });
  const pids = new Set();
  for (const line of String(ss.stdout ?? '').split(/\r?\n/)) {
    if (!new RegExp(`[:.]${port}\\s`).test(line)) continue;
    for (const m of line.matchAll(/pid=(\d+)/g)) pids.add(Number(m[1]));
  }
  return pids;
}

function getListeningPidsForPort(port) {
  if (process.platform === 'win32') {
    const result = spawnSync('netstat', ['-ano', '-p', 'TCP'], { encoding: 'utf-8' });
    assert(result.status === 0, `netstat_failed:${result.stderr ?? result.error ?? ''}`);
    return parseNetstatListeningPids(result.stdout, port);
  }
  return parsePosixListeningPids(port);
}

async function verifyListenerOwnership(port, ownedPids) {
  const listeningPids = getListeningPidsForPort(port);
  const owned = new Set([...ownedPids].map(Number));
  const ownedListeners = [...listeningPids].filter((pid) => owned.has(pid));
  assert(listeningPids.size > 0, `core_listener_missing:${port}`);
  assert(
    ownedListeners.length > 0,
    `core_listener_not_owned:${port}:listeners=${[...listeningPids].join(',')}`,
  );
  return { port, listeningPids: [...listeningPids], ownedListeners };
}

async function assertCoreLivenessAndOwnership(tree, port, label) {
  const state = await tree.getTreeState();
  assert(state.leader_alive === true, `${label}_leader_not_alive`);
  await verifyListenerOwnership(port, state.pids);
  return state;
}

async function waitForCoreReady(tree, registryPath, expectedProjectId, tmpProject, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const before = await tree.getTreeState();
    assert(before.leader_alive === true, `synodx_core_early_exit:${before.leader_exit_code}`);
    const boundUrl = parseBoundCoreUrl(tree.getOutput(), expectedProjectId);
    if (boundUrl) {
      const port = Number(new URL(boundUrl).port);
      verifyRegistryBinding(registryPath, expectedProjectId, tmpProject, port);
      const probe = await probeCoreFeed(boundUrl, expectedProjectId);
      await assertCoreLivenessAndOwnership(tree, port, 'real_core_post_probe');
      if (probe && probe.status === 200) {
        assert(
          isRecord(probe.body) && probe.body.project_id === expectedProjectId,
          'real_core_direct_feed_project_mismatch',
        );
        return { url: boundUrl, body: probe.body, port, tree };
      }
    }
    await sleep(100);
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

function createSupervisorChannel(proc) {
  const queue = [];
  const waiters = [];
  let buffer = '';
  let stderr = '';
  const failWaiters = (err) => {
    for (const waiter of waiters.splice(0)) waiter.reject(err);
  };
  proc.stdout.setEncoding('utf-8');
  proc.stderr.setEncoding('utf-8');
  proc.stderr.on('data', (chunk) => { stderr += chunk; });
  proc.stdout.on('data', (chunk) => {
    buffer += chunk;
    let idx;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      const entry = waiters.shift();
      if (entry) {
        clearTimeout(entry.timer);
        entry.resolve(JSON.parse(line));
      } else queue.push(JSON.parse(line));
    }
  });
  proc.once('error', (err) => failWaiters(err));
  proc.once('exit', () => failWaiters(new Error(`supervisor_exit:${stderr.slice(-600)}`)));
  return {
    getStderr: () => stderr,
    nextLine(timeoutMs = 10000) {
      if (queue.length > 0) return Promise.resolve(queue.shift());
      return new Promise((resolve, reject) => {
        const entry = { resolve, reject };
        entry.timer = setTimeout(() => {
          const idx = waiters.indexOf(entry);
          if (idx >= 0) waiters.splice(idx, 1);
          reject(new Error(`supervisor_reply_timeout:${stderr.slice(-600)}`));
        }, timeoutMs);
        waiters.push(entry);
      });
    },
    send(cmd, timeoutMs = 10000) {
      const next = this.nextLine(timeoutMs);
      proc.stdin.write(`${cmd}\n`, 'utf-8');
      return next;
    },
  };
}

async function spawnWindowsSupervisedTree(pythonExe, commandArgs, options) {
  const logFile = options.logFile;
  assert(typeof logFile === 'string' && logFile.length > 0, 'supervised_tree_log_file_required');
  const args = ['-B', '-u', '-c', WINDOWS_JOB_SUPERVISOR_PY, logFile, ...commandArgs];
  const proc = spawn(pythonExe, args, {
    windowsHide: true,
    cwd: options.cwd,
    env: options.env ?? process.env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const channel = createSupervisorChannel(proc);
  const ready = await channel.nextLine(15000);
  assert(ready?.event === 'ready' && Number.isInteger(ready.leader_pid), `supervisor_not_ready:${channel.getStderr()}`);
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
      const result = await channel.send('TERMINATE', 10000);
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
  const result = await tree.terminate();
  assert(
    Array.isArray(result?.remaining_pids) && result.remaining_pids.length === 0,
    `process_tree_survived_teardown:${JSON.stringify(result)}`,
  );
  return result;
}

async function spawnRealCoreChild(pythonBin, childEnv, expectedProjectId, tmpProject, logFile) {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const port = await findFreeLoopbackPort();
    const tree = await spawnSupervisedTree(pythonBin, [
      '-B', '-m', 'synodx', 'dashboard', '--foreground', '--no-open',
      '--port', String(port), '--project', tmpProject,
    ], { env: childEnv, cwd: tmpProject, logFile });
    try {
      const ready = await waitForCoreReady(
        tree, childEnv.SYNODX_REGISTRY_PATH, expectedProjectId, tmpProject,
      );
      return { tree, url: ready.url, body: ready.body, port: ready.port };
    } catch (err) {
      lastError = err;
      await terminateProcessTree(tree);
      const output = tree.getOutput();
      const bindConflict = /EADDRINUSE|address already in use|WinError 10048|bind|port/i.test(output);
      if (!String(err.message).startsWith('synodx_core_early_exit') || !bindConflict) {
        throw new Error(`${String(err.message)}: ${output.slice(-800)}`);
      }
    }
  }
  throw new Error(`synodx_core_spawn_failed:${String(lastError?.message ?? '')}`);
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
  assert(getListeningPidsForPort(port).size > 0, 'negative_control_listener_not_detected');
  let rejected = false;
  try {
    await verifyListenerOwnership(port, new Set());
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

async function runNegativeSelfChecks(options = {}) {
  const cleanups = options.cleanups ?? [];
  const tempDir = createTempDir(cleanups, 'synodx-live-negative-');
  const gitTemplateDir = path.join(tempDir, 'empty-git-template');
  fs.mkdirSync(gitTemplateDir, { recursive: true });
  checkSanitizedGitEnv(gitTemplateDir);
  await checkListenerOwnershipNegative(cleanups);
  await checkManagedCleanupNegative();
  if (options.pythonBin) {
    await runSupervisedTreeSelfCheck({
      pythonBin: options.pythonBin,
      childEnv: options.childEnv ?? process.env,
      logFile: path.join(tempDir, 'selfcheck-child.log'),
    });
  }
  return true;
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
