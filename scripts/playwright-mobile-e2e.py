#!/usr/bin/env python3
"""Real Chromium mobile E2EE E2E runner (S5-V12-REV-002 / S5-V12-ADV-005).

Boots a real loopback relay + two live host bridges + two loopback mock cores,
then drives the built PWA in a deterministic 390x844 mobile Chromium context.
"""
from __future__ import annotations

import base64
import ctypes
import json
from contextlib import ExitStack
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
RELAY_CLI = REPO_ROOT / "packages" / "relay" / "dist" / "cli.js"
BRIDGE_CLI = REPO_ROOT / "packages" / "bridge" / "dist" / "cli.js"
PWA_INDEX = REPO_ROOT / "packages" / "pwa" / "dist" / "index.html"
PWA_SW = REPO_ROOT / "packages" / "pwa" / "dist" / "sw.js"
HOST_SECRET = "e2e-mobile-host-secret-min-16"
TICKET_SECRET = "e2e-mobile-ticket-secret-min-16"
MOBILE_FEED_SCHEMA = "synodx-mobile-feed/1"
DEVICE_KEYPAIR_STORAGE_KEY = "synodx_remote_device_keypair_v1"
EXPECTED_CLIP_BYTES = bytes([1, 2, 3, 4, 5, 6])

# REV-003 / SUP-003: all seven documented sensitive route families. Each entry
# pairs the SW no-store path token with one concrete path under that family.
SENSITIVE_ROUTE_FAMILIES = (
    ("/api/", "/api/v1/mobile/feed"),
    ("/ws", "/ws"),
    ("/synodx-relay/", "/synodx-relay/health"),
    ("/metrics", "/metrics"),
    ("/health", "/health"),
    ("/egress/", "/egress/wecom"),
    ("/callback/", "/callback/wecom"),
)

# R3A-REV-001: real same-origin HTTP-cache probe paths.
CACHE_PROBE_ORDINARY_PATH = "/ordinary-cacheable"
CACHE_PROBE_SENSITIVE_PATH_SET = frozenset(path for _, path in SENSITIVE_ROUTE_FAMILIES)
CACHE_PROBE_HTML = b"<!doctype html><html><body>cache-probe</body></html>"

# Win32 job-object constants (S5-WP2-R2-REV-004).
JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
STARTF_USESTDHANDLES = 0x00000100
HANDLE_FLAG_INHERIT = 0x00000001
ERROR_MORE_DATA = 234
STILL_ACTIVE = 259
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WAIT_OBJECT_0 = 0

# Controlled allowlist for child processes: never inherit host integration secrets.
ALLOWED_BASE_ENV_KEYS = (
    "PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "WINDIR",
    "TEMP", "TMP", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "NODE_OPTIONS",
)
EXCLUDED_BASE_ENV_PREFIXES = ("FEISHU_", "WECOM_", "SYNODX_", "RELAY_", "BRIDGE_")


def build_clean_base_env() -> dict[str, str]:
    env = {key: os.environ[key] for key in ALLOWED_BASE_ENV_KEYS if key in os.environ}
    for key in list(env):
        if key.startswith(EXCLUDED_BASE_ENV_PREFIXES):
            del env[key]
    return env

INIT_SCRIPT = r"""
(() => {
  const makeStream = () => ({
    getTracks: () => [{ stop() {} }],
  });
  const mediaDevices = (navigator.mediaDevices ??= {});
  Object.defineProperty(mediaDevices, 'getUserMedia', {
    configurable: true,
    writable: true,
    value: () => Promise.resolve(makeStream()),
  });
  class FakeMediaRecorder {
    constructor(stream) {
      this.stream = stream;
      this.mimeType = 'audio/webm';
      this.state = 'inactive';
      this.ondataavailable = null;
      this.onstop = null;
      this.onerror = null;
    }
    start() {
      this.state = 'recording';
    }
    stop() {
      if (this.state === 'inactive') return;
      this.state = 'inactive';
      if (typeof this.ondataavailable === 'function') {
        this.ondataavailable({
          data: new Blob([new Uint8Array([1, 2, 3, 4, 5, 6])], { type: 'audio/webm' }),
        });
      }
      if (typeof this.onstop === 'function') this.onstop();
    }
  }
  Object.defineProperty(window, 'MediaRecorder', {
    configurable: true,
    writable: true,
    value: FakeMediaRecorder,
  });
  window.__synodxWsOpenUrls = [];
  window.__synodxWsCloses = [];
  const NativeWebSocket = window.WebSocket;
  if (typeof NativeWebSocket === 'function') {
    class InstrumentedWebSocket extends NativeWebSocket {
      constructor(url, protocols) {
        super(url, protocols);
        window.__synodxWsOpenUrls.push(String(url));
        this.addEventListener('close', (ev) => {
          window.__synodxWsCloses.push({ url: String(url), code: ev.code, reason: ev.reason || '' });
        });
      }
    }
    window.WebSocket = InstrumentedWebSocket;
  }
})();
"""


def emit_not_executed(reason: str) -> None:
    print(json.dumps({
        "status": "not_executed",
        "mode": "playwright_mobile_e2e",
        "reason": reason,
    }, ensure_ascii=False))
    sys.exit(2)


def check_availability() -> Any:
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:  # noqa: BLE001
        emit_not_executed(f"playwright_python_unavailable: {exc}")
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
    except Exception as exc:  # noqa: BLE001
        emit_not_executed(f"chromium_browser_unavailable: {exc}")
    for artifact in (RELAY_CLI, BRIDGE_CLI, PWA_INDEX):
        if not artifact.is_file():
            emit_not_executed(f"missing_built_artifact: {artifact.relative_to(REPO_ROOT).as_posix()}")
    return sync_playwright


def assert_true(condition: Any, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def wait_until(predicate: Callable[[], Any], timeout_ms: int, label: str) -> Any:
    deadline = time.monotonic() + timeout_ms / 1000.0
    while time.monotonic() <= deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise TimeoutError(label)


def http_get_json(url: str, timeout: float = 2.0) -> Any:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


class CoreState:
    def __init__(self, host_id: str, project_id: str, approval_id: str, approval_title: str,
                 cas_conflict: bool = False):
        self.host_id = host_id
        self.project_id = project_id
        self.approval_id = approval_id
        self.approval_title = approval_title
        self.cas_conflict = cas_conflict
        self.lock = threading.Lock()
        self.inbox_revision = 1
        self.conflict_delivered = False
        self.resolved = False
        self.calls: list[dict[str, Any]] = []
        self.seeded_approvals: list[tuple[str, str]] = []
        # Offline-write-freeze held-refresh gate (AC-S6-02c): while armed,
        # every /api/v1/mobile/feed request blocks until released or timeout.
        self.feed_hold_armed = False
        self.feed_hold_entered = threading.Event()
        self.feed_release_event = threading.Event()
        # S7 SSE stream queue for deterministic immediate reconcile triggers.
        self.sse_clients: list[tuple[threading.Event, list[str]]] = []
        self.sse_connected = threading.Event()

    def register_sse_client(self) -> tuple[threading.Event, list[str]]:
        entry: tuple[threading.Event, list[str]] = (threading.Event(), [])
        with self.lock:
            self.sse_clients.append(entry)
        self.sse_connected.set()
        return entry

    def unregister_sse_client(self, entry: tuple[threading.Event, list[str]]) -> None:
        with self.lock:
            if entry in self.sse_clients:
                self.sse_clients.remove(entry)

    def push_sse(self, frame: str) -> None:
        with self.lock:
            clients = list(self.sse_clients)
        for ev, buf in clients:
            buf.append(frame)
            ev.set()

    def close_sse(self) -> None:
        with self.lock:
            clients = list(self.sse_clients)
        for ev, buf in clients:
            buf.append("__CLOSE__")
            ev.set()

    def seed_open_approval(self, approval_id: str, title: str) -> None:
        with self.lock:
            if not any(existing_id == approval_id for existing_id, _ in self.seeded_approvals):
                self.seeded_approvals.append((approval_id, title))

    def arm_feed_hold(self) -> None:
        with self.lock:
            self.feed_hold_armed = True
            self.feed_hold_entered.clear()
            self.feed_release_event.clear()

    def wait_feed_hold_entered(self, timeout: float = 15.0) -> bool:
        if not self.feed_hold_entered.wait(timeout):
            raise TimeoutError("feed_hold_not_entered")
        return True

    def release_held_feed(self) -> None:
        # Disarm before releasing so subsequent feed requests pass straight through.
        with self.lock:
            self.feed_hold_armed = False
        self.feed_release_event.set()

    def record(self, method: str, path: str, body: dict[str, Any], status: int) -> None:
        with self.lock:
            self.calls.append({
                "method": method,
                "path": path,
                "body": body,
                "status": status,
            })

    def find_calls(self, path: str, status: int | None = None) -> list[dict[str, Any]]:
        with self.lock:
            return [c for c in self.calls
                    if c["path"] == path and (status is None or c["status"] == status)]


def make_handler(state: CoreState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _read_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except (ValueError, UnicodeDecodeError):
                return {}

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/api/v1/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Coop-Event-Cursor", f"ep-{state.host_id}:1")
                self.end_headers()
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                entry = state.register_sse_client()
                ev, buf = entry
                try:
                    while True:
                        ev.wait(timeout=1.0)
                        ev.clear()
                        with state.lock:
                            pending = list(buf)
                            buf.clear()
                        for frame in pending:
                            if frame == "__CLOSE__":
                                return
                            self.wfile.write(frame.encode("utf-8"))
                            self.wfile.flush()
                except (OSError, BrokenPipeError, ConnectionResetError):
                    return
                finally:
                    state.unregister_sse_client(entry)
            if path == "/api/v1/mobile/feed":
                with state.lock:
                    hold_feed = state.feed_hold_armed
                if hold_feed:
                    state.feed_hold_entered.set()
                    state.feed_release_event.wait(timeout=15.0)
                with state.lock:
                    rev = state.inbox_revision
                    resolved = state.resolved
                    seeded_approvals = list(state.seeded_approvals)
                approvals = [] if resolved else [{
                    "id": state.approval_id,
                    "kind": "help_request",
                    "title": f"{state.approval_title} (rev {rev})",
                    "summary": "请确认本次操作",
                    "status": "open",
                    "expected_revision": rev,
                }]
                for seeded_id, seeded_title in seeded_approvals:
                    approvals.append({
                        "id": seeded_id,
                        "kind": "help_request",
                        "title": seeded_title,
                        "summary": "请确认本次操作",
                        "status": "open",
                        "expected_revision": rev,
                    })
                payload = {
                    "schema": MOBILE_FEED_SCHEMA,
                    "host_id": state.host_id,
                    "project_id": state.project_id,
                    "dispatch_state": "awaiting_owner",
                    "inbox_revision": rev,
                    "pending_approvals": approvals,
                    "active_tasks": [],
                    "latest_cursor": f"ep-{state.host_id}:{rev}",
                }
                state.record("GET", path, {}, 200)
                self._send(200, payload)
                return
            state.record("GET", path, {}, 404)
            self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            body = self._read_body()
            status = 200
            payload: dict[str, Any] = {"ok": True}
            if path == "/api/v1/intents":
                expected_revision = body.get("expected_revision")
                idempotency_key = body.get("idempotency_key")
                has_key = isinstance(idempotency_key, str) and len(idempotency_key.strip()) > 0
                with state.lock:
                    if state.cas_conflict and not state.conflict_delivered and expected_revision == 1:
                        state.conflict_delivered = True
                        state.inbox_revision = 2
                        status = 409
                        payload = {"error": "revision_conflict"}
                    elif expected_revision == state.inbox_revision and has_key:
                        state.resolved = True
                        state.inbox_revision += 1
                        status = 200
                        payload = {"ok": True}
                    else:
                        status = 409
                        payload = {"error": "revision_conflict"}
            elif path == "/api/v1/voice/transcribe":
                audio_b64 = body.get("audio_b64")
                decoded = b""
                if isinstance(audio_b64, str) and audio_b64.strip():
                    try:
                        decoded = base64.b64decode(audio_b64, validate=True)
                    except (ValueError, base64.binascii.Error):
                        decoded = b""
                if decoded:
                    payload = {"transcript": "部署已确认"}
                else:
                    status = 400
                    payload = {"error": "invalid_audio_b64"}
            elif path == "/api/v1/voice/intake":
                payload = {"ok": True}
            else:
                status = 404
                payload = {"error": "not_found"}
            state.record("POST", path, body, status)
            self._send(status, payload)

    return Handler


def start_core(state: CoreState) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class CacheProbeState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hits: dict[str, int] = {}

    def record_hit(self, path: str) -> int:
        with self.lock:
            hit = self.hits.get(path, 0) + 1
            self.hits[path] = hit
            return hit

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return dict(self.hits)


def make_cache_probe_handler(state: CacheProbeState,
                             sw_path: Path) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, status: int, body: bytes, content_type: str,
                  cache_control: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", cache_control)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/sw.js":
                try:
                    body = sw_path.read_bytes()
                except OSError:
                    self._send(404, b'{"error":"not_found"}',
                               "application/json", "no-store")
                    return
                self._send(200, body, "application/javascript; charset=utf-8", "no-store")
                return
            if path == "/cache-probe.html":
                self._send(200, CACHE_PROBE_HTML, "text/html; charset=utf-8", "no-store")
                return
            if path == CACHE_PROBE_ORDINARY_PATH or path in CACHE_PROBE_SENSITIVE_PATH_SET:
                hit = state.record_hit(path)
                body = json.dumps(
                    {"ok": True, "path": path, "hit": hit}).encode("utf-8")
                self._send(200, body, "application/json", "public, max-age=3600")
                return
            self._send(404, b'{"error":"not_found"}', "application/json", "no-store")

    return Handler


# --- Exact 64-bit-safe Win32 job-object structures ---------------------------
class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JOBOBJECT_BASIC_PROCESS_ID_LIST(ctypes.Structure):
    _fields_ = [
        ("NumberOfAssignedProcesses", ctypes.c_uint32),
        ("NumberOfProcessIdsInList", ctypes.c_uint32),
        ("ProcessIdList", ctypes.c_size_t * 1),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_uint32),
        ("dwY", ctypes.c_uint32),
        ("dwXSize", ctypes.c_uint32),
        ("dwYSize", ctypes.c_uint32),
        ("dwXCountChars", ctypes.c_uint32),
        ("dwYCountChars", ctypes.c_uint32),
        ("dwFillAttribute", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_uint32),
        ("dwThreadId", ctypes.c_uint32),
    ]


def _k32() -> Any:
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
    ]
    kernel32.SetInformationJobObject.restype = ctypes.c_int
    kernel32.QueryInformationJobObject.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    kernel32.QueryInformationJobObject.restype = ctypes.c_int
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.TerminateJobObject.restype = ctypes.c_int
    kernel32.CreateProcessW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_wchar_p,
        ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
    ]
    kernel32.CreateProcessW.restype = ctypes.c_int
    kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
    kernel32.ResumeThread.restype = ctypes.c_uint32
    kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.TerminateProcess.restype = ctypes.c_int
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.WaitForSingleObject.restype = ctypes.c_uint32
    kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    kernel32.GetExitCodeProcess.restype = ctypes.c_int
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.SetHandleInformation.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
    ]
    kernel32.SetHandleInformation.restype = ctypes.c_int
    kernel32.GetLastError.argtypes = []
    kernel32.GetLastError.restype = ctypes.c_uint32
    return kernel32


class WindowsJobObject:
    """Owned Win32 job object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE."""

    def __init__(self, kernel32: Any = None):
        if sys.platform != "win32":
            raise RuntimeError("windows_job_object_requires_win32")
        self.k32 = kernel32 if kernel32 is not None else _k32()
        self.job_handle: int | None = self.k32.CreateJobObjectW(None, None)
        if not self.job_handle:
            raise ctypes.WinError(self.k32.GetLastError())
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = self.k32.SetInformationJobObject(
            self.job_handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = self.k32.GetLastError()
            self.close()
            raise ctypes.WinError(err)
        self._closed = False

    def query_pids(self) -> list[int]:
        assert_true(self.job_handle is not None and not self._closed, "job_object_handle_closed")
        return query_job_pids(self.job_handle)

    def close(self, cleanup_errors: list[str] | None = None) -> None:
        if self._closed:
            return
        self._closed = True
        if self.job_handle is not None:
            if not self.k32.CloseHandle(self.job_handle):
                err = self.k32.GetLastError()
                if cleanup_errors is not None:
                    cleanup_errors.append(f"job_handle_close_failed:{err}")
            self.job_handle = None


def query_job_pids(job_handle: int, initial_capacity: int = 64) -> list[int]:
    """Enumerate every PID assigned to the job from a variable-length byte buffer.

    Never index JOBOBJECT_BASIC_PROCESS_ID_LIST.ProcessIdList (a c_size_t * 1
    fixed field); read the full PID array from the raw buffer at its offset.
    """
    kernel32 = _k32()
    capacity = max(1, int(initial_capacity))
    pid_size = ctypes.sizeof(ctypes.c_size_t)
    offset = JOBOBJECT_BASIC_PROCESS_ID_LIST.ProcessIdList.offset
    header_size = offset
    for _ in range(24):
        buf = ctypes.create_string_buffer(header_size + capacity * pid_size)
        ok = kernel32.QueryInformationJobObject(
            job_handle, JOB_OBJECT_BASIC_PROCESS_ID_LIST, buf, len(buf), None,
        )
        if not ok:
            err = kernel32.GetLastError()
            if err == ERROR_MORE_DATA:
                capacity = max(1, capacity * 2)
                continue
            raise ctypes.WinError(err)
        header = JOBOBJECT_BASIC_PROCESS_ID_LIST.from_buffer(buf)
        count = int(header.NumberOfProcessIdsInList)
        assigned = int(header.NumberOfAssignedProcesses)
        if assigned > count:
            capacity = max(capacity * 2, assigned + 4)
            continue
        if count > capacity or offset + count * pid_size > len(buf):
            raise RuntimeError(
                f"query_job_pids_invalid_count:count={count}:capacity={capacity}:buf_len={len(buf)}")
        pid_array = (ctypes.c_size_t * count).from_buffer(buf, offset)
        return [int(pid) for pid in pid_array]
    raise RuntimeError("query_job_pids_retry_exhausted")


def _win_set_handle_inheritable(handle: int, inheritable: bool) -> None:
    kernel32 = _k32()
    flags = HANDLE_FLAG_INHERIT if inheritable else 0
    if not kernel32.SetHandleInformation(handle, HANDLE_FLAG_INHERIT, flags):
        raise ctypes.WinError(kernel32.GetLastError())


def _pid_is_alive(pid: int) -> bool:
    if sys.platform == "win32":
        kernel32 = _k32()
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_uint32(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _pgid_has_members(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


class ManagedProcess:
    """A spawned child owning its Windows Job Object (or POSIX process group)."""

    def __init__(self, *, pid: int, proc: subprocess.Popen[Any] | None = None,
                 pgid: int | None = None, job: WindowsJobObject | None = None,
                 h_process: int | None = None,
                 log_handles: list[Any] | None = None,
                 stdout_path: Path | None = None):
        self.pid = pid
        self.proc = proc
        self.pgid = pgid
        self.job = job
        self.h_process = h_process
        self.log_handles: list[Any] = list(log_handles or [])
        self.stdout_path = stdout_path
        self._returncode: int | None = None
        self._handles_closed = False

    def poll(self) -> int | None:
        if self._returncode is not None:
            return self._returncode
        if self.proc is not None:
            self._returncode = self.proc.poll()
            return self._returncode
        if sys.platform == "win32" and self.h_process is not None:
            kernel32 = _k32()
            code = ctypes.c_uint32(0)
            if kernel32.GetExitCodeProcess(self.h_process, ctypes.byref(code)):
                if code.value != STILL_ACTIVE:
                    self._returncode = code.value
                    return self._returncode
        return None

    @property
    def returncode(self) -> int | None:
        return self.poll()

    def close_handles(self, cleanup_errors: list[str] | None = None) -> None:
        if self._handles_closed:
            return
        self._handles_closed = True
        for handle in self.log_handles:
            try:
                handle.close()
            except Exception as exc:  # noqa: BLE001
                if cleanup_errors is not None:
                    cleanup_errors.append(f"log_handle_close_failed:{self.pid}:{exc}")
        self.log_handles.clear()
        if sys.platform == "win32":
            kernel32 = _k32()
            if self.h_process is not None:
                if not kernel32.CloseHandle(self.h_process):
                    err = kernel32.GetLastError()
                    if cleanup_errors is not None:
                        cleanup_errors.append(f"process_handle_close_failed:{self.pid}:{err}")
                self.h_process = None
            if self.job is not None:
                self.job.close(cleanup_errors)


def _spawn_windows(cmd: list[str], env: dict[str, str], stdout_fh: Any,
                   stderr_fh: Any, null_fh: Any, stdout_path: Path) -> ManagedProcess:
    kernel32 = _k32()
    import msvcrt

    job = WindowsJobObject(kernel32)
    stdout_handle = msvcrt.get_osfhandle(stdout_fh.fileno())
    stderr_handle = msvcrt.get_osfhandle(stderr_fh.fileno())
    null_handle = msvcrt.get_osfhandle(null_fh.fileno())
    _win_set_handle_inheritable(stdout_handle, True)
    _win_set_handle_inheritable(stderr_handle, True)
    _win_set_handle_inheritable(null_handle, True)

    startup = STARTUPINFOW()
    startup.cb = ctypes.sizeof(STARTUPINFOW)
    startup.dwFlags = STARTF_USESTDHANDLES
    startup.hStdInput = null_handle
    startup.hStdOutput = stdout_handle
    startup.hStdError = stderr_handle
    pi = PROCESS_INFORMATION()
    cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(cmd))
    env_block = ctypes.create_unicode_buffer(
        "".join(f"{key}={value}\0" for key, value in env.items()) + "\0"
    )
    handed_off = False
    try:
        ok = kernel32.CreateProcessW(
            None, cmdline, None, None, True,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env_block, str(REPO_ROOT), ctypes.byref(startup), ctypes.byref(pi),
        )
        if not ok:
            raise ctypes.WinError(kernel32.GetLastError())
        try:
            if not kernel32.AssignProcessToJobObject(job.job_handle, pi.hProcess):
                raise ctypes.WinError(kernel32.GetLastError())
            if kernel32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
                raise ctypes.WinError(kernel32.GetLastError())
        except BaseException:
            kernel32.TerminateProcess(pi.hProcess, 1)
            raise
        managed = ManagedProcess(
            pid=int(pi.dwProcessId), job=job, h_process=pi.hProcess,
            log_handles=[stdout_fh, stderr_fh, null_fh], stdout_path=stdout_path,
        )
        handed_off = True
        return managed
    except BaseException:
        job.close()
        raise
    finally:
        # Parent copies must not leak into later spawns with bInheritHandles=True.
        for handle in (stdout_handle, stderr_handle, null_handle):
            try:
                _win_set_handle_inheritable(handle, False)
            except OSError:
                pass
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)
        if not handed_off and pi.hProcess:
            kernel32.CloseHandle(pi.hProcess)


def spawn_detached(cmd: list[str], env: dict[str, str],
                   stdout_path: Path, stderr_path: Path) -> ManagedProcess:
    stdout_fh = stdout_path.open("w", encoding="utf-8")
    stderr_fh = stderr_path.open("w", encoding="utf-8")
    try:
        if sys.platform == "win32":
            null_fh = open(os.devnull, "rb")
            try:
                return _spawn_windows(cmd, env, stdout_fh, stderr_fh, null_fh, stdout_path)
            except BaseException:
                null_fh.close()
                raise
        # POSIX: start_new_session=True guarantees pgid == proc.pid, so orphaned
        # descendants remain addressable via os.killpg(-pgid, sig) even after
        # the direct child exits.
        proc = subprocess.Popen(
            cmd, cwd=str(REPO_ROOT), env=env,
            stdin=subprocess.DEVNULL, stdout=stdout_fh, stderr=stderr_fh,
            start_new_session=True,
        )
    except BaseException:
        stdout_fh.close()
        stderr_fh.close()
        raise
    return ManagedProcess(
        pid=proc.pid, proc=proc, pgid=proc.pid,
        log_handles=[stdout_fh, stderr_fh], stdout_path=stdout_path,
    )


def wait_for_relay_port(managed: ManagedProcess, stderr_path: Path,
                        timeout_sec: float = 25.0) -> int:
    deadline = time.monotonic() + timeout_sec
    tail: list[str] = []
    offset = 0
    stdout_path = managed.stdout_path
    while time.monotonic() < deadline:
        if managed.poll() is not None:
            detail = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.is_file() else ""
            raise RuntimeError(f"relay_early_exit:{managed.returncode}: {detail[-800:]}")
        if stdout_path is not None and stdout_path.is_file():
            with stdout_path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(offset)
                chunk = fh.read()
                offset = fh.tell()
            for line in chunk.splitlines():
                line = line.strip()
                if not line:
                    continue
                tail.append(line)
                try:
                    data = json.loads(line)
                except ValueError:
                    continue
                if isinstance(data, dict) and data.get("ok") is True and isinstance(data.get("listen"), str):
                    return int(data["listen"].rsplit(":", 1)[1])
        time.sleep(0.05)
    raise RuntimeError(f"relay_startup_timeout: {tail[-5:]}")


def _wait_pgid_gone(managed: ManagedProcess, pgid: int, timeout_sec: float) -> bool:
    deadline = time.monotonic() + timeout_sec
    while True:
        # Reap our direct child if it exited so a zombie does not keep the group alive.
        managed.poll()
        if not _pgid_has_members(pgid):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _terminate_posix_tree(managed: ManagedProcess, cleanup_errors: list[str],
                          *, close_handles: bool) -> None:
    pgid = managed.pgid
    assert_true(pgid is not None, "cleanup_pgid_missing")

    def signal_group(sig: int) -> None:
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            pass

    try:
        signal_group(signal.SIGTERM)
        if not _wait_pgid_gone(managed, pgid, 3.0):
            signal_group(signal.SIGKILL)
            if not _wait_pgid_gone(managed, pgid, 3.0):
                # os.killpg(pgid, 0) succeeding proves at least one member survives.
                cleanup_errors.append(f"cleanup_process_group_still_alive:{pgid}")
    finally:
        if close_handles:
            managed.close_handles(cleanup_errors)


def _terminate_windows_tree(managed: ManagedProcess, cleanup_errors: list[str],
                            *, close_handles: bool) -> None:
    kernel32 = _k32()
    job = managed.job
    try:
        if job is None or job._closed or job.job_handle is None:
            cleanup_errors.append(f"cleanup_job_object_missing:{managed.pid}")
        else:
            if not kernel32.TerminateJobObject(job.job_handle, 1):
                err = kernel32.GetLastError()
                cleanup_errors.append(
                    f"cleanup_terminate_job_object_failed:{managed.pid}:{err}")
            else:
                # Verify the owned job is truly empty, not just that taskkill returned 128.
                deadline = time.monotonic() + 5.0
                remaining = query_job_pids(job.job_handle)
                while remaining and time.monotonic() < deadline:
                    time.sleep(0.05)
                    remaining = query_job_pids(job.job_handle)
                if remaining:
                    cleanup_errors.append(
                        f"cleanup_job_object_descendants_still_alive:{managed.pid}:{remaining}")
        if managed.h_process is not None:
            wait_result = kernel32.WaitForSingleObject(managed.h_process, 5000)
            if wait_result != WAIT_OBJECT_0:
                cleanup_errors.append(f"cleanup_process_handle_wait_failed:{managed.pid}:{wait_result}")
    finally:
        if close_handles:
            managed.close_handles(cleanup_errors)


def terminate_process_tree(managed: ManagedProcess, cleanup_errors: list[str],
                           *, close_handles: bool = True) -> None:
    # Always perform tree teardown, even if the direct child already exited,
    # because orphaned descendants can still be alive in the job / process group.
    if sys.platform == "win32":
        _terminate_windows_tree(managed, cleanup_errors, close_handles=close_handles)
    else:
        _terminate_posix_tree(managed, cleanup_errors, close_handles=close_handles)


def _wait_for_log_handle_release(paths: list[Path], timeout_sec: float = 3.0) -> None:
    """Wait for Windows to release inherited log handles after process termination."""
    deadline = time.monotonic() + timeout_sec
    for path in paths:
        while True:
            try:
                path.unlink()
                break
            except FileNotFoundError:
                break
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)


def _verify_orphan_descendant_cleanup(
    *, inject_pre_teardown_error: bool = False,
    pre_teardown_hook: Callable[[ManagedProcess, list[int]], None] | None = None,
) -> None:
    """Deterministic self-check: leader spawns a grandchild then exits immediately."""
    if sys.platform == "win32":
        _k32()
    with tempfile.TemporaryDirectory(prefix="synodx-orphan-check-") as td:
        temp = Path(td)
        terminated_cleanly = False
        primary_exc: BaseException | None = None
        teardown_errors: list[str] = []
        managed = spawn_detached(
            [sys.executable, "-c",
             "import subprocess, sys, time; "
             "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
             "sys.exit(0)"],
            build_clean_base_env(), temp / "stdout.log", temp / "stderr.log",
        )
        try:
            leader_pid = managed.pid
            descendants: list[int] = []
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if managed.poll() is not None:
                    if sys.platform == "win32":
                        assert_true(managed.job is not None, "orphan_selfcheck_job_missing")
                        descendants = [pid for pid in managed.job.query_pids() if pid != leader_pid]
                    else:
                        assert_true(managed.pgid is not None, "orphan_selfcheck_pgid_missing")
                        descendants = [pid for pid in _process_group_pids(managed.pgid)
                                       if pid != leader_pid]
                    if descendants:
                        break
                time.sleep(0.05)
            assert_true(managed.poll() is not None, "orphan_selfcheck_leader_did_not_exit")
            assert_true(len(descendants) >= 1, "orphan_selfcheck_no_descendant_before_teardown")
            assert_true(all(_pid_is_alive(pid) for pid in descendants),
                        "orphan_selfcheck_descendant_not_alive_before_teardown")

            if pre_teardown_hook is not None:
                pre_teardown_hook(managed, descendants)
            if inject_pre_teardown_error:
                raise RuntimeError("injected_pre_teardown")

            terminate_process_tree(managed, teardown_errors, close_handles=False)
            terminated_cleanly = True
            assert_true(teardown_errors == [], f"orphan_selfcheck_cleanup_errors:{teardown_errors}")
            if sys.platform == "win32":
                assert_true(managed.job is not None, "orphan_selfcheck_job_missing")
                assert_true(managed.job.query_pids() == [], "orphan_selfcheck_job_pids_not_empty")
            else:
                assert_true(managed.pgid is not None, "orphan_selfcheck_pgid_missing")
                try:
                    os.killpg(managed.pgid, 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError("orphan_selfcheck_pgid_still_has_members")
            for pid in descendants:
                assert_true(not _pid_is_alive(pid),
                            f"orphan_selfcheck_descendant_still_alive:{pid}")
        except BaseException as exc:
            primary_exc = exc
            raise
        finally:
            if not terminated_cleanly:
                try:
                    terminate_process_tree(managed, teardown_errors, close_handles=True)
                except BaseException as teardown_exc:  # noqa: BLE001
                    teardown_errors.append(f"teardown_exception:{teardown_exc}")
            managed.close_handles(teardown_errors)
            try:
                _wait_for_log_handle_release([temp / "stdout.log", temp / "stderr.log"])
            except OSError as exc:  # noqa: BLE001
                teardown_errors.append(f"log_handle_release_failed:{exc}")
            if primary_exc is not None:
                if teardown_errors:
                    detail = "orphan_selfcheck_teardown_errors: " + "; ".join(teardown_errors)
                    if hasattr(primary_exc, "add_note"):
                        primary_exc.add_note(detail)
            else:
                assert_true(teardown_errors == [],
                            f"orphan_selfcheck_handle_close_errors:{teardown_errors}")


def _verify_orphan_teardown_guarantee() -> None:
    """Regression check (S5-WP2-R3-REV-007): pre-teardown failure still tears down."""
    captured: dict[str, Any] = {}

    def hook(managed: ManagedProcess, descendants: list[int]) -> None:
        captured["managed"] = managed
        captured["descendants"] = list(descendants)

    injected = False
    try:
        _verify_orphan_descendant_cleanup(
            inject_pre_teardown_error=True, pre_teardown_hook=hook)
    except RuntimeError as exc:
        injected = str(exc) == "injected_pre_teardown"
    assert_true(injected, "teardown_guarantee_injected_error_not_propagated")

    managed = captured.get("managed")
    descendants = captured.get("descendants") or []
    assert_true(isinstance(managed, ManagedProcess), "teardown_guarantee_missing_capture")
    assert_true(len(descendants) >= 1, "teardown_guarantee_no_descendants")
    assert_true(managed._handles_closed, "teardown_guarantee_handles_not_closed")
    if sys.platform == "win32":
        assert_true(managed.job is not None and managed.job._closed
                    and managed.job.job_handle is None,
                    "teardown_guarantee_job_handle_not_closed")
    elif managed.pgid is not None:
        assert_true(not _pgid_has_members(managed.pgid),
                    "teardown_guarantee_pgid_still_has_members")
    for pid in descendants:
        assert_true(not _pid_is_alive(pid),
                    f"teardown_guarantee_descendant_still_alive:{pid}")


def _verify_windows_job_pid_array(
    *, inject_close_error: bool = False,
    inject_primary_error: bool = False,
) -> None:
    """Regression check (S5-WP2-R3-REV-006): multi-descendant buffer growth."""
    if sys.platform != "win32":
        return
    _k32()
    with tempfile.TemporaryDirectory(prefix="synodx-job-pids-check-") as td:
        temp = Path(td)
        primary_exc: BaseException | None = None
        teardown_errors: list[str] = []
        managed = spawn_detached(
            [sys.executable, "-c",
             "import subprocess, sys; "
             "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
             "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
             "sys.exit(0)"],
            build_clean_base_env(), temp / "stdout.log", temp / "stderr.log",
        )
        try:
            assert_true(managed.job is not None, "job_pid_check_job_missing")
            job_handle = managed.job.job_handle
            assert_true(job_handle is not None, "job_pid_check_handle_missing")
            wait_until(lambda: managed.poll() is not None, 15000, "job_pid_check_leader_timeout")
            # initial_capacity=1 forces ERROR_MORE_DATA / buffer growth AND >= 2 PIDs.
            descendants = wait_until(
                lambda: (lambda found: found if len(found) >= 2 else None)(
                    [pid for pid in query_job_pids(job_handle, initial_capacity=1)
                     if pid != managed.pid]
                ),
                10000, "job_pid_check_descendants_timeout",
            )
            assert_true(len(descendants) >= 2, f"job_pid_check_too_few_descendants:{descendants}")
            assert_true(all(_pid_is_alive(pid) for pid in descendants),
                        "job_pid_check_descendant_not_alive_before_terminate")
            terminate_process_tree(managed, teardown_errors, close_handles=False)
            assert_true(teardown_errors == [], f"job_pid_check_cleanup_errors:{teardown_errors}")
            assert_true(query_job_pids(job_handle) == [], "job_pid_check_job_pids_not_empty")
            for pid in descendants:
                assert_true(not _pid_is_alive(pid),
                            f"job_pid_check_descendant_still_alive:{pid}")
            if inject_primary_error:
                raise RuntimeError("injected_job_pid_primary")
        except BaseException as exc:
            primary_exc = exc
            raise
        finally:
            managed.close_handles(teardown_errors)
            try:
                _wait_for_log_handle_release([temp / "stdout.log", temp / "stderr.log"])
            except OSError as exc:  # noqa: BLE001
                teardown_errors.append(f"log_handle_release_failed:{exc}")
            if inject_close_error:
                teardown_errors.append("injected_handle_close_error")
            cleanup_errors = list(teardown_errors)
            detail = "job_pid_check_teardown_errors: " + "; ".join(cleanup_errors)
            if primary_exc is not None:
                setattr(primary_exc, "cleanup_errors", cleanup_errors)
                if cleanup_errors and hasattr(primary_exc, "add_note"):
                    primary_exc.add_note(detail)
            elif cleanup_errors:
                err = RuntimeError(
                    f"Windows job PID array self-check cleanup failed: {cleanup_errors}")
                setattr(err, "cleanup_errors", cleanup_errors)
                if hasattr(err, "add_note"):
                    err.add_note(detail)
                raise err


def _verify_windows_job_pid_array_cleanup_propagation() -> None:
    """Regression check (S5-WP2-R4-REV-009): post-finally cleanup errors propagate."""
    if sys.platform != "win32":
        return
    expected_cleanup_errors = ["injected_handle_close_error"]
    expected_note = "job_pid_check_teardown_errors: injected_handle_close_error"

    success_raised = False
    try:
        _verify_windows_job_pid_array(inject_close_error=True)
    except RuntimeError as exc:
        success_raised = "Windows job PID array self-check cleanup failed" in str(exc)
        assert_true("injected_handle_close_error" in str(exc),
                    "job_pid_cleanup_propagation_missing_close_error_detail")
        observed = getattr(exc, "cleanup_errors", None)
        assert_true(observed == expected_cleanup_errors,
                    f"job_pid_cleanup_propagation_unexpected_cleanup_errors:{observed}")
        if hasattr(exc, "add_note"):
            notes = getattr(exc, "__notes__", [])
            assert_true(notes == [expected_note],
                        f"job_pid_cleanup_propagation_unexpected_notes:{notes}")
    assert_true(success_raised, "job_pid_cleanup_propagation_success_path_not_raised")

    primary_raised = False
    try:
        _verify_windows_job_pid_array(inject_close_error=True, inject_primary_error=True)
    except RuntimeError as exc:
        primary_raised = str(exc) == "injected_job_pid_primary"
        observed = getattr(exc, "cleanup_errors", None)
        assert_true(observed == expected_cleanup_errors,
                    f"job_pid_cleanup_propagation_primary_unexpected_cleanup_errors:{observed}")
        if hasattr(exc, "add_note"):
            notes = getattr(exc, "__notes__", [])
            assert_true(notes == [expected_note],
                        f"job_pid_cleanup_propagation_primary_unexpected_notes:{notes}")
    assert_true(primary_raised, "job_pid_cleanup_propagation_primary_not_propagated")


def _parse_proc_stat_pgid(raw_stat: str) -> int | None:
    """Parse pgrp (field 5) from /proc/<pid>/stat using the final closing ')'.

    The comm field (field 2) is parenthesized and may contain spaces and nested
    parentheses, so the last ')' must be used to locate the numeric tail.
    """
    rparen = raw_stat.rfind(")")
    if rparen == -1:
        return None
    rest = raw_stat[rparen + 1:].split()
    if len(rest) < 3:
        return None
    try:
        return int(rest[2])  # rest[0]=state, [1]=ppid, [2]=pgrp
    except ValueError:
        return None


def _verify_proc_stat_parser() -> None:
    """Pure-Python cross-platform self-check for /proc/<pid>/stat PGID parsing."""
    assert_true(_parse_proc_stat_pgid("1234 (python3) S 1 4200 4200 0 -1 4194304") == 4200,
                "proc_stat_parser_ordinary_name")
    assert_true(_parse_proc_stat_pgid("1235 (my python worker) S 1 4201 4201 0 -1 4194304") == 4201,
                "proc_stat_parser_name_with_spaces")
    assert_true(_parse_proc_stat_pgid("1236 (worker (child) #1) S 1 4202 4202 0 -1 4194304") == 4202,
                "proc_stat_parser_nested_parens")
    assert_true(_parse_proc_stat_pgid("invalid_stat_no_paren") is None,
                "proc_stat_parser_missing_paren")


def _process_group_pids(pgid: int | None) -> list[int]:
    """Return PIDs in the POSIX process group (best effort; used by the self-check)."""
    if pgid is None or sys.platform == "win32":
        return []
    found: list[int] = []
    proc_dir = Path("/proc")
    if proc_dir.is_dir():
        for entry in proc_dir.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                raw_stat = (entry / "stat").read_text()
                if _parse_proc_stat_pgid(raw_stat) == pgid:
                    found.append(int(entry.name))
            except (OSError, ValueError):
                continue
        return found
    try:
        out = subprocess.check_output(["pgrep", "-g", str(pgid)], text=True)
        return [int(token) for token in out.split()]
    except (OSError, subprocess.CalledProcessError, ValueError):
        return []


def verify_pair_import_url_clean(page: Any, pair_url: str,
                                 expected_origin: urllib.parse.SplitResult,
                                 host_label: str) -> None:
    """Assert complete absence of the #pair= payload and strict post-import URL allowlist."""
    assert_true("#pair=" in pair_url, f"{host_label}_pair_marker_missing")
    raw_pair_payload = pair_url.split("#pair=", 1)[1]
    decoded_pair_payload = urllib.parse.unquote(raw_pair_payload)

    page.wait_for_function(
        "() => window.location.hash === '' || !window.location.hash.includes('pair=')",
        timeout=10000,
    )
    current_url = page.url
    # Never include raw_pair_payload / decoded_pair_payload / current_url in messages.
    assert_true(raw_pair_payload not in current_url, f"{host_label}_pair_payload_still_in_url")
    if decoded_pair_payload != raw_pair_payload:
        assert_true(decoded_pair_payload not in current_url,
                    f"{host_label}_decoded_pair_payload_still_in_url")
    assert_true("pair=" not in current_url, f"{host_label}_pair_marker_still_in_url")

    parsed = urllib.parse.urlsplit(current_url)
    expected_path = expected_origin.path.rstrip("/")
    allowed_paths = ("", "/", expected_path, expected_path + "/")
    assert_true(parsed.scheme == expected_origin.scheme,
                f"{host_label}_post_import_scheme_not_allowlisted")
    assert_true(parsed.netloc == expected_origin.netloc,
                f"{host_label}_post_import_netloc_not_allowlisted")
    assert_true(parsed.path in allowed_paths,
                f"{host_label}_post_import_path_not_allowlisted")
    assert_true(parsed.query == "", f"{host_label}_post_import_query_not_empty")
    assert_true(parsed.fragment == "", f"{host_label}_post_import_fragment_not_empty")


def run_pair_cli(device_id: str, client_pubkey: str, device_token: str,
                 relay_ws_url: str, pwa_base_url: str, state_dir: Path,
                 host_id: str, env: dict[str, str], *, ttl_sec: int | None = None) -> str:
    cmd = [
        "node", str(BRIDGE_CLI), "pair",
        "--device-id", device_id,
        "--client-pubkey", client_pubkey,
        "--role", "owner",
        "--device-token", device_token,
        "--relay-ws-url", relay_ws_url,
        "--pwa-base-url", pwa_base_url,
        "--state-dir", str(state_dir),
        "--host-id", host_id,
    ]
    if ttl_sec is not None:
        cmd.extend(["--ttl-sec", str(ttl_sec)])
    completed = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env,
                               capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=30)
    assert_true(completed.returncode == 0, f"bridge_pair_failed:{completed.stderr.strip()}")
    out = json.loads(completed.stdout.strip())
    assert_true(out.get("ok") is True and out.get("host_id") == host_id, "bridge_pair_output_mismatch")
    pairing_url = out.get("pairing_url")
    assert_true(isinstance(pairing_url, str) and "#pair=" in pairing_url, "bridge_pairing_url_missing")
    return pairing_url


def run_bridge_cli(args: list[str], env: dict[str, str]) -> dict[str, Any]:
    cmd = ["node", str(BRIDGE_CLI), *args]
    completed = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env,
                               capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=30)
    assert_true(completed.returncode == 0,
                f"bridge_cli_failed:{args[0]}:{completed.stderr.strip()}")
    return json.loads(completed.stdout.strip())


def decode_ticket_exp(ticket: str) -> int:
    payload_b64 = ticket.split(".", 1)[0]
    pad = "=" * ((4 - len(payload_b64) % 4) % 4)
    raw = base64.urlsafe_b64decode(payload_b64 + pad)
    payload = json.loads(raw.decode("utf-8"))
    return int(payload["exp"])


def read_host_ticket_from_page(page: Any, host_id: str) -> str | None:
    return page.evaluate(
        """(hostId) => {
            const raw = window.localStorage.getItem('synodx_remote_hosts_v1');
            if (!raw) return null;
            const book = JSON.parse(raw);
            const entry = (book.hosts || []).find((h) => h.profile && h.profile.hostId === hostId);
            return entry ? entry.profile.relayTicket : null;
        }""",
        host_id,
    )


def main() -> None:
    _verify_proc_stat_parser()
    sync_playwright = check_availability()
    _verify_orphan_descendant_cleanup()
    _verify_orphan_teardown_guarantee()
    _verify_windows_job_pid_array()
    _verify_windows_job_pid_array_cleanup_propagation()
    tmp_dir = Path(tempfile.mkdtemp(prefix="synodx-playwright-mobile-"))
    servers: list[ThreadingHTTPServer] = []
    processes: list[ManagedProcess] = []
    cores: list[CoreState] = []
    browser = None
    context = None
    cleanup_errors: list[str] = []

    def release_all_feed_holds() -> None:
        for core in cores:
            try:
                core.release_held_feed()
                core.close_sse()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"core_feed_release_failed:{exc}")

    def cleanup_browser() -> None:
        nonlocal browser, context
        if context is not None:
            try:
                context.close()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"context_close_failed:{exc}")
            context = None
        if browser is not None:
            try:
                browser.close()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"browser_close_failed:{exc}")
            browser = None

    def cleanup() -> None:
        # Never let a held feed request deadlock HTTP server shutdown on failure.
        release_all_feed_holds()
        cleanup_browser()
        for managed in reversed(processes):
            try:
                terminate_process_tree(managed, cleanup_errors)
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"process_teardown_failed:{managed.pid}:{exc}")
        processes.clear()
        for server in reversed(servers):
            try:
                server.shutdown()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"server_shutdown_failed:{exc}")
            try:
                server.server_close()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"server_close_failed:{exc}")
        servers.clear()
        try:
            shutil.rmtree(tmp_dir)
        except Exception as exc:  # noqa: BLE001
            cleanup_errors.append(f"tmp_dir_cleanup_failed:{exc}")

    try:
        core_a = CoreState("host-a", "proj-alpha", "help:101", "Deploy approval alpha", cas_conflict=True)
        core_b = CoreState("host-b", "proj-beta", "help:201", "Beta release check", cas_conflict=False)
        core_s7 = CoreState("host-s7", "proj-s7", "help:701", "S7 dual-tab approval", cas_conflict=False)
        cores.extend([core_a, core_b, core_s7])
        server_a = start_core(core_a)
        servers.append(server_a)
        server_b = start_core(core_b)
        servers.append(server_b)
        server_s7 = start_core(core_s7)
        servers.append(server_s7)
        core_a_url = f"http://127.0.0.1:{server_a.server_address[1]}"
        core_b_url = f"http://127.0.0.1:{server_b.server_address[1]}"
        core_s7_url = f"http://127.0.0.1:{server_s7.server_address[1]}"

        clean_base_env = build_clean_base_env()

        relay_stderr = tmp_dir / "relay.stderr.log"
        relay_stdout = tmp_dir / "relay.stdout.log"
        relay_env = clean_base_env.copy()
        relay_env.update({
            "RELAY_HOST": "127.0.0.1",
            "RELAY_PORT": "0",
            "RELAY_HOST_SECRET": HOST_SECRET,
            "RELAY_TICKET_SECRET": TICKET_SECRET,
            "PWA_DIST_DIR": str(PWA_INDEX.parent),
        })
        relay_proc = spawn_detached(
            ["node", str(RELAY_CLI)], relay_env, relay_stdout, relay_stderr)
        processes.append(relay_proc)
        relay_port = wait_for_relay_port(relay_proc, relay_stderr)

        relay_base = f"http://127.0.0.1:{relay_port}"
        relay_ws_url = f"ws://127.0.0.1:{relay_port}/ws"
        pwa_base_url = f"{relay_base}/pwa"
        expected_origin = urllib.parse.urlsplit(pwa_base_url)

        pw_stack = ExitStack()
        pw = pw_stack.enter_context(sync_playwright())
        try:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 390, "height": 844},
                is_mobile=True,
                has_touch=True,
                locale="zh-CN",
            )
            # S5-V12-REV-002: install the fake media shims BEFORE the very first navigation.
            context.add_init_script(INIT_SCRIPT)

            # Step 1: device keypair bootstrap (never log privateKeyPkcs8).
            page_1 = context.new_page()
            page_1.goto(f"{pwa_base_url}/#/connect", wait_until="domcontentloaded")
            raw_keypair = wait_until(
                lambda: page_1.evaluate(
                    "() => window.localStorage.getItem('synodx_remote_device_keypair_v1')"),
                15000, "device_keypair_bootstrap_timeout",
            )
            orig_keypair = json.loads(raw_keypair)
            browser_pub_key = orig_keypair.get("publicKey")
            browser_priv_key = orig_keypair.get("privateKeyPkcs8")
            assert_true(isinstance(browser_pub_key, str) and len(browser_pub_key) > 0,
                        "browser_pubkey_missing")
            assert_true(isinstance(browser_priv_key, str) and len(browser_priv_key) > 0,
                        "browser_privkey_missing")
            page_1.wait_for_function(
                "(pub) => document.body && document.body.innerText.includes(pub)",
                arg=browser_pub_key, timeout=10000,
            )
            page_1.close()

            # Step 2: CLI pairing + live bridges.
            pair_env = clean_base_env.copy()
            pair_env["RELAY_TICKET_SECRET"] = TICKET_SECRET
            pair_url_a = run_pair_cli(
                "mobile-1", browser_pub_key, "tok-a", relay_ws_url, pwa_base_url,
                tmp_dir / "bridge-a", "host-a", pair_env)
            pair_url_b = run_pair_cli(
                "mobile-2", browser_pub_key, "tok-b", relay_ws_url, pwa_base_url,
                tmp_dir / "bridge-b", "host-b", pair_env)
            # Pair host-s7 with 60s TTL early so in-band E2EE ticket renewal fires promptly in Step 7.
            pair_url_s7 = run_pair_cli(
                "mobile-s7", browser_pub_key, "tok-s7", relay_ws_url, pwa_base_url,
                tmp_dir / "bridge-s7", "host-s7", pair_env, ttl_sec=60)

            for host_id, state_dir, core_url, enable_sse in (
                ("host-a", tmp_dir / "bridge-a", core_a_url, False),
                ("host-b", tmp_dir / "bridge-b", core_b_url, False),
                ("host-s7", tmp_dir / "bridge-s7", core_s7_url, True),
            ):
                bridge_env = clean_base_env.copy()
                bridge_env.update({
                    "RELAY_HOST_SECRET": HOST_SECRET,
                    "RELAY_TICKET_SECRET": TICKET_SECRET,
                    "RELAY_WS_URL": relay_ws_url,
                    "SYNODX_LOCAL_URL": core_url,
                    "SYNODX_HOST_ID": host_id,
                    "SYNODX_ENABLE_SSE": "true" if enable_sse else "false",
                })
                bridge_err = tmp_dir / f"bridge-{host_id}.stderr.log"
                bridge_out = tmp_dir / f"bridge-{host_id}.stdout.log"
                managed = spawn_detached(
                    ["node", str(BRIDGE_CLI), "run",
                     "--state-dir", str(state_dir), "--host-id", host_id],
                    bridge_env, bridge_out, bridge_err)
                processes.append(managed)

            wait_until(
                lambda: (http_get_json(f"{relay_base}/health") or {}).get("online_hosts") == 3,
                20000, "relay_online_hosts_timeout",
            )
            assert_true(core_s7.sse_connected.wait(timeout=15.0), "s7_bridge_sse_connect_timeout")

            # Step 3: fresh document mount for Host A #pair=.
            page_a = context.new_page()
            page_a.goto(pair_url_a, wait_until="domcontentloaded")
            verify_pair_import_url_clean(page_a, pair_url_a, expected_origin, "host_a")
            page_a.get_by_text("proj-alpha", exact=True).wait_for(state="visible", timeout=20000)
            persisted_a = wait_until(
                lambda: page_a.evaluate(
                    "() => window.localStorage.getItem('synodx_remote_device_keypair_v1')"),
                15000, "host_a_keypair_missing",
            )
            current_a = json.loads(persisted_a)
            assert_true(current_a.get("publicKey") == browser_pub_key,
                        "host_a_keypair_public_key_changed")
            assert_true(current_a.get("privateKeyPkcs8") == browser_priv_key,
                        "host_a_keypair_private_key_changed")

            page_a.get_by_role("button", name="审批", exact=False).first.click()
            page_a.get_by_text("Deploy approval alpha (rev 1)", exact=True).wait_for(
                state="visible", timeout=15000)
            page_a.get_by_role("button", name="批准", exact=True).click()
            wait_until(
                lambda: any(c["status"] == 409 and c["body"].get("expected_revision") == 1
                            for c in core_a.find_calls("/api/v1/intents")),
                15000, "cas_409_not_recorded",
            )

            page_a.get_by_role("button", name="进度", exact=True).click()
            page_a.get_by_role("button", name="刷新", exact=True).click()
            page_a.get_by_role("button", name="审批", exact=False).first.click()
            page_a.get_by_text("Deploy approval alpha (rev 2)", exact=True).wait_for(
                state="visible", timeout=15000)
            page_a.get_by_role("button", name="批准", exact=True).click()
            wait_until(
                lambda: any(c["status"] == 200 and c["body"].get("expected_revision") == 2
                            and isinstance(c["body"].get("idempotency_key"), str)
                            and len(c["body"]["idempotency_key"]) > 0
                            for c in core_a.find_calls("/api/v1/intents")),
                15000, "cas_200_not_recorded",
            )
            intent_calls = core_a.find_calls("/api/v1/intents")
            assert_true(len(intent_calls) == 2, "cas_intent_call_count_mismatch")
            assert_true([c["status"] for c in intent_calls] == [409, 200],
                        "cas_intent_statuses_mismatch")
            assert_true([c["body"].get("expected_revision") for c in intent_calls] == [1, 2],
                        "cas_intent_expected_revisions_mismatch")
            intent_keys = [c["body"].get("idempotency_key") for c in intent_calls]
            assert_true(all(isinstance(k, str) and len(k.strip()) > 0 for k in intent_keys),
                        "cas_intent_idempotency_keys_missing")
            page_a.close()

            # Step 4: fresh document mount for Host B #pair= + multi-host switch.
            page_b = context.new_page()
            page_b.goto(pair_url_b, wait_until="domcontentloaded")
            verify_pair_import_url_clean(page_b, pair_url_b, expected_origin, "host_b")
            page_b.get_by_text("proj-beta", exact=True).wait_for(state="visible", timeout=20000)
            persisted_b = wait_until(
                lambda: page_b.evaluate(
                    "() => window.localStorage.getItem('synodx_remote_device_keypair_v1')"),
                15000, "host_b_keypair_missing",
            )
            current_b = json.loads(persisted_b)
            assert_true(current_b.get("publicKey") == browser_pub_key,
                        "host_b_keypair_public_key_changed")
            assert_true(current_b.get("privateKeyPkcs8") == browser_priv_key,
                        "host_b_keypair_private_key_changed")
            page_b.get_by_role("button", name="审批", exact=False).first.click()
            page_b.get_by_text("Beta release check").wait_for(state="visible", timeout=15000)

            switcher = page_b.locator("select[aria-label='切换主机']")
            switcher.wait_for(state="visible", timeout=15000)
            option_value = switcher.evaluate(
                """(el) => {
                    const opt = Array.from(el.options).find((o) => o.textContent.includes('host-a'));
                    return opt ? opt.value : null;
                }"""
            )
            assert_true(isinstance(option_value, str) and option_value, "host_a_switch_option_missing")
            switcher.select_option(option_value)
            page_b.get_by_text("proj-alpha", exact=True).wait_for(state="visible", timeout=20000)
            assert_true("proj-beta" not in page_b.content(), "cross_host_projection_leak")

            # Step 5: two-step Voice flow in real Chromium.
            page_b.get_by_role("button", name="录音", exact=True).click()
            page_b.get_by_role("button", name="停止", exact=True).wait_for(state="visible", timeout=10000)
            page_b.get_by_role("button", name="停止", exact=True).click()
            def voice_transcribe_verified() -> bool:
                for call in core_a.find_calls("/api/v1/voice/transcribe", 200):
                    body = call["body"]
                    audio_b64 = body.get("audio_b64")
                    if not isinstance(audio_b64, str):
                        continue
                    try:
                        decoded = base64.b64decode(audio_b64, validate=True)
                    except (ValueError, base64.binascii.Error):
                        continue
                    if (decoded == EXPECTED_CLIP_BYTES
                            and body.get("filename") == "clip.webm"
                            and body.get("locale") == "zh-CN"):
                        return True
                return False

            wait_until(voice_transcribe_verified, 15000, "voice_transcribe_not_recorded")
            voice_input = page_b.locator("input[placeholder='输入法语音口述或输入指令…']")
            wait_until(
                lambda: voice_input.input_value() == "部署已确认",
                15000, "voice_transcript_not_applied",
            )
            page_b.get_by_role("button", name="派活", exact=True).click()
            wait_until(
                lambda: any(
                    c["body"].get("raw_transcript") == "部署已确认"
                    and c["body"].get("source") == "local_stt"
                    and c["body"].get("project_id") == "proj-alpha"
                    for c in core_a.find_calls("/api/v1/voice/intake", 200)
                ),
                15000, "voice_intake_not_recorded",
            )

            # Step 6A: real Chromium offline write-freeze + held post-reconnect feed (AC-S6-02c).
            core_a.seed_open_approval("help-alpha-offline", "Offline freeze check alpha")
            page_b.get_by_role("button", name="进度", exact=True).click()
            page_b.get_by_role("button", name="刷新", exact=True).click()
            page_b.get_by_role("button", name="审批", exact=False).first.click()
            page_b.get_by_text("Offline freeze check alpha", exact=True).wait_for(
                state="visible", timeout=15000)
            wait_until(
                lambda: page_b.locator(".app-shell").get_attribute("data-write-frozen") == "false",
                15000, "host_a_unfrozen_before_offline",
            )
            approve_button = page_b.get_by_role("button", name="批准", exact=True).first
            reject_button = page_b.get_by_role("button", name="打回", exact=True).first
            record_button = page_b.get_by_role("button", name="录音", exact=True).first
            dispatch_button = page_b.get_by_role("button", name="派活", exact=True).first
            voice_input = page_b.locator("input[placeholder='输入法语音口述或输入指令…']")
            freeze_banner = page_b.locator('[role="status"].freeze-banner')
            offline_draft = "offline freeze draft"

            def all_five_controls_enabled() -> bool:
                return (
                    not approve_button.is_disabled()
                    and not reject_button.is_disabled()
                    and not record_button.is_disabled()
                    and not voice_input.is_disabled()
                    and not dispatch_button.is_disabled()
                )

            wait_until(
                lambda: not approve_button.is_disabled() and not reject_button.is_disabled()
                and not record_button.is_disabled() and not voice_input.is_disabled(),
                10000, "host_a_controls_not_enabled_before_offline",
            )
            # REV-007: freeze must preserve a non-empty draft and must freeze
            # the dispatch button even though the draft is non-empty.
            voice_input.fill(offline_draft)
            wait_until(all_five_controls_enabled, 10000,
                       "host_a_all_five_controls_not_enabled_before_offline")
            assert_true(all_five_controls_enabled(),
                        "host_a_all_five_controls_not_enabled_before_offline")
            assert_true(not dispatch_button.is_disabled(),
                        "host_a_dispatch_not_enabled_with_draft_before_offline")
            assert_true(voice_input.input_value() == offline_draft,
                        "offline_draft_not_applied_before_offline")
            voice_intake_count_before_offline = len(
                core_a.find_calls("/api/v1/voice/intake"))

            def assert_write_freeze_active(label: str, require_readonly_text: bool) -> None:
                assert_true(
                    page_b.locator(".app-shell").get_attribute("data-write-frozen") == "true",
                    f"{label}_write_frozen_attr_not_true")
                assert_true(
                    page_b.locator(".app-shell").get_attribute("data-feed-stale") == "true",
                    f"{label}_feed_stale_attr_not_true")
                assert_true(freeze_banner.is_visible(), f"{label}_freeze_banner_not_visible")
                banner_text = freeze_banner.inner_text().strip()
                assert_true(len(banner_text) > 0, f"{label}_freeze_banner_text_empty")
                reason = freeze_banner.get_attribute("data-freeze-reason")
                assert_true(isinstance(reason, str) and reason not in ("", "ready"),
                            f"{label}_freeze_banner_reason_invalid:{reason}")
                if require_readonly_text:
                    assert_true(
                        "只读" in banner_text or "冻结" in banner_text or "禁止审批与派活" in banner_text,
                        f"{label}_freeze_banner_missing_readonly_notice:{banner_text}")
                for control_name, control in (
                    ("approve", approve_button),
                    ("reject", reject_button),
                    ("record", record_button),
                    ("dispatch", dispatch_button),
                ):
                    assert_true(control.is_disabled(),
                                f"{label}_control_not_disabled:{control_name}")
                assert_true(voice_input.is_disabled(), f"{label}_voice_input_not_disabled")
                assert_true(
                    page_b.locator(".voice-dock").get_attribute("data-frozen") == "true",
                    f"{label}_voice_dock_not_frozen")

            context.set_offline(True)
            page_b.locator('.app-shell[data-write-frozen="true"]').wait_for(
                state="attached", timeout=10000)
            wait_until(lambda: freeze_banner.is_visible(), 10000, "offline_freeze_banner_not_visible")
            assert_true(freeze_banner.get_attribute("data-freeze-reason") == "browser_offline",
                        "offline_freeze_reason_not_browser_offline")
            assert_write_freeze_active("offline", require_readonly_text=True)
            assert_true(voice_input.input_value() == offline_draft,
                        "offline_draft_not_preserved")
            assert_true(dispatch_button.is_disabled(),
                        "offline_dispatch_not_disabled_with_draft")

            # Arm the feed hold BEFORE going back online so the reconnect refresh is
            # provably in flight and cannot accidentally unfreeze writes prematurely.
            core_a.arm_feed_hold()
            context.set_offline(False)
            core_a.wait_feed_hold_entered(timeout=15.0)
            page_b.wait_for_timeout(300)
            assert_write_freeze_active("held_refresh", require_readonly_text=False)
            assert_true(voice_input.input_value() == offline_draft,
                        "held_refresh_draft_not_preserved")
            assert_true(dispatch_button.is_disabled() == True,
                        "held_refresh_dispatch_not_disabled_with_draft")

            core_a.release_held_feed()
            wait_until(
                lambda: page_b.locator(".app-shell").get_attribute("data-write-frozen") == "false",
                15000, "held_refresh_unfreeze_timeout",
            )
            wait_until(all_five_controls_enabled, 10000,
                       "held_refresh_controls_not_reenabled")
            assert_true(all_five_controls_enabled(),
                        "held_refresh_controls_not_reenabled")
            assert_true(voice_input.input_value() == offline_draft,
                        "held_refresh_draft_not_preserved_after_unfreeze")
            assert_true(
                len(core_a.find_calls("/api/v1/voice/intake")) == voice_intake_count_before_offline,
                "offline_draft_submitted_during_freeze")
            assert_true(
                not any(c["body"].get("raw_transcript") == offline_draft
                        for c in core_a.find_calls("/api/v1/voice/intake")),
                "offline_draft_submitted_during_freeze")
            voice_input.fill("")
            assert_true(
                page_b.locator(".voice-dock").get_attribute("data-frozen") == "false",
                "held_refresh_voice_dock_still_frozen")
            wait_until(lambda: freeze_banner.count() == 0, 5000,
                       "held_refresh_banner_still_visible")

            # Step 6B: installed sw.js verification in real Chromium (AC-S6-02c).
            def read_sw_state() -> dict[str, Any]:
                return page_b.evaluate(
                    """async () => {
                        const reg = await navigator.serviceWorker.ready;
                        const controller = navigator.serviceWorker.controller;
                        return {
                            activeScriptUrl: reg.active ? reg.active.scriptURL : null,
                            scope: reg.scope,
                            controllerScriptUrl: controller ? controller.scriptURL : null,
                        };
                    }"""
                )

            sw_state = read_sw_state()
            if not sw_state.get("controllerScriptUrl"):
                page_b.reload(wait_until="domcontentloaded")
                wait_until(
                    lambda: page_b.evaluate("() => !!navigator.serviceWorker.controller"),
                    15000, "sw_controller_missing_after_reload",
                )
                page_b.get_by_text("proj-alpha", exact=True).first.wait_for(
                    state="visible", timeout=15000)
                sw_state = read_sw_state()
            sw_script_url = sw_state.get("activeScriptUrl")
            sw_scope = sw_state.get("scope")
            assert_true(isinstance(sw_script_url, str) and sw_script_url.endswith("/sw.js"),
                        f"sw_active_script_url_invalid:{sw_script_url}")
            assert_true(sw_state.get("controllerScriptUrl") == sw_script_url,
                        "sw_controller_script_url_mismatch")
            expected_sw_scope = f"{relay_base}/pwa/"
            assert_true(sw_scope == expected_sw_scope, f"sw_scope_mismatch:{sw_scope}")

            assert_true(len(SENSITIVE_ROUTE_FAMILIES) == 7,
                        "sensitive_route_families_must_have_7_entries")
            sensitive_tokens = [token for token, _ in SENSITIVE_ROUTE_FAMILIES]
            sensitive_paths = [path for _, path in SENSITIVE_ROUTE_FAMILIES]
            assert_true(len(set(sensitive_paths)) == 7,
                        "sensitive_paths_must_have_7_distinct_entries")
            expected_tokens = {
                "/api/", "/ws", "/synodx-relay/", "/metrics",
                "/health", "/egress/", "/callback/",
            }
            expected_paths = {
                "/api/v1/mobile/feed", "/ws", "/synodx-relay/health", "/metrics",
                "/health", "/egress/wecom", "/callback/wecom",
            }
            assert_true(set(sensitive_tokens) == expected_tokens
                        and len(sensitive_tokens) == 7,
                        f"sw_sensitive_route_prefixes_incomplete:{sensitive_tokens}")
            assert_true(set(sensitive_paths) == expected_paths
                        and len(sensitive_paths) == 7,
                        f"sw_sensitive_route_paths_incomplete:{sensitive_paths}")
            for token, path in SENSITIVE_ROUTE_FAMILIES:
                assert_true(token in path, f"sw_sensitive_prefix_path_mismatch:{token}:{path}")

            sw_fetches = page_b.evaluate(
                """async (paths) => {
                    const results = [];
                    for (const path of paths) {
                        try {
                            const res = await fetch(path, { cache: 'no-store' });
                            results.push({ path, status: res.status });
                        } catch (err) {
                            results.push({ path, error: String(err) });
                        }
                    }
                    return results;
                }""",
                sensitive_paths,
            )
            assert_true(len(sw_fetches) == len(sensitive_paths), "sw_sensitive_fetch_count_mismatch")
            tested_fetch_paths = [result.get("path") for result in sw_fetches]
            for path in sensitive_paths:
                assert_true(path in tested_fetch_paths,
                            f"sw_sensitive_path_not_tested:{path}")
            for token, path in SENSITIVE_ROUTE_FAMILIES:
                assert_true(
                    any(token in tested_path for tested_path in tested_fetch_paths),
                    f"sw_sensitive_prefix_not_tested:{token}")
            for result in sw_fetches:
                assert_true(isinstance(result.get("status"), int),
                            f"sw_sensitive_fetch_failed:{result.get('path')}:{result.get('error')}")

            def read_cache_storage_snapshot() -> dict[str, Any]:
                return page_b.evaluate(
                    """async () => {
                        const names = await caches.keys();
                        const urls = [];
                        for (const name of names) {
                            const cache = await caches.open(name);
                            const requests = await cache.keys();
                            for (const request of requests) urls.push(request.url);
                        }
                        return { names, urls };
                    }"""
                )

            def assert_no_sensitive_cache_entries(label: str,
                                                   snapshot: dict[str, Any]) -> None:
                for stored_url in snapshot.get("urls") or []:
                    for token in sensitive_tokens:
                        assert_true(token not in stored_url,
                                    f"{label}_sensitive_response_cached:{stored_url}")
                        assert_true(token not in urllib.parse.unquote(stored_url),
                                    f"{label}_sensitive_response_cached_decoded:{stored_url}")

            cache_snapshot = read_cache_storage_snapshot()
            assert_no_sensitive_cache_entries("sw", cache_snapshot)

            sw_fetch = page_b.evaluate(
                """async (url) => {
                    const res = await fetch(url, { cache: 'no-store' });
                    return {
                        status: res.status,
                        cacheControl: res.headers.get('cache-control') || '',
                        text: await res.text(),
                    };
                }""",
                sw_script_url,
            )
            assert_true(sw_fetch.get("status") == 200, "sw_script_fetch_failed")
            assert_true("no-store" in (sw_fetch.get("cacheControl") or "").lower(),
                        "sw_script_cache_control_missing_no_store")
            sw_text = sw_fetch.get("text") or ""
            for snippet in (
                "cache: 'no-store'",
                "includeUncontrolled: false",
                "self.registration.scope",
                "client.url.startsWith(scope)",
                "new URL(fragment, scope).href",
                "synodx-sw-nav/1",
            ):
                assert_true(snippet in sw_text, f"sw_script_missing_rule:{snippet}")
            for token in sensitive_tokens:
                assert_true(token in sw_text, f"sw_script_missing_sensitive_token:{token}")

            # REV-002: positive control + isolated invalid-source and wrong-origin
            # controls for synodx-sw-nav/1 using the exact canonical deep-link
            # fragments accepted by parseDeepLinkHash in App.tsx.
            valid_host_a_fragment = "#/hosts/host-a/projects/proj-alpha/approvals"
            valid_host_b_fragment = "#/hosts/host-b/projects/proj-beta/approvals"
            page_origin = page_b.evaluate("() => window.location.origin")
            baseline_active_entry = page_b.locator(".app-shell").get_attribute(
                "data-active-entry-id")
            assert_true(bool(baseline_active_entry),
                        "sw_controls_baseline_active_entry_missing")

            def dispatch_synodx_sw_nav(fragment: str, *, use_controller_source: bool,
                                       origin: str) -> None:
                page_b.evaluate(
                    """({ fragment, useControllerSource, origin }) => {
                        const controller = navigator.serviceWorker.controller;
                        if (!controller) throw new Error('sw_controller_missing');
                        navigator.serviceWorker.dispatchEvent(new MessageEvent('message', {
                            data: {
                                schema: 'synodx-sw-nav/1',
                                type: 'synodx_navigate',
                                fragment,
                            },
                            origin,
                            source: useControllerSource ? controller : null,
                        }));
                    }""",
                    {
                        "fragment": fragment,
                        "useControllerSource": use_controller_source,
                        "origin": origin,
                    },
                )

            def assert_proj_alpha_baseline(label: str) -> None:
                current_hash = page_b.evaluate("() => window.location.hash")
                assert_true(current_hash == valid_host_a_fragment,
                            f"{label}_hash_changed:{current_hash}")
                active_entry = page_b.locator(".app-shell").get_attribute(
                    "data-active-entry-id")
                assert_true(active_entry == baseline_active_entry and bool(active_entry),
                            f"{label}_changed_active_entry:{active_entry}")
                topbar_text = page_b.locator(".topbar").inner_text()
                assert_true("proj-alpha" in topbar_text,
                            f"{label}_lost_proj_alpha:{topbar_text}")
                assert_true("proj-beta" not in page_b.locator("body").inner_text(),
                            f"{label}_projected_proj_beta")

            # Positive control: a valid controller-sourced same-origin message
            # must actually switch the App to host-b / proj-beta and set the hash.
            dispatch_synodx_sw_nav(
                valid_host_b_fragment,
                use_controller_source=True,
                origin=page_origin,
            )
            wait_until(
                lambda: page_b.evaluate("() => window.location.hash") == valid_host_b_fragment,
                15000, "sw_positive_control_hash_not_applied",
            )
            page_b.get_by_text("proj-beta", exact=True).first.wait_for(
                state="visible", timeout=15000)
            wait_until(
                lambda: "proj-beta" in page_b.locator(".topbar").inner_text(),
                15000, "sw_positive_control_proj_beta_not_active",
            )
            positive_active_entry = page_b.locator(".app-shell").get_attribute(
                "data-active-entry-id")
            assert_true(bool(positive_active_entry)
                        and positive_active_entry != baseline_active_entry,
                        "sw_positive_control_active_entry_not_switched")
            assert_true("proj-alpha" not in page_b.locator(".topbar").inner_text(),
                        "sw_positive_control_proj_alpha_still_active")

            # Restore baseline to host-a / proj-alpha via the same valid path.
            dispatch_synodx_sw_nav(
                valid_host_a_fragment,
                use_controller_source=True,
                origin=page_origin,
            )
            wait_until(
                lambda: page_b.evaluate("() => window.location.hash") == valid_host_a_fragment,
                15000, "sw_baseline_restore_hash_not_applied",
            )
            page_b.get_by_text("proj-alpha", exact=True).first.wait_for(
                state="visible", timeout=15000)
            wait_until(
                lambda: page_b.locator(".app-shell").get_attribute(
                    "data-active-entry-id") == baseline_active_entry
                and "proj-alpha" in page_b.locator(".topbar").inner_text(),
                15000, "sw_baseline_restore_not_complete",
            )
            assert_proj_alpha_baseline("sw_baseline_restore")

            # Negative control 1: invalid source ONLY (origin and data remain valid).
            page_b.evaluate(
                """({ fragment, origin }) => {
                    const payload = {
                        schema: 'synodx-sw-nav/1',
                        type: 'synodx_navigate',
                        fragment,
                    };
                    navigator.serviceWorker.dispatchEvent(new MessageEvent('message', {
                        data: payload,
                        origin,
                        source: null,
                    }));
                    window.postMessage(payload, '*');
                }""",
                {"fragment": valid_host_b_fragment, "origin": page_origin},
            )
            page_b.wait_for_timeout(250)
            assert_proj_alpha_baseline("sw_invalid_source")

            # Negative control 2: wrong origin ONLY (source and data remain valid).
            dispatch_synodx_sw_nav(
                valid_host_b_fragment,
                use_controller_source=True,
                origin="https://evil.example",
            )
            page_b.wait_for_timeout(250)
            assert_proj_alpha_baseline("sw_wrong_origin")

            # Run the real served sw.js handlers inside Chromium with the real
            # registration.scope: cold-launch URL resolution + scope-bound client
            # selection + no-store fetch rules for sensitive paths.
            scope_harness = page_b.evaluate(
                """async ({ scope, swText, bypassPaths }) => {
                    const handlers = {};
                    const fetchCalls = [];
                    const opened = [];
                    const messages = [];
                    const matchAllCalls = [];
                    let matchAllResult = [];
                    const mockSelf = {
                        registration: {
                            scope,
                            showNotification: () => Promise.resolve(),
                        },
                        clients: {
                            matchAll: (opts) => {
                                matchAllCalls.push(opts);
                                return Promise.resolve(matchAllResult);
                            },
                            openWindow: (url) => {
                                opened.push(url);
                                return Promise.resolve(null);
                            },
                        },
                        addEventListener: (type, fn) => {
                            (handlers[type] = handlers[type] || []).push(fn);
                        },
                    };
                    const mockFetch = (input, init) => {
                        fetchCalls.push({
                            url: String(input && input.url ? input.url : input),
                            init: init || null,
                        });
                        return Promise.resolve(new Response('{}', { status: 200 }));
                    };
                    const factory = new Function('self', 'fetch', swText);
                    factory(mockSelf, mockFetch);

                    let bypassResponded = 0;
                    const bypassedPaths = [];
                    for (const path of bypassPaths) {
                        handlers.fetch[0]({
                            request: new Request(new URL(path, scope).href),
                            respondWith: () => {
                                bypassResponded += 1;
                                bypassedPaths.push(path);
                            },
                        });
                    }
                    let nonBypassResponded = false;
                    handlers.fetch[0]({
                        request: new Request(new URL('/pwa/assets/app.js', scope).href),
                        respondWith: () => { nonBypassResponded = true; },
                    });
                    await new Promise((resolve) => setTimeout(resolve, 0));

                    const mkClient = (url) => ({
                        url,
                        focus: () => Promise.resolve(),
                        postMessage: (message) => messages.push({ url, message }),
                    });
                    const runClick = async (fragment, clients) => {
                        opened.length = 0;
                        messages.length = 0;
                        matchAllCalls.length = 0;
                        matchAllResult = clients;
                        const waits = [];
                        let closed = false;
                        handlers.notificationclick[0]({
                            notification: {
                                close: () => { closed = true; },
                                data: { fragment },
                            },
                            waitUntil: (promise) => { waits.push(promise); },
                        });
                        await Promise.all(waits);
                        return {
                            closed,
                            matchAllCalls: matchAllCalls.map((call) => ({
                                type: call.type,
                                includeUncontrolled: call.includeUncontrolled,
                            })),
                            opened: opened.slice(),
                            messages: messages.slice(),
                        };
                    };
                    const outOfScopeUrl = new URL('/outside/other', scope).href;
                    const inScopeUrl = new URL('#/approvals', scope).href;
                    const outOfScopeOnly = await runClick('#/hosts/host-a/feed', [
                        mkClient(outOfScopeUrl),
                    ]);
                    const mixed = await runClick('#/hosts/host-a/feed', [
                        mkClient(outOfScopeUrl),
                        mkClient(inScopeUrl),
                    ]);
                    const unsafeFragment = await runClick('#pair=secret', []);
                    return {
                        handlerTypes: Object.keys(handlers).sort(),
                        bypassResponded,
                        bypassedPaths,
                        bypassFetchCount: fetchCalls.length,
                        allNoStore: fetchCalls.every((call) => call.init && call.init.cache === 'no-store'),
                        nonBypassResponded,
                        outOfScopeOnly,
                        mixed,
                        unsafeFragment,
                        scopeResolved: new URL('#/hosts/host-a/projects/proj-alpha/approvals', scope).href
                            === scope + '#/hosts/host-a/projects/proj-alpha/approvals',
                        expectedInScopeFragmentUrl: scope + '#/hosts/host-a/feed',
                        expectedDefaultFragmentUrl: new URL('#/approvals', scope).href,
                        inScopeUrl,
                        outOfScopeUrl,
                    };
                }""",
                {
                    "scope": sw_scope,
                    "swText": sw_text,
                    "bypassPaths": sensitive_paths,
                },
            )
            assert_true(
                scope_harness.get("handlerTypes") == ["fetch", "notificationclick", "push"],
                f"sw_harness_handler_types_invalid:{scope_harness.get('handlerTypes')}")
            assert_true(scope_harness.get("bypassResponded") == len(sensitive_paths),
                        "sw_fetch_bypass_not_applied_to_all_sensitive_paths")
            assert_true(scope_harness.get("bypassedPaths") == sensitive_paths,
                        f"sw_harness_sensitive_paths_mismatch:{scope_harness.get('bypassedPaths')}")
            for token, path in SENSITIVE_ROUTE_FAMILIES:
                assert_true(path in (scope_harness.get("bypassedPaths") or []),
                            f"sw_harness_sensitive_path_not_tested:{path}")
                assert_true(any(token in tested_path for tested_path
                                in (scope_harness.get("bypassedPaths") or [])),
                            f"sw_harness_sensitive_prefix_not_tested:{token}")
            assert_true(scope_harness.get("bypassFetchCount") == len(sensitive_paths)
                        and scope_harness.get("allNoStore") is True,
                        "sw_fetch_no_store_rule_missing")
            assert_true(scope_harness.get("nonBypassResponded") is False,
                        "sw_fetch_handler_responded_for_non_sensitive_pwa_asset")
            assert_true(scope_harness.get("scopeResolved") is True,
                        "sw_scope_fragment_resolution_mismatch")
            out_only = scope_harness.get("outOfScopeOnly") or {}
            assert_true(out_only.get("closed") is True, "sw_notificationclick_not_closed")
            assert_true(out_only.get("messages") == [], "sw_out_of_scope_client_received_message")
            assert_true(
                out_only.get("matchAllCalls") == [{"type": "window", "includeUncontrolled": False}],
                f"sw_matchall_options_invalid:{out_only.get('matchAllCalls')}")
            assert_true(
                out_only.get("opened") == [scope_harness.get("expectedInScopeFragmentUrl")],
                f"sw_cold_launch_url_invalid:{out_only.get('opened')}")
            mixed = scope_harness.get("mixed") or {}
            assert_true(mixed.get("opened") == [], "sw_in_scope_client_unexpected_open_window")
            mixed_messages = mixed.get("messages") or []
            assert_true(len(mixed_messages) == 1,
                        f"sw_mixed_client_message_count:{mixed_messages}")
            assert_true(mixed_messages[0].get("url") == scope_harness.get("inScopeUrl"),
                        "sw_out_of_scope_client_selected")
            assert_true(
                mixed_messages[0].get("message") == {
                    "schema": "synodx-sw-nav/1",
                    "type": "synodx_navigate",
                    "fragment": "#/hosts/host-a/feed",
                },
                f"sw_navigation_message_invalid:{mixed_messages[0].get('message')}")
            assert_true(
                mixed.get("matchAllCalls") == [{"type": "window", "includeUncontrolled": False}],
                f"sw_mixed_matchall_options_invalid:{mixed.get('matchAllCalls')}")
            unsafe = scope_harness.get("unsafeFragment") or {}
            assert_true(
                unsafe.get("opened") == [scope_harness.get("expectedDefaultFragmentUrl")],
                f"sw_unsafe_fragment_not_defaulted:{unsafe.get('opened')}")

            # REV-001: real same-origin HTTP-cache experiment with ZERO Playwright
            # routing. A Python ThreadingHTTPServer on 127.0.0.1:<ephemeral> serves
            # sw.js, a probe page, one ordinary cacheable path and all seven
            # sensitive route families with identical cacheable headers, recording
            # real per-path HTTP hits.
            assert_true(PWA_SW.is_file(), "cache_probe_sw_script_missing")
            probe_state = CacheProbeState()
            probe_server = ThreadingHTTPServer(
                ("127.0.0.1", 0), make_cache_probe_handler(probe_state, PWA_SW))
            probe_server.daemon_threads = True
            probe_thread = threading.Thread(target=probe_server.serve_forever, daemon=True)
            probe_thread.start()
            probe_base = f"http://127.0.0.1:{probe_server.server_address[1]}"
            probe_context = None
            try:
                # Fresh context with NO context.route / page.route calls.
                probe_context = browser.new_context(viewport={"width": 390, "height": 844})
                probe_page = probe_context.new_page()
                probe_page.goto(
                    f"{probe_base}/cache-probe.html", wait_until="domcontentloaded")
                probe_page.evaluate(
                    """async () => {
                        const reg = await navigator.serviceWorker.register('/sw.js');
                        await navigator.serviceWorker.ready;
                        return reg.scope;
                    }"""
                )
                probe_page.reload(wait_until="domcontentloaded")
                wait_until(
                    lambda: probe_page.evaluate("() => !!navigator.serviceWorker.controller"),
                    15000, "cache_probe_sw_controller_missing",
                )
                probe_controller_url = probe_page.evaluate(
                    "() => navigator.serviceWorker.controller.scriptURL")
                assert_true(
                    isinstance(probe_controller_url, str)
                    and probe_controller_url.endswith("/sw.js"),
                    f"cache_probe_controller_script_url_invalid:{probe_controller_url}",
                )

                # Positive HTTP-cache control: two consecutive DEFAULT-cache
                # fetches (no `cache` init option) of a max-age=3600 response must
                # reuse Chromium's HTTP cache, so the real server records exactly
                # one hit and both bodies report hit=1.
                ordinary_probe = probe_page.evaluate(
                    """async (path) => {
                        const url = path + '?v=1';
                        const first = await fetch(url);
                        const firstBody = await first.json();
                        const second = await fetch(url);
                        const secondBody = await second.json();
                        return {
                            firstStatus: first.status,
                            firstBody,
                            secondStatus: second.status,
                            secondBody,
                        };
                    }""",
                    CACHE_PROBE_ORDINARY_PATH,
                )
                assert_true(ordinary_probe.get("firstStatus") == 200
                            and ordinary_probe.get("secondStatus") == 200,
                            f"http_cache_control_status_invalid:{ordinary_probe}")
                for label in ("firstBody", "secondBody"):
                    body = ordinary_probe.get(label) or {}
                    assert_true(
                        body.get("ok") is True
                        and body.get("hit") == 1
                        and body.get("path") == CACHE_PROBE_ORDINARY_PATH,
                        f"http_cache_control_body_invalid:{label}:{body}",
                    )
                ordinary_hits = probe_state.snapshot().get(CACHE_PROBE_ORDINARY_PATH, 0)
                assert_true(ordinary_hits == 1,
                            f"http_cache_control_server_hits_invalid:{ordinary_hits}")

                # All seven sensitive route families: default-cache fetch twice.
                # The installed sw.js must forward with cache: 'no-store', so both
                # requests reach the real server (hit 1 then hit 2).
                sensitive_probe_results = probe_page.evaluate(
                    """async (paths) => {
                        const results = [];
                        for (const path of paths) {
                            const url = path + '?v=1';
                            const first = await fetch(url);
                            const firstBody = await first.json();
                            const second = await fetch(url);
                            const secondBody = await second.json();
                            results.push({
                                path,
                                firstStatus: first.status,
                                firstBody,
                                secondStatus: second.status,
                                secondBody,
                            });
                        }
                        return results;
                    }""",
                    sensitive_paths,
                )
                assert_true(len(sensitive_probe_results) == 7,
                            "sensitive_results_must_have_7_entries")
                assert_true(len(sensitive_probe_results) == len(sensitive_paths),
                            "sw_default_cache_fetch_count_mismatch")
                sensitive_probe_by_path = {
                    item.get("path"): item for item in sensitive_probe_results
                }
                for token, path in SENSITIVE_ROUTE_FAMILIES:
                    item = sensitive_probe_by_path.get(path)
                    assert_true(item is not None,
                                f"sw_default_cache_path_not_fetched:{token}:{path}")
                    assert_true(item.get("firstStatus") == 200
                                and item.get("secondStatus") == 200,
                                f"sw_default_cache_status_invalid:{path}")
                    first_body = item.get("firstBody") or {}
                    second_body = item.get("secondBody") or {}
                    assert_true(
                        first_body.get("ok") is True
                        and first_body.get("hit") == 1
                        and first_body.get("path") == path,
                        f"sw_default_cache_first_hit_invalid:{path}:{first_body}",
                    )
                    assert_true(
                        second_body.get("ok") is True
                        and second_body.get("hit") == 2
                        and second_body.get("path") == path,
                        f"sw_default_cache_second_hit_invalid:{path}:{second_body}",
                    )
                probe_hits = probe_state.snapshot()
                for token, path in SENSITIVE_ROUTE_FAMILIES:
                    assert_true(
                        probe_hits.get(path, 0) == 2,
                        f"sw_default_cache_server_hits_invalid:{token}:{path}:"
                        f"{probe_hits.get(path, 0)}",
                    )
                assert_true(
                    sorted(probe_hits) == sorted(
                        [CACHE_PROBE_ORDINARY_PATH] + sensitive_paths),
                    f"http_cache_probe_unexpected_paths:{probe_hits}",
                )

                cache_probe_snapshot = probe_page.evaluate(
                    """async () => {
                        const names = await caches.keys();
                        const urls = [];
                        for (const name of names) {
                            const cache = await caches.open(name);
                            const requests = await cache.keys();
                            for (const request of requests) urls.push(request.url);
                        }
                        return { names, urls };
                    }"""
                )
                for name in cache_probe_snapshot.get("names") or []:
                    for token in sensitive_tokens:
                        assert_true(token not in name,
                                    f"sw_default_cache_key_sensitive:{name}")
                        assert_true(token not in urllib.parse.unquote(name),
                                    f"sw_default_cache_key_sensitive_decoded:{name}")
                for stored_url in cache_probe_snapshot.get("urls") or []:
                    for token in sensitive_tokens:
                        assert_true(token not in stored_url,
                                    f"sw_default_cache_sensitive_response_cached:{stored_url}")
                        assert_true(token not in urllib.parse.unquote(stored_url),
                                    f"sw_default_cache_sensitive_response_cached_decoded:{stored_url}")
            finally:
                if probe_context is not None:
                    try:
                        probe_context.close()
                    except Exception as exc:  # noqa: BLE001
                        cleanup_errors.append(f"cache_probe_context_close_failed:{exc}")
                try:
                    probe_server.shutdown()
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"cache_probe_server_shutdown_failed:{exc}")
                try:
                    probe_server.server_close()
                except Exception as exc:  # noqa: BLE001
                    cleanup_errors.append(f"cache_probe_server_close_failed:{exc}")
                probe_thread.join(timeout=5.0)
            page_b.close()

            # Step 7: S7 real Chromium 390x844 dual-tab E2E (same browser context):
            # - real navigator.locks single-socket leader election with zero 4001 oscillation
            # - real in-band E2EE POST /api/v1/remote/ticket/renew surviving page reload
            # - leader tab close -> standby automatic takeover
            # - < 500ms cross-tab screen clear on owner -> viewer, 4004, and 4003
            sse_seq = 10

            def nudge_s7_bridge() -> None:
                nonlocal sse_seq
                sse_seq += 1
                core_s7.push_sse(
                    f"id: ep-host-s7:{sse_seq}\nevent: delta\ndata: "
                    + json.dumps({
                        "event_type": "heartbeat_nudge",
                        "state_revision": str(sse_seq),
                        "payload": {"project_id": "proj-s7"},
                    })
                    + "\n\n"
                )

            def assert_no_4001(page: Any, label: str) -> None:
                closes = page.evaluate("() => window.__synodxWsCloses || []")
                assert_true(
                    not any(c.get("code") == 4001 for c in closes),
                    f"{label}_unexpected_4001_oscillation:{closes}",
                )

            # 7.1: Open tab1 (leader) and tab2 (standby) in the same Chromium context.
            tab1 = context.new_page()
            tab1.goto(pair_url_s7, wait_until="domcontentloaded")
            verify_pair_import_url_clean(tab1, pair_url_s7, expected_origin, "host_s7")
            tab1.get_by_text("proj-s7", exact=True).wait_for(state="visible", timeout=20000)
            wait_until(
                lambda: tab1.locator(".app-shell").get_attribute("data-leadership-role") == "leader",
                15000, "s7_tab1_leader_timeout",
            )
            initial_s7_ticket = read_host_ticket_from_page(tab1, "host-s7")
            assert_true(isinstance(initial_s7_ticket, str) and "." in initial_s7_ticket,
                        "s7_initial_ticket_missing")
            initial_s7_exp = decode_ticket_exp(initial_s7_ticket)

            tab2 = context.new_page()
            tab2.goto(f"{pwa_base_url}/", wait_until="domcontentloaded")
            wait_until(
                lambda: tab2.locator(".app-shell").get_attribute("data-leadership-role") == "standby_other_tab",
                15000, "s7_tab2_standby_timeout",
            )
            tab2.wait_for_timeout(300)
            tab1_s7_opens = tab1.evaluate(
                "() => (window.__synodxWsOpenUrls || []).filter((u) => u.includes('host_id=host-s7')).length"
            )
            tab2_s7_opens = tab2.evaluate(
                "() => (window.__synodxWsOpenUrls || []).filter((u) => u.includes('host_id=host-s7')).length"
            )
            assert_true(tab1_s7_opens == 1,
                        f"s7_tab1_opened_multiple_host_s7_sockets:{tab1_s7_opens}")
            assert_true(tab2_s7_opens == 0,
                        f"s7_tab2_opened_socket_while_standby:{tab2_s7_opens}")
            assert_no_4001(tab1, "s7_dual_tab1")
            assert_no_4001(tab2, "s7_dual_tab2")
            assert_true((http_get_json(f"{relay_base}/health") or {}).get("online_clients") == 1,
                        "s7_relay_expected_single_client_socket")

            # 7.2: Real in-band E2EE POST /api/v1/remote/ticket/renew (60s -> 30d ticket).
            renewed_s7_ticket = wait_until(
                lambda: (lambda cur: cur if (isinstance(cur, str) and cur != initial_s7_ticket) else None)(
                    read_host_ticket_from_page(tab1, "host-s7")
                ),
                45000, "s7_inband_ticket_renewal_timeout",
            )
            renewed_s7_exp = decode_ticket_exp(renewed_s7_ticket)
            assert_true(renewed_s7_exp > initial_s7_exp + 86400,
                        f"s7_renewed_ticket_exp_not_extended:{initial_s7_exp}->{renewed_s7_exp}")

            # 7.3: Leader close -> standby tab2 automatic navigator.locks takeover (zero 4001).
            tab1.close()
            wait_until(
                lambda: tab2.locator(".app-shell").get_attribute("data-leadership-role") == "leader",
                15000, "s7_tab2_takeover_leader_timeout",
            )
            tab2.get_by_text("proj-s7", exact=True).wait_for(state="visible", timeout=15000)
            assert_no_4001(tab2, "s7_tab2_post_takeover")
            assert_true((http_get_json(f"{relay_base}/health") or {}).get("online_clients") == 1,
                        "s7_relay_expected_single_client_after_takeover")

            # 7.4: Renewed ticket survives page reload and reconnects cleanly.
            tab2.reload(wait_until="domcontentloaded")
            tab2.get_by_text("proj-s7", exact=True).wait_for(state="visible", timeout=15000)
            wait_until(
                lambda: tab2.locator(".app-shell").get_attribute("data-leadership-role") == "leader",
                15000, "s7_tab2_leader_after_reload_timeout",
            )
            reloaded_ticket = read_host_ticket_from_page(tab2, "host-s7")
            assert_true(reloaded_ticket == renewed_s7_ticket,
                        "s7_renewed_ticket_lost_after_reload")

            # 7.5: < 500ms cross-tab convergence & leader DOM clearance on owner->viewer, 4004, and 4003.
            def assert_crosstab_clear_within_budget(abs_delta_ms: float, label: str, max_ms: float = 500.0) -> None:
                assert_true(0.0 <= abs_delta_ms < max_ms, f"{label}_exceeded_{int(max_ms)}ms:{abs_delta_ms:.1f}")

            def arm_browser_clear_probe(page, forbidden_text: str, state_predicate_js: str) -> dict:
                return page.evaluate(
                    """([forbidden, predSource]) => {
                        const pred = new Function('return Boolean(' + predSource + ');');
                        if (window.__s7ClearObs) {
                            try { window.__s7ClearObs.disconnect(); } catch {}
                        }
                        const initialText = document.body ? (document.body.innerText || '') : '';
                        const seenBefore = Boolean(forbidden && initialText.includes(forbidden));
                        const armedAt = Date.now();
                        const check = () => {
                            const text = document.body ? (document.body.innerText || '') : '';
                            const textCleared = !forbidden || !text.includes(forbidden);
                            if (textCleared && pred()) {
                                window.__s7ClearProbe = { armedAt, seenBefore, clearedAt: Date.now(), textCleared: true };
                                if (window.__s7ClearObs) {
                                    try { window.__s7ClearObs.disconnect(); } catch {}
                                }
                                return true;
                            }
                            return false;
                        };
                        window.__s7ClearProbe = { armedAt, seenBefore, clearedAt: null, textCleared: false };
                        if (!check()) {
                            const obs = new MutationObserver(() => { check(); });
                            obs.observe(document.documentElement, { subtree: true, childList: true, characterData: true, attributes: true });
                            window.__s7ClearObs = obs;
                        }
                        return { armedAt, seenBefore };
                    }""",
                    [forbidden_text, state_predicate_js],
                )

            def read_browser_clear_probe(page) -> dict:
                return page.evaluate("() => window.__s7ClearProbe || { armedAt: null, seenBefore: false, clearedAt: null, textCleared: false }")

            def measure_bidirectional_convergence(leader_probe: dict, standby_probe: dict, label: str) -> dict:
                t_leader = float(leader_probe["clearedAt"])
                t_standby = float(standby_probe["clearedAt"])
                signed_ms = t_standby - t_leader
                abs_ms = abs(signed_ms)
                assert_crosstab_clear_within_budget(abs_ms, label)
                return {
                    "leader_cleared_at_ms": int(t_leader),
                    "standby_cleared_at_ms": int(t_standby),
                    "abs_delta_ms": abs_ms,
                    "signed_delta_ms": signed_ms,
                }

            tab3 = context.new_page()
            tab3.goto(f"{pwa_base_url}/", wait_until="domcontentloaded")
            wait_until(
                lambda: tab3.locator(".app-shell").get_attribute("data-leadership-role") == "standby_other_tab",
                15000, "s7_tab3_standby_timeout",
            )
            # Explicitly verify standby-by-design invariant: standby opens zero host-s7 sockets and holds zero business content.
            tab3_ws_opens = tab3.evaluate(
                "() => (window.__synodxWsOpenUrls || []).filter((u) => u.includes('host_id=host-s7')).length"
            )
            assert_true(tab3_ws_opens == 0, f"s7_tab3_standby_opened_socket:{tab3_ws_opens}")
            assert_true("S7 dual-tab approval" not in tab3.locator("body").inner_text(),
                        "s7_tab3_standby_unexpected_business_content")

            # Negative measurement-path check: exercise real browser MutationObserver delay (>= 500ms)
            # through measure_bidirectional_convergence in BOTH orderings (leader-before-standby and standby-before-leader).
            for probe_page in (tab2, tab3):
                probe_page.evaluate(
                    """() => {
                        const el = document.createElement('div');
                        el.id = '__s7-delay-probe';
                        el.textContent = 'SYNODX_DELAY_MARKER';
                        document.body.appendChild(el);
                    }"""
                )
            fast_arm = arm_browser_clear_probe(
                tab2,
                "SYNODX_DELAY_MARKER",
                "document.getElementById('__s7-delay-probe') === null",
            )
            delay_arm = arm_browser_clear_probe(
                tab3,
                "SYNODX_DELAY_MARKER",
                "document.getElementById('__s7-delay-probe') === null",
            )
            assert_true(fast_arm.get("seenBefore") is True, "s7_fast_probe_marker_not_seen_before")
            assert_true(delay_arm.get("seenBefore") is True, "s7_delay_probe_marker_not_seen_before")
            tab2.evaluate("() => { setTimeout(() => { document.getElementById('__s7-delay-probe')?.remove(); }, 10); }")
            tab3.evaluate("() => { setTimeout(() => { document.getElementById('__s7-delay-probe')?.remove(); }, 600); }")
            wait_until(
                lambda: read_browser_clear_probe(tab2).get("clearedAt") is not None
                and read_browser_clear_probe(tab3).get("clearedAt") is not None,
                3000, "s7_delay_probe_timeout",
            )
            fast_probe = read_browser_clear_probe(tab2)
            delay_probe = read_browser_clear_probe(tab3)
            for order_label, p_leader, p_standby in (
                ("negative_delayed_standby_order", fast_probe, delay_probe),
                ("negative_delayed_leader_order", delay_probe, fast_probe),
            ):
                delayed_rejected = False
                try:
                    measure_bidirectional_convergence(p_leader, p_standby, order_label)
                except AssertionError:
                    delayed_rejected = True
                assert_true(
                    delayed_rejected,
                    f"s7_crosstab_{order_label}_not_rejected:{fast_probe}:{delay_probe}",
                )

            # 7.5a: owner -> viewer downgrade cross-tab convergence (< 500ms) with pre-transition leader business text verified.
            tab2.get_by_role("button", name="审批", exact=False).first.click()
            tab2.get_by_text("S7 dual-tab approval", exact=False).wait_for(state="visible", timeout=15000)
            arm_l_down = arm_browser_clear_probe(
                tab2,
                "S7 dual-tab approval",
                "document.querySelector('.app-shell')?.getAttribute('data-session-role') === 'viewer' && document.querySelector('.app-shell')?.getAttribute('data-write-frozen') === 'true'",
            )
            arm_s_down = arm_browser_clear_probe(
                tab3,
                "S7 dual-tab approval",
                "document.querySelector('.app-shell')?.getAttribute('data-session-role') === 'viewer'",
            )
            assert_true(arm_l_down.get("seenBefore") is True, "s7_tab2_downgrade_missing_pre_content")
            assert_true(arm_s_down.get("seenBefore") is False, "s7_tab3_downgrade_unexpected_pre_content")
            run_bridge_cli([
                "update-device", "--device-id", "mobile-s7", "--role", "viewer",
                "--state-dir", str(tmp_dir / "bridge-s7"), "--host-id", "host-s7",
            ], pair_env)
            nudge_s7_bridge()
            wait_until(
                lambda: read_browser_clear_probe(tab2).get("clearedAt") is not None,
                15000, "s7_tab2_viewer_downgrade_timeout",
            )
            wait_until(
                lambda: read_browser_clear_probe(tab3).get("clearedAt") is not None,
                5000, "s7_tab3_viewer_downgrade_timeout",
            )
            downgrade_timing = measure_bidirectional_convergence(
                read_browser_clear_probe(tab2), read_browser_clear_probe(tab3), "s7_downgrade_crosstab_clear",
            )
            downgrade_lag_ms = downgrade_timing["abs_delta_ms"]
            assert_true("S7 dual-tab approval" not in tab2.locator("body").inner_text(),
                        "s7_tab2_viewer_business_text_not_cleared")
            assert_true("S7 dual-tab approval" not in tab3.locator("body").inner_text(),
                        "s7_tab3_viewer_business_text_not_cleared")
            assert_true(tab2.locator(".app-shell").get_attribute("data-write-frozen") == "true",
                        "s7_tab2_viewer_not_frozen")

            # Restore owner and verify business text returns before testing 4004.
            run_bridge_cli([
                "update-device", "--device-id", "mobile-s7", "--role", "owner",
                "--state-dir", str(tmp_dir / "bridge-s7"), "--host-id", "host-s7",
            ], pair_env)
            nudge_s7_bridge()
            wait_until(
                lambda: tab2.locator(".app-shell").get_attribute("data-session-role") == "owner",
                15000, "s7_tab2_owner_restore_timeout",
            )
            tab2.get_by_text("S7 dual-tab approval", exact=False).wait_for(state="visible", timeout=15000)

            # 7.5b: 4004 key_rotation_required cross-tab screen clear (< 500ms).
            arm_l_4004 = arm_browser_clear_probe(
                tab2,
                "S7 dual-tab approval",
                "document.querySelector('[data-rotation-required=\"true\"]') !== null",
            )
            arm_s_4004 = arm_browser_clear_probe(
                tab3,
                "S7 dual-tab approval",
                "document.querySelector('[data-rotation-required=\"true\"]') !== null",
            )
            assert_true(arm_l_4004.get("seenBefore") is True, "s7_tab2_4004_missing_pre_content")
            assert_true(arm_s_4004.get("seenBefore") is False, "s7_tab3_4004_unexpected_pre_content")
            rot_out = run_bridge_cli([
                "rotate-host-key",
                "--state-dir", str(tmp_dir / "bridge-s7"), "--host-id", "host-s7",
                "--relay-ws-url", relay_ws_url, "--pwa-base-url", pwa_base_url,
            ], pair_env)
            rotated_url_s7 = rot_out["bundles"][0]["pairing_url"]
            assert_true(isinstance(rotated_url_s7, str) and "#pair=" in rotated_url_s7,
                        "s7_rotated_pairing_url_missing")
            nudge_s7_bridge()
            wait_until(
                lambda: read_browser_clear_probe(tab2).get("clearedAt") is not None,
                15000, "s7_tab2_4004_clear_timeout",
            )
            wait_until(
                lambda: read_browser_clear_probe(tab3).get("clearedAt") is not None,
                5000, "s7_tab3_4004_clear_timeout",
            )
            rot_4004_timing = measure_bidirectional_convergence(
                read_browser_clear_probe(tab2), read_browser_clear_probe(tab3), "s7_4004_crosstab_clear",
            )
            rot_4004_lag_ms = rot_4004_timing["abs_delta_ms"]
            assert_true("S7 dual-tab approval" not in tab2.locator("body").inner_text(),
                        "s7_tab2_4004_screen_not_cleared")
            assert_true("S7 dual-tab approval" not in tab3.locator("body").inner_text(),
                        "s7_tab3_4004_screen_not_cleared")
            tab3.close()

            # 7.5c: fresh document mount for rotated rotation_proof bundle, open tab4 standby, then 4003 revoke (< 500ms).
            tab2.close()
            tab2_rot = context.new_page()
            tab2_rot.goto(rotated_url_s7, wait_until="domcontentloaded")
            verify_pair_import_url_clean(tab2_rot, rotated_url_s7, expected_origin, "host_s7_rot")
            tab2_rot.get_by_text("proj-s7", exact=True).wait_for(state="visible", timeout=20000)
            tab2_rot.get_by_role("button", name="审批", exact=False).first.click()
            tab2_rot.get_by_text("S7 dual-tab approval", exact=False).wait_for(state="visible", timeout=15000)
            wait_until(
                lambda: tab2_rot.locator(".app-shell").get_attribute("data-leadership-role") == "leader",
                15000, "s7_tab2_leader_after_rotation_timeout",
            )
            tab4 = context.new_page()
            tab4.goto(f"{pwa_base_url}/", wait_until="domcontentloaded")
            wait_until(
                lambda: tab4.locator(".app-shell").get_attribute("data-leadership-role") == "standby_other_tab",
                15000, "s7_tab4_standby_timeout",
            )
            tab4_ws_opens = tab4.evaluate(
                "() => (window.__synodxWsOpenUrls || []).filter((u) => u.includes('host_id=host-s7')).length"
            )
            assert_true(tab4_ws_opens == 0, f"s7_tab4_standby_opened_socket:{tab4_ws_opens}")

            arm_l_4003 = arm_browser_clear_probe(
                tab2_rot,
                "S7 dual-tab approval",
                "(document.body?.innerText || '').includes('设备已被吊销')",
            )
            arm_s_4003 = arm_browser_clear_probe(
                tab4,
                "S7 dual-tab approval",
                "(document.body?.innerText || '').includes('设备已被吊销')",
            )
            assert_true(arm_l_4003.get("seenBefore") is True, "s7_tab2_4003_missing_pre_content")
            assert_true(arm_s_4003.get("seenBefore") is False, "s7_tab4_4003_unexpected_pre_content")
            run_bridge_cli([
                "revoke", "--device-id", "mobile-s7",
                "--state-dir", str(tmp_dir / "bridge-s7"), "--host-id", "host-s7",
            ], pair_env)
            nudge_s7_bridge()
            wait_until(
                lambda: read_browser_clear_probe(tab2_rot).get("clearedAt") is not None,
                15000, "s7_tab2_4003_clear_timeout",
            )
            wait_until(
                lambda: read_browser_clear_probe(tab4).get("clearedAt") is not None,
                5000, "s7_tab4_4003_clear_timeout",
            )
            rev_4003_timing = measure_bidirectional_convergence(
                read_browser_clear_probe(tab2_rot), read_browser_clear_probe(tab4), "s7_4003_crosstab_clear",
            )
            rev_4003_lag_ms = rev_4003_timing["abs_delta_ms"]
            assert_true("S7 dual-tab approval" not in tab2_rot.locator("body").inner_text(),
                        "s7_tab2_4003_screen_not_cleared")
            assert_true("S7 dual-tab approval" not in tab4.locator("body").inner_text(),
                        "s7_tab4_4003_screen_not_cleared")
            assert_no_4001(tab2_rot, "s7_tab2_final")
            assert_no_4001(tab4, "s7_tab4_final")
            tab4.close()
            tab2_rot.close()
        finally:
            # Release any armed/held feed gate before closing the browser or servers.
            release_all_feed_holds()
            cleanup_browser()
            try:
                pw_stack.close()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"playwright_stop_failed:{exc}")

        passed_receipt = {
            "status": "passed",
            "mode": "playwright_mobile_e2e",
            "viewport": "390x844",
            "hosts_verified": ["host-a", "host-b", "host-s7"],
            "keypair_persisted": True,
            "cas_409_to_200": True,
            "voice_two_step": True,
            "offline_write_freeze_held_refresh": True,
            "sw_installed_no_store_verified": True,
            "sw_notificationclick_harness_verified": True,
            "sw_invalid_source_and_origin_rejected": True,
            "s7_dual_tab_navigator_locks_zero_4001": True,
            "s7_inband_ticket_renewal_survived_reload": True,
            "s7_leader_close_standby_takeover": True,
            "s7_crosstab_clear_under_500ms": {
                "downgrade_ms": round(downgrade_lag_ms, 1),
                "rotate_4004_ms": round(rot_4004_lag_ms, 1),
                "revoke_4003_ms": round(rev_4003_lag_ms, 1),
            },
        }
    except BaseException as primary_exc:
        cleanup()
        if cleanup_errors:
            detail = "cleanup_errors_on_failure: " + "; ".join(cleanup_errors)
            print(detail, file=sys.stderr)
            if hasattr(primary_exc, "add_note"):
                primary_exc.add_note(detail)
        raise
    cleanup()
    if cleanup_errors:
        raise RuntimeError("cleanup_failed: " + "; ".join(cleanup_errors))
    print(json.dumps(passed_receipt, ensure_ascii=False))


if __name__ == "__main__":
    main()
