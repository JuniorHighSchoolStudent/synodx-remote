#!/usr/bin/env python3
"""Real Chromium mobile E2EE E2E runner (S5-V12-REV-002 / S5-V12-ADV-005).

Boots a real loopback relay + two live host bridges + two loopback mock cores,
then drives the built PWA in a deterministic 390x844 mobile Chromium context.
"""
from __future__ import annotations

import base64
import json
from contextlib import ExitStack
import os
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
RELAY_CLI = REPO_ROOT / "packages" / "relay" / "dist" / "cli.js"
BRIDGE_CLI = REPO_ROOT / "packages" / "bridge" / "dist" / "cli.js"
PWA_INDEX = REPO_ROOT / "packages" / "pwa" / "dist" / "index.html"
HOST_SECRET = "e2e-mobile-host-secret-min-16"
TICKET_SECRET = "e2e-mobile-ticket-secret-min-16"
MOBILE_FEED_SCHEMA = "synodx-mobile-feed/1"
DEVICE_KEYPAIR_STORAGE_KEY = "synodx_remote_device_keypair_v1"
EXPECTED_CLIP_BYTES = bytes([1, 2, 3, 4, 5, 6])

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
            if path == "/api/v1/mobile/feed":
                with state.lock:
                    rev = state.inbox_revision
                    resolved = state.resolved
                approvals = [] if resolved else [{
                    "id": state.approval_id,
                    "kind": "help_request",
                    "title": f"{state.approval_title} (rev {rev})",
                    "summary": "请确认本次操作",
                    "status": "open",
                    "expected_revision": rev,
                }]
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


class ManagedProcess:
    """A spawned child with its spawn-time pid and (POSIX) process-group id."""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.pid = proc.pid
        self.pgid = os.getpgid(proc.pid) if os.name != "nt" else None


def spawn_detached(cmd: list[str], env: dict[str, str], stderr_handle: Any) -> ManagedProcess:
    kwargs: dict[str, Any] = {
        "cwd": str(REPO_ROOT),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": stderr_handle,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "bufsize": 1,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return ManagedProcess(subprocess.Popen(cmd, **kwargs))


def stream_lines(stream: Any, sink: queue.Queue) -> None:
    try:
        for line in iter(stream.readline, ""):
            sink.put(line.strip())
    finally:
        try:
            stream.close()
        except Exception:  # noqa: BLE001
            pass


def wait_for_relay_port(proc: ManagedProcess, lines: queue.Queue,
                        stderr_path: Path, timeout_sec: float = 25.0) -> int:
    deadline = time.monotonic() + timeout_sec
    tail: list[str] = []
    while time.monotonic() < deadline:
        if proc.proc.poll() is not None:
            detail = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.is_file() else ""
            raise RuntimeError(f"relay_early_exit:{proc.proc.returncode}: {detail[-800:]}")
        try:
            line = lines.get(timeout=0.1)
        except queue.Empty:
            continue
        tail.append(line)
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("ok") is True and isinstance(data.get("listen"), str):
            listen = data["listen"]
            return int(listen.rsplit(":", 1)[1])
    raise RuntimeError(f"relay_startup_timeout: {tail[-5:]}")


def _pgid_has_members(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def _wait_pgid_gone(proc: subprocess.Popen, pgid: int, timeout_sec: float) -> None:
    deadline = time.monotonic() + timeout_sec
    while True:
        # Reap our direct child if it exited so a zombie does not keep the group alive.
        proc.poll()
        if not _pgid_has_members(pgid):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"cleanup_process_group_still_alive:{pgid}")
        time.sleep(0.05)


def terminate_process_tree(proc: subprocess.Popen, pgid: int | None) -> None:
    # Always perform tree teardown, even if the direct child already exited,
    # because orphaned descendants can still be alive in the process group/tree.
    pid = proc.pid
    if os.name == "nt":
        result = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if result.returncode not in (0, 128):
            detail = (result.stderr or result.stdout or b"").decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"cleanup_taskkill_failed:{pid}:{result.returncode}:{detail[-400:]}")
        proc.wait(timeout=5)
    else:
        assert_true(pgid is not None, "cleanup_pgid_missing")
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            _wait_pgid_gone(proc, pgid, 3.0)
        except RuntimeError:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _wait_pgid_gone(proc, pgid, 3.0)


def run_pair_cli(device_id: str, client_pubkey: str, device_token: str,
                 relay_ws_url: str, pwa_base_url: str, state_dir: Path,
                 host_id: str, env: dict[str, str]) -> str:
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
    completed = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env,
                               capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=30)
    assert_true(completed.returncode == 0, f"bridge_pair_failed:{completed.stderr.strip()}")
    out = json.loads(completed.stdout.strip())
    assert_true(out.get("ok") is True and out.get("host_id") == host_id, "bridge_pair_output_mismatch")
    pairing_url = out.get("pairing_url")
    assert_true(isinstance(pairing_url, str) and "#pair=" in pairing_url, "bridge_pairing_url_missing")
    return pairing_url


def main() -> None:
    sync_playwright = check_availability()
    tmp_dir = Path(tempfile.mkdtemp(prefix="synodx-playwright-mobile-"))
    servers: list[ThreadingHTTPServer] = []
    processes: list[ManagedProcess] = []
    browser = None
    context = None
    cleanup_errors: list[str] = []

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
        cleanup_browser()
        for managed in reversed(processes):
            try:
                terminate_process_tree(managed.proc, managed.pgid)
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"process_teardown_failed:{managed.pid}:{exc}")
        for server in reversed(servers):
            try:
                server.shutdown()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"server_shutdown_failed:{exc}")
            try:
                server.server_close()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"server_close_failed:{exc}")
        try:
            shutil.rmtree(tmp_dir)
        except Exception as exc:  # noqa: BLE001
            cleanup_errors.append(f"tmp_dir_cleanup_failed:{exc}")

    try:
        core_a = CoreState("host-a", "proj-alpha", "help:101", "Deploy approval alpha", cas_conflict=True)
        core_b = CoreState("host-b", "proj-beta", "help:201", "Beta release check", cas_conflict=False)
        server_a = start_core(core_a)
        servers.append(server_a)
        server_b = start_core(core_b)
        servers.append(server_b)
        core_a_url = f"http://127.0.0.1:{server_a.server_address[1]}"
        core_b_url = f"http://127.0.0.1:{server_b.server_address[1]}"

        clean_base_env = build_clean_base_env()

        relay_stderr = tmp_dir / "relay.stderr.log"
        with relay_stderr.open("w", encoding="utf-8") as relay_err:
            relay_env = clean_base_env.copy()
            relay_env.update({
                "RELAY_HOST": "127.0.0.1",
                "RELAY_PORT": "0",
                "RELAY_HOST_SECRET": HOST_SECRET,
                "RELAY_TICKET_SECRET": TICKET_SECRET,
                "PWA_DIST_DIR": str(PWA_INDEX.parent),
            })
            relay_proc = spawn_detached(
                ["node", str(RELAY_CLI)], relay_env, relay_err)
            processes.append(relay_proc)
            relay_lines: queue.Queue = queue.Queue()
            threading.Thread(target=stream_lines, args=(relay_proc.proc.stdout, relay_lines), daemon=True).start()
            relay_port = wait_for_relay_port(relay_proc, relay_lines, relay_stderr)

        relay_base = f"http://127.0.0.1:{relay_port}"
        relay_ws_url = f"ws://127.0.0.1:{relay_port}/ws"
        pwa_base_url = f"{relay_base}/pwa"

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

            for host_id, state_dir, core_url in (
                ("host-a", tmp_dir / "bridge-a", core_a_url),
                ("host-b", tmp_dir / "bridge-b", core_b_url),
            ):
                bridge_env = clean_base_env.copy()
                bridge_env.update({
                    "RELAY_HOST_SECRET": HOST_SECRET,
                    "RELAY_WS_URL": relay_ws_url,
                    "SYNODX_LOCAL_URL": core_url,
                    "SYNODX_HOST_ID": host_id,
                    "SYNODX_ENABLE_SSE": "false",
                })
                bridge_err = tmp_dir / f"bridge-{host_id}.stderr.log"
                with bridge_err.open("w", encoding="utf-8") as err_handle:
                    managed = spawn_detached(
                        ["node", str(BRIDGE_CLI), "run",
                         "--state-dir", str(state_dir), "--host-id", host_id],
                        bridge_env, err_handle)
                    processes.append(managed)
                # stdout is unused for the bridge daemon; close the pipe cleanly.
                managed.proc.stdout.close()

            wait_until(
                lambda: (http_get_json(f"{relay_base}/health") or {}).get("online_hosts") == 2,
                20000, "relay_online_hosts_timeout",
            )

            # Step 3: fresh document mount for Host A #pair=.
            page_a = context.new_page()
            page_a.goto(pair_url_a, wait_until="domcontentloaded")
            page_a.wait_for_function(
                "() => !window.location.hash.includes('pair=')", timeout=10000,
            )
            assert_true("#pair=" not in page_a.url, "host_a_pair_fragment_not_scrubbed")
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
            page_b.wait_for_function(
                "() => !window.location.hash.includes('pair=')", timeout=10000,
            )
            assert_true("#pair=" not in page_b.url, "host_b_pair_fragment_not_scrubbed")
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
            page_b.close()
        finally:
            cleanup_browser()
            try:
                pw_stack.close()
            except Exception as exc:  # noqa: BLE001
                cleanup_errors.append(f"playwright_stop_failed:{exc}")

        passed_receipt = {
            "status": "passed",
            "mode": "playwright_mobile_e2e",
            "viewport": "390x844",
            "hosts_verified": ["host-a", "host-b"],
            "keypair_persisted": True,
            "cas_409_to_200": True,
            "voice_two_step": True,
        }
    except BaseException:
        cleanup()
        if cleanup_errors:
            print("cleanup_errors_on_failure: " + "; ".join(cleanup_errors), file=sys.stderr)
        raise
    cleanup()
    if cleanup_errors:
        raise RuntimeError("cleanup_failed: " + "; ".join(cleanup_errors))
    print(json.dumps(passed_receipt, ensure_ascii=False))


if __name__ == "__main__":
    main()
