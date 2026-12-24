"""Tests for one-way dial tokens, crash-only watchdog restarts, and Windows no-window exec."""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import rmcp  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestOneWayDialTokenAndLifecycle(unittest.TestCase):
    def test_one_way_dial_token_allows_reverse_and_blocks_admin_endpoints(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rmcp-dial-tok-") as td:
            td_p = Path(td)
            hub_dir = td_p / "hub_state"
            nat_dir = td_p / "nat_state"
            hub_dir.mkdir()
            nat_dir.mkdir()

            admin_tok = "admin-secret-token-12345"
            dial_tok = "one-way-dial-token-67890"
            (hub_dir / "agent.token").write_text(admin_tok, encoding="utf-8")
            (hub_dir / "dial.token").write_text(dial_tok + "\n", encoding="utf-8")

            port = _free_port()
            hub_env = os.environ.copy()
            hub_env["RMCP_STATE_DIR"] = str(hub_dir)
            hub_proc = subprocess.Popen(
                [sys.executable, str(ROOT / "rmcp.py"), "--listen", "--host", "127.0.0.1", "--port", str(port)],
                env=hub_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            nat_proc = None
            try:
                # Wait for hub /ping
                up = False
                for _ in range(40):
                    code, res = rmcp._http_request_json(f"http://127.0.0.1:{port}/ping", "GET", "", timeout=1.0)
                    if code == 200 and isinstance(res, dict) and res.get("ok"):
                        up = True
                        break
                    time.sleep(0.15)
                self.assertTrue(up, "hub failed to start")

                # 1. dial_tok MUST be rejected (403) on every admin/control endpoint!
                code, res = rmcp._http_request_json(f"http://127.0.0.1:{port}/env", "GET", dial_tok, timeout=3.0)
                self.assertEqual(code, 403, f"GET /env with dial token should be 403, got {code}: {res}")

                code, res = rmcp._http_request_json(
                    f"http://127.0.0.1:{port}/exec",
                    "POST",
                    dial_tok,
                    {"command": "echo hacked"},
                    timeout=3.0,
                )
                self.assertEqual(code, 403, f"POST /exec with dial token should be 403, got {code}: {res}")

                code, res = rmcp._http_request_json(
                    f"http://127.0.0.1:{port}/route",
                    "POST",
                    dial_tok,
                    {"v": 1, "pkt_id": "p1", "ttl": 2, "dst": "self", "action": "exec", "params": {"command": "id"}},
                    timeout=3.0,
                )
                self.assertEqual(code, 403, f"POST /route with dial token should be 403, got {code}: {res}")

                code, res = rmcp._http_request_json(
                    f"http://127.0.0.1:{port}/shutdown",
                    "POST",
                    dial_tok,
                    {"delay": 0.1},
                    timeout=3.0,
                )
                self.assertEqual(code, 403, f"POST /shutdown with dial token should be 403, got {code}: {res}")

                # 2. dial_tok MUST still allow reverse client to connect and execute commands FROM Hub!
                nat_env = os.environ.copy()
                nat_env["RMCP_STATE_DIR"] = str(nat_dir)
                nat_proc = subprocess.Popen(
                    [
                        sys.executable,
                        str(ROOT / "rmcp.py"),
                        "--dial",
                        f"http://127.0.0.1:{port}",
                        "--token",
                        dial_tok,
                        "--alias",
                        "nat-oneway",
                    ],
                    env=nat_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )

                # Wait for reverse peer to appear when queried with admin_tok
                registered = False
                for _ in range(40):
                    code, res = rmcp._http_request_json(
                        f"http://127.0.0.1:{port}/route",
                        "POST",
                        admin_tok,
                        {"v": 1, "pkt_id": f"plist-{time.time()}", "ttl": 2, "dst": "self", "action": "peers_list", "params": {}},
                        timeout=3.0,
                    )
                    if code == 200 and "nat-oneway" in ((res.get("result") or {}).get("reverse_peers") or {}):
                        registered = True
                        break
                    time.sleep(0.15)
                self.assertTrue(registered, "reverse client with one-way dial_token failed to register")

                # Execute a command on nat-oneway via Hub using admin_tok
                code, res = rmcp._http_request_json(
                    f"http://127.0.0.1:{port}/route",
                    "POST",
                    admin_tok,
                    {
                        "v": 1,
                        "pkt_id": "exec-via-oneway-1",
                        "ttl": 4,
                        "dst": "nat-oneway",
                        "action": "exec",
                        "params": {"command": "echo ONEWAY_OK"},
                    },
                    timeout=15.0,
                )
                self.assertEqual(code, 200)
                self.assertTrue(res.get("ok"), f"exec via one-way dial failed: {res}")
                self.assertIn("ONEWAY_OK", (res.get("result") or {}).get("stdout", ""))
            finally:
                for p in (nat_proc, hub_proc):
                    if p is not None and p.poll() is None:
                        p.terminate()
                        try:
                            p.wait(timeout=4)
                        except subprocess.TimeoutExpired:
                            p.kill()
                            p.wait(timeout=2)

    def test_rotate_admin_to_dial_token_updates_local_loopback_peer(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rmcp-rotate-") as td:
            state_dir = Path(td)
            old_tok = "legacy-token-abcdef"
            (state_dir / "agent.token").write_text(old_tok, encoding="utf-8")
            (state_dir / "router.json").write_text(
                json.dumps(
                    {
                        "node_id": "node-test000001",
                        "alias": "hub",
                        "peers": {
                            "local-hub": {
                                "alias": "local-hub",
                                "type": "http",
                                "url": "http://127.0.0.1:7777",
                                "token": old_tok,
                            },
                            "other-box": {
                                "alias": "other-box",
                                "type": "http",
                                "url": "http://198.51.100.10:7777",
                                "token": old_tok,
                            },
                        },
                        "routes": {},
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"RMCP_STATE_DIR": str(state_dir)}, clear=False):
                os.environ.pop("REMOTE_AGENT_TOKEN", None)
                os.environ.pop("PI_REMOTE_AGENT_TOKEN", None)
                res = rmcp.rotate_admin_to_dial_token()
                self.assertTrue(res["ok"])
                self.assertEqual(res["migrated_old_token"], old_tok)
                self.assertNotEqual(res["admin_token"], old_tok)
                self.assertIn(old_tok, rmcp.load_dial_tokens())
                self.assertEqual((state_dir / "agent.token").read_text(encoding="utf-8").strip(), res["admin_token"])
                self.assertEqual(res["updated_local_peers"], ["local-hub"])
                topo = json.loads((state_dir / "router.json").read_text(encoding="utf-8"))
                self.assertEqual(topo["peers"]["local-hub"]["token"], res["admin_token"])
                # Non-loopback peers must NOT be touched
                self.assertEqual(topo["peers"]["other-box"]["token"], old_tok)

    def test_watchdog_whitelist_restart_policy(self) -> None:
        # Only genuine crash code (75) or POSIX hardware crash signals restart
        self.assertTrue(rmcp._should_watchdog_restart(rmcp.CRASH_RESTART_EXIT_CODE))
        self.assertFalse(rmcp._should_watchdog_restart(0))
        self.assertFalse(rmcp._should_watchdog_restart(1))  # Windows taskkill /F / Task Manager
        self.assertFalse(rmcp._should_watchdog_restart(3221225786))  # 0xC000013A CTRL_CLOSE
        self.assertFalse(rmcp._should_watchdog_restart(-9))  # SIGKILL
        self.assertFalse(rmcp._should_watchdog_restart(-15))  # SIGTERM
        self.assertFalse(rmcp._should_watchdog_restart(-2))  # SIGINT

        # Behavioral test with fake Popen: manual stop (rc=1) must NOT restart; crash (75) DOES restart once
        calls: list[int] = []
        seq = [rmcp.CRASH_RESTART_EXIT_CODE, 1]

        class _FakeProc:
            def __init__(self, rc: int) -> None:
                self._rc = rc

            def wait(self) -> int:
                calls.append(self._rc)
                return self._rc

            def poll(self):
                return self._rc

            def terminate(self) -> None:
                pass

        with (
            mock.patch.object(rmcp.subprocess, "Popen", side_effect=lambda *a, **kw: _FakeProc(seq.pop(0))),
            mock.patch.object(rmcp.threading.Event, "wait", return_value=False),
            mock.patch.object(rmcp, "_install_manual_shutdown_handlers", return_value=lambda: None),
        ):
            rmcp.run_watchdog(["--listen"])
        self.assertEqual(calls, [rmcp.CRASH_RESTART_EXIT_CODE, 1])

    def test_windows_exec_sets_create_no_window(self) -> None:
        captured: dict = {}

        class _FakeProc:
            returncode = 0

            def communicate(self, input=None, timeout=None):
                return b"ok\r\n", b""

            def kill(self):
                pass

        def _fake_popen(cmd, **kwargs):
            captured.update(kwargs)
            return _FakeProc()

        with mock.patch.object(rmcp.subprocess, "Popen", side_effect=_fake_popen):
            res = rmcp.run_local_exec(
                lambda **kw: ("cmd /c echo ok", True, None, False),
                True,
                "echo ok",
            )
        self.assertEqual(res["exit_code"], 0)
        expected_flag = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        self.assertEqual(captured.get("creationflags"), expected_flag)

    def test_windows_autostart_vbs_escapes_all_quotes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rmcp-vbs-") as td:
            vbs_path = Path(td) / "remote-mcp-node.vbs"
            with (
                mock.patch.object(rmcp, "IS_WINDOWS", True),
                mock.patch.object(rmcp, "_windows_startup_vbs_path", return_value=vbs_path),
            ):
                res = rmcp.manage_autostart(
                    mode="on",
                    dial_url="http://example.invalid:7777",
                    dial_token="tok-abc-123",
                    dial_alias="win-box",
                )
            self.assertTrue(res["installed"])
            self.assertEqual(res["window"], "minimized-no-activate")
            raw = vbs_path.read_bytes()
            self.assertNotIn(b"\r\r\n", raw)
            lines = raw.decode("utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            run_line = lines[1]
            # Extract string literal passed to WshShell.Run "<literal>", 7, False
            prefix = 'WshShell.Run "'
            suffix = '", 7, False'
            self.assertTrue(run_line.startswith(prefix) and run_line.endswith(suffix), run_line)
            inner = run_line[len(prefix) : -len(suffix)]
            # In VBScript every embedded double-quote must be doubled (""); removing "" leaves zero raw quotes
            self.assertNotIn('"', inner.replace('""', ""), f"unescaped quote in VBS: {run_line}")
            self.assertIn('--dial ""http://example.invalid:7777""', inner)
            self.assertIn('--token ""tok-abc-123""', inner)
            self.assertIn('--alias ""win-box""', inner)


if __name__ == "__main__":
    unittest.main()
