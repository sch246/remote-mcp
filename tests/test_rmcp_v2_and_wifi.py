import base64
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import rmcp  # noqa: E402
import wifi_relay_agent  # noqa: E402


class _MockBackendHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/actuator/health":
            body = json.dumps({"status": "UP"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"path": self.path, "ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        req_json = json.loads(raw.decode("utf-8"))
        resp_json = {"echo": req_json, "accepted": True}
        body = json.dumps(resp_json).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_ws_echo_server():
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(4)
    port = srv_sock.getsockname()[1]
    stop_flag = {"stop": False}

    def _serve():
        while not stop_flag["stop"]:
            try:
                srv_sock.settimeout(0.2)
                conn, _ = srv_sock.accept()
            except OSError:
                continue
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            key = ""
            for line in buf.decode("utf-8", errors="replace").splitlines():
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = rmcp.compute_ws_accept(key)
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            while not stop_flag["stop"]:
                frame = rmcp.ws_read_frame(conn)
                if frame is None or frame[0] == 8:
                    break
                opcode, payload = frame
                conn.sendall(rmcp.ws_encode_frame(b"echo:" + payload, opcode=opcode, masked=False))
            conn.close()

    threading.Thread(target=_serve, daemon=True).start()
    return port, stop_flag, srv_sock


class TestRmcpV2AndWifi(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.prev_state = os.environ.get("RMCP_STATE_DIR")
        self.prev_svc = os.environ.get("RMCP_SERVICES_FILE")
        os.environ["RMCP_STATE_DIR"] = str(Path(self.tmpdir.name) / "state")
        os.environ["RMCP_SERVICES_FILE"] = str(Path(self.tmpdir.name) / "services.json")

    def tearDown(self):
        if self.prev_state is None:
            os.environ.pop("RMCP_STATE_DIR", None)
        else:
            os.environ["RMCP_STATE_DIR"] = self.prev_state
        if self.prev_svc is None:
            os.environ.pop("RMCP_SERVICES_FILE", None)
        else:
            os.environ["RMCP_SERVICES_FILE"] = self.prev_svc
        self.tmpdir.cleanup()

    def test_service_registry_probe_and_cli(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockBackendHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            rc = rmcp._handle_mgmt_command(
                "service-register",
                ["mock-api", "http", f"127.0.0.1:{port}", "/actuator/health"],
            )
            self.assertEqual(rc, 0)
            reg = rmcp.ServiceRegistry()
            probed = reg.probe_all()
            self.assertEqual(len(probed), 1)
            self.assertEqual(probed[0]["status"], "UP")
            self.assertEqual(len(reg.services_digest()), 12)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_gossip_router_convergence(self):
        router = rmcp.GossipRouter()
        router.ingest_gossip(
            "node-1",
            "node-2",
            {
                "seq_no": 1,
                "hop_to_master": 1,
                "services_digest": "abc123",
                "services": ["edge-api"],
                "routes": {
                    "node-3": {"hop_count": 1, "rtt_ms": 5.0, "seq_no": 1, "hop_to_master": 2},
                },
            },
            rtt_ms=2.0,
        )
        self.assertEqual(router.resolve_next_hop("node-3"), "node-2")

        # Better route via node-4 (hop_count 1 vs 2)
        router.ingest_gossip(
            "node-1",
            "node-4",
            {
                "seq_no": 2,
                "hop_to_master": 1,
                "services_digest": "def456",
                "services": [],
                "routes": {},
            },
            rtt_ms=1.5,
        )
        self.assertEqual(router.resolve_next_hop("node-4"), "node-4")

        res = rmcp.execute_local_action(
            "gossip_exchange",
            {"from_node_id": "node-peer", "announcement": {"seq_no": 5, "hop_to_master": 0}},
        )
        self.assertIn("services_digest", res)
        self.assertIn("seq_no", res)

    def test_http_proxy_actor_and_mesh_gateway(self):
        backend = ThreadingHTTPServer(("127.0.0.1", 0), _MockBackendHandler)
        bport = backend.server_address[1]
        threading.Thread(target=backend.serve_forever, daemon=True).start()

        gw = rmcp.start_mesh_gateway(port=0, host="127.0.0.1")
        gport = gw.server_address[1]
        try:
            reg = rmcp.ServiceRegistry()
            reg.register_service("mock-api", "http", f"127.0.0.1:{bport}")
            reg.register_service("actor-mailbox", "http", f"127.0.0.1:{bport}/internal/actor")

            # Mesh gateway HTTP proxy to self
            with urllib.request.urlopen(f"http://127.0.0.1:{gport}/mesh/self/mock-api/api/v1/status", timeout=5) as r:
                self.assertEqual(r.status, 200)
                doc = json.loads(r.read().decode("utf-8"))
                self.assertEqual(doc["path"], "/api/v1/status")

            tell_res = rmcp.execute_local_action("actor_tell", {"payload": {"cmd": "PAUSE"}})
            self.assertTrue(tell_res["ok"])
            self.assertTrue(tell_res["accepted"])

            ask_res = rmcp.execute_local_action("actor_ask", {"payload": {"cmd": "GET_STATE"}})
            self.assertTrue(ask_res["ok"])
            self.assertIn("correlation_id", ask_res["reply"]["echo"])
        finally:
            gw.shutdown()
            gw.server_close()
            backend.shutdown()
            backend.server_close()

    def test_ws_tunnel_and_rfc6455_gateway(self):
        ws_port, stop_flag, srv_sock = _start_ws_echo_server()
        gw = rmcp.start_mesh_gateway(port=0, host="127.0.0.1")
        gport = gw.server_address[1]
        try:
            rmcp.ServiceRegistry().register_service("sync-ws", "ws", f"127.0.0.1:{ws_port}/ws/sync")

            sock = socket.create_connection(("127.0.0.1", gport), timeout=5.0)
            ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
            sock.sendall(
                (
                    f"GET /mesh/self/sync-ws/ws/sync HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{gport}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += sock.recv(4096)
            self.assertIn(b"101 Switching Protocols", buf)
            expected_accept = rmcp.compute_ws_accept(ws_key).encode("ascii")
            self.assertIn(expected_accept, buf)

            sock.sendall(rmcp.ws_encode_frame(b"hello-mesh", opcode=1, masked=True))
            frame = rmcp.ws_read_frame(sock)
            self.assertIsNotNone(frame)
            self.assertEqual(frame[1], b"echo:hello-mesh")
            sock.close()
        finally:
            stop_flag["stop"] = True
            srv_sock.close()
            gw.shutdown()
            gw.server_close()

    def test_wifi_relay_agent_loop_prevention_hysteresis_and_subnet(self):
        self.assertEqual(wifi_relay_agent.compute_subnet(3), "10.88.3.1/24")
        handshakes = []
        agent = wifi_relay_agent.WifiRelayAgent(
            robot_num=3,
            own_ssid="MESH-RELAY-R03",
            initial_hop_to_master=2,
            handshake_cb=lambda url: handshakes.append(url),
        )

        # Rejects own SSID, hop=255 island, and hop >= self.hop_to_master (2)
        cands = [
            wifi_relay_agent.WifiCandidate("MESH-RELAY-R03", -30.0, 1, parent_robot_num=3),
            wifi_relay_agent.WifiCandidate("MESH-RELAY-R04", -40.0, 255, parent_robot_num=4),
            wifi_relay_agent.WifiCandidate("MESH-RELAY-R05", -42.0, 2, parent_robot_num=5),
            wifi_relay_agent.WifiCandidate("MESH-RELAY-R02", -55.0, 1, parent_robot_num=2),
        ]
        res1 = agent.step(cands)
        self.assertTrue(res1["switched"])
        self.assertEqual(res1["ap"], "MESH-RELAY-R02")
        self.assertEqual(res1["hop_to_master"], 2)
        self.assertEqual(handshakes[-1], "http://10.88.2.1:7777")

        # Degraded current (-78 dBm) vs better candidate (-55 dBm, hop=0 -> beats by >8dB)
        # Requires 2 consecutive cycles for stability
        roam_cands = [
            wifi_relay_agent.WifiCandidate("MESH-RELAY-R02", -78.0, 1, parent_robot_num=2),
            wifi_relay_agent.WifiCandidate("MESH-ROOT-AP1", -55.0, 0),
        ]
        r_cycle1 = agent.step(roam_cands)
        self.assertFalse(r_cycle1["switched"])
        r_cycle2 = agent.step(roam_cands)
        self.assertTrue(r_cycle2["switched"])
        self.assertEqual(r_cycle2["ap"], "MESH-ROOT-AP1")
        self.assertEqual(r_cycle2["hop_to_master"], 1)

        # Disconnect clears hysteresis immediately
        r_disc = agent.step(
            [wifi_relay_agent.WifiCandidate("MESH-RELAY-R01", -60.0, 0, parent_robot_num=1)],
            current_disconnected=True,
        )
        self.assertTrue(r_disc["switched"])
        self.assertEqual(r_disc["ap"], "MESH-RELAY-R01")


if __name__ == "__main__":
    unittest.main()
