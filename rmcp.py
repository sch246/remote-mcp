#!/usr/bin/env python3
"""
rmcp.py — Unified single-file CLI, Mesh Router, and Remote Node for remote-mcp.

Zero external dependencies (Python 3.10+ stdlib only). Runs identically on
Linux and Windows. One file serves four roles:
  1. One-shot CLI & Interactive REPL for bots & humans:
       python rmcp.py                      # interactive REPL (when run in a TTY)
       python rmcp.py :repl [target]       # explicit interactive shell (persistent hop pipes)
       python rmcp.py <command...>         # one-shot pass-through to active remote node
       python rmcp.py :<mgmt-cmd> ...      # router & node management commands
  2. SSH stdio router hop / persistent loop (invoked automatically over SSH stdin/stdout):
       python rmcp.py --stdio-hop          # single framed envelope
       python rmcp.py --stdio-loop         # persistent multiplexed framed loop
  3. HTTP daemon + Router + Reverse-Tunnel Hub (backward-compatible with agent.py):
       python rmcp.py --listen [--port 7777] [--watchdog]
  4. Outbound Reverse-Tunnel Client (for NAT / firewall-isolated machines):
       python rmcp.py --dial http://hub:7777 --token <TOKEN> [--alias my-box]
"""
from __future__ import annotations

import argparse
import atexit
import base64
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import mimetypes
import os
import platform as platform_mod
import queue
import secrets
import shlex
import shutil
import signal
import socket
import stat as stat_mod
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "2.0.0"
IS_WINDOWS = sys.platform.startswith("win")
HERE = Path(__file__).resolve().parent
_EFFECTIVE_SCRIPT_PATH: Path = Path(__file__).resolve()

SMALL_FILE_LIMIT = 8 * 1024 * 1024
STREAM_CHUNK = 512 * 1024
DEFAULT_TTL = 6
CRYPTO_WINDOW_SEC = 600
CRASH_RESTART_EXIT_CODE = 75
_WINDOWS_SW_SHOWMINNOACTIVE = 7
_DAEMON_AUDIT_ENABLED = False
_CRASH_SIGNALS_POSIX: frozenset[int] = frozenset(
    -int(sig)
    for sig in (
        getattr(signal, "SIGSEGV", 0),
        getattr(signal, "SIGABRT", 0),
        getattr(signal, "SIGBUS", 0),
        getattr(signal, "SIGILL", 0),
        getattr(signal, "SIGFPE", 0),
    )
    if sig
)
DEFAULT_CANDIDATE_PORTS: tuple[int, ...] = (7778, 7779, 7780)
DEFAULT_RELAY_PORTS: tuple[int, ...] = (7777, 7778, 7779, 7780)
PRIVATE_RELAY_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
)

FRAME_REQ_PREFIX = "RMCP_ENV:"
FRAME_RES_PREFIX = "RMCP_RES:"


def _artifact_bytes():
    return Path(__file__).resolve().read_bytes()


def compute_code_hash(path: Path | None = None) -> str:
    """Compute LF-normalized SHA-256[:12] of script bytes (non-recursive runtime self-hash)."""
    target = path or Path(__file__).resolve()
    with contextlib.suppress(Exception):
        raw = (_artifact_bytes() if target.resolve() == Path(__file__).resolve() else target.read_bytes()).replace(b"\r\n", b"\n")
        return hashlib.sha256(raw).hexdigest()[:12]
    return "unknown"


CODE_HASH = compute_code_hash()

CAPABILITIES: tuple[str, ...] = ("exec_shell",)

CMD_MAX_CMDLINE_LEN = 8000  # Headroom under Windows cmd.exe 8191-char limit
PS_ENCODED_MAX_LEN = 24000
PS_UTF8_PREAMBLE = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$OutputEncoding = [System.Text.Encoding]::UTF8;\n"
)
PS_UTF8_STDIN_BOOTSTRAP = (
    "$__s=[System.IO.StreamReader]::new("
    "[Console]::OpenStandardInput(),[System.Text.Encoding]::UTF8"
    ").ReadToEnd();&([scriptblock]::Create($__s))"
)
VALID_SHELL_MODES: tuple[str, ...] = ("file", "stdin", "arg", "ps_encoded")
SHELL_CLEAR_KEYWORDS: tuple[str, ...] = ("clear", "default", "none")

BUILTIN_SHELLS: dict[str, dict] = {
    "cmd": {
        "argv": ["cmd.exe", "/d", "/s", "/c"],
        "mode": "arg",
    },
    "powershell": {
        "argv": ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", PS_UTF8_STDIN_BOOTSTRAP],
        "mode": "stdin",
        "preamble": PS_UTF8_PREAMBLE,
    },
    "pwsh": {
        "argv": ["pwsh", "-NoProfile", "-NonInteractive", "-Command", PS_UTF8_STDIN_BOOTSTRAP],
        "mode": "stdin",
        "preamble": PS_UTF8_PREAMBLE,
    },
    "bash": {
        "argv": ["bash", "-s"],
        "mode": "stdin",
    },
    "sh": {
        "argv": ["sh", "-s"],
        "mode": "stdin",
    },
    "zsh": {
        "argv": ["zsh", "-s"],
        "mode": "stdin",
    },
}


# ---------------------------------------------------------------------------
# State directory & Machine Identity
# ---------------------------------------------------------------------------

def get_state_dir() -> Path:
    override = os.environ.get("REMOTE_MCP_STATE_DIR") or os.environ.get("RMCP_STATE_DIR")
    if override:
        p = Path(override).expanduser().resolve()
    else:
        p = Path.home() / ".config" / "remote-agent-mcp"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _raw_machine_fingerprint() -> str:
    if not IS_WINDOWS:
        for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            with contextlib.suppress(Exception):
                val = Path(candidate).read_text(encoding="utf-8").strip()
                if val:
                    return f"linux:{val}"
    else:
        with contextlib.suppress(Exception):
            import winreg  # type: ignore[import-not-found]
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "MachineGuid")
                if val:
                    return f"win:{val}"
    return f"fallback:{socket.gethostname()}:{uuid.getnode()}"


def compute_default_node_id() -> str:
    # Include state_dir when overridden so multi-node local tests get distinct IDs.
    seed = _raw_machine_fingerprint()
    if os.environ.get("REMOTE_MCP_STATE_DIR") or os.environ.get("RMCP_STATE_DIR"):
        seed += ":" + str(get_state_dir())
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:10]
    return f"node-{digest}"


def current_user() -> str:
    return (
        os.environ.get("USER")
        or os.environ.get("USERNAME")
        or os.environ.get("LOGNAME")
        or "unknown"
    )


# ---------------------------------------------------------------------------
# Zero-dependency Authenticated Encryption (BLAKE2b-CTR + HMAC-SHA256)
# ---------------------------------------------------------------------------

def _derive_keys(secret: str) -> tuple[bytes, bytes]:
    raw = secret.encode("utf-8")
    enc_key = hashlib.blake2b(raw, key=b"rmcp-v1-enc", digest_size=32).digest()
    mac_key = hashlib.blake2b(raw, key=b"rmcp-v1-mac", digest_size=32).digest()
    return enc_key, mac_key


def _keystream_xor(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    mv = memoryview(data)
    offset = 0
    counter = 0
    while offset < len(data):
        person = struct.pack("<Q", counter) + b"\x00" * 8
        block = hashlib.blake2b(
            nonce, key=enc_key, person=person, digest_size=64
        ).digest()
        take = min(64, len(data) - offset)
        for i in range(take):
            out[offset + i] = mv[offset + i] ^ block[i]
        offset += take
        counter += 1
    return bytes(out)


def encrypt_obj(obj: dict, secret: str) -> dict:
    plaintext = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    enc_key, mac_key = _derive_keys(secret)
    nonce = secrets.token_bytes(16)
    ts = int(time.time())
    ct = _keystream_xor(plaintext, enc_key, nonce)
    ts_bytes = struct.pack("<q", ts)
    mac = hmac.new(mac_key, nonce + ts_bytes + ct, hashlib.sha256).hexdigest()
    return {
        "alg": "b2b-hmac-v1",
        "ts": ts,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "mac": mac,
    }


def decrypt_obj(box: dict, secret: str, check_ts: bool = True) -> dict:
    if not isinstance(box, dict) or box.get("alg") != "b2b-hmac-v1":
        raise ValueError("unsupported encrypted box format")
    ts = int(box["ts"])
    if check_ts and abs(int(time.time()) - ts) > CRYPTO_WINDOW_SEC:
        raise ValueError("encrypted packet timestamp outside allowed window")
    nonce = base64.b64decode(box["nonce"])
    ct = base64.b64decode(box["ct"])
    enc_key, mac_key = _derive_keys(secret)
    ts_bytes = struct.pack("<q", ts)
    expected_mac = hmac.new(mac_key, nonce + ts_bytes + ct, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_mac, str(box.get("mac", ""))):
        raise ValueError("HMAC verification failed (bad token or tampered packet)")
    pt = _keystream_xor(ct, enc_key, nonce)
    return json.loads(pt.decode("utf-8"))


# ---------------------------------------------------------------------------
# Router Topology, Caller-Origin Session Isolation & Anti-Storm Deduplication
# ---------------------------------------------------------------------------

_STATE_LOCK = threading.Lock()
_MEM_SEEN: dict[str, float] = {}
_SESSION_OVERRIDE: str = ""


@contextlib.contextmanager
def _cross_process_lock(lock_path: Path):
    """Best-effort OS file lock (fcntl on POSIX, msvcrt on Windows) for shared JSON state."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lf:
        locked = False
        if not IS_WINDOWS:
            with contextlib.suppress(Exception):
                import fcntl

                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                locked = True
        else:
            with contextlib.suppress(Exception):
                import msvcrt

                lf.seek(0)
                if lf.tell() == 0:
                    lf.write(b"0")
                    lf.flush()
                lf.seek(0)
                msvcrt.locking(lf.fileno(), msvcrt.LK_LOCK, 1)
                locked = True
        try:
            yield
        finally:
            if locked:
                if not IS_WINDOWS:
                    with contextlib.suppress(Exception):
                        import fcntl

                        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
                else:
                    with contextlib.suppress(Exception):
                        import msvcrt

                        lf.seek(0)
                        msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)


def _atomic_write_json(target: Path, obj: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, target)


def _router_file() -> Path:
    return get_state_dir() / "router.json"


def _sessions_dir() -> Path:
    return get_state_dir() / "sessions"


def _procs_file() -> Path:
    return get_state_dir() / "procs.json"


def _legacy_hosts_file() -> Path:
    env_cfg = os.environ.get("REMOTE_AGENT_CONFIG")
    if env_cfg:
        return Path(env_cfg).expanduser()
    return get_state_dir() / "hosts.json"


def _seen_file() -> Path:
    return get_state_dir() / "seen_pkts.json"


def _listener_file() -> Path:
    return get_state_dir() / "listener.json"


def _normalize_path_key(p: Path) -> str:
    try:
        s = str(p.resolve())
    except Exception:
        s = os.path.abspath(str(p))
    if IS_WINDOWS and len(s) >= 2 and s[1] == ":":
        s = s[0].upper() + s[1:]
    return s


def _find_project_root(start: Path) -> str:
    """Walk upward from `start` to anchor caller identity at repo root (.rmcp-root/.git/.hg)."""
    cur = Path(_normalize_path_key(start))
    for candidate in (cur, *cur.parents):
        for marker in (".rmcp-root", ".git", ".hg"):
            with contextlib.suppress(Exception):
                if (candidate / marker).exists():
                    return _normalize_path_key(candidate)
    return _normalize_path_key(cur)


def _detect_caller_actor() -> tuple[str, bool]:
    """Return `(actor_tag, is_explicit_session)`. Isolates co-located agents automatically."""
    explicit = (_SESSION_OVERRIDE or os.environ.get("RMCP_SESSION") or "").strip()
    if explicit:
        return f"session:{explicit}", True
    if not os.environ.get("RMCP_IGNORE_AGENT_ENV"):
        for env_key, prefix in (
            ("ANTIGRAVITY_CONVERSATION_ID", "agy"),
            ("CODEX_THREAD_ID", "codex"),
            ("CLAUDE_SESSION_ID", "claude"),
        ):
            val = (os.environ.get(env_key) or "").strip()
            if val:
                return f"{prefix}:{val[:12]}", False
    return "", False


def detect_caller_origin(node_id: str = "", alias: str = "") -> dict:
    """Capture caller provenance `(node_id, host, root_dir, cwd, actor)` & deterministic `caller_key`."""
    nid = node_id or compute_default_node_id()
    host = alias or os.environ.get("REMOTE_MCP_NODE_ALIAS") or socket.gethostname()
    try:
        raw_cwd_p = Path.cwd()
    except Exception:
        raw_cwd_p = Path.home()
    raw_cwd = _normalize_path_key(raw_cwd_p)
    root_dir = _find_project_root(raw_cwd_p)
    actor, is_explicit = _detect_caller_actor()
    if is_explicit:
        caller_key = f"{nid}@{actor}"
    elif actor:
        caller_key = f"{nid}:{root_dir}@{actor}"
    else:
        caller_key = f"{nid}:{root_dir}"
    return {
        "caller_key": caller_key,
        "node_id": nid,
        "host": host,
        "root_dir": root_dir,
        "cwd": raw_cwd,
        "actor": actor,
        "user": current_user(),
    }


def _format_origin_label(origin: dict | None) -> str:
    if not isinstance(origin, dict) or not origin:
        return ""
    host = origin.get("host") or origin.get("node_id") or "unknown"
    folder = origin.get("root_dir") or origin.get("cwd") or ""
    actor = origin.get("actor") or ""
    base = f"{host}:{folder}" if folder else str(host)
    return f"{base}@{actor}" if actor else base


def _session_file_for_key(caller_key: str) -> Path:
    digest = hashlib.sha256(caller_key.encode("utf-8")).hexdigest()[:16]
    return _sessions_dir() / f"{digest}.json"


_RUNTIME_RELAY_POLICY: dict | None = None


def _parse_port_list(raw: str | list | tuple | None, default: tuple[int, ...] = DEFAULT_RELAY_PORTS) -> list[int]:
    if not raw:
        return list(default)
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    ports: list[int] = []
    for it in items:
        s = str(it).strip()
        if not s:
            continue
        p = int(s)
        if not (1 <= p <= 65535):
            raise ValueError(f"invalid port: {p}")
        if p not in ports:
            ports.append(p)
    return ports or list(default)


def normalize_relay_policy(raw: dict | None) -> dict:
    if not isinstance(raw, dict):
        return {"mode": "off", "cidrs": [], "ports": list(DEFAULT_RELAY_PORTS)}
    mode = str(raw.get("mode") or "off").lower().strip()
    if mode not in ("off", "peers", "cidr"):
        mode = "off"
    cidrs: list[str] = []
    for c in raw.get("cidrs") or []:
        with contextlib.suppress(Exception):
            cidrs.append(str(ipaddress.ip_network(str(c).strip(), strict=False)))
    ports = _parse_port_list(raw.get("ports"), DEFAULT_RELAY_PORTS)
    return {"mode": mode, "cidrs": cidrs, "ports": ports}


def parse_relay_spec(spec: str, ports_raw: str | list | None = None, base: dict | None = None) -> dict:
    cur = normalize_relay_policy(base)
    ports = _parse_port_list(ports_raw, tuple(cur["ports"])) if ports_raw else cur["ports"]
    s = (spec or "").strip()
    low = s.lower()
    if not s or low in ("off", "none", "false", "0", "disable", "disabled"):
        return {"mode": "off", "cidrs": [], "ports": ports}
    if low in ("peers", "1", "tier1", "registered"):
        return {"mode": "peers", "cidrs": [], "ports": ports}
    if low in ("private", "lan", "2", "tier2"):
        return {"mode": "cidr", "cidrs": list(PRIVATE_RELAY_CIDRS), "ports": ports}
    nets: list[str] = []
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        net = ipaddress.ip_network(part, strict=False)
        nets.append(str(net))
    if not nets:
        raise ValueError(f"invalid relay spec '{spec}' (expected off | peers | private | <CIDR,...>)")
    return {"mode": "cidr", "cidrs": nets, "ports": ports}


def get_effective_relay_policy(topo: dict | None = None) -> dict:
    if _RUNTIME_RELAY_POLICY is not None:
        return normalize_relay_policy(_RUNTIME_RELAY_POLICY)
    t = topo if topo is not None else load_topology_state()
    return normalize_relay_policy(t.get("relay_policy"))


def _validate_stranger_dst_url(dst_url: str, policy: dict) -> str:
    """Validate Tier-2 stranger relay `dst_url` against SSRF blocklist, allowed CIDRs, and allowed ports."""
    parsed = urllib.parse.urlsplit(dst_url.strip())
    if parsed.scheme not in ("http", "https"):
        raise PermissionError(f"disallowed dst_url scheme '{parsed.scheme}'")
    host = parsed.hostname
    if not host:
        raise PermissionError("missing hostname in dst_url")
    port = parsed.port or (443 if parsed.scheme == "https" else 7777)
    allowed_ports = policy.get("ports") or list(DEFAULT_RELAY_PORTS)
    if port not in allowed_ports:
        raise PermissionError(f"port {port} not in relay allowed ports {allowed_ports}")
    networks = [ipaddress.ip_network(c, strict=False) for c in (policy.get("cidrs") or [])]
    if not networks:
        raise PermissionError("no allowed CIDRs configured on relay")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise PermissionError(f"cannot resolve dst_url host '{host}': {exc}") from exc
    if not infos:
        raise PermissionError(f"no address records for '{host}'")

    allow_test_loopback = os.environ.get("RMCP_TEST_ALLOW_LOOPBACK_RELAY") == "1"
    own_ports = set(get_active_listen_ports())

    for info in infos:
        addr_str = info[4][0].split("%", 1)[0]
        ip = ipaddress.ip_address(addr_str)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise PermissionError(f"relay SSRF protection blocked non-routable address {ip}")
        if ip.is_loopback:
            if not allow_test_loopback or not any(net.is_loopback for net in networks):
                raise PermissionError(f"relay SSRF protection blocked loopback address {ip}")
            if port in own_ports:
                raise PermissionError(f"relay SSRF protection blocked relay's own listener port {port}")
        if not any(ip in net for net in networks):
            raise PermissionError(f"destination IP {ip} outside relay allowed CIDRs {policy.get('cidrs')}")

    host_fmt = f"[{host}]" if ":" in host else host
    return f"{parsed.scheme}://{host_fmt}:{port}"


def load_topology_state() -> dict:
    """Load machine-wide shared Mesh Topology (`node_id`, `alias`, `peers`, `routes`, `relay_policy`)."""
    rf = _router_file()
    topo: dict = {}
    if rf.exists():
        with contextlib.suppress(Exception):
            topo = json.loads(rf.read_text(encoding="utf-8"))
    if not isinstance(topo, dict):
        topo = {}

    topo.setdefault("node_id", compute_default_node_id())
    topo.setdefault("alias", os.environ.get("REMOTE_MCP_NODE_ALIAS") or socket.gethostname())
    topo.setdefault("default_active", topo.get("active", ""))
    topo.setdefault("peers", {})
    topo.setdefault("routes", {})
    topo["shells"] = normalize_custom_shells(topo.get("shells"))
    topo["relay_policy"] = normalize_relay_policy(topo.get("relay_policy"))
    legacy_cwds: dict[str, str] = dict(topo.get("cwds") or {})

    # Auto-import HTTP hosts from legacy hosts.json (non-destructively)
    # Note: Skip aliases that are already registered as multi-hop routes (via another node)
    # Also evict any peers that are now registered in routes
    for r_alias in list(topo.get("routes", {}).keys()):
        topo["peers"].pop(r_alias, None)

    hf = _legacy_hosts_file()
    if hf.exists():
        with contextlib.suppress(Exception):
            legacy = json.loads(hf.read_text(encoding="utf-8"))
            for alias, h in (legacy.get("hosts") or {}).items():
                if (
                    alias not in topo["peers"]
                    and alias not in topo.get("routes", {})
                    and isinstance(h, dict)
                    and h.get("url")
                ):
                    topo["peers"][alias] = {
                        "alias": alias,
                        "type": "http",
                        "url": h["url"],
                        "token": h.get("token", ""),
                        "platform": h.get("platform", ""),
                        "cwd": h.get("cwd", ""),
                    }
                if isinstance(h, dict) and h.get("cwd") and alias not in legacy_cwds:
                    legacy_cwds[alias] = h["cwd"]
            if not topo["default_active"] and legacy.get("active"):
                topo["default_active"] = legacy["active"]

    for alias, p in (topo.get("peers") or {}).items():
        if isinstance(p, dict) and p.get("cwd") and alias not in legacy_cwds:
            legacy_cwds[alias] = p["cwd"]
    topo["_default_cwds"] = legacy_cwds
    return topo


def save_topology_state(state: dict) -> None:
    """Atomically save ONLY shared topology fields to `router.json` under cross-process lock."""
    with _cross_process_lock(get_state_dir() / "router.lock"):
        rf = _router_file()
        existing: dict = {}
        if rf.exists():
            with contextlib.suppress(Exception):
                raw = json.loads(rf.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    existing = raw
        out = {
            "node_id": state.get("node_id") or existing.get("node_id") or compute_default_node_id(),
            "alias": state.get("alias") or existing.get("alias") or socket.gethostname(),
            "default_active": (
                state["default_active"]
                if "default_active" in state
                else existing.get("default_active", existing.get("active", ""))
            ),
            "peers": state.get("peers") if "peers" in state else existing.get("peers", {}),
            "routes": state.get("routes") if "routes" in state else existing.get("routes", {}),
            "relay_policy": normalize_relay_policy(
                state["relay_policy"] if "relay_policy" in state else existing.get("relay_policy")
            ),
        }
        raw_shells = state["shells"] if "shells" in state else existing.get("shells")
        norm_shells = normalize_custom_shells(raw_shells)
        if norm_shells:
            out["shells"] = norm_shells
        _atomic_write_json(rf, out)


def load_caller_session(topo: dict | None = None) -> dict:
    t = topo or load_topology_state()
    origin = detect_caller_origin(node_id=t["node_id"], alias=t["alias"])
    sf = _session_file_for_key(origin["caller_key"])
    sess: dict = {}
    if sf.exists():
        with contextlib.suppress(Exception):
            raw = json.loads(sf.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                sess = raw
    return {
        "caller_key": origin["caller_key"],
        "caller": _format_origin_label(origin),
        "origin": origin,
        "active": sess.get("active", ""),
        "cwds": dict(sess.get("cwds") or {}),
        "updated_at": sess.get("updated_at", 0),
    }


def update_caller_session(
    *,
    active: str | None = None,
    cwd_updates: dict[str, str] | None = None,
) -> dict:
    """Atomically update ONLY this caller's `sessions/<hash>.json` without touching other callers."""
    topo = load_topology_state()
    origin = detect_caller_origin(node_id=topo["node_id"], alias=topo["alias"])
    sf = _session_file_for_key(origin["caller_key"])
    with _STATE_LOCK, _cross_process_lock(sf.with_suffix(".lock")):
        cur: dict = {}
        if sf.exists():
            with contextlib.suppress(Exception):
                raw = json.loads(sf.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    cur = raw
        cwds = dict(cur.get("cwds") or {})
        if cwd_updates:
            for k, v in cwd_updates.items():
                if k and v:
                    cwds[k] = v
        new_active = cur.get("active", "") if active is None else active
        doc = {
            "caller_key": origin["caller_key"],
            "caller": _format_origin_label(origin),
            "origin": origin,
            "active": new_active,
            "cwds": cwds,
            "updated_at": int(time.time()),
        }
        _atomic_write_json(sf, doc)
        return doc


def list_caller_sessions(current_key: str = "") -> list[dict]:
    sdir = _sessions_dir()
    if not sdir.exists():
        return []
    items: list[dict] = []
    for p in sdir.glob("*.json"):
        with contextlib.suppress(Exception):
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("caller_key"):
                items.append(
                    {
                        "caller_key": raw["caller_key"],
                        "caller": raw.get("caller") or _format_origin_label(raw.get("origin")),
                        "active": raw.get("active") or "",
                        "cwds": raw.get("cwds") or {},
                        "updated_at": raw.get("updated_at", 0),
                        "current": raw["caller_key"] == current_key,
                        "file": p.name,
                    }
                )
    items.sort(key=lambda x: (not x.get("current", False), -int(x.get("updated_at") or 0)))
    return items


def clear_caller_sessions(only_key: str = "") -> int:
    sdir = _sessions_dir()
    if not sdir.exists():
        return 0
    removed = 0
    for p in list(sdir.glob("*.json")):
        with contextlib.suppress(Exception):
            if only_key:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(raw, dict) or raw.get("caller_key") != only_key:
                    continue
            p.unlink(missing_ok=True)
            p.with_suffix(".lock").unlink(missing_ok=True)
            removed += 1
    return removed


def load_router_state() -> dict:
    """Return merged view: shared topology (`peers`/`routes`) + isolated caller session (`active`/`cwds`)."""
    topo = load_topology_state()
    sess = load_caller_session(topo)
    merged_cwds = dict(topo.get("_default_cwds") or {})
    merged_cwds.update(sess.get("cwds") or {})
    effective_active = sess.get("active") or topo.get("default_active") or ""
    return {
        "node_id": topo["node_id"],
        "alias": topo["alias"],
        "default_active": topo.get("default_active", ""),
        "peers": topo["peers"],
        "routes": topo["routes"],
        "shells": topo.get("shells") or {},
        "relay_policy": topo.get("relay_policy", normalize_relay_policy(None)),
        "active": effective_active,
        "cwds": merged_cwds,
        "caller_key": sess["caller_key"],
        "caller": sess["caller"],
        "origin": sess["origin"],
    }


def save_router_state(state: dict) -> None:
    """Backward-compatible helper saving shared topology fields to `router.json`."""
    save_topology_state(state)


def mark_packet_seen(pkt_id: str) -> bool:
    """Return True if pkt_id was ALREADY seen (loop/duplicate), False if new."""
    if not pkt_id:
        return False
    now = time.time()
    cutoff = now - 180.0
    with _STATE_LOCK:
        # 1. Check in-memory table
        if pkt_id in _MEM_SEEN and _MEM_SEEN[pkt_id] > cutoff:
            return True
        # 2. Check persisted table (protects across separate SSH --stdio-hop invocations)
        sf = _seen_file()
        disk_seen: dict[str, float] = {}
        if sf.exists():
            with contextlib.suppress(Exception):
                raw = json.loads(sf.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    disk_seen = {k: float(v) for k, v in raw.items() if float(v) > cutoff}
        if pkt_id in disk_seen:
            _MEM_SEEN[pkt_id] = disk_seen[pkt_id]
            return True
        # Record new packet
        _MEM_SEEN[pkt_id] = now
        if len(_MEM_SEEN) > 512:
            for k in [k for k, ts in list(_MEM_SEEN.items()) if ts <= cutoff]:
                _MEM_SEEN.pop(k, None)
        disk_seen[pkt_id] = now
        if len(disk_seen) > 256:
            oldest = sorted(disk_seen.items(), key=lambda kv: kv[1])[-256:]
            disk_seen = dict(oldest)
        with contextlib.suppress(Exception):
            _atomic_write_json(sf, disk_seen)
        return False


# ---------------------------------------------------------------------------
# Background Process Registry (Persisted + Origin-Tagged) & Auto-start
# ---------------------------------------------------------------------------

_PROCS: dict[int, dict] = {}
_PROCS_LOCK = threading.Lock()


def _proc_status(rec: dict) -> str:
    proc: subprocess.Popen = rec["_proc"]
    code = proc.poll()
    return "running" if code is None else f"exited:{code}"


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if IS_WINDOWS:
        try:
            import ctypes

            k32 = ctypes.windll.kernel32
            handle = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong(0)
                if not k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                return int(exit_code.value) == 259  # STILL_ACTIVE
            finally:
                k32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    with contextlib.suppress(Exception):
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = stat_txt.rfind(")")
        if rparen != -1 and stat_txt[rparen + 2 : rparen + 3] == "Z":
            return False
    return True


def _load_persisted_procs() -> dict[str, dict]:
    pf = _procs_file()
    if not pf.exists():
        return {}
    with contextlib.suppress(Exception):
        raw = json.loads(pf.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            return raw
    return {}


def _save_persisted_procs(procs_map: dict[str, dict]) -> None:
    _atomic_write_json(_procs_file(), procs_map)


def _windows_startup_vbs_path() -> Path:
    appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    return (
        Path(appdata)
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup"
        / "remote-mcp-node.vbs"
    )


def manage_autostart(
    mode: str = "status",
    port: int = 7777,
    host: str = "0.0.0.0",
    dial_url: str = "",
    dial_token: str = "",
    dial_alias: str = "",
    hidden: bool = False,
) -> dict:
    """Install, remove, or inspect login/boot auto-start without admin rights."""
    script_path = Path(__file__).resolve()
    log_path = get_state_dir() / "daemon.log"

    if dial_url:
        daemon_args = f'--watchdog --dial "{dial_url}" --token "{dial_token}"'
        if dial_alias:
            daemon_args += f' --alias "{dial_alias}"'
    else:
        daemon_args = f"--watchdog --listen --host {host} --port {port}"

    if IS_WINDOWS:
        vbs = _windows_startup_vbs_path()
        if mode == "status":
            return {
                "installed": vbs.exists(),
                "method": "windows-startup-vbs",
                "path": str(vbs),
                "log": str(log_path),
            }
        if mode == "off":
            existed = vbs.exists()
            with contextlib.suppress(FileNotFoundError):
                vbs.unlink()
            return {"installed": False, "removed": existed, "path": str(vbs)}
        if mode == "on":
            vbs.parent.mkdir(parents=True, exist_ok=True)
            if hidden:
                pyw = Path(sys.executable).with_name("pythonw.exe")
                py_exe = str(pyw if pyw.exists() else Path(sys.executable))
                win_style = 0
            else:
                # Visible minimized console (SW_SHOWMINNOACTIVE=7): stays in taskbar without stealing focus
                py_console = Path(sys.executable).with_name("python.exe")
                py_exe = str(py_console if py_console.exists() else Path(sys.executable))
                win_style = _WINDOWS_SW_SHOWMINNOACTIVE
            raw_cmd = f'"{py_exe}" "{script_path}" {daemon_args}'
            vbs_cmd = raw_cmd.replace('"', '""')
            vbs_body = (
                'Set WshShell = CreateObject("WScript.Shell")\r\n'
                f'WshShell.Run "{vbs_cmd}", {win_style}, False\r\n'
            )
            vbs.write_bytes(vbs_body.encode("utf-8"))
            return {
                "installed": True,
                "method": "windows-startup-vbs",
                "window": "hidden" if hidden else "minimized-no-activate",
                "path": str(vbs),
                "command": raw_cmd,
                "log": str(log_path),
            }
    else:
        marker = "# remote-mcp-autostart"
        py_exe = sys.executable or shutil.which("python3") or "python3"
        cron_cmd = (
            f'@reboot "{py_exe}" "{script_path}" {daemon_args} '
            f'>> "{log_path}" 2>&1 {marker}'
        )
        cur = subprocess.run(
            ["crontab", "-l"], capture_output=True, text=True, check=False
        )
        existing_lines = (
            cur.stdout.splitlines() if cur.returncode == 0 else []
        )
        kept = [ln for ln in existing_lines if marker not in ln]

        if mode == "status":
            active_lines = [ln for ln in existing_lines if marker in ln]
            return {
                "installed": bool(active_lines),
                "method": "posix-crontab",
                "entries": active_lines,
                "log": str(log_path),
            }
        if mode == "off":
            new_body = ("\n".join(kept) + "\n") if kept else ""
            subprocess.run(
                ["crontab", "-"], input=new_body, text=True, check=False
            )
            return {
                "installed": False,
                "removed": len(kept) != len(existing_lines),
                "method": "posix-crontab",
            }
        if mode == "on":
            kept.append(cron_cmd)
            new_body = "\n".join(kept) + "\n"
            res = subprocess.run(
                ["crontab", "-"],
                input=new_body,
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                # Fallback: write ~/.config/autostart desktop file
                autostart_file = get_state_dir() / "autostart.sh"
                autostart_file.write_text(
                    f"#!/bin/sh\nnohup \"{py_exe}\" \"{script_path}\" {daemon_args} >> \"{log_path}\" 2>&1 &\n",
                    encoding="utf-8",
                )
                autostart_file.chmod(0o755)
                return {
                    "installed": True,
                    "method": "script-fallback",
                    "path": str(autostart_file),
                    "note": f"crontab unavailable ({res.stderr.strip()}); wrote launcher script",
                }
            return {
                "installed": True,
                "method": "posix-crontab",
                "entry": cron_cmd,
                "log": str(log_path),
            }

    raise ValueError(f"unknown autostart mode: {mode} (expected on|off|status)")


# ---------------------------------------------------------------------------
# Local Node Action Executor
# ---------------------------------------------------------------------------

def _collect_env_snapshot() -> dict:
    def version_of(name: str, args: list[str]) -> str | None:
        p = shutil.which(name)
        if not p:
            return None
        try:
            out = subprocess.run(
                [p, *args], capture_output=True, text=True, timeout=3, check=False
            )
            blob = (out.stdout or out.stderr or "").strip()
            return blob.splitlines()[0] if blob else None
        except Exception:
            return None

    shells = {
        n: shutil.which(n)
        for n in ("bash", "sh", "zsh", "pwsh", "powershell", "cmd")
        if shutil.which(n)
    }
    tools = {}
    for name, args in (
        ("git", ["--version"]),
        ("python3", ["--version"]),
        ("python", ["--version"]),
        ("node", ["--version"]),
        ("ssh", ["-V"]),
    ):
        v = version_of(name, args)
        if v:
            tools[name] = v

    state = load_router_state()
    return {
        "agent_version": VERSION,
        "code_hash": CODE_HASH,
        "script_path": str(_EFFECTIVE_SCRIPT_PATH),
        "listen_ports": get_active_listen_ports(),
        "relay_policy": get_effective_relay_policy(state),
        "node_id": state["node_id"],
        "alias": state["alias"],
        "platform": sys.platform,
        "is_windows": IS_WINDOWS,
        "os": {
            "system": platform_mod.system(),
            "release": platform_mod.release(),
            "machine": platform_mod.machine(),
        },
        "python": {"version": sys.version.split()[0], "executable": sys.executable},
        "hostname": socket.gethostname(),
        "user": current_user(),
        "home": str(Path.home()),
        "cwd": str(Path.cwd()),
        "shells": shells,
        "tools": tools,
    }


# ---------------------------------------------------------------------------
# Data-Driven Shell Specs & Legacy Remote Compatibility Wrapper
# ---------------------------------------------------------------------------

def validate_shell_spec(spec: object) -> dict:
    if not isinstance(spec, dict):
        raise ValueError("shell spec must be a JSON object")
    raw_argv = spec.get("argv")
    if not isinstance(raw_argv, (list, tuple)) or not raw_argv or not all(isinstance(a, str) for a in raw_argv):
        raise ValueError("shell spec 'argv' must be a non-empty list of strings")
    if not raw_argv[0].strip():
        raise ValueError("shell spec 'argv[0]' must be non-empty")
    mode = str(spec.get("mode") or "").strip().lower()
    if mode not in VALID_SHELL_MODES:
        raise ValueError(f"shell spec 'mode' must be one of {VALID_SHELL_MODES}, got {mode!r}")
    out: dict = {"argv": list(raw_argv), "mode": mode}
    if spec.get("ext") is not None:
        out["ext"] = str(spec["ext"])
    if spec.get("preamble") is not None:
        out["preamble"] = str(spec["preamble"])
    return out


def normalize_custom_shells(raw: object) -> dict[str, dict]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict] = {}
    for name, spec in raw.items():
        key = str(name or "").strip()
        if not key or key.lower() in SHELL_CLEAR_KEYWORDS:
            continue
        with contextlib.suppress(ValueError):
            out[key] = validate_shell_spec(spec)
    return out


def get_all_shells(state: dict | None = None) -> dict[str, dict]:
    merged = {k: dict(v) for k, v in BUILTIN_SHELLS.items()}
    custom = state.get("shells") if isinstance(state, dict) and "shells" in state else load_topology_state().get("shells")
    for k, v in normalize_custom_shells(custom).items():
        merged[k] = v
    return merged


def resolve_shell_name(name: str, all_shells: dict[str, dict]) -> str:
    raw = str(name or "").strip()
    if raw in all_shells:
        return raw
    low = raw.lower()
    if low in all_shells:
        return low
    avail = ", ".join(sorted(all_shells.keys()))
    raise ValueError(f"unknown shell '{raw}' (available: {avail})")


def _find_target_record(target: str, state: dict) -> tuple[str, str, dict] | None:
    peers = state.get("peers") or {}
    if target in peers and isinstance(peers[target], dict):
        return ("peers", target, peers[target])
    for alias, p in peers.items():
        if isinstance(p, dict) and _peer_matches_target(alias, p, target):
            return ("peers", alias, p)
    routes = state.get("routes") or {}
    if target in routes and isinstance(routes[target], dict):
        return ("routes", target, routes[target])
    return None


def _resolve_effective_shell(explicit_shell: str, target: str, state: dict) -> str:
    all_shells = get_all_shells(state)
    if explicit_shell:
        s = explicit_shell.strip()
        if s.lower() in ("default", "none", "native"):
            return ""
        return resolve_shell_name(s, all_shells)
    if _is_local_target(target, state):
        return ""
    rec = _find_target_record(target, state)
    if rec and rec[2].get("default_shell"):
        return resolve_shell_name(str(rec[2]["default_shell"]), all_shells)
    return ""


def _target_supports_exec_shell(target: str, state: dict) -> bool:
    if _is_local_target(target, state):
        return True
    rec = _find_target_record(target, state)
    if rec is None:
        return False
    caps = rec[2].get("capabilities")
    return isinstance(caps, list) and "exec_shell" in caps


def _wrap_command_for_legacy_remote(
    command: str,
    shell_name: str,
    spec: dict,
    target_is_win: bool,
    target: str,
) -> str:
    if shell_name == "cmd" and target_is_win and spec == BUILTIN_SHELLS["cmd"]:
        return command
    if shell_name == "sh" and not target_is_win and spec == BUILTIN_SHELLS["sh"]:
        return command
    mode = spec["mode"]
    argv = list(spec["argv"])
    preamble = spec.get("preamble") or ""
    if mode == "ps_encoded" or (shell_name in ("powershell", "pwsh") and mode == "stdin"):
        encoded = base64.b64encode((preamble + command).encode("utf-16le")).decode("ascii")
        if len(encoded) > PS_ENCODED_MAX_LEN:
            raise ValueError(
                f"shell '{shell_name}' command too long ({len(encoded)} chars > {PS_ENCODED_MAX_LEN} limit) "
                f"for legacy remote '{target}'; upgrade rmcp.py on '{target}' first (e.g. `rmcp :upgrade {target}`)"
            )
        if mode == "ps_encoded":
            cmd_argv = [encoded if a == "{encoded}" else a for a in argv] if "{encoded}" in argv else [*argv, encoded]
        else:
            cmd_argv = [argv[0], "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
        return subprocess.list2cmdline(cmd_argv) if target_is_win else " ".join(shlex.quote(a) for a in cmd_argv)
    if shell_name in ("bash", "sh", "zsh"):
        exe = argv[0]
        full_script = preamble + command
        if not target_is_win:
            return f"{shlex.quote(exe)} -c {shlex.quote(full_script)}"
        b64 = base64.b64encode(full_script.encode("utf-8")).decode("ascii")
        return f'echo {b64}|{subprocess.list2cmdline([exe, "-c", f"base64 -d | {exe} -s"])}'
    if mode == "arg" and not target_is_win:
        payload = preamble + command
        cmd_argv = [payload if a == "{command}" else a for a in argv] if "{command}" in argv else [*argv, payload]
        return " ".join(shlex.quote(a) for a in cmd_argv)
    raise ValueError(
        f"shell '{shell_name}' (mode='{mode}') requires native exec_shell support on remote node '{target}'; "
        f"sync/upgrade rmcp.py on '{target}' first (e.g. `rmcp :upgrade {target}`)"
    )


# BEGIN src/execution.py
"""Own process I/O, cleanup and result classification; shell planning is injected."""
import contextlib
import os
from pathlib import Path
import secrets
import subprocess


class SafeExecError(ValueError):
    """Controlled prepare/launch rejection message guaranteed free of user command content."""


def run_local_exec(
    plan, is_windows,
    command: str,
    cwd: str | None = None,
    timeout: float | None = None,
    shell: str | None = None,
    shell_spec: dict | None = None,
) -> dict:
    workdir = cwd or str(Path.cwd())
    if not Path(workdir).is_dir():
        workdir = str(Path.cwd())

    child_env = os.environ.copy()
    child_env.setdefault("PYTHONIOENCODING", "utf-8")
    child_env.setdefault("PYTHONUTF8", "1")

    # Track directory changes across one-shot commands cleanly without breaking exit codes!
    tag = secrets.token_hex(6)
    pwd_marker = f"__RMCP_PWD_{tag}__"
    tmp_files: list[Path] = []

    stage = "prepare"
    actual_shell = shell or ("cmd" if is_windows else "sh")
    try:
        popen_cmd, use_shell, stdin_bytes, strip_marker_nl = plan(
            command=command,
            shell=shell,
            shell_spec=shell_spec,
            tag=tag,
            pwd_marker=pwd_marker,
            tmp_files=tmp_files,
        )
        stage = "launch"
        popen_kwargs: dict = {
            "shell": use_shell,
            "cwd": workdir,
            "env": child_env,
            "stdin": subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }
        if is_windows:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        proc = subprocess.Popen(popen_cmd, **popen_kwargs)
        stage = "wait"
        try:
            raw_out, raw_err = proc.communicate(input=stdin_bytes, timeout=timeout)
            code = proc.returncode
            timed_out = False
        except subprocess.TimeoutExpired:
            proc.kill()
            raw_out, raw_err = proc.communicate()
            code = 124
            timed_out = True
        missing = any(not tf.exists() for tf in tmp_files)
    except SafeExecError as e:
        return {"stdout": "", "stderr": str(e) + "\n", "exit_code": -1,
                "cwd": workdir, "stage": stage, "actual_shell": actual_shell,
                "process_state": "unknown" if stage == "wait" else "not_started"}
    except Exception as e:
        return {"stdout": "", "stderr": type(e).__name__ + "\n", "exit_code": -1,
                "cwd": workdir, "stage": stage, "actual_shell": actual_shell,
                "process_state": "unknown" if stage == "wait" else "not_started"}
    finally:
        for tf in tmp_files:
            with contextlib.suppress(Exception):
                tf.unlink()

    stdout_text = raw_out.decode("utf-8", errors="replace")
    stderr_text = raw_err.decode("utf-8", errors="replace")

    new_cwd = workdir
    clean_lines = []
    for line in stdout_text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith(pwd_marker + ":"):
            candidate = stripped[len(pwd_marker) + 1 :].strip()
            if candidate:
                new_cwd = candidate
        else:
            clean_lines.append(line)

    cleaned_out = "".join(clean_lines)
    # Remove the extra trailing newline injected before pwd_marker when present (LF or CRLF)
    if strip_marker_nl and not stdout_text.startswith(pwd_marker + ":"):
        idx = stdout_text.rfind(f"\r\n{pwd_marker}:")
        sep_len = 2
        if idx == -1:
            idx = stdout_text.rfind(f"\n{pwd_marker}:")
            sep_len = 1
        if idx != -1:
            line_end = stdout_text.find("\n", idx + sep_len)
            tail = "" if line_end == -1 else stdout_text[line_end + 1 :]
            cleaned_out = stdout_text[:idx] + tail

    return {
        "stdout": cleaned_out,
        "stderr": stderr_text,
        "exit_code": code,
        "cwd": new_cwd,
        "stage": "timeout" if timed_out else "script_missing" if missing and code else "command",
        "actual_shell": actual_shell,
        "process_state": "direct_child_stopped" if timed_out else "exited",
        "timed_out": timed_out,
    }

# END src/execution.py


def _ensure_win_utf8_console() -> bool:
    """Try switching attached Windows console CP to UTF-8 (65001).

    Returns True when no chcp fallback is needed (already 65001 or no console attached).
    """
    if not IS_WINDOWS:
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        cur_out = int(k32.GetConsoleOutputCP())
        if cur_out == 0:
            # No attached console (e.g. detached daemon); chcp would fail and clobber ERRORLEVEL.
            return True
        if cur_out != 65001:
            k32.SetConsoleCP(65001)
            k32.SetConsoleOutputCP(65001)
            cur_out = int(k32.GetConsoleOutputCP())
        return cur_out == 65001
    except Exception:
        return True


def _cmd_has_trailing_unescaped_caret(cmd_str: str) -> bool:
    n = 0
    for ch in reversed(cmd_str):
        if ch == "^":
            n += 1
        else:
            break
    return (n % 2) == 1


def _cmd_can_group(cmd_str: str) -> bool:
    """Return True when wrapping cmd_str in (...) is syntactically safe in cmd.exe."""
    in_quote = False
    depth = 0
    at_cmd_start = True
    i = 0
    n = len(cmd_str)
    while i < n:
        ch = cmd_str[i]
        if in_quote:
            if ch == '"':
                in_quote = False
            i += 1
            continue
        if ch == "^":
            i += 2
            at_cmd_start = False
            continue
        if ch == '"':
            in_quote = True
            at_cmd_start = False
            i += 1
            continue
        if ch in " \t":
            i += 1
            continue
        if at_cmd_start:
            if cmd_str[i : i + 2] == "::":
                return False
            if cmd_str[i : i + 3].lower() == "rem" and (i + 3 == n or cmd_str[i + 3] in " \t&|<>()"):
                return False
            if ch == "@":
                i += 1
                continue
        if ch == "(":
            depth += 1
            at_cmd_start = True
            i += 1
            continue
        if ch == ")":
            depth -= 1
            if depth < 0:
                return False
            at_cmd_start = False
            i += 1
            continue
        if ch in "&|":
            at_cmd_start = True
            i += 1
            continue
        at_cmd_start = False
        i += 1
    return (not in_quote) and depth == 0


def _build_win_cmd_cmdline(command: str, pwd_marker: str, need_chcp: bool = False) -> str:
    """Build a file-less Windows `cmd.exe /d /s /c` raw command line."""
    if "\x00" in command:
        raise SafeExecError("cmd command contains NUL byte; rejected before launch")
    stripped = command.strip("\r\n")
    if "\n" in stripped or "\r" in stripped:
        raise SafeExecError(
            "cmd does not support multi-line scripts without temporary batch files; "
            "retry with --shell powershell, --shell pwsh, or --shell bash (or chain single-line commands with && / &)"
        )
    if _cmd_has_trailing_unescaped_caret(stripped):
        raise SafeExecError(
            "cmd command cannot end with an unescaped '^' caret; "
            "retry with --shell powershell or --shell pwsh"
        )
    prefix = "chcp 65001>nul&" if need_chcp else ""
    if not stripped.strip():
        raw = f'cmd.exe /d /s /c "{prefix}echo(&echo {pwd_marker}:%CD%"'
    else:
        body = f"({stripped})" if _cmd_can_group(stripped) else stripped
        raw = (
            f'cmd.exe /d /s /c "{prefix}{body}'
            f'&call set __RMCP_EC=^%ERRORLEVEL^%'
            f'&echo('
            f'&call echo {pwd_marker}:^%CD^%'
            f'&call exit /b ^%__RMCP_EC^%"'
        )
    if len(raw) > CMD_MAX_CMDLINE_LEN:
        raise SafeExecError(
            f"cmd command too long ({len(raw)} chars > {CMD_MAX_CMDLINE_LEN} limit) without temporary batch files; "
            "retry with --shell powershell, --shell pwsh, or --shell bash"
        )
    return raw


def _build_shell_exec_plan(
    command: str,
    shell: str | None,
    shell_spec: dict | None,
    tag: str,
    pwd_marker: str,
    tmp_files: list[Path],
) -> tuple[str | list[str], bool, bytes | None, bool]:
    """Return `(popen_cmd, use_shell, stdin_bytes, strip_marker_newline)` for `_run_local_exec`."""
    import tempfile as _tempfile

    shell_name = (shell or "").strip()
    custom_shells = normalize_custom_shells(load_topology_state().get("shells"))
    is_native_win = IS_WINDOWS and not shell_spec and (not shell_name or (shell_name.lower() == "cmd" and "cmd" not in custom_shells))
    is_native_posix = (not IS_WINDOWS) and not shell_spec and (not shell_name or (shell_name.lower() == "sh" and "sh" not in custom_shells))

    if is_native_win:
        utf8_ready = _ensure_win_utf8_console()
        raw_cmdline = _build_win_cmd_cmdline(command, pwd_marker, need_chcp=not utf8_ready)
        return (raw_cmdline, False, None, True)

    if is_native_posix:
        script = (
            f"{command}\n"
            "__rmcp_ec=$?\n"
            f'printf "\\n{pwd_marker}:%s\\n" "$PWD"\n'
            "exit $__rmcp_ec"
        )
        return (script, True, None, True)

    low = shell_name.lower()
    if shell_name in custom_shells:
        spec = custom_shells[shell_name]
        is_custom = True
    elif low in custom_shells:
        spec = custom_shells[low]
        is_custom = True
    elif shell_spec is not None:
        spec = validate_shell_spec(shell_spec)
        is_custom = True
    elif low in BUILTIN_SHELLS:
        spec = BUILTIN_SHELLS[low]
        is_custom = False
    else:
        avail = ", ".join(sorted({*BUILTIN_SHELLS.keys(), *custom_shells.keys()}))
        raise SafeExecError(f"unknown shell '{shell_name}' (available: {avail})")

    argv = list(spec["argv"])
    mode = spec["mode"]
    preamble = spec.get("preamble") or ""
    payload = preamble + command
    strip_marker_nl = False

    if not is_custom and low in ("bash", "sh", "zsh") and mode == "stdin":
        payload = (
            f"{payload}\n"
            "__rmcp_ec=$?\n"
            f'printf "\\n{pwd_marker}:%s\\n" "$PWD"\n'
            "exit $__rmcp_ec\n"
        )
        strip_marker_nl = True
    elif not is_custom and low in ("powershell", "pwsh") and mode in ("stdin", "ps_encoded"):
        payload = (
            f"{preamble}"
            "$global:LASTEXITCODE = $null\n"
            f"{command}\n"
            "$__rmcp_ok = $?\n"
            "$__rmcp_ec = if ($null -ne $global:LASTEXITCODE) { [int]$global:LASTEXITCODE } elseif ($__rmcp_ok) { 0 } else { 1 }\n"
            f'[Console]::WriteLine("`n{pwd_marker}:$((Get-Location).Path)")\n'
            "exit $__rmcp_ec\n"
        )
        strip_marker_nl = True

    if mode == "stdin":
        return (argv, False, payload.encode("utf-8"), strip_marker_nl)
    if mode == "arg":
        cmd_argv = [payload if a == "{command}" else a for a in argv] if "{command}" in argv else [*argv, payload]
        return (cmd_argv, False, None, strip_marker_nl)
    if mode == "file":
        ext = spec.get("ext") or ".txt"
        tf = Path(_tempfile.gettempdir()) / f"rmcp_s_{os.getpid()}_{tag}{ext}"
        tmp_files.append(tf)
        enc = "utf-8-sig" if ext.lower() == ".ps1" else "utf-8"
        tf.write_bytes(payload.encode(enc))
        cmd_argv = [str(tf) if a == "{file}" else a for a in argv] if "{file}" in argv else [*argv, str(tf)]
        return (cmd_argv, False, None, strip_marker_nl)
    # mode == "ps_encoded"
    encoded = base64.b64encode(payload.encode("utf-16le")).decode("ascii")
    if len(encoded) > PS_ENCODED_MAX_LEN:
        raise SafeExecError(
            f"ps_encoded command too long ({len(encoded)} chars > {PS_ENCODED_MAX_LEN} limit) without temporary .ps1 files; "
            "use built-in --shell powershell or --shell pwsh (UTF-8 stdin)"
        )
    cmd_argv = [encoded if a == "{encoded}" else a for a in argv] if "{encoded}" in argv else [*argv, encoded]
    return (cmd_argv, False, None, strip_marker_nl)


def _run_local_exec(
    command: str,
    cwd: str | None = None,
    timeout: float | None = None,
    shell: str | None = None,
    shell_spec: dict | None = None,
) -> dict:
    return run_local_exec(_build_shell_exec_plan, IS_WINDOWS, command, cwd, timeout, shell, shell_spec)


def _resolve_remote_path(raw_path: str, cwd: str | None = None) -> Path:
    p = Path(raw_path).expanduser()
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    return p


# ---------------------------------------------------------------------------
# RMCP v2.0.0 Service Mesh: ServiceRegistry, GossipRouter, HTTP/WS Proxy & Actor
# ---------------------------------------------------------------------------

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_SERVICE_REGISTRY_LOCK = threading.Lock()
_WS_TUNNELS_LOCK = threading.Lock()
_WS_TUNNELS: dict[str, dict] = {}


def get_services_file() -> Path:
    override = os.environ.get("RMCP_SERVICES_FILE")
    if override:
        p = Path(override).expanduser().resolve()
    else:
        p = Path.home() / ".rmcp" / "services.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


class ServiceRegistry:
    """Manages local L7 service declarations persisted in ~/.rmcp/services.json."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or get_services_file()

    def load(self) -> dict:
        with _SERVICE_REGISTRY_LOCK:
            if self.path.exists():
                with contextlib.suppress(Exception):
                    doc = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(doc, dict) and isinstance(doc.get("services"), list):
                        return doc
            topo = load_topology_state()
            return {
                "node_id": topo.get("node_id", ""),
                "alias": topo.get("alias", ""),
                "role": "robot",
                "services": [],
            }

    def save(self, doc: dict) -> None:
        with _SERVICE_REGISTRY_LOCK:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            part = self.path.with_suffix(f".part.{os.getpid()}.{threading.get_ident()}")
            part.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(part, self.path)

    def register_service(
        self,
        name: str,
        protocol: str,
        local_endpoint: str,
        health_path: str = "",
        tags: list[str] | None = None,
    ) -> dict:
        doc = self.load()
        services = [s for s in doc.get("services", []) if s.get("name") != name]
        entry: dict = {
            "name": name,
            "protocol": protocol,
            "local_endpoint": local_endpoint,
            "status": "UNKNOWN",
        }
        if health_path:
            entry["health_path"] = health_path
        if tags:
            entry["tags"] = list(tags)
        services.append(entry)
        doc["services"] = services
        self.save(doc)
        return entry

    def get_service(self, name: str) -> dict | None:
        doc = self.load()
        for svc in doc.get("services", []):
            if svc.get("name") == name:
                return svc
        return None

    def list_services(self) -> list[dict]:
        return list(self.load().get("services", []))

    @staticmethod
    def probe_service(svc: dict, timeout: float = 1.0) -> str:
        endpoint = str(svc.get("local_endpoint") or "")
        host_port = endpoint.split("/", 1)[0]
        if ":" not in host_port:
            return "DOWN"
        host, port_s = host_port.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            return "DOWN"
        health_path = str(svc.get("health_path") or "")
        if health_path and svc.get("protocol") == "http":
            import urllib.request
            url = f"http://{host}:{port}{health_path if health_path.startswith('/') else '/' + health_path}"
            try:
                with urllib.request.urlopen(url, timeout=timeout) as resp:
                    return "UP" if 200 <= resp.status < 400 else "DOWN"
            except Exception:
                return "DOWN"
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return "UP"
        except OSError:
            return "DOWN"

    def probe_all(self, timeout: float = 1.0) -> list[dict]:
        doc = self.load()
        for svc in doc.get("services", []):
            svc["status"] = self.probe_service(svc, timeout=timeout)
        self.save(doc)
        return list(doc.get("services", []))

    def services_digest(self) -> str:
        svcs = sorted(
            (str(s.get("name", "")), str(s.get("protocol", "")), str(s.get("status", "")))
            for s in self.list_services()
        )
        raw = json.dumps(svcs, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:12]


class GossipRouter:
    """Thread-safe active gossip routing table converging on (hop_count, rtt_ms)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq_no = 0
        self._hop_to_master = 0
        self._routes: dict[str, dict] = {}

    def set_hop_to_master(self, hop: int) -> None:
        with self._lock:
            self._hop_to_master = int(hop)

    def build_announcement(
        self,
        node_id: str,
        alias: str,
        link_metrics: dict | None = None,
        registry: ServiceRegistry | None = None,
    ) -> dict:
        reg = registry or ServiceRegistry()
        with self._lock:
            self._seq_no += 1
            return {
                "node_id": node_id,
                "alias": alias,
                "seq_no": self._seq_no,
                "hop_to_master": self._hop_to_master,
                "services_digest": reg.services_digest(),
                "services": [s.get("name") for s in reg.list_services()],
                "link_metrics": link_metrics or {"rssi_dbm": -50, "rtt_ms": 1.0},
                "routes": {k: dict(v) for k, v in self._routes.items()},
            }

    def ingest_gossip(self, self_node_id: str, peer_id: str, announcement: dict, rtt_ms: float = 1.0) -> int:
        updated = 0
        now = time.time()
        with self._lock:
            # Direct neighbor route
            cand_direct = {
                "next_hop_peer": peer_id,
                "hop_count": 1,
                "rtt_ms": float(rtt_ms),
                "seq_no": int(announcement.get("seq_no") or 0),
                "hop_to_master": int(announcement.get("hop_to_master") or 255),
                "services_digest": str(announcement.get("services_digest") or ""),
                "services": list(announcement.get("services") or []),
                "link_metrics": dict(announcement.get("link_metrics") or {}),
                "updated_at": now,
            }
            if peer_id != self_node_id and self._is_better_route(peer_id, cand_direct):
                self._routes[peer_id] = cand_direct
                updated += 1

            # Transitive routes advertised by neighbor
            for dst_id, r in (announcement.get("routes") or {}).items():
                if dst_id == self_node_id or dst_id == peer_id:
                    continue
                cand = {
                    "next_hop_peer": peer_id,
                    "hop_count": int(r.get("hop_count") or 1) + 1,
                    "rtt_ms": float(rtt_ms) + float(r.get("rtt_ms") or 0.0),
                    "seq_no": int(r.get("seq_no") or 0),
                    "hop_to_master": int(r.get("hop_to_master") or 255),
                    "services_digest": str(r.get("services_digest") or ""),
                    "services": list(r.get("services") or []),
                    "updated_at": now,
                }
                if self._is_better_route(dst_id, cand):
                    self._routes[dst_id] = cand
                    updated += 1
        return updated

    def _is_better_route(self, dst_id: str, cand: dict) -> bool:
        cur = self._routes.get(dst_id)
        if cur is None:
            return True
        if cur.get("next_hop_peer") == cand.get("next_hop_peer"):
            return True
        c_key = (cand["hop_count"], cand["rtt_ms"])
        cur_key = (cur["hop_count"], cur["rtt_ms"])
        return c_key < cur_key

    def resolve_next_hop(self, dst_id: str) -> str | None:
        with self._lock:
            entry = self._routes.get(dst_id)
            return str(entry["next_hop_peer"]) if entry else None

    def snapshot_routes(self) -> dict[str, dict]:
        with self._lock:
            return {k: dict(v) for k, v in self._routes.items()}


_GOSSIP_ROUTER = GossipRouter()


def compute_ws_accept(sec_websocket_key: str) -> str:
    """RFC 6455 Sec-WebSocket-Accept computation using pure stdlib."""
    raw = (sec_websocket_key.strip() + _WS_GUID).encode("ascii")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")


def ws_encode_frame(payload: bytes, opcode: int = 1, masked: bool = False) -> bytes:
    """Encode an RFC 6455 WebSocket frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if not masked:
        return bytes(header) + payload
    mask_key = os.urandom(4)
    header.extend(mask_key)
    masked_payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked_payload


def ws_read_frame(sock: socket.socket) -> tuple[int, bytes] | None:
    """Read a single RFC 6455 WebSocket frame from a blocking socket."""
    def _recv_exact(n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    hdr = _recv_exact(2)
    if hdr is None:
        return None
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    is_masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        ext = _recv_exact(2)
        if ext is None:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_exact(8)
        if ext is None:
            return None
        length = struct.unpack("!Q", ext)[0]
    mask_key = _recv_exact(4) if is_masked else b""
    if is_masked and mask_key is None:
        return None
    payload = _recv_exact(length) if length > 0 else b""
    if payload is None:
        return None
    if is_masked and mask_key:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def _parse_service_endpoint(endpoint: str) -> tuple[str, int, str]:
    if "/" in endpoint:
        host_port, base_path = endpoint.split("/", 1)
        base_path = "/" + base_path.lstrip("/")
    else:
        host_port, base_path = endpoint, ""
    if ":" not in host_port:
        raise ValueError(f"invalid local_endpoint: {endpoint}")
    host, port_s = host_port.rsplit(":", 1)
    return host, int(port_s), base_path


def _local_http_proxy(params: dict) -> dict:
    import http.client
    svc_name = str(params.get("service_name") or "")
    svc = ServiceRegistry().get_service(svc_name)
    if not svc:
        return {
            "status": 404,
            "headers": {"Content-Type": "application/json"},
            "body_b64": base64.b64encode(
                json.dumps({"error": f"service not found: {svc_name}"}).encode("utf-8")
            ).decode("ascii"),
        }
    host, port, base_path = _parse_service_endpoint(str(svc["local_endpoint"]))
    req_path = str(params.get("path") or "/")
    if not req_path.startswith("/"):
        req_path = "/" + req_path
    full_path = f"{base_path.rstrip('/')}{req_path}" if base_path else req_path
    method = str(params.get("method") or "GET").upper()
    headers = dict(params.get("headers") or {})
    body = base64.b64decode(params["body_b64"]) if params.get("body_b64") else None

    conn = http.client.HTTPConnection(host, port, timeout=float(params.get("timeout") or 30.0))
    try:
        conn.request(method, full_path, body=body, headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k: v for k, v in resp.getheaders() if k.lower() not in ("transfer-encoding", "connection")}
        return {
            "status": resp.status,
            "headers": resp_headers,
            "body_b64": base64.b64encode(resp_body).decode("ascii"),
        }
    finally:
        conn.close()


def _local_actor_post(params: dict, require_reply: bool) -> dict:
    import http.client
    svc_name = str(params.get("service_name") or "actor-mailbox")
    svc = ServiceRegistry().get_service(svc_name)
    if not svc:
        raise ValueError(f"service not found: {svc_name}")
    host, port, base_path = _parse_service_endpoint(str(svc["local_endpoint"]))
    target_path = base_path or "/"
    payload_obj = dict(params.get("payload") or {})
    if require_reply and "correlation_id" not in payload_obj:
        payload_obj["correlation_id"] = str(uuid.uuid4())
    body = json.dumps(payload_obj).encode("utf-8")
    conn = http.client.HTTPConnection(host, port, timeout=float(params.get("timeout") or 15.0))
    try:
        conn.request("POST", target_path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
        if not require_reply:
            return {"ok": 200 <= resp.status < 300, "status": resp.status, "accepted": True}
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return {"ok": 200 <= resp.status < 300, "status": resp.status, "reply": parsed}
    finally:
        conn.close()


def _local_ws_open(params: dict) -> dict:
    svc_name = str(params.get("service_name") or "")
    svc = ServiceRegistry().get_service(svc_name)
    if not svc:
        raise ValueError(f"service not found: {svc_name}")
    host, port, base_path = _parse_service_endpoint(str(svc["local_endpoint"]))
    ws_path = str(params.get("path") or base_path or "/")
    tunnel_id = str(params.get("tunnel_id") or uuid.uuid4())

    sock = socket.create_connection((host, port), timeout=10.0)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {ws_path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode("ascii")
    sock.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise ConnectionError("upstream closed during ws handshake")
        buf += chunk
    if b"101" not in buf.split(b"\r\n", 1)[0]:
        sock.close()
        raise ConnectionError(f"upstream rejected ws upgrade: {buf.decode('utf-8', errors='replace')}")

    entry = {
        "sock": sock,
        "inbox": [],
        "lock": threading.Lock(),
        "closed": False,
    }
    with _WS_TUNNELS_LOCK:
        _WS_TUNNELS[tunnel_id] = entry

    def _reader() -> None:
        try:
            sock.settimeout(None)
            while not entry["closed"]:
                frame = ws_read_frame(sock)
                if frame is None:
                    break
                opcode, payload = frame
                if opcode == 8:
                    break
                with entry["lock"]:
                    entry["inbox"].append({
                        "opcode": opcode,
                        "payload_b64": base64.b64encode(payload).decode("ascii"),
                    })
        except Exception:
            pass
        finally:
            entry["closed"] = True

    threading.Thread(target=_reader, daemon=True).start()
    return {"ok": True, "tunnel_id": tunnel_id}


def _local_ws_frame(params: dict) -> dict:
    tunnel_id = str(params.get("tunnel_id") or "")
    with _WS_TUNNELS_LOCK:
        entry = _WS_TUNNELS.get(tunnel_id)
    if not entry:
        raise KeyError(f"unknown ws tunnel: {tunnel_id}")
    if params.get("payload_b64"):
        opcode = int(params.get("opcode") or 1)
        payload = base64.b64decode(params["payload_b64"])
        entry["sock"].sendall(ws_encode_frame(payload, opcode=opcode, masked=True))
    with entry["lock"]:
        frames = list(entry["inbox"])
        entry["inbox"].clear()
    return {"ok": True, "tunnel_id": tunnel_id, "frames": frames, "closed": entry["closed"]}


def _local_ws_close(params: dict) -> dict:
    tunnel_id = str(params.get("tunnel_id") or "")
    with _WS_TUNNELS_LOCK:
        entry = _WS_TUNNELS.pop(tunnel_id, None)
    if entry:
        entry["closed"] = True
        with contextlib.suppress(Exception):
            entry["sock"].close()
    return {"ok": True, "tunnel_id": tunnel_id}


class MeshGatewayHandler(BaseHTTPRequestHandler):
    """Local L7 Mesh Gateway serving /mesh/<target_node>/<service_name>/<rest_path>."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _parse_mesh_path(self) -> tuple[str, str, str] | None:
        raw_path = self.path.split("?", 1)[0]
        query = ("?" + self.path.split("?", 1)[1]) if "?" in self.path else ""
        if not raw_path.startswith("/mesh/"):
            return None
        parts = raw_path[len("/mesh/"):].split("/", 2)
        if len(parts) < 2 or not parts[0] or not parts[1]:
            return None
        target_node = parts[0]
        service_name = parts[1]
        rest = ("/" + parts[2]) if len(parts) == 3 else "/"
        return target_node, service_name, rest + query

    def _handle_http_proxy(self, method: str) -> None:
        parsed = self._parse_mesh_path()
        if not parsed:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        target_node, service_name, rest_path = parsed

        # WebSocket Upgrade on GET
        if method == "GET" and self.headers.get("Upgrade", "").lower() == "websocket":
            self._handle_ws_tunnel(target_node, service_name, rest_path)
            return

        content_len = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(content_len) if content_len > 0 else b""
        fwd_headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("host", "content-length", "connection", "transfer-encoding")
        }
        env = {
            "dst": target_node,
            "action": "http_proxy",
            "params": {
                "service_name": service_name,
                "method": method,
                "path": rest_path,
                "headers": fwd_headers,
                "body_b64": base64.b64encode(body).decode("ascii") if body else "",
            },
            "_local_origin": True,
        }
        resp_env = route_envelope(env)
        if not resp_env.get("ok"):
            err_bytes = json.dumps({"error": resp_env.get("error", "mesh_route_failed")}).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err_bytes)))
            self.end_headers()
            self.wfile.write(err_bytes)
            return

        res = resp_env.get("result") or {}
        status = int(res.get("status") or 200)
        resp_body = base64.b64decode(res.get("body_b64") or "")
        self.send_response(status)
        for hk, hv in (res.get("headers") or {}).items():
            if hk.lower() != "content-length":
                self.send_header(hk, hv)
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        if resp_body:
            self.wfile.write(resp_body)

    def _handle_ws_tunnel(self, target_node: str, service_name: str, rest_path: str) -> None:
        ws_key = self.headers.get("Sec-WebSocket-Key", "")
        accept_val = compute_ws_accept(ws_key)
        tunnel_id = str(uuid.uuid4())
        open_env = route_envelope({
            "dst": target_node,
            "action": "ws_open",
            "params": {"service_name": service_name, "path": rest_path, "tunnel_id": tunnel_id},
            "_local_origin": True,
        })
        if not open_env.get("ok"):
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept_val)
        self.end_headers()

        stop_evt = threading.Event()

        # Both polling and sending drain the upstream inbox. Serialize the
        # exchange through delivery so a later batch cannot overtake it.
        exchange_lock = threading.Lock()

        def exchange(**params) -> bool:
            with exchange_lock:
                if stop_evt.is_set():
                    return False
                res = route_envelope({
                    "dst": target_node,
                    "action": "ws_frame",
                    "params": {"tunnel_id": tunnel_id, **params},
                    "_local_origin": True,
                })
                if not res.get("ok"):
                    return False
                result = res.get("result") or {}
                for frame in result.get("frames") or []:
                    raw = base64.b64decode(frame["payload_b64"])
                    self.connection.sendall(ws_encode_frame(raw, opcode=int(frame["opcode"]), masked=False))
                return not result.get("closed")

        def _poll_downstream() -> None:
            while exchange() and not stop_evt.wait(0.05):
                pass

        t = threading.Thread(target=_poll_downstream, daemon=True)
        t.start()
        try:
            while not stop_evt.is_set():
                frame = ws_read_frame(self.connection)
                if frame is None or frame[0] == 8:
                    break
                opcode, payload = frame
                if not exchange(opcode=opcode, payload_b64=base64.b64encode(payload).decode("ascii")):
                    break
        except Exception:
            pass
        finally:
            stop_evt.set()
            with contextlib.suppress(Exception):
                route_envelope({
                    "dst": target_node,
                    "action": "ws_close",
                    "params": {"tunnel_id": tunnel_id},
                    "_local_origin": True,
                })

    def do_GET(self) -> None:  # noqa: N802
        self._handle_http_proxy("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle_http_proxy("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_http_proxy("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle_http_proxy("DELETE")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_http_proxy("PATCH")


def start_mesh_gateway(port: int = 17777, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), MeshGatewayHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _popen_detached(cmd_or_argv, **kwargs) -> subprocess.Popen:
    """Spawn a detached child process; on Windows try CREATE_BREAKAWAY_FROM_JOB with OSError fallback."""
    if IS_WINDOWS:
        base_flags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        # WHY: Windows OpenSSH places session children in a Job Object that terminates them on SSH
        # disconnect; CREATE_BREAKAWAY_FROM_JOB lets :spawn and detached daemons survive logout,
        # falling back on OSError (WinError 5) when a parent Job forbids breakaway.
        try:
            return subprocess.Popen(
                cmd_or_argv,
                creationflags=base_flags | breakaway_flag,
                **kwargs,
            )
        except OSError:
            return subprocess.Popen(
                cmd_or_argv,
                creationflags=base_flags,
                **kwargs,
            )
    return subprocess.Popen(cmd_or_argv, start_new_session=True, **kwargs)


def _daemon_audit_log(event: str) -> None:
    if not _DAEMON_AUDIT_ENABLED or sys.stderr is None:
        return
    ts = time.strftime("%H:%M:%S")
    with contextlib.suppress(Exception):
        sys.stderr.write(f"[rmcp {ts}] {event}\n")
        sys.stderr.flush()


def _should_watchdog_restart(rc: int) -> bool:
    """Whitelist crash-only restarts: manual stops / taskkill / SIGKILL never auto-revive."""
    if rc == CRASH_RESTART_EXIT_CODE:
        return True
    if not IS_WINDOWS and rc in _CRASH_SIGNALS_POSIX:
        return True
    return False


def _install_manual_shutdown_handlers(on_trigger):
    """Capture explicit manual close signals/events (Ctrl+C, window X, SIGTERM, etc.)."""
    fired = threading.Event()
    cleanup_fns: list = []

    def _trigger(reason: str) -> None:
        if not fired.is_set():
            fired.set()
            with contextlib.suppress(Exception):
                on_trigger(reason)

    if IS_WINDOWS:
        try:
            import ctypes

            handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)
            ctrl_names = {
                0: "CTRL_C_EVENT",
                1: "CTRL_BREAK_EVENT",
                2: "CTRL_CLOSE_EVENT",
                5: "CTRL_LOGOFF_EVENT",
                6: "CTRL_SHUTDOWN_EVENT",
            }

            def _win_ctrl_handler(ctrl_type: int) -> bool:
                name = ctrl_names.get(int(ctrl_type), f"CTRL_{ctrl_type}")
                _trigger(name)
                return True

            cb = handler_type(_win_ctrl_handler)
            if ctypes.windll.kernel32.SetConsoleCtrlHandler(cb, True):
                cleanup_fns.append(
                    lambda: ctypes.windll.kernel32.SetConsoleCtrlHandler(cb, False)
                )
        except Exception:
            pass
    else:
        for sig_name in ("SIGINT", "SIGTERM", "SIGHUP"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                prev = signal.getsignal(sig)

                def _posix_handler(_signum, _frame, _name=sig_name):
                    _trigger(_name)

                signal.signal(sig, _posix_handler)
                cleanup_fns.append(lambda _s=sig, _p=prev: signal.signal(_s, _p))
            except (ValueError, OSError):
                pass

    def _uninstall() -> None:
        for fn in reversed(cleanup_fns):
            with contextlib.suppress(Exception):
                fn()

    return _uninstall


def execute_local_action(action: str, params: dict, origin: dict | None = None) -> dict:
    """Execute a router envelope action on THIS machine."""
    state = load_topology_state()
    caller_label = _format_origin_label(origin)

    if action == "ping":
        rpol = get_effective_relay_policy(state)
        out = {
            "ok": True,
            "version": VERSION,
            "code_hash": CODE_HASH,
            "node_id": state["node_id"],
            "alias": state["alias"],
            "hostname": socket.gethostname(),
            "pid": os.getpid(),
            "cwd": str(Path.cwd()),
            "script_path": str(_EFFECTIVE_SCRIPT_PATH),
            "python": sys.executable,
            "listen_ports": get_active_listen_ports(),
            "listen_host": _LISTENER_HOST,
            "relay_mode": rpol["mode"],
            "user": current_user(),
            "platform": sys.platform,
            "is_windows": IS_WINDOWS,
            "capabilities": list(CAPABILITIES),
        }
        if caller_label:
            out["caller"] = caller_label
        return out

    if action == "env":
        return _collect_env_snapshot()

    if action == "exec":
        cmd_preview = str(params.get("command", "")).replace("\r", " ").replace("\n", " ")
        if len(cmd_preview) > 160:
            cmd_preview = cmd_preview[:157] + "..."
        t0 = time.monotonic()
        res = _run_local_exec(
            command=str(params.get("command", "")),
            cwd=params.get("cwd"),
            timeout=params.get("timeout"),
            shell=params.get("shell"),
            shell_spec=params.get("shell_spec"),
        )
        ms = int((time.monotonic() - t0) * 1000)
        _daemon_audit_log(
            f"exec caller={caller_label or 'local'} exit={res.get('exit_code')} ({ms}ms): {cmd_preview}"
        )
        return res

    if action == "cd":
        base = Path(params.get("cwd") or Path.cwd())
        target = Path(params.get("path") or str(Path.home())).expanduser()
        resolved = (target if target.is_absolute() else (base / target)).resolve()
        if not resolved.exists() or not resolved.is_dir():
            raise ValueError(f"directory not found: {resolved}")
        return {"cwd": str(resolved)}

    if action == "read":
        p = _resolve_remote_path(params["path"], params.get("cwd"))
        if not p.exists():
            raise FileNotFoundError(f"not found: {p}")
        size = p.stat().st_size
        if size > SMALL_FILE_LIMIT:
            raise ValueError(f"file is {size} bytes (> 8 MiB); use :download")
        data = p.read_bytes()
        return {"path": str(p), "size": size, "data_b64": base64.b64encode(data).decode("ascii")}

    if action == "write":
        p = _resolve_remote_path(params["path"], params.get("cwd"))
        data = base64.b64decode(params.get("data_b64", ""))
        p.parent.mkdir(parents=True, exist_ok=True)
        part = p.with_suffix(p.suffix + f".part.{os.getpid()}.{threading.get_ident()}")
        part.write_bytes(data)
        os.replace(part, p)
        return {"ok": True, "path": str(p), "bytes": len(data)}

    if action == "edit":
        p = _resolve_remote_path(params["path"], params.get("cwd"))
        old_text = params["old_text"]
        new_text = params["new_text"]
        if not p.is_file():
            raise FileNotFoundError(f"not found: {p}")
        text = p.read_bytes().decode("utf-8", errors="replace")
        count = text.count(old_text)
        if count == 0:
            raise ValueError(f"old_text not found in {p}")
        if count > 1:
            raise ValueError(f"old_text matched {count} times in {p} — must be unique")
        updated = text.replace(old_text, new_text, 1).encode("utf-8")
        part = p.with_suffix(p.suffix + f".part.{os.getpid()}.{threading.get_ident()}")
        part.write_bytes(updated)
        os.replace(part, p)
        return {"ok": True, "path": str(p), "bytes": len(updated)}

    if action == "upload_chunk":
        p = _resolve_remote_path(params["path"], params.get("cwd"))
        upload_tag = str(params.get("upload_id") or "").strip()
        if not upload_tag and caller_label:
            upload_tag = hashlib.sha256(caller_label.encode("utf-8")).hexdigest()[:10]
        part_suffix = f".rmcp_part.{upload_tag}" if upload_tag else ".rmcp_part"
        part = p.with_suffix(p.suffix + part_suffix)
        offset = int(params.get("offset", 0))
        chunk = base64.b64decode(params.get("data_b64", ""))
        finalize = bool(params.get("finalize", False))
        expected_sha = params.get("sha256")

        p.parent.mkdir(parents=True, exist_ok=True)
        mode = "wb" if offset == 0 else "r+b"
        if offset > 0 and not part.exists():
            raise ValueError(f"missing {part_suffix} for offset {offset}")
        with part.open(mode) as f:
            f.seek(offset)
            f.write(chunk)

        if finalize:
            h = hashlib.sha256()
            total = 0
            with part.open("rb") as f:
                for blk in iter(lambda: f.read(STREAM_CHUNK), b""):
                    h.update(blk)
                    total += len(blk)
            got_sha = h.hexdigest()
            if expected_sha and got_sha != expected_sha.lower():
                with contextlib.suppress(Exception):
                    part.unlink()
                raise ValueError(f"sha256 mismatch: got {got_sha}, expected {expected_sha}")
            os.replace(part, p)
            return {"ok": True, "path": str(p), "bytes": total, "sha256": got_sha, "finalized": True}
        return {"ok": True, "offset": offset + len(chunk), "finalized": False}

    if action == "download_chunk":
        p = _resolve_remote_path(params["path"], params.get("cwd"))
        if not p.is_file():
            raise FileNotFoundError(f"not found: {p}")
        offset = int(params.get("offset", 0))
        length = int(params.get("length", STREAM_CHUNK))
        st = p.stat()
        size = st.st_size
        with p.open("rb") as f:
            f.seek(offset)
            chunk = f.read(length)
        eof = (offset + len(chunk)) >= size
        res: dict = {
            "data_b64": base64.b64encode(chunk).decode("ascii"),
            "offset": offset,
            "bytes": len(chunk),
            "total_size": size,
            "mtime": st.st_mtime,
            "eof": eof,
        }
        if eof:
            h = hashlib.sha256()
            with p.open("rb") as f:
                for blk in iter(lambda: f.read(STREAM_CHUNK), b""):
                    h.update(blk)
            res["sha256"] = h.hexdigest()
        return res

    if action == "spawn":
        cmd = params.get("command")
        argv = params.get("argv")
        cwd = params.get("cwd") or str(Path.cwd())
        stdout_path = str(_resolve_remote_path(params["stdout"], cwd)) if params.get("stdout") else None
        stderr_path = str(_resolve_remote_path(params["stderr"], cwd)) if params.get("stderr") else None
        use_shell = bool(params.get("shell", True))
        if stdout_path:
            Path(stdout_path).parent.mkdir(parents=True, exist_ok=True)
        if stderr_path:
            Path(stderr_path).parent.mkdir(parents=True, exist_ok=True)
        out_f = open(stdout_path, "ab", buffering=0) if stdout_path else None  # noqa: SIM115
        err_f = (
            open(stderr_path, "ab", buffering=0)  # noqa: SIM115
            if stderr_path
            else out_f
        )
        kwargs: dict = {
            "cwd": cwd,
            "stdout": out_f or subprocess.DEVNULL,
            "stderr": err_f or subprocess.DEVNULL,
            "stdin": subprocess.DEVNULL,
            "shell": use_shell,
        }
        spawn_target = cmd if use_shell else argv
        if IS_WINDOWS and use_shell and isinstance(spawn_target, str) and spawn_target.lstrip().startswith('"'):
            # WHY: `cmd.exe /c` strips the first and last `"` whenever a command starts with `"`
            # and has >2 quotes (e.g. `"C:/Program Files/python.exe" -c "a b"` from list2cmdline).
            # Wrapping once ensures cmd.exe strips only the outer wrapper quotes.
            spawn_target = f'"{spawn_target.lstrip()}"'
        try:
            proc = _popen_detached(spawn_target, **kwargs)
        except Exception:
            if err_f is not None and err_f is not out_f:
                with contextlib.suppress(Exception):
                    err_f.close()
            if out_f is not None:
                with contextlib.suppress(Exception):
                    out_f.close()
            raise
        info: dict = {
            "pid": proc.pid,
            "command": cmd if use_shell else argv,
            "cwd": cwd,
            "stdout": stdout_path,
            "stderr": stderr_path,
            "started_at": time.time(),
            "caller": caller_label,
        }
        if isinstance(origin, dict) and origin:
            info["origin"] = origin
        with _PROCS_LOCK, _cross_process_lock(_procs_file().with_suffix(".lock")):
            _PROCS[proc.pid] = {**info, "_proc": proc, "_out": out_f, "_err": err_f}
            disk_procs = _load_persisted_procs()
            disk_procs[str(proc.pid)] = info
            _save_persisted_procs(disk_procs)
        return info

    if action == "list":
        with _PROCS_LOCK, _cross_process_lock(_procs_file().with_suffix(".lock")):
            disk_procs = _load_persisted_procs()
            items = []
            done_mem: list[int] = []
            dirty_disk = False
            seen_pids: set[int] = set()

            for pid, rec in _PROCS.items():
                seen_pids.add(pid)
                st = _proc_status(rec)
                entry = {
                    "pid": pid,
                    "command": rec["command"],
                    "cwd": rec["cwd"],
                    "stdout": rec["stdout"],
                    "status": st,
                    "caller": rec.get("caller", ""),
                }
                if rec.get("origin"):
                    entry["origin"] = rec["origin"]
                items.append(entry)
                if st != "running":
                    done_mem.append(pid)
                    if disk_procs.pop(str(pid), None) is not None:
                        dirty_disk = True

            for pid_s, drec in list(disk_procs.items()):
                try:
                    pid = int(pid_s)
                except ValueError:
                    disk_procs.pop(pid_s, None)
                    dirty_disk = True
                    continue
                if pid in seen_pids:
                    continue
                alive = _is_pid_running(pid)
                st = "running" if alive else "exited"
                entry = {
                    "pid": pid,
                    "command": drec.get("command"),
                    "cwd": drec.get("cwd"),
                    "stdout": drec.get("stdout"),
                    "status": st,
                    "caller": drec.get("caller", ""),
                }
                if drec.get("origin"):
                    entry["origin"] = drec["origin"]
                items.append(entry)
                if not alive:
                    disk_procs.pop(pid_s, None)
                    dirty_disk = True

            for pid in done_mem:
                rec = _PROCS.pop(pid, None)
                if rec:
                    for f in {rec.get("_out"), rec.get("_err")}:
                        if f and not f.closed:
                            with contextlib.suppress(Exception):
                                f.close()
            if dirty_disk:
                _save_persisted_procs(disk_procs)
        return {"processes": items}

    if action == "kill":
        pid = int(params["pid"])
        sig_name = str(params.get("signal", "TERM")).upper()
        with _PROCS_LOCK, _cross_process_lock(_procs_file().with_suffix(".lock")):
            rec = _PROCS.get(pid)
            disk_procs = _load_persisted_procs()
            drec = disk_procs.get(str(pid))
            if not rec and not drec:
                raise ValueError(f"pid {pid} not tracked by this node")
            if rec is not None:
                proc = rec["_proc"]
                if proc.poll() is None:
                    if IS_WINDOWS:
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(pid)],
                            capture_output=True,
                            timeout=10,
                            check=False,
                        )
                        with contextlib.suppress(Exception):
                            proc.kill()
                    else:
                        sig = signal.SIGKILL if sig_name == "KILL" else signal.SIGTERM
                        with contextlib.suppress(Exception):
                            os.killpg(pid, sig)
                        with contextlib.suppress(Exception):
                            proc.send_signal(sig)
                    with contextlib.suppress(Exception):
                        proc.wait(timeout=3)
            elif _is_pid_running(pid):
                if IS_WINDOWS:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        capture_output=True,
                        timeout=10,
                        check=False,
                    )
                else:
                    sig = signal.SIGKILL if sig_name == "KILL" else signal.SIGTERM
                    with contextlib.suppress(Exception):
                        os.killpg(pid, sig)
                    with contextlib.suppress(Exception):
                        os.kill(pid, sig)
            if disk_procs.pop(str(pid), None) is not None:
                _save_persisted_procs(disk_procs)
        return {"pid": pid, "action": "signal-sent", "signal": sig_name}

    if action == "autostart":
        return manage_autostart(
            mode=params.get("mode", "status"),
            port=int(params.get("port", 7777)),
            host=params.get("host", "0.0.0.0"),
            dial_url=params.get("dial_url", ""),
            dial_token=params.get("dial_token", ""),
            dial_alias=params.get("dial_alias", ""),
            hidden=bool(params.get("hidden", False)),
        )

    if action == "peer_add":
        # Connect and register a downstream peer directly FROM this node!
        return connect_peer_local(
            alias=params["alias"],
            endpoint=params.get("endpoint", ""),
            token=params.get("token", ""),
            bootstrap=bool(params.get("bootstrap", False)),
            remote_path=params.get("remote_path", ""),
            ssh_port=params.get("ssh_port"),
            relay=params.get("relay", ""),
            candidate_ports=params.get("candidate_ports"),
        )

    if action == "peer_remove":
        alias = str(params["alias"])
        with _STATE_LOCK:
            st = load_topology_state()
            removed = st["peers"].pop(alias, None)
            st["routes"] = {
                k: v for k, v in st["routes"].items() if k != alias and v.get("next_hop") != alias
            }
            if st.get("default_active") == alias:
                st["default_active"] = next(iter(st["peers"].keys()), "")
            save_topology_state(st)
        return {"ok": True, "alias": alias, "removed": removed is not None}

    if action == "peers_list":
        st = load_topology_state()
        return {
            "node_id": st["node_id"],
            "alias": st["alias"],
            "version": VERSION,
            "code_hash": CODE_HASH,
            "relay_policy": get_effective_relay_policy(st),
            "peers": {
                k: {pk: pv for pk, pv in v.items() if pk != "token"}
                for k, v in st["peers"].items()
            },
            "routes": st["routes"],
            "reverse_peers": list_reverse_peers(),
        }

    if action == "relay_config":
        return _handle_local_relay_config(params)

    if action == "pick_free_port":
        host = str(params.get("host") or _LISTENER_HOST or "0.0.0.0")
        cands = _parse_port_list(params.get("candidates"), DEFAULT_CANDIDATE_PORTS)
        active = set(get_active_listen_ports())
        for p in cands:
            if p not in active and _can_bind_exclusive(host, p):
                return {"ok": True, "port": p, "host": host}
        raise RuntimeError(f"no free candidate port in {cands} on {host}")

    if action == "upgrade_prepare_reclaim":
        return _handle_upgrade_prepare_reclaim(params)

    if action == "upgrade_finalize":
        return _handle_upgrade_finalize(params)

    if action == "shutdown":
        delay = max(0.05, min(30.0, float(params.get("delay", 1.0))))
        close_all = bool(params.get("close_listeners", True))

        def _do_shutdown() -> None:
            time.sleep(delay)
            if close_all:
                for lp in get_active_listen_ports():
                    with contextlib.suppress(Exception):
                        _close_listener_port(lp)
            os._exit(0)

        threading.Thread(target=_do_shutdown, daemon=True).start()
        return {"ok": True, "pid": os.getpid(), "exit_in_seconds": delay}

    if action == "gossip_exchange":
        peer_id = str(params.get("from_node_id") or "")
        ann = params.get("announcement") or {}
        rtt_ms = float(params.get("rtt_ms") or 1.0)
        if peer_id and isinstance(ann, dict):
            _GOSSIP_ROUTER.ingest_gossip(state["node_id"], peer_id, ann, rtt_ms=rtt_ms)
        return _GOSSIP_ROUTER.build_announcement(state["node_id"], state["alias"])

    if action == "http_proxy":
        return _local_http_proxy(params)

    if action == "actor_tell":
        return _local_actor_post(params, require_reply=False)

    if action == "actor_ask":
        return _local_actor_post(params, require_reply=True)

    if action == "ws_open":
        return _local_ws_open(params)

    if action == "ws_frame":
        return _local_ws_frame(params)

    if action == "ws_close":
        return _local_ws_close(params)

    raise ValueError(f"unknown action: {action}")


# ---------------------------------------------------------------------------
# Reverse-Tunnel Hub State (for NAT / Inbound-Blocked Nodes)
# ---------------------------------------------------------------------------

class _ReversePeerSession:
    def __init__(self, alias: str, node_id: str, info: dict):
        self.alias = alias
        self.node_id = node_id
        self.info = info
        self.last_seen = time.time()
        self.outbox: queue.Queue[dict] = queue.Queue()


_REV_LOCK = threading.Lock()
_REV_PEERS: dict[str, _ReversePeerSession] = {}  # alias -> session
_REV_WAITERS: dict[str, tuple[threading.Event, dict]] = {}  # req_id -> (event, holder)


def register_reverse_poll(info: dict) -> _ReversePeerSession:
    node_id = str(info.get("node_id") or "")
    alias = str(info.get("alias") or info.get("hostname") or node_id)
    with _REV_LOCK:
        sess = _REV_PEERS.get(alias)
        if sess is None:
            sess = _ReversePeerSession(alias=alias, node_id=node_id, info=info)
            _REV_PEERS[alias] = sess
        else:
            sess.node_id = node_id or sess.node_id
            sess.info = info
            sess.last_seen = time.time()
        return sess


def list_reverse_peers() -> dict[str, dict]:
    now = time.time()
    out = {}
    with _REV_LOCK:
        stale = [k for k, s in _REV_PEERS.items() if now - s.last_seen > 90.0]
        for k in stale:
            _REV_PEERS.pop(k, None)
        for k, s in _REV_PEERS.items():
            out[k] = {
                "alias": s.alias,
                "node_id": s.node_id,
                "type": "reverse",
                "hostname": s.info.get("hostname", ""),
                "platform": s.info.get("platform", ""),
                "cwd": s.info.get("cwd", ""),
                "last_seen_ago_sec": round(now - s.last_seen, 1),
            }
    return out


def _find_reverse_session(target: str) -> _ReversePeerSession | None:
    now = time.time()
    with _REV_LOCK:
        for sess in _REV_PEERS.values():
            if now - sess.last_seen > 90.0:
                continue
            if target in (sess.alias, sess.node_id, sess.info.get("hostname")):
                return sess
    return None


def send_via_reverse(sess: _ReversePeerSession, env: dict, timeout: float = 120.0) -> dict:
    req_id = f"{env.get('pkt_id')}:{secrets.token_hex(4)}"
    ev = threading.Event()
    holder: dict = {}
    with _REV_LOCK:
        _REV_WAITERS[req_id] = (ev, holder)
    try:
        sess.outbox.put({"req_id": req_id, "envelope": env})
        if not ev.wait(timeout=timeout):
            return {"ok": False, "error": f"reverse peer '{sess.alias}' timed out"}
        return holder.get("response") or {"ok": False, "error": "empty reverse reply"}
    finally:
        with _REV_LOCK:
            _REV_WAITERS.pop(req_id, None)


def deliver_reverse_reply(req_id: str, response: dict) -> bool:
    with _REV_LOCK:
        entry = _REV_WAITERS.get(req_id)
        if not entry:
            return False
        ev, holder = entry
        holder["response"] = response
        ev.set()
        return True


# ---------------------------------------------------------------------------
# SSH, Local-Subprocess & HTTP Transports + Self-Bootstrap
# ---------------------------------------------------------------------------

def _parse_ssh_endpoint(endpoint: str, default_port: int | None = None) -> tuple[str, int | None]:
    ep = endpoint.strip()
    if ep.startswith("ssh://"):
        parsed = urllib.parse.urlsplit(ep)
        user_host = parsed.username + "@" + parsed.hostname if parsed.username else (parsed.hostname or "")
        return user_host, parsed.port or default_port
    return ep, default_port


def _ssh_base_cmd(target: str, port: int | None = None) -> list[str]:
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    if port:
        cmd.extend(["-p", str(port)])
    cmd.append(target)
    return cmd


def bootstrap_ssh_target(
    target: str,
    ssh_port: int | None = None,
    remote_path: str = "",
) -> dict:
    """Copy THIS single-file rmcp.py over SSH stdin to the remote host and verify it."""
    my_bytes = _artifact_bytes()
    my_sha = hashlib.sha256(my_bytes).hexdigest()
    b64_src = base64.b64encode(my_bytes).decode("ascii")

    # Probe remote python executable (works on both Windows cmd.exe and POSIX sh)
    probe_py = None
    last_ssh_err = ""
    for candidate in ("python3", "python", "py -3"):
        probe_cmd = _ssh_base_cmd(target, ssh_port) + [
            f'{candidate} -c "import sys; print(\'RMCP_PY:\' + sys.executable)"'
        ]
        try:
            res = subprocess.run(probe_cmd, capture_output=True, text=True, timeout=15, check=False)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"SSH connection timed out reaching '{target}'") from exc
        if res.returncode == 0 and "RMCP_PY:" in res.stdout:
            for ln in res.stdout.splitlines():
                if "RMCP_PY:" in ln:
                    probe_py = ln.split("RMCP_PY:", 1)[1].strip()
                    break
            if probe_py:
                break
        if res.returncode == 255:
            err_detail = (res.stderr or res.stdout).strip()[:240]
            raise RuntimeError(f"SSH unreachable for '{target}': {err_detail or 'exit 255'}")
        last_ssh_err = (res.stderr or res.stdout).strip()[:200]

    if not probe_py:
        raise RuntimeError(
            f"no working Python 3 found on SSH target '{target}'"
            + (f" ({last_ssh_err})" if last_ssh_err else "")
        )

    # Stream rmcp.py bytes via stdin into remote ~/.rmcp/rmcp.py (zero nested double-quotes or backslashes!)
    rpath_b64 = base64.b64encode(remote_path.encode("utf-8")).decode("ascii")
    stdin_payload = f"{rpath_b64}\n{b64_src}\n"
    installer_one_liner = (
        "import base64,hashlib,os,pathlib,sys;"
        "lines=sys.stdin.read().splitlines();"
        "rp=base64.b64decode(lines[0]).decode() if lines and lines[0] else '';"
        "raw=base64.b64decode(''.join(lines[1:]));"
        "dest=pathlib.Path(rp).expanduser() if rp else (pathlib.Path.home()/'.rmcp'/'rmcp.py');"
        "dest.parent.mkdir(parents=True,exist_ok=True);"
        "tmp=dest.with_suffix('.tmp');tmp.write_bytes(raw);os.replace(tmp,dest);"
        "print('RMCP_BOOT:'+hashlib.sha256(raw).hexdigest()+'|'+str(dest))"
    )
    quoted_py = f'"{probe_py}"' if " " in probe_py else probe_py
    install_cmd = _ssh_base_cmd(target, ssh_port) + [
        f'{quoted_py} -c "{installer_one_liner}"'
    ]
    res = subprocess.run(
        install_cmd,
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    if res.returncode != 0 or "RMCP_BOOT:" not in res.stdout:
        raise RuntimeError(
            f"bootstrap failed on '{target}' (rc={res.returncode}): "
            f"{(res.stderr or res.stdout).strip()[:300]}"
        )

    got_sha = ""
    got_path = ""
    for ln in res.stdout.splitlines():
        if "RMCP_BOOT:" in ln:
            tail = ln.split("RMCP_BOOT:", 1)[1].strip()
            got_sha, _, got_path = tail.partition("|")
            break

    if got_sha != my_sha:
        raise RuntimeError("bootstrap sha256 mismatch on remote target")

    return {
        "python": probe_py,
        "remote_path": got_path.replace("\\", "/"),
        "sha256": my_sha,
    }


def _send_framed_stdio(cmd: list[str], env: dict, extra_os_env: dict | None = None, timeout: float = 120.0) -> dict:
    wire = FRAME_REQ_PREFIX + base64.b64encode(
        json.dumps(env, separators=(",", ":")).encode("utf-8")
    ).decode("ascii") + "\n"
    run_env = os.environ.copy()
    if extra_os_env:
        run_env.update(extra_os_env)

    try:
        res = subprocess.run(
            cmd,
            input=wire.encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            env=run_env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "stdio transport timed out"}
    except Exception as e:
        return {"ok": False, "error": f"stdio transport failed: {e}"}

    stdout_txt = res.stdout.decode("utf-8", errors="replace")
    for line in stdout_txt.splitlines():
        idx = line.find(FRAME_RES_PREFIX)
        if idx != -1:
            b64_part = line[idx + len(FRAME_RES_PREFIX) :].strip()
            try:
                return json.loads(base64.b64decode(b64_part).decode("utf-8"))
            except Exception as e:
                return {"ok": False, "error": f"corrupt stdio frame: {e}"}

    stderr_txt = res.stderr.decode("utf-8", errors="replace").strip()
    return {
        "ok": False,
        "error": f"remote stdio hop exited rc={res.returncode}: {(stderr_txt or stdout_txt)[:300]}",
    }


class _StdioSession:
    """Persistent multiplexed `--stdio-loop` pipe for interactive REPL & multi-chunk transfers."""

    def __init__(self, cmd: list[str], extra_os_env: dict | None = None) -> None:
        run_env = os.environ.copy()
        if extra_os_env:
            run_env.update(extra_os_env)
        self.lock = threading.Lock()
        self.requests_ok = 0
        self.closed = False
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=run_env,
        )
        self._res_q: queue.Queue[str | None] = queue.Queue()
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        try:
            while True:
                raw_line = self.proc.stdout.readline()
                if not raw_line:
                    self._res_q.put(None)
                    break
                line = raw_line.decode("utf-8", errors="replace")
                idx = line.find(FRAME_RES_PREFIX)
                if idx != -1:
                    self._res_q.put(line[idx + len(FRAME_RES_PREFIX) :].strip())
        except Exception:
            self._res_q.put(None)

    def is_alive(self) -> bool:
        return not self.closed and self.proc.poll() is None and self.proc.stdin is not None

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        with contextlib.suppress(Exception):
            if self.proc.stdin:
                self.proc.stdin.close()
        with contextlib.suppress(Exception):
            self.proc.wait(timeout=0.5)
        if self.proc.poll() is None:
            with contextlib.suppress(Exception):
                self.proc.kill()
            with contextlib.suppress(Exception):
                self.proc.wait(timeout=0.5)

    def request(self, env: dict, timeout: float = 120.0) -> dict | None:
        with self.lock:
            if not self.is_alive():
                self.close()
                return None
            assert self.proc.stdin is not None
            wire = (
                FRAME_REQ_PREFIX
                + base64.b64encode(json.dumps(env, separators=(",", ":")).encode("utf-8")).decode("ascii")
                + "\n"
            ).encode("utf-8")
            try:
                self.proc.stdin.write(wire)
                self.proc.stdin.flush()
            except BaseException:
                self.close()
                return None

            try:
                b64_part = self._res_q.get(timeout=timeout)
            except queue.Empty:
                self.close()
                return {"ok": False, "error": "stdio transport timed out"}
            except BaseException:
                self.close()
                raise

            if b64_part is None:
                self.close()
                return None
            try:
                parsed = json.loads(base64.b64decode(b64_part).decode("utf-8"))
                self.requests_ok += 1
                return parsed
            except Exception as e:
                self.close()
                return {"ok": False, "error": f"corrupt stdio frame: {e}"}


_STDIO_POOL_LOCK = threading.Lock()
_STDIO_POOL: dict[str, _StdioSession] = {}
_STDIO_LOOP_UNSUPPORTED: set[str] = set()
_PERSISTENT_STDIO_DEPTH = 0


def close_all_stdio_sessions() -> None:
    with _STDIO_POOL_LOCK:
        sessions = list(_STDIO_POOL.values())
        _STDIO_POOL.clear()
    for sess in sessions:
        sess.close()


atexit.register(close_all_stdio_sessions)


@contextlib.contextmanager
def persistent_stdio_context():
    """Keep SSH / stdio-loop peer pipes open across commands within this context."""
    global _PERSISTENT_STDIO_DEPTH
    with _STDIO_POOL_LOCK:
        _PERSISTENT_STDIO_DEPTH += 1
    try:
        yield
    finally:
        should_close = False
        with _STDIO_POOL_LOCK:
            _PERSISTENT_STDIO_DEPTH = max(0, _PERSISTENT_STDIO_DEPTH - 1)
            if _PERSISTENT_STDIO_DEPTH == 0:
                should_close = True
        if should_close:
            close_all_stdio_sessions()


def _send_persistent_or_oneshot_stdio(
    peer_key: str,
    loop_cmd: list[str],
    hop_cmd: list[str],
    env: dict,
    extra_os_env: dict | None = None,
    timeout: float = 120.0,
) -> dict:
    with _STDIO_POOL_LOCK:
        use_pool = _PERSISTENT_STDIO_DEPTH > 0 and peer_key not in _STDIO_LOOP_UNSUPPORTED

    if use_pool:
        for attempt in range(2):
            with _STDIO_POOL_LOCK:
                sess = _STDIO_POOL.get(peer_key)
                if sess is None or not sess.is_alive():
                    if sess is not None:
                        sess.close()
                    try:
                        sess = _StdioSession(loop_cmd, extra_os_env=extra_os_env)
                        _STDIO_POOL[peer_key] = sess
                    except Exception:
                        sess = None
            if sess is None:
                break
            was_warm = sess.requests_ok > 0
            resp = sess.request(env, timeout=timeout)
            if resp is not None:
                return resp
            with _STDIO_POOL_LOCK:
                if _STDIO_POOL.get(peer_key) is sess:
                    _STDIO_POOL.pop(peer_key, None)
            if not was_warm:
                # First request on `--stdio-loop` failed (peer may be older rmcp.py or unreachable)
                with _STDIO_POOL_LOCK:
                    _STDIO_LOOP_UNSUPPORTED.add(peer_key)
                break
            # Warm session dropped mid-flight; loop once to reconnect cleanly
            if attempt == 1:
                break

    return _send_framed_stdio(hop_cmd, env, extra_os_env=extra_os_env, timeout=timeout)


def send_via_ssh(peer: dict, env: dict, timeout: float = 120.0) -> dict:
    # Support local://state_dir transport for zero-SSH multi-hop router testing
    target = str(peer.get("target", ""))
    if target.startswith("local://"):
        peer_state_dir = target[len("local://") :]
        script = peer.get("remote_path") or str(Path(__file__).resolve())
        extra_env = {
            "REMOTE_MCP_STATE_DIR": peer_state_dir,
            "RMCP_STATE_DIR": peer_state_dir,
            "REMOTE_MCP_NODE_ALIAS": peer.get("alias", ""),
            "RMCP_SESSION": "",
            "ANTIGRAVITY_CONVERSATION_ID": "",
            "CODEX_THREAD_ID": "",
            "CLAUDE_SESSION_ID": "",
        }
        return _send_persistent_or_oneshot_stdio(
            peer_key=f"local:{peer_state_dir}:{script}",
            loop_cmd=[sys.executable, script, "--stdio-loop"],
            hop_cmd=[sys.executable, script, "--stdio-hop"],
            env=env,
            extra_os_env=extra_env,
            timeout=timeout,
        )

    py_exe = peer.get("python") or "python3"
    rpath = (peer.get("remote_path") or "~/.rmcp/rmcp.py").replace("\\", "/")
    quoted_py = f'"{py_exe}"' if " " in py_exe else py_exe
    quoted_rpath = f'"{rpath}"' if (" " in rpath and not rpath.startswith("~")) else rpath
    base_ssh = _ssh_base_cmd(target, peer.get("ssh_port"))
    return _send_persistent_or_oneshot_stdio(
        peer_key=f"ssh:{target}:{peer.get('ssh_port') or 22}:{rpath}",
        loop_cmd=base_ssh + [f"{quoted_py} {quoted_rpath} --stdio-loop"],
        hop_cmd=base_ssh + [f"{quoted_py} {quoted_rpath} --stdio-hop"],
        env=env,
        timeout=timeout,
    )


def _http_request_json(
    url: str,
    method: str,
    token: str,
    payload: dict | None = None,
    timeout: float = 120.0,
) -> tuple[int, dict | str]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        with contextlib.suppress(Exception):
            return e.code, json.loads(raw)
        return e.code, raw
    except Exception as e:
        return 0, str(e)


def _legacy_http_exec_ndjson(base_url: str, token: str, params: dict, timeout: float = 120.0) -> dict:
    body_dict: dict = {"command": params.get("command", "")}
    if params.get("cwd"):
        body_dict["cwd"] = params["cwd"]
    if params.get("timeout") is not None:
        body_dict["timeout"] = params["timeout"]
    if params.get("shell"):
        body_dict["shell"] = params["shell"]
    if params.get("shell_spec"):
        body_dict["shell_spec"] = params["shell_spec"]

    data = json.dumps(body_dict).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/exec",
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    out_parts: list[str] = []
    err_parts: list[str] = []
    exit_code = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    frame = json.loads(line)
                except Exception:
                    continue
                if not isinstance(frame, dict):
                    continue
                t = frame.get("t")
                if t == "out":
                    out_parts.append(frame.get("d") or "")
                elif t == "err":
                    err_parts.append(frame.get("d") or "")
                elif t == "exit":
                    exit_code = frame.get("code")
                elif t == "error":
                    return {"ok": False, "error": frame.get("msg", "remote exec error")}
    except Exception as e:
        return {"ok": False, "error": f"legacy /exec failed: {e}"}

    return {
        "ok": True,
        "result": {
            "stdout": "".join(out_parts),
            "stderr": "".join(err_parts),
            "exit_code": exit_code,
            "cwd": params.get("cwd") or "",
        },
    }


def _fallback_legacy_agent_http(peer: dict, env: dict, timeout: float = 120.0) -> dict:
    """Translate router envelope into legacy agent.py v0.4 REST endpoints."""
    base = peer["url"].rstrip("/")
    tok = peer.get("token", "")
    action = env.get("action")
    params = env.get("params") or {}
    via = list(env.get("via") or []) + [peer.get("alias", "http-peer")]

    if action == "ping":
        code, res = _http_request_json(base + "/ping", "GET", tok, timeout=timeout)
        if code == 200 and isinstance(res, dict):
            res.setdefault("node_id", peer.get("alias"))
            return {"ok": True, "node_id": res["node_id"], "via": via, "result": res}
        return {"ok": False, "error": f"/ping {code}: {res}"}

    if action == "env":
        code, res = _http_request_json(base + "/env", "GET", tok, timeout=timeout)
        if code == 200 and isinstance(res, dict):
            return {"ok": True, "node_id": peer.get("alias"), "via": via, "result": res}
        return {"ok": False, "error": f"/env {code}: {res}"}

    if action == "exec":
        r = _legacy_http_exec_ndjson(base, tok, params, timeout=timeout)
        r["via"] = via
        r["node_id"] = peer.get("alias")
        if r.get("ok"):
            r["reached_dst"] = True
        return r

    if action in ("read", "write", "spawn", "kill", "shutdown"):
        code, res = _http_request_json(base + f"/{action}", "POST", tok, params, timeout=timeout)
        reached = code in (200, 400, 404, 500)
        if code == 200 and isinstance(res, dict):
            return {"ok": True, "node_id": peer.get("alias"), "via": via, "result": res, "reached_dst": True}
        return {"ok": False, "error": f"/{action} {code}: {res}", "reached_dst": reached, "via": via}

    if action == "upload_chunk":
        if params.get("offset", 0) == 0 and params.get("finalize"):
            code, res = _http_request_json(
                base + "/write",
                "POST",
                tok,
                {"path": params["path"], "cwd": params.get("cwd"), "data_b64": params["data_b64"]},
                timeout=timeout,
            )
            if code == 200 and isinstance(res, dict):
                res.setdefault("bytes", len(base64.b64decode(params["data_b64"])))
                res.setdefault("sha256", params.get("sha256", ""))
                return {"ok": True, "node_id": peer.get("alias"), "via": via, "result": res}
            return {"ok": False, "error": f"legacy /write {code}: {res}"}

    if action == "list":
        code, res = _http_request_json(base + "/list", "GET", tok, timeout=timeout)
        if code == 200 and isinstance(res, dict):
            return {"ok": True, "node_id": peer.get("alias"), "via": via, "result": res}
        return {"ok": False, "error": f"/list {code}: {res}"}

    if action == "edit":
        c1, r1 = _http_request_json(base + "/read", "POST", tok, {"path": params["path"]}, timeout=timeout)
        if c1 != 200 or not isinstance(r1, dict):
            return {"ok": False, "error": f"/read {c1}: {r1}"}
        txt = base64.b64decode(r1.get("data_b64", "")).decode("utf-8", errors="replace")
        cnt = txt.count(params["old_text"])
        if cnt != 1:
            return {"ok": False, "error": f"old_text matched {cnt} times (expected 1)"}
        new_b64 = base64.b64encode(
            txt.replace(params["old_text"], params["new_text"], 1).encode("utf-8")
        ).decode("ascii")
        c2, r2 = _http_request_json(
            base + "/write", "POST", tok, {"path": params["path"], "data_b64": new_b64}, timeout=timeout
        )
        if c2 == 200 and isinstance(r2, dict):
            return {"ok": True, "node_id": peer.get("alias"), "via": via, "result": r2}
        return {"ok": False, "error": f"/write {c2}: {r2}"}

    return {"ok": False, "error": f"legacy agent does not support '{action}' (upgrade agent to rmcp.py)"}


def _replace_url_port(url: str, new_port: int) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    host = parsed.hostname or ""
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{int(new_port)}"
    return urllib.parse.urlunsplit((parsed.scheme or "http", netloc, parsed.path, parsed.query, parsed.fragment)).rstrip("/")


def _is_conn_refused_or_unreachable(code: int, err_msg: object) -> bool:
    if code != 0:
        return False
    low = str(err_msg).lower()
    return any(
        w in low
        for w in ("refused", "10061", "111", "timed out", "timeout", "unreachable", "reset", "10054", "closed")
    )


def send_via_http(peer: dict, env: dict, timeout: float = 120.0) -> dict:
    raw_base = peer["url"].rstrip("/")
    untrusted_relay = bool(env.get("untrusted_relay"))
    tok = "" if untrusted_relay else peer.get("token", "")
    dst_port = env.get("dst_port")

    wire_env = dict(env)
    wire_env.pop("dst_port", None)
    if tok and "enc" not in wire_env and "e2e" not in wire_env:
        inner: dict = {"action": wire_env.pop("action"), "params": wire_env.pop("params", {})}
        if "origin" in wire_env:
            inner["origin"] = wire_env.pop("origin")
        wire_env["enc"] = encrypt_obj(inner, tok)

    if dst_port:
        bases = [_replace_url_port(raw_base, int(dst_port))]
    else:
        bases = [raw_base]
        cands = peer.get("candidate_ports") or []
        for cp in cands:
            alt = _replace_url_port(raw_base, int(cp))
            if alt not in bases:
                bases.append(alt)

    code = 0
    res: dict | str = ""
    for idx, base in enumerate(bases):
        code, res = _http_request_json(base + "/route", "POST", tok, wire_env, timeout=timeout)
        if code == 0 and idx == 0 and not dst_port and _is_conn_refused_or_unreachable(code, res):
            # Brief 180ms retry on primary port to bridge Blue->Green port reclaim seamlessly
            time.sleep(0.18)
            raw_retry_env = dict(wire_env)
            code, res = _http_request_json(base + "/route", "POST", tok, raw_retry_env, timeout=timeout)
        if code != 0:
            break

    if code == 200 and isinstance(res, dict):
        if tok and "enc" in res:
            try:
                dec = decrypt_obj(res["enc"], tok)
                res = {k: v for k, v in res.items() if k != "enc"}
                res.update(dec)
            except Exception as e:
                return {"ok": False, "error": f"response decryption failed: {e}"}
        return res

    err_msg = res.get("error") if isinstance(res, dict) else str(res)
    if isinstance(res, dict) and res.get("e2e_auth_failed"):
        return {
            "ok": False,
            "reached_dst": True,
            "e2e_auth_failed": True,
            "error": f"HTTP {code} from {peer.get('alias')}: {err_msg}",
        }

    if untrusted_relay:
        return {
            "ok": False,
            "reached_dst": bool(isinstance(res, dict) and res.get("reached_dst")),
            "error": f"HTTP {code} from {peer.get('alias')}: {err_msg}",
        }

    # Automatic fallback for older v0.4 agent.py instances without /route
    # Note: Older Windows agent.py closes connection on 404 without draining POST body,
    # causing TCP RST (WinError 10054 / ConnectionResetError) on the client side.
    dst = env.get("dst")
    is_reset_or_404 = (
        code == 404
        or (code == 0 and any(w in str(err_msg).lower() for w in ("10054", "reset", "closed", "broken pipe")))
    )
    if (
        not dst_port
        and is_reset_or_404
        and dst in ("self", peer.get("alias"), peer.get("node_id"), peer.get("hostname"))
    ):
        return _fallback_legacy_agent_http(peer, env, timeout=timeout)

    return {"ok": False, "error": f"HTTP {code} from {peer.get('alias')}: {err_msg}"}


def send_via_e2e_relay(peer: dict, env: dict, timeout: float = 120.0) -> dict:
    """Zero-knowledge E2E blind relay transport: encrypts inner envelope with target's token ONLY."""
    target_tok = peer.get("token", "")
    if not target_tok:
        return {"ok": False, "error": f"e2e_relay peer '{peer.get('alias')}' requires target --token"}
    relay_spec = str(peer.get("relay") or "").strip()
    if not relay_spec:
        return {"ok": False, "error": f"e2e_relay peer '{peer.get('alias')}' missing --relay"}

    dst_port = env.get("dst_port")
    dst_url = str(peer.get("dst_url") or "").strip()
    if dst_url and dst_port:
        dst_url = _replace_url_port(dst_url, int(dst_port))

    def _make_outer(pkt_id_val: str, url_override: str = "") -> dict:
        inner: dict = {
            "pkt_id": pkt_id_val,
            "action": env.get("action") or "ping",
            "params": env.get("params") or {},
        }
        if "origin" in env:
            inner["origin"] = env["origin"]
        outer: dict = {
            "v": 1,
            "pkt_id": pkt_id_val,
            "ttl": int(env.get("ttl", DEFAULT_TTL)),
            "src": env.get("src", ""),
            "dst": peer.get("remote_dst") or peer.get("alias") or "self",
            "via": list(env.get("via") or []),
            "via_ids": list(env.get("via_ids") or []),
            "action": "_e2e",
            "untrusted_relay": True,
            "e2e": encrypt_obj(inner, target_tok),
        }
        effective_url = url_override or dst_url
        if effective_url:
            outer["dst_url"] = effective_url
        elif dst_port:
            outer["dst_port"] = int(dst_port)
        return outer

    pkt_id = str(env.get("pkt_id") or uuid.uuid4())
    outer_env = _make_outer(pkt_id)

    if relay_spec.startswith(("http://", "https://")):
        relay_base = relay_spec.rstrip("/")
        code, res = _http_request_json(relay_base + "/route", "POST", "", outer_env, timeout=timeout)
        # If target just switched Blue->Green port, retry once after 180ms or try candidate_ports
        if (
            (code == 0 or (isinstance(res, dict) and not res.get("ok") and not res.get("e2e_auth_failed") and "HTTP 0 " in str(res.get("error", ""))))
            and not dst_port
        ):
            time.sleep(0.18)
            outer_retry = _make_outer(str(uuid.uuid4()))
            code, res = _http_request_json(relay_base + "/route", "POST", "", outer_retry, timeout=timeout)
            if (not isinstance(res, dict) or not res.get("ok")) and dst_url and peer.get("candidate_ports"):
                for cp in peer.get("candidate_ports") or []:
                    alt_url = _replace_url_port(dst_url, int(cp))
                    c2, r2 = _http_request_json(
                        relay_base + "/route", "POST", "", _make_outer(str(uuid.uuid4()), alt_url), timeout=timeout
                    )
                    if c2 == 200 and isinstance(r2, dict) and r2.get("ok"):
                        code, res = c2, r2
                        break
        if not isinstance(res, dict):
            return {"ok": False, "error": f"relay {relay_spec} HTTP {code}: {res}"}
    else:
        # Relay is a local mesh peer alias (e.g. SSH or HTTP hop without sharing target token)
        topo = load_topology_state()
        hop_peer = (topo.get("peers") or {}).get(relay_spec)
        if not hop_peer:
            return {"ok": False, "error": f"unknown relay peer '{relay_spec}'"}
        res = _send_to_peer(relay_spec, hop_peer, outer_env, timeout=timeout)
        code = 200 if res.get("ok") else 400

    if "e2e" in res:
        try:
            dec = decrypt_obj(res["e2e"], target_tok)
            merged = {k: v for k, v in res.items() if k != "e2e"}
            merged.update(dec)
            return merged
        except Exception as e:
            return {"ok": False, "error": f"target E2E response decryption failed: {e}"}

    if code != 200 or not res.get("ok"):
        return {
            "ok": False,
            "reached_dst": bool(res.get("reached_dst")),
            "e2e_auth_failed": bool(res.get("e2e_auth_failed")),
            "error": res.get("error") or f"relay HTTP {code}",
        }
    return {"ok": False, "error": "missing E2E encrypted response from target"}


def _send_to_peer(peer_alias: str, peer: dict, env: dict, timeout: float = 120.0) -> dict:
    ptype = peer.get("type", "ssh")
    if ptype == "ssh":
        return send_via_ssh(peer, env, timeout=timeout)
    if ptype == "http":
        return send_via_http(peer, env, timeout=timeout)
    if ptype == "e2e_relay":
        return send_via_e2e_relay(peer, env, timeout=timeout)
    return {"ok": False, "error": f"unsupported peer type '{ptype}' on {peer_alias}"}


# ---------------------------------------------------------------------------
# Core Mesh Router Engine (Unicast Route Cache + Safe Flood Discovery)
# ---------------------------------------------------------------------------

def _is_local_target(dst: str, state: dict) -> bool:
    if not dst or dst in ("self", "local"):
        return True
    return dst in (state.get("node_id"), state.get("alias"), socket.gethostname())


def _peer_matches_target(peer_alias: str, peer: dict, dst: str) -> bool:
    return dst in (
        peer_alias,
        peer.get("alias"),
        peer.get("node_id"),
        peer.get("hostname"),
    )


def _peer_in_via(peer_alias: str, peer: dict, via_ids: list[str]) -> bool:
    p_nid = peer.get("node_id")
    if p_nid:
        return p_nid in set(via_ids)
    return False


# BEGIN src/node_state.py
"""Merge node observations without treating omissions as revocations."""

def _merge_node_metadata(entry: dict, resp: dict) -> None:
    result = resp.get("result")
    if not isinstance(result, dict):
        result = {}
    changed = False
    for key in ("node_id", "code_hash", "version"):
        value = resp.get(key) or result.get(key)
        if isinstance(value, str) and value:
            changed |= entry.get(key) != value
            entry[key] = value
    caps = resp.get("capabilities", result.get("capabilities"))
    if isinstance(caps, list):
        entry["capabilities"] = [c for c in caps if isinstance(c, str)]
    elif changed:
        entry.pop("capabilities", None)

# END src/node_state.py


def _learn_route(dst: str, next_hop_alias: str, resp: dict) -> None:
    if not dst or dst == next_hop_alias:
        return
    plat = resp.get("platform") or (resp.get("result") or {}).get("platform") or ""
    with _STATE_LOCK:
        state = load_topology_state()
        if dst in state["peers"]:
            return
        prev_route = state["routes"].get(dst) or {}
        prev_plat = prev_route.get("platform", "")
        is_explicit = bool(
            prev_route.get("explicit", False) and prev_route.get("next_hop") == next_hop_alias
        )
        route_rec = {
            **prev_route,
            "next_hop": next_hop_alias,
            "path": resp.get("via") or [],
            "platform": plat or prev_plat,
            "updated_at": int(time.time()),
            "explicit": is_explicit,
        }
        _merge_node_metadata(route_rec, resp)
        state["routes"][dst] = route_rec
        save_topology_state(state)


def _is_loopback_url(url: str) -> bool:
    if not url:
        return False
    parsed = urllib.parse.urlsplit(url.strip())
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_same_node_hub_peer(peer: dict, my_id: str) -> bool:
    return (
        peer.get("type") == "http"
        and _is_loopback_url(str(peer.get("url") or ""))
        and bool(my_id)
        and peer.get("node_id") == my_id
    )


def _find_local_hub_peer(state: dict) -> tuple[str, dict] | None:
    """Locate a running same-node HTTP listener so CLI / stdio-hop can use its in-memory reverse sessions."""
    if get_active_listen_ports():
        return None
    my_id = str(state.get("node_id") or "")
    for p_alias, p_cfg in (state.get("peers") or {}).items():
        if _is_same_node_hub_peer(p_cfg, my_id):
            return p_alias, p_cfg
    lf = _listener_file()
    if lf.exists():
        with contextlib.suppress(Exception):
            raw = json.loads(lf.read_text(encoding="utf-8"))
            pid = int(raw.get("pid") or 0)
            ports = [int(p) for p in (raw.get("ports") or []) if int(p) > 0]
            l_nid = str(raw.get("node_id") or "")
            if ports and pid > 0 and pid != os.getpid() and (not l_nid or l_nid == my_id) and _is_pid_running(pid):
                return "__local_hub__", {
                    "alias": "local-hub",
                    "type": "http",
                    "url": f"http://127.0.0.1:{ports[0]}",
                    "token": load_or_create_daemon_token(),
                    "node_id": my_id,
                }
    return None


def _query_local_hub_reverse_peers(hub_peer: dict) -> dict[str, dict]:
    probe_env = {
        "v": 1,
        "pkt_id": str(uuid.uuid4()),
        "ttl": 2,
        "src": str(hub_peer.get("node_id") or ""),
        "dst": "self",
        "via": [],
        "via_ids": [],
        "action": "peers_list",
        "params": {},
    }
    resp = send_via_http(hub_peer, probe_env, timeout=2.0)
    if resp.get("ok") and isinstance(resp.get("result"), dict):
        rp = resp["result"].get("reverse_peers")
        if isinstance(rp, dict):
            return rp
    return {}


def _match_reverse_peer_info(rev_peers: dict[str, dict], target: str) -> str | None:
    if not target or not rev_peers:
        return None
    for alias, info in rev_peers.items():
        if target in (alias, info.get("alias"), info.get("node_id"), info.get("hostname")):
            return alias
    return None


def _delegate_to_local_hub(
    hub_peer: dict,
    env: dict,
    timeout: float,
    dst_override: str | None = None,
    reverse_only: bool = False,
) -> dict:
    """Delegate an envelope to this node's own --listen daemon without adding a duplicate node_id hop."""
    hub_env = {k: v for k, v in env.items() if k != "_local_origin"}
    # Always mint a fresh pkt_id for same-node handoff so shared seen_pkts.json never drops it as a duplicate.
    hub_env["pkt_id"] = str(uuid.uuid4())
    if dst_override is not None:
        hub_env["dst"] = dst_override
    if reverse_only:
        hub_env["_reverse_only"] = True
    return send_via_http(hub_peer, hub_env, timeout=timeout)


def _get_local_node_secret() -> str:
    return NodeHTTPHandler.daemon_token or load_or_create_daemon_token()


def _match_registered_http_peer_by_url(
    dst_url: str,
    peers: dict[str, dict],
    allowed_ports: list[int],
) -> tuple[str, dict] | None:
    parsed = urllib.parse.urlsplit(dst_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    req_port = parsed.port or (443 if parsed.scheme == "https" else 7777)
    if req_port not in allowed_ports:
        return None
    for p_alias, p_cfg in peers.items():
        if p_cfg.get("type") != "http" or not p_cfg.get("url"):
            continue
        pp = urllib.parse.urlsplit(str(p_cfg["url"]).strip())
        pp_port = pp.port or (443 if pp.scheme == "https" else 7777)
        peer_ports = {pp_port} | {int(x) for x in (p_cfg.get("candidate_ports") or [])}
        if (
            pp.scheme == parsed.scheme
            and (pp.hostname or "").lower() == parsed.hostname.lower()
            and req_port in peer_ports
        ):
            matched = dict(p_cfg)
            matched["url"] = _replace_url_port(str(p_cfg["url"]), req_port)
            return p_alias, matched
    return None


def route_envelope(env: dict, timeout: float = 120.0) -> dict:
    """Process or route a mesh envelope with loop prevention, E2E verification, and route caching."""
    if env.get("hop_timeout"):
        with contextlib.suppress(ValueError, TypeError):
            timeout = min(timeout, max(1.5, float(env["hop_timeout"])))
    pkt_id = str(env.get("pkt_id") or uuid.uuid4())
    is_local_origin = bool(env.pop("_local_origin", False))
    reverse_only = bool(env.pop("_reverse_only", False))
    if not is_local_origin and mark_packet_seen(pkt_id):
        return {"ok": False, "error": "duplicate_packet_dropped", "loop": True}

    state = load_topology_state()
    my_id = state["node_id"]
    my_alias = state["alias"]
    dst = str(env.get("dst") or "self")
    dst_url = str(env.get("dst_url") or "").strip()
    via = list(env.get("via") or [])
    via_ids = list(env.get("via_ids") or [])
    untrusted_relay = bool(env.get("untrusted_relay"))

    if my_id in via_ids:
        return {"ok": False, "error": "routing_loop_detected", "loop": True}

    # 1. Destination is THIS node (when no transit dst_url is pending)!
    if _is_local_target(dst, state) and not dst_url:
        was_e2e = "e2e" in env
        if untrusted_relay and not was_e2e:
            return {
                "ok": False,
                "reached_dst": True,
                "e2e_auth_failed": True,
                "node_id": my_id,
                "error": "unauthorized: untrusted relay envelope missing e2e token proof",
            }
        if was_e2e:
            my_secret = _get_local_node_secret()
            try:
                inner = decrypt_obj(env["e2e"], my_secret)
                if str(inner.get("pkt_id") or "") != pkt_id:
                    raise ValueError("pkt_id mismatch inside e2e envelope")
            except Exception as e:
                return {
                    "ok": False,
                    "reached_dst": True,
                    "e2e_auth_failed": True,
                    "node_id": my_id,
                    "error": f"unauthorized (invalid target token): {e}",
                }
            action = str(inner.get("action") or "ping")
            params = inner.get("params") or {}
            origin = inner.get("origin") if isinstance(inner.get("origin"), dict) else None
        else:
            action = str(env.get("action") or "ping")
            params = env.get("params") or {}
            origin = env.get("origin") if isinstance(env.get("origin"), dict) else None

        try:
            result = execute_local_action(action, params, origin=origin)
            resp: dict = {
                "ok": True,
                "reached_dst": True,
                "node_id": my_id,
                "alias": my_alias,
                "hostname": socket.gethostname(),
                "platform": sys.platform,
                "capabilities": list(CAPABILITIES),
                "via": via + [my_alias or my_id],
            }
            if was_e2e:
                resp["e2e"] = encrypt_obj({"result": result}, _get_local_node_secret())
            else:
                resp["result"] = result
            return resp
        except Exception as e:
            err_str = f"{type(e).__name__}: {e}"
            resp = {
                "ok": False,
                "reached_dst": True,
                "node_id": my_id,
                "via": via + [my_alias or my_id],
            }
            if was_e2e:
                resp["e2e"] = encrypt_obj({"error": err_str}, _get_local_node_secret())
            else:
                resp["error"] = err_str
            return resp

    # 2. Check TTL & Stranger Relay Policy before forwarding
    ttl = int(env.get("ttl", DEFAULT_TTL)) - 1
    if ttl <= 0:
        return {"ok": False, "error": f"ttl_expired reaching '{dst}'", "ttl_expired": True}

    fwd_env = {
        **env,
        "pkt_id": pkt_id,
        "ttl": ttl,
        "via": via + [my_alias or my_id],
        "via_ids": via_ids + [my_id],
    }

    peers: dict[str, dict] = state.get("peers") or {}
    if untrusted_relay:
        policy = get_effective_relay_policy(state)
        if policy["mode"] == "off":
            return {"ok": False, "error": "stranger blind relay is disabled on this node"}
        allowed_ports = policy.get("ports") or list(DEFAULT_RELAY_PORTS)
        if fwd_env.get("dst_port") and int(fwd_env["dst_port"]) not in allowed_ports:
            return {
                "ok": False,
                "error": f"dst_port {fwd_env['dst_port']} not in relay allowed ports {allowed_ports}",
            }
        if dst_url:
            eff_url = (
                _replace_url_port(dst_url, int(fwd_env["dst_port"]))
                if fwd_env.get("dst_port")
                else dst_url
            )
            reg_match = _match_registered_http_peer_by_url(eff_url, peers, allowed_ports)
            if reg_match is not None:
                p_alias, p_cfg = reg_match
                if _peer_in_via(p_alias, p_cfg, via_ids):
                    return {"ok": False, "error": "target peer already in via path"}
                clean_fwd = {k: v for k, v in fwd_env.items() if k not in ("dst_url", "dst_port")}
                clean_fwd["dst"] = "self"
                return send_via_http(p_cfg, clean_fwd, timeout=timeout)

            if policy["mode"] != "cidr":
                return {
                    "ok": False,
                    "error": f"relay policy '{policy['mode']}' forbids arbitrary dst_url (only registered peers allowed)",
                }
            try:
                clean_base = _validate_stranger_dst_url(eff_url, policy)
            except PermissionError as pe:
                return {"ok": False, "error": str(pe)}
            clean_fwd = {k: v for k, v in fwd_env.items() if k not in ("dst_url", "dst_port")}
            clean_fwd["dst"] = "self"
            ad_hoc_peer = {"alias": dst or clean_base, "type": "http", "url": clean_base, "token": ""}
            return send_via_http(ad_hoc_peer, clean_fwd, timeout=timeout)

    errors: list[str] = []
    tried_hops: set[str] = set()
    local_hub = None if untrusted_relay else _find_local_hub_peer(state)
    _hub_rev_cache: list[dict[str, dict] | None] = [None]

    def _get_hub_rev_peers() -> dict[str, dict]:
        if local_hub is None:
            return {}
        if _hub_rev_cache[0] is None:
            _hub_rev_cache[0] = _query_local_hub_reverse_peers(local_hub[1])
        return _hub_rev_cache[0] or {}

    # 3. Direct Reverse-Connected Peer match (in-process or via this node's --listen daemon)?
    rev_sess = _find_reverse_session(dst)
    if rev_sess is not None:
        tried_hops.add(rev_sess.alias)
        resp = send_via_reverse(rev_sess, {**fwd_env, "dst": "self"}, timeout=timeout)
        if resp.get("ok") or resp.get("reached_dst"):
            return resp
        errors.append(f"rev/{rev_sess.alias}: {resp.get('error', 'unreachable')}")
    elif local_hub is not None:
        matched_rev = _match_reverse_peer_info(_get_hub_rev_peers(), dst)
        if matched_rev is not None:
            tried_hops.add(matched_rev)
            resp = _delegate_to_local_hub(local_hub[1], env, timeout=timeout)
            if resp.get("ok") or resp.get("reached_dst"):
                return resp
            errors.append(f"local-hub/{matched_rev}: {resp.get('error', 'unreachable')}")

    # 4. Direct Outbound Peer match?
    if not reverse_only:
        for p_alias, p_cfg in peers.items():
            if _peer_matches_target(p_alias, p_cfg, dst):
                if _is_same_node_hub_peer(p_cfg, my_id):
                    if not get_active_listen_ports():
                        return _delegate_to_local_hub(
                            p_cfg,
                            env,
                            timeout=timeout,
                            dst_override="self",
                        )
                    continue
                if _peer_in_via(p_alias, p_cfg, via_ids):
                    return {"ok": False, "error": "target peer already in via path"}
                return _send_to_peer(p_alias, p_cfg, {**fwd_env, "dst": "self"}, timeout=timeout)

    # 5. Cached Multi-Hop Route (Unicast fast path — zero broadcast!)
    routes: dict[str, dict] = state.get("routes") or {}
    cached = routes.get(dst)
    if cached:
        nh = cached.get("next_hop", "")
        if (
            not reverse_only
            and nh in peers
            and not _peer_in_via(nh, peers[nh], via_ids)
            and not _is_same_node_hub_peer(peers[nh], my_id)
        ):
            tried_hops.add(nh)
            resp = _send_to_peer(nh, peers[nh], fwd_env, timeout=timeout)
            if resp.get("ok") or resp.get("reached_dst"):
                if not untrusted_relay:
                    _learn_route(dst, nh, resp)
                return resp
            errors.append(f"{nh}: {resp.get('error', 'unreachable')}")
            # Otherwise dynamically learned route is stale; evict and fall through to discovery flood
            if not cached.get("explicit") and not untrusted_relay:
                with _STATE_LOCK:
                    st2 = load_topology_state()
                    st2["routes"].pop(dst, None)
                    save_topology_state(st2)
        else:
            rev_nh = _find_reverse_session(nh)
            if rev_nh is not None and rev_nh.node_id not in via_ids:
                tried_hops.add(nh)
                resp = send_via_reverse(rev_nh, fwd_env, timeout=timeout)
                if resp.get("ok") or resp.get("reached_dst"):
                    if not untrusted_relay:
                        _learn_route(dst, nh, resp)
                    return resp
                errors.append(f"rev/{nh}: {resp.get('error', 'unreachable')}")
            elif local_hub is not None and _match_reverse_peer_info(_get_hub_rev_peers(), nh):
                tried_hops.add(nh)
                resp = _delegate_to_local_hub(local_hub[1], env, timeout=timeout)
                if resp.get("ok") or resp.get("reached_dst"):
                    if not untrusted_relay:
                        _learn_route(dst, nh, resp)
                    return resp
                errors.append(f"local-hub/{nh}: {resp.get('error', 'unreachable')}")

    if untrusted_relay:
        return {"ok": False, "error": f"no registered peer or route for '{dst}' on relay"}

    # 6. Controlled Flood Discovery across remaining neighbors (anti-storm protected; trusted callers only)
    flood_timeout = min(timeout, 6.0) if env.get("action") == "ping" else min(timeout, 15.0)
    if not reverse_only:
        for p_alias, p_cfg in peers.items():
            if (
                p_alias in tried_hops
                or _peer_in_via(p_alias, p_cfg, via_ids)
                or _is_same_node_hub_peer(p_cfg, my_id)
            ):
                continue
            resp = _send_to_peer(
                p_alias,
                p_cfg,
                {**fwd_env, "hop_timeout": max(1.5, flood_timeout - 1.0)},
                timeout=flood_timeout,
            )
            if resp.get("ok") or resp.get("reached_dst"):
                _learn_route(dst, p_alias, resp)
                return resp
            errors.append(f"{p_alias}: {resp.get('error', 'unreachable')}")

    with _REV_LOCK:
        rev_candidates = list(_REV_PEERS.values())
    for rs in rev_candidates:
        if rs.alias in tried_hops or rs.node_id in via_ids:
            continue
        if time.time() - rs.last_seen > 90.0:
            continue
        resp = send_via_reverse(rs, fwd_env, timeout=timeout)
        if resp.get("ok") or resp.get("reached_dst"):
            _learn_route(dst, rs.alias, resp)
            return resp
        errors.append(f"rev/{rs.alias}: {resp.get('error', 'unreachable')}")

    if not reverse_only and local_hub is not None:
        hub_revs = _get_hub_rev_peers()
        has_untried_rev = any(
            r_alias not in tried_hops and (r_info.get("node_id") or "") not in via_ids
            for r_alias, r_info in hub_revs.items()
        )
        if has_untried_rev:
            resp = _delegate_to_local_hub(
                local_hub[1],
                {**env, "hop_timeout": max(1.5, flood_timeout - 1.0)},
                timeout=flood_timeout,
                reverse_only=True,
            )
            if resp.get("ok") or resp.get("reached_dst"):
                return resp
            errors.append(f"local-hub/rev: {resp.get('error', 'unreachable')}")

    detail = "; ".join(errors) if errors else "no reachable neighbors"
    return {"ok": False, "error": f"no route to '{dst}' ({detail})"}


def _maybe_refresh_target_capabilities(dst: str, resp: dict, state: dict) -> None:
    if not resp.get("ok") or _is_local_target(dst, state):
        return
    with _STATE_LOCK:
        topo = load_topology_state()
        rec = _find_target_record(dst, topo)
        if rec is None:
            return
        entry = rec[2]
        before = entry.copy()
        _merge_node_metadata(entry, resp)
        if entry != before:
            save_topology_state(topo)


def send_action(
    dst: str,
    action: str,
    params: dict | None = None,
    timeout: float = 120.0,
    dst_port: int | None = None,
) -> dict:
    state = load_router_state()
    env: dict = {
        "v": 1,
        "pkt_id": str(uuid.uuid4()),
        "ttl": DEFAULT_TTL,
        "src": state["node_id"],
        "dst": dst or "self",
        "via": [],
        "origin": state["origin"],
        "action": action,
        "params": params or {},
        "hop_timeout": max(1.5, float(timeout) - 1.5),
        "_local_origin": True,
    }
    if dst_port is not None:
        env["dst_port"] = int(dst_port)
    resp = route_envelope(env, timeout=timeout)
    _maybe_refresh_target_capabilities(dst or "self", resp, state)
    return resp


def connect_peer_local(
    alias: str,
    endpoint: str = "",
    token: str = "",
    bootstrap: bool = False,
    remote_path: str = "",
    ssh_port: int | None = None,
    relay: str = "",
    candidate_ports: list[int] | str | None = None,
) -> dict:
    """Establish a direct (or zero-knowledge E2E blind-relayed) connection from THIS node to `endpoint`."""
    ep = (endpoint or "").strip()
    relay_s = (relay or "").strip()
    cand_ports = _parse_port_list(candidate_ports, DEFAULT_CANDIDATE_PORTS) if candidate_ports else []

    if relay_s:
        if not token:
            raise ValueError(f"--relay connection to '{alias}' requires target's --token <TOKEN>")
        is_url = ep.startswith(("http://", "https://"))
        peer_entry: dict = {
            "alias": alias,
            "type": "e2e_relay",
            "relay": relay_s,
            "remote_dst": alias if (is_url or not ep) else ep,
            "dst_url": ep.rstrip("/") if is_url else "",
            "token": token,
        }
        if cand_ports:
            peer_entry["candidate_ports"] = cand_ports
        probe_env = {
            "v": 1,
            "pkt_id": str(uuid.uuid4()),
            "ttl": DEFAULT_TTL,
            "src": load_router_state()["node_id"],
            "dst": peer_entry["remote_dst"],
            "via": [],
            "action": "ping",
            "params": {},
        }
        resp = send_via_e2e_relay(peer_entry, probe_env, timeout=15.0)
        if not resp.get("ok"):
            raise RuntimeError(
                f"failed to connect E2E blind-relay peer '{alias}' via '{relay_s}': {resp.get('error')}"
            )
        info = resp.get("result") or {}
        peer_entry.update(
            {
                "node_id": info.get("node_id") or resp.get("node_id") or "",
                "hostname": info.get("hostname", ""),
                "platform": info.get("platform", ""),
                "cwd": info.get("cwd", ""),
                "version": info.get("version", ""),
                "capabilities": list(info.get("capabilities") or resp.get("capabilities") or []),
            }
        )
    elif ep.startswith(("http://", "https://")):
        peer_entry = {
            "alias": alias,
            "type": "http",
            "url": ep.rstrip("/"),
            "token": token,
        }
        if cand_ports:
            peer_entry["candidate_ports"] = cand_ports
        probe_env = {
            "v": 1,
            "pkt_id": str(uuid.uuid4()),
            "ttl": 2,
            "src": load_router_state()["node_id"],
            "dst": "self",
            "via": [],
            "action": "ping",
            "params": {},
        }
        resp = send_via_http(peer_entry, probe_env, timeout=15.0)
        if not resp.get("ok"):
            raise RuntimeError(f"failed to connect HTTP peer '{alias}' ({ep}): {resp.get('error')}")
        info = resp.get("result") or {}
        peer_entry.update(
            {
                "node_id": info.get("node_id") or resp.get("node_id") or "",
                "hostname": info.get("hostname", ""),
                "platform": info.get("platform", ""),
                "cwd": info.get("cwd", ""),
                "version": info.get("version", ""),
                "capabilities": list(info.get("capabilities") or resp.get("capabilities") or []),
            }
        )
    elif ep.startswith("local://"):
        peer_entry = {
            "alias": alias,
            "type": "ssh",
            "target": ep,
            "remote_path": remote_path or str(Path(__file__).resolve()),
        }
        probe_env = {
            "v": 1,
            "pkt_id": str(uuid.uuid4()),
            "ttl": 2,
            "src": load_router_state()["node_id"],
            "dst": "self",
            "via": [],
            "action": "ping",
            "params": {},
        }
        resp = send_via_ssh(peer_entry, probe_env, timeout=15.0)
        if not resp.get("ok"):
            raise RuntimeError(f"failed to connect local peer '{alias}': {resp.get('error')}")
        info = resp.get("result") or {}
        peer_entry.update(
            {
                "node_id": info.get("node_id", ""),
                "hostname": info.get("hostname", ""),
                "platform": info.get("platform", ""),
                "cwd": info.get("cwd", ""),
                "version": info.get("version", ""),
                "capabilities": list(info.get("capabilities") or resp.get("capabilities") or []),
            }
        )
    else:
        target, port = _parse_ssh_endpoint(ep, ssh_port)
        peer_entry = {
            "alias": alias,
            "type": "ssh",
            "target": target,
            "ssh_port": port,
            "remote_path": remote_path or "~/.rmcp/rmcp.py",
            "python": "python3",
        }
        bootstrapped = False
        if bootstrap:
            binfo = bootstrap_ssh_target(target, port, remote_path)
            peer_entry["python"] = binfo["python"]
            peer_entry["remote_path"] = binfo["remote_path"]
            bootstrapped = True

        probe_env = {
            "v": 1,
            "pkt_id": str(uuid.uuid4()),
            "ttl": 2,
            "src": load_router_state()["node_id"],
            "dst": "self",
            "via": [],
            "action": "ping",
            "params": {},
        }
        resp = send_via_ssh(peer_entry, probe_env, timeout=20.0)
        if not resp.get("ok") and not bootstrapped:
            # Auto-bootstrap if remote rmcp.py is missing!
            binfo = bootstrap_ssh_target(target, port, remote_path)
            peer_entry["python"] = binfo["python"]
            peer_entry["remote_path"] = binfo["remote_path"]
            bootstrapped = True
            probe_env["pkt_id"] = str(uuid.uuid4())
            resp = send_via_ssh(peer_entry, probe_env, timeout=20.0)

        if not resp.get("ok"):
            raise RuntimeError(f"SSH connection to '{target}' failed: {resp.get('error')}")

        info = resp.get("result") or {}
        peer_entry.update(
            {
                "node_id": info.get("node_id", ""),
                "hostname": info.get("hostname", ""),
                "platform": info.get("platform", ""),
                "cwd": info.get("cwd", ""),
                "version": info.get("version", ""),
                "capabilities": list(info.get("capabilities") or resp.get("capabilities") or []),
                "bootstrapped": bootstrapped,
            }
        )

    with _STATE_LOCK:
        topo = load_topology_state()
        prev_peer = topo["peers"].get(alias)
        if isinstance(prev_peer, dict) and prev_peer.get("default_shell") and "default_shell" not in peer_entry:
            peer_entry["default_shell"] = prev_peer["default_shell"]
        topo["peers"][alias] = peer_entry
        if not topo.get("default_active"):
            topo["default_active"] = alias
        save_topology_state(topo)

    return {k: v for k, v in peer_entry.items() if k != "token"}


# ---------------------------------------------------------------------------
# HTTP Daemon (Router /route + Reverse Hub + Legacy agent.py Compatibility)
# ---------------------------------------------------------------------------

def load_or_create_daemon_token(token_file: Path | None = None) -> str:
    env_tok = os.environ.get("REMOTE_AGENT_TOKEN") or os.environ.get("PI_REMOTE_AGENT_TOKEN")
    if env_tok:
        return env_tok.strip()
    if token_file:
        tf = token_file
    else:
        # Prefer agent.token in same directory as effective script (for legacy agent.py deployments)
        for cand_dir in (_EFFECTIVE_SCRIPT_PATH.parent, Path(__file__).resolve().parent):
            local_tf = cand_dir / "agent.token"
            if local_tf.exists():
                tok = local_tf.read_text(encoding="utf-8").strip()
                if tok:
                    return tok
        tf = get_state_dir() / "agent.token"
    if tf.exists():
        tok = tf.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    tok = secrets.token_urlsafe(32)
    tf.parent.mkdir(parents=True, exist_ok=True)
    tf.write_text(tok, encoding="utf-8")
    if not IS_WINDOWS:
        with contextlib.suppress(OSError):
            tf.chmod(0o600)
    return tok


def _split_token_values(raw: str | list[str] | tuple[str, ...] | None) -> list[str]:
    if not raw:
        return []
    items = [raw] if isinstance(raw, str) else list(raw)
    out: list[str] = []
    for item in items:
        for line in str(item).replace(",", "\n").splitlines():
            t = line.strip()
            if t and not t.startswith("#") and t not in out:
                out.append(t)
    return out


def get_dial_token_path(token_file: Path | None = None) -> Path:
    return token_file if token_file is not None else (get_state_dir() / "dial.token")


def load_dial_tokens(
    extra: str | list[str] | tuple[str, ...] | None = None,
    token_file: Path | None = None,
) -> list[str]:
    """Load one-way reverse-dial tokens (restricted to /reverse/poll & /reverse/reply)."""
    out: list[str] = []

    def _add(vals: list[str]) -> None:
        for v in vals:
            if v and v not in out:
                out.append(v)

    env_raw = os.environ.get("REMOTE_AGENT_DIAL_TOKEN") or os.environ.get("RMCP_DIAL_TOKEN") or ""
    _add(_split_token_values(env_raw))

    tf = get_dial_token_path(token_file)
    if tf.exists():
        with contextlib.suppress(OSError):
            _add(_split_token_values(tf.read_text(encoding="utf-8")))

    _add(_split_token_values(extra))
    return out


def save_dial_tokens(tokens: list[str], token_file: Path | None = None) -> Path:
    tf = get_dial_token_path(token_file)
    dedup = _split_token_values(tokens)
    tf.parent.mkdir(parents=True, exist_ok=True)
    body = ("\n".join(dedup) + "\n") if dedup else ""
    tmp = tf.with_suffix(".tmp")
    tmp.write_text(body, encoding="utf-8")
    if not IS_WINDOWS:
        with contextlib.suppress(OSError):
            tmp.chmod(0o600)
    os.replace(tmp, tf)
    return tf


def rotate_admin_to_dial_token() -> dict:
    """Demote current agent.token to a one-way dial.token and mint a fresh admin agent.token."""
    old_tok = load_or_create_daemon_token()
    dial_list = load_dial_tokens()
    if old_tok not in dial_list:
        dial_list.append(old_tok)
    dial_path = save_dial_tokens(dial_list)

    new_tok = secrets.token_urlsafe(32)
    admin_tf = get_state_dir() / "agent.token"
    admin_tf.parent.mkdir(parents=True, exist_ok=True)
    tmp = admin_tf.with_suffix(".tmp")
    tmp.write_text(new_tok, encoding="utf-8")
    if not IS_WINDOWS:
        with contextlib.suppress(OSError):
            tmp.chmod(0o600)
    os.replace(tmp, admin_tf)

    # Keep local loopback peer entries (e.g. local-hub -> http://127.0.0.1:7777) in sync
    updated_local_peers: list[str] = []
    with _STATE_LOCK:
        topo = load_topology_state()
        changed = False
        for alias, peer in (topo.get("peers") or {}).items():
            if not isinstance(peer, dict) or peer.get("type") != "http":
                continue
            url_s = str(peer.get("url") or "")
            host_s = (urllib.parse.urlsplit(url_s).hostname or "").lower()
            if host_s in ("127.0.0.1", "localhost", "::1") and peer.get("token") == old_tok:
                peer["token"] = new_tok
                updated_local_peers.append(alias)
                changed = True
        if changed:
            save_topology_state(topo)

    hosts_file = get_state_dir() / "hosts.json"
    if hosts_file.exists():
        with contextlib.suppress(Exception):
            hdoc = json.loads(hosts_file.read_text(encoding="utf-8"))
            h_changed = False
            for h in (hdoc.get("hosts") or {}).values():
                if not isinstance(h, dict):
                    continue
                host_s = (urllib.parse.urlsplit(str(h.get("url") or "")).hostname or "").lower()
                if host_s in ("127.0.0.1", "localhost", "::1") and h.get("token") == old_tok:
                    h["token"] = new_tok
                    h_changed = True
            if h_changed:
                _atomic_write_json(hosts_file, hdoc)

    return {
        "ok": True,
        "admin_token": new_tok,
        "migrated_old_token": old_tok,
        "dial_tokens": dial_list,
        "admin_token_file": str(admin_tf),
        "dial_token_file": str(dial_path),
        "updated_local_peers": updated_local_peers,
    }


class ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    """Strict single-owner HTTP server (prevents Windows SO_REUSEADDR double-bind hijacking)."""

    daemon_threads = True
    allow_reuse_address = not IS_WINDOWS

    def server_bind(self) -> None:
        if IS_WINDOWS and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            with contextlib.suppress(Exception):
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


_LISTEN_LOCK = threading.Lock()
_LISTENERS: dict[int, tuple[ExclusiveThreadingHTTPServer, threading.Thread]] = {}
_LISTENER_HOST: str = "0.0.0.0"

_RELAY_FAIL_LOCK = threading.Lock()
_RELAY_FAILS: dict[str, list[float]] = {}
MAX_STRANGER_BODY_BYTES = 2 * 1024 * 1024


def get_active_listen_ports() -> list[int]:
    with _LISTEN_LOCK:
        return sorted(_LISTENERS.keys())


def _can_bind_exclusive(host: str, port: int) -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        if IS_WINDOWS and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        elif not IS_WINDOWS:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        with contextlib.suppress(Exception):
            s.close()


def _sync_listener_state() -> None:
    lf = _listener_file()
    ports = get_active_listen_ports()
    if ports:
        with contextlib.suppress(Exception):
            topo = load_topology_state()
            _atomic_write_json(
                lf,
                {
                    "pid": os.getpid(),
                    "host": _LISTENER_HOST,
                    "ports": ports,
                    "node_id": topo.get("node_id", ""),
                    "updated_at": int(time.time()),
                },
            )
    else:
        with contextlib.suppress(Exception):
            if lf.exists():
                cur = json.loads(lf.read_text(encoding="utf-8"))
                if int(cur.get("pid") or 0) == os.getpid():
                    lf.unlink(missing_ok=True)


def _bind_listener_port(
    host: str,
    port: int,
    token: str,
    dial_tokens: list[str] | tuple[str, ...] | None = None,
) -> ExclusiveThreadingHTTPServer:
    p = int(port)
    with _LISTEN_LOCK:
        if p in _LISTENERS:
            return _LISTENERS[p][0]
        NodeHTTPHandler.daemon_token = token
        if dial_tokens is not None:
            NodeHTTPHandler.dial_tokens = tuple(_split_token_values(list(dial_tokens)))
        srv = ExclusiveThreadingHTTPServer((host, p), NodeHTTPHandler)
        t = threading.Thread(
            target=srv.serve_forever,
            kwargs={"poll_interval": 0.2},
            name=f"rmcp-http-{p}",
            daemon=True,
        )
        t.start()
        _LISTENERS[p] = (srv, t)
    _sync_listener_state()
    return srv


def _close_listener_port(port: int) -> bool:
    p = int(port)
    with _LISTEN_LOCK:
        entry = _LISTENERS.pop(p, None)
    if entry is None:
        return False
    srv, t = entry
    with contextlib.suppress(Exception):
        srv.shutdown()
    with contextlib.suppress(Exception):
        srv.server_close()
    with contextlib.suppress(Exception):
        t.join(timeout=2.0)
    _sync_listener_state()
    return True


def _is_relay_rate_limited(client_ip: str) -> bool:
    now = time.time()
    cutoff = now - 60.0
    with _RELAY_FAIL_LOCK:
        hits = [ts for ts in (_RELAY_FAILS.get(client_ip) or []) if ts > cutoff]
        if hits:
            _RELAY_FAILS[client_ip] = hits
        else:
            _RELAY_FAILS.pop(client_ip, None)
        return len(hits) >= 12


def _record_relay_auth_failure(client_ip: str) -> None:
    now = time.time()
    cutoff = now - 60.0
    with _RELAY_FAIL_LOCK:
        hits = [ts for ts in (_RELAY_FAILS.get(client_ip) or []) if ts > cutoff]
        hits.append(now)
        _RELAY_FAILS[client_ip] = hits


def _handle_local_relay_config(params: dict) -> dict:
    global _RUNTIME_RELAY_POLICY
    spec = str(params.get("spec") or "status").strip()
    ports_raw = params.get("ports")
    if spec.lower() == "status" and not ports_raw:
        return {"ok": True, "relay_policy": get_effective_relay_policy()}
    with _STATE_LOCK:
        topo = load_topology_state()
        cur = get_effective_relay_policy(topo)
        eff_spec = cur["mode"] if spec.lower() == "status" else spec
        if eff_spec == "cidr":
            eff_spec = ",".join(cur.get("cidrs") or PRIVATE_RELAY_CIDRS)
        updated = parse_relay_spec(eff_spec, ports_raw=ports_raw, base=cur)
        topo["relay_policy"] = updated
        save_topology_state(topo)
        if _RUNTIME_RELAY_POLICY is not None:
            _RUNTIME_RELAY_POLICY = dict(updated)
    return {"ok": True, "relay_policy": updated}


def _handle_upgrade_prepare_reclaim(params: dict) -> dict:
    """On Green instance: atomically promote staged script to install_path & start fast primary-port reclaim."""
    global _EFFECTIVE_SCRIPT_PATH
    install_raw = str(params.get("install_path") or "").strip()
    stage_raw = str(params.get("stage_path") or str(Path(__file__).resolve())).strip()
    reclaim_port = int(params["reclaim_port"])
    green_port = int(params.get("green_port") or 0)
    host = str(params.get("host") or _LISTENER_HOST or "0.0.0.0")

    stage_p = Path(stage_raw).resolve()
    if install_raw:
        install_p = Path(install_raw).resolve()
        install_p.parent.mkdir(parents=True, exist_ok=True)
        new_bytes = stage_p.read_bytes()
        if install_p.exists():
            bak_p = install_p.with_name(install_p.name + ".bak")
            with contextlib.suppress(Exception):
                bak_tmp = bak_p.with_name(bak_p.name + f".tmp.{os.getpid()}")
                bak_tmp.write_bytes(install_p.read_bytes())
                os.replace(bak_tmp, bak_p)
        tmp_p = install_p.with_name(install_p.name + f".upg.{os.getpid()}")
        tmp_p.write_bytes(new_bytes)
        if not IS_WINDOWS:
            with contextlib.suppress(Exception):
                tmp_p.chmod(0o755)
        os.replace(tmp_p, install_p)
        _EFFECTIVE_SCRIPT_PATH = install_p

    tok = _get_local_node_secret()

    def _reclaim_worker() -> None:
        deadline = time.time() + 20.0
        reclaimed = False
        while time.time() < deadline:
            if reclaim_port in get_active_listen_ports():
                reclaimed = True
                break
            try:
                _bind_listener_port(host, reclaim_port, tok)
                reclaimed = True
                break
            except OSError:
                time.sleep(0.10)
        if reclaimed and green_port and green_port != reclaim_port:
            # Safety auto-release: if caller disconnects before upgrade_finalize, free candidate port after 30s
            def _auto_release() -> None:
                time.sleep(30.0)
                if reclaim_port in get_active_listen_ports():
                    _close_listener_port(green_port)

            threading.Thread(target=_auto_release, daemon=True).start()

    threading.Thread(target=_reclaim_worker, name=f"rmcp-reclaim-{reclaim_port}", daemon=True).start()
    return {
        "ok": True,
        "pid": os.getpid(),
        "code_hash": CODE_HASH,
        "script_path": str(_EFFECTIVE_SCRIPT_PATH),
        "reclaim_port": reclaim_port,
    }


def _handle_upgrade_finalize(params: dict) -> dict:
    """Release temporary Green candidate port & clean up staging artifacts once primary port is verified."""
    release_port = int(params.get("release_port") or 0)
    primary_port = int(params.get("primary_port") or 0)
    stage_path = str(params.get("stage_path") or "").strip()
    stage_log = str(params.get("stage_log") or "").strip()

    active = get_active_listen_ports()
    if primary_port and primary_port not in active:
        raise RuntimeError(f"cannot finalize: primary port {primary_port} is not active (active={active})")

    if release_port and release_port != primary_port and release_port in active:
        _close_listener_port(release_port)

    def _cleanup_files() -> None:
        time.sleep(0.2)
        for sp in (stage_path, stage_log):
            if sp:
                p = Path(sp)
                if p.exists() and p.resolve() != _EFFECTIVE_SCRIPT_PATH.resolve():
                    with contextlib.suppress(Exception):
                        p.unlink()

    threading.Thread(target=_cleanup_files, daemon=True).start()
    return {
        "ok": True,
        "pid": os.getpid(),
        "code_hash": CODE_HASH,
        "active_ports": get_active_listen_ports(),
    }


class NodeHTTPHandler(BaseHTTPRequestHandler):
    server_version = f"rmcp-node/{VERSION}"
    daemon_token: str = ""
    dial_tokens: tuple[str, ...] = ()

    def log_message(self, fmt: str, *args) -> None:
        if sys.stderr is not None:
            with contextlib.suppress(Exception):
                sys.stderr.write(f"[rmcp] {self.client_address[0]} - {fmt % args}\n")

    def _auth_context(self) -> tuple[str | None, str]:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None, ""
        supplied = auth[7:].strip()
        if not supplied:
            return None, ""
        if self.daemon_token and secrets.compare_digest(supplied, self.daemon_token):
            return "admin", self.daemon_token
        candidates = list(self.dial_tokens)
        for disk_tok in load_dial_tokens():
            if disk_tok not in candidates:
                candidates.append(disk_tok)
        for dt in candidates:
            if dt and secrets.compare_digest(supplied, dt):
                return "dial", dt
        return None, ""

    def _authed(self) -> bool:
        role, _ = self._auth_context()
        return role == "admin"

    def _read_json(self) -> dict:
        n = int(self.headers.get("Content-Length", "0") or "0")
        if n <= 0:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def _send_json(self, status: int, obj: dict) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path_only = self.path.split("?", 1)[0]
        if path_only == "/ping":
            self._send_json(200, execute_local_action("ping", {}))
            return
        role, _ = self._auth_context()
        if role == "dial":
            self._send_json(403, {"error": "forbidden: dial-only token cannot access admin endpoints"})
            return
        if role != "admin":
            self._send_json(401, {"error": "unauthorized"})
            return
        try:
            if path_only == "/env":
                self._send_json(200, execute_local_action("env", {}))
            elif path_only == "/list":
                self._send_json(200, execute_local_action("list", {}))
            elif path_only == "/download":
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                src = Path((qs.get("path") or [""])[0])
                if not src.is_file():
                    self._send_json(404, {"error": f"not found: {src}"})
                    return
                size = src.stat().st_size
                h = hashlib.sha256()
                with src.open("rb") as f:
                    for blk in iter(lambda: f.read(STREAM_CHUNK), b""):
                        h.update(blk)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("X-Sha256", h.hexdigest())
                self.end_headers()
                with src.open("rb") as f:
                    for blk in iter(lambda: f.read(STREAM_CHUNK), b""):
                        self.wfile.write(blk)
            else:
                self._send_json(404, {"error": f"no route: GET {path_only}"})
        except Exception as e:
            self._send_json(500, {"error": f"{type(e).__name__}: {e}"})

    def do_POST(self) -> None:  # noqa: N802
        path_only = self.path.split("?", 1)[0]
        role, auth_tok = self._auth_context()

        # One-way dial tokens are ONLY allowed on /reverse/poll and /reverse/reply
        if path_only in ("/reverse/poll", "/reverse/reply"):
            if role not in ("admin", "dial"):
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                body = self._read_json()
                if "enc" in body:
                    body = decrypt_obj(body["enc"], auth_tok)
                if path_only == "/reverse/poll":
                    sess = register_reverse_poll(body)
                    wait_sec = min(30.0, max(0.5, float(body.get("wait_sec", 20.0))))
                    try:
                        item = sess.outbox.get(timeout=wait_sec)
                        sess.last_seen = time.time()
                        out = {"idle": False, **item}
                    except queue.Empty:
                        sess.last_seen = time.time()
                        out = {"idle": True}
                    self._send_json(200, {"enc": encrypt_obj(out, auth_tok)})
                    return
                ok = deliver_reverse_reply(str(body.get("req_id", "")), body.get("response") or {})
                self._send_json(200, {"ok": ok})
                return
            except Exception as e:
                self._send_json(500, {"error": f"{type(e).__name__}: {e}"})
                return

        if role == "dial":
            self._send_json(
                403,
                {"error": "forbidden: dial-only token is restricted to /reverse/poll and /reverse/reply"},
            )
            return

        if role != "admin":
            if path_only != "/route":
                self._send_json(401, {"error": "unauthorized"})
                return
            client_ip = self.client_address[0]
            if _is_relay_rate_limited(client_ip):
                self._send_json(429, {"ok": False, "error": "too many failed relay/auth attempts"})
                return
            body_len = int(self.headers.get("Content-Length", "0") or "0")
            if body_len <= 0 or body_len > MAX_STRANGER_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "invalid or oversized stranger /route payload"})
                return
            try:
                env = self._read_json()
            except Exception:
                _record_relay_auth_failure(client_ip)
                self._send_json(400, {"ok": False, "error": "malformed JSON"})
                return
            if not isinstance(env, dict) or not isinstance(env.get("e2e"), dict):
                _record_relay_auth_failure(client_ip)
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return

            # Strip any untrusted plaintext command fields; require cryptographic E2E box
            for k in ("action", "params", "enc", "origin"):
                env.pop(k, None)
            env["action"] = "_e2e"
            env["untrusted_relay"] = True

            topo = load_topology_state()
            dst = str(env.get("dst") or "self")
            is_transit = (not _is_local_target(dst, topo)) or bool(str(env.get("dst_url") or "").strip())
            if is_transit and get_effective_relay_policy(topo)["mode"] == "off":
                _record_relay_auth_failure(client_ip)
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "stranger blind relay is disabled on this node (enable with --allow-relay peers|private)",
                    },
                )
                return

            resp = route_envelope(env)
            if resp.get("e2e_auth_failed"):
                _record_relay_auth_failure(client_ip)
                self._send_json(401, resp)
            else:
                self._send_json(200, resp)
            return

        try:
            if path_only == "/route":
                env = self._read_json()
                was_encrypted = "enc" in env
                if was_encrypted:
                    inner = decrypt_obj(env.pop("enc"), self.daemon_token)
                    env["action"] = inner["action"]
                    env["params"] = inner.get("params") or {}
                    if "origin" in inner:
                        env["origin"] = inner["origin"]
                resp = route_envelope(env)
                if was_encrypted:
                    outer = {k: v for k, v in resp.items() if k not in ("result", "error")}
                    inner_resp = {k: resp[k] for k in ("result", "error") if k in resp}
                    outer["enc"] = encrypt_obj(inner_resp, self.daemon_token)
                    self._send_json(200, outer)
                else:
                    self._send_json(200, resp)
                return

            if path_only == "/upload":
                dest_hdr = self.headers.get("X-Path")
                expected_sha = (self.headers.get("X-Sha256") or "").lower().strip() or None
                length = int(self.headers.get("Content-Length", "0") or "0")
                if not dest_hdr or length < 0:
                    self._send_json(400, {"error": "missing X-Path or Content-Length"})
                    return
                dest = Path(dest_hdr)
                dest.parent.mkdir(parents=True, exist_ok=True)
                part = dest.with_suffix(dest.suffix + ".part")
                h = hashlib.sha256()
                rem = length
                with part.open("wb") as f:
                    while rem > 0:
                        blk = self.rfile.read(min(STREAM_CHUNK, rem))
                        if not blk:
                            break
                        f.write(blk)
                        h.update(blk)
                        rem -= len(blk)
                got_sha = h.hexdigest()
                if expected_sha and got_sha != expected_sha:
                    part.unlink(missing_ok=True)
                    self._send_json(400, {"error": f"sha256 mismatch: {got_sha}"})
                    return
                os.replace(part, dest)
                self._send_json(200, {"ok": True, "bytes": length, "sha256": got_sha, "path": str(dest)})
                return

            if path_only == "/exec":
                body = self._read_json()
                r = _run_local_exec(
                    body.get("command", ""),
                    body.get("cwd"),
                    body.get("timeout"),
                    shell=body.get("shell"),
                    shell_spec=body.get("shell_spec"),
                )
                frames = []
                if r["stdout"]:
                    frames.append({"t": "out", "d": r["stdout"]})
                if r["stderr"]:
                    frames.append({"t": "err", "d": r["stderr"]})
                frames.append({"t": "exit", "code": r["exit_code"]})
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for fr in frames:
                    line = (json.dumps(fr) + "\n").encode("utf-8")
                    self.wfile.write(f"{len(line):X}\r\n".encode("ascii") + line + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                return

            if path_only in ("/read", "/write", "/edit", "/spawn", "/kill", "/shutdown"):
                body = self._read_json()
                self._send_json(200, execute_local_action(path_only[1:], body))
                return

            self._send_json(404, {"error": f"no route: POST {path_only}"})
        except FileNotFoundError as e:
            self._send_json(404, {"error": str(e)})
        except Exception as e:
            self._send_json(500, {"error": f"{type(e).__name__}: {e}"})


def _probe_local_listener_alive(port: int) -> bool:
    code, res = _http_request_json(f"http://127.0.0.1:{int(port)}/ping", "GET", "", timeout=1.5)
    return code == 200 and isinstance(res, dict) and bool(res.get("ok"))


def run_http_listener(
    host: str = "0.0.0.0",
    port: int = 7777,
    token: str = "",
    allow_relay: str = "",
    relay_ports: str = "",
    script_path_override: str = "",
    standby_if_busy: bool = False,
    mesh_port: int = 0,
    dial_tokens: list[str] | str | None = None,
) -> None:
    global _EFFECTIVE_SCRIPT_PATH, _LISTENER_HOST, _RUNTIME_RELAY_POLICY, _DAEMON_AUDIT_ENABLED
    _DAEMON_AUDIT_ENABLED = True
    if script_path_override:
        _EFFECTIVE_SCRIPT_PATH = Path(script_path_override).resolve()
    _LISTENER_HOST = host

    stop_event = threading.Event()
    manual_reason: list[str] = []

    def _on_manual_close(reason: str) -> None:
        manual_reason.append(reason)
        stop_event.set()
        for lp in get_active_listen_ports():
            with contextlib.suppress(Exception):
                _close_listener_port(lp)

    uninstall_handlers = _install_manual_shutdown_handlers(_on_manual_close)
    try:
        if allow_relay or relay_ports:
            with _STATE_LOCK:
                topo = load_topology_state()
                base_pol = topo.get("relay_policy")
                eff_spec = allow_relay or (base_pol or {}).get("mode", "off")
                if eff_spec == "cidr":
                    eff_spec = ",".join((base_pol or {}).get("cidrs") or PRIVATE_RELAY_CIDRS)
                pol = parse_relay_spec(eff_spec, ports_raw=relay_ports or None, base=base_pol)
                _RUNTIME_RELAY_POLICY = pol
                topo["relay_policy"] = pol
                save_topology_state(topo)

        tok = token or load_or_create_daemon_token()
        eff_dial_tokens = load_dial_tokens(extra=dial_tokens)
        NodeHTTPHandler.daemon_token = tok
        NodeHTTPHandler.dial_tokens = tuple(eff_dial_tokens)

        try:
            _bind_listener_port(host, port, tok, dial_tokens=eff_dial_tokens)
        except OSError:
            if not standby_if_busy or not _probe_local_listener_alive(port):
                raise
            if sys.stdout is not None:
                print(
                    f"[rmcp] port {port} already served by active instance; standing by quietly",
                    flush=True,
                )
            while not stop_event.is_set():
                stop_event.wait(5.0)
                if stop_event.is_set():
                    return
                if _probe_local_listener_alive(port):
                    continue
                # Give any active Blue-Green fast reclaim (0.10s interval) a 3.0s head start!
                down = True
                for _ in range(6):
                    if stop_event.wait(0.5):
                        return
                    if _probe_local_listener_alive(port):
                        down = False
                        break
                if not down:
                    continue
                # If on-disk script was upgraded since standby started, exit so supervisor launches new file
                if compute_code_hash(_EFFECTIVE_SCRIPT_PATH) != CODE_HASH:
                    raise SystemExit(CRASH_RESTART_EXIT_CODE)
                try:
                    _bind_listener_port(host, port, tok, dial_tokens=eff_dial_tokens)
                    break
                except OSError:
                    continue

        state = load_router_state()
        rpol = get_effective_relay_policy(state)
        mesh_srv = start_mesh_gateway(port=mesh_port, host="127.0.0.1") if mesh_port > 0 else None
        if sys.stdout is not None:
            print(
                f"[rmcp] node={state['node_id']} alias={state['alias']} v{VERSION} ({CODE_HASH})",
                flush=True,
            )
            print(f"[rmcp] listening on http://{host}:{port} (relay={rpol['mode']})", flush=True)
            if mesh_srv is not None:
                print(f"[rmcp] mesh gateway on http://127.0.0.1:{mesh_port}/mesh/<node>/<service>/", flush=True)
            # Never write the admin token to stdout: daemon stdout is redirected into a world-readable log file.
            print(f"[rmcp] admin token loaded (view with `rmcp :id --show-token`)", flush=True)
            if eff_dial_tokens:
                print(f"[rmcp] one-way dial_tokens configured: {len(eff_dial_tokens)}", flush=True)
        try:
            while not stop_event.is_set() and get_active_listen_ports():
                stop_event.wait(0.5)
        except KeyboardInterrupt:
            manual_reason.append("KeyboardInterrupt")
        finally:
            for lp in get_active_listen_ports():
                _close_listener_port(lp)
            if manual_reason and sys.stderr is not None:
                with contextlib.suppress(Exception):
                    sys.stderr.write(
                        f"[rmcp] manual shutdown ({manual_reason[0]}); exiting cleanly without restart\n"
                    )
                    sys.stderr.flush()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        for lp in get_active_listen_ports():
            _close_listener_port(lp)
    except Exception:
        if sys.stderr is not None:
            with contextlib.suppress(Exception):
                traceback.print_exc(file=sys.stderr)
        raise SystemExit(CRASH_RESTART_EXIT_CODE)
    finally:
        uninstall_handlers()


# ---------------------------------------------------------------------------
# Outbound Reverse-Tunnel Client & Self-Healing Watchdog & Stdio Hop
# ---------------------------------------------------------------------------

def run_reverse_client(
    hub_url: str,
    token: str,
    alias: str = "",
    poll_wait: float = 20.0,
    stop_event: threading.Event | None = None,
) -> None:
    global _DAEMON_AUDIT_ENABLED
    _DAEMON_AUDIT_ENABLED = True
    base = hub_url.rstrip("/")
    state = load_router_state()
    my_alias = alias or state["alias"]
    if alias and alias != state["alias"]:
        state["alias"] = alias
        save_router_state(state)

    eff_stop = stop_event if stop_event is not None else threading.Event()
    manual_reason: list[str] = []

    def _on_manual_close(reason: str) -> None:
        manual_reason.append(reason)
        eff_stop.set()

    uninstall_handlers = (
        _install_manual_shutdown_handlers(_on_manual_close) if stop_event is None else (lambda: None)
    )

    backoff = 1.0
    if sys.stdout is not None:
        print(f"[rmcp-dial] node={state['node_id']} alias={my_alias} -> {base}", flush=True)

    try:
        while not eff_stop.is_set():
            hello = {
                "node_id": state["node_id"],
                "alias": my_alias,
                "hostname": socket.gethostname(),
                "platform": sys.platform,
                "cwd": str(Path.cwd()),
                "wait_sec": poll_wait,
            }
            code, res = _http_request_json(
                base + "/reverse/poll",
                "POST",
                token,
                {"enc": encrypt_obj(hello, token)},
                timeout=poll_wait + 15.0,
            )
            if eff_stop.is_set():
                break
            if code == 200 and isinstance(res, dict) and "enc" in res:
                backoff = 1.0
                try:
                    msg = decrypt_obj(res["enc"], token)
                except Exception as e:
                    if sys.stderr is not None:
                        sys.stderr.write(f"[rmcp-dial] decrypt error: {e}\n")
                    eff_stop.wait(2.0)
                    continue
                if msg.get("idle"):
                    continue
                req_id = msg.get("req_id", "")
                env = msg.get("envelope") or {}
                # Execute or route further in a worker thread so concurrent requests don't block!
                def _handle_job(rid: str, job_env: dict) -> None:
                    resp = route_envelope(job_env)
                    reply_payload = {"req_id": rid, "response": resp}
                    _http_request_json(
                        base + "/reverse/reply",
                        "POST",
                        token,
                        {"enc": encrypt_obj(reply_payload, token)},
                        timeout=30.0,
                    )

                threading.Thread(target=_handle_job, args=(req_id, env), daemon=True).start()
            else:
                if sys.stderr is not None:
                    sys.stderr.write(f"[rmcp-dial] poll HTTP {code}: {res}; retry in {backoff:.1f}s\n")
                eff_stop.wait(backoff)
                backoff = min(30.0, backoff * 1.8)
    except KeyboardInterrupt:
        manual_reason.append("KeyboardInterrupt")
    except SystemExit:
        raise
    except Exception:
        if sys.stderr is not None:
            with contextlib.suppress(Exception):
                traceback.print_exc(file=sys.stderr)
        raise SystemExit(CRASH_RESTART_EXIT_CODE)
    finally:
        uninstall_handlers()
        if manual_reason and sys.stderr is not None:
            with contextlib.suppress(Exception):
                sys.stderr.write(
                    f"[rmcp-dial] manual shutdown ({manual_reason[0]}); exiting cleanly without restart\n"
                )
                sys.stderr.flush()


def run_watchdog(child_args: list[str]) -> None:
    """Supervisor loop: restarts child ONLY on genuine crash codes, never on manual close."""
    script = str(Path(__file__).resolve())
    manual_stop = threading.Event()
    active_proc: list[subprocess.Popen | None] = [None]

    def _on_manual_close(reason: str) -> None:
        manual_stop.set()
        proc = active_proc[0]
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.terminate()
        if sys.stderr is not None:
            with contextlib.suppress(Exception):
                sys.stderr.write(f"[rmcp-watchdog] manual close ({reason}); stopping without restart\n")
                sys.stderr.flush()

    uninstall_handlers = _install_manual_shutdown_handlers(_on_manual_close)
    try:
        while not manual_stop.is_set():
            proc = subprocess.Popen([sys.executable, script, *child_args])
            active_proc[0] = proc
            rc = proc.wait()
            active_proc[0] = None
            if manual_stop.is_set():
                break
            if not _should_watchdog_restart(rc):
                if rc != 0 and sys.stderr is not None:
                    with contextlib.suppress(Exception):
                        sys.stderr.write(
                            f"[rmcp-watchdog] child exited with code {rc} (manual stop / non-crash); not restarting\n"
                        )
                        sys.stderr.flush()
                break
            if sys.stderr is not None:
                with contextlib.suppress(Exception):
                    sys.stderr.write(
                        f"[rmcp-watchdog] child crashed (code {rc}); restarting in 2.0s\n"
                    )
                    sys.stderr.flush()
            if manual_stop.wait(2.0):
                break
    except KeyboardInterrupt:
        manual_stop.set()
        proc = active_proc[0]
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.terminate()
    finally:
        uninstall_handlers()


def run_stdio_hop() -> int:
    """Read one framed envelope from stdin, route/execute it, write framed response."""
    raw_in = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    env = None
    for line in raw_in.splitlines():
        idx = line.find(FRAME_REQ_PREFIX)
        if idx != -1:
            b64_part = line[idx + len(FRAME_REQ_PREFIX) :].strip()
            env = json.loads(base64.b64decode(b64_part).decode("utf-8"))
            break
    if env is None and raw_in.strip():
        env = json.loads(raw_in.strip())
    if env is None:
        resp = {"ok": False, "error": "empty stdio hop input"}
    else:
        resp = route_envelope(env)

    out_frame = FRAME_RES_PREFIX + base64.b64encode(
        json.dumps(resp, separators=(",", ":")).encode("utf-8")
    ).decode("ascii") + "\n"
    sys.stdout.buffer.write(out_frame.encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


def run_stdio_loop() -> int:
    """Persistent multiplexed router loop over stdin/stdout (keeps downstream hops warm too)."""
    with persistent_stdio_context():
        while True:
            raw_line = sys.stdin.buffer.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            idx = line.find(FRAME_REQ_PREFIX)
            if idx == -1:
                continue
            b64_part = line[idx + len(FRAME_REQ_PREFIX) :].strip()
            try:
                env = json.loads(base64.b64decode(b64_part).decode("utf-8"))
                resp = route_envelope(env)
            except Exception as e:
                resp = {"ok": False, "error": f"stdio-loop error: {e}"}
            out_frame = (
                FRAME_RES_PREFIX
                + base64.b64encode(json.dumps(resp, separators=(",", ":")).encode("utf-8")).decode("ascii")
                + "\n"
            )
            sys.stdout.buffer.write(out_frame.encode("utf-8"))
            sys.stdout.buffer.flush()
    return 0


# ---------------------------------------------------------------------------
# CLI Helpers & Colon-Command Dispatcher (One-Shot Bot & Human Friendly)
# ---------------------------------------------------------------------------

_MGMT_COMMANDS = {
    "help",
    "repl",
    "shell",
    "local",
    "q",
    "quit",
    "exit",
    "id",
    "whoami",
    "sessions",
    "nodes",
    "hosts",
    "peers",
    "routes",
    "status",
    "use",
    "to",
    "default-shell",
    "connect",
    "disconnect",
    "rm",
    "dial",
    "dial-token",
    "listen",
    "relay",
    "upgrade",
    "autostart",
    "ping",
    "env",
    "pwd",
    "cd",
    "read",
    "write",
    "edit",
    "upload",
    "download",
    "ps",
    "proclist",
    "spawn",
    "kill",
    "shutdown",
    "services",
    "service-register",
}


def _detect_mgmt_command(arg0: str) -> str | None:
    """Return normalized management command name (without leading ':') or None for normal commands."""
    if arg0 and arg0.startswith(":") and len(arg0) > 1:
        return arg0[1:].lower()
    return None


def _is_target_windows(target: str, state: dict) -> bool:
    if _is_local_target(target, state):
        return IS_WINDOWS
    peer = (state.get("peers") or {}).get(target)
    if peer and peer.get("platform"):
        return str(peer["platform"]).startswith("win")
    for p in (state.get("peers") or {}).values():
        if _peer_matches_target("", p, target) and p.get("platform"):
            return str(p["platform"]).startswith("win")
    route = (state.get("routes") or {}).get(target)
    if route and route.get("platform"):
        return str(route["platform"]).startswith("win")
    return IS_WINDOWS


def _format_passthrough_cmd(args: list[str], target_is_win: bool) -> str:
    if len(args) == 1:
        return args[0]
    if target_is_win:
        return subprocess.list2cmdline(args)
    return " ".join(shlex.quote(a) for a in args)


def _resolve_active_target(explicit_to: str, state: dict) -> str:
    if explicit_to:
        return explicit_to
    active = state.get("active") or ""
    if active:
        return active
    peers = state.get("peers") or {}
    if len(peers) == 1:
        return next(iter(peers.keys()))
    return "self"


def _spawn_detached_self(child_args: list[str], log_path: Path, visible: bool = False) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    exe = sys.executable
    if IS_WINDOWS and visible:
        # Visible minimized console window in taskbar without stealing foreground focus
        py_console = Path(exe).with_name("python.exe")
        if py_console.exists():
            exe = str(py_console)
        si = subprocess.STARTUPINFO()
        si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
        si.wShowWindow = _WINDOWS_SW_SHOWMINNOACTIVE
        flags = (
            getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )
        proc = subprocess.Popen(
            [exe, str(Path(__file__).resolve()), *child_args],
            startupinfo=si,
            creationflags=flags,
            close_fds=True,
        )
        return proc.pid

    log_f = open(log_path, "ab", buffering=0)  # noqa: SIM115
    if IS_WINDOWS:
        pyw = Path(exe).with_name("pythonw.exe")
        if pyw.exists():
            exe = str(pyw)
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "stdout": log_f,
        "stderr": log_f,
    }
    try:
        proc = _popen_detached([exe, str(Path(__file__).resolve()), *child_args], **kwargs)
    except Exception:
        with contextlib.suppress(Exception):
            log_f.close()
        raise
    return proc.pid


def _upload_bytes_to_target(
    target: str,
    raw_bytes: bytes,
    remote_path: str,
    cwd: str | None = None,
    timeout: float = 90.0,
) -> dict:
    size = len(raw_bytes)
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()
    offset = 0
    upload_id = secrets.token_hex(6)
    with persistent_stdio_context():
        while True:
            chunk = raw_bytes[offset : offset + STREAM_CHUNK]
            eof = (offset + len(chunk)) >= size
            resp = send_action(
                target,
                "upload_chunk",
                {
                    "path": remote_path,
                    "cwd": cwd,
                    "upload_id": upload_id,
                    "offset": offset,
                    "data_b64": base64.b64encode(chunk).decode("ascii"),
                    "finalize": eof,
                    "sha256": expected_sha if eof else None,
                },
                timeout=timeout,
            )
            if not resp.get("ok"):
                return {"ok": False, "error": f"upload failed at offset {offset}: {resp.get('error')}"}
            offset += len(chunk)
            if eof:
                return {"ok": True, "sha256": expected_sha, "result": resp.get("result") or {}}


def _discover_target_daemon_layout(
    target: str,
    pinfo: dict,
    via: list[str],
    state: dict,
) -> dict:
    """Resolve whether `target` is an HTTP daemon vs stdio peer, plus python/script_path/primary_port."""
    py_exe = str(pinfo.get("python") or "").strip()
    script_path = str(pinfo.get("script_path") or "").strip()
    listen_ports = pinfo.get("listen_ports")
    listen_host = str(pinfo.get("listen_host") or "0.0.0.0")

    # Determine peer config locally or on penultimate hop (for v0.7 / v0.4 compatibility)
    peer_cfg = (state.get("peers") or {}).get(target)
    penultimate_hop = via[-2] if len(via) >= 2 else ""
    if not peer_cfg and penultimate_hop and not _is_local_target(penultimate_hop, state):
        hop_ping = send_action(penultimate_hop, "ping", {}, timeout=15.0)
        hop_info = (hop_ping.get("result") or {}) if hop_ping.get("ok") else {}
        hop_list = send_action(penultimate_hop, "peers_list", {}, timeout=15.0)
        if hop_list.get("ok"):
            peer_cfg = ((hop_list.get("result") or {}).get("peers") or {}).get(target)
        if peer_cfg and peer_cfg.get("type") in ("http", "e2e_relay") and not hop_info.get("code_hash"):
            return {
                "error": (
                    f"intermediate hop '{penultimate_hop}' is running v{hop_info.get('version', 'old')} (< 0.8.0); "
                    f"upgrade '{penultimate_hop}' first (or run `rmcp :upgrade --all`) so it can probe candidate ports"
                )
            }

    if isinstance(listen_ports, list):
        is_http = len(listen_ports) > 0
        primary_port = int(listen_ports[0]) if is_http else 0
        # Prefer configured primary port from peer URL if node currently holds multiple ports
        if is_http and peer_cfg:
            u = peer_cfg.get("url") or peer_cfg.get("dst_url") or ""
            if u:
                up = urllib.parse.urlsplit(str(u)).port
                if up:
                    primary_port = int(up)
    else:
        ptype = (peer_cfg or {}).get("type", "")
        is_http = ptype in ("http", "e2e_relay")
        u = (peer_cfg or {}).get("url") or (peer_cfg or {}).get("dst_url") or ""
        primary_port = int(urllib.parse.urlsplit(str(u)).port or 7777) if is_http else 0

    if not py_exe:
        env_resp = send_action(target, "env", {}, timeout=15.0)
        if env_resp.get("ok"):
            py_exe = str(((env_resp.get("result") or {}).get("python") or {}).get("executable") or "")
    if not py_exe:
        py_exe = "python" if pinfo.get("is_windows") else "python3"

    if not script_path:
        if not is_http and peer_cfg and peer_cfg.get("remote_path"):
            rp = str(peer_cfg["remote_path"])
            if rp.startswith("~"):
                env_resp = send_action(target, "env", {}, timeout=15.0)
                home = str((env_resp.get("result") or {}).get("home") or "")
                if home:
                    rp = home.rstrip("/\\") + "/" + rp[2:]
            script_path = rp
        else:
            cwd = str(pinfo.get("cwd") or "")
            probe_one = (
                f'"{py_exe}" -c "import pathlib; cwd=pathlib.Path(r\'{cwd}\'); '
                "cands=[cwd/'agent.py',cwd/'rmcp.py',pathlib.Path.home()/'.rmcp'/'rmcp.py']; "
                "found=[str(p) for p in cands if p.is_file()]; "
                "print('RMCP_SP:'+(found[0] if found else str(cwd/'rmcp.py')))\""
            )
            ex = send_action(target, "exec", {"command": probe_one, "timeout": 10}, timeout=15.0)
            out_txt = str(((ex.get("result") or {}).get("stdout")) or "")
            for ln in out_txt.splitlines():
                if "RMCP_SP:" in ln:
                    script_path = ln.split("RMCP_SP:", 1)[1].strip()
                    break
            if not script_path:
                sep = "\\" if pinfo.get("is_windows") else "/"
                clean_cwd = cwd.rstrip("/\\") if cwd else ""
                script_path = f"{clean_cwd}{sep}agent.py" if clean_cwd else "~/.rmcp/rmcp.py"

    return {
        "is_http": is_http,
        "primary_port": primary_port,
        "listen_host": listen_host,
        "py_exe": py_exe,
        "script_path": script_path,
    }


def _upgrade_single_target(
    target: str,
    candidate_ports: list[int],
    force: bool = False,
    state: dict | None = None,
) -> dict:
    """Blue-Green upgrade `target` with external verification gate and primary-port reclaim."""
    st = state or load_router_state()
    if _is_local_target(target, st):
        return {
            "ok": True,
            "target": target,
            "status": "local_self",
            "version": VERSION,
            "code_hash": CODE_HASH,
        }

    ping_resp = send_action(target, "ping", {}, timeout=20.0)
    if not ping_resp.get("ok"):
        return {"ok": False, "target": target, "error": f"unreachable: {ping_resp.get('error')}"}

    pinfo = ping_resp.get("result") or {}
    via = list(ping_resp.get("via") or [target])
    old_version = str(pinfo.get("version") or "unknown")
    old_hash = str(pinfo.get("code_hash") or "")
    blue_pid = int(pinfo.get("pid") or 0)
    is_win = bool(pinfo.get("is_windows") or str(pinfo.get("platform", "")).startswith("win"))

    layout = _discover_target_daemon_layout(target, pinfo, via, st)
    if layout.get("error"):
        return {"ok": False, "target": target, "error": layout["error"]}

    is_http = bool(layout["is_http"])
    primary_port = int(layout["primary_port"])
    listen_host = str(layout["listen_host"])
    py_exe = str(layout["py_exe"])
    install_path = str(layout["script_path"])

    if not force and old_hash == CODE_HASH:
        if not is_http or primary_port in (pinfo.get("listen_ports") or [primary_port]):
            return {
                "ok": True,
                "target": target,
                "status": "up_to_date",
                "version": old_version,
                "code_hash": old_hash,
                "pid": blue_pid,
                "port": primary_port if is_http else None,
                "install_path": install_path,
            }

    my_bytes = _artifact_bytes()

    # Path A: SSH / local:// stdio peer (no persistent HTTP listener port to swap)
    if not is_http:
        stage_path = f"{install_path}.stage.{CODE_HASH}.py"
        up = _upload_bytes_to_target(target, my_bytes, stage_path)
        if not up.get("ok"):
            return {"ok": False, "target": target, "error": up.get("error")}

        q_py = f'"{py_exe}"' if " " in py_exe else py_exe
        ver_cmd = f'{q_py} "{stage_path}" --version'
        ver_res = send_action(target, "exec", {"command": ver_cmd, "timeout": 15}, timeout=20.0)
        ver_out = str(((ver_res.get("result") or {}).get("stdout")) or "").strip()
        if not ver_res.get("ok") or (ver_res.get("result") or {}).get("exit_code") != 0 or VERSION not in ver_out:
            send_action(
                target,
                "exec",
                {"command": f'{q_py} -c "import pathlib; pathlib.Path(r\'{stage_path}\').unlink(missing_ok=True)"'},
                timeout=10.0,
            )
            return {
                "ok": False,
                "target": target,
                "rolled_back": True,
                "error": f"staged Green syntax/version check failed: {ver_out or ver_res.get('error')}",
            }

        swap_cmd = (
            f'{q_py} -c "import os,pathlib,shutil; '
            f"s=pathlib.Path(r'{stage_path}'); d=pathlib.Path(r'{install_path}'); "
            "(shutil.copy2(d, str(d)+'.bak') if d.exists() else None); "
            "os.replace(s, d); print('RMCP_SWAP_OK')\""
        )
        sw_res = send_action(target, "exec", {"command": swap_cmd, "timeout": 15}, timeout=20.0)
        sw_out = str(((sw_res.get("result") or {}).get("stdout")) or "")
        if not sw_res.get("ok") or "RMCP_SWAP_OK" not in sw_out:
            return {"ok": False, "target": target, "error": f"atomic swap failed: {sw_out or sw_res.get('error')}"}

        close_all_stdio_sessions()
        verify_ping = send_action(target, "ping", {}, timeout=20.0)
        vinfo = verify_ping.get("result") or {}
        if not verify_ping.get("ok") or vinfo.get("code_hash") != CODE_HASH:
            return {
                "ok": False,
                "target": target,
                "error": f"post-swap verification mismatch: {verify_ping}",
            }
        return {
            "ok": True,
            "target": target,
            "status": "upgraded",
            "mode": "staged-stdio",
            "old_version": old_version,
            "old_hash": old_hash,
            "new_version": vinfo.get("version"),
            "new_hash": vinfo.get("code_hash"),
            "install_path": install_path,
            "via": verify_ping.get("via") or via,
        }

    # Path B: HTTP Daemon Blue-Green Upgrade + Primary Port Reclaim
    cands = [p for p in candidate_ports if p != primary_port]
    if not cands:
        return {"ok": False, "target": target, "error": f"no candidate ports distinct from primary port {primary_port}"}

    green_port = 0
    if old_hash:
        pf = send_action(target, "pick_free_port", {"host": listen_host, "candidates": cands}, timeout=10.0)
        if not pf.get("ok"):
            return {"ok": False, "target": target, "error": f"pick_free_port failed: {pf.get('error')}"}
        green_port = int((pf.get("result") or {}).get("port") or 0)
    else:
        q_py = f'"{py_exe}"' if " " in py_exe else py_exe
        probe_port_cmd = (
            f'{q_py} -c "import socket; cands={cands!r}; '
            "free=[]; "
            "[((s:=socket.socket()), s.bind(('0.0.0.0', p)), s.close(), free.append(p)) for p in cands if not free]; "
            "print('RMCP_FREE:' + (str(free[0]) if free else '0'))\""
        )
        pr = send_action(target, "exec", {"command": probe_port_cmd, "timeout": 10}, timeout=15.0)
        for ln in str(((pr.get("result") or {}).get("stdout")) or "").splitlines():
            if "RMCP_FREE:" in ln:
                with contextlib.suppress(ValueError):
                    green_port = int(ln.split("RMCP_FREE:", 1)[1].strip())
        if not green_port:
            green_port = cands[0]

    sep = "\\" if (is_win and "\\" in install_path) else "/"
    install_dir = install_path.rsplit(sep, 1)[0] if sep in install_path else "."
    stage_path = f"{install_dir}{sep}.rmcp.stage.{CODE_HASH}.{green_port}.py"
    stage_log = f"{install_dir}{sep}.rmcp.green.{green_port}.log"

    up = _upload_bytes_to_target(target, my_bytes, stage_path)
    if not up.get("ok"):
        return {"ok": False, "target": target, "error": up.get("error")}

    green_cmd = (
        f'"{py_exe}" "{stage_path}" --listen --host {listen_host} '
        f'--port {green_port} --script-path "{install_path}"'
    )
    sp_resp = send_action(
        target,
        "spawn",
        {"command": green_cmd, "cwd": install_dir, "stdout": stage_log, "stderr": stage_log},
        timeout=15.0,
    )
    if not sp_resp.get("ok"):
        return {"ok": False, "target": target, "blue_intact": True, "error": f"spawn Green failed: {sp_resp.get('error')}"}
    spawned_pid = int((sp_resp.get("result") or {}).get("pid") or 0)

    # External End-to-End Verification Gate on green_port BEFORE touching Blue!
    green_verified_pid = 0
    last_green_err = ""
    deadline = time.time() + 9.0
    while time.time() < deadline:
        time.sleep(0.25)
        gp = send_action(target, "ping", {}, timeout=3.0, dst_port=green_port)
        if gp.get("ok"):
            gi = gp.get("result") or {}
            gpid = int(gi.get("pid") or 0)
            if gi.get("code_hash") == CODE_HASH and gpid != blue_pid:
                green_verified_pid = gpid
                break
            last_green_err = f"unexpected instance on port {green_port}: pid={gpid}, hash={gi.get('code_hash')}"
        else:
            last_green_err = str(gp.get("error") or "unreachable")

    if not green_verified_pid:
        log_tail = ""
        lg = send_action(target, "read", {"path": stage_log}, timeout=5.0)
        if lg.get("ok"):
            log_tail = base64.b64decode((lg.get("result") or {}).get("data_b64", "")).decode("utf-8", errors="replace")[-500:]
        if spawned_pid:
            send_action(target, "kill", {"pid": spawned_pid, "signal": "KILL"}, timeout=8.0)
        return {
            "ok": False,
            "target": target,
            "rolled_back": True,
            "blue_intact": True,
            "candidate_port_tried": green_port,
            "error": f"Green verification failed on port {green_port} ({last_green_err}); Blue on :{primary_port} untouched",
            "green_log": log_tail.strip(),
        }

    # Green is verified end-to-end! Promote staged file & arm fast port-reclaim loop on Green
    prep = send_action(
        target,
        "upgrade_prepare_reclaim",
        {
            "install_path": install_path,
            "stage_path": stage_path,
            "reclaim_port": primary_port,
            "green_port": green_port,
            "host": listen_host,
        },
        timeout=15.0,
        dst_port=green_port,
    )
    if not prep.get("ok"):
        if spawned_pid:
            send_action(target, "kill", {"pid": spawned_pid, "signal": "KILL"}, timeout=8.0)
        return {
            "ok": False,
            "target": target,
            "rolled_back": True,
            "blue_intact": True,
            "error": f"upgrade_prepare_reclaim failed on Green: {prep.get('error')}",
        }

    # Shut down Blue on primary_port (Green reclaims primary_port within ~100-200ms)
    send_action(
        target,
        "shutdown",
        {"delay": 0.12, "close_listeners": True},
        timeout=8.0,
        dst_port=primary_port,
    )

    reclaimed_ok = False
    final_via = via
    reclaim_deadline = time.time() + 14.0
    while time.time() < reclaim_deadline:
        time.sleep(0.15)
        rp = send_action(target, "ping", {}, timeout=3.0, dst_port=primary_port)
        if rp.get("ok"):
            ri = rp.get("result") or {}
            if (
                int(ri.get("pid") or 0) == green_verified_pid
                and ri.get("code_hash") == CODE_HASH
                and primary_port in (ri.get("listen_ports") or [primary_port])
            ):
                reclaimed_ok = True
                final_via = list(rp.get("via") or via)
                break

    if not reclaimed_ok:
        return {
            "ok": False,
            "target": target,
            "green_pid": green_verified_pid,
            "fallback_port": green_port,
            "error": (
                f"Green (pid={green_verified_pid}) is alive on fallback port {green_port}, "
                f"but did not reclaim primary port {primary_port} within 14s"
            ),
        }

    # Primary port is verified end-to-end on Green! Release candidate port & clean staging files
    send_action(
        target,
        "upgrade_finalize",
        {
            "release_port": green_port,
            "primary_port": primary_port,
            "stage_path": stage_path,
            "stage_log": stage_log,
        },
        timeout=10.0,
        dst_port=primary_port,
    )

    return {
        "ok": True,
        "target": target,
        "status": "upgraded",
        "mode": "blue-green-http",
        "old_version": old_version,
        "old_hash": old_hash,
        "new_version": VERSION,
        "new_hash": CODE_HASH,
        "blue_pid": blue_pid,
        "green_pid": green_verified_pid,
        "primary_port": primary_port,
        "candidate_port_used": green_port,
        "reclaimed_primary_port": True,
        "install_path": install_path,
        "via": final_via,
    }


def _cli_upload(
    target: str,
    local_path: str,
    remote_path: str,
    cwd: str | None = None,
    timeout: float = 120.0,
) -> int:
    src = Path(local_path).expanduser()
    if not src.is_file():
        sys.stderr.write(f"[rmcp] local file not found: {src}\n")
        return 1

    size = src.stat().st_size
    h = hashlib.sha256()
    with src.open("rb") as f:
        for blk in iter(lambda: f.read(STREAM_CHUNK), b""):
            h.update(blk)
    expected_sha = h.hexdigest()

    offset = 0
    upload_id = secrets.token_hex(6)
    with persistent_stdio_context(), src.open("rb") as f:
        while True:
            chunk = f.read(STREAM_CHUNK)
            eof = (offset + len(chunk)) >= size
            resp = send_action(
                target,
                "upload_chunk",
                {
                    "path": remote_path,
                    "cwd": cwd,
                    "upload_id": upload_id,
                    "offset": offset,
                    "data_b64": base64.b64encode(chunk).decode("ascii"),
                    "finalize": eof,
                    "sha256": expected_sha if eof else None,
                },
                timeout=timeout,
            )
            if not resp.get("ok"):
                sys.stderr.write(f"[rmcp] upload failed at offset {offset}: {resp.get('error')}\n")
                return 1
            offset += len(chunk)
            if eof:
                res = resp.get("result") or {}
                via_str = " -> ".join(resp.get("via") or [target])
                print(
                    f"[rmcp] uploaded {src} -> {target}:{res.get('path', remote_path)} "
                    f"({res.get('bytes', size)} bytes, sha256={res.get('sha256', expected_sha)[:12]}..., via {via_str})"
                )
                return 0


# BEGIN src/transfer.py
"""Own the download lock, resumable state, and verified publication."""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import time


def _fmt_download_progress(done: int, total: int | None, elapsed: float, session_bytes: int) -> str:
    bps = session_bytes / max(elapsed, 1e-6)
    if bps >= 1024 * 1024:
        speed_s = f"{bps / (1024 * 1024):.1f} MB/s"
    elif bps >= 1024:
        speed_s = f"{bps / 1024:.1f} KB/s"
    else:
        speed_s = f"{bps:.0f} B/s"

    if total is not None and total >= 0:
        if total >= 1024 * 1024:
            size_s = f"{done / (1024 * 1024):.1f}/{total / (1024 * 1024):.1f} MB"
        elif total >= 1024:
            size_s = f"{done / 1024:.1f}/{total / 1024:.1f} KB"
        else:
            size_s = f"{done}/{total} B"
        pct = (done * 100.0 / total) if total > 0 else 100.0
        return f"[rmcp] download {size_s} ({pct:.1f}%, {speed_s})\n"

    if done >= 1024 * 1024:
        size_s = f"{done / (1024 * 1024):.1f} MB"
    elif done >= 1024:
        size_s = f"{done / 1024:.1f} KB"
    else:
        size_s = f"{done} B"
    return f"[rmcp] download {size_s} ({speed_s})\n"


def download(
    send_action, persistent_stdio_context, chunk_size,
    target: str,
    remote_path: str,
    local_path: str,
    cwd: str | None = None,
    timeout: float = 120.0,
    resume: bool = True,
) -> int:
    dst = Path(local_path).expanduser()
    dst.parent.mkdir(parents=True, exist_ok=True)
    # Never unlink the lock: waiters must always lock the same inode.
    try:
        with Path(f"{dst}.rmcp.lock").open("a+b") as lock:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return _download_locked(send_action, persistent_stdio_context, chunk_size, target, remote_path, dst, cwd, timeout, resume)
    except OSError as exc:
        sys.stderr.write(f"[rmcp] download destination busy or inaccessible: {exc}\n")
        return 1


def _download_locked(send_action, persistent_stdio_context, chunk_size, target, remote_path, dst, cwd, timeout, resume):
    part = Path(f"{dst}.rmcp.part")
    meta_path = Path(f"{dst}.rmcp.part.meta")

    offset = 0
    resumed_from = 0
    saved_meta: dict | None = None

    if not resume:
        for p in (part, meta_path):
            with contextlib.suppress(Exception):
                p.unlink()
    elif part.is_file() and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            meta = None
        if (
            isinstance(meta, dict)
            and meta.get("target") == target
            and meta.get("remote_path") == remote_path
            and meta.get("cwd") == cwd
        ):
            part_size = part.stat().st_size
            saved_total = meta.get("total_size")
            if part_size > 0 and (saved_total is None or (type(saved_total) is int and part_size <= saved_total)):
                offset = part_size
                resumed_from = part_size
                saved_meta = meta

    h = hashlib.sha256()
    remote_sha = ""
    via_str = target
    started_at = time.monotonic()
    last_progress_ts = started_at
    meta_written = False
    f_handle = None

    def _close_handle() -> None:
        nonlocal f_handle
        if f_handle is not None:
            with contextlib.suppress(Exception):
                f_handle.close()
            f_handle = None

    def _cleanup_partial() -> None:
        _close_handle()
        for p in (part, meta_path):
            with contextlib.suppress(Exception):
                p.unlink()

    try:
        with persistent_stdio_context():
            while True:
                resp = send_action(
                    target,
                    "download_chunk",
                    {"path": remote_path, "cwd": cwd, "offset": offset, "length": chunk_size},
                    timeout=timeout,
                )
                if not resp.get("ok"):
                    if offset == 0:
                        _cleanup_partial()
                    hint = " (partial file kept for resume)" if offset > 0 and part.is_file() and meta_path.is_file() else ""
                    sys.stderr.write(f"[rmcp] download failed at offset {offset}: {resp.get('error')}{hint}\n")
                    return 1
                via_str = " -> ".join(resp.get("via") or [target])
                res = resp.get("result") or {}
                cur_total = res.get("total_size")
                cur_mtime = res.get("mtime")

                if saved_meta is not None:
                    saved_total = saved_meta.get("total_size")
                    saved_mtime = saved_meta.get("mtime")
                    changed = (
                        (cur_total is not None and saved_total is not None and int(cur_total) != int(saved_total))
                        or (cur_mtime is not None and saved_mtime is not None and cur_mtime != saved_mtime)
                        or (cur_total is not None and offset > int(cur_total))
                    )
                    saved_meta = None
                    if changed:
                        sys.stderr.write(
                            "[rmcp] remote file changed (size/mtime mismatch), restarting download from offset 0\n"
                        )
                        _cleanup_partial()
                        offset = 0
                        resumed_from = 0
                        started_at = time.monotonic()
                        last_progress_ts = started_at
                        h = hashlib.sha256()
                        continue
                    f_handle = part.open("r+b")
                    f_handle.seek(offset)
                    f_handle.truncate(offset)
                elif f_handle is None:
                    f_handle = part.open("wb")

                if not meta_written:
                    meta_doc = {
                        "target": target,
                        "remote_path": remote_path,
                        "cwd": cwd,
                        "total_size": cur_total,
                        "mtime": cur_mtime,
                    }
                    if meta_path.exists():
                        meta_path.unlink()
                    try:
                        meta_path.write_text(json.dumps(meta_doc, ensure_ascii=False), encoding="utf-8")
                    except OSError:
                        sys.stderr.write("[rmcp] resume metadata unavailable; cannot resume this transfer\n")
                    meta_written = True

                chunk = base64.b64decode(res.get("data_b64", ""))
                if chunk:
                    f_handle.write(chunk)
                    f_handle.flush()
                    if resumed_from == 0:
                        h.update(chunk)
                    offset += len(chunk)

                done_flag = bool(res.get("eof")) or not chunk
                now = time.monotonic()
                if done_flag or (now - last_progress_ts) >= 2.0:
                    sys.stderr.write(
                        _fmt_download_progress(
                            offset,
                            int(cur_total) if cur_total is not None else None,
                            now - started_at,
                            offset - resumed_from,
                        )
                    )
                    sys.stderr.flush()
                    last_progress_ts = now

                if done_flag:
                    remote_sha = res.get("sha256", "")
                    break

        _close_handle()
        if resumed_from > 0:
            h = hashlib.sha256()
            with part.open("rb") as rf:
                for blk in iter(lambda: rf.read(chunk_size), b""):
                    h.update(blk)
        got_sha = h.hexdigest()
        if not remote_sha or (cur_total is not None and offset != int(cur_total)):
            _cleanup_partial()
            sys.stderr.write("[rmcp] incomplete or missing remote sha256; destination unchanged\n")
            return 1
        if got_sha != remote_sha.lower():
            _cleanup_partial()
            sys.stderr.write(f"[rmcp] sha256 mismatch: local={got_sha} != remote={remote_sha}\n")
            return 1
        os.replace(part, dst)
        with contextlib.suppress(Exception):
            meta_path.unlink()
        print(
            f"[rmcp] downloaded {target}:{remote_path} -> {dst} "
            f"({offset} bytes, sha256={got_sha[:12]}..., via {via_str})"
        )
        return 0
    except Exception as e:
        if offset == 0:
            _cleanup_partial()
        hint = " (partial file kept for resume)" if offset > 0 and part.is_file() and meta_path.is_file() else ""
        sys.stderr.write(f"[rmcp] download error: {e}{hint}\n")
        return 1
    finally:
        _close_handle()

# END src/transfer.py


def _cli_download(
    target: str,
    remote_path: str,
    local_path: str,
    cwd: str | None = None,
    timeout: float = 120.0,
    resume: bool = True,
) -> int:
    return download(send_action, persistent_stdio_context, STREAM_CHUNK,
                    target, remote_path, local_path, cwd, timeout, resume)


def _print_help() -> None:
    print(
        f"""rmcp v{VERSION} ({CODE_HASH}) — Unified Multi-Hop Mesh Router & CLI for remote-mcp

Usage:
  rmcp                                    Start interactive REPL (in a TTY; prints help for bots)
  rmcp -i | :repl [target]                Start interactive shell with persistent multi-hop pipes
  rmcp <command...>                       Run shell command on active remote node (cwd preserved)
  rmcp --to <node> <command...>           Run one-shot command on <node> without switching active
  rmcp --shell <name> <command...>        Run command via specified shell (overrides node default_shell)
  rmcp --timeout <sec> <command...>       Override command/transfer timeout in seconds (default: 120s)
  rmcp --session <name> <command...>      Pin an explicit caller session scope (overrides auto-scope)
  rmcp :<mgmt-cmd> [args...]              Execute rmcp mesh/node management command
                                          (pass :<mgmt-cmd> and args separately; do NOT quote together)

Mesh & Routing Commands:
  :repl | :shell [target]                 Enter interactive REPL (inside REPL: :q / exit, !<cmd>)
  :local <command...>                     Run a command on THIS local machine without switching :use
  :default-shell [<node> [<shell>|clear]] List, inspect, set, or clear per-node default shell
                                          Built-ins: cmd, powershell, pwsh, bash, sh, zsh
                                          (extend via top-level "shells" map in router.json)
  :id [--alias <name>] [--show-token]     Show node_id, code_hash, alias, and caller session
  :sessions [--clear|--clear-all]         List (or clear) isolated per-caller sessions on this host
  :nodes | :peers | :routes [target]      Show local (or remote node's) known peers & cached routes
  :connect <alias> [endpoint] [options]   Connect & record a peer edge (SSH, HTTP, or Blind Relay)
      Endpoints:  ssh://user@host[:port]  |  user@host  |  http://host:port  |  <peer_name>
      Options:    --bootstrap             Copy rmcp.py to SSH host (~/.rmcp/rmcp.py) automatically
                  --token <tok>           Shared token for HTTP / target node
                  --via <hop_node>        Ask <hop_node> to connect using ITS keys/network (multi-hop!)
                  --relay <url_or_peer>   Zero-knowledge E2E blind relay (needs ONLY target --token!)
                  --ports <p1,p2,...>     Candidate ports for HTTP failover (default: 7778,7779,7780)
                  --port <ssh_port>       Override SSH port
                  --remote-path <path>    Custom remote path for rmcp.py on SSH host
  :disconnect <alias> [--via <hop_node>]  Remove a recorded peer edge
  :use <target>                           Switch active target node (alias, node_id, or multi-hop peer)
  :ping [target]                          Probe target and display hop-by-hop `via` path
  :env [target]                           Inspect OS, shells, Python, disk & environment on target
  :upgrade [target|--all] [--ports ...] [--force]
                                          Blue-Green upgrade remote node(s) & reclaim primary port

Daemon, Blind Relay & Self-Healing Commands (for SSH-less / NAT hosts):
  :listen [--port 7777] [--host 0.0.0.0] [--token T] [--dial-token T1,T2]
          [--allow-relay <off|peers|private|CIDR,...>] [--relay-ports 7777,7778,7779,7780]
          [--daemon] [--visible] [--watchdog]
                                          Listen as encrypted HTTP node + hub + optional blind relay
  :dial-token [status|add [T]|remove <T>|rotate-from-admin]
                                          Manage one-way reverse-dial tokens (restricted to /reverse/*)
  :relay [status|off|peers|private|<CIDR,...>] [--ports 7777,7778,7779,7780] [--local]
                                          Inspect or update 2-tier stranger blind-relay policy
  :dial <hub_url> --token <T> [--alias A] [--daemon] [--visible] [--watchdog]
                                          Dial outbound reverse connection to a hub (no inbound port!)
  :autostart [status|on|off] [--port 7777] [--dial <url> --token <T>] [--hidden] [--local]
                                          Configure boot auto-start on target (Windows: minimized visible window by default)

Remote File & Process Commands (work across arbitrary multi-hop chains):
  :pwd                                    Show tracked working directory for active target
  :cd <dir>                               Change tracked working directory for active target
  :read <remote_path>                     Print UTF-8 file from target (<= 8 MiB)
  :write <remote_path> <content>          Atomically write text file on target
  :edit <remote_path> <old> <new>         Replace unique occurrence of <old> with <new> on target
  :upload <local_path> <remote_path>      Stream file to target with SHA-256 verification
  :download <remote_path> <local_path> [--no-resume]
                                          Stream file from target with SHA-256 verification,
                                          auto-resume (.rmcp.part) & stderr progress
  :spawn <command> [--stdout <log_path>]  Start detached background process on target
  :ps                                     List spawned background processes on target
  :kill <pid> [TERM|KILL]                 Terminate a spawned process on target
  :shutdown [--delay 1.0]                 Shut down a remote HTTP/dial daemon cleanly
"""
    )


def _pop_flag(args: list[str], flag: str, has_value: bool = False) -> tuple[bool, str, list[str]]:
    """Extract `--flag` (or `--flag=val`) from args list without rigid position rules."""
    rest: list[str] = []
    found = False
    val = ""
    i = 0
    while i < len(args):
        a = args[i]
        if a == flag:
            found = True
            if has_value and i + 1 < len(args):
                val = args[i + 1]
                i += 2
                continue
            i += 1
            continue
        if has_value and a.startswith(flag + "="):
            found = True
            val = a.split("=", 1)[1]
            i += 1
            continue
        rest.append(a)
        i += 1
    return found, val, rest


def _exec_remote_shell(
    target: str,
    cmd_str: str,
    state: dict,
    exec_timeout: float = 120.0,
    persist_cwd: bool = True,
    explicit_shell: str = "",
) -> int:
    try:
        effective_shell = _resolve_effective_shell(explicit_shell, target, state)
    except ValueError as e:
        sys.stderr.write(f"[rmcp] {e}\n")
        return 2

    cur_cwd = state.get("cwds", {}).get(target) if persist_cwd else str(Path.cwd())
    exec_params: dict = {"command": cmd_str, "cwd": cur_cwd, "timeout": exec_timeout}
    if effective_shell:
        all_shells = get_all_shells(state)
        spec = all_shells[effective_shell]
        if _target_supports_exec_shell(target, state):
            exec_params["shell"] = effective_shell
            custom_shells = normalize_custom_shells(state.get("shells"))
            if effective_shell in custom_shells or effective_shell not in BUILTIN_SHELLS:
                exec_params["shell_spec"] = spec
        else:
            try:
                exec_params["command"] = _wrap_command_for_legacy_remote(
                    cmd_str,
                    effective_shell,
                    spec,
                    target_is_win=_is_target_windows(target, state),
                    target=target,
                )
            except ValueError as e:
                sys.stderr.write(f"[rmcp] {e}\n")
                return 2

    def diagnose(stage, actual="unknown", process="unknown"):
        def label(value):
            return value if isinstance(value, str) and value in BUILTIN_SHELLS else "custom/unknown"
        requested = label(effective_shell) if effective_shell else "default"
        mode = "legacy" if effective_shell and "shell" not in exec_params else "native"
        sys.stderr.write(f"[rmcp] stage={stage} requested={requested} mode={mode} "
                         f"actual={label(actual)} process={process}\n")

    try:
        resp = send_action(target, "exec", exec_params, timeout=exec_timeout + 15.0)
    except KeyboardInterrupt:
        diagnose("cancelled_locally")
        return 130
    except (OSError, EOFError, RuntimeError):
        diagnose("transport")
        return 1
    res = resp.get("result")
    if not resp.get("ok") or not isinstance(res, dict) or "exit_code" not in res:
        diagnose("unconfirmed")
        return 1
    if res.get("exit_code") or res.get("timed_out"):
        stage = res.get("stage")
        process = res.get("process_state")
        diagnose(stage if stage in ("prepare", "launch", "wait", "timeout", "command", "script_missing") else "unknown",
                 res.get("actual_shell"), process if process in ("exited", "not_started", "direct_child_stopped") else "unknown")
    new_cwd = res.get("cwd")
    if persist_cwd and new_cwd and new_cwd != cur_cwd:
        update_caller_session(cwd_updates={target: new_cwd})

    out_s = res.get("stdout") or ""
    err_s = res.get("stderr") or ""
    if out_s:
        sys.stdout.flush()
        sys.stdout.buffer.write(out_s.encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()
    if err_s:
        sys.stderr.flush()
        sys.stderr.buffer.write(err_s.encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()
    if res.get("timed_out"):
        sys.stderr.write(f"\n[rmcp] command timed out after {exec_timeout}s\n")
        return 124
    return int(res.get("exit_code", 0))


def _handle_mgmt_command(
    cmd: str,
    args: list[str],
    explicit_to: str = "",
    exec_timeout: float = 120.0,
    explicit_shell: str = "",
) -> int:
    if cmd not in _MGMT_COMMANDS:
        node_hint = explicit_to or "<node>"
        parts = cmd.split(None, 1)
        head = parts[0] if parts else cmd
        if head == "exec":
            sys.stderr.write(
                f"[rmcp] unknown management command ':{cmd}'.\n"
                f'没有 :exec，直接传命令即可: rmcp --to {node_hint} "<command>"\n'
            )
            return 2
        if len(parts) > 1 and head in _MGMT_COMMANDS:
            example_arg = parts[1].strip() or "<arg>"
            sys.stderr.write(
                f"[rmcp] unknown management command ':{cmd}'.\n"
                f"管理命令 ':{head}' 必须与参数分开传，不要包进同一个引号，"
                f"例如: rmcp --to {node_hint} :{head} {example_arg}\n"
            )
            return 2
        sys.stderr.write(f"[rmcp] unknown management command ':{cmd}'. Run `rmcp :help` for usage.\n")
        return 2

    if cmd == "help":
        _print_help()
        return 0

    if cmd in ("q", "quit", "exit"):
        return 0

    if cmd in ("repl", "shell"):
        init_tgt = args[0] if args else ""
        return run_repl(initial_target=init_tgt, pinned_to=explicit_to, pinned_shell=explicit_shell)

    state = load_router_state()

    if cmd == "default-shell":
        all_shells = get_all_shells(state)
        custom_shells = normalize_custom_shells(state.get("shells"))
        if not args and not explicit_to:
            configured: dict[str, str] = {}
            for k, v in (state.get("peers") or {}).items():
                if isinstance(v, dict) and v.get("default_shell"):
                    configured[k] = str(v["default_shell"])
            for k, v in (state.get("routes") or {}).items():
                if isinstance(v, dict) and v.get("default_shell") and k not in configured:
                    configured[k] = str(v["default_shell"])
            print(
                json.dumps(
                    {
                        "ok": True,
                        "default_shells": configured,
                        "builtin_shells": sorted(BUILTIN_SHELLS.keys()),
                        "custom_shells": sorted(custom_shells.keys()),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if (len(args) == 1 and not explicit_to) or (len(args) == 0 and explicit_to):
            node = args[0] if args else explicit_to
            rec = _find_target_record(node, state)
            if rec is None:
                sys.stderr.write(f"[rmcp] unknown node '{node}' (not found in peers or routes; run `rmcp :nodes`)\n")
                return 1
            ds = str(rec[2].get("default_shell") or "")
            print(
                json.dumps(
                    {"ok": True, "node": rec[1], "default_shell": ds, "effective": ds or "(native default)"},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        node, shell_raw = (args[0], args[1]) if len(args) >= 2 else (explicit_to, args[0])
        shell_s = shell_raw.strip()
        is_clear = shell_s.lower() in SHELL_CLEAR_KEYWORDS
        resolved_shell = ""
        if not is_clear:
            try:
                resolved_shell = resolve_shell_name(shell_s, all_shells)
            except ValueError as e:
                sys.stderr.write(f"[rmcp] {e}\n")
                return 2
        with _STATE_LOCK:
            topo = load_topology_state()
            rec = _find_target_record(node, topo)
            if rec is None:
                sys.stderr.write(f"[rmcp] unknown node '{node}' (not found in peers or routes; run `rmcp :nodes`)\n")
                return 1
            _, key, entry = rec
            if is_clear:
                entry.pop("default_shell", None)
                save_topology_state(topo)
                print(json.dumps({"ok": True, "node": key, "default_shell": "", "cleared": True}, indent=2, ensure_ascii=False))
            else:
                entry["default_shell"] = resolved_shell
                save_topology_state(topo)
                print(json.dumps({"ok": True, "node": key, "default_shell": resolved_shell}, indent=2, ensure_ascii=False))
        return 0

    if cmd == "services":
        do_probe, _, args = _pop_flag(args, "--probe", False)
        reg = ServiceRegistry()
        svcs = reg.probe_all() if do_probe else reg.list_services()
        print(json.dumps({"ok": True, "services": svcs, "digest": reg.services_digest()}, indent=2, ensure_ascii=False))
        return 0

    if cmd == "service-register":
        if len(args) < 3:
            sys.stderr.write("Usage: rmcp :service-register <name> <protocol> <local_endpoint> [health_path]\n")
            return 2
        name, protocol, local_endpoint = args[0], args[1], args[2]
        health_path = args[3] if len(args) > 3 else ""
        entry = ServiceRegistry().register_service(name, protocol, local_endpoint, health_path=health_path)
        print(json.dumps({"ok": True, "service": entry}, indent=2, ensure_ascii=False))
        return 0

    if cmd == "local":
        if not args:
            sys.stderr.write("Usage: rmcp :local <command...>\n")
            return 2
        cmd_str = _format_passthrough_cmd(args, IS_WINDOWS)
        return _exec_remote_shell(
            "self", cmd_str, state, exec_timeout=exec_timeout, persist_cwd=False, explicit_shell=explicit_shell
        )

    if cmd in ("id", "whoami"):
        show_tok, _, args = _pop_flag(args, "--show-token", False)
        _, alias_new, args = _pop_flag(args, "--alias", True)
        if alias_new:
            with _STATE_LOCK:
                topo = load_topology_state()
                topo["alias"] = alias_new
                save_topology_state(topo)
            state = load_router_state()
        info_doc: dict = {
            "version": VERSION,
            "code_hash": CODE_HASH,
            "node_id": state["node_id"],
            "alias": state["alias"],
            "hostname": socket.gethostname(),
            "caller": state["caller"],
            "caller_key": state["caller_key"],
            "active": _resolve_active_target("", state),
            "relay_policy": get_effective_relay_policy(state),
            "state_dir": str(get_state_dir()),
        }
        if show_tok:
            info_doc["token"] = load_or_create_daemon_token()
            dtoks = load_dial_tokens()
            if dtoks:
                info_doc["dial_tokens"] = dtoks
        print(json.dumps(info_doc, indent=2, ensure_ascii=False))
        return 0

    if cmd == "dial-token":
        sub = (args[0].lower() if args else "status")
        if sub == "status":
            dtoks = load_dial_tokens()
            print(
                json.dumps(
                    {
                        "ok": True,
                        "file": str(get_dial_token_path()),
                        "count": len(dtoks),
                        "dial_tokens": dtoks,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        if sub == "add":
            new_tok = args[1].strip() if len(args) > 1 and args[1].strip() else secrets.token_urlsafe(32)
            cur = load_dial_tokens()
            added = new_tok not in cur
            if added:
                cur.append(new_tok)
                save_dial_tokens(cur)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "added": added,
                        "token": new_tok,
                        "count": len(cur),
                        "file": str(get_dial_token_path()),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        if sub in ("remove", "rm", "del"):
            if len(args) < 2 or not args[1].strip():
                sys.stderr.write("Usage: rmcp :dial-token remove <token>\n")
                return 2
            rem_tok = args[1].strip()
            cur = load_dial_tokens()
            kept = [t for t in cur if t != rem_tok]
            removed = len(kept) != len(cur)
            if removed:
                save_dial_tokens(kept)
            print(json.dumps({"ok": True, "removed": removed, "count": len(kept)}, indent=2, ensure_ascii=False))
            return 0
        if sub == "rotate-from-admin":
            res = rotate_admin_to_dial_token()
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        sys.stderr.write("Usage: rmcp :dial-token [status|add [token]|remove <token>|rotate-from-admin]\n")
        return 2

    if cmd == "sessions":
        clear_cur, _, args = _pop_flag(args, "--clear", False)
        clear_all, _, args = _pop_flag(args, "--clear-all", False)
        if clear_all:
            n = clear_caller_sessions()
            print(json.dumps({"ok": True, "cleared": n, "scope": "all"}, indent=2, ensure_ascii=False))
            return 0
        if clear_cur:
            n = clear_caller_sessions(only_key=state["caller_key"])
            print(
                json.dumps(
                    {"ok": True, "cleared": n, "caller_key": state["caller_key"]},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        print(
            json.dumps(
                {
                    "current_caller": state["caller"],
                    "current_caller_key": state["caller_key"],
                    "sessions": list_caller_sessions(current_key=state["caller_key"]),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if cmd in ("nodes", "hosts", "peers", "routes", "status"):
        target = explicit_to or (args[0] if args else "")
        if target and not _is_local_target(target, state):
            resp = send_action(target, "peers_list", {})
            if not resp.get("ok"):
                sys.stderr.write(f"[rmcp] failed to query '{target}': {resp.get('error')}\n")
                return 1
            print(json.dumps(resp, indent=2, ensure_ascii=False))
            return 0
        local_revs = list_reverse_peers()
        if not local_revs:
            hub_info = _find_local_hub_peer(state)
            if hub_info is not None:
                local_revs = _query_local_hub_reverse_peers(hub_info[1])
        summary = {
            "version": VERSION,
            "code_hash": CODE_HASH,
            "node_id": state["node_id"],
            "alias": state["alias"],
            "caller": state["caller"],
            "caller_key": state["caller_key"],
            "active": _resolve_active_target("", state),
            "relay_policy": get_effective_relay_policy(state),
            "peers": {
                k: {pk: pv for pk, pv in v.items() if pk != "token"}
                for k, v in (state.get("peers") or {}).items()
            },
            "routes": state.get("routes") or {},
            "reverse_peers": local_revs,
            "cwds": state.get("cwds") or {},
        }
        default_shells: dict[str, str] = {}
        for k, v in (state.get("peers") or {}).items():
            if isinstance(v, dict) and v.get("default_shell"):
                default_shells[k] = str(v["default_shell"])
        for k, v in (state.get("routes") or {}).items():
            if isinstance(v, dict) and v.get("default_shell") and k not in default_shells:
                default_shells[k] = str(v["default_shell"])
        if default_shells:
            summary["default_shells"] = default_shells
        custom_shells = normalize_custom_shells(state.get("shells"))
        if custom_shells:
            summary["custom_shells"] = sorted(custom_shells.keys())
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if cmd == "connect":
        has_boot, _, args = _pop_flag(args, "--bootstrap", False)
        _, token, args = _pop_flag(args, "--token", True)
        _, via_hop, args = _pop_flag(args, "--via", True)
        _, relay_hop, args = _pop_flag(args, "--relay", True)
        _, rpath, args = _pop_flag(args, "--remote-path", True)
        _, port_s, args = _pop_flag(args, "--port", True)
        _, cports_s, args = _pop_flag(args, "--ports", True)
        ssh_port = int(port_s) if port_s else None
        cand_ports = _parse_port_list(cports_s, DEFAULT_CANDIDATE_PORTS) if cports_s else None

        if len(args) < 1 or (len(args) < 2 and not relay_hop):
            sys.stderr.write(
                "Usage: rmcp :connect <alias> [endpoint] [--bootstrap] [--token T] [--via <hop>] [--relay <relay>]\n"
            )
            return 2
        alias = args[0]
        endpoint = args[1] if len(args) >= 2 else ""
        hop = via_hop or explicit_to
        if hop and not _is_local_target(hop, state):
            resp = send_action(
                hop,
                "peer_add",
                {
                    "alias": alias,
                    "endpoint": endpoint,
                    "token": token,
                    "bootstrap": has_boot,
                    "remote_path": rpath,
                    "ssh_port": ssh_port,
                    "relay": relay_hop,
                    "candidate_ports": cand_ports,
                },
                timeout=90.0,
            )
            if not resp.get("ok"):
                sys.stderr.write(f"[rmcp] remote :connect via '{hop}' failed: {resp.get('error')}\n")
                return 1
            info = resp.get("result") or {}
            # Cache route in shared topology & switch ONLY this caller's active session!
            first_hop = hop if hop in state["peers"] else (state["routes"].get(hop, {}).get("next_hop") or hop)
            with _STATE_LOCK:
                topo = load_topology_state()
                if first_hop in topo["peers"]:
                    topo["routes"][alias] = {
                        "next_hop": first_hop,
                        "path": (resp.get("via") or [hop]) + [alias],
                        "node_id": info.get("node_id", ""),
                        "platform": info.get("platform", ""),
                        "updated_at": int(time.time()),
                        "explicit": True,
                    }
                    topo["peers"].pop(alias, None)
                if not topo.get("default_active"):
                    topo["default_active"] = alias
                save_topology_state(topo)
            update_caller_session(
                active=alias,
                cwd_updates={alias: info["cwd"]} if info.get("cwd") else None,
            )
            print(json.dumps({"ok": True, "via": resp.get("via"), "peer": info}, indent=2, ensure_ascii=False))
            return 0

        try:
            info = connect_peer_local(
                alias=alias,
                endpoint=endpoint,
                token=token,
                bootstrap=has_boot,
                remote_path=rpath,
                ssh_port=ssh_port,
                relay=relay_hop,
                candidate_ports=cand_ports,
            )
            update_caller_session(
                active=alias,
                cwd_updates={alias: info["cwd"]} if info.get("cwd") else None,
            )
            print(json.dumps({"ok": True, "active": alias, "peer": info}, indent=2, ensure_ascii=False))
            return 0
        except Exception as e:
            sys.stderr.write(f"[rmcp] :connect failed: {e}\n")
            return 1

    if cmd in ("disconnect", "rm"):
        _, via_hop, args = _pop_flag(args, "--via", True)
        if not args:
            sys.stderr.write("Usage: rmcp :disconnect <alias> [--via <hop>]\n")
            return 2
        alias = args[0]
        hop = via_hop or explicit_to
        if hop and not _is_local_target(hop, state):
            resp = send_action(hop, "peer_remove", {"alias": alias})
            if not resp.get("ok"):
                sys.stderr.write(f"[rmcp] :disconnect via '{hop}' failed: {resp.get('error')}\n")
                return 1
            print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
            return 0
        res = execute_local_action("peer_remove", {"alias": alias})
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    if cmd in ("use", "to"):
        if not args:
            cur = _resolve_active_target("", state)
            print(
                f"[rmcp] active target: {cur} "
                f"(cwd: {state.get('cwds', {}).get(cur, '(default)')}, caller: {state['caller']})"
            )
            return 0
        target = args[0]
        if _is_local_target(target, state):
            update_caller_session(active="self")
            print(f"[rmcp] switched active target -> self ({state['node_id']}, caller={state['caller']})")
            return 0
        resp = send_action(target, "ping", {}, timeout=30.0)
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] cannot reach '{target}': {resp.get('error')}\n")
            return 1
        info = resp.get("result") or {}
        init_cwd = {target: info["cwd"]} if (info.get("cwd") and target not in state.get("cwds", {})) else None
        update_caller_session(active=target, cwd_updates=init_cwd)
        via_str = " -> ".join(resp.get("via") or [target])
        print(
            f"[rmcp] switched active target -> {target} "
            f"(node={info.get('node_id')}, platform={info.get('platform')}, via={via_str}, caller={state['caller']})"
        )
        return 0

    if cmd == "listen":
        is_daemon, _, args = _pop_flag(args, "--daemon", False)
        is_visible, _, args = _pop_flag(args, "--visible", False)
        is_wd, _, args = _pop_flag(args, "--watchdog", False)
        standby_busy, _, args = _pop_flag(args, "--standby-if-busy", False)
        _, host_s, args = _pop_flag(args, "--host", True)
        _, port_s, args = _pop_flag(args, "--port", True)
        _, tok_s, args = _pop_flag(args, "--token", True)
        dial_toks_cli: list[str] = []
        while True:
            has_dt, dt_val, args = _pop_flag(args, "--dial-token", True)
            if not has_dt:
                break
            dial_toks_cli.extend(_split_token_values(dt_val))
        _, alias_s, args = _pop_flag(args, "--alias", True)
        _, allow_relay_s, args = _pop_flag(args, "--allow-relay", True)
        _, relay_ports_s, args = _pop_flag(args, "--relay-ports", True)
        _, script_override_s, args = _pop_flag(args, "--script-path", True)
        _, mesh_port_s, args = _pop_flag(args, "--mesh-port", True)
        host = host_s or "0.0.0.0"
        port = int(port_s) if port_s else 7777
        mesh_port = int(mesh_port_s) if mesh_port_s else 0
        if script_override_s:
            global _EFFECTIVE_SCRIPT_PATH
            _EFFECTIVE_SCRIPT_PATH = Path(script_override_s).resolve()
        tok = tok_s or load_or_create_daemon_token()
        if alias_s:
            with _STATE_LOCK:
                topo = load_topology_state()
                topo["alias"] = alias_s
                save_topology_state(topo)
        child_args = ["--listen", "--host", host, "--port", str(port)]
        if tok_s:
            child_args.extend(["--token", tok_s])
        if dial_toks_cli:
            child_args.extend(["--dial-token", ",".join(dial_toks_cli)])
        if allow_relay_s:
            child_args.extend(["--allow-relay", allow_relay_s])
        if relay_ports_s:
            child_args.extend(["--relay-ports", relay_ports_s])
        if script_override_s:
            child_args.extend(["--script-path", script_override_s])
        if mesh_port > 0:
            child_args.extend(["--mesh-port", str(mesh_port)])
        if standby_busy:
            child_args.append("--standby-if-busy")
        if is_wd:
            child_args = ["--watchdog", *child_args]
        if is_daemon:
            log_p = get_state_dir() / f"listen-{port}.log"
            pid = _spawn_detached_self(child_args, log_p, visible=is_visible)
            eff_dtoks = load_dial_tokens(extra=dial_toks_cli)
            out_doc: dict = {
                "ok": True,
                "pid": pid,
                "host": host,
                "port": port,
                "token": tok,
                "code_hash": CODE_HASH,
                "log": str(log_p),
            }
            if eff_dtoks:
                out_doc["dial_tokens_count"] = len(eff_dtoks)
            if is_visible:
                out_doc["window"] = "minimized-no-activate" if IS_WINDOWS else "daemon"
            if allow_relay_s:
                out_doc["allow_relay"] = allow_relay_s
            print(json.dumps(out_doc, indent=2, ensure_ascii=False))
            return 0
        if is_wd:
            run_watchdog(child_args[1:])
        else:
            run_http_listener(
                host=host,
                port=port,
                token=tok,
                allow_relay=allow_relay_s,
                relay_ports=relay_ports_s,
                script_path_override=script_override_s,
                standby_if_busy=standby_busy,
                mesh_port=mesh_port,
                dial_tokens=dial_toks_cli,
            )
        return 0

    if cmd == "upgrade":
        all_flag, _, args = _pop_flag(args, "--all", False)
        force_flag, _, args = _pop_flag(args, "--force", False)
        _, ports_s, args = _pop_flag(args, "--ports", True)
        cand_ports = _parse_port_list(ports_s, DEFAULT_CANDIDATE_PORTS)

        if all_flag:
            # Topological order: direct peers first, then multi-hop routes sorted by path length
            direct_targets = sorted((state.get("peers") or {}).keys())
            routed_items = sorted(
                (state.get("routes") or {}).items(),
                key=lambda kv: len((kv[1] or {}).get("path") or []),
            )
            targets = [*direct_targets, *[k for k, _ in routed_items if k not in direct_targets]]
            if not targets:
                print(json.dumps({"ok": True, "upgraded": [], "note": "no configured remote nodes"}, indent=2))
                return 0
            results = []
            any_err = False
            for tgt in targets:
                r = _upgrade_single_target(tgt, cand_ports, force=force_flag, state=state)
                results.append(r)
                if not r.get("ok"):
                    any_err = True
            print(json.dumps({"ok": not any_err, "results": results}, indent=2, ensure_ascii=False))
            return 1 if any_err else 0

        tgt = explicit_to or (args[0] if args else _resolve_active_target("", state))
        res = _upgrade_single_target(tgt, cand_ports, force=force_flag, state=state)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if cmd == "dial":
        is_daemon, _, args = _pop_flag(args, "--daemon", False)
        is_visible, _, args = _pop_flag(args, "--visible", False)
        is_wd, _, args = _pop_flag(args, "--watchdog", False)
        _, tok_s, args = _pop_flag(args, "--token", True)
        _, alias_s, args = _pop_flag(args, "--alias", True)
        _, via_hop, args = _pop_flag(args, "--via", True)
        if not args or not tok_s:
            sys.stderr.write("Usage: rmcp :dial <hub_url> --token <token> [--alias <name>] [--daemon] [--visible] [--watchdog]\n")
            return 2
        hub_url = args[0]
        child_args = ["--dial", hub_url, "--token", tok_s]
        if alias_s:
            child_args.extend(["--alias", alias_s])
        if is_wd:
            child_args = ["--watchdog", *child_args]
        hop = via_hop or explicit_to
        if hop and not _is_local_target(hop, state):
            # Spawn reverse dialer on a remote node!
            rcmd = subprocess.list2cmdline([ "python", "~/.rmcp/rmcp.py", *child_args ])
            resp = send_action(hop, "spawn", {"command": rcmd})
            if not resp.get("ok"):
                sys.stderr.write(f"[rmcp] remote :dial failed: {resp.get('error')}\n")
                return 1
            print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
            return 0
        if is_daemon:
            log_p = get_state_dir() / "dial.log"
            pid = _spawn_detached_self(child_args, log_p, visible=is_visible)
            out_dial = {"ok": True, "pid": pid, "hub": hub_url, "alias": alias_s or state["alias"], "log": str(log_p)}
            if is_visible:
                out_dial["window"] = "minimized-no-activate" if IS_WINDOWS else "daemon"
            print(json.dumps(out_dial, indent=2, ensure_ascii=False))
            return 0
        if is_wd:
            run_watchdog(child_args[1:])
        else:
            run_reverse_client(hub_url=hub_url, token=tok_s, alias=alias_s)
        return 0

    # Remaining commands operate on `target` (defaults to active target, or `--local` for autostart)
    is_local_flag, _, args = _pop_flag(args, "--local", False)
    target = "self" if is_local_flag else _resolve_active_target(explicit_to, state)

    if cmd == "relay":
        _, ports_s, args = _pop_flag(args, "--ports", True)
        spec = args[0] if args else "status"
        if _is_local_target(target, state):
            try:
                res = _handle_local_relay_config({"spec": spec, "ports": ports_s or None})
                print(json.dumps(res, indent=2, ensure_ascii=False))
                return 0
            except Exception as e:
                sys.stderr.write(f"[rmcp] :relay error: {e}\n")
                return 1
        resp = send_action(target, "relay_config", {"spec": spec, "ports": ports_s or None})
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :relay failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    if cmd == "autostart":
        _, port_s, args = _pop_flag(args, "--port", True)
        _, host_s, args = _pop_flag(args, "--host", True)
        _, dial_s, args = _pop_flag(args, "--dial", True)
        _, tok_s, args = _pop_flag(args, "--token", True)
        _, alias_s, args = _pop_flag(args, "--alias", True)
        is_hidden, _, args = _pop_flag(args, "--hidden", False)
        mode = args[0] if args else "status"
        resp = send_action(
            target,
            "autostart",
            {
                "mode": mode,
                "port": int(port_s) if port_s else 7777,
                "host": host_s or "0.0.0.0",
                "dial_url": dial_s,
                "dial_token": tok_s,
                "dial_alias": alias_s,
                "hidden": is_hidden,
            },
        )
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :autostart failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    if cmd in ("ping", "env"):
        _, t_s, args = _pop_flag(args, "--timeout", True)
        def_t = 10.0 if cmd == "ping" else 25.0
        tgt = explicit_to or (args[0] if args else target)
        resp = send_action(tgt, cmd, {}, timeout=float(t_s) if t_s else def_t)
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :{cmd} failed on '{tgt}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp, indent=2, ensure_ascii=False))
        return 0

    if cmd == "pwd":
        saved = state.get("cwds", {}).get(target)
        if saved:
            print(saved)
            return 0
        resp = send_action(target, "ping", {})
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :pwd failed on '{target}': {resp.get('error')}\n")
            return 1
        cwd = (resp.get("result") or {}).get("cwd", "")
        print(cwd)
        return 0

    if cmd == "cd":
        path_arg = args[0] if args else ""
        cur_cwd = state.get("cwds", {}).get(target)
        resp = send_action(target, "cd", {"cwd": cur_cwd, "path": path_arg})
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :cd failed on '{target}': {resp.get('error')}\n")
            return 1
        new_cwd = (resp.get("result") or {}).get("cwd", "")
        update_caller_session(cwd_updates={target: new_cwd})
        print(new_cwd)
        return 0

    cur_cwd = state.get("cwds", {}).get(target)

    if cmd == "read":
        if not args:
            sys.stderr.write("Usage: rmcp :read <remote_path>\n")
            return 2
        resp = send_action(target, "read", {"path": args[0], "cwd": cur_cwd})
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :read failed on '{target}': {resp.get('error')}\n")
            return 1
        raw = base64.b64decode((resp.get("result") or {}).get("data_b64", ""))
        sys.stdout.flush()
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        return 0

    if cmd == "write":
        if len(args) < 2:
            sys.stderr.write("Usage: rmcp :write <remote_path> <content>\n")
            return 2
        content = " ".join(args[1:]).encode("utf-8")
        resp = send_action(
            target,
            "write",
            {"path": args[0], "cwd": cur_cwd, "data_b64": base64.b64encode(content).decode("ascii")},
        )
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :write failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    if cmd == "edit":
        if len(args) < 3:
            sys.stderr.write("Usage: rmcp :edit <remote_path> <old_text> <new_text>\n")
            return 2
        resp = send_action(
            target,
            "edit",
            {"path": args[0], "cwd": cur_cwd, "old_text": args[1], "new_text": args[2]},
        )
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :edit failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    if cmd == "upload":
        if len(args) < 2:
            sys.stderr.write("Usage: rmcp :upload <local_path> <remote_path>\n")
            return 2
        return _cli_upload(target, args[0], args[1], cwd=cur_cwd, timeout=exec_timeout)

    if cmd == "download":
        no_resume, _, args = _pop_flag(args, "--no-resume", False)
        if len(args) < 2:
            sys.stderr.write("Usage: rmcp :download <remote_path> <local_path> [--no-resume]\n")
            return 2
        return _cli_download(
            target,
            args[0],
            args[1],
            cwd=cur_cwd,
            timeout=exec_timeout,
            resume=not no_resume,
        )

    if cmd in ("ps", "proclist"):
        resp = send_action(target, "list", {})
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :ps failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    if cmd == "spawn":
        _, out_s, args = _pop_flag(args, "--stdout", True)
        _, err_s, args = _pop_flag(args, "--stderr", True)
        if not args:
            sys.stderr.write("Usage: rmcp :spawn <command...> [--stdout <path>]\n")
            return 2
        cmd_str = _format_passthrough_cmd(args, _is_target_windows(target, state))
        resp = send_action(
            target,
            "spawn",
            {"command": cmd_str, "cwd": cur_cwd, "stdout": out_s or None, "stderr": err_s or None},
        )
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :spawn failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    if cmd == "kill":
        if not args:
            sys.stderr.write("Usage: rmcp :kill <pid> [TERM|KILL]\n")
            return 2
        sig = args[1] if len(args) >= 2 else "TERM"
        resp = send_action(target, "kill", {"pid": int(args[0]), "signal": sig})
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :kill failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    if cmd == "shutdown":
        _, delay_s, args = _pop_flag(args, "--delay", True)
        delay = float(delay_s) if delay_s else 1.0
        resp = send_action(target, "shutdown", {"delay": delay})
        if not resp.get("ok"):
            sys.stderr.write(f"[rmcp] :shutdown failed on '{target}': {resp.get('error')}\n")
            return 1
        print(json.dumps(resp.get("result"), indent=2, ensure_ascii=False))
        return 0

    return 2


# ---------------------------------------------------------------------------
# Interactive REPL Shell (Persistent Multi-Hop Pipes + History + Completion)
# ---------------------------------------------------------------------------

def _is_interactive_tty() -> bool:
    if os.environ.get("RMCP_NO_REPL"):
        return False
    return bool(
        sys.stdin is not None
        and sys.stdout is not None
        and hasattr(sys.stdin, "isatty")
        and hasattr(sys.stdout, "isatty")
        and sys.stdin.isatty()
        and sys.stdout.isatty()
    )


def _enable_windows_vt_ansi() -> bool:
    if not IS_WINDOWS:
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return bool(k32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def _split_repl_args(line: str) -> list[str]:
    """Split a REPL `:mgmt` line into tokens while preserving Windows backslashes `\\`."""
    tokens: list[str] = []
    cur: list[str] = []
    in_token = False
    quote: str | None = None
    i = 0
    n = len(line)

    while i < n:
        ch = line[i]
        if quote is None:
            if ch.isspace():
                if in_token:
                    tokens.append("".join(cur))
                    cur.clear()
                    in_token = False
                i += 1
                continue
            if ch in ("'", '"'):
                quote = ch
                in_token = True
                i += 1
                continue
            cur.append(ch)
            in_token = True
            i += 1
        elif quote == "'":
            if ch == "'":
                quote = None
            else:
                cur.append(ch)
            i += 1
        else:  # double quote '"'
            if ch == '"':
                quote = None
                i += 1
            elif ch == "\\" and i + 1 < n and line[i + 1] == '"':
                cur.append('"')
                i += 2
            else:
                cur.append(ch)
                i += 1

    if in_token:
        tokens.append("".join(cur))
    return tokens


def _shorten_cwd_for_prompt(cwd: str, is_local: bool) -> str:
    if not cwd:
        return "~" if is_local else "."
    if is_local:
        home = str(Path.home())
        if cwd == home:
            return "~"
        if cwd.startswith(home + os.sep):
            cwd = "~" + cwd[len(home) :]
    sep = "\\" if ("\\" in cwd and "/" not in cwd) else "/"
    parts = [p for p in cwd.split(sep) if p]
    if len(parts) > 3 and len(cwd) > 38:
        prefix = cwd[:3] if (len(cwd) >= 3 and cwd[1:3] == ":\\") else (sep if cwd.startswith(sep) else "")
        return f"{prefix}...{sep}{sep.join(parts[-2:])}"
    return cwd


def _format_repl_prompt(target: str, cwd: str, last_rc: int, use_color: bool) -> str:
    is_loc = target in ("self", "local")
    short_cwd = _shorten_cwd_for_prompt(cwd, is_loc)
    rc_part = f" !{last_rc}" if last_rc != 0 else ""
    if not use_color:
        return f"[{target} {short_cwd}{rc_part}]> "
    # Note: \001 / \002 wrap non-printing ANSI codes so readline calculates cursor width accurately
    c_target = "\001\x1b[1;36m\002" if not is_loc else "\001\x1b[1;32m\002"
    c_cwd = "\001\x1b[0;33m\002"
    c_err = "\001\x1b[1;31m\002"
    c_rst = "\001\x1b[0m\002"
    err_seg = f" {c_err}!{last_rc}{c_rst}" if last_rc != 0 else ""
    return f"[{c_target}{target}{c_rst} {c_cwd}{short_cwd}{c_rst}{err_seg}]> "


def _setup_repl_readline():
    try:
        import readline
    except Exception:
        return None, None

    hist_file = get_state_dir() / "repl_history"
    with contextlib.suppress(Exception):
        if hist_file.exists():
            readline.read_history_file(str(hist_file))
        readline.set_history_length(500)

    def _completer(text: str, state_idx: int) -> str | None:
        buf = readline.get_line_buffer().lstrip()
        options: list[str] = []
        if buf.startswith(":") and " " not in buf:
            options = sorted(f":{c}" for c in _MGMT_COMMANDS if f":{c}".startswith(text.lower()))
        elif buf.startswith((":use ", ":to ", ":ping ", ":env ", ":nodes ", ":disconnect ", ":rm ", ":upgrade ")):
            st = load_router_state()
            known = sorted(
                {"self", *st.get("peers", {}).keys(), *st.get("routes", {}).keys()}
            )
            options = [n for n in known if n.startswith(text)]
        return options[state_idx] if state_idx < len(options) else None

    with contextlib.suppress(Exception):
        readline.set_completer_delims(" \t\n")
        readline.set_completer(_completer)
        doc = getattr(readline, "__doc__", "") or ""
        if "libedit" in doc:
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")

    return readline, hist_file


# BEGIN src/options.py
"""Shared leading options. Leave everything after the first command untouched."""


def leading_options(tokens, target, shell, timeout, session=None):
    i = 0
    while i < len(tokens):
        key, equals, value = tokens[i].partition('=')
        if key not in ('--to', '--shell', '--timeout') and not (session is not None and key == '--session'):
            break
        if not equals:
            if i + 1 == len(tokens):
                break
            i += 1
            value = tokens[i]
        if key == '--to':
            target = value
        elif key == '--shell':
            shell = value
        elif key == '--timeout':
            timeout = float(value)
        else:
            session = value
        i += 1
    return i, target, shell, timeout, session

# END src/options.py


def run_repl(
    initial_target: str = "",
    pinned_to: str = "",
    exec_timeout: float = 120.0,
    pinned_shell: str = "",
) -> int:
    """Interactive REPL shell with persistent multi-hop pipes, history, and `:mgmt` commands."""
    is_tty = _is_interactive_tty()
    use_color = bool(is_tty and not os.environ.get("NO_COLOR") and _enable_windows_vt_ansi())
    readline_mod, hist_file = _setup_repl_readline() if is_tty else (None, None)
    last_rc = 0

    with persistent_stdio_context():
        if initial_target:
            rc = _handle_mgmt_command("use", [initial_target])
            if rc != 0:
                return rc
            pinned_to = ""

        state = load_router_state()
        cur_target = _resolve_active_target(pinned_to, state)

        # Warm up remote pipe & fetch initial cwd if unknown
        via_banner = cur_target
        if not _is_local_target(cur_target, state):
            probe = send_action(cur_target, "ping", {}, timeout=15.0)
            if probe.get("ok"):
                pinfo = probe.get("result") or {}
                via_banner = " -> ".join(probe.get("via") or [cur_target])
                if pinfo.get("cwd") and cur_target not in state.get("cwds", {}):
                    update_caller_session(cwd_updates={cur_target: pinfo["cwd"]})
        elif "self" not in state.get("cwds", {}):
            update_caller_session(cwd_updates={"self": str(Path.cwd())})

        if is_tty:
            print(
                f"[rmcp v{VERSION}] interactive mode -> {cur_target} (via {via_banner}) | "
                ":help for commands, !<cmd> for local shell, :q to exit",
                flush=True,
            )

        try:
            while True:
                state = load_router_state()
                cur_target = _resolve_active_target(pinned_to, state)
                cur_cwd = state.get("cwds", {}).get(cur_target) or (
                    str(Path.cwd()) if _is_local_target(cur_target, state) else ""
                )

                try:
                    if is_tty:
                        raw_line = input(_format_repl_prompt(cur_target, cur_cwd, last_rc, use_color))
                    else:
                        raw_line = sys.stdin.readline()
                        if raw_line == "":
                            break
                except KeyboardInterrupt:
                    if is_tty:
                        sys.stdout.write("^C\n")
                        sys.stdout.flush()
                    last_rc = 130
                    continue
                except EOFError:
                    if is_tty:
                        sys.stdout.write("\n")
                        sys.stdout.flush()
                    break

                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                if stripped in (":q", ":quit", ":exit", "exit", "quit"):
                    break

                try:
                    # 1. `!<cmd>` or `:local <cmd>` runs raw command on THIS local machine
                    if stripped.startswith("!"):
                        local_cmd = stripped[1:].strip()
                        if local_cmd:
                            last_rc = _exec_remote_shell(
                                "self", local_cmd, state, exec_timeout=exec_timeout, persist_cwd=False
                            )
                        continue

                    if stripped == ":local" or stripped.startswith(":local "):
                        local_cmd = stripped[len(":local") :].strip()
                        if not local_cmd:
                            sys.stderr.write("Usage: :local <command...>\n")
                            last_rc = 2
                        else:
                            last_rc = _exec_remote_shell(
                                "self", local_cmd, state, exec_timeout=exec_timeout, persist_cwd=False
                            )
                        continue

                    # 2. Check optional leading `--to` / `--timeout` / `--shell` or `:mgmt` command
                    line_to = pinned_to
                    line_timeout = exec_timeout
                    line_shell = pinned_shell
                    if (
                        stripped.startswith("--to")
                        or stripped.startswith("--timeout")
                        or stripped.startswith("--shell")
                    ):
                        parts = _split_repl_args(stripped)
                        idx = 0
                        idx, line_to, line_shell, line_timeout, _ = leading_options(parts, line_to, line_shell, line_timeout)
                        rem_parts = parts[idx:]
                        if not rem_parts:
                            continue
                        mcmd = _detect_mgmt_command(rem_parts[0])
                        if mcmd is not None:
                            last_rc = _handle_mgmt_command(
                                mcmd,
                                rem_parts[1:],
                                explicit_to=line_to,
                                exec_timeout=line_timeout,
                                explicit_shell=line_shell,
                            )
                            if mcmd in ("use", "to", "connect") and last_rc == 0:
                                pinned_to = ""
                            continue
                        tgt = _resolve_active_target(line_to, state)
                        cmd_str = _format_passthrough_cmd(rem_parts, _is_target_windows(tgt, state))
                        last_rc = _exec_remote_shell(
                            tgt, cmd_str, state, exec_timeout=line_timeout, explicit_shell=line_shell
                        )
                        continue

                    tokens = _split_repl_args(stripped) if stripped.startswith(":") else []
                    mgmt_cmd = _detect_mgmt_command(tokens[0]) if tokens else None
                    if mgmt_cmd is not None:
                        if mgmt_cmd in ("repl", "shell"):
                            if len(tokens) > 1:
                                last_rc = _handle_mgmt_command("use", tokens[1:])
                                if last_rc == 0:
                                    pinned_to = ""
                            continue
                        last_rc = _handle_mgmt_command(
                            mgmt_cmd,
                            tokens[1:],
                            explicit_to=line_to,
                            exec_timeout=line_timeout,
                            explicit_shell=line_shell,
                        )
                        sys.stdout.flush()
                        sys.stderr.flush()
                        if mgmt_cmd in ("use", "to", "connect") and last_rc == 0:
                            pinned_to = ""
                        continue

                    # 3. Raw shell command pass-through (pipes |, &&, >, quotes all intact!)
                    last_rc = _exec_remote_shell(
                        cur_target, stripped, state, exec_timeout=line_timeout, explicit_shell=line_shell
                    )
                except KeyboardInterrupt:
                    close_all_stdio_sessions()
                    sys.stderr.write("\n^C [interrupted]\n")
                    last_rc = 130
        finally:
            if readline_mod is not None and hist_file is not None:
                with contextlib.suppress(Exception):
                    hist_file.parent.mkdir(parents=True, exist_ok=True)
                    readline_mod.write_history_file(str(hist_file))

    return last_rc


def cli_main(argv: list[str] | None = None) -> int:
    global _SESSION_OVERRIDE
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        # Backward-compatibility for legacy agent.py supervisory loops (e.g. run-agent.cmd)
        inv_name = Path(sys.argv[0]).name.lower()
        if inv_name in ("agent.py", "remote-agent.py", "agent-server.py"):
            return _handle_mgmt_command(
                "listen", ["--host", "0.0.0.0", "--port", "7777", "--standby-if-busy"]
            )
        if _is_interactive_tty():
            return run_repl()
        _print_help()
        return 0

    # 1. Node daemon / internal transport modes
    if raw[0] == "--stdio-hop":
        return run_stdio_hop()

    if raw[0] == "--stdio-loop":
        return run_stdio_loop()

    if raw[0] == "--watchdog":
        run_watchdog(raw[1:])
        return 0

    if raw[0] == "--listen":
        return _handle_mgmt_command("listen", raw[1:])

    if raw[0] == "--dial":
        return _handle_mgmt_command("dial", raw[1:])

    if raw[0] in ("-h", "--help"):
        _print_help()
        return 0

    if raw[0] in ("-v", "--version"):
        print(f"rmcp {VERSION} ({CODE_HASH})")
        return 0

    # 2. Optional leading `--to <target>`, `--shell <name>`, `--timeout <sec>`, or `--session <name>`
    explicit_to = ""
    explicit_shell = ""
    exec_timeout = 120.0
    sess_override = ""
    idx = 0
    idx, explicit_to, explicit_shell, exec_timeout, sess_override = leading_options(raw, explicit_to, explicit_shell, exec_timeout, sess_override or "")

    prev_sess = _SESSION_OVERRIDE
    if sess_override:
        _SESSION_OVERRIDE = sess_override
    try:
        rem = raw[idx:]
        if not rem:
            if _is_interactive_tty():
                return run_repl(pinned_to=explicit_to, exec_timeout=exec_timeout, pinned_shell=explicit_shell)
            _print_help()
            return 0

        if rem[0] in ("-i", "--repl", "--interactive"):
            init_tgt = rem[1] if len(rem) > 1 else ""
            return run_repl(
                initial_target=init_tgt,
                pinned_to=explicit_to,
                exec_timeout=exec_timeout,
                pinned_shell=explicit_shell,
            )

        # 3. Colon management command (`:use`, `:nodes`, ...) vs normal shell command pass-through
        mgmt_cmd = _detect_mgmt_command(rem[0])
        if mgmt_cmd is not None:
            return _handle_mgmt_command(
                mgmt_cmd,
                rem[1:],
                explicit_to=explicit_to,
                exec_timeout=exec_timeout,
                explicit_shell=explicit_shell,
            )

        state = load_router_state()
        target = _resolve_active_target(explicit_to, state)
        cmd_str = _format_passthrough_cmd(rem, _is_target_windows(target, state))
        return _exec_remote_shell(
            target, cmd_str, state, exec_timeout=exec_timeout, explicit_shell=explicit_shell
        )
    finally:
        _SESSION_OVERRIDE = prev_sess


if __name__ == "__main__":
    raise SystemExit(cli_main())
