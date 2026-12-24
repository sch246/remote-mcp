#!/usr/bin/env bash
set -euo pipefail

# remote-mcp (rmcp) one-line installer / temporary runner / uninstaller
# Usage examples:
#   curl -fsSL https://raw.githubusercontent.com/sch246/remote-mcp/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/sch246/remote-mcp/main/install.sh | bash -s -- --temp
#   curl -fsSL https://raw.githubusercontent.com/sch246/remote-mcp/main/install.sh | bash -s -- --dial http://hub:7777 --token <DIAL_TOKEN> --alias my-box --autostart
#   curl -fsSL https://raw.githubusercontent.com/sch246/remote-mcp/main/install.sh | bash -s -- --uninstall

SOURCE_URL="${RMCP_SOURCE_URL:-https://raw.githubusercontent.com/sch246/remote-mcp/main/rmcp.py}"
INSTALL_DIR="${RMCP_INSTALL_DIR:-$HOME/.rmcp}"
BIN_DIR="${RMCP_BIN_DIR:-$HOME/.local/bin}"

MODE_TEMP=0
MODE_UNINSTALL=0
MODE_PURGE=0
MODE_NO_START=0
MODE_AUTOSTART=0
MODE_WATCHDOG=0
PORT="${RMCP_PORT:-7777}"
HOST="${RMCP_HOST:-0.0.0.0}"
DIAL_URL="${RMCP_DIAL:-}"
TOKEN="${RMCP_TOKEN:-}"
ALIAS_NAME="${RMCP_ALIAS:-}"
ALLOW_RELAY="${RMCP_ALLOW_RELAY:-}"

usage() {
  cat <<'EOF'
rmcp installer & runner

Options:
  --temp                  Temporary foreground mode (isolated temp dir, cleaned on exit/Ctrl+C)
  --port <N>              HTTP listen port (default: 7777)
  --host <ADDR>           HTTP bind host (default: 0.0.0.0)
  --dial <HUB_URL>        Start outbound reverse connection to Hub instead of inbound listener
  --token <TOKEN>         Token for --dial (recommended: Hub one-way dial token) or custom --listen token
  --alias <NAME>          Node alias (default: hostname)
  --allow-relay <POLICY>  Enable blind relay policy on listener (peers|private|<CIDR>)
  --autostart             Enable boot/login autostart (install mode only)
  --watchdog              Supervise daemon with crash-only watchdog (manual stops never restart)
  --no-start              Install/update rmcp CLI only without starting a daemon
  --uninstall             Remove installed rmcp binary and autostart entry
  --purge                 With --uninstall, also remove ~/.config/remote-agent-mcp state directory
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --temp) MODE_TEMP=1; shift ;;
    --uninstall) MODE_UNINSTALL=1; shift ;;
    --purge) MODE_PURGE=1; shift ;;
    --no-start) MODE_NO_START=1; shift ;;
    --autostart) MODE_AUTOSTART=1; shift ;;
    --watchdog) MODE_WATCHDOG=1; shift ;;
    --port) PORT="${2:?missing value for --port}"; shift 2 ;;
    --host) HOST="${2:?missing value for --host}"; shift 2 ;;
    --dial) DIAL_URL="${2:?missing value for --dial}"; shift 2 ;;
    --token) TOKEN="${2:?missing value for --token}"; shift 2 ;;
    --alias) ALIAS_NAME="${2:?missing value for --alias}"; shift 2 ;;
    --allow-relay) ALLOW_RELAY="${2:?missing value for --allow-relay}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[rmcp-install] unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

find_python() {
  local cand
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        echo "$cand"
        return 0
      fi
    fi
  done
  return 1
}

download_rmcp() {
  local dest="$1"
  local url="$SOURCE_URL"
  local sep="?"
  [[ "$url" == *"?"* ]] && sep="&"
  url="${url}${sep}_ts=$(date +%s)"
  mkdir -p "$(dirname "$dest")"
  local tmp="${dest}.tmp.$$"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$tmp"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$tmp" "$url"
  else
    echo "[rmcp-install] error: curl or wget is required" >&2
    return 1
  fi
  chmod 755 "$tmp"
  mv -f "$tmp" "$dest"
}

detect_lan_ip() {
  local py="$1"
  "$py" - <<'PY' 2>/dev/null || echo "127.0.0.1"
import socket
ip = "127.0.0.1"
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    ip = s.getsockname()[0]
    s.close()
except Exception:
    pass
print(ip)
PY
}

if [[ "$MODE_UNINSTALL" -eq 1 ]]; then
  PY="$(find_python || true)"
  if [[ -n "$PY" && -f "$INSTALL_DIR/rmcp.py" ]]; then
    "$PY" "$INSTALL_DIR/rmcp.py" :autostart off --local >/dev/null 2>&1 || true
    "$PY" "$INSTALL_DIR/rmcp.py" --to self :shutdown --delay 0.2 >/dev/null 2>&1 || true
  fi
  rm -f "$BIN_DIR/rmcp" "$INSTALL_DIR/rmcp.py"
  rmdir "$INSTALL_DIR" 2>/dev/null || true
  if [[ "$MODE_PURGE" -eq 1 ]]; then
    rm -rf "${RMCP_STATE_DIR:-$HOME/.config/remote-agent-mcp}"
    echo "[rmcp-install] uninstalled rmcp and purged state directory."
  else
    echo "[rmcp-install] uninstalled rmcp (kept ~/.config/remote-agent-mcp; pass --purge to remove)."
  fi
  exit 0
fi

PY="$(find_python)" || {
  echo "[rmcp-install] error: Python 3.10+ is required (not found in PATH)." >&2
  exit 1
}

if [[ "$MODE_TEMP" -eq 1 ]]; then
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rmcp-temp.XXXXXX")"
  cleanup_tmp() {
    rm -rf "$TMP_DIR"
  }
  trap cleanup_tmp EXIT
  SCRIPT_PATH="$TMP_DIR/rmcp.py"
  download_rmcp "$SCRIPT_PATH"
  export RMCP_STATE_DIR="$TMP_DIR/state"
  mkdir -p "$RMCP_STATE_DIR"

  if [[ -n "$DIAL_URL" ]]; then
    if [[ -z "$TOKEN" ]]; then
      echo "[rmcp-install] error: --dial requires --token <DIAL_TOKEN>" >&2
      exit 2
    fi
    echo "[rmcp-temp] temporary reverse connection (Ctrl+C to disconnect & auto-clean)"
    args=(:dial "$DIAL_URL" --token "$TOKEN")
    [[ -n "$ALIAS_NAME" ]] && args+=(--alias "$ALIAS_NAME")
    exec "$PY" "$SCRIPT_PATH" "${args[@]}"
  fi

  LAN_IP="$(detect_lan_ip "$PY")"
  HOST_ALIAS="${ALIAS_NAME:-$(hostname 2>/dev/null || echo temp-node)}"
  if [[ -z "$TOKEN" ]]; then
    TOKEN="$("$PY" -c 'import secrets; print(secrets.token_urlsafe(32))')"
  fi
  echo "============================================================"
  echo "  rmcp TEMPORARY mode (Ctrl+C to stop & delete temp files)"
  echo "  URL   : http://${LAN_IP}:${PORT}"
  echo "  Token : ${TOKEN}"
  echo "  Connect from controller:"
  echo "    rmcp :connect ${HOST_ALIAS} http://${LAN_IP}:${PORT} --token ${TOKEN}"
  echo "============================================================"
  args=(:listen --host "$HOST" --port "$PORT" --token "$TOKEN")
  [[ -n "$ALIAS_NAME" ]] && args+=(--alias "$ALIAS_NAME")
  [[ -n "$ALLOW_RELAY" ]] && args+=(--allow-relay "$ALLOW_RELAY")
  "$PY" "$SCRIPT_PATH" "${args[@]}"
  exit 0
fi

# Persistent install mode
SCRIPT_PATH="$INSTALL_DIR/rmcp.py"
download_rmcp "$SCRIPT_PATH"
mkdir -p "$BIN_DIR"
ln -sf "$SCRIPT_PATH" "$BIN_DIR/rmcp"

echo "[rmcp-install] installed $SCRIPT_PATH -> $BIN_DIR/rmcp"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "[rmcp-install] note: add $BIN_DIR to PATH (e.g. export PATH=\"$BIN_DIR:\$PATH\")"
fi

if [[ "$MODE_NO_START" -eq 1 ]]; then
  "$PY" "$SCRIPT_PATH" --version
  exit 0
fi

if [[ -n "$DIAL_URL" ]]; then
  if [[ -z "$TOKEN" ]]; then
    echo "[rmcp-install] error: --dial requires --token <DIAL_TOKEN>" >&2
    exit 2
  fi
  dial_args=(:dial "$DIAL_URL" --token "$TOKEN" --daemon)
  [[ -n "$ALIAS_NAME" ]] && dial_args+=(--alias "$ALIAS_NAME")
  [[ "$MODE_WATCHDOG" -eq 1 ]] && dial_args+=(--watchdog)
  "$PY" "$SCRIPT_PATH" "${dial_args[@]}"
  if [[ "$MODE_AUTOSTART" -eq 1 ]]; then
    as_args=(:autostart on --dial "$DIAL_URL" --token "$TOKEN" --local)
    [[ -n "$ALIAS_NAME" ]] && as_args+=(--alias "$ALIAS_NAME")
    "$PY" "$SCRIPT_PATH" "${as_args[@]}"
  fi
  exit 0
fi

# Listener mode: check if an existing listener on $PORT is already alive
if "$PY" - "$PORT" <<'PY' 2>/dev/null
import sys, urllib.request
port = int(sys.argv[1])
with urllib.request.urlopen(f"http://127.0.0.1:{port}/ping", timeout=1.5) as r:
    raise SystemExit(0 if r.status == 200 else 1)
PY
then
  echo "[rmcp-install] existing listener detected on port $PORT; restarting with updated rmcp.py..."
  # Request clean shutdown of existing listener if we hold the local token
  "$PY" "$SCRIPT_PATH" -c "" >/dev/null 2>&1 || true
  "$PY" - "$PORT" "$SCRIPT_PATH" <<'PY' 2>/dev/null || true
import json, pathlib, sys, urllib.request
port = int(sys.argv[1])
tok_path = pathlib.Path.home() / ".config" / "remote-agent-mcp" / "agent.token"
if tok_path.exists():
    tok = tok_path.read_text(encoding="utf-8").strip()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/shutdown",
        data=json.dumps({"delay": 0.1}).encode("utf-8"),
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=2.0).read()
PY
  sleep 0.6
fi

listen_args=(:listen --host "$HOST" --port "$PORT" --daemon)
[[ -n "$TOKEN" ]] && listen_args+=(--token "$TOKEN")
[[ -n "$ALIAS_NAME" ]] && listen_args+=(--alias "$ALIAS_NAME")
[[ -n "$ALLOW_RELAY" ]] && listen_args+=(--allow-relay "$ALLOW_RELAY")
[[ "$MODE_WATCHDOG" -eq 1 ]] && listen_args+=(--watchdog)

OUT_JSON="$("$PY" "$SCRIPT_PATH" "${listen_args[@]}")"

# Verify listener actually came up on $PORT
READY=0
for _ in $(seq 1 20); do
  if "$PY" - "$PORT" <<'PY' 2>/dev/null
import sys, urllib.request
port = int(sys.argv[1])
with urllib.request.urlopen(f"http://127.0.0.1:{port}/ping", timeout=1.0) as r:
    raise SystemExit(0 if r.status == 200 else 1)
PY
  then
    READY=1
    break
  fi
  sleep 0.25
done

if [[ "$READY" -ne 1 ]]; then
  echo "[rmcp-install] error: listener failed to bind port $PORT (check ~/.config/remote-agent-mcp/listen-${PORT}.log)" >&2
  exit 1
fi

if [[ "$MODE_AUTOSTART" -eq 1 ]]; then
  "$PY" "$SCRIPT_PATH" :autostart on --host "$HOST" --port "$PORT" --local >/dev/null
fi

FINAL_TOKEN="$("$PY" -c 'import json, sys; print(json.loads(sys.stdin.read()).get("token", ""))' <<<"$OUT_JSON")"
LAN_IP="$(detect_lan_ip "$PY")"
HOST_ALIAS="${ALIAS_NAME:-$(hostname 2>/dev/null || echo rmcp-node)}"

echo "$OUT_JSON"
echo ""
echo "============================================================"
echo "  rmcp is running on http://${LAN_IP}:${PORT}"
echo "  Token : ${FINAL_TOKEN}"
echo "  Connect from controller:"
echo "    rmcp :connect ${HOST_ALIAS} http://${LAN_IP}:${PORT} --token ${FINAL_TOKEN}"
echo "============================================================"
