#!/usr/bin/env python3
"""Physical-layer Wi-Fi STA+AP roaming & relay agent for mesh nodes (Python 3.10+ stdlib only)."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from typing import Callable


def compute_subnet(robot_num: int) -> str:
    """Return deterministic /24 AP subnet for robot N (1..254): 10.88.<N>.1/24."""
    if not (1 <= robot_num <= 254):
        raise ValueError(f"robot_num must be in 1..254, got {robot_num}")
    return f"10.88.{robot_num}.1/24"


def parent_gateway_ip(parent_num: int) -> str:
    """Return deterministic gateway IP of parent relay robot N."""
    if not (1 <= parent_num <= 254):
        raise ValueError(f"parent_num must be in 1..254, got {parent_num}")
    return f"10.88.{parent_num}.1"


def extract_robot_num(ssid: str) -> int | None:
    """Extract numeric node ID from MESH-RELAY-R<N> or MESH-RELAY-<N>."""
    m = re.search(r"MESH-RELAY-R?(\d+)$", ssid.strip(), re.IGNORECASE)
    if not m:
        return None
    val = int(m.group(1))
    return val if 1 <= val <= 254 else None


@dataclass(frozen=True)
class WifiCandidate:
    ssid: str
    rssi_dbm: float
    hop_to_master: int
    bssid: str = ""
    parent_robot_num: int | None = None


def parse_nmcli_wifi_list(
    raw_output: str,
    beacon_hops: dict[str, int] | None = None,
) -> list[WifiCandidate]:
    """Parse `nmcli -t -f SSID,BSSID,SIGNAL dev wifi list` output into WifiCandidates."""
    hops = beacon_hops or {}
    candidates: list[WifiCandidate] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line:
            continue
        # nmcli terse escapes ':' in BSSID as '\:'
        safe = line.replace("\\:", "__COLON__")
        parts = safe.split(":")
        if len(parts) < 3:
            continue
        ssid = parts[0].strip()
        bssid = parts[1].replace("__COLON__", ":").strip()
        try:
            signal_pct = float(parts[2].strip())
        except ValueError:
            continue
        # Convert nmcli 0..100% signal roughly to dBm (-100 .. -30)
        rssi_dbm = -100.0 + (signal_pct * 0.7)
        if ssid in hops:
            hop = hops[ssid]
        elif ssid.upper().startswith("MESH-ROOT-AP"):
            hop = 0
        else:
            hop = 255
        candidates.append(
            WifiCandidate(
                ssid=ssid,
                rssi_dbm=rssi_dbm,
                hop_to_master=hop,
                bssid=bssid,
                parent_robot_num=extract_robot_num(ssid),
            )
        )
    return candidates


def trigger_rmcp_handshake(gateway_url: str, local_rmcp_port: int = 7777, timeout: float = 3.0) -> dict:
    """Notify local rmcp.py to peer-connect with the newly selected upstream gateway."""
    payload = json.dumps({
        "action": "peer_add",
        "params": {
            "alias": f"upstream-{gateway_url}",
            "endpoint": gateway_url,
            "bootstrap": True,
        },
    }).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{local_rmcp_port}/route",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class WifiRelayAgent:
    """Spanning-tree loop-free Wi-Fi roaming & relay daemon."""

    HYSTERESIS_BONUS_DB = 8.0
    HOP_PENALTY_DB = 12.0
    ROAM_RSSI_THRESHOLD_DBM = -72.0
    STABILITY_CYCLES_REQUIRED = 2

    def __init__(
        self,
        robot_num: int,
        own_ssid: str | None = None,
        initial_hop_to_master: int = 255,
        handshake_cb: Callable[[str], object] | None = None,
    ) -> None:
        self.subnet = compute_subnet(robot_num)
        self.robot_num = robot_num
        self.own_ssid = own_ssid or f"MESH-RELAY-R{robot_num:02d}"
        self.hop_to_master = initial_hop_to_master
        self.current_ap: WifiCandidate | None = None
        self._pending_ssid: str | None = None
        self._pending_cycles = 0
        self._handshake_cb = handshake_cb

    def filter_candidates(self, candidates: list[WifiCandidate]) -> list[WifiCandidate]:
        """Enforce hard spanning-tree loop prevention."""
        valid: list[WifiCandidate] = []
        for c in candidates:
            if not c.ssid or c.ssid == self.own_ssid:
                continue
            if c.hop_to_master >= 255:
                continue
            if c.hop_to_master >= self.hop_to_master:
                continue
            valid.append(c)
        return valid

    def score_candidate(self, candidate: WifiCandidate) -> float:
        """Score(c) = RSSI(c) - 12 * hop(c) + B_current(c)."""
        bonus = (
            self.HYSTERESIS_BONUS_DB
            if (self.current_ap is not None and candidate.ssid == self.current_ap.ssid)
            else 0.0
        )
        return candidate.rssi_dbm - (self.HOP_PENALTY_DB * candidate.hop_to_master) + bonus

    def step(
        self,
        candidates: list[WifiCandidate],
        current_disconnected: bool = False,
    ) -> dict:
        """Execute one 2s roaming evaluation cycle."""
        if current_disconnected:
            self.current_ap = None
            self.hop_to_master = 255
            self._pending_ssid = None
            self._pending_cycles = 0

        valid = self.filter_candidates(candidates)
        if not valid:
            self.current_ap = None
            self.hop_to_master = 255
            self._pending_ssid = None
            self._pending_cycles = 0
            return {"switched": False, "ap": None, "hop_to_master": 255}

        best = max(valid, key=self.score_candidate)

        # Fast reconnect when disconnected
        if self.current_ap is None:
            return self._switch_to(best)

        # Refresh current AP metrics from scan if still visible
        cur_in_scan = next((c for c in valid if c.ssid == self.current_ap.ssid), None)
        if cur_in_scan is None:
            return self._switch_to(best)
        self.current_ap = cur_in_scan
        self.hop_to_master = cur_in_scan.hop_to_master + 1

        if best.ssid == self.current_ap.ssid:
            self._pending_ssid = None
            self._pending_cycles = 0
            return {
                "switched": False,
                "ap": self.current_ap.ssid,
                "hop_to_master": self.hop_to_master,
            }

        cur_score = self.score_candidate(self.current_ap)
        best_score = self.score_candidate(best)
        # Note: cur_score already includes +8 dB hysteresis bonus, so best_score > cur_score
        # guarantees best beats current by > 8 dB!
        if self.current_ap.rssi_dbm < self.ROAM_RSSI_THRESHOLD_DBM and best_score > cur_score:
            if self._pending_ssid == best.ssid:
                self._pending_cycles += 1
            else:
                self._pending_ssid = best.ssid
                self._pending_cycles = 1

            if self._pending_cycles >= self.STABILITY_CYCLES_REQUIRED:
                return self._switch_to(best)
        else:
            self._pending_ssid = None
            self._pending_cycles = 0

        return {
            "switched": False,
            "ap": self.current_ap.ssid,
            "hop_to_master": self.hop_to_master,
        }

    def _switch_to(self, target: WifiCandidate) -> dict:
        self.current_ap = target
        self.hop_to_master = target.hop_to_master + 1
        self._pending_ssid = None
        self._pending_cycles = 0
        gateway_url = None
        if target.parent_robot_num is not None:
            gateway_url = f"http://{parent_gateway_ip(target.parent_robot_num)}:7777"
        elif target.hop_to_master == 0:
            gateway_url = "http://10.88.0.1:7777"
        if gateway_url and self._handshake_cb is not None:
            self._handshake_cb(gateway_url)
        return {
            "switched": True,
            "ap": target.ssid,
            "hop_to_master": self.hop_to_master,
            "gateway_url": gateway_url,
            "subnet": self.subnet,
        }


def run_daemon(robot_num: int, interval_sec: float = 2.0, local_rmcp_port: int = 7777) -> None:
    agent = WifiRelayAgent(
        robot_num=robot_num,
        handshake_cb=lambda gw: trigger_rmcp_handshake(gw, local_rmcp_port=local_rmcp_port),
    )
    while True:
        try:
            proc = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL", "dev", "wifi", "list"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            cands = parse_nmcli_wifi_list(proc.stdout)
            res = agent.step(cands)
            if res.get("switched"):
                print(json.dumps(res), flush=True)
        except Exception:
            pass
        time.sleep(interval_sec)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mesh Wi-Fi Roaming & Relay Agent")
    parser.add_argument("--robot-num", type=int, required=True, help="Robot ID N in 1..254 (10.88.<N>.1/24)")
    parser.add_argument("--interval", type=float, default=2.0, help="Scan interval in seconds")
    parser.add_argument("--rmcp-port", type=int, default=7777, help="Local rmcp HTTP listener port")
    args = parser.parse_args(argv)
    run_daemon(robot_num=args.robot_num, interval_sec=args.interval, local_rmcp_port=args.rmcp_port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
