from __future__ import annotations

import argparse
import hashlib
import json
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from simulator_bridge import SimulatorBridge, find_simulator_dll


REPO_ROOT = Path(__file__).resolve().parents[2]
UI_ROOT = REPO_ROOT / "demo" / "dashboard" / "ui"
RUNTIME_ROOT = REPO_ROOT / "demo" / "runtime"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_SCENARIO_NODE_COUNT = 3
MAX_GROUP_SIZE = 8
OFFLINE_RECOVERY_WAIT_SEC = 4.2
PLACEMENT_WAIT_SEC = 8.0
CLIENT_HEARTBEAT_TIMEOUT_SEC = 180.0
CLIENT_EMPTY_GRACE_SEC = 2.5
CLIENT_MONITOR_INTERVAL_SEC = 1.0
DEFAULT_NODE_NAMES = (
    "alpha",
    "beta",
    "gamma",
    "delta",
    "epsilon",
    "zeta",
    "eta",
    "theta",
    "iota",
    "kappa",
)
SCENARIOS = [
    "overlay",
    "join_growth",
    "message_flow",
    "cover_random_walk",
    "replication_demo",
    "ads_recovery",
    "offline_recovery",
    "overflow_join",
    "hierarchy_scope",
    "hidden_circuit_lab",
]


def ensure_runtime_dirs() -> None:
    RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)


def tail_text(path: Path, max_lines: int = 12) -> str:
    if not path.exists():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])
    except OSError:
        return ""


def read_text(path: Path) -> str:
    if not path.exists():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def timestamp_text(epoch_ms: int | None = None) -> str:
    if epoch_ms is None:
        return time.strftime("%H:%M:%S")
    return time.strftime("%H:%M:%S", time.localtime(epoch_ms / 1000.0))


def short_id(value: str, keep: int = 8) -> str:
    if len(value) <= keep:
        return value
    return value[:keep]


class StaticAssetStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, dict[str, Any]] = {}

    def load(self, relative_path: str, content_type: str) -> dict[str, Any]:
        cached = self._cache.get(relative_path)
        if cached is not None:
            return cached
        source_path = self.root / relative_path
        body = source_path.read_bytes()
        record = {
            "body": body,
            "content_type": content_type,
            "etag": '"' + hashlib.sha256(body).hexdigest()[:16] + '"',
        }
        self._cache[relative_path] = record
        return record


STATIC_ASSETS = StaticAssetStore(UI_ROOT)


class DashboardClientLeaseManager:
    def __init__(self, shutdown_callback: Callable[[str], None]) -> None:
        self._shutdown_callback = shutdown_callback
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._clients: dict[str, float] = {}
        self._ever_had_client = False
        self._empty_since_monotonic: float | None = None
        self._shutdown_reason: str | None = None
        self._thread = threading.Thread(
            target=self._monitor_loop,
            name="dashboard-client-lease-monitor",
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=2.0)

    def open_client(self, client_id: str) -> dict[str, Any]:
        return self._touch_client(client_id)

    def heartbeat_client(self, client_id: str) -> dict[str, Any]:
        return self._touch_client(client_id)

    def close_client(self, client_id: str) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            self._clients.pop(client_id, None)
            active_clients = self._active_client_count_locked(now)
            if active_clients == 0 and self._ever_had_client and self._empty_since_monotonic is None:
                self._empty_since_monotonic = now
            return {
                "ok": True,
                "active_clients": active_clients,
            }

    def _touch_client(self, client_id: str) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now)
            self._clients[client_id] = now
            self._ever_had_client = True
            self._empty_since_monotonic = None
            return {
                "ok": True,
                "active_clients": len(self._clients),
            }

    def _prune_expired_locked(self, now: float) -> None:
        expired = [
            client_id
            for client_id, last_seen in self._clients.items()
            if (now - last_seen) > CLIENT_HEARTBEAT_TIMEOUT_SEC
        ]
        for client_id in expired:
            self._clients.pop(client_id, None)

    def _active_client_count_locked(self, now: float) -> int:
        self._prune_expired_locked(now)
        active_clients = len(self._clients)
        if active_clients > 0:
            self._empty_since_monotonic = None
        elif self._ever_had_client and self._empty_since_monotonic is None:
            self._empty_since_monotonic = now
        return active_clients

    def _monitor_loop(self) -> None:
        while not self._stop_event.wait(CLIENT_MONITOR_INTERVAL_SEC):
            reason = ""
            now = time.monotonic()
            with self._lock:
                if self._shutdown_reason:
                    return
                active_clients = self._active_client_count_locked(now)
                if (
                    self._ever_had_client
                    and active_clients == 0
                    and self._empty_since_monotonic is not None
                    and (now - self._empty_since_monotonic) >= CLIENT_EMPTY_GRACE_SEC
                ):
                    self._shutdown_reason = "dashboard browser tab closed"
                    reason = self._shutdown_reason
            if reason:
                self._shutdown_callback(reason)
                return


class DashboardController:
    def __init__(self, build_dir: Path, host: str = DEFAULT_HOST, rng_seed: int | None = None) -> None:
        ensure_runtime_dirs()
        self.host = host
        self.build_dir = build_dir
        self.dll_path = find_simulator_dll(build_dir)
        self.bridge = SimulatorBridge(
            self.dll_path,
            RUNTIME_ROOT,
            host=host,
            offline_dht=True,
            bypass_timers=False,
            encrypt_demo_traffic=True,
            rng_seed=rng_seed,
        )
        self._lock = threading.RLock()
        self.latest_scenario = "idle"
        self.scenario_notes: list[str] = []
        self.scenario_focus: dict[str, Any] = {}

    def close(self) -> None:
        self.bridge.close()

    def require_ok(self, response: dict[str, Any], context: str) -> dict[str, Any]:
        if not response.get("ok"):
            raise RuntimeError(f"{context}: {response.get('error', 'command failed')}")
        return response.get("result", {})

    def _controller_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self.bridge.controller_snapshot()

    def _controller_summary(self) -> dict[str, Any]:
        with self._lock:
            return self.require_ok(self.bridge.controller_summary(), "controller summary")

    def _node_snapshots_by_name(self) -> dict[str, dict[str, Any]]:
        snapshot = self._controller_snapshot()
        return {
            str(node.get("node_name", "")): node
            for node in snapshot.get("nodes", [])
            if node.get("node_name")
        }

    def snapshot(self, name: str) -> dict[str, Any]:
        normalized = self.normalize_node_name(name)
        return self.require_ok(
            self.bridge.send_node_command(normalized, "snapshot"),
            f"{normalized} snapshot",
        )

    def normalize_node_name(self, raw_name: str) -> str:
        cleaned = "".join(
            ch if (ch.isalnum() or ch in {"-", "_"}) else "-"
            for ch in raw_name.strip()
        ).strip("-_")
        return cleaned or self.suggest_node_name()

    def _known_names(self) -> set[str]:
        summary = self._controller_summary()
        return {
            str(node.get("node_name", ""))
            for node in summary.get("nodes", [])
            if node.get("node_name")
        }

    def suggest_node_name(self) -> str:
        known = self._known_names()
        index = 1
        while True:
            candidate = f"node-{index:02d}"
            if candidate not in known:
                return candidate
            index += 1

    def default_overlay_names(self, count: int) -> list[str]:
        total = max(1, count)
        names: list[str] = []
        for index in range(total):
            if index < len(DEFAULT_NODE_NAMES):
                names.append(DEFAULT_NODE_NAMES[index])
            else:
                names.append(f"node-{index + 1:02d}")
        return names

    def scenario_names(self, prefix: str, count: int) -> list[str]:
        return [f"{prefix}-{index:02d}" for index in range(1, count + 1)]

    def normalize_overlay_names(
        self,
        node_count: int = DEFAULT_SCENARIO_NODE_COUNT,
        names: list[str] | None = None,
    ) -> list[str]:
        if names:
            cleaned: list[str] = []
            for raw_name in names:
                name = self.normalize_node_name(str(raw_name))
                if name and name not in cleaned:
                    cleaned.append(name)
            if cleaned:
                return cleaned
        return self.default_overlay_names(node_count)

    def record_note(self, message: str) -> None:
        self.scenario_notes.insert(0, f"[{timestamp_text()}] {message}")
        del self.scenario_notes[24:]

    def begin_scenario(self, name: str) -> None:
        self.latest_scenario = name
        self.scenario_notes.clear()
        self.scenario_focus = {}
        self.record_note(f"Scenario {name} started.")

    def ensure_node(
        self,
        name: str,
        *,
        auto_group_enabled: bool = True,
        anchor_node: str | None = None,
        cover_traffic_enabled: bool = True,
    ) -> dict[str, Any]:
        normalized = self.normalize_node_name(name)
        args: dict[str, Any] = {
            "auto_group_enabled": auto_group_enabled,
            "cover_traffic_enabled": cover_traffic_enabled,
            "dht_bypass": True,
        }
        if anchor_node:
            args["anchor_node"] = self.normalize_node_name(anchor_node)
        return self.require_ok(
            self.bridge.ensure_node(normalized, **args),
            f"ensure {normalized}",
        )

    def ensure_cover_traffic(self, name: str, enabled: bool = True) -> dict[str, Any]:
        normalized = self.normalize_node_name(name)
        return self.require_ok(
            self.bridge.send_node_command(
                normalized,
                "set_cover_traffic",
                {"enabled": enabled},
            ),
            f"{normalized} cover traffic",
        )

    def set_runtime_options(
        self,
        *,
        bypass_timers: bool | None = None,
        offline_dht: bool | None = None,
        encrypt_demo_traffic: bool | None = None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {}
        if bypass_timers is not None:
            args["bypass_timers"] = bool(bypass_timers)
        if offline_dht is not None:
            args["offline_dht"] = bool(offline_dht)
        if encrypt_demo_traffic is not None:
            args["encrypt_demo_traffic"] = bool(encrypt_demo_traffic)
        if not args:
            return self.dashboard_state()

        self.require_ok(
            self.bridge.command({"cmd": "set_runtime_options", "args": args}),
            "set runtime options",
        )
        if bypass_timers is not None:
            self.record_note(
                f"Timer bypass {'enabled' if bypass_timers else 'disabled'} for the DLL simulator."
            )
        if encrypt_demo_traffic is not None:
            self.record_note(
                f"Demo UDP encryption {'enabled' if encrypt_demo_traffic else 'disabled'}."
            )
        return self.dashboard_state()

    def set_bypass_timers(self, enabled: bool) -> dict[str, Any]:
        return self.set_runtime_options(bypass_timers=enabled)

    def stop_node(self, name: str) -> dict[str, Any]:
        normalized = self.normalize_node_name(name)
        result = self.require_ok(
            self.bridge.send_node_command(normalized, "shutdown"),
            f"{normalized} shutdown",
        )
        self.record_note(f"{normalized} moved to the offline list.")
        return result

    def restart_node(self, name: str) -> dict[str, Any]:
        normalized = self.normalize_node_name(name)
        result = self.ensure_node(normalized, auto_group_enabled=True)
        self.record_note(f"{normalized} restarted and is rejoining its previous group.")
        return result

    def shutdown_all(self) -> dict[str, Any]:
        snapshot = self._controller_snapshot()
        for node in snapshot.get("nodes", []):
            if node.get("state") == "stopped":
                continue
            try:
                self.bridge.send_node_command(str(node.get("node_name", "")), "shutdown")
            except Exception:
                continue
        self.record_note("All nodes were stopped.")
        return self.dashboard_state()

    def reset_all(self) -> dict[str, Any]:
        self.require_ok(self.bridge.reset_all(), "reset simulator")
        self.latest_scenario = "idle"
        self.scenario_notes.clear()
        self.scenario_focus = {}
        return self.dashboard_state()

    def stop_all_nodes(self) -> None:
        self.reset_all()

    def wait_for_node_group(self, name: str, timeout_s: float = PLACEMENT_WAIT_SEC) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        normalized = self.normalize_node_name(name)
        last_snapshot: dict[str, Any] = {}
        while time.time() < deadline:
            last_snapshot = self.snapshot(normalized)
            if last_snapshot.get("group_id"):
                return last_snapshot
            time.sleep(0.2)
        raise RuntimeError(
            f"{normalized} was not placed into a group within {timeout_s:.1f}s"
        )

    def wait_for_nodes_group(
        self,
        names: list[str],
        timeout_s: float = PLACEMENT_WAIT_SEC,
    ) -> dict[str, dict[str, Any]]:
        normalized = [self.normalize_node_name(name) for name in names]
        pending = set(normalized)
        placed: dict[str, dict[str, Any]] = {}
        deadline = time.time() + timeout_s
        while time.time() < deadline and pending:
            summary = self._controller_summary()
            nodes_by_name = {
                str(node.get("node_name", "")): node
                for node in summary.get("nodes", [])
                if node.get("node_name")
            }
            resolved_now: list[str] = []
            for name in pending:
                snapshot = nodes_by_name.get(name, {})
                if snapshot.get("group_id"):
                    placed[name] = snapshot
                    resolved_now.append(name)
            for name in resolved_now:
                pending.discard(name)
            if pending:
                time.sleep(0.2)
        if pending:
            missing = ", ".join(sorted(pending))
            raise RuntimeError(f"{missing} were not placed into groups within {timeout_s:.1f}s")
        return placed

    def _wait_for_group_size(self, group_id: str, member_count: int, timeout_s: float = PLACEMENT_WAIT_SEC) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            snapshot = self._controller_snapshot()
            for group in snapshot.get("groups", []):
                if group.get("group_id") == group_id and int(group.get("member_count", 0)) >= member_count:
                    return
            time.sleep(0.2)
        raise RuntimeError(f"group {short_id(group_id)} did not reach {member_count} members")

    def ensure_overlay(
        self,
        node_count: int = DEFAULT_SCENARIO_NODE_COUNT,
        node_names: list[str] | None = None,
    ) -> dict[str, Any]:
        self.begin_scenario("overlay")
        overlay_names = self.normalize_overlay_names(node_count, node_names)
        placement_results: list[dict[str, Any]] = []
        bootstrap_name = overlay_names[0]
        self.ensure_node(bootstrap_name, auto_group_enabled=True)
        bootstrap_snapshot = self.wait_for_node_group(bootstrap_name)
        self.record_note(f"{bootstrap_name} created the root group.")

        for name in overlay_names[1:]:
            self.ensure_node(name, auto_group_enabled=True)

        placed_nodes = {bootstrap_name: bootstrap_snapshot}
        if len(overlay_names) > 1:
            placed_nodes.update(self.wait_for_nodes_group(overlay_names[1:]))

        for index, name in enumerate(overlay_names):
            placed = placed_nodes[name]
            placement = {
                "name": name,
                "group_id": placed.get("group_id", ""),
                "group_label": placed.get("group_label", ""),
                "placement_mode": placed.get("placement_mode", ""),
                "parent_group_id": placed.get("parent_group_id", ""),
                "parent_group_label": placed.get("parent_group_label", ""),
                "parent_manager_name": placed.get("parent_manager_name", ""),
                "placement_trigger_node_name": placed.get("placement_trigger_node_name", ""),
                "placement_visited_group_count": placed.get("placement_visited_group_count", 0),
            }
            placement_results.append(placement)
            if index > 0:
                self.record_note(
                    f"{name} joined through {placed.get('placement_trigger_node_name', 'replication')} as {placement['placement_mode'] or 'placed'}."
                )
        self.record_note(f"Overlay active with {len(overlay_names)} node(s).")
        self.scenario_focus = {
            "overlay_nodes": overlay_names,
            "placement_results": placement_results,
            "overlay_build_mode": "random-live-replication",
        }
        state = self.dashboard_state()
        state["overlay_nodes"] = overlay_names
        state["overlay_build_mode"] = "random-live-replication"
        state["placement_results"] = placement_results
        return state

    def send_named_message(self, sender: str, receiver: str, message: str) -> None:
        receiver_snapshot = self.snapshot(receiver)
        receiver_id = receiver_snapshot.get("node_id", "")
        if not receiver_id:
            raise RuntimeError(f"{receiver} snapshot missing node_id")
        self.ensure_cover_traffic(sender, True)
        self.ensure_cover_traffic(receiver, True)
        self.require_ok(
            self.bridge.send_node_command(
                self.normalize_node_name(sender),
                "send_message",
                {"peer_id": receiver_id, "message": message},
            ),
            f"{sender} send message",
        )

    def _first_active_names(self, count: int) -> list[str]:
        snapshot = self._controller_snapshot()
        active = [
            str(node.get("node_name", ""))
            for node in snapshot.get("nodes", [])
            if node.get("state") != "stopped"
        ]
        active.sort()
        return active[:count]

    def _unique_scenario_name(self, prefix: str) -> str:
        known = self._known_names()
        index = 1
        while True:
            candidate = f"{prefix}-{index:02d}"
            if candidate not in known:
                return candidate
            index += 1

    def run_join_growth(self) -> dict[str, Any]:
        self.begin_scenario("join_growth")
        names = self.scenario_names("growth", 3)
        for name in names[:2]:
            self.ensure_node(name)
            self.wait_for_node_group(name)
        self.record_note("The initial pair formed the active branch.")
        self.ensure_node(names[2])
        joined = self.wait_for_node_group(names[2])
        self.record_note(f"{names[2]} joined via the placement workflow.")
        self.scenario_focus = {
            "joined_node": names[2],
            "group_id": joined.get("group_id", ""),
            "placement_mode": joined.get("placement_mode", ""),
        }
        state = self.dashboard_state()
        state["join_growth"] = dict(self.scenario_focus)
        return state

    def run_message_flow(
        self,
        node_count: int = DEFAULT_SCENARIO_NODE_COUNT,
        node_names: list[str] | None = None,
    ) -> dict[str, Any]:
        overlay_names = self.normalize_overlay_names(node_count, node_names)
        self.ensure_overlay(len(overlay_names), overlay_names)
        self.begin_scenario("message_flow")
        if len(overlay_names) < 2:
            raise RuntimeError("message_flow requires at least two nodes")
        message = f"Faculty demo message at {timestamp_text()}"
        self.send_named_message(overlay_names[0], overlay_names[1], message)
        self.record_note(f"Delivered a visible payload from {overlay_names[0]} to {overlay_names[1]}.")
        self.scenario_focus = {
            "sender": overlay_names[0],
            "receiver": overlay_names[1],
            "message": message,
        }
        state = self.dashboard_state()
        state["message_flow"] = dict(self.scenario_focus)
        return state

    def run_traffic_lab(
        self,
        source: str,
        target: str,
        query: str,
        burst_count: int = 3,
        include_responses: bool = True,
    ) -> dict[str, Any]:
        active_names = self._first_active_names(2)
        if len(active_names) < 2:
            overlay_names = self.normalize_overlay_names(max(DEFAULT_SCENARIO_NODE_COUNT, 2), None)
            self.ensure_overlay(len(overlay_names), overlay_names)
            active_names = self._first_active_names(2)
        self.begin_scenario("traffic_lab")

        source_name = self.normalize_node_name(source) if source else active_names[0]
        target_name = self.normalize_node_name(target) if target else active_names[1]
        if source_name == target_name:
            raise RuntimeError("Traffic lab requires distinct source and target nodes")

        available = {entry.get("name", "") for entry in self.dashboard_state().get("nodes", [])}
        if source_name not in available:
            raise RuntimeError(f"Unknown source node {source_name}")
        if target_name not in available:
            raise RuntimeError(f"Unknown target node {target_name}")

        normalized_query = (query or "overlay telemetry").strip()[:120]
        burst_total = max(1, min(int(burst_count or 1), 24))
        sent_requests = 0
        sent_responses = 0

        for index in range(burst_total):
            request_payload = (
                f"LAB_HTTP_REQUEST seq={index + 1} "
                f"query=\"{normalized_query}\" "
                f"path=\"/search?q={normalized_query.replace(' ', '+')}\" "
                f"ts=\"{timestamp_text()}\""
            )
            self.send_named_message(source_name, target_name, request_payload)
            sent_requests += 1

            if include_responses:
                response_payload = (
                    f"LAB_HTTP_RESPONSE seq={index + 1} "
                    f"status=200 bytes={256 + (index * 17)} "
                    f"summary=\"synthetic result set for {normalized_query}\""
                )
                self.send_named_message(target_name, source_name, response_payload)
                sent_responses += 1

        self.record_note(
            f"Traffic lab generated {sent_requests} synthetic request(s)"
            + (f" and {sent_responses} synthetic response(s)." if include_responses else ".")
        )
        self.scenario_focus = {
            "source": source_name,
            "target": target_name,
            "query": normalized_query,
            "requests": sent_requests,
            "responses": sent_responses,
            "include_responses": bool(include_responses),
            "mode": "synthetic_web_like_overlay_traffic",
        }
        state = self.dashboard_state()
        state["traffic_lab"] = dict(self.scenario_focus)
        return state

    def run_cover_random_walk(
        self,
        node_count: int = DEFAULT_SCENARIO_NODE_COUNT,
        node_names: list[str] | None = None,
    ) -> dict[str, Any]:
        overlay_names = self.normalize_overlay_names(max(node_count, 3), node_names)
        self.ensure_overlay(len(overlay_names), overlay_names)
        self.begin_scenario("cover_random_walk")
        for name in overlay_names:
            self.ensure_cover_traffic(name, True)
        time.sleep(1.8)
        self.record_note("Cover traffic is enabled; loopback UDP should now be visible from the DLL simulator.")
        self.scenario_focus = {"cover_enabled_nodes": overlay_names}
        state = self.dashboard_state()
        state["cover_random_walk"] = dict(self.scenario_focus)
        return state

    def run_replication_demo(self) -> dict[str, Any]:
        self.begin_scenario("replication_demo")
        active_names = self._first_active_names(1)
        if not active_names:
            bootstrap_name = self._unique_scenario_name("replica-base")
            self.ensure_node(bootstrap_name)
            self.wait_for_node_group(bootstrap_name)
            active_names = [bootstrap_name]
        added_name = self._unique_scenario_name("replica-join")
        self.ensure_node(added_name)
        placed_snapshot = self.wait_for_node_group(added_name)
        payload = f"Replication payload @ {time.strftime('%Y-%m-%d %H:%M:%S')}"
        self.require_ok(
            self.bridge.send_node_command(added_name, "ads_clear"),
            f"{added_name} ads clear",
        )
        self.require_ok(
            self.bridge.send_node_command(added_name, "ads_write", {"data": payload}),
            f"{added_name} ads write",
        )
        ads_info = self.require_ok(
            self.bridge.send_node_command(added_name, "ads_info"),
            f"{added_name} ads info",
        )
        read_back = self.require_ok(
            self.bridge.send_node_command(added_name, "ads_read"),
            f"{added_name} ads read",
        ).get("data", "")
        replica_count = min(len(ads_info.get("host_paths", [])), len(ads_info.get("ads_streams", [])))
        self.record_note(f"{added_name} landed with mode {placed_snapshot.get('placement_mode', 'unknown')}.")
        self.record_note(f"ADS replication reported {replica_count} replica host(s).")
        self.scenario_focus = {
            "added_node": added_name,
            "placement_mode": placed_snapshot.get("placement_mode", ""),
            "group_id": placed_snapshot.get("group_id", ""),
            "parent_group_id": placed_snapshot.get("parent_group_id", ""),
            "manager_node_id": placed_snapshot.get("parent_manager_node_id", ""),
            "written": payload,
            "read_back": read_back,
            "replica_count": replica_count,
        }
        state = self.dashboard_state()
        state["replication_demo"] = dict(self.scenario_focus)
        return state

    def run_ads_recovery(
        self,
        node_count: int = DEFAULT_SCENARIO_NODE_COUNT,
        node_names: list[str] | None = None,
    ) -> dict[str, Any]:
        overlay_names = self.normalize_overlay_names(max(node_count, 1), node_names)
        self.ensure_overlay(len(overlay_names), overlay_names)
        self.begin_scenario("ads_recovery")
        head_name = overlay_names[0]
        payload = f"ADS demo payload @ {time.strftime('%Y-%m-%d %H:%M:%S')}"
        self.require_ok(self.bridge.send_node_command(head_name, "ads_clear"), f"{head_name} ads clear")
        self.require_ok(self.bridge.send_node_command(head_name, "ads_write", {"data": payload}), f"{head_name} ads write")
        self.require_ok(self.bridge.send_node_command(head_name, "ads_corrupt"), f"{head_name} ads corrupt")
        self.require_ok(self.bridge.send_node_command(head_name, "ads_recover"), f"{head_name} ads recover")
        read_back = self.require_ok(
            self.bridge.send_node_command(head_name, "ads_read"),
            f"{head_name} ads read",
        ).get("data", "")
        self.record_note(f"Corrupted a replica for {head_name} and then repaired it.")
        self.scenario_focus = {
            "head": head_name,
            "written": payload,
            "read_back": read_back,
        }
        state = self.dashboard_state()
        state["ads_recovery"] = dict(self.scenario_focus)
        return state

    def run_offline_recovery(self) -> dict[str, Any]:
        self.begin_scenario("offline_recovery")
        names = self.scenario_names("recovery", 4)
        for name in names:
            self.ensure_node(name)
        for name in names:
            self.wait_for_node_group(name)
        head_name = names[0]
        target_name = names[-1]
        original_snapshot = self.snapshot(target_name)
        original_group = original_snapshot.get("group_id", "")
        self.stop_node(target_name)
        time.sleep(OFFLINE_RECOVERY_WAIT_SEC)
        self.restart_node(target_name)
        recovered = self.wait_for_node_group(target_name)
        self.send_named_message(head_name, target_name, "[dll] post-recovery link check")
        self.record_note(f"{target_name} came back into {short_id(recovered.get('group_id', ''))}.")
        self.scenario_focus = {
            "head": head_name,
            "target": target_name,
            "same_group": bool(original_group and recovered.get("group_id") == original_group),
            "group_id": recovered.get("group_id", ""),
        }
        state = self.dashboard_state()
        state["offline_recovery"] = dict(self.scenario_focus)
        return state

    def run_overflow_join(self) -> dict[str, Any]:
        self.begin_scenario("overflow_join")
        names = self.scenario_names("overflow", MAX_GROUP_SIZE + 2)
        for name in names:
            self.ensure_node(name)
        for name in names:
            self.wait_for_node_group(name)
        snapshot = self._controller_snapshot()
        groups = snapshot.get("groups", [])
        self.record_note("The placement engine filled a full group of eight, then opened a child group instead of creating a second root.")
        self.scenario_focus = {
            "node_count": len(names),
            "group_count": len(groups),
            "groups": [group.get("label", "") for group in groups],
        }
        state = self.dashboard_state()
        state["overflow_join"] = dict(self.scenario_focus)
        return state

    def run_hierarchy_scope(self) -> dict[str, Any]:
        self.begin_scenario("hierarchy_scope")
        node_names = self.scenario_names("scope", MAX_GROUP_SIZE * 9)
        self.ensure_overlay(len(node_names), node_names)
        self.begin_scenario("hierarchy_scope")
        summary = self._controller_snapshot()
        focus_snapshot = {}
        focus_node = ""
        for snapshot in summary.get("nodes", []):
            if snapshot.get("grandparent_group_label"):
                focus_snapshot = snapshot
                focus_node = str(snapshot.get("node_name", ""))
                break
        if not focus_snapshot:
            raise RuntimeError("failed to build a three-level hierarchy for hierarchy_scope")
        self.record_note("Built a real three-level branch: own group, parent group, and grandparent group.")
        self.scenario_focus = {
            "focus_node": focus_node,
            "own_group": focus_snapshot.get("group_label", ""),
            "parent_group": focus_snapshot.get("parent_group_label", ""),
            "grandparent_group": focus_snapshot.get("grandparent_group_label", ""),
            "parent_manager": focus_snapshot.get("parent_manager_name", ""),
        }
        state = self.dashboard_state()
        state["hierarchy_scope"] = dict(self.scenario_focus)
        return state

    def run_hidden_circuit_lab(
        self,
        node_count: int = DEFAULT_SCENARIO_NODE_COUNT,
        node_names: list[str] | None = None,
    ) -> dict[str, Any]:
        overlay_names = self.normalize_overlay_names(max(node_count, 6), node_names)
        self.ensure_overlay(len(overlay_names), overlay_names)
        self.begin_scenario("hidden_circuit_lab")
        head_name = overlay_names[0]
        self.require_ok(self.bridge.send_node_command(head_name, "enable_hidden_mode"), f"{head_name} hidden mode")
        trace = self.require_ok(self.bridge.send_node_command(head_name, "hidden_circuit_trace"), f"{head_name} hidden circuit trace")
        descriptor = str(trace.get("descriptor", ""))
        self.record_note("Hidden-node mode built deterministic intro and rendezvous paths through the DLL control plane.")
        self.scenario_focus = {
            "head": head_name,
            "service_id": str(trace.get("service_id", "")),
            "client_temp_id": str(trace.get("client_temp_id", "")),
            "challenge_status": str(trace.get("challenge_status", "")),
            "rendezvous_session_key": str(trace.get("rendezvous_session_key", "")),
            "descriptor_length": len(descriptor),
            "intro_points": trace.get("intro_points", []),
            "rendezvous_point": trace.get("rendezvous_point", {}),
            "client_intro_path": trace.get("client_intro_path", []),
            "client_rendezvous_path": trace.get("client_rendezvous_path", []),
            "service_rendezvous_path": trace.get("service_rendezvous_path", []),
            "relay_trace": trace.get("relay_trace", []),
        }
        state = self.dashboard_state()
        state["hidden_circuit_lab"] = dict(self.scenario_focus)
        return state

    def _node_detail_state(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        log_path = Path(str(snapshot.get("log_path", "")))
        return {
            "name": str(snapshot.get("node_name", "")),
            "alive": snapshot.get("state") != "stopped",
            "detail_revision": int(snapshot.get("detail_revision", 0) or 0),
            "log_path": str(log_path),
            "snapshot": snapshot,
            "log_tail": tail_text(log_path, 12),
        }

    def _node_summary_state(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        return {
            "name": str(snapshot.get("node_name", "")),
            "alive": snapshot.get("state") != "stopped",
            "detail_revision": int(snapshot.get("detail_revision", 0) or 0),
            "snapshot": snapshot,
        }

    def _build_topology(self, snapshot: dict[str, Any]) -> list[dict[str, Any]]:
        nodes_by_name = {
            str(node.get("node_name", "")): node
            for node in snapshot.get("nodes", [])
            if node.get("node_name")
        }
        topology: list[dict[str, Any]] = []
        groups = list(snapshot.get("groups", []))
        groups.sort(key=lambda item: (int(item.get("level", 0)), str(item.get("label", ""))))

        for group in groups:
            members: list[dict[str, Any]] = []
            for member in group.get("members", []):
                name = str(member.get("name", ""))
                member_snapshot = nodes_by_name.get(name, {})
                members.append(
                    {
                        "name": name,
                        "node_id": member.get("node_id", ""),
                        "state": member_snapshot.get("state", "unknown"),
                        "head": member.get("node_id") == group.get("head_node_id"),
                    }
                )
            topology.append(
                {
                    "group_id": group.get("group_id", ""),
                    "label": group.get("label", ""),
                    "level": int(group.get("level", 0)),
                    "relation": group.get("relation", "actual"),
                    "parent_group_id": group.get("parent_group_id", ""),
                    "parent_label": group.get("parent_label", ""),
                    "parent_manager_name": group.get("parent_manager_name", ""),
                    "head_name": group.get("head_name", ""),
                    "member_count": int(group.get("member_count", 0)),
                    "capacity": int(group.get("capacity", MAX_GROUP_SIZE)),
                    "full": bool(group.get("full", False)),
                    "child_group_count": int(group.get("child_group_count", 0)),
                    "child_group_limit": int(group.get("child_group_limit", 7)),
                    "members": members,
                    "child_groups": group.get("child_groups", []),
                }
            )

        standby_members = [
            {
                "name": str(node.get("node_name", "")),
                "node_id": node.get("node_id", ""),
                "state": node.get("state", "standby"),
                "head": False,
            }
            for node in snapshot.get("nodes", [])
            if node.get("state") != "stopped" and not node.get("group_id")
        ]
        if standby_members:
            topology.append(
                {
                    "group_id": "standby",
                    "label": "Standby / unplaced",
                    "level": -1,
                    "relation": "standby",
                    "parent_group_id": "",
                    "parent_label": "",
                    "parent_manager_name": "",
                    "head_name": "",
                    "member_count": len(standby_members),
                    "capacity": MAX_GROUP_SIZE,
                    "full": False,
                    "child_group_count": 0,
                    "child_group_limit": 0,
                    "members": standby_members,
                    "child_groups": [],
                }
            )
        return topology

    def node_details(self, names: list[str]) -> dict[str, Any]:
        details: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw_name in names:
            normalized = self.normalize_node_name(raw_name)
            if normalized in seen:
                continue
            seen.add(normalized)
            details.append(self._node_detail_state(self.snapshot(normalized)))
        details.sort(key=lambda item: item["name"])
        return {"nodes": details}

    def dashboard_state_summary(self) -> dict[str, Any]:
        summary = self._controller_summary()
        node_states = [self._node_summary_state(node) for node in summary.get("nodes", [])]
        node_states.sort(key=lambda item: item["name"])
        live_nodes = [node for node in node_states if node["snapshot"].get("state") != "stopped"]
        offline_nodes = [node for node in node_states if node["snapshot"].get("state") == "stopped"]
        topology = self._build_topology(summary)
        return {
            "nodes": node_states,
            "live_nodes": live_nodes,
            "offline_nodes": offline_nodes,
            "runtime_root": str(summary.get("runtime_root", RUNTIME_ROOT)),
            "demo_binary": str(self.dll_path),
            "default_overlay_count": DEFAULT_SCENARIO_NODE_COUNT,
            "next_suggested_name": self.suggest_node_name(),
            "scenarios": SCENARIOS,
            "topology": topology,
            "traffic": list(summary.get("traffic", [])),
            "scenario": {
                "name": self.latest_scenario,
                "notes": list(self.scenario_notes),
                "focus": self.scenario_focus,
            },
            "sim": {
                "enabled": True,
                "mode": "dll",
                "offline_dht": bool(summary.get("offline_dht", True)),
                "bypass_timers": bool(summary.get("bypass_timers", False)),
                "encrypt_demo_traffic": bool(summary.get("encrypt_demo_traffic", True)),
            },
        }

    def dashboard_state(self) -> dict[str, Any]:
        snapshot = self._controller_snapshot()
        node_states = [self._node_detail_state(node) for node in snapshot.get("nodes", [])]
        node_states.sort(key=lambda item: item["name"])
        live_nodes = [node for node in node_states if node["snapshot"].get("state") != "stopped"]
        offline_nodes = [node for node in node_states if node["snapshot"].get("state") == "stopped"]
        topology = self._build_topology(snapshot)
        return {
            "nodes": node_states,
            "live_nodes": live_nodes,
            "offline_nodes": offline_nodes,
            "runtime_root": str(RUNTIME_ROOT),
            "demo_binary": str(self.dll_path),
            "default_overlay_count": DEFAULT_SCENARIO_NODE_COUNT,
            "next_suggested_name": self.suggest_node_name(),
            "scenarios": SCENARIOS,
            "topology": topology,
            "traffic": list(snapshot.get("traffic", [])),
            "scenario": {
                "name": self.latest_scenario,
                "notes": list(self.scenario_notes),
                "focus": self.scenario_focus,
            },
            "sim": {
                "enabled": True,
                "mode": "dll",
                "offline_dht": bool(snapshot.get("offline_dht", True)),
                "bypass_timers": bool(snapshot.get("bypass_timers", False)),
                "encrypt_demo_traffic": bool(snapshot.get("encrypt_demo_traffic", True)),
            },
        }

    def full_log(self, name: str) -> str:
        snapshot = self.snapshot(name)
        log_path = Path(str(snapshot.get("log_path", "")))
        return read_text(log_path)


class DashboardHandler(BaseHTTPRequestHandler):
    controller: DashboardController
    lease_manager: DashboardClientLeaseManager

    def _json_response(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _static_response(self, relative_path: str, content_type: str) -> None:
        asset = STATIC_ASSETS.load(relative_path, content_type)
        if self.headers.get("If-None-Match") == asset["etag"]:
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self.send_header("ETag", asset["etag"])
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            return
        body = asset["body"]
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", asset["content_type"])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", asset["etag"])
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _text_response(self, body: str, content_type: str = "text/plain; charset=utf-8") -> None:
        encoded = body.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        body = self.rfile.read(length).decode("utf-8")
        return json.loads(body) if body else {}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/state/summary":
            self._json_response(self.controller.dashboard_state_summary())
            return
        if parsed.path == "/api/state":
            self._json_response(self.controller.dashboard_state())
            return
        if parsed.path == "/api/nodes/details":
            raw_names = parse_qs(parsed.query).get("names", [])
            names: list[str] = []
            for raw in raw_names:
                for item in raw.split(","):
                    cleaned = item.strip()
                    if cleaned:
                        names.append(cleaned)
            self._json_response(self.controller.node_details(names))
            return
        if parsed.path.startswith("/api/node/") and parsed.path.endswith("/log"):
            name = parsed.path.split("/")[3]
            self._text_response(self.controller.full_log(name))
            return
        if parsed.path == "/":
            self._static_response("index.html", "text/html; charset=utf-8")
            return
        if parsed.path == "/app.js":
            self._static_response("app.js", "application/javascript; charset=utf-8")
            return
        if parsed.path == "/styles.css":
            self._static_response("styles.css", "text/css; charset=utf-8")
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        body = self._read_json()
        try:
            if parsed.path == "/api/client/open":
                client_id = str(body.get("client_id", "")).strip()
                if not client_id:
                    raise RuntimeError("Missing client_id")
                self._json_response(self.lease_manager.open_client(client_id))
                return
            if parsed.path == "/api/client/heartbeat":
                client_id = str(body.get("client_id", "")).strip()
                if not client_id:
                    raise RuntimeError("Missing client_id")
                self._json_response(self.lease_manager.heartbeat_client(client_id))
                return
            if parsed.path == "/api/client/close":
                client_id = str(body.get("client_id", "")).strip()
                if not client_id:
                    raise RuntimeError("Missing client_id")
                self._json_response(self.lease_manager.close_client(client_id))
                return
            if parsed.path == "/api/node/start":
                name = self.controller.normalize_node_name(str(body.get("name", "")))
                if not body.get("name"):
                    name = self.controller.suggest_node_name()
                self.controller.ensure_node(
                    name,
                    auto_group_enabled=bool(body.get("auto_group_enabled", True)),
                    anchor_node=str(body.get("anchor_node", "")) or None,
                    cover_traffic_enabled=bool(body.get("cover_traffic_enabled", True)),
                )
                self.controller.record_note(f"{name} added; it will leave standby automatically.")
                self._json_response(self.controller.dashboard_state())
                return
            if parsed.path.startswith("/api/node/") and parsed.path.endswith("/stop"):
                name = parsed.path.split("/")[3]
                self.controller.stop_node(name)
                self._json_response(self.controller.dashboard_state())
                return
            if parsed.path.startswith("/api/node/") and parsed.path.endswith("/restart"):
                name = parsed.path.split("/")[3]
                self.controller.restart_node(name)
                self._json_response(self.controller.dashboard_state())
                return
            if parsed.path.startswith("/api/node/") and parsed.path.endswith("/command"):
                name = parsed.path.split("/")[3]
                command = str(body.get("cmd", ""))
                args = body.get("args", {})
                if not command:
                    raise RuntimeError("Missing cmd")
                result = self.controller.require_ok(
                    self.controller.bridge.send_node_command(name, command, args),
                    f"{name} {command}",
                )
                self._json_response(result)
                return
            if parsed.path.startswith("/api/scenario/"):
                scenario = parsed.path.rsplit("/", 1)[-1]
                node_count = int(body.get("node_count", DEFAULT_SCENARIO_NODE_COUNT) or DEFAULT_SCENARIO_NODE_COUNT)
                node_names = body.get("node_names")
                if scenario == "overlay":
                    self._json_response(self.controller.ensure_overlay(node_count=node_count, node_names=node_names))
                    return
                if scenario == "join_growth":
                    self._json_response(self.controller.run_join_growth())
                    return
                if scenario == "message_flow":
                    self._json_response(self.controller.run_message_flow(node_count=node_count, node_names=node_names))
                    return
                if scenario == "cover_random_walk":
                    self._json_response(self.controller.run_cover_random_walk(node_count=node_count, node_names=node_names))
                    return
                if scenario == "replication_demo":
                    self._json_response(self.controller.run_replication_demo())
                    return
                if scenario == "ads_recovery":
                    self._json_response(self.controller.run_ads_recovery(node_count=node_count, node_names=node_names))
                    return
                if scenario == "offline_recovery":
                    self._json_response(self.controller.run_offline_recovery())
                    return
                if scenario == "overflow_join":
                    self._json_response(self.controller.run_overflow_join())
                    return
                if scenario == "hierarchy_scope":
                    self._json_response(self.controller.run_hierarchy_scope())
                    return
                if scenario == "hidden_circuit_lab":
                    self._json_response(self.controller.run_hidden_circuit_lab(node_count=node_count, node_names=node_names))
                    return
                raise RuntimeError(f"Unknown scenario {scenario}")
            if parsed.path == "/api/shutdown":
                self._json_response(self.controller.shutdown_all())
                return
            if parsed.path == "/api/sim/options":
                self._json_response(
                    self.controller.set_runtime_options(
                        bypass_timers=body.get("bypass_timers")
                        if "bypass_timers" in body else None,
                        offline_dht=body.get("offline_dht")
                        if "offline_dht" in body else None,
                        encrypt_demo_traffic=body.get("encrypt_demo_traffic")
                        if "encrypt_demo_traffic" in body else None,
                    )
                )
                return
            if parsed.path == "/api/traffic/lab":
                self._json_response(
                    self.controller.run_traffic_lab(
                        source=str(body.get("source", "")),
                        target=str(body.get("target", "")),
                        query=str(body.get("query", "")),
                        burst_count=int(body.get("burst_count", 3) or 3),
                        include_responses=bool(body.get("include_responses", True)),
                    )
                )
                return
            if parsed.path == "/api/reset":
                self._json_response(self.controller.reset_all())
                return
        except Exception as exc:
            self._json_response({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return
        self.send_error(HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: Any) -> None:
        return


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Grad project simulator dashboard")
    parser.add_argument("--build-dir", default=str(REPO_ROOT / "build"))
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    controller = DashboardController(Path(args.build_dir), host=args.host)
    DashboardHandler.controller = controller
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    shutdown_started = threading.Event()

    def request_server_shutdown(reason: str) -> None:
        if shutdown_started.is_set():
            return
        shutdown_started.set()
        print(f"Dashboard server stopping: {reason}", flush=True)
        threading.Thread(target=server.shutdown, name="dashboard-server-shutdown", daemon=True).start()

    lease_manager = DashboardClientLeaseManager(request_server_shutdown)
    DashboardHandler.lease_manager = lease_manager
    try:
        print(f"Dashboard server running on http://{args.host}:{args.port}/")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        lease_manager.close()
        server.server_close()
        controller.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
