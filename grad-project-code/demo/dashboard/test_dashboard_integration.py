from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import threading
import urllib.request


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Dashboard integration smoke test")
    parser.add_argument("--build-dir", required=True)
    return parser.parse_args()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def active_groups(state: dict) -> list[dict]:
    return [
        group for group in state.get("topology", [])
        if group.get("label") != "Standby / unplaced"
    ]


def level_counts(state: dict) -> dict[int, int]:
    counts: dict[int, int] = {}
    for group in active_groups(state):
        level = int(group.get("level", 0))
        counts[level] = counts.get(level, 0) + 1
    return counts


def child_group_signatures(state: dict) -> tuple[tuple[str, ...], ...]:
    signatures: list[tuple[str, ...]] = []
    for group in active_groups(state):
        if int(group.get("level", 0)) != 1:
            continue
        members = tuple(sorted(member.get("name", "") for member in group.get("members", [])))
        signatures.append(members)
    return tuple(sorted(signatures))


class DashboardServerHarness:
    def __init__(self, controller, server_module) -> None:
        server_module.DashboardHandler.controller = controller
        self._server = server_module.ThreadingHTTPServer(("127.0.0.1", 0), server_module.DashboardHandler)
        self._lease_manager = server_module.DashboardClientLeaseManager(
            lambda reason: threading.Thread(
                target=self._server.shutdown,
                daemon=True,
            ).start()
        )
        server_module.DashboardHandler.lease_manager = self._lease_manager
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def close(self) -> None:
        try:
            self._lease_manager.close()
        except Exception:
            pass
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)

    def wait_closed(self, timeout_s: float = 5.0) -> bool:
        self._thread.join(timeout=timeout_s)
        return not self._thread.is_alive()


def fetch_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10.0) as response:
        return json.loads(response.read().decode("utf-8"))


def post_json(url: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10.0) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> int:
    args = parse_args()
    script_dir = Path(__file__).resolve().parent
    sys.path.insert(0, str(script_dir))

    import server

    signature_primary: tuple[tuple[str, ...], ...] = ()
    controller = server.DashboardController(Path(args.build_dir), host="127.0.0.1", rng_seed=7)
    try:
        initial_state = controller.dashboard_state_summary()
        require(
            initial_state.get("sim", {}).get("encrypt_demo_traffic") is True,
            "demo UDP encryption should default to enabled",
        )

        toggled = controller.set_bypass_timers(True)
        require(toggled.get("sim", {}).get("bypass_timers") is True, "timer bypass toggle did not stick")
        require(toggled.get("sim", {}).get("encrypt_demo_traffic") is True, "timer bypass update changed demo wire encryption unexpectedly")

        encryption_off = controller.set_runtime_options(encrypt_demo_traffic=False)
        require(
            encryption_off.get("sim", {}).get("encrypt_demo_traffic") is False,
            "demo UDP encryption toggle did not disable",
        )
        encryption_on = controller.set_runtime_options(encrypt_demo_traffic=True)
        require(
            encryption_on.get("sim", {}).get("encrypt_demo_traffic") is True,
            "demo UDP encryption toggle did not re-enable",
        )

        overlay = controller.ensure_overlay()
        require(overlay.get("overlay_build_mode") == "random-live-replication", "overlay did not report random live replication mode")
        require(len(overlay.get("placement_results", [])) == 3, "overlay placement results are incomplete")
        overlay_nodes = {node["name"]: node for node in overlay.get("nodes", [])}
        require(set(overlay_nodes) == {"alpha", "beta", "gamma"}, "overlay nodes missing")
        for name in ("alpha", "beta", "gamma"):
            snapshot = overlay_nodes[name]["snapshot"]
            require(len(snapshot.get("members", [])) == 3, f"{name} overlay member count mismatch")
        require(
            any(result.get("placement_trigger_node_name") for result in overlay.get("placement_results", [])[1:]),
            "overlay placement results did not capture live trigger metadata",
        )

        expanded_overlay = controller.ensure_overlay(node_count=4)
        expanded_nodes = {node["name"]: node for node in expanded_overlay.get("nodes", [])}
        require("delta" in expanded_nodes, "4-node overlay did not launch delta")
        require(len(expanded_nodes["alpha"]["snapshot"].get("members", [])) == 4, "alpha did not report 4 members")
        require(len(expanded_nodes["delta"]["snapshot"].get("members", [])) == 4, "delta did not join the 4-node overlay")
        require(expanded_overlay.get("topology"), "expanded overlay missing topology")
        root_groups = [group for group in expanded_overlay.get("topology", []) if not group.get("parent_label") and group.get("label") != "Standby / unplaced"]
        require(len(root_groups) == 1, "overlay expansion created an unexpected extra root group")

        controller.set_bypass_timers(False)
        controller.ensure_node("standby-check")
        standby_snapshot = controller.snapshot("standby-check")
        require(not standby_snapshot.get("group_id"), "standby-check should still be waiting before bypass is enabled")
        require(standby_snapshot.get("mode") == "standby", "standby-check did not enter standby mode")

        toggled_again = controller.set_bypass_timers(True)
        require(toggled_again.get("sim", {}).get("bypass_timers") is True, "timer bypass did not re-enable")
        placed_from_standby = controller.wait_for_node_group("standby-check", timeout_s=1.0)
        require(placed_from_standby.get("group_id"), "standby-check was not placed immediately after bypass was enabled")

        instant_join = controller.ensure_node("instant-join")
        require(instant_join.get("group_id"), "instant-join did not place immediately with bypass enabled")
        require(instant_join.get("mode") != "standby", "instant-join remained in standby with bypass enabled")

        message_state = controller.run_message_flow()
        message_nodes = {node["name"]: node for node in message_state.get("nodes", [])}
        beta_messages = message_nodes["beta"]["snapshot"].get("recent_messages", [])
        require(beta_messages, "beta did not receive any application messages")
        require(
            any("Faculty demo message" in message.get("payload", "") for message in beta_messages),
            "beta did not receive the demo message payload",
        )

        cover_state = controller.run_cover_random_walk(node_count=4)
        traffic_pairs = {
            (item.get("from", ""), item.get("to", ""))
            for item in cover_state.get("traffic", [])
            if item.get("from") and item.get("to")
        }
        require(len(traffic_pairs) >= 3, "traffic feed did not expose enough distinct live links")

        ads_state = controller.run_ads_recovery()
        ads_result = ads_state.get("ads_recovery", {})
        require(ads_result.get("written"), "ADS recovery did not report written data")
        require(
            ads_result.get("written") == ads_result.get("read_back"),
            "ADS recovery payload mismatch",
        )

        replication_state = controller.run_replication_demo()
        replication_result = replication_state.get("replication_demo", {})
        require(replication_result.get("placement_mode"), "replication demo did not report a placement mode")
        require(replication_result.get("group_id"), "replication demo did not place the node into a group")
        require(
            replication_result.get("written") == replication_result.get("read_back"),
            "replication demo ADS payload mismatch",
        )

        anchored = controller.ensure_node("anchored-trigger", anchor_node="alpha")
        require(anchored.get("placement_trigger_node_name") == "alpha", "anchored join did not use the requested live trigger")
        require(anchored.get("group_id"), "anchored-trigger did not place into a group")

        hierarchy_state = controller.run_hierarchy_scope()
        hierarchy_result = hierarchy_state.get("hierarchy_scope", {})
        require(hierarchy_result.get("own_group"), "hierarchy scope did not report an own group")
        require(hierarchy_result.get("parent_group"), "hierarchy scope did not report a parent group")
        require(hierarchy_result.get("grandparent_group"), "hierarchy scope did not report a grandparent group")
        require(
            hierarchy_result.get("parent_manager"),
            "hierarchy scope did not report a parent manager",
        )

        overflow_state = controller.run_overflow_join()
        overflow_groups = overflow_state.get("overflow_join", {}).get("groups", [])
        require(len(overflow_groups) >= 2, "overflow join did not create a child group")

        controller.reset_all()
        controller.set_bypass_timers(True)
        large_overlay = controller.ensure_overlay(node_count=48)
        topology_groups = active_groups(large_overlay)
        counts = level_counts(large_overlay)
        require(len([group for group in topology_groups if int(group.get("level", 0)) == 0]) == 1, "large overlay should keep a single root group")
        require(counts.get(1, 0) >= 3, "large overlay did not create enough sibling child groups")
        require(max(counts) <= 2, "48-node overlay grew deeper than a healthy replicated topology")
        require(sum(counts.values()) >= 6, "large overlay did not create enough total groups")
        require(
            any(int(group.get("child_group_count", 0)) > 1 for group in topology_groups),
            "large overlay did not create any group with multiple child groups",
        )
        require(
            any(int(group.get("child_group_count", 0)) == 0 for group in topology_groups if int(group.get("level", 0)) >= 1),
            "large overlay did not leave any leaf groups without children",
        )

        offer_samples = [
            node["snapshot"] for node in large_overlay.get("nodes", [])
            if int(node["snapshot"].get("placement_offer_count", 0)) > 0
        ]
        require(offer_samples, "placement snapshots did not record offer metadata")
        require(
            any(snapshot.get("placement_offer_type") == "create_child_group" for snapshot in offer_samples),
            "large overlay never selected a child-group creation offer",
        )
        require(
            any(snapshot.get("placement_offer_type") == "existing_group" for snapshot in offer_samples),
            "large overlay never selected an existing-group offer",
        )
        trigger_names = {
            snapshot.get("placement_trigger_node_name", "")
            for snapshot in offer_samples
            if snapshot.get("placement_trigger_node_name")
        }
        require(len(trigger_names) >= 3, "large overlay did not use enough distinct live trigger nodes")

        summary_state = controller.dashboard_state_summary()
        require(summary_state.get("nodes"), "summary state did not include nodes")
        require(
            summary_state.get("sim", {}).get("encrypt_demo_traffic") is True,
            "summary state lost demo wire encryption status",
        )
        first_summary_snapshot = summary_state["nodes"][0]["snapshot"]
        require("members" not in first_summary_snapshot, "summary state still exposed heavy member details")
        require("recent_messages" not in first_summary_snapshot, "summary state still exposed recent messages")
        require("log_path" not in first_summary_snapshot, "summary state still exposed log paths")
        require("detail_revision" in first_summary_snapshot, "summary state missing detail revision")

        detail_state = controller.node_details(["alpha", "beta"])
        require(sorted(node["name"] for node in detail_state.get("nodes", [])) == ["alpha", "beta"], "node details endpoint did not return the requested nodes")
        require(all("members" in node["snapshot"] for node in detail_state.get("nodes", [])), "node details did not include full member snapshots")
        require(all("log_tail" in node for node in detail_state.get("nodes", [])), "node details did not include log tails")

        harness = DashboardServerHarness(controller, server)
        try:
            http_summary = fetch_json(f"{harness.base_url}/api/state/summary")
            require(http_summary.get("nodes"), "HTTP summary endpoint returned no nodes")
            require(
                http_summary.get("sim", {}).get("encrypt_demo_traffic") is True,
                "HTTP summary endpoint lost demo wire encryption status",
            )
            require("members" not in http_summary["nodes"][0]["snapshot"], "HTTP summary endpoint leaked heavy node details")

            http_details = fetch_json(f"{harness.base_url}/api/nodes/details?names=alpha,beta")
            require(sorted(node["name"] for node in http_details.get("nodes", [])) == ["alpha", "beta"], "HTTP node details endpoint did not return the requested names")
            require(all("members" in node["snapshot"] for node in http_details.get("nodes", [])), "HTTP node details endpoint did not include full snapshots")
        finally:
            harness.close()

        auto_exit_controller = server.DashboardController(Path(args.build_dir), host="127.0.0.1", rng_seed=13)
        try:
            auto_exit_harness = DashboardServerHarness(auto_exit_controller, server)
            try:
                session_id = "integration-client"
                post_json(f"{auto_exit_harness.base_url}/api/client/open", {"client_id": session_id})
                post_json(f"{auto_exit_harness.base_url}/api/client/heartbeat", {"client_id": session_id})
                post_json(f"{auto_exit_harness.base_url}/api/client/close", {"client_id": session_id})
                require(
                    auto_exit_harness.wait_closed(timeout_s=8.0),
                    "dashboard server did not stop after the last browser tab disconnected",
                )
            finally:
                if auto_exit_harness._thread.is_alive():
                    auto_exit_harness.close()
        finally:
            auto_exit_controller.stop_all_nodes()

        controller.reset_all()
        controller.set_bypass_timers(True)
        signature_primary = child_group_signatures(controller.ensure_overlay(node_count=24))
    finally:
        controller.stop_all_nodes()

    alternate = server.DashboardController(Path(args.build_dir), host="127.0.0.1", rng_seed=19)
    try:
        alternate.set_bypass_timers(True)
        signature_alternate = child_group_signatures(alternate.ensure_overlay(node_count=24))
        require(signature_primary, "primary child-group topology signature was not captured")
        require(signature_alternate, "alternate child-group topology signature was not captured")
        require(signature_primary != signature_alternate, "different seeds produced the same child-group topology signature")
    finally:
        alternate.stop_all_nodes()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
