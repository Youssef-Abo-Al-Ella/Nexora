from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
from typing import Any


def find_simulator_dll(build_dir: Path) -> Path:
    candidates = [
        build_dir / "Debug" / "SimulatorDLL.dll",
        build_dir / "SimulatorDLL.dll",
        build_dir / "Release" / "SimulatorDLL.dll",
    ]
    existing = [candidate for candidate in candidates if candidate.exists()]
    if existing:
        return max(existing, key=lambda candidate: candidate.stat().st_mtime)
    raise FileNotFoundError(f"SimulatorDLL.dll not found under {build_dir}")


class SimulatorBridge:
    def __init__(
        self,
        dll_path: Path,
        runtime_root: Path,
        host: str = "127.0.0.1",
        offline_dht: bool = True,
        bypass_timers: bool = False,
        encrypt_demo_traffic: bool = True,
        rng_seed: int | None = None,
    ) -> None:
        self.dll_path = dll_path.resolve()
        self.runtime_root = runtime_root.resolve()
        self.runtime_root.mkdir(parents=True, exist_ok=True)

        if hasattr(os, "add_dll_directory"):
            os.add_dll_directory(str(self.dll_path.parent))

        self._lib = ctypes.CDLL(str(self.dll_path))
        self._lib.sim_create_controller.argtypes = [ctypes.c_char_p]
        self._lib.sim_create_controller.restype = ctypes.c_void_p
        self._lib.sim_destroy_controller.argtypes = [ctypes.c_void_p]
        self._lib.sim_destroy_controller.restype = None
        self._lib.sim_command_json.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self._lib.sim_command_json.restype = ctypes.c_void_p
        self._lib.sim_get_controller_snapshot.argtypes = [ctypes.c_void_p]
        self._lib.sim_get_controller_snapshot.restype = ctypes.c_void_p
        self._lib.sim_free_string.argtypes = [ctypes.c_void_p]
        self._lib.sim_free_string.restype = None

        config = {
            "runtime_root": str(self.runtime_root),
            "host": host,
            "offline_dht": offline_dht,
            "bypass_timers": bypass_timers,
            "encrypt_demo_traffic": encrypt_demo_traffic,
        }
        if rng_seed is not None:
            config["rng_seed"] = int(rng_seed)
        self._handle = self._lib.sim_create_controller(json.dumps(config).encode("utf-8"))
        if not self._handle:
            raise RuntimeError("Failed to create simulator controller")

    def close(self) -> None:
        if self._handle:
            self._lib.sim_destroy_controller(self._handle)
            self._handle = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _read_string(self, ptr: int | None) -> str:
        if not ptr:
            return ""
        try:
            return ctypes.string_at(ptr).decode("utf-8", errors="replace")
        finally:
            self._lib.sim_free_string(ptr)

    def command(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self._handle:
            raise RuntimeError("Simulator controller is closed")
        encoded = json.dumps(payload).encode("utf-8")
        raw = self._lib.sim_command_json(self._handle, encoded)
        text = self._read_string(raw)
        return json.loads(text) if text else {}

    def controller_snapshot(self) -> dict[str, Any]:
        if not self._handle:
            raise RuntimeError("Simulator controller is closed")
        raw = self._lib.sim_get_controller_snapshot(self._handle)
        text = self._read_string(raw)
        return json.loads(text) if text else {}

    def controller_summary(self) -> dict[str, Any]:
        return self.command({"cmd": "controller_summary", "args": {}})

    def ensure_node(self, name: str, **config: Any) -> dict[str, Any]:
        payload = {"cmd": "ensure_node", "args": {"name": name, **config}}
        return self.command(payload)

    def send_node_command(self, name: str, command: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = {"node": name, "cmd": command, "args": args or {}}
        return self.command(payload)

    def reset_all(self) -> dict[str, Any]:
        return self.command({"cmd": "reset_all", "args": {}})
