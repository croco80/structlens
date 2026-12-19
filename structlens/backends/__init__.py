"""Backend factory and cross-platform process discovery."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

from structlens.backends.base import ProcessBackend
from structlens.backends.frida_backend import FridaBackend
from structlens.backends.linux_backend import LinuxProcBackend, list_linux_processes
from structlens.backends.replay_backend import InMemoryBackend, ReplayBackend
from structlens.backends.win32_backend import Win32NativeBackend, list_windows_processes


def list_processes(filter_name: Optional[str] = None) -> list[dict]:
    if sys.platform == "win32":
        return list_windows_processes(filter_name)
    if sys.platform.startswith("linux"):
        return list_linux_processes(filter_name)
    # Fallback via Frida if available (macOS, etc.)
    try:
        import frida
        dev = frida.get_local_device()
        flt = filter_name.lower() if filter_name else None
        return [
            {"pid": p.pid, "name": p.name}
            for p in dev.enumerate_processes()
            if not flt or flt in p.name.lower()
        ]
    except Exception:
        return []


def create_backend(
    pid: Optional[int] = None,
    backend: str = "auto",
    capture_path: Optional[str | Path] = None,
) -> ProcessBackend:
    """Instantiate the best read-only backend for the requested mode/platform."""
    if capture_path is not None or backend == "replay":
        if not capture_path:
            raise ValueError("capture_path is required for replay backend.")
        return ReplayBackend.from_file(capture_path)

    if pid is None:
        raise ValueError("pid is required when attaching to a live process.")

    mode = backend.lower()
    if mode == "win32":
        return Win32NativeBackend(pid)
    if mode == "frida":
        return FridaBackend(pid)
    if mode == "linux":
        return LinuxProcBackend(pid)
    if mode == "auto":
        if sys.platform == "win32":
            return Win32NativeBackend(pid)
        if sys.platform.startswith("linux"):
            try:
                return LinuxProcBackend(pid)
            except PermissionError:
                return FridaBackend(pid)
        return FridaBackend(pid)

    raise ValueError(f"Unknown backend '{backend}'. Choose: auto, win32, frida, linux, replay.")


__all__ = [
    "FridaBackend",
    "InMemoryBackend",
    "LinuxProcBackend",
    "ProcessBackend",
    "ReplayBackend",
    "Win32NativeBackend",
    "create_backend",
    "list_processes",
]
