"""In-memory and portable offline Replay backends for deterministic testing and capture sharing."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Optional

from structlens.backends.base import ProcessBackend
from structlens.core.models import (
    AccessEvent,
    Arch,
    MemoryRegion,
    ModuleInfo,
    SectionInfo,
)


class InMemoryBackend(ProcessBackend):
    """Virtual process address space backed by Python bytearrays (for tests, fixtures, & replay)."""

    def __init__(
        self,
        arch: Arch = Arch.X86_64,
        pid: int = 0,
    ) -> None:
        self._arch = arch
        self._pid = pid
        self._segments: list[tuple[int, bytearray, MemoryRegion]] = []
        self._modules: list[ModuleInfo] = []
        self._symbols: dict[int, str] = {}
        self._recorded_events: list[AccessEvent] = []

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def arch(self) -> Arch:
        return self._arch

    def add_segment(
        self,
        base: int,
        data: bytes | bytearray,
        readable: bool = True,
        writable: bool = True,
        executable: bool = False,
        region_type: str = "HEAP",
        module_name: Optional[str] = None,
    ) -> None:
        buf = bytearray(data)
        prot = ("r" if readable else "-") + ("w" if writable else "-") + ("x" if executable else "-")
        reg = MemoryRegion(
            base=base,
            size=len(buf),
            readable=readable,
            writable=writable,
            executable=executable,
            protect=prot,
            region_type=region_type,
            module_name=module_name,
        )
        self._segments.append((base, buf, reg))

    def add_module(self, module: ModuleInfo) -> None:
        self._modules.append(module)

    def add_symbol(self, addr: int, name: str) -> None:
        self._symbols[addr] = name

    def add_events(self, events: list[AccessEvent]) -> None:
        self._recorded_events.extend(events)

    def read_memory(self, addr: int, size: int) -> Optional[bytes]:
        for base, buf, reg in self._segments:
            if not reg.readable:
                continue
            if base <= addr < base + len(buf):
                off = addr - base
                return bytes(buf[off : off + size])
        return None

    def list_modules(self) -> list[ModuleInfo]:
        return list(self._modules)

    def list_regions(self) -> list[MemoryRegion]:
        return [reg for _base, _buf, reg in self._segments]

    def resolve_symbol(self, addr: int) -> Optional[str]:
        return self._symbols.get(addr)

    def capture_accesses(
        self,
        base_addr: int,
        size: int,
        duration_s: float = 0.0,
        mode: str = "replay",
        max_events: int = 50000,
    ) -> list[AccessEvent]:
        return [
            ev
            for ev in self._recorded_events
            if ev.base_addr == base_addr and 0 <= ev.offset < size
        ][:max_events]


class ReplayBackend(InMemoryBackend):
    """Loads & saves portable `.structlens.json` offline capture bundles."""

    def __init__(self, bundle: dict[str, Any]) -> None:
        arch = Arch(bundle.get("arch", "x86_64"))
        pid = int(bundle.get("pid", 0))
        super().__init__(arch=arch, pid=pid)
        self.root_addr: int = int(str(bundle.get("root_addr", "0")), 0)
        self.root_size: int = int(bundle.get("root_size", 0x100))
        self.trace_duration_s: float = float(bundle.get("trace_duration_s", 0.0))
        self.metadata: dict[str, Any] = dict(bundle.get("metadata", {}))

        for m in bundle.get("modules", []):
            sections = [
                SectionInfo(
                    name=s["name"],
                    va=int(str(s["va"]), 0),
                    size=int(s["size"]),
                    readable=bool(s.get("readable", True)),
                    writable=bool(s.get("writable", False)),
                    executable=bool(s.get("executable", False)),
                )
                for s in m.get("sections", [])
            ]
            self.add_module(
                ModuleInfo(
                    name=m["name"],
                    path=m.get("path", ""),
                    base=int(str(m["base"]), 0),
                    size=int(m["size"]),
                    sections=sections,
                )
            )

        for seg in bundle.get("segments", []):
            raw = base64.b64decode(seg["data_b64"])
            self.add_segment(
                base=int(str(seg["base"]), 0),
                data=raw,
                readable=bool(seg.get("readable", True)),
                writable=bool(seg.get("writable", False)),
                executable=bool(seg.get("executable", False)),
                region_type=str(seg.get("region_type", "HEAP")),
                module_name=seg.get("module_name"),
            )

        for addr_s, name in bundle.get("symbols", {}).items():
            self.add_symbol(int(str(addr_s), 0), str(name))

        events = [AccessEvent.from_dict(e) for e in bundle.get("events", [])]
        self.add_events(events)

    @classmethod
    def from_file(cls, path: str | Path) -> "ReplayBackend":
        with open(path, "r", encoding="utf-8") as f:
            bundle = json.load(f)
        return cls(bundle)

    @staticmethod
    def save_capture(
        path: str | Path,
        backend: ProcessBackend,
        root_addr: int,
        root_size: int,
        events: list[AccessEvent],
        extra_addrs: Optional[list[tuple[int, int]]] = None,
        trace_duration_s: float = 0.0,
        metadata: Optional[dict[str, Any]] = None,
    ) -> Path:
        """Dump relevant memory slices + modules + events into a portable `.structlens.json`."""
        segments: list[dict[str, Any]] = []
        dumped: set[tuple[int, int]] = set()

        def dump_slice(addr: int, size: int) -> None:
            if addr <= 0 or size <= 0 or (addr, size) in dumped:
                return
            raw = backend.read_memory(addr, size)
            if not raw:
                return
            dumped.add((addr, size))
            reg = backend.query_region(addr)
            segments.append({
                "base": hex(addr),
                "data_b64": base64.b64encode(raw).decode("ascii"),
                "readable": reg.readable if reg else True,
                "writable": reg.writable if reg else True,
                "executable": reg.executable if reg else False,
                "region_type": reg.region_type if reg else "HEAP",
                "module_name": reg.module_name if reg else None,
            })

        dump_slice(root_addr, root_size)
        for a, s in (extra_addrs or []):
            dump_slice(a, s)

        modules_out = [
            {
                "name": m.name,
                "path": m.path,
                "base": hex(m.base),
                "size": m.size,
                "sections": [
                    {
                        "name": sec.name,
                        "va": hex(sec.va),
                        "size": sec.size,
                        "readable": sec.readable,
                        "writable": sec.writable,
                        "executable": sec.executable,
                    }
                    for sec in m.sections
                ],
            }
            for m in backend.list_modules()
        ]

        bundle = {
            "format": "structlens-capture-v1",
            "pid": backend.pid,
            "arch": backend.arch.value,
            "root_addr": hex(root_addr),
            "root_size": root_size,
            "trace_duration_s": trace_duration_s,
            "metadata": metadata or {},
            "modules": modules_out,
            "segments": segments,
            "symbols": {},
            "events": [ev.to_dict() for ev in events],
        }
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)
        return out_path
