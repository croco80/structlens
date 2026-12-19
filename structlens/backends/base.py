"""Abstract read-only process instrumentation & memory inspection backend."""

from __future__ import annotations

import struct
from abc import ABC, abstractmethod
from typing import Optional

from structlens.core.models import (
    AccessEvent,
    Arch,
    MemoryRegion,
    ModuleInfo,
)


class ProcessBackend(ABC):
    """Unified read-only interface across Win32, Frida, Linux /proc, and Replay backends."""

    @property
    @abstractmethod
    def pid(self) -> int:
        ...

    @property
    @abstractmethod
    def arch(self) -> Arch:
        ...

    @property
    def pointer_size(self) -> int:
        return self.arch.pointer_size

    @property
    def backend_name(self) -> str:
        return self.__class__.__name__

    @abstractmethod
    def read_memory(self, addr: int, size: int) -> Optional[bytes]:
        """Read up to `size` bytes at `addr`. Returns None if unreadable."""
        ...

    @abstractmethod
    def list_modules(self) -> list[ModuleInfo]:
        """Return loaded modules in the target process."""
        ...

    @abstractmethod
    def list_regions(self) -> list[MemoryRegion]:
        """Return readable/mapped memory regions in the target process."""
        ...

    def query_region(self, addr: int) -> Optional[MemoryRegion]:
        for r in self.list_regions():
            if r.contains(addr):
                return r
        return None

    def find_module(self, addr: int) -> Optional[ModuleInfo]:
        for m in self.list_modules():
            if m.contains(addr):
                return m
        return None

    def resolve_symbol(self, addr: int) -> Optional[str]:
        """Resolve an address to a symbol name if available (PDB/exports/ELF)."""
        return None

    def format_module_offset(self, addr: int) -> str:
        mod = self.find_module(addr)
        if mod is not None:
            return f"{mod.name}+0x{addr - mod.base:X}"
        return f"0x{addr:X}"

    def is_executable_addr(self, addr: int) -> bool:
        if addr == 0:
            return False
        mod = self.find_module(addr)
        if mod and mod.sections:
            sec = mod.section_for(addr)
            if sec is not None:
                return sec.executable
        reg = self.query_region(addr)
        return bool(reg and reg.executable)

    def is_readable_addr(self, addr: int) -> bool:
        if addr < 0x10000:
            return False
        reg = self.query_region(addr)
        return bool(reg and reg.readable)

    def read_u8(self, addr: int) -> Optional[int]:
        raw = self.read_memory(addr, 1)
        return raw[0] if raw and len(raw) == 1 else None

    def read_u16(self, addr: int) -> Optional[int]:
        raw = self.read_memory(addr, 2)
        return struct.unpack("<H", raw)[0] if raw and len(raw) == 2 else None

    def read_u32(self, addr: int) -> Optional[int]:
        raw = self.read_memory(addr, 4)
        return struct.unpack("<I", raw)[0] if raw and len(raw) == 4 else None

    def read_i32(self, addr: int) -> Optional[int]:
        raw = self.read_memory(addr, 4)
        return struct.unpack("<i", raw)[0] if raw and len(raw) == 4 else None

    def read_u64(self, addr: int) -> Optional[int]:
        raw = self.read_memory(addr, 8)
        return struct.unpack("<Q", raw)[0] if raw and len(raw) == 8 else None

    def read_i64(self, addr: int) -> Optional[int]:
        raw = self.read_memory(addr, 8)
        return struct.unpack("<q", raw)[0] if raw and len(raw) == 8 else None

    def read_pointer(self, addr: int) -> Optional[int]:
        return self.read_u64(addr) if self.pointer_size == 8 else self.read_u32(addr)

    def read_cstring(self, addr: int, max_len: int = 256) -> Optional[str]:
        raw = self.read_memory(addr, max_len)
        if not raw:
            return None
        nul = raw.find(b"\x00")
        if nul != -1:
            raw = raw[:nul]
        if not raw:
            return ""
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if all(32 <= ord(ch) < 127 or ch in "\t\r\n" for ch in text):
            return text
        return None

    def read_wstring(self, addr: int, max_chars: int = 128) -> Optional[str]:
        raw = self.read_memory(addr, max_chars * 2)
        if not raw or len(raw) < 2:
            return None
        chars: list[int] = []
        for i in range(0, len(raw) - 1, 2):
            code = struct.unpack_from("<H", raw, i)[0]
            if code == 0:
                break
            chars.append(code)
        if not chars:
            return ""
        try:
            text = bytes().join(struct.pack("<H", c) for c in chars).decode("utf-16-le")
        except UnicodeDecodeError:
            return None
        if all(32 <= ord(ch) < 127 or ch in "\t\r\n" for ch in text):
            return text
        return None

    def capture_accesses(
        self,
        base_addr: int,
        size: int,
        duration_s: float = 3.0,
        mode: str = "auto",
        max_events: int = 50000,
    ) -> list[AccessEvent]:
        """Observe live memory reads/writes within [base_addr, base_addr + size)."""
        return []

    def close(self) -> None:
        """Release any process handles or instrumentation sessions."""
        return None

    def __enter__(self) -> "ProcessBackend":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
