"""Linux /proc/<pid>/mem + /proc/<pid>/maps read-only inspection backend."""

from __future__ import annotations

import os
import platform
import re
import struct
from typing import Optional

from structlens.backends.base import ProcessBackend
from structlens.core.models import Arch, MemoryRegion, ModuleInfo


def list_linux_processes(filter_name: Optional[str] = None) -> list[dict]:
    if not os.path.isdir("/proc"):
        return []
    flt = filter_name.lower() if filter_name else None
    results: list[dict] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="ignore") as f:
                name = f.read().strip()
        except OSError:
            continue
        if not flt or flt in name.lower():
            results.append({"pid": pid, "name": name})
    results.sort(key=lambda p: p["pid"])
    return results


class LinuxProcBackend(ProcessBackend):
    """Read-only Linux backend using /proc/<pid>/maps and /proc/<pid>/mem."""

    _MAP_RE = re.compile(
        r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([rwxps-]{4})\s+[0-9a-fA-F]+\s+\S+\s+\d+\s*(.*)$"
    )

    def __init__(self, pid: int) -> None:
        self._pid = int(pid)
        self._mem_path = f"/proc/{self._pid}/mem"
        self._maps_path = f"/proc/{self._pid}/maps"
        if not os.path.exists(self._maps_path):
            raise ProcessLookupError(f"Process {self._pid} not found in /proc.")
        self._mem_fd = open(self._mem_path, "rb", buffering=0)
        mach = platform.machine().lower()
        if mach in ("aarch64", "arm64"):
            self._arch = Arch.ARM64
        elif mach in ("i386", "i686"):
            self._arch = Arch.X86
        else:
            self._arch = Arch.X86_64
        self._elf_symbols_cache: dict[str, dict[int, str]] = {}

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def arch(self) -> Arch:
        return self._arch

    def read_memory(self, addr: int, size: int) -> Optional[bytes]:
        if size <= 0 or addr <= 0:
            return None
        try:
            self._mem_fd.seek(addr)
            data = self._mem_fd.read(size)
            return data if data else None
        except OSError:
            return None

    def list_regions(self) -> list[MemoryRegion]:
        regions: list[MemoryRegion] = []
        try:
            with open(self._maps_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    m = self._MAP_RE.match(line.strip())
                    if not m:
                        continue
                    start = int(m.group(1), 16)
                    end = int(m.group(2), 16)
                    perms = m.group(3)
                    path = m.group(4).strip()
                    if path == "[heap]":
                        rtype = "HEAP"
                    elif path.startswith("[stack"):
                        rtype = "STACK"
                    elif path.startswith("/"):
                        rtype = "IMAGE"
                    else:
                        rtype = "MAPPED"
                    regions.append(
                        MemoryRegion(
                            base=start,
                            size=end - start,
                            readable="r" in perms,
                            writable="w" in perms,
                            executable="x" in perms,
                            protect=perms[:3],
                            region_type=rtype,
                            module_name=os.path.basename(path) if path.startswith("/") else None,
                        )
                    )
        except OSError:
            pass
        return regions

    def list_modules(self) -> list[ModuleInfo]:
        by_path: dict[str, tuple[int, int]] = {}
        try:
            with open(self._maps_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    m = self._MAP_RE.match(line.strip())
                    if not m:
                        continue
                    start = int(m.group(1), 16)
                    end = int(m.group(2), 16)
                    path = m.group(4).strip()
                    if not path.startswith("/"):
                        continue
                    if path not in by_path:
                        by_path[path] = (start, end)
                    else:
                        lo, hi = by_path[path]
                        by_path[path] = (min(lo, start), max(hi, end))
        except OSError:
            pass
        return [
            ModuleInfo(name=os.path.basename(p), path=p, base=lo, size=hi - lo)
            for p, (lo, hi) in by_path.items()
        ]

    def resolve_symbol(self, addr: int) -> Optional[str]:
        """Resolve ELF64 .symtab / .dynsym symbols directly from mapped binary files."""
        mod = self.find_module(addr)
        if mod is None or not mod.path or not os.path.isfile(mod.path):
            return None
        syms = self._load_elf64_symbols(mod.path, mod.base)
        return syms.get(addr)

    def _load_elf64_symbols(self, elf_path: str, load_base: int) -> dict[int, str]:
        if elf_path in self._elf_symbols_cache:
            return self._elf_symbols_cache[elf_path]
        result: dict[int, str] = {}
        self._elf_symbols_cache[elf_path] = result
        try:
            with open(elf_path, "rb") as f:
                data = f.read()
            if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
                return result  # Only ELF64
            e_type = struct.unpack_from("<H", data, 16)[0]
            e_shoff = struct.unpack_from("<Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
            if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
                return result
            is_pie = e_type == 3  # ET_DYN
            sections: list[tuple[int, int, int, int, int]] = []
            for idx in range(e_shnum):
                off = e_shoff + idx * e_shentsize
                if off + 64 > len(data):
                    break
                sh_type = struct.unpack_from("<I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
                sh_link = struct.unpack_from("<I", data, off + 40)[0]
                sh_entsize = struct.unpack_from("<Q", data, off + 56)[0]
                sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

            # SHT_SYMTAB = 2, SHT_DYNSYM = 11
            for sh_type, sh_off, sh_sz, sh_link, sh_ent in sections:
                if sh_type not in (2, 11) or sh_ent < 24 or sh_link >= len(sections):
                    continue
                _, str_off, str_sz, _, _ = sections[sh_link]
                strtab = data[str_off : str_off + str_sz]
                count = sh_sz // sh_ent
                for i in range(count):
                    pos = sh_off + i * sh_ent
                    if pos + 24 > len(data):
                        break
                    st_name, _st_info, _st_other, _st_shndx, st_value, _st_size = struct.unpack_from("<IBBHQQ", data, pos)
                    if st_value == 0 or st_name >= len(strtab):
                        continue
                    nul = strtab.find(b"\x00", st_name)
                    name = strtab[st_name : nul if nul != -1 else st_name + 128].decode("utf-8", errors="ignore")
                    if name:
                        va = (load_base + st_value) if is_pie else st_value
                        result[va] = name
        except OSError:
            pass
        return result

    def close(self) -> None:
        try:
            self._mem_fd.close()
        except Exception:
            pass
