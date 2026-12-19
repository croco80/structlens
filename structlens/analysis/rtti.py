"""MSVC (x64 & x86) and Itanium C++ ABI RTTI parser + pure-Python C++ demangler."""

from __future__ import annotations

import re
import struct
from typing import Optional

from structlens.backends.base import ProcessBackend
from structlens.core.models import Arch, BaseClassInfo, RTTIInfo


def demangle_msvc_type(mangled: str) -> str:
    """Demangle MSVC RTTI TypeDescriptor names like '.?AVPlayer@Game@@' -> 'Game::Player'."""
    if not mangled:
        return ""
    s = mangled.strip()
    if not s.startswith(".?"):
        return s

    # Strip leading '.?AV', '.?AU', '.?AW4', '.?AT', etc.
    rest = s[2:]
    if rest.startswith(("AV", "AU", "AT")):
        rest = rest[2:]
    elif rest.startswith("AW4"):
        rest = rest[3:]
    elif len(rest) >= 2 and rest[0] in ("A", "B", "C", "D", "P", "Q"):
        rest = rest[2:]

    # Trim trailing '@@'
    if rest.endswith("@@"):
        rest = rest[:-2]

    # Handle template prefix '?$Name@...'
    def clean_part(part: str) -> str:
        if part.startswith("?$"):
            return part[2:]
        return part

    parts = [clean_part(p) for p in rest.split("@") if p]
    if not parts:
        return mangled
    # MSVC lists innermost identifier first, then enclosing namespaces
    parts.reverse()
    return "::".join(parts)


def demangle_itanium_type(mangled: str) -> str:
    """Demangle Itanium C++ ABI typeinfo names like 'N4Game6PlayerE' -> 'Game::Player'."""
    if not mangled:
        return ""
    s = mangled.strip()
    if s.startswith("_ZTS"):
        s = s[4:]
    if s.startswith("N") and s.endswith("E"):
        inner = s[1:-1]
        parts: list[str] = []
        i = 0
        while i < len(inner):
            m = re.match(r"(\d+)", inner[i:])
            if not m:
                break
            length = int(m.group(1))
            i += len(m.group(1))
            parts.append(inner[i : i + length])
            i += length
        if parts:
            return "::".join(parts)
    m = re.match(r"^(\d+)(.+)$", s)
    if m:
        length = int(m.group(1))
        name = m.group(2)
        if len(name) >= length:
            return name[:length]
    return s


def sanitize_cpp_identifier(name: str, fallback: str = "UnknownClass") -> str:
    """Convert a demangled C++ class name into a clean valid struct identifier."""
    if not name:
        return fallback
    # Keep last namespace component if deeply nested, or replace '::' with '_'
    clean = name.replace("::", "_")
    clean = re.sub(r"[^A-Za-z0-9_]", "_", clean)
    clean = re.sub(r"_+", "_", clean).strip("_")
    if not clean or clean[0].isdigit():
        return fallback
    return clean


class RTTIResolver:
    """Extracts C++ class names and full inheritance hierarchies from live vtables."""

    def __init__(self, backend: ProcessBackend) -> None:
        self.backend = backend

    def resolve_from_vtable(self, vtable_addr: int) -> Optional[RTTIInfo]:
        """Attempt MSVC x64, MSVC x86, and Itanium ABI RTTI resolution at vtable[-1]."""
        if vtable_addr < 0x10000:
            return None

        if self.backend.arch == Arch.X86_64:
            info = self._try_msvc_x64(vtable_addr)
            if info:
                return info
            return self._try_itanium_64(vtable_addr)
        if self.backend.arch == Arch.X86:
            return self._try_msvc_x86(vtable_addr)
        if self.backend.arch == Arch.ARM64:
            info = self._try_msvc_x64(vtable_addr)
            if info:
                return info
            return self._try_itanium_64(vtable_addr)
        return None

    def _try_msvc_x64(self, vtable_addr: int) -> Optional[RTTIInfo]:
        """Parse MSVC x64 RTTICompleteObjectLocator pointed to by *(vtable - 8).

        Layout of MSVC x64 RTTICompleteObjectLocator (24 bytes):
          +0x00 uint32 signature        (must be 1 on x64)
          +0x04 uint32 offset           (vtable offset in complete object)
          +0x08 uint32 cdOffset         (constructor displacement)
          +0x0C int32  pTypeDescriptor  (RVA from image base)
          +0x10 int32  pClassDescriptor (RVA from image base)
          +0x14 int32  pSelf            (RVA from image base; base + pSelf == col_addr!)
        """
        col_addr = self.backend.read_u64(vtable_addr - 8)
        if not col_addr or not self.backend.is_readable_addr(col_addr):
            return None

        raw_col = self.backend.read_memory(col_addr, 24)
        if not raw_col or len(raw_col) < 24:
            return None

        signature, vt_offset, _cd_offset, td_rva, chd_rva, self_rva = struct.unpack("<IIIiii", raw_col)
        if signature != 1:
            return None
        if vt_offset > 0x10000:
            return None

        # Derive image_base directly from col_addr - self_rva (works even for synthetic / unmapped modules!)
        if self_rva <= 0 or col_addr < self_rva:
            return None
        image_base = col_addr - self_rva

        # Cross-check against module base if inside a known module
        mod = self.backend.find_module(col_addr)
        if mod is not None and mod.base != image_base:
            # Allow synthetic/custom mapping only if module base matches
            if not (mod.base <= image_base < mod.end):
                return None

        td_addr = image_base + td_rva
        mangled = self._read_msvc_type_descriptor_name(td_addr, ptr_size=8)
        if not mangled or not mangled.startswith(".?"):
            return None

        demangled = demangle_msvc_type(mangled)
        base_classes: list[BaseClassInfo] = []

        # Parse ClassHierarchyDescriptor + BaseClassArray
        chd_addr = image_base + chd_rva
        raw_chd = self.backend.read_memory(chd_addr, 16)
        if raw_chd and len(raw_chd) == 16:
            _chd_sig, _chd_attrs, num_bases, bca_rva = struct.unpack("<IIIi", raw_chd)
            if 0 < num_bases <= 64 and bca_rva > 0:
                bca_addr = image_base + bca_rva
                raw_bca = self.backend.read_memory(bca_addr, num_bases * 4)
                if raw_bca and len(raw_bca) == num_bases * 4:
                    bcd_rvas = struct.unpack(f"<{num_bases}i", raw_bca)
                    for bcd_rva in bcd_rvas:
                        if bcd_rva <= 0:
                            continue
                        bcd_addr = image_base + bcd_rva
                        raw_bcd = self.backend.read_memory(bcd_addr, 28)
                        if not raw_bcd or len(raw_bcd) < 28:
                            continue
                        b_td_rva, _num_contained, mdisp, pdisp, _vdisp, attrs, _b_chd_rva = struct.unpack(
                            "<iIiiiIi", raw_bcd
                        )
                        b_mangled = self._read_msvc_type_descriptor_name(image_base + b_td_rva, ptr_size=8)
                        if not b_mangled or not b_mangled.startswith(".?"):
                            continue
                        b_demangled = demangle_msvc_type(b_mangled)
                        if b_demangled == demangled and mdisp == 0:
                            # First entry in MSVC BaseClassArray is the class itself
                            continue
                        base_classes.append(
                            BaseClassInfo(
                                name=b_demangled,
                                mangled_name=b_mangled,
                                offset_in_object=mdisp,
                                is_virtual=(pdisp >= 0),
                                is_public=((attrs & 0x01) == 0),
                            )
                        )

        return RTTIInfo(
            abi="msvc_x64",
            mangled_name=mangled,
            demangled_name=demangled,
            base_classes=base_classes,
            vtable_offset=vt_offset,
            locator_addr=col_addr,
        )

    def _try_msvc_x86(self, vtable_addr: int) -> Optional[RTTIInfo]:
        """Parse MSVC x86 RTTICompleteObjectLocator (20 bytes, absolute 32-bit pointers)."""
        col_addr = self.backend.read_u32(vtable_addr - 4)
        if not col_addr or not self.backend.is_readable_addr(col_addr):
            return None

        raw_col = self.backend.read_memory(col_addr, 20)
        if not raw_col or len(raw_col) < 20:
            return None

        signature, vt_offset, _cd_offset, td_addr, chd_addr = struct.unpack("<IIIII", raw_col)
        if signature != 0 or vt_offset > 0x10000:
            return None

        mangled = self._read_msvc_type_descriptor_name(td_addr, ptr_size=4)
        if not mangled or not mangled.startswith(".?"):
            return None

        demangled = demangle_msvc_type(mangled)
        base_classes: list[BaseClassInfo] = []

        raw_chd = self.backend.read_memory(chd_addr, 16)
        if raw_chd and len(raw_chd) == 16:
            _sig, _attrs, num_bases, bca_addr = struct.unpack("<IIII", raw_chd)
            if 0 < num_bases <= 64 and self.backend.is_readable_addr(bca_addr):
                raw_bca = self.backend.read_memory(bca_addr, num_bases * 4)
                if raw_bca and len(raw_bca) == num_bases * 4:
                    for bcd_addr in struct.unpack(f"<{num_bases}I", raw_bca):
                        raw_bcd = self.backend.read_memory(bcd_addr, 24)
                        if not raw_bcd or len(raw_bcd) < 24:
                            continue
                        b_td_addr, _n, mdisp, pdisp, _vdisp, attrs = struct.unpack("<IIiiiI", raw_bcd)
                        b_mangled = self._read_msvc_type_descriptor_name(b_td_addr, ptr_size=4)
                        if not b_mangled or not b_mangled.startswith(".?"):
                            continue
                        b_demangled = demangle_msvc_type(b_mangled)
                        if b_demangled == demangled and mdisp == 0:
                            continue
                        base_classes.append(
                            BaseClassInfo(
                                name=b_demangled,
                                mangled_name=b_mangled,
                                offset_in_object=mdisp,
                                is_virtual=(pdisp >= 0),
                                is_public=((attrs & 0x01) == 0),
                            )
                        )

        return RTTIInfo(
            abi="msvc_x86",
            mangled_name=mangled,
            demangled_name=demangled,
            base_classes=base_classes,
            vtable_offset=vt_offset,
            locator_addr=col_addr,
        )

    def _try_itanium_64(self, vtable_addr: int) -> Optional[RTTIInfo]:
        """Parse Itanium C++ ABI RTTI (GCC / Clang):
          vtable[-2] = offset_to_top (int64, <= 0)
          vtable[-1] = typeinfo* -> { vptr (8), const char* name (8), [optional base pointers] }
        """
        hdr = self.backend.read_memory(vtable_addr - 16, 16)
        if not hdr or len(hdr) < 16:
            return None
        offset_to_top, typeinfo_addr = struct.unpack("<qQ", hdr)
        if offset_to_top > 0 or offset_to_top < -0x10000:
            return None
        if not typeinfo_addr or not self.backend.is_readable_addr(typeinfo_addr):
            return None

        ti_raw = self.backend.read_memory(typeinfo_addr, 32)
        if not ti_raw or len(ti_raw) < 16:
            return None
        _ti_vptr, name_ptr = struct.unpack_from("<QQ", ti_raw, 0)
        if not name_ptr or not self.backend.is_readable_addr(name_ptr):
            return None

        mangled = self.backend.read_cstring(name_ptr, max_len=256)
        if not mangled or len(mangled) < 2:
            return None
        # Itanium type names start with digit length or 'N' (nested) or 'P'/'K'
        if not (mangled[0].isdigit() or (mangled.startswith("N") and mangled.endswith("E"))):
            return None

        demangled = demangle_itanium_type(mangled)
        if demangled == mangled and not mangled[0].isdigit():
            return None

        base_classes: list[BaseClassInfo] = []
        # Check single-inheritance (__si_class_type_info: +0x10 = base_typeinfo*)
        if len(ti_raw) >= 24:
            cand_base = struct.unpack_from("<Q", ti_raw, 16)[0]
            if cand_base and self.backend.is_readable_addr(cand_base):
                b_name_ptr = self.backend.read_u64(cand_base + 8)
                if b_name_ptr and self.backend.is_readable_addr(b_name_ptr):
                    b_mangled = self.backend.read_cstring(b_name_ptr, max_len=256)
                    if b_mangled and (b_mangled[0].isdigit() or (b_mangled.startswith("N") and b_mangled.endswith("E"))):
                        base_classes.append(
                            BaseClassInfo(
                                name=demangle_itanium_type(b_mangled),
                                mangled_name=b_mangled,
                                offset_in_object=0,
                            )
                        )

        return RTTIInfo(
            abi="itanium",
            mangled_name=mangled,
            demangled_name=demangled,
            base_classes=base_classes,
            vtable_offset=-offset_to_top,
            locator_addr=typeinfo_addr,
        )

    def _read_msvc_type_descriptor_name(self, td_addr: int, ptr_size: int) -> Optional[str]:
        if not self.backend.is_readable_addr(td_addr):
            return None
        # TypeDescriptor: { void* pVFTable; void* spare; char name[]; }
        name_offset = ptr_size * 2
        return self.backend.read_cstring(td_addr + name_offset, max_len=256)

    def scan_region_for_vtables(
        self,
        start_addr: int,
        size: int,
        max_results: int = 100,
    ) -> list[dict]:
        """Scan a readable memory range (e.g. module .rdata) for RTTI-backed vtables."""
        results: list[dict] = []
        ptr_size = self.backend.pointer_size
        chunk_size = 0x10000
        seen: set[int] = set()

        for offset in range(0, size, chunk_size):
            if len(results) >= max_results:
                break
            read_len = min(chunk_size, size - offset)
            data = self.backend.read_memory(start_addr + offset, read_len)
            if not data:
                continue
            fmt = "<Q" if ptr_size == 8 else "<I"
            for rel in range(ptr_size, len(data) - ptr_size, ptr_size):
                if len(results) >= max_results:
                    break
                slot0 = struct.unpack_from(fmt, data, rel)[0]
                if not self.backend.is_executable_addr(slot0):
                    continue
                vt_addr = start_addr + offset + rel
                if vt_addr in seen:
                    continue
                rtti = self.resolve_from_vtable(vt_addr)
                if rtti:
                    seen.add(vt_addr)
                    results.append({
                        "vtable_addr": hex(vt_addr),
                        "module_offset": self.backend.format_module_offset(vt_addr),
                        "class_name": rtti.demangled_name,
                        "mangled_name": rtti.mangled_name,
                        "abi": rtti.abi,
                        "vtable_offset": rtti.vtable_offset,
                        "bases": [b.name for b in rtti.base_classes],
                    })
        return results
