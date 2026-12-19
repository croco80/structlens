"""Live memory topology analyzer: detects pointers, STL containers, strings, and math vectors."""

from __future__ import annotations

import math
import struct
from typing import Optional

from structlens.analysis.rtti import RTTIResolver, sanitize_cpp_identifier
from structlens.analysis.vtable_analyzer import VTableAnalyzer
from structlens.backends.base import ProcessBackend
from structlens.core.models import FieldEvidence, TypeKind


def _is_plausible_float(val: float) -> bool:
    if not math.isfinite(val):
        return False
    if val == 0.0:
        return False  # Zero alone is ambiguous (could be null int/padding)
    av = abs(val)
    return 1e-4 <= av <= 1e7


def _is_printable_ascii(b: bytes) -> bool:
    return len(b) >= 3 and all(32 <= ch < 127 or ch in (9, 10, 13) for ch in b)


class MemoryTopologyAnalyzer:
    """Probes live bytes of an object against process memory maps to detect high-level C++ types."""

    def __init__(
        self,
        backend: ProcessBackend,
        vtable_analyzer: Optional[VTableAnalyzer] = None,
        rtti_resolver: Optional[RTTIResolver] = None,
    ) -> None:
        self.backend = backend
        self.vtable_analyzer = vtable_analyzer or VTableAnalyzer(backend)
        self.rtti_resolver = rtti_resolver or RTTIResolver(backend)

    def probe_object(
        self,
        base_addr: int,
        raw: bytes,
    ) -> tuple[dict[int, list[FieldEvidence]], list[tuple[int, int]]]:
        """Analyze raw object bytes and return:
          - evidence_by_offset: dict[offset -> list[FieldEvidence]]
          - discovered_vtable_offsets: list[(field_offset, vtable_addr)]
        """
        ev_map: dict[int, list[FieldEvidence]] = {}
        vtables_found: list[tuple[int, int]] = []
        claimed: set[int] = set()
        ptr_size = self.backend.pointer_size
        size = len(raw)

        def add_ev(off: int, ev: FieldEvidence) -> None:
            ev_map.setdefault(off, []).append(ev)

        # Pass 1: Detect primary & secondary vtable pointers (aligned to ptr_size)
        for off in range(0, size - ptr_size + 1, ptr_size):
            ptr = self._unpack_ptr(raw, off, ptr_size)
            if not ptr or ptr < 0x10000:
                continue
            if self.vtable_analyzer.is_probable_vtable(ptr):
                rtti = self.rtti_resolver.resolve_from_vtable(ptr)
                detail = f"vtable -> {self.backend.format_module_offset(ptr)}"
                if rtti:
                    detail += f" (RTTI: {rtti.demangled_name})"
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.VTABLE_PTR,
                        size=ptr_size,
                        weight=50.0,
                        detail=detail,
                        name_hint="vtable" if off == 0 else f"vtable_0x{off:X}",
                        sample_value=hex(ptr),
                    ),
                )
                vtables_found.append((off, ptr))
                for b in range(off, off + ptr_size):
                    claimed.add(b)

        # Pass 2: Detect MSVC x64 std::string (32 bytes) & libstdc++ std::string (32 bytes)
        if ptr_size == 8:
            off = 0
            while off <= size - 32:
                if any(b in claimed for b in range(off, off + 32)):
                    off += 8
                    continue
                msvc_str = self._check_msvc_x64_std_string(raw, off)
                if msvc_str is not None:
                    text, length, cap = msvc_str
                    preview = text[:32].replace("\n", "\\n")
                    add_ev(
                        off,
                        FieldEvidence(
                            source="topology",
                            inferred_kind=TypeKind.STD_STRING,
                            size=32,
                            weight=14.0,
                            detail=f'MSVC std::string (len={length}, cap={cap}, "{preview}")',
                            c_type_override="MsvcStdString",
                            name_hint=f"str_0x{off:X}",
                            sample_value=f'"{preview}"',
                        ),
                    )
                    for b in range(off, off + 32):
                        claimed.add(b)
                    off += 32
                    continue

                gnu_str = self._check_libstdcxx_std_string(raw, off, base_addr + off)
                if gnu_str is not None:
                    text, length, cap = gnu_str
                    preview = text[:32].replace("\n", "\\n")
                    add_ev(
                        off,
                        FieldEvidence(
                            source="topology",
                            inferred_kind=TypeKind.STD_STRING,
                            size=32,
                            weight=14.0,
                            detail=f'libstdc++ std::string (len={length}, cap={cap}, "{preview}")',
                            c_type_override="GnuStdString",
                            name_hint=f"str_0x{off:X}",
                            sample_value=f'"{preview}"',
                        ),
                    )
                    for b in range(off, off + 32):
                        claimed.add(b)
                    off += 32
                    continue
                off += 8

            # Pass 2b: Detect libc++ (Clang/macOS/Android) std::string (24 bytes, SSO + long)
            off = 0
            while off <= size - 24:
                if any(b in claimed for b in range(off, off + 24)):
                    off += 8
                    continue
                libcxx_str = self._check_libcxx_std_string(raw, off)
                if libcxx_str is not None:
                    text, length, cap = libcxx_str
                    preview = text[:32].replace("\n", "\\n")
                    add_ev(
                        off,
                        FieldEvidence(
                            source="topology",
                            inferred_kind=TypeKind.STD_STRING,
                            size=24,
                            weight=13.5,
                            detail=f'libc++ std::string (len={length}, cap={cap}, "{preview}")',
                            c_type_override="LibcxxStdString",
                            name_hint=f"str_0x{off:X}",
                            sample_value=f'"{preview}"',
                        ),
                    )
                    for b in range(off, off + 24):
                        claimed.add(b)
                    off += 24
                    continue
                off += 8

        # Pass 3: Detect std::vector<T> (3 * ptr_size: begin, end, cap)
        vec_size = ptr_size * 3
        off = 0
        while off <= size - vec_size:
            if any(b in claimed for b in range(off, off + vec_size)):
                off += ptr_size
                continue
            vec_info = self._check_std_vector(raw, off, ptr_size)
            if vec_info is not None:
                begin, end, cap, elem_type, elem_count = vec_info
                byte_len = end - begin
                detail = (
                    f"std::vector<{elem_type}> "
                    f"(bytes={byte_len}, cap={cap - begin}, est_count={elem_count})"
                )
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.STD_VECTOR,
                        size=vec_size,
                        weight=13.5,
                        detail=detail,
                        c_type_override=f"StdVector<{elem_type}>",
                        name_hint=f"vec_0x{off:X}",
                        element_type=elem_type,
                        element_count=elem_count,
                        sample_value=f"[{elem_count} items @ 0x{begin:X}]",
                    ),
                )
                for b in range(off, off + vec_size):
                    claimed.add(b)
                off += vec_size
                continue
            off += ptr_size

        # Pass 3b: Detect std::shared_ptr<T> (2 * ptr_size: { T* ptr; ControlBlock* cb; })
        if ptr_size == 8:
            off = 0
            while off <= size - 16:
                if any(b in claimed for b in range(off, off + 16)):
                    off += 8
                    continue
                sp_info = self._check_std_shared_ptr(raw, off)
                if sp_info is not None:
                    obj_ptr, cb_ptr, target_name, uses, weaks = sp_info
                    add_ev(
                        off,
                        FieldEvidence(
                            source="topology",
                            inferred_kind=TypeKind.STD_SHARED_PTR,
                            size=16,
                            weight=14.5,
                            detail=(
                                f"std::shared_ptr<{target_name}> "
                                f"(uses={uses}, weaks={weaks}, cb=0x{cb_ptr:X})"
                            ),
                            c_type_override=f"StdSharedPtr<{target_name}>",
                            pointee_type=target_name if target_name != "void" else None,
                            child_addr=obj_ptr,
                            name_hint=f"sp_{target_name.lower()}_0x{off:X}",
                            sample_value=f"shared_ptr<{target_name}>(uses={uses})",
                        ),
                    )
                    for b in range(off, off + 16):
                        claimed.add(b)
                    off += 16
                    continue
                off += 8

        # Pass 4: Pointer classification (Object*, const char*, const wchar_t*, FuncPtr, Data*)
        for off in range(0, size - ptr_size + 1, ptr_size):
            if any(b in claimed for b in range(off, off + ptr_size)):
                continue
            ptr = self._unpack_ptr(raw, off, ptr_size)
            if not ptr or ptr < 0x10000:
                continue
            if not self.backend.is_readable_addr(ptr):
                continue

            # 4a. Executable function pointer
            if self.backend.is_executable_addr(ptr):
                sym = self.backend.resolve_symbol(ptr)
                target_label = sym or self.backend.format_module_offset(ptr)
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.FUNC_PTR,
                        size=ptr_size,
                        weight=10.0,
                        detail=f"function pointer -> {target_label}",
                        name_hint=f"fn_0x{off:X}",
                        sample_value=target_label,
                    ),
                )
                for b in range(off, off + ptr_size):
                    claimed.add(b)
                continue

            # 4b. Pointer to polymorphic C++ object (first qword is a vtable!)
            target_first = self.backend.read_pointer(ptr)
            if target_first and self.vtable_analyzer.is_probable_vtable(target_first):
                child_rtti = self.rtti_resolver.resolve_from_vtable(target_first)
                child_name = (
                    sanitize_cpp_identifier(child_rtti.demangled_name)
                    if child_rtti
                    else f"SubObject_0x{ptr:X}"
                )
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.POINTER,
                        size=ptr_size,
                        weight=14.0,
                        detail=f"polymorphic object pointer -> {child_name} @ 0x{ptr:X}",
                        c_type_override=f"{child_name}*",
                        pointee_type=child_name,
                        child_addr=ptr,
                        name_hint=f"p_{child_name.lower()}_0x{off:X}",
                        sample_value=f"0x{ptr:X} ({child_name})",
                    ),
                )
                for b in range(off, off + ptr_size):
                    claimed.add(b)
                continue

            # 4c. Pointer to ASCII / UTF-8 C-string
            cstr = self.backend.read_cstring(ptr, max_len=128)
            if cstr is not None and len(cstr) >= 3:
                preview = cstr[:32].replace("\n", "\\n")
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.CSTRING_PTR,
                        size=ptr_size,
                        weight=9.5,
                        detail=f'const char* -> "{preview}"',
                        name_hint=f"sz_0x{off:X}",
                        sample_value=f'"{preview}"',
                    ),
                )
                for b in range(off, off + ptr_size):
                    claimed.add(b)
                continue

            # 4d. Pointer to UTF-16LE wide string
            wstr = self.backend.read_wstring(ptr, max_chars=64)
            if wstr is not None and len(wstr) >= 3:
                preview = wstr[:32].replace("\n", "\\n")
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.WSTRING_PTR,
                        size=ptr_size,
                        weight=9.0,
                        detail=f'const wchar_t* -> L"{preview}"',
                        name_hint=f"wsz_0x{off:X}",
                        sample_value=f'L"{preview}"',
                    ),
                )
                for b in range(off, off + ptr_size):
                    claimed.add(b)
                continue

            # 4e. General readable heap/data pointer -> candidate sub-struct
            reg = self.backend.query_region(ptr)
            reg_tag = reg.region_type if reg else "DATA"
            add_ev(
                off,
                FieldEvidence(
                    source="topology",
                    inferred_kind=TypeKind.POINTER,
                    size=ptr_size,
                    weight=8.5,
                    detail=f"valid {reg_tag} pointer -> 0x{ptr:X}",
                    child_addr=ptr,
                    name_hint=f"ptr_0x{off:X}",
                    sample_value=hex(ptr),
                ),
            )
            for b in range(off, off + ptr_size):
                claimed.add(b)

        # Pass 5: Detect Mat4x4 (64 bytes, 16 floats with affine [0,0,0,1] row or col)
        off = 0
        while off <= size - 64:
            if any(b in claimed for b in range(off, off + 64)):
                off += 4
                continue
            floats = struct.unpack_from("<16f", raw, off)
            if self._looks_like_mat4x4(floats):
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.MAT4X4,
                        size=64,
                        weight=11.0,
                        detail="4x4 affine/transform float matrix",
                        name_hint=f"mat_0x{off:X}",
                        sample_value=f"Mat4x4(t=({floats[12]:.2f},{floats[13]:.2f},{floats[14]:.2f}))",
                    ),
                )
                for b in range(off, off + 64):
                    claimed.add(b)
                off += 64
                continue
            off += 4

        # Pass 6: Detect inline ASCII strings (>= 6 printable bytes followed by NUL)
        off = 0
        while off < size - 6:
            if off in claimed:
                off += 1
                continue
            if 32 <= raw[off] < 127:
                end = off
                while end < size and end not in claimed and (32 <= raw[end] < 127):
                    end += 1
                if end < size and raw[end] == 0 and (end - off) >= 6:
                    # Extend through trailing NUL padding up to 4-byte boundary if zero-padded
                    str_end = end + 1
                    while str_end < size and str_end not in claimed and raw[str_end] == 0 and (str_end - off) < 64:
                        if str_end % 4 == 0:
                            break
                        str_end += 1
                    text = raw[off:end].decode("ascii", errors="ignore")
                    add_ev(
                        off,
                        FieldEvidence(
                            source="topology",
                            inferred_kind=TypeKind.INLINE_ASCII,
                            size=str_end - off,
                            weight=7.5,
                            detail=f'inline char[{str_end - off}] "{text[:28]}"',
                            element_count=str_end - off,
                            name_hint=f"text_0x{off:X}",
                            sample_value=f'"{text[:28]}"',
                        ),
                    )
                    for b in range(off, str_end):
                        claimed.add(b)
                    off = str_end
                    continue
            off += 1

        # Pass 7: Weak fallback value-plausibility hints for remaining non-zero 4-byte aligned slots
        for off in range(0, size - 3, 4):
            if any(b in claimed for b in range(off, off + 4)):
                continue
            u32 = struct.unpack_from("<I", raw, off)[0]
            if u32 == 0:
                continue
            f32 = struct.unpack_from("<f", raw, off)[0]
            # Plausible finite float (excluding small integers like 1..100000 whose raw bit pattern is subnormal)
            if _is_plausible_float(f32) and not (u32 <= 0x100000):
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.FLOAT,
                        size=4,
                        weight=2.2,
                        detail=f"plausible float value ({f32:.4g})",
                        sample_value=f"{f32:.4g}f",
                    ),
                )
            elif u32 <= 0x100000:
                add_ev(
                    off,
                    FieldEvidence(
                        source="topology",
                        inferred_kind=TypeKind.UINT32,
                        size=4,
                        weight=1.8,
                        detail=f"plausible small uint32 ({u32})",
                        sample_value=str(u32),
                    ),
                )

        return ev_map, vtables_found

    @staticmethod
    def _unpack_ptr(raw: bytes, offset: int, ptr_size: int) -> int:
        return struct.unpack_from("<Q" if ptr_size == 8 else "<I", raw, offset)[0]

    def _check_msvc_x64_std_string(self, raw: bytes, off: int) -> Optional[tuple[str, int, int]]:
        """Check MSVC x64 std::basic_string<char> layout (32 bytes):
          +0x00 union { char _Buf[16]; char* _Ptr; }
          +0x10 size_t _Mysize
          +0x18 size_t _Myres (>= 15)
        """
        buf = raw[off : off + 16]
        mysize, myres = struct.unpack_from("<QQ", raw, off + 16)
        if myres < 15 or myres > 0x100000 or mysize == 0 or mysize > myres:
            return None
        if myres == 15:
            # Small String Optimization (inline)
            if mysize >= 16 or buf[mysize] != 0:
                return None
            content = buf[:mysize]
            if not _is_printable_ascii(content):
                return None
            return content.decode("ascii"), mysize, myres
        # Heap-allocated string (myres > 15, typically odd like 31, 47, 63...)
        ptr = struct.unpack_from("<Q", buf, 0)[0]
        if not ptr or not self.backend.is_readable_addr(ptr):
            return None
        heap_bytes = self.backend.read_memory(ptr, min(mysize + 1, 256))
        if not heap_bytes or len(heap_bytes) < min(mysize + 1, 256):
            return None
        check_len = min(mysize, 255)
        if mysize < 256 and heap_bytes[mysize] != 0:
            return None
        content = heap_bytes[:check_len]
        if not _is_printable_ascii(content):
            return None
        return content.decode("ascii"), mysize, myres

    def _check_libstdcxx_std_string(
        self, raw: bytes, off: int, field_addr: int
    ) -> Optional[tuple[str, int, int]]:
        """Check GCC libstdc++ CXX11 std::string layout (32 bytes):
          +0x00 char* _M_p (points to field_addr + 16 for SSO, or heap)
          +0x08 size_t _M_string_length
          +0x10 union { char _M_local_buf[16]; size_t _M_allocated_capacity; }
        """
        ptr, length = struct.unpack_from("<QQ", raw, off)
        if length == 0 or length > 0x100000:
            return None
        if ptr == field_addr + 16 and length < 16:
            buf = raw[off + 16 : off + 32]
            if buf[length] != 0:
                return None
            content = buf[:length]
            if _is_printable_ascii(content):
                return content.decode("ascii"), length, 15
        elif self.backend.is_readable_addr(ptr):
            cap = struct.unpack_from("<Q", raw, off + 16)[0]
            if 15 < cap <= 0x100000 and length <= cap:
                heap_bytes = self.backend.read_memory(ptr, min(length + 1, 256))
                if heap_bytes and len(heap_bytes) >= min(length + 1, 256):
                    if length < 256 and heap_bytes[length] != 0:
                        return None
                    content = heap_bytes[: min(length, 255)]
                    if _is_printable_ascii(content):
                        return content.decode("ascii"), length, cap
        return None

    def _check_libcxx_std_string(self, raw: bytes, off: int) -> Optional[tuple[str, int, int]]:
        """Check Clang libc++ 64-bit std::string (24 bytes, little-endian default ABI):
          Short (SSO): byte[0] & 1 == 0, length = byte[0] >> 1 (1..22), chars in bytes[1..1+len], NUL terminated
          Long (heap): byte[0] & 1 == 1, cap = qword[0] & ~1, size = qword[1], ptr = qword[2]
        """
        tag = raw[off]
        if (tag & 1) == 0:
            length = tag >> 1
            if not (3 <= length <= 22):
                return None
            if raw[off + 1 + length] != 0:
                return None
            # Reject if remaining bytes past NUL look like non-zero structured fields
            content = raw[off + 1 : off + 1 + length]
            if not _is_printable_ascii(content):
                return None
            if any(b != 0 for b in raw[off + 1 + length : off + 24]):
                return None
            return content.decode("ascii"), length, 22
        cap_raw, length, ptr = struct.unpack_from("<QQQ", raw, off)
        cap = cap_raw & ~1
        if 22 < cap <= 0x100000 and 3 <= length <= cap and self.backend.is_readable_addr(ptr):
            heap_bytes = self.backend.read_memory(ptr, min(length + 1, 256))
            if heap_bytes and len(heap_bytes) >= min(length + 1, 256):
                if length < 256 and heap_bytes[length] != 0:
                    return None
                content = heap_bytes[: min(length, 255)]
                if _is_printable_ascii(content):
                    return content.decode("ascii"), length, cap
        return None

    def _check_std_shared_ptr(self, raw: bytes, off: int) -> Optional[tuple[int, int, str, int, int]]:
        """Check MSVC/libstdc++/libc++ std::shared_ptr<T>:
          +0x00 T* ptr (valid readable non-exec data/object pointer)
          +0x08 ControlBlock* cb (valid readable heap pointer whose layout is { vtable*, int32 uses, int32 weaks })
        """
        obj_ptr, cb_ptr = struct.unpack_from("<QQ", raw, off)
        if not (obj_ptr and cb_ptr) or obj_ptr == cb_ptr:
            return None
        if obj_ptr < 0x10000 or cb_ptr < 0x10000:
            return None
        if not (self.backend.is_readable_addr(obj_ptr) and self.backend.is_readable_addr(cb_ptr)):
            return None
        if self.backend.is_executable_addr(obj_ptr) or self.backend.is_executable_addr(cb_ptr):
            return None

        # Control block must start with a valid vtable pointer followed by two plausible refcounts (uses, weaks)
        cb_raw = self.backend.read_memory(cb_ptr, 16)
        if not cb_raw or len(cb_raw) < 16:
            return None
        cb_vt, uses, weaks = struct.unpack("<QII", cb_raw)
        if not (1 <= uses <= 100000 and 1 <= weaks <= 100000 and weaks >= uses):
            return None
        if not self.vtable_analyzer.is_probable_vtable(cb_vt):
            return None

        # Check if cb's RTTI confirms ref-count control block OR obj_ptr is polymorphic
        target_name = "void"
        obj_vt = self.backend.read_pointer(obj_ptr)
        if obj_vt and self.vtable_analyzer.is_probable_vtable(obj_vt):
            rtti = self.rtti_resolver.resolve_from_vtable(obj_vt)
            if rtti:
                target_name = sanitize_cpp_identifier(rtti.demangled_name)
        else:
            cb_rtti = self.rtti_resolver.resolve_from_vtable(cb_vt)
            if not cb_rtti or not any(
                tok in cb_rtti.demangled_name.lower() for tok in ("ref_count", "sp_counted", "shared_ptr")
            ):
                return None

        return (obj_ptr, cb_ptr, target_name, uses, weaks)

    def _check_std_vector(
        self, raw: bytes, off: int, ptr_size: int
    ) -> Optional[tuple[int, int, int, str, int]]:
        """Check MSVC/libstdc++/libc++ std::vector<T> layout: { T* begin; T* end; T* cap; }."""
        begin = self._unpack_ptr(raw, off, ptr_size)
        end = self._unpack_ptr(raw, off + ptr_size, ptr_size)
        cap = self._unpack_ptr(raw, off + ptr_size * 2, ptr_size)

        if not (begin and end and cap):
            return None
        if begin < 0x10000 or not (begin <= end <= cap):
            return None
        cap_bytes = cap - begin
        used_bytes = end - begin
        if cap_bytes == 0 or cap_bytes > 64 * 1024 * 1024:
            return None
        # Ensure all 3 pointers live in the SAME readable non-executable memory region
        reg = self.backend.query_region(begin)
        if not reg or not reg.readable or reg.executable:
            return None
        if not (reg.base <= end <= reg.end and reg.base <= cap <= reg.end):
            return None
        # Reject if begin points to a C-string (could happen by coincidence if 3 ascending pointers)
        if used_bytes == 0:
            return (begin, end, cap, "uint8_t", 0)

        # Probe element buffer to infer element type!
        sample_len = min(used_bytes, 256)
        elem_raw = self.backend.read_memory(begin, sample_len)
        elem_type = "uint8_t"
        elem_count = used_bytes

        if elem_raw and len(elem_raw) >= ptr_size and used_bytes % ptr_size == 0:
            # Check if elements are pointers (e.g., std::vector<Item*>)
            n_check = min(len(elem_raw) // ptr_size, 8)
            valid_ptrs = 0
            rtti_names: list[str] = []
            for i in range(n_check):
                p = self._unpack_ptr(elem_raw, i * ptr_size, ptr_size)
                if p and self.backend.is_readable_addr(p):
                    valid_ptrs += 1
                    vt = self.backend.read_pointer(p)
                    if vt and self.vtable_analyzer.is_probable_vtable(vt):
                        rtti = self.rtti_resolver.resolve_from_vtable(vt)
                        if rtti:
                            rtti_names.append(sanitize_cpp_identifier(rtti.demangled_name))
            if valid_ptrs >= max(1, n_check // 2):
                if rtti_names:
                    elem_type = f"{rtti_names[0]}*"
                else:
                    elem_type = "void*"
                elem_count = used_bytes // ptr_size
                return (begin, end, cap, elem_type, elem_count)

        if elem_raw and len(elem_raw) >= 4 and used_bytes % 4 == 0:
            n_check = min(len(elem_raw) // 4, 8)
            vals = struct.unpack_from(f"<{n_check}f", elem_raw, 0)
            if all(_is_plausible_float(v) or v == 0.0 for v in vals) and any(_is_plausible_float(v) for v in vals):
                elem_type = "float"
                elem_count = used_bytes // 4
            else:
                elem_type = "uint32_t"
                elem_count = used_bytes // 4

        return (begin, end, cap, elem_type, elem_count)

    @staticmethod
    def _looks_like_mat4x4(floats: tuple[float, ...]) -> bool:
        if not all(math.isfinite(x) and abs(x) < 1e6 for x in floats):
            return False
        # Must have non-zero entries
        non_zero = sum(1 for x in floats if abs(x) > 1e-6)
        if non_zero < 4:
            return False
        # Row-major affine check: last column (3,7,11,15) == (0,0,0,1)
        col_ok = (
            abs(floats[3]) < 1e-4
            and abs(floats[7]) < 1e-4
            and abs(floats[11]) < 1e-4
            and abs(floats[15] - 1.0) < 1e-3
        )
        # Col-major affine check: last row (12,13,14,15) == (0,0,0,1)
        row_ok = (
            abs(floats[12]) < 1e-4
            and abs(floats[13]) < 1e-4
            and abs(floats[14]) < 1e-4
            and abs(floats[15] - 1.0) < 1e-3
        )
        if not (col_ok or row_ok):
            return False
        # Upper-left 3x3 diagonal shouldn't all be zero
        diag_norm = abs(floats[0]) + abs(floats[5]) + abs(floats[10])
        return diag_norm > 1e-3
