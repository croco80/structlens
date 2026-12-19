"""Compilable C++20 and strict C11 header exporter with static_assert layout checks."""

from __future__ import annotations

from typing import Iterable

from structlens.analysis.rtti import sanitize_cpp_identifier
from structlens.core.models import (
    ObjectGraph,
    ReconstructedField,
    ReconstructedStruct,
    TypeKind,
    VTableInfo,
)


def _needs_helper(structs: Iterable[ReconstructedStruct], kinds: set[TypeKind]) -> bool:
    for s in structs:
        for f in s.fields:
            if f.field_type.kind in kinds:
                return True
    return False


def _uses_type_substring(structs: Iterable[ReconstructedStruct], needle: str) -> bool:
    for s in structs:
        for f in s.fields:
            if needle in f.field_type.c_type:
                return True
    return False


def export_cpp_header(
    graph: ObjectGraph,
    lang: str = "cpp",  # "cpp" or "c"
    include_static_asserts: bool = True,
    include_vtable_structs: bool = True,
    include_confidence: bool = True,
) -> str:
    """Render an ObjectGraph into a clean, ready-to-compile C++20 or C11 header."""
    is_cpp = lang.lower() != "c"
    ordered = graph.ordered_structs()
    if not ordered:
        return "// No structs reconstructed.\n"

    root = graph.root or ordered[-1]
    lines: list[str] = []

    # Header banner
    lines.append("// ============================================================================")
    lines.append("// Auto-reconstructed by StructLens — Live Semantic Struct & VTable Reconstructor")
    if root.total_accesses > 0 or root.trace_duration_s > 0:
        lines.append(
            f"// Root: {root.name} @ 0x{root.base_addr:X} "
            f"({root.total_accesses:,} live accesses over {root.trace_duration_s:.2f}s, "
            f"{len(ordered)} struct(s))"
        )
    else:
        lines.append(
            f"// Root: {root.name} @ 0x{root.base_addr:X} "
            f"(static vtable + topology + RTTI reconstruction, {len(ordered)} struct(s))"
        )
    if root.rtti:
        bases = ", ".join(b.name for b in root.rtti.base_classes)
        inh = f" : {bases}" if bases else ""
        lines.append(f"// RTTI ({root.rtti.abi}): {root.rtti.demangled_name}{inh}")
    lines.append("// ============================================================================")
    lines.append("#pragma once")
    lines.append("")

    if is_cpp:
        lines.append("#include <cstddef>")
        lines.append("#include <cstdint>")
        if _needs_helper(ordered, {TypeKind.ATOMIC}):
            lines.append("#include <atomic>")
        if _needs_helper(ordered, {TypeKind.SIMD128}):
            lines.append("#include <xmmintrin.h>")
    else:
        lines.append("#include <stdbool.h>")
        lines.append("#include <stddef.h>")
        lines.append("#include <stdint.h>")

    lines.append("")

    # Emit helper math & STL ABI types only when needed
    helpers_emitted = False
    if _needs_helper(ordered, {TypeKind.VEC2}):
        lines.append("struct Vec2 { float x, y; };")
        helpers_emitted = True
    if _needs_helper(ordered, {TypeKind.VEC3}):
        lines.append("struct Vec3 { float x, y, z; };")
        helpers_emitted = True
    if _needs_helper(ordered, {TypeKind.VEC4}):
        lines.append("struct Vec4 { float x, y, z, w; };")
        helpers_emitted = True
    if _needs_helper(ordered, {TypeKind.MAT4X4}):
        lines.append("struct Mat4x4 { float m[4][4]; };")
        helpers_emitted = True
    if _uses_type_substring(ordered, "MsvcStdString"):
        lines.append(
            "struct MsvcStdString { union { char buf[16]; char* ptr; }; uint64_t size; uint64_t capacity; };"
        )
        helpers_emitted = True
    if _uses_type_substring(ordered, "GnuStdString"):
        lines.append(
            "struct GnuStdString { char* ptr; uint64_t size; union { char local_buf[16]; uint64_t capacity; }; };"
        )
        helpers_emitted = True
    if _uses_type_substring(ordered, "LibcxxStdString"):
        lines.append(
            "struct LibcxxStdString { uint64_t cap_or_short; uint64_t size_or_data; uint64_t ptr_or_tail; };"
        )
        helpers_emitted = True
    if _needs_helper(ordered, {TypeKind.STD_SHARED_PTR}):
        if is_cpp:
            lines.append("template <typename T> struct StdSharedPtr { T* ptr; void* control_block; };")
        else:
            lines.append("typedef struct StdSharedPtrRaw { void* ptr; void* control_block; } StdSharedPtrRaw;")
        helpers_emitted = True
    if _needs_helper(ordered, {TypeKind.STD_VECTOR}):
        if is_cpp:
            lines.append(
                "template <typename T> struct StdVector { T* begin; T* end; T* capacity; "
                "size_t count() const { return begin && end >= begin ? static_cast<size_t>(end - begin) : 0; } };"
            )
        else:
            lines.append("typedef struct StdVectorRaw { void* begin; void* end; void* capacity; } StdVectorRaw;")
        helpers_emitted = True

    if helpers_emitted:
        lines.append("")

    # Forward declarations for all structs (handles pointer cycles cleanly!)
    for s in ordered:
        if is_cpp:
            lines.append(f"struct {s.name};")
        else:
            lines.append(f"typedef struct {s.name} {s.name};")
    lines.append("")
    lines.append("#pragma pack(push, 1)")
    lines.append("")

    # Emit each struct (children before parents)
    for s in ordered:
        # Optional typed VTable struct(s)
        vt_type_by_off: dict[int, str] = {}
        if include_vtable_structs and s.vtables:
            for vt in s.vtables:
                vt_name = (
                    f"{s.name}_VTable"
                    if vt.field_offset_in_object == 0
                    else f"{s.name}_VTable_0x{vt.field_offset_in_object:X}"
                )
                vt_type_by_off[vt.field_offset_in_object] = vt_name
                lines.extend(_render_vtable_struct(s, vt, vt_name, is_cpp))
                lines.append("")

        # Auto-synthesized bitflags enums for observed bitmask fields (C++ mode)
        if is_cpp:
            for fld in s.fields:
                if fld.field_type.kind == TypeKind.BITFLAGS and fld.observed_bitmasks:
                    enum_name = f"{s.name}_Flags_0x{fld.offset:04X}"
                    under = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}.get(fld.size, "uint32_t")
                    lines.append(f"enum class {enum_name} : {under} {{")
                    for mask in fld.observed_bitmasks:
                        bit_tag = f"Bit{mask.bit_length() - 1}" if (mask & (mask - 1) == 0) else f"Mask_0x{mask:X}"
                        lines.append(f"    {bit_tag} = 0x{mask:X},")
                    lines.append("};")
                    lines.append("")

        # Struct header comment
        lines.append(f"// {s.name} @ 0x{s.base_addr:X} (size: 0x{s.total_size:X} / {s.total_size} bytes)")
        if s.rtti:
            bases = ", ".join(
                f"{b.name} @ +0x{b.offset_in_object:X}" for b in s.rtti.base_classes
            )
            if bases:
                lines.append(f"// RTTI Hierarchy: {s.rtti.demangled_name} -> [{bases}]")
            else:
                lines.append(f"// RTTI Class: {s.rtti.demangled_name} ({s.rtti.abi})")

        lines.append(f"struct {s.name} {{")

        # Prepare aligned declarations for visual polish
        rendered_rows: list[tuple[str, str]] = []
        for fld in s.fields:
            decl = _format_field_decl(fld, vt_type_by_off, is_cpp)
            comment = _format_field_comment(fld, s, include_confidence)
            rendered_rows.append((decl, comment))

        max_decl = min(56, max((len(d) for d, _ in rendered_rows), default=24))
        for decl, comment in rendered_rows:
            pad = " " * max(1, max_decl - len(decl) + 2)
            lines.append(f"    {decl}{pad}// {comment}")

        lines.append("};")

        # Compile-time layout assertions!
        if include_static_asserts:
            assert_kw = "static_assert" if is_cpp else "_Static_assert"
            lines.append(
                f'{assert_kw}(sizeof({s.name}) == 0x{s.total_size:X}, '
                f'"Size mismatch for {s.name}");'
            )
            for fld in s.fields:
                if fld.field_type.kind == TypeKind.PADDING:
                    continue
                lines.append(
                    f'{assert_kw}(offsetof({s.name}, {fld.name}) == 0x{fld.offset:04X}, '
                    f'"Offset mismatch at {s.name}::{fld.name}");'
                )
        lines.append("")

    lines.append("#pragma pack(pop)")
    lines.append("")
    return "\n".join(lines)


def _render_vtable_struct(
    s: ReconstructedStruct,
    vt: VTableInfo,
    vt_name: str,
    is_cpp: bool,
) -> list[str]:
    out: list[str] = []
    out.append(
        f"// VTable @ 0x{vt.vtable_addr:X} ({vt.module_offset}, {len(vt.methods)} slot(s))"
    )
    out.append(f"struct {vt_name} {{")
    used: set[str] = set()
    for m in vt.methods:
        fname = sanitize_cpp_identifier(m.display_name, fallback=f"vfunc_{m.index}")
        if fname in used:
            fname = f"{fname}_{m.index}"
        used.add(fname)
        ret = m.return_type
        if not is_cpp and ret == "bool":
            ret = "uint8_t"
        params = [f"{s.name}* this_ptr"]
        for pi, pt in enumerate(m.param_types):
            if not is_cpp and pt == "bool":
                pt = "uint8_t"
            params.append(f"{pt} arg{pi + 1}")
        param_str = ", ".join(params)
        tags: list[str] = [f"0x{m.slot_offset:02X} -> {m.module_offset}"]
        if m.live_call_count > 0:
            tags.append(f"called {m.live_call_count}x")
        if m.is_destructor:
            tags.append("dtor")
        elif m.is_purecall:
            tags.append("purecall")
        elif m.is_thunk:
            tags.append("thunk")
        elif m.is_getter:
            tags.append(f"getter(+0x{m.getter_setter_offset:X})")
        elif m.is_setter:
            tags.append(f"setter(+0x{m.getter_setter_offset:X})")
        if m.accessed_offsets:
            offs = ", ".join(dict.fromkeys(a["offset"] for a in m.accessed_offsets[:4]))
            tags.append(f"touches [{offs}]")
        out.append(f"    {ret} (*{fname})({param_str}); // {' | '.join(tags)}")
    out.append("};")
    return out


def _format_field_decl(
    fld: ReconstructedField,
    vt_type_by_off: dict[int, str],
    is_cpp: bool,
) -> str:
    kind = fld.field_type.kind
    c_type = fld.field_type.c_type

    if kind == TypeKind.PADDING:
        return f"uint8_t {fld.name}[0x{fld.size:X}];"

    if kind == TypeKind.VTABLE_PTR and fld.offset in vt_type_by_off:
        return f"{vt_type_by_off[fld.offset]}* {fld.name};"

    if kind == TypeKind.INLINE_ASCII:
        return f"char {fld.name}[0x{fld.size:X}];"

    if kind == TypeKind.INLINE_UTF16:
        count = max(1, fld.size // 2)
        return f"wchar_t {fld.name}[0x{count:X}];"

    if kind == TypeKind.ARRAY:
        count = fld.field_type.element_count or max(1, fld.size // 4)
        elem = fld.field_type.element_type or c_type
        return f"{elem} {fld.name}[{count}];"

    if not is_cpp:
        if kind == TypeKind.ATOMIC:
            inner = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}.get(fld.size, "uint32_t")
            return f"volatile {inner} {fld.name};"
        if kind == TypeKind.STD_VECTOR:
            return f"StdVectorRaw {fld.name};"
        if kind == TypeKind.STD_SHARED_PTR:
            return f"StdSharedPtrRaw {fld.name};"
        if kind == TypeKind.SIMD128:
            return f"uint8_t {fld.name}[16];"

    return f"{c_type} {fld.name};"


def _format_field_comment(
    fld: ReconstructedField,
    s: ReconstructedStruct,
    include_confidence: bool,
) -> str:
    if fld.field_type.kind == TypeKind.PADDING:
        return f"0x{fld.offset:04X} (unobserved, {fld.size} bytes)"

    parts: list[str] = [f"0x{fld.offset:04X}"]

    if fld.field_type.kind == TypeKind.VTABLE_PTR:
        for vt in s.vtables:
            if vt.field_offset_in_object == fld.offset:
                called = sum(1 for m in vt.methods if m.live_call_count > 0)
                extra = f", {called} called live" if called else ""
                parts.append(f"-> {vt.module_offset} ({len(vt.methods)} methods{extra})")
                break
    else:
        rw_bits: list[str] = []
        if fld.read_count > 0:
            rw_bits.append(f"R:{fld.read_count}")
        if fld.write_count > 0:
            rw_bits.append(f"W:{fld.write_count}")
        if fld.observed_instructions:
            insns = ", ".join(fld.observed_instructions[:3])
            if rw_bits:
                parts.append(f"{'/'.join(rw_bits)} via {insns}")
            else:
                parts.append(f"via {insns}")
        elif rw_bits:
            parts.append("/".join(rw_bits))

    if fld.child_struct_name:
        parts.append(f"-> sub-struct {fld.child_struct_name}")

    if fld.observed_bitmasks:
        masks = ", ".join(f"0x{m:X}" for m in fld.observed_bitmasks[:6])
        parts.append(f"masks=[{masks}]")

    if fld.sample_values:
        parts.append(f"val={fld.sample_values[0]}")

    if fld.mutation_profile not in ("unknown", ""):
        parts.append(fld.mutation_profile)

    if fld.user_comment:
        parts.append(fld.user_comment)

    if include_confidence and fld.confidence > 0:
        parts.append(f"conf={int(round(fld.confidence * 100))}%")

    return " | ".join(parts)
