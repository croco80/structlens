"""Rust FFI (`#[repr(C, packed)]`) exporter with compile-time `offset_of!` layout assertions."""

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

_C_TO_RUST_PRIM: dict[str, str] = {
    "void": "()",
    "bool": "bool",
    "int8_t": "i8",
    "uint8_t": "u8",
    "int16_t": "i16",
    "uint16_t": "u16",
    "int32_t": "i32",
    "uint32_t": "u32",
    "int64_t": "i64",
    "uint64_t": "u64",
    "float": "f32",
    "double": "f64",
    "void*": "*mut core::ffi::c_void",
    "const char*": "*const core::ffi::c_char",
}


def _needs(structs: Iterable[ReconstructedStruct], kinds: set[TypeKind]) -> bool:
    return any(f.field_type.kind in kinds for s in structs for f in s.fields)


def _uses_substr(structs: Iterable[ReconstructedStruct], needle: str) -> bool:
    return any(needle in f.field_type.c_type for s in structs for f in s.fields)


def _rust_type(fld: ReconstructedField, vt_by_off: dict[int, str]) -> str:
    k = fld.field_type.kind
    if k == TypeKind.PADDING:
        return f"[u8; 0x{fld.size:X}]"
    if k == TypeKind.VTABLE_PTR and fld.offset in vt_by_off:
        return f"*const {vt_by_off[fld.offset]}"
    if k == TypeKind.VTABLE_PTR:
        return "*const *const core::ffi::c_void"
    if k == TypeKind.STD_SHARED_PTR:
        inner = fld.child_struct_name or "core::ffi::c_void"
        return f"StdSharedPtr<{inner}>"
    if k == TypeKind.STD_VECTOR:
        raw_el = fld.field_type.element_type or "u8"
        if raw_el.endswith("*"):
            el = f"*mut {raw_el[:-1]}"
        else:
            el = _C_TO_RUST_PRIM.get(raw_el, "u8")
        return f"StdVector<{el}>"
    if k == TypeKind.STD_STRING:
        if "GnuStdString" in fld.field_type.c_type:
            return "GnuStdString"
        if "LibcxxStdString" in fld.field_type.c_type:
            return "LibcxxStdString"
        return "MsvcStdString"
    if k == TypeKind.POINTER:
        if fld.child_struct_name:
            return f"*mut {fld.child_struct_name}"
        return "*mut core::ffi::c_void"
    if k == TypeKind.FUNC_PTR:
        return "*const core::ffi::c_void"
    if k == TypeKind.CSTRING_PTR:
        return "*const core::ffi::c_char"
    if k == TypeKind.WSTRING_PTR:
        return "*const u16"
    if k == TypeKind.INLINE_ASCII:
        return f"[u8; 0x{fld.size:X}]"
    if k == TypeKind.INLINE_UTF16:
        return f"[u16; 0x{max(1, fld.size // 2):X}]"
    if k == TypeKind.VEC2:
        return "Vec2"
    if k == TypeKind.VEC3:
        return "Vec3"
    if k == TypeKind.VEC4:
        return "Vec4"
    if k == TypeKind.MAT4X4:
        return "Mat4x4"
    if k == TypeKind.SIMD128:
        return "[f32; 4]"
    if k == TypeKind.ATOMIC:
        return {1: "u8", 2: "u16", 4: "u32", 8: "u64"}.get(fld.size, "u32")
    if k == TypeKind.BITFLAGS:
        return {1: "u8", 2: "u16", 4: "u32", 8: "u64"}.get(fld.size, "u32")
    if k == TypeKind.ARRAY:
        cnt = fld.field_type.element_count or max(1, fld.size // 4)
        elem = _C_TO_RUST_PRIM.get(fld.field_type.element_type or "uint32_t", "u32")
        return f"[{elem}; {cnt}]"
    return _C_TO_RUST_PRIM.get(fld.field_type.c_type, f"[u8; 0x{fld.size:X}]")


def _rust_ident(name: str) -> str:
    reserved = {"type", "match", "ref", "in", "mod", "fn", "struct", "enum", "impl", "loop", "move", "use", "self"}
    clean = sanitize_cpp_identifier(name, fallback="field")
    return f"r#{clean}" if clean in reserved else clean


def export_rust_ffi(graph: ObjectGraph, include_asserts: bool = True) -> str:
    """Export an ObjectGraph into clean, zero-warning Rust FFI structs with `offset_of!` asserts."""
    ordered = graph.ordered_structs()
    if not ordered:
        return "// No structs reconstructed.\n"

    root = graph.root or ordered[-1]
    lines: list[str] = [
        "// ============================================================================",
        "// Auto-reconstructed by StructLens — Rust FFI Layout Bindings",
        f"// Root: {root.name} @ 0x{root.base_addr:X} ({len(ordered)} struct(s))",
        "// ============================================================================",
        "#![allow(non_camel_case_types, non_snake_case, dead_code)]",
        "",
    ]

    helpers = False
    if _needs(ordered, {TypeKind.VEC2}):
        lines.append("#[repr(C)] #[derive(Debug, Copy, Clone)] pub struct Vec2 { pub x: f32, pub y: f32 }")
        helpers = True
    if _needs(ordered, {TypeKind.VEC3}):
        lines.append("#[repr(C)] #[derive(Debug, Copy, Clone)] pub struct Vec3 { pub x: f32, pub y: f32, pub z: f32 }")
        helpers = True
    if _needs(ordered, {TypeKind.VEC4}):
        lines.append("#[repr(C)] #[derive(Debug, Copy, Clone)] pub struct Vec4 { pub x: f32, pub y: f32, pub z: f32, pub w: f32 }")
        helpers = True
    if _needs(ordered, {TypeKind.MAT4X4}):
        lines.append("#[repr(C)] #[derive(Debug, Copy, Clone)] pub struct Mat4x4 { pub m: [[f32; 4]; 4] }")
        helpers = True
    if _uses_substr(ordered, "MsvcStdString"):
        lines.append("#[repr(C)] #[derive(Copy, Clone)] pub struct MsvcStdString { pub buf_or_ptr: [u8; 16], pub size: u64, pub capacity: u64 }")
        helpers = True
    if _uses_substr(ordered, "GnuStdString"):
        lines.append("#[repr(C)] #[derive(Copy, Clone)] pub struct GnuStdString { pub ptr: *mut u8, pub size: u64, pub local_buf: [u8; 16] }")
        helpers = True
    if _uses_substr(ordered, "LibcxxStdString"):
        lines.append("#[repr(C)] #[derive(Copy, Clone)] pub struct LibcxxStdString { pub cap_or_short: u64, pub size_or_data: u64, pub ptr_or_tail: u64 }")
        helpers = True
    if _needs(ordered, {TypeKind.STD_VECTOR}):
        lines.append("#[repr(C)] #[derive(Copy, Clone)] pub struct StdVector<T> { pub begin: *mut T, pub end: *mut T, pub capacity: *mut T }")
        helpers = True
    if _needs(ordered, {TypeKind.STD_SHARED_PTR}):
        lines.append("#[repr(C)] #[derive(Copy, Clone)] pub struct StdSharedPtr<T> { pub ptr: *mut T, pub control_block: *mut core::ffi::c_void }")
        helpers = True
    if helpers:
        lines.append("")

    for s in ordered:
        vt_by_off: dict[int, str] = {}
        for vt in s.vtables:
            vt_name = (
                f"{s.name}_VTable"
                if vt.field_offset_in_object == 0
                else f"{s.name}_VTable_0x{vt.field_offset_in_object:X}"
            )
            vt_by_off[vt.field_offset_in_object] = vt_name
            lines.extend(_render_rust_vtable(s, vt, vt_name))
            lines.append("")

        # Bitflag constant modules
        for fld in s.fields:
            if fld.field_type.kind == TypeKind.BITFLAGS and fld.observed_bitmasks:
                under = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}.get(fld.size, "u32")
                lines.append(f"pub mod {s.name}_Flags_0x{fld.offset:04X} {{")
                for mask in fld.observed_bitmasks:
                    bit_tag = f"BIT_{mask.bit_length() - 1}" if (mask & (mask - 1) == 0) else f"MASK_0X{mask:X}"
                    lines.append(f"    pub const {bit_tag}: {under} = 0x{mask:X};")
                lines.append("}")
                lines.append("")

        lines.append(f"// {s.name} @ 0x{s.base_addr:X} (size: 0x{s.total_size:X} bytes)")
        if s.rtti:
            lines.append(f"// RTTI ({s.rtti.abi}): {s.rtti.demangled_name}")
        lines.append("#[repr(C, packed)]")
        lines.append(f"pub struct {s.name} {{")
        for fld in s.fields:
            rtype = _rust_type(fld, vt_by_off)
            rname = _rust_ident(fld.name)
            note = f"0x{fld.offset:04X}"
            if fld.sample_values:
                note += f" | val={fld.sample_values[0]}"
            if fld.confidence > 0:
                note += f" | conf={int(fld.confidence * 100)}%"
            lines.append(f"    pub {rname}: {rtype}, // {note}")
        lines.append("}")

        if include_asserts:
            lines.append(f"const _: () = assert!(core::mem::size_of::<{s.name}>() == 0x{s.total_size:X});")
            for fld in s.fields:
                if fld.field_type.kind == TypeKind.PADDING:
                    continue
                rname = _rust_ident(fld.name)
                lines.append(f"const _: () = assert!(core::mem::offset_of!({s.name}, {rname}) == 0x{fld.offset:04X});")
        lines.append("")

    return "\n".join(lines)


def _render_rust_vtable(s: ReconstructedStruct, vt: VTableInfo, vt_name: str) -> list[str]:
    out = [
        f"// VTable @ 0x{vt.vtable_addr:X} ({vt.module_offset}, {len(vt.methods)} slot(s))",
        "#[repr(C)]",
        f"pub struct {vt_name} {{",
    ]
    used: set[str] = set()
    for m in vt.methods:
        fname = _rust_ident(m.display_name)
        if fname in used:
            fname = f"{fname}_{m.index}"
        used.add(fname)
        ret = _C_TO_RUST_PRIM.get(m.return_type, "usize")
        ret_sig = "" if ret == "()" else f" -> {ret}"
        params = [f"this_ptr: *mut {s.name}"]
        for idx, pt in enumerate(m.param_types):
            params.append(f"arg{idx + 1}: {_C_TO_RUST_PRIM.get(pt, 'usize')}")
        out.append(
            f'    pub {fname}: unsafe extern "C" fn({", ".join(params)}){ret_sig}, // 0x{m.slot_offset:02X}'
        )
    out.append("}")
    return out
