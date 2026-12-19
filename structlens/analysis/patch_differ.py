"""SDK Header Parser & Patch-Diff Alignment Engine.

Parses an existing C/C++ struct header and aligns it against a newly reconstructed
runtime `ReconstructedStruct` using order-preserving DP alignment to detect:
  - UNCHANGED fields
  - SHIFTED offsets (+delta / -delta after a binary update!)
  - TYPE_CHANGED fields
  - REMOVED fields
  - ADDED new fields

Also produces `FieldAnnotation` mappings to automatically migrate semantic field names
and comments into an updated, compilable C++20 header with fresh `static_assert` checks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from structlens.core.models import (
    FieldAnnotation,
    ReconstructedField,
    ReconstructedStruct,
    TypeKind,
)

_TYPE_INFO_MAP: dict[str, tuple[TypeKind, int]] = {
    "bool": (TypeKind.BOOL, 1),
    "char": (TypeKind.INT8, 1),
    "signed char": (TypeKind.INT8, 1),
    "unsigned char": (TypeKind.UINT8, 1),
    "int8_t": (TypeKind.INT8, 1),
    "uint8_t": (TypeKind.UINT8, 1),
    "byte": (TypeKind.UINT8, 1),
    "short": (TypeKind.INT16, 2),
    "unsigned short": (TypeKind.UINT16, 2),
    "int16_t": (TypeKind.INT16, 2),
    "uint16_t": (TypeKind.UINT16, 2),
    "wchar_t": (TypeKind.UINT16, 2),
    "int": (TypeKind.INT32, 4),
    "unsigned int": (TypeKind.UINT32, 4),
    "unsigned": (TypeKind.UINT32, 4),
    "int32_t": (TypeKind.INT32, 4),
    "uint32_t": (TypeKind.UINT32, 4),
    "long": (TypeKind.INT32, 4),
    "unsigned long": (TypeKind.UINT32, 4),
    "dword": (TypeKind.UINT32, 4),
    "int64_t": (TypeKind.INT64, 8),
    "uint64_t": (TypeKind.UINT64, 8),
    "long long": (TypeKind.INT64, 8),
    "unsigned long long": (TypeKind.UINT64, 8),
    "size_t": (TypeKind.UINT64, 8),
    "uintptr_t": (TypeKind.UINT64, 8),
    "intptr_t": (TypeKind.INT64, 8),
    "float": (TypeKind.FLOAT, 4),
    "double": (TypeKind.DOUBLE, 8),
    "vec2": (TypeKind.VEC2, 8),
    "vec3": (TypeKind.VEC3, 12),
    "vec4": (TypeKind.VEC4, 16),
    "vector3": (TypeKind.VEC3, 12),
    "vector4": (TypeKind.VEC4, 16),
    "mat4x4": (TypeKind.MAT4X4, 64),
    "matrix4x4": (TypeKind.MAT4X4, 64),
    "__m128": (TypeKind.SIMD128, 16),
    "msvcstdstring": (TypeKind.STD_STRING, 32),
    "gnustdstring": (TypeKind.STD_STRING, 32),
    "libcxxstdstring": (TypeKind.STD_STRING, 24),
    "std::string": (TypeKind.STD_STRING, 32),
    "stdvectorraw": (TypeKind.STD_VECTOR, 24),
}

_INT32_FAMILY = {TypeKind.INT32, TypeKind.UINT32, TypeKind.BITFLAGS, TypeKind.ATOMIC}
_INT64_FAMILY = {TypeKind.INT64, TypeKind.UINT64, TypeKind.POINTER, TypeKind.VTABLE_PTR, TypeKind.FUNC_PTR}
_INT8_FAMILY = {TypeKind.INT8, TypeKind.UINT8, TypeKind.BOOL}
_PTR_FAMILY = {TypeKind.POINTER, TypeKind.VTABLE_PTR, TypeKind.FUNC_PTR, TypeKind.CSTRING_PTR, TypeKind.WSTRING_PTR}


@dataclass
class ParsedHeaderField:
    name: str
    c_type: str
    kind: TypeKind
    offset: int
    size: int
    is_padding: bool = False
    pointee_type: Optional[str] = None
    comment: str = ""


@dataclass
class ParsedHeaderStruct:
    name: str
    fields: list[ParsedHeaderField] = field(default_factory=list)
    total_size: int = 0

    @property
    def semantic_fields(self) -> list[ParsedHeaderField]:
        return [f for f in self.fields if not f.is_padding]


@dataclass
class PatchFieldDiff:
    status: str  # UNCHANGED, SHIFTED, TYPE_CHANGED, REMOVED, ADDED
    old_name: Optional[str] = None
    old_type: Optional[str] = None
    old_offset: Optional[int] = None
    new_name: Optional[str] = None
    new_type: Optional[str] = None
    new_offset: Optional[int] = None
    offset_delta: int = 0
    confidence: float = 0.0
    note: str = ""


@dataclass
class PatchDiffReport:
    old_struct_name: str
    new_struct_name: str
    old_size: int
    new_size: int
    entries: list[PatchFieldDiff] = field(default_factory=list)
    suggested_annotations: dict[int, FieldAnnotation] = field(default_factory=dict)

    @property
    def summary_counts(self) -> dict[str, int]:
        counts = {"UNCHANGED": 0, "SHIFTED": 0, "TYPE_CHANGED": 0, "REMOVED": 0, "ADDED": 0}
        for e in self.entries:
            counts[e.status] = counts.get(e.status, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_struct": self.old_struct_name,
            "new_struct": self.new_struct_name,
            "old_size": hex(self.old_size),
            "new_size": hex(self.new_size),
            "size_delta": self.new_size - self.old_size,
            "summary": self.summary_counts,
            "entries": [
                {
                    "status": e.status,
                    "old_name": e.old_name,
                    "old_type": e.old_type,
                    "old_offset": hex(e.old_offset) if e.old_offset is not None else None,
                    "new_name": e.new_name,
                    "new_type": e.new_type,
                    "new_offset": hex(e.new_offset) if e.new_offset is not None else None,
                    "offset_delta": (f"+0x{e.offset_delta:X}" if e.offset_delta > 0 else f"-0x{-e.offset_delta:X}" if e.offset_delta < 0 else "0x0"),
                    "confidence": round(e.confidence, 3),
                    "note": e.note,
                }
                for e in self.entries
            ],
        }

    def to_markdown(self) -> str:
        c = self.summary_counts
        delta = self.new_size - self.old_size
        delta_s = f"+0x{delta:X}" if delta > 0 else (f"-0x{-delta:X}" if delta < 0 else "0x0")
        lines = [
            f"# SDK Patch Diff: `{self.old_struct_name}` -> `{self.new_struct_name}`",
            "",
            f"- **Size**: `0x{self.old_size:X}` -> `0x{self.new_size:X}` ({delta_s})",
            f"- **Summary**: {c['UNCHANGED']} unchanged, {c['SHIFTED']} shifted, "
            f"{c['TYPE_CHANGED']} type changed, {c['ADDED']} added, {c['REMOVED']} removed",
            "",
            "| Status | Field | Old Offset | New Offset | Delta | Old Type -> New Type |",
            "|---|---|---|---|---|---|",
        ]
        for e in self.entries:
            name = e.old_name or e.new_name or "?"
            o_off = f"`0x{e.old_offset:04X}`" if e.old_offset is not None else "—"
            n_off = f"`0x{e.new_offset:04X}`" if e.new_offset is not None else "—"
            d_str = (
                f"`+0x{e.offset_delta:X}`" if e.offset_delta > 0
                else (f"`-0x{-e.offset_delta:X}`" if e.offset_delta < 0 else "`0x0`")
            )
            if e.status in ("ADDED", "REMOVED"):
                d_str = "—"
            types = (
                f"`{e.old_type}`" if e.old_type == e.new_type
                else f"`{e.old_type or '—'}` -> `{e.new_type or '—'}`"
            )
            lines.append(f"| **{e.status}** | `{name}` | {o_off} | {n_off} | {d_str} | {types} |")
        lines.append("")
        return "\n".join(lines)


def _classify_c_type(c_type: str, field_name: str, ptr_size: int = 8) -> tuple[TypeKind, int, Optional[str]]:
    raw = re.sub(r"\s+", " ", c_type).strip()
    low = raw.lower()
    # Remove qualifiers for lookup
    clean = re.sub(r"\b(const|volatile|mutable|struct|class|enum)\b", "", raw).strip()
    clean_low = clean.lower()

    if "vtable" in field_name.lower() or "vtable" in clean_low or clean_low == "void**":
        return TypeKind.VTABLE_PTR, ptr_size, clean.rstrip("*").strip() or None

    if clean_low.startswith("std::atomic<") and clean_low.endswith(">"):
        inner = clean[clean.find("<") + 1 : -1].strip()
        _, inner_sz, _ = _classify_c_type(inner, field_name, ptr_size)
        return TypeKind.ATOMIC, inner_sz, None

    if clean_low.startswith(("stdvector<", "std::vector<")):
        return TypeKind.STD_VECTOR, ptr_size * 3, None

    if clean_low.startswith(("stdsharedptr<", "std::shared_ptr<")):
        inner = clean[clean.find("<") + 1 : -1].strip()
        return TypeKind.STD_SHARED_PTR, ptr_size * 2, inner

    if "char*" in low.replace(" ", ""):
        return TypeKind.CSTRING_PTR, ptr_size, "char"
    if "wchar_t*" in low.replace(" ", ""):
        return TypeKind.WSTRING_PTR, ptr_size, "wchar_t"

    if clean.endswith("*"):
        pointee = clean.rstrip("*").strip()
        return TypeKind.POINTER, ptr_size, pointee or None

    if clean_low in _TYPE_INFO_MAP:
        kind, sz = _TYPE_INFO_MAP[clean_low]
        if kind == TypeKind.UINT64 and clean_low in ("size_t", "uintptr_t"):
            sz = ptr_size
        return kind, sz, None

    if "flags" in clean_low or "flags" in field_name.lower():
        return TypeKind.BITFLAGS, 4, None

    return TypeKind.STRUCT, 4, None


def parse_cpp_structs(header_text: str, ptr_size: int = 8) -> dict[str, ParsedHeaderStruct]:
    """Parse C/C++ struct/class definitions and `static_assert(offsetof(...))` hints from header text."""
    # Remove /* ... */ comments while preserving newlines
    no_block = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), header_text, flags=re.DOTALL)

    # Extract explicit static_assert(offsetof(Struct, field) == 0xXX)
    explicit_offsets: dict[tuple[str, str], int] = {}
    for m in re.finditer(
        r"(?:static_assert|_Static_assert)\s*\(\s*offsetof\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*==\s*(0x[0-9a-fA-F]+|\d+)",
        no_block,
    ):
        explicit_offsets[(m.group(1), m.group(2))] = int(m.group(3), 0)

    explicit_sizes: dict[str, int] = {}
    for m in re.finditer(
        r"(?:static_assert|_Static_assert)\s*\(\s*sizeof\s*\(\s*(\w+)\s*\)\s*==\s*(0x[0-9a-fA-F]+|\d+)",
        no_block,
    ):
        explicit_sizes[m.group(1)] = int(m.group(2), 0)

    structs: dict[str, ParsedHeaderStruct] = {}
    # Find each `struct/class Name { ... };` (non-nested)
    pattern = re.compile(
        r"\b(?:struct|class)\s+(\w+)(?:\s*:\s*[^{]+)?\s*\{([^{}]*)\}\s*;",
        re.DOTALL,
    )
    packed = "#pragma pack" in no_block

    for m in pattern.finditer(no_block):
        sname = m.group(1)
        body = m.group(2)
        if sname.endswith("_VTable") or sname in ("Vec2", "Vec3", "Vec4", "Mat4x4", "MsvcStdString", "GnuStdString", "LibcxxStdString", "StdVectorRaw"):
            continue

        fields: list[ParsedHeaderField] = []
        cursor = 0

        for raw_line in body.splitlines():
            # Split inline comment
            if "//" in raw_line:
                code_part, comment_part = raw_line.split("//", 1)
            else:
                code_part, comment_part = raw_line, ""
            code_part = code_part.strip()
            comment_part = comment_part.strip()

            if not code_part or code_part.startswith("#"):
                continue
            if code_part in ("public:", "private:", "protected:"):
                continue
            # Skip methods / function pointers in vtable structs
            if "(" in code_part:
                continue
            if not code_part.endswith(";"):
                continue
            stmt = code_part[:-1].strip()
            # Strip default initializer `= ...` or `{...}`
            stmt = re.sub(r"\s*=.*$", "", stmt).strip()

            # Match `<type> <name>[<arr>]` or `<type> <name>`
            arr_m = re.match(r"^(.+?)\s+(\w+)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]$", stmt)
            arr_count: Optional[int] = None
            if arr_m:
                c_type = arr_m.group(1).strip()
                fname = arr_m.group(2).strip()
                arr_count = int(arr_m.group(3), 0)
            else:
                fld_m = re.match(r"^(.+?[\s\*\&])(\w+)$", stmt)
                if not fld_m:
                    continue
                c_type = fld_m.group(1).strip()
                fname = fld_m.group(2).strip()

            kind, elem_size, pointee = _classify_c_type(c_type, fname, ptr_size)
            is_pad = fname.lower().startswith(("pad_", "_pad", "unk_pad", "padding"))

            if arr_count is not None:
                size = elem_size * arr_count
                if is_pad:
                    kind = TypeKind.PADDING
                elif kind == TypeKind.INT8 and c_type.strip() == "char":
                    kind = TypeKind.INLINE_ASCII
                else:
                    kind = TypeKind.ARRAY
            else:
                size = elem_size

            # Determine offset: explicit static_assert > comment `0xXXXX` > sequential layout
            off = explicit_offsets.get((sname, fname))
            if off is None:
                cm = re.match(r"^(0x[0-9a-fA-F]+)\b", comment_part)
                if cm:
                    off = int(cm.group(1), 16)
            if off is None:
                align = 1 if packed else min(elem_size, ptr_size)
                if align > 1 and (cursor % align) != 0:
                    cursor += align - (cursor % align)
                off = cursor

            fields.append(
                ParsedHeaderField(
                    name=fname,
                    c_type=c_type if arr_count is None else f"{c_type}[{arr_count}]",
                    kind=kind,
                    offset=off,
                    size=size,
                    is_padding=is_pad,
                    pointee_type=pointee,
                    comment=comment_part,
                )
            )
            cursor = max(cursor, off + size)

        if fields:
            total_sz = explicit_sizes.get(sname, cursor)
            structs[sname] = ParsedHeaderStruct(name=sname, fields=fields, total_size=total_sz)

    return structs


def _field_similarity(old_f: ParsedHeaderField, new_f: ReconstructedField) -> float:
    """Compute semantic similarity score between an old SDK header field and a live field."""
    ok = old_f.kind
    nk = new_f.field_type.kind

    score = 0.0
    if ok == nk and old_f.size == new_f.size:
        score += 12.0
    elif ok == nk:
        score += 7.0
    elif (ok in _INT32_FAMILY and nk in _INT32_FAMILY) or (ok in _INT8_FAMILY and nk in _INT8_FAMILY):
        score += 7.5
    elif ok in _PTR_FAMILY and nk in _PTR_FAMILY:
        score += 8.0
    elif ok in _INT64_FAMILY and nk in _INT64_FAMILY and old_f.size == new_f.size:
        score += 5.0
    elif old_f.size == new_f.size:
        score += 2.0
    else:
        score -= 8.0

    # Strong bonus if pointer points to same/similar class name (e.g. Inventory* -> Game_Inventory*)
    if old_f.pointee_type and new_f.child_struct_name:
        o_pt = old_f.pointee_type.lower().split("::")[-1].split("_")[-1]
        n_pt = new_f.child_struct_name.lower().split("::")[-1].split("_")[-1]
        if o_pt and n_pt and (o_pt in n_pt or n_pt in o_pt):
            score += 9.0

    # Bonus for exact offset match or small realistic patch shift (<= 0x80 bytes)
    delta = abs(new_f.offset - old_f.offset)
    if delta == 0:
        score += 3.5
    elif delta <= 0x20:
        score += 2.0
    elif delta <= 0x80:
        score += 0.5
    elif delta > 0x200:
        score -= 4.0

    # Vtable at +0x00 strongly anchors alignment
    if ok == TypeKind.VTABLE_PTR and nk == TypeKind.VTABLE_PTR and old_f.offset == new_f.offset:
        score += 15.0

    return score


def diff_header_against_struct(
    old_struct: ParsedHeaderStruct,
    live_struct: ReconstructedStruct,
) -> PatchDiffReport:
    """Align an old SDK struct definition against a freshly reconstructed live struct."""
    old_fields = old_struct.semantic_fields
    new_fields = [f for f in live_struct.fields if f.field_type.kind != TypeKind.PADDING]

    m, n = len(old_fields), len(new_fields)
    gap_penalty = -3.5

    # Order-preserving DP alignment table
    dp = [[0.0] * (n + 1) for _ in range(m + 1)]
    bt = [[0] * (n + 1) for _ in range(m + 1)]  # 1=match, 2=delete(old), 3=insert(new)

    for i in range(1, m + 1):
        dp[i][0] = i * gap_penalty
        bt[i][0] = 2
    for j in range(1, n + 1):
        dp[0][j] = j * gap_penalty
        bt[0][j] = 3

    for i in range(1, m + 1):
        for j in range(1, n + 1):
            sim = _field_similarity(old_fields[i - 1], new_fields[j - 1])
            # Shift-consistency bonus when previous pair had the exact same delta!
            if i >= 2 and j >= 2 and bt[i - 1][j - 1] == 1:
                prev_delta = new_fields[j - 2].offset - old_fields[i - 2].offset
                curr_delta = new_fields[j - 1].offset - old_fields[i - 1].offset
                if prev_delta == curr_delta:
                    sim += 3.5

            match_s = dp[i - 1][j - 1] + sim
            del_s = dp[i - 1][j] + gap_penalty
            ins_s = dp[i][j - 1] + gap_penalty

            if match_s >= del_s and match_s >= ins_s:
                dp[i][j] = match_s
                bt[i][j] = 1
            elif del_s >= ins_s:
                dp[i][j] = del_s
                bt[i][j] = 2
            else:
                dp[i][j] = ins_s
                bt[i][j] = 3

    # Backtrack alignment
    aligned: list[tuple[Optional[ParsedHeaderField], Optional[ReconstructedField]]] = []
    i, j = m, n
    while i > 0 or j > 0:
        move = bt[i][j]
        if move == 1 and i > 0 and j > 0:
            aligned.append((old_fields[i - 1], new_fields[j - 1]))
            i -= 1
            j -= 1
        elif move == 2 and i > 0:
            aligned.append((old_fields[i - 1], None))
            i -= 1
        else:
            aligned.append((None, new_fields[j - 1]))
            j -= 1
    aligned.reverse()

    entries: list[PatchFieldDiff] = []
    suggested_annotations: dict[int, FieldAnnotation] = {}

    for old_f, new_f in aligned:
        if old_f is not None and new_f is not None:
            delta = new_f.offset - old_f.offset
            sim = _field_similarity(old_f, new_f)
            type_same = (
                old_f.kind == new_f.field_type.kind
                or (old_f.kind in _INT32_FAMILY and new_f.field_type.kind in _INT32_FAMILY)
                or (old_f.kind in _INT8_FAMILY and new_f.field_type.kind in _INT8_FAMILY)
                or (old_f.kind in _PTR_FAMILY and new_f.field_type.kind in _PTR_FAMILY)
            )
            if delta == 0 and type_same:
                status = "UNCHANGED"
                note = "exact match"
            elif type_same:
                status = "SHIFTED"
                sign = "+" if delta > 0 else "-"
                note = f"shifted by {sign}0x{abs(delta):X}"
            else:
                status = "TYPE_CHANGED"
                note = f"type changed ({old_f.c_type} -> {new_f.field_type.c_type})"

            conf = max(0.35, min(0.99, sim / 18.0))
            entries.append(
                PatchFieldDiff(
                    status=status,
                    old_name=old_f.name,
                    old_type=old_f.c_type,
                    old_offset=old_f.offset,
                    new_name=old_f.name,
                    new_type=new_f.field_type.c_type,
                    new_offset=new_f.offset,
                    offset_delta=delta,
                    confidence=conf,
                    note=note,
                )
            )
            # Carry semantic field name forward to the new offset!
            if old_f.kind != TypeKind.VTABLE_PTR:
                suggested_annotations[new_f.offset] = FieldAnnotation(
                    offset=new_f.offset,
                    name=old_f.name,
                    c_type=new_f.field_type.c_type,
                    size=new_f.size,
                    comment=f"migrated from 0x{old_f.offset:04X} ({note})" if delta != 0 else "verified unchanged",
                )
        elif old_f is not None:
            entries.append(
                PatchFieldDiff(
                    status="REMOVED",
                    old_name=old_f.name,
                    old_type=old_f.c_type,
                    old_offset=old_f.offset,
                    note="not observed in updated binary",
                )
            )
        elif new_f is not None:
            entries.append(
                PatchFieldDiff(
                    status="ADDED",
                    new_name=new_f.name,
                    new_type=new_f.field_type.c_type,
                    new_offset=new_f.offset,
                    confidence=new_f.confidence,
                    note="newly discovered field",
                )
            )

    return PatchDiffReport(
        old_struct_name=old_struct.name,
        new_struct_name=live_struct.name,
        old_size=old_struct.total_size,
        new_size=live_struct.total_size,
        entries=entries,
        suggested_annotations=suggested_annotations,
    )
