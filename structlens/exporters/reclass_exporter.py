"""ReClass.NET XML exporter (.rcnet compatible structure definitions)."""

from __future__ import annotations

import uuid
from xml.sax.saxutils import escape

from structlens.core.models import ObjectGraph, ReconstructedField, TypeKind


def _reclass_node_type(fld: ReconstructedField) -> str:
    k = fld.field_type.kind
    mapping = {
        TypeKind.VTABLE_PTR: "VirtualMethodTableNode",
        TypeKind.BOOL: "BoolNode",
        TypeKind.INT8: "Int8Node",
        TypeKind.UINT8: "UInt8Node",
        TypeKind.INT16: "Int16Node",
        TypeKind.UINT16: "UInt16Node",
        TypeKind.INT32: "Int32Node",
        TypeKind.UINT32: "UInt32Node",
        TypeKind.INT64: "Int64Node",
        TypeKind.UINT64: "UInt64Node",
        TypeKind.FLOAT: "FloatNode",
        TypeKind.DOUBLE: "DoubleNode",
        TypeKind.VEC2: "Vector2Node",
        TypeKind.VEC3: "Vector3Node",
        TypeKind.VEC4: "Vector4Node",
        TypeKind.MAT4X4: "Matrix4x4Node",
        TypeKind.POINTER: "PointerNode",
        TypeKind.FUNC_PTR: "FunctionPtrNode",
        TypeKind.CSTRING_PTR: "Utf8TextPtrNode",
        TypeKind.WSTRING_PTR: "Utf16TextPtrNode",
        TypeKind.INLINE_ASCII: "Utf8TextNode",
        TypeKind.INLINE_UTF16: "Utf16TextNode",
        TypeKind.BITFLAGS: "Hex32Node",
        TypeKind.ATOMIC: "UInt32Node",
    }
    return mapping.get(k, "Hex64Node" if fld.size == 8 else "Hex32Node")


def _xml_attr(val: str) -> str:
    return escape(val, {'"': "&quot;", "'": "&apos;"})


def export_reclass_xml(graph: ObjectGraph) -> str:
    """Export reconstructed structs to ReClass.NET XML format."""
    ordered = graph.ordered_structs()
    uuid_by_name = {s.name: str(uuid.uuid5(uuid.NAMESPACE_DNS, f"structlens.{s.name}")) for s in ordered}

    lines: list[str] = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<reclass version="65537" type="x64">',
        "  <custom_data />",
        "  <type_mapping />",
        "  <enums />",
        "  <classes>",
    ]

    for s in ordered:
        cid = uuid_by_name[s.name]
        lines.append(
            f'    <class uuid="{cid}" name="{_xml_attr(s.name)}" '
            f'comment="Reconstructed by StructLens" address="{hex(s.base_addr)}">'
        )
        for fld in s.fields:
            if fld.field_type.kind == TypeKind.PADDING:
                rem = fld.size
                while rem >= 8:
                    lines.append('      <node type="Hex64Node" name="" comment="padding" hidden="false" />')
                    rem -= 8
                while rem >= 4:
                    lines.append('      <node type="Hex32Node" name="" comment="padding" hidden="false" />')
                    rem -= 4
                while rem >= 1:
                    lines.append('      <node type="Hex8Node" name="" comment="padding" hidden="false" />')
                    rem -= 1
                continue

            ntype = _reclass_node_type(fld)
            comment = f"0x{fld.offset:04X} conf={int(fld.confidence * 100)}%"
            if fld.sample_values:
                comment += f" val={fld.sample_values[0]}"
            extra = ""
            if fld.field_type.kind == TypeKind.INLINE_ASCII:
                extra = f' length="{fld.size}"'
            elif fld.field_type.kind == TypeKind.INLINE_UTF16:
                extra = f' length="{max(1, fld.size // 2)}"'
            elif fld.child_struct_name and fld.child_struct_name in uuid_by_name:
                extra = f' reference="{uuid_by_name[fld.child_struct_name]}"'
            elif fld.field_type.kind in (
                TypeKind.STD_STRING, TypeKind.STD_VECTOR, TypeKind.STD_SHARED_PTR, TypeKind.SIMD128, TypeKind.ARRAY
            ):
                # Emit exact byte-sized Hex8/Hex64 nodes so ReClass alignment stays exact
                rem = fld.size
                first = True
                while rem >= 8:
                    nm = _xml_attr(fld.name) if first else ""
                    cm = _xml_attr(f"{fld.field_type.c_type} | {comment}") if first else ""
                    lines.append(f'      <node type="Hex64Node" name="{nm}" comment="{cm}" hidden="false" />')
                    first = False
                    rem -= 8
                while rem >= 1:
                    lines.append('      <node type="Hex8Node" name="" comment="" hidden="false" />')
                    rem -= 1
                continue

            lines.append(
                f'      <node type="{ntype}" name="{_xml_attr(fld.name)}" '
                f'comment="{_xml_attr(comment)}" hidden="false"{extra} />'
            )
        lines.append("    </class>")

    lines.extend(["  </classes>", "</reclass>", ""])
    return "\n".join(lines)
