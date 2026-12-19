"""Export a StructLens ObjectGraph directly into WhyBranch's native symbol & struct-field format.

Usage with WhyBranch:
    structlens replay capture.structlens.json --format whybranch --out symbols.json
    whybranch diff fail.jsonl ok.jsonl --symbols symbols.json
"""

from __future__ import annotations

import json
from typing import Any

from structlens.core.models import ObjectGraph


def export_whybranch_symbols(graph: ObjectGraph) -> str:
    """Export all VTable methods and semantic struct field offsets for WhyBranch `--symbols`."""
    functions: list[dict[str, Any]] = []
    struct_fields: dict[str, str] = {}
    seen_funcs: set[tuple[str, str]] = set()
    primary_module = ""

    # Walk reverse topological order so root struct fields take precedence on shared offsets
    for st in reversed(graph.ordered_structs()):
        sname = st.name
        for fld in st.fields:
            if fld.name.startswith("pad_"):
                continue
            off_key = f"+0x{fld.offset:x}"
            label = f"{sname}.{fld.name}: {fld.field_type.c_type}"
            if fld.observed_bitmasks:
                masks = ",".join(hex(m) for m in fld.observed_bitmasks[:3])
                label = f"{label} [masks={masks}]"
            struct_fields.setdefault(off_key, label)

        for vt in st.vtables:
            for m in vt.methods:
                full_name = f"{sname}::{m.display_name}"
                mod = ""
                rva = ""
                if "+" in m.module_offset:
                    mod, rva = m.module_offset.split("+", 1)
                    mod = mod.strip()
                    rva = rva.strip()
                    if not primary_module:
                        primary_module = mod
                key = (mod, rva or hex(m.address))
                if key in seen_funcs:
                    continue
                seen_funcs.add(key)
                entry: dict[str, Any] = {"name": full_name, "module": mod}
                if rva:
                    entry["rva"] = rva
                else:
                    entry["address"] = hex(m.address)
                functions.append(entry)

    payload: dict[str, Any] = {
        "format": "whybranch-symbols-v1",
        "generator": "structlens",
        "module": primary_module,
        "functions": functions,
        "structs": struct_fields,
    }
    return json.dumps(payload, indent=2)
