"""Unified exporter dispatcher for C++, C11, Rust, Ghidra, IDA, Binary Ninja, ReClass.NET, HTML, and JSON."""

from __future__ import annotations

import json

from structlens.core.models import ObjectGraph
from structlens.exporters.binja_exporter import export_binja_script
from structlens.exporters.cpp_exporter import export_cpp_header
from structlens.exporters.ghidra_exporter import export_ghidra_script
from structlens.exporters.html_exporter import export_html_report
from structlens.exporters.ida_exporter import export_ida_script
from structlens.exporters.reclass_exporter import export_reclass_xml
from structlens.exporters.rust_exporter import export_rust_ffi
from structlens.exporters.whybranch_exporter import export_whybranch_symbols


def export_graph(
    graph: ObjectGraph,
    fmt: str = "cpp",
    include_static_asserts: bool = True,
) -> str:
    key = fmt.lower().strip()
    if key in ("cpp", "c++", "hpp"):
        return export_cpp_header(graph, lang="cpp", include_static_asserts=include_static_asserts)
    if key in ("c", "h", "c11"):
        return export_cpp_header(graph, lang="c", include_static_asserts=include_static_asserts)
    if key in ("rust", "rs"):
        return export_rust_ffi(graph, include_asserts=include_static_asserts)
    if key == "ghidra":
        return export_ghidra_script(graph)
    if key == "ida":
        return export_ida_script(graph)
    if key in ("binja", "binaryninja", "bn"):
        return export_binja_script(graph)
    if key in ("reclass", "rcnet", "xml"):
        return export_reclass_xml(graph)
    if key == "html":
        return export_html_report(graph)
    if key == "whybranch":
        return export_whybranch_symbols(graph)
    if key == "json":
        return json.dumps(graph.to_dict(), indent=2)
    raise ValueError(
        f"Unsupported export format '{fmt}'. Choose: cpp, c, rust, ghidra, ida, binja, reclass, html, whybranch, json."
    )


__all__ = [
    "export_binja_script",
    "export_cpp_header",
    "export_ghidra_script",
    "export_graph",
    "export_html_report",
    "export_ida_script",
    "export_reclass_xml",
    "export_rust_ffi",
    "export_whybranch_symbols",
]
