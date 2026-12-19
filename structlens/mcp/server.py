"""Zero-dependency spec-compliant MCP (JSON-RPC 2.0 over stdio) server for StructLens.

Compatible with Claude Desktop, Cursor, Antigravity, Windsurf, and VS Code MCP hosts.
Supports both newline-delimited JSON-RPC framing (MCP 2024-11-05 / 2025-03-26)
and Content-Length LSP-style framing automatically.
"""

from __future__ import annotations

import json
import sys
import traceback
from typing import Any, BinaryIO, Optional

from structlens import __version__
from structlens.backends import list_processes
from structlens.session import StructLensSession

PROTOCOL_VERSION = "2024-11-05"


def _parse_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    return int(str(val).strip(), 0)


TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "list_processes",
        "description": "List running local processes, optionally filtered by substring of process name.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {"type": "string", "description": "Optional case-insensitive process name filter."},
                "limit": {"type": "integer", "description": "Max processes to return (default 50).", "default": 50},
            },
        },
    },
    {
        "name": "attach_process",
        "description": (
            "Attach a read-only StructLens analysis session to a running process PID "
            "or open a saved `.structlens.json` offline capture bundle."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer", "description": "Target process ID (omit if using capture_path)."},
                "backend": {
                    "type": "string",
                    "enum": ["auto", "win32", "frida", "linux", "replay"],
                    "default": "auto",
                    "description": "Instrumentation backend to use.",
                },
                "capture_path": {"type": "string", "description": "Optional path to a .structlens.json capture file."},
            },
        },
    },
    {
        "name": "detach_process",
        "description": "Detach the active process session and release all handles cleanly.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_modules",
        "description": "List loaded executable/DLL/SO modules (name, base, size, path) in the attached process.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter": {"type": "string", "description": "Optional module name substring filter."},
            },
        },
    },
    {
        "name": "inspect_object",
        "description": (
            "Instantly reconstruct a C/C++ struct at `addr` WITHOUT pausing the process. "
            "Combines MSVC/Itanium RTTI parsing, static `this`-pointer dataflow on every virtual method in its vtable(s), "
            "live memory topology (std::string, std::vector, Vec3/Mat4x4, strings, pointers), and recursive sub-struct discovery."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": "Hex or decimal object base pointer (e.g. '0x7FF6A120')."},
                "size": {"type": "string", "description": "Bytes to inspect (hex or int, default '0x100').", "default": "0x100"},
                "max_depth": {"type": "integer", "description": "Recursive child pointer depth (default 2).", "default": 2},
                "format": {
                    "type": "string",
                    "enum": ["cpp", "c", "rust", "html", "json"],
                    "default": "cpp",
                    "description": "Output format to include in response.",
                },
            },
            "required": ["addr"],
        },
    },
    {
        "name": "trace_accesses",
        "description": (
            "Actively watch live memory reads and writes to `[addr, addr + size)` over `duration_s` seconds "
            "(using native PAGE_GUARD / DR0-3 hardware watchpoints, Frida MemoryAccessMonitor, or snapshot diffing), "
            "infer semantic types from executing instructions (movss=float, cmp=int, lock xadd=atomic), "
            "and fuse with static vtable & RTTI analysis into a compilable C/C++ header."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": "Hex or decimal object base pointer."},
                "size": {"type": "string", "description": "Struct byte span to watch (default '0x100').", "default": "0x100"},
                "duration_s": {"type": "number", "description": "Trace duration in seconds (default 2.0).", "default": 2.0},
                "mode": {
                    "type": "string",
                    "enum": ["auto", "page_guard", "hw_breakpoint", "hybrid", "cmodule_stalker", "vtable_hooks", "snapshot_diff"],
                    "default": "auto",
                },
                "max_depth": {"type": "integer", "default": 2},
                "format": {"type": "string", "enum": ["cpp", "c", "rust", "html", "json"], "default": "cpp"},
            },
            "required": ["addr"],
        },
    },
    {
        "name": "analyze_vtable",
        "description": (
            "Deeply inspect an object's vtable (or a raw vtable address): resolves MSVC/Itanium RTTI inheritance hierarchy, "
            "enumerates every virtual method slot, detects destructors/getters/setters/thunks/purecalls, infers parameter & return types, "
            "and returns every `this + offset` field accessed inside each virtual method along with disassembly previews."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": "Object address (default) or raw vtable address."},
                "is_object_addr": {
                    "type": "boolean",
                    "default": True,
                    "description": "True if `addr` is an object whose [addr+0] holds the vtable pointer; False if `addr` IS the vtable.",
                },
                "max_slots": {"type": "integer", "default": 64},
            },
            "required": ["addr"],
        },
    },
    {
        "name": "diff_snapshots",
        "description": (
            "Non-invasively sample memory at `addr` multiple times over `duration_s` to classify fields as "
            "immutable, fluctuating, monotonic, or 0/1 boolean toggle, and detect correlated Vec3 position/velocity fields."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": "Hex or decimal object address."},
                "size": {"type": "string", "default": "0x100"},
                "duration_s": {"type": "number", "default": 1.5},
                "samples": {"type": "integer", "default": 12},
            },
            "required": ["addr"],
        },
    },
    {
        "name": "follow_pointer_chain",
        "description": "Safely dereference a multi-level pointer chain `base_addr + off0 -> *ptr + off1 -> ...` and inspect the destination.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_addr": {"type": "string", "description": "Starting address (hex or int)."},
                "offsets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Ordered list of hex/int offsets to dereference.",
                },
                "inspect_final": {"type": "boolean", "default": True},
                "final_size": {"type": "string", "default": "0x100"},
            },
            "required": ["base_addr", "offsets"],
        },
    },
    {
        "name": "scan_rtti_objects",
        "description": "Scan a module's read-only data section (or custom range) for MSVC/Itanium RTTI-backed C++ vtables and class hierarchies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "module_name": {"type": "string", "description": "Module name filter (defaults to main executable)."},
                "start_addr": {"type": "string", "description": "Optional custom start address."},
                "size": {"type": "string", "default": "0x100000"},
                "max_results": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "annotate_field",
        "description": (
            "Assign a semantic field name, C/C++ type override, or comment to a field at `offset` on `struct_addr`. "
            "Immediately updates the live session graph, C++ header, Ghidra/IDA scripts, and ReClass export."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "struct_addr": {"type": "string", "description": "Address of the struct to annotate (defaults to root struct)."},
                "offset": {"type": "string", "description": "Field byte offset (hex or int, e.g. '0x18')."},
                "name": {"type": "string", "description": "New semantic field name (e.g. 'health')."},
                "c_type": {"type": "string", "description": "Optional C/C++ type override (e.g. 'float', 'Inventory*')."},
                "size": {"type": "integer", "description": "Optional explicit byte size."},
                "comment": {"type": "string", "description": "Optional comment to emit in headers and RE scripts."},
            },
            "required": ["offset"],
        },
    },
    {
        "name": "rename_struct",
        "description": "Rename a reconstructed struct (propagates to all parent pointer references and exports).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "struct_addr": {"type": "string", "description": "Struct base address (defaults to root struct)."},
                "new_name": {"type": "string", "description": "New C/C++ struct name (e.g. 'PlayerEntity')."},
            },
            "required": ["new_name"],
        },
    },
    {
        "name": "export_code",
        "description": "Export the current reconstructed object graph as compilable C++20, C11, Rust FFI, Ghidra Python, IDAPython, Binary Ninja Python, ReClass.NET XML, interactive HTML report, or JSON IR.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "format": {
                    "type": "string",
                    "enum": ["cpp", "c", "rust", "ghidra", "ida", "binja", "reclass", "html", "whybranch", "json"],
                    "default": "cpp",
                },
                "include_static_asserts": {"type": "boolean", "default": True},
                "output_path": {"type": "string", "description": "Optional file path to also write the exported artifact."},
            },
        },
    },
    {
        "name": "save_capture",
        "description": "Save the current session's memory slices, vtables, modules, and recorded trace events to a portable `.structlens.json` offline capture bundle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Destination file path (e.g. 'player_capture.structlens.json')."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "diff_against_header",
        "description": (
            "SDK Patch Differ: compare an existing C/C++ header (file path or inline header text) against the "
            "reconstructed runtime struct to automatically detect shifted offsets, type changes, additions, and removals "
            "after a binary update. Optionally auto-migrates field names and returns the updated C++20 header."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "header_path": {"type": "string", "description": "Path to existing .h/.hpp SDK header file."},
                "header_text": {"type": "string", "description": "Inline C/C++ header text (alternative to header_path)."},
                "struct_name": {"type": "string", "description": "Optional struct name inside the header to diff."},
                "target_addr": {"type": "string", "description": "Optional target struct address (defaults to root)."},
                "apply_migration": {
                    "type": "boolean",
                    "default": True,
                    "description": "If true, migrates matched field names onto new offsets and returns the updated C++20 header.",
                },
            },
        },
    },
    {
        "name": "get_session_report",
        "description": "Return a rich Markdown summary report of all structs, RTTI hierarchies, vtables, bitflags, and confidence scores in the active session.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "find_instances",
        "description": (
            "Scan readable heap regions for all live C++ object instances sharing a given vtable pointer, "
            "object address's vtable, or RTTI class name substring."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "vtable_addr": {"type": "string", "description": "Hex vtable address to search for."},
                "object_addr": {"type": "string", "description": "Object address whose [addr+0] vtable will be searched."},
                "class_name": {"type": "string", "description": "RTTI class name substring (e.g. 'Player')."},
                "module_name": {"type": "string", "description": "Optional module filter when searching by class_name."},
                "max_instances": {"type": "integer", "default": 64},
            },
        },
    },
    {
        "name": "reconstruct_consensus",
        "description": (
            "Multi-Instance Consensus Reconstruction: discovers all live heap sibling instances sharing a vtable "
            "(or RTTI class name) and fuses them together—recovering nullable pointers that were nullptr on one instance, "
            "discrete enum sets, unique per-instance IDs, and true zero padding."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": "Optional anchor object address."},
                "vtable_addr": {"type": "string", "description": "Optional raw vtable address."},
                "class_name": {"type": "string", "description": "Optional RTTI class name substring."},
                "size": {"type": "string", "default": "0x100"},
                "max_instances": {"type": "integer", "default": 32},
                "max_depth": {"type": "integer", "default": 2},
                "format": {"type": "string", "enum": ["cpp", "c", "rust", "html", "json"], "default": "cpp"},
            },
        },
    },
]

RESOURCES_LIST: list[dict[str, Any]] = [
    {
        "uri": "structlens://session/header.hpp",
        "name": "Reconstructed C++20 Header",
        "description": "Live auto-updated C++20 header with vtable structs and static_assert layout verification.",
        "mimeType": "text/x-c++hdr",
    },
    {
        "uri": "structlens://session/graph.json",
        "name": "Reconstructed Object Graph IR",
        "description": "Complete JSON intermediate representation of reconstructed structs, RTTI, vtables, and pointer edges.",
        "mimeType": "application/json",
    },
    {
        "uri": "structlens://session/summary.md",
        "name": "Session Analysis Summary",
        "description": "Markdown overview of the active reverse-engineering session.",
        "mimeType": "text/markdown",
    },
]

PROMPTS_LIST: list[dict[str, Any]] = [
    {
        "name": "reconstruct_cpp_class",
        "description": "Guided workflow to reconstruct a C++ class, its vtable, and nested sub-structs from a live process.",
        "arguments": [
            {"name": "pid", "description": "Target process PID", "required": True},
            {"name": "addr", "description": "Object base address (hex)", "required": True},
        ],
    },
    {
        "name": "bridge_to_ghidra",
        "description": "Workflow to combine live StructLens reconstruction with static Ghidra/IDA analysis.",
        "arguments": [
            {"name": "target_tool", "description": "ghidra or ida", "required": False},
        ],
    },
]


class StructLensMCPServer:
    """Stateful MCP server exposing StructLens over JSON-RPC 2.0 stdio."""

    def __init__(self) -> None:
        self.session: Optional[StructLensSession] = None
        self._use_content_length: bool = False

    def handle_request(self, req: dict[str, Any]) -> Optional[dict[str, Any]]:
        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params") or {}

        # Notifications have no id and require no response
        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": "structlens",
                        "version": __version__,
                    },
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS_SCHEMA}
            elif method == "tools/call":
                name = str(params.get("name", ""))
                args = params.get("arguments") or {}
                result = self._dispatch_tool(name, args)
            elif method == "resources/list":
                result = {"resources": RESOURCES_LIST}
            elif method == "resources/read":
                uri = str(params.get("uri", ""))
                result = self._read_resource(uri)
            elif method == "prompts/list":
                result = {"prompts": PROMPTS_LIST}
            elif method == "prompts/get":
                name = str(params.get("name", ""))
                args = params.get("arguments") or {}
                result = self._get_prompt(name, args)
            else:
                return self._error_response(req_id, -32601, f"Method not found: {method}")

            if req_id is None:
                return None
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            if req_id is None:
                return None
            return self._error_response(req_id, -32000, f"{type(exc).__name__}: {exc}")

    def _require_session(self) -> StructLensSession:
        if self.session is None:
            raise RuntimeError("No active session. Call `attach_process` first.")
        return self.session

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            payload = self._run_tool(name, args)
            text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
            return {"content": [{"type": "text", "text": text}], "isError": False}
        except Exception as exc:
            err_text = f"Error in `{name}`: {type(exc).__name__}: {exc}"
            return {"content": [{"type": "text", "text": err_text}], "isError": True}

    def _run_tool(self, name: str, args: dict[str, Any]) -> Any:
        if name == "list_processes":
            flt = args.get("filter")
            limit = int(args.get("limit", 50))
            procs = list_processes(filter_name=flt)[:limit]
            return {"count": len(procs), "processes": procs}

        if name == "attach_process":
            if self.session is not None:
                self.session.close()
                self.session = None
            pid = args.get("pid")
            backend = str(args.get("backend", "auto"))
            capture_path = args.get("capture_path")
            self.session = StructLensSession.attach(
                pid=int(pid) if pid is not None else None,
                backend=backend,
                capture_path=capture_path,
            )
            return {
                "status": "attached",
                "pid": self.session.backend.pid,
                "arch": self.session.backend.arch.value,
                "backend": self.session.backend.backend_name,
                "modules_count": len(self.session.backend.list_modules()),
                "root_reconstructed": self.session.graph.root.name if (self.session.graph and self.session.graph.root) else None,
            }

        if name == "detach_process":
            if self.session is not None:
                self.session.close()
                self.session = None
            return {"status": "detached"}

        sess = self._require_session()

        if name == "list_modules":
            flt = str(args.get("filter", "")).lower()
            mods = sess.backend.list_modules()
            if flt:
                mods = [m for m in mods if flt in m.name.lower()]
            return {
                "count": len(mods),
                "modules": [
                    {
                        "name": m.name,
                        "base": hex(m.base),
                        "size": hex(m.size),
                        "path": m.path,
                        "sections": [s.name for s in m.sections],
                    }
                    for m in mods[:100]
                ],
            }

        if name == "inspect_object":
            addr = _parse_int(args["addr"])
            size = _parse_int(args.get("size", "0x100"), 0x100)
            depth = int(args.get("max_depth", 2))
            fmt = str(args.get("format", "cpp"))
            graph = sess.inspect_object(addr=addr, size=size, max_depth=depth)
            rendered = sess.export(fmt=fmt)
            return {
                "root": graph.root.name if graph.root else None,
                "structs_count": len(graph.structs),
                "edges_count": len(graph.edges),
                "output": rendered,
            }

        if name == "trace_accesses":
            addr = _parse_int(args["addr"])
            size = _parse_int(args.get("size", "0x100"), 0x100)
            dur = float(args.get("duration_s", 2.0))
            mode = str(args.get("mode", "auto"))
            depth = int(args.get("max_depth", 2))
            fmt = str(args.get("format", "cpp"))
            graph, stats = sess.trace_accesses(
                addr=addr, size=size, duration_s=dur, mode=mode, max_depth=depth
            )
            return {
                "stats": stats,
                "root": graph.root.name if graph.root else None,
                "output": sess.export(fmt=fmt),
            }

        if name == "analyze_vtable":
            addr = _parse_int(args["addr"])
            is_obj = bool(args.get("is_object_addr", True))
            max_slots = int(args.get("max_slots", 64))
            vt = sess.analyze_vtable(addr=addr, is_object_addr=is_obj, max_slots=max_slots)
            if vt is None:
                return {"found": False, "message": f"No valid vtable detected at {hex(addr)}."}
            return {
                "found": True,
                "vtable_addr": hex(vt.vtable_addr),
                "module_offset": vt.module_offset,
                "rtti": {
                    "abi": vt.rtti.abi,
                    "class": vt.rtti.demangled_name,
                    "mangled": vt.rtti.mangled_name,
                    "bases": [
                        {"name": b.name, "offset": hex(b.offset_in_object), "virtual": b.is_virtual}
                        for b in vt.rtti.base_classes
                    ],
                } if vt.rtti else None,
                "method_count": len(vt.methods),
                "methods": [
                    {
                        "index": m.index,
                        "slot_offset": hex(m.slot_offset),
                        "address": hex(m.address),
                        "module_offset": m.module_offset,
                        "name": m.display_name,
                        "signature": f"{m.return_type} ({', '.join(m.param_types)})",
                        "flags": [
                            tag for tag, cond in [
                                ("destructor", m.is_destructor),
                                ("getter", m.is_getter),
                                ("setter", m.is_setter),
                                ("thunk", m.is_thunk),
                                ("purecall", m.is_purecall),
                            ] if cond
                        ],
                        "accessed_offsets": m.accessed_offsets,
                        "disassembly": m.disassembly_preview[:8],
                    }
                    for m in vt.methods
                ],
            }

        if name == "diff_snapshots":
            addr = _parse_int(args["addr"])
            size = _parse_int(args.get("size", "0x100"), 0x100)
            dur = float(args.get("duration_s", 1.5))
            samples = int(args.get("samples", 12))
            diff, _graph = sess.diff_snapshots(addr=addr, size=size, duration_s=dur, samples=samples)
            changed = [
                {
                    "offset": hex(m.offset),
                    "profile": m.profile,
                    "changes": m.change_count,
                    "samples": m.distinct_values,
                }
                for m in diff.mutations.values()
                if m.change_count > 0
            ]
            return {
                "sample_count": diff.sample_count,
                "duration_s": round(diff.duration_s, 3),
                "changed_slots": changed,
                "correlated_vec3_offsets": [hex(o) for o in diff.correlated_vec3_offsets],
            }

        if name == "follow_pointer_chain":
            base = _parse_int(args["base_addr"])
            offsets = [_parse_int(o) for o in args.get("offsets", [])]
            inspect_final = bool(args.get("inspect_final", True))
            final_size = _parse_int(args.get("final_size", "0x100"), 0x100)
            return sess.follow_pointer_chain(base, offsets, inspect_final=inspect_final, final_size=final_size)

        if name == "scan_rtti_objects":
            mod = args.get("module_name")
            start = _parse_int(args["start_addr"]) if args.get("start_addr") else None
            size = _parse_int(args.get("size", "0x100000"), 0x100000)
            max_res = int(args.get("max_results", 50))
            found = sess.scan_rtti_objects(module_name=mod, start_addr=start, size=size, max_results=max_res)
            return {"count": len(found), "vtables": found}

        if name == "annotate_field":
            s_addr = _parse_int(args["struct_addr"]) if args.get("struct_addr") else sess.root_addr
            if s_addr is None:
                raise ValueError("No root struct inspected yet; specify struct_addr or call inspect_object first.")
            off = _parse_int(args["offset"])
            updated = sess.annotate_field(
                struct_addr=s_addr,
                offset=off,
                name=args.get("name"),
                c_type=args.get("c_type"),
                size=int(args["size"]) if args.get("size") is not None else None,
                comment=args.get("comment"),
            )
            return {
                "updated": updated is not None,
                "struct": updated.name if updated else None,
                "header": sess.export("cpp"),
            }

        if name == "rename_struct":
            s_addr = _parse_int(args["struct_addr"]) if args.get("struct_addr") else sess.root_addr
            if s_addr is None:
                raise ValueError("No root struct inspected yet.")
            updated = sess.rename_struct(s_addr, str(args["new_name"]))
            return {
                "renamed": updated is not None,
                "new_name": updated.name if updated else None,
                "header": sess.export("cpp"),
            }

        if name == "export_code":
            fmt = str(args.get("format", "cpp"))
            asserts = bool(args.get("include_static_asserts", True))
            content = sess.export(fmt=fmt, include_static_asserts=asserts)
            out_path = args.get("output_path")
            if out_path:
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(content)
            return content

        if name == "save_capture":
            p = sess.save_capture(str(args["path"]))
            return {"saved": True, "path": str(p.resolve())}

        if name == "diff_against_header":
            header_text = args.get("header_text")
            if not header_text and args.get("header_path"):
                with open(str(args["header_path"]), "r", encoding="utf-8") as f:
                    header_text = f.read()
            if not header_text:
                raise ValueError("Provide either `header_path` or `header_text`.")
            t_addr = _parse_int(args["target_addr"]) if args.get("target_addr") else None
            apply_mig = bool(args.get("apply_migration", True))
            report = sess.diff_against_header(
                header_text=header_text,
                struct_name=args.get("struct_name"),
                target_addr=t_addr,
                apply_migration=apply_mig,
            )
            return {
                "diff": report.to_dict(),
                "markdown": report.to_markdown(),
                "updated_header": sess.export("cpp") if apply_mig else None,
            }

        if name == "get_session_report":
            return sess.summary_markdown()

        if name == "find_instances":
            vt = _parse_int(args["vtable_addr"]) if args.get("vtable_addr") else None
            obj = _parse_int(args["object_addr"]) if args.get("object_addr") else None
            return sess.find_instances(
                vtable_addr=vt,
                object_addr=obj,
                class_name=args.get("class_name"),
                module_name=args.get("module_name"),
                max_instances=int(args.get("max_instances", 64)),
            )

        if name == "reconstruct_consensus":
            addr = _parse_int(args["addr"]) if args.get("addr") else None
            vt = _parse_int(args["vtable_addr"]) if args.get("vtable_addr") else None
            size = _parse_int(args.get("size", "0x100"), 0x100)
            max_inst = int(args.get("max_instances", 32))
            depth = int(args.get("max_depth", 2))
            fmt = str(args.get("format", "cpp"))
            graph, consensus = sess.reconstruct_consensus(
                addr=addr,
                vtable_addr=vt,
                class_name=args.get("class_name"),
                size=size,
                max_instances=max_inst,
                max_depth=depth,
            )
            return {
                "consensus": consensus.to_dict(),
                "root": graph.root.name if graph.root else None,
                "output": sess.export(fmt=fmt),
            }

        raise ValueError(f"Unknown tool: {name}")

    def _read_resource(self, uri: str) -> dict[str, Any]:
        if uri == "structlens://session/header.hpp":
            text = self.session.export("cpp") if (self.session and self.session.graph) else "// No session data yet.\n"
            return {"contents": [{"uri": uri, "mimeType": "text/x-c++hdr", "text": text}]}
        if uri == "structlens://session/graph.json":
            text = self.session.export("json") if (self.session and self.session.graph) else "{}"
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
        if uri == "structlens://session/summary.md":
            text = self.session.summary_markdown() if self.session else "# StructLens\n\nNot attached.\n"
            return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": text}]}
        raise ValueError(f"Unknown resource URI: {uri}")

    def _get_prompt(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "reconstruct_cpp_class":
            pid = args.get("pid", "<PID>")
            addr = args.get("addr", "<ADDR>")
            text = (
                f"Reconstruct the C++ class at {addr} in process {pid} using StructLens:\n"
                f"1. Call `attach_process(pid={pid})`.\n"
                f"2. Call `inspect_object(addr='{addr}', size='0x100', max_depth=2)` for zero-pause RTTI + VTable dataflow + topology.\n"
                f"3. Call `analyze_vtable(addr='{addr}')` to inspect every virtual method's signature and `this+offset` touches.\n"
                f"4. Call `trace_accesses(addr='{addr}', duration_s=3.0)` or `diff_snapshots(addr='{addr}')` to capture live access semantics.\n"
                f"5. Deduce meaningful field names from instructions, values, and vtable methods, then call `annotate_field` for each.\n"
                f"6. Finish with `export_code(format='cpp')` (and optionally `ghidra` or `ida`)."
            )
            return {
                "description": "Guided C++ class reconstruction workflow",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
        if name == "bridge_to_ghidra":
            tool = args.get("target_tool", "ghidra")
            text = (
                f"Use StructLens to enrich static reverse engineering in {tool}:\n"
                f"1. Run `scan_rtti_objects` or `inspect_object` on live heap objects.\n"
                f"2. Annotate key fields with `annotate_field`.\n"
                f"3. Export an importable script via `export_code(format='{tool}')`."
            )
            return {
                "description": f"Bridge runtime StructLens types to {tool}",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
        raise ValueError(f"Unknown prompt: {name}")

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _read_message(self, stream: BinaryIO) -> Optional[dict[str, Any]]:
        while True:
            line = stream.readline()
            if not line:
                return None
            stripped = line.strip()
            if not stripped:
                continue

            # Support Content-Length LSP-style framing if client sends headers
            if stripped.lower().startswith(b"content-length:"):
                self._use_content_length = True
                length = int(stripped.split(b":", 1)[1].strip())
                while True:
                    hdr = stream.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                body = stream.read(length)
                if not body:
                    return None
                return json.loads(body.decode("utf-8"))

            # Standard MCP newline-delimited JSON-RPC
            self._use_content_length = False
            return json.loads(stripped.decode("utf-8"))

    def _write_message(self, stream: BinaryIO, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if self._use_content_length:
            header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
            stream.write(header + raw)
        else:
            stream.write(raw + b"\n")
        stream.flush()

    def serve_stdio(
        self,
        stdin: Optional[BinaryIO] = None,
        stdout: Optional[BinaryIO] = None,
    ) -> None:
        in_stream = stdin or sys.stdin.buffer
        out_stream = stdout or sys.stdout.buffer
        try:
            while True:
                msg = self._read_message(in_stream)
                if msg is None:
                    break
                resp = self.handle_request(msg)
                if resp is not None:
                    self._write_message(out_stream, resp)
        except KeyboardInterrupt:
            pass
        except Exception:
            traceback.print_exc(file=sys.stderr)
        finally:
            if self.session is not None:
                self.session.close()


def main() -> None:
    server = StructLensMCPServer()
    server.serve_stdio()


if __name__ == "__main__":
    main()
