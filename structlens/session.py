"""Stateful multi-object StructLens analysis session shared by CLI and MCP server."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from structlens.analysis.fusion_engine import SemanticReconstructor
from structlens.analysis.multi_instance import (
    MultiInstanceConsensusAnalyzer,
    MultiInstanceConsensusResult,
    find_instances_by_class_name,
    find_vtable_instances,
)
from structlens.analysis.patch_differ import (
    PatchDiffReport,
    diff_header_against_struct,
    parse_cpp_structs,
)
from structlens.analysis.rtti import RTTIResolver
from structlens.analysis.snapshot_differ import SnapshotDiffResult, SnapshotDiffer
from structlens.analysis.vtable_analyzer import VTableAnalyzer
from structlens.backends import ProcessBackend, ReplayBackend, create_backend
from structlens.core.models import (
    AccessEvent,
    FieldAnnotation,
    ObjectGraph,
    ReconstructedStruct,
    VTableInfo,
)
from structlens.exporters import export_graph


class StructLensSession:
    """Manages an attached process/replay backend, reconstructed object graph, and annotations."""

    def __init__(self, backend: ProcessBackend) -> None:
        self.backend = backend
        self.reconstructor = SemanticReconstructor(backend)
        self.rtti_resolver = RTTIResolver(backend)
        self.vtable_analyzer = VTableAnalyzer(backend)
        self.differ = SnapshotDiffer(backend)
        self.consensus_analyzer = MultiInstanceConsensusAnalyzer(backend, self.reconstructor.topology)

        self.graph: Optional[ObjectGraph] = None
        self.root_addr: Optional[int] = None
        self.root_size: int = 0x100
        self.max_depth: int = 2
        self.events_by_addr: dict[int, list[AccessEvent]] = {}
        self.diffs_by_addr: dict[int, SnapshotDiffResult] = {}
        self.consensus_by_addr: dict[int, MultiInstanceConsensusResult] = {}
        self.trace_duration_s: float = 0.0
        self.annotations: dict[int, dict[int, FieldAnnotation]] = {}
        self.struct_names: dict[int, str] = {}

    @classmethod
    def attach(
        cls,
        pid: Optional[int] = None,
        backend: str = "auto",
        capture_path: Optional[str | Path] = None,
    ) -> "StructLensSession":
        be = create_backend(pid=pid, backend=backend, capture_path=capture_path)
        sess = cls(be)
        if isinstance(be, ReplayBackend) and be.root_addr:
            sess.root_addr = be.root_addr
            sess.root_size = be.root_size
            sess.trace_duration_s = be.trace_duration_s
            ev = be.capture_accesses(be.root_addr, be.root_size)
            sess.events_by_addr[be.root_addr] = ev
            sess.rebuild_graph()
        return sess

    def inspect_object(
        self,
        addr: int,
        size: int = 0x100,
        max_depth: int = 2,
    ) -> ObjectGraph:
        """Non-invasive zero-pause reconstruction (RTTI + VTable static dataflow + topology)."""
        self.root_addr = addr
        self.root_size = size
        self.max_depth = max_depth
        return self.rebuild_graph()

    def trace_accesses(
        self,
        addr: int,
        size: int = 0x100,
        duration_s: float = 3.0,
        mode: str = "auto",
        max_depth: int = 2,
        max_events: int = 50000,
    ) -> tuple[ObjectGraph, dict[str, Any]]:
        """Capture live memory accesses and fuse them with static vtable & topology analysis."""
        self.root_addr = addr
        self.root_size = size
        self.max_depth = max_depth
        self.trace_duration_s = duration_s

        trace_note = ""
        events: list[AccessEvent] = []
        if mode == "snapshot_diff":
            diff = self.differ.capture_and_diff(addr, size, duration_s=duration_s, samples=max(8, int(duration_s * 8)))
            self.diffs_by_addr[addr] = diff
            trace_note = f"snapshot_diff ({diff.sample_count} samples)"
        else:
            try:
                events = self.backend.capture_accesses(
                    base_addr=addr,
                    size=size,
                    duration_s=duration_s,
                    mode=mode,
                    max_events=max_events,
                )
                trace_note = f"{self.backend.backend_name} ({mode}): {len(events)} events"
            except Exception as exc:
                # Graceful fallback to non-invasive snapshot diff so tracing always produces value!
                diff = self.differ.capture_and_diff(addr, size, duration_s=min(duration_s, 1.5), samples=10)
                self.diffs_by_addr[addr] = diff
                trace_note = f"fallback to snapshot_diff ({diff.sample_count} samples) after: {exc}"

        if events:
            existing = self.events_by_addr.setdefault(addr, [])
            existing.extend(events)

        graph = self.rebuild_graph()
        stats = {
            "events_captured": len(events),
            "total_events_for_addr": len(self.events_by_addr.get(addr, [])),
            "duration_s": duration_s,
            "mode_used": trace_note,
            "structs_discovered": len(graph.structs),
        }
        return graph, stats

    def diff_snapshots(
        self,
        addr: int,
        size: int = 0x100,
        duration_s: float = 1.5,
        samples: int = 12,
    ) -> tuple[SnapshotDiffResult, ObjectGraph]:
        self.root_addr = addr
        self.root_size = size
        diff = self.differ.capture_and_diff(addr, size, duration_s=duration_s, samples=samples)
        self.diffs_by_addr[addr] = diff
        graph = self.rebuild_graph()
        return diff, graph

    def analyze_vtable(
        self,
        addr: int,
        is_object_addr: bool = True,
        max_slots: int = 128,
    ) -> Optional[VTableInfo]:
        """Analyze a vtable directly or via an object's vtable pointer at [addr+0]."""
        vt_addr = self.backend.read_pointer(addr) if is_object_addr else addr
        if not vt_addr:
            return None
        vt_info, _events = self.vtable_analyzer.analyze_vtable(
            vtable_addr=vt_addr,
            object_base_addr=addr if is_object_addr else 0,
            max_slots=max_slots,
        )
        return vt_info

    def follow_pointer_chain(
        self,
        base_addr: int,
        offsets: list[int],
        inspect_final: bool = True,
        final_size: int = 0x100,
    ) -> dict[str, Any]:
        """Safely dereference base_addr + offsets[0] -> *ptr + offsets[1] -> ..."""
        steps: list[dict[str, Any]] = []
        curr = base_addr
        for idx, off in enumerate(offsets):
            target_ptr_addr = curr + off
            val = self.backend.read_pointer(target_ptr_addr)
            steps.append({
                "step": idx,
                "read_addr": hex(target_ptr_addr),
                "offset": hex(off),
                "value": hex(val) if val is not None else None,
            })
            if val is None or val < 0x10000:
                return {"success": False, "failed_at_step": idx, "steps": steps, "final_addr": None}
            curr = val

        out: dict[str, Any] = {
            "success": True,
            "steps": steps,
            "final_addr": hex(curr),
            "module_offset": self.backend.format_module_offset(curr),
        }
        if inspect_final:
            s = self.reconstructor.reconstruct_single(curr, size=final_size)
            if s:
                out["struct"] = s.to_dict()
        return out

    def scan_rtti_objects(
        self,
        module_name: Optional[str] = None,
        start_addr: Optional[int] = None,
        size: int = 0x100000,
        max_results: int = 50,
    ) -> list[dict[str, Any]]:
        if start_addr is not None:
            return self.rtti_resolver.scan_region_for_vtables(start_addr, size, max_results=max_results)

        mods = self.backend.list_modules()
        targets = mods
        if module_name:
            flt = module_name.lower()
            targets = [m for m in mods if flt in m.name.lower()]
        elif mods:
            targets = [mods[0]]  # Default to main executable

        found: list[dict[str, Any]] = []
        for mod in targets:
            if len(found) >= max_results:
                break
            rdata_secs = [
                sec for sec in mod.sections
                if sec.readable and not sec.executable and sec.name.lower() in (".rdata", ".rodata", ".data.rel.ro")
            ]
            if rdata_secs:
                for sec in rdata_secs:
                    rem = max_results - len(found)
                    if rem <= 0:
                        break
                    found.extend(self.rtti_resolver.scan_region_for_vtables(sec.va, sec.size, max_results=rem))
            else:
                # Fallback: scan readable non-exec regions belonging to this module
                for reg in self.backend.list_regions():
                    if len(found) >= max_results:
                        break
                    if mod.contains(reg.base) and reg.readable and not reg.executable:
                        rem = max_results - len(found)
                        found.extend(
                            self.rtti_resolver.scan_region_for_vtables(reg.base, min(reg.size, 0x400000), max_results=rem)
                        )
        return found[:max_results]

    def annotate_field(
        self,
        struct_addr: int,
        offset: int,
        name: Optional[str] = None,
        c_type: Optional[str] = None,
        size: Optional[int] = None,
        comment: Optional[str] = None,
    ) -> Optional[ReconstructedStruct]:
        """Persist human/AI field annotation and immediately rebuild the object graph."""
        per_struct = self.annotations.setdefault(struct_addr, {})
        prev = per_struct.get(offset)
        per_struct[offset] = FieldAnnotation(
            offset=offset,
            name=name if name is not None else (prev.name if prev else None),
            c_type=c_type if c_type is not None else (prev.c_type if prev else None),
            size=size if size is not None else (prev.size if prev else None),
            comment=comment if comment is not None else (prev.comment if prev else None),
        )
        if self.root_addr is not None:
            self.rebuild_graph()
            return self.graph.structs.get(struct_addr) if self.graph else None
        return None

    def rename_struct(self, struct_addr: int, new_name: str) -> Optional[ReconstructedStruct]:
        self.struct_names[struct_addr] = new_name
        if self.root_addr is not None:
            self.rebuild_graph()
            return self.graph.structs.get(struct_addr) if self.graph else None
        return None

    def diff_against_header(
        self,
        header_text: str,
        struct_name: Optional[str] = None,
        target_addr: Optional[int] = None,
        apply_migration: bool = True,
    ) -> PatchDiffReport:
        """Compare an existing C/C++ SDK header against a reconstructed struct & optionally migrate field names."""
        if self.graph is None:
            raise ValueError("No structs reconstructed yet. Call inspect_object or trace_accesses first.")
        addr = target_addr if target_addr is not None else self.root_addr
        if addr is None or addr not in self.graph.structs:
            raise ValueError("Target struct address not found in current object graph.")
        live_struct = self.graph.structs[addr]

        parsed = parse_cpp_structs(header_text, ptr_size=self.backend.pointer_size)
        if not parsed:
            raise ValueError("No valid C/C++ struct definitions found in provided header.")

        old_struct = None
        if struct_name:
            old_struct = parsed.get(struct_name)
            if old_struct is None:
                # Case-insensitive suffix match
                low = struct_name.lower()
                for k, v in parsed.items():
                    if k.lower() == low or k.lower().endswith(low):
                        old_struct = v
                        break
        if old_struct is None:
            # Match by live struct name (or pick largest struct in header)
            if live_struct.name in parsed:
                old_struct = parsed[live_struct.name]
            else:
                old_struct = max(parsed.values(), key=lambda s: len(s.semantic_fields))

        report = diff_header_against_struct(old_struct, live_struct)
        if apply_migration:
            per_struct = self.annotations.setdefault(addr, {})
            for off, ann in report.suggested_annotations.items():
                per_struct[off] = ann
            self.rebuild_graph()
        return report

    def find_instances(
        self,
        vtable_addr: Optional[int] = None,
        object_addr: Optional[int] = None,
        class_name: Optional[str] = None,
        module_name: Optional[str] = None,
        max_instances: int = 64,
    ) -> dict[str, Any]:
        """Find all live heap instances sharing a vtable pointer or matching an RTTI class name."""
        if class_name:
            return find_instances_by_class_name(
                self.backend, class_name=class_name, module_name=module_name, max_instances=max_instances
            )
        vt = vtable_addr
        if vt is None and object_addr is not None:
            vt = self.backend.read_pointer(object_addr)
        if not vt:
            raise ValueError("Provide vtable_addr, object_addr (with valid vtable), or class_name.")
        insts = find_vtable_instances(self.backend, vt, max_instances=max_instances)
        return {
            "vtable_addr": hex(vt),
            "instance_count": len(insts),
            "instances": [hex(a) for a in insts],
        }

    def reconstruct_consensus(
        self,
        addr: Optional[int] = None,
        vtable_addr: Optional[int] = None,
        class_name: Optional[str] = None,
        size: int = 0x100,
        max_instances: int = 32,
        max_depth: int = 2,
    ) -> tuple[ObjectGraph, MultiInstanceConsensusResult]:
        """Discover sibling instances sharing a vtable and fuse them via Multi-Instance Consensus."""
        vt = vtable_addr
        insts: list[int] = []
        if class_name:
            found = find_instances_by_class_name(self.backend, class_name=class_name, max_instances=max_instances)
            if not found["results"]:
                raise ValueError(f"No RTTI vtables found matching '{class_name}'.")
            best = max(found["results"], key=lambda r: r["instance_count"])
            vt = int(best["vtable_addr"], 16)
            insts = [int(a, 16) for a in best["instances"]]
        else:
            if vt is None and addr is not None:
                vt = self.backend.read_pointer(addr)
            if not vt:
                raise ValueError("Could not resolve a vtable address for consensus reconstruction.")
            insts = find_vtable_instances(self.backend, vt, max_instances=max_instances)

        if addr is not None and addr not in insts:
            insts.insert(0, addr)
        if not insts:
            raise ValueError(f"No live heap instances found for vtable {hex(vt)}.")

        root = addr if addr is not None else insts[0]
        consensus = self.consensus_analyzer.analyze_instances(
            instance_addrs=insts,
            size=size,
            vtable_addr=vt,
            max_analyze=max_instances,
        )
        self.root_addr = root
        self.root_size = size
        self.max_depth = max_depth
        self.consensus_by_addr[root] = consensus
        graph = self.rebuild_graph()
        return graph, consensus

    def rebuild_graph(self) -> ObjectGraph:
        if self.root_addr is None:
            raise ValueError("No root object inspected yet.")
        self.graph = self.reconstructor.reconstruct_graph(
            root_addr=self.root_addr,
            size=self.root_size,
            live_events=self.events_by_addr.get(self.root_addr, []),
            diff_result=self.diffs_by_addr.get(self.root_addr),
            consensus_result=self.consensus_by_addr.get(self.root_addr),
            trace_duration_s=self.trace_duration_s,
            max_depth=self.max_depth,
            annotations=self.annotations,
            struct_names=self.struct_names,
        )
        return self.graph

    def export(self, fmt: str = "cpp", include_static_asserts: bool = True) -> str:
        if self.graph is None:
            raise ValueError("No structs reconstructed yet. Call inspect_object or trace_accesses first.")
        return export_graph(self.graph, fmt=fmt, include_static_asserts=include_static_asserts)

    def save_capture(self, path: str | Path) -> Path:
        if self.root_addr is None:
            raise ValueError("No root object inspected yet.")
        extra: list[tuple[int, int]] = []

        def add_region_window(addr: int, window_size: int = 0x2000) -> None:
            if addr <= 0:
                return
            reg = self.backend.query_region(addr)
            if reg is not None:
                # Capture a bounded window around addr clamped to its region so RTTI descriptors
                # placed before OR after the locator/vtable are preserved in the portable bundle.
                start = max(reg.base, (addr & ~0xFFF))
                end = min(reg.end, start + window_size)
                if end > start:
                    extra.append((start, end - start))
            else:
                extra.append((addr, min(window_size, 0x400)))

        if self.graph:
            for addr, s in self.graph.structs.items():
                if addr != self.root_addr:
                    extra.append((addr, s.total_size))
                for vt in s.vtables:
                    add_region_window(vt.vtable_addr, 0x2000)
                    for m in vt.methods[:32]:
                        extra.append((m.address, 256))
                    if vt.rtti and vt.rtti.locator_addr:
                        add_region_window(vt.rtti.locator_addr, 0x2000)
                # Preserve C-string / vector backing slices referenced by fields
                for fld in s.fields:
                    if fld.field_type.kind.value in ("cstring_ptr", "wstring_ptr", "std_vector"):
                        ptr = self.backend.read_pointer(addr + fld.offset)
                        if ptr and ptr >= 0x10000:
                            extra.append((ptr, 256))

        return ReplayBackend.save_capture(
            path=path,
            backend=self.backend,
            root_addr=self.root_addr,
            root_size=self.root_size,
            events=self.events_by_addr.get(self.root_addr, []),
            extra_addrs=extra,
            trace_duration_s=self.trace_duration_s,
            metadata={"struct_names": {hex(k): v for k, v in self.struct_names.items()}},
        )

    def summary_markdown(self) -> str:
        if not self.graph:
            return "# StructLens Session\n\nNo object inspected yet.\n"
        lines = [
            f"# StructLens Session (PID {self.backend.pid}, {self.backend.arch.value}, {self.backend.backend_name})",
            "",
            f"- **Root Address**: `0x{self.graph.root_addr:X}`",
            f"- **Structs Reconstructed**: {len(self.graph.structs)}",
            f"- **Pointer Edges**: {len(self.graph.edges)}",
            "",
        ]
        for s in self.graph.ordered_structs():
            lines.append(f"## `{s.name}` @ `0x{s.base_addr:X}` (`0x{s.total_size:X}` bytes)")
            if s.rtti:
                bases = ", ".join(b.name for b in s.rtti.base_classes) or "none"
                lines.append(f"- **RTTI**: `{s.rtti.demangled_name}` (bases: {bases})")
            if s.vtables:
                lines.append(f"- **VTables**: {len(s.vtables)} ({sum(len(v.methods) for v in s.vtables)} methods)")
            lines.append("")
            lines.append("| Offset | Type | Name | Conf | Notes |")
            lines.append("|---|---|---|---|---|")
            for f in s.fields:
                if f.field_type.kind.value == "padding":
                    continue
                notes = ", ".join(f.sample_values[:2])
                if f.observed_instructions:
                    notes = (notes + " | " if notes else "") + "/".join(f.observed_instructions[:3])
                lines.append(
                    f"| `0x{f.offset:04X}` | `{f.field_type.c_type}` | `{f.name}` | {int(f.confidence * 100)}% | {notes} |"
                )
            lines.append("")
        return "\n".join(lines)

    def close(self) -> None:
        self.backend.close()
