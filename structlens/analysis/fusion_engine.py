"""Multi-signal Evidence Fusion Engine and Recursive ObjectGraph Builder."""

from __future__ import annotations

import math
import struct
from collections import Counter
from typing import Optional

from structlens.analysis.instruction_semantics import InstructionSemanticsAnalyzer
from structlens.analysis.memory_topology import MemoryTopologyAnalyzer
from structlens.analysis.multi_instance import MultiInstanceConsensusResult
from structlens.analysis.rtti import RTTIResolver, sanitize_cpp_identifier
from structlens.analysis.snapshot_differ import SnapshotDiffResult, SnapshotDiffer
from structlens.analysis.vtable_analyzer import VTableAnalyzer
from structlens.backends.base import ProcessBackend
from structlens.core.models import (
    AccessEvent,
    AccessKind,
    FieldAnnotation,
    FieldEvidence,
    FieldType,
    ObjectGraph,
    ReconstructedField,
    ReconstructedStruct,
    RTTIInfo,
    TypeKind,
    VTableInfo,
    default_c_type,
)

# Priority tie-breaker when weights are close
TYPE_SPECIFICITY: dict[TypeKind, int] = {
    TypeKind.VTABLE_PTR: 100,
    TypeKind.STD_STRING: 95,
    TypeKind.STD_VECTOR: 94,
    TypeKind.STD_SHARED_PTR: 93,
    TypeKind.MAT4X4: 92,
    TypeKind.VEC4: 88,
    TypeKind.VEC3: 88,
    TypeKind.VEC2: 85,
    TypeKind.ATOMIC: 84,
    TypeKind.CSTRING_PTR: 82,
    TypeKind.WSTRING_PTR: 82,
    TypeKind.FUNC_PTR: 80,
    TypeKind.POINTER: 78,
    TypeKind.FLOAT: 76,
    TypeKind.DOUBLE: 76,
    TypeKind.BITFLAGS: 74,
    TypeKind.BOOL: 72,
    TypeKind.INLINE_ASCII: 70,
    TypeKind.INLINE_UTF16: 70,
    TypeKind.SIMD128: 65,
    TypeKind.INT8: 60,
    TypeKind.INT16: 60,
    TypeKind.INT32: 60,
    TypeKind.INT64: 60,
    TypeKind.UINT8: 50,
    TypeKind.UINT16: 50,
    TypeKind.UINT32: 50,
    TypeKind.UINT64: 50,
    TypeKind.UNKNOWN: 10,
}

COMPOSITE_KINDS = frozenset({
    TypeKind.STD_STRING,
    TypeKind.STD_VECTOR,
    TypeKind.STD_SHARED_PTR,
    TypeKind.MAT4X4,
    TypeKind.VEC3,
    TypeKind.VEC4,
    TypeKind.INLINE_ASCII,
    TypeKind.INLINE_UTF16,
})


class SemanticReconstructor:
    """Orchestrates RTTI, VTable dataflow, memory topology, snapshots, and live traces."""

    def __init__(self, backend: ProcessBackend) -> None:
        self.backend = backend
        self.sem = InstructionSemanticsAnalyzer(backend.arch)
        self.rtti_resolver = RTTIResolver(backend)
        self.vtable_analyzer = VTableAnalyzer(backend)
        self.topology = MemoryTopologyAnalyzer(backend, self.vtable_analyzer, self.rtti_resolver)
        self.differ = SnapshotDiffer(backend)

    def reconstruct_graph(
        self,
        root_addr: int,
        size: int = 0x100,
        live_events: Optional[list[AccessEvent]] = None,
        diff_result: Optional[SnapshotDiffResult] = None,
        consensus_result: Optional[MultiInstanceConsensusResult] = None,
        trace_duration_s: float = 0.0,
        max_depth: int = 2,
        child_size: int = 0x80,
        annotations: Optional[dict[int, dict[int, FieldAnnotation]]] = None,
        struct_names: Optional[dict[int, str]] = None,
    ) -> ObjectGraph:
        """Reconstruct root object and recursively follow discovered child object/data pointers."""
        graph = ObjectGraph(root_addr=root_addr)
        visited: set[int] = set()
        ann_map = annotations or {}
        name_map = struct_names or {}

        def _visit(
            addr: int,
            obj_size: int,
            depth: int,
            events: list[AccessEvent],
            diff: Optional[SnapshotDiffResult],
            consensus: Optional[MultiInstanceConsensusResult],
            dur_s: float,
        ) -> Optional[ReconstructedStruct]:
            if addr in visited or addr < 0x10000:
                return graph.structs.get(addr)
            visited.add(addr)

            struct_obj = self.reconstruct_single(
                base_addr=addr,
                size=obj_size,
                live_events=events,
                diff_result=diff,
                consensus_result=consensus,
                trace_duration_s=dur_s,
                annotations=ann_map.get(addr),
                forced_name=name_map.get(addr),
            )
            if struct_obj is None:
                return None

            graph.structs[addr] = struct_obj

            if depth < max_depth:
                for fld in struct_obj.fields:
                    child_addr = fld.child_struct_addr
                    if not child_addr or child_addr == addr:
                        continue
                    # Avoid expanding massive chains (> 24 structs)
                    if len(graph.structs) >= 24:
                        break
                    child_struct = _visit(
                        addr=child_addr,
                        obj_size=child_size,
                        depth=depth + 1,
                        events=[],
                        diff=None,
                        consensus=None,
                        dur_s=0.0,
                    )
                    if child_struct is not None:
                        fld.child_struct_name = child_struct.name
                        fld.field_type.pointee_type = child_struct.name
                        if fld.field_type.kind == TypeKind.STD_SHARED_PTR:
                            fld.field_type.c_type = f"StdSharedPtr<{child_struct.name}>"
                        else:
                            fld.field_type.c_type = f"{child_struct.name}*"
                        struct_obj.sub_structs[fld.offset] = child_struct.name
                        graph.edges.append((addr, fld.offset, child_addr))

            return struct_obj

        _visit(
            addr=root_addr,
            obj_size=size,
            depth=0,
            events=live_events or [],
            diff=diff_result,
            consensus=consensus_result,
            dur_s=trace_duration_s,
        )
        return graph

    def reconstruct_single(
        self,
        base_addr: int,
        size: int = 0x100,
        live_events: Optional[list[AccessEvent]] = None,
        diff_result: Optional[SnapshotDiffResult] = None,
        consensus_result: Optional[MultiInstanceConsensusResult] = None,
        trace_duration_s: float = 0.0,
        annotations: Optional[dict[int, FieldAnnotation]] = None,
        forced_name: Optional[str] = None,
    ) -> Optional[ReconstructedStruct]:
        """Fuse all available signals into a single conflict-free ReconstructedStruct."""
        raw = self.backend.read_memory(base_addr, size)
        if not raw:
            return None
        actual_size = len(raw)
        ptr_size = self.backend.pointer_size

        evidence_by_offset: dict[int, list[FieldEvidence]] = {}
        reads_by_offset: Counter[int] = Counter()
        writes_by_offset: Counter[int] = Counter()
        insns_by_offset: dict[int, Counter[str]] = {}
        live_vtable_slot_hits: Counter[int] = Counter()

        def add_ev(off: int, ev: FieldEvidence) -> None:
            if 0 <= off < actual_size:
                evidence_by_offset.setdefault(off, []).append(ev)

        # 1. Process live dynamic access events
        events = live_events or []
        grouped_live: dict[tuple[int, int, TypeKind], list[AccessEvent]] = {}
        for ev in events:
            if ev.vtable_slot_offset is not None:
                live_vtable_slot_hits[ev.vtable_slot_offset] += 1
            if not (0 <= ev.offset < actual_size):
                continue
            if ev.kind in (AccessKind.READ, AccessKind.READ_WRITE, AccessKind.ATOMIC_RMW):
                reads_by_offset[ev.offset] += 1
            if ev.kind in (AccessKind.WRITE, AccessKind.READ_WRITE, AccessKind.ATOMIC_RMW):
                writes_by_offset[ev.offset] += 1
            if ev.mnemonic:
                insns_by_offset.setdefault(ev.offset, Counter())[ev.mnemonic] += 1

            # Ensure semantic type is populated (re-decode insn_bytes if needed)
            inferred = ev.inferred_kind
            ev_size = ev.size
            detail = ev.detail or f"{ev.kind.value} via {ev.mnemonic}"
            if inferred is None and ev.insn_bytes:
                sem = self.sem.analyze_bytes(ev.insn_bytes, ev.ip)
                if sem:
                    inferred = sem.inferred_type
                    ev_size = sem.access_size
                    detail = sem.detail
            if inferred is None:
                inferred = self._size_fallback_kind(ev_size)

            # Skip pure ADDR_TAKEN if we don't know size, keep tiny hint
            if ev.kind == AccessKind.ADDR_TAKEN:
                add_ev(
                    ev.offset,
                    FieldEvidence(
                        source="live_trace",
                        inferred_kind=TypeKind.UNKNOWN,
                        size=max(1, min(ev_size, ptr_size)),
                        weight=1.5,
                        detail=f"address taken via {ev.mnemonic}",
                    ),
                )
                continue

            key = (ev.offset, max(1, ev_size), inferred)
            grouped_live.setdefault(key, []).append(ev)

        for (off, sz, kind), ev_list in grouped_live.items():
            count = len(ev_list)
            base_w = 15.0 if kind in (
                TypeKind.FLOAT, TypeKind.DOUBLE, TypeKind.ATOMIC,
                TypeKind.BITFLAGS, TypeKind.BOOL, TypeKind.FUNC_PTR,
            ) else 10.0
            weight = base_w + min(12.0, math.log2(count + 1) * 2.5)
            mnems = ", ".join(m for m, _ in Counter(e.mnemonic for e in ev_list if e.mnemonic).most_common(3))
            cmp_imms = [e.compare_imm for e in ev_list if e.compare_imm is not None]
            cmp_note = f", cmp imm={cmp_imms[0]}" if cmp_imms else ""
            sample_val = self._format_raw_value(raw, off, sz, kind)
            bitmask_val = cmp_imms[0] if (kind == TypeKind.BITFLAGS and cmp_imms) else None
            add_ev(
                off,
                FieldEvidence(
                    source="live_trace",
                    inferred_kind=kind,
                    size=sz,
                    weight=weight,
                    detail=f"live trace ({count}x via {mnems}{cmp_note})",
                    sample_value=sample_val,
                    bitmask_imm=bitmask_val,
                ),
            )
            # Record additional distinct bitmasks observed at the same offset
            if kind == TypeKind.BITFLAGS and len(set(cmp_imms)) > 1:
                for extra_mask in sorted(set(cmp_imms)):
                    if extra_mask != bitmask_val and extra_mask > 0:
                        add_ev(
                            off,
                            FieldEvidence(
                                source="live_trace",
                                inferred_kind=TypeKind.BITFLAGS,
                                size=sz,
                                weight=0.5,
                                detail=f"additional bitmask 0x{extra_mask:X}",
                                bitmask_imm=extra_mask,
                            ),
                        )

        # 2. Memory Topology Probe (vtable discovery, RTTI, std::string, std::vector, pointers, strings, Mat4x4)
        topo_ev, discovered_vtables = self.topology.probe_object(base_addr, raw)
        for off, evs in topo_ev.items():
            for ev in evs:
                add_ev(off, ev)

        # 3. VTable + RTTI + Static `this`-Pointer Dataflow Analysis on EVERY discovered vtable!
        vtables: list[VTableInfo] = []
        primary_rtti: Optional[RTTIInfo] = None
        for vt_field_off, vt_addr in discovered_vtables:
            vt_info, static_events = self.vtable_analyzer.analyze_vtable(
                vtable_addr=vt_addr,
                object_base_addr=base_addr,
                field_offset_in_object=vt_field_off,
                live_slot_hits=dict(live_vtable_slot_hits) if vt_field_off == 0 else None,
            )
            if vt_info is None:
                continue
            vtables.append(vt_info)
            if vt_field_off == 0 and vt_info.rtti is not None:
                primary_rtti = vt_info.rtti

            # Fuse static vtable dataflow accesses!
            for sev in static_events:
                if not (0 <= sev.offset < actual_size):
                    continue
                if sev.offset == vt_field_off:
                    continue  # Don't overwrite the vtable pointer itself
                if sev.mnemonic:
                    insns_by_offset.setdefault(sev.offset, Counter())[sev.mnemonic] += 1
                skind = sev.inferred_kind or self._size_fallback_kind(sev.size)
                s_weight = 11.5 if skind in (
                    TypeKind.FLOAT, TypeKind.DOUBLE, TypeKind.ATOMIC,
                    TypeKind.BITFLAGS, TypeKind.BOOL,
                ) else 8.0
                sample_val = self._format_raw_value(raw, sev.offset, sev.size, skind)
                add_ev(
                    sev.offset,
                    FieldEvidence(
                        source="vtable_dataflow",
                        inferred_kind=skind,
                        size=sev.size,
                        weight=s_weight,
                        detail=sev.detail,
                        sample_value=sample_val,
                        bitmask_imm=sev.compare_imm if skind == TypeKind.BITFLAGS else None,
                    ),
                )

            # Give getter/setter name hints to fields if symbol names exist!
            for m in vt_info.methods:
                if m.symbol_name and m.getter_setter_offset is not None:
                    hint = self._name_from_accessor_symbol(m.symbol_name)
                    if hint and 0 <= m.getter_setter_offset < actual_size:
                        add_ev(
                            m.getter_setter_offset,
                            FieldEvidence(
                                source="vtable_dataflow",
                                inferred_kind=TypeKind.UNKNOWN,
                                size=4,
                                weight=0.5,
                                detail=f"accessor symbol {m.symbol_name}",
                                name_hint=hint,
                            ),
                        )

        # 4. Snapshot Differential Analysis signals
        mutation_profiles: dict[int, str] = {}
        if diff_result is not None:
            for off, mstat in diff_result.mutations.items():
                mutation_profiles[off] = mstat.profile
            for off, evs in diff_result.evidences.items():
                for ev in evs:
                    add_ev(off, ev)

        # 4b. Multi-Instance Consensus signals (recovers nullable pointers, enums, unique IDs!)
        if consensus_result is not None:
            for off, csum in consensus_result.field_summaries.items():
                if off not in mutation_profiles and csum.profile != "all_zero":
                    mutation_profiles[off] = csum.profile
            for off, evs in consensus_result.evidences.items():
                for ev in evs:
                    add_ev(off, ev)

        # 5. User / AI Annotations (highest authority!)
        ann_dict = annotations or {}
        for off, ann in ann_dict.items():
            if not (0 <= off < actual_size):
                continue
            ann_size = ann.size or self._guess_size_from_c_type(ann.c_type, ptr_size) or 4
            add_ev(
                off,
                FieldEvidence(
                    source="annotation",
                    inferred_kind=TypeKind.STRUCT if ann.c_type else TypeKind.UNKNOWN,
                    size=ann_size,
                    weight=200.0,
                    detail=ann.comment or "user/AI annotation",
                    c_type_override=ann.c_type,
                    name_hint=ann.name,
                ),
            )

        # 6. Resolve best candidate per offset + resolve overlapping intervals!
        resolved_fields = self._resolve_layout(
            raw=raw,
            actual_size=actual_size,
            ptr_size=ptr_size,
            evidence_by_offset=evidence_by_offset,
            reads_by_offset=reads_by_offset,
            writes_by_offset=writes_by_offset,
            insns_by_offset=insns_by_offset,
            mutation_profiles=mutation_profiles,
            annotations=ann_dict,
        )

        # 7. Determine struct name
        if forced_name:
            struct_name = sanitize_cpp_identifier(forced_name)
        elif primary_rtti is not None:
            struct_name = sanitize_cpp_identifier(primary_rtti.demangled_name)
        else:
            struct_name = f"Struct_0x{base_addr:X}"

        # Expand total_size if live events saw accesses beyond initial snapshot? Already bounded by actual_size
        return ReconstructedStruct(
            name=struct_name,
            base_addr=base_addr,
            total_size=actual_size,
            arch=self.backend.arch,
            rtti=primary_rtti,
            vtables=vtables,
            fields=resolved_fields,
            total_accesses=len(events),
            trace_duration_s=trace_duration_s,
            metadata={
                "backend": self.backend.backend_name,
                "vtable_count": len(vtables),
                "vtable_methods_analyzed": sum(len(v.methods) for v in vtables),
                "consensus_instances": len(consensus_result.instance_addrs) if consensus_result else 1,
            },
        )

    def _resolve_layout(
        self,
        raw: bytes,
        actual_size: int,
        ptr_size: int,
        evidence_by_offset: dict[int, list[FieldEvidence]],
        reads_by_offset: Counter[int],
        writes_by_offset: Counter[int],
        insns_by_offset: dict[int, Counter[str]],
        mutation_profiles: dict[int, str],
        annotations: dict[int, FieldAnnotation],
    ) -> list[ReconstructedField]:
        """Score candidates per offset, resolve overlaps cleanly, compact arrays/Vec3, and emit padding."""
        candidates: list[tuple[float, int, ReconstructedField]] = []

        for off, evs in sorted(evidence_by_offset.items()):
            # Filter out zero-weight name-only hints when picking winning type
            typed_evs = [e for e in evs if e.inferred_kind != TypeKind.UNKNOWN or e.c_type_override]
            if not typed_evs:
                continue

            # Aggregate scores by (inferred_kind, size)
            scores: dict[tuple[TypeKind, int], float] = {}
            best_ev_for_key: dict[tuple[TypeKind, int], FieldEvidence] = {}

            for ev in typed_evs:
                key = (ev.inferred_kind, ev.size)
                scores[key] = scores.get(key, 0.0) + ev.weight
                if key not in best_ev_for_key or ev.weight > best_ev_for_key[key].weight:
                    best_ev_for_key[key] = ev

            # Boost POINTER over generic UINT64 when topology proved valid pointer & live trace saw 8-byte mov
            ptr_key = (TypeKind.POINTER, ptr_size)
            u64_key = (TypeKind.UINT64, ptr_size)
            if ptr_key in scores and u64_key in scores:
                scores[ptr_key] += scores[u64_key] * 0.9

            # Pick winning (kind, size)
            win_key = max(
                scores.keys(),
                key=lambda k: (scores[k], TYPE_SPECIFICITY.get(k[0], 0)),
            )
            win_kind, win_size = win_key
            win_score = scores[win_key]
            win_ev = best_ev_for_key[win_key]

            # Clamp size to struct bounds
            if off + win_size > actual_size:
                win_size = actual_size - off
                if win_size <= 0:
                    continue

            # Pick best C type spelling & name hint (annotation > topology/symbol > default)
            ann = annotations.get(off)
            c_type = (
                (ann.c_type if ann and ann.c_type else None)
                or win_ev.c_type_override
                or default_c_type(win_kind, win_size, ptr_size)
            )
            name_hint = None
            if ann and ann.name:
                name_hint = ann.name
            else:
                # Prefer highest-weight evidence with a name_hint
                hinted = [e for e in evs if e.name_hint]
                if hinted:
                    name_hint = max(hinted, key=lambda e: e.weight).name_hint

            field_name = name_hint or self._default_field_name(win_kind, off)

            # Collect samples & instructions (prefer evidence matching the winning type & highest weight)
            samples: list[str] = []
            ordered_evs = sorted(
                evs,
                key=lambda e: (1 if e.inferred_kind == win_kind else 0, e.weight),
                reverse=True,
            )
            for e in ordered_evs:
                if e.sample_value and e.sample_value not in samples:
                    samples.append(e.sample_value)
            if not samples:
                sv = self._format_raw_value(raw, off, win_size, win_kind)
                if sv:
                    samples.append(sv)

            obs_insns = [m for m, _ in insns_by_offset.get(off, Counter()).most_common(6)]
            obs_masks = sorted({
                e.bitmask_imm for e in evs
                if e.bitmask_imm is not None and e.bitmask_imm > 0
            })

            # Child pointer target if any
            child_addr = None
            pointee_type = win_ev.pointee_type
            for e in evs:
                if e.child_addr:
                    child_addr = e.child_addr
                if e.pointee_type and not pointee_type:
                    pointee_type = e.pointee_type

            # Calibrated confidence score (0.20 .. 0.99)
            conf = 1.0 - math.exp(-win_score / 12.0)
            if ann:
                conf = 1.0
            conf = max(0.20, min(0.99, conf))

            ft = FieldType(
                kind=win_kind,
                size=win_size,
                alignment=min(win_size, ptr_size),
                c_type=c_type,
                pointee_type=pointee_type,
                element_count=win_ev.element_count,
                element_type=win_ev.element_type,
                is_atomic=(win_kind == TypeKind.ATOMIC),
                is_const_hint=(mutation_profiles.get(off) == "immutable" and writes_by_offset.get(off, 0) == 0),
            )
            fld = ReconstructedField(
                offset=off,
                size=win_size,
                name=field_name,
                field_type=ft,
                confidence=conf,
                read_count=reads_by_offset.get(off, 0),
                write_count=writes_by_offset.get(off, 0),
                evidences=evs,
                sample_values=samples[:5],
                observed_instructions=obs_insns,
                observed_bitmasks=obs_masks,
                mutation_profile=mutation_profiles.get(off, "unknown"),
                child_struct_addr=child_addr,
                child_struct_name=pointee_type,
                user_comment=ann.comment if ann else None,
            )

            # Priority: strong composites/annotations/vtables first, then fine-grained higher-weight fields
            priority = win_score + (25.0 if win_kind in COMPOSITE_KINDS else 0.0)
            candidates.append((priority, -win_size, fld))

        # Greedy conflict-free placement by priority
        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        occupied = [False] * actual_size
        placed: list[ReconstructedField] = []

        for _prio, _neg_sz, fld in candidates:
            start, end = fld.offset, fld.offset + fld.size
            if any(occupied[i] for i in range(start, end)):
                continue
            for i in range(start, end):
                occupied[i] = True
            placed.append(fld)

        placed.sort(key=lambda f: f.offset)

        # Merge 3 contiguous unnamed FLOAT fields into Vec3 if all 3 have strong float signals
        # (only when none have custom user annotations or distinct semantic names)
        placed = self._maybe_group_vec3(placed, raw, annotations)

        # Compact runs of 4+ identical contiguous unnamed primitive/pointer fields into fixed arrays
        placed = self._maybe_compact_arrays(placed, annotations)

        # Fill all unobserved gaps with exact `uint8_t pad_0xXXXX[0xYY]`
        final_fields: list[ReconstructedField] = []
        cursor = 0
        used_names: set[str] = set()

        for fld in placed:
            if fld.offset > cursor:
                gap = fld.offset - cursor
                final_fields.append(self._make_padding_field(cursor, gap))
            # Ensure unique C identifier name
            fld.name = self._dedupe_name(fld.name, fld.offset, used_names)
            used_names.add(fld.name)
            final_fields.append(fld)
            cursor = fld.offset + fld.size

        if cursor < actual_size:
            final_fields.append(self._make_padding_field(cursor, actual_size - cursor))

        return final_fields

    @staticmethod
    def _maybe_group_vec3(
        fields: list[ReconstructedField],
        raw: bytes,
        annotations: dict[int, FieldAnnotation],
    ) -> list[ReconstructedField]:
        """Group 3 contiguous generic floats (when accessed with identical instruction pattern) into Vec3."""
        out: list[ReconstructedField] = []
        i = 0
        while i < len(fields):
            if i + 2 < len(fields):
                f0, f1, f2 = fields[i], fields[i + 1], fields[i + 2]
                contiguous = (f1.offset == f0.offset + 4) and (f2.offset == f1.offset + 4)
                all_float = (
                    f0.field_type.kind == TypeKind.FLOAT
                    and f1.field_type.kind == TypeKind.FLOAT
                    and f2.field_type.kind == TypeKind.FLOAT
                )
                no_custom = not any(o in annotations for o in (f0.offset, f1.offset, f2.offset))
                default_names = all(
                    f.name.startswith("flt_0x") for f in (f0, f1, f2)
                )
                # Require either correlated fluctuating snapshot diffs OR matching live R+W counts
                counts = [f.read_count + f.write_count for f in (f0, f1, f2)]
                all_rw = all(f.read_count > 0 and f.write_count > 0 for f in (f0, f1, f2))
                balanced_counts = (
                    all_rw
                    and min(counts) >= 4
                    and (max(counts) - min(counts)) <= max(2, int(max(counts) * 0.2))
                )
                same_dyn = (
                    f0.mutation_profile == f1.mutation_profile == f2.mutation_profile == "fluctuating"
                ) or balanced_counts
                if contiguous and all_float and no_custom and default_names and same_dyn:
                    x, y, z = struct.unpack_from("<3f", raw, f0.offset)
                    merged = ReconstructedField(
                        offset=f0.offset,
                        size=12,
                        name=f"vec3_0x{f0.offset:X}",
                        field_type=FieldType(kind=TypeKind.VEC3, size=12, alignment=4, c_type="Vec3"),
                        confidence=min(0.98, (f0.confidence + f1.confidence + f2.confidence) / 3.0),
                        read_count=f0.read_count + f1.read_count + f2.read_count,
                        write_count=f0.write_count + f1.write_count + f2.write_count,
                        evidences=f0.evidences + f1.evidences + f2.evidences,
                        sample_values=[f"({x:.2f}, {y:.2f}, {z:.2f})"],
                        observed_instructions=list(dict.fromkeys(f0.observed_instructions + f1.observed_instructions)),
                        mutation_profile=f0.mutation_profile,
                    )
                    out.append(merged)
                    i += 3
                    continue
            out.append(fields[i])
            i += 1
        return out

    @staticmethod
    def _maybe_compact_arrays(
        fields: list[ReconstructedField],
        annotations: dict[int, FieldAnnotation],
    ) -> list[ReconstructedField]:
        """Compact 4+ contiguous unnamed identical-type scalar/pointer fields into `T arr[N]`."""
        compactable = {
            TypeKind.FLOAT, TypeKind.DOUBLE, TypeKind.INT32, TypeKind.UINT32,
            TypeKind.INT64, TypeKind.UINT64, TypeKind.POINTER,
        }
        out: list[ReconstructedField] = []
        i = 0
        while i < len(fields):
            f0 = fields[i]
            if f0.field_type.kind not in compactable or f0.offset in annotations or f0.child_struct_name:
                out.append(f0)
                i += 1
                continue
            run = [f0]
            j = i + 1
            while j < len(fields):
                fj = fields[j]
                prev = run[-1]
                if (
                    fj.offset == prev.offset + prev.size
                    and fj.size == f0.size
                    and fj.field_type.kind == f0.field_type.kind
                    and fj.field_type.c_type == f0.field_type.c_type
                    and fj.offset not in annotations
                    and not fj.child_struct_name
                ):
                    run.append(fj)
                    j += 1
                else:
                    break
            if len(run) >= 4:
                total_sz = sum(f.size for f in run)
                avg_conf = sum(f.confidence for f in run) / len(run)
                out.append(
                    ReconstructedField(
                        offset=f0.offset,
                        size=total_sz,
                        name=f"arr_0x{f0.offset:04X}",
                        field_type=FieldType(
                            kind=TypeKind.ARRAY,
                            size=total_sz,
                            alignment=f0.field_type.alignment,
                            c_type=f0.field_type.c_type,
                            element_count=len(run),
                            element_type=f0.field_type.c_type,
                        ),
                        confidence=avg_conf,
                        read_count=sum(f.read_count for f in run),
                        write_count=sum(f.write_count for f in run),
                        sample_values=[f.sample_values[0] for f in run[:4] if f.sample_values],
                        observed_instructions=list(dict.fromkeys(
                            ins for f in run for ins in f.observed_instructions
                        ))[:4],
                    )
                )
                i = j
            else:
                out.append(f0)
                i += 1
        return out

    @staticmethod
    def _make_padding_field(offset: int, size: int) -> ReconstructedField:
        return ReconstructedField(
            offset=offset,
            size=size,
            name=f"pad_0x{offset:04X}",
            field_type=FieldType(
                kind=TypeKind.PADDING,
                size=size,
                alignment=1,
                c_type="uint8_t",
                element_count=size,
            ),
            confidence=0.0,
        )

    @staticmethod
    def _default_field_name(kind: TypeKind, offset: int) -> str:
        prefixes = {
            TypeKind.VTABLE_PTR: "vtable",
            TypeKind.FLOAT: "flt",
            TypeKind.DOUBLE: "dbl",
            TypeKind.BOOL: "b_flag",
            TypeKind.BITFLAGS: "flags",
            TypeKind.ATOMIC: "atomic",
            TypeKind.VEC2: "vec2",
            TypeKind.VEC3: "vec3",
            TypeKind.VEC4: "vec4",
            TypeKind.MAT4X4: "mat4",
            TypeKind.SIMD128: "simd",
            TypeKind.POINTER: "ptr",
            TypeKind.FUNC_PTR: "fn_ptr",
            TypeKind.CSTRING_PTR: "sz_str",
            TypeKind.WSTRING_PTR: "wsz_str",
            TypeKind.INLINE_ASCII: "text",
            TypeKind.INLINE_UTF16: "wtext",
            TypeKind.STD_STRING: "str",
            TypeKind.STD_VECTOR: "vec",
            TypeKind.INT8: "i8",
            TypeKind.UINT8: "u8",
            TypeKind.INT16: "i16",
            TypeKind.UINT16: "u16",
            TypeKind.INT32: "i32",
            TypeKind.UINT32: "u32",
            TypeKind.INT64: "i64",
            TypeKind.UINT64: "u64",
        }
        if kind == TypeKind.VTABLE_PTR and offset == 0:
            return "vtable"
        prefix = prefixes.get(kind, "field")
        return f"{prefix}_0x{offset:04X}"

    @staticmethod
    def _dedupe_name(name: str, offset: int, used: set[str]) -> str:
        clean = sanitize_cpp_identifier(name, fallback=f"field_0x{offset:04X}")
        if clean not in used:
            return clean
        return f"{clean}_0x{offset:04X}"

    @staticmethod
    def _name_from_accessor_symbol(symbol: str) -> Optional[str]:
        """Extract clean field hint from symbols like 'Player::GetHealth' -> 'health'."""
        tail = symbol.split("::")[-1].split("(")[0]
        for prefix in ("Get", "get_", "Set", "set_", "Is", "is_", "Has", "has_"):
            if tail.startswith(prefix) and len(tail) > len(prefix):
                stem = tail[len(prefix):]
                # Convert CamelCase -> snake_case
                out = []
                for idx, ch in enumerate(stem):
                    if ch.isupper() and idx > 0 and stem[idx - 1].islower():
                        out.append("_")
                    out.append(ch.lower())
                return sanitize_cpp_identifier("".join(out))
        return None

    @staticmethod
    def _size_fallback_kind(size: int) -> TypeKind:
        return {
            1: TypeKind.UINT8,
            2: TypeKind.UINT16,
            4: TypeKind.UINT32,
            8: TypeKind.UINT64,
            16: TypeKind.SIMD128,
        }.get(size, TypeKind.UNKNOWN)

    @staticmethod
    def _guess_size_from_c_type(c_type: Optional[str], ptr_size: int) -> Optional[int]:
        if not c_type:
            return None
        t = c_type.strip()
        if t.endswith("*"):
            return ptr_size
        known = {
            "bool": 1, "char": 1, "int8_t": 1, "uint8_t": 1,
            "int16_t": 2, "uint16_t": 2, "short": 2, "wchar_t": 2,
            "int": 4, "int32_t": 4, "uint32_t": 4, "float": 4,
            "int64_t": 8, "uint64_t": 8, "double": 8, "size_t": ptr_size,
            "Vec2": 8, "Vec3": 12, "Vec4": 16, "__m128": 16, "Mat4x4": 64,
            "StdVectorRaw": ptr_size * 3, "MsvcStdString": 32, "GnuStdString": 32,
        }
        return known.get(t)

    @staticmethod
    def _format_raw_value(raw: bytes, off: int, size: int, kind: TypeKind) -> Optional[str]:
        if off < 0 or off + size > len(raw):
            return None
        chunk = raw[off : off + size]
        try:
            if kind == TypeKind.FLOAT and size == 4:
                v = struct.unpack("<f", chunk)[0]
                return f"{v:.4g}f" if math.isfinite(v) else f"0x{struct.unpack('<I', chunk)[0]:08X}"
            if kind == TypeKind.DOUBLE and size == 8:
                v = struct.unpack("<d", chunk)[0]
                return f"{v:.6g}" if math.isfinite(v) else f"0x{struct.unpack('<Q', chunk)[0]:016X}"
            if kind == TypeKind.BOOL and size >= 1:
                return "true" if chunk[0] != 0 else "false"
            if kind == TypeKind.VEC3 and size == 12:
                x, y, z = struct.unpack("<3f", chunk)
                return f"({x:.2f}, {y:.2f}, {z:.2f})"
            if kind == TypeKind.VEC4 and size == 16:
                x, y, z, w = struct.unpack("<4f", chunk)
                return f"({x:.2f}, {y:.2f}, {z:.2f}, {w:.2f})"
            if kind in (TypeKind.INT8, TypeKind.INT16, TypeKind.INT32, TypeKind.INT64):
                fmt = {1: "<b", 2: "<h", 4: "<i", 8: "<q"}[size]
                return str(struct.unpack(fmt, chunk)[0])
            if kind in (TypeKind.BITFLAGS, TypeKind.POINTER, TypeKind.VTABLE_PTR, TypeKind.FUNC_PTR):
                fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}.get(size)
                if fmt:
                    return hex(struct.unpack(fmt, chunk)[0])
            if kind in (TypeKind.UINT8, TypeKind.UINT16, TypeKind.UINT32, TypeKind.UINT64, TypeKind.ATOMIC):
                fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}.get(size)
                if fmt:
                    return str(struct.unpack(fmt, chunk)[0])
        except Exception:
            return None
        return None
