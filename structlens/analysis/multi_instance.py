"""Multi-Instance VTable Heap Scanner & Cross-Instance Consensus Fusion Engine.

Finds all live heap objects sharing a vtable pointer (or RTTI class name) and fuses
topology + value distributions across every sibling instance to:
  - recover nullable pointers (e.g. nullptr in instance #0, live Child* in instance #2)
  - identify discrete enum fields (small set of values like {0, 1, 2} across instances)
  - distinguish shared constants vs unique instance IDs vs true zero padding
"""

from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional

from structlens.analysis.memory_topology import MemoryTopologyAnalyzer
from structlens.analysis.rtti import RTTIResolver
from structlens.backends.base import ProcessBackend
from structlens.core.models import FieldEvidence, TypeKind


@dataclass
class ConsensusFieldSummary:
    offset: int
    size: int
    profile: str  # all_zero, shared_const, discrete_enum, unique_id, nullable_ptr, varying
    unique_count: int
    non_zero_instances: int
    total_instances: int
    sample_values: list[str] = field(default_factory=list)


@dataclass
class MultiInstanceConsensusResult:
    vtable_addr: int
    instance_addrs: list[int]
    size: int
    evidences: dict[int, list[FieldEvidence]] = field(default_factory=dict)
    field_summaries: dict[int, ConsensusFieldSummary] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vtable_addr": hex(self.vtable_addr),
            "instance_count": len(self.instance_addrs),
            "instances": [hex(a) for a in self.instance_addrs],
            "size": self.size,
            "consensus_highlights": [
                {
                    "offset": hex(s.offset),
                    "size": s.size,
                    "profile": s.profile,
                    "non_zero": f"{s.non_zero_instances}/{s.total_instances}",
                    "unique_count": s.unique_count,
                    "samples": s.sample_values[:6],
                }
                for s in self.field_summaries.values()
                if s.profile != "all_zero"
            ],
        }


def find_vtable_instances(
    backend: ProcessBackend,
    vtable_addr: int,
    max_instances: int = 64,
    max_scan_bytes: int = 64 * 1024 * 1024,
    include_readonly: bool = False,
) -> list[int]:
    """Scan readable heap/data regions for aligned pointers equal to `vtable_addr`."""
    ptr_size = backend.pointer_size
    needle = struct.pack("<Q" if ptr_size == 8 else "<I", vtable_addr)
    found: list[int] = []
    seen: set[int] = set()
    scanned = 0
    chunk_size = 0x10000

    # Prioritize writable non-executable heap/private regions first
    regions = backend.list_regions()
    candidates = [
        r for r in regions
        if r.readable
        and not r.executable
        and (r.writable or include_readonly)
        and r.size >= ptr_size
    ]
    candidates.sort(key=lambda r: (0 if r.region_type == "HEAP" else 1, r.size))

    for reg in candidates:
        if len(found) >= max_instances or scanned >= max_scan_bytes:
            break
        # Skip huge sparse mappings (> 32 MB single region) beyond cap
        reg_limit = min(reg.size, max_scan_bytes - scanned)
        off = 0
        while off < reg_limit and len(found) < max_instances:
            read_len = min(chunk_size, reg_limit - off)
            data = backend.read_memory(reg.base + off, read_len)
            scanned += read_len
            if not data:
                off += read_len
                continue

            pos = 0
            while len(found) < max_instances:
                idx = data.find(needle, pos)
                if idx == -1:
                    break
                if idx % ptr_size == 0:
                    cand_addr = reg.base + off + idx
                    # Exclude the vtable region itself and duplicates
                    if cand_addr != vtable_addr and cand_addr not in seen:
                        seen.add(cand_addr)
                        found.append(cand_addr)
                pos = idx + ptr_size
            off += read_len

    return found


def find_instances_by_class_name(
    backend: ProcessBackend,
    class_name: str,
    module_name: Optional[str] = None,
    max_instances: int = 64,
) -> dict[str, Any]:
    """Locate RTTI vtables matching `class_name` and scan the heap for all live instances."""
    rtti_resolver = RTTIResolver(backend)
    flt = class_name.lower()
    matched_vtables: list[dict[str, Any]] = []

    mods = backend.list_modules()
    if module_name:
        mflt = module_name.lower()
        mods = [m for m in mods if mflt in m.name.lower()]

    if mods:
        for mod in mods[:8]:
            rdata_secs = [
                sec for sec in mod.sections
                if sec.readable and not sec.executable and sec.name.lower() in (".rdata", ".rodata", ".data.rel.ro")
            ]
            if rdata_secs:
                for sec in rdata_secs:
                    for item in rtti_resolver.scan_region_for_vtables(sec.va, sec.size, max_results=200):
                        if flt in item["class_name"].lower():
                            matched_vtables.append(item)
            else:
                for reg in backend.list_regions():
                    if mod.contains(reg.base) and reg.readable and not reg.executable:
                        for item in rtti_resolver.scan_region_for_vtables(reg.base, min(reg.size, 0x200000), max_results=200):
                            if flt in item["class_name"].lower():
                                matched_vtables.append(item)
    else:
        # Synthetic/unmapped image fallback: scan read-only regions
        for reg in backend.list_regions():
            if reg.readable and not reg.writable and not reg.executable and reg.size <= 0x200000:
                for item in rtti_resolver.scan_region_for_vtables(reg.base, reg.size, max_results=100):
                    if flt in item["class_name"].lower():
                        matched_vtables.append(item)

    results: list[dict[str, Any]] = []
    for vt in matched_vtables:
        vt_addr = int(vt["vtable_addr"], 16)
        insts = find_vtable_instances(backend, vt_addr, max_instances=max_instances)
        results.append({
            "class_name": vt["class_name"],
            "vtable_addr": vt["vtable_addr"],
            "bases": vt["bases"],
            "instance_count": len(insts),
            "instances": [hex(a) for a in insts],
        })

    return {"query": class_name, "matched_vtables": len(results), "results": results}


class MultiInstanceConsensusAnalyzer:
    """Fuses memory topology & value distributions across N sibling instances of the same C++ class."""

    def __init__(
        self,
        backend: ProcessBackend,
        topology: Optional[MemoryTopologyAnalyzer] = None,
    ) -> None:
        self.backend = backend
        self.topology = topology or MemoryTopologyAnalyzer(backend)

    def analyze_instances(
        self,
        instance_addrs: list[int],
        size: int = 0x100,
        vtable_addr: int = 0,
        max_analyze: int = 32,
    ) -> MultiInstanceConsensusResult:
        addrs = list(dict.fromkeys(instance_addrs))[:max_analyze]
        snapshots: list[tuple[int, bytes]] = []
        for a in addrs:
            raw = self.backend.read_memory(a, size)
            if raw and len(raw) >= 8:
                snapshots.append((a, raw))

        if not vtable_addr and snapshots:
            vtable_addr = self.backend.read_pointer(snapshots[0][0]) or 0

        res = MultiInstanceConsensusResult(
            vtable_addr=vtable_addr,
            instance_addrs=[a for a, _ in snapshots],
            size=min((len(b) for _, b in snapshots), default=size),
        )
        if not snapshots:
            return res

        n = len(snapshots)
        actual_size = res.size
        ptr_size = self.backend.pointer_size

        # 1. Run MemoryTopologyAnalyzer across EVERY sibling instance!
        #    Recover fields that were nullptr/empty in instance #0 but populated in siblings!
        per_offset_kind_counts: dict[tuple[int, TypeKind, int], list[FieldEvidence]] = {}
        for inst_addr, raw in snapshots:
            ev_map, _vts = self.topology.probe_object(inst_addr, raw[:actual_size])
            for off, evs in ev_map.items():
                for ev in evs:
                    # Keep strong topology discoveries (skip weak single-float/int guesses until cross-check)
                    if ev.weight >= 6.0:
                        per_offset_kind_counts.setdefault((off, ev.inferred_kind, ev.size), []).append(ev)

        for (off, kind, sz), ev_list in per_offset_kind_counts.items():
            # Boost weight smoothly by how many instances exhibited this exact type
            best = max(ev_list, key=lambda e: e.weight)
            present = len(ev_list)
            nullable_tag = f" (nullable: non-null in {present}/{n} instances)" if (present < n and kind in (
                TypeKind.POINTER, TypeKind.CSTRING_PTR, TypeKind.WSTRING_PTR, TypeKind.FUNC_PTR, TypeKind.STD_SHARED_PTR
            )) else f" (consensus {present}/{n} instances)"
            bonus = min(8.0, math.log2(present + 1) * 3.0)
            res.evidences.setdefault(off, []).append(
                FieldEvidence(
                    source="consensus",
                    inferred_kind=kind,
                    size=sz,
                    weight=best.weight + bonus,
                    detail=best.detail + nullable_tag,
                    c_type_override=best.c_type_override,
                    name_hint=best.name_hint,
                    pointee_type=best.pointee_type,
                    child_addr=best.child_addr,
                    sample_value=best.sample_value,
                    element_count=best.element_count,
                    element_type=best.element_type,
                )
            )
            if present < n and kind in (TypeKind.POINTER, TypeKind.CSTRING_PTR, TypeKind.WSTRING_PTR):
                res.field_summaries[off] = ConsensusFieldSummary(
                    offset=off,
                    size=sz,
                    profile="nullable_ptr",
                    unique_count=len({e.sample_value for e in ev_list if e.sample_value}),
                    non_zero_instances=present,
                    total_instances=n,
                    sample_values=[e.sample_value for e in ev_list[:4] if e.sample_value],
                )

        # 2. Cross-instance statistical profiling for 4-byte aligned slots (when n >= 2)
        if n >= 2:
            for off in range(0, actual_size - 3, 4):
                u32s = [struct.unpack_from("<I", raw, off)[0] for _, raw in snapshots]
                f32s = [struct.unpack_from("<f", raw, off)[0] for _, raw in snapshots]
                non_zero = sum(1 for v in u32s if v != 0)
                if non_zero == 0:
                    res.field_summaries.setdefault(
                        off,
                        ConsensusFieldSummary(
                            offset=off, size=4, profile="all_zero",
                            unique_count=1, non_zero_instances=0, total_instances=n,
                        ),
                    )
                    continue

                # Skip offsets already claimed by strong composite/pointer consensus
                if off in res.evidences:
                    continue

                unique_u = sorted(set(u32s))
                plausible_floats = all(
                    math.isfinite(v) and (v == 0.0 or 1e-4 <= abs(v) <= 1e7) for v in f32s
                ) and any(1e-4 <= abs(v) <= 1e7 for v in f32s) and not all(v <= 0x100000 for v in u32s)

                if plausible_floats:
                    unique_f = sorted({round(v, 3) for v in f32s})
                    prof = "shared_const" if len(unique_f) == 1 else "varying"
                    samples = [f"{v:.4g}f" for v in unique_f[:5]]
                    res.field_summaries[off] = ConsensusFieldSummary(
                        offset=off, size=4, profile=prof,
                        unique_count=len(unique_f), non_zero_instances=non_zero,
                        total_instances=n, sample_values=samples,
                    )
                    res.evidences.setdefault(off, []).append(
                        FieldEvidence(
                            source="consensus",
                            inferred_kind=TypeKind.FLOAT,
                            size=4,
                            weight=5.0 + min(4.0, non_zero),
                            detail=f"consensus {prof} float across {n} instances ({', '.join(samples[:3])})",
                            sample_value=samples[0],
                        )
                    )
                    continue

                # Check bool across instances ({0, 1} in 1-byte or 4-byte slot)
                if set(unique_u).issubset({0, 1}):
                    res.field_summaries[off] = ConsensusFieldSummary(
                        offset=off, size=1, profile="discrete_enum",
                        unique_count=len(unique_u), non_zero_instances=non_zero,
                        total_instances=n, sample_values=["false" if v == 0 else "true" for v in unique_u],
                    )
                    res.evidences.setdefault(off, []).append(
                        FieldEvidence(
                            source="consensus",
                            inferred_kind=TypeKind.BOOL,
                            size=1,
                            weight=5.5,
                            detail=f"consensus bool across {n} instances",
                            sample_value="true" if u32s[0] else "false",
                        )
                    )
                    continue

                # Small discrete enum values across instances (e.g. team_id in {0, 1, 2})
                if n >= 3 and 2 <= len(unique_u) <= 6 and max(unique_u) <= 32:
                    samples = [str(v) for v in unique_u]
                    res.field_summaries[off] = ConsensusFieldSummary(
                        offset=off, size=4, profile="discrete_enum",
                        unique_count=len(unique_u), non_zero_instances=non_zero,
                        total_instances=n, sample_values=samples,
                    )
                    res.evidences.setdefault(off, []).append(
                        FieldEvidence(
                            source="consensus",
                            inferred_kind=TypeKind.UINT32,
                            size=4,
                            weight=5.5,
                            detail=f"consensus discrete enum {{{', '.join(samples)}}} across {n} instances",
                            sample_value=str(u32s[0]),
                        )
                    )
                elif len(unique_u) == n and max(unique_u) <= 0x1000000:
                    samples = [str(v) for v in unique_u[:5]]
                    res.field_summaries[off] = ConsensusFieldSummary(
                        offset=off, size=4, profile="unique_id",
                        unique_count=n, non_zero_instances=non_zero,
                        total_instances=n, sample_values=samples,
                    )
                    res.evidences.setdefault(off, []).append(
                        FieldEvidence(
                            source="consensus",
                            inferred_kind=TypeKind.UINT32,
                            size=4,
                            weight=5.0,
                            detail=f"consensus unique per-instance ID ({', '.join(samples[:3])}...)",
                            name_hint=f"id_0x{off:04X}",
                            sample_value=str(u32s[0]),
                        )
                    )
                elif len(unique_u) == 1 and unique_u[0] <= 0x100000:
                    res.field_summaries[off] = ConsensusFieldSummary(
                        offset=off, size=4, profile="shared_const",
                        unique_count=1, non_zero_instances=non_zero,
                        total_instances=n, sample_values=[str(unique_u[0])],
                    )

        return res
