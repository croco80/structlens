"""Non-invasive multi-snapshot differential memory analyzer."""

from __future__ import annotations

import math
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from structlens.backends.base import ProcessBackend
from structlens.core.models import FieldEvidence, TypeKind


@dataclass
class OffsetMutationStats:
    offset: int
    size: int
    change_count: int
    profile: str  # immutable, toggle, monotonic, fluctuating, pointer_churn
    distinct_values: list[str] = field(default_factory=list)
    changed_frames: list[int] = field(default_factory=list)


@dataclass
class SnapshotDiffResult:
    base_addr: int
    size: int
    sample_count: int
    duration_s: float
    mutations: dict[int, OffsetMutationStats] = field(default_factory=dict)
    evidences: dict[int, list[FieldEvidence]] = field(default_factory=dict)
    correlated_vec3_offsets: list[int] = field(default_factory=list)


class SnapshotDiffer:
    """Takes rapid non-invasive snapshots to infer field mutability, types, and correlated vectors."""

    def __init__(self, backend: ProcessBackend) -> None:
        self.backend = backend

    def capture_and_diff(
        self,
        base_addr: int,
        size: int,
        duration_s: float = 1.5,
        samples: int = 12,
    ) -> SnapshotDiffResult:
        snapshots: list[bytes] = []
        samples = max(2, samples)
        interval = duration_s / max(1, samples - 1) if duration_s > 0 else 0.0
        t0 = time.monotonic()

        for idx in range(samples):
            raw = self.backend.read_memory(base_addr, size)
            if raw:
                snapshots.append(raw)
            if idx < samples - 1 and interval > 0:
                time.sleep(interval)

        elapsed = time.monotonic() - t0
        return self.analyze_snapshots(base_addr, snapshots, duration_s=elapsed)

    def analyze_snapshots(
        self,
        base_addr: int,
        snapshots: list[bytes],
        duration_s: float = 0.0,
    ) -> SnapshotDiffResult:
        if not snapshots:
            return SnapshotDiffResult(base_addr=base_addr, size=0, sample_count=0, duration_s=duration_s)

        size = min(len(s) for s in snapshots)
        n = len(snapshots)
        result = SnapshotDiffResult(
            base_addr=base_addr,
            size=size,
            sample_count=n,
            duration_s=duration_s,
        )
        if n < 2:
            return result

        # Track per-4-byte-slot change frames to detect correlated Vec3/Vec4 mutations
        slot_frames: dict[int, set[int]] = {}
        slot_is_float: dict[int, bool] = {}

        # Analyze 4-byte aligned slots
        for off in range(0, size - 3, 4):
            u32_series = [struct.unpack_from("<I", snap, off)[0] for snap in snapshots]
            f32_series = [struct.unpack_from("<f", snap, off)[0] for snap in snapshots]

            changed_frames = [i for i in range(1, n) if u32_series[i] != u32_series[i - 1]]
            change_count = len(changed_frames)
            if change_count == 0:
                result.mutations[off] = OffsetMutationStats(
                    offset=off,
                    size=4,
                    change_count=0,
                    profile="immutable",
                    distinct_values=[hex(u32_series[0])],
                )
                continue

            slot_frames[off] = set(changed_frames)
            # Determine float vs int vs bool toggle vs monotonic
            finite_floats = all(
                math.isfinite(v) and (v == 0.0 or 1e-4 <= abs(v) <= 1e7) for v in f32_series
            )
            small_ints = all(v <= 0x100000 for v in u32_series)

            if finite_floats and not small_ints:
                slot_is_float[off] = True
                deltas = [f32_series[i] - f32_series[i - 1] for i in range(1, n) if f32_series[i] != f32_series[i - 1]]
                if all(d > 0 for d in deltas):
                    profile = "monotonic"
                else:
                    profile = "fluctuating"
                vals = [f"{v:.4g}f" for v in dict.fromkeys(round(x, 4) for x in f32_series)][:5]
                result.mutations[off] = OffsetMutationStats(
                    offset=off,
                    size=4,
                    change_count=change_count,
                    profile=profile,
                    distinct_values=vals,
                    changed_frames=changed_frames,
                )
                result.evidences.setdefault(off, []).append(
                    FieldEvidence(
                        source="snapshot_diff",
                        inferred_kind=TypeKind.FLOAT,
                        size=4,
                        weight=5.5,
                        detail=f"snapshot diff: {profile} float ({change_count}/{n - 1} frames changed)",
                        sample_value=vals[-1] if vals else None,
                    )
                )
            else:
                slot_is_float[off] = False
                unique_u = set(u32_series)
                if unique_u.issubset({0, 1}):
                    profile = "toggle"
                    inferred = TypeKind.BOOL
                    w = 5.0
                else:
                    deltas = [u32_series[i] - u32_series[i - 1] for i in range(1, n) if u32_series[i] != u32_series[i - 1]]
                    profile = "monotonic" if all(d > 0 for d in deltas) else "fluctuating"
                    inferred = TypeKind.UINT32
                    w = 4.0
                vals = [str(v) for v in list(dict.fromkeys(u32_series))[:5]]
                result.mutations[off] = OffsetMutationStats(
                    offset=off,
                    size=4,
                    change_count=change_count,
                    profile=profile,
                    distinct_values=vals,
                    changed_frames=changed_frames,
                )
                result.evidences.setdefault(off, []).append(
                    FieldEvidence(
                        source="snapshot_diff",
                        inferred_kind=inferred,
                        size=1 if inferred == TypeKind.BOOL else 4,
                        weight=w,
                        detail=f"snapshot diff: {profile} ({change_count}/{n - 1} frames changed)",
                        sample_value=vals[-1] if vals else None,
                    )
                )

        # Detect 1-byte bool toggles inside 4-byte words where higher bytes stayed constant
        for off in range(size):
            b_series = [snap[off] for snap in snapshots]
            unique_b = set(b_series)
            if unique_b == {0, 1}:
                aligned = off - (off % 4)
                # Ensure neighbor bytes in the same 4-byte word did NOT change
                siblings_changed = any(
                    len({snap[j] for snap in snapshots}) > 1
                    for j in range(aligned, min(aligned + 4, size))
                    if j != off
                )
                if not siblings_changed:
                    result.evidences.setdefault(off, []).append(
                        FieldEvidence(
                            source="snapshot_diff",
                            inferred_kind=TypeKind.BOOL,
                            size=1,
                            weight=6.0,
                            detail="snapshot diff: single-byte 0/1 boolean toggle",
                            sample_value="true" if b_series[-1] else "false",
                        )
                    )

        # Detect correlated Vec3 float groups (3 adjacent floats changing on overlapping frames)
        off = 0
        while off <= size - 12:
            if (
                slot_is_float.get(off)
                and slot_is_float.get(off + 4)
                and slot_is_float.get(off + 8)
            ):
                f0 = slot_frames.get(off, set())
                f1 = slot_frames.get(off + 4, set())
                f2 = slot_frames.get(off + 8, set())
                union = f0 | f1 | f2
                inter = f0 & f1 & f2
                if union and (len(inter) / len(union)) >= 0.5:
                    x, y, z = struct.unpack_from("<3f", snapshots[-1], off)
                    result.correlated_vec3_offsets.append(off)
                    result.evidences.setdefault(off, []).append(
                        FieldEvidence(
                            source="snapshot_diff",
                            inferred_kind=TypeKind.VEC3,
                            size=12,
                            weight=10.5,
                            detail=f"correlated 3-float vector mutation ({len(inter)}/{len(union)} shared frames)",
                            name_hint=f"vec3_0x{off:X}",
                            sample_value=f"({x:.2f}, {y:.2f}, {z:.2f})",
                        )
                    )
                    off += 12
                    continue
            off += 4

        return result
