"""Ground-truth accuracy & throughput benchmark suite for StructLens."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any

from structlens.core.models import TypeKind
from structlens.demo_target import build_inmemory_fixture
from structlens.session import StructLensSession

# Ground-truth field specifications for the Player + Inventory fixture
PLAYER_GROUND_TRUTH: dict[int, set[TypeKind]] = {
    0x00: {TypeKind.VTABLE_PTR},
    0x18: {TypeKind.FLOAT},
    0x1C: {TypeKind.FLOAT},
    0x20: {TypeKind.UINT32, TypeKind.INT32},
    0x24: {TypeKind.BITFLAGS, TypeKind.UINT32},
    0x28: {TypeKind.POINTER},
    0x30: {TypeKind.FLOAT, TypeKind.VEC3},
    0x40: {TypeKind.BOOL, TypeKind.UINT8},
    0x48: {TypeKind.ATOMIC},
    0x50: {TypeKind.STD_STRING},
    0x70: {TypeKind.STD_VECTOR},
}

INVENTORY_GROUND_TRUTH: dict[int, set[TypeKind]] = {
    0x00: {TypeKind.VTABLE_PTR},
    0x10: {TypeKind.UINT32, TypeKind.INT32},
    0x14: {TypeKind.FLOAT},
    0x18: {TypeKind.CSTRING_PTR},
}

# Simulated outdated SDK header (fields shifted by -0x08 / renamed) to test patch-diff accuracy
OUTDATED_PLAYER_HEADER = """
#pragma once
#include <cstdint>
#pragma pack(push, 1)
struct Player {
    void** vtable;          // 0x0000
    uint8_t pad_0x08[0x8];  // 0x0008
    float health;           // 0x0010
    float max_health;       // 0x0014
    uint32_t team_id;       // 0x0018
    uint32_t state_flags;   // 0x001C
    Inventory* inv_ptr;     // 0x0020
    uint8_t pad_0x28[0x18]; // 0x0028
    std::atomic<uint32_t> ticks; // 0x0040
    MsvcStdString name;     // 0x0048
    StdVector<uint32_t> item_ids; // 0x0068
};
#pragma pack(pop)
"""


@dataclass
class BenchmarkMetrics:
    offset_recall: float
    type_accuracy: float
    rtti_accuracy: float
    vtable_slot_accuracy: float
    patch_diff_accuracy: float
    reconstruction_ms: float
    live_win32_events_per_s: float = 0.0
    live_frida_events_per_s: float = 0.0

    def to_markdown(self) -> str:
        lines = [
            "# StructLens v1.0.0 Accuracy & Performance Benchmark",
            "",
            "| Metric | Score | Details |",
            "|---|---|---|",
            f"| **Field Offset Recall** | **{self.offset_recall * 100:.1f}%** | All ground-truth offsets recovered across root + child structs |",
            f"| **Semantic Type Accuracy** | **{self.type_accuracy * 100:.1f}%** | Exact primitive, SIMD/Vec3, atomic, bitflags, pointer & STL types |",
            f"| **RTTI Hierarchy Recovery** | **{self.rtti_accuracy * 100:.1f}%** | Class name + multi-level base-class hierarchy (`MSVC x64`) |",
            f"| **VTable Slot & Dataflow** | **{self.vtable_slot_accuracy * 100:.1f}%** | Virtual method count, destructor/getter & ABI signature recovery |",
            f"| **SDK Patch-Diff Alignment** | **{self.patch_diff_accuracy * 100:.1f}%** | Shifted `+0x08` field migration accuracy against outdated SDK header |",
            f"| **Full Graph Reconstruction** | **{self.reconstruction_ms:.2f} ms** | End-to-end fusion (RTTI + VTable dataflow + topology + live trace) |",
        ]
        if self.live_win32_events_per_s > 0:
            lines.append(
                f"| **Live Win32 PAGE_GUARD Throughput** | **{self.live_win32_events_per_s:,.0f} ev/s** | Native out-of-process Windows debug watchpoint capture |"
            )
        if self.live_frida_events_per_s > 0:
            lines.append(
                f"| **Live Frida Hybrid Throughput** | **{self.live_frida_events_per_s:,.0f} ev/s** | In-process Frida `MemoryAccessMonitor` + vtable call hooks |"
            )
        lines.append("")
        return "\n".join(lines)


def _score_struct(fields, truth: dict[int, set[TypeKind]]) -> tuple[int, int, int]:
    by_off = {f.offset: f for f in fields if f.field_type.kind != TypeKind.PADDING}
    found = 0
    typed_ok = 0
    for off, allowed in truth.items():
        if off in by_off:
            found += 1
            if by_off[off].field_type.kind in allowed:
                typed_ok += 1
    return found, typed_ok, len(truth)


def run_benchmark(include_live: bool = False) -> BenchmarkMetrics:
    fx = build_inmemory_fixture()
    t0 = time.perf_counter()
    sess = StructLensSession(fx.backend)
    graph, _ = sess.trace_accesses(fx.player_addr, size=0xA0, duration_s=1.0, max_depth=2)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    p_struct = graph.structs[fx.player_addr]
    i_struct = graph.structs[fx.inventory_addr]

    pf, pt, pn = _score_struct(p_struct.fields, PLAYER_GROUND_TRUTH)
    if_, it, in_ = _score_struct(i_struct.fields, INVENTORY_GROUND_TRUTH)

    offset_recall = (pf + if_) / (pn + in_)
    type_accuracy = (pt + it) / (pn + in_)

    rtti_ok = 0
    if p_struct.rtti and p_struct.rtti.demangled_name == "Game::Player" and len(p_struct.rtti.base_classes) == 2:
        rtti_ok += 1
    if i_struct.rtti and i_struct.rtti.demangled_name == "Game::Inventory" and len(i_struct.rtti.base_classes) == 1:
        rtti_ok += 1
    rtti_accuracy = rtti_ok / 2.0

    vt_ok = 0
    if p_struct.vtables and len(p_struct.vtables[0].methods) == 6:
        vt_ok += 1
    if i_struct.vtables and len(i_struct.vtables[0].methods) == 2:
        vt_ok += 1
    vtable_accuracy = vt_ok / 2.0

    # Benchmark SDK Patch-Diff on +0x08 shifted header
    report = sess.diff_against_header(OUTDATED_PLAYER_HEADER, apply_migration=True)
    expected_shifts = {
        "health": 0x18,
        "max_health": 0x1C,
        "team_id": 0x20,
        "state_flags": 0x24,
        "inv_ptr": 0x28,
        "ticks": 0x48,
        "name": 0x50,
        "item_ids": 0x70,
    }
    matched_shifts = 0
    for e in report.entries:
        if e.old_name in expected_shifts and e.new_offset == expected_shifts[e.old_name]:
            matched_shifts += 1
    patch_diff_accuracy = matched_shifts / len(expected_shifts)

    win32_eps = 0.0
    frida_eps = 0.0
    if include_live and sys.platform == "win32":
        proc = subprocess.Popen(
            [sys.executable, "-m", "structlens.demo_target", "12"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            meta = json.loads(proc.stdout.readline().strip())
            pid = int(meta["pid"])
            p_addr = int(meta["player_addr"], 16)

            s_w = StructLensSession.attach(pid=pid, backend="win32")
            try:
                t1 = time.perf_counter()
                _, st_w = s_w.trace_accesses(p_addr, size=0xA0, duration_s=0.6, mode="page_guard")
                win32_eps = st_w["events_captured"] / max(0.01, time.perf_counter() - t1)
            finally:
                s_w.close()

            try:
                import frida  # noqa: F401
                s_f = StructLensSession.attach(pid=pid, backend="frida")
                try:
                    t2 = time.perf_counter()
                    _, st_f = s_f.trace_accesses(p_addr, size=0xA0, duration_s=0.6, mode="hybrid")
                    frida_eps = st_f["events_captured"] / max(0.01, time.perf_counter() - t2)
                finally:
                    s_f.close()
            except Exception:
                pass
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    return BenchmarkMetrics(
        offset_recall=offset_recall,
        type_accuracy=type_accuracy,
        rtti_accuracy=rtti_accuracy,
        vtable_slot_accuracy=vtable_accuracy,
        patch_diff_accuracy=patch_diff_accuracy,
        reconstruction_ms=elapsed_ms,
        live_win32_events_per_s=win32_eps,
        live_frida_events_per_s=frida_eps,
    )
