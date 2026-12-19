"""StructLens CLI — Live Semantic Struct, RTTI & VTable Reconstructor."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from structlens import __version__
from structlens.backends import list_processes
from structlens.benchmark import run_benchmark
from structlens.demo_target import build_inmemory_fixture
from structlens.mcp.server import StructLensMCPServer
from structlens.session import StructLensSession
from structlens.watch import watch_object

EXPORT_FORMATS = ["cpp", "c", "rust", "ghidra", "ida", "binja", "reclass", "html", "whybranch", "json"]


def _parse_int(value: str) -> int:
    return int(value.strip(), 0)


def _parse_duration(value: str) -> float:
    s = value.strip().lower()
    if s.endswith("ms"):
        return float(s[:-2]) / 1000.0
    if s.endswith("s"):
        return float(s[:-1])
    return float(s)


def _emit_output(text: str, out_path: Optional[str]) -> None:
    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"[StructLens] Wrote {len(text):,} bytes -> {p.resolve()}", file=sys.stderr)
    else:
        print(text)


def _cmd_ps(args: argparse.Namespace) -> int:
    procs = list_processes(filter_name=args.filter)[: args.limit]
    if args.json:
        print(json.dumps(procs, indent=2))
        return 0
    print(f"{'PID':>8}  {'NAME'}")
    print("-" * 44)
    for p in procs:
        print(f"{p['pid']:>8}  {p['name']}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    addr = _parse_int(args.addr)
    size = _parse_int(args.size)
    sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
    try:
        sess.inspect_object(addr=addr, size=size, max_depth=args.depth)
        if args.save_capture:
            sess.save_capture(args.save_capture)
        _emit_output(sess.export(fmt=args.format), args.out)
    finally:
        sess.close()
    return 0


def _cmd_trace(args: argparse.Namespace) -> int:
    addr = _parse_int(args.addr)
    size = _parse_int(args.size)
    dur = _parse_duration(args.duration)
    sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
    try:
        _graph, stats = sess.trace_accesses(
            addr=addr,
            size=size,
            duration_s=dur,
            mode=args.mode,
            max_depth=args.depth,
        )
        print(
            f"[StructLens] Trace complete: {stats['events_captured']} events "
            f"({stats['mode_used']}, {stats['structs_discovered']} struct(s))",
            file=sys.stderr,
        )
        if args.save_capture:
            p = sess.save_capture(args.save_capture)
            print(f"[StructLens] Saved capture -> {p.resolve()}", file=sys.stderr)
        _emit_output(sess.export(fmt=args.format), args.out)
    finally:
        sess.close()
    return 0


def _cmd_vtable(args: argparse.Namespace) -> int:
    addr = _parse_int(args.addr)
    sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
    try:
        vt = sess.analyze_vtable(addr=addr, is_object_addr=not args.raw_vtable, max_slots=args.max_slots)
        if vt is None:
            print(f"[StructLens] No valid vtable found at {hex(addr)}", file=sys.stderr)
            return 1
        print(f"VTable @ 0x{vt.vtable_addr:X} ({vt.module_offset})")
        if vt.rtti:
            bases = ", ".join(f"{b.name} (+0x{b.offset_in_object:X})" for b in vt.rtti.base_classes)
            print(f"RTTI ({vt.rtti.abi}): {vt.rtti.demangled_name}" + (f" : {bases}" if bases else ""))
        print(f"Slots: {len(vt.methods)}\n")
        for m in vt.methods:
            sig = f"{m.return_type} {m.display_name}({', '.join(m.param_types)})"
            offs = ", ".join(dict.fromkeys(a["offset"] for a in m.accessed_offsets))
            touch_note = f"  touches=[{offs}]" if offs else ""
            print(f"  [{m.index:02d}] +0x{m.slot_offset:02X}  {m.module_offset:<28}  {sig}{touch_note}")
    finally:
        sess.close()
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    addr = _parse_int(args.addr)
    size = _parse_int(args.size)
    dur = _parse_duration(args.duration)
    sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
    try:
        diff, _graph = sess.diff_snapshots(addr=addr, size=size, duration_s=dur, samples=args.samples)
        print(f"Snapshot Diff @ 0x{addr:X} ({diff.sample_count} samples over {diff.duration_s:.2f}s)")
        for off, stat in sorted(diff.mutations.items()):
            if stat.change_count > 0:
                print(
                    f"  +0x{off:04X}  profile={stat.profile:<12}  changes={stat.change_count:<3}  "
                    f"samples={stat.distinct_values}"
                )
        if diff.correlated_vec3_offsets:
            print(f"\nCorrelated Vec3 candidates: {[hex(o) for o in diff.correlated_vec3_offsets]}")
    finally:
        sess.close()
    return 0


def _cmd_rtti(args: argparse.Namespace) -> int:
    sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
    try:
        found = sess.scan_rtti_objects(module_name=args.module, max_results=args.limit)
        print(f"Found {len(found)} RTTI-backed vtable(s):")
        for item in found:
            bases = f" : {', '.join(item['bases'])}" if item["bases"] else ""
            print(f"  {item['vtable_addr']:<18} {item['module_offset']:<28} {item['class_name']}{bases}")
    finally:
        sess.close()
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    sess = StructLensSession.attach(capture_path=args.capture)
    try:
        _emit_output(sess.export(fmt=args.format), args.out)
    finally:
        sess.close()
    return 0


def _cmd_patch_diff(args: argparse.Namespace) -> int:
    header_text = Path(args.header).read_text(encoding="utf-8")
    if args.capture:
        sess = StructLensSession.attach(capture_path=args.capture)
    else:
        if args.pid is None or not args.addr:
            print("[StructLens] Provide either --capture FILE or both --pid and --addr.", file=sys.stderr)
            return 2
        sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
        addr = _parse_int(args.addr)
        size = _parse_int(args.size)
        if args.duration:
            sess.trace_accesses(addr=addr, size=size, duration_s=_parse_duration(args.duration), max_depth=args.depth)
        else:
            sess.inspect_object(addr=addr, size=size, max_depth=args.depth)
    try:
        report = sess.diff_against_header(
            header_text=header_text,
            struct_name=args.struct,
            apply_migration=True,
        )
        md = report.to_markdown()
        if args.report:
            Path(args.report).write_text(md, encoding="utf-8")
            print(f"[StructLens] Wrote patch-diff report -> {Path(args.report).resolve()}", file=sys.stderr)
        else:
            print(md, file=sys.stderr)
        _emit_output(sess.export(fmt=args.format), args.out)
    finally:
        sess.close()
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    metrics = run_benchmark(include_live=args.live)
    print(metrics.to_markdown())
    return 0


def _cmd_instances(args: argparse.Namespace) -> int:
    sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
    try:
        vt = _parse_int(args.vtable) if args.vtable else None
        obj = _parse_int(args.addr) if args.addr else None
        if args.consensus:
            size = _parse_int(args.size)
            _graph, cons = sess.reconstruct_consensus(
                addr=obj,
                vtable_addr=vt,
                class_name=args.class_name,
                size=size,
                max_instances=args.limit,
                max_depth=args.depth,
            )
            print(
                f"[StructLens] Consensus fused {len(cons.instance_addrs)} live instance(s) "
                f"for vtable 0x{cons.vtable_addr:X}",
                file=sys.stderr,
            )
            _emit_output(sess.export(fmt=args.format), args.out)
        else:
            found = sess.find_instances(
                vtable_addr=vt,
                object_addr=obj,
                class_name=args.class_name,
                module_name=args.module,
                max_instances=args.limit,
            )
            print(json.dumps(found, indent=2))
    finally:
        sess.close()
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    addr = _parse_int(args.addr)
    size = _parse_int(args.size)
    interval = _parse_duration(args.interval)
    sess = StructLensSession.attach(pid=args.pid, backend=args.backend)
    try:
        watch_object(
            session=sess,
            addr=addr,
            size=size,
            interval_s=interval,
            iterations=args.iterations,
            use_ansi=not args.no_ansi,
            clear_screen=not args.no_clear,
        )
    finally:
        sess.close()
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    if args.live and sys.platform == "win32":
        print("[StructLens] Spawning live x86-64 native-memory target subprocess...", file=sys.stderr)
        proc = subprocess.Popen(
            [sys.executable, "-m", "structlens.demo_target", "15"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            first_line = proc.stdout.readline().strip()
            if not first_line:
                err = proc.stderr.read() if proc.stderr else ""
                print(f"[StructLens] Failed to start live demo target: {err}", file=sys.stderr)
                return 1
            meta = json.loads(first_line)
            pid = int(meta["pid"])
            player_addr = int(meta["player_addr"], 16)
            print(
                f"[StructLens] Live target running: PID={pid}, Player @ {meta['player_addr']}, "
                f"Inventory @ {meta['inventory_addr']}",
                file=sys.stderr,
            )
            sess = StructLensSession.attach(pid=pid, backend=args.backend)
            try:
                if args.trace:
                    _graph, stats = sess.trace_accesses(
                        addr=player_addr, size=0xA0, duration_s=1.0, mode=args.mode, max_depth=2
                    )
                    print(f"[StructLens] Live trace stats: {stats}", file=sys.stderr)
                else:
                    sess.diff_snapshots(addr=player_addr, size=0xA0, duration_s=0.6, samples=8)
                _emit_output(sess.export(fmt=args.format), args.out)
            finally:
                sess.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        return 0

    # Instant cross-platform deterministic in-memory demo
    fx = build_inmemory_fixture()
    sess = StructLensSession(fx.backend)
    sess.trace_accesses(addr=fx.player_addr, size=0xA0, duration_s=5.0, max_depth=2)
    _emit_output(sess.export(fmt=args.format), args.out)
    return 0


def _cmd_mcp(_args: argparse.Namespace) -> int:
    server = StructLensMCPServer()
    server.serve_stdio()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="structlens",
        description="StructLens — Live Semantic Struct, RTTI & VTable Reconstructor (CLI + MCP)",
    )
    p.add_argument("--version", action="version", version=f"structlens {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # ps
    ps = sub.add_parser("ps", help="List running processes")
    ps.add_argument("--filter", help="Filter by process name substring")
    ps.add_argument("--limit", type=int, default=50)
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=_cmd_ps)

    # inspect
    ins = sub.add_parser("inspect", help="Instant zero-pause struct + RTTI + vtable reconstruction")
    ins.add_argument("--pid", type=int, required=True)
    ins.add_argument("--addr", required=True, help="Object base pointer (hex or dec)")
    ins.add_argument("--size", default="0x100", help="Object byte size (default 0x100)")
    ins.add_argument("--depth", type=int, default=2, help="Recursive pointer depth (default 2)")
    ins.add_argument("--backend", default="auto", choices=["auto", "win32", "frida", "linux"])
    ins.add_argument("--format", default="cpp", choices=EXPORT_FORMATS)
    ins.add_argument("--save-capture", help="Save portable .structlens.json bundle")
    ins.add_argument("--out", help="Write output to file")
    ins.set_defaults(func=_cmd_inspect)

    # trace
    tr = sub.add_parser("trace", help="Trace live memory reads/writes and emit reconstructed headers")
    tr.add_argument("--pid", type=int, required=True)
    tr.add_argument("--addr", required=True, help="Object base pointer (hex or dec)")
    tr.add_argument("--size", default="0x100")
    tr.add_argument("--duration", default="3s", help="Trace duration (e.g. 5s, 500ms)")
    tr.add_argument(
        "--mode",
        default="auto",
        choices=["auto", "page_guard", "hw_breakpoint", "hybrid", "cmodule_stalker", "vtable_hooks", "snapshot_diff"],
    )
    tr.add_argument("--depth", type=int, default=2)
    tr.add_argument("--backend", default="auto", choices=["auto", "win32", "frida"])
    tr.add_argument("--format", default="cpp", choices=EXPORT_FORMATS)
    tr.add_argument("--save-capture", help="Save portable .structlens.json bundle")
    tr.add_argument("--out", help="Write output to file")
    tr.set_defaults(func=_cmd_trace)

    # vtable
    vt = sub.add_parser("vtable", help="Deep RTTI + vtable method signature & dataflow inspection")
    vt.add_argument("--pid", type=int, required=True)
    vt.add_argument("--addr", required=True, help="Object address (or vtable address with --raw-vtable)")
    vt.add_argument("--raw-vtable", action="store_true")
    vt.add_argument("--max-slots", type=int, default=64)
    vt.add_argument("--backend", default="auto", choices=["auto", "win32", "frida", "linux"])
    vt.set_defaults(func=_cmd_vtable)

    # diff
    df = sub.add_parser("diff", help="Non-invasive multi-snapshot differential field profiler")
    df.add_argument("--pid", type=int, required=True)
    df.add_argument("--addr", required=True)
    df.add_argument("--size", default="0x100")
    df.add_argument("--duration", default="1.5s")
    df.add_argument("--samples", type=int, default=12)
    df.add_argument("--backend", default="auto", choices=["auto", "win32", "frida", "linux"])
    df.set_defaults(func=_cmd_diff)

    # rtti
    rt = sub.add_parser("rtti", help="Scan module read-only data for RTTI-backed C++ vtables")
    rt.add_argument("--pid", type=int, required=True)
    rt.add_argument("--module", help="Module name filter (defaults to main executable)")
    rt.add_argument("--limit", type=int, default=50)
    rt.add_argument("--backend", default="auto", choices=["auto", "win32", "frida", "linux"])
    rt.set_defaults(func=_cmd_rtti)

    # replay
    rp = sub.add_parser("replay", help="Analyze and export from a saved .structlens.json capture")
    rp.add_argument("capture", help="Path to .structlens.json file")
    rp.add_argument("--format", default="cpp", choices=EXPORT_FORMATS)
    rp.add_argument("--out", help="Write output to file")
    rp.set_defaults(func=_cmd_replay)

    # patch-diff
    pd = sub.add_parser("patch-diff", help="Diff an outdated C/C++ SDK header against a live process or capture to migrate shifted offsets")
    pd.add_argument("header", help="Path to existing .h/.hpp SDK header file")
    pd.add_argument("--pid", type=int, help="Target process PID")
    pd.add_argument("--addr", help="Target object base pointer (hex or dec)")
    pd.add_argument("--size", default="0x100")
    pd.add_argument("--duration", help="Optional live trace duration (e.g. 2s); defaults to zero-pause inspect")
    pd.add_argument("--depth", type=int, default=2)
    pd.add_argument("--backend", default="auto", choices=["auto", "win32", "frida", "linux"])
    pd.add_argument("--capture", help="Optional .structlens.json capture file instead of live PID")
    pd.add_argument("--struct", help="Struct name inside header to diff")
    pd.add_argument("--format", default="cpp", choices=EXPORT_FORMATS)
    pd.add_argument("--report", help="Write Markdown diff report to file")
    pd.add_argument("--out", help="Write migrated updated header to file")
    pd.set_defaults(func=_cmd_patch_diff)

    # instances (multi-instance heap scanner & consensus reconstruction)
    inst = sub.add_parser("instances", help="Find all live heap instances sharing a vtable/RTTI class and optionally run consensus fusion")
    inst.add_argument("--pid", type=int, required=True)
    inst.add_argument("--vtable", help="Raw vtable hex address")
    inst.add_argument("--addr", help="Object address whose vtable will be searched")
    inst.add_argument("--class", dest="class_name", help="RTTI class name substring (e.g. Player)")
    inst.add_argument("--module", help="Optional module filter when searching by --class")
    inst.add_argument("--consensus", action="store_true", help="Fuse all found instances into one consensus layout")
    inst.add_argument("--size", default="0x100")
    inst.add_argument("--depth", type=int, default=2)
    inst.add_argument("--limit", type=int, default=32)
    inst.add_argument("--backend", default="auto", choices=["auto", "win32", "frida", "linux"])
    inst.add_argument("--format", default="cpp", choices=EXPORT_FORMATS)
    inst.add_argument("--out", help="Write consensus output to file")
    inst.set_defaults(func=_cmd_instances)

    # watch (live terminal dashboard)
    wt = sub.add_parser("watch", help="Live refreshing terminal dashboard highlighting mutating fields in real time")
    wt.add_argument("--pid", type=int, required=True)
    wt.add_argument("--addr", required=True)
    wt.add_argument("--size", default="0x100")
    wt.add_argument("--interval", default="250ms", help="Refresh interval (e.g. 250ms, 1s)")
    wt.add_argument("--iterations", type=int, default=0, help="Stop after N frames (0 = run until Ctrl+C)")
    wt.add_argument("--no-ansi", action="store_true", help="Disable ANSI color codes")
    wt.add_argument("--no-clear", action="store_true", help="Do not clear screen between frames")
    wt.add_argument("--backend", default="auto", choices=["auto", "win32", "frida", "linux"])
    wt.set_defaults(func=_cmd_watch)

    # benchmark
    bm = sub.add_parser("benchmark", help="Run ground-truth accuracy & throughput benchmark suite")
    bm.add_argument("--live", action="store_true", help="Also benchmark live Windows Win32 & Frida backends")
    bm.set_defaults(func=_cmd_benchmark)

    # demo
    dm = sub.add_parser("demo", help="Run self-contained C++ object reconstruction demo (in-memory or --live)")
    dm.add_argument("--live", action="store_true", help="Spawn a real live x86-64 Windows subprocess and attach live")
    dm.add_argument("--trace", action="store_true", help="Use active watchpoint tracing in --live mode")
    dm.add_argument(
        "--mode",
        default="page_guard",
        choices=["auto", "page_guard", "hw_breakpoint", "hybrid", "cmodule_stalker", "vtable_hooks", "snapshot_diff"],
    )
    dm.add_argument("--backend", default="win32", choices=["auto", "win32", "frida"])
    dm.add_argument("--format", default="cpp", choices=EXPORT_FORMATS)
    dm.add_argument("--out")
    dm.set_defaults(func=_cmd_demo)

    # mcp
    mc = sub.add_parser("mcp", help="Start the StructLens MCP server over stdio")
    mc.set_defaults(func=_cmd_mcp)

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
