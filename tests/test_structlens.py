"""Comprehensive test suite for StructLens (unit, exporters, MCP protocol, and live Win32/Frida)."""

from __future__ import annotations

import ast
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from structlens.analysis import (
    InstructionSemanticsAnalyzer,
    RTTIResolver,
    SemanticReconstructor,
    SnapshotDiffer,
    VTableAnalyzer,
    demangle_itanium_type,
    demangle_msvc_type,
    parse_cpp_structs,
)
from structlens.backends.replay_backend import InMemoryBackend, ReplayBackend
from structlens.benchmark import OUTDATED_PLAYER_HEADER, run_benchmark
from structlens.core.models import AccessEvent, AccessKind, Arch, TypeKind
from structlens.demo_target import (
    CODE_PLAYER_CHECK_STATE,
    CODE_PLAYER_GET_HEALTH,
    CODE_PLAYER_TAKE_DAMAGE,
    CODE_PLAYER_TICK,
    build_inmemory_fixture,
)
from structlens.exporters import export_graph
from structlens.mcp.server import StructLensMCPServer
from structlens.session import StructLensSession
from structlens.watch import watch_object


class TestInstructionSemantics(unittest.TestCase):
    def test_x64_float_double_atomic_flags_bool(self) -> None:
        sem = InstructionSemanticsAnalyzer(Arch.X86_64)

        # movss xmm0, dword ptr [rcx + 0x18]
        sa = sem.analyze_bytes(CODE_PLAYER_GET_HEALTH, 0x140001000)
        self.assertIsNotNone(sa)
        assert sa is not None
        self.assertEqual(sa.inferred_type, TypeKind.FLOAT)
        self.assertEqual(sa.access_size, 4)
        self.assertEqual(sa.access_kind, AccessKind.READ)
        self.assertEqual(sa.disp, 0x18)

        # cmp dword ptr [rcx + 0x20], 1
        sa_cmp = sem.analyze_bytes(CODE_PLAYER_CHECK_STATE, 0x140001020)
        assert sa_cmp is not None
        self.assertEqual(sa_cmp.inferred_type, TypeKind.UINT32)
        self.assertEqual(sa_cmp.compare_imm, 1)

        # test dword ptr [rcx + 0x24], 4
        sa_test = sem.analyze_bytes(CODE_PLAYER_CHECK_STATE[4:], 0x140001024)
        assert sa_test is not None
        self.assertEqual(sa_test.inferred_type, TypeKind.BITFLAGS)
        self.assertEqual(sa_test.compare_imm, 4)

        # lock xadd dword ptr [rcx + 0x48], eax  (F0 0F C1 41 48)
        sa_atom = sem.analyze_bytes(bytes.fromhex("F0 0F C1 41 48"), 0x140001040)
        assert sa_atom is not None
        self.assertEqual(sa_atom.inferred_type, TypeKind.ATOMIC)
        self.assertTrue(sa_atom.is_atomic)
        self.assertEqual(sa_atom.access_kind, AccessKind.ATOMIC_RMW)

        # call qword ptr [rax + 0x18]  (FF 50 18)
        sa_call = sem.analyze_bytes(bytes.fromhex("FF 50 18"), 0x140001060)
        assert sa_call is not None
        self.assertTrue(sa_call.is_indirect_call)
        self.assertEqual(sa_call.access_kind, AccessKind.CALL_INDIRECT)
        self.assertEqual(sa_call.disp, 0x18)

        # Effective address calculation
        insn = sem.decode_one(CODE_PLAYER_GET_HEALTH, 0x140001000)
        assert insn is not None
        ea = sem.compute_effective_address(insn, {"rcx": 0x200000000})
        self.assertEqual(ea, 0x200000018)

    def test_arm64_semantics(self) -> None:
        sem = InstructionSemanticsAnalyzer(Arch.ARM64)
        # ldr s0, [x0, #0x18]  -> 00 18 40 BD (little-endian)
        sa = sem.analyze_bytes(bytes.fromhex("00 18 40 BD"), 0x400000)
        assert sa is not None
        self.assertEqual(sa.inferred_type, TypeKind.FLOAT)
        self.assertEqual(sa.access_size, 4)
        self.assertEqual(sa.disp, 0x18)


class TestRTTIAndDemangler(unittest.TestCase):
    def test_demanglers(self) -> None:
        self.assertEqual(demangle_msvc_type(".?AVPlayer@Game@@"), "Game::Player")
        self.assertEqual(demangle_msvc_type(".?AUTransform@Math@Engine@@"), "Engine::Math::Transform")
        self.assertEqual(demangle_itanium_type("N4Game6PlayerE"), "Game::Player")
        self.assertEqual(demangle_itanium_type("6Entity"), "Entity")

    def test_msvc_x64_rtti_resolution_and_scan(self) -> None:
        fx = build_inmemory_fixture()
        resolver = RTTIResolver(fx.backend)
        rtti = resolver.resolve_from_vtable(fx.player_vtable_addr)
        self.assertIsNotNone(rtti)
        assert rtti is not None
        self.assertEqual(rtti.abi, "msvc_x64")
        self.assertEqual(rtti.demangled_name, "Game::Player")
        self.assertEqual([b.name for b in rtti.base_classes], ["Game::CombatActor", "Game::Entity"])

        # Scan .rdata for RTTI vtables
        found = resolver.scan_region_for_vtables(0x140003000, 0x2000)
        names = {item["class_name"] for item in found}
        self.assertIn("Game::Player", names)
        self.assertIn("Game::Inventory", names)

    def test_itanium_rtti_resolution(self) -> None:
        be = InMemoryBackend(Arch.X86_64)
        code_va = 0x401000
        ro_va = 0x404000
        ro = bytearray(0x1000)

        # Base typeinfo @ ro_va + 0x100, Derived typeinfo @ ro_va + 0x140
        base_name_va = ro_va + 0x200
        der_name_va = ro_va + 0x220
        ro[0x200:0x209] = b"6Entity\x00\x00"
        ro[0x220:0x230] = b"N4Game6PlayerE\x00\x00"

        struct.pack_into("<QQ", ro, 0x100, 0, base_name_va)
        struct.pack_into("<QQQ", ro, 0x140, 0, der_name_va, ro_va + 0x100)

        # VTable @ ro_va + 0x310: [-2]=0 (offset_to_top), [-1]=typeinfo*, [0]=fn
        struct.pack_into("<qQQ", ro, 0x300, 0, ro_va + 0x140, code_va + 0x10)
        be.add_segment(code_va, b"\xC3" * 0x100, readable=True, writable=False, executable=True)
        be.add_segment(ro_va, ro, readable=True, writable=False, executable=False)

        rtti = RTTIResolver(be).resolve_from_vtable(ro_va + 0x310)
        self.assertIsNotNone(rtti)
        assert rtti is not None
        self.assertEqual(rtti.abi, "itanium")
        self.assertEqual(rtti.demangled_name, "Game::Player")
        self.assertEqual([b.name for b in rtti.base_classes], ["Entity"])


class TestVTableAndFusion(unittest.TestCase):
    def test_vtable_static_dataflow_recovers_cold_fields(self) -> None:
        fx = build_inmemory_fixture()
        vta = VTableAnalyzer(fx.backend)
        vt, events = vta.analyze_vtable(fx.player_vtable_addr, object_base_addr=fx.player_addr)
        self.assertIsNotNone(vt)
        assert vt is not None
        self.assertEqual(len(vt.methods), 6)
        self.assertTrue(vt.methods[0].is_destructor)
        self.assertTrue(vt.methods[1].is_getter)
        self.assertEqual(vt.methods[1].return_type, "float")
        self.assertEqual(vt.methods[1].getter_setter_offset, 0x18)
        self.assertEqual(vt.methods[3].param_types, ["float"])

        # Static dataflow MUST discover fields at +0x18, +0x1C, +0x20, +0x24, +0x28, +0x30, +0x34, +0x38, +0x40, +0x48!
        offsets = {e.offset for e in events}
        for expected in (0x18, 0x1C, 0x20, 0x24, 0x28, 0x30, 0x34, 0x38, 0x40, 0x48):
            self.assertIn(expected, offsets, f"Missing static dataflow offset 0x{expected:X}")

    def test_full_fusion_recursive_graph_and_exporters(self) -> None:
        fx = build_inmemory_fixture()
        sess = StructLensSession(fx.backend)
        graph, stats = sess.trace_accesses(fx.player_addr, size=0xA0, duration_s=5.0, max_depth=2)
        self.assertEqual(stats["structs_discovered"], 2)

        player = graph.structs[fx.player_addr]
        inv = graph.structs[fx.inventory_addr]
        self.assertEqual(player.name, "Game_Player")
        self.assertEqual(inv.name, "Game_Inventory")

        # Verify byte-exact coverage with zero overlap and zero gaps
        cursor = 0
        for fld in player.fields:
            self.assertEqual(fld.offset, cursor, f"Gap/overlap before {fld.name}")
            cursor += fld.size
        self.assertEqual(cursor, 0xA0)

        by_off = {f.offset: f for f in player.fields}
        self.assertEqual(by_off[0x00].field_type.kind, TypeKind.VTABLE_PTR)
        self.assertEqual(by_off[0x08].field_type.kind, TypeKind.PADDING)
        self.assertEqual(by_off[0x08].size, 0x10)
        self.assertEqual(by_off[0x18].field_type.kind, TypeKind.FLOAT)
        self.assertEqual(by_off[0x1C].field_type.kind, TypeKind.FLOAT)
        self.assertEqual(by_off[0x20].field_type.kind, TypeKind.UINT32)
        self.assertEqual(by_off[0x24].field_type.kind, TypeKind.BITFLAGS)
        self.assertEqual(by_off[0x28].field_type.kind, TypeKind.POINTER)
        self.assertEqual(by_off[0x28].child_struct_name, "Game_Inventory")
        self.assertEqual(by_off[0x48].field_type.kind, TypeKind.ATOMIC)
        self.assertEqual(by_off[0x50].field_type.kind, TypeKind.STD_STRING)
        self.assertEqual(by_off[0x70].field_type.kind, TypeKind.STD_VECTOR)

        # Verify child Inventory struct fields
        inv_off = {f.offset: f for f in inv.fields}
        self.assertEqual(inv_off[0x00].field_type.kind, TypeKind.VTABLE_PTR)
        self.assertEqual(inv_off[0x14].field_type.kind, TypeKind.FLOAT)
        self.assertEqual(inv_off[0x18].field_type.kind, TypeKind.CSTRING_PTR)

        # Test user/AI annotation + propagation
        sess.annotate_field(fx.player_addr, 0x18, name="health", c_type="float", comment="current HP")
        sess.annotate_field(fx.player_addr, 0x1C, name="max_health", c_type="float")
        sess.annotate_field(fx.player_addr, 0x20, name="team_id", c_type="uint32_t")

        # Test all exporters!
        cpp = sess.export("cpp")
        self.assertIn("struct Game_Player {", cpp)
        self.assertIn("struct Game_Player_VTable {", cpp)
        self.assertIn("float health;", cpp)
        self.assertIn("static_assert(offsetof(Game_Player, health) == 0x0018", cpp)
        self.assertIn("static_assert(sizeof(Game_Player) == 0xA0", cpp)
        self.assertIn("MsvcStdString", cpp)
        self.assertIn("StdVector<uint32_t>", cpp)

        c_hdr = sess.export("c")
        self.assertIn("_Static_assert(sizeof(Game_Player) == 0xA0", c_hdr)

        ghidra_py = sess.export("ghidra")
        ast.parse(ghidra_py)  # Must be syntactically valid Python!
        self.assertIn("StructureDataType", ghidra_py)

        ida_py = sess.export("ida")
        ast.parse(ida_py)  # Must be syntactically valid Python!
        self.assertIn("idc.parse_decls", ida_py)

        reclass_xml = sess.export("reclass")
        root_xml = ET.fromstring(reclass_xml)  # Must be well-formed XML!
        self.assertEqual(root_xml.tag, "reclass")

    def test_snapshot_differ_correlated_vec3_and_toggle(self) -> None:
        be = InMemoryBackend(Arch.X86_64)
        snaps: list[bytes] = []
        for step in range(8):
            buf = bytearray(0x40)
            struct.pack_into("<f", buf, 0x00, 100.0)                      # immutable
            struct.pack_into("<I", buf, 0x04, 10 + step)                  # monotonic
            struct.pack_into("<3f", buf, 0x10, 1.0 + step, 2.0 - step * 0.5, 3.0 + step * 2.0)  # correlated Vec3
            buf[0x20] = step % 2                                          # bool toggle
            snaps.append(bytes(buf))

        diff = SnapshotDiffer(be).analyze_snapshots(0x200000000, snaps, duration_s=1.0)
        self.assertEqual(diff.mutations[0x00].profile, "immutable")
        self.assertEqual(diff.mutations[0x04].profile, "monotonic")
        self.assertIn(0x10, diff.correlated_vec3_offsets)
        self.assertTrue(any(e.inferred_kind == TypeKind.BOOL for e in diff.evidences.get(0x20, [])))

    def test_capture_save_and_replay_roundtrip(self) -> None:
        fx = build_inmemory_fixture()
        sess = StructLensSession(fx.backend)
        sess.trace_accesses(fx.player_addr, size=0xA0, duration_s=2.5, max_depth=2)

        with tempfile.TemporaryDirectory() as td:
            cap_path = Path(td) / "player.structlens.json"
            sess.save_capture(cap_path)
            self.assertTrue(cap_path.exists())

            replayed = StructLensSession.attach(capture_path=cap_path)
            self.assertIsNotNone(replayed.graph)
            assert replayed.graph is not None
            self.assertEqual(replayed.graph.root.name, "Game_Player")
            self.assertIn("Game_Inventory", replayed.export("cpp"))


class TestMCPServer(unittest.TestCase):
    def test_full_mcp_protocol_and_workflow(self) -> None:
        fx = build_inmemory_fixture()
        sess = StructLensSession(fx.backend)
        sess.trace_accesses(fx.player_addr, size=0xA0, duration_s=2.0, max_depth=2)

        with tempfile.TemporaryDirectory() as td:
            cap_path = Path(td) / "session.structlens.json"
            sess.save_capture(cap_path)

            srv = StructLensMCPServer()

            # 1. Initialize
            init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init_resp is not None
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "structlens")

            # 2. List tools (expect 18 tools in v1.1)
            tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            assert tools_resp is not None
            tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
            self.assertEqual(len(tool_names), 18)
            self.assertIn("inspect_object", tool_names)
            self.assertIn("trace_accesses", tool_names)
            self.assertIn("analyze_vtable", tool_names)
            self.assertIn("annotate_field", tool_names)
            self.assertIn("diff_against_header", tool_names)
            self.assertIn("get_session_report", tool_names)
            self.assertIn("find_instances", tool_names)
            self.assertIn("reconstruct_consensus", tool_names)

            # 3. Attach replay capture via MCP tool
            att = srv.handle_request({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "attach_process", "arguments": {"capture_path": str(cap_path)}},
            })
            assert att is not None and not att["result"]["isError"]
            att_data = json.loads(att["result"]["content"][0]["text"])
            self.assertEqual(att_data["status"], "attached")
            self.assertEqual(att_data["root_reconstructed"], "Game_Player")

            # 4. Analyze vtable via MCP
            vt_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "analyze_vtable", "arguments": {"addr": hex(fx.player_addr)}},
            })
            assert vt_resp is not None and not vt_resp["result"]["isError"]
            vt_data = json.loads(vt_resp["result"]["content"][0]["text"])
            self.assertTrue(vt_data["found"])
            self.assertEqual(vt_data["rtti"]["class"], "Game::Player")
            self.assertEqual(vt_data["method_count"], 6)

            # 5. Annotate field via MCP + read live MCP resource
            ann_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "annotate_field", "arguments": {"offset": "0x18", "name": "hp_live"}},
            })
            assert ann_resp is not None and not ann_resp["result"]["isError"]

            res_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 6, "method": "resources/read",
                "params": {"uri": "structlens://session/header.hpp"},
            })
            assert res_resp is not None
            self.assertIn("float hp_live;", res_resp["result"]["contents"][0]["text"])

            # 5b. SDK patch-diff and session report via MCP
            pd_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "diff_against_header", "arguments": {"header_text": OUTDATED_PLAYER_HEADER}},
            })
            assert pd_resp is not None and not pd_resp["result"]["isError"]
            pd_data = json.loads(pd_resp["result"]["content"][0]["text"])
            self.assertGreaterEqual(pd_data["diff"]["summary"]["SHIFTED"], 6)
            self.assertIn("float health;", pd_data["updated_header"])

            rep_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": {"name": "get_session_report", "arguments": {}},
            })
            assert rep_resp is not None and not rep_resp["result"]["isError"]
            self.assertIn("Game_Player", rep_resp["result"]["content"][0]["text"])

            # 5c. Export HTML, Rust, and Binary Ninja via MCP
            for idx, (fmt, needle) in enumerate([
                ("rust", "core::mem::offset_of!(Game_Player"),
                ("binja", "StructureBuilder.create(packed=True)"),
                ("html", "Struct<span>Lens</span> Interactive Memory Map"),
            ], start=9):
                exp = srv.handle_request({
                    "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                    "params": {"name": "export_code", "arguments": {"format": fmt}},
                })
                assert exp is not None and not exp["result"]["isError"]
                self.assertIn(needle, exp["result"]["content"][0]["text"])

            # 6. Test stdio framing (newline-delimited JSON)
            in_buf = io.BytesIO(
                json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"}).encode("utf-8") + b"\n"
            )
            out_buf = io.BytesIO()
            srv.serve_stdio(stdin=in_buf, stdout=out_buf)
            line = out_buf.getvalue().decode("utf-8").strip()
            self.assertEqual(json.loads(line)["id"], 10)


@unittest.skipUnless(sys.platform == "win32", "Live Windows process tests require Windows.")
class TestLiveWindowsProcesses(unittest.TestCase):
    def _spawn_live_target(self, duration_s: int = 12):
        proc = subprocess.Popen(
            [sys.executable, "-m", "structlens.demo_target", str(duration_s)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdout is not None
        line = proc.stdout.readline().strip()
        if not line:
            err = proc.stderr.read() if proc.stderr else ""
            proc.kill()
            raise RuntimeError(f"Live target failed to start: {err}")
        return proc, json.loads(line)

    def test_win32_live_inspect_diff_and_page_guard_trace(self) -> None:
        proc, meta = self._spawn_live_target(12)
        try:
            pid = int(meta["pid"])
            player_addr = int(meta["player_addr"], 16)

            sess = StructLensSession.attach(pid=pid, backend="win32")
            try:
                # 1. Zero-pause live inspection
                graph = sess.inspect_object(player_addr, size=0xA0, max_depth=2)
                self.assertIn(player_addr, graph.structs)
                root = graph.structs[player_addr]
                self.assertEqual(root.name, "Game_Player")
                self.assertIsNotNone(root.rtti)
                self.assertEqual(len(graph.structs), 2)

                # 2. Live non-invasive snapshot diff (catches active mutations!)
                diff, _ = sess.diff_snapshots(player_addr, size=0xA0, duration_s=0.35, samples=6)
                self.assertIn(0x30, diff.correlated_vec3_offsets)
                self.assertGreater(diff.mutations[0x18].change_count, 0)

                # 3. Live Win32 PAGE_GUARD watchpoint trace on executing x86-64 machine code!
                graph2, stats = sess.trace_accesses(
                    addr=player_addr, size=0xA0, duration_s=0.4, mode="page_guard", max_depth=2
                )
                self.assertGreater(stats["events_captured"], 0)
                cpp = sess.export("cpp")
                self.assertIn("struct Game_Player {", cpp)
                self.assertIn("struct Game_Inventory {", cpp)
                self.assertIn("MsvcStdString", cpp)
                self.assertIn("StdVector<uint32_t>", cpp)

                # 4. Live Multi-Instance Heap Scan & Consensus Reconstruction!
                #    Player #0 has nullptr at +0x88; sibling Players #1 & #2 have "Vanguard"/"ApexGuild"!
                c_graph, c_res = sess.reconstruct_consensus(addr=player_addr, size=0xA0, max_depth=2)
                self.assertGreaterEqual(len(c_res.instance_addrs), 3)
                c_by_off = {f.offset: f for f in c_graph.structs[player_addr].fields}
                self.assertIn(0x88, c_by_off)
                self.assertEqual(c_by_off[0x88].field_type.kind, TypeKind.CSTRING_PTR)

                # 5. Live Terminal Watch Mode (3 rapid iterations catching real live mutations!)
                buf = io.StringIO()
                w_stats = watch_object(
                    sess, player_addr, size=0xA0, interval_s=0.05, iterations=4,
                    use_ansi=False, clear_screen=False, stream=buf,
                )
                self.assertEqual(w_stats["frames"], 4)
                self.assertGreater(len(w_stats["changed_fields"]), 0)
                self.assertIn("StructLens Watch", buf.getvalue())
            finally:
                sess.close()

            # Verify target process survived cleanly after debug detach!
            self.assertIsNone(proc.poll(), "Target process should remain alive after clean detach!")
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

    def test_frida_live_attach_and_trace(self) -> None:
        try:
            import frida  # noqa: F401
        except ImportError:
            self.skipTest("Frida not installed")

        proc, meta = self._spawn_live_target(12)
        try:
            pid = int(meta["pid"])
            player_addr = int(meta["player_addr"], 16)

            sess = StructLensSession.attach(pid=pid, backend="frida")
            try:
                # Test Frida hybrid mode (MemoryAccessMonitor + live vtable call counting)
                graph, stats = sess.trace_accesses(
                    addr=player_addr, size=0xA0, duration_s=0.45, mode="hybrid", max_depth=2
                )
                self.assertEqual(graph.structs[player_addr].name, "Game_Player")
                self.assertEqual(len(graph.structs), 2)
                self.assertGreater(stats["events_captured"], 0)
                # Confirm vtable method live_call_count was populated by Interceptor vtable hooks!
                total_vt_calls = sum(m.live_call_count for m in graph.structs[player_addr].vtables[0].methods)
                self.assertGreater(total_vt_calls, 0)

                # Test Frida CModule native ring-buffer mode
                _, stats_cm = sess.trace_accesses(
                    addr=player_addr, size=0xA0, duration_s=0.35, mode="cmodule_stalker", max_depth=2
                )
                self.assertGreater(stats_cm["events_captured"], 0)
            finally:
                sess.close()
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


class TestV1Features(unittest.TestCase):
    def test_bitflags_enum_synthesis(self) -> None:
        fx = build_inmemory_fixture()
        # Add an additional observed bitmask (0x10) on offset +0x24
        fx.backend.add_events([
            AccessEvent(
                timestamp_ns=999, thread_id=1, ip=fx.code_addrs["Player::CheckState"],
                module_offset="DemoGame.exe+0x1060", base_addr=fx.player_addr,
                effective_addr=fx.player_addr + 0x24, offset=0x24, size=4,
                kind=AccessKind.READ, mnemonic="test", op_str="dword ptr [rcx + 0x24], 0x10",
                compare_imm=0x10, inferred_kind=TypeKind.BITFLAGS,
            )
        ])
        sess = StructLensSession(fx.backend)
        sess.trace_accesses(fx.player_addr, size=0xA0, duration_s=1.0, max_depth=1)
        cpp = sess.export("cpp")
        self.assertIn("enum class Game_Player_Flags_0x0024 : uint32_t", cpp)
        self.assertIn("Bit2 = 0x4", cpp)
        self.assertIn("Bit4 = 0x10", cpp)

    def test_mi_thunk_and_one_hop_callee_dataflow(self) -> None:
        be = InMemoryBackend(Arch.X86_64)
        code_va = 0x140001000
        ro_va = 0x140002000
        code = bytearray(0x200)

        # +0x00: MI adjuster thunk: sub rcx, 0x10 (48 83 E9 10); jmp +0x19 (-> +0x20) (E9 17 00 00 00)
        # Wait: offset after 4+5=9 bytes is 0x09; target 0x20 => rel32 = 0x20 - 0x09 = 0x17
        thunk = bytes.fromhex("48 83 E9 10 E9 17 00 00 00")
        code[0x00 : len(thunk)] = thunk

        # +0x20: Target method: calls helper at +0x40 (E8 1B 00 00 00 -> 0x25 + 0x1B = 0x40), then ret (C3)
        impl = bytes.fromhex("E8 1B 00 00 00 C3")
        code[0x20 : 0x20 + len(impl)] = impl

        # +0x40: Helper function: movss xmm0, dword ptr [rcx + 0x54]; ret (F3 0F 10 41 54 C3)
        helper = bytes.fromhex("F3 0F 10 41 54 C3")
        code[0x40 : 0x40 + len(helper)] = helper

        ro = bytearray(0x100)
        struct.pack_into("<QQ", ro, 0x10, code_va + 0x00, code_va + 0x20)

        be.add_segment(code_va, code, readable=True, writable=False, executable=True)
        be.add_segment(ro_va, ro, readable=True, writable=False, executable=False)

        # Secondary vtable sits at field offset +0x10 inside complete object; thunk subtracts 0x10 -> complete object base 0x00!
        vt, events = VTableAnalyzer(be).analyze_vtable(
            ro_va + 0x10, object_base_addr=0x200000000, field_offset_in_object=0x10
        )
        self.assertIsNotNone(vt)
        assert vt is not None
        self.assertTrue(vt.methods[0].is_thunk)
        # Helper accessed [rcx + 0x54] where rcx was adjusted from +0x10 back to +0x00!
        self.assertTrue(any(e.offset == 0x54 and e.inferred_kind == TypeKind.FLOAT for e in events))

    def test_libcxx_string_shared_ptr_and_array_compaction(self) -> None:
        fx = build_inmemory_fixture()
        be = fx.backend
        extra_va = 0x210000000
        buf = bytearray(0x100)

        # +0x00: libc++ 24-byte SSO string "Archmage" (len=8 -> tag=16, bytes[1..8]="Archmage", NUL)
        buf[0x00] = 8 << 1
        buf[0x01:0x09] = b"Archmage"

        # +0x20: std::shared_ptr<Game_Inventory>: { ptr=inv_addr, cb=extra_va + 0xC0 }
        # Control block @ extra_va + 0xC0: { vtable=inv_vtable, uses=2, weaks=3 }
        struct.pack_into("<QQ", buf, 0x20, fx.inventory_addr, extra_va + 0xC0)
        struct.pack_into("<QII", buf, 0xC0, fx.inventory_vtable_addr, 2, 3)

        # +0x40: 4 contiguous floats (compacted into float arr_0x0040[4])
        struct.pack_into("<4f", buf, 0x40, 1.5, 2.5, 3.5, 4.5)

        be.add_segment(extra_va, buf, readable=True, writable=True, executable=False, region_type="HEAP")

        # Add live float accesses for the 4 array elements
        arr_events = [
            AccessEvent(
                timestamp_ns=i, thread_id=1, ip=0x140001020, module_offset="DemoGame.exe+0x1020",
                base_addr=extra_va, effective_addr=extra_va + 0x40 + i * 4,
                offset=0x40 + i * 4, size=4, kind=AccessKind.READ,
                mnemonic="movss", op_str="xmm0, dword ptr [rcx]", inferred_kind=TypeKind.FLOAT,
            )
            for i in range(4)
        ]
        sess = StructLensSession(be)
        sess.events_by_addr[extra_va] = arr_events
        graph = sess.inspect_object(extra_va, size=0x80, max_depth=2)
        s = graph.structs[extra_va]
        by_off = {f.offset: f for f in s.fields}

        self.assertEqual(by_off[0x00].field_type.kind, TypeKind.STD_STRING)
        self.assertEqual(by_off[0x00].field_type.c_type, "LibcxxStdString")
        self.assertEqual(by_off[0x20].field_type.kind, TypeKind.STD_SHARED_PTR)
        self.assertEqual(by_off[0x20].child_struct_name, "Game_Inventory")
        self.assertEqual(by_off[0x40].field_type.kind, TypeKind.ARRAY)
        self.assertEqual(by_off[0x40].field_type.element_count, 4)

        cpp = sess.export("cpp")
        self.assertIn("LibcxxStdString", cpp)
        self.assertIn("StdSharedPtr<Game_Inventory>", cpp)
        self.assertIn("float arr_0x0040[4];", cpp)

    def test_sdk_patch_diff_and_benchmark(self) -> None:
        parsed = parse_cpp_structs(OUTDATED_PLAYER_HEADER)
        self.assertIn("Player", parsed)
        metrics = run_benchmark(include_live=False)
        self.assertEqual(metrics.offset_recall, 1.0)
        self.assertEqual(metrics.type_accuracy, 1.0)
        self.assertEqual(metrics.rtti_accuracy, 1.0)
        self.assertEqual(metrics.vtable_slot_accuracy, 1.0)
        self.assertEqual(metrics.patch_diff_accuracy, 1.0)

    def test_multi_instance_consensus_recovers_nullable_fields_and_enums(self) -> None:
        fx = build_inmemory_fixture()
        sess = StructLensSession(fx.backend)

        # Single-instance inspection on Player #0 does NOT see +0x88 (it is nullptr on Player #0!)
        g_single = sess.inspect_object(fx.player_addr, size=0xA0, max_depth=1)
        single_off = {f.offset: f for f in g_single.structs[fx.player_addr].fields}
        self.assertEqual(single_off[0x88].field_type.kind, TypeKind.PADDING)

        # Multi-instance scan finds all 3 sibling Game::Player objects on the heap!
        found = sess.find_instances(class_name="Player")
        self.assertEqual(found["matched_vtables"], 1)
        self.assertEqual(found["results"][0]["instance_count"], 3)

        # Consensus fusion recovers the nullable const char* at +0x88 AND unique ID at +0x90!
        g_cons, cons = sess.reconstruct_consensus(addr=fx.player_addr, size=0xA0, max_depth=2)
        self.assertEqual(len(cons.instance_addrs), 3)
        cons_off = {f.offset: f for f in g_cons.structs[fx.player_addr].fields}
        self.assertEqual(cons_off[0x88].field_type.kind, TypeKind.CSTRING_PTR)
        self.assertEqual(cons_off[0x90].field_type.kind, TypeKind.UINT32)
        self.assertEqual(cons.field_summaries[0x20].profile, "discrete_enum")

    def test_v11_exporters_binja_rust_and_html(self) -> None:
        fx = build_inmemory_fixture()
        sess = StructLensSession(fx.backend)
        sess.trace_accesses(fx.player_addr, size=0xA0, duration_s=1.0, max_depth=2)

        binja_py = sess.export("binja")
        ast.parse(binja_py)  # Syntactically valid Python!
        self.assertIn("StructureBuilder.create(packed=True)", binja_py)
        self.assertIn("bv.define_user_type('Game_Player'", binja_py)

        rust_src = sess.export("rust")
        self.assertIn("#[repr(C, packed)]", rust_src)
        self.assertIn("pub struct Game_Player {", rust_src)
        self.assertIn("core::mem::size_of::<Game_Player>() == 0xA0", rust_src)
        self.assertIn("core::mem::offset_of!(Game_Player, vtable) == 0x0000", rust_src)

        html_doc = sess.export("html")
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("Game_Player", html_doc)
        self.assertIn("Game_Inventory", html_doc)
        self.assertIn("jumpStruct(", html_doc)
        self.assertIn("id=\"code-rust\"", html_doc)
        self.assertIn("id=\"code-binja\"", html_doc)


if __name__ == "__main__":
    unittest.main(verbosity=2)
