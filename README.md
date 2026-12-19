# StructLens v1.1 — Live Semantic Struct, RTTI & VTable Reconstructor (CLI + MCP)

> **See inside live C++ memory.** Fuse live memory access tracing (`PAGE_GUARD`, `DR0–DR3`, Frida `CModule`/vtable hooks) with static VTable `this`-pointer dataflow, MSVC/Itanium RTTI parsing, multi-instance consensus fusion, STL container detection, and SDK header patch-diffing to automatically generate compilable C/C++20 headers, Rust FFI bindings, Ghidra/IDA/Binary Ninja scripts, ReClass.NET projects, and interactive HTML memory maps — built for both humans and AI agents via **MCP**.

---

## Why StructLens?

Static reverse-engineering MCPs (Ghidra MCP, IDA MCP) excel at control flow and decompilation, while raw Frida/ReClass MCPs burn dozens of tool calls reading raw hex. **StructLens bridges the gap** by fusing **6 independent signals** into one conflict-free, `static_assert`-verified object graph in a single CLI command or MCP call:

```
Live Process (Win32 / Frida / Linux)  OR  Portable Capture (.structlens.json)
        │
        ├── 1. Live Access Tracing (Win32 PAGE_GUARD / DR0–DR3 / Frida CModule + VTable Hooks)
        ├── 2. VTable Static `this`-Dataflow (MI adjuster thunks + 1-hop callee tracking + ABI sigs)
        ├── 3. MSVC (x64/x86) & Itanium C++ ABI RTTI Parser + Built-in Demangler
        ├── 4. Memory Topology (MSVC/libstdc++/libc++ std::string, std::vector, std::shared_ptr, Mat4x4)
        ├── 5. Non-Invasive Snapshot Diffing (immutable / fluctuating / monotonic / toggle / Vec3)
        ├── 6. Multi-Instance Heap Consensus (nullable pointers, discrete enums, unique IDs)
        └── 7. Human / AI Annotations & SDK Patch-Diff Migration
        │
        ▼
  Evidence Fusion Engine + Recursive Cycle-Safe ObjectGraph
        │
        ├── Compilable C++20 / C11 Header (+ typed VTable structs, enum class bitflags, static_assert)
        ├── Rust FFI Bindings (#[repr(C, packed)] + core::mem::offset_of! asserts)
        ├── Interactive Visual HTML Memory Map & Pointer Graph Report
        ├── Ghidra / IDAPython / Binary Ninja / ReClass.NET Exporters
        └── 18-Tool Zero-Dependency MCP Server (Claude Desktop, Cursor, Antigravity, Windsurf)
```

---

## Real Output (Reconstructed Live Over 1.0s)

```cpp
// Auto-reconstructed by StructLens — Live Semantic Struct & VTable Reconstructor
// Root: Game_Player @ 0x23FBFE40000 (721 live accesses over 1.00s, 2 struct(s))
// RTTI (msvc_x64): Game::Player : Game::CombatActor, Game::Entity

enum class Game_Player_Flags_0x0024 : uint32_t {
    Bit2 = 0x4,
};

struct Game_Player_VTable {
    void (*Destructor)(Game_Player* this_ptr);               // 0x00 | dtor | touches [0x0]
    float (*Get_float_0x18)(Game_Player* this_ptr);          // 0x08 | getter(+0x18) | touches [0x18]
    float (*Get_float_0x1C)(Game_Player* this_ptr);          // 0x10 | getter(+0x1C) | touches [0x1c]
    float (*vfunc_3)(Game_Player* this_ptr, float arg1);     // 0x18 | touches [0x18, 0x1c]
    int32_t (*vfunc_4)(Game_Player* this_ptr);               // 0x20 | touches [0x20, 0x24, 0x40]
    uint64_t (*vfunc_5)(Game_Player* this_ptr, float arg1);  // 0x28 | touches [0x30, 0x34]
};

struct Game_Player {
    Game_Player_VTable* vtable;             // 0x0000 | 6 methods | conf=98%
    uint8_t pad_0x0008[0x10];               // 0x0008 (unobserved, 16 bytes)
    float flt_0x0018;                       // 0x0018 | R:97/W:48 via movss | val=67.5f | conf=99%
    float flt_0x001C;                       // 0x001C | R:48 via comiss, movss | val=100f | conf=99%
    uint32_t u32_0x0020;                    // 0x0020 | R:48 via cmp | val=1 | conf=93%
    uint32_t flags_0x0024;                  // 0x0024 | R:48 via test | masks=[0x4] | val=0x5 | conf=96%
    Game_Inventory* p_game_inventory_0x28;  // 0x0028 | -> sub-struct Game_Inventory | conf=97%
    Vec3 vec3_0x30;                         // 0x0030 | R:144/W:144 via movss | val=(23.75, 63.75, -18.75) | conf=98%
    uint8_t pad_0x003C[0x4];                // 0x003C (unobserved, 4 bytes)
    uint8_t u8_0x0040;                      // 0x0040 | R:48 via movzx | val=1 | conf=92%
    uint8_t pad_0x0041[0x7];                // 0x0041 (unobserved, 7 bytes)
    std::atomic<uint32_t> atomic_0x0048;    // 0x0048 | R:48/W:48 via lock xadd | val=56 | conf=96%
    uint8_t pad_0x004C[0x4];                // 0x004C (unobserved, 4 bytes)
    MsvcStdString str_0x50;                 // 0x0050 | val="Valeria" | conf=69%
    StdVector<uint32_t> vec_0x70;           // 0x0070 | val=[4 items] | conf=68%
    uint8_t pad_0x0088[0x18];               // 0x0088 (unobserved, 24 bytes)
};
static_assert(sizeof(Game_Player) == 0xA0, "Size mismatch for Game_Player");
static_assert(offsetof(Game_Player, vec3_0x30) == 0x0030, "Offset mismatch at Game_Player::vec3_0x30");
```

---

## Verified Benchmark (`structlens benchmark --live`)

| Metric | Score | Details |
|---|---|---|
| **Field Offset Recall** | **100.0%** | All ground-truth offsets recovered across root + child structs |
| **Semantic Type Accuracy** | **100.0%** | Exact primitive, SIMD/Vec3, atomic, bitflags, pointer & STL types |
| **RTTI Hierarchy Recovery** | **100.0%** | Class name + multi-level base-class hierarchy (`MSVC x64` & `Itanium`) |
| **VTable Slot & Dataflow** | **100.0%** | Virtual method count, destructor/getter, MI thunks & 1-hop callee dataflow |
| **SDK Patch-Diff Alignment** | **100.0%** | Shifted `+0x08` field migration accuracy against outdated SDK header |
| **Full Graph Reconstruction** | **~25 ms** | End-to-end multi-signal fusion (RTTI + VTable + topology + live trace) |
| **Live Win32 `PAGE_GUARD`** | **633+ ev/s** | Zero-dependency out-of-process Windows debug watchpoint capture |
| **Live Frida Hybrid** | **181+ ev/s** | In-process Frida `MemoryAccessMonitor` + live `Interceptor` vtable slot call counting |

---

## Quick Start

### Install
```bash
pip install -e .
# Optional cross-platform Frida backend (Windows, Linux, macOS, Android, iOS):
pip install -e ".[frida]"
```

### Try It Immediately (Zero Setup Required)
```bash
# Instant cross-platform demo:
python -m structlens demo

# Live Windows x64 process demo (Win32 PAGE_GUARD watchpoints):
python -m structlens demo --live --trace --backend win32

# Live Windows x64 process demo (Frida hybrid MemoryAccessMonitor + live vtable call hooks):
python -m structlens demo --live --trace --backend frida --mode hybrid

# Run accuracy & throughput benchmark:
python -m structlens benchmark --live
```

### CLI Commands
```bash
# List running processes
structlens ps --filter game

# Zero-pause reconstruction (RTTI + VTable dataflow + STL/pointer topology + recursive child structs)
structlens inspect --pid 1234 --addr 0x7FF6A120 --size 0x100 --depth 2

# Active live memory access trace -> C++20 header + portable offline capture
structlens trace --pid 1234 --addr 0x7FF6A120 --duration 5s --out entity.hpp --save-capture entity.structlens.json

# SDK Patch Differ: migrate an outdated SDK header across a binary update!
structlens patch-diff old_player.hpp --pid 1234 --addr 0x7FF6A120 --out updated_player.hpp --report migration.md

# Deep vtable + RTTI + per-slot `this`-dataflow report
structlens vtable --pid 1234 --addr 0x7FF6A120

# Non-invasive differential field profiler
structlens diff --pid 1234 --addr 0x7FF6A120 --duration 2s --samples 15

# Scan a module's .rdata/.rodata for RTTI-backed C++ classes
structlens rtti --pid 1234 --module Game.exe

# Export saved capture to Interactive HTML, Rust FFI, Binary Ninja, Ghidra, IDA, or ReClass.NET
structlens replay entity.structlens.json --format html --out report.html
structlens replay entity.structlens.json --format rust --out entity.rs
structlens replay entity.structlens.json --format binja --out apply_binja.py
structlens replay entity.structlens.json --format ghidra --out apply_ghidra.py
structlens replay entity.structlens.json --format ida --out apply_ida.py
structlens replay entity.structlens.json --format reclass --out entity.rcnet

# Multi-Instance Consensus: find all live heap instances of a class & fuse nullable fields/enums!
structlens instances --pid 1234 --class Player --consensus --format html --out player_consensus.html

# Live refreshing terminal field monitor (htop-style live memory watch)
structlens watch --pid 1234 --addr 0x7FF6A120 --interval 250ms
```

---

## MCP Server Setup (Claude Desktop, Cursor, Antigravity, Windsurf)

StructLens includes a **zero-dependency, spec-compliant MCP stdio server** (`structlens mcp`):

```json
{
  "mcpServers": {
    "structlens": {
      "command": "python",
      "args": ["-m", "structlens", "mcp"]
    }
  }
}
```

### Exposed MCP Tools (18)
| Tool | Purpose |
|---|---|
| `list_processes` | Discover running processes by name filter |
| `attach_process` | Attach read-only (`auto`, `win32`, `frida`, `linux`) or open `.structlens.json` replay |
| `detach_process` | Cleanly release handles & instrumentation |
| `list_modules` | Inspect loaded executables/DLLs/SOs and PE sections |
| `inspect_object` | Instant zero-pause reconstruction (RTTI + VTable dataflow + STL/topology + child graph) |
| `trace_accesses` | Live `page_guard` / `hw_breakpoint` / `hybrid` / `cmodule_stalker` / `vtable_hooks` tracing |
| `analyze_vtable` | Deep RTTI hierarchy, virtual method signatures, MI thunks, disassembly & `this+offset` map |
| `diff_snapshots` | Non-invasive mutability & correlated `Vec3` profiler |
| `follow_pointer_chain` | Safe multi-level pointer dereferencing + auto-inspection |
| `scan_rtti_objects` | Discover C++ classes across `.rdata` / `.rodata` |
| `find_instances` | Scan readable heap regions for all live instances sharing a vtable or RTTI class name |
| `reconstruct_consensus` | Multi-Instance Consensus fusion across sibling heap objects (recovers nullable ptrs & enums) |
| `annotate_field` | Assign semantic names, C types, or comments (immediately updates all exports) |
| `rename_struct` | Rename structs across the entire pointer graph |
| `diff_against_header` | **SDK Patch Differ** — detect shifted offsets against an older header & auto-migrate names |
| `get_session_report` | Full Markdown session summary of all structs, RTTI, vtables, bitflags & confidence |
| `export_code` | Export `cpp`, `c`, `rust`, `ghidra`, `ida`, `binja`, `reclass`, `html`, `whybranch`, or `json` |
| `save_capture` | Dump portable `.structlens.json` capture bundles for offline/CI replay |

### Exposed MCP Resources (3) & Prompts (2)
- **Resources:** `structlens://session/header.hpp`, `structlens://session/graph.json`, `structlens://session/summary.md`
- **Prompts:** `reconstruct_cpp_class`, `bridge_to_ghidra`

---

## Ecosystem Integration (StructLens · WhyBranch · PatchBox)

StructLens connects natively with companion CLI + MCP tools:
- **[WhyBranch](https://github.com/croco80/whybranch)** (*Differential Execution Tracer*): Export directly with `structlens replay entity.structlens.json --format whybranch --out symbols.json` (or pass `--format json` / `.hpp` / `.structlens.json`) so WhyBranch automatically annotates diverging memory operands (`[rcx+0x24] /* Game_Player.flags_0x0024 */`) and VTable calls.
- **[PatchBox](https://github.com/croco80/patchbox)** (*Deterministic Native Hook & Binary Patch Sandbox*): Feed StructLens JSON into `patchbox_define_struct` or `[structs] structlens_json = "graph.json"` in `patchbox.toml` for typed semantic field assertions across CoW hook runs.

---

## Scope & Safety Design

StructLens is built strictly as a **read-only debugging, reverse engineering, SDK maintenance, and program comprehension tool**:
- Never patches target instructions, injects exploit payloads, or bypasses OS security boundaries or anti-cheat/DRM protections.
- Uses standard OS debug/instrumentation interfaces (`OpenProcess`/`ReadProcessMemory`/`DebugActiveProcess` with `DebugSetProcessKillOnExit(False)`, `/proc/<pid>/mem`, or Frida) subject to normal OS permissions.
- Always restores page guard bits and debug registers cleanly on detach.

## License

MIT — see [LICENSE](LICENSE).
