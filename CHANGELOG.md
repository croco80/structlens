# Changelog

All notable changes to **StructLens** are documented in this file.

## [1.1.0] - 2026-12-19

### Added
- **Multi-Instance Heap Scanner & Consensus Reconstruction (`structlens instances --consensus`, MCP `find_instances` & `reconstruct_consensus`)**: Scans readable heap regions for all live instances sharing a vtable pointer (or RTTI class name) and fuses topology + cross-instance distributions—recovering nullable pointers that were `nullptr` on a single instance, identifying discrete enum value sets, unique per-instance IDs, shared constants, and true zero padding.
- **Interactive Visual HTML Memory Inspector (`--format html`, MCP `export_code(format="html")`)**: Self-contained zero-dependency dark-mode HTML report with proportional color-coded byte strips, clickable pointer-graph links, field search, R/W heatmaps, expandable vtable disassembly cards, and tabbed copy-to-clipboard code panes (C++20, Rust, Ghidra, IDA, Binary Ninja, ReClass, JSON).
- **Binary Ninja Exporter (`--format binja`)**: Generates ready-to-run Binary Ninja Python scripts using `StructureBuilder.create(packed=True)` and `bv.define_user_type`.
- **Rust FFI Exporter (`--format rust`)**: Generates `#[repr(C, packed)]` Rust FFI structs, typed `*_VTable` function pointer tables, bitflag constant modules, and compile-time `core::mem::offset_of!` & `size_of` assertions.
- **Live Terminal Watch Mode (`structlens watch`)**: `htop`/ReClass-style live refreshing terminal table that highlights mutating typed fields in real time.
- **18-Tool MCP Server**: Added `find_instances` and `reconstruct_consensus` plus `html`, `rust`, and `binja` export formats.

## [1.0.0] - 2026-12-19

### Added
- **SDK Header Patch Differ (`structlens patch-diff` + MCP `diff_against_header`)**: Parses existing C/C++ `.h`/`.hpp` headers and uses order-preserving dynamic programming alignment to automatically detect shifted offsets, type changes, additions, and removals after binary updates—migrating field names into an updated, `static_assert`-verified C++20 header.
- **Automatic Bitflags `enum class` Synthesis**: Collects observed bitmasks from `test`/`and`/`or`/`bt` instructions across both live traces and vtable static dataflow and automatically emits typed C++ `enum class <Struct>_Flags_0xXXXX` declarations.
- **Multiple-Inheritance `this`-Adjuster Thunks & 1-Hop Callee Dataflow**: Follows MSVC/Itanium `add/sub rcx, disp; jmp impl` thunks and 1-hop direct helper `call` targets when `this` is preserved.
- **Expanded STL & Array Detection**: Added Clang `libc++` 24-byte `std::string` (SSO + heap), `std::shared_ptr<T>` (control-block & refcount verification), and contiguous homogeneous array compaction (`T arr[N]`).
- **Frida Hybrid & `CModule` Native Ring-Buffer Tracing**: Added `hybrid` (`MemoryAccessMonitor` + vtable slot call counting), `vtable_hooks`, and `cmodule_stalker` (native TinyCC ring buffer) modes in `FridaBackend`.
- **PE Export & ELF64 Symbol Resolvers**: Added pure-Python remote PE Export Directory parsing in `Win32NativeBackend` and ELF64 `.symtab`/`.dynsym` parsing in `LinuxProcBackend` so symbols resolve even without PDB or DWARF files.
- **Ground-Truth Accuracy Benchmark (`structlens benchmark`)**: Reports offset recall, semantic type accuracy, RTTI hierarchy accuracy, vtable accuracy, SDK patch-diff accuracy, and live capture throughput.
- **16-Tool Zero-Dependency MCP Server**: Full JSON-RPC 2.0 stdio transport supporting both newline-delimited MCP framing and `Content-Length` framing, with 16 tools, 3 live resources, and 2 workflow prompts.
- **4 Exporters**: Compilable C++20 / C11 headers (`static_assert`), Ghidra Python DTM script, IDAPython `idc.parse_decls` script, and ReClass.NET `.rcnet` XML.
- **GitHub Actions CI**: Matrix workflow across Ubuntu & Windows, Python 3.10–3.13.
