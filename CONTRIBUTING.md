# Contributing to StructLens

Thanks for helping make dynamic reverse engineering faster and cleaner for both humans and AI agents!

## Scope & Ethics Policy

StructLens is strictly a **read-only debugging, reverse engineering, SDK maintenance, and program comprehension tool**:
- Pull requests MUST NOT add target memory patching, shellcode injection, anti-cheat/anti-debug/DRM bypasses, or kernel drivers.
- All tracing backends must use standard OS debug/instrumentation interfaces and cleanly restore page protections and debug registers on detach.

## Development Setup

```bash
git clone https://github.com/croco80/structlens.git
cd structlens
pip install -e ".[all]"
python -m unittest discover -s tests -t . -v
python -m structlens benchmark
```

## High-Impact Areas for Contributions
- macOS Mach VM (`task_for_pid` / `mach_vm_read`) native backend
- DWARF `.debug_info` symbol/type cross-checking on Linux/macOS
- Additional STL container detectors (`std::unordered_map`, `std::deque`, Unreal `TArray`/`FString`)
- Binary Ninja & Radare2/Rizin exporters
