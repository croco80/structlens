"""Pure-Python Win32 read-only memory, symbol, and debug watchpoint backend."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import struct
import sys
import time
from typing import Optional

from structlens.analysis.instruction_semantics import InstructionSemanticsAnalyzer
from structlens.backends.base import ProcessBackend
from structlens.core.models import (
    AccessEvent,
    AccessKind,
    Arch,
    MemoryRegion,
    ModuleInfo,
    SectionInfo,
)

# Win32 constants
PROCESS_VM_READ = 0x0010
PROCESS_VM_OPERATION = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_SUSPEND_RESUME = 0x0002
THREAD_QUERY_INFORMATION = 0x0040

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

LIST_MODULES_ALL = 0x03
TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPTHREAD = 0x00000004

EXCEPTION_DEBUG_EVENT = 1
CREATE_THREAD_DEBUG_EVENT = 2
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_THREAD_DEBUG_EVENT = 4
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT = 6
UNLOAD_DLL_DEBUG_EVENT = 7
OUTPUT_DEBUG_STRING_EVENT = 8

EXCEPTION_GUARD_PAGE = 0x80000001
EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004

DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001

CONTEXT_AMD64 = 0x00100000
CONTEXT_CONTROL = CONTEXT_AMD64 | 0x00000001
CONTEXT_INTEGER = CONTEXT_AMD64 | 0x00000002
CONTEXT_SEGMENTS = CONTEXT_AMD64 | 0x00000004
CONTEXT_DEBUG_REGISTERS = CONTEXT_AMD64 | 0x00000010
CONTEXT_FULL_DR = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_DEBUG_REGISTERS

# x64 CONTEXT struct byte offsets (Windows SDK winnt.h)
CTX64_SIZE = 1232
CTX64_OFF_FLAGS = 0x30
CTX64_OFF_EFLAGS = 0x44
CTX64_OFF_DR0 = 0x48
CTX64_OFF_DR1 = 0x50
CTX64_OFF_DR2 = 0x58
CTX64_OFF_DR3 = 0x60
CTX64_OFF_DR6 = 0x68
CTX64_OFF_DR7 = 0x70
CTX64_GPRS: dict[str, int] = {
    "rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90,
    "rsp": 0x98, "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0,
    "r8": 0xB8, "r9": 0xC0, "r10": 0xC8, "r11": 0xD0,
    "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0,
    "rip": 0xF8,
}


class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wintypes.DWORD),
        ("__alignment1", wintypes.DWORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__alignment2", wintypes.DWORD),
    ]


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", wintypes.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
    ]


class EXCEPTION_RECORD64(ctypes.Structure):
    _fields_ = [
        ("ExceptionCode", wintypes.DWORD),
        ("ExceptionFlags", wintypes.DWORD),
        ("ExceptionRecord", ctypes.c_uint64),
        ("ExceptionAddress", ctypes.c_uint64),
        ("NumberParameters", wintypes.DWORD),
        ("__unusedAlignment", wintypes.DWORD),
        ("ExceptionInformation", ctypes.c_uint64 * 15),
    ]


class EXCEPTION_DEBUG_INFO64(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", EXCEPTION_RECORD64),
        ("dwFirstChance", wintypes.DWORD),
    ]


class DEBUG_EVENT_UNION(ctypes.Union):
    _fields_ = [
        ("Exception", EXCEPTION_DEBUG_INFO64),
        ("Raw", ctypes.c_ubyte * 176),
    ]


class DEBUG_EVENT64(ctypes.Structure):
    _fields_ = [
        ("dwDebugEventCode", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
        ("u", DEBUG_EVENT_UNION),
    ]


class SYMBOL_INFO(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", wintypes.ULONG),
        ("TypeIndex", wintypes.ULONG),
        ("Reserved", ctypes.c_uint64 * 2),
        ("Index", wintypes.ULONG),
        ("Size", wintypes.ULONG),
        ("ModBase", ctypes.c_uint64),
        ("Flags", wintypes.ULONG),
        ("Value", ctypes.c_uint64),
        ("Address", ctypes.c_uint64),
        ("Register", wintypes.ULONG),
        ("Scope", wintypes.ULONG),
        ("Tag", wintypes.ULONG),
        ("NameLen", wintypes.ULONG),
        ("MaxNameLen", wintypes.ULONG),
        ("Name", ctypes.c_char * 512),
    ]


def _protect_flags(protect: int) -> tuple[bool, bool, bool, str]:
    base = protect & 0xFF
    if base == PAGE_NOACCESS or base == 0:
        return False, False, False, "---"
    readable = base in (
        PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    )
    writable = base in (
        PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    )
    executable = base in (
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    )
    tag = ("r" if readable else "-") + ("w" if writable else "-") + ("x" if executable else "-")
    return readable, writable, executable, tag


def list_windows_processes(filter_name: Optional[str] = None) -> list[dict]:
    """Enumerate running Windows processes using CreateToolhelp32Snapshot."""
    if sys.platform != "win32":
        return []
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (0, -1, ctypes.c_void_p(-1).value):
        return []
    results: list[dict] = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        flt = filter_name.lower() if filter_name else None
        while ok:
            name = pe.szExeFile
            if not flt or flt in name.lower():
                results.append({
                    "pid": int(pe.th32ProcessID),
                    "name": name,
                    "threads": int(pe.cntThreads),
                    "parent_pid": int(pe.th32ParentProcessID),
                })
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    results.sort(key=lambda p: p["pid"])
    return results


def _aligned_context_buffer() -> tuple[ctypes.Array, int]:
    """Allocate a 16-byte-aligned x64 CONTEXT buffer."""
    raw = ctypes.create_string_buffer(CTX64_SIZE + 16)
    base_ptr = ctypes.addressof(raw)
    aligned_ptr = (base_ptr + 15) & ~15
    return raw, aligned_ptr


class Win32NativeBackend(ProcessBackend):
    """Native Windows backend using kernel32, psapi, dbghelp, and Win32 Debug API."""

    def __init__(self, pid: int, load_symbols: bool = True) -> None:
        if sys.platform != "win32":
            raise RuntimeError("Win32NativeBackend is only supported on Windows.")

        self._pid = int(pid)
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._psapi = ctypes.WinDLL("psapi", use_last_error=True)
        self._setup_prototypes()

        # Open with read + query first (works without SeDebugPrivilege on own processes)
        access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION
        handle = self._k32.OpenProcess(access, False, self._pid)
        if not handle:
            access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
            handle = self._k32.OpenProcess(access, False, self._pid)
        if not handle:
            err = ctypes.get_last_error()
            raise PermissionError(f"OpenProcess(pid={self._pid}) failed with Win32 error {err}")

        self._handle = handle
        self._arch = self._detect_arch()
        self._modules_cache: Optional[list[ModuleInfo]] = None
        self._regions_cache: Optional[list[MemoryRegion]] = None
        self._regions_cache_ts: float = 0.0
        self._exports_cache: dict[int, dict[int, str]] = {}
        self._dbghelp = None
        self._sym_initialized = False

        if load_symbols:
            self._init_dbghelp()

    def _setup_prototypes(self) -> None:
        k32 = self._k32
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE

        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        k32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        k32.ReadProcessMemory.restype = wintypes.BOOL

        k32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p,
            ctypes.POINTER(MEMORY_BASIC_INFORMATION64), ctypes.c_size_t,
        ]
        k32.VirtualQueryEx.restype = ctypes.c_size_t

        k32.VirtualProtectEx.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        k32.VirtualProtectEx.restype = wintypes.BOOL

        k32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        k32.IsWow64Process.restype = wintypes.BOOL

        k32.DebugActiveProcess.argtypes = [wintypes.DWORD]
        k32.DebugActiveProcess.restype = wintypes.BOOL

        k32.DebugActiveProcessStop.argtypes = [wintypes.DWORD]
        k32.DebugActiveProcessStop.restype = wintypes.BOOL

        k32.DebugSetProcessKillOnExit.argtypes = [wintypes.BOOL]
        k32.DebugSetProcessKillOnExit.restype = wintypes.BOOL

        k32.WaitForDebugEvent.argtypes = [ctypes.POINTER(DEBUG_EVENT64), wintypes.DWORD]
        k32.WaitForDebugEvent.restype = wintypes.BOOL

        k32.ContinueDebugEvent.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
        k32.ContinueDebugEvent.restype = wintypes.BOOL

        k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenThread.restype = wintypes.HANDLE

        k32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.GetThreadContext.restype = wintypes.BOOL

        k32.SetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.SetThreadContext.restype = wintypes.BOOL

        k32.SuspendThread.argtypes = [wintypes.HANDLE]
        k32.SuspendThread.restype = wintypes.DWORD

        k32.ResumeThread.argtypes = [wintypes.HANDLE]
        k32.ResumeThread.restype = wintypes.DWORD

        psapi = self._psapi
        psapi.EnumProcessModulesEx.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE),
            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
        ]
        psapi.EnumProcessModulesEx.restype = wintypes.BOOL

        psapi.GetModuleFileNameExW.argtypes = [
            wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD,
        ]
        psapi.GetModuleFileNameExW.restype = wintypes.DWORD

        psapi.GetModuleInformation.argtypes = [
            wintypes.HANDLE, wintypes.HMODULE, ctypes.POINTER(MODULEINFO), wintypes.DWORD,
        ]
        psapi.GetModuleInformation.restype = wintypes.BOOL

    def _detect_arch(self) -> Arch:
        wow64 = wintypes.BOOL(False)
        if self._k32.IsWow64Process(self._handle, ctypes.byref(wow64)) and wow64.value:
            return Arch.X86
        return Arch.X86_64

    def _init_dbghelp(self) -> None:
        try:
            dbg = ctypes.WinDLL("dbghelp", use_last_error=True)
            dbg.SymInitialize.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.BOOL]
            dbg.SymInitialize.restype = wintypes.BOOL
            dbg.SymCleanup.argtypes = [wintypes.HANDLE]
            dbg.SymCleanup.restype = wintypes.BOOL
            dbg.SymFromAddr.argtypes = [
                wintypes.HANDLE, ctypes.c_uint64,
                ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(SYMBOL_INFO),
            ]
            dbg.SymFromAddr.restype = wintypes.BOOL
            if dbg.SymInitialize(self._handle, None, True):
                self._dbghelp = dbg
                self._sym_initialized = True
        except Exception:
            self._dbghelp = None
            self._sym_initialized = False

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def arch(self) -> Arch:
        return self._arch

    def read_memory(self, addr: int, size: int) -> Optional[bytes]:
        if size <= 0 or addr <= 0:
            return None
        buf = ctypes.create_string_buffer(size)
        bytes_read = ctypes.c_size_t(0)
        ok = self._k32.ReadProcessMemory(
            self._handle,
            ctypes.c_void_p(addr),
            buf,
            size,
            ctypes.byref(bytes_read),
        )
        if not ok or bytes_read.value == 0:
            return None
        return buf.raw[: bytes_read.value]

    def list_modules(self) -> list[ModuleInfo]:
        if self._modules_cache is not None:
            return self._modules_cache

        modules: list[ModuleInfo] = []
        cap = 1024
        arr = (wintypes.HMODULE * cap)()
        needed = wintypes.DWORD(0)
        if not self._psapi.EnumProcessModulesEx(
            self._handle, arr, ctypes.sizeof(arr), ctypes.byref(needed), LIST_MODULES_ALL
        ):
            return modules

        count = min(cap, needed.value // ctypes.sizeof(wintypes.HMODULE))
        name_buf = ctypes.create_unicode_buffer(512)
        mod_info = MODULEINFO()

        for i in range(count):
            hmod = arr[i]
            if not hmod:
                continue
            path = ""
            if self._psapi.GetModuleFileNameExW(self._handle, hmod, name_buf, 512):
                path = name_buf.value
            name = os.path.basename(path) if path else f"module_{i}"
            base = int(hmod)
            img_size = 0
            if self._psapi.GetModuleInformation(self._handle, hmod, ctypes.byref(mod_info), ctypes.sizeof(mod_info)):
                base = int(mod_info.lpBaseOfDll or hmod)
                img_size = int(mod_info.SizeOfImage)
            sections = self._parse_remote_pe_sections(base)
            modules.append(ModuleInfo(name=name, path=path, base=base, size=img_size, sections=sections))

        self._modules_cache = modules
        return modules

    def _parse_remote_pe_sections(self, module_base: int) -> list[SectionInfo]:
        hdr = self.read_memory(module_base, 0x1000)
        if not hdr or len(hdr) < 0x100 or hdr[:2] != b"MZ":
            return []
        try:
            e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
            if e_lfanew + 24 > len(hdr) or hdr[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
                return []
            num_sections = struct.unpack_from("<H", hdr, e_lfanew + 6)[0]
            opt_size = struct.unpack_from("<H", hdr, e_lfanew + 20)[0]
            sec_off = e_lfanew + 24 + opt_size
            sections: list[SectionInfo] = []
            for i in range(min(num_sections, 64)):
                off = sec_off + i * 40
                if off + 40 > len(hdr):
                    break
                raw_name = hdr[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                vsize, rva = struct.unpack_from("<II", hdr, off + 8)
                chars = struct.unpack_from("<I", hdr, off + 36)[0]
                sections.append(
                    SectionInfo(
                        name=raw_name,
                        va=module_base + rva,
                        size=vsize,
                        readable=bool(chars & 0x40000000),
                        writable=bool(chars & 0x80000000),
                        executable=bool(chars & 0x20000000),
                    )
                )
            return sections
        except Exception:
            return []

    def list_regions(self) -> list[MemoryRegion]:
        now = time.monotonic()
        if self._regions_cache is not None and (now - self._regions_cache_ts) < 2.0:
            return self._regions_cache

        regions: list[MemoryRegion] = []
        mbi = MEMORY_BASIC_INFORMATION64()
        addr = 0
        max_addr = 0x7FFFFFFFFFFF if self._arch == Arch.X86_64 else 0x7FFFFFFF
        mods = self.list_modules()

        while addr < max_addr:
            res = self._k32.VirtualQueryEx(self._handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
            if res == 0:
                break
            r_size = int(mbi.RegionSize)
            if r_size == 0:
                break
            if mbi.State == MEM_COMMIT:
                readable, writable, executable, tag = _protect_flags(mbi.Protect)
                if mbi.Type == MEM_IMAGE:
                    rtype = "IMAGE"
                elif mbi.Type == MEM_MAPPED:
                    rtype = "MAPPED"
                elif mbi.Type == MEM_PRIVATE:
                    rtype = "HEAP"
                else:
                    rtype = "UNKNOWN"
                mod_name = None
                for m in mods:
                    if m.contains(mbi.BaseAddress):
                        mod_name = m.name
                        break
                regions.append(
                    MemoryRegion(
                        base=int(mbi.BaseAddress),
                        size=r_size,
                        readable=readable,
                        writable=writable,
                        executable=executable,
                        protect=tag,
                        region_type=rtype,
                        module_name=mod_name,
                    )
                )
            addr = int(mbi.BaseAddress) + r_size

        self._regions_cache = regions
        self._regions_cache_ts = now
        return regions

    def query_region(self, addr: int) -> Optional[MemoryRegion]:
        if addr < 0x10000:
            return None
        mbi = MEMORY_BASIC_INFORMATION64()
        res = self._k32.VirtualQueryEx(self._handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if res == 0 or mbi.State != MEM_COMMIT:
            return None
        readable, writable, executable, tag = _protect_flags(mbi.Protect)
        rtype = "IMAGE" if mbi.Type == MEM_IMAGE else ("MAPPED" if mbi.Type == MEM_MAPPED else "HEAP")
        mod = self.find_module(addr)
        return MemoryRegion(
            base=int(mbi.BaseAddress),
            size=int(mbi.RegionSize),
            readable=readable,
            writable=writable,
            executable=executable,
            protect=tag,
            region_type=rtype,
            module_name=mod.name if mod else None,
        )

    def resolve_symbol(self, addr: int) -> Optional[str]:
        if self._sym_initialized and self._dbghelp:
            sym = SYMBOL_INFO()
            sym.SizeOfStruct = 88  # sizeof(SYMBOL_INFO) excluding Name tail beyond 1 char
            sym.MaxNameLen = 511
            disp = ctypes.c_uint64(0)
            if self._dbghelp.SymFromAddr(self._handle, ctypes.c_uint64(addr), ctypes.byref(disp), ctypes.byref(sym)):
                name = sym.Name.decode("utf-8", errors="ignore")
                if disp.value == 0:
                    return name
                if disp.value < 0x1000:
                    return f"{name}+0x{disp.value:X}"
        # Fallback: parse remote PE Export Directory (resolves exported symbols even without PDBs!)
        mod = self.find_module(addr)
        if mod is not None:
            exports = self._get_remote_pe_exports(mod.base)
            if addr in exports:
                return f"{mod.name}!{exports[addr]}"
        return None

    def _get_remote_pe_exports(self, module_base: int) -> dict[int, str]:
        if module_base in self._exports_cache:
            return self._exports_cache[module_base]
        exports: dict[int, str] = {}
        self._exports_cache[module_base] = exports
        hdr = self.read_memory(module_base, 0x1000)
        if not hdr or len(hdr) < 0x100 or hdr[:2] != b"MZ":
            return exports
        try:
            e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
            if e_lfanew + 24 > len(hdr) or hdr[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
                return exports
            opt_off = e_lfanew + 24
            magic = struct.unpack_from("<H", hdr, opt_off)[0]
            # DataDirectory[0] (Export Table): PE32+ is opt_off + 112, PE32 is opt_off + 96
            dd_off = opt_off + (112 if magic == 0x20B else 96)
            if dd_off + 8 > len(hdr):
                return exports
            exp_rva, exp_size = struct.unpack_from("<II", hdr, dd_off)
            if exp_rva == 0 or exp_size == 0:
                return exports
            exp_dir = self.read_memory(module_base + exp_rva, 40)
            if not exp_dir or len(exp_dir) < 40:
                return exports
            num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", exp_dir, 20)
            if num_names == 0 or num_names > 32768 or num_funcs > 65536:
                return exports
            funcs_raw = self.read_memory(module_base + funcs_rva, num_funcs * 4)
            names_raw = self.read_memory(module_base + names_rva, num_names * 4)
            ords_raw = self.read_memory(module_base + ords_rva, num_names * 2)
            if not (funcs_raw and names_raw and ords_raw):
                return exports
            for i in range(min(num_names, len(names_raw) // 4, len(ords_raw) // 2)):
                ord_idx = struct.unpack_from("<H", ords_raw, i * 2)[0]
                if ord_idx >= num_funcs or ord_idx * 4 + 4 > len(funcs_raw):
                    continue
                fn_rva = struct.unpack_from("<I", funcs_raw, ord_idx * 4)[0]
                if exp_rva <= fn_rva < exp_rva + exp_size:
                    continue  # Skip forwarded export string
                name_rva = struct.unpack_from("<I", names_raw, i * 4)[0]
                sym_name = self.read_cstring(module_base + name_rva, max_len=160)
                if sym_name:
                    exports[module_base + fn_rva] = sym_name
        except Exception:
            pass
        return exports

    def capture_accesses(
        self,
        base_addr: int,
        size: int,
        duration_s: float = 3.0,
        mode: str = "auto",
        max_events: int = 50000,
    ) -> list[AccessEvent]:
        """Trace live memory accesses using Win32 Debug API (PAGE_GUARD or DR0-DR3 watchpoints).

        Safety guarantees:
          - Never kills target on detach (DebugSetProcessKillOnExit(False)).
          - Always restores original page protections & clears debug registers in `finally:`.
          - Refuses self-debugging (cannot attach Win32 debugger to own PID).
        """
        if self._pid == os.getpid():
            raise RuntimeError("Cannot attach Win32 debug loop to the current process PID.")
        if self._arch != Arch.X86_64:
            raise NotImplementedError("Win32 native watchpoint tracing currently supports x86-64 targets.")

        if mode == "hw_breakpoint":
            return self._capture_hw_breakpoints(base_addr, size, duration_s, max_events)
        return self._capture_page_guard(base_addr, size, duration_s, max_events)

    def _capture_page_guard(
        self,
        base_addr: int,
        size: int,
        duration_s: float,
        max_events: int,
    ) -> list[AccessEvent]:
        sem = InstructionSemanticsAnalyzer(self._arch)
        events: list[AccessEvent] = []
        page_base = base_addr & ~0xFFF
        page_end = (base_addr + size + 0xFFF) & ~0xFFF
        page_span = page_end - page_base

        # Record original protection before guarding
        mbi = MEMORY_BASIC_INFORMATION64()
        if not self._k32.VirtualQueryEx(self._handle, ctypes.c_void_p(page_base), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            return events
        orig_protect = mbi.Protect & ~PAGE_GUARD

        if not self._k32.DebugActiveProcess(self._pid):
            err = ctypes.get_last_error()
            raise PermissionError(f"DebugActiveProcess(pid={self._pid}) failed (Win32 error {err})")

        self._k32.DebugSetProcessKillOnExit(False)
        armed_threads: set[int] = set()

        def arm_guard() -> None:
            old = wintypes.DWORD(0)
            self._k32.VirtualProtectEx(
                self._handle, ctypes.c_void_p(page_base), page_span, orig_protect | PAGE_GUARD, ctypes.byref(old)
            )

        def disarm_guard() -> None:
            old = wintypes.DWORD(0)
            self._k32.VirtualProtectEx(
                self._handle, ctypes.c_void_p(page_base), page_span, orig_protect, ctypes.byref(old)
            )

        try:
            arm_guard()
            deadline = time.monotonic() + max(0.05, duration_s)
            dbg_ev = DEBUG_EVENT64()
            ctx_buf, ctx_ptr = _aligned_context_buffer()

            while time.monotonic() < deadline and len(events) < max_events:
                rem_ms = max(1, min(50, int((deadline - time.monotonic()) * 1000)))
                if not self._k32.WaitForDebugEvent(ctypes.byref(dbg_ev), rem_ms):
                    continue

                cont_status = DBG_CONTINUE
                ev_code = dbg_ev.dwDebugEventCode
                tid = dbg_ev.dwThreadId

                if ev_code == EXCEPTION_DEBUG_EVENT:
                    rec = dbg_ev.u.Exception.ExceptionRecord
                    code = rec.ExceptionCode
                    if code == EXCEPTION_GUARD_PAGE:
                        fault_addr = int(rec.ExceptionInformation[1])
                        rip = int(rec.ExceptionAddress)
                        is_write = int(rec.ExceptionInformation[0]) == 1

                        if base_addr <= fault_addr < base_addr + size:
                            code_bytes = self.read_memory(rip, 16) or b""
                            decoded = sem.analyze_bytes(code_bytes, rip)
                            raw_val = self.read_memory(fault_addr, decoded.access_size if decoded else 8) or b""
                            kind = decoded.access_kind if decoded else (AccessKind.WRITE if is_write else AccessKind.READ)
                            events.append(
                                AccessEvent(
                                    timestamp_ns=time.perf_counter_ns(),
                                    thread_id=tid,
                                    ip=rip,
                                    module_offset=self.format_module_offset(rip),
                                    base_addr=base_addr,
                                    effective_addr=fault_addr,
                                    offset=fault_addr - base_addr,
                                    size=decoded.access_size if decoded else 4,
                                    kind=kind,
                                    mnemonic=decoded.mnemonic if decoded else "unknown",
                                    op_str=decoded.op_str if decoded else "",
                                    insn_bytes=decoded.insn_bytes if decoded else code_bytes[:8],
                                    raw_value=raw_val,
                                    compare_imm=decoded.compare_imm if decoded else None,
                                    source="live_trace",
                                    inferred_kind=decoded.inferred_type if decoded else None,
                                    detail=decoded.detail if decoded else "",
                                )
                            )

                        # Set Trap Flag on this thread so we re-arm PAGE_GUARD right after 1 instruction
                        hthread = self._k32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, False, tid)
                        if hthread:
                            try:
                                ctypes.c_uint32.from_address(ctx_ptr + CTX64_OFF_FLAGS).value = CONTEXT_FULL_DR
                                if self._k32.GetThreadContext(hthread, ctypes.c_void_p(ctx_ptr)):
                                    eflags_ref = ctypes.c_uint32.from_address(ctx_ptr + CTX64_OFF_EFLAGS)
                                    eflags_ref.value |= 0x100
                                    self._k32.SetThreadContext(hthread, ctypes.c_void_p(ctx_ptr))
                                    armed_threads.add(tid)
                            finally:
                                self._k32.CloseHandle(hthread)

                    elif code == EXCEPTION_SINGLE_STEP and tid in armed_threads:
                        armed_threads.discard(tid)
                        arm_guard()
                    elif code == EXCEPTION_BREAKPOINT:
                        # Initial attach breakpoint from DebugActiveProcess
                        cont_status = DBG_CONTINUE
                    else:
                        cont_status = DBG_EXCEPTION_NOT_HANDLED

                elif ev_code == EXIT_PROCESS_DEBUG_EVENT:
                    self._k32.ContinueDebugEvent(dbg_ev.dwProcessId, tid, DBG_CONTINUE)
                    break

                self._k32.ContinueDebugEvent(dbg_ev.dwProcessId, tid, cont_status)

            # Drain any pending single-step on armed threads before detaching
            disarm_guard()
            drain_deadline = time.monotonic() + 0.15
            while armed_threads and time.monotonic() < drain_deadline:
                if not self._k32.WaitForDebugEvent(ctypes.byref(dbg_ev), 15):
                    continue
                tid = dbg_ev.dwThreadId
                armed_threads.discard(tid)
                self._k32.ContinueDebugEvent(dbg_ev.dwProcessId, tid, DBG_CONTINUE)
        finally:
            disarm_guard()
            # Clear TF on any thread still tracked
            ctx_buf, ctx_ptr = _aligned_context_buffer()
            for tid in list(armed_threads):
                hthread = self._k32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, False, tid)
                if hthread:
                    try:
                        ctypes.c_uint32.from_address(ctx_ptr + CTX64_OFF_FLAGS).value = CONTEXT_FULL_DR
                        if self._k32.GetThreadContext(hthread, ctypes.c_void_p(ctx_ptr)):
                            ef = ctypes.c_uint32.from_address(ctx_ptr + CTX64_OFF_EFLAGS)
                            ef.value &= ~0x100
                            self._k32.SetThreadContext(hthread, ctypes.c_void_p(ctx_ptr))
                    finally:
                        self._k32.CloseHandle(hthread)
            self._k32.DebugActiveProcessStop(self._pid)

        return events

    def _capture_hw_breakpoints(
        self,
        base_addr: int,
        size: int,
        duration_s: float,
        max_events: int,
    ) -> list[AccessEvent]:
        """Set x86-64 DR0..DR3 8-byte R/W hardware watchpoints across target threads."""
        sem = InstructionSemanticsAnalyzer(self._arch)
        events: list[AccessEvent] = []

        # Watch up to 4 x 8-byte slots covering [base_addr, base_addr + min(size, 32))
        watch_addrs = [base_addr + i * 8 for i in range(min(4, max(1, (size + 7) // 8)))]
        dr7_val = 0
        for idx in range(len(watch_addrs)):
            # Local enable bit (bit 2*idx), R/W condition = 0b11 (read/write), length = 0b10 (8 bytes on x64)
            dr7_val |= 1 << (idx * 2)
            dr7_val |= (0b1011 << (16 + idx * 4))

        if not self._k32.DebugActiveProcess(self._pid):
            err = ctypes.get_last_error()
            raise PermissionError(f"DebugActiveProcess(pid={self._pid}) failed (Win32 error {err})")
        self._k32.DebugSetProcessKillOnExit(False)

        tids = self._list_process_threads()
        ctx_buf, ctx_ptr = _aligned_context_buffer()

        def set_hw_regs(enable: bool) -> None:
            for tid in tids:
                hth = self._k32.OpenThread(
                    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, False, tid
                )
                if not hth:
                    continue
                try:
                    self._k32.SuspendThread(hth)
                    ctypes.c_uint32.from_address(ctx_ptr + CTX64_OFF_FLAGS).value = CONTEXT_DEBUG_REGISTERS
                    if self._k32.GetThreadContext(hth, ctypes.c_void_p(ctx_ptr)):
                        for idx in range(4):
                            dr_off = CTX64_OFF_DR0 + idx * 8
                            val = watch_addrs[idx] if (enable and idx < len(watch_addrs)) else 0
                            ctypes.c_uint64.from_address(ctx_ptr + dr_off).value = val
                        ctypes.c_uint64.from_address(ctx_ptr + CTX64_OFF_DR6).value = 0
                        ctypes.c_uint64.from_address(ctx_ptr + CTX64_OFF_DR7).value = dr7_val if enable else 0
                        self._k32.SetThreadContext(hth, ctypes.c_void_p(ctx_ptr))
                finally:
                    self._k32.ResumeThread(hth)
                    self._k32.CloseHandle(hth)

        try:
            set_hw_regs(True)
            deadline = time.monotonic() + max(0.05, duration_s)
            dbg_ev = DEBUG_EVENT64()
            while time.monotonic() < deadline and len(events) < max_events:
                rem_ms = max(1, min(50, int((deadline - time.monotonic()) * 1000)))
                if not self._k32.WaitForDebugEvent(ctypes.byref(dbg_ev), rem_ms):
                    continue
                cont_status = DBG_CONTINUE
                tid = dbg_ev.dwThreadId
                if dbg_ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT:
                    code = dbg_ev.u.Exception.ExceptionRecord.ExceptionCode
                    if code == EXCEPTION_SINGLE_STEP:
                        hth = self._k32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, False, tid)
                        if hth:
                            try:
                                ctypes.c_uint32.from_address(ctx_ptr + CTX64_OFF_FLAGS).value = CONTEXT_FULL_DR
                                if self._k32.GetThreadContext(hth, ctypes.c_void_p(ctx_ptr)):
                                    dr6 = ctypes.c_uint64.from_address(ctx_ptr + CTX64_OFF_DR6).value
                                    rip = ctypes.c_uint64.from_address(ctx_ptr + CTX64_GPRS["rip"]).value
                                    for idx in range(len(watch_addrs)):
                                        if dr6 & (1 << idx):
                                            hit_addr = watch_addrs[idx]
                                            # Hardware watchpoints trap AFTER the instruction; look back up to 15 bytes
                                            code_win = self.read_memory(max(0, rip - 15), 24) or b""
                                            decoded = self._find_preceding_mem_insn(sem, code_win, max(0, rip - 15), rip)
                                            events.append(
                                                AccessEvent(
                                                    timestamp_ns=time.perf_counter_ns(),
                                                    thread_id=tid,
                                                    ip=decoded.address if decoded else rip,
                                                    module_offset=self.format_module_offset(decoded.address if decoded else rip),
                                                    base_addr=base_addr,
                                                    effective_addr=hit_addr,
                                                    offset=hit_addr - base_addr,
                                                    size=decoded.access_size if decoded else 8,
                                                    kind=decoded.access_kind if decoded else AccessKind.READ,
                                                    mnemonic=decoded.mnemonic if decoded else "hw_bp",
                                                    op_str=decoded.op_str if decoded else "",
                                                    insn_bytes=decoded.insn_bytes if decoded else b"",
                                                    source="live_trace",
                                                    inferred_kind=decoded.inferred_type if decoded else None,
                                                    detail=decoded.detail if decoded else "DR0-3 hardware watchpoint",
                                                )
                                            )
                                    ctypes.c_uint64.from_address(ctx_ptr + CTX64_OFF_DR6).value = 0
                                    self._k32.SetThreadContext(hth, ctypes.c_void_p(ctx_ptr))
                            finally:
                                self._k32.CloseHandle(hth)
                    elif code != EXCEPTION_BREAKPOINT:
                        cont_status = DBG_EXCEPTION_NOT_HANDLED
                self._k32.ContinueDebugEvent(dbg_ev.dwProcessId, tid, cont_status)
        finally:
            set_hw_regs(False)
            self._k32.DebugActiveProcessStop(self._pid)

        return events

    @staticmethod
    def _find_preceding_mem_insn(sem: InstructionSemanticsAnalyzer, code_win: bytes, win_start: int, rip: int):
        """Find the instruction immediately ending at `rip` (hardware data watchpoints trap post-instruction)."""
        for start_off in range(len(code_win)):
            addr = win_start + start_off
            if addr >= rip:
                break
            insns = sem.disassemble(code_win[start_off:], addr)
            for insn in insns:
                if insn.address + insn.size == rip:
                    sa = sem.analyze_instruction(insn)
                    if sa is not None:
                        return sa
        return None

    def _list_process_threads(self) -> list[int]:
        snap = self._k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        if snap in (0, -1, ctypes.c_void_p(-1).value):
            return []
        tids: list[int] = []
        try:
            te = THREADENTRY32()
            te.dwSize = ctypes.sizeof(THREADENTRY32)
            ok = self._k32.Thread32First(snap, ctypes.byref(te))
            while ok:
                if te.th32OwnerProcessID == self._pid:
                    tids.append(int(te.th32ThreadID))
                ok = self._k32.Thread32Next(snap, ctypes.byref(te))
        finally:
            self._k32.CloseHandle(snap)
        return tids

    def close(self) -> None:
        if self._sym_initialized and self._dbghelp:
            try:
                self._dbghelp.SymCleanup(self._handle)
            except Exception:
                pass
            self._sym_initialized = False
        if self._handle:
            try:
                self._k32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None
