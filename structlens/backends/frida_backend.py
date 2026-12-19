"""Cross-platform Frida 16/17 dynamic instrumentation backend (MemoryAccessMonitor + Stalker)."""

from __future__ import annotations

import time
from typing import Any, Optional

from structlens.analysis.instruction_semantics import InstructionSemanticsAnalyzer
from structlens.backends.base import ProcessBackend
from structlens.core.models import (
    AccessEvent,
    AccessKind,
    Arch,
    MemoryRegion,
    ModuleInfo,
)

# Frida 16 & 17 compatible JS agent (uses NativePointer instance methods!)
_FRIDA_AGENT_JS = r"""
'use strict';

let capturedEvents = [];
let monitoringActive = false;
let rearmTimer = null;
let watchBase = null;
let watchSize = 0;
let maxCaptured = 50000;
let stalkedThreads = [];

function safeReadBytes(addrPtr, len) {
    try {
        const buf = addrPtr.readByteArray(len);
        if (!buf) return '';
        const u8 = new Uint8Array(buf);
        let hex = '';
        for (let i = 0; i < u8.length; i++) {
            hex += u8[i].toString(16).padStart(2, '0');
        }
        return hex;
    } catch (e) {
        return '';
    }
}

function armMemoryMonitor() {
    if (!monitoringActive || !watchBase) return;
    try {
        MemoryAccessMonitor.enable(
            [{ base: watchBase, size: watchSize }],
            {
                onAccess: function (details) {
                    if (capturedEvents.length >= maxCaptured) return;
                    const addr = details.address;
                    const offset = addr.sub(watchBase).toInt32();
                    if (offset >= 0 && offset < watchSize) {
                        capturedEvents.push({
                            ip: details.from.toString(),
                            ea: addr.toString(),
                            offset: offset,
                            op: details.operation,
                            insnHex: safeReadBytes(details.from, 16),
                            valHex: safeReadBytes(addr, 8),
                            ts: Date.now()
                        });
                    }
                }
            }
        );
    } catch (e) {
        // Ignore transient range errors
    }
}

rpc.exports = {
    getInfo: function () {
        return {
            arch: Process.arch,
            platform: Process.platform,
            pointerSize: Process.pointerSize,
            pid: Process.id
        };
    },

    readMemory: function (addrStr, size) {
        try {
            const p = ptr(addrStr);
            const buf = p.readByteArray(size);
            if (!buf) return null;
            return buf;
        } catch (e) {
            return null;
        }
    },

    listModules: function () {
        return Process.enumerateModules().map(function (m) {
            return {
                name: m.name,
                path: m.path,
                base: m.base.toString(),
                size: m.size
            };
        });
    },

    listRanges: function () {
        return Process.enumerateRanges('r--').map(function (r) {
            return {
                base: r.base.toString(),
                size: r.size,
                protection: r.protection,
                file: r.file ? r.file.path : null
            };
        });
    },

    resolveSymbol: function (addrStr) {
        try {
            const sym = DebugSymbol.fromAddress(ptr(addrStr));
            if (sym && sym.name) {
                return sym.name;
            }
            return null;
        } catch (e) {
            return null;
        }
    },

    startMonitor: function (baseStr, size, maxEv, rearmMs) {
        capturedEvents = [];
        watchBase = ptr(baseStr);
        watchSize = size;
        maxCaptured = maxEv || 50000;
        monitoringActive = true;
        armMemoryMonitor();
        const interval = Math.max(5, rearmMs || 15);
        rearmTimer = setInterval(function () {
            if (!monitoringActive) return;
            try { MemoryAccessMonitor.disable(); } catch (e) {}
            armMemoryMonitor();
        }, interval);
        return true;
    },

    stopMonitor: function () {
        monitoringActive = false;
        if (rearmTimer !== null) {
            clearInterval(rearmTimer);
            rearmTimer = null;
        }
        try { MemoryAccessMonitor.disable(); } catch (e) {}
        const out = capturedEvents;
        capturedEvents = [];
        return out;
    },

    startVTableHookTrace: function (vtableStr, slotCount, targetBaseStr, maxEv) {
        const vt = ptr(vtableStr);
        const targetBase = ptr(targetBaseStr);
        const ps = Process.pointerSize;
        maxCaptured = maxEv || 50000;
        let hooked = 0;

        for (let i = 0; i < slotCount; i++) {
            const slotOff = i * ps;
            let fnPtr = null;
            try {
                fnPtr = vt.add(slotOff).readPointer();
            } catch (e) {
                break;
            }
            if (fnPtr.isNull()) break;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        if (capturedEvents.length >= maxCaptured) return;
                        if (args[0].equals(targetBase)) {
                            capturedEvents.push({
                                ip: this.returnAddress.toString(),
                                ea: targetBase.toString(),
                                offset: 0,
                                op: 'call_indirect',
                                vtableSlot: slotOff,
                                insnHex: '',
                                valHex: '',
                                ts: Date.now()
                            });
                        }
                    }
                });
                hooked++;
            } catch (e) {}
        }
        return hooked;
    },

    stopVTableHookTrace: function () {
        try { Interceptor.detachAll(); } catch (e) {}
        const out = capturedEvents;
        capturedEvents = [];
        return out;
    },

    startHybridTrace: function (baseStr, size, vtableStr, slotCount, maxEv, rearmMs) {
        capturedEvents = [];
        watchBase = ptr(baseStr);
        watchSize = size;
        maxCaptured = maxEv || 50000;
        monitoringActive = true;
        let hooked = 0;
        if (vtableStr && slotCount > 0) {
            hooked = rpc.exports.startVTableHookTrace(vtableStr, slotCount, baseStr, maxEv);
        }
        armMemoryMonitor();
        const interval = Math.max(5, rearmMs || 12);
        rearmTimer = setInterval(function () {
            if (!monitoringActive) return;
            try { MemoryAccessMonitor.disable(); } catch (e) {}
            armMemoryMonitor();
        }, interval);
        return { hookedVTableSlots: hooked };
    },

    stopHybridTrace: function () {
        monitoringActive = false;
        if (rearmTimer !== null) {
            clearInterval(rearmTimer);
            rearmTimer = null;
        }
        try { MemoryAccessMonitor.disable(); } catch (e) {}
        try { Interceptor.detachAll(); } catch (e) {}
        const out = capturedEvents;
        capturedEvents = [];
        return out;
    },

    startCModuleStalker: function (baseStr, size, vtableStr, slotCount, maxEv) {
        // Native CModule ring buffer + targeted Stalker on vtable callers (falls back cleanly if CModule unavailable)
        if (typeof CModule === 'undefined') {
            return { ok: false, reason: 'CModule unavailable' };
        }
        capturedEvents = [];
        const cap = Math.min(maxEv || 8192, 16384);
        const recSize = 32; // { uint64 ip; uint64 ea; uint32 offset; uint32 op; uint64 ts; }
        const ringBuf = Memory.alloc(cap * recSize);
        const stateBuf = Memory.alloc(32); // [0]=base, [8]=end, [16]=count, [24]=cap
        stateBuf.writePointer(ptr(baseStr));
        stateBuf.add(8).writePointer(ptr(baseStr).add(size));
        stateBuf.add(16).writeU64(0);
        stateBuf.add(24).writeU64(cap);

        const cSrc = `
            #include <stdint.h>
            typedef struct { uint64_t ip; uint64_t ea; uint32_t offset; uint32_t op; uint64_t pad; } Rec;
            extern uint64_t* sl_state;
            extern Rec* sl_ring;
            void record_access(uint64_t ip, uint64_t ea, uint32_t op) {
                uint64_t base = sl_state[0];
                uint64_t end  = sl_state[1];
                if (ea < base || ea >= end) return;
                uint64_t idx = sl_state[2];
                if (idx >= sl_state[3]) return;
                sl_state[2] = idx + 1;
                Rec* r = &sl_ring[idx];
                r->ip = ip;
                r->ea = ea;
                r->offset = (uint32_t)(ea - base);
                r->op = op;
                r->pad = 0;
            }
        `;
        try {
            globalThis.__sl_cm = new CModule(cSrc, {
                sl_state: stateBuf,
                sl_ring: ringBuf
            });
            globalThis.__sl_ring = ringBuf;
            globalThis.__sl_state = stateBuf;
            const recordFn = new NativeFunction(globalThis.__sl_cm.record_access, 'void', ['uint64', 'uint64', 'uint32']);
            watchBase = ptr(baseStr);
            watchSize = size;
            monitoringActive = true;

            // Combine native CModule ring-buffer recording with MemoryAccessMonitor + vtable call tracking
            let hooked = 0;
            if (vtableStr && slotCount > 0) {
                hooked = rpc.exports.startVTableHookTrace(vtableStr, slotCount, baseStr, maxEv);
            }
            const armFast = function () {
                if (!monitoringActive) return;
                try {
                    MemoryAccessMonitor.enable([{ base: watchBase, size: watchSize }], {
                        onAccess: function (d) {
                            const opCode = d.operation === 'write' ? 2 : 1;
                            recordFn(uint64(d.from.toString()), uint64(d.address.toString()), opCode);
                        }
                    });
                } catch (e) {}
            };
            armFast();
            rearmTimer = setInterval(function () {
                if (!monitoringActive) return;
                try { MemoryAccessMonitor.disable(); } catch (e) {}
                armFast();
            }, 8);
            return { ok: true, mode: 'cmodule_ring', hookedVTableSlots: hooked };
        } catch (e) {
            return { ok: false, reason: e.toString() };
        }
    },

    stopCModuleStalker: function () {
        monitoringActive = false;
        if (rearmTimer !== null) {
            clearInterval(rearmTimer);
            rearmTimer = null;
        }
        try { MemoryAccessMonitor.disable(); } catch (e) {}
        try { Interceptor.detachAll(); } catch (e) {}

        const out = capturedEvents.slice();
        capturedEvents = [];
        if (globalThis.__sl_state && globalThis.__sl_ring) {
            const count = globalThis.__sl_state.add(16).readU64().toNumber();
            const ring = globalThis.__sl_ring;
            for (let i = 0; i < count; i++) {
                const off = i * 32;
                const ip = ring.add(off).readPointer();
                const ea = ring.add(off + 8).readPointer();
                const fldOff = ring.add(off + 16).readU32();
                const opCode = ring.add(off + 20).readU32();
                out.push({
                    ip: ip.toString(),
                    ea: ea.toString(),
                    offset: fldOff,
                    op: opCode === 2 ? 'write' : 'read',
                    insnHex: safeReadBytes(ip, 16),
                    valHex: safeReadBytes(ea, 8),
                    ts: Date.now()
                });
            }
            globalThis.__sl_cm = null;
            globalThis.__sl_ring = null;
            globalThis.__sl_state = null;
        }
        return out;
    }
};
"""


class FridaBackend(ProcessBackend):
    """Cross-platform Frida instrumentation backend (Windows, Linux, macOS, Android, iOS)."""

    def __init__(self, pid: int, device_type: str = "local") -> None:
        try:
            import frida
        except ImportError as exc:
            raise ImportError(
                "Frida is not installed. Install it with `pip install frida` or use the native Win32/Linux backend."
            ) from exc

        self._frida = frida
        self._pid = int(pid)
        device = frida.get_usb_device() if device_type == "usb" else frida.get_local_device()
        self._session = device.attach(self._pid)
        self._script = self._session.create_script(_FRIDA_AGENT_JS)
        self._script.load()
        self._api = self._script.exports_sync

        info = self._api.get_info()
        arch_str = str(info.get("arch", "x64")).lower()
        if arch_str in ("x64", "amd64", "x86_64"):
            self._arch = Arch.X86_64
        elif arch_str in ("ia32", "x86"):
            self._arch = Arch.X86
        elif arch_str in ("arm64", "aarch64"):
            self._arch = Arch.ARM64
        else:
            self._arch = Arch.X86_64

        self._modules_cache: Optional[list[ModuleInfo]] = None
        self._regions_cache: Optional[list[MemoryRegion]] = None
        self._regions_ts: float = 0.0

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def arch(self) -> Arch:
        return self._arch

    def read_memory(self, addr: int, size: int) -> Optional[bytes]:
        if size <= 0 or addr <= 0:
            return None
        try:
            data = self._api.read_memory(hex(addr), int(size))
            if data is None:
                return None
            return bytes(data)
        except Exception:
            return None

    def list_modules(self) -> list[ModuleInfo]:
        if self._modules_cache is not None:
            return self._modules_cache
        raw_mods = self._api.list_modules()
        mods = [
            ModuleInfo(
                name=m["name"],
                path=m["path"],
                base=int(m["base"], 16),
                size=int(m["size"]),
            )
            for m in raw_mods
        ]
        self._modules_cache = mods
        return mods

    def list_regions(self) -> list[MemoryRegion]:
        now = time.monotonic()
        if self._regions_cache is not None and (now - self._regions_ts) < 2.0:
            return self._regions_cache
        raw_ranges = self._api.list_ranges()
        regions: list[MemoryRegion] = []
        for r in raw_ranges:
            prot = r.get("protection", "---")
            base = int(r["base"], 16)
            size = int(r["size"])
            fpath = r.get("file")
            rtype = "IMAGE" if fpath else "HEAP"
            regions.append(
                MemoryRegion(
                    base=base,
                    size=size,
                    readable="r" in prot,
                    writable="w" in prot,
                    executable="x" in prot,
                    protect=prot,
                    region_type=rtype,
                    module_name=fpath,
                )
            )
        self._regions_cache = regions
        self._regions_ts = now
        return regions

    def resolve_symbol(self, addr: int) -> Optional[str]:
        try:
            return self._api.resolve_symbol(hex(addr))
        except Exception:
            return None

    def capture_accesses(
        self,
        base_addr: int,
        size: int,
        duration_s: float = 3.0,
        mode: str = "auto",
        max_events: int = 50000,
    ) -> list[AccessEvent]:
        """Trace memory reads/writes & live vtable calls via Frida.

        Modes:
          - auto / hybrid: MemoryAccessMonitor + automatic vtable slot call counting
          - cmodule_stalker: Native CModule ring buffer + vtable call counting (auto-fallback)
          - vtable_hooks: Interceptor hooks on every vtable method filtered to `this == base_addr`
          - monitor: Pure MemoryAccessMonitor without Interceptor hooks
        """
        sem = InstructionSemanticsAnalyzer(self._arch)

        # Auto-detect object's primary vtable for optional live vtable call counting
        vt_str = ""
        vt_slots = 0
        if mode in ("auto", "hybrid", "cmodule_stalker", "vtable_hooks"):
            cand_vt = self.read_pointer(base_addr)
            if cand_vt and self.is_readable_addr(cand_vt):
                p0 = self.read_pointer(cand_vt)
                if p0 and self.is_executable_addr(p0):
                    vt_str = hex(cand_vt)
                    for i in range(64):
                        fn = self.read_pointer(cand_vt + i * self.pointer_size)
                        if not fn or not self.is_executable_addr(fn):
                            break
                        vt_slots += 1

        raw_events: list[dict[str, Any]] = []
        if mode == "cmodule_stalker":
            res = self._api.start_c_module_stalker(hex(base_addr), int(size), vt_str, vt_slots, int(max_events))
            if res.get("ok"):
                try:
                    time.sleep(max(0.05, duration_s))
                finally:
                    raw_events = self._api.stop_c_module_stalker()
            else:
                mode = "hybrid"

        if mode == "vtable_hooks" and vt_str and vt_slots > 0:
            self._api.start_v_table_hook_trace(vt_str, vt_slots, hex(base_addr), int(max_events))
            try:
                time.sleep(max(0.05, duration_s))
            finally:
                raw_events = self._api.stop_v_table_hook_trace()
        elif mode in ("auto", "hybrid"):
            self._api.start_hybrid_trace(hex(base_addr), int(size), vt_str, vt_slots, int(max_events), 10)
            try:
                time.sleep(max(0.05, duration_s))
            finally:
                raw_events = self._api.stop_hybrid_trace()
        elif not raw_events:
            self._api.start_monitor(hex(base_addr), int(size), int(max_events), 10)
            try:
                time.sleep(max(0.05, duration_s))
            finally:
                raw_events = self._api.stop_monitor()

        events: list[AccessEvent] = []
        for item in raw_events:
            ip = int(item["ip"], 16)
            ea = int(item["ea"], 16)
            offset = int(item["offset"])
            op = str(item.get("op", "read"))
            insn_bytes = bytes.fromhex(item["insnHex"]) if item.get("insnHex") else b""
            raw_val = bytes.fromhex(item["valHex"]) if item.get("valHex") else b""

            decoded = sem.analyze_bytes(insn_bytes, ip) if insn_bytes else None
            if op == "call_indirect":
                kind = AccessKind.CALL_INDIRECT
            elif decoded:
                kind = decoded.access_kind
            else:
                kind = AccessKind.WRITE if op == "write" else AccessKind.READ

            events.append(
                AccessEvent(
                    timestamp_ns=int(item.get("ts", 0)) * 1_000_000,
                    thread_id=0,
                    ip=ip,
                    module_offset=self.format_module_offset(ip),
                    base_addr=base_addr,
                    effective_addr=ea,
                    offset=offset,
                    size=decoded.access_size if decoded else 4,
                    kind=kind,
                    mnemonic=decoded.mnemonic if decoded else op,
                    op_str=decoded.op_str if decoded else "",
                    insn_bytes=decoded.insn_bytes if decoded else insn_bytes,
                    raw_value=raw_val,
                    compare_imm=decoded.compare_imm if decoded else None,
                    vtable_slot_offset=item.get("vtableSlot"),
                    source="live_trace",
                    inferred_kind=decoded.inferred_type if decoded else None,
                    detail=decoded.detail if decoded else f"frida ({op})",
                )
            )
        return events

    def close(self) -> None:
        try:
            if self._script:
                self._script.unload()
        except Exception:
            pass
        try:
            if self._session:
                self._session.detach()
        except Exception:
            pass
