"""VTable scanner and intra-procedural `this`-pointer static dataflow analyzer.

Even when a virtual method is NEVER executed during a live capture window,
analyzing every method pointer in an object's vtable reveals:
  - exact `this + offset` reads & writes (with semantic instruction types!)
  - getter / setter / destructor / thunk / purecall classification
  - inferred parameter types and return type from calling convention liveness
  - multiple-inheritance secondary vtables & `this`-adjuster thunks
"""

from __future__ import annotations

import struct
from typing import Any, Optional

from capstone import x86 as cs_x86

from structlens.analysis.instruction_semantics import (
    InstructionSemanticsAnalyzer,
    X86_SUBREG_TO_CANON64,
)
from structlens.analysis.rtti import RTTIResolver
from structlens.backends.base import ProcessBackend
from structlens.core.models import (
    AccessEvent,
    AccessKind,
    Arch,
    TypeKind,
    VTableInfo,
    VTableMethod,
    default_c_type,
)

WIN64_INT_PARAM_REGS = ("rdx", "r8", "r9")
WIN64_FLOAT_PARAM_REGS = ("xmm1", "xmm2", "xmm3")
SYSV_INT_PARAM_REGS = ("rsi", "rdx", "rcx", "r8", "r9")
SYSV_FLOAT_PARAM_REGS = ("xmm0", "xmm1", "xmm2", "xmm3")

RETURN_INT_REGS = ("rax", "eax", "ax", "al")
RETURN_FLOAT_REGS = ("xmm0",)

CALLEE_SAVED_X64 = frozenset({"rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"})


class VTableAnalyzer:
    """Scans vtables, resolves RTTI/symbols, and runs `this`-pointer dataflow on every slot."""

    def __init__(
        self,
        backend: ProcessBackend,
        calling_convention: str = "auto",  # auto, win64, sysv64
    ) -> None:
        self.backend = backend
        self.sem = InstructionSemanticsAnalyzer(backend.arch)
        self.rtti_resolver = RTTIResolver(backend)
        if calling_convention == "auto":
            self.cc = "win64" if backend.arch == Arch.X86_64 else "sysv64"
        else:
            self.cc = calling_convention

    def is_probable_vtable(self, candidate_addr: int) -> bool:
        """Return True if `candidate_addr` points to a readable table of executable function pointers."""
        if not self.backend.is_readable_addr(candidate_addr):
            return False
        # Vtables must reside in non-executable data (or readable region)
        reg = self.backend.query_region(candidate_addr)
        if reg and reg.executable and not reg.writable:
            # Pure .text is usually code, not a vtable (unless RWX synthetic)
            return False

        # Must have at least 1 valid executable slot pointer (2+ if no RTTI)
        ptr0 = self.backend.read_pointer(candidate_addr)
        if not ptr0 or not self.backend.is_executable_addr(ptr0):
            return False
        if self.rtti_resolver.resolve_from_vtable(candidate_addr) is not None:
            return True
        ptr1 = self.backend.read_pointer(candidate_addr + self.backend.pointer_size)
        return bool(ptr1 and self.backend.is_executable_addr(ptr1))

    def analyze_vtable(
        self,
        vtable_addr: int,
        object_base_addr: int = 0,
        field_offset_in_object: int = 0,
        max_slots: int = 128,
        max_method_bytes: int = 512,
        live_slot_hits: Optional[dict[int, int]] = None,
    ) -> tuple[Optional[VTableInfo], list[AccessEvent]]:
        """Analyze a vtable and return (VTableInfo, synthetic static-dataflow AccessEvents)."""
        if not self.is_probable_vtable(vtable_addr):
            return None, []

        rtti = self.rtti_resolver.resolve_from_vtable(vtable_addr)
        ptr_size = self.backend.pointer_size
        methods: list[VTableMethod] = []
        synthetic_events: list[AccessEvent] = []
        live_hits = live_slot_hits or {}

        for idx in range(max_slots):
            slot_offset = idx * ptr_size
            slot_addr = vtable_addr + slot_offset

            # Stop if we hit the start of the NEXT vtable (detected via RTTI at slot_addr for idx > 0)
            if idx > 0:
                next_rtti = self.rtti_resolver.resolve_from_vtable(slot_addr)
                if next_rtti is not None:
                    break

            fn_addr = self.backend.read_pointer(slot_addr)
            if not fn_addr or not self.backend.is_executable_addr(fn_addr):
                break

            sym = self.backend.resolve_symbol(fn_addr)
            mod_off = self.backend.format_module_offset(fn_addr)
            method, fn_events = self._analyze_method(
                index=idx,
                slot_offset=slot_offset,
                fn_addr=fn_addr,
                module_offset=mod_off,
                symbol_name=sym,
                object_base_addr=object_base_addr,
                vtable_field_offset=field_offset_in_object,
                max_bytes=max_method_bytes,
            )
            method.live_call_count = live_hits.get(slot_offset, 0)
            methods.append(method)
            synthetic_events.extend(fn_events)

        if not methods:
            return None, []

        vtable_info = VTableInfo(
            vtable_addr=vtable_addr,
            module_offset=self.backend.format_module_offset(vtable_addr),
            field_offset_in_object=field_offset_in_object,
            methods=methods,
            rtti=rtti,
        )
        return vtable_info, synthetic_events

    def _analyze_method(
        self,
        index: int,
        slot_offset: int,
        fn_addr: int,
        module_offset: str,
        symbol_name: Optional[str],
        object_base_addr: int,
        vtable_field_offset: int,
        max_bytes: int = 512,
    ) -> tuple[VTableMethod, list[AccessEvent]]:
        code = self.backend.read_memory(fn_addr, max_bytes)
        if not code:
            return (
                VTableMethod(
                    index=index,
                    slot_offset=slot_offset,
                    address=fn_addr,
                    module_offset=module_offset,
                    symbol_name=symbol_name,
                    inferred_name=f"vfunc_{index}",
                ),
                [],
            )

        insns = self.sem.disassemble(code, fn_addr, count=96)
        preview = [f"0x{i.address:X}: {i.mnemonic} {i.op_str}".strip() for i in insns[:12]]

        method = VTableMethod(
            index=index,
            slot_offset=slot_offset,
            address=fn_addr,
            module_offset=module_offset,
            symbol_name=symbol_name,
            inferred_name=f"vfunc_{index}",
            disassembly_preview=preview,
        )

        if not insns:
            return method, []

        # 1. Purecall / trap detection
        if symbol_name and any(tok in symbol_name.lower() for tok in ("purecall", "pure_virtual")):
            method.is_purecall = True
            method.inferred_name = f"PureVirtual_{index}"
            return method, []
        if insns[0].mnemonic.lower() in ("ud2", "int3"):
            method.is_purecall = True
            method.inferred_name = f"PureVirtual_{index}"
            return method, []

        # 2. Thunk detection (direct jump OR MI `sub/add rcx, disp; jmp target`)
        this_adjust = 0
        if len(insns) >= 2 and insns[0].mnemonic.lower() in ("add", "sub") and insns[1].mnemonic.lower() == "jmp":
            ops0 = list(insns[0].operands)
            if (
                len(ops0) == 2
                and ops0[0].type == cs_x86.X86_OP_REG
                and ops0[1].type == cs_x86.X86_OP_IMM
                and insns[0].reg_name(ops0[0].reg).lower() in ("rcx", "rdi")
            ):
                imm = int(ops0[1].imm)
                this_adjust = imm if insns[0].mnemonic.lower() == "add" else -imm
                target = self._extract_branch_target(insns[1])
                if target:
                    method.is_thunk = True
                    method.thunk_target = target
                    target_code = self.backend.read_memory(target, max_bytes)
                    if target_code:
                        insns = self.sem.disassemble(target_code, target, count=96)
        elif len(insns) >= 1 and insns[0].mnemonic.lower() == "jmp":
            target = self._extract_branch_target(insns[0])
            if target:
                method.is_thunk = True
                method.thunk_target = target
                t_sym = self.backend.resolve_symbol(target)
                if t_sym and any(tok in t_sym.lower() for tok in ("purecall", "pure_virtual")):
                    method.is_purecall = True
                    method.inferred_name = f"PureVirtual_{index}"
                    return method, []
                # Follow single-hop thunk for dataflow!
                target_code = self.backend.read_memory(target, max_bytes)
                if target_code:
                    insns = self.sem.disassemble(target_code, target, count=96)

        # 3. Intra-procedural + 1-hop callee `this`-pointer dataflow & register liveness
        effective_base_offset = max(0, vtable_field_offset + this_adjust)
        if self.backend.arch == Arch.X86_64:
            events = self._run_x64_this_dataflow(
                insns=insns,
                method=method,
                object_base_addr=object_base_addr,
                vtable_field_offset=effective_base_offset,
                callee_depth=1,
            )
            return method, events

        if self.backend.arch == Arch.ARM64:
            events = self._run_arm64_this_dataflow(
                insns=insns,
                method=method,
                object_base_addr=object_base_addr,
                vtable_field_offset=vtable_field_offset,
            )
            return method, events

        return method, []

    def _run_x64_this_dataflow(
        self,
        insns: list,
        method: VTableMethod,
        object_base_addr: int,
        vtable_field_offset: int,
        callee_depth: int = 0,
    ) -> list[AccessEvent]:
        """Track `this` pointer aliases + ABI register usage across a function's basic blocks."""
        this_reg = "rcx" if self.cc == "win64" else "rdi"
        int_params = WIN64_INT_PARAM_REGS if self.cc == "win64" else SYSV_INT_PARAM_REGS
        flt_params = WIN64_FLOAT_PARAM_REGS if self.cc == "win64" else SYSV_FLOAT_PARAM_REGS

        # Map canonical reg name -> constant byte offset from object base
        this_aliases: dict[str, int] = {this_reg: vtable_field_offset}
        # Map stack spill disp from rsp -> constant byte offset from object base
        stack_spills: dict[int, int] = {}

        # Parameter liveness tracking (read before written => live incoming argument)
        written_regs: set[str] = set()
        used_params: list[tuple[int, str]] = []  # (slot_index, c_type)
        seen_param_slots: set[int] = set()

        ret_type = "void"
        events: list[AccessEvent] = []
        accessed_summary: list[dict[str, Any]] = []
        writes_vtable_slot0 = False
        calls_any = False
        insn_count = 0

        for insn in insns:
            mnem = insn.mnemonic.lower()
            insn_count += 1

            # Check incoming parameter register reads BEFORE updates
            regs_read, regs_written = insn.regs_access()
            read_names = {insn.reg_name(r).lower() for r in regs_read}
            write_names = {insn.reg_name(r).lower() for r in regs_written}

            for rname in read_names:
                canon = X86_SUBREG_TO_CANON64.get(rname, rname)
                if canon in written_regs:
                    continue
                if canon in int_params:
                    p_idx = int_params.index(canon)
                    if p_idx not in seen_param_slots:
                        seen_param_slots.add(p_idx)
                        p_type = self._reg_width_to_type(rname)
                        used_params.append((p_idx, p_type))
                elif rname in flt_params:
                    p_idx = flt_params.index(rname)
                    if p_idx not in seen_param_slots:
                        seen_param_slots.add(p_idx)
                        p_type = "double" if ("sd" in mnem) else "float"
                        used_params.append((p_idx, p_type))

            # Track `this` aliases through register moves (`mov rbx, rcx`, `lea rax, [rcx+0x28]`)
            ops = list(insn.operands)
            if mnem == "mov" and len(ops) == 2:
                op0, op1 = ops[0], ops[1]
                if op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_REG:
                    d = X86_SUBREG_TO_CANON64.get(insn.reg_name(op0.reg).lower(), "")
                    s = X86_SUBREG_TO_CANON64.get(insn.reg_name(op1.reg).lower(), "")
                    if s in this_aliases and d:
                        this_aliases[d] = this_aliases[s]
                    elif d in this_aliases and s not in this_aliases:
                        del this_aliases[d]
                elif op0.type == cs_x86.X86_OP_MEM and op1.type == cs_x86.X86_OP_REG:
                    b = insn.reg_name(op0.mem.base).lower() if op0.mem.base else ""
                    s = X86_SUBREG_TO_CANON64.get(insn.reg_name(op1.reg).lower(), "")
                    if b == "rsp" and s in this_aliases:
                        stack_spills[op0.mem.disp] = this_aliases[s]
                elif op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_MEM:
                    b = insn.reg_name(op1.mem.base).lower() if op1.mem.base else ""
                    d = X86_SUBREG_TO_CANON64.get(insn.reg_name(op0.reg).lower(), "")
                    if b == "rsp" and op1.mem.disp in stack_spills and d:
                        this_aliases[d] = stack_spills[op1.mem.disp]

            elif mnem == "lea" and len(ops) == 2:
                op0, op1 = ops[0], ops[1]
                if op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_MEM:
                    d = X86_SUBREG_TO_CANON64.get(insn.reg_name(op0.reg).lower(), "")
                    b = X86_SUBREG_TO_CANON64.get(
                        insn.reg_name(op1.mem.base).lower() if op1.mem.base else "", ""
                    )
                    if b in this_aliases and op1.mem.index == 0 and d:
                        new_off = this_aliases[b] + op1.mem.disp
                        if 0 <= new_off < 0x10000:
                            this_aliases[d] = new_off

            elif mnem in ("add", "sub") and len(ops) == 2:
                op0, op1 = ops[0], ops[1]
                if op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_IMM:
                    d = X86_SUBREG_TO_CANON64.get(insn.reg_name(op0.reg).lower(), "")
                    if d in this_aliases:
                        delta = op1.imm if mnem == "add" else -op1.imm
                        new_off = this_aliases[d] + delta
                        if 0 <= new_off < 0x10000:
                            this_aliases[d] = new_off
                        else:
                            del this_aliases[d]

            # Analyze memory accesses relative to any tracked `this` alias!
            sem = self.sem.analyze_instruction(insn)
            if sem and sem.base_reg:
                base_canon = X86_SUBREG_TO_CANON64.get(sem.base_reg.lower(), sem.base_reg.lower())
                if base_canon in this_aliases and sem.index_reg is None:
                    obj_offset = this_aliases[base_canon] + sem.disp
                    if 0 <= obj_offset < 0x4000:
                        if obj_offset == vtable_field_offset and sem.access_kind == AccessKind.WRITE:
                            writes_vtable_slot0 = True
                        ev = AccessEvent(
                            timestamp_ns=0,
                            thread_id=0,
                            ip=insn.address,
                            module_offset=self.backend.format_module_offset(insn.address),
                            base_addr=object_base_addr,
                            effective_addr=object_base_addr + obj_offset,
                            offset=obj_offset,
                            size=sem.access_size,
                            kind=sem.access_kind,
                            mnemonic=sem.mnemonic,
                            op_str=sem.op_str,
                            insn_bytes=sem.insn_bytes,
                            compare_imm=sem.compare_imm,
                            source="vtable_dataflow",
                            inferred_kind=sem.inferred_type,
                            detail=f"vfunc[{method.index}] ({method.display_name}): {sem.detail}",
                        )
                        events.append(ev)
                        accessed_summary.append({
                            "offset": hex(obj_offset),
                            "offset_int": obj_offset,
                            "size": sem.access_size,
                            "kind": sem.access_kind.value,
                            "inferred_type": sem.inferred_type.value,
                            "insn": f"{sem.mnemonic} {sem.op_str}",
                        })

            # Track return value register writes (last write before ret wins)
            if mnem == "xor" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG:
                r0 = insn.reg_name(ops[0].reg).lower()
                r1 = insn.reg_name(ops[1].reg).lower()
                if r0 == r1 and r0 in ("eax", "rax"):
                    ret_type = "int32_t" if r0 == "eax" else "uint64_t"
            elif mnem in ("xorps", "vxorps", "pxor") and ops and ops[0].type == cs_x86.X86_OP_REG:
                if insn.reg_name(ops[0].reg).lower() == "xmm0":
                    ret_type = "float"
            else:
                if ops and ops[0].type == cs_x86.X86_OP_REG:
                    d_raw = insn.reg_name(ops[0].reg).lower()
                    if d_raw == "xmm0":
                        ret_type = "double" if ("sd" in mnem) else "float"
                    elif d_raw == "al":
                        ret_type = "bool"
                    elif d_raw == "eax":
                        ret_type = "int32_t"
                    elif d_raw == "rax":
                        if sem and sem.inferred_type == TypeKind.POINTER:
                            ret_type = "void*"
                        elif mnem == "lea":
                            ret_type = "void*"
                        else:
                            ret_type = "uint64_t"

            # Clobber written registers (except if this-alias was just intentionally updated)
            if mnem == "call":
                calls_any = True
                # 1-hop inter-procedural dataflow: if `this_reg` still holds a known `this` offset,
                # follow direct relative call into helper method!
                if callee_depth > 0 and this_reg in this_aliases:
                    callee_target = self._extract_branch_target(insn)
                    if callee_target and self.backend.is_executable_addr(callee_target):
                        callee_code = self.backend.read_memory(callee_target, 256)
                        if callee_code:
                            callee_insns = self.sem.disassemble(callee_code, callee_target, count=48)
                            if callee_insns:
                                dummy = VTableMethod(
                                    index=method.index,
                                    slot_offset=method.slot_offset,
                                    address=callee_target,
                                    module_offset=self.backend.format_module_offset(callee_target),
                                    inferred_name=f"{method.display_name}_callee",
                                )
                                sub_events = self._run_x64_this_dataflow(
                                    insns=callee_insns,
                                    method=dummy,
                                    object_base_addr=object_base_addr,
                                    vtable_field_offset=this_aliases[this_reg],
                                    callee_depth=callee_depth - 1,
                                )
                                events.extend(sub_events)
                                accessed_summary.extend(dummy.accessed_offsets)
                # Caller-saved registers are clobbered by call
                for r in list(this_aliases.keys()):
                    if r not in CALLEE_SAVED_X64:
                        del this_aliases[r]
                written_regs.update({"rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3"})
            else:
                for rname in write_names:
                    canon = X86_SUBREG_TO_CANON64.get(rname, rname)
                    written_regs.add(canon)
                    if mnem not in ("mov", "lea", "add", "sub") and canon in this_aliases:
                        # Arithmetic/load clobbers alias
                        if not (sem and sem.access_kind == AccessKind.WRITE):
                            del this_aliases[canon]

            # Stop at function return or unconditional tail jump
            if mnem in ("ret", "retn", "int3", "ud2"):
                break
            if mnem == "jmp" and insn_count > 1:
                break

        used_params.sort(key=lambda t: t[0])
        method.param_types = [t for _, t in used_params]
        method.return_type = ret_type
        method.accessed_offsets = accessed_summary

        # Classify special virtual method patterns!
        if writes_vtable_slot0 and (calls_any or method.index == 0):
            method.is_destructor = True
            method.return_type = "void"
            if not method.symbol_name:
                method.inferred_name = "Destructor"
        elif len(events) == 1 and insn_count <= 6 and not calls_any:
            ev = events[0]
            if ev.kind == AccessKind.READ and ret_type != "void":
                method.is_getter = True
                method.getter_setter_offset = ev.offset
                t_tag = default_c_type(ev.inferred_kind or TypeKind.UINT32, ev.size).replace("*", "Ptr").replace("_t", "")
                if not method.symbol_name:
                    method.inferred_name = f"Get_{t_tag}_0x{ev.offset:X}"
            elif ev.kind == AccessKind.WRITE and method.param_types:
                method.is_setter = True
                method.getter_setter_offset = ev.offset
                method.return_type = "void"
                t_tag = default_c_type(ev.inferred_kind or TypeKind.UINT32, ev.size).replace("*", "Ptr").replace("_t", "")
                if not method.symbol_name:
                    method.inferred_name = f"Set_{t_tag}_0x{ev.offset:X}"

        return events

    def _run_arm64_this_dataflow(
        self,
        insns: list,
        method: VTableMethod,
        object_base_addr: int,
        vtable_field_offset: int,
    ) -> list[AccessEvent]:
        """Track ARM64 `this` (`x0`) aliases and field accesses."""
        this_aliases: dict[str, int] = {"x0": vtable_field_offset}
        events: list[AccessEvent] = []
        accessed_summary: list[dict[str, Any]] = []
        ret_type = "void"

        for insn in insns:
            mnem = insn.mnemonic.lower()
            sem = self.sem.analyze_instruction(insn)
            if sem and sem.base_reg and sem.base_reg.lower() in this_aliases:
                obj_offset = this_aliases[sem.base_reg.lower()] + sem.disp
                if 0 <= obj_offset < 0x4000:
                    ev = AccessEvent(
                        timestamp_ns=0,
                        thread_id=0,
                        ip=insn.address,
                        module_offset=self.backend.format_module_offset(insn.address),
                        base_addr=object_base_addr,
                        effective_addr=object_base_addr + obj_offset,
                        offset=obj_offset,
                        size=sem.access_size,
                        kind=sem.access_kind,
                        mnemonic=sem.mnemonic,
                        op_str=sem.op_str,
                        insn_bytes=sem.insn_bytes,
                        source="vtable_dataflow",
                        inferred_kind=sem.inferred_type,
                        detail=f"vfunc[{method.index}]: {sem.detail}",
                    )
                    events.append(ev)
                    accessed_summary.append({
                        "offset": hex(obj_offset),
                        "offset_int": obj_offset,
                        "size": sem.access_size,
                        "kind": sem.access_kind.value,
                        "inferred_type": sem.inferred_type.value,
                        "insn": f"{sem.mnemonic} {sem.op_str}",
                    })
                    if sem.dest_reg == "s0":
                        ret_type = "float"
                    elif sem.dest_reg == "d0":
                        ret_type = "double"
                    elif sem.dest_reg == "w0":
                        ret_type = "int32_t"
                    elif sem.dest_reg == "x0":
                        ret_type = "uint64_t"

            if mnem == "ret":
                break

        method.return_type = ret_type
        method.accessed_offsets = accessed_summary
        return events

    @staticmethod
    def _extract_branch_target(insn) -> Optional[int]:
        for op in insn.operands:
            if op.type == cs_x86.X86_OP_IMM:
                return int(op.imm)
        return None

    @staticmethod
    def _reg_width_to_type(reg_name: str) -> str:
        r = reg_name.lower()
        if r.endswith("b") or r in ("al", "bl", "cl", "dl", "sil", "dil"):
            return "bool"
        if r.endswith("w") or r in ("ax", "bx", "cx", "dx", "si", "di"):
            return "uint16_t"
        if r.startswith("e") or r.endswith("d"):
            return "int32_t"
        return "uint64_t"
