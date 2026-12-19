"""Capstone-powered semantic instruction analyzer for x86-64, x86, and ARM64."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

import capstone
from capstone import arm64 as cs_arm64
from capstone import x86 as cs_x86

from structlens.core.models import AccessKind, Arch, TypeKind


# Opcode families for x86 / x86-64 semantic classification
SCALAR_FLOAT_OPS = frozenset({
    "movss", "vmovss", "addss", "vaddss", "subss", "vsubss",
    "mulss", "vmulss", "divss", "vdivss", "sqrtss", "vsqrtss",
    "rcpss", "rsqrtss", "minss", "vminss", "maxss", "vmaxss",
    "comiss", "vcomiss", "ucomiss", "vucomiss", "cmpss", "vcmpss",
    "cvtss2sd", "vcvtss2sd", "cvtss2si", "vcvtss2si", "cvttss2si",
    "vcvttss2si", "cvtsi2ss", "vcvtsi2ss", "roundss", "vroundss",
    "vfmadd132ss", "vfmadd213ss", "vfmadd231ss",
    "vfmsub132ss", "vfmsub213ss", "vfmsub231ss",
    "fld", "fst", "fstp", "fadd", "fsub", "fmul", "fdiv", "fcom", "fcomp",
})

SCALAR_DOUBLE_OPS = frozenset({
    "movsd", "vmovsd", "addsd", "vaddsd", "subsd", "vsubsd",
    "mulsd", "vmulsd", "divsd", "vdivsd", "sqrtsd", "vsqrtsd",
    "minsd", "vminsd", "maxsd", "vmaxsd",
    "comisd", "vcomisd", "ucomisd", "vucomisd", "cmpsd", "vcmpsd",
    "cvtsd2ss", "vcvtsd2ss", "cvtsd2si", "vcvtsd2si", "cvttsd2si",
    "vcvttsd2si", "cvtsi2sd", "vcvtsi2sd", "roundsd", "vroundsd",
    "vfmadd132sd", "vfmadd213sd", "vfmadd231sd",
})

PACKED_FLOAT_OPS = frozenset({
    "movaps", "vmovaps", "movups", "vmovups", "movlps", "movhps",
    "addps", "vaddps", "subps", "vsubps", "mulps", "vmulps",
    "divps", "vdivps", "sqrtps", "vsqrtps", "minps", "maxps",
    "dpps", "vdpps", "shufps", "vshufps", "xorps", "andps", "orps",
    "movapd", "movupd", "addpd", "subpd", "mulpd", "divpd",
})

SIMD_INT_OPS = frozenset({
    "movdqa", "vmovdqa", "movdqu", "vmovdqu", "lddqu", "movntdq",
    "paddb", "paddw", "paddd", "paddq", "pxor", "pand", "por", "pcmpeqb", "pcmpeqd",
})

SIGNED_INT_OPS = frozenset({
    "movsx", "movsxd", "imul", "idiv", "sar", "cdq", "cqo", "cwde", "cbw",
})

UNSIGNED_BIT_OPS = frozenset({
    "movzx", "shr", "mul", "div", "ror", "rol",
})

BITFLAG_OPS = frozenset({
    "test", "bt", "bts", "btr", "btc", "and", "or",
})

ATOMIC_OPS = frozenset({
    "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xchg",
})

COMPARE_OPS = frozenset({
    "cmp", "test", "comiss", "ucomiss", "comisd", "ucomisd", "vcomiss", "vucomiss",
})

X86_SUBREG_TO_CANON64: dict[str, str] = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10": "r10", "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11": "r11", "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12": "r12", "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13": "r13", "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14": "r14", "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15": "r15", "r15d": "r15", "r15w": "r15", "r15b": "r15",
}


@dataclass
class SemanticAccess:
    """Decoded memory access semantics from a single machine instruction."""

    address: int
    mnemonic: str
    op_str: str
    insn_bytes: bytes
    access_kind: AccessKind
    access_size: int
    inferred_type: TypeKind
    confidence_weight: float
    base_reg: Optional[str] = None
    index_reg: Optional[str] = None
    scale: int = 1
    disp: int = 0
    is_atomic: bool = False
    is_indirect_call: bool = False
    compare_imm: Optional[int] = None
    dest_reg: Optional[str] = None
    src_reg: Optional[str] = None
    detail: str = ""


class InstructionSemanticsAnalyzer:
    """Disassembles machine code and extracts rich type & access semantics."""

    def __init__(self, arch: Arch = Arch.X86_64) -> None:
        self.arch = arch
        self._cs = self._make_disassembler(arch)

    @staticmethod
    def _make_disassembler(arch: Arch) -> capstone.Cs:
        if arch == Arch.X86_64:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        elif arch == Arch.X86:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        elif arch == Arch.ARM64:
            md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        else:
            raise ValueError(f"Unsupported architecture: {arch}")
        md.detail = True
        return md

    def disassemble(self, code: bytes, address: int, count: int = 0) -> list[capstone.CsInsn]:
        return list(self._cs.disasm(code, address, count=count))

    def decode_one(self, code: bytes, address: int) -> Optional[capstone.CsInsn]:
        for insn in self._cs.disasm(code, address, count=1):
            return insn
        return None

    def analyze_instruction(self, insn: capstone.CsInsn) -> Optional[SemanticAccess]:
        if self.arch in (Arch.X86_64, Arch.X86):
            return self._analyze_x86(insn)
        if self.arch == Arch.ARM64:
            return self._analyze_arm64(insn)
        return None

    def analyze_bytes(self, code: bytes, address: int) -> Optional[SemanticAccess]:
        insn = self.decode_one(code, address)
        if insn is None:
            return None
        return self.analyze_instruction(insn)

    def compute_effective_address(
        self,
        insn: capstone.CsInsn,
        regs: dict[str, int],
    ) -> Optional[int]:
        """Compute exact memory effective address using live register values."""
        sem = self.analyze_instruction(insn)
        if sem is None:
            return None
        if self.arch in (Arch.X86_64, Arch.X86):
            ea = sem.disp
            if sem.base_reg:
                if sem.base_reg == "rip":
                    ea += insn.address + insn.size
                else:
                    base_val = self._lookup_reg(regs, sem.base_reg)
                    if base_val is None:
                        return None
                    ea += base_val
            if sem.index_reg:
                idx_val = self._lookup_reg(regs, sem.index_reg)
                if idx_val is None:
                    return None
                ea += idx_val * sem.scale
            mask = 0xFFFFFFFFFFFFFFFF if self.arch == Arch.X86_64 else 0xFFFFFFFF
            return ea & mask
        if self.arch == Arch.ARM64:
            if not sem.base_reg:
                return None
            base_val = self._lookup_reg(regs, sem.base_reg)
            if base_val is None:
                return None
            return (base_val + sem.disp) & 0xFFFFFFFFFFFFFFFF
        return None

    @staticmethod
    def _lookup_reg(regs: dict[str, int], reg_name: str) -> Optional[int]:
        key = reg_name.lower()
        if key in regs:
            return regs[key]
        canon = X86_SUBREG_TO_CANON64.get(key)
        if canon and canon in regs:
            val = regs[canon]
            if key.startswith("e") or key.endswith("d"):
                return val & 0xFFFFFFFF
            return val
        return None

    def _analyze_x86(self, insn: capstone.CsInsn) -> Optional[SemanticAccess]:
        raw_mnem = insn.mnemonic.lower()
        is_lock = raw_mnem.startswith("lock ")
        mnem = raw_mnem[5:] if is_lock else raw_mnem
        # Check prefix bytes (0xF0 = LOCK)
        if not is_lock and getattr(insn, "prefix", None) and insn.prefix[0] == cs_x86.X86_PREFIX_LOCK:
            is_lock = True

        operands = list(insn.operands)
        mem_idx = -1
        mem_op = None
        for idx, op in enumerate(operands):
            if op.type == cs_x86.X86_OP_MEM:
                mem_idx = idx
                mem_op = op
                break

        if mem_op is None:
            return None

        base_reg = insn.reg_name(mem_op.mem.base) if mem_op.mem.base != 0 else None
        index_reg = insn.reg_name(mem_op.mem.index) if mem_op.mem.index != 0 else None
        scale = mem_op.mem.scale or 1
        disp = mem_op.mem.disp
        access_size = mem_op.size or self.arch.pointer_size

        # Identify other operands (register or immediate)
        other_reg = None
        other_imm = None
        for idx, op in enumerate(operands):
            if idx == mem_idx:
                continue
            if op.type == cs_x86.X86_OP_REG and other_reg is None:
                other_reg = insn.reg_name(op.reg)
            elif op.type == cs_x86.X86_OP_IMM and other_imm is None:
                other_imm = op.imm

        is_atomic = is_lock or (mnem in ATOMIC_OPS)
        is_indirect_call = mnem in ("call", "jmp")

        # Determine access kind (Intel syntax: operand 0 is usually destination)
        if mnem == "lea":
            access_kind = AccessKind.ADDR_TAKEN
            access_size = 0
        elif is_indirect_call:
            access_kind = AccessKind.CALL_INDIRECT
        elif is_atomic:
            access_kind = AccessKind.ATOMIC_RMW
        elif mnem in COMPARE_OPS:
            access_kind = AccessKind.READ
        elif mem_idx == 0:
            if mnem in (
                "mov", "movss", "vmovss", "movsd", "vmovsd",
                "movaps", "vmovaps", "movups", "vmovups",
                "movdqa", "vmovdqa", "movdqu", "vmovdqu",
                "movq", "movd", "vmovq", "vmovd", "movnti", "movntps",
                "fst", "fstp", "fistp", "sete", "setne", "setg", "setl",
                "setge", "setle", "seta", "setb", "setae", "setbe",
            ):
                access_kind = AccessKind.WRITE
            else:
                access_kind = AccessKind.READ_WRITE
        else:
            access_kind = AccessKind.READ

        inferred_type, weight, detail = self._infer_x86_type(
            mnem=mnem,
            access_kind=access_kind,
            access_size=access_size,
            other_reg=other_reg,
            other_imm=other_imm,
            is_atomic=is_atomic,
            is_indirect_call=is_indirect_call,
        )

        dest_reg = None
        src_reg = None
        if operands:
            if operands[0].type == cs_x86.X86_OP_REG:
                dest_reg = insn.reg_name(operands[0].reg)
            if len(operands) > 1 and operands[1].type == cs_x86.X86_OP_REG:
                src_reg = insn.reg_name(operands[1].reg)

        return SemanticAccess(
            address=insn.address,
            mnemonic=raw_mnem,
            op_str=insn.op_str,
            insn_bytes=bytes(insn.bytes),
            access_kind=access_kind,
            access_size=access_size if access_size > 0 else self.arch.pointer_size,
            inferred_type=inferred_type,
            confidence_weight=weight,
            base_reg=base_reg,
            index_reg=index_reg,
            scale=scale,
            disp=disp,
            is_atomic=is_atomic,
            is_indirect_call=is_indirect_call,
            compare_imm=other_imm if mnem in COMPARE_OPS else None,
            dest_reg=dest_reg,
            src_reg=src_reg,
            detail=detail,
        )

    def _infer_x86_type(
        self,
        mnem: str,
        access_kind: AccessKind,
        access_size: int,
        other_reg: Optional[str],
        other_imm: Optional[int],
        is_atomic: bool,
        is_indirect_call: bool,
    ) -> tuple[TypeKind, float, str]:
        if is_indirect_call:
            return TypeKind.FUNC_PTR, 14.0, f"indirect {mnem} through slot"

        if access_kind == AccessKind.ADDR_TAKEN:
            return TypeKind.UNKNOWN, 1.5, f"address taken via {mnem}"

        if is_atomic:
            return TypeKind.ATOMIC, 15.0, f"atomic operation ({mnem})"

        # Floating point scalar & SIMD
        if mnem in SCALAR_FLOAT_OPS:
            if access_size == 8 and mnem in ("fld", "fst", "fstp", "fadd", "fsub", "fmul", "fdiv"):
                return TypeKind.DOUBLE, 14.0, f"x87 64-bit float ({mnem})"
            return TypeKind.FLOAT, 15.0, f"scalar float ({mnem})"

        if mnem in SCALAR_DOUBLE_OPS:
            return TypeKind.DOUBLE, 15.0, f"scalar double ({mnem})"

        if mnem in PACKED_FLOAT_OPS:
            if access_size == 8:
                return TypeKind.VEC2, 11.0, f"packed float2 ({mnem})"
            return TypeKind.VEC4, 11.0, f"packed float4 SIMD ({mnem})"

        if mnem in SIMD_INT_OPS:
            return TypeKind.SIMD128, 10.0, f"128-bit SIMD ({mnem})"

        # XMM register with generic movd / movq
        if other_reg and (other_reg.startswith("xmm") or other_reg.startswith("ymm")):
            if access_size == 4:
                return TypeKind.FLOAT, 9.0, f"XMM 32-bit transfer ({mnem})"
            if access_size == 8:
                return TypeKind.DOUBLE, 8.0, f"XMM 64-bit transfer ({mnem})"
            return TypeKind.SIMD128, 9.0, f"XMM 128-bit transfer ({mnem})"

        # Boolean patterns
        if access_size == 1:
            if mnem.startswith("set"):
                return TypeKind.BOOL, 12.0, f"boolean set ({mnem})"
            if mnem in ("cmp", "test") and other_imm in (0, 1):
                return TypeKind.BOOL, 10.0, f"bool check ({mnem} .., {other_imm})"
            if mnem == "mov" and other_imm in (0, 1):
                return TypeKind.BOOL, 6.5, f"bool assign ({mnem} .., {other_imm})"

        # Bitflags patterns
        if mnem in BITFLAG_OPS and other_imm is not None and other_imm > 1:
            # Power-of-two or multi-bit mask check/mutation
            return TypeKind.BITFLAGS, 11.0, f"bitmask op ({mnem} 0x{other_imm:X})"

        # Signed integers
        if mnem in SIGNED_INT_OPS:
            signed_map = {1: TypeKind.INT8, 2: TypeKind.INT16, 4: TypeKind.INT32, 8: TypeKind.INT64}
            return signed_map.get(access_size, TypeKind.INT32), 11.0, f"signed op ({mnem})"

        # Unsigned integers
        if mnem in UNSIGNED_BIT_OPS:
            unsigned_map = {1: TypeKind.UINT8, 2: TypeKind.UINT16, 4: TypeKind.UINT32, 8: TypeKind.UINT64}
            return unsigned_map.get(access_size, TypeKind.UINT32), 10.0, f"unsigned op ({mnem})"

        # Comparison with immediate gives strong width + integer clue
        if mnem == "cmp" and other_imm is not None:
            if other_imm < 0:
                signed_map = {1: TypeKind.INT8, 2: TypeKind.INT16, 4: TypeKind.INT32, 8: TypeKind.INT64}
                return signed_map.get(access_size, TypeKind.INT32), 10.0, f"signed cmp ({other_imm})"
            unsigned_map = {1: TypeKind.UINT8, 2: TypeKind.UINT16, 4: TypeKind.UINT32, 8: TypeKind.UINT64}
            return unsigned_map.get(access_size, TypeKind.UINT32), 8.5, f"compared via cmp {other_imm}"

        # Generic size-based integer fallback
        size_map = {
            1: TypeKind.UINT8,
            2: TypeKind.UINT16,
            4: TypeKind.UINT32,
            8: TypeKind.UINT64,
            16: TypeKind.SIMD128,
        }
        return size_map.get(access_size, TypeKind.UNKNOWN), 6.0, f"{access_kind.value} via {mnem}"

    def _analyze_arm64(self, insn: capstone.CsInsn) -> Optional[SemanticAccess]:
        mnem = insn.mnemonic.lower()
        operands = list(insn.operands)
        mem_op = None
        reg_op = None
        for op in operands:
            if op.type == cs_arm64.ARM64_OP_MEM and mem_op is None:
                mem_op = op
            elif op.type == cs_arm64.ARM64_OP_REG and reg_op is None:
                reg_op = op

        if mem_op is None:
            return None

        base_reg = insn.reg_name(mem_op.mem.base) if mem_op.mem.base != 0 else None
        disp = mem_op.mem.disp
        reg_name = insn.reg_name(reg_op.reg).lower() if reg_op else ""

        is_write = mnem.startswith("st")
        is_atomic = any(tok in mnem for tok in ("ldaxr", "stlxr", "ldadd", "cas", "swp"))
        if is_atomic:
            kind = AccessKind.ATOMIC_RMW
        elif is_write:
            kind = AccessKind.WRITE
        else:
            kind = AccessKind.READ

        # Infer size & type from ARM64 mnemonic + register prefix (s/d/q/w/x)
        if reg_name.startswith("s"):
            t_kind, size, weight = TypeKind.FLOAT, 4, 15.0
        elif reg_name.startswith("d"):
            t_kind, size, weight = TypeKind.DOUBLE, 8, 15.0
        elif reg_name.startswith("q") or reg_name.startswith("v"):
            t_kind, size, weight = TypeKind.SIMD128, 16, 12.0
        elif mnem in ("ldrsb",):
            t_kind, size, weight = TypeKind.INT8, 1, 11.0
        elif mnem in ("ldrsh",):
            t_kind, size, weight = TypeKind.INT16, 2, 11.0
        elif mnem in ("ldrsw",):
            t_kind, size, weight = TypeKind.INT32, 4, 11.0
        elif mnem in ("ldrb", "strb", "ldarb", "stlrb"):
            t_kind, size, weight = TypeKind.UINT8, 1, 8.0
        elif mnem in ("ldrh", "strh", "ldarh", "stlrh"):
            t_kind, size, weight = TypeKind.UINT16, 2, 8.0
        elif reg_name.startswith("w"):
            t_kind, size, weight = TypeKind.UINT32, 4, 7.0
        else:
            t_kind, size, weight = TypeKind.UINT64, 8, 7.0

        if is_atomic:
            t_kind, weight = TypeKind.ATOMIC, 15.0

        return SemanticAccess(
            address=insn.address,
            mnemonic=mnem,
            op_str=insn.op_str,
            insn_bytes=bytes(insn.bytes),
            access_kind=kind,
            access_size=size,
            inferred_type=t_kind,
            confidence_weight=weight,
            base_reg=base_reg,
            disp=disp,
            is_atomic=is_atomic,
            dest_reg=reg_name if not is_write else None,
            src_reg=reg_name if is_write else None,
            detail=f"arm64 {mnem} ({reg_name})",
        )
