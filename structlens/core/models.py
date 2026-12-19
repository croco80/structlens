"""Core Intermediate Representation (IR) models for StructLens."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional


class Arch(str, Enum):
    X86_64 = "x86_64"
    X86 = "x86"
    ARM64 = "arm64"

    @property
    def pointer_size(self) -> int:
        return 4 if self == Arch.X86 else 8


class AccessKind(str, Enum):
    READ = "read"
    WRITE = "write"
    READ_WRITE = "read_write"
    CALL_INDIRECT = "call_indirect"
    ADDR_TAKEN = "addr_taken"
    ATOMIC_RMW = "atomic_rmw"


class TypeKind(str, Enum):
    UNKNOWN = "unknown"
    PADDING = "padding"
    BOOL = "bool"
    INT8 = "int8"
    UINT8 = "uint8"
    INT16 = "int16"
    UINT16 = "uint16"
    INT32 = "int32"
    UINT32 = "uint32"
    INT64 = "int64"
    UINT64 = "uint64"
    FLOAT = "float"
    DOUBLE = "double"
    VEC2 = "vec2"
    VEC3 = "vec3"
    VEC4 = "vec4"
    MAT4X4 = "mat4x4"
    SIMD128 = "simd128"
    POINTER = "pointer"
    VTABLE_PTR = "vtable_ptr"
    FUNC_PTR = "func_ptr"
    CSTRING_PTR = "cstring_ptr"
    WSTRING_PTR = "wstring_ptr"
    INLINE_ASCII = "inline_ascii"
    INLINE_UTF16 = "inline_utf16"
    STD_STRING = "std_string"
    STD_VECTOR = "std_vector"
    STD_SHARED_PTR = "std_shared_ptr"
    ATOMIC = "atomic"
    BITFLAGS = "bitflags"
    ARRAY = "array"
    STRUCT = "struct"


TYPE_DEFAULT_SIZES: dict[TypeKind, int] = {
    TypeKind.BOOL: 1,
    TypeKind.INT8: 1,
    TypeKind.UINT8: 1,
    TypeKind.INT16: 2,
    TypeKind.UINT16: 2,
    TypeKind.INT32: 4,
    TypeKind.UINT32: 4,
    TypeKind.INT64: 8,
    TypeKind.UINT64: 8,
    TypeKind.FLOAT: 4,
    TypeKind.DOUBLE: 8,
    TypeKind.VEC2: 8,
    TypeKind.VEC3: 12,
    TypeKind.VEC4: 16,
    TypeKind.MAT4X4: 64,
    TypeKind.SIMD128: 16,
    TypeKind.BITFLAGS: 4,
}


def default_c_type(kind: TypeKind, size: int, ptr_size: int = 8) -> str:
    """Return canonical C/C++ type spelling for a TypeKind and byte size."""
    mapping = {
        TypeKind.BOOL: "bool",
        TypeKind.INT8: "int8_t",
        TypeKind.UINT8: "uint8_t",
        TypeKind.INT16: "int16_t",
        TypeKind.UINT16: "uint16_t",
        TypeKind.INT32: "int32_t",
        TypeKind.UINT32: "uint32_t",
        TypeKind.INT64: "int64_t",
        TypeKind.UINT64: "uint64_t",
        TypeKind.FLOAT: "float",
        TypeKind.DOUBLE: "double",
        TypeKind.VEC2: "Vec2",
        TypeKind.VEC3: "Vec3",
        TypeKind.VEC4: "Vec4",
        TypeKind.MAT4X4: "Mat4x4",
        TypeKind.SIMD128: "__m128",
        TypeKind.POINTER: "void*",
        TypeKind.VTABLE_PTR: "void**",
        TypeKind.FUNC_PTR: "void*",
        TypeKind.CSTRING_PTR: "const char*",
        TypeKind.WSTRING_PTR: "const wchar_t*",
        TypeKind.STD_STRING: "StdStringView",
        TypeKind.STD_VECTOR: "StdVectorRaw",
        TypeKind.STD_SHARED_PTR: "StdSharedPtr<void>",
        TypeKind.PADDING: "uint8_t",
    }
    if kind == TypeKind.BITFLAGS:
        return {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}.get(size, "uint32_t")
    if kind == TypeKind.ATOMIC:
        inner = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}.get(size, "uint32_t")
        return f"std::atomic<{inner}>"
    if kind == TypeKind.INLINE_ASCII:
        return "char"
    if kind == TypeKind.INLINE_UTF16:
        return "wchar_t"
    if kind in mapping:
        return mapping[kind]
    if size == 1:
        return "uint8_t"
    if size == 2:
        return "uint16_t"
    if size == 4:
        return "uint32_t"
    if size == 8:
        return "uint64_t"
    return "uint8_t"


@dataclass
class SectionInfo:
    name: str
    va: int
    size: int
    readable: bool = True
    writable: bool = False
    executable: bool = False


@dataclass
class ModuleInfo:
    name: str
    path: str
    base: int
    size: int
    sections: list[SectionInfo] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.base + self.size

    def contains(self, addr: int) -> bool:
        return self.base <= addr < self.end

    def section_for(self, addr: int) -> Optional[SectionInfo]:
        for sec in self.sections:
            if sec.va <= addr < sec.va + sec.size:
                return sec
        return None


@dataclass
class MemoryRegion:
    base: int
    size: int
    readable: bool
    writable: bool
    executable: bool
    protect: str = "---"
    region_type: str = "UNKNOWN"  # IMAGE, HEAP, STACK, MAPPED, PRIVATE, UNKNOWN
    module_name: Optional[str] = None

    @property
    def end(self) -> int:
        return self.base + self.size

    def contains(self, addr: int) -> bool:
        return self.base <= addr < self.end


@dataclass
class AccessEvent:
    timestamp_ns: int
    thread_id: int
    ip: int
    module_offset: str
    base_addr: int
    effective_addr: int
    offset: int
    size: int
    kind: AccessKind
    mnemonic: str
    op_str: str
    insn_bytes: bytes = b""
    raw_value: bytes = b""
    compare_imm: Optional[int] = None
    vtable_slot_offset: Optional[int] = None
    source: str = "live_trace"  # live_trace, vtable_dataflow, snapshot_diff
    inferred_kind: Optional[TypeKind] = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_ns": self.timestamp_ns,
            "thread_id": self.thread_id,
            "ip": hex(self.ip),
            "module_offset": self.module_offset,
            "base_addr": hex(self.base_addr),
            "effective_addr": hex(self.effective_addr),
            "offset": self.offset,
            "size": self.size,
            "kind": self.kind.value,
            "mnemonic": self.mnemonic,
            "op_str": self.op_str,
            "insn_bytes": self.insn_bytes.hex(),
            "raw_value": self.raw_value.hex(),
            "compare_imm": self.compare_imm,
            "vtable_slot_offset": self.vtable_slot_offset,
            "source": self.source,
            "inferred_kind": self.inferred_kind.value if self.inferred_kind else None,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AccessEvent":
        def parse_int(val: Any) -> int:
            if isinstance(val, int):
                return val
            return int(str(val), 0)

        ik = data.get("inferred_kind")
        return cls(
            timestamp_ns=int(data.get("timestamp_ns", 0)),
            thread_id=int(data.get("thread_id", 0)),
            ip=parse_int(data.get("ip", 0)),
            module_offset=str(data.get("module_offset", "")),
            base_addr=parse_int(data.get("base_addr", 0)),
            effective_addr=parse_int(data.get("effective_addr", 0)),
            offset=int(data.get("offset", 0)),
            size=int(data.get("size", 4)),
            kind=AccessKind(data.get("kind", "read")),
            mnemonic=str(data.get("mnemonic", "")),
            op_str=str(data.get("op_str", "")),
            insn_bytes=bytes.fromhex(data["insn_bytes"]) if data.get("insn_bytes") else b"",
            raw_value=bytes.fromhex(data["raw_value"]) if data.get("raw_value") else b"",
            compare_imm=data.get("compare_imm"),
            vtable_slot_offset=data.get("vtable_slot_offset"),
            source=str(data.get("source", "live_trace")),
            inferred_kind=TypeKind(ik) if ik else None,
            detail=str(data.get("detail", "")),
        )


@dataclass
class FieldType:
    kind: TypeKind
    size: int
    alignment: int = 1
    c_type: str = "uint8_t"
    pointee_type: Optional[str] = None
    element_count: Optional[int] = None
    element_type: Optional[str] = None
    is_atomic: bool = False
    is_const_hint: bool = False


@dataclass
class FieldEvidence:
    source: str  # live_trace, vtable_dataflow, topology, snapshot_diff, rtti, annotation
    inferred_kind: TypeKind
    size: int
    weight: float
    detail: str
    c_type_override: Optional[str] = None
    name_hint: Optional[str] = None
    pointee_type: Optional[str] = None
    child_addr: Optional[int] = None
    sample_value: Optional[str] = None
    element_count: Optional[int] = None
    element_type: Optional[str] = None
    bitmask_imm: Optional[int] = None


@dataclass
class ReconstructedField:
    offset: int
    size: int
    name: str
    field_type: FieldType
    confidence: float = 0.0
    read_count: int = 0
    write_count: int = 0
    evidences: list[FieldEvidence] = field(default_factory=list)
    sample_values: list[str] = field(default_factory=list)
    observed_instructions: list[str] = field(default_factory=list)
    observed_bitmasks: list[int] = field(default_factory=list)
    mutation_profile: str = "unknown"  # immutable, fluctuating, monotonic, toggle, pointer_churn, unknown
    child_struct_addr: Optional[int] = None
    child_struct_name: Optional[str] = None
    user_comment: Optional[str] = None

    @property
    def end_offset(self) -> int:
        return self.offset + self.size


@dataclass
class BaseClassInfo:
    name: str
    mangled_name: str
    offset_in_object: int
    is_virtual: bool = False
    is_public: bool = True


@dataclass
class RTTIInfo:
    abi: str  # msvc_x64, msvc_x86, itanium
    mangled_name: str
    demangled_name: str
    base_classes: list[BaseClassInfo] = field(default_factory=list)
    vtable_offset: int = 0
    locator_addr: int = 0


@dataclass
class VTableMethod:
    index: int
    slot_offset: int
    address: int
    module_offset: str
    symbol_name: Optional[str] = None
    inferred_name: str = ""
    return_type: str = "void"
    param_types: list[str] = field(default_factory=list)
    is_thunk: bool = False
    thunk_target: Optional[int] = None
    is_purecall: bool = False
    is_destructor: bool = False
    is_getter: bool = False
    is_setter: bool = False
    getter_setter_offset: Optional[int] = None
    live_call_count: int = 0
    accessed_offsets: list[dict[str, Any]] = field(default_factory=list)
    disassembly_preview: list[str] = field(default_factory=list)

    @property
    def display_name(self) -> str:
        return self.symbol_name or self.inferred_name or f"vfunc_{self.index}"


@dataclass
class VTableInfo:
    vtable_addr: int
    module_offset: str
    field_offset_in_object: int = 0
    methods: list[VTableMethod] = field(default_factory=list)
    rtti: Optional[RTTIInfo] = None


@dataclass
class ReconstructedStruct:
    name: str
    base_addr: int
    total_size: int
    arch: Arch = Arch.X86_64
    rtti: Optional[RTTIInfo] = None
    vtables: list[VTableInfo] = field(default_factory=list)
    fields: list[ReconstructedField] = field(default_factory=list)
    total_accesses: int = 0
    trace_duration_s: float = 0.0
    sub_structs: dict[int, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "base_addr": hex(self.base_addr),
            "total_size": self.total_size,
            "arch": self.arch.value,
            "rtti": asdict(self.rtti) if self.rtti else None,
            "vtables": [
                {
                    "vtable_addr": hex(vt.vtable_addr),
                    "module_offset": vt.module_offset,
                    "field_offset_in_object": vt.field_offset_in_object,
                    "rtti": asdict(vt.rtti) if vt.rtti else None,
                    "methods": [
                        {
                            "index": m.index,
                            "slot_offset": hex(m.slot_offset),
                            "address": hex(m.address),
                            "module_offset": m.module_offset,
                            "name": m.display_name,
                            "symbol_name": m.symbol_name,
                            "inferred_name": m.inferred_name,
                            "return_type": m.return_type,
                            "param_types": m.param_types,
                            "is_thunk": m.is_thunk,
                            "is_purecall": m.is_purecall,
                            "is_destructor": m.is_destructor,
                            "live_call_count": m.live_call_count,
                            "accessed_offsets": m.accessed_offsets,
                        }
                        for m in vt.methods
                    ],
                }
                for vt in self.vtables
            ],
            "fields": [
                {
                    "offset": hex(f.offset),
                    "offset_int": f.offset,
                    "size": f.size,
                    "name": f.name,
                    "type": f.field_type.c_type,
                    "kind": f.field_type.kind.value,
                    "element_count": f.field_type.element_count,
                    "confidence": round(f.confidence, 3),
                    "read_count": f.read_count,
                    "write_count": f.write_count,
                    "mutation_profile": f.mutation_profile,
                    "sample_values": f.sample_values[:5],
                    "observed_instructions": f.observed_instructions[:8],
                    "observed_bitmasks": [hex(m) for m in f.observed_bitmasks],
                    "child_struct_addr": hex(f.child_struct_addr) if f.child_struct_addr else None,
                    "child_struct_name": f.child_struct_name,
                    "user_comment": f.user_comment,
                }
                for f in self.fields
            ],
            "total_accesses": self.total_accesses,
            "trace_duration_s": round(self.trace_duration_s, 3),
            "sub_structs": {hex(k): v for k, v in self.sub_structs.items()},
            "metadata": self.metadata,
        }


@dataclass
class FieldAnnotation:
    offset: int
    name: Optional[str] = None
    c_type: Optional[str] = None
    size: Optional[int] = None
    comment: Optional[str] = None


@dataclass
class ObjectGraph:
    root_addr: int
    structs: dict[int, ReconstructedStruct] = field(default_factory=dict)  # addr -> struct
    edges: list[tuple[int, int, int]] = field(default_factory=list)  # (src_addr, field_offset, dst_addr)

    @property
    def root(self) -> Optional[ReconstructedStruct]:
        return self.structs.get(self.root_addr)

    def ordered_structs(self) -> list[ReconstructedStruct]:
        """Return structs topologically ordered so children appear before parents."""
        visited: set[int] = set()
        order: list[ReconstructedStruct] = []
        adj: dict[int, list[int]] = {addr: [] for addr in self.structs}
        for src, _off, dst in self.edges:
            if src in adj and dst in self.structs and dst != src:
                adj[src].append(dst)

        def dfs(addr: int) -> None:
            if addr in visited or addr not in self.structs:
                return
            visited.add(addr)
            for child in adj.get(addr, []):
                dfs(child)
            order.append(self.structs[addr])

        dfs(self.root_addr)
        for addr in self.structs:
            dfs(addr)
        return order

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_addr": hex(self.root_addr),
            "structs": [s.to_dict() for s in self.ordered_structs()],
            "edges": [
                {"from": hex(s), "offset": hex(o), "to": hex(d)}
                for s, o, d in self.edges
            ],
        }
