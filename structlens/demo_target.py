"""Live x86-64 native-memory C++ object fixture + InMemory synthetic fixture builder.

Creates REAL MSVC x64 RTTI structures, REAL vtables, REAL executable x86-64 machine code
(allocated RW then locked to PAGE_EXECUTE_READ), REAL heap objects (Player -> Inventory),
MSVC x64 std::string (SSO), std::vector<uint32_t>, Vec3 position, and live mutations.

Run directly (`python -m structlens.demo_target`) to spawn a live target process for
end-to-end testing with Win32NativeBackend or FridaBackend without needing a C++ compiler!
"""

from __future__ import annotations

import ctypes
import json
import os
import signal
import struct
import sys
import time
from dataclasses import dataclass

from structlens.backends.replay_backend import InMemoryBackend
from structlens.core.models import (
    AccessEvent,
    AccessKind,
    Arch,
    ModuleInfo,
    SectionInfo,
    TypeKind,
)

# Real x86-64 Windows x64 ABI machine code for virtual methods of Game::Player and Game::Inventory:
#
# Player::vfunc_0 (Destructor-like):
#   lea rax, [rip+0] (or mov rax, rcx) ; writes vtable check & returns
#   48 89 01               mov [rcx], rax   (placeholder: let's keep safe: mov rax, [rcx]; mov [rcx], rax; ret)
CODE_PLAYER_DTOR = bytes.fromhex("48 8B 01 48 89 01 C3")

# Player::vfunc_1 (GetHealth -> float):
#   F3 0F 10 41 18         movss xmm0, dword ptr [rcx + 0x18]
#   C3                     ret
CODE_PLAYER_GET_HEALTH = bytes.fromhex("F3 0F 10 41 18 C3")

# Player::vfunc_2 (GetMaxHealth -> float):
#   F3 0F 10 41 1C         movss xmm0, dword ptr [rcx + 0x1C]
#   C3                     ret
CODE_PLAYER_GET_MAX_HEALTH = bytes.fromhex("F3 0F 10 41 1C C3")

# Player::vfunc_3 (TakeDamage(float dmg) -> float):
#   F3 0F 10 41 18         movss xmm0, dword ptr [rcx + 0x18]
#   F3 0F 5C C1            subss xmm0, xmm1
#   F3 0F 11 41 18         movss dword ptr [rcx + 0x18], xmm0
#   0F 2F 41 1C            comiss xmm0, dword ptr [rcx + 0x1C]
#   C3                     ret
CODE_PLAYER_TAKE_DAMAGE = bytes.fromhex("F3 0F 10 41 18 F3 0F 5C C1 F3 0F 11 41 18 0F 2F 41 1C C3")

# Player::vfunc_4 (CheckTeamAndFlags() -> int32_t):
#   83 79 20 01            cmp dword ptr [rcx + 0x20], 1
#   F7 41 24 04 00 00 00   test dword ptr [rcx + 0x24], 4
#   0F B6 41 40            movzx eax, byte ptr [rcx + 0x40]
#   C3                     ret
CODE_PLAYER_CHECK_STATE = bytes.fromhex("83 79 20 01 F7 41 24 04 00 00 00 0F B6 41 40 C3")

# Player::vfunc_5 (TickPhysics(float dt) -> void):
#   F3 0F 10 41 30         movss xmm0, dword ptr [rcx + 0x30]   ; pos.x
#   F3 0F 58 C1            addss xmm0, xmm1
#   F3 0F 11 41 30         movss dword ptr [rcx + 0x30], xmm0
#   F3 0F 10 41 34         movss xmm0, dword ptr [rcx + 0x34]   ; pos.y
#   F3 0F 58 C1            addss xmm0, xmm1
#   F3 0F 11 41 34         movss dword ptr [rcx + 0x34], xmm0
#   F3 0F 10 41 38         movss xmm0, dword ptr [rcx + 0x38]   ; pos.z
#   F3 0F 5C C1            subss xmm0, xmm1
#   F3 0F 11 41 38         movss dword ptr [rcx + 0x38], xmm0
#   B8 01 00 00 00         mov eax, 1
#   F0 0F C1 41 48         lock xadd dword ptr [rcx + 0x48], eax ; atomic tick counter
#   48 8B 41 28            mov rax, qword ptr [rcx + 0x28]      ; Inventory*
#   C3                     ret
CODE_PLAYER_TICK = bytes.fromhex(
    "F3 0F 10 41 30 F3 0F 58 C1 F3 0F 11 41 30 "
    "F3 0F 10 41 34 F3 0F 58 C1 F3 0F 11 41 34 "
    "F3 0F 10 41 38 F3 0F 5C C1 F3 0F 11 41 38 "
    "B8 01 00 00 00 F0 0F C1 41 48 "
    "48 8B 41 28 C3"
)

# Inventory::vfunc_0 (GetSlotCapacity -> int32_t):
#   8B 41 10               mov eax, dword ptr [rcx + 0x10]
#   C3                     ret
CODE_INV_GET_CAPACITY = bytes.fromhex("8B 41 10 C3")

# Inventory::vfunc_1 (GetCarryWeight -> float):
#   F3 0F 10 41 14         movss xmm0, dword ptr [rcx + 0x14]
#   C3                     ret
CODE_INV_GET_WEIGHT = bytes.fromhex("F3 0F 10 41 14 C3")


def _write_msvc_rtti_x64(
    rdata: bytearray,
    image_base: int,
    rdata_va: int,
    cursor: int,
    class_mangled: str,
    bases_mangled: list[tuple[str, int]],
) -> tuple[int, int]:
    """Lay out authentic MSVC x64 RTTI structs in `rdata` and return (col_va, next_cursor)."""
    def align8(x: int) -> int:
        return (x + 7) & ~7

    # 1. Write TypeDescriptors for self + bases
    td_rvas: list[int] = []
    all_entries = [(class_mangled, 0)] + list(bases_mangled)
    for mangled, _mdisp in all_entries:
        cursor = align8(cursor)
        td_va = rdata_va + cursor
        td_rva = td_va - image_base
        # TypeDescriptor: { void* pVFTable (8), void* spare (8), char name[] }
        name_bytes = mangled.encode("ascii") + b"\x00"
        struct.pack_into("<QQ", rdata, cursor, 0, 0)
        rdata[cursor + 16 : cursor + 16 + len(name_bytes)] = name_bytes
        cursor += 16 + len(name_bytes)
        td_rvas.append(td_rva)

    # 2. Write RTTIBaseClassDescriptor (28 bytes each)
    bcd_rvas: list[int] = []
    for idx, (_mangled, mdisp) in enumerate(all_entries):
        cursor = align8(cursor)
        bcd_va = rdata_va + cursor
        bcd_rvas.append(bcd_va - image_base)
        # pTypeDescriptor(i32), numContainedBases(u32), mdisp(i32), pdisp(i32=-1), vdisp(i32=0), attrs(u32), pClassDesc(i32)
        struct.pack_into("<iIiiiIi", rdata, cursor, td_rvas[idx], 0, mdisp, -1, 0, 0, 0)
        cursor += 28

    # 3. Write BaseClassArray (4 bytes per entry)
    cursor = align8(cursor)
    bca_va = rdata_va + cursor
    bca_rva = bca_va - image_base
    for idx, rva in enumerate(bcd_rvas):
        struct.pack_into("<i", rdata, cursor + idx * 4, rva)
    cursor += len(bcd_rvas) * 4

    # 4. Write RTTIClassHierarchyDescriptor (16 bytes)
    cursor = align8(cursor)
    chd_va = rdata_va + cursor
    chd_rva = chd_va - image_base
    struct.pack_into("<IIIi", rdata, cursor, 0, 0, len(bcd_rvas), bca_rva)
    cursor += 16

    # 5. Write RTTICompleteObjectLocator (24 bytes)
    cursor = align8(cursor)
    col_va = rdata_va + cursor
    col_rva = col_va - image_base
    # signature=1 (x64), offset=0, cdOffset=0, pTypeDescriptor, pClassDescriptor, pSelf
    struct.pack_into("<IIIiii", rdata, cursor, 1, 0, 0, td_rvas[0], chd_rva, col_rva)
    cursor += 24
    return col_va, align8(cursor)


@dataclass
class SyntheticFixture:
    backend: InMemoryBackend
    player_addr: int
    inventory_addr: int
    player_vtable_addr: int
    inventory_vtable_addr: int
    code_addrs: dict[str, int]


def build_inmemory_fixture() -> SyntheticFixture:
    """Construct a complete, deterministic x86-64 InMemoryBackend fixture for instant testing & demos."""
    image_base = 0x140000000
    text_va = image_base + 0x1000
    rdata_va = image_base + 0x3000
    heap_va = 0x200000000

    text = bytearray(0x1000)
    rdata = bytearray(0x2000)
    heap = bytearray(0x2000)

    # Place machine code functions into .text
    code_items = [
        ("Player::Destructor", CODE_PLAYER_DTOR),
        ("Player::GetHealth", CODE_PLAYER_GET_HEALTH),
        ("Player::GetMaxHealth", CODE_PLAYER_GET_MAX_HEALTH),
        ("Player::TakeDamage", CODE_PLAYER_TAKE_DAMAGE),
        ("Player::CheckState", CODE_PLAYER_CHECK_STATE),
        ("Player::TickPhysics", CODE_PLAYER_TICK),
        ("Inventory::GetCapacity", CODE_INV_GET_CAPACITY),
        ("Inventory::GetWeight", CODE_INV_GET_WEIGHT),
    ]
    code_addrs: dict[str, int] = {}
    off = 0x10
    for name, code in code_items:
        text[off : off + len(code)] = code
        code_addrs[name] = text_va + off
        off = (off + len(code) + 15) & ~15

    # Build authentic MSVC x64 RTTI in .rdata
    cur = 0x20
    player_col_va, cur = _write_msvc_rtti_x64(
        rdata, image_base, rdata_va, cur,
        ".?AVPlayer@Game@@",
        [(".?AVCombatActor@Game@@", 0), (".?AVEntity@Game@@", 0)],
    )
    inv_col_va, cur = _write_msvc_rtti_x64(
        rdata, image_base, rdata_va, cur,
        ".?AVInventory@Game@@",
        [(".?AVComponent@Game@@", 0)],
    )

    # Place vtables right after RTTI (with COL pointer at vtable[-1]!)
    cur = (cur + 15) & ~15
    struct.pack_into("<Q", rdata, cur, player_col_va)
    player_vt_va = rdata_va + cur + 8
    player_slots = [
        code_addrs["Player::Destructor"],
        code_addrs["Player::GetHealth"],
        code_addrs["Player::GetMaxHealth"],
        code_addrs["Player::TakeDamage"],
        code_addrs["Player::CheckState"],
        code_addrs["Player::TickPhysics"],
    ]
    for i, fn in enumerate(player_slots):
        struct.pack_into("<Q", rdata, cur + 8 + i * 8, fn)
    cur += 8 + len(player_slots) * 8 + 16

    struct.pack_into("<Q", rdata, cur, inv_col_va)
    inv_vt_va = rdata_va + cur + 8
    inv_slots = [
        code_addrs["Inventory::GetCapacity"],
        code_addrs["Inventory::GetWeight"],
    ]
    for i, fn in enumerate(inv_slots):
        struct.pack_into("<Q", rdata, cur + 8 + i * 8, fn)
    cur += 8 + len(inv_slots) * 8 + 16

    # C-string label in .rdata
    inv_label_va = rdata_va + cur
    label_bytes = b"Backpack_Epic\x00"
    rdata[cur : cur + len(label_bytes)] = label_bytes
    cur += (len(label_bytes) + 7) & ~7

    guild1_va = rdata_va + cur
    g1 = b"Vanguard\x00"
    rdata[cur : cur + len(g1)] = g1
    cur += (len(g1) + 7) & ~7

    guild2_va = rdata_va + cur
    g2 = b"ApexGuild\x00"
    rdata[cur : cur + len(g2)] = g2

    # Build heap objects:
    # 1. Player #0 @ heap_va + 0x000 (size 0xA0; guild_tag @ +0x88 is nullptr, entity_id @ +0x90 is 0)
    # 2. Inventory @ heap_va + 0x200 (size 0x40)
    # 3. std::vector<uint32_t> backing storage @ heap_va + 0x400
    # 4. Sibling Player #1 @ heap_va + 0x600 (has non-null guild_tag @ +0x88, team_id=2, entity_id=1002)
    # 5. Sibling Player #2 @ heap_va + 0x800 (has non-null guild_tag @ +0x88, team_id=3, entity_id=1003)
    player_addr = heap_va + 0x000
    inv_addr = heap_va + 0x200
    vec_data_addr = heap_va + 0x400
    player1_addr = heap_va + 0x600
    player2_addr = heap_va + 0x800

    # Vector backing array: 4 item IDs
    struct.pack_into("<4I", heap, 0x400, 101, 205, 309, 412)

    # Inventory object @ 0x200
    struct.pack_into("<Q", heap, 0x200 + 0x00, inv_vt_va)        # vtable
    struct.pack_into("<I", heap, 0x200 + 0x10, 32)               # capacity (int32)
    struct.pack_into("<f", heap, 0x200 + 0x14, 14.75)            # carry_weight (float)
    struct.pack_into("<Q", heap, 0x200 + 0x18, inv_label_va)     # const char* label

    # Player #0 @ 0x000
    struct.pack_into("<Q", heap, 0x00, player_vt_va)             # +0x00 vtable
    # +0x08..+0x17: unobserved 16-byte padding
    struct.pack_into("<f", heap, 0x18, 87.5)                     # +0x18 float health
    struct.pack_into("<f", heap, 0x1C, 100.0)                    # +0x1C float max_health
    struct.pack_into("<I", heap, 0x20, 1)                        # +0x20 uint32_t team_id
    struct.pack_into("<I", heap, 0x24, 0x00000005)               # +0x24 uint32_t flags
    struct.pack_into("<Q", heap, 0x28, inv_addr)                 # +0x28 Inventory* inv_ptr
    struct.pack_into("<3f", heap, 0x30, 12.5, 64.0, -8.25)       # +0x30 Vec3 position
    struct.pack_into("<B", heap, 0x40, 1)                        # +0x40 bool is_alive
    struct.pack_into("<I", heap, 0x48, 42)                       # +0x48 std::atomic<uint32_t> tick_counter
    # +0x50 MSVC x64 std::string SSO ("Valeria", size=7, res=15)
    heap[0x50 : 0x58] = b"Valeria\x00"
    struct.pack_into("<QQ", heap, 0x60, 7, 15)
    # +0x70 std::vector<uint32_t> (4 items, capacity 8)
    struct.pack_into("<QQQ", heap, 0x70, vec_data_addr, vec_data_addr + 16, vec_data_addr + 32)

    # Sibling Player #1 @ 0x600 & Player #2 @ 0x800 (for Multi-Instance Consensus!)
    heap[0x600 : 0x6A0] = heap[0x000 : 0x0A0]
    struct.pack_into("<f", heap, 0x600 + 0x18, 45.0)
    struct.pack_into("<I", heap, 0x600 + 0x20, 2)
    struct.pack_into("<Q", heap, 0x600 + 0x88, guild1_va)        # nullable const char* guild_tag
    struct.pack_into("<I", heap, 0x600 + 0x90, 1002)             # unique entity_id

    heap[0x800 : 0x8A0] = heap[0x000 : 0x0A0]
    struct.pack_into("<f", heap, 0x800 + 0x18, 12.0)
    struct.pack_into("<I", heap, 0x800 + 0x20, 3)
    struct.pack_into("<Q", heap, 0x800 + 0x88, guild2_va)
    struct.pack_into("<I", heap, 0x800 + 0x90, 1003)

    backend = InMemoryBackend(arch=Arch.X86_64, pid=4242)
    backend.add_module(
        ModuleInfo(
            name="DemoGame.exe",
            path="C:\\Demo\\DemoGame.exe",
            base=image_base,
            size=0x5000,
            sections=[
                SectionInfo(".text", text_va, 0x1000, readable=True, writable=False, executable=True),
                SectionInfo(".rdata", rdata_va, 0x2000, readable=True, writable=False, executable=False),
            ],
        )
    )
    backend.add_segment(text_va, text, readable=True, writable=False, executable=True, region_type="IMAGE", module_name="DemoGame.exe")
    backend.add_segment(rdata_va, rdata, readable=True, writable=False, executable=False, region_type="IMAGE", module_name="DemoGame.exe")
    backend.add_segment(heap_va, heap, readable=True, writable=True, executable=False, region_type="HEAP")

    # Add realistic recorded dynamic trace events
    events: list[AccessEvent] = []
    for i in range(60):
        events.append(AccessEvent(
            timestamp_ns=i * 1000, thread_id=101,
            ip=code_addrs["Player::TakeDamage"], module_offset=backend.format_module_offset(code_addrs["Player::TakeDamage"]),
            base_addr=player_addr, effective_addr=player_addr + 0x18, offset=0x18, size=4,
            kind=AccessKind.WRITE if i % 4 == 0 else AccessKind.READ,
            mnemonic="subss" if i % 4 == 0 else "movss", op_str="xmm0, dword ptr [rcx + 0x18]",
            insn_bytes=CODE_PLAYER_TAKE_DAMAGE[:5], inferred_kind=TypeKind.FLOAT,
        ))
    for i in range(30):
        events.append(AccessEvent(
            timestamp_ns=i * 2000, thread_id=101,
            ip=code_addrs["Player::TakeDamage"] + 14, module_offset=backend.format_module_offset(code_addrs["Player::TakeDamage"] + 14),
            base_addr=player_addr, effective_addr=player_addr + 0x1C, offset=0x1C, size=4,
            kind=AccessKind.READ, mnemonic="comiss", op_str="xmm0, dword ptr [rcx + 0x1C]",
            inferred_kind=TypeKind.FLOAT,
        ))
    for i in range(25):
        events.append(AccessEvent(
            timestamp_ns=i * 2500, thread_id=101,
            ip=code_addrs["Player::CheckState"], module_offset=backend.format_module_offset(code_addrs["Player::CheckState"]),
            base_addr=player_addr, effective_addr=player_addr + 0x20, offset=0x20, size=4,
            kind=AccessKind.READ, mnemonic="cmp", op_str="dword ptr [rcx + 0x20], 1",
            compare_imm=1, inferred_kind=TypeKind.UINT32,
        ))
    for i in range(20):
        events.append(AccessEvent(
            timestamp_ns=i * 3000, thread_id=101,
            ip=code_addrs["Player::CheckState"] + 4, module_offset=backend.format_module_offset(code_addrs["Player::CheckState"] + 4),
            base_addr=player_addr, effective_addr=player_addr + 0x24, offset=0x24, size=4,
            kind=AccessKind.READ, mnemonic="test", op_str="dword ptr [rcx + 0x24], 4",
            compare_imm=4, inferred_kind=TypeKind.BITFLAGS,
        ))
    for i in range(42):
        events.append(AccessEvent(
            timestamp_ns=i * 1500, thread_id=101,
            ip=code_addrs["Player::TickPhysics"] + 48, module_offset=backend.format_module_offset(code_addrs["Player::TickPhysics"] + 48),
            base_addr=player_addr, effective_addr=player_addr + 0x28, offset=0x28, size=8,
            kind=AccessKind.READ, mnemonic="mov", op_str="rax, qword ptr [rcx + 0x28]",
            inferred_kind=TypeKind.POINTER,
        ))
    for i in range(15):
        events.append(AccessEvent(
            timestamp_ns=i * 4000, thread_id=101,
            ip=code_addrs["Player::TickPhysics"] + 43, module_offset=backend.format_module_offset(code_addrs["Player::TickPhysics"] + 43),
            base_addr=player_addr, effective_addr=player_addr + 0x48, offset=0x48, size=4,
            kind=AccessKind.ATOMIC_RMW, mnemonic="lock xadd", op_str="dword ptr [rcx + 0x48], eax",
            inferred_kind=TypeKind.ATOMIC,
        ))

    backend.add_events(events)
    return SyntheticFixture(
        backend=backend,
        player_addr=player_addr,
        inventory_addr=inv_addr,
        player_vtable_addr=player_vt_va,
        inventory_vtable_addr=inv_vt_va,
        code_addrs=code_addrs,
    )


def run_live_windows_target(lifetime_s: float = 20.0) -> None:
    """Run a live Windows x64 process with REAL VirtualAlloc RX machine code, RTTI, and active mutations."""
    if sys.platform != "win32":
        raise RuntimeError("Live Windows demo target requires Windows.")

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    k32.VirtualProtect.restype = ctypes.c_int
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
    k32.VirtualFree.restype = ctypes.c_int

    MEM_COMMIT_RESERVE = 0x3000
    PAGE_READWRITE = 0x04
    PAGE_EXECUTE_READ = 0x20
    PAGE_READONLY = 0x02

    # Allocate contiguous 3-page synthetic image (base + 0x0000 = text, +0x1000 = rdata) + separate heap page!
    image_base = k32.VirtualAlloc(None, 0x3000, MEM_COMMIT_RESERVE, PAGE_READWRITE)
    heap_base = k32.VirtualAlloc(None, 0x2000, MEM_COMMIT_RESERVE, PAGE_READWRITE)
    if not image_base or not heap_base:
        raise OSError("VirtualAlloc failed")

    text_va = image_base + 0x0000
    rdata_va = image_base + 0x1000

    text = bytearray(0x1000)
    rdata = bytearray(0x2000)
    heap = bytearray(0x2000)

    # Lay out machine code
    code_items = [
        ("Player::Destructor", CODE_PLAYER_DTOR),
        ("Player::GetHealth", CODE_PLAYER_GET_HEALTH),
        ("Player::GetMaxHealth", CODE_PLAYER_GET_MAX_HEALTH),
        ("Player::TakeDamage", CODE_PLAYER_TAKE_DAMAGE),
        ("Player::CheckState", CODE_PLAYER_CHECK_STATE),
        ("Player::TickPhysics", CODE_PLAYER_TICK),
        ("Inventory::GetCapacity", CODE_INV_GET_CAPACITY),
        ("Inventory::GetWeight", CODE_INV_GET_WEIGHT),
    ]
    code_addrs: dict[str, int] = {}
    off = 0x10
    for name, code in code_items:
        text[off : off + len(code)] = code
        code_addrs[name] = text_va + off
        off = (off + len(code) + 15) & ~15

    # Lay out MSVC x64 RTTI + vtables in rdata
    cur = 0x20
    player_col_va, cur = _write_msvc_rtti_x64(
        rdata, image_base, rdata_va, cur,
        ".?AVPlayer@Game@@",
        [(".?AVCombatActor@Game@@", 0), (".?AVEntity@Game@@", 0)],
    )
    inv_col_va, cur = _write_msvc_rtti_x64(
        rdata, image_base, rdata_va, cur,
        ".?AVInventory@Game@@",
        [(".?AVComponent@Game@@", 0)],
    )

    cur = (cur + 15) & ~15
    struct.pack_into("<Q", rdata, cur, player_col_va)
    player_vt_va = rdata_va + cur + 8
    for i, k in enumerate([
        "Player::Destructor", "Player::GetHealth", "Player::GetMaxHealth",
        "Player::TakeDamage", "Player::CheckState", "Player::TickPhysics",
    ]):
        struct.pack_into("<Q", rdata, cur + 8 + i * 8, code_addrs[k])
    cur += 8 + 6 * 8 + 16

    struct.pack_into("<Q", rdata, cur, inv_col_va)
    inv_vt_va = rdata_va + cur + 8
    for i, k in enumerate(["Inventory::GetCapacity", "Inventory::GetWeight"]):
        struct.pack_into("<Q", rdata, cur + 8 + i * 8, code_addrs[k])
    cur += 8 + 2 * 8 + 16

    inv_label_va = rdata_va + cur
    lbl = b"Backpack_Epic\x00"
    rdata[cur : cur + len(lbl)] = lbl
    cur += (len(lbl) + 7) & ~7

    guild1_va = rdata_va + cur
    g1 = b"Vanguard\x00"
    rdata[cur : cur + len(g1)] = g1
    cur += (len(g1) + 7) & ~7

    guild2_va = rdata_va + cur
    g2 = b"ApexGuild\x00"
    rdata[cur : cur + len(g2)] = g2

    # Lay out Player @ heap_base + 0x000, Inventory @ +0x200, sibling Players @ +0x600 & +0x800
    player_addr = heap_base + 0x000
    inv_addr = heap_base + 0x200
    vec_data_addr = heap_base + 0x400

    struct.pack_into("<4I", heap, 0x400, 101, 205, 309, 412)
    struct.pack_into("<Q", heap, 0x200 + 0x00, inv_vt_va)
    struct.pack_into("<I", heap, 0x200 + 0x10, 32)
    struct.pack_into("<f", heap, 0x200 + 0x14, 14.75)
    struct.pack_into("<Q", heap, 0x200 + 0x18, inv_label_va)

    struct.pack_into("<Q", heap, 0x00, player_vt_va)
    struct.pack_into("<f", heap, 0x18, 95.0)
    struct.pack_into("<f", heap, 0x1C, 100.0)
    struct.pack_into("<I", heap, 0x20, 1)
    struct.pack_into("<I", heap, 0x24, 0x00000005)
    struct.pack_into("<Q", heap, 0x28, inv_addr)
    struct.pack_into("<3f", heap, 0x30, 10.0, 50.0, -5.0)
    struct.pack_into("<B", heap, 0x40, 1)
    struct.pack_into("<I", heap, 0x48, 1)
    heap[0x50 : 0x58] = b"Valeria\x00"
    struct.pack_into("<QQ", heap, 0x60, 7, 15)
    struct.pack_into("<QQQ", heap, 0x70, vec_data_addr, vec_data_addr + 16, vec_data_addr + 32)

    # Sibling Player #1 & #2 sharing player_vt_va with nullable guild_tag @ +0x88
    heap[0x600 : 0x6A0] = heap[0x000 : 0x0A0]
    struct.pack_into("<f", heap, 0x600 + 0x18, 45.0)
    struct.pack_into("<I", heap, 0x600 + 0x20, 2)
    struct.pack_into("<Q", heap, 0x600 + 0x88, guild1_va)
    struct.pack_into("<I", heap, 0x600 + 0x90, 1002)

    heap[0x800 : 0x8A0] = heap[0x000 : 0x0A0]
    struct.pack_into("<f", heap, 0x800 + 0x18, 12.0)
    struct.pack_into("<I", heap, 0x800 + 0x20, 3)
    struct.pack_into("<Q", heap, 0x800 + 0x88, guild2_va)
    struct.pack_into("<I", heap, 0x800 + 0x90, 1003)

    ctypes.memmove(text_va, bytes(text), len(text))
    ctypes.memmove(rdata_va, bytes(rdata), len(rdata))
    ctypes.memmove(heap_base, bytes(heap), len(heap))

    # Enforce W^X: lock .text to PAGE_EXECUTE_READ and .rdata to PAGE_READONLY!
    old_prot = ctypes.c_uint32(0)
    k32.VirtualProtect(text_va, 0x1000, PAGE_EXECUTE_READ, ctypes.byref(old_prot))
    k32.VirtualProtect(rdata_va, 0x2000, PAGE_READONLY, ctypes.byref(old_prot))

    # Create callable CFUNCTYPE wrappers pointing straight at our RX x86-64 virtual methods!
    fn_take_damage = ctypes.CFUNCTYPE(ctypes.c_float, ctypes.c_void_p, ctypes.c_float)(code_addrs["Player::TakeDamage"])
    fn_check_state = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)(code_addrs["Player::CheckState"])
    fn_tick = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_float)(code_addrs["Player::TickPhysics"])
    fn_get_hp = ctypes.CFUNCTYPE(ctypes.c_float, ctypes.c_void_p)(code_addrs["Player::GetHealth"])

    # Announce target metadata on stdout so parent process / user can attach
    info = {
        "pid": os.getpid(),
        "player_addr": hex(player_addr),
        "inventory_addr": hex(inv_addr),
        "player_vtable": hex(player_vt_va),
        "inventory_vtable": hex(inv_vt_va),
    }
    print(json.dumps(info), flush=True)

    stop = False

    def _handle_sig(_s, _f):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    deadline = time.monotonic() + lifetime_s
    step = 0
    try:
        while not stop and time.monotonic() < deadline:
            # Execute REAL x86-64 virtual methods against the live Player object!
            hp = fn_get_hp(player_addr)
            dmg = 0.5 if hp > 20.0 else -75.0
            fn_take_damage(player_addr, dmg)
            fn_check_state(player_addr)
            fn_tick(player_addr, 0.25)
            step += 1
            time.sleep(0.015)
    finally:
        k32.VirtualFree(image_base, 0, 0x8000)
        k32.VirtualFree(heap_base, 0, 0x8000)


if __name__ == "__main__":
    dur = float(sys.argv[1]) if len(sys.argv) > 1 else 20.0
    run_live_windows_target(dur)
