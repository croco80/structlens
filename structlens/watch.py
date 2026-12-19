"""Live refreshing terminal watch dashboard (`structlens watch`)."""

from __future__ import annotations

import math
import struct
import sys
import time
from typing import Any, Optional, TextIO

from structlens.backends.base import ProcessBackend
from structlens.core.models import ReconstructedField, ReconstructedStruct, TypeKind
from structlens.session import StructLensSession

ANSI_RESET = "\x1b[0m"
ANSI_BOLD = "\x1b[1m"
ANSI_DIM = "\x1b[2m"
ANSI_CYAN = "\x1b[36m"
ANSI_GREEN = "\x1b[32m"
ANSI_YELLOW = "\x1b[33m"
ANSI_MAGENTA = "\x1b[35m"
ANSI_CLEAR = "\x1b[2J\x1b[H"


def format_live_field(
    backend: ProcessBackend,
    raw: bytes,
    fld: ReconstructedField,
) -> str:
    """Decode and format a field's current live value from a fresh memory snapshot."""
    off, sz = fld.offset, fld.size
    if off < 0 or off + sz > len(raw):
        return "<unreadable>"
    chunk = raw[off : off + sz]
    k = fld.field_type.kind

    try:
        if k == TypeKind.FLOAT and sz == 4:
            v = struct.unpack("<f", chunk)[0]
            return f"{v:.4f}" if math.isfinite(v) else f"0x{struct.unpack('<I', chunk)[0]:08X}"
        if k == TypeKind.DOUBLE and sz == 8:
            v = struct.unpack("<d", chunk)[0]
            return f"{v:.6f}" if math.isfinite(v) else f"0x{struct.unpack('<Q', chunk)[0]:016X}"
        if k == TypeKind.VEC2 and sz == 8:
            x, y = struct.unpack("<2f", chunk)
            return f"({x:.2f}, {y:.2f})"
        if k == TypeKind.VEC3 and sz == 12:
            x, y, z = struct.unpack("<3f", chunk)
            return f"({x:.2f}, {y:.2f}, {z:.2f})"
        if k == TypeKind.VEC4 and sz == 16:
            x, y, z, w = struct.unpack("<4f", chunk)
            return f"({x:.2f}, {y:.2f}, {z:.2f}, {w:.2f})"
        if k == TypeKind.BOOL:
            return "true" if chunk[0] != 0 else "false"
        if k == TypeKind.BITFLAGS:
            fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}.get(sz, "<I")
            return f"0x{struct.unpack(fmt, chunk)[0]:08X}"
        if k in (TypeKind.INT8, TypeKind.INT16, TypeKind.INT32, TypeKind.INT64):
            fmt = {1: "<b", 2: "<h", 4: "<i", 8: "<q"}[sz]
            return str(struct.unpack(fmt, chunk)[0])
        if k in (TypeKind.UINT8, TypeKind.UINT16, TypeKind.UINT32, TypeKind.UINT64, TypeKind.ATOMIC):
            fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}.get(sz, "<I")
            return str(struct.unpack(fmt, chunk)[0])
        if k in (TypeKind.POINTER, TypeKind.VTABLE_PTR, TypeKind.FUNC_PTR):
            ptr = struct.unpack("<Q" if sz == 8 else "<I", chunk)[0]
            if ptr == 0:
                return "nullptr"
            tag = f" ({fld.child_struct_name})" if fld.child_struct_name else ""
            return f"0x{ptr:X}{tag}"
        if k == TypeKind.CSTRING_PTR:
            ptr = struct.unpack("<Q" if sz == 8 else "<I", chunk)[0]
            if ptr == 0:
                return "nullptr"
            s = backend.read_cstring(ptr, max_len=48)
            return f'"{s}"' if s is not None else f"0x{ptr:X}"
        if k == TypeKind.WSTRING_PTR:
            ptr = struct.unpack("<Q" if sz == 8 else "<I", chunk)[0]
            if ptr == 0:
                return "nullptr"
            s = backend.read_wstring(ptr, max_chars=32)
            return f'L"{s}"' if s is not None else f"0x{ptr:X}"
        if k == TypeKind.STD_STRING and sz >= 24:
            if "MsvcStdString" in fld.field_type.c_type and sz >= 32:
                mysize, myres = struct.unpack_from("<QQ", chunk, 16)
                if myres == 15 and mysize < 16:
                    return f'"{chunk[:mysize].decode("utf-8", errors="replace")}" (len={mysize})'
                p = struct.unpack_from("<Q", chunk, 0)[0]
                s = backend.read_cstring(p, max_len=48) if p else None
                return f'"{s}" (len={mysize})' if s is not None else f"len={mysize}"
            return f"std::string({sz}B)"
        if k == TypeKind.STD_VECTOR and sz >= 24:
            b, e, c = struct.unpack_from("<QQQ", chunk, 0)
            used = max(0, e - b)
            return f"[{used}B @ 0x{b:X}]"
        if k == TypeKind.STD_SHARED_PTR and sz >= 16:
            p, cb = struct.unpack_from("<QQ", chunk, 0)
            return f"ptr=0x{p:X} cb=0x{cb:X}"
        if k == TypeKind.INLINE_ASCII:
            nul = chunk.find(b"\x00")
            txt = (chunk[:nul] if nul != -1 else chunk).decode("ascii", errors="replace")
            return f'"{txt[:32]}"'
    except Exception:
        pass
    return chunk[:8].hex()


def render_watch_frame(
    struct_obj: ReconstructedStruct,
    curr_values: dict[int, str],
    prev_values: dict[int, str],
    change_counts: dict[int, int],
    tick: int,
    pid: int,
    use_ansi: bool = True,
) -> str:
    c_bold = ANSI_BOLD if use_ansi else ""
    c_dim = ANSI_DIM if use_ansi else ""
    c_cyan = ANSI_CYAN if use_ansi else ""
    c_yellow = ANSI_YELLOW if use_ansi else ""
    c_green = ANSI_GREEN if use_ansi else ""
    c_rst = ANSI_RESET if use_ansi else ""

    lines: list[str] = [
        f"{c_bold}{c_cyan}StructLens Watch{c_rst}  "
        f"PID={pid}  {c_bold}{struct_obj.name}{c_rst} @ 0x{struct_obj.base_addr:X}  "
        f"(size=0x{struct_obj.total_size:X})  frame #{tick}",
        "-" * 96,
        f"{'OFFSET':<8} {'TYPE':<22} {'FIELD':<24} {'LIVE VALUE':<28} {'CHANGES'}",
        "-" * 96,
    ]
    for fld in struct_obj.fields:
        if fld.field_type.kind == TypeKind.PADDING:
            continue
        val = curr_values.get(fld.offset, "—")
        prev = prev_values.get(fld.offset)
        changed = prev is not None and prev != val
        cnt = change_counts.get(fld.offset, 0)

        color = c_yellow if changed else (c_green if cnt > 0 else "")
        delta_mark = " *" if changed else ""
        lines.append(
            f"{c_dim}0x{fld.offset:04X}{c_rst}   "
            f"{fld.field_type.c_type[:21]:<22} "
            f"{fld.name[:23]:<24} "
            f"{color}{val[:27]:<28}{c_rst} "
            f"{cnt}{delta_mark}"
        )
    lines.append("-" * 96)
    return "\n".join(lines)


def watch_object(
    session: StructLensSession,
    addr: int,
    size: int = 0x100,
    interval_s: float = 0.25,
    iterations: int = 0,
    use_ansi: bool = True,
    clear_screen: bool = True,
    stream: Optional[TextIO] = None,
) -> dict[str, Any]:
    """Run a live refreshing field watch loop over a reconstructed object."""
    out = stream or sys.stdout
    graph = session.inspect_object(addr=addr, size=size, max_depth=1)
    s_obj = graph.structs.get(addr)
    if s_obj is None:
        raise RuntimeError(f"Could not read object memory at {hex(addr)}")

    prev_values: dict[int, str] = {}
    change_counts: dict[int, int] = {}
    tick = 0

    try:
        while True:
            tick += 1
            raw = session.backend.read_memory(addr, s_obj.total_size)
            if not raw:
                break
            curr_values: dict[int, str] = {}
            for fld in s_obj.fields:
                if fld.field_type.kind == TypeKind.PADDING:
                    continue
                val = format_live_field(session.backend, raw, fld)
                curr_values[fld.offset] = val
                if fld.offset in prev_values and prev_values[fld.offset] != val:
                    change_counts[fld.offset] = change_counts.get(fld.offset, 0) + 1

            frame = render_watch_frame(
                s_obj, curr_values, prev_values, change_counts, tick, session.backend.pid, use_ansi=use_ansi
            )
            if clear_screen and use_ansi:
                out.write(ANSI_CLEAR)
            out.write(frame + "\n")
            out.flush()

            prev_values = curr_values
            if iterations > 0 and tick >= iterations:
                break
            time.sleep(max(0.02, interval_s))
    except KeyboardInterrupt:
        pass

    return {
        "frames": tick,
        "struct": s_obj.name,
        "changed_fields": {
            hex(off): cnt for off, cnt in sorted(change_counts.items()) if cnt > 0
        },
    }
