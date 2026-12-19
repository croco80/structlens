"""Self-contained interactive dark-mode HTML memory inspector & pointer-graph report."""

from __future__ import annotations

import html
import json

from structlens.core.models import ObjectGraph, ReconstructedField, ReconstructedStruct, TypeKind
from structlens.exporters.binja_exporter import export_binja_script
from structlens.exporters.cpp_exporter import export_cpp_header
from structlens.exporters.ghidra_exporter import export_ghidra_script
from structlens.exporters.ida_exporter import export_ida_script
from structlens.exporters.reclass_exporter import export_reclass_xml
from structlens.exporters.rust_exporter import export_rust_ffi

_KIND_COLORS: dict[TypeKind, tuple[str, str]] = {
    TypeKind.VTABLE_PTR: ("#a855f7", "VTable"),
    TypeKind.FLOAT: ("#38bdf8", "Float"),
    TypeKind.DOUBLE: ("#0ea5e9", "Double"),
    TypeKind.VEC2: ("#22d3ee", "Math"),
    TypeKind.VEC3: ("#22d3ee", "Math"),
    TypeKind.VEC4: ("#22d3ee", "Math"),
    TypeKind.MAT4X4: ("#06b6d4", "Matrix"),
    TypeKind.POINTER: ("#f59e0b", "Pointer"),
    TypeKind.FUNC_PTR: ("#f97316", "FuncPtr"),
    TypeKind.CSTRING_PTR: ("#10b981", "String"),
    TypeKind.WSTRING_PTR: ("#10b981", "String"),
    TypeKind.INLINE_ASCII: ("#10b981", "String"),
    TypeKind.INLINE_UTF16: ("#10b981", "String"),
    TypeKind.STD_STRING: ("#34d399", "STL"),
    TypeKind.STD_VECTOR: ("#34d399", "STL"),
    TypeKind.STD_SHARED_PTR: ("#fbbf24", "STL Ptr"),
    TypeKind.ATOMIC: ("#f43f5e", "Atomic"),
    TypeKind.BITFLAGS: ("#ec4899", "Flags"),
    TypeKind.BOOL: ("#84cc16", "Bool"),
    TypeKind.ARRAY: ("#6366f1", "Array"),
    TypeKind.PADDING: ("#334155", "Padding"),
}


def _color_for(kind: TypeKind) -> str:
    return _KIND_COLORS.get(kind, ("#60a5fa", "Int"))[0]


def _render_byte_strip(s: ReconstructedStruct) -> str:
    total = max(1, s.total_size)
    blocks: list[str] = []
    for fld in s.fields:
        pct = max(1.2, (fld.size / total) * 100.0)
        color = _color_for(fld.field_type.kind)
        is_pad = fld.field_type.kind == TypeKind.PADDING
        title = (
            f"0x{fld.offset:04X} ({fld.size}B) {fld.field_type.c_type} {fld.name}"
            + (f" | val={fld.sample_values[0]}" if fld.sample_values else "")
        )
        cls = "byte-seg pad" if is_pad else "byte-seg"
        lbl = "" if (is_pad or pct < 5.5) else html.escape(fld.name[:10])
        blocks.append(
            f'<div class="{cls}" style="width:{pct:.2f}%;background:{color}" '
            f'title="{html.escape(title)}">{lbl}</div>'
        )
    return f'<div class="byte-strip">{"".join(blocks)}</div>'


def _render_struct_card(s: ReconstructedStruct, all_names: set[str]) -> str:
    max_rw = max((f.read_count + f.write_count for f in s.fields), default=1) or 1
    rtti_html = ""
    if s.rtti:
        bases = " : " + ", ".join(html.escape(b.name) for b in s.rtti.base_classes) if s.rtti.base_classes else ""
        rtti_html = (
            f'<div class="rtti-badge">RTTI ({html.escape(s.rtti.abi)}): '
            f'<code>{html.escape(s.rtti.demangled_name)}{bases}</code></div>'
        )

    rows: list[str] = []
    for fld in s.fields:
        is_pad = fld.field_type.kind == TypeKind.PADDING
        row_cls = "field-row pad-row" if is_pad else "field-row"
        color = _color_for(fld.field_type.kind)
        rw = fld.read_count + fld.write_count
        heat_pct = int((rw / max_rw) * 100) if rw > 0 else 0

        type_html = f'<span class="type-pill" style="border-color:{color};color:{color}">{html.escape(fld.field_type.c_type)}</span>'
        if fld.child_struct_name and fld.child_struct_name in all_names:
            target_id = f"struct-{html.escape(fld.child_struct_name)}"
            type_html = f'<a class="ptr-link" href="#{target_id}" onclick="jumpStruct(\'{target_id}\')">{type_html} &rarr;</a>'

        val_html = html.escape(fld.sample_values[0]) if fld.sample_values else "—"
        insns_html = ", ".join(f"<code>{html.escape(i)}</code>" for i in fld.observed_instructions[:4])
        if fld.observed_bitmasks:
            masks = " ".join(f'<span class="chip mask">0x{m:X}</span>' for m in fld.observed_bitmasks)
            insns_html = (insns_html + " " + masks).strip()
        if fld.mutation_profile not in ("unknown", ""):
            insns_html += f' <span class="chip prof">{html.escape(fld.mutation_profile)}</span>'

        rw_html = (
            f'<div class="heat-wrap"><span>R:{fld.read_count} W:{fld.write_count}</span>'
            f'<div class="heat-bar"><div style="width:{heat_pct}%"></div></div></div>'
            if rw > 0 else '<span class="muted">—</span>'
        )
        conf_pct = int(round(fld.confidence * 100))
        conf_html = (
            f'<div class="conf-wrap"><span>{conf_pct}%</span>'
            f'<div class="conf-bar"><div style="width:{conf_pct}%"></div></div></div>'
            if conf_pct > 0 else '<span class="muted">pad</span>'
        )

        search_key = html.escape(f"{fld.name} {fld.field_type.c_type} 0x{fld.offset:04x} {val_html}".lower())
        rows.append(
            f'<tr class="{row_cls}" data-search="{search_key}">'
            f'<td class="mono">0x{fld.offset:04X}</td>'
            f'<td class="mono muted">{fld.size}B</td>'
            f'<td>{type_html}</td>'
            f'<td class="mono strong">{html.escape(fld.name)}</td>'
            f'<td class="mono">{val_html}</td>'
            f'<td>{rw_html}</td>'
            f'<td>{insns_html or "<span class=muted>—</span>"}</td>'
            f'<td>{conf_html}</td>'
            f'</tr>'
        )

    vt_html = ""
    for vt in s.vtables:
        vt_rows: list[str] = []
        for m in vt.methods:
            sig = f"{m.return_type} {m.display_name}({', '.join(m.param_types)})"
            touches = " ".join(
                f'<span class="chip">{html.escape(o)}</span>'
                for o in dict.fromkeys(a["offset"] for a in m.accessed_offsets[:6])
            )
            calls = f'<span class="chip hot">called {m.live_call_count}x</span>' if m.live_call_count > 0 else ""
            disasm = "\n".join(m.disassembly_preview[:8])
            vt_rows.append(
                f'<details class="vt-method">'
                f'<summary><span class="mono muted">+0x{m.slot_offset:02X}</span> '
                f'<code class="vt-sig">{html.escape(sig)}</code> {calls} {touches}</summary>'
                f'<pre class="disasm">{html.escape(disasm or "(no disassembly)")}</pre>'
                f'</details>'
            )
        vt_html += (
            f'<div class="vt-box">'
            f'<h4>VTable @ <code>0x{vt.vtable_addr:X}</code> '
            f'<span class="muted">({html.escape(vt.module_offset)}, {len(vt.methods)} slots)</span></h4>'
            f'{"".join(vt_rows)}</div>'
        )

    return (
        f'<section class="card" id="struct-{html.escape(s.name)}">'
        f'<div class="card-head">'
        f'<div><h2>{html.escape(s.name)}</h2>'
        f'<span class="mono muted">@ 0x{s.base_addr:X} &middot; 0x{s.total_size:X} ({s.total_size} bytes)</span></div>'
        f'{rtti_html}'
        f'</div>'
        f'{_render_byte_strip(s)}'
        f'<div class="table-scroll"><table>'
        f'<thead><tr><th>Offset</th><th>Size</th><th>Type</th><th>Field</th><th>Sample</th><th>Live R/W</th><th>Semantics</th><th>Conf</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
        f'{vt_html}'
        f'</section>'
    )


def export_html_report(graph: ObjectGraph) -> str:
    """Render an interactive, zero-dependency HTML memory map & code exporter report."""
    ordered = graph.ordered_structs()
    root = graph.root or (ordered[-1] if ordered else None)
    all_names = {s.name for s in ordered}
    non_pad_fields = [f for s in ordered for f in s.fields if f.field_type.kind != TypeKind.PADDING]
    avg_conf = int(round((sum(f.confidence for f in non_pad_fields) / max(1, len(non_pad_fields))) * 100))
    total_accesses = sum(s.total_accesses for s in ordered)

    nav_pills = "".join(
        f'<a class="nav-pill" href="#struct-{html.escape(s.name)}" onclick="jumpStruct(\'struct-{html.escape(s.name)}\')">'
        f'{html.escape(s.name)} <span class="muted">0x{s.total_size:X}</span></a>'
        for s in ordered
    )
    cards_html = "".join(_render_struct_card(s, all_names) for s in reversed(ordered))

    code_tabs = {
        "cpp": ("C++20 Header", export_cpp_header(graph, lang="cpp")),
        "rust": ("Rust FFI", export_rust_ffi(graph)),
        "ghidra": ("Ghidra Python", export_ghidra_script(graph)),
        "ida": ("IDAPython", export_ida_script(graph)),
        "binja": ("Binary Ninja", export_binja_script(graph)),
        "reclass": ("ReClass XML", export_reclass_xml(graph)),
        "json": ("JSON IR", json.dumps(graph.to_dict(), indent=2)),
    }
    tab_btns = "".join(
        f'<button class="tab-btn{" active" if i == 0 else ""}" onclick="showTab(\'{k}\', this)">{lbl}</button>'
        for i, (k, (lbl, _)) in enumerate(code_tabs.items())
    )
    tab_panes = "".join(
        f'<pre id="code-{k}" class="code-pane{" active" if i == 0 else ""}">{html.escape(txt)}</pre>'
        for i, (k, (_, txt)) in enumerate(code_tabs.items())
    )

    root_title = html.escape(root.name if root else "StructLens")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>StructLens Report — {root_title}</title>
<style>
:root {{ --bg:#0b1120; --panel:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#94a3b8; --accent:#38bdf8; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:24px; background:var(--bg); color:var(--text); font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif; line-height:1.45; }}
.wrap {{ max-width:1280px; margin:0 auto; }}
header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; margin-bottom:20px; border-bottom:1px solid var(--border); padding-bottom:16px; }}
h1 {{ margin:0; font-size:1.5rem; letter-spacing:-0.02em; }}
h1 span {{ color:var(--accent); }}
.stats {{ display:flex; gap:12px; flex-wrap:wrap; }}
.stat {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:8px 14px; font-size:0.85rem; }}
.stat b {{ display:block; font-size:1.1rem; color:#fff; }}
.toolbar {{ display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:18px; }}
.nav-pill {{ text-decoration:none; color:var(--text); background:var(--panel); border:1px solid var(--border); border-radius:999px; padding:5px 12px; font-size:0.84rem; }}
.nav-pill:hover {{ border-color:var(--accent); }}
#search {{ margin-left:auto; background:var(--panel); border:1px solid var(--border); color:#fff; border-radius:8px; padding:7px 12px; min-width:240px; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:18px; margin-bottom:20px; transition:box-shadow .25s; }}
.card.flash {{ box-shadow:0 0 0 2px var(--accent); }}
.card-head {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-start; gap:10px; margin-bottom:12px; }}
.card-head h2 {{ margin:0 0 4px 0; font-size:1.2rem; }}
.rtti-badge {{ background:#1e1b4b; border:1px solid #4338ca; color:#c7d2fe; padding:5px 10px; border-radius:8px; font-size:0.82rem; }}
.byte-strip {{ display:flex; height:26px; border-radius:8px; overflow:hidden; border:1px solid var(--border); margin-bottom:14px; }}
.byte-seg {{ display:flex; align-items:center; justify-content:center; font-size:0.68rem; font-weight:600; color:#0b1120; overflow:hidden; white-space:nowrap; border-right:1px solid rgba(11,17,32,.35); }}
.byte-seg.pad {{ opacity:.4; color:#cbd5e1; }}
.table-scroll {{ overflow-x:auto; }}
table {{ width:100%; border-collapse:collapse; font-size:0.85rem; }}
th {{ text-align:left; color:var(--muted); font-weight:600; border-bottom:1px solid var(--border); padding:8px 8px; }}
td {{ border-bottom:1px solid #172033; padding:7px 8px; vertical-align:middle; }}
.pad-row {{ opacity:0.55; }}
.mono {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
.strong {{ font-weight:600; color:#f8fafc; }}
.muted {{ color:var(--muted); }}
.type-pill {{ display:inline-block; border:1px solid; border-radius:6px; padding:1px 7px; font-family:ui-monospace,Consolas,monospace; font-size:0.8rem; }}
.ptr-link {{ text-decoration:none; }}
.chip {{ display:inline-block; background:#1e293b; border-radius:5px; padding:1px 6px; font-size:0.74rem; font-family:ui-monospace,Consolas,monospace; color:#cbd5e1; margin-right:3px; }}
.chip.mask {{ background:#500724; color:#f9a8d4; }}
.chip.prof {{ background:#064e3b; color:#6ee7b7; }}
.chip.hot {{ background:#7c2d12; color:#fdba74; }}
.heat-bar,.conf-bar {{ height:5px; width:72px; background:#1f2937; border-radius:999px; overflow:hidden; margin-top:3px; }}
.heat-bar div {{ height:100%; background:#f59e0b; }}
.conf-bar div {{ height:100%; background:#10b981; }}
.vt-box {{ margin-top:14px; border-top:1px solid var(--border); padding-top:12px; }}
.vt-box h4 {{ margin:0 0 8px 0; font-size:0.95rem; }}
.vt-method {{ background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:6px 10px; margin-bottom:6px; }}
.vt-method summary {{ cursor:pointer; display:flex; flex-wrap:wrap; align-items:center; gap:8px; }}
.vt-sig {{ color:#93c5fd; }}
.disasm {{ margin:8px 0 2px 0; padding:8px; background:#020617; border-radius:6px; font-size:0.78rem; color:#cbd5e1; overflow-x:auto; }}
.export-card {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:18px; }}
.tabs {{ display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-bottom:10px; }}
.tab-btn {{ background:#0f172a; color:var(--muted); border:1px solid var(--border); border-radius:8px; padding:6px 12px; cursor:pointer; font-size:0.84rem; }}
.tab-btn.active {{ background:#1e293b; color:#fff; border-color:var(--accent); }}
.copy-btn {{ margin-left:auto; background:var(--accent); color:#0b1120; border:none; border-radius:8px; padding:6px 14px; font-weight:600; cursor:pointer; }}
.code-pane {{ display:none; margin:0; padding:14px; background:#020617; border:1px solid var(--border); border-radius:10px; overflow-x:auto; font-size:0.8rem; max-height:540px; }}
.code-pane.active {{ display:block; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Struct<span>Lens</span> Interactive Memory Map</h1>
      <div class="muted">Live Semantic Struct, RTTI &amp; VTable Reconstructor</div>
    </div>
    <div class="stats">
      <div class="stat"><b>{len(ordered)}</b>Structs</div>
      <div class="stat"><b>{len(non_pad_fields)}</b>Typed Fields</div>
      <div class="stat"><b>{len(graph.edges)}</b>Pointer Edges</div>
      <div class="stat"><b>{total_accesses:,}</b>Live Accesses</div>
      <div class="stat"><b>{avg_conf}%</b>Avg Confidence</div>
    </div>
  </header>

  <div class="toolbar">
    {nav_pills}
    <input id="search" type="search" placeholder="Filter fields (name, type, offset)..." oninput="filterFields(this.value)" />
  </div>

  {cards_html}

  <section class="export-card">
    <div class="tabs">
      {tab_btns}
      <button class="copy-btn" onclick="copyActive()">Copy Code</button>
    </div>
    {tab_panes}
  </section>
</div>
<script>
function jumpStruct(id) {{
  const el = document.getElementById(id);
  if (!el) return;
  el.scrollIntoView({{ behavior: 'smooth', block: 'start' }});
  el.classList.add('flash');
  setTimeout(() => el.classList.remove('flash'), 900);
}}
function filterFields(q) {{
  const term = q.trim().toLowerCase();
  document.querySelectorAll('.field-row').forEach(tr => {{
    tr.style.display = (!term || tr.dataset.search.includes(term)) ? '' : 'none';
  }});
}}
function showTab(key, btn) {{
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.code-pane').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('code-' + key).classList.add('active');
}}
function copyActive() {{
  const pane = document.querySelector('.code-pane.active');
  if (pane && navigator.clipboard) navigator.clipboard.writeText(pane.textContent);
}}
</script>
</body>
</html>
"""
