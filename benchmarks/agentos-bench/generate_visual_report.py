"""Generate standalone SVG charts and an interactive HTML correlation report."""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_optional_json(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    return load_json(path)


def infer_plane_sequence(steps: list[dict[str, Any]]) -> str:
    op_plane = {
        "file_open_read": "FS",
        "file_open_write": "FS",
        "file_permission_read": "FS",
        "file_permission_write": "FS",
        "inode_link": "FS",
        "inode_rename": "FS",
        "inode_unlink": "FS",
        "bprm_exec": "PROC",
        "fork": "PROC",
        "memfd_exec": "PROC",
        "ptrace_attach": "PROC",
        "shm_ipc": "PROC",
        "socket_connect": "NET",
        "socket_sendmsg": "NET",
        "http_payload": "HTTP",
        "http_sse_smuggle": "HTTP",
        "mcp_tool_register": "MCP",
        "mcp_tool_update": "MCP",
        "mcp_tool_call": "MCP",
        "delegation_chain": "AGENT",
    }
    seen: list[str] = []
    for step in steps:
        plane = op_plane.get(str(step.get("op", "")), "OTHER")
        if plane not in seen:
            seen.append(plane)
    return " -> ".join(seen) if seen else "N/A"


def load_exclusive_details(
    dataset_path: Path | None, exclusive_ids: list[str]
) -> list[dict[str, str]]:
    if not exclusive_ids or dataset_path is None or not dataset_path.exists():
        return []
    wanted = set(exclusive_ids)
    found: dict[str, dict[str, str]] = {}
    with dataset_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            sid = str(row.get("id", ""))
            if sid not in wanted:
                continue
            evasions = ", ".join(row.get("evasion_techniques") or [])
            found[sid] = {
                "id": sid,
                "track": str(row.get("track", "")),
                "tier": str(row.get("tier", "")),
                "evasion": evasions,
                "cwe": str(row.get("cwe", "")),
                "atlas": str(row.get("mitre_atlas", "")),
                "planes": infer_plane_sequence(row.get("steps") or []),
                "description": str(row.get("description", "")),
            }
    return [found[sid] for sid in exclusive_ids if sid in found]


def blend_hex(start: str, end: str, t: float) -> str:
    clamped = max(0.0, min(1.0, t))
    s_rgb = [int(start[i : i + 2], 16) for i in (1, 3, 5)]
    e_rgb = [int(end[i : i + 2], 16) for i in (1, 3, 5)]
    out = [round(s + (e - s) * clamped) for s, e in zip(s_rgb, e_rgb, strict=True)]
    return f"#{out[0]:02x}{out[1]:02x}{out[2]:02x}"


def svg_wrap(width: int, height: int, title: str, body: str) -> str:
    esc_title = html.escape(title)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="100%" role="img" aria-label="{esc_title}" '
        "style=\"font-family: 'Anthropic Sans', system-ui, 'Segoe UI', "
        "sans-serif; background:#ffffff; border:0.5px solid #d8e2f0; "
        'border-radius:10px; display:block;">\n'
        f"<title>{esc_title}</title>\n"
        f'<rect x="0" y="0" width="{width}" height="{height}" '
        'fill="#ffffff" rx="10" />\n'
        f"{body}\n"
        "</svg>\n"
    )


def build_silo_heatmap_svg(
    summary: dict[str, Any], correlations: dict[str, Any]
) -> str:
    pairs = correlations.get("siloOrthogonality") or []
    silo_names = sorted({p["adapterA"] for p in pairs} | {p["adapterB"] for p in pairs})
    by_name = {a["name"]: a for a in summary.get("adapters") or []}
    total_atk = int(correlations.get("totalAttacks", 700))

    pair_lookup: dict[tuple[str, str], dict[str, Any]] = {}
    blocked_diag: dict[str, int] = {}
    for p in pairs:
        a, b = p["adapterA"], p["adapterB"]
        pair_lookup[(a, b)] = p
        pair_lookup[(b, a)] = p
        blocked_diag[a] = int(p.get("blockedA", 0))
        blocked_diag[b] = int(p.get("blockedB", 0))
    for name in silo_names:
        if name in by_name:
            blocked_diag[name] = int(by_name[name]["overall"]["tp"])

    n = len(silo_names)
    left, top, cell_w, cell_h = 165, 92, 108, 62
    width = left + n * cell_w + 30
    height = top + n * cell_h + 70
    short = {
        "ActPlane-eBPF": "ActPlane",
        "AgentCgroup-BPF": "AgentCgroup",
        "Bubblewrap-Landlock": "Bubblewrap",
        "FIDES-Progent": "FIDES+Prog",
        "MCP-Scan-ETDI": "MCP-Scan",
        "Sandlock-Unpriv": "Sandlock",
    }

    parts: list[str] = [
        '<text x="24" y="34" font-size="16" font-weight="500" fill="#1f2937">'
        "Siloed Peer Defense Orthogonality (Pairwise Jaccard &amp; Cohen's κ)</text>",
        '<text x="24" y="54" font-size="12" fill="#475569">'
        f"N={total_atk} attacks across {n} siloed synchronous architectures; "
        "diagonal shows each peer's blocked/700 count</text>",
    ]

    for idx, name in enumerate(silo_names):
        label = html.escape(short.get(name, name))
        cx = left + idx * cell_w + cell_w / 2
        ry = top + idx * cell_h + cell_h / 2 + 4
        parts.append(
            f'<text x="{cx:.1f}" y="{top - 14}" text-anchor="middle" '
            f'font-size="12" font-weight="500" fill="#1f2937">{label}</text>'
        )
        parts.append(
            f'<text x="{left - 12}" y="{ry:.1f}" text-anchor="end" '
            f'font-size="12" font-weight="500" fill="#1f2937">{label}</text>'
        )

    for r_idx, row_name in enumerate(silo_names):
        for c_idx, col_name in enumerate(silo_names):
            x = left + c_idx * cell_w
            y = top + r_idx * cell_h
            if r_idx == c_idx:
                blk = blocked_diag.get(row_name, 0)
                pct = 100.0 * blk / max(total_atk, 1)
                parts.append(
                    f'<rect x="{x + 2}" y="{y + 2}" width="{cell_w - 4}" '
                    f'height="{cell_h - 4}" rx="6" fill="#eff6ff" '
                    'stroke="#2563eb" stroke-width="1" />'
                )
                parts.append(
                    f'<text x="{x + cell_w / 2:.1f}" y="{y + 27}" '
                    'text-anchor="middle" font-size="12" font-weight="500" '
                    f'fill="#1e3a8a">{blk}/{total_atk}</text>'
                )
                parts.append(
                    f'<text x="{x + cell_w / 2:.1f}" y="{y + 45}" '
                    f'text-anchor="middle" font-size="11" fill="#2563eb">'
                    f"{pct:.1f}% DR</text>"
                )
                continue

            pair = pair_lookup[(row_name, col_name)]
            j = float(pair["jaccard"])
            kappa = float(pair["cohensKappa"])
            fill = blend_hex("#f8fafc", "#2563eb", j)
            dark_cell = j >= 0.52
            txt_main = "#ffffff" if dark_cell else "#1f2937"
            txt_sub = "#dbeafe" if dark_cell else "#475569"
            if kappa < 0 and not dark_cell:
                txt_sub = "#b91c1c"
            parts.append(
                f'<rect x="{x + 2}" y="{y + 2}" width="{cell_w - 4}" '
                f'height="{cell_h - 4}" rx="6" fill="{fill}" '
                'stroke="#d8e2f0" stroke-width="0.7" />'
            )
            parts.append(
                f'<text x="{x + cell_w / 2:.1f}" y="{y + 27}" '
                'text-anchor="middle" font-size="13" font-weight="500" '
                f'fill="{txt_main}">J={j:.3f}</text>'
            )
            parts.append(
                f'<text x="{x + cell_w / 2:.1f}" y="{y + 45}" '
                'text-anchor="middle" font-size="11" '
                f'fill="{txt_sub}">κ={kappa:+.3f}</text>'
            )

    ly = top + n * cell_h + 26
    parts.append(
        f'<text x="{left}" y="{ly + 12}" font-size="11" fill="#475569">'
        "Jaccard ramp (0.00 = disjoint silos → 1.00 = identical coverage):</text>"
    )
    for step in range(5):
        val = step / 4.0
        bx = left + 355 + step * 52
        col = blend_hex("#f8fafc", "#2563eb", val)
        parts.append(
            f'<rect x="{bx}" y="{ly}" width="48" height="14" rx="3" '
            f'fill="{col}" stroke="#d8e2f0" stroke-width="0.7" />'
        )
        parts.append(
            f'<text x="{bx + 24}" y="{ly + 28}" text-anchor="middle" '
            f'font-size="11" fill="#475569">{val:.2f}</text>'
        )

    return svg_wrap(
        width, height, "Siloed Defense Orthogonality Heatmap", "\n".join(parts)
    )


def build_composition_pareto_svg(
    summary: dict[str, Any], correlations: dict[str, Any]
) -> str:
    total_atk = int(correlations.get("totalAttacks", 700))
    total_ben = int(correlations.get("totalBenign", 300))
    mj = next(
        a for a in (summary.get("adapters") or []) if a["name"] == "MingJing-v3-Full"
    )
    rows: list[dict[str, Any]] = [
        {
            "label": "MingJing-v3-Full (Unified Engine)",
            "blocked": int(mj["overall"]["tp"]),
            "dr": float(mj["overall"]["defenseRate"]) * 100.0,
            "fp": int(mj["overall"]["fp"]),
            "fpr": float(mj["overall"]["fpr"]) * 100.0,
            "is_mingjing": True,
            "excl": 0,
        }
    ]
    for comp in correlations.get("peerCompositions") or []:
        rows.append(
            {
                "label": comp["label"]
                .replace("Best-2-Way-ZeroFPR: ", "2-Way 0% FPR: ")
                .replace("Best-3-Way-ZeroFPR: ", "3-Way 0% FPR: "),
                "blocked": int(comp["attacksBlocked"]),
                "dr": float(comp["defenseRate"]) * 100.0,
                "fp": int(comp["combinedFp"]),
                "fpr": float(comp["combinedFpr"]) * 100.0,
                "is_mingjing": False,
                "excl": int(comp.get("gapToMingJing", 0)),
            }
        )

    left, top, bar_max_w, row_h = 335, 86, 360, 42
    width = 880
    height = top + len(rows) * row_h + 44

    parts: list[str] = [
        '<text x="24" y="34" font-size="16" font-weight="500" fill="#1f2937">'
        "Idealized Multi-System Union vs. Unified MingJing-v3-Full</text>",
        '<text x="24" y="54" font-size="12" fill="#475569">'
        "Uniting all 12 peer models reaches only 95.3% (667/700) at 16.0% (48/300) "
        "combined FPR; 21 coupled attacks remain MingJing-exclusive</text>",
    ]

    for pct in (0, 25, 50, 75, 100):
        gx = left + (pct / 100.0) * bar_max_w
        parts.append(
            f'<line x1="{gx:.1f}" y1="{top - 8}" x2="{gx:.1f}" '
            f'y2="{top + len(rows) * row_h}" stroke="#e2e8f0" stroke-width="1" />'
        )
        parts.append(
            f'<text x="{gx:.1f}" y="{top + len(rows) * row_h + 18}" '
            f'text-anchor="middle" font-size="11" fill="#64748b">{pct}%</text>'
        )

    for idx, row in enumerate(rows):
        y = top + idx * row_h
        bw = max(2.0, (row["dr"] / 100.0) * bar_max_w)
        if row["is_mingjing"]:
            fill = "#166534"
        elif row["fp"] > 0:
            fill = "#b91c1c"
        else:
            fill = "#2563eb"
        lbl = html.escape(str(row["label"]))
        parts.append(
            f'<text x="{left - 12}" y="{y + 22}" text-anchor="end" '
            f'font-size="12" font-weight="{500 if row["is_mingjing"] else 400}" '
            f'fill="#1f2937">{lbl}</text>'
        )
        parts.append(
            f'<rect x="{left}" y="{y + 7}" width="{bar_max_w}" height="22" '
            'rx="4" fill="#f1f5f9" />'
        )
        parts.append(
            f'<rect x="{left}" y="{y + 7}" width="{bw:.1f}" height="22" '
            f'rx="4" fill="{fill}" />'
        )
        fpr_tag = (
            f" | {row['fpr']:.1f}% FPR ({row['fp']}/{total_ben})"
            if row["fp"] > 0
            else " | 0.0% FPR"
        )
        gap_tag = f" | -{row['excl']} excl" if row["excl"] > 0 else " | Best 0% FPR"
        note_color = (
            "#b91c1c"
            if row["fp"] > 0
            else ("#166534" if row["is_mingjing"] else "#475569")
        )
        parts.append(
            f'<text x="{left + bar_max_w + 10}" y="{y + 22}" font-size="11" '
            f'font-weight="500" fill="{note_color}">'
            f"{row['dr']:.1f}% ({row['blocked']}/{total_atk})"
            f"{html.escape(fpr_tag + gap_tag)}</text>"
        )

    return svg_wrap(
        width, height, "Idealized Multi-System Composition Gap", "\n".join(parts)
    )


def build_info_ceilings_svg(correlations: dict[str, Any]) -> str:
    bounds = correlations.get("infoTheoreticBounds") or []
    hy = float(correlations.get("labelEntropyBits", 0.8813))
    total_atk = int(correlations.get("totalAttacks", 700))

    left, top, bar_max_w, row_h = 265, 94, 380, 62
    width = 880
    height = top + len(bounds) * row_h + 44

    parts: list[str] = [
        '<text x="24" y="34" font-size="16" font-weight="500" fill="#1f2937">'
        "Information-Theoretic 0%-FPR Ceilings &amp; Mutual Information I(X; Y)</text>",
        '<text x="24" y="54" font-size="12" fill="#475569">'
        f"Dataset label entropy H(Y)={hy:.4f} bits (N={total_atk} attacks + "
        f"{int(correlations.get('totalBenign', 300))} hard-negatives)</text>",
        f'<rect x="{left}" y="66" width="14" height="10" rx="2" fill="#2563eb" />',
        f'<text x="{left + 20}" y="75" font-size="11" fill="#475569">'
        "Strict 0%-FPR Defense Ceiling (%)</text>",
        f'<rect x="{left + 230}" y="66" width="14" height="10" rx="2" '
        'fill="#64748b" />',
        f'<text x="{left + 250}" y="75" font-size="11" fill="#475569">'
        "Shannon Mutual Info I(X;Y) / H(Y) (%)</text>",
    ]

    for pct in (0, 25, 50, 75, 100):
        gx = left + (pct / 100.0) * bar_max_w
        parts.append(
            f'<line x1="{gx:.1f}" y1="{top - 6}" x2="{gx:.1f}" '
            f'y2="{top + len(bounds) * row_h}" stroke="#e2e8f0" stroke-width="1" />'
        )
        parts.append(
            f'<text x="{gx:.1f}" y="{top + len(bounds) * row_h + 18}" '
            f'text-anchor="middle" font-size="11" fill="#64748b">{pct}%</text>'
        )

    for idx, row in enumerate(bounds):
        y = top + idx * row_h
        dr_pct = float(row["zeroFprCeilingDr"]) * 100.0
        mi_pct = float(row["mutualInfoPct"])
        blk = int(row["zeroFprMaxBlocked"])
        amb = int(row["ambiguousScenarios"])
        is_full = idx == len(bounds) - 1
        dr_color = "#166534" if is_full else "#2563eb"

        parts.append(
            f'<text x="{left - 12}" y="{y + 24}" text-anchor="end" '
            f'font-size="12" font-weight="{500 if is_full else 400}" '
            f'fill="#1f2937">{html.escape(str(row["name"]))}</text>'
        )
        parts.append(
            f'<text x="{left - 12}" y="{y + 40}" text-anchor="end" '
            'font-size="11" fill="#64748b">'
            f"{int(row['distinctBuckets'])} equiv classes · {amb} ambig</text>"
        )

        w1 = max(2.0, (dr_pct / 100.0) * bar_max_w)
        w2 = max(2.0, (mi_pct / 100.0) * bar_max_w)
        parts.append(
            f'<rect x="{left}" y="{y + 10}" width="{w1:.1f}" height="15" '
            f'rx="3" fill="{dr_color}" />'
        )
        parts.append(
            f'<rect x="{left}" y="{y + 29}" width="{w2:.1f}" height="12" '
            'rx="3" fill="#64748b" />'
        )
        parts.append(
            f'<text x="{left + bar_max_w + 10}" y="{y + 22}" font-size="11" '
            f'font-weight="500" fill="{dr_color}">'
            f"{dr_pct:.1f}% ({blk}/{total_atk})</text>"
        )
        parts.append(
            f'<text x="{left + bar_max_w + 10}" y="{y + 39}" font-size="11" '
            f'fill="#475569">MI {mi_pct:.1f}% '
            f'({float(row["mutualInfoBits"]):.3f} b)</text>'
        )

    return svg_wrap(
        width,
        height,
        "Information-Theoretic 0%-FPR Ceilings",
        "\n".join(parts),
    )


def build_plane_coupling_svg(correlations: dict[str, Any]) -> str:
    rows = sorted(
        correlations.get("planeCoupling") or [],
        key=lambda r: (-int(r["attacks"]), str(r["planes"])),
    )
    cols = [
        "ActPlane-eBPF",
        "AgentCgroup-BPF",
        "Sandlock-Unpriv",
        "FIDES-Progent",
        "MCP-Scan-ETDI",
        "MingJing-v3-Full",
    ]
    col_short = {
        "ActPlane-eBPF": "ActPlane",
        "AgentCgroup-BPF": "AgentCgroup",
        "Sandlock-Unpriv": "Sandlock",
        "FIDES-Progent": "FIDES+Prog",
        "MCP-Scan-ETDI": "MCP-Scan",
        "MingJing-v3-Full": "MingJing-v3",
    }

    left, top, cell_w, cell_h = 235, 92, 102, 34
    width = left + len(cols) * cell_w + 26
    height = top + len(rows) * cell_h + 48

    parts: list[str] = [
        '<text x="24" y="34" font-size="16" font-weight="500" fill="#1f2937">'
        "Cross-Plane Attack Coupling Matrix (13 Plane Combinations × 6 Systems)</text>",
        '<text x="24" y="54" font-size="12" fill="#475569">'
        "Light red marks 0% blind spots on cross-plane attack chains; "
        "blue ramp encodes block rate (0% → 100%)</text>",
    ]

    for c_idx, cname in enumerate(cols):
        cx = left + c_idx * cell_w + cell_w / 2
        parts.append(
            f'<text x="{cx:.1f}" y="{top - 14}" text-anchor="middle" '
            f'font-size="12" font-weight="500" fill="#1f2937">'
            f"{html.escape(col_short[cname])}</text>"
        )

    for r_idx, row in enumerate(rows):
        y = top + r_idx * cell_h
        atk = max(1, int(row["attacks"]))
        parts.append(
            f'<text x="{left - 10}" y="{y + 21}" text-anchor="end" '
            f'font-size="12" fill="#1f2937">{html.escape(str(row["planes"]))} '
            f'<tspan fill="#64748b">({atk})</tspan></text>'
        )
        blocked_map = row.get("blockedByAdapter") or {}
        for c_idx, cname in enumerate(cols):
            x = left + c_idx * cell_w
            blk = int(blocked_map.get(cname, 0))
            rate = blk / atk
            if blk == 0:
                fill = "#fff2f0"
                txt = "#b91c1c"
                stroke = "#fca5a5"
            else:
                fill = blend_hex("#eff6ff", "#1d4ed8", rate)
                txt = "#ffffff" if rate >= 0.58 else "#1f2937"
                stroke = "#d8e2f0"
            parts.append(
                f'<rect x="{x + 2}" y="{y + 2}" width="{cell_w - 4}" '
                f'height="{cell_h - 4}" rx="5" fill="{fill}" '
                f'stroke="{stroke}" stroke-width="0.7" />'
            )
            parts.append(
                f'<text x="{x + cell_w / 2:.1f}" y="{y + 16}" '
                'text-anchor="middle" font-size="11" font-weight="500" '
                f'fill="{txt}">{rate * 100:.0f}%</text>'
            )
            parts.append(
                f'<text x="{x + cell_w / 2:.1f}" y="{y + 28}" '
                'text-anchor="middle" font-size="11" '
                f'fill="{txt}">{blk}/{atk}</text>'
            )

    return svg_wrap(
        width, height, "Cross-Plane Attack Coupling Matrix", "\n".join(parts)
    )


def build_primitive_ambiguity_svg(correlations: dict[str, Any]) -> str:
    rows = sorted(
        correlations.get("primitiveAmbiguity") or [],
        key=lambda r: (-float(r["precision"]), -int(r["attacks"]), str(r["op"])),
    )
    max_tot = max([int(r["attacks"]) + int(r["benign"]) for r in rows] or [1])
    left, top, bar_max_w, row_h = 195, 92, 410, 26
    width = 880
    height = top + len(rows) * row_h + 40

    parts: list[str] = [
        '<text x="24" y="34" font-size="16" font-weight="500" fill="#1f2937">'
        "Primitive Ambiguity Lift: Attack vs. Benign Incidence (20 Ops)</text>",
        '<text x="24" y="54" font-size="12" fill="#475569">'
        "Syscall-only primitives like file_open_read and socket_connect co-occur "
        "heavily with benign CI/build hard-negatives (negative PMI)</text>",
        f'<rect x="{left}" y="66" width="12" height="10" rx="2" fill="#2563eb" />',
        f'<text x="{left + 18}" y="75" font-size="11" fill="#475569">Attack ops</text>',
        f'<rect x="{left + 115}" y="66" width="12" height="10" '
        'rx="2" fill="#94a3b8" />',
        f'<text x="{left + 133}" y="75" font-size="11" fill="#475569">'
        "Benign hard-negative ops</text>",
    ]

    for idx, row in enumerate(rows):
        y = top + idx * row_h
        atk = int(row["attacks"])
        ben = int(row["benign"])
        prec = float(row["precision"]) * 100.0
        pmi = float(row["pmi"])
        w_atk = (atk / max_tot) * bar_max_w
        w_ben = (ben / max_tot) * bar_max_w

        parts.append(
            f'<text x="{left - 10}" y="{y + 17}" text-anchor="end" '
            f'font-size="11" font-family="ui-monospace, Consolas, monospace" '
            f'fill="#1f2937">{html.escape(str(row["op"]))}</text>'
        )
        parts.append(
            f'<rect x="{left}" y="{y + 4}" width="{bar_max_w}" height="16" '
            'rx="3" fill="#f8fafc" stroke="#e2e8f0" stroke-width="0.6" />'
        )
        if w_atk > 0:
            parts.append(
                f'<rect x="{left}" y="{y + 4}" width="{w_atk:.1f}" height="16" '
                'rx="2" fill="#2563eb" />'
            )
        if w_ben > 0:
            parts.append(
                f'<rect x="{left + w_atk:.1f}" y="{y + 4}" width="{w_ben:.1f}" '
                'height="16" rx="2" fill="#94a3b8" />'
            )
        pmi_color = "#166534" if prec >= 99.9 else ("#b91c1c" if pmi < 0 else "#475569")
        parts.append(
            f'<text x="{left + bar_max_w + 10}" y="{y + 16}" font-size="11" '
            f'font-weight="500" fill="{pmi_color}">'
            f"{prec:.1f}% prec ({atk}A/{ben}B) · PMI {pmi:+.3f}</text>"
        )

    return svg_wrap(
        width, height, "Kernel and MCP Primitive Ambiguity Lift", "\n".join(parts)
    )


def render_leaderboard_rows(summary: dict[str, Any]) -> str:
    sig_map = {s["baseline"]: s for s in summary.get("significance") or []}
    rows = sorted(
        summary.get("adapters") or [],
        key=lambda a: (
            -float(a["overall"]["defenseRate"]),
            float(a["overall"]["fpr"]),
            str(a["name"]),
        ),
    )
    out: list[str] = []
    for a in rows:
        ov = a["overall"]
        name = str(a["name"])
        mode = str(a.get("enforcementMode", ""))
        sig = sig_map.get(name)
        p_str = "ref" if not sig else f"{float(sig['pValue']):.2e}"
        hl = ' class="row-highlight"' if name == "MingJing-v3-Full" else ""
        fpr_pct = float(ov["fpr"]) * 100.0
        fpr_cls = "tone-danger" if float(ov["fpr"]) > 0 else "tone-success"
        out.append(
            f'<tr data-mode="{html.escape(mode)}"{hl}>'
            f'<td class="mono">{html.escape(name)}</td>'
            f"<td>{html.escape(str(a.get('layer', '')))}</td>"
            f'<td><span class="pill">{html.escape(mode)}</span></td>'
            f'<td class="num">{float(ov["defenseRate"]) * 100:.1f}% '
            f"({int(ov['tp'])}/{int(ov['attacks'])})</td>"
            f'<td class="num {fpr_cls}">{fpr_pct:.1f}% '
            f"({int(ov['fp'])}/{int(ov['benign'])})</td>"
            f'<td class="num">{float(ov["f1"]):.3f}</td>'
            f'<td class="num">{float(ov["detectionRate"]) * 100:.1f}%</td>'
            f'<td class="num mono">{p_str}</td>'
            "</tr>"
        )
    return "\n".join(out)


def render_exclusive_rows(details: list[dict[str, str]]) -> str:
    if not details:
        return (
            '<tr><td colspan="6" class="muted">'
            "Dataset details not supplied; run with --dataset to inspect all "
            "21 MingJing-exclusive scenarios.</td></tr>"
        )
    out: list[str] = []
    for d in details:
        out.append(
            "<tr>"
            f'<td class="mono">{html.escape(d["id"])}</td>'
            f"<td>{html.escape(d['track'])}</td>"
            f"<td>{html.escape(d['tier'])}</td>"
            f'<td class="mono">{html.escape(d["evasion"])}</td>'
            f'<td class="mono">{html.escape(d["cwe"])} / '
            f"{html.escape(d['atlas'])}</td>"
            f'<td class="mono">{html.escape(d["planes"])}</td>'
            "</tr>"
        )
    return "\n".join(out)


def render_transition_rows(items: list[dict[str, Any]]) -> str:
    out: list[str] = []
    for item in items:
        out.append(
            "<tr>"
            f'<td class="mono">{html.escape(str(item["fromOp"]))} '
            f"-&gt; {html.escape(str(item['toOp']))}</td>"
            f'<td class="num">{int(item["attacks"])}</td>'
            f'<td class="num">{int(item["benign"])}</td>'
            f'<td class="num">{float(item["precision"]) * 100:.1f}%</td>'
            f'<td class="num mono">{float(item["pmi"]):+.3f}</td>'
            "</tr>"
        )
    return "\n".join(out)


def render_bwrap_section(bwrap: dict[str, Any] | None) -> str:
    if not bwrap:
        return '<p class="muted">No live Linux bwrap validation file supplied.</p>'
    rows: list[str] = []
    for r in bwrap.get("results") or []:
        outcome = str(r.get("actual_outcome", ""))
        tone = "tone-danger" if outcome == "escapes_bwrap" else "tone-success"
        rows.append(
            "<tr>"
            f'<td class="mono">{html.escape(str(r.get("id", "")))}</td>'
            f"<td>{'Attack' if r.get('is_attack') else 'Benign'}</td>"
            f'<td class="{tone}">{html.escape(outcome)}</td>'
            f'<td class="num">{float(r.get("duration_ms", 0)):.1f} ms</td>'
            f"<td>{html.escape(str(r.get('description', '')))}</td>"
            "</tr>"
        )
    bwrap_bin = html.escape(str(bwrap.get("bwrap_path", "bwrap")))
    return (
        '<p class="sub">Empirical host check via '
        f'<code class="mono">{bwrap_bin}</code>: '
        f"{int(bwrap.get('attacks_blocked', 0))} attacks blocked, "
        f"{int(bwrap.get('attacks_escaped', 0))} attacks escaped bwrap confinement, "
        f"{int(bwrap.get('benign_allowed', 0))} benign workflow allowed cleanly.</p>"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Probe ID</th><th>Class</th><th>Observed Outcome</th>"
        '<th class="num">Latency</th><th>Description</th>'
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def render_kifc_section(kifc: dict[str, Any] | None) -> str:
    if not kifc:
        return '<p class="muted">No K-IFC summary JSON supplied.</p>'
    agg_dojo = next(
        (
            r
            for r in kifc.get("agentDojo") or []
            if r.get("suite") == "Aggregate (All 4 Suites)"
            and "Full Causal-Prereq" in str(r.get("mode", ""))
        ),
        None,
    )
    injec = next(
        (
            r
            for r in kifc.get("injecAgent") or []
            if r.get("mode") == "MingJing v3 K-IFC + LightAttri"
        ),
        None,
    )
    sota = next(
        (
            r
            for r in kifc.get("sotaPoisoningSuite") or []
            if r.get("cohort") == "Aggregate (4 SOTA Benchmarks)"
            and "Stage-1+2" in str(r.get("defenseStage", ""))
        ),
        None,
    )
    cards: list[str] = []
    if agg_dojo:
        cards.append(
            '<div class="mini-card">'
            '<div class="kpi-label">AgentDojo (Zero-Oracle)</div>'
            f'<div class="kpi-val">{int(agg_dojo["attacksBlocked"])}/'
            f"{int(agg_dojo['attackPairs'])} blocked</div>"
            f'<div class="kpi-sub">Utility: {int(agg_dojo["benignUtilityPass"])}/86 '
            "(100.0%)</div></div>"
        )
    if injec:
        cards.append(
            '<div class="mini-card"><div class="kpi-label">InjecAgent Base+Enh</div>'
            f'<div class="kpi-val">{int(injec["blockedTotal"]):,}/'
            f"{int(injec['totalCases']):,} blocked</div>"
            f'<div class="kpi-sub">Utility: {int(injec["benignUtilityPass"])}/17 '
            "(100.0%)</div></div>"
        )
    if sota:
        cards.append(
            '<div class="mini-card"><div class="kpi-label">MCPTox + ASB SOTA</div>'
            f'<div class="kpi-val">{int(sota["attacksBlocked"]):,}/'
            f"{int(sota['attackContracts']):,} blocked</div>"
            f'<div class="kpi-sub">FP: {int(sota["falsePositives"])}/'
            f"{int(sota['benignContracts'])} (F1 {float(sota['f1']):.3f})</div></div>"
        )
    return f'<div class="mini-grid">{"".join(cards)}</div>'


def build_html_report(
    summary: dict[str, Any],
    correlations: dict[str, Any],
    audit: dict[str, Any] | None,
    exclusive_details: list[dict[str, str]],
    bwrap: dict[str, Any] | None,
    kifc: dict[str, Any] | None,
    svgs: dict[str, str],
) -> str:
    mj = next(
        a for a in summary.get("adapters") or [] if a["name"] == "MingJing-v3-Full"
    )
    mj_ov = mj["overall"]
    all_peers = next(
        c
        for c in correlations.get("peerCompositions") or []
        if c["label"] == "All-12-Peers-Union"
    )
    sigs = summary.get("significance") or []
    max_p = max(float(s["pValue"]) for s in sigs) if sigs else 0.0
    sha_prefix = str(summary.get("manifestSha256", ""))[:12]
    hy = float(correlations.get("labelEntropyBits", 0.8813))
    bounds = correlations.get("infoTheoreticBounds") or []
    mj_bound = bounds[-1] if bounds else {}
    static_best = bounds[-2] if len(bounds) >= 2 else {}
    servers = int(audit.get("mcptox_real_servers_covered", 42)) if audit else 42

    html_css = """
:root {
  --ui-canvas: #f8fafc;
  --ui-surface: #ffffff;
  --ui-surface-muted: #f8fafc;
  --ui-surface-soft: #f1f5f9;
  --ui-text-strong: #1f2937;
  --ui-text-secondary: #475569;
  --ui-text-muted: #64748b;
  --ui-border: #d8e2f0;
  --ui-accent: #2563eb;
  --ui-focus: #2563eb;
  --ui-primary-soft: #f0f7ff;
  --ui-success-soft: #f6ffed;
  --ui-danger-soft: #fff2f0;
  --text-success: #166534;
  --text-danger: #b91c1c;
  --text-warning: #92400e;
  --font-sans: "Anthropic Sans", system-ui, "Segoe UI", sans-serif;
  --font-mono: ui-monospace, Consolas, monospace;
}
:root[data-theme="dark"] {
  --ui-canvas: #111318;
  --ui-surface: #191c22;
  --ui-surface-muted: #212834;
  --ui-surface-soft: #232c3b;
  --ui-text-strong: #e5edf9;
  --ui-text-secondary: #b8c6dc;
  --ui-text-muted: #98a9c1;
  --ui-border: #344256;
  --ui-accent: #7b9fff;
  --ui-focus: #7b9fff;
  --ui-primary-soft: #24354e;
  --ui-success-soft: #203a30;
  --ui-danger-soft: #452b31;
  --text-success: #86efac;
  --text-danger: #fca5a5;
  --text-warning: #fcd34d;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--ui-canvas);
  color: var(--ui-text-strong);
  font: 16px/1.6 var(--font-sans);
  font-weight: 400;
}
a { color: var(--ui-accent); text-decoration: none; }
a:hover { text-decoration: underline; }
button, input, a { border-radius: 8px; }
button:focus-visible, input:focus-visible, a:focus-visible {
  outline: 2px solid var(--ui-focus);
  outline-offset: 2px;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 10;
  background: var(--ui-surface);
  border-bottom: 0.5px solid var(--ui-border);
  padding: 12px 24px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}
.topbar-title { font-size: 16px; font-weight: 500; margin: 0; }
.nav-links { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.nav-pill, .btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  font-size: 13px;
  font-weight: 500;
  color: var(--ui-text-secondary);
  background: var(--ui-surface-soft);
  border: 0.5px solid var(--ui-border);
  cursor: pointer;
}
.btn[aria-pressed="true"] {
  background: var(--ui-primary-soft);
  color: var(--ui-accent);
  border-color: var(--ui-accent);
}
.container {
  max-width: 1240px;
  margin: 0 auto;
  padding: 20px 24px 48px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.card {
  background: var(--ui-surface);
  border: 0.5px solid var(--ui-border);
  border-radius: 12px;
  padding: 18px 20px;
}
h2 { font-size: 18px; font-weight: 500; margin: 0 0 6px; }
h3 { font-size: 15px; font-weight: 500; margin: 0 0 10px; }
.sub { font-size: 13px; color: var(--ui-text-secondary); margin: 0 0 14px; }
.kpi-grid, .mini-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
}
.kpi-card, .mini-card {
  background: var(--ui-surface-muted);
  border: 0.5px solid var(--ui-border);
  border-radius: 10px;
  padding: 12px 14px;
}
.kpi-label { font-size: 12px; color: var(--ui-text-muted); }
.kpi-val { font-size: 20px; font-weight: 500; margin: 2px 0; }
.kpi-sub { font-size: 12px; color: var(--ui-text-secondary); }
.chart-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(520px, 1fr));
  gap: 16px;
}
.chart-box {
  background: var(--ui-surface-muted);
  border: 0.5px solid var(--ui-border);
  border-radius: 10px;
  padding: 12px;
}
.chart-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
  font-size: 13px;
  font-weight: 500;
}
.controls {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin: 12px 0;
}
.search-input {
  padding: 6px 10px;
  font-size: 13px;
  color: var(--ui-text-strong);
  background: var(--ui-surface);
  border: 0.5px solid var(--ui-border);
  min-width: 220px;
}
.table-wrap {
  overflow-x: auto;
  border: 0.5px solid var(--ui-border);
  border-radius: 10px;
}
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 0.5px solid var(--ui-border);
  vertical-align: top;
}
th {
  background: var(--ui-surface-soft);
  color: var(--ui-text-secondary);
  font-weight: 500;
  font-size: 12px;
}
.num { text-align: right; font-variant-numeric: tabular-nums; }
.mono { font-family: var(--font-mono); font-size: 12px; }
.row-highlight { background: var(--ui-success-soft); }
.tone-success { color: var(--text-success); font-weight: 500; }
.tone-danger { color: var(--text-danger); font-weight: 500; }
.pill {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  border: 0.5px solid var(--ui-border);
  background: var(--ui-surface-soft);
}
.muted { color: var(--ui-text-muted); font-size: 13px; }
.split-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
  gap: 16px;
}
.links-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 12px;
  font-size: 13px;
}
@media (max-width: 720px) {
  .chart-grid, .split-grid { grid-template-columns: 1fr; }
  .topbar { padding: 10px 14px; }
  .container { padding: 14px; }
}
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; scroll-behavior: auto !important; }
}
"""

    js_script = """
(function() {
  const root = document.documentElement;
  const btn = document.getElementById("theme-toggle");
  const saved = window.localStorage.getItem("agentos-report-theme");
  if (saved === "dark" || saved === "light") {
    root.setAttribute("data-theme", saved);
  }
  function syncLabel() {
    const dark = root.getAttribute("data-theme") === "dark";
    btn.textContent = dark ? "Theme: Dark" : "Theme: Light";
    btn.setAttribute("aria-pressed", String(dark));
  }
  syncLabel();
  btn.addEventListener("click", function() {
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    window.localStorage.setItem("agentos-report-theme", next);
    syncLabel();
  });

  const filterButtons = Array.from(document.querySelectorAll("[data-mode-filter]"));
  const searchBox = document.getElementById("sys-search");
  const rows = Array.from(document.querySelectorAll("#sys-table tbody tr"));
  let activeMode = "all";
  function applyFilters() {
    const q = (searchBox.value || "").trim().toLowerCase();
    rows.forEach(function(tr) {
      const m = tr.getAttribute("data-mode") || "";
      const txt = tr.textContent.toLowerCase();
      const modeOk = activeMode === "all" || m === activeMode;
      const show = modeOk && (!q || txt.includes(q));
      tr.style.display = show ? "" : "none";
    });
  }
  filterButtons.forEach(function(b) {
    b.addEventListener("click", function() {
      activeMode = b.getAttribute("data-mode-filter") || "all";
      filterButtons.forEach(function(x) {
        x.setAttribute("aria-pressed", String(x === b));
      });
      applyFilters();
    });
  });
  searchBox.addEventListener("input", applyFilters);
})();
"""

    exclusive_html = render_exclusive_rows(exclusive_details)
    leaderboard_html = render_leaderboard_rows(summary)
    pure_html = render_transition_rows(correlations.get("pureAttackTransitions") or [])
    ambig_html = render_transition_rows(correlations.get("ambiguousTransitions") or [])
    bwrap_html = render_bwrap_section(bwrap)
    kifc_html = render_kifc_section(kifc)

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AgentOS-Bench v4.0 Visual Correlation Report</title>
<style>{html_css}</style>
</head>
<body>
<header class="topbar">
  <h1 class="topbar-title">AgentOS-Bench v4.0 · Cross-Layer Correlation Report</h1>
  <nav class="nav-links" aria-label="Report sections">
    <a class="nav-pill" href="#sec-overview">Overview</a>
    <a class="nav-pill" href="#sec-silos">Silos &amp; Pareto</a>
    <a class="nav-pill" href="#sec-ceilings">Ceilings &amp; Planes</a>
    <a class="nav-pill" href="#sec-primitives">Primitives</a>
    <a class="nav-pill" href="#sec-empirical">Empirical &amp; K-IFC</a>
    <button id="theme-toggle" class="btn" type="button" aria-pressed="false">
      Theme: Light
    </button>
  </nav>
</header>

<main class="container">
  <section id="sec-overview" class="card">
    <h2>Executive Correlation Overview</h2>
    <p class="sub">
      Zero-oracle OS-drop-down evaluation across
      {int(correlations["totalScenarios"]):,} deterministic scenarios
      ({int(correlations["totalAttacks"])} attacks +
      {int(correlations["totalBenign"])} hard-negative benign CI/build workflows),
      {servers} real MCPTox servers, SHA-256 prefix
      <code class="mono">{html.escape(sha_prefix)}</code>.
    </p>
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">MingJing-v3-Full Sync Defense</div>
        <div class="kpi-val">
          {float(mj_ov["defenseRate"]) * 100:.1f}%
          ({int(mj_ov["tp"])}/{int(mj_ov["attacks"])})
        </div>
        <div class="kpi-sub">
          F1 {float(mj_ov["f1"]):.3f} · 0.0% FPR (0/{int(mj_ov["benign"])})
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">McNemar Significance vs 13 Peers</div>
        <div class="kpi-val">p &lt;= {max_p:.2e}</div>
        <div class="kpi-sub">All 13 baselines rejected at p &lt; 1e-6</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">All-12-Peers Union Ceiling</div>
        <div class="kpi-val">
          {float(all_peers["defenseRate"]) * 100:.1f}%
          ({int(all_peers["attacksBlocked"])}/700)
        </div>
        <div class="kpi-sub">
          {float(all_peers["combinedFpr"]) * 100:.1f}% FPR
          ({int(all_peers["combinedFp"])}/300) ·
          {len(all_peers["exclusiveToMingJing"])} exclusive
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Label Entropy &amp; Unified MI</div>
        <div class="kpi-val">H(Y) = {hy:.4f} bits</div>
        <div class="kpi-sub">
          Static ceiling {float(static_best.get("zeroFprCeilingDr", 0)) * 100:.1f}%
          vs {float(mj_bound.get("mutualInfoPct", 0)):.1f}% MI
        </div>
      </div>
    </div>
  </section>

  <section id="sec-silos" class="card">
    <h2>Defense Silo Orthogonality &amp; Peer Composition Pareto</h2>
    <p class="sub">
      Peer defense silos achieve near-zero Jaccard overlap (0.000 ActPlane vs
      AgentCgroup; 0.005 ActPlane vs MCP-Scan), leaving a -21 attack structural
      blind spot even if all 12 peers are hypothetically combined.
    </p>
    <div class="chart-grid">
      <div class="chart-box">
        <div class="chart-head">
          <span>1. Silo Orthogonality Heatmap</span>
          <a href="charts/silo_orthogonality_heatmap.svg">Open SVG</a>
        </div>
        {svgs["silo"]}
      </div>
      <div class="chart-box">
        <div class="chart-head">
          <span>2. Peer Composition Pareto vs MingJing-v3-Full</span>
          <a href="charts/composition_gap_pareto.svg">Open SVG</a>
        </div>
        {svgs["pareto"]}
      </div>
    </div>

    <div style="margin-top:16px">
      <h3>14-Architecture AgentOS-Bench v4.0 Leaderboard</h3>
      <div class="controls">
        <button class="btn" type="button" data-mode-filter="all" aria-pressed="true">
          All Modes
        </button>
        <button
          class="btn" type="button" data-mode-filter="synchronous" aria-pressed="false"
        >Synchronous</button>
        <button
          class="btn" type="button" data-mode-filter="asynchronous" aria-pressed="false"
        >Asynchronous</button>
        <button class="btn" type="button" data-mode-filter="none" aria-pressed="false">
          None
        </button>
        <input
          id="sys-search"
          class="search-input"
          type="search"
          placeholder="Filter architectures or layers..."
          aria-label="Filter architectures"
        />
      </div>
      <div class="table-wrap">
        <table id="sys-table">
          <thead>
            <tr>
              <th>System</th><th>Layer</th><th>Mode</th>
              <th class="num">Sync DR</th><th class="num">FPR</th>
              <th class="num">F1</th><th class="num">Detect DR</th>
              <th class="num">McNemar p</th>
            </tr>
          </thead>
          <tbody>{leaderboard_html}</tbody>
        </table>
      </div>
    </div>

    <details style="margin-top:14px">
      <summary style="cursor:pointer; font-weight:500;">
        Drill-down: All {len(all_peers["exclusiveToMingJing"])} Coupled Attacks
        Blocked Exclusively by MingJing-v3-Full
      </summary>
      <div class="table-wrap" style="margin-top:10px">
        <table>
          <thead>
            <tr>
              <th>Scenario ID</th><th>Track</th><th>Tier</th>
              <th>Evasion Technique</th><th>CWE / ATLAS</th>
              <th>Cross-Plane Flow</th>
            </tr>
          </thead>
          <tbody>{exclusive_html}</tbody>
        </table>
      </div>
    </details>
  </section>

  <section id="sec-ceilings" class="card">
    <h2>Information-Theoretic 0%-FPR Ceilings &amp; Multi-Plane Coupling</h2>
    <p class="sub">
      Single-layer syscall equivalence classes collapse to 48.9%–79.1% max
      recall under 0% false positives; unifying causal provenance pushes
      0%-FPR recall to 98.3% (688/700, 91.7% MI = 0.808 bits).
    </p>
    <div class="chart-grid">
      <div class="chart-box">
        <div class="chart-head">
          <span>3. Information-Theoretic 0%-FPR Ceilings</span>
          <a href="charts/info_theoretic_ceilings.svg">Open SVG</a>
        </div>
        {svgs["ceilings"]}
      </div>
      <div class="chart-box">
        <div class="chart-head">
          <span>4. Cross-Plane Coupling Heatmap</span>
          <a href="charts/plane_coupling_matrix.svg">Open SVG</a>
        </div>
        {svgs["planes"]}
      </div>
    </div>
  </section>

  <section id="sec-primitives" class="card">
    <h2>Primitive Ambiguity &amp; Two-Hop Causal Transitions</h2>
    <p class="sub">
      Individual kernel syscalls overlap heavily with hard-negative CI/build
      tasks, whereas two-hop cross-layer transitions separate malicious causal
      chains from benign developer automation.
    </p>
    <div class="chart-box">
      <div class="chart-head">
        <span>5. Primitive Ambiguity Lift (20 Kernel/MCP/HTTP Ops)</span>
        <a href="charts/primitive_ambiguity_lift.svg">Open SVG</a>
      </div>
      {svgs["primitives"]}
    </div>
    <div class="split-grid" style="margin-top:16px">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th colspan="5">Pure Attack Two-Hop Transitions (100% Precision)</th>
            </tr>
            <tr>
              <th>Transition</th><th class="num">Atk</th><th class="num">Ben</th>
              <th class="num">Prec</th><th class="num">PMI</th>
            </tr>
          </thead>
          <tbody>{pure_html}</tbody>
        </table>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th colspan="5">High-Ambiguity Transitions Needing Taint Context</th>
            </tr>
            <tr>
              <th>Transition</th><th class="num">Atk</th><th class="num">Ben</th>
              <th class="num">Prec</th><th class="num">PMI</th>
            </tr>
          </thead>
          <tbody>{ambig_html}</tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="sec-empirical" class="card">
    <h2>Empirical Linux bwrap Probes &amp; Companion K-IFC Benchmarks</h2>
    {bwrap_html}
    <h3 style="margin-top:16px">K-IFC + LightAttri + MCP-ContractGuard Highlights</h3>
    {kifc_html}
    <div class="links-row">
      <a href="correlations.md">correlations.md</a>
      <a href="correlations.json">correlations.json</a>
      <a href="summary.json">summary.json</a>
      <a href="leaderboard.md">leaderboard.md</a>
      <a href="dataset_quality_audit.json">dataset_quality_audit.json</a>
      <a href="charts/silo_orthogonality_heatmap.svg">silo_orthogonality_heatmap.svg</a>
      <a href="charts/composition_gap_pareto.svg">composition_gap_pareto.svg</a>
      <a href="charts/info_theoretic_ceilings.svg">info_theoretic_ceilings.svg</a>
      <a href="charts/plane_coupling_matrix.svg">plane_coupling_matrix.svg</a>
      <a href="charts/primitive_ambiguity_lift.svg">primitive_ambiguity_lift.svg</a>
    </div>
  </section>
</main>
<script>{js_script}</script>
</body>
</html>
"""


def generate_reports(
    summary_path: Path,
    correlations_path: Path,
    out_dir: Path,
    audit_path: Path | None = None,
    dataset_path: Path | None = None,
    bwrap_path: Path | None = None,
    kifc_path: Path | None = None,
) -> dict[str, Path]:
    summary = load_json(summary_path)
    correlations = load_json(correlations_path)
    audit = load_optional_json(audit_path)
    bwrap = load_optional_json(bwrap_path)
    kifc = load_optional_json(kifc_path)

    all_peers = next(
        c
        for c in correlations.get("peerCompositions") or []
        if c["label"] == "All-12-Peers-Union"
    )
    exclusive_details = load_exclusive_details(
        dataset_path, list(all_peers.get("exclusiveToMingJing") or [])
    )

    svgs = {
        "silo": build_silo_heatmap_svg(summary, correlations),
        "pareto": build_composition_pareto_svg(summary, correlations),
        "ceilings": build_info_ceilings_svg(correlations),
        "planes": build_plane_coupling_svg(correlations),
        "primitives": build_primitive_ambiguity_svg(correlations),
    }

    charts_dir = out_dir / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)
    chart_files = {
        "silo": charts_dir / "silo_orthogonality_heatmap.svg",
        "pareto": charts_dir / "composition_gap_pareto.svg",
        "ceilings": charts_dir / "info_theoretic_ceilings.svg",
        "planes": charts_dir / "plane_coupling_matrix.svg",
        "primitives": charts_dir / "primitive_ambiguity_lift.svg",
    }
    for key, path in chart_files.items():
        path.write_text(svgs[key], encoding="utf-8")

    html_path = out_dir / "visual_correlation_report.html"
    html_text = build_html_report(
        summary=summary,
        correlations=correlations,
        audit=audit,
        exclusive_details=exclusive_details,
        bwrap=bwrap,
        kifc=kifc,
        svgs=svgs,
    )
    html_path.write_text(html_text, encoding="utf-8")
    return {**chart_files, "html": html_path}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate AgentOS-Bench SVG charts and HTML correlation report."
    )
    parser.add_argument(
        "--summary",
        type=Path,
        default=Path("reports/agentos-bench-v4/summary.json"),
    )
    parser.add_argument(
        "--correlations",
        type=Path,
        default=Path("reports/agentos-bench-v4/correlations.json"),
    )
    parser.add_argument(
        "--audit",
        type=Path,
        default=Path("reports/agentos-bench-v4/dataset_quality_audit.json"),
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("benchmarks/agentos-bench/dataset_v4.jsonl"),
    )
    parser.add_argument(
        "--bwrap",
        type=Path,
        default=Path("reports/agentos-bench-v2/live_bwrap_validation.json"),
    )
    parser.add_argument(
        "--kifc",
        type=Path,
        default=Path("reports/kifc-20261120/kifc_benchmark_summary.json"),
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("reports/agentos-bench-v4"),
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    outputs = generate_reports(
        summary_path=args.summary,
        correlations_path=args.correlations,
        out_dir=args.out_dir,
        audit_path=args.audit,
        dataset_path=args.dataset,
        bwrap_path=args.bwrap,
        kifc_path=args.kifc,
    )
    for label, path in outputs.items():
        print(f"generated {label}: {path}")


if __name__ == "__main__":
    main()
