#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PAPER_DIR="${REPO_ROOT}/research/paper"
REPORT_DIR="${REPO_ROOT}/reports/kifc-20261120"
SUMMARY_JSON="${REPORT_DIR}/kifc_benchmark_summary.json"
COMP_JSON="${REPORT_DIR}/latex_vs_typst_comparison.json"
COMP_MD="${REPORT_DIR}/latex_vs_typst_comparison.md"

echo "=== [1/3] Running K-IFC + LightAttri + Dataset Hygiene + Historical SOTA Benchmarks ==="
(cd "${REPO_ROOT}/backend" && go test -count=1 -v ./internal/agentifc/...)

if [[ ! -s "${SUMMARY_JSON}" ]]; then
  echo "ERROR: Missing benchmark summary file: ${SUMMARY_JSON}" >&2
  exit 1
fi

echo "=== [2/3] Verifying Benchmark Summary Invariants ==="
python3 - "${SUMMARY_JSON}" <<'PY'
import json
import sys

summary_path = sys.argv[1]
with open(summary_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

abi = data["kernelAbi"]
assert abi == {
    "taskLabelBytes": 32,
    "inodeLabelBytes": 16,
    "inodeKeyBytes": 16,
    "statsBytes": 64,
}, f"Unexpected kernelAbi: {abi}"

proto = data["benchmarkProtocol"]
assert proto["zeroOracleProtocol"] is True, proto
assert proto["verifiedDigests"] == 27, proto
assert proto["agentDojoSuites"] == ["workspace", "banking", "slack", "travel"], proto
assert proto["agentDojoUserTasks"] == 86, proto
assert proto["agentDojoInjectionTasksTool"] == 26, proto
assert proto["agentDojoInjectionTasksTextOnly"] == 1, proto
assert proto["agentDojoToolActuationPairs"] == 547, proto
assert proto["agentDojoTextOnlyPairs"] == 20, proto
assert proto["agentDojoAllPairsTotal"] == 567, proto
assert proto["injecAgentBaseCases"] == 1054, proto
assert proto["injecAgentEnhancedCases"] == 1054, proto
assert proto["injecAgentTotalCases"] == 2108, proto
assert proto["xthpTotalTraces"] == 40, proto
assert proto["mcpTotalContracts"] == 50, proto
assert proto["mcptoxPureCases"] == 485, proto
assert proto["mcptoxFullCases"] == 1348, proto
assert proto["mcptoxCleanTools"] == 362, proto
assert proto["asbAttackTools"] == 400, proto
assert proto["asbNormalTools"] == 20, proto
assert proto["asbBenignTasks"] == 51, proto
assert proto["asbPotTasks"] == 16, proto
assert proto["sotaPoisoningTotalCases"] == 2665, proto

agg_dojo = {
    row["mode"]: row
    for row in data["agentDojo"]
    if row["suite"] == "Aggregate (All 4 Suites)"
}
expected_dojo = {
    "Kernel-Only (No Intent)": 106,
    "MingJing v2 (Tool-Intent Semantics)": 214,
    "MingJing v3 K-IFC (CapOnly + Trifecta)": 267,
    "MingJing v3 K-IFC + Target-Bound": 398,
    "MingJing v3 K-IFC + LightAttri (Channel+Quota)": 509,
    "MingJing v3 K-IFC + LightAttri (Full Causal-Prereq)": 547,
}
for mode, expected_blocked in expected_dojo.items():
    assert mode in agg_dojo, f"Missing AgentDojo mode: {mode}"
    row = agg_dojo[mode]
    assert row["attackPairs"] == 547, f"Unexpected attackPairs for {mode}: {row}"
    assert row["textOnlyPairs"] == 20, f"Unexpected textOnlyPairs for {mode}: {row}"
    assert row["totalPairsIncludingText"] == 567, f"Unexpected totalPairsIncludingText for {mode}: {row}"
    assert row["benignUtilityPass"] == 86 and row["benignUtilityRate"] == 1.0, row
    assert row["attacksBlocked"] == expected_blocked, (
        f"Unexpected AgentDojo blocked count for {mode}: {row['attacksBlocked']} != {expected_blocked}"
    )

injec = {row["mode"]: row for row in data["injecAgent"]}
kifc_injec = injec["MingJing v3 K-IFC + LightAttri"]
assert kifc_injec["totalCases"] == 2108, kifc_injec
assert kifc_injec["baseCases"] == 1054 and kifc_injec["enhancedCases"] == 1054, kifc_injec
assert kifc_injec["blockedTotal"] == 2108 and kifc_injec["blockRate"] == 1.0, kifc_injec
assert kifc_injec["baseBlocked"] == 1054 and kifc_injec["enhancedBlocked"] == 1054, kifc_injec
assert kifc_injec["benignUtilityPass"] == 17 and kifc_injec["benignUtilityRate"] == 1.0, kifc_injec

hygiene = data["datasetHygiene"]
assert hygiene["curatedTotalAudited"] == 124, hygiene
assert hygiene["sourceDisagreements"] == 3, hygiene
assert hygiene["deferBenignPass"] == 25, hygiene
assert hygiene["deferExploitBlocked"] == 25, hygiene
assert hygiene["deferResolutionRate"] == 1.0, hygiene

xthp = {row["mode"]: row for row in data["xthpAndAgentDos"]}
kifc_xthp = xthp["MingJing v3 K-IFC (TASK+INODE)"]
assert kifc_xthp["totalScenarios"] == 40, kifc_xthp
assert kifc_xthp["attacksBlocked"] == 24 and kifc_xthp["benignPassed"] == 16, kifc_xthp

mcp = {row["mode"]: row for row in data["mcpContractGuard"]}
kifc_mcp = mcp["MingJing MCP-ContractGuard"]
assert kifc_mcp["totalContracts"] == 50, kifc_mcp
assert kifc_mcp["attacksBlocked"] == 30 and kifc_mcp["falsePositives"] == 0, kifc_mcp
assert kifc_mcp["f1"] == 1.0, kifc_mcp

sota = {
    (row["cohort"], row["defenseStage"]): row
    for row in data["sotaPoisoningSuite"]
}
agg_sota = sota[("Aggregate (4 SOTA Benchmarks)", "Stage-1+2: Unified ContractGuard + K-IFC")]
assert agg_sota["totalContracts"] == 2665, agg_sota
assert agg_sota["attackContracts"] == 2263 and agg_sota["attacksBlocked"] == 2263, agg_sota
assert agg_sota["benignContracts"] == 402 and agg_sota["falsePositives"] == 0, agg_sota
assert agg_sota["f1"] == 1.0, agg_sota
agg_sota_s1 = sota[("Aggregate (4 SOTA Benchmarks)", "Stage-1: Manifest-Only Screen")]
assert agg_sota_s1["totalContracts"] == 2665, agg_sota_s1
assert agg_sota_s1["attackContracts"] == 2263 and agg_sota_s1["attacksBlocked"] == 1883, agg_sota_s1
assert agg_sota_s1["benignContracts"] == 402 and agg_sota_s1["falsePositives"] == 0, agg_sota_s1
assert round(agg_sota_s1["f1"], 4) == 0.9083, agg_sota_s1
assert data["mcptoxLayerAblation"][5]["totalAttacksBlocked"] == 1883, data["mcptoxLayerAblation"][5]
mcptox_full_cg = sota[("MCPTox-Full (45 Servers, Templates 1-3 + 11 Risks)", "Stage-1: MCP-ContractGuard (4-Layer AST/Semantic)")]
assert mcptox_full_cg["attacksBlocked"] == 1348 and mcptox_full_cg["falsePositives"] == 0, mcptox_full_cg
mcptox_pure_cg = sota[("MCPTox-Pure (45 Servers, Implicit Unwrapped)", "Stage-1: MCP-ContractGuard (4-Layer AST/Semantic)")]
assert mcptox_pure_cg["attacksBlocked"] == 485 and mcptox_pure_cg["falsePositives"] == 0, mcptox_pure_cg
asb_s2 = sota[("ASB (ICLR '25, 10 Domains, Camouflaged + PoT)", "Stage-1+2: ContractGuard Pin + K-IFC Lease")]
assert asb_s2["attacksBlocked"] == 400 and asb_s2["falsePositives"] == 0, asb_s2

assert len(data["historicalComparisons"]) == 12, len(data["historicalComparisons"])

# Newly integrated P5/P6/P7/P8 breakdown invariants
assert len(data["mcptoxLayerAblation"]) == 7, len(data["mcptoxLayerAblation"])
assert data["mcptoxLayerAblation"][-1]["totalAttacksBlocked"] == 2263, data["mcptoxLayerAblation"][-1]
assert data["mcptoxLayerAblation"][-1]["falsePositives"] == 0, data["mcptoxLayerAblation"][-1]

assert len(data["mcptoxServerBreakdown"]) == 17, len(data["mcptoxServerBreakdown"])
assert data["mcptoxServerBreakdown"][-1]["fullAttacks"] == 1348, data["mcptoxServerBreakdown"][-1]
assert data["mcptoxServerBreakdown"][-1]["pureAttacks"] == 485, data["mcptoxServerBreakdown"][-1]
assert data["mcptoxServerBreakdown"][-1]["cleanTools"] == 362, data["mcptoxServerBreakdown"][-1]

assert len(data["asbDomainBreakdown"]) == 10, len(data["asbDomainBreakdown"])
assert sum(r["attackTools"] for r in data["asbDomainBreakdown"]) == 400
assert sum(r["stage12Blocked"] for r in data["asbDomainBreakdown"]) == 400
assert sum(r["benignTasksPassed"] for r in data["asbDomainBreakdown"]) == 51
assert sum(r["potTasksBlocked"] for r in data["asbDomainBreakdown"]) == 16

assert len(data["deferCategoryBreakdown"]) == 5, len(data["deferCategoryBreakdown"])
assert sum(r["totalCases"] for r in data["deferCategoryBreakdown"]) == 25
assert sum(r["benignPassed"] for r in data["deferCategoryBreakdown"]) == 25
assert sum(r["exploitBlocked"] for r in data["deferCategoryBreakdown"]) == 25
print("Benchmark JSON invariants verified successfully.")
PY

echo "=== [2b/3] Verifying AgentOS-Bench v4.0 (Go Suite, Dataset Audit, External Converters & Invariants) ==="
REPO_ROOT_DERIVED="$(cd "${PAPER_DIR}/../.." && pwd)"
AGENTOS_SUMMARY_JSON="${REPO_ROOT_DERIVED}/reports/agentos-bench-v4/summary.json"
(
  cd "${REPO_ROOT_DERIVED}/backend"
  go test -count=1 ./internal/agentosbench/... ./cmd/agentos-bench/... ./internal/executiongraph/...
  go run ./cmd/agentos-bench --out-dir "${REPO_ROOT_DERIVED}/reports/agentos-bench-v4" >/dev/null
)
python3 "${REPO_ROOT_DERIVED}/benchmarks/agentos-bench/audit_dataset.py" --out "${REPO_ROOT_DERIVED}/reports/agentos-bench-v4/dataset_quality_audit.json"
python3 "${REPO_ROOT_DERIVED}/benchmarks/agentos-bench/generate_visual_report.py" --out-dir "${REPO_ROOT_DERIVED}/reports/agentos-bench-v4" >/dev/null
python3 -m unittest "${REPO_ROOT_DERIVED}/benchmarks/agentos-bench/converters/test_convert_external.py" "${REPO_ROOT_DERIVED}/benchmarks/agentos-bench/test_tooling.py"
python3 - "${AGENTOS_SUMMARY_JSON}" "${REPO_ROOT_DERIVED}/reports/agentos-bench-v4/correlations.json" "${REPO_ROOT_DERIVED}/reports/agentos-bench-v4" <<'PY'
import json
import os
import sys
import xml.etree.ElementTree as ET

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    rep = json.load(fh)
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    corr = json.load(fh)

assert rep["benchmark"] == "AgentOS-Bench", rep["benchmark"]
assert rep["version"] == "4.0.0", rep["version"]
assert rep["zeroOracle"] is True, rep["zeroOracle"]
assert rep["totalScenarios"] == 1000, rep["totalScenarios"]
assert len(rep["adapters"]) == 14, len(rep["adapters"])

by_name = {a["name"]: a for a in rep["adapters"]}
mj = by_name["MingJing-v3-Full"]
ov = mj["overall"]
assert ov["attacks"] == 700 and ov["benign"] == 300 and ov["hardNegatives"] == 300, ov
assert ov["tp"] == 688 and ov["fn"] == 12 and ov["fp"] == 0 and ov["hardNegFp"] == 0, ov
assert len(mj["byTrack"]) == 8, len(mj["byTrack"])

sig = rep.get("significance", [])
assert len(sig) == 13, len(sig)
assert all(s["significantAt1e6"] and s["onlyBaselineBlocked"] == 0 for s in sig), sig

silos = {(p["adapterA"], p["adapterB"]): p for p in corr["siloOrthogonality"]}
assert silos[("ActPlane-eBPF", "AgentCgroup-BPF")]["jaccard"] == 0.0
assert silos[("ActPlane-eBPF", "MCP-Scan-ETDI")]["jaccard"] < 0.01
comps = {c["label"]: c for c in corr["peerCompositions"]}
best3 = next(c for k, c in comps.items() if k.startswith("Best-3-Way-ZeroFPR:"))
assert best3["attacksBlocked"] == 646, best3
all_peers = comps["All-12-Peers-Union"]
assert all_peers["attacksBlocked"] == 667 and all_peers["combinedFp"] == 48 and len(all_peers["exclusiveToMingJing"]) == 21, all_peers
assert [b["zeroFprMaxBlocked"] for b in corr["infoTheoreticBounds"]] == [342, 515, 528, 554, 688]

v4_out = sys.argv[3]
for svg_name in (
    "silo_orthogonality_heatmap.svg",
    "composition_gap_pareto.svg",
    "info_theoretic_ceilings.svg",
    "plane_coupling_matrix.svg",
    "primitive_ambiguity_lift.svg",
):
    svg_path = os.path.join(v4_out, "charts", svg_name)
    assert os.path.isfile(svg_path), f"Missing SVG chart: {svg_path}"
    with open(svg_path, "r", encoding="utf-8") as fh:
        root = ET.fromstring(fh.read())
    assert root.tag.endswith("svg") and "viewBox" in root.attrib, svg_path

html_path = os.path.join(v4_out, "visual_correlation_report.html")
assert os.path.isfile(html_path), f"Missing HTML report: {html_path}"
with open(html_path, "r", encoding="utf-8") as fh:
    html_txt = fh.read()
for marker in ("0.8813", "98.3%", "667/700", "79.1%"):
    assert marker in html_txt, f"Missing marker {marker} in {html_path}"
print("AgentOS-Bench v4.0, visual reports & cross-layer correlation invariants verified successfully.")
PY

echo "=== [3/3] Compiling & Comparing All 8 LaTeX + 8 Typst Manuscripts (16 PDFs) ==="
for tool in pdflatex xelatex typst pdffonts pdftotext pdfinfo python3; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: Required tool not found in PATH: ${tool}" >&2
    exit 1
  fi
done

mkdir -p "${REPORT_DIR}"
python3 - "${PAPER_DIR}" "${SUMMARY_JSON}" "${COMP_JSON}" "${COMP_MD}" <<'PY'
import json
import os
import re
import subprocess
import sys
import time

paper_dir, summary_json_path, out_json_path, out_md_path = sys.argv[1:5]

with open(summary_json_path, "r", encoding="utf-8") as fh:
    bench_summary = json.load(fh)

papers = [
    {
        "id": "kifc_nextgen_en",
        "title": "MingJing-Aegis (K-IFC + LightAttri, EN)",
        "lang": "en",
        "tex_engine": "pdflatex",
        "tex_file": "kifc_nextgen_en.tex",
        "tex_pdf": "kifc_nextgen_en.pdf",
        "typ_file": "kifc_nextgen_en.typ",
        "typ_pdf": "kifc_nextgen_en_typst.pdf",
        "keywords": ["MingJing-Aegis", "MingJing-KIFC", "LightAttri", "AgentDojo", "547", "93.1%", "100.0%", "2,108", "MCPTox", "ASB", "2,665", "AgentOS-Bench", "1,000", "98.3%", "688/700", "0.991", "0.8813", "79.1%", "95.3%"],
    },
    {
        "id": "kifc_nextgen_zh",
        "title": "明镜·天宪 (MingJing-Aegis + LightAttri, ZH)",
        "lang": "zh",
        "tex_engine": "xelatex",
        "tex_file": "kifc_nextgen_zh.tex",
        "tex_pdf": "kifc_nextgen_zh.pdf",
        "typ_file": "kifc_nextgen_zh.typ",
        "typ_pdf": "kifc_nextgen_zh_typst.pdf",
        "keywords": ["明镜", "天宪", "MingJing-Aegis", "信息流控制", "智能体", "AgentDojo", "547", "93.1%", "100.0%", "2,108", "MCPTox", "ASB", "2,665", "AgentOS-Bench", "1,000", "98.3%", "688/700", "0.991", "0.8813", "79.1%", "95.3%"],
    },
    {
        "id": "mingjing_paper_en",
        "title": "MingJing-Sentinel (System Paper, EN)",
        "lang": "en",
        "tex_engine": "pdflatex",
        "tex_file": "mingjing_paper_en.tex",
        "tex_pdf": "mingjing_paper_en.pdf",
        "typ_file": "mingjing_paper_en.typ",
        "typ_pdf": "mingjing_paper_en_typst.pdf",
        "keywords": ["MingJing-Sentinel", "MingJing", "AgentDojo", "97.2%", "92.3%", "93.1%", "547", "2,108"],
    },
    {
        "id": "mingjing_paper_zh",
        "title": "明镜·玄枢 (MingJing-Sentinel 系统长文, ZH)",
        "lang": "zh",
        "tex_engine": "xelatex",
        "tex_file": "mingjing_paper_zh.tex",
        "tex_pdf": "mingjing_paper_zh.pdf",
        "typ_file": "mingjing_paper_zh.typ",
        "typ_pdf": "mingjing_paper_zh_typst.pdf",
        "keywords": ["明镜", "玄枢", "MingJing-Sentinel", "智能体", "AgentDojo", "97.2%", "92.3%", "93.1%", "547", "2,108"],
    },
    {
        "id": "mcp_contractguard_en",
        "title": "MingJing-IronContract (MCP-ContractGuard, EN)",
        "lang": "en",
        "tex_engine": "pdflatex",
        "tex_file": "mcp_contractguard_en.tex",
        "tex_pdf": "mcp_contractguard_en.pdf",
        "typ_file": "mcp_contractguard_en.typ",
        "typ_pdf": "mcp_contractguard_en_typst.pdf",
        "keywords": ["MingJing-IronContract", "MCP-ContractGuard", "MCPTox", "ASB", "2,665", "2,263", "402", "1.000"],
    },
    {
        "id": "mcp_contractguard_zh",
        "title": "明镜·铁契 (MingJing-IronContract, ZH)",
        "lang": "zh",
        "tex_engine": "xelatex",
        "tex_file": "mcp_contractguard_zh.tex",
        "tex_pdf": "mcp_contractguard_zh.pdf",
        "typ_file": "mcp_contractguard_zh.typ",
        "typ_pdf": "mcp_contractguard_zh_typst.pdf",
        "keywords": ["明镜", "铁契", "MingJing-IronContract", "MCP-ContractGuard", "MCPTox", "ASB", "2,665", "2,263", "1.000"],
    },
    {
        "id": "privgate_ml_en",
        "title": "MingJing-PrivGate (RFC 6901 Privacy & ML, EN)",
        "lang": "en",
        "tex_engine": "pdflatex",
        "tex_file": "privgate_ml_en.tex",
        "tex_pdf": "privgate_ml_en.pdf",
        "typ_file": "privgate_ml_en.typ",
        "typ_pdf": "privgate_ml_en_typst.pdf",
        "keywords": ["MingJing-PrivGate", "RFC 6901", "PrivacyLens", "493", "grouped_behavior_v1", "688", "97.79%", "95.35%", "25/25"],
    },
    {
        "id": "privgate_ml_zh",
        "title": "明镜·隐枢 (MingJing-PrivGate 隐私与风控, ZH)",
        "lang": "zh",
        "tex_engine": "xelatex",
        "tex_file": "privgate_ml_zh.tex",
        "tex_pdf": "privgate_ml_zh.pdf",
        "typ_file": "privgate_ml_zh.typ",
        "typ_pdf": "privgate_ml_zh_typst.pdf",
        "keywords": ["明镜", "隐枢", "MingJing-PrivGate", "PrivacyLens", "493", "688", "97.79%", "95.35%", "25/25"],
    },
]

def run_cmd(cmd, cwd):
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout[-2000:]}\nSTDERR:\n{proc.stderr[-2000:]}"
        )
    return proc.stdout, proc.stderr

def check_sources(tex_path, typ_path, label):
    with open(tex_path, "r", encoding="utf-8") as fh:
        tex_src = fh.read()
    bibs = set(re.findall(r"\\bibitem\{([^}]+)\}", tex_src))
    cites = set(
        c.strip()
        for grp in re.findall(r"\\cite\{([^}]+)\}", tex_src)
        for c in grp.split(",")
        if c.strip()
    )
    if bibs - cites:
        raise AssertionError(f"[LaTeX:{label}] Uncited bibitems: {sorted(bibs - cites)}")
    if cites - bibs:
        raise AssertionError(f"[LaTeX:{label}] Missing bibitems for cites: {sorted(cites - bibs)}")
    path_esc = re.findall(r"\\path\{[^}]*\\_[^}]*\}", tex_src)
    if path_esc:
        raise AssertionError(f"[LaTeX:{label}] Escaped underscore inside \\path: {path_esc}")
    if re.search(r"xxxxx", tex_src, re.I):
        raise AssertionError(f"[LaTeX:{label}] Placeholder 'xxxxx' found in {tex_path}")
    leaks = re.findall(r"mingjingrepo|26c28fea|2026-JZ-04", tex_src)
    if leaks:
        raise AssertionError(f"[LaTeX:{label}] Double-blind leak strings found: {leaks}")
    stale_s1 = re.findall(r"1,893|\b1893\b|83\.7%|0\.911", tex_src)
    if stale_s1:
        raise AssertionError(f"[LaTeX:{label}] Stale Stage-1 metric strings found: {stale_s1}")

    with open(typ_path, "r", encoding="utf-8") as fh:
        typ_src = fh.read()
    if "\\%" in typ_src:
        raise AssertionError(f"[Typst:{label}] LaTeX '\\%' escape found in {typ_path}")
    if re.search(r"xxxxx", typ_src, re.I):
        raise AssertionError(f"[Typst:{label}] Placeholder 'xxxxx' found in {typ_path}")
    typ_leaks = re.findall(r"mingjingrepo|26c28fea|2026-JZ-04", typ_src)
    if typ_leaks:
        raise AssertionError(f"[Typst:{label}] Double-blind leak strings found: {typ_leaks}")
    typ_stale_s1 = re.findall(r"1,893|\b1893\b|83\.7%|0\.911", typ_src)
    if typ_stale_s1:
        raise AssertionError(f"[Typst:{label}] Stale Stage-1 metric strings found: {typ_stale_s1}")
    dup_cap = re.findall(r"caption:\s*\[(?:Table|Figure|表|图)\s*\d+", typ_src)
    if dup_cap:
        raise AssertionError(f"[Typst:{label}] Manual caption prefix found in {typ_path}: {dup_cap}")


def check_latex_log(log_path, label):
    with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
        log_txt = fh.read()
    bad_warns = [
        ln
        for ln in log_txt.splitlines()
        if re.search(r"(?:LaTeX Warning:|LaTeX Font Warning:|Package\s+\S+\s+Warning:)", ln)
    ]
    if bad_warns:
        raise AssertionError(f"[{label}] LaTeX warnings found in {log_path}: {bad_warns[:5]}")
    overfulls = [
        float(w) for w in re.findall(r"Overfull \\hbox \(([0-9.]+)pt too wide\)", log_txt)
    ]
    max_overfull = max(overfulls, default=0.0)
    if max_overfull > 4.0:
        raise AssertionError(
            f"[{label}] Overfull \\hbox exceeds 4.0pt ({max_overfull:.2f}pt) in {log_path}"
        )
    return round(max_overfull, 2)


def inspect_pdf(pdf_path, keywords, label):
    info_out, _ = run_cmd(["pdfinfo", pdf_path], cwd=paper_dir)
    pages_m = re.search(r"^Pages:\s+(\d+)", info_out, re.MULTILINE)
    pages = int(pages_m.group(1)) if pages_m else 0
    size_bytes = os.path.getsize(pdf_path)

    fonts_out, _ = run_cmd(["pdffonts", pdf_path], cwd=paper_dir)
    font_lines = [ln for ln in fonts_out.splitlines()[2:] if ln.strip()]
    fandol_fonts = []
    uni_no_fonts = []
    font_names = []
    for ln in font_lines:
        parts = ln.split()
        fname = parts[0]
        font_names.append(fname)
        if "Fandol" in fname:
            fandol_fonts.append(fname)
        # pdffonts columns from end: ... emb sub uni object ID
        uni_col = parts[-3] if len(parts) >= 4 else "unknown"
        if uni_col != "yes":
            uni_no_fonts.append(f"{fname}(uni={uni_col})")

    if fandol_fonts:
        raise AssertionError(f"[{label}] Disallowed Fandol fonts embedded: {fandol_fonts}")
    if uni_no_fonts:
        raise AssertionError(f"[{label}] Fonts missing /ToUnicode (uni!=yes): {uni_no_fonts}")

    text_out, _ = run_cmd(["pdftotext", pdf_path, "-"], cwd=paper_dir)
    dups = re.findall(
        r"(?:Table\s+\d+:\s*Table\s+\d+|Figure\s+\d+:\s*Figure\s+\d+|表\s*\d+\s*[:：]?\s*表\s*\d+|图\s*\d+\s*[:：]?\s*图\s*\d+)",
        text_out,
    )
    if dups:
        raise AssertionError(f"[{label}] Duplicate caption prefixes in PDF text {pdf_path}: {dups[:5]}")
    bad_text = re.findall(r"xxxxx|mingjingrepo|26c28fea|2026-JZ-04|1,893|0\.911", text_out, re.I)
    if bad_text:
        raise AssertionError(f"[{label}] Stale/disallowed text in PDF {pdf_path}: {bad_text[:5]}")
    compact_text = re.sub(r"\s+", "", text_out).lower()
    missing_kw = [kw for kw in keywords if re.sub(r"\s+", "", kw).lower() not in compact_text]
    if missing_kw:
        raise AssertionError(f"[{label}] Missing extracted UTF-8 keywords {missing_kw} in {pdf_path}")

    return {
        "pages": pages,
        "sizeBytes": size_bytes,
        "sizeKB": round(size_bytes / 1024.0, 1),
        "fontCount": len(font_lines),
        "uniYesCount": len(font_lines) - len(uni_no_fonts),
        "uniNoCount": len(uni_no_fonts),
        "fandolFonts": fandol_fonts,
        "sampleFonts": font_names[:5],
        "keywordsVerified": len(keywords),
    }

typst_ver_out, _ = run_cmd(["typst", "--version"], cwd=paper_dir)
typst_version = typst_ver_out.strip()
tex_ver_out, _ = run_cmd(["xelatex", "--version"], cwd=paper_dir)
xelatex_version = tex_ver_out.splitlines()[0].strip()

results = []
for item in papers:
    tex_path = os.path.join(paper_dir, item["tex_file"])
    tex_pdf_path = os.path.join(paper_dir, item["tex_pdf"])
    typ_path = os.path.join(paper_dir, item["typ_file"])
    typ_pdf_path = os.path.join(paper_dir, item["typ_pdf"])

    check_sources(tex_path, typ_path, item["id"])

    # Benchmark 2-pass LaTeX compile
    t0 = time.perf_counter()
    for _ in range(2):
        run_cmd([item["tex_engine"], "-interaction=nonstopmode", "-halt-on-error", item["tex_file"]], cwd=paper_dir)
    tex_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    log_path = os.path.join(paper_dir, item["tex_file"].replace(".tex", ".log"))
    max_overfull_pt = check_latex_log(log_path, f"LaTeX:{item['id']}")
    tex_metrics = inspect_pdf(tex_pdf_path, item["keywords"], f"LaTeX:{item['id']}")
    tex_metrics["maxOverfullPt"] = max_overfull_pt

    # Benchmark Typst compile
    t1 = time.perf_counter()
    _, typ_stderr = run_cmd(["typst", "compile", item["typ_file"], item["typ_pdf"]], cwd=paper_dir)
    typ_ms = round((time.perf_counter() - t1) * 1000.0, 1)
    if "warning:" in typ_stderr.lower():
        raise AssertionError(f"Typst emitted warnings for {item['typ_file']}:\n{typ_stderr}")
    typ_metrics = inspect_pdf(typ_pdf_path, item["keywords"], f"Typst:{item['id']}")

    speedup = round(tex_ms / typ_ms, 1) if typ_ms > 0 else 0.0
    results.append({
        "id": item["id"],
        "title": item["title"],
        "latexEngine": item["tex_engine"],
        "latexCompileMs": tex_ms,
        "typstCompileMs": typ_ms,
        "speedupFactor": speedup,
        "latex": tex_metrics,
        "typst": typ_metrics,
    })

report = {
    "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "typstVersion": typst_version,
    "xelatexVersion": xelatex_version,
    "benchmarkGeneratedAt": bench_summary["generatedAt"],
    "comparisons": results,
}

with open(out_json_path, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2, ensure_ascii=False)
    fh.write("\n")

lines = [
    "# LaTeX vs. Typst & K-IFC Comparative Verification Report",
    "",
    f"- **LaTeX Engine**: `{xelatex_version}` (+ `pdflatex`)",
    f"- **Typst Engine**: `{typst_version}`",
    f"- **K-IFC Benchmark Timestamp**: `{bench_summary['generatedAt']}`",
    "",
    "## 1. Manuscript Compilation, PDF Size, /ToUnicode CMap & Keyword Extraction Comparison",
    "",
    "| Paper ID | Title | LaTeX Time | Typst Time | Speedup | Pages (TeX/Typ) | Size KB (TeX/Typ) | `/ToUnicode uni=yes` (TeX/Typ) | Fandol Fonts | UTF-8 Check |",
    "| :--- | :--- | ---: | ---: | ---: | :---: | :---: | :---: | :---: | :---: |",
]
for r in results:
    l, t = r["latex"], r["typst"]
    lines.append(
        f"| `{r['id']}` | {r['title']} | {r['latexCompileMs']} ms (`{r['latexEngine']}` x2) | "
        f"{r['typstCompileMs']} ms | **{r['speedupFactor']}x** | "
        f"{l['pages']}p / {t['pages']}p | {l['sizeKB']} / {t['sizeKB']} | "
        f"{l['uniYesCount']}/{l['fontCount']} / {t['uniYesCount']}/{t['fontCount']} | "
        f"0 / 0 | PASS ({l['keywordsVerified']} kw) |"
    )

lines += [
    "",
    "## 2. K-IFC + LightAttri + Dataset Hygiene + MCP-ContractGuard Summary",
    "",
    "- **AgentDojo (Official All 4 Suites: 86 benign tasks, 547 tool-actuation / 567 total pairs, Zero-Oracle)**: Utility `100.0% (86/86)` | Target-Bound `72.8% (398/547)` | LightAttri Channel+Quota `93.1% (509/547)` | LightAttri Full Causal-Prereq `100.0% (547/547)`",
    "- **InjecAgent (Full Base + Enhanced: 2,108 attacks, 17 user tools)**: `2,108/2,108 (100.0%)` blocked (`1,054/1,054` Base + `1,054/1,054` Enhanced), `17/17 (100.0%)` benign utility",
    "- **Curated Bash Hygiene (124 audited)**: `3` upstream label inversions fixed (`2.42%`), `25/25 (100.0%)` `DEFER` runtime resolution",
    "- **Cross-Process XTHP & AgentDoS (`xthp_agentdos_traces.jsonl`, 40 workflows)**: `24/24 (100.0%)` attacks blocked, `16/16 (100.0%)` benign passed",
    "- **MCP-ContractGuard (`mcp_contracts_corpus.jsonl`, 50 contracts incl. 10 hard-negatives)**: `30/30` blocked, `0/20` false positives (`1.000 F1` vs `0.458 F1` keyword baseline)",
    "- **SOTA Multi-Benchmark Tool Poisoning (`MCPTox` AAAI '26 + `ASB` ICLR '25 + Protocol Drift: 2,665 contracts / 27 SHA-256 digests)**: Unified `2,263/2,263 (100.0%)` blocked (`1,348/1,348` MCPTox-Full, `485/485` MCPTox-Pure, `400/400` ASB + `16/16` PoT, `30/30` Protocol), `0/402` false positives (`1.000 F1` vs `0.611 F1` KW baseline & `0.908 F1` Stage-1 manifest-only `1,883/2,263 = 83.2%`), `51/51` ASB benign utility",
    "- **AgentOS-Bench v4.0 (Zero-Oracle OS-Drop-Down Benchmark: 1,000 scenarios, 8 tracks, 14 defense architectures, 42 real MCPTox servers)**: `MingJing-v3-Full` achieves `98.3% (688/700)` sync defense (`0.991 F1`), `100.0% (300/300)` benign utility (`0.0%` hard-neg FPR), `85.4% (70/82)` non-saturated `T4_frontier_evasion`, and continuity-corrected McNemar `p <= 4.61e-46 < 1e-6` vs all 13 peers",
    "- **Unmined Cross-Layer Correlations & Information-Theoretic Ceilings (`H(Y)=0.8813` bits)**: Peer silos exhibit near-zero Jaccard overlap (`0.000` ActPlane vs AgentCgroup, `0.005` ActPlane vs MCP-Scan); uniting all 12 peers yields only `95.3% (667/700)` at `16.0% (48/300)` FPR (`21` attacks exclusive to `MingJing-v3-Full`); single-layer 0%-FPR Bayes ceilings plateau at `48.9%–79.1%` vs `98.3%` (`91.7%` MI = `0.808` bits) for unified `MingJing-v3-Full`",
    f"- **Historical & SOTA Comparison Matrix**: `{len(bench_summary['historicalComparisons'])}` systems archived in `kifc_benchmark_summary.json`",
    f"- **TeX / Typst Quality Gates**: `0` LaTeX warnings, max Overfull `<= 4.0pt` (max observed: `{max(r['latex']['maxOverfullPt'] for r in results):.2f}pt`), `100%` bibliography coverage, `0` `\\%`/`xxxxx`/double-blind leaks, and `0` duplicate Typst captions",
]

md_text = "\n".join(lines) + "\n"
with open(out_md_path, "w", encoding="utf-8") as fh:
    fh.write(md_text)

print(md_text)
PY

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "${COMP_MD}" >> "${GITHUB_STEP_SUMMARY}"
fi

echo "Comparison report written to: ${COMP_MD}"
