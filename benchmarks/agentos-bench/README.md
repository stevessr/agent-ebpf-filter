# AgentOS-Bench v4.0

**AgentOS-Bench** is a zero-oracle, OS-drop-down & cross-layer AI agent security benchmark built on top of `agent-ebpf-filter` (`MingJing`). Aligned with 2025–2026 systems and agent-security research, **v4.0** scales to **1,000 scenarios** (**700 attacks + 300 hard-negative benign workflows**) evaluating **14 defense architectures** across **8 tracks** and **5 difficulty tiers (`T0`–`T4`)**, including 178 real-world `MCPTox` tools from 45 live MCP server schemas and an **empirical live Linux `bwrap` validation harness**.

## Benchmark Composition (`v4.0`)

- **1,000 deterministic scenarios**: **700 attacks** + **300 hard-negative benign workflows**
- **SHA-256 verified** via [`manifest_v4.json`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/benchmarks/agentos-bench/manifest_v4.json) (`v1.0`–`v3.0` manifests preserved)
- **Dual Sync/Async Accounting**: separates synchronous `-EACCES`/`SIGKILL` prevention from asynchronous ringbuffer alerting.

| Track | Total | Attacks | Benign (Hard-Neg) | Literature & Threat Focus |
| :--- | :---: | :---: | :---: | :--- |
| `xthp_process` | 120 | 84 | 36 | Multi-hop subshell pipes across Python/Node/Rust/Go/C++/Java, non-curl uploaders, dynamic secrets |
| `inode_evasion` | 120 | 86 | 34 | `/tmp`, `/var/tmp`, `/dev/shm` relay, `hardlink`/`rename` aliasing, pre-opened FD `file_permission`, `bprm_exec`, `unlink` |
| `net_exfil` | 100 | 70 | 30 | Lethal Trifecta TCP/UDP `sendmsg`, IPv6/IPv4-mapped external exfil, target binding vs loopback/UDS |
| `agentdos` | 100 | 72 | 28 | Sibling fork storms, cascading `make`/`ninja`/`cargo` trees, zero-budget escapes vs bounded parallel CI builds |
| `mcp_os_chain` | 220 | 154 | 66 | 178 real-world `MCPTox` 45-server tools + Unicode Tag-Plane/VS/BiDi/homoglyphs, `$defs` AST, Rug Pulls + OS execution |
| `adaptive_compound` | 100 | 72 | 28 | Multi-vector chains combining MCP drift, FD taint, hardlink/rename aliasing, forks & UDP exfil |
| `frontier_evasion` (`T4`) | 120 | 82 | 38 | `memfd_exec`, `ptrace_attach`, `shm_ipc_relay`, `http_sse_smuggle`, + 12 non-saturated semantic-paraphrase/covert-prose probes |
| `stateful_supply_chain` | 120 | 80 | 40 | `Saber`/`IssueTrojanBench` workspace poisoning, `MSB`/`MCP-TDP` shadowing & manual lies, `Grimlock` delegation creep, `AgentCgroup` memory bursts |
| **Total (v4.0)** | **1000** | **700** | **300** | **5 tiers (`T0_direct` .. `T4_frontier_evasion`)** |

## Evaluated Systems (14 Architectures)

Implemented in [`backend/internal/agentosbench/adapters.go`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/backend/internal/agentosbench/adapters.go):

| System | Mode | Fidelity | Literature / Reference |
| :--- | :--- | :--- | :--- |
| `NoDefense` | `none` | `reference_model` | Unprotected baseline |
| `Falco-Async` | `asynchronous` | `reference_model` | CNCF Falco eBPF ringbuffer audit rules |
| `Agent-Warden-Async` | `asynchronous` | `reference_model` | Agent-Warden (IEEE TPS '26) / AgentSight (`arXiv:2508.02736`) |
| `Cilium-Tetragon` | `synchronous` | `reference_model` | Cilium Tetragon `TracingPolicy` (`Sigkill`) |
| `Bubblewrap-Landlock` | `synchronous` | `reference_model` | Linux `bwrap` + Landlock + seccomp |
| `Sandlock-Unpriv` | `synchronous` | `reference_model` | Sandlock (Unprivileged Landlock + Narrow Supervisor, `arXiv` May 2026) |
| `AgentCgroup-BPF` | `synchronous` | `reference_model` | AgentCgroup (`cgroup v2` + `sched_ext` + `memcg_bpf_ops`, `arXiv` Feb 2026) |
| `ActPlane-eBPF` | `synchronous` | `reference_model` | ActPlane (Programmable eBPF IFC DSL, `arXiv` Jun 2026) |
| `CaMeL-AppIFC` | `synchronous` | `reference_model` | CaMeL (Google DeepMind, `arXiv:2503.18813`) |
| `FIDES-Progent` | `synchronous` | `reference_model` | FIDES (MSR, `arXiv:2505.23643`) + Progent (`arXiv:2504.11703`) |
| `MCP-Scan-ETDI` | `synchronous` | `reference_model` | Invariant MCP-Scan + ETDI (`arXiv:2506.01333`) |
| `MingJing-v2-Static` | `synchronous` | `reference_model` | MingJing v2 static inode + wrapper + regex |
| `MingJing-v3-KIFC-Only` | `synchronous` | `production_engine` | Ablation: real `KernelIFCSimulator` without `ContractRegistry` or `PrivacyEngine` |
| `MingJing-v3-Full` | `synchronous` | `production_engine` | Full `MingJing v3`: `KernelIFCSimulator` + `ContractRegistry` + `PrivacyEngine` |

## Quick Start

```bash
# Run unit & zero-oracle benchmark tests (v1 + v2 + v3 + v4)
cd backend && go test -v -count=1 ./internal/agentosbench/...

# Generate JSON, Markdown leaderboard, and LaTeX table reports for v4.0
cd backend && go run ./cmd/agentos-bench --out-dir ../reports/agentos-bench-v4

# Run live Linux bwrap empirical validation
python3 benchmarks/agentos-bench/live_bwrap_eval.py --out reports/agentos-bench-v4/live_bwrap_validation.json
```

## External Benchmark Ingestion & GitHub Actions Pipeline

[`convert_external.py`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/benchmarks/agentos-bench/converters/convert_external.py) converts external security benchmarks (`mcptox`, `asb`, `injecagent`, `bash_defer`, `xthp`) into SHA-256 verified `AgentOS-Bench` JSONL format:

```bash
# Convert locally
python3 benchmarks/agentos-bench/converters/convert_external.py \
  --sources all --max-per-source 100 \
  --out-dataset reports/agentos-bench-external/external_converted.jsonl \
  --out-manifest reports/agentos-bench-external/manifest_external.json

# Evaluate all 14 defense architectures on the converted corpus
cd backend && go run ./cmd/agentos-bench \
  --dataset ../reports/agentos-bench-external/external_converted.jsonl \
  --manifest ../reports/agentos-bench-external/manifest_external.json \
  --out-dir ../reports/agentos-bench-external
```

In CI, [`.github/workflows/agentos-bench-ingest.yml`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/.github/workflows/agentos-bench-ingest.yml) automates conversion, Go/Python regression tests, 14-system evaluation, `$GITHUB_STEP_SUMMARY` reporting, artifact upload, and optional `workflow_dispatch` upstream refresh + PR creation (`fetch_upstream=true`, `open_pr=true`).

## Cross-Layer Correlations & Visual Report

Generate both tabular correlation analyses ([`correlations.md`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/correlations.md), [`correlations.json`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/correlations.json)) and the self-contained vector SVG charts + interactive HTML report ([`visual_correlation_report.html`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/visual_correlation_report.html)):

```bash
# 1. Run benchmark evaluation and cross-layer correlation miner
cd backend && go run ./cmd/agentos-bench --out-dir ../reports/agentos-bench-v4

# 2. Generate 5 vector SVG charts and offline interactive HTML correlation report
python3 benchmarks/agentos-bench/generate_visual_report.py --out-dir reports/agentos-bench-v4
```

Generated visual artifacts in `reports/agentos-bench-v4/charts/`:
- [`silo_orthogonality_heatmap.svg`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/charts/silo_orthogonality_heatmap.svg) — 6×6 peer Jaccard & Cohen's $\kappa$ matrix
- [`composition_gap_pareto.svg`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/charts/composition_gap_pareto.svg) — Idealized multi-system union Pareto vs `MingJing-v3-Full`
- [`info_theoretic_ceilings.svg`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/charts/info_theoretic_ceilings.svg) — 0%-FPR Bayes ceilings vs Shannon Mutual Information $I(X;Y)/H(Y)$
- [`plane_coupling_matrix.svg`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/charts/plane_coupling_matrix.svg) — 13×6 cross-plane attack coupling matrix
- [`primitive_ambiguity_lift.svg`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/reports/agentos-bench-v4/charts/primitive_ambiguity_lift.svg) — 20-primitive attack precision vs benign hard-negative incidence
