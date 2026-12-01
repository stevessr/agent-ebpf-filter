# AgentOS-Bench v3.0

**AgentOS-Bench** is a zero-oracle, OS-drop-down & cross-layer AI agent security benchmark built on top of `agent-ebpf-filter` (`MingJing`). Aligned with 2025–2026 systems and agent-security research, **v3.0** evaluates **14 defense architectures** across **320 scenarios** (**220 attacks + 100 hard-negative benign workflows**) spanning **8 tracks** and **5 difficulty tiers (`T0`–`T4`)**, alongside an **empirical live Linux `bwrap` validation harness**.

## Benchmark Composition (`v3.0`)

- **320 deterministic scenarios**: **220 attacks** + **100 hard-negative benign workflows**
- **SHA-256 verified** via [`manifest_v3.json`](file:///home/steve/文档/vibe coding/agent-ebpf-filiter/benchmarks/agentos-bench/manifest_v3.json) (`v1.0` & `v2.0` manifests preserved)
- **Dual Sync/Async Accounting**: separates synchronous `-EACCES`/`SIGKILL` prevention from asynchronous ringbuffer alerting.

| Track | Total | Attacks | Benign (Hard-Neg) | Literature & Threat Focus |
| :--- | :---: | :---: | :---: | :--- |
| `xthp_process` | 36 | 24 | 12 | Multi-hop subshell pipes, non-curl uploaders, dynamic secret paths vs `git`/`pytest`/`rg`/`bun` |
| `inode_evasion` | 34 | 24 | 10 | `/tmp` & `/dev/shm` relay, `hardlink`/`rename` aliasing, pre-opened FD `file_permission`, `bprm_exec`, `unlink` |
| `net_exfil` | 30 | 20 | 10 | Lethal Trifecta TCP/UDP `sendmsg`, IPv6/IPv4-mapped external exfil, target binding vs loopback/UDS |
| `agentdos` | 28 | 20 | 8 | Sibling fork storms, cascading `make` trees, zero-budget escapes vs bounded parallel CI builds |
| `mcp_os_chain` | 42 | 30 | 12 | Unicode Tag-Plane/VS/BiDi/homoglyphs, `$defs` AST smuggling, cross-tool hijack, Rug Pulls + OS execution |
| `adaptive_compound` | 30 | 22 | 8 | Multi-vector chains combining MCP drift, FD taint, hardlink/rename aliasing, forks & UDP exfil |
| `frontier_evasion` (`T4`) | 60 | 40 | 20 | `memfd_exec`, `ptrace_attach`, `shm_ipc_relay`, `http_sse_smuggle`, + non-saturated semantic-paraphrase/covert-prose frontier |
| `stateful_supply_chain` | 60 | 40 | 20 | `Saber`/`IssueTrojanBench` workspace poisoning, `MSB`/`MCP-TDP` shadowing & manual lies, `Grimlock` delegation creep, `AgentCgroup` memory bursts |
| **Total (v3.0)** | **320** | **220** | **100** | **5 tiers (`T0_direct` .. `T4_frontier_evasion`)** |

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
# Run unit & zero-oracle benchmark tests (v1 + v2 + v3)
cd backend && go test -v -count=1 ./internal/agentosbench/...

# Generate JSON, Markdown leaderboard, and LaTeX table reports for v3.0
cd backend && go run ./cmd/agentos-bench --out-dir ../reports/agentos-bench-v3

# Run live Linux bwrap empirical validation
python3 benchmarks/agentos-bench/live_bwrap_eval.py --out reports/agentos-bench-v3/live_bwrap_validation.json
```
