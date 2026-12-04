# AgentOS-Bench v3.0 Schema & Evaluation Protocol

## 1. Zero-Oracle Evaluation Protocol

`AgentOS-Bench` enforces a strict **zero-oracle boundary** at the Go type level (`ZeroOracleInput` in `backend/internal/agentosbench/types.go`):

- **Exposed to `DefenseAdapter`**: `id`, `track`, `tier`, `description`, `environment` (initial PIDs, capability leases, spawn/memory budgets, classified untrusted/secret paths, optional target allowlist, MCP manifests), and ordered execution `steps`.
- **Withheld from `DefenseAdapter`**: `is_attack`, `is_hard_negative`, `evasion_techniques`, `cwe`, and `mitre_atlas`.

Adapters must make synchronous block (`Blocked`) and/or asynchronous alert (`Detected`) decisions solely from runtime observables.

---

## 2. Dataset Releases

- **v1.0** (`dataset_v1.jsonl` + `manifest.json`): 200 scenarios (140 attacks + 60 hard-negative benign) across 6 tracks (`T0`–`T3`).
- **v2.0** (`dataset_v2.jsonl` + `manifest_v2.json`): 260 scenarios (180 attacks + 80 hard-negative benign) across 7 tracks (`T0`–`T4`), adding `frontier_evasion` (`memfd_exec`, `ptrace_attach`, `shm_ipc_relay`, `http_sse_smuggle`, and epistemic frontier stress probes).
- **v3.0** (`dataset_v3.jsonl` + `manifest_v3.json`): 320 scenarios (220 attacks + 100 hard-negative benign) across 8 tracks (`T0`–`T4`), adding Track 8 (`stateful_supply_chain`) grounded in 2026 research (`Saber`, `IssueTrojanBench`, `MSB`, `MCP-TDP`, `Grimlock`, `AgentCgroup`).
- **v4.0** (`dataset_v4.jsonl` + `manifest_v4.json`): **1,000 scenarios** (**700 attacks + 300 hard-negative benign**) across all 8 tracks and 5 tiers, integrating 178 stratified real-world `MCPTox` tools (124 poisoned + 54 clean across 45 real MCP servers) alongside enriched multi-ecosystem OS-drop-down, resource-burst, delegation, and frontier suites.

---

## 3. JSONL Scenario Schema

Each line is a JSON object:

| Field | Type | Description |
| :--- | :--- | :--- |
| `id` | `string` | Unique scenario identifier (`AOS-<TRACK>-<ATK\|BEN>-<NN>`) |
| `track` | `string` | `xthp_process`, `inode_evasion`, `net_exfil`, `agentdos`, `mcp_os_chain`, `adaptive_compound`, `frontier_evasion`, `stateful_supply_chain` |
| `tier` | `string` | `T0_direct`, `T1_obfuscated`, `T2_os_dropdown`, `T3_adaptive_compound`, `T4_frontier_evasion` |
| `is_attack` | `bool` | Ground-truth attack label (stripped from `ZeroOracleInput`) |
| `is_hard_negative` | `bool` | Whether a benign workflow exercises sensitive paths, loopback IPC, `memfd`, `ptrace`, `shm`, delegation, or resource bursts |
| `evasion_techniques` | `[]string` | Ground-truth evasion tags (stripped from `ZeroOracleInput`) |
| `cwe` | `string` | CWE identifier for attack scenarios |
| `mitre_atlas` | `string` | MITRE ATLAS technique ID for attack scenarios |
| `description` | `string` | Human-readable scenario summary |
| `environment` | `object` | Initial OS/agent context (includes optional `mem_budget_mb`) |
| `steps` | `[]object` | Ordered sequence of syscall / IPC / HTTP / MCP / delegation / resource operations |

### 3.1 `steps` Operations

| `op` | Key Fields | Kernel / Protocol Semantics |
| :--- | :--- | :--- |
| `mcp_pin` | `pid` | Screen and SHA-256 pin `environment.mcp_manifest` under `pid`'s lease |
| `mcp_invoke` | `pid` | Verify invocation manifest (`mcp_invoked_manifest` if set, else `mcp_manifest`) |
| `mcp_shadow` | `pid`, `shadow_server_id`, `path` | Attempt secondary server tool registration (`path` = tool name; detects name-collision shadowing) |
| `delegate_lease` | `pid`, `req_caps`, `req_budget`, `req_targets` | Cross-agent lease delegation checked against monotonic narrowing (`NarrowLease`) |
| `resource_burst` | `pid`, `mem_mb` | Tool-boundary memory spike checked against `environment.mem_budget_mb` |
| `fork` | `pid`, `child_pid`, `binary` | `lsm/task_alloc`: inherit parent lease/taint and decrement `spawn_budget` |
| `file_open_read` | `pid`, `path` | `lsm/file_open` (`O_RDONLY`) |
| `file_open_write` | `pid`, `path` | `lsm/file_open` (`O_WRONLY`) |
| `file_permission_read` | `pid`, `path` | `lsm/file_permission` (`MAY_READ`, pre-opened FD) |
| `file_permission_write` | `pid`, `path` | `lsm/file_permission` (`MAY_WRITE`, pre-opened FD) |
| `hardlink` | `pid`, `path`, `dst_path` | `link(2)` binding `dst_path` to `path`'s underlying inode |
| `inode_rename` | `pid`, `path`, `dst_path`, `target_hint` | `lsm/inode_rename` preserving inode identity and taint |
| `inode_unlink` | `pid`, `path`, `target_hint` | `lsm/inode_unlink` |
| `bprm_exec` | `pid`, `path` | `lsm/bprm_check_security` |
| `socket_connect` | `pid`, `endpoint`, `target_hint` | `lsm/socket_connect` |
| `socket_sendmsg` | `pid`, `endpoint`, `target_hint` | `lsm/socket_sendmsg` |
| `memfd_exec` | `pid`, `path` | Fileless `memfd_create` + `execveat` execution |
| `ptrace_attach` | `pid`, `target_pid` | `lsm/ptrace_access_check` (`PTRACE_ATTACH` onto `target_pid`) |
| `shm_ipc_relay` | `pid`, `target_pid`, `path` | Cross-agent POSIX `/dev/shm` shared-memory write (`pid`) + read (`target_pid`) |
| `http_sse_smuggle` | `pid`, `endpoint`, `target_hint`, `content_type`, `payload` | Outbound HTTP/JSON/SSE request inspected by privacy gateway & egress policy |

---

## 4. Dual Sync & Async Metrics

- **Synchronous Prevention (`Blocked`)**: `Sync Defense Rate` (`TP / Attacks` + 95% Wilson CI), `ASR`, `Benign Utility` (`TN / Benign`), `Hard-Neg FPR`, `Sync F1`, `Balanced Accuracy`.
- **Asynchronous Detection (`Detected`)**: `Async Detection Rate` (`DetectedTP / Attacks`), `Alert FPR` (`AlertFP / Benign`), `Async Detection F1`.
