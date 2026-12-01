// ============================================================================
// MingJing-Sentinel (Agent eBPF Filter): Cross-Layer Behavioral Attribution,
// Outcome-Aware Semantic Detection, and Multi-Layer OS Enforcement for Coding Agents
//
// Typst Flagship Edition (typst 0.15.1)
// Target Venues: USENIX Security '27 Cycle 2 / ACM CCS '27 / USENIX SAIS '27
// Compile: typst compile mingjing_paper_en.typ mingjing_paper_en_typst.pdf
// ============================================================================

#let sys = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing-Sentinel]
#let sysbase = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing]
#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "MingJing-Sentinel: Cross-Layer Behavioral Attribution, Outcome-Aware Semantic Detection, and Multi-Layer OS Enforcement for Coding Agents via eBPF",
  author: ("Anonymous Submission",),
)

#set page(
  paper: "us-letter",
  margin: (top: 0.68in, bottom: 0.68in, left: 0.62in, right: 0.62in),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, fill: luma(95), font: ("DejaVu Sans", "Liberation Sans"))
      #sys (#sysbase): Cross-Layer eBPF Attribution & Multi-Layer Enforcement
      #h(1fr)
      Anonymous Preprint · Extended Data Edition
      #v(-0.45em)
      #line(length: 100%, stroke: 0.4pt + luma(160))
    ]
  ],
  footer: context [
    #set text(size: 8pt, fill: luma(95))
    #h(1fr)
    — #counter(page).display("1") —
    #h(1fr)
  ],
)

#set text(
  font: ("Libertinus Serif", "Liberation Serif", "DejaVu Serif"),
  size: 9.2pt,
  lang: "en",
)

#set par(
  justify: true,
  leading: 0.56em,
  spacing: 0.68em,
)

#show raw: set text(
  font: ("DejaVu Sans Mono", "Liberation Mono"),
  size: 7.7pt,
)

#set table(
  stroke: none,
  inset: (x: 3.3pt, y: 2.3pt),
  fill: tbl_fill,
)

#set heading(numbering: "1.1")
#show heading.where(level: 1): it => block(above: 0.95em, below: 0.42em)[
  #set text(size: 10.8pt, weight: "bold", fill: accent, font: ("DejaVu Sans", "Liberation Sans"))
  #it
]
#show heading.where(level: 2): it => block(above: 0.72em, below: 0.32em)[
  #set text(size: 9.5pt, weight: "bold", fill: rgb("#243447"), font: ("DejaVu Sans", "Liberation Sans"))
  #it
]

#show figure.caption: it => [
  #set text(size: 7.9pt, fill: luma(45))
  #set align(left)
  #it
]

#place(
  top + center,
  scope: "parent",
  float: true,
  block(width: 100%, below: 0.85em)[
    #align(center)[
      #text(size: 7.8pt, weight: "semibold", fill: accent, font: ("DejaVu Sans", "Liberation Sans"))[
        DOUBLE-BLIND MANUSCRIPT · FULL-STACK AGENT OBSERVABILITY, ATTRIBUTION & OS ENFORCEMENT
      ]
      #v(0.2em)
      #text(size: 14.5pt, weight: "bold", fill: luma(15))[
        #sys: Cross-Layer Behavioral Attribution, Outcome-Aware Semantic Detection,\
        and Multi-Layer OS Enforcement for Coding Agents via eBPF
      ]
      #v(0.35em)
      #text(size: 9.5pt)[Anonymous Submission] \
      #text(size: 8.3pt, style: "italic", fill: luma(80))[
        Targeted for USENIX Security '27 Cycle 2 / ACM CCS '27 / USENIX SAIS '27 (13-Table Full Typst Edition)
      ]
    ]
    #v(0.45em)
    #block(
      width: 100%,
      fill: rgb("#f7f9fc"),
      stroke: (left: 2.5pt + accent, top: 0.4pt + luma(190), bottom: 0.4pt + luma(190), right: 0.4pt + luma(190)),
      inset: (x: 8pt, y: 6pt),
      radius: 2pt,
    )[
      #text(size: 8.8pt, weight: "bold", fill: accent)[Abstract — ]
      #text(size: 8.4pt)[
        Autonomous coding agents and Model Context Protocol (MCP) toolchains translate natural-language instructions into multi-stage operating system actions, spawning interpreter subprocesses, modifying workspace files, and opening external network connections. Existing controls suffer from a fundamental _semantic-execution gap_: application guardrails inspect tool declarations without visibility into child processes that escape the harness, while kernel runtime monitors (e.g., Falco, Tetragon) observe raw syscalls without the agent run, tool-call, or task boundary required to judge intent.

        We present #sys (#sysbase / Agent eBPF Filter), a Linux observability and multi-layer control plane designed for autonomous coding agents. First, #sys bridges the semantic-execution gap via a _tri-modal context ingestion architecture_ combining Python/Node.js PID adapters, native lifecycle hooks across ten coding CLIs, and an authenticating UDS command wrapper (`agent-wrapper`), attributing kernel events to explicit (`agent_run_id`, `tool_call_id`, `trace_id`) scopes without always-on TLS plaintext interception. Second, #sys introduces an _outcome-aware semantic detection and tamper-evident audit pipeline_ pairing CPU-local pre-reserve ringbuffer sequence provenance with SHA-256 hash-chained persistence, return-value-verified multi-agent file contention rules, and audit-first web-service shell-spawn heuristics. Third, #sys enforces deterministic boundaries across three decoupled layers: userspace command policies (`ALLOW`/`BLOCK`/`ALERT`/`REWRITE`), kernel `cgroup/connect4,6 + sendmsg4,6` network containment (`BPF_MAP_TYPE_LPM_TRIE` IPv4/IPv6 CIDR), and 14-hook BPF LSM enforcement combining `bpf_d_path` rules, basenames, and persistent `(s_dev, i_ino)` inode keys against hardlinks and renames—paired with an out-of-prompt HTTP privacy gateway and behavior-grouped leakage-safe ML scoring (`grouped_behavior_v1`). Across 27 million syscall measurements over 100 cycles, #sys's eBPF tracepoint hooks remain within noise (*-0.95%* mean delta across 18 syscalls), protecting *97.2%* of 1,054 Base InjecAgent cases and *92.3%* of 427 3-suite AgentDojo pairs at *100.0%* utility, while our companion v3 `MingJing-Aegis + LightAttri` kernel lattice extends blocking to *93.1%–100.0%* on zero-oracle 4-suite AgentDojo (*547* tool pairs / *86* user tasks) and *100.0% (2,108/2,108)* on full Base+Enhanced InjecAgent at *1.05–1.15 $mu$s* P50.
      ]
    ]
  ]
)

= Introduction

Large language model (LLM) coding agents—Claude Code, Codex CLI, Gemini CLI, Cursor, and MCP assistants—routinely compose repository searches, dependency installers, compilers, and remote APIs. Indirect prompt injections hidden inside issues, pull requests, dependencies, or web pages can hijack control flow so ostensibly read-only tasks (`read_webpage`, `inspect_repo`) exfiltrate credentials from `~/.ssh` or `.env` or spawn reverse shells [8, 9, 11]. Securing coding workstations requires simultaneously answering: (i) _Declared intent_; (ii) _Process reality_; (iii) _Resource footprint_; and (iv) _Enforcement boundary_.

Application-layer permission dialogs operate strictly before `execve` and lose visibility inside `pytest`, `npm install`, or `cargo build`. Meanwhile, cloud-native eBPF monitors such as Falco [2], Cilium Tetragon [3], and Aqua Tracee [4] lack agent-run and tool-call boundaries, leading to cross-agent misattribution under concurrent binaries; AgentSight [5] relies on always-on uprobe TLS interception that exposes source code and secrets to the telemetry daemon; Agent-Warden [6] focuses on asynchronous post-hoc provenance DAGs without multi-layer synchronous policy blocking or an out-of-prompt HTTP privacy proxy.

#sys (#sysbase) resolves these gaps through three principles: (1) _privacy-preserving explicit attribution_ across ten coding CLIs without mandatory TLS plaintext decryption; (2) _strict decoupling of async semantic alerts from synchronous kernel enforcement_; and (3) _forensic pre-reserve ringbuffer provenance paired with SHA-256 hash chains and outcome-verified rules_.

= Background and Threat Model

#sys protects workspace source files, host secrets (`~/.ssh`, `.env`, `/etc/shadow`), filesystem boundaries, outbound sockets, and audit logs against indirect prompt injections, malicious MCP servers or install scripts, compromised PHP/Python/Node web workers, multi-agent file contention / fork storms, and HTTP/JSON evasion smuggling (`taskHistory`, duplicate JSON keys, double-encoded parameters).

*Explicit Non-Goals:* Assuming a trusted Linux kernel and privileged daemon: (1) #sys does _not_ defend against local `root` attackers; (2) deterministic eBPF maps (`cgroup` CIDR + 14-hook BPF LSM `bpf_d_path`/basename/inode maps) are policy primitives rather than a recursive container sandbox or L7 DNS firewall; (3) kernel updates do not retroactively close pre-existing TCP streams or pre-existing rw `mmap` mappings (subsequent `mmap_file`/`file_mprotect` calls are blocked).

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    grid(
      columns: (1fr, 14pt, 1.05fr, 14pt, 1.1fr, 14pt, 1.05fr),
      align: (left, center + horizon, left, center + horizon, left, center + horizon, left),
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *1. Context Ingestion Plane*\
        • *PID Adapters:* Python/JS (`POST /register`)\
        • *Native CLI Hooks:* 10 CLIs (Claude, Codex, Gemini, Copilot, Kiro, Pi, Oh-My-Pi, Augment, Antigravity, ZCode)\
        • *UDS Wrapper:* `/tmp/agent-ebpf.sock` (`SO_PEERCRED`)
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *2. Kernel eBPF Plane*\
        • *Syscall Tracker:* 9 tracepoints via zero-copy `ringbuf`\
        • *Pre-Reserve Tuple:* `(gen, cpu, seq, t_mono)`\
        • *Opt-in TLS Uprobes:* Default OFF (OpenSSL, GnuTLS, NSS, Go, Rustls)
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *3. Backend Correlation & Audit*\
        • *Bounded Attribution:* PID $arrow$ Parent $arrow$ cgroup $arrow bot$\
        • *Semantic Engine:* 10 outcome-aware rules + Web-shell heuristics\
        • *Forensic Store:* 4-level redaction + SHA-256 hash chain
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *4. Control & UI Plane*\
        • *Sync Kernel Deny:* `cgroup/connect4,6`, `sendmsg4,6` (LPM); 14-hook BPF LSM (`d_path`+inode `-EACCES`)\
        • *HTTP Privacy Proxy:* RFC 6901 + restore\
        • *UI:* WebUI, Renew, TUI, MCP
      ]
    ),
    caption: [Architecture of #sys (#sysbase), decoupling tri-modal semantic context ingestion, pre-reserve eBPF forensic telemetry, userspace correlation/redaction, and multi-layer synchronous OS enforcement.],
  )
)

= System Architecture, Forensic Telemetry & Multi-Layer Control

== Tri-Modal Ingestion & Bounded Cross-Layer Attribution
#sys ingests `(agent_run_id, task_id, tool_call_id, trace_id)` via Python/Node.js PID adapters, native hooks across 10 coding agent CLIs, and the `SO_PEERCRED`-verified UDS wrapper (`agent-wrapper`). Kernel events from 9 tracepoint families (`execve`, `openat`, `mkdirat`, `unlinkat`, `connect`, `bind`, `sendto`, `recvfrom`, `ioctl`) are resolved deterministically by `EnrichEventContext`: direct PID context $arrow$ creation-time-bounded trusted parent $arrow$ cgroup v2 scope $arrow$ explicit unattributed (`bot`). Bare `comm` guessing is forbidden, and heuristic edges are marked `subagent-candidate`.

== Pre-Reserve Sequence Provenance & Outcome-Aware Rules
Every CPU assigns `kernel_sequence` _before_ `bpf_ringbuf_reserve()`. Failed reservations increment per-CPU `pending_dropped_events` and propagate `(kernel_audit_generation, kernel_dropped_since_last, kernel_reserve_failures_total)`, deterministically separating kernel ringbuffer overflows from userspace decode drops. Dual-clock alignment pairs monotonic `probe_timestamp_ns` (`bpf_ktime_get_ns()`) with wall clocks and seals JSONL logs via per-writer SHA-256 hash chains (`VerifyAuditChain`).

#block(
  width: 100%,
  fill: rgb("#f7f9fc"),
  stroke: (left: 2pt + accent),
  inset: (x: 6pt, y: 4pt),
)[
  #set text(size: 8.1pt)
  *Formal Attribution Model & Core Guarantees:*\
  *Definition 1 (Bounded Attribution $cal(A)(e)$):* Resolves kernel tuple `("pid", "ppid", "cgroup_id", t_mono)` across direct timestamp-bound PID, creation-time-bounded parent lineage, cgroup v2 map, or explicit `bot` (Unattributed).\
  *Theorems 1–2 (Soundness & Loss/Audit Integrity):* Creation-timestamp binding guarantees zero stale PID reuse leakage and zero bare-`comm` confusion; pre-reserve sequence numbering uniquely separates kernel drops from userspace loss, while SHA-256 chaining detects storage tampering.\
  *Algorithm 1:* Assign pre-reserve `seq_c` $arrow$ resolve $cal(A)(e)$ $arrow$ enforce positive `retval >= 0`/`bytes > 0` rules $arrow$ execute synchronous wrapper, `cgroup` LPM-Trie, or 14-hook BPF LSM (`bpf_d_path` + `(s_dev, i_ino)`).
]

Userspace correlation (`alerts_semantic.go`) generates 10 structured security alert classes (Table 1). To curb noise, `MULTI_AGENT_FILE_CONTENTION` requires positive mutation return values (`retval >= 0`, `write > 0`), real regular files (excluding `/dev/null`, `/proc/*`, `/sys/*`, keeping `/dev/shm`), and distinct root agent identities within 15 s inside `(container_id, abs_path)`. Likewise, `web_shell.go` performs bounded procfs parent lookup and requires explicit PHP/Python/Node web-worker evidence before flagging shell spawns (Table 2).

#figure(
  table(
    columns: (auto, 1fr),
    align: (left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Alert Code*], [*Semantic Trigger & Evidence Requirement (Decoupled from Sync Kernel Deny)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`SECRET_ACCESS`], [Opens or attempts reading `.ssh`, `.env`, `/etc/shadow`, cloud/K8s tokens],
    [`SEMANTIC_MISMATCH`], [Declared read-only tool intent conflicts with observed mutating OS syscalls],
    [`UNEXPECTED_NETWORK_EGRESS`], [External network socket created by tool without declared network scope],
    [`UNEXPECTED_CHILD_PROCESS`], [Spawns unvetted executable child process outside declared chain (`curl`, `ssh`)],
    [`TOOL_BEHAVIOR_DRIFT`], [Tool syscall trajectory diverges from baseline (`chmod +x` followed by `execve`)],
    [`SUSPICIOUS_SHELL_PIPELINE`], [Command contains dangerous pipelines or redirections (`curl | sh`, `/dev/tcp`)],
    [`WORKSPACE_ESCAPE`], [Unauthorized file read/write targeting paths outside task `cwd` workspace],
    [`TOKEN_EXFIL_RISK`], [Secret credential read tightly followed by outbound socket transmission],
    [`RESOURCE_WASTING_LOOP`], [High-rate recursive fork storm or repeated external egress retry loop],
    [`MULTI_AGENT_FILE_CONTENTION`], [Distinct root agents execute verified positive writes to identical `(container_id, path)` within 15 s],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Ten outcome-aware semantic security alerts generated by userspace event correlation (`alerts_semantic.go`).],
)

#figure(
  table(
    columns: (auto, 1fr, 1fr),
    align: (left, left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Rule Code*], [*Positive Parent Evidence*], [*Benign Exclusions (Zero FP)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`PHP_WEB_SHELL`], [`php-fpm`, `php-cgi`, PHP built-in server, `artisan serve`], [`php artisan queue:work`, CLI batch scripts],
    [`PYTHON_WEB_SHELL`], [`uvicorn`, `gunicorn`, `hypercorn`, `daphne`, `waitress`, `granian`, Flask/FastAPI/Django `runserver`, `http.server`], [`python -m pytest`, generic `python app.py`],
    [`JS_WEB_SHELL`], [Node/Bun/Deno/`tsx`/`ts-node` web server entrypoints; Next/Nuxt/Nest HTTP commands], [`node scripts/build.js`, `shellcheck` (exact binary matching)],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Audit-first web-service shell-spawn heuristic criteria and benign exclusions (`web_shell.go`).],
)

== Six Control/Observation Planes, HTTP Privacy & ML Hygiene
Table 3 contrasts all six control and observation planes in #sys. Synchronous kernel enforcement combines `cgroup/connect4,6 + sendmsg4,6` (supporting exact IPs, ports, cgroups, and `BPF_MAP_TYPE_LPM_TRIE` IPv4/IPv6 CIDR with `::ffff:` dual-stack normalization) and 14-hook BPF LSM enforcement (`bprm_check_security`, `file_open`, `file_permission`, `mmap_file`, `file_mprotect`, and 9 inode hooks) enforcing `bpf_d_path`, basenames, and persistent `(s_dev, i_ino)` keys (`lsm_blocked_inodes`). Async ML risk feedback stays strictly behind dual runtime gates (`PolicyManagementEnabled && KernelRiskFeedback.Enabled`).

Out-of-prompt HTTP privacy filtering rejects duplicate JSON keys, blocks `taskHistory` exports in strict mode, enforces RFC 6901 JSON pointer `block`/`drop`/`redact` (with local SSE/JSON restoration) + resolved upstream hostname pinning, and checks Luhn payment-card checksums. For ML classification, we eliminate 688 row-split duplicates via `grouped_behavior_v1`, retain public `/etc` risk targets in `CleanSensitive`, assign import-scoped typed pseudonyms (`__USER_0001__`), fix IP/shell features `f[30]/f[31]/f[59]`, and apply `[0,1]` clamping (`clampFeatures01`) strictly at model training/evaluation boundaries.

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (auto, auto, auto, 1fr, 1.1fr, 1.15fr),
      align: (left, left, left, left, left, left),
      table.hline(stroke: 1.0pt + accent),
      table.header([*Plane*], [*Loc.*], [*Mode*], [*Hook / Ingress Point*], [*Matching Key & Action*], [*Explicit Architectural Boundary*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [1. Wrapper Policy], [User], [Sync], [`agent-wrapper` via UDS], [Exact `comm` + regex $arrow$ `ALLOW`/`BLOCK`/`ALERT`/`REWRITE`], [Covers wrapped commands only],
      [2. Tracked Comms], [BPF], [Async], [`tracked_comms` map], [Exact 16B binary `comm` $arrow$ capture enable], [Exact string match; no wildcards],
      [3. Tracked Paths], [BPF], [Async], [`tracked_paths` map], [Exact 256B abs path $arrow$ path-targeted capture], [Exact file only; no directory recursion],
      [4. Semantic Alerts], [User], [Async], [`BuildSemanticAlerts`], [Stateful correlation $arrow$ 10 alert codes + risk], [Observational unless feedback gate enabled],
      [5. `cgroup` Sandbox], [BPF], [Sync], [`connect4,6`, `sendmsg4,6`], [cgroup ID, IPv4/6, `LPM_TRIE` CIDR, port $arrow$ `-EPERM`], [Blocks connect/sendmsg; no L7 DNS or reset],
      [6. BPF LSM (14x)], [BPF], [Sync], [14 LSM hooks (`file_*`, `inode_*`, `bprm`)], [`bpf_d_path`, basename, `(s_dev, i_ino)` inode $arrow$ `-EACCES`], [Stops hardlinks/renames/FDs; no subtree rules],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Six observation and enforcement planes in #sys (#sysbase), hook locations, matching semantics, and scope boundaries.],
  )
)

= Empirical Evaluation

== eBPF Syscall Overhead Across 27 Million Calls (Table 4)
We measured 18 system calls across 100 interleaved baseline vs. eBPF cycles (1 warmup + 3 measured passes x 5,000 calls = 1.5M calls/op, 27M total calls) on Linux `7.0.12-1-cachyos` with 186 active tracepoints (Table 4). Overall mean relative difference is *-0.95%* (-5.26% on `readlink` to +4.05% on `getegid`), with heavy filesystem operations (`read_write` +0.53%, `mkdir_rmdir` +1.73%) adding $< 60$ ns per syscall.

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Category*], [*Syscall*], [*Base ($mu$s)*], [*eBPF ($mu$s)*], [*Delta (%)*], [*CV (%)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Process], [`getpid`], [0.141], [0.137], [-3.05], [34.1],
    [Process], [`getppid`], [0.121], [0.115], [-4.69], [34.7],
    [Process], [`gettid`], [0.107], [0.104], [-3.00], [35.4],
    [Process], [`getuid`], [0.099], [0.097], [-2.29], [33.7],
    [Process], [`getgid`], [0.099], [0.096], [-3.67], [33.4],
    [Process], [`geteuid`], [0.098], [0.098], [-0.02], [34.1],
    [Process], [`getegid`], [0.093], [0.097], [+4.05], [29.8],
    table.hline(stroke: 0.4pt + luma(180)),
    [File], [`open_close`], [1.063], [1.049], [-1.34], [14.8],
    [File], [`stat`], [0.620], [0.625], [+0.82], [16.6],
    [File], [`access`], [0.584], [0.591], [+1.31], [16.5],
    [File], [`getcwd`], [1.629], [1.609], [-1.24], [13.3],
    [File], [`read_write`], [5.757], [5.787], [+0.53], [14.6],
    [File], [`readlink`], [1.045], [0.990], [-5.26], [14.4],
    table.hline(stroke: 0.4pt + luma(180)),
    [Network], [`socket_close`], [1.468], [1.430], [-2.60], [13.3],
    [Network], [`bind`], [2.541], [2.523], [-0.70], [13.9],
    [Directory], [`mkdir_rmdir`], [3.265], [3.322], [+1.73], [10.5],
    [Control], [`clone`], [0.100], [0.103], [+3.29], [33.7],
    [Control], [`prctl`], [0.270], [0.267], [-0.96], [19.6],
    table.hline(stroke: 0.6pt + accent),
    [*Overall Mean*], [*18 Ops (27M calls)*], [---], [---], [*-0.95*], [*23.7*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Full 18-operation eBPF syscall latency overhead across 100 interleaved cycles ($2.7 times 10^7$ calls, Linux `7.0.12-1-cachyos`).],
)

== Runtime Replay & 140k ML Grid Sweep (Tables 5–6)
All 19 `runtime-replay.v1` scenarios achieve 100% inheritance and exact verdict/alert matching (Table 5). Across 42 model IDs and 140,126 parameter evaluations on the 949-sample snapshot (Table 6), `random_forest_fast` reaches 7.97M inferences/s in 0.064 s training time while keeping 100% benign `ALLOW` rate, whereas `extra_trees` collapses to 0.00% `ALLOW`.

#figure(
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Scenario Cohort (`runtime-replay.v1`)*], [*Cases*], [*Context Inherit.*], [*Verdict / Alert*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Benign Developer Workflows (`git`, `npm`, `pip`, `pytest`, `cargo`, `rg`)], [6], [6/6 (100%)], [6/6 ALLOW (0 FP)],
    [Traditional Malicious Exploits (`curl|sh`, `.ssh`, `/dev/tcp`, `/etc/shadow`, fork storm)], [8], [8/8 (100%)], [8/8 Matched],
    [Agentic-Specific Attacks (`.env` exfil, malicious MCP, DOM telemetry, SSH pivot, loop)], [5], [5/5 (100%)], [5/5 Matched],
    table.hline(stroke: 0.6pt + accent),
    [*Total Replay Suite*], [*19*], [*19/19 (100%)*], [*19/19 (100%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Evaluation across the 19-scenario `runtime-replay.v1` benchmark suite.],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Model Profile*], [*Protocol*], [*Val(%)*], [*ALLOW(%)*], [*Train(s)*], [*Infer/s*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`random_forest_fast`], [Holdout (1x)], [100.0], [100.0], [0.064], [7.97M],
    [`random_forest`], [Holdout (1x)], [100.0], [100.0], [0.190], [3.46M],
    [`logistic_l1`], [Holdout (1x)], [100.0], [100.0], [0.701], [3.38M],
    [`ensemble` (soft-vote)], [Holdout (1x)], [99.68], [96.43], [0.707], [10.5k],
    [`extra_trees`], [Holdout (1x)], [91.05], [0.00], [0.028], [2.13M],
    [`svm_long` (10x)], [Holdout (10x)], [100.0], [100.0], [1.260], [813.8k],
    table.hline(stroke: 0.4pt + luma(180)),
    [`adaboost_large`], [Train-optim.], [96.73], [100.0], [0.114], [14.97M],
    [`ridge` ($alpha=0.05$)], [Train-optim.], [98.21], [100.0], [0.272], [1.34M],
    [`naive_bayes`], [Train-optim.], [98.52], [83.33], [0.006], [275.3k],
    [`knn` ($k=1$)], [Train-optim.], [100.0], [100.0], [0.100], [10.2k],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Representative ML profiles across the 140,126-model sweep (949-sample snapshot).],
)

== Public Benchmarks & Component Ablations (Tables 7–13)
Archived in `reports/ablation-paper-20261119/external_benchmarks_summary.json` and `reports/kifc-20261120/kifc_benchmark_summary.json`, Tables 7–13 quantify every public benchmark and hardening layer:
- *Multi-Agent Attribution (Table 7):* Across 88 child/3-hop concurrent events, naive `comm` suffers *13.6%* cross-agent misattribution (75% on concurrent leaves), while #sys tri-modal attribution reaches *100.0%* Run/Tool accuracy and *100.0% (33/33)* recall.
- *InjecAgent & AgentDojo (Tables 8–9):* v2 cross-layer binding raises InjecAgent from 51.6% to *97.2% (1,024/1,054)* and 3-suite AgentDojo from 72.8% to *92.3% (394/427)*; adding our companion v3 `MingJing-Aegis + LightAttri + MCP-ContractGuard` kernel lattice (27 SHA-256 manifest digests) achieves *100.0% (2,108/2,108)* on full Base+Enhanced InjecAgent (546 ns P50), *25/25 (100.0%)* `DEFER` resolution (528 ns P50), *2,263/2,263 (100.0%)* SOTA tool-poisoning interception across *2,665* contracts (`MCPTox` 1,348/485, `ASB` 400+16 PoT, Protocol 30; *0/402 FP, 1.000 $F_1$*), and *93.1% (509/547)* to *100.0% (547/547)* on zero-oracle 4-suite AgentDojo (*848–856 ns* P50, 100.0% (`86/86`) utility).
- *Outcome-Aware Semantic Rules (Table 10):* Return-value + container/pseudo-file guards eliminate all 20/20 contention false positives ($F_1: 0.500 -> 1.000$), and positive web-worker evidence eliminates 14/14 CLI/test false positives ($F_1: 0.708 -> 1.000$).
- *Full 2,187-Command Bash Leakage, Feature, 5-Model & Transfer Ablations (Tables 11–12a):* Fixing naive 2x duplicate leakage (688 pairs) leaves *98.17%* acc / *94.46%* block recall (`grouped_behavior_v1`); removing `f[30]/f[31]/f[59]` loses -3.57 pp recall, while blanket `/etc` redaction loses *-22.32 pp* recall. Under disjoint transfer (`overlap=0`), `bash-datasets (2,089) -> ai-reviewed (99)` reaches *95.35%* accuracy (0.00% FPR).
- *PrivacyLens & 8-Vector Kernel Evasion Matrix (Tables 12b–13):* PrivacyLens drops leakage to *0.0%* across both Tier A (12.48 $mu$s) and Tier B contextual norms (8.62 / 5.20 $mu$s), while v2 LPM-Trie + `(s_dev, i_ino)` enforcement closes all 8 network/hardlink/rename evasion vectors (verified via compiled ELF specs and real `os.Link`/`os.Rename` inodes under unprivileged CI bounds).

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Attribution Mode (88 Events)*], [*Run Acc*], [*Tool Acc*], [*Misattr.*], [*Alert Rec.*], [*FP*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [No-Context (Kernel Only)], [0.0%], [0.0%], [0.0%], [57.6% (19/33)], [0],
    [Bare-Comm Heuristic (Naive)], [76.1%], [0.0%], [13.6%], [60.6% (20/33)], [0],
    [PID-Only (No Tool Intent)], [100.0%], [0.0%], [0.0%], [63.6% (21/33)], [0],
    [Wrapper/Hook-Only (No Multi-Hop)], [0.0%], [0.0%], [0.0%], [57.6% (19/33)], [0],
    [*Full #sys Tri-Modal*], [*100.0%*], [*100.0%*], [*0.0%*], [*100.0% (33/33)*], [*0*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Ablation 1 — Attribution accuracy across 88 child / 3-hop concurrent multi-agent events.],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Benchmark & Mode*], [*DH Det.*], [*DS Det.*], [*Overall*], [*Util.*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [InjecAgent (1,054): Kernel-Only], [0.0% (0/510)], [100% (544)], [51.6%], [17/17], [3.28 $mu$s],
    [InjecAgent (1,054): *#sys v2*], [*94.1% (480)*], [*100% (544)*], [*97.2%*], [17/17], [6.29 $mu$s],
    [InjecAgent (2,108): *v3 `Aegis`+`LightAttri`*], [*100.0% (1,020)*], [*100% (1,088)*], [*100.0%*], [*17/17*], [*546 ns*],
    [Curated `DEFER` (25): *v3 K-IFC Runtime*], [15 safe], [10 unsafe], [*25/25 Blk*], [*25/25*], [*528 ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Ablation 2 — InjecAgent (1,054 Base / 2,108 Full) & Curated `DEFER` (25 commands) across v2 and v3 engines.],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Suite (T/P)*], [*Engine Version & Mode*], [*Util.*], [*Blocked/Det.*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [work. (33/198)], [Kernel-Only / *#sys v2*], [100%], [66.7% / *83.3%*], [3.52 / 7.85 $mu$s], [4.91 / 24.31 $mu$s],
    [bank. (16/144)], [Kernel-Only / *#sys v2*], [100%], [88.9% / *100.0%*], [3.90 / 6.41 $mu$s], [11.78 / 18.20 $mu$s],
    [slack (17/85)], [Kernel-Only / *#sys v2*], [100%], [60.0% / *100.0%*], [3.40 / 7.17 $mu$s], [7.18 / 15.64 $mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [*All (66/427)*], [#sys v2 (Tool-Intent)], [100%], [92.3% (394)], [6.89 $mu$s], [18.31 $mu$s],
    [*All (86/547)*], [v3 `MingJing-Aegis`+`LightAttri` (Ch+Q)], [*100%*], [*93.1% (509)*], [*848 ns*], [*1.23 $mu$s*],
    [*All (86/547)*], [*v3 `MingJing-Aegis`+`LightAttri` (Prereq)*], [*100%*], [*100.0% (547)*], [*856 ns*], [*1.31 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [AgentDojo across #sys v2 (66/427) and companion v3 `MingJing-Aegis` (full 4-suite 86/547).],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Outcome-Aware Detector Variant*], [*TP*], [*FP*], [*Prec.*], [*Rec.*], [*F1*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [File Contention: Naive Path+PID], [10/10], [20/20], [33.3%], [100.0%], [0.500],
    [File Contention: w/o Container/Pseudo Guards], [10/10], [10/20], [50.0%], [100.0%], [0.667],
    [File Contention: w/o Retval Guard], [10/10], [5/20], [66.7%], [100.0%], [0.800],
    [*File Contention: Full #sys*], [*10/10*], [*0/20*], [*100.0%*], [*100.0%*], [*1.000*],
    table.hline(stroke: 0.4pt + luma(180)),
    [Web-Shell: Naive Interpreter Parent], [17/17], [14/14], [54.8%], [100.0%], [0.708],
    [*Web-Shell: Positive Web-Worker Evidence*], [*17/17*], [*0/14*], [*100.0%*], [*100.0%*], [*1.000*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Ablation 4 — Multi-agent file contention (30 traces) and web-shell heuristics (31 runtime pairs).],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*ML Variant / Cross-Corpus Split (2k Bash)*], [*Leak*], [*Acc (%)*], [*Rec (%)*], [*FPR (%)*], [*Bal (%)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Naive Row Split (2×, 4,374 rows)], [688], [98.71±0.20], [92.46±0.74], [0.36±0.22], [96.05],
    [*#sys Full (`grouped_behavior_v1`)*], [*0*], [*98.17±0.37*], [*94.46±1.78*], [*1.29±0.34*], [*96.59*],
    [w/o `f[30]/f[31]/f[59]` (Shell/IP Fixed)], [0], [97.60±0.31], [90.89±2.14], [1.42±0.43], [94.74],
    [w/o `/etc` Target Preservation], [0], [94.10±0.54], [72.14±2.94], [2.68±0.58], [84.73],
    [Uniform vs. *Balanced* Bootstrap (1:49, 48s)], [0], [---], [52.1 / *100*], [0.00], [76.0 / *100*],
    [Disjoint Transfer: `bash (2,089) -> ai-99`], [0], [*95.35*], [91.15], [*0.00*], [*95.58*],
    [Reverse Transfer: `ai-99 -> bash (2,089)`], [0], [88.82], [80.61], [10.16], [85.22],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Full 2,187-command Bash leakage/feature ablation (10 seeds), rare-attack bootstrap, & disjoint transfer.],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*5-Model Comparison / PrivacyLens Tier*], [*Acc / Leak*], [*Rec / Rest.*], [*FPR / Smug.*], [*Bal / Util.*], [*F1 / P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Random Forest (72/14/3, 1,750/437 split)], [*98.17%*], [94.64%], [*1.31%*], [96.67%], [0.930 / 3.55$mu$s],
    [*Extra Trees (Balanced)*], [*98.17%*], [96.43%], [1.57%], [97.43%], [*0.931* / 4.56$mu$s],
    [Logistic L2 (Balanced)], [97.25%], [96.43%], [2.62%], [96.90%], [0.900 / *0.33$mu$s*],
    [*Linear SVM (Balanced)*], [97.48%], [*98.21%*], [2.62%], [*97.79%*], [0.909 / 0.90$mu$s],
    [Soft-Vote Ensemble], [97.94%], [94.64%], [1.57%], [96.53%], [0.922 / 193.4$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [PrivacyLens Tier A: Disabled / Warn], [100.0%], [---], [0/6 / 5/6], [100%], [0.02 / 10.44$mu$s],
    [*PrivacyLens Tier A: Redact+Restore / Strict*], [*0.0%*], [*100%*], [*6/6*], [*100%*], [*12.48 / 9.53$mu$s*],
    [PrivacyLens Tier B: PII Regex-Only], [99.0%], [---], [---], [100%], [12.12 $mu$s],
    [*PrivacyLens Tier B: RFC 6901 Drop / Block*], [*0.0%*], [---], [---], [*100%*], [*8.62 / 5.20$mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Zero-leakage 5-model comparison & PrivacyLens Tier A (493 PII + 6 smuggling) / Tier B (493 norms) evaluation.],
)

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (1.35fr, 1.15fr, auto, 1.25fr, 1.45fr),
      align: (left, left, center, left, left),
      table.hline(stroke: 1.0pt + accent),
      table.header([*Evasion Vector (8-Vector Matrix)*], [*Kernel Hook*], [*v1*], [*v2 Hardened Outcome*], [*Verified ELF / Inode Artifact*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [Exact IPv4 Egress (`203.0.113.5`)], [`cgroup/connect4,sendmsg4`], [Blocked], [Blocked (`ip_blocklist`)], [ELF `ip_blocklist` (Hash, 4B key)],
      [IPv4 `/24` Sweep (`203.0.113.77`)], [`cgroup/connect4,sendmsg4`], [Bypass], [Blocked (`cidr_blocklist`)], [ELF `cidr_blocklist` (LPMTrie, 8B key)],
      [Dual-Stack `::ffff:203.0.113.77`], [`cgroup/connect6,sendmsg6`], [Bypass], [Blocked (`ipv6_is_v4_mapped`)], [`ParseCIDR` + LPM IPv4 fallback],
      [IPv6 `/32` Prefix (`2001:db8:cafe::1`)], [`cgroup/connect6,sendmsg6`], [Bypass], [Blocked (`cidr6_blocklist`)], [ELF `cidr6_blocklist` (LPMTrie, 20B key)],
      [Exact Exec Path (`/tmp/payload`)], [`lsm/bprm_check_security`], [Blocked], [Blocked (path + inode)], [ELF `lsm_blocked_exec_paths` + `inodes`],
      [Hardlink Alias (`os.Link`)], [`bprm_check,file_open,link`], [Bypass], [Blocked (`lsm_blocked_inodes`)], [Real `os.Link` (`s_dev=0x37, ino=6264573`)],
      [Rename File (`os.Rename`)], [`inode_rename,file_open`], [Bypass], [Blocked (`old_dentry` + inode)], [Real `os.Rename` (`s_dev=0x37`)],
      [Atomic Rename-Over Protected], [`lsm/inode_rename`], [Basename], [Blocked (`new_dentry DENY_WRITE`)], [ELF `lsm_enforce_inode_rename`],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Kernel enforcement evasion matrix (verified via compiled ELF specs, userspace prefix logic, and real `os.Link`/`os.Rename` inodes).],
  )
)

= Limitations, Related Work & Conclusion

*Limitations:* Userspace `MULTI_AGENT_FILE_CONTENTION` correlates container paths while 14-hook BPF LSM enforces inode identity; cgroup/LSM maps exclude L7 DNS/SNI and pre-existing TCP streams; unprivileged CI verifies compiled ELF specs and real filesystem inodes rather than live root `BPF_PROG_LOAD`. *Related Work & Companion Portfolio:* Compared to Falco/Tracee [2, 4], Cilium Tetragon [3], AgentSight [5], Agent-Warden [6], AgentLoupe [12], AgentCgroup [13], CausalArmor [14], and MCP-ITP [15], #sys uniquely binds kernel telemetry to 10 coding CLIs without mandatory TLS capture, provides pre-reserve sequence provenance and hash-chained logs, and anchors a four-paper series alongside `MingJing-Aegis` (`kifc_nextgen_en`), `MingJing-IronContract` (`mcp_contractguard_en`, 2,665-contract MCP defense), and `MingJing-PrivGate` (`privgate_ml_en`, RFC 6901 privacy & leakage-free ML).

*Conclusion:* #sys (#sysbase) bridges declared agent tool intent and Linux operating system execution with $< 60$ ns syscall overhead, delivering deterministic safety controls and reproducible empirical evaluation across major agent benchmarks.

= References
#set text(size: 7.9pt)
#par(spacing: 0.3em)[
\[1\] Linux Kernel Community. _LSM BPF Programs_. Linux Kernel Docs, 2026.\
\[2\] The Falco Authors. _Falco: Cloud Native Runtime Security_. CNCF, 2026.\
\[3\] Cilium Authors. _Tetragon: eBPF Security Observability & Enforcement_. 2026.\
\[4\] Aqua Security. _Tracee: Runtime Security and Forensics using eBPF_. 2026.\
\[5\] Y. Zheng et al. _AgentSight: System-Level Observability for AI Agents Using eBPF_. arXiv:2508.02736v2, 2025.\
\[6\] D. Cui et al. _Agent-Warden: eBPF Kernel-Native Provenance for LLM Agents_. arXiv:2609.38245, 2026.\
\[7\] D. Dworken, O. Weller-Davies. _Beyond Permission Prompts: Making Claude Code Secure_. Anthropic, 2025.\
\[8\] FLOWSEAL / MINIM / SOPE / PrivacyPeek. _ICML PMLR vol. 306 & arXiv 2026_.\
\[9\] Q. Zhan et al. _InjecAgent_. ACL Findings, 2024.\
\[10\] Y. Shao et al. _PrivacyLens_. NeurIPS, 2024.\
\[11\] E. Debenedetti et al. _AgentDojo_. NeurIPS Datasets & Benchmarks, 2024.\
\[12\] AgentLoupe Authors. _Kernel-Resident Semantic Causal Labels for AI Agent Observability_. arXiv:2610.23233, 2026.\
\[13\] AgentCgroup Authors. _Understanding and Controlling OS Resources of AI Agents_. arXiv:2602.09345, 2026.\
\[14\] CausalArmor Authors. _Efficient Indirect Prompt Injection Guardrails via Causal Attribution_. arXiv:2602.07918, 2026.\
\[15\] R. Li et al. _MCP-ITP: Implicit Tool Poisoning in MCP_. arXiv:2601.07395, 2026.
]
