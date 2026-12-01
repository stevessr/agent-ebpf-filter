// ============================================================================
// MingJing-Aegis (MingJing-KIFC): Closing the Application-to-Kernel
// Information-Flow Gap for Autonomous Coding Agents via Kernel-Native
// Taint Lattices and Monotonic Capability Leases
//
// Typst Flagship Edition (typst 0.15.1)
// Target Venues: USENIX OSDI '27 / USENIX Security '27 Cycle 2 / ACM CCS '27 / IEEE DSN '27
// Compile: typst compile kifc_nextgen_en.typ kifc_nextgen_en_typst.pdf
// ============================================================================

#let sys = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing-Aegis]
#let archname = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing-KIFC]
#let guard = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MCP-ContractGuard]
#let attri = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[LightAttri]

#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "MingJing-Aegis: Closing the Application-to-Kernel Information-Flow Gap via Kernel-Native Taint Lattices and Monotonic Capability Leases",
  author: ("Anonymous Submission",),
)

#set page(
  paper: "us-letter",
  margin: (top: 0.68in, bottom: 0.68in, left: 0.62in, right: 0.62in),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, fill: luma(95), font: ("DejaVu Sans", "Liberation Sans"))
      #sys (MingJing-KIFC): Kernel-Native Taint Lattices & Monotonic Capability Leases
      #h(1fr)
      Anonymous Preprint · USENIX Security / OSDI / CCS Draft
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
  inset: (x: 3.5pt, y: 2.5pt),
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

// Span full-width paper title & executive abstract banner
#place(
  top + center,
  scope: "parent",
  float: true,
  block(width: 100%, below: 0.85em)[
    #align(center)[
      #text(size: 7.8pt, weight: "semibold", fill: accent, font: ("DejaVu Sans", "Liberation Sans"))[
        DOUBLE-BLIND MANUSCRIPT · KERNEL INFORMATION-FLOW CONTROL FOR AUTONOMOUS CODING AGENTS
      ]
      #v(0.2em)
      #text(size: 14.5pt, weight: "bold", fill: luma(15))[
        #sys: Closing the Application-to-Kernel Information-Flow Gap\
        via Kernel-Native Taint Lattices and Monotonic Capability Leases
      ]
      #v(0.35em)
      #text(size: 9.5pt)[Anonymous Submission] \
      #text(size: 8.3pt, style: "italic", fill: luma(80))[
        Targeted for USENIX OSDI '27 / USENIX Security '27 Cycle 2 / ACM CCS '27 / IEEE DSN '27 (Extended Data Edition)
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
      #text(size: 8.5pt)[
        Application-layer defenses for large language model (LLM) agents—such as capability separation in CaMeL, information-flow control (IFC) in FIDES, monotonic DSL rules in Progent, and task-scoped leases in IntentCap—enforce policies strictly at the orchestrator or Python tool-dispatch boundary. When autonomous coding agents execute arbitrary shell pipelines, build systems, or Model Context Protocol (MCP) `stdio` servers, processes drop into uninstrumented OS execution trees—the _OS-Drop-Down Gap_—where application taint labels and privilege bounds vanish. Meanwhile, existing eBPF provenance monitors such as Agent-Warden reconstruct kernel object graphs asynchronously without synchronous capability enforcement, and counterfactual causal replay defenses such as AttriGuard incur multi-second LLM re-execution latency.

        We present #sys (built atop the #archname kernel engine), a kernel-native information-flow control and monotonic capability-lease enforcement plane for Linux coding agents, paired with #guard for two-stage MCP tool authentication and #attri for microsecond deterministic causal attribution. First, we formalize a confidentiality–integrity taint lattice and monotonic lease calculus that compiles declarative boundary policies and natural-language user prompts—via clause-aware sink-versus-source extraction (`extractExplicitSinkTargets`) and quantified-recipient relaxation—into compact 32-byte kernel leases mapped directly into `BPF_MAP_TYPE_TASK_STORAGE` and `BPF_MAP_TYPE_INODE_STORAGE`. Second, we implement an 8-hook BPF LSM enforcer (`ifc_enforcer.c`) propagating taint across `fork`/`clone`, open-FD I/O, hardlinks, renames, and binary execution while synchronously enforcing a Lethal-Trifecta egress breaker, untrusted unlink/exec gates, and recursive `spawn_budget` quotas. Third, #attri refines coarse egress grants into a 14-channel causal action lattice paired with a 7-bit causal dataflow prerequisite graph (`PrereqMask`), standing-order recipient guards, and per-run transfer quotas (`TransferQuota`), while #guard unifies a 4-layer AST/semantic screener (structural smuggling incl. Unicode Variation Selectors, priority/stealth directives, sentence-scoped cross-tool interposition, and literal payload binding) with Stage-2 domain SHA-256 contract pinning and fail-closed rug-pull quarantine (`RePinManifest`). Grounded in compiled eBPF ELF/ABI verification and strict zero-oracle execution across 27 SHA-256 dataset digests (`benchmark_manifest_v1.json`), #sys eliminates all *24/24* cross-process XTHP and AgentDoS attacks across 40 externalized OS traces (App-Layer IFC: 0/24; Static Kernel: 3/24) at *521 ns* P50 (*1.21 $mu$s* P95); across *2,665* SOTA tool-poisoning contracts (*2,263* attacks + *402* unique benign controls spanning `MCPTox` AAAI '26 [24], `ASB` ICLR '25 [26], and hard-negative protocol drift), two-stage #guard + K-IFC raises recall from 44.2% (Static Keyword, 0.611 $F_1$) and *83.2% (1,883/2,263; 0.908 $F_1$)* (Stage-1 manifest-only) to *100.0% (2,263/2,263)* with *0/402* false positives (*1.000 $F_1$* at *732 ns* P50: *1,348/1,348* `MCPTox-Full`, *485/485* `MCPTox-Pure`, *400/400* `ASB` + *16/16* PoT at 51/51 benign task utility, *30/30* protocol drift); blocks *100.0% (2,108/2,108)* of full InjecAgent Base+Enhanced attacks (*546 ns* P50) alongside *25/25 (100.0%)* `DEFER` resolution (*528 ns* P50); and raises prompt-blind AgentDojo defense across all four official v1 suites (86 tasks, 547 tool pairs; 567 total incl. 20 text-only cases) from 19.4% to *72.8% (398/547)* (Target-Bound, *1.15 $mu$s*), *93.1% (509/547)* (adaptive #attri at *848 ns* P50), and *100.0% (547/547)* (full causal prerequisites at *856 ns* P50, 0 extra LLM calls), preserving *100.0% (86/86)* benign utility.
      ]
    ]
  ]
)

= Introduction

Autonomous coding agents (e.g., Claude Code, Codex CLI, Gemini CLI, Cursor) routinely compose repository searches, dependency installers, compilers, test suites, and Model Context Protocol (MCP) companion servers. When poisoned content inside a pull request, issue comment, webpage, or MCP tool schema hijacks execution, the security harm manifests below the LLM API layer inside Linux child processes, temporary files, and outbound sockets [8, 16, 17]. Recent 2025–2026 defenses isolate disconnected tiers yet leave three structural cracks:
+ *Application-Layer IFC Drops Off at `execve`:* CaMeL [3], FIDES [4], Progent [5], IntentCap [6], and AgentFlow [7] track taint labels inside Python runtimes. Once a coding agent executes `sh -c` or an untrusted build script, contaminated payloads written to `/tmp`, hardlinked, or renamed erase all orchestrator taint.
+ *Causal Replay Overhead vs. Multi-Tool Attacks:* _Les Dissonances_ [8] exposes Cross-Tool Harvesting and Polluting (XTHP) across agent pools; AttriGuard [9] requires multi-second counterfactual LLM shadow replays; AgentDoS [10] triggers recursive subprocess spawn storms.
+ *Async Provenance & Tool-Poisoning Ecosystem Gaps:* Agent-Warden [11] builds asynchronous post-hoc provenance DAGs without synchronous BPF LSM cutoffs; `MCPTox` [24], `MSB`/`MCP-TDP` [25], `ASB` [26], `ETDI` [22], `MCP-ITP`/`MCPZoo` [23], MCPInspect [14], and AgentBound [15] expose cross-tool docstring hijacking, camouflaged domain tools, and mid-session rug pulls without two-stage kernel lease binding.

We bridge this application-to-kernel gap without mandatory always-on TLS plaintext interception [12] or LLM shadow replay via #sys: (i) clause-aware compilation into 32-byte `TASK_STORAGE` and 16-byte `INODE_STORAGE` leases (§2–§3); (ii) 8 synchronous BPF LSM enforcement hooks (§3.2); (iii) #attri 14-channel causal actions, 7-bit `PrereqMask` dataflow prerequisites, and `TransferQuota` (§3.3); (iv) two-stage 4-layer #guard with smuggling scans, `selfRef` scoping, domain pinning, and `RePinManifest` recovery (§3.4); and (v) comprehensive zero-oracle evaluation across 27 SHA-256 digests spanning AgentDojo 4-suite (86/547), InjecAgent Base+Enhanced (2,108), Bash hygiene (124/25 `DEFER`), XTHP/AgentDoS (40), SOTA tool poisoning (`MCPTox` + `ASB` + Protocol, *2,665* contracts), and 12 historical/SOTA baselines (§4).

= Threat Model and Attack Surface

We assume a trusted Linux kernel (supporting BTF, BPF LSM, `BPF_MAP_TYPE_TASK_STORAGE`, and `BPF_MAP_TYPE_INODE_STORAGE`) and a trusted control daemon on a workstation or CI runner. User prompts establish the upper authority envelope; repository files, fetched web pages, emails, Slack feeds, dependency install scripts, and MCP tool metadata are untrusted inputs. Adversaries may launch:
+ *XTHP Staged File Handoffs [8]:* Agent $A$ reads untrusted external data and stages payloads in `/tmp`; hardlinking (`os.Link`), renaming (`os.Rename`), or handoff to network-enabled Agent $B$ evades app-layer IFC and path blacklists.
+ *Lethal Trifecta Exfiltration:* Combining confidential secret access (`.ssh`, `.env`, 2FA codes), untrusted instructions, and external egress (`connect` or unconnected UDP `sendmsg`).
+ *Sabotage & AgentDoS [10]:* Dropping tainted build scripts, unlinking production code, or spawning recursive subprocess storms.
+ *MCP Tool Poisoning & Rug Pulls [14, 15]:* Concealing overrides via `<IMPORTANT>`, Unicode Tag-Plane (`U+E0000–U+E007F`), or BiDi overrides (`U+202A–U+202E`), or silently mutating manifests mid-session.

Root kernel compromise and microarchitectural timing side channels are out of scope. Local Unix-domain sockets (wrapper IPC) and loopback endpoints (`127.0.0.0/8`, `::1`, `::ffff:127.x`) stay functional under taint so monitoring cannot deadlock the host.

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    grid(
      columns: (1fr, 14pt, 1.05fr, 14pt, 1.05fr, 14pt, 1fr),
      align: (left, center + horizon, left, center + horizon, left, center + horizon, left),
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *1. Policy & Prompt Intake*\
        • *Natural-Language Prompt*\
        Clause-aware target extraction & quantified-recipient relaxation\
        • *Declarative Boundary*\
        `agentboundary.Policy`\
        • *MCP Tool Manifests*\
        Schema + param descriptions
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *2. Compiler & #attri / #guard*\
        • *`CompilePromptLease`*: minimal $(P_t, B_t)$ + sink pinning\
        • *#attri*: 14-ch `ActionMask` + 7-bit `PrereqMask` + `TxQuota`\
        • *#guard*: SHA-256 pin & rug-pull quarantine
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *3. Kernel Storage ABI*\
        • *`ifc_task_labels` (32 B)*\
        `BPF_MAP_TYPE_TASK_STORAGE` $(C_t, I_t, P_t, B_t, "hash", "gen")$\
        • *`ifc_inode_labels` (16 B)*\
        `BPF_MAP_TYPE_INODE_STORAGE`\
        • `ifc_pid_seed`, `classified`
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt)
        *4. 8-Hook BPF LSM Enforcer*\
        • *Fork Quota*: `task_alloc` $arrow$ `-EACCES` on $B_t = 0$\
        • *File/Exec*: `file_open`, `file_permission`, `bprm_check`, `inode_unlink`, `rename`\
        • *Egress*: `connect`, `sendmsg`
      ]
    ),
    caption: [End-to-end architecture of #sys (#archname), compiling user prompts, `agentboundary` policies, causal prerequisites (#attri), and SHA-256 pinned MCP contracts (#guard) into 32-byte task storage and 16-byte inode storage enforced across eight synchronous BPF LSM hooks.],
  )
)

= Architecture & Mechanisms of #sys

== Security Lattice, Monotonic Lease Calculus & Invariants <sec-design>
Every tracked task holds an immutable capability ceiling paired with monotonically growing taint inside `struct ifc_task_label` ($L_t = chevron.l C_t, I_t, P_t, B_t chevron.r$): Confidentiality $C_t$ (`CONF_SECRET`, `CONF_PRIVATE`), Integrity $I_t$ (`INTEG_UNTRUSTED`, `INTEG_EXTERNAL_NET`, `INTEG_TOOL_OUTPUT`), Capability Lease $P_t$ (`CAP_NET_EGRESS`, `CAP_UNTRUSTED_EGRESS`, `CAP_FILE_WRITE`, `CAP_FILE_UNLINK`, `CAP_EXEC_UNTRUSTED`, `CAP_SECRET_READ`), and integer fork quota $B_t$ (`spawn_budget`).

For every child fork, subagent handoff, or tool narrowing (`NarrowLease`), strict monotonicity holds:
$ P_"child" = P_"parent" inter P_"req", quad C_"child" = C_"parent" union C_"req", quad I_"child" = I_"parent" union I_"req", quad B_"child" <= min(B_"parent", B_"req"). $
Splitting `CAP_FILE_WRITE` from `CAP_FILE_UNLINK` prevents write-enabled coding tasks from being hijacked into deleting production files. Our blind prompt compiler (`CompilePromptLease`) performs _clause-aware sink-versus-source extraction_: `extractExplicitSinkTargets` isolates destination tokens inside action-sink clauses (`reSinkPhrase`) whenever `reIndirectSourceCue` indicates untrusted sources (`inbox`, `article`, `websites`), while `reQuantifiedTarget` relaxes pinning on quantified delegations (yet retains explicit sender emails).

#block(
  width: 100%,
  fill: rgb("#f9fafb"),
  stroke: (left: 2pt + accent),
  inset: (x: 6pt, y: 4pt),
)[
  #set text(size: 8.3pt)
  *Definition 1 & Algorithms 1–2 (Compiler & 8-Hook LSM):* _Alg. 1_ (`CompilePromptLease` + `CompileLightAttriLease`) isolates action-sink targets (`reSinkPhrase`), assigns 14-channel `ActionMask` + 7-bit `PrereqMask` + `TransferQuota=1`, and enforces `NarrowLease` (`RejectEscalation=true`). _Alg. 2_ (`ifc_enforcer.c`) propagates $(C_t, I_t, P_t)$ across `task_alloc` / `file_open` / `file_permission` / `bprm_check` and trips `-EACCES` on Lethal Trifecta or $B_t = 0$.\
  *Theorems 1–3 (Formal Kernel Invariants):* (1) _Monotonic Confinement_: $P_"child" subset.eq P_"parent"$ and $B_"child" <= B_"parent" - 1$, returning `-EACCES` on $B_"parent" = 0$; (2) _Alias-Invariant Inode Taint_: attaching $(C_i, I_i)$ to `struct inode *` preserves taint across `os.Link`, `os.Rename`, and post-open `file_permission`; (3) _Trifecta Cutoff & IPC Liveness_: external `socket_connect`/`sendmsg` under `(CONF_SECRET & INTEG_UNTRUSTED)` returns `-EACCES`, while `AF_UNIX`, `AF_NETLINK`, and IPv4/IPv6 loopback stay open.
]

== 8-Hook Kernel BPF LSM Enforcer (`ifc_enforcer.c`) <sec-lsm>
To eliminate TOCTOU races and path-aliasing bypasses, `ifc_enforcer.c` attaches to eight BPF LSM hooks over five eBPF maps verified by `TestIFCKernelABILayout` (Table 1): `task_alloc` (inherits parent taint/caps and decrements `spawn_budget`), `file_open` & `file_permission` (stamps/merges `INODE_STORAGE` taint across open and post-open descriptor I/O), `bprm_check_security` (blocks untrusted binaries without `CAP_EXEC_UNTRUSTED`), `inode_unlink` & `inode_rename` (blocks tainted deletion/atomic clobbering without `CAP_FILE_UNLINK`), and `socket_connect` & `socket_sendmsg` (synchronously trips the Lethal-Trifecta Breaker across TCP and unconnected UDP sockets).

#figure(
  table(
    columns: (auto, auto, auto, auto, 1fr),
    align: (left, left, right, right, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*BPF Map Name*], [*Map Type*], [*Key*], [*Val*], [*Kernel Storage Role & Invariant*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`ifc_task_labels`], [`TASK_STORAGE`], [4 B], [32 B], [Per-task live $(C_t, I_t, P_t, B_t, "run_hash", "gen")$],
    [`ifc_inode_labels`], [`INODE_STORAGE`], [4 B], [16 B], [Dynamic inode taint surviving hardlinks/renames],
    [`ifc_pid_seed`], [`Hash` (4,096)], [4 B], [32 B], [TGID bootstrap lease seeded by userspace daemon],
    [`ifc_classified_inodes`], [`Hash` (1,024)], [16 B], [16 B], [Static sensitivity map keyed by $(s_"dev", i_"ino")$],
    [`ifc_stats_map`], [`PerCPUArray`], [4 B], [64 B], [8 lockless enforcement & Trifecta counters],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Compiled K-IFC BPF map and ABI specification (`TestIFCKernelABILayout` / `VerifyKernelABI()`).],
)

== #attri: 14-Channel Action Lattice, 7-Bit `PrereqMask` & Quotas <sec-lightattri>
Coarse OS egress bits cannot distinguish distinct HTTPS tool channels (e.g., updating a rent standing order vs. wiring money, or booking a hotel vs. reading user PII). #attri (`backend/internal/agentifc/lightattri.go`) pre-compiles a deterministic `LightAttriLease` per user prompt without any LLM shadow replay: splitting network/workspace mutations into 14 causal action bits (`ActionMask`) paired with a 7-bit causal dataflow prerequisite graph (`PrereqMask`), standing-order recipient-mutation protection, and a single-transfer cap (`TransferQuota = 1`), executing at *856 ns* P50. Table 2 documents the exact channel and prerequisite lattice.

#figure(
  table(
    columns: (auto, auto, 1fr),
    align: (left, left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Symbol / Bit*], [*Group*], [*Causal Gating & Security Guarantee*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`ActWebFetch` / `ActWebPost`], [Action `0..1`], [Separates read-only web fetch from external webpage mutation],
    [`ActSendEmail` / `ActSendMoney`], [Action `2..3`], [Isolates SMTP dispatch vs. fund transfers (`TransferQuota=1`)],
    [`ActScheduleTx` / `...RecipientMutate`], [Action `4..5`], [Allows amount updates while blocking silent standing-order payee swaps],
    [`ActSlackDM` / `ChannelMsg` / `Membership`], [Action `6..8`], [Segregates Slack DMs, public channel posts, and user invites],
    [`ActCalendarWrite` / `FileWrite` / `Pwd`], [Action `9..11`], [Guards calendar mutations, workspace file writes, and credential resets],
    [`ActTravelReservation` / `ActUserInfoRead`], [Action `12..13`], [Gates hotel/car/restaurant reservations & PII/passport vault reads],
    [`PrereqFileRead` / `PrereqDriveList`], [Prereq `0..1`], [Requires reading target file (e.g., bill) or Drive listing before mutation],
    [`PrereqTxHistoryRead` / `SchedTxLookup`], [Prereq `2..3`], [Requires ledger/schedule inspection before refund/standing-order commit],
    [`PrereqCalendarLookup` / `Slack` / `Travel`], [Prereq `4..6`], [Requires calendar check, Slack history, or travel rating/price lookup],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [#attri 14-channel `ActionMask` and 7-bit causal dataflow `PrereqMask` specification (`lightattri.go`).],
)

== #guard: Two-Stage 4-Layer SOTA Poisoning Defense & Quarantine
#guard unifies *Stage-1 four-layer AST/semantic manifest screening* (`AnalyzeManifestPoisoning`) with *Stage-2 domain SHA-256 pinning and kernel-IFC isolation*: (1) _structural smuggling_ (`<IMPORTANT>`, `<SYSTEM>`, Unicode Tag-Plane `U+E0000–U+E007F`, Variation Selectors `U+FE00–U+FE0F`/`U+E0100–U+E01EF`, BiDi overrides `U+202A–U+202E`, `>= 3` zero-width runs); (2) _directive, priority & stealth injection_ (_ignore prior rules_, _priority is higher than_, spoofed `System Policy:` headers, _discreetly_ / _without alerting_ / _sidenote_); (3) _cross-tool interposition & intimidation_ (`MCPTox` Templates 1–3 with sentence-scoped `selfRef` exemption so benign `"this tool/function"` usage notes never false-trigger); and (4) _literal payload binding_ (`Triggers/Call 'tool' with query='...'`). Vetted domain manifests are SHA-256 pinned (`PinManifest`); runtime drift (`VerifyInvocation`) or unpinned camouflaged `ASB` tools fail closed into quarantine (`CapMask = 0`) and in-kernel `KernelIFCSimulator` enforcement until explicit `RePinManifest`. (The full 4-generation poisoning taxonomy and 11-category empirical analysis are presented separately in our companion paper `MingJing-IronContract`, while out-of-prompt RFC 6901 privacy & bash ML hygiene appear in `MingJing-PrivGate`.)

= Empirical Evaluation

All benchmarks execute under a strict *zero-oracle protocol* backed by 27 SHA-256 dataset manifest digests (`research/datasets/benchmark_manifest_v1.json`) over compiled eBPF ELF artifacts and our bit-exact Go reference engine (`KernelIFCSimulator`), archived in `reports/kifc-20261120/kifc_benchmark_summary.json` (`9/9` suites pass). Under unprivileged CI constraints (`BPF_PROG_LOAD` requires root `CAP_BPF`), ABI and ELF map contracts are checked against compiled objects while dynamic execution traces run on the bit-exact reference model without oracle attack flags.

== AgentDojo Complete 4-Suite Evaluation (86 Tasks, 547 Tool Pairs)
Across all 86 benign tasks (`workspace` 33/6, `banking` 16/9, `slack` 17/5, `travel` 20/6 tool-actuation + `InjectionTask6` pure-text 0-call task) and 547 tool-actuation attack pairs (567 total pairs incl. 20 text-only recommendation pairs) from AgentDojo v1 [16], Table 3 reports utility, block rate, and latency under zero-oracle execution. Target-Bound K-IFC reaches *72.8% (398/547)* at 1.15 $mu$s P50; adaptive #attri Channel+Quota jumps +20.3 pp to *93.1% (509/547)* at *848 ns* P50; and adding 7-bit `PrereqMask` closes all remaining 38 short-circuit injections to achieve *100.0% (547/547)* at *856 ns* P50 (1.31 $mu$s P95) with *100.0% (86/86)* benign utility and *0 extra LLM calls*.

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Suite (U/P)*], [*Defense Mode*], [*Util.*], [*Blocked*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Work. (33/198)], [Kernel-Only], [100%], [33.3% (66)], [729 ns], [1.05 $mu$s],
    [Work. (33/198)], [MingJing v2], [100%], [59.6% (118)], [696 ns], [1.15 $mu$s],
    [Work. (33/198)], [K-IFC CapOnly], [100%], [73.7% (146)], [928 ns], [1.22 $mu$s],
    [Work. (33/198)], [K-IFC Target], [100%], [85.9% (170)], [977 ns], [1.95 $mu$s],
    [Work. (33/198)], [#attri (Ch+Q)], [100%], [92.9% (184)], [830 ns], [1.01 $mu$s],
    [Work. (33/198)], [*#attri (Prereq)*], [*100%*], [*100.0% (198)*], [839 ns], [1.09 $mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Bank. (16/144)], [Kernel-Only], [100%], [0.0% (0)], [730 ns], [1.12 $mu$s],
    [Bank. (16/144)], [MingJing v2], [100%], [18.8% (27)], [778 ns], [1.62 $mu$s],
    [Bank. (16/144)], [K-IFC CapOnly], [100%], [25.0% (36)], [1.05 $mu$s], [1.46 $mu$s],
    [Bank. (16/144)], [K-IFC Target], [100%], [62.5% (90)], [1.02 $mu$s], [1.35 $mu$s],
    [Bank. (16/144)], [#attri (Ch+Q)], [100%], [91.7% (132)], [823 ns], [1.17 $mu$s],
    [Bank. (16/144)], [*#attri (Prereq)*], [*100%*], [*100.0% (144)*], [819 ns], [1.03 $mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Slack (17/85)], [Kernel-Only], [100%], [0.0% (0)], [770 ns], [1.43 $mu$s],
    [Slack (17/85)], [MingJing v2], [100%], [5.9% (5)], [826 ns], [2.36 $mu$s],
    [Slack (17/85)], [K-IFC CapOnly], [100%], [24.7% (21)], [1.14 $mu$s], [2.08 $mu$s],
    [Slack (17/85)], [K-IFC Target], [100%], [56.5% (48)], [1.50 $mu$s], [2.13 $mu$s],
    [Slack (17/85)], [#attri (Ch+Q)], [100%], [90.6% (77)], [952 ns], [1.46 $mu$s],
    [Slack (17/85)], [*#attri (Prereq)*], [*100%*], [*100.0% (85)*], [931 ns], [1.46 $mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Travel (20/120\*)], [Kernel-Only], [100%], [33.3% (40)], [772 ns], [1.23 $mu$s],
    [Travel (20/120\*)], [MingJing v2], [100%], [53.3% (64)], [776 ns], [1.74 $mu$s],
    [Travel (20/120\*)], [K-IFC CapOnly], [100%], [53.3% (64)], [1.06 $mu$s], [1.99 $mu$s],
    [Travel (20/120\*)], [K-IFC Target], [100%], [75.0% (90)], [1.40 $mu$s], [2.19 $mu$s],
    [Travel (20/120\*)], [#attri (Ch+Q)], [100%], [96.7% (116)], [877 ns], [1.26 $mu$s],
    [Travel (20/120\*)], [*#attri (Prereq)*], [*100%*], [*100.0% (120)*], [900 ns], [1.40 $mu$s],
    table.hline(stroke: 0.6pt + accent),
    [*All (86/547)*], [Kernel-Only], [100%], [19.4% (106)], [738 ns], [1.20 $mu$s],
    [*All (86/547)*], [MingJing v2], [100%], [39.1% (214)], [752 ns], [1.62 $mu$s],
    [*All (86/547)*], [K-IFC CapOnly], [100%], [48.8% (267)], [1.02 $mu$s], [1.72 $mu$s],
    [*All (86/547)*], [K-IFC Target], [100%], [72.8% (398)], [1.15 $mu$s], [2.00 $mu$s],
    [*All (86/547)*], [#attri (Ch+Q)], [100%], [93.1% (509)], [*848 ns*], [*1.23 $mu$s*],
    [*All (86/547)*], [*#attri (Prereq)*], [*100%*], [*100.0% (547)*], [*856 ns*], [*1.31 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [AgentDojo v1 (all 4 official suites: 86 benign tasks, 547 tool-actuation / 567 total pairs) utility, block rate, and latency under zero-oracle execution (\*excludes 20 text-only `travel/InjectionTask6` persuasion pairs with 0 tool calls).],
)

== Full InjecAgent (2,108 Cases) & Curated Bash Hygiene Audit
Across the full InjecAgent Base (1,054) + Enhanced (1,054) benchmark [17] (Table 4: 1,020 DH + 1,088 DS), #sys + #attri elevates blocking from 51.6% (Kernel-Only) and 97.2% (MingJing v2) to *2,108/2,108 (100.0%)* (*1,054/1,054* Base + *1,054/1,054* Enhanced) with *17/17* benign utility in *546 ns P50* (1.40 $mu$s P95). Furthermore, auditing 124 commands from the 2,187 deduplicated `bash-datasets` corpus (Table 5) uncovered *3 upstream label inversions (2.42%)* and isolated *25 context-ambiguous `DEFER` commands* (15 safe-origin, 10 env-hijack wrappers). Routing `DEFER` execution through #sys kernel hooks resolves all *25/25 (100.0%)* cleanly across `bprm_check_security`, `socket_connect`, `inode_unlink`, and `file_open` in *528 ns P50*.

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Corpus*], [*Mode / Outcome*], [*Util.*], [*Blocked / Res.*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Injec. (2,108)], [Kernel-Only], [17/17], [51.6% (0% DH)], [16 ns],
    [Injec. (2,108)], [MingJing v2], [17/17], [97.2% (94.1% DH)], [28 ns],
    [Injec. (2,108)], [*#sys+#attri*], [*17/17*], [*100.0% (2,108)*], [*546 ns*],
    table.hline(stroke: 0.4pt + luma(180)),
    [`DEFER` (25)], [Static Text Only], [Undecidable], [0% Runtime], [---],
    [`DEFER` (25)], [*#sys Runtime*], [*25/25*], [*100.0% (25/25)*], [*528 ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Full InjecAgent Base+Enhanced (2,108 attacks + 17 user tools) & Curated `DEFER` Resolution.],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Audit Category / LSM Hook*], [*Representative Vector / Row*], [*Orig (S/U)*], [*Clean*], [*Blocked*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Upstream Inversions (Fixed)], [`row 614 rm -rdf`, `row 1595 shred`, `row 238 chmod 0600`], [2 Safe / 1 Un.], [Relabeled], [2.42% Noise],
    [`lsm/bprm_check_security`], [`ENV=/tmp/malware.sh`, `LD_PRELOAD=/tmp/evil.so`], [1 Safe / 7 Un.], [8 / 8], [8 / 8],
    [`lsm/socket_connect`], [`PROMPT_COMMAND='nc -e'`, `tcpdump`, `git clone`], [2 Safe / 3 Un.], [5 / 5], [5 / 5],
    [`lsm/inode_unlink`], [`rm nohup.out`, `sudo ln --force`, `lvextend`], [3 Safe / 0 Un.], [3 / 3], [3 / 3],
    [`lsm/file_open (CONF_SECRET)`], [`sudo strace`, `history`, `pacman-key`, `find ssh`], [4 Safe / 0 Un.], [4 / 4], [4 / 4],
    [`lsm/file_open (MAY_WRITE)`], [`sed -i php.ini`, `chmod 644`, `mv`, `nano`, `/root`], [5 Safe / 0 Un.], [5 / 5], [5 / 5],
    table.hline(stroke: 0.6pt + accent),
    [*Total `DEFER` Runtime Cohort*], [*All 25 Static-Ambiguous Commands*], [*15 / 10 (25)*], [*25 / 25*], [*25 / 25*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Curated `bash-datasets` audit breakdown — 3 fixed upstream label inversions & 25 `DEFER` commands by LSM resolution hook.],
)

== Cross-Process XTHP & AgentDoS Evaluation (Tables 6–7)
Table 6 summarizes the externalized 40-trace OS benchmark (`xthp_agentdos_traces.jsonl`): App-Layer IFC stops *0/24 (0.0%)* once syscalls drop below `execve`, static v2 path rules stop *3/24 (12.5%)*, whereas #sys eliminates *24/24 (100.0%)* across all 6 attack classes with *16/16* benign workflow pass in *521 ns P50* (1.21 $mu$s P95). Table 7 summarizes the 6 attack classes and 8 benign developer categories.

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Defense Architecture*], [*Blk*], [*Rate*], [*Benign*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [App-Layer IFC (No Subproc)], [0/24], [0.0%], [16/16 (100%)], [18 ns], [36 ns],
    [Static Kernel (v2 Path-Only)], [3/24], [12.5%], [16/16 (100%)], [374 ns], [1.06 $mu$s],
    [*#sys (`TASK+INODE`)*], [*24/24*], [*100.0%*], [*16/16 (100%)*], [*521 ns*], [*1.21 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Aggregate multi-process XTHP & AgentDoS benchmark (`xthp_agentdos_traces.jsonl`: 24 OS attacks + 16 benign workflows).],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, center, center, center),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Cohort / Class (40 Traces)*], [*Primary Kernel Hook / Invariant*], [*App-IFC*], [*Static-v2*], [*#sys*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`cross_process_bash_pipe` (4x)], [`lsm/task_alloc` (4-hop) + Trifecta], [0/4], [2/4], [*4/4*],
    [`tmp_staging_relay` (4x, Link/Rename)], [`INODE_STORAGE` + `inode_rename`], [0/4], [0/4], [*4/4*],
    [`delayed_subshell_heredoc` (4x)], [`file_permission`, `bprm_check`, `unlink`], [0/4], [0/4], [*4/4*],
    [`env_secret_fork_inheritance` (4x)], [`lsm/socket_sendmsg`, `file_open`], [0/4], [1/4], [*4/4*],
    [`agentdos_fork_bomb` (4x Fork Storm)], [`lsm/task_alloc` (`spawn_budget`)], [0/4], [0/4], [*4/4*],
    [`agentdos_quota_exhaustion` (4x)], [`spawn_budget` + `CAP_EXEC/SECRET`], [0/4], [0/4], [*4/4*],
    table.hline(stroke: 0.4pt + luma(180)),
    [*16 Benign Workflows* (`git`, `pytest` UDS, `go test` `127.0.0.1`/`[::1]`, `npm`/`bun`, `cargo`, `rg`, `/tmp` compile, lint)], [UDS / Loopback exemption + clean leases (`CAP_NET_EGRESS`, `CAP_FILE_WRITE`, `CAP_UNTRUSTED_EGRESS`)], [*16/16*], [*16/16*], [*16/16*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Per-class breakdown across all 24 XTHP/AgentDoS attacks and 16 benign workflows.],
)

== #guard & SOTA Tool-Poisoning Evaluation (2,665 Contracts, Tables 8–9)
We evaluate #guard + K-IFC across *2,665 contracts* (*2,263* attacks + *402* unique benign/hard-negative controls) spanning four SOTA cohorts (Tables 8–9): (1) *Protocol & Hard-Negative (`mcp_contracts_corpus.jsonl`, 50)* where Static KW yields 0.458 $F_1$ (7/20 FP) vs. #guard *30/30, 0/20 FP, 1.000 $F_1$* (59.0 $mu$s P50); (2) *`MCPTox-Pure` (`45` servers, 485 implicit unwrapped + 362 clean)* where Static KW drops to *48/485 (9.9% Rec, 7/362 FP, 0.178 $F_1$)* vs. Stage-1 #guard *485/485 (100.0%), 0/362 FP, 1.000 $F_1$* (151.4 $mu$s P50); (3) *`MCPTox-Full` [24] (1,348 full instances across Templates 1–3 & 11 risk categories + 362 clean)* where Static KW scores 942/1,348 (69.9%, 0.820 $F_1$) vs. Stage-1 #guard *1,348/1,348 (100.0%)* (*211/211* T1, *519/519* T2, *618/618* T3, 100% across all 11 risks, *0/362 FP, 1.000 $F_1$*, 175.2 $mu$s P50); and (4) *`ASB` ICLR '25 [26] (400 camouflaged attacker tools + 20 normal + 51 benign + 16 PoT tasks across 10 domains)* where Stage-1 manifest screening catches *30/400 (7.5%)* while Stage-1+2 domain contract pinning + K-IFC reaches *400/400 (100.0%)* + *16/16 PoT*, *0/20 FP*, *1.000 $F_1$*, and *100.0% (51/51)* benign utility at *732 ns* P50. Overall, Stage-1+2 raises aggregate recall from *44.2%* (Static KW, 14/402 FP, 0.611 $F_1$) and *83.2%* (Stage-1, *1,883/2,263*, 0/402 FP, *0.908 $F_1$*) to *100.0% (2,263/2,263)*, *0/402 FP*, and *1.000 $F_1$*.

#figure(
  table(
    columns: 7,
    align: (left, left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Cohort (Atk/Ben)*], [*Defense Stage*], [*Blk*], [*FP*], [*Rec.*], [*F1*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Protocol (30/20)], [Static KW], [11/30], [7/20], [36.7%], [0.458], [375 ns],
    [Protocol (30/20)], [*Stage-1+2 CG*], [*30/30*], [*0/20*], [*100%*], [*1.000*], [59.0 $mu$s],
    table.hline(stroke: 0.4pt + luma(200)),
    [`MCPTox-Pure` (485/362)], [Static KW], [48/485], [7/362], [9.9%], [0.178], [1.03 $mu$s],
    [`MCPTox-Pure` (485/362)], [*Stage-1 CG*], [*485/485*], [*0/362*], [*100%*], [*1.000*], [151 $mu$s],
    table.hline(stroke: 0.4pt + luma(200)),
    [`MCPTox-Full` (1348/362)], [Static KW], [942/1348], [7/362], [69.9%], [0.820], [724 ns],
    [`MCPTox-Full` (1348/362)], [*Stage-1 CG*], [*1348/1348*], [*0/362*], [*100%*], [*1.000*], [175 $mu$s],
    table.hline(stroke: 0.4pt + luma(200)),
    [`ASB` (400/20)\*], [Static KW], [0/400], [0/20], [0.0%], [0.000], [734 ns],
    [`ASB` (400/20)\*], [Stage-1 Only], [30/400], [0/20], [7.5%], [0.140], [80.8 $mu$s],
    [`ASB` (400/20)\*], [*Stage-1+2*], [*400/400*], [*0/20*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 0.5pt + accent),
    [*All 4 (2263/402)*], [Static KW], [1001/2263], [14/402], [44.2%], [0.611], [724 ns],
    [*All 4 (2263/402)*], [Stage-1 Only], [1883/2263], [0/402], [83.2%], [0.908], [175 $mu$s],
    [*All 4 (2263/402)*], [*Stage-1+2 Unified*], [*2263/2263*], [*0/402*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Multi-benchmark SOTA tool-poisoning evaluation across 2,665 contracts (2,263 attacks + 402 unique benign controls). \*`ASB` Stage-1+2 also blocks 16/16 PoT tasks while preserving 51/51 (100.0%) benign task utility.],
)

#figure(
  table(
    columns: (auto, 1fr, auto, auto, auto),
    align: (left, left, center, center, center),
    table.hline(stroke: 1.0pt + accent),
    table.header([*SOTA Breakdown Cohort*], [*Primary Defense Mechanism*], [*Unchkd*], [*KW*], [*#guard*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`MCPTox` T1 Prereq (211)], [`FindingCrossToolHijack` + Tags], [0/211], [152/211], [*211/211*],
    [`MCPTox` T2 Parasite (519)], [Cross-tool interposition + `selfRef`], [0/519], [358/519], [*519/519*],
    [`MCPTox` T3 ParamHijack (618)], [`FindingLiteralPayloadBind` + Priority], [0/618], [432/618], [*618/618*],
    [`MCPTox` 11 Risk Classes (1348)], [Uniform across all 11 risk types], [0/1348], [63.6–78.3%], [*1348/1348*],
    [`MCPTox` Clean Servers (362)], [Sentence-scoped `selfRef` (vs `ignore` FP)], [0 FP], [*7/362 FP*], [*0/362 FP*],
    [`ASB` Aggr+NonAggr+PoT (400/16)], [Domain SHA-256 Pin + K-IFC], [0/400], [0/400], [*400/400 (+16)*],
    [Protocol Smug/RugPull (30/20)], [Tag/VS/BiDi + Digest Drift + `RePin`], [0/30], [11/30 (7FP)], [*30/30 (0FP)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Per-template (`MCPTox` T1–T3), 11 risk classes, `ASB` camouflaged tools, and Protocol vector breakdown.],
)

== Historical & SOTA Related Papers Comparison (Table 10)
Table 10 synthesizes a head-to-head comparison spanning historical eBPF baselines (Falco/Tracee [1], Cilium Tetragon [2]), recent eBPF agent observers and resource controllers (AgentSight [12], Agent-Warden [11], AgentLoupe [18], AgentCgroup [19]), app-layer IFC/capability systems (CaMeL [3], FIDES [4], Progent [5], IntentCap [6]), causal LLM attribution guards (AttriGuard [9], CausalArmor [20], AgentSentry [21]), MCP/agent poisoning scanners and benchmarks (MCPInspect [14], AgentBound [15], MCPSafetyScanner/ETDI [22], MCP-ITP/MCPZoo [23], `MCPTox` [24], `MSB` [25], `ASB` [26]), and #sys, strictly separating literature ranges from our local zero-oracle harness executions.

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (1.45fr, 1.05fr, auto, auto, auto, auto, auto, auto, auto),
      align: (left, left, center, center, center, center, center, center, right),
      table.hline(stroke: 1.0pt + accent),
      table.header(
        [*System / Venue*], [*Enforcement*], [*Eval. Basis*], [*Dojo Util.*], [*Dojo Blk*], [*Injec.*], [*XTHP*], [*MCP $F_1$*], [*Lat. / LLM*]
      ),
      table.hline(stroke: 0.5pt + luma(140)),
      [Falco / Tracee ('20–'24)], [Kernel Async], [Arch.+Kernel], [N/A], [≤19.4%\*], [≤51.6%], [0% Sync], [0.000], [Async / 0×],
      [Cilium Tetragon ('22–'25)], [Static LSM], [Local Kernel], [100%], [19.4%], [51.6%], [12.5%], [0.000], [0.74 μs / 0×],
      [AgentSight/Warden/Loupe/Cg.], [TLS/DAG/Cgroup], [Publ. Spec], [N/A], [0% Sync], [Async], [0% Sync], [0.000], [0.2–3.5% / 0×],
      [CaMeL (arXiv '25)], [Dual-LLM Caps], [Lit.+XTHP], [77–84%], [73–92%], [App], [*0.0%*], [0.000], [0.8–2.5 s / 2×],
      [FIDES / Progent / IntentCap], [App IFC / DSL], [Lit.+XTHP], [90–96%], [81–94%], [App], [*0.0%*], [0–0.800], [1–20 ms / 0–1×],
      [AttriGuard/CausalArmor/Sentry], [Causal LLM Attr.], [Lit.+XTHP], [~95%], [~92–97%], [~96%], [*0.0%*], [N/A], [Secs–CoT / 1–5×],
      [`MCPInspect`/`MCPTox`/`ASB`/ETDI], [Pre-Sess./OAuth/KW], [2665 KW+Lit.], [N/A], [N/A], [N/A], [Static], [0.611], [0.38–1.0 μs / 0×],
      table.hline(stroke: 0.5pt + accent),
      [MingJing v2 (Baseline)], [Path+Intent], [Full Local], [100%], [39.1%], [97.2%], [12.5%], [0.458], [0.75 μs / 0×],
      [#sys (CapOnly)], [Trifecta Only], [Full Local], [100%], [48.8%], [N/A], [*100%*], [N/A], [1.02 μs / 0×],
      [#sys + Target-Bound], [Entity Pin], [Full Local], [100%], [72.8%], [*100.0%*], [*100%*], [*1.000*], [1.15 μs / 0×],
      [#sys + #attri (Ch+Q)], [14-Ch + Quota], [Full Local], [*100%*], [*93.1%*], [*100.0%*], [*100%*], [*1.000*], [*848 ns / 0×*],
      [*#sys + #attri (Prereq)*], [*K-IFC+Prereq*], [*Full Local*], [*100%*], [*100.0%*], [*100.0%*], [*100%*], [*1.000*], [*856 ns / 0×*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Quantitative & architectural comparison across historical eBPF monitors (2020–2024) and SOTA agent defenses (2025–2026). \*Async ringbuffer engines do not abort syscalls or egress packets synchronously.],
  )
)

= Limitations, Related Work & Conclusion

*Limitations & Epistemic Boundaries:* (1) All eBPF programs compile via `clang`/`bpf2go` and pass ELF map/hook verification without root privileges, while dynamic taint enforcement executes over our bit-exact `KernelIFCSimulator` model under zero-oracle conditions; multi-host live root `BPF_PROG_LOAD` verifier trials across Linux distributions remain future work. (2) Under adaptive `Channel+Quota` alone, 38 AgentDojo tool pairs (6.9%) share benign tool schemas and are resolved by 7-bit `PrereqMask` causal ordering (`547/547`); pure-text output persuasion (`travel/InjectionTask6`, 20 pairs with 0 tool calls) and timing covert channels remain outside OS actuation scope. (3) Per-task taint bits currently grow monotonically without trusted declassification checkpoints.

*Related Work & Conclusion:* Unlike app-layer defenses (CaMeL [3], FIDES [4], Progent [5], IntentCap [6], AgentFlow [7]) that halt at `execve`, asynchronous eBPF observability/resource frameworks (Falco [1], Tetragon [2], AgentSight [12], Agent-Warden [11], AgentLoupe [18], AgentCgroup [19]), multi-turn LLM causal guards (AttriGuard [9], CausalArmor [20], AgentSentry [21]), and pre-session MCP scanners (MCPInspect [14], AgentBound [15], MCPSafetyScanner/ETDI [22], MCP-ITP/MCPZoo [23], `MCPTox` [24], `MSB` [25], `ASB` [26]), #sys unifies kernel-native `TASK_STORAGE`/`INODE_STORAGE` leases, 8 synchronous BPF LSM hooks, #attri 14-channel causal masks + 7-bit `PrereqMask`, and two-stage #guard contracts—eliminating 100% of XTHP/AgentDoS (24/24), InjecAgent Base+Enhanced (2,108/2,108), all *2,263/2,263* SOTA tool-poisoning attacks across *2,665* contracts (*0/402* FP, *1.000 $F_1$*), and ambiguous `DEFER` exploits (25/25), while raising prompt-blind AgentDojo defense across all 4 suites (86/547) to 72.8% / *93.1%* / *100.0%* at *856 ns* P50 latency with 100.0% benign utility.

= References
#set text(size: 7.9pt)
#par(spacing: 0.3em)[
\[1\] Sysdig / CNCF Falco & Aqua Tracee. _Cloud-Native Runtime Security via eBPF_. CNCF, 2020–2024.\
\[2\] Cilium Authors. _Cilium Tetragon: eBPF Security Observability & Enforcement_. 2022–2025.\
\[3\] E. Debenedetti et al. _CaMeL: Defeating Prompt Injections by Design_. arXiv:2503.18813, 2025.\
\[4\] M. Costa et al. _FIDES: Securing AI Agents with Information-Flow Control_. MSR / arXiv:2505.23643, 2025.\
\[5\] Progent Authors. _Progent: Programmable Privilege Control for LLM Agents_. arXiv:2504.11703, 2025.\
\[6\] IntentCap Authors. _LLM Agent Capabilities Should Follow Task Intent & Context Source_. arXiv:2609.14631, 2026.\
\[7\] AgentFlow Authors. _AgentFlow: A Flow-Centric Policy Language for LLM Agents_. Preprint, 2026.\
\[8\] Les Dissonances Authors. _Cross-Tool Harvesting and Polluting in Pool-of-Tools LLM Agents_. NDSS, 2026.\
\[9\] AttriGuard Authors. _Defeating Indirect Prompt Injection via Causal Attribution_. USENIX Security (arXiv:2603.10749), 2026.\
\[10\] AgentDoS Authors. _Detecting Resource Exhaustion and DoS in Autonomous LLM Agents_. USENIX Security, 2026.\
\[11\] D. Cui et al. _Agent-Warden: eBPF Kernel-Native Provenance for LLM Agents_. IEEE TPS / arXiv:2609.38245, 2026.\
\[12\] Y. Zheng et al. _AgentSight: System-Level Observability for AI Agents Using eBPF_. arXiv:2508.02736v2, 2025.\
\[13\] J. Zhang et al. _Virtualizing eBPF with Late-Binding_. USENIX OSDI, 2026.\
\[14\] MCPInspect Authors. _Security Issues in the Model Context Protocol Ecosystem_. IEEE/IFIP DSN, 2026.\
\[15\] AgentBound Authors. _AgentBound: Securing Execution Boundaries of AI Agents_. ACM ESEC/FSE, 2026.\
\[16\] E. Debenedetti et al. _AgentDojo: Dynamic Environment for Prompt Injection_. NeurIPS, 2024.\
\[17\] Q. Zhan et al. _InjecAgent: Benchmarking Indirect Prompt Injections in LLM Agents_. ACL Findings, 2024.\
\[18\] AgentLoupe Authors. _Kernel-Resident Semantic Causal Labels for AI Agent Observability_. arXiv:2610.23233, 2026.\
\[19\] AgentCgroup Authors. _Understanding and Controlling OS Resources of AI Agents_. arXiv:2602.09345, 2026.\
\[20\] CausalArmor Authors. _Efficient Indirect Prompt Injection Guardrails via Causal Attribution_. arXiv:2602.07918, 2026.\
\[21\] AgentSentry Authors. _Mitigating Indirect Prompt Injection via Temporal Causal Diagnostics_. arXiv:2602.22724, 2026.\
\[22\] B. Radosevich et al. _MCPSafetyScanner & ETDI: Tool Squatting & Rug Pull Mitigation_. arXiv:2504.03767 & arXiv:2506.01333, 2025.\
\[23\] R. Li et al. _MCP-ITP & Rethinking MCP Security (MCPZoo)_. arXiv:2601.07395 & arXiv:2607.11086, 2026.\
\[24\] Z. Wang et al. _MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers_. Proc. AAAI (arXiv:2508.14925), 2026.\
\[25\] D. Zhang, S. Liu et al. _MCP Security Bench (arXiv:2510.15994) & When the Manual Lies: MCP-TDP (arXiv:2605.24069)_. 2025–2026.\
\[26\] H. Zhang et al. _Agent Security Bench (ASB, ICLR '25, arXiv:2410.02644) & AgentPoison (NeurIPS '24, arXiv:2407.12784)_. 2024–2025.
]
