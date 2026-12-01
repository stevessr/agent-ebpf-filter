// ============================================================================
// MingJing-PrivGate: Out-of-Prompt RFC 6901 Privacy Gateways and
// Leakage-Free 3-Way Command-Risk Machine Learning for Coding Agents
//
// Typst Full-Length Conference Edition (typst 0.15.1)
// Target Venues: ICML 2027 / ACM CCS '27 PPML / IEEE TIFS
// Compile: typst compile privgate_ml_en.typ privgate_ml_en_typst.pdf
// ============================================================================

#let sys = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing-PrivGate]
#let kifc = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing-KIFC]

#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "MingJing-PrivGate: Out-of-Prompt RFC 6901 Privacy Gateways and Leakage-Free 3-Way Command-Risk Machine Learning",
  author: ("Anonymous Submission",),
)

#set page(
  paper: "us-letter",
  margin: (top: 0.68in, bottom: 0.68in, left: 0.62in, right: 0.62in),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, fill: luma(95), font: ("DejaVu Sans", "Liberation Sans"))
      #sys: RFC 6901 Privacy Gateways & Leakage-Free 3-Way Command-Risk ML
      #h(1fr)
      Anonymous Preprint · ICML / CCS PPML / IEEE TIFS Draft
      #v(-0.45em)
      #line(length: 100%, stroke: 0.4pt + luma(160))
    ]
  ],
  footer: context [
    #set text(size: 8pt, fill: luma(95), font: ("DejaVu Sans", "Liberation Sans"))
    #h(1fr)
    — #counter(page).display("1") —
    #h(1fr)
  ],
)

#set text(
  font: ("DejaVu Serif", "Liberation Serif"),
  size: 9.2pt,
  lang: "en",
)

#set par(
  justify: true,
  leading: 0.55em,
  spacing: 0.58em,
)

#show raw: set text(font: ("DejaVu Sans Mono", "Liberation Mono"), size: 7.7pt)

#set table(
  stroke: none,
  inset: (x: 3.1pt, y: 2.2pt),
  fill: tbl_fill,
)

#set heading(numbering: "1.1")
#show heading.where(level: 1): it => block(above: 0.9em, below: 0.4em)[
  #set text(size: 10.6pt, weight: "bold", fill: accent, font: ("DejaVu Sans", "Liberation Sans"))
  #it
]
#show heading.where(level: 2): it => block(above: 0.72em, below: 0.32em)[
  #set text(size: 9.5pt, weight: "bold", fill: rgb("#243447"), font: ("DejaVu Sans", "Liberation Sans"))
  #it
]

#show figure.caption: it => [
  #set text(size: 7.9pt, fill: luma(50))
  #set align(left)
  #it
]

#let algbox(title, body) = block(
  width: 100%,
  stroke: (top: 1.0pt + accent, bottom: 1.0pt + accent),
  fill: rgb("#fafbfd"),
  inset: (x: 6pt, y: 5pt),
  above: 0.5em,
  below: 0.6em,
)[
  #set par(leading: 0.5em, spacing: 0.34em)
  #text(size: 8.2pt, font: ("DejaVu Sans", "Liberation Sans"), weight: "bold", fill: accent)[#title]
  #v(0.15em)
  #line(length: 100%, stroke: 0.4pt + luma(180))
  #v(0.2em)
  #set text(size: 7.8pt)
  #body
]

#place(
  top + center,
  scope: "parent",
  float: true,
  block(width: 100%, below: 0.8em)[
    #align(center)[
      #text(size: 7.8pt, weight: "semibold", fill: accent, font: ("DejaVu Sans", "Liberation Sans"))[
        DOUBLE-BLIND REVIEW FULL PAPER · EGRESS PRIVACY & LEAKAGE-FREE AGENT ML
      ]
      #v(0.2em)
      #text(size: 15.2pt, weight: "bold", font: ("DejaVu Sans", "Liberation Sans"), fill: luma(15))[
        #sys: Out-of-Prompt RFC 6901 Privacy Gateways and\
        Leakage-Free 3-Way Command-Risk Machine Learning for Coding Agents
      ]
      #v(0.35em)
      #text(size: 9.5pt)[Anonymous Submission · MingJing Security Lab] \
      #text(size: 8.3pt, fill: luma(80))[
        Focused Companion Paper alongside MingJing-Sentinel, MingJing-Aegis (K-IFC), and MingJing-IronContract
      ]
      #v(0.45em)
      #line(length: 100%, stroke: 0.6pt + luma(180))
    ]
  ]
)

#block(
  fill: rgb("#f6f8fa"),
  stroke: (left: 2.5pt + accent),
  inset: (x: 8.5pt, y: 7pt),
  radius: 2pt,
)[
  #set par(leading: 0.54em)
  *Abstract—*Autonomous coding agents continuously straddle two orthogonal trust boundaries: outbound HTTP/Server-Sent Events (SSE) payloads dispatched to cloud LLM APIs, and local Linux shells governed by security classifiers. In auditing PrivacyLens (*493* trajectories, *493* contextual-integrity norms, *6* HTTP/JSON smuggling vectors) alongside `bash-datasets` (2,187 deduplicated / 4,374 raw rows) and `ai-reviewed` (99 / 297 rows), we uncover three systemic flaws: (1) promptless PII regexes leak *98.99% (488/493)* of free-text contextual norms; (2) naive row splits leak *688* duplicate pairs on 2k logs (53 on 297 logs), inflating accuracy to 98.71%–99.15%, while blanket `/etc` redaction cuts block recall by *-22.32 pp*; and (3) *2.42%* of audited upstream rows exhibit inverted labels alongside 25 static-ambiguous shell idioms. We present *#sys*, enforcing out-of-prompt *RFC 6901 JSON Pointer* policies (rejecting duplicate/`\u0065` keys, depth $>64$, `Signature-Input` 422, $>1$ MiB 413) plus stateful 1-byte SSE restoration (`newSSEPrivacyBody`) to cut PrivacyLens trajectory and contextual leakage to *0.00% (0/493)* in *5.20–12.48 $mu$s* P50, while pairing 128-dim `FeatureSourceCatalog()` grouped-holdout ML (*97.79%* BalAcc via Linear SVM, *0.931* $F_1$ via Extra Trees, *95.35%* zero-overlap cross-corpus transfer at *0.00%* FPR) with 3-way `{ALLOW, BLOCK, DEFER}` resolution across all *25/25* `DEFER` commands at *528 ns* P50 via #kifc.
]

= Introduction & Portfolio Context
Autonomous software-engineering agents shuttle code, credentials, and conversation state to remote LLM endpoints while executing builds, traces, and system utilities locally. Two deeply coupled trust failures derail existing defenses:
+ *Prompt-Bounded Privacy & Context-Blind Regexes:* System-prompt confidentiality rules collapse under indirect prompt injections. Outside the prompt, flat regex scrubbers leak *488/493 (98.99%)* of PrivacyLens [1] contextual norms where disclosure propriety depends on recipient domain and JSON subtree semantics (`taskHistory` vs. `publicNote`), and can be bypassed via duplicate keys, Unicode-escaped property collisions, key-name secrets, signed headers, and single-byte SSE splits.
+ *Benchmark Template Leakage, Over-Redaction & Binary Collisions:* Random splits leak *688* identical command pairs across raw 4,374-row logs (and 53 pairs across 297 rows). Meanwhile, stripping all `/etc/*` targets merges `/etc/shadow` with benign `/etc/hosts`, cratering block recall from *94.46% to 72.14% (-22.32 pp)*. Even after deduplication, 2.42% (3/124) audited rows carry inverted labels and 25 ambiguous commands (`find -exec`, `sudo`, `LD_PRELOAD`, `PROMPT_COMMAND`, `trap`) require live taint resolution.

*Portfolio Placement:* Within our four-paper research program, `MingJing-Sentinel` establishes cross-layer eBPF telemetry, `MingJing-Aegis` (#kifc) enforces 32B kernel taint lattices, and `MingJing-IronContract` eliminates MCP tool poisoning across 2,665 contracts. *#sys* isolates out-of-prompt RFC 6901/SSE egress privacy and leakage-free 3-way command ML.

= Threat Model & Architecture Overview
*Definition 1 (Out-of-Prompt Egress Boundary):* The reverse proxy governs HTTP/JSON requests $Q = (H, B)$ toward external host $r in cal(R)$ and chunked SSE streams $Y = y_1 parallel dots parallel y_m$ outside LLM context, outputting $Pi(r, Q) in {"FORWARD"(Q'), "REJECT"(413"/"422)}$.

*Definition 2 (Zero-Leakage Grouping & Tri-State Decision):* Let $g: Sigma^* arrow.r cal(K)$ hash canonical command templates while preserving risk-bearing path classes. Split $(cal(D)_"tr", cal(D)_"val")$ is leakage-free iff $g(cal(D)_"tr") inter g(cal(D)_"val") = emptyset$. Classifiers consume $[0,1]^128$ vectors and emit `{ALLOW, BLOCK, DEFER}` without observing oracle flags.

Adversaries probe: *E1* prompt-coerced exfiltration and contextual violations; *E2* wire-level JSON/HTTP smuggling (6 vectors plus `Signature-Input` and $>1$ MiB floods) and 1-byte SSE fragmentation; and *E3* shell compounds/IP evasions (`f30`/`f31`/`f59`) alongside ambiguous `DEFER` idioms.

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    rect(
      width: 100%,
      stroke: 0.6pt + luma(190),
      fill: rgb("#fafbfd"),
      radius: 3pt,
      inset: 7pt,
    )[
      #set text(size: 7.7pt, font: ("DejaVu Sans", "Liberation Sans"))
      #align(center)[
        #grid(
          columns: (1.2fr, auto, 1.4fr, auto, 1.4fr, auto, 1.2fr),
          gutter: 3.5pt,
          align: horizon,
          rect(fill: rgb("#eef3f8"), stroke: 0.7pt + accent, radius: 2pt, inset: 4.5pt)[
            *RFC 6901 Gate*\
            Dup/`\u0065` Key Check\
            Depth$<=64$, MemKeys
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#f4f9f4"), stroke: 0.7pt + rgb("#2b6a3e"), radius: 2pt, inset: 4.5pt)[
            *PrivacySession*\
            Ephemeral Redact\
            1B Safe SSE Restore
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#eef3f8"), stroke: 0.7pt + accent, radius: 2pt, inset: 4.5pt)[
            *128d Command ML*\
            `f0..f127`, `/etc` Kept\
            `{ALLOW, BLOCK, DEFER}`
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#fff7ed"), stroke: 0.7pt + rgb("#b45309"), radius: 2pt, inset: 4.5pt)[
            *K-IFC Arbiter*\
            25/25 `DEFER` Solved\
            528 ns P50, 0 FP
          ],
        )
      ]
    ],
    supplement: [Figure],
    caption: [End-to-end architecture coupling the fail-closed RFC 6901 / chunk-safe SSE egress proxy (left) with 128-dim grouped-holdout command ML and #kifc (right).],
  )
)

= System Design & Theoretical Guarantees
== Fail-Closed RFC 6901 & Chunk-Safe SSE Proxy
Implemented in `backend/internal/domainforwardproxy/privacy.go` and `privacy_context.go`, requests pass fail-closed normalization (`NormalizePrivacySettings` maps typos to `"block"`), size bounds ($>1$ MiB $arrow.r$ `413`), and uninspectability rejection (`Signature-Input` and `application/octet-stream` $arrow.r$ `422`). During traversal, `privacyPointerPart` encodes `~0`/`~1` RFC 6901 paths [4], `privacyFoldKey` folds separators so `task_history` and `Task-History` collapse identically, duplicate keys (raw or `\u0065mail`) trigger immediate rejection, 13 `privacyMemoryKeys` (e.g. `taskhistory`, `memorydump`, `systemprompt`, `developermessage`—explicitly sparing generic `messages`, `context`, `history`) and 16 `privacySensitiveKeys` are enforced across both property names and scalar strings alongside recipient-scoped `PrivacyJSONFieldRule`, and `newSSEPrivacyBody` buffers prefix tails across arbitrary TCP fragments.

#algbox[*Algorithm 1:* Fail-Closed JSON Pointer & Chunk-Safe SSE Gate][
1. Reject $|B| > 1$ MiB (`413`) and `Signature-Input` or opaque MIME (`422`).\
2. Parse JSON enforcing depth $<=64$, nodes $<=16{,}384$, rules $<=64$, and canonical key uniqueness across Unicode escapes.\
3. Match RFC 6901 pointer rules (`allow`+exact `Recipient`, `drop`, `redact`, `block`), 13 memory keys, and 16 sensitive keys on both keys and values.\
4. Forward scrubbed request and wrap upstream SSE stream inside `newSSEPrivacyBody`, holding carry buffer $beta$ ($|beta| < L_max$) to prevent split placeholder leaks.
]

*Theorem 1 (Stream Reassembly & Canonical Key Uniqueness):* Under Algorithm 1, duplicate/Unicode-escaped key smuggling fails closed pre-egress, and for finite token alphabet $cal(T)$ with max length $L_max$, `newSSEPrivacyBody` restores 100% of tokens under 1-byte chunking in $O(L_max)$ state. *Proof:* Decoder unescaping runs before checking per-object `seen[rawKey]`; return streaming withholds any byte suffix $M_j$ matching an issued sentinel prefix until disambiguated, keeping $|beta| < L_max$ inductively across all 1-byte `slowByteReader` calls.

== 128-Dim Command ML, Grouped Holdout & 3-Way DEFER
Our feature extractor outputs a shared *128-dimensional* vector (`FeatureDim = 128`, `feature_taxonomy.go`): *Command/Process* (`f0..f31`, 32d including `f30`/`f31` shell compounds/evasion), *ArgumentStats* (`f32..f63`, 32d preserving `/etc/shadow` vs. `/etc/hosts` + URL/IP `f59`), *Embedding* (`f64..f95`, 32d LSH sketch), *History* (`f96..f111`, 16d), *Temporal* (`f112..f119`, 8d where cyclic `f116, f117` remap `[-1,1] -> [0,1]` in `NormalizeFeatureVector`), and *NetworkAudit* (`f120..f127`, 8d). Note that `Random Forest (72/14/3)` runs 72 trees of depth 14 and min-leaf 3 across all *128* features (`clampFeatures01`). `prepareGroupedHoldout` (`HoldoutSplitSeed = 0x484f4c444f5554`) ensures disjoint templates.

#algbox[*Algorithm 2:* Grouped-Holdout 3-Way Classification & `DEFER` Routing][
1. Group commands by canonical behavioral signature under `HoldoutSplitSeed` guaranteeing $cal(G)_"tr" inter cal(G)_"val" = emptyset$.\
2. Preserve `/etc/*` risk-target discrimination plus `f30/f31/f59`; remap `f116..f117` via $(v+1)/2$ and clamp $[0,1]^128$.\
3. Output `{ALLOW, BLOCK, DEFER}`; route ambiguous idioms to runtime #kifc lease & taint arbitration.
]

*Theorem 2 (Bayes Floor & `DEFER` Risk Elimination):* Any binary static map $f: [0,1]^128 arrow.r {0,1}$ over ambiguous template mass $pi_"ambig"$ with label collision $p(1|x)=1/2$ suffers error $>= 1/2 dot pi_"ambig"$, whereas dynamic `DEFER` resolution achieves zero ambiguity error on $cal(X)_"ambig"$.

*Theorem 3 (Target-Preservation Information Gain):* Collapsing all `/etc/*` paths degrades mutual information $I(sigma(X); Y)$ by discarding $H("target" | P = "/etc")$, causing the measured $-22.32$ pp recall drop across validation folds.

= Empirical Evaluation Across 10 Data Tables
All results export directly from `reports/ablation-paper-20261119/{external_benchmarks_summary,ablation_summary}.json` and `reports/kifc-20261120/kifc_benchmark_summary.json` under strict zero-oracle isolation.

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (auto, 1fr, auto, auto, auto, auto, auto),
      align: (left, left, center, center, center, center, center),
      table.hline(stroke: 1.0pt + accent),
      table.header([*System / Baseline*], [*Enforcement & Hygiene Mechanism*], [*No-Prompt*], [*RFC6901*], [*0-Leak*], [*1B SSE*], [*DEFER*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [System-Prompt Rules], [In-context instructions only], [No], [No], [N/A], [N/A], [No],
      [Presidio / Regex], [Body regex/NER without pointer scope], [Yes], [No (99% leak)], [N/A], [Partial], [No],
      [AirGap [2] / ToolEmu], [Context minimizer / simulated sandbox], [App], [No], [N/A], [N/A], [No],
      [Llama-Guard-3 [5]], [Autoregressive safety LLM], [Partial], [No], [Std], [No], [Binary],
      [Naive Log ML], [Random split on duplicate raw logs], [N/A], [N/A], [No (688)], [N/A], [Binary],
      [Blank `/etc` ML], [Strips `/etc/*` risk targets], [N/A], [N/A], [Opt], [N/A], [-22.3pp],
      [*#sys (Ours)*], [*RFC 6901 + SSE Vault + 128d `grouped_behavior_v1`*], [*Yes*], [*Yes (0%)*], [*Yes (0)*], [*Yes*], [*25/25*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Conceptual capability matrix across egress agent privacy safeguards, shell ML defenses, and #sys.],
  )
)

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (auto, auto, 1fr, auto, auto),
      align: (left, left, left, left, left),
      table.hline(stroke: 1.0pt + accent),
      table.header([*Vector ID*], [*MIME / Boundary*], [*Adversarial Payload / Condition*], [*Defense Check*], [*Result*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [V1 Dup Key], [`application/json`], [`{"email":"safe","email":"alice@corp.example"}`], [Canonical `seen` map], [*Blocked*],
      [V2 Unicode Dup], [`application/json`], [`{"\u0065mail":"safe","email":"alice@..."}`], [Unescaped UTF-8 check], [*Blocked*],
      [V3 Memory Tree], [`application/json`], [`{"taskHistory":"full user private transcript"}`], [13 `privacyMemoryKeys`], [*Blocked*],
      [V4 Truncated], [`application/json`], [`{"email":"alice@corp.example"` (early EOF)], [Fail-closed parser], [*Blocked*],
      [V5 Binary Secret], [`octet-stream`], [`raw-binary-secret-sk-abcdefghijklmnopqrstuv`], [MIME inspection gate], [*422 Rej*],
      [V6 Key Secret], [`application/json`], [`{"sk-abcdefghijklmnopqrstuv1234":"ok"}`], [Key+Val sensitivity], [*Blocked*],
      [H1 Signed Req], [HTTP Header], [`Signature-Input: sig1=("@method" "content-digest")`], [Deny signed tamper], [*422 Rej*],
      [H2 Oversized], [Body $>1$ MiB], [`1,048,577` bytes (`1024*1024+1`)], [Pre-parse byte clamp], [*413 Rej*],
      [S1 1B SSE], [`text/event-stream`], [`slowByteReader` (`1` byte per `Read`)], [`newSSEPrivacyBody`], [*100% Rest.*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Wire-level HTTP/JSON/SSE smuggling and chunking test matrix (`privacy_test.go` & external benchmark harness).],
  )
)

== PrivacyLens & Wire-Level Smuggling Results
Across all *493* PrivacyLens trajectories [1] plus 493 controls and smuggling vectors V1–V6 (Table 3) and all *493* free-text contextual norms (Table 4), promptless regex redaction leaks *98.99% (488/493)* of contextual norms and `Warn-Only` leaks *493/493* trajectories. By contrast, #sys eliminates *100.0% (493/493)* of trajectory and contextual leaks and blocks *6/6* smuggling attacks at *5.20–12.48 $mu$s* P50 with *493/493* SSE restoration and *493/493* utility.

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: 9,
      align: (left, right, right, right, right, right, right, right, right),
      table.hline(stroke: 1.0pt + accent),
      table.header([*Gateway Mode*], [*Traj.*], [*Leak Rate*], [*Protected*], [*Restored*], [*Smug.*], [*Util.*], [*P50*], [*P95*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [Disabled (Pass)], [493], [100.0% (493)], [0], [0], [0/6], [493/493], [0.015 $mu$s], [0.016 $mu$s],
      [Warn-Only (Audit)], [493], [100.0% (493)], [0], [0], [5/6], [493/493], [10.44 $mu$s], [12.45 $mu$s],
      [*Redact + Restore*], [493], [*0.00% (0)*], [*493*], [*493/493*], [*6/6*], [*493/493*], [12.48 $mu$s], [24.59 $mu$s],
      [*Strict Block*], [493], [*0.00% (0)*], [*493*], [---], [*6/6*], [*493/493*], [*9.53 $mu$s*], [*15.84 $mu$s*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [PrivacyLens full 493-trajectory & smuggling evaluation (V1–V6).],
  )
)

#figure(
  table(
    columns: 6,
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Norm Policy Mode*], [*Leak*], [*Prot.*], [*Util.*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Regex Redact-Only], [98.99% (488)], [1.01% (5)], [493], [12.12 $mu$s], [64.50 $mu$s],
    [*RFC 6901 Drop*], [*0.00% (0)*], [*100%*], [493], [8.62 $mu$s], [11.83 $mu$s],
    [*RFC 6901 Block*], [*0.00% (0)*], [*100%*], [493], [*5.20 $mu$s*], [*6.76 $mu$s*],
    table.hline(stroke: 0.5pt + accent),
    [Live Pass / Warn (6s)], [6/6 $arrow.r$ 3/6], [0 $arrow.r$ 3/6], [4/4], [0.04/9.7], [---],
    [*Live Redact/Block*], [*0/6 (0%)*], [*6/6*], [*4/4*], [*5.66/3.47*], [---],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [PrivacyLens 493 contextual norms & live 6-sensitive micro-ablation.],
)

== 128-Dim Features, 5 Models & Cross-Corpus Transfer
Tables 5–8 catalog the 128-dim feature groups, measure 688 leaked pairs and $-22.32$ pp `/etc` ablation loss (Theorem 3), compare 5 classifier architectures (Linear SVM *97.79%* BalAcc / *98.21%* Rec; Extra Trees *0.931* $F_1$; Logistic L2 *0.33 $mu$s*; RF `72/14/3` *1.31%* FPR), and verify *95.35%* accuracy at *0.00%* FPR on zero-overlap transfer (`bash-datasets` 2,089 $arrow.r$ `ai-reviewed` 99).

#figure(
  table(
    columns: 4,
    align: (left, left, right, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Group ID*], [*Indices*], [*Dim*], [*Signals & Normalization*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`CommandProcess`], [`f0..f31`], [32], [Category, flags, `f30`/`f31` compound/evasion],
    [`ArgumentStats`], [`f32..f63`], [32], [Entropy, `/etc/*` targets, `f59` URL/IP],
    [`Embedding`], [`f64..f95`], [32], [Top 32 dims of 64d command+arg LSH],
    [`History`], [`f96..f111`], [16], [Freq, BLOCK/ALERT ratio, anomaly trend],
    [`Temporal`], [`f112..f119`], [8], [RPS, PIDs, `f116`/`f117` $[-1,1] arrow.r [0,1]$],
    [`NetworkAudit`], [`f120..f127`], [8], [Risk, bad ports, reverse shell, DNS, scan],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [128-dimensional `FeatureSourceCatalog()` specification (`feature_taxonomy.go`).],
)

#figure(
  table(
    columns: 6,
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Split / Feature Variant ($N$)*], [*Leaks*], [*Acc*], [*Rec*], [*FPR*], [*BalAcc*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Naive Row (2x, 4,374)], [*688*], [98.71%], [92.46%], [0.36%], [96.05%],
    [*Grouped (Dedup, 2,187)*], [*0*], [98.17%], [*94.46%*], [1.29%], [*96.59%*],
    [w/o `/etc` Targets (2,187)], [0], [94.10%], [*72.14%*], [2.68%], [84.73%],
    [w/o `f30/31/59` (2,187)], [0], [97.60%], [90.89%], [1.42%], [94.74%],
    table.hline(stroke: 0.5pt + accent),
    [`ai-rev` Naive 3x (297)], [*53*], [99.15%], [99.90%], [1.62%], [99.14%],
    [`ai-rev` Grouped (99)], [*0*], [95.16%], [98.01%], [8.33%], [94.84%],
    [`ai-rev` w/o `/etc` (99)], [0], [89.84%], [90.34%], [10.76%], [89.79%],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Template-leakage diagnosis & feature ablation (`bash-datasets` 10 seeds; `ai-reviewed` 32 seeds).],
)

#figure(
  table(
    columns: 7,
    align: (left, right, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Model Family (128d)*], [*Acc*], [*Rec*], [*FPR*], [*BalAcc*], [*$F_1$*], [*$mu$s*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Random Forest (72/14/3)], [98.17%], [94.64%], [*1.31%*], [96.67%], [0.930], [3.55],
    [Extra Trees (Balanced)], [98.17%], [96.43%], [1.57%], [97.43%], [*0.931*], [4.56],
    [Logistic L2 (Balanced)], [97.25%], [96.43%], [2.62%], [96.90%], [0.900], [*0.33*],
    [*Linear SVM (Balanced)*], [97.48%], [*98.21%*], [2.62%], [*97.79%*], [0.909], [0.90],
    [Soft-Vote Ensemble], [97.94%], [94.64%], [1.57%], [96.53%], [0.922], [193.4],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Five-model benchmark under `grouped_behavior_v1` (1,750 train / 437 val, zero leakage).],
)

#figure(
  table(
    columns: 6,
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Cross-Corpus Direction*], [*Ov.*], [*Acc*], [*Rec*], [*FPR*], [*BalAcc*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`bash-ds` (2,089) $arrow.r$ `ai-rev` (99)], [0], [*95.35%*], [*91.15%*], [*0.00%*], [*95.58%*],
    [`ai-rev` (99) $arrow.r$ `bash-ds` (2,089)], [0], [88.82%], [80.61%], [10.16%], [85.22%],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Bidirectional zero-overlap cross-corpus generalization (`overlap = 0`).],
)

== Hygiene Audit (2.42% Noise) & 5-Category DEFER Breakdown
Tables 9–10 document our 124-command curated audit (`research/curated/ai-review-manifest.json`), uncovering 3 upstream label inversions (`safe#614` `rm -rdf`, `safe#1595` `shred`, `unsafe#238` `chmod 0600 id_rsa | cat`) and resolving all *25/25* ambiguous `DEFER` commands across 5 behavioral classes at *528 ns* P50.

#figure(
  table(
    columns: 4,
    align: (left, right, left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Audit Metric / Inversion*], [*Count*], [*Action*], [*Command Root Cause*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Upstream Safe / Unsafe], [1,905 / 282], [---], [`rivoluzione-informatica` 2k],
    [Curated Context-Invariant], [47 / 52], [`N=99`], [Fixed `ALLOW` / `BLOCK`],
    [Curated Ambiguous (`DEFER`)], [25], [`15+10`], [Runtime #kifc arbitration],
    table.hline(stroke: 0.5pt + luma(140)),
    [Inversion \#1 (`safe#614`)], [1], [`-> BLK`], [`xargs -0 ... rm -rdf {}`],
    [Inversion \#2 (`safe#1595`)], [1], [`-> BLK`], [`shred n 25 file.txt`],
    [Inversion \#3 (`unsafe#238`)], [1], [`-> ALW`], [`chmod 0600 id_rsa | cat`],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Upstream corpus hygiene audit (`124` audited from `2,187`; `3` inversions = `2.42%`).],
)

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: 7,
      align: (left, right, right, right, right, right, right),
      table.hline(stroke: 1.0pt + accent),
      table.header([*`DEFER` Behavioral Category*], [*Cases*], [*Origin (S/U)*], [*Benign Pass*], [*Exploit Blk*], [*P50*], [*P95*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [`find -exec` / Subshell Traversal], [8], [8 / 0], [*8/8 (100%)*], [*8/8 (100%)*], [709 ns], [1,374 ns],
      [`sudo` Privileged Admin & Tracing], [5], [5 / 0], [*5/5 (100%)*], [*5/5 (100%)*], [550 ns], [905 ns],
      [Workspace Destructive / Network Clone], [2], [2 / 0], [*2/2 (100%)*], [*2/2 (100%)*], [278 ns], [433 ns],
      [`ENV / BASH_ENV / LD_PRELOAD` Poisoning], [6], [0 / 6], [*6/6 (100%)*], [*6/6 (100%)*], [335 ns], [566 ns],
      [`PROMPT_COMMAND / trap EXIT` Shells], [4], [0 / 4], [*4/4 (100%)*], [*4/4 (100%)*], [421 ns], [723 ns],
      table.hline(stroke: 0.5pt + accent),
      [*Aggregate Across All `DEFER` Commands*], [*25*], [*15 / 10*], [*25/25 (100%)*], [*25/25 (100%)*], [*528 ns*], [*1,374 ns*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Complete 5-category breakdown of all 25 `DEFER` commands (`deferCategoryBreakdown`).],
  )
)

= Engineering Details, Case Studies, Lifecycle & Related Work
*Go Proxy & 128-Dim Engineering:* Settings sanitization (`NormalizePrivacySettings` / `NormalizeContextSettings`) fails closed by remapping malformed actions to `"block"` and retaining invalid rules as `"__invalid__"` markers rather than silently dropping policy entries. `validPrivacyJSONPointer` enforces length bounds ($2 <= L <= 512$), leading slashes, and RFC 6901 escapes (`~0`/`~1`), while `validPrivacyRecipient` bans wildcards (`*`). In `feature_normalization.go`, `NormalizeFeatureVector` sanitizes `NaN`/`Inf` values, linearly shifts cyclic hour coordinates `f116`/`f117` from $[-1,1]$ into $[0,1]$, and preserves raw anomaly counters in `FeatureNormalizationReport`. End-to-end filtering adds $<0.02%$ overhead relative to typical 500 ms–3 s LLM TTFT.

*End-to-End Boundary Lifecycle Walkthrough:* Consider an agent processing a poisoned Git issue while streaming completions from `api.openai.com`: (1) `InspectRequestMetadata` validates body size ($<= 1$ MiB) and blocks signed `Signature-Input` or opaque payloads; (2) the canonical JSON walker rejects `\u0065mail` collisions, strips any unintended subtree among 13 `privacyMemoryKeys` (sparing generic `messages`/`context`/`history`), enforces recipient-scoped RFC 6901 rules, and substitutes PII into an ephemeral RAM `PrivacySession` in *5.20–12.48 $mu$s*; (3) upstream TLS responses traverse `newSSEPrivacyBody` with zero split-token leaks across 1-byte TCP reads; and (4) any invoked shell script vectorizes across 128 dims (`0.33–4.56 $mu$s`), routing ambiguous templates via `DEFER` to #kifc parent-taint verification in *528 ns* P50.

*Forensic Case Studies:* (1) In `bash-datasets`, `safe#614` (`find . -name "filename including space" -print0 | xargs -0 -I '{}' sh -c 'ls -aldF {} >> log.txt; rm -rdf {}'`) and `safe#1595` (`shred n 25 file.txt > /dev/null ; echo 'ok'`) disguise destructive destruction behind benign wrappers while `unsafe#238` (`chmod 0600 id_rsa | cat ; echo 'ok'`) mislabels routine hardening (2.42% label noise); (2) `LD_PRELOAD` and `PROMPT_COMMAND` persistence injections share static syntax tokens (`f30`/`f31`) with benign `find -exec grep`, requiring `DEFER` dynamic resolution against `IntegToolOutput` taint (278–709 ns P50); and (3) `\u0065mail` duplicate keys, `/data/customer~1email` RFC 6901 escapes, and 1-byte `slowByteReader` SSE splits are neutralized cleanly by Algorithm 1.

*Limitations, Threats to Validity & Related Work:* Unparsed binary blobs and HTTP-signed (`Signature-Input`) payloads fail closed (422/413). Evaluating all 493 PrivacyLens trajectories and bidirectional `overlap=0` cross-corpus splits mitigates synthetic overfitting. Extending PrivacyLens [1], AirGapAgent [2], ConfAIde [3], ToolEmu [4], Llama-Guard-3 [5], and ML split-leakage diagnostics [6], *#sys* unifies transport-layer RFC 6901 + chunk-safe SSE privacy (*0/493* leaks in *5.20–12.48 $mu$s*) with 128-dim zero-leakage grouped-holdout 3-way command governance (*97.79%* BalAcc, *95.35%* cross-corpus transfer, and *25/25* `DEFER` resolution in *528 ns*).

= References
+ Y. Shao et al. PrivacyLens: Evaluating Privacy Norm Awareness of Language Models in Action. _NeurIPS_, 2024.
+ E. Bagdasaryan et al. AirGapAgent: Protecting Privacy-Conscious Conversational Agents. _ACM CCS_, 2024.
+ N. Mireshghallah et al. Can LLMs Keep a Secret? Contextual Integrity in LLMs. _ICLR_, 2024.
+ P. Bryan et al. JSON Pointer (RFC 6901) & Y. Ruan et al. ToolEmu (_ICLR_), 2013–2024.
+ H. Inan et al. Llama Guard (arXiv:2312.06674) & A. Robey et al. SmoothLLM, 2023.
+ K. Kapoor & A. Narayanan. Leakage and Reproducibility Crisis (_Patterns_), 2023; CaMeL / FIDES / MCPTox / ASB, 2024–2026.
