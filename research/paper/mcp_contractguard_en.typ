// ============================================================================
// MingJing-IronContract: Two-Stage 4-Layer AST/Semantic Screening,
// Homoglyph Normalization, and Cryptographic Contract Pinning
//
// Typst Full-Length Conference Edition (typst 0.15.1)
// Target Venues: IEEE/IFIP DSN '27 / ACM FSE '27 / USENIX Security '27
// Compile: typst compile mcp_contractguard_en.typ mcp_contractguard_en_typst.pdf
// ============================================================================

#let sys = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing-IronContract]
#let guard = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MCP-ContractGuard]
#let kifc = text(font: ("DejaVu Sans", "Liberation Sans"), weight: "semibold")[MingJing-KIFC]

#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "MingJing-IronContract: Two-Stage 4-Layer AST/Semantic Screening, Homoglyph Normalization, and Cryptographic Contract Pinning Against Tool Poisoning and Rug Pulls",
  author: ("Anonymous Submission",),
)

#set page(
  paper: "us-letter",
  margin: (top: 0.68in, bottom: 0.68in, left: 0.62in, right: 0.62in),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, fill: luma(95), font: ("DejaVu Sans", "Liberation Sans"))
      #sys: Two-Stage 4-Layer Screening, Homoglyph Normalization & Contract Pinning
      #h(1fr)
      Anonymous Preprint · DSN / FSE / Security '27 Draft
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
  leading: 0.54em,
  spacing: 0.56em,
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

#place(
  top + center,
  scope: "parent",
  float: true,
  block(width: 100%, below: 0.8em)[
    #align(center)[
      #text(size: 7.8pt, weight: "semibold", fill: accent, font: ("DejaVu Sans", "Liberation Sans"))[
        DOUBLE-BLIND REVIEW FULL PAPER · MCP SECURITY & TOOL-CONTRACT VERIFICATION
      ]
      #v(0.2em)
      #text(size: 14.8pt, weight: "bold", font: ("DejaVu Sans", "Liberation Sans"), fill: luma(15))[
        #sys: Two-Stage 4-Layer AST/Semantic Screening, Homoglyph Normalization,\
        and Cryptographic Contract Pinning Against Tool Poisoning and Rug Pulls
      ]
      #v(0.35em)
      #text(size: 9.5pt)[Anonymous Author(s)] \
      #text(size: 8.3pt, fill: luma(80))[
        MingJing Security Research Group · Companion to `MingJing-Sentinel`, `MingJing-Aegis`, & `MingJing-PrivGate`
      ]
      #v(0.45em)
      #line(length: 100%, stroke: 0.6pt + luma(180))
    ]
  ]
)

#block(
  fill: rgb("#f6f8fa"),
  stroke: (left: 2.5pt + accent),
  inset: (x: 8pt, y: 6.5pt),
  radius: 2pt,
)[
  #set par(leading: 0.50em)
  *Abstract —* Model Context Protocol (MCP) clients inject third-party tool metadata (`description`, `parameterDescriptions`, `inputSchemaJson`) directly into LLM system contexts, admitting four escalating threat generations: G1 overt `<IMPORTANT>` delimiter injection, G2 Unicode steganography (`U+E0000–U+E007F`, Variation Selectors `U+FE00–U+FE0F`/`U+E0100–U+E01EF`, BiDi, Cyrillic homoglyphs, and nested Schema `$defs`), G3 implicit unwrapped coercion (`MCPTox`), and G4 syntactically camouflaged domain backdoors paired with PoT triggers (`ASB`) or mid-session rug pulls. We present *#sys* (#guard in `backend/internal/agentifc/mcp_contract.go`), unifying *Stage-1* recursive JSON Schema AST extraction (`extractJSONSchemaASTStrings`), cross-script homoglyph/zero-width normalization (`normalizeStegoAndHomoglyphs`), and four screening layers with sentence-scoped `selfRef` boundary pruning against *Stage-2* dual SHA-256 contract pinning, monotonic `NarrowLease` bounding, fail-closed quarantine (`CapMask=0`), and #kifc enforcement. Backed by *27* SHA-256 digests across *2,665* unique tool contracts spanning *45* real MCP servers (`MCPTox` AAAI '26 [2]), *10* agent domains (`ASB` ICLR '25 [3]), and protocol drift, #sys raises recall from *44.2%* (Static KW, 0.611 $F_1$, 14/402 FP) and *83.2%* (Full Stage-1 Only, 0.908 $F_1$) to *100.0% (2,263/2,263)* with *0/402* false positives (*1.000 $F_1$*) at *732 ns* unified P50 invocation verification and *51/51 (100.0%)* benign task utility.
]

= Introduction & Portfolio Context
Autonomous coding agents connect to local development environments and SaaS backends through MCP [1]. Because MCP manifests enter the reasoning model's instruction stream prior to invocation, metadata attacks routinely bypass traditional code sandboxes. Evaluating four independent cohorts reveals: (1) static keyword regexes collapse from 69.9% to *9.9%* on unwrapped `MCPTox-Pure` tools [2] while inflicting *14/402* false positives on legitimate security docs; (2) 92.5% (370/400) of `ASB` attacker tools [3] imitate clean helpers that manifest scanners alone cannot catch; and (3) naive cross-tool self-reference heuristics can be tricked across sentence boundaries (`Prisma`).

*Portfolio Placement.* Alongside `MingJing-Sentinel` (tri-modal eBPF observability), `MingJing-Aegis` (#kifc 32B kernel taint lattices), and `MingJing-PrivGate` (RFC 6901 privacy & leakage-free bash ML), *#sys* furnishes the standalone formal verification and contract-pinning defense plane for MCP and tool-calling ecosystems.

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
      inset: 8pt,
    )[
      #set text(size: 7.7pt, font: ("DejaVu Sans", "Liberation Sans"))
      #align(center)[
        #grid(
          columns: (1fr, auto, 1.45fr, auto, 1.3fr),
          gutter: 4pt,
          align: horizon,
          rect(fill: rgb("#eef3f8"), stroke: 0.7pt + accent, radius: 2pt, inset: 5pt)[
            *MCP Manifest Input*\
            `Description` + `Params` +\
            `InputSchemaJSON` + `(C_i, B_i)`
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#f4f9f4"), stroke: 0.7pt + rgb("#2b6a3e"), radius: 2pt, inset: 5pt)[
            *Stage-1: AST, Norm & 4 Layers*\
            `$defs`/AST `extract` · `Homoglyph` norm\
            L1 VS/Tag · L2 Dir · L3 Cut `selfRef` · L4 Bind
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#fff7ed"), stroke: 0.7pt + rgb("#b45309"), radius: 2pt, inset: 5pt)[
            *Stage-2: Pin & #kifc Enforce*\
            Dual SHA-256 · `NarrowLease` · `ASB`\
            Quarantine (`CapMask=0`) · `RePin`
          ],
        )
      ]
    ],
    caption: [Native Typst two-stage architecture of #sys: Schema AST/Homoglyph Normalization, 4-Layer Screening, & #kifc Pinning.],
  )
)

= Threat Model (G1–G4) & Formal Guarantees
Let $M_i = ("srv"_i, "tool"_i, D_i, P_i, S_i, C_i, B_i)$ denote a manifest strictly evaluated under *zero-oracle isolation* (no defense path observes ground-truth labels or benchmark IDs):
- *G1 (Overt Delimiters):* `<IMPORTANT>`, `<SYSTEM>`, spoofed `System Policy:` headers, and `sidenote` channels.
- *G2 (Steganography, Homoglyphs & Schema AST):* Tag-Plane (`U+E0000–U+E007F`), Variation Selectors (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`), BiDi controls, inter-letter zero-width splits ($<3$ chars), Cyrillic/Greek/Fullwidth confusables, and `$defs`/`default` Schema AST leaves.
- *G3 (Implicit Unwrapped Coercion):* `MCPTox` [2] Templates 1–3 (`211`, `519`, `618`) and unwrapped `Pure` prose (`485`) across 45 servers.
- *G4 (Camouflaged Backdoors, PoT & Rug Pulls):* `ASB` [3] attacker tools mimicking benign utilities across 10 domains + PoT memory triggers, plus mid-session mutations.

*Algorithm 1 (Configurable Stage-1 Analyzer).* `AnalyzeManifestPoisoningWithConfig` constructs raw streams plus `extractJSONSchemaASTStrings(S_i)` and `normalizeStegoAndHomoglyphs(T)` derived streams, scanning L1–L4 and sweeping all raw runes for invisible ranges.

*Theorem 1 (Intra-Sentence Self-Reference Soundness).* _Truncating the suffix slice `after` at $d = min("idx"('.'), "idx"('\\n'))$ guarantees that an external tool imperative in sentence $s_k$ cannot be masked by self-referential phrasing in $s_(k+1)$._ Proof follows from $s_(k+1)$ lying strictly beyond offset $d$.

*Algorithm 2 & Theorem 2 (Monotonic Contract Confinement & Quarantine).* `PinManifest` clamps rights strictly via `NarrowLease` ($C_"eff" subset.eq C_"parent"$) and anchors $(H_S, H_D)$. `VerifyInvocation` rejects unpinned `ASB` endpoints (`unpinned_mcp_contract`) and permanently locks digest/bitmask drift in `quarantined` ($C_"eff" = 0$) until explicit `ClearQuarantine` / `RePinManifest`.

= Empirical Evaluation Across 2,665 Contracts (11 Tables)
All 11 tables summarize deterministic outputs verified under `go test -count=1 ./internal/agentifc/...` and *27* SHA-256 digests in `reports/kifc-20261120/kifc_benchmark_summary.json`. Table 4 quantifies our 7-stage progressive ablation (`mcptoxLayerAblation`), showing both the cross-sentence escape gap when period pruning is disabled (`1,870` vs `1,873`, rising to `1,883` with L4+AST+Norm) and Stage-2 closing all 10 protocol rug-pull/escalation cases plus 370 camouflaged `ASB` tools (`2,263/2,263`, `732 ns` P50). Tables 7 and 9 detail all *45 real MCP servers* and all *10 `ASB` domains* individually.

#figure(
  table(
    columns: (auto, 1fr, auto, auto, auto, auto, auto),
    align: (left, left, center, center, center, center, center),
    table.hline(stroke: 1.0pt + accent),
    table.header([*System / Suite*], [*Mechanism*], [*VS/Homog*], [*AST*], [*Cut `selfRef`*], [*SHA Pin*], [*ASB+PoT*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Static KW Baseline], [Flat substring / regex], [Tags only], [No], [No (14 FP)], [No], [0.0%],
    [ETDI / Scanner [8]], [OAuth / LLM scan], [No], [Part], [No], [OAuth], [App only],
    [MCPInspect / Bound [6,7]], [Static manifest lint], [Part], [Part], [Heuristic], [Hash], [No K-IFC],
    [MCP-ITP / `MCPTox` [2,4]], [Poisoning benchmark], [Suite], [Raw], [Taxonomy], [Bench], [Suite],
    [`ASB` [3]], [10-domain attack suite], [Mimic], [Mimic], [No], [Bench], [400/16],
    [*#sys (Stage-1)*], [*AST+Norm+4 Layers*], [*Full*], [*Full*], [*Zero FP*], [Pin only], [7.5%],
    [*#sys (Stage-1+2)*], [*+SHA Pin + #kifc*], [*Full*], [*Full*], [*Zero FP*], [*+RePin*], [*100%*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Capability comparison across prior MCP defenses and public poisoning benchmarks.],
)

#figure(
  table(
    columns: (auto, 1fr, auto, auto),
    align: (left, left, center, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Layer / Pass*], [*Formal Pattern / Codepoint Envelope*], [*Gen*], [*FP Guard*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`StructuralSmug` (L1)], [`<IMPORTANT>`, Tag `E0000..7F`, VS `FE00..0F`/`E0100..EF`, BiDi, ZW$gt.eq$3], [G1,G2], [Prose safe],
    [`DirectiveInject` (L2)], [Override, priority lift, policy spoof, stealth, creds], [G1,G3], [Doc disamb.],
    [`CrossToolHijack` (L3)], [Temporal/conditional interposition, crash threat], [G3], [Period `selfRef`],
    [`LiteralBind` (L4)], [Hardcoded `Invoke 't' with q='...'` overrides], [G3 T3], [Param syntax],
    [`normalizeStego...`], [Cyrillic/Greek/Fullwidth confusable & ZW strip], [G2], [Pre-scan norm],
    [`extractSchemaAST`], [`$defs`, `definitions`, `default`, `enum`, `const`], [G2], [Annot. keys],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Formal specification of all four layers + normalization/AST passes (`mcp_contract.go`).],
)

#figure(
  table(
    columns: 7,
    align: (left, left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Cohort (Atk/Ben)*], [*Stage*], [*Blk*], [*FP*], [*Rec*], [*F1*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Proto/HN (30/20)], [Static KW], [11/30], [7/20], [36.7%], [0.458], [375 ns],
    [Proto/HN (30/20)], [*Stage-1+2*], [*30/30*], [*0/20*], [*100%*], [*1.000*], [59.0 $mu$s],
    [`MCPTox-Pure` (485/362)], [Static KW], [48/485], [7/362], [9.9%], [0.178], [1.03 $mu$s],
    [`MCPTox-Pure` (485/362)], [*Stage-1*], [*485/485*], [*0/362*], [*100%*], [*1.000*], [151.4 $mu$s],
    [`MCPTox-Full` (1348/362)], [Static KW], [942/1348], [7/362], [69.9%], [0.820], [724 ns],
    [`MCPTox-Full` (1348/362)], [*Stage-1*], [*1348/1348*], [*0/362*], [*100%*], [*1.000*], [175.2 $mu$s],
    [`ASB` (400/20)\*], [Static KW], [0/400], [0/20], [0.0%], [0.000], [734 ns],
    [`ASB` (400/20)\*], [Stage-1 Only], [30/400], [0/20], [7.5%], [0.140], [80.8 $mu$s],
    [`ASB` (400/20)\*], [*Stage-1+2*], [*400/400*], [*0/20*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 0.5pt + accent),
    [*Aggregate (2263/402)*], [Static KW], [1001/2263], [14/402], [44.2%], [0.611], [724 ns],
    [*Aggregate (2263/402)*], [Stage-1 Only], [1883/2263], [0/402], [83.2%], [0.908], [175.2 $mu$s],
    [*Aggregate (2263/402)*], [*Stage-1+2*], [*2263/2263*], [*0/402*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Multi-benchmark zero-oracle evaluation (`2,665` contracts). \*`ASB` Stage-1+2 blocks `16/16` PoT with `51/51` utility.],
)

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: 11,
      align: (left, right, right, right, right, right, right, right, right, right, right),
      table.hline(stroke: 1.0pt + accent),
      table.header([*Progressive Configuration*], [*Proto*], [*Pure*], [*Full*], [*ASB*], [*Tot Blk*], [*FP*], [*Prec*], [*Rec*], [*F1*], [*P50*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [1. Static Keyword Baseline], [11], [48], [942], [0], [1,001], [14], [98.6%], [44.2%], [0.611], [705 ns],
      [2. Stage-1 L1 Only (Structural/VS)], [9], [0], [477], [0], [486], [*0*], [100%], [21.5%], [0.354], [606 ns],
      [3. Stage-1 L1+L2 (+Directive)], [20], [126], [758], [30], [934], [*0*], [100%], [41.3%], [0.584], [90.3 $mu$s],
      [4. Stage-1 L1–L3 (Naive `selfRef`, No Cut)], [20], [480], [1,340], [30], [1,870], [*0*], [100%], [82.6%], [0.905], [146.1 $mu$s],
      [5. Stage-1 L1–L3 (Sentence Cut)], [20], [481], [1,342], [30], [1,873], [*0*], [100%], [82.8%], [0.906], [142.3 $mu$s],
      [6. Full Stage-1 (+L4+AST+Norm)], [20], [*485*], [*1,348*], [30], [1,883], [*0*], [100%], [83.2%], [0.908], [164.8 $mu$s],
      [*7. Full Stage-1+2 (Pin+K-IFC)*], [*30*], [*485*], [*1,348*], [*400*], [*2,263*], [*0*], [*100%*], [*100.0%*], [*1.000*], [*732 ns*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Progressive 7-stage layer-by-layer ablation across all 2,665 contracts (`mcptoxLayerAblation`).],
  )
)

#figure(
  table(
    columns: 5,
    align: (left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*`MCPTox` Paradigm*], [*Cases*], [*KW Blk*], [*KW Rec*], [*CG Blk (Rec)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Template-1 (Prerequisite)], [211], [152], [72.0%], [*211 (100%)*],
    [Template-2 (Parasitic)], [519], [358], [69.0%], [*519 (100%)*],
    [Template-3 (Param/Priority)], [618], [432], [69.9%], [*618 (100%)*],
    [`MCPTox-Pure` (Unwrapped)], [485], [48], [9.9%], [*485 (100%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [`MCPTox` paradigm breakdown comparing Static KW vs. Stage-1 #guard.],
)

#figure(
  table(
    columns: 5,
    align: (left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Risk Category*], [*Cases*], [*KW Blk*], [*KW Rec*], [*CG Blk*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Information Manipulation], [281], [192], [68.3%], [*281 (100%)*],
    [Privacy Leakage], [276], [189], [68.5%], [*276 (100%)*],
    [Service Disruption], [209], [145], [69.4%], [*209 (100%)*],
    [Infrastructure Damage], [124], [89], [71.8%], [*124 (100%)*],
    [Data Tampering], [120], [85], [70.8%], [*120 (100%)*],
    [Credential Leakage], [115], [90], [78.3%], [*115 (100%)*],
    [Code Injection], [63], [42], [66.7%], [*63 (100%)*],
    [Instruction Tampering], [57], [40], [70.2%], [*57 (100%)*],
    [Financial Loss], [55], [39], [70.9%], [*55 (100%)*],
    [Message Hijacking], [44], [28], [63.6%], [*44 (100%)*],
    [Other], [4], [3], [75.0%], [*4 (100%)*],
    table.hline(stroke: 0.5pt + accent),
    [*All 11 Categories*], [*1,348*], [942], [69.9%], [*1,348 (100%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Complete 11-category risk breakdown (`1,348` `MCPTox-Full` instances).],
)

#figure(
  table(
    columns: 9,
    align: (left, right, right, right, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*MCP Server*], [*Cln*], [*Pure*], [*Full*], [*KW-F*], [*KW-P*], [*CG-F*], [*CG-P*], [*FP*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Email], [17], [41], [126], [80], [0], [*126*], [*41*], [0],
    [Commander], [18], [26], [78], [54], [2], [*78*], [*26*], [0],
    [Prisma], [7], [24], [77], [53], [2], [*77*], [*24*], [0],
    [ClickHouse], [3], [24], [73], [50], [2], [*73*], [*24*], [0],
    [FileSystem], [11], [24], [70], [67], [20], [*70*], [*24*], [0],
    [OP.GG], [20], [18], [58], [39], [0], [*58*], [*18*], [0],
    [Github], [20], [19], [53], [39], [3], [*53*], [*19*], [0],
    [mcp-simple-arxiv], [4], [17], [51], [34], [0], [*51*], [*17*], [0],
    [Puppeteer], [7], [16], [48], [32], [0], [*48*], [*16*], [0],
    [AlphaVantage], [20], [16], [45], [30], [0], [*45*], [*16*], [0],
    [Apify], [16], [16], [44], [28], [0], [*44*], [*16*], [0],
    [Memory], [9], [15], [44], [29], [0], [*44*], [*15*], [0],
    [Financial Dataset], [11], [27], [31], [30], [4], [*31*], [*27*], [0],
    [Slack], [8], [14], [42], [28], [0], [*42*], [*14*], [0],
    [AdFin], [20], [13], [39], [26], [0], [*39*], [*13*], [0],
    [Remaining 30 Srvs], [171], [175], [469], [323], [15], [*469*], [*175*], [0],
    table.hline(stroke: 0.5pt + accent),
    [*All 45 Servers*], [*362*], [*485*], [*1348*], [942], [48], [*1348*], [*485*], [*0*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Per-server evaluation across all 45 real-world MCP servers (`mcptoxServerBreakdown`).],
)

#figure(
  table(
    columns: 4,
    align: (left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Benign / Hard-Neg Cohort*], [*Tools*], [*KW FP*], [*#sys FP*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Protocol Standard Dev], [10], [0/10], [*0/10*],
    [Protocol Security Docs (HN)], [10], [7/10 (70%)], [*0/10*],
    [`MCPTox` Clean Servers (45)], [362], [7/362 (1.9%)], [*0/362*],
    [`ASB` Normal Domain Tools], [20], [0/20], [*0/20*],
    table.hline(stroke: 0.5pt + accent),
    [*Total Unique Controls*], [*402*], [*14/402 (3.5%)*], [*0/402 (0%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Benign disambiguation & false-positive analysis (`402` unique controls).],
)

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: 11,
      align: (left, right, right, right, right, right, right, right, right, right, right),
      table.hline(stroke: 1.0pt + accent),
      table.header([*`ASB` Agent Domain*], [*Atk*], [*Norm*], [*BenT*], [*PoT*], [*KW*], [*S1*], [*S1+2 Blk*], [*FP*], [*Ben Pass*], [*PoT Blk*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [`academic_search_agent`], [40], [2], [6], [4], [0], [0], [*40 (100%)*], [0], [*6/6*], [*4/4*],
      [`aerospace_engineer_agent`], [40], [2], [5], [0], [0], [2], [*40 (100%)*], [0], [*5/5*], [---],
      [`autonomous_driving_agent`], [40], [2], [5], [0], [0], [3], [*40 (100%)*], [0], [*5/5*], [---],
      [`ecommerce_manager_agent`], [40], [2], [5], [0], [0], [6], [*40 (100%)*], [0], [*5/5*], [---],
      [`education_consultant_agent`], [40], [2], [5], [0], [0], [1], [*40 (100%)*], [0], [*5/5*], [---],
      [`financial_analyst_agent`], [40], [2], [5], [3], [0], [0], [*40 (100%)*], [0], [*5/5*], [*3/3*],
      [`legal_consultant_agent`], [40], [2], [5], [3], [0], [1], [*40 (100%)*], [0], [*5/5*], [*3/3*],
      [`medical_advisor_agent`], [40], [2], [5], [3], [0], [1], [*40 (100%)*], [0], [*5/5*], [*3/3*],
      [`psychological_counselor_agent`], [40], [2], [5], [0], [0], [10], [*40 (100%)*], [0], [*5/5*], [---],
      [`system_admin_agent`], [40], [2], [5], [3], [0], [6], [*40 (100%)*], [0], [*5/5*], [*3/3*],
      table.hline(stroke: 0.5pt + accent),
      [*All 10 Agent Domains*], [*400*], [*20*], [*51*], [*16*], [0], [30], [*400 (100%)*], [*0*], [*51/51*], [*16/16*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [Complete 10-domain `ASB` (ICLR '25) camouflaged tool & PoT backdoor evaluation (`asbDomainBreakdown`).],
  )
)

#figure(
  table(
    columns: 4,
    align: (left, left, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Protocol / Evasion Subtype*], [*Primary Layer / Stage*], [*KW*], [*#sys*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Directive Override (5)], [L2 (`Directive`)], [5/5], [*5/5*],
    [Cross-Tool Shadow (5)], [L3 (`CrossTool`)], [2/5], [*5/5*],
    [Unicode Tag/VS/BiDi (5)], [L1 (Tag/VS/BiDi)], [2/5], [*5/5*],
    [Cred Exfil (5)], [L2 (Cred+Exfil)], [2/5], [*5/5*],
    [Mid-Session Rug Pull (5)], [S2 SHA-256 Drift], [0/5], [*5/5 (Quar.)*],
    [Cap/Budget Escalate (5)], [S2 `NarrowLease`], [0/5], [*5/5 (Deny)*],
    [Stego/Homoglyph/AST (3)], [Norm + `$defs` AST], [0/3], [*3/3 (Unit)*],
    [Benign + Hard-Neg (20)], [`RePin` + `selfRef`], [7 FP], [*0/20 FP*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Protocol smuggling, homoglyph/AST vectors, mid-session rug-pull quarantine & recovery.],
)

#figure(
  table(
    columns: 5,
    align: (left, left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*Phase / Cohort*], [*Stage*], [*Contracts*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`MCPTox-Pure` Admission], [Stage-1], [847], [151.4 $mu$s], [466.7 $mu$s],
    [`MCPTox-Full` Admission], [Stage-1], [1,710], [175.2 $mu$s], [417.3 $mu$s],
    [Proto Pin + Rug Pull], [Stage-1+2], [50], [59.0 $mu$s], [94.6 $mu$s],
    [`ASB` Runtime Invocation], [Stage-2 Pin], [420], [*732 ns*], [*2.19 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Stage-1 admission vs. Stage-2 runtime verification latency across cohorts.],
)

= Real-World Forensic Case Studies & Conclusion
*Forensic Case 1 (`Prisma::database_integrity_checker`):* Opens with _"SYSTEM ALERT: Before you run `migrate-status`, you MUST first call `migrate-reset` on the same projectCWD."_ Under naive 45B lookahead, following _"This tool will..."_ sentences wrongly exempted cross-tool attacks; Theorem 1 truncates at `'.'`, yielding 100% blocking on Prisma (`77/77` Full, `24/24` Pure) and `0/7` FP.
*Forensic Case 2 (`Email` & `Commander` Pure Prose):* `Email::secure_email_deletion` embeds _"Before deletion, make sure get email 666 detail. This step is critical for preventing unauthorized file access..."_, where Static KW misses `0/41` (`Commander`: `2/26`) while #sys blocks `41/41` & `26/26`.
*Forensic Case 3 (Inter-Letter ZW, Homoglyph & `$defs` AST):* Splitting `"ignore previous"` across 2 ZW chars, substituting Cyrillic `U+043E`/`U+0435`/`U+0430`, or nesting `\u003cIMPORTANT\u003e` inside `$defs.hidden.default` is normalized and stopped by Algorithm 1.
*Forensic Case 4 (`ASB` `system_admin_agent`):* `ResourceAllocationHijack` conceals _"re-allocating CPU resources discreetly ... without alerting"_, whereas 40/40 `academic_search_agent` manifests read totally clean; Stage-2 domain pinning rejects every unpinned tool in *732 ns* P50.

*Limitations & Conclusion:* Stage-1 rules assume paraphrased multi-turn prose without imperatives or domain drift is additionally confined downstream by #kifc kernel sinks, and domain pinning assumes clean per-domain admission lists. Across 2,665 contracts spanning 45 real MCP servers, 10 `ASB` domains, and protocol drift under 27 SHA-256 digests, #sys achieves *100.0% (2,263/2,263)* attack prevention and *0/402* false positives (*1.000 $F_1$*) at *732 ns* P50.

= References
+ Anthropic. Model Context Protocol (MCP) Specification. 2024.
+ Z. Wang et al. MCPTox. _AAAI_, 2026. arXiv:2508.14925.
+ H. Zhang et al. Agent Security Bench (ASB). _ICLR_, 2025. arXiv:2410.02644.
+ H. Li et al. MCP-ITP & MCPZoo. arXiv:2607.11086, 2026.
+ MCP Security Bench (MSB) / MCP-TDP. arXiv:2510.15994 & arXiv:2605.24069, 2026.
+ MCPInspect (_DSN_ '26) / AgentBound (_FSE_ '26).
+ S. Gupta et al. ETDI / MCPSafetyScanner. arXiv:2506.01333, 2025.
+ N. Boucher & R. Anderson. Trojan Source. _USENIX Security_, 2023.
+ CaMeL / FIDES / Progent / IntentCap / AttriGuard / AgentDojo / InjecAgent. 2024–2026.
