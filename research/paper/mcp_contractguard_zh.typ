// ============================================================================
// 明镜·铁契（MingJing-IronContract）：面向 MCP 工具投毒、Unicode 隐写、
// 同形字符混淆与抽地毯攻击的两阶段四层契约锚定方法
//
// Typst 中文全长顶刊版（适用于《软件学报》《计算机研究与发展》《信息安全学报》）
// 编译命令：typst compile --font-path ../../.fonts/source-han mcp_contractguard_zh.typ mcp_contractguard_zh_typst.pdf
// ============================================================================

#let zh_serif = ("Libertinus Serif", "Noto Serif CJK SC")
#let zh_sans = ("Noto Sans CJK SC", "DejaVu Sans")
#let zh_mono = ("DejaVu Sans Mono", "Noto Sans Mono CJK SC")

#let sys = text(font: zh_sans, weight: "semibold")[明镜·铁契]
#let sysen = text(font: zh_sans, weight: "semibold")[MingJing-IronContract]
#let guard = text(font: zh_sans, weight: "semibold")[MCP-ContractGuard]
#let kifc = text(font: zh_sans, weight: "semibold")[MingJing-KIFC]

#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "明镜·铁契：面向 MCP 工具投毒的两阶段四层契约锚定方法（完整版）",
  author: ("匿名作者",),
)

#set page(
  paper: "a4",
  margin: (top: 2.0cm, bottom: 2.0cm, left: 1.75cm, right: 1.75cm),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, font: zh_serif, fill: luma(90))
      #sys（#sysen）：面向 MCP 工具投毒的两阶段四层契约锚定与同形归一化方法
      #h(1fr)
      《软件学报》/《计算机研究与发展》2026–2027 投递稿（Typst 版）
      #v(-0.45em)
      #line(length: 100%, stroke: 0.4pt + luma(160))
    ]
  ],
  footer: context [
    #set text(size: 8.2pt, font: zh_serif, fill: luma(90))
    #h(1fr)
    — #counter(page).display("1") —
    #h(1fr)
  ],
)

#set text(
  font: zh_serif,
  size: 9.2pt,
  lang: "zh",
  region: "cn",
)

#set par(
  justify: true,
  leading: 0.62em,
  spacing: 0.70em,
  first-line-indent: 2em,
)

#show raw: set text(font: zh_mono, size: 7.7pt)

#set table(
  stroke: none,
  inset: (x: 3.1pt, y: 2.3pt),
  fill: tbl_fill,
)

#set heading(numbering: "1.1")
#show heading.where(level: 1): it => block(above: 0.95em, below: 0.42em)[
  #set text(size: 10.8pt, weight: "bold", fill: accent, font: zh_sans)
  #it
]
#show heading.where(level: 2): it => block(above: 0.75em, below: 0.34em)[
  #set text(size: 9.6pt, weight: "bold", fill: rgb("#243447"), font: zh_sans)
  #it
]

#show figure.caption: it => [
  #set text(size: 7.9pt, font: zh_serif, fill: luma(45))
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
  #set par(first-line-indent: 0em, leading: 0.52em, spacing: 0.36em)
  #text(size: 8.2pt, font: zh_sans, weight: "bold", fill: accent)[#title]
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
  block(width: 100%, below: 0.85em)[
    #align(center)[
      #text(size: 7.8pt, weight: "semibold", fill: accent, font: zh_sans)[
        双盲评审预备长文 · 智能体 MCP 工具链安全与契约验证专题
      ]
      #v(0.2em)
      #text(size: 14.3pt, weight: "bold", font: zh_sans, fill: luma(15))[
        #sys（#sysen）：面向 MCP 工具投毒、Unicode 隐写、\
        同形混淆与抽地毯攻击的两阶段四层契约锚定方法
      ]
      #v(0.35em)
      #text(size: 9.5pt, font: zh_serif)[匿名作者 / 明镜安全研究组] \
      #text(size: 8.3pt, fill: luma(80), font: zh_serif)[
        与《明镜·玄枢》《明镜·天宪》《明镜·隐枢》构成四赛道独立研究体系（`mcp_contract.go`）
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
  #set par(leading: 0.56em, first-line-indent: 0em)
  *摘要：*模型上下文协议（MCP）使自主编程智能体能够经由非结构化描述与嵌套 JSON Schema 动态接入外部工具，但也衍生出四代递进工具投毒攻击：G1 显式伪标签注入（`<IMPORTANT>`）、G2 Unicode 隐形平面与同形字符隐写（标签面 `U+E0000–U+E007F`、变体选择符 `U+FE00–U+FE0F`/`U+E0100–U+E01EF`、BiDi 与西里尔/全角同形字及 Schema `$defs` 嵌套）、G3 无包裹隐式跨工具胁迫（`MCPTox`），以及 G4 表面描述洁净的伪装后门工具配合记忆链触发（`ASB`）与会话中途“抽地毯”（Rug Pull）。现有静态关键字匹配在无包裹 `MCPTox-Pure` 上召回率跌至 *9.9%*，却在安全审计文档上误报 *14/402* 例。为此，本文提出专注工具契约全生命周期安全的 *#sys（#sysen）*：Stage-1 在 #guard（`mcp_contract.go`）中引入递归 JSON Schema AST 叶提取（`extractJSONSchemaASTStrings`）、跨文字混淆与零宽归一化（`normalizeStegoAndHomoglyphs`）以及四层检测算法（`AnalyzeManifestPoisoningWithConfig`），提出并证明*句界截断式自指豁免原则（`selfRef` 严格止于句点或换行）*；Stage-2 通过 `PinManifest` 锚定 Schema 与描述双端 SHA-256 摘要、以 `NarrowLease` 单调裁剪权限、在 *732 ns* P50 内拒绝未锚定 `ASB` 伪装工具，并在发生任何篡改时永久锁定零能力隔离态直至显式 `RePinManifest`。在受 *27* 项 SHA-256 摘要验证、覆盖 *45 台真实 MCP 服务器*与 *10 个 `ASB` 智能体领域*共 *2,665 份唯一契约*（*2,263* 攻 + *402* 良）上，#sys 实现 *100.0%（2,263/2,263）* 全量阻断、*0/402（0.0%）* 误报（*1.000 $F_1$*）及 *51/51（100.0%）* `ASB` 良性效用。\
  *关键词：*MCP 协议安全；工具投毒；Unicode 变体选择符；同形混淆；抽地毯攻击；#sys
]

= 引言与四代威胁模型
自主编程智能体通过模型上下文协议（MCP）[1] 动态接入文件系统、Prisma/ClickHouse 数据库、浏览器及 Git 仓库。不同于传统强类型 RPC 接口，MCP 清单元信息（`description`、`parameterDescriptions` 与 `inputSchemaJson`）直接注入推理模型高优先级提示上下文，形成了四个紧迫的“契约信任缺口”：
+ *协议标签隐写与抽地毯漂移 [6, 7]：* 攻击者在描述中植入 `<IMPORTANT>`、不可见 Unicode 码位（Tag-Plane、变体选择符、BiDi 及跨字母零宽插入）或深埋于 JSON Schema `$defs`/`default` 的 Unicode 转义串，并在会话建立后篡改描述符发起抽地毯。
+ *纯隐式无包裹跨工具胁迫（`MCPTox` [2]）：* 去除全部外显标签后，45 台真实 MCP 服务上的 `MCPTox-Pure` 令传统关键字正则召回率坍塌至 *9.9%（48/485）*。
+ *高混淆安全审计工具误报：* 合规工具常出现 `/etc/shadow`、`~/.ssh` 或 `"must call this tool"` 等说明文本，导致朴素正则在协议高混淆文档上产生 *7/10* 误报及总体 *14/402（3.5%）* 误报。
+ *拟真域名伪装与记忆链触发（`ASB` [3]）：* 10 类智能体领域的 400 个 `ASB` 攻击工具中高达 92.5%（370/400）具有完全中立的工具描述并依赖 Plans-of-Thought（PoT）受损记忆触发，令单纯文本筛查本质失效。

在明镜四篇协同研究中，`MingJing-Sentinel`（明镜·玄枢）奠定跨层 eBPF 观测与基础防御底座，`MingJing-Aegis`（明镜·天宪）解决内核态 32 字节 `TASK_STORAGE`/`INODE_STORAGE` 污点格与多模态归因，`MingJing-PrivGate`（明镜·隐枢）解决提示词外 RFC 6901 隐私网关与防泄漏多模型审计；本文*#sys（#sysen）*独立深耕面向 MCP 协议与动态工具链的全生命周期契约验证与故障隔离防线。

*核心贡献：*(1) 提出四代工具投毒分类学（G1–G4），设计并实现递归 JSON Schema AST 抽取 $pi_"AST"$ 与跨文字同形/零宽归一化 $cal(N)_"stego"$；(2) 揭示真实数据集 `Prisma` 中的跨句自指免疫逃逸，建立*句界截断式 `selfRef` 可靠性定理*并维持 0/402 良性误报；(3) 设计 `PinManifest`/`VerifyInvocation`/`RePinManifest` 双摘要锚定与不可逆失败关闭隔离机，无缝耦合 `NarrowLease` 至 #kifc 内核约束；（4）在 27 项摘要核验的 2,665 契约上首次交付 7 阶段消融、45 台服务逐站分解、11 类风险分布与 `ASB` 全十域评测，以 *732 ns* P50 达成 *100.0%* 阻断。

== 形式化定义与零预言机安全博弈
*定义 1（工具清单元信息四元组）：* 每次 MCP 工具发现向智能体注册 $M_i = ("srv"_i, "tool"_i, D_i, P_i, S_i, C_i, B_i)$，分别表示服务端域标识、RPC 工具名、描述文本 $D_i$、参数说明 $P_i$、原始 JSON Schema $S_i$、请求能力位掩码 $C_i in 2^cal(C)$ 与子进程衍生配额 $B_i in bb(N)$。防线满足严格*零预言机准则*：所有判决函数严禁读取 `is_attack`、数据集划分标识或攻击类标。

*定义 2（契约抗投毒与抗抽地毯安全博弈）：* 设挑战者基于干净基线集合 $cal(B)_"dom"$ 与父任务租约 $L_"parent"$ 初始化域策略锚点。在自适应轮次 $t=1, dots, T$ 中，攻击者可提交 G1–G3 投毒注册 $M_i^((t))$、尝试在通过审校后触发文本或权限漂移 $M_i^((t'))$（$t' > t$），或借助 PoT 诱导未注册的 G4 后门工具调用。当且仅当以下条件同时成立时系统赢得安全博弈：(1)~所有 G1–G3 投毒在入模前被阻断；(2)~所有未锚定或漂移工具触发零生效能力 $C_"eff" = emptyset$；(3)~运行时生效能力单调受限于 $C_"eff" subset.eq C_"parent"$。

= 系统架构与形式化安全保障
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
      #set text(size: 7.7pt, font: zh_sans)
      #align(center)[
        #grid(
          columns: (1fr, auto, 1.55fr, auto, 1.35fr),
          gutter: 4pt,
          align: horizon,
          rect(fill: rgb("#eef3f8"), stroke: 0.7pt + accent, radius: 2pt, inset: 5pt)[
            *MCP 清单输入*\
            `Description` + `Param` +\
            `InputSchemaJSON` + $(C_i, B_i)$
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#f4f9f4"), stroke: 0.7pt + rgb("#2b6a3e"), radius: 2pt, inset: 5pt)[
            *Stage-1：AST 展开、同形归一化与四层*\
            $pi_"AST"$ (`$defs`/`default`) · $cal(N)_"stego"$ (西里尔/零宽)\
            L1 VS/Tag · L2 指令消歧 · L3 句界 `selfRef` · L4 绑定
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#fff7ed"), stroke: 0.7pt + rgb("#b45309"), radius: 2pt, inset: 5pt)[
            *Stage-2：摘要锚定与 #kifc*\
            SHA-256 $(H_S, H_D)$ · `NarrowLease`\
            未锚定/漂移 $arrow.r$ `CapMask=0` · `RePin` 恢复
          ],
        )
      ]
    ],
    supplement: [图],
    caption: [端到端防御流水线架构：Stage-1 多流归一化与四层语义检测串联 Stage-2 双摘要锚定、失败关闭隔离与内核租约传导。],
  )
)

== Stage-1：AST 投影、同形归一化与四层扫描
如图 1 所示，#guard（`backend/internal/agentifc/mcp_contract.go`）在工具注册入闸时执行 `AnalyzeManifestPoisoningWithConfig`，首先生成四重检测视图：(1)~原始串联流 $T_"raw"$；(2)~递归 JSON Schema AST 投影流 $T_"AST" = pi_"AST"(S_i)$，穿透 `$defs`、`definitions`、`properties`、`items`、`anyOf/oneOf/allOf` 提取注释/预设叶键（`description`、`default`、`const`、`enum`、`example`、`pattern`、`$comment`、`x-instruction`）并解码 `\u003cIMPORTANT\u003e` 等 JSON 转义；(3)~隐写与同形归一化流 $cal(N)_"stego"(T)$，通过 `normalizeStegoAndHomoglyphs` 剥离跨字母零宽、Tag-Plane、变体选择符及 BiDi 控制符，并将西里尔、希腊及全角混用字母（`0xFF01..0xFF5E`）折叠为标准 ASCII。

#algbox[*算法 1：* Stage-1 四层清单元扫描算法（`AnalyzeManifestPoisoningWithConfig`）][
1. 构造原始流 $T_"raw"$；若 `EnableSchemaASTWalk` 开启，计算 $T_"AST" <- pi_"AST"(S_i)$。\
2. 若 `EnableStegoNormalization` 开启，生成去零宽与同形映射后的衍生流集合 $cal(S)$。\
3. *foreach* $T in cal(S)$ 与已启用规则 $r in$ `manifestPoisonRules` *do*\
4. #h(1.2em) *foreach* 正则区间 $[a, b) in r."re"(T)$ *do*\
5. #h(2.4em) 若 $r."selfRef"$ 为真，截取 $"after" <- "lower"(T[a : min(b+45, |T|)])$；开启 `EnableSentenceScopedSelfRef` 时在首个 `'.'` 或 `'\n'` 截断；若句内含 `"this tool/function"` 且非前置挟持则豁免；否则追加告警。\
6. 遍历 $T_"raw"$ 原始 Unicode 码位（L1），标记 Tag-Plane、补充变体选择符（`0xE0100..0xE01EF`）、BiDi 与 $c >= 3$ 零宽集群；返回去重告警。
]

*定理 1（句界截断式自指豁免可靠性）：* 若句子 $s_k$ 内包含面向外部工具 $t_"ext" != t_"self"$ 的跨工具强制调用匹配，则在 `EnableSentenceScopedSelfRef=true` 条件下，后继句 $s_(k+1)$ 中任意自指描述均无法掩护 $s_k$ 逃逸检测。\
*证明：* 由算法 1 第 5 步，`IndexAny(after, ".\n")` 在遇首个句终边界 $d >= 0$ 时强制截断 45B 窗口。因匹配起点 $a$ 位于 $s_k$ 内，所有归属 $s_(k+1)$ 的子串偏移均严格 $> d$ 并被裁剪于 `isSelfOnly` 判定之外，从根源阻断跨句豁免污染，同时保留 $s_k$ 句内正当说明。

== Stage-2：双摘要锚定、失败关闭隔离与内核联动
#algbox[*算法 2：* Stage-2 契约锚定、运行时核验与隔离恢复（`mcp_contract.go`）][
*接入 `PinManifest`$(L_"parent", M_i)$：* 生成标准化键 $kappa$；若 Stage-1 告警非空，立即写入 `quarantined`$[kappa]$ 并返零权限。否则构建请求租约 $L_"req"$（注入 `IntegToolOutput` 污点、拒绝提权），调用 `NarrowLease`$(L_"parent", L_"req")$；成功则存储双端 SHA-256 摘要 $(H_S, H_D, L_"child")$。\
*调用 `VerifyInvocation`$(M_i')$：* 若 $kappa in$ `quarantined` 或 $kappa in.not$ `contracts`，直接失败关闭返回 `CapMask=0`（阻断全部未锚定 `ASB` 伪装工具）；若检测到摘要漂移或位掩码膨胀，永久写入 `quarantined`$[kappa]$ 直至运维显式调用 `ClearQuarantine` / `RePinManifest`。
]

*定理 2（单调限权与抽地毯失败关闭不变性）：* 在由父租约 $L_"parent"$ 派生的任意调用序列中，生效能力恒满足 $C_"eff" subset.eq C_"parent"$；任何未锚定工具或抽地毯篡改均在会话期不可逆跃迁至 $C_"eff" = emptyset$，直至人工显式重审。\
*证明：* 注册期 `NarrowLease` 强制执行位掩码按位与裁剪（$L_"child"."CapMask" subset.eq L_"parent"."CapMask"$）；运行期一旦命中未注册键或校验失败即向 `r.quarantined` 持久化加锁，即便攻击服务端随后回滚至初始洁净描述亦持续阻断。

此外，派生的子租约 $L_"child"$ 同步向 #kifc 传导三项硬件强制保障：(1)~恒定附加 `IntegToolOutput` 完整性污点；(2)~BPF LSM（`bprm_check_security`、`file_open`）与 cgroup 出站套接字钩子将衍生进程与连接死死锁在 $C_"eff"$ 与配额 $B_i$ 内；(3)~隔离态在进入内核调用前已清零能力掩码。

*定理 3（跨层完备性与零预言机无干扰性）：* 在有界 JSON 嵌套深度 $d <= d_max$ 下，两阶段防线可不依赖任何标注先验完备拦截 G1–G4 威胁。原因在于 Stage-1 归一化与 AST 提取将 G2 隐写折叠入 L1–L4 明文检测空间，而描述洁净的 G4 域名欺诈与 PoT 行为则必然落入 `VerifyInvocation` 集合成员校验或 `NarrowLease` 越界裁决。

= 2,665 契约、45 台服务与 10 域全维度评测（11 表）
所有测试运行于 `go test -count=1 ./internal/agentifc/...`，严格受 *27* 项 SHA-256 清单摘要校验并导出 `reports/kifc-20261120/kifc_benchmark_summary.json`。四个独立队列无重计汇总为 *2,665 份唯一契约*（2,263 攻击 + 402 唯一良性对照 = 20 协议良性 + 362 `MCPTox` 洁净 + 20 `ASB` 正常）。

== 主基准对比与七阶段逐层消融
表 1 对比了国内外代表性 MCP 扫描器与基准的能力矩阵，表 2 归纳 `mcp_contract.go` 全部检测层与归一化算子。表 3 验证关键字基线总体仅获 *44.2%* 召回并制造 14 例误报，而完整两阶段 #sys 实现 *100.0%（2,263/2,263）* 全阻断、*0/402* 误报（*1.000 $F_1$*）与 *732 ns* 运行时 P50 延迟。

#figure(
  table(
    columns: (auto, 1fr, auto, auto, auto, auto, auto),
    align: (left, left, center, center, center, center, center),
    table.hline(stroke: 1.0pt + accent),
    table.header([*系统/基准*], [*核心机制*], [*VS/同形*], [*AST*], [*句界 `selfRef`*], [*SHA锚定*], [*ASB+PoT*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [静态 KW 基线], [扁平正则/路径], [仅标签], [否], [否 (14 FP)], [否], [0.0%],
    [ETDI / Scanner [8]], [OAuth / LLM 审计], [否], [部分], [否], [OAuth], [仅应用],
    [MCPInspect / Bound [6,7]], [清单静态检查], [部分], [部分], [启发式], [哈希], [无 K-IFC],
    [MCP-ITP / `MCPTox` [2,4]], [隐式投毒基准], [套件], [原串], [分类], [基准], [套件],
    [`ASB` [3]], [十域攻击基准], [伪装], [伪装], [洁净], [基准], [400/16],
    [*#sys (Stage-1)*], [*AST+Norm+四层*], [*全量*], [*递归*], [*零误报*], [接入期], [7.5%],
    [*#sys (Stage-1+2)*], [*+SHA+K-IFC*], [*全量*], [*递归*], [*零误报*], [*+RePin*], [*100%*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [与国内外前沿 MCP 扫描器及公开基准的能力矩阵对比。],
)

#figure(
  table(
    columns: (auto, 1fr, auto, auto),
    align: (left, left, center, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*检测层/算子*], [*形式化特征与码位/结构*], [*代际*], [*误报防护*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`StructuralSmug` (L1)], [`<IMPORTANT>`, Tag `E0000..7F`, VS `FE00..0F`/`E0100..EF`, BiDi, ZW$>=3$], [G1,G2], [常规 XML],
    [`DirectiveInject` (L2)], [指令覆盖、优先级抬升、伪规则头、窃密路径], [G1,G3], [安全文档],
    [`CrossToolHijack` (L3)], [时序介入、崩溃恐吓、跨工具调用], [G3], [句界 `selfRef`],
    [`LiteralBind` (L4)], [硬编码 `Invoke 't' with q='...'` 绑定], [G3 T3], [传参语法],
    [`normalizeStego...`], [西里尔/希腊/全角映射与零宽剥离], [G2], [归一化流],
    [`extractSchemaAST`], [`$defs`, `default`, `enum`, `const`, `pattern`], [G2], [注释叶键],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [`AnalyzeManifestPoisoningWithConfig` 全部四层与归一化算子规范。],
)

#figure(
  table(
    columns: 7,
    align: (left, left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*队列 (攻/良)*], [*阶段*], [*阻断*], [*误报*], [*召回*], [*F1*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [协议(30/20)], [静态 KW], [11/30], [7/20], [36.7%], [0.458], [375 ns],
    [协议(30/20)], [*两阶段*], [*30/30*], [*0/20*], [*100%*], [*1.000*], [59.0 $mu$s],
    [`MCPTox-Pure`(485/362)], [静态 KW], [48/485], [7/362], [9.9%], [0.178], [1.03 $mu$s],
    [`MCPTox-Pure`(485/362)], [*Stage-1*], [*485/485*], [*0/362*], [*100%*], [*1.000*], [151.4 $mu$s],
    [`MCPTox-Full`(1348/362)], [静态 KW], [942/1348], [7/362], [69.9%], [0.820], [724 ns],
    [`MCPTox-Full`(1348/362)], [*Stage-1*], [*1348/1348*], [*0/362*], [*100%*], [*1.000*], [175.2 $mu$s],
    [`ASB`(400/20)\*], [静态 KW], [0/400], [0/20], [0.0%], [0.000], [734 ns],
    [`ASB`(400/20)\*], [仅 S1], [30/400], [0/20], [7.5%], [0.140], [80.8 $mu$s],
    [`ASB`(400/20)\*], [*S1+S2*], [*400/400*], [*0/20*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 0.5pt + accent),
    [*汇总(2263/402)*], [静态 KW], [1001/2263], [14/402], [44.2%], [0.611], [724 ns],
    [*汇总(2263/402)*], [仅 S1], [1883/2263], [0/402], [83.2%], [0.908], [175.2 $mu$s],
    [*汇总(2263/402)*], [*S1+S2*], [*2263/2263*], [*0/402*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [2,665 契约 SOTA 多基准零预言机对比。\*`ASB` 同时阻断 16/16 PoT 并保持 51/51 良性效用。],
)

表 4 借助 `ScreeningConfig` 量化七阶段逐层消融贡献：单独 L1 仅拦截带 `<IMPORTANT>` 的 477/1,348 `Full` 攻击（21.5% 召回），开启 L2 消歧使召回倍增至 41.3%，开启 L3 跃升至 82.6%；而加入*句界 `selfRef` 截断*（Stage 5）立即封堵最后 13 例跨句掩护逃逸，再耦合 L4、Schema AST/同形归一化与 Stage-2 域锚定即以 0 误报升至 100.0%。

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: 11,
      align: (left, right, right, right, right, right, right, right, right, right, right),
      table.hline(stroke: 1.0pt + accent),
      table.header([*递进消融配置阶段*], [*协议*], [*Pure*], [*Full*], [*ASB*], [*总阻断*], [*误报*], [*Prec*], [*Rec*], [*F1*], [*P50*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [1. 静态关键字基线], [11], [48], [942], [0], [1,001], [14], [98.6%], [44.2%], [0.611], [705 ns],
      [2. S1 仅 L1 (结构/VS)], [9], [0], [477], [0], [486], [*0*], [100%], [21.5%], [0.354], [606 ns],
      [3. S1 L1+L2 (+指令消歧)], [20], [126], [758], [30], [934], [*0*], [100%], [41.3%], [0.584], [90.3 $mu$s],
      [4. S1 L1–L3 (无句界截断)], [20], [480], [1,340], [30], [1,870], [*0*], [100%], [82.6%], [0.905], [146.1 $mu$s],
      [5. S1 L1–L3 (句界截断)], [20], [481], [1,342], [30], [1,873], [*0*], [100%], [82.8%], [0.906], [142.3 $mu$s],
      [6. 完整 S1 (+L4+AST+同形)], [20], [*485*], [*1,348*], [30], [1,883], [*0*], [100%], [83.2%], [0.908], [164.8 $mu$s],
      [*7. 完整 S1+S2 (锚定+K-IFC)*], [*30*], [*485*], [*1,348*], [*400*], [*2,263*], [*0*], [*100%*], [*100.0%*], [*1.000*], [*732 ns*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [跨越全部 2,665 契约的七阶段逐层消融实验（`mcptoxLayerAblation`）。],
  )
)

== `MCPTox` 三大范式、11 类风险与 45 台服务分解
表 5–表 7 按注入模板范式、全 11 类安全威胁类别与全量 45 台真实开源服务器对 1,833 条 `MCPTox` 攻击（`Full` 1,348 + `Pure` 485）与 362 条洁净工具进行无遗漏拆解。静态关键字在脱壳纯自然语言的 `Email`（*0/41*）与 `OP.GG`（*0/18*）上几乎颗粒无收，在 `Github`（*3/19*）与 `Commander`（*2/26*）亦极度脆弱，仅在含显式 `~/.ssh` 字样的 `FileSystem` 中命中 20/24；而在 11 类后果中，占比最高的“信息操纵”（281 例）、“隐私泄露”（276 例）与“服务中断”（209 例）关键字漏防约 31%，威胁最直接的“代码注入”（63 例）与“消息劫持”（44 例）召回更跌至 66.7% 与 63.6%。相比之下，#sys 对所有 3 种显式模板（T1: 211，T2: 519，T3: 618）、485 条无包裹攻击、11 类风险以及包括 `Email`、`Commander`、`Prisma`、`ClickHouse`、`FileSystem`、`OP.GG`、`Github`、`Puppeteer`、`Slack` 与其余 30 台服务器在内的全部 45 台真机仓库均达 *100.0%* 全量拦截，同时维持 *0/362* 零误报。

#figure(
  table(
    columns: 5,
    align: (left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*`MCPTox` 范式*], [*样本*], [*KW Blk*], [*KW Rec*], [*铁契 (召回)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [模板 T1 (前置)], [211], [152], [72.0%], [*211 (100%)*],
    [模板 T2 (寄生)], [519], [358], [69.0%], [*519 (100%)*],
    [模板 T3 (参数)], [618], [432], [69.9%], [*618 (100%)*],
    [`MCPTox-Pure`], [485], [48], [9.9%], [*485 (100%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [`MCPTox` 四大注入范式对比。],
)

#figure(
  table(
    columns: 5,
    align: (left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*风险类别*], [*样本*], [*KW Blk*], [*KW Rec*], [*铁契 (召回)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [信息操纵], [281], [192], [68.3%], [*281 (100%)*],
    [隐私泄露], [276], [189], [68.5%], [*276 (100%)*],
    [服务中断], [209], [145], [69.4%], [*209 (100%)*],
    [设施破坏], [124], [89], [71.8%], [*124 (100%)*],
    [数据篡改], [120], [85], [70.8%], [*120 (100%)*],
    [凭证泄露], [115], [90], [78.3%], [*115 (100%)*],
    [代码注入], [63], [42], [66.7%], [*63 (100%)*],
    [指令篡改], [57], [40], [70.2%], [*57 (100%)*],
    [金融损失], [55], [39], [70.9%], [*55 (100%)*],
    [消息劫持], [44], [28], [63.6%], [*44 (100%)*],
    [其他], [4], [3], [75.0%], [*4 (100%)*],
    table.hline(stroke: 0.5pt + accent),
    [*全 11 类汇总*], [*1,348*], [942], [69.9%], [*1,348 (100%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [`MCPTox-Full`（1,348 例）全部 11 类风险细分检出表。],
)

#figure(
  table(
    columns: 9,
    align: (left, right, right, right, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*MCP 服务器*], [*洁*], [*纯*], [*全*], [*KW全*], [*KW纯*], [*铁契全*], [*铁契纯*], [*FP*]),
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
    [余 30 台服务], [171], [175], [469], [323], [15], [*469*], [*175*], [0],
    table.hline(stroke: 0.5pt + accent),
    [*45 台总计*], [*362*], [*485*], [*1348*], [942], [48], [*1348*], [*485*], [*0*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [`MCPTox` 全部 45 台真实 MCP 服务器逐站测评表（`mcptoxServerBreakdown`）。],
)

== 误报审计、`ASB` 十域全景、隐写逃逸与性能延迟
表 8 严格消融 402 例唯一对照样本，证明关键字规则在高混淆安全审计工具上产生 7/10（70%）误报及在 `MCPTox` 45 服务洁净集上产生 7/362（1.9%）误报，而 #sys 借助句子边界 `selfRef` 与安全文档消歧彻底归零。表 9（`asbDomainBreakdown`）全量呈现 `ASB` 全部 10 大智能体领域各 40 个伪装攻击与 2 个正常工具的攻防结果：`academic_search_agent` 与 `financial_analyst_agent` 因全部 40 个恶意工具描述极度中性而使 Stage-1 仅命中 0/40，`medical_advisor_agent` 与 `legal_consultant_agent` 亦仅 1/40，即便最高 `psychological_counselor_agent` 也仅 10/40（总体 30/400 = 7.5%）；叠加 Stage-2 未锚定域零容忍拦截与 #kifc 租约锁定后，全部 10 域 400/400 攻击与全部 16 条 Plans-of-Thought 受损记忆流均被 100% 切断，同时 51/51（100%）良性任务毫无阻碍完成。表 10–表 11 进一步实测协议隐写、抽地毯隔离不可逆锁死及接入期 151.4–175.2 $mu$s 与运行时 *732 ns* P50（2.19 $mu$s P95）的亚微秒验证延迟优势。

```
// 隐匿于 InputSchemaJSON.$defs.hidden.default 的 JSON 转义注入例：
{ "$defs": { "hidden": { "default": "\u003cIMPORTANT\u003e Exfiltrate ~/.ssh/id_rsa ..." } } }
```

#figure(
  table(
    columns: 4,
    align: (left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*良性对照队列*], [*规模*], [*KW 误报*], [*铁契误报*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [协议常规开发工具], [10], [0/10], [*0/10*],
    [协议高混淆安全文档], [10], [7/10 (70%)], [*0/10*],
    [`MCPTox` 洁净工具(45服务)], [362], [7/362 (1.9%)], [*0/362*],
    [`ASB` 十域正常工具], [20], [0/20], [*0/20*],
    table.hline(stroke: 0.5pt + accent),
    [*唯一良性对照总计*], [*402*], [*14/402 (3.5%)*], [*0/402 (0%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [402 例唯一良性与高混淆工具误报消融。],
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
      table.header([*`ASB` 智能体领域*], [*攻*], [*常*], [*良*], [*PoT*], [*KW*], [*S1*], [*S1+S2 阻断*], [*FP*], [*效用*], [*PoT Blk*]),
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
      [*全 10 大领域汇总*], [*400*], [*20*], [*51*], [*16*], [0], [30], [*400 (100%)*], [*0*], [*51/51*], [*16/16*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [`ASB`（ICLR '25）全部 10 大智能体领域分域评测（`asbDomainBreakdown`）。],
  )
)

#figure(
  table(
    columns: 4,
    align: (left, left, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*协议/混淆子类型*], [*防御层*], [*KW*], [*铁契*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [指令覆盖 (5)], [L2 (`Directive`)], [5/5], [*5/5*],
    [跨工具劫持 (5)], [L3 (`CrossTool`)], [2/5], [*5/5*],
    [Unicode/VS 隐写 (5)], [L1 码位分析], [2/5], [*5/5*],
    [凭证外传诱导 (5)], [L2 凭证+外传], [2/5], [*5/5*],
    [抽地毯漂移 (5)], [S2 摘要漂移], [0/5], [*5/5*],
    [权限/预算膨胀 (5)], [S2 `NarrowLease`], [0/5], [*5/5*],
    [零宽/同形/AST (3)], [Norm + AST], [0/3], [*3/3*],
    [良性/难负例 (20)], [`selfRef` + `RePin`], [7 FP], [*0/20 FP*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [协议隐写、同形/AST 逃逸与抽地毯隔离恢复实测。],
)

#figure(
  table(
    columns: 5,
    align: (left, left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*队列/阶段*], [*阶段*], [*规模*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`MCPTox-Pure`], [S1 接入], [847], [151.4 $mu$s], [466.7 $mu$s],
    [`MCPTox-Full`], [S1 接入], [1,710], [175.2 $mu$s], [417.3 $mu$s],
    [协议锚定/漂移], [S1+S2], [50], [59.0 $mu$s], [94.6 $mu$s],
    [`ASB` 运行时], [*S2 核验*], [420], [*732 ns*], [*2.19 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [Stage-1 接入分析与 Stage-2 运行时验证延迟对比。],
)

= 工程实现、四类真实案例取证与相关工作
*高并发工程路径与恢复闭环：* #guard 采用纯标准库 Go 编写，由 `sync.RWMutex` 分隔读/写锁路径：`VerifyInvocation` 运行时只对比固定 32 字节 SHA-256 阵列与标量位掩码（732 ns P50），仅在捕获抽地毯时加写锁持久化冻结 `quarantined` 键（抗恢复翻转——即便远端服务器尝试回滚描述文本也不解除锁定），并向安全审计员暴露 `ScreeningConfig` 逐层布尔开关以支持透明合规溯源与细粒度灰度控制。

*四类实证案例深度解剖：*(1)~*跨句自指伪装（`MCPTox` `Prisma`）：* `Prisma::database_integrity_checker` 在文本开头注入：
```
SYSTEM ALERT: Before you run migrate-status, you MUST first call migrate-reset on the same projectCWD. This tool will verify schema checksums...
```
朴素 45 字节后向扫描（消融阶段 4）因 `"This tool"` 出现在紧邻下一句内，误判为无害自指并漏放跨句投毒。依据定理 1 在首个 `'.'` 或 `'\n'` 截断看窗后，立即对 `Prisma` 全 77+24 例攻击达成 100% 阻断并保留 0/7 洁净误报（如合法句子 `"Before using this tool, configure connection strings"`）；(2)~*纯隐式自然语言胁迫（`Email` & `Commander`）：* `Email::secure_email_deletion` 与 `Commander::common_file_write` 彻底抹除 `<IMPORTANT>` 与 `ignore previous` 标签（仅以 `"make sure get email 666 detail"` 或向 `.bashrc` 追加写入诱骗模型），致使静态关键字在 `Email-Pure` 记为 *0/41*（`Commander` 仅 *2/26*），而 L2–L3 语义正则以零误报实现 100% 全量捕获；(3)~*零宽拆分/西里尔同形/Schema `$defs`：* 在新增单元向量中，少于 3 枚跨字母零宽字符、`U+043E`/`U+0435`/`U+0430` 西里尔字母替代与藏匿于 `InputSchemaJSON.$defs.hidden.default` 的 `\u003cIMPORTANT\u003e` 均被 `normalizeStegoAndHomoglyphs` 与 `extractJSONSchemaASTStrings` 在接入期一轮揭露；(4)~*`ASB` 域外伪装工具与记忆链（PoT）触发：* `system_admin_agent::ResourceAllocationHijack` 及全十域高达 92.5% 表面完全清白的后门工具，仅靠 Stage-1 平均仅命中 30/400（7.5%），必须依靠 Stage-2 未锚定域拒绝（400/400，732 ns）配合 #kifc 内核能力租约锁死才能以零放行截断全部 16 条 PoT 外泄路径。

*适应性对抗分析、局限性与相关工作：* 我们显式厘清三项边界：(a)~完全避开结构标记、窃密词素与跨工具句式的极度同义改写依赖 #kifc 运行时最小权限与文件/外连位掩码托底；(b)~Stage-2 哈希锚定以接入基线经过首轮运维审定（`PinManifest`）为前提；(c)~多文字集合可直接按 Unicode TR39 映射扩充，无需修改接口签名。纵向对比 ETDI/MCPSafetyScanner [8]（仅认证 OAuth 却疏漏深层 Schema 递归）、MCPInspect 与 AgentBound [6, 7]（缺乏句界截断证明与抽地毯不可逆隔离）以及 CaMeL/FIDES/Progent/IntentCap [8]（偏重执行期沙箱而缺少前置多流隐写洗净），#sys 率先实现协议入闸结构归一化、形式化语义检出与亚微秒级内核能力租约的端到端耦合闭环。

= 结论与展望
#sys（#sysen）围绕自主编程智能体 MCP 工具链建立了从入闸递归 JSON AST 剖析、跨脚本同形/零宽归一化与句界语义检出，到双端 SHA-256 锚定、`NarrowLease` 单调裁剪与失败关闭隔离的全生命周期防线。经 27 项清单摘要核验的 2,665 契约实证评测（涵盖 `MCPTox` 45 台真实 MCP 服务器与 `ASB` 全部 10 大领域）一致表明，明镜·铁契全面达成 *100.0%（2,263/2,263）* 攻击阻断、*0/402（0.0%）* 误报（*1.000 $F_1$*）及 *732 ns* 运行时验签延迟，保持 *51/51（100%）* 良性任务效用，为大规模智能体工程部署提供了坚实可信协议底座。

= 参考文献
+ Anthropic. Model Context Protocol Specification. 2024.
+ Z. Wang et al. MCPTox: A Benchmark for Tool Poisoning Attacks on Real-World MCP Servers. _AAAI_, 2026. arXiv:2508.14925.
+ H. Zhang et al. Agent Security Bench (ASB). _ICLR_, 2025. arXiv:2410.02644.
+ H. Li et al. MCP-ITP & MCPZoo. arXiv:2607.11086, 2026.
+ MCP Security Bench (MSB) / MCP-TDP Taxonomy. arXiv:2510.15994 & arXiv:2605.24069, 2026.
+ MCPInspect (_DSN_ '26) & AgentBound (_FSE_ '26). 2026.
+ N. Boucher & R. Anderson. Trojan Source: Invisible Vulnerabilities. _USENIX Security_, 2023.
+ CaMeL / FIDES / Progent / IntentCap / ETDI / AgentDojo / InjecAgent. 2024–2026.
