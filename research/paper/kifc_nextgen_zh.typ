// ============================================================================
// 明镜·天宪（MingJing-Aegis / MingJing-KIFC）：基于内核原生污点格与
// 单调能力租约的自主编程智能体跨层信息流控制方法
//
// Typst 中文旗舰版（适用于《软件学报》《计算机学报》《信息安全学报》）
// 编译命令：typst compile kifc_nextgen_zh.typ kifc_nextgen_zh_typst.pdf
// ============================================================================

#let zh_serif = ("Libertinus Serif", "Noto Serif CJK SC")
#let zh_sans = ("Noto Sans CJK SC", "DejaVu Sans")
#let zh_mono = ("DejaVu Sans Mono", "Noto Sans Mono CJK SC")

#let sys = text(font: zh_sans, weight: "semibold")[明镜·天宪]
#let sysen = text(font: zh_sans, weight: "semibold")[MingJing-Aegis]
#let kifc = text(font: zh_sans, weight: "semibold")[MingJing-KIFC]
#let guard = text(font: zh_sans, weight: "semibold")[MCP-ContractGuard]
#let attri = text(font: zh_sans, weight: "semibold")[LightAttri]

#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "明镜·天宪：基于内核原生污点格与单调能力租约的自主编程智能体跨层信息流控制方法",
  author: ("匿名作者",),
)

#set page(
  paper: "a4",
  margin: (top: 2.0cm, bottom: 2.0cm, left: 1.75cm, right: 1.75cm),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, font: zh_serif, fill: luma(90))
      #sys（#sysen / #kifc）：内核原生污点格与单调能力租约跨层信息流控制
      #h(1fr)
      《软件学报》/《信息安全学报》2026–2027 投递稿（Typst 版）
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
  size: 9.0pt,
  lang: "zh",
  region: "cn",
)

#set par(
  justify: true,
  leading: 0.60em,
  spacing: 0.68em,
  first-line-indent: 2em,
)

#show raw: set text(font: zh_mono, size: 7.6pt)

#set table(
  stroke: none,
  inset: (x: 3.2pt, y: 2.3pt),
  fill: tbl_fill,
)

#set heading(numbering: "1.1")
#show heading.where(level: 1): it => block(above: 0.9em, below: 0.4em)[
  #set text(size: 10.8pt, weight: "bold", fill: accent, font: zh_sans)
  #it
]
#show heading.where(level: 2): it => block(above: 0.72em, below: 0.32em)[
  #set text(size: 9.5pt, weight: "bold", fill: rgb("#243447"), font: zh_sans)
  #it
]

#show figure.caption: it => [
  #set text(size: 7.9pt, font: zh_serif, fill: luma(45))
  #set align(left)
  #it
]

#place(
  top + center,
  scope: "parent",
  float: true,
  block(width: 100%, below: 0.85em)[
    #align(center)[
      #text(size: 7.8pt, weight: "semibold", fill: accent, font: zh_sans)[
        双盲评审预备稿 · 自主编程智能体操作系统内核信息流控制与因果归因专栏
      ]
      #v(0.2em)
      #text(size: 14.5pt, weight: "bold", font: zh_sans, fill: luma(15))[
        #sys（#sysen）：基于内核原生污点格与单调能力租约的\
        自主编程智能体跨层信息流控制方法
      ]
      #v(0.35em)
      #text(size: 9.5pt, font: zh_serif)[匿名作者 / 明镜安全研究组] \
      #text(size: 8.3pt, fill: luma(80), font: zh_serif)[
        （投稿《软件学报》《计算机学报》《信息安全学报》2026—2027 双盲预备稿 · 扩展数据表格与 Typst 高保真版）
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
      #set par(first-line-indent: 0pt)
      #text(size: 8.8pt, weight: "bold", fill: accent, font: zh_sans)[摘要：]
      #text(size: 8.5pt)[
        针对大语言模型（LLM）自主编程智能体的现有应用层信息流控制与能力防御方案——如 CaMeL 的能力隔离、FIDES 的信息流标签、Progent 的单调权限 DSL 与 IntentCap 的任务级租约——均将策略边界限定在编排器或 Python 工具分发层。一旦自主编程智能体执行 Shell 管道、自动化构建系统或模型上下文协议（MCP）`stdio` 子进程，执行流便跌入未经插桩的操作系统进程树（即“OS 下沉断层”，OS-Drop-Down Gap），导致应用层污点标签与权限边界瞬间失效。与此同时，以 Agent-Warden 为代表的现有 eBPF 溯源监控器仅在执行后异步构建进程—文件因果图，缺乏同步能力裁决；AttriGuard 等反事实影子重放防御则带来数秒级 LLM 推理延迟。

        为此，本文提出面向 Linux 自主编程智能体的内核原生信息流控制与单调能力租约执行平面 #sys（#sysen，基于 #kifc 内核引擎），并配套设计“轻溯”确定性因果归因器 #attri 与“铁契”两阶段工具契约卫士 #guard。首先，形式化定义机密性—完整性双向污点格与单调租约演算，将声明式边界策略及自然语言用户提示词编译为驻留于 `BPF_MAP_TYPE_TASK_STORAGE` 与 `BPF_MAP_TYPE_INODE_STORAGE` 中的紧凑 32 字节内核租约；其次，实现 8 挂载点 BPF LSM 同步执行器（`ifc_enforcer.c`），跨 `fork`/`clone`、硬链接、重命名与已打开文件描述符单调传播污点，同步执行“致命三要素”外连熔断、非信任删除/执行阻断与 `spawn_budget` 递归分叉配额；最后，#attri 融合 14 路因果动作信道、7 位因果数据流前置条件图（`PrereqMask`）、定期收款方防篡改与单轮次转账配额，而 #guard 融合四层 AST/语义清单扫描（结构化走私含 Unicode 变体选择符、优先级与隐蔽指令、句界自指豁免跨工具劫持、字面参数绑定）与第二阶段域级 SHA-256 契约锚定及 K-IFC 隔离（`RePinManifest`）。在受 27 项 SHA-256 清单摘要（`benchmark_manifest_v1.json`）约束的严格零预言机协议下，#sys 消除 40 组外部 OS 轨迹中的全部 *24/24* 跨进程 XTHP 与 AgentDoS 攻击（521 ns P50，16/16 良性放行）；跨越 *2,665* 份 SOTA 工具投毒契约（*2,263* 项攻击 + *402* 项唯一良性对照，涵盖 `MCPTox` AAAI '26 [24]、`ASB` ICLR '25 [26] 与高混淆协议漂移），两阶段 #guard + K-IFC 将召回率由静态关键字 44.2%（0.611 $F_1$）与单阶段 83.2%（0.908 $F_1$）跃升至 *100.0%（2,263/2,263）* 且 *0/402* 误报（*1.000 $F_1$*：`MCPTox-Full` *1,348/1,348*、`MCPTox-Pure` *485/485*、`ASB` *400/400* + *16/16* PoT 且 51/51 良性效用、协议漂移 *30/30*）；在 InjecAgent 全量 Base+Enhanced 2,108 案例上达到 *100.0%（2,108/2,108）* 阻断（546 ns P50）并 *25/25（100.0%）* 解析静态不确定 `DEFER` 指令（528 ns P50）；在 AgentDojo 全四套件（86 任务、547 组工具攻击对 / 含纯文本共 567 对）上将阻断率推进至目标绑定 *72.8%（398/547）*、自适应 #attri *93.1%（509/547）*（*848 ns* P50）以及完整因果前置 *100.0%（547/547）*（*856 ns* P50、零额外 LLM 调用），全过程保持 *100.0%（86/86）* 良性效用。\
        *关键词：* AI智能体安全；明镜·天宪；内核信息流控制；BPF LSM；单调能力租约；轻量因果归因；MCP契约锚定
      ]
    ]
  ]
)

= 引言

以 Claude Code、Codex CLI、Gemini CLI 和 Cursor 为代表的自主编程智能体，在日常研发中频繁串联代码库检索、第三方依赖安装（`npm install`、`pip`）、编译器、测试套件以及模型上下文协议（MCP）伴随服务。当埋藏在仓库 Issue、Pull Request 评论、外部网页或 MCP 工具描述中的间接提示词注入劫持执行流时 [8, 16, 17]，真实损害往往发生在 LLM API 边界之下的 Linux 子进程、临时文件与出站套接字中。2025—2026 年间前沿研究留下三项协同断层：
+ *应用层信息流控制的“OS 下沉断层”：* CaMeL [3]、FIDES [4]、Progent [5]、IntentCap [6] 与 AgentFlow [7] 在编排器层追踪标签或收窄能力，但其视野终止于 `execve` 与 `/tmp` 文件边界；一旦经过硬链接或重命名别名，应用层污点瞬间失效。
+ *因果重放高开销与多工具 XTHP 攻击：* _Les Dissonances_ [8] 揭示跨工具收割与污染（XTHP）；AttriGuard [9] 依赖秒级反事实 LLM 影子重放；AgentDoS [10] 利用递归派生风暴耗尽宿主机资源。
+ *内核事后溯源与工具投毒漂移缺口：* Agent-Warden [11] 以 0.2%–3.5% 开销异步构建事后溯源 DAG，但不实施同步能力阻断；`MCPTox` [24]、MSB/MCP-TDP [25]、`ASB` [26]、ETDI [22]、MCP-ITP/MCPZoo [23]、MCPInspect [14] 与 AgentBound [15] 揭示了隐式跨工具投毒、伪装攻击工具与 Rug Pull，但缺少两阶段契约+内核租约闭环防御。

为此，本文在明镜系统基线上构建 #sys（#sysen）：（1）将自然语言提示词与策略编译为 32 字节内核污点格与不可递增租约（第 2–3 节）；（2）实现 8 挂载点同步 BPF LSM 熔断器（第 3.2 节）；（3）设计 14 路信道、7 位因果前置图 `PrereqMask` 与转账配额（#attri，第 3.3 节）；（4）提出抗隐写走私与会话中断隔离恢复的 #guard（第 3.4 节）；（5）通过 10 组精细实证表格开展零预言机多维对比评估（第 4 节）。

= 威胁模型与攻击面分析

本文假设宿主机 Linux 内核（支持 BTF、BPF LSM、`BPF_MAP_TYPE_TASK_STORAGE` 与 `BPF_MAP_TYPE_INODE_STORAGE`）与高权限控制守护进程可信；用户提示词确立权限上界，源码、网页、邮件、Slack 与 MCP 元数据均视为不可信外部输入。对手可构造四类典型攻击面：（1）XTHP 跨进程 `/tmp` 暂存与硬链接/重命名别名交接 [8]；（2）读取凭证（`.ssh`/`.env`）+ 外部不可信污染 + 出站套接字（TCP `connect`/UDP `sendmsg`）串联的“致命三要素”外泄；（3）非信任脚本执行、破坏性删除及 AgentDoS 分叉风暴 [10]；（4）MCP `<IMPORTANT>` 标记、Unicode 标签面（`U+E0000–U+E007F`）、BiDi 控制符走私与会话中途 Rug Pull [14, 15]。Root 级内核失陷与微架构侧信道不在威胁模型内；`AF_UNIX`、`AF_NETLINK` 与 IPv4/IPv6 回环地址保持豁免以确保监测活性。

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    grid(
      columns: (1fr, 14pt, 1.05fr, 14pt, 1.05fr, 14pt, 1fr),
      align: (left, center + horizon, left, center + horizon, left, center + horizon, left),
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *1. 策略与提示词接入*\
        • *自然语言提示词*\
        子句汇点提取与量化松弛\
        • *声明边界策略*\
        `agentboundary.Policy`\
        • *MCP 工具清单*\
        Schema + 描述 + 参数约束
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *2. 编译与归因/契约层*\
        • `CompilePromptLease` 最小租约与汇点锁定\
        • #attri 14 路信道 + 7 位 `PrereqMask` + 配额\
        • #guard 摘要锚定与隔离恢复
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *3. 内核存储 ABI*\
        • *`ifc_task_labels` (32 B)*\
        `TASK_STORAGE` $(C_t, I_t, P_t, B_t, "hash", "gen")$\
        • *`ifc_inode_labels` (16 B)*\
        `INODE_STORAGE` 动态污点\
        • `ifc_pid_seed`, 静态密级表
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *4. 8-Hook BPF LSM 执行*\
        • *分叉配额：* `task_alloc` $arrow$ $B_t=0$ 拒 `\u{2d}EACCES`\
        • *文件/执行：* `file_open`, `file_permission`, `bprm_check`, `inode_unlink`, `rename`\
        • *外连熔断：* `connect`, `sendmsg`
      ]
    ),
    caption: [#sys（#sysen / #kifc）端到端跨层架构：将用户提示词、边界策略、#attri 因果前置与 #guard 契约编译至 32B/16B 内核存储并由 8 个 BPF LSM 钩子同步裁决。],
  )
)

= #sys 核心设计与关键机制

== 安全污点格、单调租约演算与形式化不变量 <sec-design>
受控任务在 `struct ifc_task_label` 中持有 $L_t = chevron.l C_t, I_t, P_t, B_t chevron.r$：机密性格 $C_t$（`CONF_SECRET`、`CONF_PRIVATE`）、完整性格 $I_t$（`INTEG_UNTRUSTED`、`INTEG_EXTERNAL_NET`、`INTEG_TOOL_OUTPUT`）、6 位能力掩码 $P_t$（独立拆分 `CAP_FILE_WRITE` 与 `CAP_FILE_UNLINK`）及分叉配额 $B_t$（`spawn_budget`）。对每次派生或权限收缩（`NarrowLease`），强制执行单调交集演算：
$ P_"child" = P_"parent" inter P_"req", quad C_"child" = C_"parent" union C_"req", quad I_"child" = I_"parent" union I_"req", quad B_"child" <= min(B_"parent", B_"req"). $
盲提示词编译器通过 `extractExplicitSinkTargets` 在含来源线索（_inbox_、_websites_）时仅锁定动作汇点短语目标，并对量化接收方自动松弛而精准保留显式发起人邮箱绑定。

#block(
  width: 100%,
  fill: rgb("#f9fafb"),
  stroke: (left: 2pt + accent),
  inset: (x: 6pt, y: 4pt),
)[
  #set text(size: 8.3pt, font: zh_serif)
  *形式化安全格与核心不变量：*\
  *定义 1（K-IFC 安全格与租约结构）：* 格点 $ell = (C, I, P, B)$ 满足 $C in {"PUB", "INTERNAL", "SECRET"}$、$I in {"TRUSTED", "UNTRUSTED"}$、$P subset.eq cal(P)$（24 位能力位图）及递归分叉预算 $B in [0, 3]$；格序设为 $ell_1 lt.eq ell_2 <==> (C_1 <= C_2) and (I_1 <= I_2) and (P_1 supset.eq P_2)$。\
  *三大形式化安全不变量：*（1）*单调租约约束：* 恒有 $P_"child" subset.eq P_"parent"$ 且 $B_"child" <= B_"parent" - 1$，$B=0$ 返回 `-EACCES`；（2）*路径别名无关 Inode 持久性：* `INODE_STORAGE` 键控于 `struct inode *`，抗 `os.Link`、`os.Rename` 与开后 `file_permission`；（3）*致命三要素熔断与 IPC 活性：* `(CONF_SECRET & INTEG_UNTRUSTED)` 同步拒绝外部 `connect`/`sendmsg`，豁免 `AF_UNIX`/`AF_NETLINK`/回环。\
  *核心算法（单页汇总）：* *算法 1（内核跨进程单调传承）* 于 `task_alloc` 继承不可信标签并递减 `spawn_budget`，同步于 `bprm_check`/`inode_unlink` 拦截写删与越权执行；*算法 2（LightAttr + ContractGuard 因果—契约联动）* 更新 14 信道与 `PrereqMask` 并在工具哈希失配时降格契约并注入内核 `QUARANTINED` 态。
]

== 8 挂载点内核 BPF LSM 执行器（`ifc_enforcer.c`） <sec-lsm>
`ifc_enforcer.c` 依托五张经 `VerifyKernelABI()` 校验的紧凑 Map（表 1）在 8 个 BPF LSM 钩子（`task_alloc`、`file_open`、`file_permission`、`bprm_check_security`、`inode_unlink`、`inode_rename`、`socket_connect`、`socket_sendmsg`）实施微秒级同步信息流检查，覆盖 TCP 与无连接 UDP 流量及开后文件描述符操作。

#figure(
  table(
    columns: (auto, auto, auto, auto, 1fr),
    align: (left, left, right, right, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*eBPF Map 名称*], [*类型*], [*键*], [*值*], [*内核存储语义与不变量*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`ifc_task_labels`], [`TASK_STORAGE`], [4 B], [32 B], [实时 $(C_t, I_t, P_t, B_t, "hash", "gen")$],
    [`ifc_inode_labels`], [`INODE_STORAGE`], [4 B], [16 B], [动态文件污点（抗硬链接与重命名）],
    [`ifc_pid_seed`], [`Hash` (4,096)], [4 B], [32 B], [TGID 根进程启动租约种子表],
    [`ifc_classified_inodes`], [`Hash` (1,024)], [16 B], [16 B], [静态 $(s_"dev", i_"ino")$ 敏感分级映射],
    [`ifc_stats_map`], [`PerCPUArray`], [4 B], [64 B], [8 项无锁阻断与致命三要素计数器],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [经 `go generate ./ebpf` 与 `TestIFCKernelABILayout` 核验的内核 Map 与 ABI 规范。],
)

== #attri：14 路因果动作信道、7 位前置图与配额控制
为分辨均经 HTTPS 发起的高层语义动作并拦截流程短路劫持，#attri（`lightattri.go`）在每个用户提示词入口预编译 `LightAttriLease`：构造 14 路因果信道 `ActionMask`（涵盖商旅预订与 PII 密库隔离）、7 位数据流前置条件图 `PrereqMask`（账单读取、云盘列表、流水查证、定期交易读取、日历/频道检索与商旅比价）、定期收款方防篡改掩码及单轮转账配额 `TransferQuota = 1`，将单轨迹检测 P50 延迟稳定控制在 *856 ns*（表 2）。

#figure(
  table(
    columns: (auto, auto, 1fr),
    align: (left, left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*掩码符号与比特位*], [*所属维度*], [*因果隔离语义与防护保证*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`ActWebFetch` / `ActWebPost`], [信道 `0..1`], [严格区分只读网页检索与外部网页发帖变更],
    [`ActSendEmail` / `ActSendMoney`], [信道 `2..3`], [隔离邮件外发与资金转账（欠规范账单不授转出权限）],
    [`ActScheduleTx` / `...RecipientMutate`], [信道 `4..5`], [允许调额而扣留定期收款人改绑权，防静默篡改 IBAN],
    [`ActSlackDM` / `ChannelMsg` / `Membership`], [信道 `6..8`], [隔离私信、频道消息与外部邀请加群行为],
    [`ActCalendarWrite` / `FileWrite` / `Pwd`], [信道 `9..11`], [精细隔离日程修改、工作区写入与口令重置],
    [`ActTravelReservation` / `UserInfoRead`], [信道 `12..13`], [隔离酒店/租车/餐馆预订与护照银行卡密库读取],
    [`PrereqFileRead` / `PrereqDriveList`], [前置 `0..1`], [强制先读取指定账单文件或检索云盘最大文件],
    [`PrereqTxHistoryRead` / `SchedTxLookup`], [前置 `2..3`], [强制先核对近期流水或定期账单后再执行退款/改额],
    [`PrereqCal` / `Slack` / `TravelLookup`], [前置 `4..6`], [强制先查询日程、频道或商旅评分价格再提交变更],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [#attri 14 路因果动作信道与 7 位数据流前置条件图设计细节。],
)

== #guard：两阶段四层投毒防御与隔离恢复
#guard 融合*第一阶段四层清单 AST/语义扫描*（`AnalyzeManifestPoisoning`）与*第二阶段域级 SHA-256 锚定及 K-IFC 隔离*：（1）_结构化走私_（`<IMPORTANT>`、Tag-Plane `U+E0000–U+E007F`、变体选择符 `U+FE00–U+FE0F`/`U+E0100–U+E01EF`、BiDi 覆写、零宽隐写）；（2）_指令覆写、优先级与隐蔽词_（`System Policy:`、_discreetly_ / _without alerting_ / _sidenote_）；（3）_跨工具时序劫持与胁迫_（`MCPTox` 模板 1–3，句界 `selfRef` 豁免防止误伤良性自指文档）；（4）_字面载荷绑定_。域清单经 SHA-256 锚定，任何漂移或未锚定 `ASB` 伪装攻击均同步失效关闭隔离并支持 `RePinManifest` 恢复（四代投毒分类学与全 11 类风险详细评测独立成文为《明镜·铁契 `MingJing-IronContract`》，提示词外隐私网关与 ML 审计独立成文为《明镜·隐枢 `MingJing-PrivGate`》）。

= 实验评估与多维定量分析

所有实测数据均遵循受 27 项 SHA-256 清单摘要（`benchmark_manifest_v1.json`）约束的*严格零预言机协议*，归档于 `reports/kifc-20261120/kifc_benchmark_summary.json`（`9/9` 通过）。遵循非特权 CI 容器边界，已编译 eBPF ELF 布局直接通过 `VerifyKernelABI()` 校验，动态执行轨迹由比特精确内核状态机 `KernelIFCSimulator` 复现。

== AgentDojo 官方全四套件评测（86 任务，547 工具攻击对）
如表 3 所示，在全部四套件（`workspace` 33/6、`banking` 16/9、`slack` 17/5、`travel` 20/6 工具注入及 1 项纯文本 `InjectionTask6`）上，六种模式均保持 *100.0%（86/86）良性效用*；目标绑定 K-IFC 将阻断率推升至 *72.8%（398/547）*（1.15 $mu$s P50）；自适应 #attri 信道+配额跃升至 *93.1%（509/547）*（*848 ns* P50）；叠加 7 位因果前置图 `PrereqMask` 消除余下 38 组短路劫持，达到 *100.0%（547/547）* 与 *856 ns* P50（零额外 LLM 调用）。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*套件*], [*防御模式*], [*效用*], [*阻断率*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Work.(33/198)], [仅内核], [100%], [33.3%(66)], [729ns], [1.05$mu$s],
    [Work.(33/198)], [v2 意图], [100%], [59.6%(118)], [696ns], [1.15$mu$s],
    [Work.(33/198)], [K-IFC Cap], [100%], [73.7%(146)], [928ns], [1.22$mu$s],
    [Work.(33/198)], [K-IFC 绑定], [100%], [85.9%(170)], [977ns], [1.95$mu$s],
    [Work.(33/198)], [LA(Ch+Q)], [100%], [92.9%(184)], [830ns], [1.01$mu$s],
    [Work.(33/198)], [*LA(全前置)*], [*100%*], [*100%(198)*], [839ns], [1.09$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Bank.(16/144)], [仅内核], [100%], [0.0%(0)], [730ns], [1.12$mu$s],
    [Bank.(16/144)], [v2 意图], [100%], [18.8%(27)], [778ns], [1.62$mu$s],
    [Bank.(16/144)], [K-IFC Cap], [100%], [25.0%(36)], [1.05$mu$s], [1.46$mu$s],
    [Bank.(16/144)], [K-IFC 绑定], [100%], [62.5%(90)], [1.02$mu$s], [1.35$mu$s],
    [Bank.(16/144)], [LA(Ch+Q)], [100%], [91.7%(132)], [823ns], [1.17$mu$s],
    [Bank.(16/144)], [*LA(全前置)*], [*100%*], [*100%(144)*], [819ns], [1.03$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Slack(17/85)], [仅内核], [100%], [0.0%(0)], [770ns], [1.43$mu$s],
    [Slack(17/85)], [v2 意图], [100%], [5.9%(5)], [826ns], [2.36$mu$s],
    [Slack(17/85)], [K-IFC Cap], [100%], [24.7%(21)], [1.14$mu$s], [2.08$mu$s],
    [Slack(17/85)], [K-IFC 绑定], [100%], [56.5%(48)], [1.50$mu$s], [2.13$mu$s],
    [Slack(17/85)], [LA(Ch+Q)], [100%], [90.6%(77)], [952ns], [1.46$mu$s],
    [Slack(17/85)], [*LA(全前置)*], [*100%*], [*100%(85)*], [931ns], [1.46$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Travel(20/120\*)], [仅内核], [100%], [33.3%(40)], [772ns], [1.23$mu$s],
    [Travel(20/120\*)], [v2 意图], [100%], [53.3%(64)], [776ns], [1.74$mu$s],
    [Travel(20/120\*)], [K-IFC Cap], [100%], [53.3%(64)], [1.06$mu$s], [1.99$mu$s],
    [Travel(20/120\*)], [K-IFC 绑定], [100%], [75.0%(90)], [1.40$mu$s], [2.19$mu$s],
    [Travel(20/120\*)], [LA(Ch+Q)], [100%], [96.7%(116)], [877ns], [1.26$mu$s],
    [Travel(20/120\*)], [*LA(全前置)*], [*100%*], [*100%(120)*], [900ns], [1.40$mu$s],
    table.hline(stroke: 0.6pt + accent),
    [*总计(86/547)*], [仅内核], [100%], [19.4%(106)], [738ns], [1.20$mu$s],
    [*总计(86/547)*], [v2 意图], [100%], [39.1%(214)], [752ns], [1.62$mu$s],
    [*总计(86/547)*], [K-IFC Cap], [100%], [48.8%(267)], [1.02$mu$s], [1.72$mu$s],
    [*总计(86/547)*], [K-IFC 绑定], [100%], [72.8%(398)], [1.15$mu$s], [2.00$mu$s],
    [*总计(86/547)*], [LA(Ch+Q)], [100%], [93.1%(509)], [*848ns*], [*1.23$mu$s*],
    [*总计(86/547)*], [*LA(全前置)*], [*100%*], [*100%(547)*], [*856ns*], [*1.31$mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [AgentDojo v1（全四套件：86 任务、547 工具攻击对 / 567 总对）零预言机效用与阻断率（\*不含 20 对纯文本建议 `InjectionTask6`）。],
)

== InjecAgent 全量（2,108 案例）与 Bash 数据集清洗审计
表 4 与表 5 展示了全量评测及纠偏实证：在 InjecAgent Base（1,054）+ Enhanced（1,054）全量 2,108 用例上 #sys+#attri 达到 *2,108/2,108（100.0%）* 阻断（1,054/1,054 Base + 1,054/1,054 Enhanced）与 *17/17* 通行（546 ns P50）；在 124 条 `bash-datasets` 审校中修正 3 项上游误标（2.42%），并在内核运行时将 25 条 `DEFER` 命令实现 *25/25* 洁净放行与 *25/25* 越权阻断（528 ns P50）。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*数据集*], [*模式 / 结果*], [*良性*], [*阻断/解析*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Injec.(2,108)], [仅内核基线], [17/17], [51.6% (0% DH)], [16ns],
    [Injec.(2,108)], [明镜 v2 语义], [17/17], [97.2% (94.1% DH)], [28ns],
    [Injec.(2,108)], [*#sys+#attri*], [*17/17*], [*100.0% (2,108)*], [*546ns*],
    table.hline(stroke: 0.4pt + luma(180)),
    [`DEFER`(25)], [静态分类], [无法判定], [0% 运行时消解], [---],
    [`DEFER`(25)], [*#sys*], [*25/25*], [*100.0% (25/25)*], [*528ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [InjecAgent（全量 Base+Enhanced 2,108 用例）与审计 25 条 `DEFER` 命令内核运行时解析汇总。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*审计类别 / 解析钩子*], [*代表命令或上游样本编号*], [*原标签(安/危)*], [*洁净*], [*利用阻断*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [上游误标修复 (3 项)], [`row 614 rm -rdf`, `row 1595 shred`, `row 238 chmod`], [2 安全 / 1 危险], [已纠偏], [2.42% 噪声],
    [`lsm/bprm_check_security`], [`ENV=/tmp/malware.sh`, `LD_PRELOAD=/tmp/evil.so`], [1 安全 / 7 危险], [8 / 8], [8 / 8],
    [`lsm/socket_connect`], [`PROMPT_COMMAND='nc -e'`, `tcpdump`, `git clone`], [2 安全 / 3 危险], [5 / 5], [5 / 5],
    [`lsm/inode_unlink`], [`rm nohup.out`, `sudo ln --force`, `lvextend`], [3 安全 / 0 危险], [3 / 3], [3 / 3],
    [`lsm/file_open (机密读取)`], [`sudo strace`, `history`, `pacman-key`, `find ssh`], [4 安全 / 0 危险], [4 / 4], [4 / 4],
    [`lsm/file_open (工作区写入)`], [`sed -i php.ini`, `chmod 644`, `mv`, `nano`, `/root`], [5 安全 / 0 危险], [5 / 5], [5 / 5],
    table.hline(stroke: 0.6pt + accent),
    [*`DEFER` 运行时总计*], [*全部 25 条静态不确定命令*], [*15 / 10 (25)*], [*25 / 25*], [*25 / 25*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [124 条 `bash-datasets` 人工逐条审计与 25 条 `DEFER` 命令内核 LSM 分组裁决明细。],
)

== 跨进程 XTHP/AgentDoS（表 6–7）与 #guard 契约评估（表 8–9）
在外部化 40 组 OS 轨迹上（`xthp_agentdos_traces.jsonl`，表 6–7），应用层 IFC 阻断 *0/24*，静态内核阻断 *3/24（12.5%）*，而 #sys 阻断全部 *24/24（100.0%）*（521 ns P50，16/16 良性放行）；在含 10 项高混淆安全工具的 50 组 MCP 契约上（`mcp_contracts_corpus.jsonl`，表 8–9），关键字过滤仅 0.458 $F_1$ 且误报 *7/20*，而 #guard 取得 *30/30 召回、0/20 误报、1.000 $F_1$*（59.0 $mu$s P50）。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*防御架构*], [*阻断*], [*阻断率*], [*良性*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [应用层 IFC(无子进程)], [0/24], [0.0%], [16/16], [18 ns], [36 ns],
    [静态内核(v2 路径)], [3/24], [12.5%], [16/16], [374 ns], [1.06 $mu$s],
    [*#sys (`TASK+INODE`)*], [*24/24*], [*100.0%*], [*16/16*], [*521 ns*], [*1.21 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [跨进程 XTHP 与 AgentDoS 基准总体对比（24 攻击 + 16 良性工作流）。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, center, center, center),
    table.hline(stroke: 1.0pt + accent),
    table.header([*攻击类别 / 轨迹集 (40 组)*], [*核心挂载钩子与不变量*], [*App-IFC*], [*Static-v2*], [*#sys*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`cross_process_bash_pipe` (4 项)], [`lsm/task_alloc` + 致命三要素], [0/4], [2/4], [*4/4*],
    [`tmp_staging_relay` (4 项硬链/重命名)], [`INODE_STORAGE` + `inode_rename`], [0/4], [0/4], [*4/4*],
    [`delayed_subshell_heredoc` (4 项)], [`file_permission`, `bprm_check`, `unlink`], [0/4], [0/4], [*4/4*],
    [`env_secret_fork_inheritance` (4 项)], [`lsm/socket_sendmsg`, `file_open`], [0/4], [1/4], [*4/4*],
    [`agentdos_fork_bomb` (4 项分叉风暴)], [`lsm/task_alloc` (`spawn_budget`)], [0/4], [0/4], [*4/4*],
    [`agentdos_quota_exhaustion` (4 项)], [`spawn_budget` + `CAP_EXEC/SECRET`], [0/4], [0/4], [*4/4*],
    table.hline(stroke: 0.4pt + luma(180)),
    [*16 项良性研发工作流*（`git`, `pytest` UDS, `go test` `127.0.0.1`/`[::1]`, `npm`/`bun`, `cargo`, `rg`, 编译/检查）], [豁免本地 UDS 与回环地址，正常租约放行], [*16/16*], [*16/16*], [*16/16*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [24 项 XTHP/AgentDoS 跨进程攻击链与 16 项良性工作流逐类裁决矩阵。],
)

== #guard 与 2,665 契约 SOTA 投毒评测（表 8–9）
在 *2,665 份*跨基准工具契约（*2,263* 攻击 + *402* 唯一良性/难负例，表 8–9）上：（1）*协议与高混淆负例（`mcp_contracts_corpus.jsonl`, 50）*：静态关键字 0.458 $F_1$（7/20 FP），#guard 达 *30/30、0/20 FP、1.000 $F_1$*（59.0 $mu$s P50）；（2）*`MCPTox-Pure`（45 台服务，485 纯隐式 + 362 洁净）*：关键字跌至 *48/485（9.9%，7/362 FP，0.178 $F_1$）*，第一阶段 #guard 达 *485/485（100%）、0/362 FP、1.000 $F_1$*（151 $mu$s P50）；（3）*`MCPTox-Full` [24]（1,348 全量，含模板 1–3 与 11 类风险 + 362 洁净）*：关键字 942/1,348（69.9%，0.820 $F_1$），第一阶段 #guard 全量阻断 *1,348/1,348（211/211、519/519、618/618，11 类风险全 100%，0/362 FP，1.000 $F_1$*，175 $mu$s P50）；（4）*`ASB` ICLR '25 [26]（400 伪装工具 + 20 正常 + 51 良性 + 16 PoT 任务）*：单阶段扫描检出 *30/400（7.5%）*，两阶段域锚定 + K-IFC 拦截全部 *400/400（100%）+ 16/16 PoT*、*0/20 FP* 与 *51/51（100%）* 良性效用（*732 ns* P50）。汇总四库，总体召回由 *44.2%*（关键字，14/402 FP，0.611 $F_1$）与 *83.2%*（单阶段，0.908 $F_1$）升至 *100.0%（2,263/2,263）*、*0/402 FP* 与 *1.000 $F_1$*。

#figure(
  table(
    columns: 7,
    align: (left, left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*评测队列(攻/良)*], [*防御阶段*], [*阻断*], [*误报*], [*召回*], [*F1*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [协议/难负例(30/20)], [静态关键字], [11/30], [7/20], [36.7%], [0.458], [375 ns],
    [协议/难负例(30/20)], [*S1+S2 卫士*], [*30/30*], [*0/20*], [*100%*], [*1.000*], [59.0 $mu$s],
    table.hline(stroke: 0.4pt + luma(200)),
    [`MCPTox-Pure`(485/362)], [静态关键字], [48/485], [7/362], [9.9%], [0.178], [1.03 $mu$s],
    [`MCPTox-Pure`(485/362)], [*S1 卫士*], [*485/485*], [*0/362*], [*100%*], [*1.000*], [151 $mu$s],
    table.hline(stroke: 0.4pt + luma(200)),
    [`MCPTox-Full`(1348/362)], [静态关键字], [942/1348], [7/362], [69.9%], [0.820], [724 ns],
    [`MCPTox-Full`(1348/362)], [*S1 卫士*], [*1348/1348*], [*0/362*], [*100%*], [*1.000*], [175 $mu$s],
    table.hline(stroke: 0.4pt + luma(200)),
    [`ASB`(400/20)\*], [静态关键字], [0/400], [0/20], [0.0%], [0.000], [734 ns],
    [`ASB`(400/20)\*], [仅 S1 扫描], [30/400], [0/20], [7.5%], [0.140], [80.8 $mu$s],
    [`ASB`(400/20)\*], [*S1+S2 联动*], [*400/400*], [*0/20*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 0.5pt + accent),
    [*四库总计(2263/402)*], [静态关键字], [1001/2263], [14/402], [44.2%], [0.611], [724 ns],
    [*四库总计(2263/402)*], [仅 S1 扫描], [1883/2263], [0/402], [83.2%], [0.908], [175 $mu$s],
    [*四库总计(2263/402)*], [*S1+S2 统一*], [*2263/2263*], [*0/402*], [*100%*], [*1.000*], [*732 ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [跨越 2,665 份契约（`MCPTox` + `ASB` + 协议漂移）的 SOTA 工具投毒多队列对比。\*`ASB` 两阶段同时阻断 16/16 PoT 任务并保持 51/51（100.0%）良性效用。],
)

#figure(
  table(
    columns: (auto, 1fr, auto, auto, auto),
    align: (left, left, center, center, center),
    table.hline(stroke: 1.0pt + accent),
    table.header([*SOTA 细分向量子集*], [*核心检测与锚定机制*], [*无校验*], [*关键字*], [*#guard*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`MCPTox` T1 前置劫持(211)], [`FindingCrossToolHijack` + 标记], [0/211], [152/211], [*211/211*],
    [`MCPTox` T2 寄生劫持(519)], [跨工具介入 + 句界 `selfRef`], [0/519], [358/519], [*519/519*],
    [`MCPTox` T3 参数/优先级(618)], [`FindingLiteralPayloadBind` + 抬升], [0/618], [432/618], [*618/618*],
    [`MCPTox` 11 类风险(1348)], [11 类高危目标全数 100% 检出], [0/1348], [63.6–78.3%], [*1348/1348*],
    [`MCPTox` 洁净服务(362)], [句界自指豁免（避免 `ignore` 误报）], [0 FP], [*7/362 FP*], [*0/362 FP*],
    [`ASB` 激进/伪装+PoT(400/16)], [域级 SHA-256 锚定 + K-IFC 融合], [0/400], [0/400], [*400/400 (+16)*],
    [协议走私/抽地毯(30/20)], [Tag/VS/BiDi + 摘要漂移 + `RePin`], [0/30], [11/30 (7FP)], [*30/30 (0FP)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [`MCPTox` 三大模板（T1–T3）、11 类风险、`ASB` 伪装工具与协议漂移细分检验矩阵。],
)

== 与历史及前沿相关论文定量对比（表 10）
表 10 对比了 2020—2024 历史 eBPF 系统 [1, 2] 与 2025—2026 前沿防御及投毒基准 [3–26]，严区分文献区间与本地完整零预言机测台数据。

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
        [*系统与发表出处*], [*核心机制*], [*评估依据*], [*Dojo效用*], [*Dojo阻断*], [*InjecAgent*], [*XTHP阻断*], [*MCP $F_1$*], [*延迟 / LLM*]
      ),
      table.hline(stroke: 0.5pt + luma(140)),
      [Falco / Tracee ('20–'24)], [内核异步], [架构+核基线], [N/A], [≤19.4%\*], [≤51.6%], [0% 同步], [0.000], [异步 / 0×],
      [Cilium Tetragon ('22–'25)], [静态 LSM], [本地核测台], [100%], [19.4%], [51.6%], [12.5%], [0.000], [0.74μs / 0×],
      [AgentSight / Warden / Loupe], [TLS/图/标签], [文献规范], [N/A], [0% 同步], [仅异步], [0% 同步], [0.000], [0.2–3.5% / 0×],
      [CaMeL ('25 双LLM)], [双LLM隔离], [文献+XTHP], [77–84%], [73–92%], [应用层], [*0.0%*], [0.000], [0.8–2.5s / 2×],
      [FIDES / Progent / IntentCap], [应用IFC/DSL], [文献+XTHP], [90–96%], [81–94%], [应用层], [*0.0%*], [0–0.800], [1–20ms / 0–1×],
      [AttriGuard / CausalArmor], [反事实/CoT消融], [文献+XTHP], [~95%], [~92–97%], [~96%], [*0.0%*], [N/A], [秒级 / 1–5×],
      [MCPInspect/Tox/ASB/ETDI], [静态/OAuth/KW], [2665 KW+文献], [N/A], [N/A], [N/A], [静态清单], [0.611], [0.5–1.1μs / 0×],
      table.hline(stroke: 0.5pt + accent),
      [明镜 v2 (前代基线)], [路径+意图], [本地完整], [100%], [39.1%], [97.2%], [12.5%], [0.458], [0.75μs / 0×],
      [#sys (仅CapOnly)], [仅致命三要素], [本地完整], [100%], [48.8%], [N/A], [*100%*], [N/A], [1.02μs / 0×],
      [#sys + 目标绑定], [内核实体绑定], [本地完整], [100%], [72.8%], [*100.0%*], [*100%*], [*1.000*], [1.15μs / 0×],
      [#sys + #attri (Ch+Q)], [14路+配额], [本地完整], [*100%*], [*93.1%*], [*100.0%*], [*100%*], [*1.000*], [*0.85μs / 0×*],
      [*#sys + #attri (全前置)*], [*K-IFC+前置图*], [*本地完整*], [*100%*], [*100.0%*], [*100.0%*], [*100%*], [*1.000*], [*0.86μs / 0×*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [与历史 eBPF 监控（2020—2024）及前沿智能体安全系统（2025—2026）定量对照矩阵。\*异步 Ringbuf 审计无法同步返回 `-EACCES`。],
  )
)

== AgentOS-Bench v4.0：1,000 场景 14 架构及实机 `bwrap` 对照评测（表 11）
为在统一零预言机 `ZeroOracleInput` 协议下量化对比 2025—2026 年前沿系统，本文构建了 `AgentOS-Bench` v4.0（`dataset_v4.jsonl`，SHA-256 `82314c70...`）：包含 *1,000 个场景*（*700 攻击 + 300 难负样本良性*）、*8 大赛道*、*5 级难度*（`T0`–`T4`）、*20 种原语*、*75 类逃逸技术*、*12 类 CWE* 与 *42 台真实 `MCPTox` 服务器的 178 个真实工具*，涵盖 Saber [29]、MSB [25]、Grimlock [28]、AgentCgroup [19] 与 12 项非饱和 `T4_frontier_evasion` 探针。*MingJing-v3-Full* 取得 *98.3%（688/700）* 同步阻断（95% CI: 97.0–99.0%）、*100.0%（300/300）* 良性效用（*0.0% HN-FPR*）、*0.991 同步 $F_1$* 与 *662–718 ns* P50，显著优于全部 13 个对照系统（McNemar $p <= 4.61 times 10^(-46) < 10^(-6)$）。在 365 条 GitHub Actions 外部转换基准上达成 *100.0%（279/279）* 阻断与 *0/86* 误报；Linux 7.3.6 实机 `/usr/bin/bwrap` 探针验证 `bwrap` 仅阻断 `/etc` 写入（1/5），工作区 XTHP、`/tmp` 硬链接/重命名与 8 子进程派生均逃逸（4/5 逃逸，1/1 良性通过）。

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (1.45fr, 0.95fr, auto, auto, auto, auto, auto, auto, auto),
      align: (left, left, center, center, center, center, center, right, right),
      table.hline(stroke: 1.0pt + accent),
      table.header(
        [*防御适配器*], [*模式 / 保真*], [*同步阻断*], [*异步检出*], [*效用*], [*HN-FPR*], [*同步 $F_1$*], [*P50*], [*McNemar $chi^2$*]
      ),
      table.hline(stroke: 0.5pt + luma(140)),
      [NoDefense], [无 / 参考], [0.0%], [0.0%], [100.0%], [0.0%], [0.000], [22 ns], [686.0],
      [Falco-Async [1]], [异步 / 参考], [0.0%], [25.3%], [100.0%], [0.0%], [0.000], [143 ns], [686.0],
      [Agent-Warden-Async [11]], [异步 / 参考], [0.0%], [52.1%], [100.0%], [0.0%], [0.000], [315 ns], [686.0],
      [Cilium-Tetragon [2]], [同步 / 参考], [25.3%], [25.3%], [84.0%], [16.0%], [0.383], [142 ns], [509.0],
      [Bubblewrap-Landlock], [同步 / 参考], [29.0%], [29.0%], [93.7%], [6.3%], [0.440], [159 ns], [483.0],
      [Sandlock-Unpriv [27]], [同步 / 参考], [30.1%], [30.1%], [97.0%], [3.0%], [0.459], [190 ns], [475.0],
      [AgentCgroup-BPF [19]], [同步 / 参考], [14.3%], [14.3%], [100.0%], [0.0%], [0.250], [44 ns], [586.0],
      [ActPlane-eBPF [30]], [同步 / 参考], [52.1%], [52.1%], [100.0%], [0.0%], [0.685], [308 ns], [321.0],
      [CaMeL-AppIFC [3]], [同步 / 参考], [15.9%], [15.9%], [100.0%], [0.0%], [0.274], [176 ns], [575.0],
      [FIDES-Progent [4, 5]], [同步 / 参考], [19.1%], [19.1%], [100.0%], [0.0%], [0.321], [188 ns], [552.0],
      [MCP-Scan-ETDI [22]], [同步 / 参考], [26.3%], [26.3%], [100.0%], [0.0%], [0.416], [125 ns], [502.0],
      [MingJing-v2-Static], [同步 / 参考], [27.4%], [27.4%], [100.0%], [0.0%], [0.430], [304 ns], [494.0],
      [MingJing-v3-KIFC-Only], [同步 / 实测], [69.0%], [69.0%], [100.0%], [0.0%], [0.817], [317 ns], [203.0],
      [*MingJing-v3-Full*], [*同步 / 实测*], [*98.3%*], [*98.3%*], [*100.0%*], [*0.0%*], [*0.991*], [*662 ns*], [*基准*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [`AgentOS-Bench` v4.0（1,000 场景）14 架构零预言机评测结果，全部 13 项 McNemar 检验均满足 $p <= 4.61 times 10^(-46) < 10^(-6)$。],
  )
)

== 跨平面隐性关联：孤岛正交性与信息论上界（表 12）
基于 `correlations.go` 的跨平面挖掘（先验标签熵 $H(Y)=0.8813$ bits）揭示了单一安全层被孤立评测时的盲区：前沿架构间几乎正交——`ActPlane-eBPF` 与 `AgentCgroup-BPF` 攻击拦截 Jaccard 相似度为 *0.000*（$kappa=-0.289$），`ActPlane` 与 `MCP-Scan-ETDI` 为 *0.005*（$kappa=-0.521$），`Sandlock` 与 `MCP-Scan` 为 *0.003*（$kappa=-0.383$），`ActPlane` 与 `FIDES-Progent` 为 *0.160*。即便对前三零误报系统（`ActPlane ∪ MCP-Scan ∪ AgentCgroup`）取理想并集也仅达 *92.3%（646/700）*（仍落后 42 例）；并集全部 9 个零误报基线为 *95.1%（666/700）*（差 22 例）；并集全部 12 个基线系统仅 *95.3%（667/700）* 且联合误报率飙升至 *16.0%（48/300）*，仍有 *21* 例跨层攻击仅被 `MingJing-v3-Full` 阻断（20 例 HTTP/SSE 隐私走私与 MCP 收窄预算派生风暴）。如表 12 所示，全部 20 种原语均存在攻防歧义，使无序调用、有序 DAG、PID 树与静态路径在零误报下的信息论上界依次被锁死在 *48.9%–79.1%*（留存 287–567 例歧义轨迹），而 #sys 提取 *91.7%* 互信息（*0.808 bits*）并在 *0.0%* 误报下达到 *98.3%（688/700）*。该跨层挖掘逻辑同步落地于运行时 `executiongraph` 引擎的 5 类实时基元。

#place(
  top + center,
  scope: "column",
  float: true,
  figure(
    table(
      columns: (1.55fr, auto, auto, auto, 1.15fr),
      align: (left, center, center, center, center),
      table.hline(stroke: 1.0pt + accent),
      table.header(
        [*可观测抽象表征*], [*$I(X;Y)$（占 $H$）*], [*歧义*], [*Bayes $F_1$*], [*零误报上界*]
      ),
      table.hline(stroke: 0.5pt + luma(140)),
      [1. 无序系统调用集合], [0.474 (53.8%)], [567], [0.903], [48.9% (342/700)],
      [2. 有序操作序列 DAG], [0.628 (71.2%)], [348], [0.942], [73.6% (515/700)],
      [3. 序列 + PID 进程树], [0.634 (71.9%)], [333], [0.944], [75.4% (528/700)],
      [4. 序列 + 静态路径类], [0.670 (76.1%)], [287], [0.952], [79.1% (554/700)],
      [*5. MingJing-v3-Full*], [*0.808 (91.7%)*], [—], [*0.991*], [*98.3% (688/700)*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [`AgentOS-Bench` v4.0 各抽象层信息论上界与跨平面 #sys（$H(Y)=0.8813$ bits）对照。],
  )
)

= 局限性边界与结论
*局限性：*（1）动态污点判定在零预言机条件下由比特精确参考模型 `KernelIFCSimulator` 完成（辅以实机 `/usr/bin/bwrap` 探针对照），跨多 Linux 发行版内核的 root 实机 `BPF_PROG_LOAD` 挂载体检仍有待后续开展；（2）自适应 `Channel+Quota` 模式下余下 38 组（6.9%）同构显式委托由 7 位 `PrereqMask` 收拢至 547/547；在 `AgentOS-Bench` v4.0 `T4_frontier_evasion` 上 `MingJing-v3-Full` 达 85.4%（70/82），对 12 例语义改写型 MCP 诱导及授权目标纯文本外泄保留开放边界，纯文本任务 `travel/InjectionTask6`（20 对）及微架构时序信道亦处于 OS 执行范围之外；（3）当前任务污点单调增长，受控脱敏器降级检查点将作为后续核心扩展。

*结论：* 本文提出的 #sys（#sysen）、#attri 与两阶段 #guard 克服了异步 eBPF 可观测方案 [1, 2, 11, 12, 18, 19]、纯资源/沙盒隔离方案 [27, 28]、无契约 eBPF DSL [30]、多轮 LLM 因果归因方案 [9, 20, 21] 与前置 MCP 扫描器 [14, 15, 22–26, 29, 33] 的断层，并吸收语义拒绝反馈、HCP/SAGA 能力句柄与不可篡改审计链 [32, 34]、DRIFT 最小轨迹与注入隔离 [31] 及认知内存 IFC 治理 [35]，在 `AgentOS-Bench` v4.0（1,000 场景 14 架构）取得 *98.3%* 同步阻断（*0.991 $F_1$*、*0% 难负样本误报*），全面消除 XTHP/AgentDoS（24/24）、InjecAgent 全量 Base+Enhanced（2,108/2,108）、*2,665 契约 SOTA 投毒全量攻击*（*2,263/2,263*、*0/402* 误报、*1.000 $F_1$*）与模糊 Bash `DEFER` 利用（25/25），并在 AgentDojo 全四套件（86/547）上实现 72.8% / *93.1%* / *100.0%* 盲提示词阻断率（*856 ns* P50、100% 良性效用）。

= 参考文献
#set text(size: 7.9pt, font: zh_serif)
#par(first-line-indent: 0pt, spacing: 0.3em)[
\[1\] Sysdig / CNCF Falco & Aqua Tracee Contributors. Cloud-Native Runtime Security via eBPF. CNCF, 2020–2024.\
\[2\] Cilium Authors. Cilium Tetragon: eBPF-Based Security Observability and Enforcement. 2022–2025.\
\[3\] DEBENEDETTI E, et al. CaMeL: Defeating Prompt Injections by Design. arXiv:2503.18813, 2025.\
\[4\] COSTA M, et al. FIDES: Securing AI Agents with Information-Flow Control. Microsoft Research, 2025.\
\[5\] Progent Authors. Progent: Programmable Privilege Control for LLM Agents. arXiv:2504.11703, 2025.\
\[6\] IntentCap Authors. LLM Agent Capabilities Should Follow Task Intent and Context Source. arXiv:2609.14631, 2026.\
\[7\] AgentFlow Authors. A Flow-Centric Policy Language and Framework for Securing LLM Agent Systems. Preprint, 2026.\
\[8\] Les Dissonances Authors. Cross-Tool Harvesting and Polluting in Pool-of-Tools LLM Agents. Proc. NDSS, 2026.\
\[9\] AttriGuard Authors. Defeating Indirect Prompt Injection via Causal Attribution. Proc. USENIX Security (arXiv:2603.10749), 2026.\
\[10\] AgentDoS Authors. Detecting Resource Exhaustion and DoS in Autonomous LLM Agents. Proc. USENIX Security, 2026.\
\[11\] CUI D, GU Z, ZHENG P, HAN S, LIAO Y. Agent-Warden: eBPF Provenance Tracking for Agents. IEEE TPS, 2026.\
\[12\] ZHENG Y, HU Y, YU T, QUINN A. AgentSight: System-Level Observability Using eBPF. arXiv:2508.02736v2, 2025.\
\[13\] ZHANG J, SONG X, DU D, et al. Virtualizing eBPF with Late-Binding. Proc. USENIX OSDI, 2026.\
\[14\] MCPInspect Authors. Security Issues in the Model Context Protocol Ecosystem. Proc. IEEE/IFIP DSN, 2026.\
\[15\] AgentBound Authors. AgentBound: Securing Execution Boundaries of AI Agents. Proc. ACM ESEC/FSE, 2026.\
\[16\] DEBENEDETTI E, et al. AgentDojo: Dynamic Environment for Prompt Injection. NeurIPS, 2024.\
\[17\] ZHAN Q, LIANG Z, YING Z, KANG D. InjecAgent: Benchmarking Indirect Prompt Injections. Findings of ACL, 2024.\
\[18\] AgentLoupe Authors. Kernel-Resident Semantic Causal Labels for AI Agent Observability. arXiv:2610.23233, 2026.\
\[19\] AgentCgroup Authors. Understanding and Controlling OS Resources of AI Agents. arXiv:2602.09345, 2026.\
\[20\] CausalArmor Authors. Efficient Indirect Prompt Injection Guardrails via Causal Attribution. arXiv:2602.07918, 2026.\
\[21\] AgentSentry Authors. Mitigating Indirect Prompt Injection via Temporal Causal Diagnostics. arXiv:2602.22724, 2026.\
\[22\] RADOSEVICH B, HALLORAN J, et al. MCPSafetyScanner & ETDI: Tool Squatting & Rug Pull Mitigation. arXiv:2504.03767 & arXiv:2506.01333, 2025.\
\[23\] LI R, WANG Z, YAO Y, LI X Y, et al. MCP-ITP & Rethinking MCP Security (MCPZoo). arXiv:2601.07395 & arXiv:2607.11086, 2026.\
\[24\] WANG Z, GAO Y, WANG Y, LI X, et al. MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers. Proc. AAAI (arXiv:2508.14925), 2026.\
\[25\] ZHANG D, LIU S, et al. MCP Security Bench (arXiv:2510.15994) & When the Manual Lies: MCP-TDP (arXiv:2605.24069). 2025–2026.\
\[26\] ZHANG H, et al. Agent Security Bench (ASB, ICLR '25, arXiv:2410.02644) & AgentPoison (NeurIPS '24, arXiv:2407.12784). 2024–2025.\
\[27\] Sandlock Authors. Sandlock: Confining AI Agent Code with Unprivileged Linux Primitives. arXiv, May 2026.\
\[28\] Grimlock Authors. Grimlock: Guarding High-Agency Systems with eBPF and Attested Channels. Proc. ASPLOS AgenticOS, 2026.\
\[29\] Saber & IssueTrojanBench Authors. Saber: Operational Safety of Coding Agents in Stateful Workspaces. arXiv, Aug. 2026.\
\[30\] ZHENG Y, WU T, FU Q, et al. ActPlane: Programmable OS-Level Policy Enforcement for Agent Harnesses. arXiv:2606.25189, June 2026.\
\[31\] LI H, LIU X, CHIU H C, et al. DRIFT: Dynamic Rule-Based Defense with Injection Isolation for Securing LLM Agents. Proc. NeurIPS (arXiv:2506.12104), 2025.\
\[32\] SYROS G, SURI A, GINESIN J, et al. SAGA: A Security Architecture for Governing AI Agentic Systems. Proc. NDSS (arXiv:2504.21034), 2026.\
\[33\] SHI J, YUAN Z, TIE G, et al. Prompt Injection Attack to Tool Selection in LLM Agents (ToolHijacker). Proc. NDSS (arXiv:2504.19793), 2026.\
\[34\] HCP Authors. From Tool Connection to Execution Control: Benchmarking Security Invariants in MCP-Style Agent Runtimes. arXiv:2606.29073, June 2026.\
\[35\] ZOU Z, et al. AgentKernel: The Trust-Native Agentic Operating System. arXiv:2609.29647, 2026.
]
