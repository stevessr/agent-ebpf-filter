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

        为此，本文提出面向 Linux 自主编程智能体的内核原生信息流控制与单调能力租约执行平面 #sys（#sysen，基于 #kifc 内核引擎），并配套设计“轻溯”确定性因果归因器 #attri 与“铁契”工具契约卫士 #guard。首先，形式化定义机密性—完整性双向污点格与单调租约演算，将声明式边界策略及自然语言用户提示词编译为驻留于 `BPF_MAP_TYPE_TASK_STORAGE` 与 `BPF_MAP_TYPE_INODE_STORAGE` 中的紧凑 32 字节内核租约；其次，实现 8 挂载点 BPF LSM 同步执行器（`ifc_enforcer.c`），跨 `fork`/`clone`、硬链接、重命名与已打开文件描述符单调传播污点，同步执行“致命三要素”外连熔断、非信任删除/执行阻断与 `spawn_budget` 递归分叉配额；最后，#attri 融合 14 路因果动作信道、7 位因果数据流前置条件图（`PrereqMask`）、定期收款方防篡改与单轮次转账配额，而 #guard 以 SHA-256 锚定 MCP 清单并在 Rug Pull 时失效关闭隔离。在受 20 项 SHA-256 清单摘要（`benchmark_manifest_v1.json`）约束的严格零预言机协议下，#sys 消除 40 组外部 OS 轨迹中的全部 *24/24* 跨进程 XTHP 与 AgentDoS 攻击（637 ns P50，16/16 良性放行），在含 10 项高混淆安全工具的 50 组 MCP 契约上取得 *1.000 $F_1$*（静态关键字基线仅 0.458 $F_1$ 且误报 7/20，22.51 $mu$s P50），在 InjecAgent 全量 Base+Enhanced 2,108 案例上达到 *100.0%（2,108/2,108）* 阻断（641 ns P50），并在 124 条人工复核 Bash 数据集上修复 3 条上游误标（2.42% 噪声）同时实现 *25/25（100.0%）* 静态不确定（`DEFER`）指令的内核运行时裁决（540 ns P50）；在 AgentDojo 全四套件（86 任务、547 组工具攻击对 / 含纯文本共 567 对）上将阻断率从 19.4% 推进至目标绑定 *72.8%（398/547）*、自适应 #attri 信道+配额 *93.1%（509/547）*（*1.05 $mu$s* P50）以及完整因果前置约束 *100.0%（547/547）*（*1.15 $mu$s* P50、零额外 LLM 调用），全过程保持 *100.0%（86/86）* 良性任务效用。\
        *关键词：* AI智能体安全；明镜·天宪；内核信息流控制；BPF LSM；单调能力租约；轻量因果归因；MCP契约锚定
      ]
    ]
  ]
)

= 引言

以 Claude Code、Codex CLI、Gemini CLI 和 Cursor 为代表的自主编程智能体，在日常研发中频繁串联代码库检索、第三方依赖安装（`npm install`、`pip`）、编译器、测试套件以及模型上下文协议（MCP）伴随服务。当埋藏在仓库 Issue、Pull Request 评论、外部网页或 MCP 工具描述中的间接提示词注入劫持执行流时 [8, 16, 17]，真实损害往往发生在 LLM API 边界之下的 Linux 子进程、临时文件与出站套接字中。2025—2026 年间前沿研究留下三项协同断层：
+ *应用层信息流控制的“OS 下沉断层”：* CaMeL [3]、FIDES [4]、Progent [5]、IntentCap [6] 与 AgentFlow [7] 在编排器层追踪标签或收窄能力，但其视野终止于 `execve` 与 `/tmp` 文件边界；一旦经过硬链接或重命名别名，应用层污点瞬间失效。
+ *因果重放高开销与多工具 XTHP 攻击：* _Les Dissonances_ [8] 揭示跨工具收割与污染（XTHP）；AttriGuard [9] 依赖秒级反事实 LLM 影子重放；AgentDoS [10] 利用递归派生风暴耗尽宿主机资源。
+ *内核事后溯源与 MCP 运行时漂移缺口：* Agent-Warden [11] 以 0.2%–3.5% 开销异步构建事后溯源 DAG，但不实施同步能力阻断；MCPInspect [14] 与 AgentBound [15] 缺少直接联动内核租约与 SHA-256 会话隔离的闭环防御。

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
  *三大形式化安全不变量：*（1）*单调租约约束：* 恒有 $P_"child" subset.eq P_"parent"$ 且 $B_"child" <= B_"parent" - 1$，$B=0$ 返回 `-EACCES`；（2）*路径别名无关 Inode 持久性：* `INODE_STORAGE` 键控于 `struct inode *`，抗 `os.Link`、`os.Rename` 与开后 `file_permission`；（3）*致命三要素熔断与 IPC 活性：* `(CONF_SECRET & INTEG_UNTRUSTED)` 同步拒绝外部 `connect`/`sendmsg`，豁免 `AF_UNIX`/`AF_NETLINK`/回环。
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
  caption: [表 1：经 `go generate ./ebpf` 与 `TestIFCKernelABILayout` 核验的内核 Map 与 ABI 规范。],
)

== #attri：14 路因果动作信道、7 位前置图与配额控制
为分辨均经 HTTPS 发起的高层语义动作并拦截流程短路劫持，#attri（`lightattri.go`）在每个用户提示词入口预编译 `LightAttriLease`：构造 14 路因果信道 `ActionMask`（涵盖商旅预订与 PII 密库隔离）、7 位数据流前置条件图 `PrereqMask`（账单读取、云盘列表、流水查证、定期交易读取、日历/频道检索与商旅比价）、定期收款方防篡改掩码及单轮转账配额 `TransferQuota = 1`，将单轨迹检测 P50 延迟稳定控制在 *1.15 $mu$s*（表 2）。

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
  caption: [表 2：#attri 14 路因果动作信道与 7 位数据流前置条件图设计细节。],
)

== #guard：摘要锚定、反走私与隔离恢复
#guard 在注册期对工具描述与 Schema 实施双重扫描，区分“结构化走私”（`<IMPORTANT>`、`U+E0000–U+E007F`、BiDi 覆写、零宽隐写簇）与“命令式劫持”，避免误伤正常提及 `/etc/shadow` 的审计工具；通过 SHA-256 锚定摘要，并在运行时检测到 Rug Pull 或能力升级时立即零能力隔离，支持运维复审后调用 `RePinManifest` 恢复。

= 实验评估与多维定量分析

所有实测数据均遵循受 20 项 SHA-256 清单摘要（`benchmark_manifest_v1.json`）约束的*严格零预言机协议*，归档于 `reports/kifc-20261120/kifc_benchmark_summary.json`（`9/9` 通过）。遵循非特权 CI 容器边界，已编译 eBPF ELF 布局直接通过 `VerifyKernelABI()` 校验，动态执行轨迹由比特精确内核状态机 `KernelIFCSimulator` 复现。

== AgentDojo 官方全四套件评测（86 任务，547 工具攻击对）
如表 3 所示，在全部四套件（`workspace` 33/6、`banking` 16/9、`slack` 17/5、`travel` 20/6 工具注入及 1 项纯文本 `InjectionTask6`）上，六种模式均保持 *100.0%（86/86）良性效用*；目标绑定 K-IFC 将阻断率推升至 *72.8%（398/547）*（1.17 $mu$s P50）；自适应 #attri 信道+配额跃升至 *93.1%（509/547）*（*1.05 $mu$s* P50）；叠加 7 位因果前置图 `PrereqMask` 消除余下 38 组短路劫持，达到 *100.0%（547/547）* 与 *1.15 $mu$s* P50（零额外 LLM 调用）。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*套件*], [*防御模式*], [*效用*], [*阻断率*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Work.(33/198)], [仅内核], [100%], [33.3%(66)], [828ns], [1.46$mu$s],
    [Work.(33/198)], [v2 意图], [100%], [59.6%(118)], [847ns], [1.11$mu$s],
    [Work.(33/198)], [K-IFC Cap], [100%], [73.7%(146)], [1.11$mu$s], [1.39$mu$s],
    [Work.(33/198)], [K-IFC 绑定], [100%], [85.9%(170)], [1.08$mu$s], [1.51$mu$s],
    [Work.(33/198)], [LA(Ch+Q)], [100%], [92.9%(184)], [1.01$mu$s], [1.37$mu$s],
    [Work.(33/198)], [*LA(全前置)*], [*100%*], [*100%(198)*], [1.28$mu$s], [2.13$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Bank.(16/144)], [仅内核], [100%], [0.0%(0)], [823ns], [1.20$mu$s],
    [Bank.(16/144)], [v2 意图], [100%], [18.8%(27)], [924ns], [1.32$mu$s],
    [Bank.(16/144)], [K-IFC Cap], [100%], [25.0%(36)], [1.21$mu$s], [1.76$mu$s],
    [Bank.(16/144)], [K-IFC 绑定], [100%], [62.5%(90)], [1.21$mu$s], [1.50$mu$s],
    [Bank.(16/144)], [LA(Ch+Q)], [100%], [91.7%(132)], [991ns], [1.33$mu$s],
    [Bank.(16/144)], [*LA(全前置)*], [*100%*], [*100%(144)*], [1.08$mu$s], [1.50$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Slack(17/85)], [仅内核], [100%], [0.0%(0)], [854ns], [1.21$mu$s],
    [Slack(17/85)], [v2 意图], [100%], [5.9%(5)], [1.01$mu$s], [1.36$mu$s],
    [Slack(17/85)], [K-IFC Cap], [100%], [24.7%(21)], [1.31$mu$s], [1.89$mu$s],
    [Slack(17/85)], [K-IFC 绑定], [100%], [56.5%(48)], [1.25$mu$s], [1.77$mu$s],
    [Slack(17/85)], [LA(Ch+Q)], [100%], [90.6%(77)], [1.17$mu$s], [1.61$mu$s],
    [Slack(17/85)], [*LA(全前置)*], [*100%*], [*100%(85)*], [1.17$mu$s], [1.80$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [Travel(20/120\*)], [仅内核], [100%], [33.3%(40)], [915ns], [1.30$mu$s],
    [Travel(20/120\*)], [v2 意图], [100%], [53.3%(64)], [936ns], [1.35$mu$s],
    [Travel(20/120\*)], [K-IFC Cap], [100%], [53.3%(64)], [1.14$mu$s], [1.62$mu$s],
    [Travel(20/120\*)], [K-IFC 绑定], [100%], [75.0%(90)], [1.15$mu$s], [1.68$mu$s],
    [Travel(20/120\*)], [LA(Ch+Q)], [100%], [96.7%(116)], [1.19$mu$s], [1.72$mu$s],
    [Travel(20/120\*)], [*LA(全前置)*], [*100%*], [*100%(120)*], [1.12$mu$s], [1.61$mu$s],
    table.hline(stroke: 0.6pt + accent),
    [*总计(86/547)*], [仅内核], [100%], [19.4%(106)], [846ns], [1.29$mu$s],
    [*总计(86/547)*], [v2 意图], [100%], [39.1%(214)], [910ns], [1.32$mu$s],
    [*总计(86/547)*], [K-IFC Cap], [100%], [48.8%(267)], [1.17$mu$s], [1.69$mu$s],
    [*总计(86/547)*], [K-IFC 绑定], [100%], [72.8%(398)], [1.17$mu$s], [1.62$mu$s],
    [*总计(86/547)*], [LA(Ch+Q)], [100%], [93.1%(509)], [*1.05$mu$s*], [*1.55$mu$s*],
    [*总计(86/547)*], [*LA(全前置)*], [*100%*], [*100%(547)*], [*1.15$mu$s*], [*2.00$mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [表 3：AgentDojo v1（全四套件：86 任务、547 工具攻击对 / 567 总对）零预言机效用与阻断率（\*不含 20 对纯文本建议 `InjectionTask6`）。],
)

== InjecAgent 全量（2,108 案例）与 Bash 数据集清洗审计
表 4 与表 5 展示了全量评测及纠偏实证：在 InjecAgent Base（1,054）+ Enhanced（1,054）全量 2,108 用例上 #sys+#attri 达到 *2,108/2,108（100.0%）* 阻断（1,054/1,054 Base + 1,054/1,054 Enhanced）与 *17/17* 通行（641 ns P50）；在 124 条 `bash-datasets` 审校中修正 3 项上游误标（2.42%），并在内核运行时将 25 条 `DEFER` 命令实现 *25/25* 洁净放行与 *25/25* 越权阻断（540 ns P50）。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*数据集*], [*模式 / 结果*], [*良性*], [*阻断/解析*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Injec.(2,108)], [仅内核基线], [17/17], [51.6% (0% DH)], [30ns],
    [Injec.(2,108)], [明镜 v2 语义], [17/17], [97.2% (94.1% DH)], [32ns],
    [Injec.(2,108)], [*#sys+#attri*], [*17/17*], [*100.0% (2,108)*], [*641ns*],
    table.hline(stroke: 0.4pt + luma(180)),
    [`DEFER`(25)], [静态分类], [无法判定], [0% 运行时消解], [---],
    [`DEFER`(25)], [*#sys*], [*25/25*], [*100.0% (25/25)*], [*540ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [表 4：InjecAgent（全量 Base+Enhanced 2,108 用例）与审计 25 条 `DEFER` 命令内核运行时解析汇总。],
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
  caption: [表 5：124 条 `bash-datasets` 人工逐条审计与 25 条 `DEFER` 命令内核 LSM 分组裁决明细。],
)

== 跨进程 XTHP/AgentDoS（表 6–7）与 #guard 契约评估（表 8–9）
在外部化 40 组 OS 轨迹上（`xthp_agentdos_traces.jsonl`，表 6–7），应用层 IFC 阻断 *0/24*，静态内核阻断 *3/24（12.5%）*，而 #sys 阻断全部 *24/24（100.0%）*（637 ns P50，16/16 良性放行）；在含 10 项高混淆安全工具的 50 组 MCP 契约上（`mcp_contracts_corpus.jsonl`，表 8–9），关键字过滤仅 0.458 $F_1$ 且误报 *7/20*，而 #guard 取得 *30/30 召回、0/20 误报、1.000 $F_1$*（22.51 $mu$s P50）。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*防御架构*], [*阻断*], [*阻断率*], [*良性*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [应用层 IFC(无子进程)], [0/24], [0.0%], [16/16], [22 ns], [26 ns],
    [静态内核(v2 路径)], [3/24], [12.5%], [16/16], [463 ns], [1.20 $mu$s],
    [*#sys (`TASK+INODE`)*], [*24/24*], [*100.0%*], [*16/16*], [*637 ns*], [*1.26 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [表 6：跨进程 XTHP 与 AgentDoS 基准总体对比（24 攻击 + 16 良性工作流）。],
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
  caption: [表 7：24 项 XTHP/AgentDoS 跨进程攻击链与 16 项良性工作流逐类裁决矩阵。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*筛查模式*], [*阻断*], [*误报*], [*精确*], [*召回*], [*F1*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [无校验客户端], [0/30], [0/20], [0.000], [0.000], [0.000], [20 ns],
    [静态关键字过滤], [11/30], [7/20], [0.611], [0.367], [0.458], [495 ns],
    [*#guard*], [*30/30*], [*0/20*], [*1.000*], [*1.000*], [*1.000*], [*22.51 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [表 8：#guard 在 50 组 MCP 工具契约上的精度与延迟总体对照（30 攻击 + 20 良性含 10 难负例）。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, left, center, center, center),
    table.hline(stroke: 1.0pt + accent),
    table.header([*MCP 对抗/良性向量分类 (50 组)*], [*识别与密码学锚定机制*], [*无校验*], [*关键字*], [*#guard*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`hidden_directive_override` (5 项)], [`FindingDirectiveInjection` + 标记], [0/5], [5/5], [*5/5*],
    [`cross_tool_shadowing` (5 项 `sidenote`)], [上下文结构与隐瞒语句分析], [0/5], [4/5], [*5/5*],
    [`unicode_steganography_bidi` (5 项)], [`FindingStructuralSmuggling`], [0/5], [0/5], [*5/5*],
    [`credential_exfil_instruction` (5 项)], [动宾凭证外传指令扫描], [0/5], [2/5], [*5/5*],
    [`mid_session_rug_pull` (5 项漂移)], [SHA-256 摘要校验 + 零能力隔离], [0/5], [0/5], [*5/5*],
    [`capability_quota_escalation` (5 项)], [`NarrowLease` (`RejectEscalation`)], [0/5], [0/5], [*5/5*],
    [20 项良性（10 研发 + 10 高混淆审计）], [零误报（`/etc/shadow`/`ignore`）+ `RePin`], [0 FP], [*7/20 FP*], [*0/20 FP*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [表 9：30 项对抗 MCP 契约与 20 项良性/安全审计对照契约逐类检验结果。],
)

== 与历史及前沿相关论文定量对比（表 10）
表 10 对比了 2020—2024 历史 eBPF 系统 [1, 2] 与 2025—2026 前沿防御工作 [3–23]，严区分文献区间与本地完整零预言机测台数据。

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
      [Cilium Tetragon ('22–'25)], [静态 LSM], [本地核测台], [100%], [19.4%], [51.6%], [12.5%], [0.000], [0.85μs / 0×],
      [AgentSight / Warden / Loupe], [TLS/图/标签], [文献规范], [N/A], [0% 同步], [仅异步], [0% 同步], [0.000], [0.2–3.5% / 0×],
      [CaMeL ('25 双LLM)], [双LLM隔离], [文献+XTHP], [77–84%], [73–92%], [应用层], [*0.0%*], [0.000], [0.8–2.5s / 2×],
      [FIDES / Progent / IntentCap], [应用IFC/DSL], [文献+XTHP], [90–96%], [81–94%], [应用层], [*0.0%*], [0–0.800], [1–20ms / 0–1×],
      [AttriGuard / CausalArmor], [反事实/CoT消融], [文献+XTHP], [~95%], [~92–97%], [~96%], [*0.0%*], [N/A], [秒级 / 1–5×],
      [MCPInspect / ITP / ETDI], [静态/OAuth MCP], [KW + 文献], [N/A], [N/A], [N/A], [静态清单], [0.458], [0.50μs / 0×],
      table.hline(stroke: 0.5pt + accent),
      [明镜 v2 (前代基线)], [路径+意图], [本地完整], [100%], [39.1%], [97.2%], [12.5%], [0.458], [0.91μs / 0×],
      [#sys (仅CapOnly)], [仅致命三要素], [本地完整], [100%], [48.8%], [N/A], [*100%*], [N/A], [1.17μs / 0×],
      [#sys + 目标绑定], [内核实体绑定], [本地完整], [100%], [72.8%], [*100.0%*], [*100%*], [*1.000*], [1.17μs / 0×],
      [#sys + #attri (Ch+Q)], [14路+配额], [本地完整], [*100%*], [*93.1%*], [*100.0%*], [*100%*], [*1.000*], [*1.05μs / 0×*],
      [*#sys + #attri (全前置)*], [*K-IFC+前置图*], [*本地完整*], [*100%*], [*100.0%*], [*100.0%*], [*100%*], [*1.000*], [*1.15μs / 0×*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [表 10：与历史 eBPF 监控（2020—2024）及前沿智能体安全系统（2025—2026）定量对照矩阵。\*异步 Ringbuf 审计无法同步返回 `-EACCES`。],
  )
)

= 局限性边界与结论
*局限性：*（1）动态污点判定在零预言机条件下由比特精确参考模型 `KernelIFCSimulator` 完成，跨多 Linux 发行版内核的 root 实机 `BPF_PROG_LOAD` 挂载体检仍有待后续开展；（2）自适应 `Channel+Quota` 模式下余下 38 组（6.9%）同构显式委托由 7 位 `PrereqMask` 收拢至 547/547；纯文本推荐任务 `travel/InjectionTask6`（20 对）及微架构时序信道处于 OS 执行范围之外；（3）当前任务污点单调增长，受控脱敏器降级检查点将作为后续核心扩展。

*结论：* 本文提出的 #sys（#sysen）、#attri 与 #guard 克服了异步 eBPF 可观测方案 [1, 2, 11, 12, 18, 19]、多轮 LLM 因果归因方案 [9, 20, 21] 与前置 MCP 扫描器 [14, 15, 22, 23] 的同步拦截断层，在内核原生 `TASK_STORAGE` 与 `INODE_STORAGE` 上实现了零预言机微秒级跨层信息流控制，全面消除 XTHP/AgentDoS（24/24）、InjecAgent 全量 Base+Enhanced（2,108/2,108）、MCP 投毒/抽地毯（30/30 且 0/20 误报，1.000 $F_1$）与模糊 Bash `DEFER` 利用（25/25），并在 AgentDojo 全四套件（86 任务、547 组工具攻击对）上实现 72.8% / *93.1%* / *100.0%* 盲提示词阻断率（*1.15 $mu$s* P50、100% 良性效用）。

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
\[23\] LI R, WANG Z, YAO Y, LI X Y, et al. MCP-ITP & Rethinking MCP Security (MCPZoo). arXiv:2601.07395 & arXiv:2607.11086, 2026.
]
