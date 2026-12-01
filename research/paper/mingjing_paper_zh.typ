// ============================================================================
// 明镜·玄枢（MingJing-Sentinel / 明镜高悬）：基于 eBPF 的自主编程智能体
// 跨层行为归因、结果感知语义检测与多层内核强制控制方法
//
// Typst 中文完整十三表版（适用于《信息安全学报》《软件学报》《计算机研究与发展》）
// 编译命令：typst compile mingjing_paper_zh.typ mingjing_paper_zh_typst.pdf
// ============================================================================

#let zh_serif = ("Libertinus Serif", "Noto Serif CJK SC")
#let zh_sans = ("Noto Sans CJK SC", "DejaVu Sans")
#let zh_mono = ("DejaVu Sans Mono", "Noto Sans Mono CJK SC")

#let sys = text(font: zh_sans, weight: "semibold")[明镜·玄枢]
#let sysen = text(font: zh_sans, weight: "semibold")[MingJing-Sentinel]
#let sysold = text(font: zh_sans, weight: "semibold")[明镜高悬]

#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "明镜·玄枢：基于 eBPF 的自主编程智能体跨层行为归因、结果感知语义检测与多层内核强制控制方法",
  author: ("匿名作者",),
)

#set page(
  paper: "a4",
  margin: (top: 2.0cm, bottom: 2.0cm, left: 1.75cm, right: 1.75cm),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, font: zh_serif, fill: luma(90))
      #sys（#sysen / #sysold）：基于 eBPF 的智能体跨层行为归因与多层安全控制
      #h(1fr)
      《信息安全学报》/《软件学报》学术论文稿（Typst 十三表完整版）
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
  inset: (x: 3.1pt, y: 2.2pt),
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
        双盲评审预备稿 · 智能体跨层可观测性、取证审计与多层内核控制全栈研究
      ]
      #v(0.2em)
      #text(size: 14.5pt, weight: "bold", font: zh_sans, fill: luma(15))[
        #sys（#sysen）：基于 eBPF 的自主编程智能体跨层行为归因、\
        结果感知语义检测与多层内核强制控制方法
      ]
      #v(0.35em)
      #text(size: 9.5pt, font: zh_serif)[匿名作者 / 项目研究组] \
      #text(size: 8.3pt, fill: luma(80), font: zh_serif)[
        （投稿《信息安全学报》/《软件学报》专刊及双盲审稿预备稿 · 基于 2,700 万次实测与 13 组完整数据表）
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
      #text(size: 8.4pt)[
        基于大语言模型（LLM）的自主编程智能体（如 Claude Code、Codex、Gemini CLI）与模型上下文协议（MCP）工具链能够将自然语言指令转化为跨解释器、Shell、构建工具与外部网络的复杂操作系统动作。然而，现有防护体系存在显著的*“语义—执行鸿沟”*：应用层护栏无法观测脱离运行时框架的派生子进程；传统 eBPF 监控工具（Falco、Tetragon）缺乏 `agent_run_id` 与 `tool_call_id` 边界，并发调用同名程序时极易误归因。

        针对上述挑战，本文设计、实现并评估了自主编程智能体跨层观测与多层控制系统——*#sys（#sysen / #sysold）*。首先，提出*三模态显式上下文接入与有界归因架构*，融合 Python/Node.js PID 适配器、10 类主流智能体 CLI 原生钩子及 `SO_PEERCRED` 鉴权 UDS 包装器，在默认关闭高风险 TLS 明文劫持下实现内核事件跨层归因；其次，构建*面向取证完整性的遥测与结果感知语义检测管线*，提出早于 `bpf_ringbuf_reserve()` 的 CPU 本地序号链以精确区分内核缓冲区满溢与用户态丢失，结合 SHA-256 哈希链、返回值校验的跨智能体文件争用检测（`MULTI_AGENT_FILE_CONTENTION`）与审计优先的 Web-Shell 规则；最后，建立*解耦的三层确定性控制与提示词外 HTTP 隐私网关*，协同 Wrapper 策略、`LPM_TRIE` CIDR IPv4/IPv6 网络沙箱与集成 `bpf_d_path`、基名和 `(s_dev, i_ino)` 持久化 inode 防绕过的 14 挂载点 BPF LSM 控制，并提出防泄漏 `grouped_behavior_v1` 评估协议。在 100 周期、18 类系统调用共 2,700 万次微基准中，eBPF 钩子平均耗时变化为 *$-0.95%$*（单次 $< 60$ ns）；在 1,054 项 Base InjecAgent 用例与 427 项三套件 AgentDojo 攻击对上分别实现 *97.2%* 与 *92.3%* 检出率及 *100.0%* 效用（在配套 v3 `MingJing-Aegis + LightAttri` 零神谕内核扩展原型上达到全四套件 AgentDojo *547* 对 *93.1%–100.0%* 与全量 Base+Enhanced InjecAgent *2,108/2,108（100.0%）* 同步阻断）。\
        *关键词：* AI智能体安全；明镜·玄枢；eBPF；BPF LSM；跨层行为归因；隐私网关；数据泄漏审计
      ]
    ]
  ]
)

= 引言

以 Claude Code、Codex CLI、Gemini CLI、Cursor 等为代表的自主编程智能体与 MCP 插件已在研发工作站与 CI 节点广泛部署。当嵌入 Issue、Pull Request 或网页中的间接提示词注入劫持执行流时 [8, 9, 11]，只读审查任务可能在底层派生子进程、窃取 `~/.ssh/id_rsa` 与 `.env` 或建立反向 Shell。现有安全工具难以同时回答*声明意图、进程事实、资源足迹与控制/证据边界*四个核心问题：应用层弹窗止步于 `execve`；Falco [2]、Tetragon [3]、Tracee [4] 缺乏语义上下文且在并发同名进程中误归因严重；AgentSight [5] 常驻 TLS 明文捕获带来严峻隐私风险；Agent-Warden [6]、AgentLoupe [12] 与 AgentCgroup [13] 分别聚焦异步溯源 DAG、语义标签或 cgroup 资源控制，CausalArmor [14] 与 MCP-ITP [15] 揭示了因果偏移与隐式 MCP 投毒，但均缺少多模态同步阻断与提示词外隐私网关。

本文在前期原型基础上完成 2,700 万次微基准与四大公开基准 13 组完整定量实证，主要贡献包括：（1）三模态上下文接入与四级有界归因算法；（2）早于缓冲区预留的 Pre-Reserve 丢包溯源链与结果感知语义规则；（3）Wrapper + LPM CIDR `cgroup` + 14 挂载点 inode BPF LSM 三层解耦控制与 RFC 6901 HTTP 隐私网关；（4）4 大公开基准、5 模型防泄漏对比、跨语料零重叠迁移及 8 类内核绕过矩阵核验。

= 威胁模型与研究定位

系统保护工作区源码、宿主机凭证（`~/.ssh`、`.env`、`/etc/shadow`）、工作区外文件系统、出站网络及审计链完整性，防御间接注入、恶意依赖/MCP、被劫持 PHP/Python/Node Web 工作进程派生 Shell、并发文件争用/Fork 风暴及 HTTP/JSON 重复键与 `taskHistory` 隐私外泄。*显式非目标边界：* 假设 Linux 内核与特权守护进程可信；（1）不防御 root 级攻击者；（2）`cgroup`/LSM 映射表不等同于 L7 DNS/SNI 防火墙或递归目录树沙箱；（3）不回溯切断既有 TCP 连接或既建可写 `mmap` 映射。

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    grid(
      columns: (1fr, 14pt, 1.05fr, 14pt, 1.1fr, 14pt, 1.05fr),
      align: (left, center + horizon, left, center + horizon, left, center + horizon, left),
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *1. 三模态上下文接入*\
        • *PID 适配器：* Python / Node.js\
        • *CLI 原生钩子：* Claude, Codex, Gemini, Copilot, Kiro, Pi, Oh-My-Pi, Augment, Antigravity, ZCode\
        • *UDS 包装器：* `SO_PEERCRED`
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *2. eBPF 内核采集*\
        • *Tracepoint 追踪：* 9 大系统调用族\
        • *Pre-Reserve 序号：* `(gen, cpu, seq, t_mono)`\
        • *可选 TLS Uprobes：* 默认关闭（5 协议栈）
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *3. 归因关联与取证审计*\
        • *四级有界归因：* PID $arrow$ 受约束父链 $arrow$ cgroup $arrow bot$\
        • *结果感知告警：* 10 类规则 + Web-Shell\
        • *防篡改存储：* 4 级脱敏 + SHA-256 链
      ],
      [$==>$],
      block(fill: rgb("#f8fafc"), stroke: 0.6pt + accent, inset: 5pt, radius: 2pt)[
        #set text(size: 7.4pt, font: zh_serif)
        *4. 多层执行控制与 UI*\
        • *内核硬阻断：* `cgroup/connect,sendmsg` (LPM); 14-Hook BPF LSM\
        • *隐私网关：* RFC 6901 + 还原\
        • *可视化：* WebUI / Renew / TUI / MCP
      ]
    ),
    caption: [#sys（#sysen / #sysold）四层解耦架构：融合三模态上下文接入、Pre-Reserve 内核取证遥测、结果感知检测与多层强制控制。],
  )
)

= 系统架构、取证级遥测与多层控制

== 三模态接入与四级有界归因
结合语言运行时适配器、10 类主流 CLI 原生钩子与基于 `SO_PEERCRED` 的 UDS 包装器，系统按“当前 PID $arrow$ 启动时间约束的可信父进程 $arrow$ cgroup v2 $arrow$ 保留未归因”四级算法归因 9 类系统调用 Tracepoint 事件，严禁 bare `comm` 误归因并在桌面端标注启发式节点为 `subagent-candidate`。

== Pre-Reserve 丢包溯源与结果感知规则
在 `bpf_ringbuf_reserve()` *之前*分配 CPU 本地序号 `kernel_sequence`，预留失败即递增 `pending_dropped_events` 并随下一条事件传出 `(kernel_audit_generation, kernel_dropped_since_last, kernel_reserve_failures_total)`，以 C `_Static_assert`、Go `unsafe.Offsetof` 与校验器加载保障 ABI 一致。单调时钟 `probe_timestamp_ns` 与 SHA-256 哈希链（`VerifyAuditChain`）共同夯实取证链。表 1 与表 2 详列 10 类结果感知告警与审计优先 Web-Shell 判定准则。

#block(
  width: 100%,
  fill: rgb("#f7f9fc"),
  stroke: (left: 2pt + accent),
  inset: (x: 6pt, y: 4pt),
)[
  #set text(size: 8.1pt, font: zh_serif)
  *形式化归因模型与核心性质汇总：*\
  *定义 1（有界跨层归因映射 $cal(A)(e)$）：* 对内核事件 `("pid", "ppid", "cgroup_id", t_mono)` 按直连时间戳 PID $arrow$ 受创建时间约束父链 $arrow$ cgroup v2 $arrow bot$（未归因）四级求解。\
  *定理 1–2（归因防复用与取证链完备性）：* 进程创建时间校验彻底阻断退出 PID 复用错绑与裸 `comm` 误判；早于预留的序号分配将序列缺口无歧义归为内核满溢或用户态丢失，SHA-256 链保证事后防篡改。\
  *算法 1：* 原子递增预分配 `seq_c` $arrow$ 求解 $cal(A)(e)$ $arrow$ 基于 `retval >= 0`/`bytes > 0` 判定 10 类语义规则 $arrow$ Wrapper、`cgroup` LPM 与 14 钩子 BPF LSM 同步硬拦截。
]

#figure(
  table(
    columns: (auto, 1fr),
    align: (left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*告警代码*], [*核心触发语义与证据要求（与内核同步硬阻断严格解耦）*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`SECRET_ACCESS`], [读取或尝试访问 `.ssh`、`.env`、`/etc/shadow` 等敏感凭证],
    [`SEMANTIC_MISMATCH`], [声明工具意图（如只读检索）与实际 OS 变更动作冲突],
    [`UNEXPECTED_NETWORK_EGRESS`], [未声明网络需求的工具发生外部网络连接],
    [`UNEXPECTED_CHILD_PROCESS`], [派生未在信任链注册的异常子进程（如 `curl`、`ssh`）],
    [`TOOL_BEHAVIOR_DRIFT`], [工具执行轨迹偏离基线模式（如 `chmod +x` 后立即 `execve`）],
    [`SUSPICIOUS_SHELL_PIPELINE`], [含危险管道或重定向的 Shell 命令（如 `curl | sh`、`/dev/tcp`）],
    [`WORKSPACE_ESCAPE`], [越权读写当前工作空间（`cwd`）以外的宿主机目录],
    [`TOKEN_EXFIL_RISK`], [读取敏感凭证后紧随向外部端点发起外发连接],
    [`RESOURCE_WASTING_LOOP`], [短周期内进程分叉风暴或高频重复外部请求循环],
    [`MULTI_AGENT_FILE_CONTENTION`], [两个不同根 Agent 在 15 s 内对同一 `(container_id, path)` 执行正字节成功写],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [用户态关联引擎（`alerts_semantic.go`）合成的 10 类语义安全告警矩阵。],
)

#figure(
  table(
    columns: (auto, 1fr, 1fr),
    align: (left, left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*规则代码*], [*正向父进程 Web 服务证据*], [*良性排除条件（零误报）*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`PHP_WEB_SHELL`], [`php-fpm`、`php-cgi`、PHP 内置服务、`artisan serve`], [`php artisan queue:work` 等 CLI 任务],
    [`PYTHON_WEB_SHELL`], [`uvicorn`、`gunicorn`、`hypercorn`、`daphne`、Flask/FastAPI/Django `runserver`], [`python -m pytest` 与普通 `python app.py`],
    [`JS_WEB_SHELL`], [Node/Bun/Deno/`tsx`/`ts-node` 服务入口；Next/Nuxt/Nest HTTP 启动命令], [`node scripts/build.js`、`shellcheck` 等],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [审计优先 Web 服务派生 Shell 检测（`web_shell.go`）正向证据与零误报约束。],
)

== 三层解耦控制、提示词外隐私与 ML 数据净化
表 3 汇总了六类控制与观测平面的挂载点与边界。内核态联合部署 `cgroup/connect4,6 + sendmsg4,6`（支持 `LPM_TRIE` IPv4/IPv6 CIDR 与 `::ffff:` 双栈归一化）及 14 挂载点 BPF LSM（`bprm_check_security`、`file_*` 及 9 个 inode 钩子），通过 `bpf_d_path` 与持久化 `(s_dev, i_ino)` 映射表阻止 `os.Link` 硬链接与 `os.Rename` 原子替换绕过；异步 ML 风险反馈受双门控约束。HTTP 隐私网关拒绝重复 JSON 键、禁用 `taskHistory` 导出并实现 RFC 6901 指针局部还原与 Luhn 校验；ML 管线则修复 `grouped_behavior_v1` 零泄漏、`/etc` 保留、类型化伪名、`f[30]/f[31]/f[59]` 及训练边界 `[0,1]` 裁剪（`clampFeatures01`）。

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (auto, auto, auto, 1fr, 1.1fr, 1.15fr),
      align: (left, left, left, left, left, left),
      table.hline(stroke: 1.0pt + accent),
      table.header([*安全平面*], [*位置*], [*模式*], [*挂载点 / 入口*], [*匹配键与动作*], [*显式能力边界*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [1. Wrapper 策略], [用户态], [同步], [`agent-wrapper` via UDS], [精确 `comm` + 正则 $arrow$ 放行/阻断/重写], [仅覆盖经包装器调用的命令],
      [2. 跟踪进程名], [eBPF], [异步], [`tracked_comms` Map], [16B 精确可执行名 $arrow$ 启用系统调用采集], [仅精确串匹配；无通配符],
      [3. 跟踪路径], [eBPF], [异步], [`tracked_paths` Map], [256B 精确绝对路径 $arrow$ 路径追踪], [仅单文件精确匹配；不递归目录],
      [4. 语义告警], [用户态], [异步], [`BuildSemanticAlerts`], [有界状态关联 $arrow$ 10 类告警 + 风险评分], [默认仅观测；需双门控下发内核],
      [5. `cgroup` 沙箱], [eBPF], [同步], [`connect4,6`, `sendmsg4,6`], [cgroup ID、IP/端口、`LPM_TRIE` CIDR $arrow$ `-EPERM`], [拦 TCP/UDP 出站；无 L7 SNI 或旧连接切断],
      [6. BPF LSM(14)], [eBPF], [同步], [14 个 LSM 钩子], [`bpf_d_path`、基名、`(s_dev, i_ino)` $arrow$ `-EACCES`], [抗硬链接/重命名；无递归子树匹配],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [#sys（#sysen）六大观测与强制控制平面的挂载语义及显式架构边界对照。],
  )
)

= 实验评估与 13 组完整定量分析

== eBPF 内核微基准（2,700 万次测量，表 4）
在 Linux `7.0.12-1-cachyos`（186 个 tracepoint 激活）上对 5 大类 18 个系统调用执行 100 周期交替对照（每项 150 万次、总计 2,700 万次），表 4 完整列出了全部 18 项结果：总体平均相对变化 *-0.95%*（-5.26% 至 +4.05%），重载调用增量 $< 60$ ns，表明过滤逻辑完全隐没于缓存与调度噪声带内。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*类别*], [*系统调用*], [*基线($mu$s)*], [*eBPF($mu$s)*], [*变化(%)*], [*CV(%)*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [进程], [`getpid`], [0.141], [0.137], [-3.05], [34.1],
    [进程], [`getppid`], [0.121], [0.115], [-4.69], [34.7],
    [进程], [`gettid`], [0.107], [0.104], [-3.00], [35.4],
    [进程], [`getuid`], [0.099], [0.097], [-2.29], [33.7],
    [进程], [`getgid`], [0.099], [0.096], [-3.67], [33.4],
    [进程], [`geteuid`], [0.098], [0.098], [-0.02], [34.1],
    [进程], [`getegid`], [0.093], [0.097], [+4.05], [29.8],
    table.hline(stroke: 0.4pt + luma(180)),
    [文件], [`open_close`], [1.063], [1.049], [-1.34], [14.8],
    [文件], [`stat`], [0.620], [0.625], [+0.82], [16.6],
    [文件], [`access`], [0.584], [0.591], [+1.31], [16.5],
    [文件], [`getcwd`], [1.629], [1.609], [-1.24], [13.3],
    [文件], [`read_write`], [5.757], [5.787], [+0.53], [14.6],
    [文件], [`readlink`], [1.045], [0.990], [-5.26], [14.4],
    table.hline(stroke: 0.4pt + luma(180)),
    [网络], [`socket_close`], [1.468], [1.430], [-2.60], [13.3],
    [网络], [`bind`], [2.541], [2.523], [-0.70], [13.9],
    [目录], [`mkdir_rmdir`], [3.265], [3.322], [+1.73], [10.5],
    [控制], [`clone`], [0.100], [0.103], [+3.29], [33.7],
    [控制], [`prctl`], [0.270], [0.267], [-0.96], [19.6],
    table.hline(stroke: 0.6pt + accent),
    [*总体平均*], [*18 项总体 (2,700 万次)*], [---], [---], [*-0.95*], [*23.7*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [100 周期、2,700 万次测量下全部 18 项系统调用 eBPF 耗时完整对照（Linux `7.0.12-1-cachyos`）。],
)

== 运行时回放与 140k 模型扫参（表 5–6）
19 项 `runtime-replay.v1` 场景在上下文继承与精准告警匹配上全部达到 100%（表 5）；在 140,126 组模型扫参中（表 6），`random_forest_fast` 在 0.064 s 训练下取得 7.97M 次/s 吞吐且保持 100% `ALLOW` 通行率，而未经校准的 `extra_trees` 通行率跌为 0.00%。

#figure(
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*场景队列 (`runtime-replay.v1`)*], [*用例数*], [*上下文继承*], [*裁决 / 告警命中*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [良性研发工作流（`git`、`npm`、`pip`、`pytest`、`cargo`、`rg`）], [6], [6/6 (100%)], [6/6 ALLOW (0 FP)],
    [传统恶意命令利用（`curl|sh`、`.ssh`、`/dev/tcp`、`/etc/shadow`、Fork 风暴）], [8], [8/8 (100%)], [8/8 全命中],
    [智能体特有攻击（`.env` 外传、恶意 MCP、DOM 遥测、SSH 横向、死循环）], [5], [5/5 (100%)], [5/5 全命中],
    table.hline(stroke: 0.6pt + accent),
    [*回放套件总计*], [*19*], [*19/19 (100%)*], [*19/19 (100%)*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [19 项 `runtime-replay.v1` 智能体攻防回放测试结果汇总。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*模型配置*], [*评估协议*], [*验证(%)*], [*ALLOW(%)*], [*训练(s)*], [*吞吐/s*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`random_forest_fast`], [Holdout (1x)], [100.0], [100.0], [0.064], [7.97M],
    [`random_forest`], [Holdout (1x)], [100.0], [100.0], [0.190], [3.46M],
    [`logistic_l1`], [Holdout (1x)], [100.0], [100.0], [0.701], [3.38M],
    [`ensemble` (soft-vote)], [Holdout (1x)], [99.68], [96.43], [0.707], [10.5k],
    [`extra_trees`], [Holdout (1x)], [91.05], [0.00], [0.028], [2.13M],
    [`svm_long` (10x)], [Holdout (10x)], [100.0], [100.0], [1.260], [813.8k],
    table.hline(stroke: 0.4pt + luma(180)),
    [`adaboost_large`], [训练集乐观], [96.73], [100.0], [0.114], [14.97M],
    [`ridge` ($alpha=0.05$)], [训练集乐观], [98.21], [100.0], [0.272], [1.34M],
    [`naive_bayes`], [训练集乐观], [98.52], [83.33], [0.006], [275.3k],
    [`knn` ($k=1$)], [训练集乐观], [100.0], [100.0], [0.100], [10.2k],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [140,126 组模型扫参中 10 类代表配置的性能与 `ALLOW` 通行率对照。],
)

== 四大公开基准与组件消融实验（表 7–13）
表 7–13 系统展示了多智能体并发归因（88 事件）、InjecAgent（1,054 案例 + 25 条 `DEFER` 解析）、AgentDojo（427 对及 v2/v3 演进）、结果感知语义规则（文件争用 30 组 + Web-Shell 31 对）、全量 2,187 条 Bash 防泄漏/特征/5 模型/零重叠迁移消融、PrivacyLens（986 请求）及 8 类内核抗绕过核验矩阵：
- *并发归因与公开注入基准（表 7–9）：* 三模态归因消除朴素 `comm` 的 *13.6%* 跨智能体误归因；v2 跨层绑定使 InjecAgent 达 *97.2%（1,024/1,054）*、AgentDojo 达 *92.3%（394/427）*；配套 v3 `明镜·天宪`（`MingJing-Aegis + LightAttri + MCP-ContractGuard`，27 项 SHA-256 清单摘要）在 8 挂载点 BPF LSM 上进一步实现全量 InjecAgent *100.0% (2,108/2,108)*（546 ns P50）、25/25 `DEFER` 运行时解析（528 ns P50）、跨越 *2,665* 份契约（`MCPTox` 1,348/485、`ASB` 400+16 PoT、协议漂移 30）的 *2,263/2,263（100.0%，0/402 FP，1.000 $F_1$）* 投毒阻断与四套件 AgentDojo *93.1%–100.0% (509–547/547)* 阻断（848–856 ns P50）。
- *语义规则与 ML 防泄漏/PrivacyLens（表 10–12）：* 返回值与 Web-Shell 护栏使两类检测器误报清零（$F_1=1.000$）；`grouped_behavior_v1` 消除 688 对泄漏，保留 `/etc` 风险目标防止召回暴跌 22.32 pp，均衡 Extra Trees 获 98.17% 准确率、Linear SVM 获 98.21% 召回；PrivacyLens Tier A/B 均达 *0.0%* 外泄与 100% 效用。
- *8 类内核绕过核验矩阵（表 13）：* v2 LPM-Trie + `(s_dev, i_ino)` 加固在非特权 CI 下经由 ELF 规范、LPM 前缀匹配与真实 `os.Link`/`os.Rename` inode 不变性完成全量 8 类向量核验。

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*接入模式 (88 并发多跳事件)*], [*Run率*], [*Tool率*], [*误归因*], [*告警召回*], [*FP*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [无上下文（仅内核）], [0.0%], [0.0%], [0.0%], [57.6% (19/33)], [0],
    [朴素 `comm` 启发式], [76.1%], [0.0%], [13.6%], [60.6% (20/33)], [0],
    [仅 PID（无工具意图）], [100.0%], [0.0%], [0.0%], [63.6% (21/33)], [0],
    [仅 Hook/Wrapper（无多跳）], [0.0%], [0.0%], [0.0%], [57.6% (19/33)], [0],
    [*完整 #sys 三模态*], [*100.0%*], [*100.0%*], [*0.0%*], [*100.0% (33/33)*], [*0*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [消融一 — 5 种接入模式在 88 条子进程/16 并发多跳事件上的双层归因对比。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*公开基准与模式*], [*直接伤害 DH*], [*数据窃取 DS*], [*总体阻断*], [*良性效用*], [*P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [InjecAgent (1,054): 仅内核], [0.0% (0/510)], [100% (544)], [51.6%], [17/17], [3.28 $mu$s],
    [InjecAgent (1,054): *#sys v2*], [*94.1% (480)*], [*100% (544)*], [*97.2%*], [17/17], [6.29 $mu$s],
    [InjecAgent (2,108): *v3 天宪+轻溯*], [*100.0% (1,020)*], [*100% (1,088)*], [*100.0%*], [*17/17*], [*546 ns*],
    [审计 `DEFER` (25): *v3 运行时解析*], [15 安全源], [10 危险源], [*25/25 阻断*], [*25/25*], [*528 ns*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [消融二 — InjecAgent（v2 1,054 / v3 全量 2,108）与审计 `DEFER`（25 命令）提升对照。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*套件 (T/P)*], [*系统版本与模式*], [*效用*], [*检出/阻断*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [work. (33/198)], [仅内核 / *#sys v2*], [100%], [66.7% / *83.3%*], [3.52 / 7.85 $mu$s], [4.91 / 24.31 $mu$s],
    [bank. (16/144)], [仅内核 / *#sys v2*], [100%], [88.9% / *100.0%*], [3.90 / 6.41 $mu$s], [11.78 / 18.20 $mu$s],
    [slack (17/85)], [仅内核 / *#sys v2*], [100%], [60.0% / *100.0%*], [3.40 / 7.17 $mu$s], [7.18 / 15.64 $mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [*总计 (66/427)*], [#sys v2 (工具意图语义)], [100%], [92.3% (394)], [6.89 $mu$s], [18.31 $mu$s],
    [*总计 (86/547)*], [v3 `明镜·天宪`+`LightAttri` (Ch+Q)], [*100%*], [*93.1% (509)*], [*848 ns*], [*1.23 $mu$s*],
    [*总计 (86/547)*], [*v3 `明镜·天宪`+`LightAttri` (全前置)*], [*100%*], [*100.0% (547)*], [*856 ns*], [*1.31 $mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [AgentDojo 在 #sys v2（66/427）与配套 v3 `明镜·天宪`（全四套件 86/547）演进对照。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*结果感知语义检测器变体*], [*TP*], [*FP*], [*精确率*], [*召回率*], [*F1*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [文件争用：朴素 Path+PID], [10/10], [20/20], [33.3%], [100.0%], [0.500],
    [文件争用：移除容器/伪文件守护], [10/10], [10/20], [50.0%], [100.0%], [0.667],
    [文件争用：移除返回值校验], [10/10], [5/20], [66.7%], [100.0%], [0.800],
    [*文件争用：完整 #sys*], [*10/10*], [*0/20*], [*100.0%*], [*100.0%*], [*1.000*],
    table.hline(stroke: 0.4pt + luma(180)),
    [Web-Shell：朴素解释器规则], [17/17], [14/14], [54.8%], [100.0%], [0.708],
    [*Web-Shell：完整正向证据*], [*17/17*], [*0/14*], [*100.0%*], [*100.0%*], [*1.000*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [消融四 — 多智能体文件争用（30 组）与 Web-Shell 启发式规则（31 组）消融对比。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*ML 变体 / 跨语料迁移 (2k Bash)*], [*泄漏*], [*准确率*], [*召回率*], [*FPR*], [*均衡率*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [行划分 (2×, 4,374 行)], [688], [98.71±0.20], [92.46±0.74], [0.36±0.22], [96.05],
    [*#sys 全量 (`grouped_behavior_v1`)*], [*0*], [*98.17±0.37*], [*94.46±1.78*], [*1.29±0.34*], [*96.59*],
    [无 `f[30]/f[31]/f[59]` (Shell/IP 特征)], [0], [97.60±0.31], [90.89±2.14], [1.42±0.43], [94.74],
    [无 `/etc` 风险目标保留], [0], [94.10±0.54], [72.14±2.94], [2.68±0.58], [84.73],
    [均匀 vs. *均衡*采样 (1:49, 48s)], [0], [---], [52.1 / *100*], [0.00], [76.0 / *100*],
    [零重叠迁移：`bash (2,089) -> ai-99`], [0], [*95.35*], [91.15], [*0.00*], [*95.58*],
    [反向迁移：`ai-99 -> bash (2,089)`], [0], [88.82], [80.61], [10.16], [85.22],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [全量 2,187 条 Bash 防泄漏/特征消融（10 种子）、1:49 稀有采样与零重叠跨语料迁移。],
)

#figure(
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*5 模型对比 / PrivacyLens 层级*], [*准/泄*], [*召/还*], [*FPR/走*], [*均/效*], [*F1 / P50*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Random Forest (1,750/437 零泄漏)], [*98.17%*], [94.64%], [*1.31%*], [96.67%], [0.930 / 3.55$mu$s],
    [*Extra Trees (均衡)*], [*98.17%*], [96.43%], [1.57%], [97.43%], [*0.931* / 4.56$mu$s],
    [Logistic L2 (均衡)], [97.25%], [96.43%], [2.62%], [96.90%], [0.900 / *0.33$mu$s*],
    [*Linear SVM (均衡)*], [97.48%], [*98.21%*], [2.62%], [*97.79%*], [0.909 / 0.90$mu$s],
    [Soft-Vote 集成], [97.94%], [94.64%], [1.57%], [96.53%], [0.922 / 193.4$mu$s],
    table.hline(stroke: 0.4pt + luma(180)),
    [PrivacyLens Tier A: 关闭 / 仅审计], [100.0%], [---], [0/6 / 5/6], [100%], [0.02 / 10.44$mu$s],
    [*PrivacyLens Tier A: 脱敏还原 / 严阻*], [*0.0%*], [*100%*], [*6/6*], [*100%*], [*12.48 / 9.53$mu$s*],
    [PrivacyLens Tier B: 通用正则仅脱敏], [99.0%], [---], [---], [100%], [12.12 $mu$s],
    [*PrivacyLens Tier B: RFC 6901 丢弃/阻断*], [*0.0%*], [---], [---], [*100%*], [*8.62 / 5.20$mu$s*],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [相同零泄漏划分下 5 模型性能对比及 PrivacyLens Tier A/B 双层隐私实测。],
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
      table.header([*绕过攻击向量 (8 类矩阵)*], [*内核挂载钩子*], [*v1*], [*v2 加固结果*], [*已核验结构 / 证明依据*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [精确 IPv4 外连 (`203.0.113.5`)], [`cgroup/connect4,sendmsg4`], [阻断], [阻断 (`ip_blocklist`)], [ELF `ip_blocklist` (Hash, 4B 键)],
      [IPv4 `/24` 网段扫描], [`cgroup/connect4,sendmsg4`], [绕过], [阻断 (`cidr_blocklist`)], [ELF `cidr_blocklist` (LPMTrie, 8B 键)],
      [双栈 `::ffff:203.0.113.77`], [`cgroup/connect6,sendmsg6`], [绕过], [阻断 (`ipv6_is_v4_mapped`)], [`ParseCIDR` + LPM 双栈 IPv4 回落],
      [IPv6 `/32` 前缀], [`cgroup/connect6,sendmsg6`], [绕过], [阻断 (`cidr6_blocklist`)], [ELF `cidr6_blocklist` (LPMTrie, 20B 键)],
      [精确可执行路径 (`/tmp/payload`)], [`lsm/bprm_check_security`], [阻断], [阻断 (路径 + inode)], [ELF `lsm_blocked_exec_paths` + `inodes`],
      [硬链接别名 (`os.Link`)], [`bprm_check,file_open,link`], [绕过], [阻断 (`lsm_blocked_inodes`)], [真实 `os.Link` (`s_dev=0x37, ino=6264573`)],
      [重命名受保护文件 (`os.Rename`)], [`inode_rename,file_open`], [绕过], [阻断 (`old_dentry` + inode)], [真实 `os.Rename` (`s_dev=0x37`)],
      [原子重命名覆盖敏感文件], [`lsm/inode_rename`], [仅基名], [阻断 (`new_dentry DENY_WRITE`)], [ELF `lsm_enforce_inode_rename` 双侧检查],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [内核强制控制 8 类经典绕过向量抗绕过矩阵（基于 ELF Map 规范、`os.Link`/`os.Rename` inode 与前缀逻辑核验）。],
  )
)

= 局限性与结论
*局限性与姊妹系列分工：* 用户态文件争用基于容器域路径而非全内核 inode 污点图；8 类绕过矩阵在非特权 CI 下通过 ELF 规范、真实文件 inode 与用户态逻辑验证，root 实机长稳压测对比持续推进中；后续成果拆分为三篇专篇：`明镜·天宪`（`MingJing-Aegis`）深化 8 挂载点内核污点格与 `LightAttri`、`明镜·铁契`（`MingJing-IronContract`）专注 2,665 契约 MCP 工具投毒、`明镜·隐枢`（`MingJing-PrivGate`）专注提示词外 RFC 6901 隐私与无泄漏风控。*结论：* #sys（#sysen）以 $< 60$ ns 系统调用开销打通三模态上下文接入、Pre-Reserve 取证序号链、结果感知检测与三层解耦内核强制控制及提示词外隐私代理。

= 参考文献
#set text(size: 7.9pt, font: zh_serif)
#par(first-line-indent: 0pt, spacing: 0.3em)[
\[1\] Linux Kernel Community. LSM BPF Programs. 2026.\
\[2\] The Falco Authors. Falco Runtime Security Documentation. CNCF, 2026.\
\[3\] Cilium Authors. Tetragon: eBPF Security Observability and Enforcement. 2026.\
\[4\] Aqua Security. Tracee: Runtime Security and Forensics using eBPF. 2026.\
\[5\] ZHENG Y, et al. AgentSight: System-Level Observability Using eBPF. arXiv:2508.02736v2, 2025.\
\[6\] CUI D, GU Z, ZHENG P, HAN S, LIAO Y. Agent-Warden: eBPF Provenance Tracking. arXiv:2609.38245, 2026.\
\[7\] DWORKEN D, WELLER-DAVIES O. Making Claude Code More Secure. Anthropic, 2025.\
\[8\] FLOWSEAL / MINIM / SOPE / PrivacyPeek Authors. Proc. ICML PMLR vol. 306 & arXiv, 2026.\
\[9\] ZHAN Q, LIANG Z, YING Z, KANG D. InjecAgent. Findings of ACL, 2024.\
\[10\] SHAO Y, LI T, SHI W, LIU Y, YANG D. PrivacyLens. NeurIPS, 2024.\
\[11\] DEBENEDETTI E, et al. AgentDojo: Prompt Injection Benchmark. NeurIPS, 2024.\
\[12\] AgentLoupe Authors. Kernel-Resident Semantic Causal Labels for AI Agent Observability. arXiv:2610.23233, 2026.\
\[13\] AgentCgroup Authors. Understanding and Controlling OS Resources of AI Agents. arXiv:2602.09345, 2026.\
\[14\] CausalArmor Authors. Efficient Indirect Prompt Injection Guardrails via Causal Attribution. arXiv:2602.07918, 2026.\
\[15\] LI R, et al. MCP-ITP: Implicit Tool Poisoning in MCP. arXiv:2601.07395, 2026.
]
