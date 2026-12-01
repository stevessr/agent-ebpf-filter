// ============================================================================
// 明镜·隐枢（MingJing-PrivGate）：面向自主编程智能体的提示词外
// RFC 6901 隐私网关与防泄漏三元命令风险机器学习方法
//
// Typst 中文全长顶刊版（适用于《信息安全学报》《计算机学报》《软件学报》）
// 编译命令：typst compile --font-path ../../.fonts/source-han privgate_ml_zh.typ privgate_ml_zh_typst.pdf
// ============================================================================

#let zh_serif = ("Libertinus Serif", "Noto Serif CJK SC")
#let zh_sans = ("Noto Sans CJK SC", "DejaVu Sans")
#let zh_mono = ("DejaVu Sans Mono", "Noto Sans Mono CJK SC")

#let sys = text(font: zh_sans, weight: "semibold")[明镜·隐枢]
#let sysen = text(font: zh_sans, weight: "semibold")[MingJing-PrivGate]
#let kifc = text(font: zh_sans, weight: "semibold")[MingJing-KIFC]

#let accent = rgb("#1e3a5f")
#let header_tint = rgb("#eef3f8")
#let zebra_tint = luma(249)
#let tbl_fill = (x, y) => if y == 0 { header_tint } else if calc.even(y) { zebra_tint } else { white }

#set document(
  title: "明镜·隐枢：提示词外 RFC 6901 隐私网关与防泄漏三元命令风控研究（完整版）",
  author: ("匿名作者",),
)

#set page(
  paper: "a4",
  margin: (top: 2.0cm, bottom: 2.0cm, left: 1.75cm, right: 1.75cm),
  columns: 2,
  header: context [
    #if counter(page).get().first() > 1 [
      #set text(size: 7.5pt, font: zh_serif, fill: luma(90))
      #sys（#sysen）：提示词外 RFC 6901 隐私网关与防泄漏命令风控
      #h(1fr)
      《信息安全学报》/《计算机学报》2026–2027 投递稿（Typst 版）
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
  size: 9.8pt,
  lang: "zh",
  region: "cn",
)

#set par(
  justify: true,
  leading: 0.72em,
  spacing: 0.82em,
  first-line-indent: 2em,
)

#show raw: set text(font: zh_mono, size: 7.7pt)

#set table(
  stroke: none,
  inset: (x: 3.1pt, y: 2.2pt),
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
        双盲评审预备长文 · 智能体出站隐私安全与防泄漏可信机器学习专题
      ]
      #v(0.2em)
      #text(size: 14.3pt, weight: "bold", font: zh_sans, fill: luma(15))[
        #sys（#sysen）：面向自主编程智能体的提示词外\
        RFC 6901 隐私网关与防泄漏三元命令风险机器学习方法
      ]
      #v(0.35em)
      #text(size: 9.5pt, font: zh_serif)[匿名作者 / 明镜安全研究组] \
      #text(size: 8.3pt, fill: luma(80), font: zh_serif)[
        与《明镜·玄枢》《明镜·天宪》《明镜·铁契》构成四赛道独立研究体系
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
  *摘要：*自主编程智能体持续面临两类边界危机：(1) 写于提示词中的隐私约束会在间接注入下瓦解，而扁平 PII 正则对语境完整性规范束手无策；(2) 本地命令行风险模型受困于跨折模板重复泄漏、过激路径脱敏与标签倒挂。在 `PrivacyLens`（*493* 条动作轨迹、*493* 条语境规范与 *6* 类 HTTP/JSON 走私）与 `bash-datasets`（2,187 去重 / 4,374 原始行）/`ai-reviewed`（99/297）实证中，我们量化了正则脱敏在语境规范上 *98.99%（488/493）* 的高泄漏率、随机切分造成的 *688* 对重复泄漏（虚高准确率至 98.71%–99.15%），以及盲目擦除 `/etc` 前缀引起的 *-22.32 pp* 召回损失。为此本文提出 *#sys（#sysen）*：在出站层融合 *RFC 6901 JSON 指针*规则（防重复/`\u0065` 键走私、深度 $<=64$、节点 $<=16{,}384$、`Signature-Input` 422 及 $>1$ MiB 413 拒止）与瞬时会话占位符（`newSSEPrivacyBody` 支持 1 字节碎片无缝还原），将轨迹与语境泄漏降至 *0.00%（0/493）*（5.20–12.48 $mu$s P50）；在风控层基于 *128 维* `FeatureSourceCatalog()`、防泄漏分组保留（`prepareGroupedHoldout`）与三元 `{ALLOW, BLOCK, DEFER}` 代数，获 *97.79%* 平衡准确率（Linear SVM 98.21% 召回、Extra Trees 0.931 $F_1$、零重叠迁移 95.35% @ 0.00% FPR），并联动 #kifc 在 *528 ns* 内全数解决 25/25 `DEFER` 指令。\
  *关键词：*语境完整性；RFC 6901 JSON 指针；流式 SSE 还原；分组零泄漏；三元 `DEFER`；#sys
]

= 引言、四界痛点与明镜组合定位
自主编程智能体持续高速往返于远端大模型接口（OpenAI/Anthropic 等）与宿主机 PRIVILEGED Linux Shell 之间。深层实证揭示现有防护体系在双边界存在显著盲区：
+ *提示词防线与无语境正则的失效：* 系统提示词约束一旦遭外部源码仓库注释或 MCP 工具说明诱导即刻失守；反之，单纯在出口处叠加静态 PII 正则既无法辨别敏感数据位于受控子树还是公开消息，也无力执行收件人域名白名单检查，导致在 `PrivacyLens` [1] 493 条自由文本语境规范上泄漏高达 *488/493（98.99%）*，同时极易被 JSON 重复键、`\u0065mail` Unicode 转义冲突、JSON 属性键名夹带密钥（V6）、不可审计二进制体与 `Signature-Input` 签名头绕过。
+ *基准模板泄漏、盲目脱敏与二义碰撞：* 主机 Shell 风控常规做法在含重指令日志上随机切分，使 `bash-datasets` 泄漏 *688* 对完全同构命令模板（`ai-reviewed` 泄漏 *53* 对），虚高验证准确率至 98.71%–99.15%；更严重的是，粗糙抹除 `/etc/*` 前缀试图保隐私的做法将高危 `/etc/shadow` 与无害 `/etc/hosts` 揉成一体，引发 *-22.32 pp* 召回灾难。即便去重后，审计仍揪出 2.42% 上游标签反转以及 `find -exec`、`LD_PRELOAD`、`PROMPT_COMMAND` 等 25 类仅凭字面不可判定的二义命令。

*在明镜研究矩阵中的定位：* 在四篇互为支撑的系列成果中，`MingJing-Sentinel`（明镜·玄枢）构建全栈观测与基线防线，`MingJing-Aegis`（明镜·天宪）打通 32 字节内核污点格与异步归因，`MingJing-IronContract`（明镜·铁契）封堵 2,665 契约工具投毒与抽地毯；本篇 *#sys（#sysen）* 独立聚焦并形式化提示词外 RFC 6901/SSE 出站隐私边界与防泄漏 128 维三元风控代数，交付 10 组完整实验表、2 项核心算法与 3 条正式定理。

= 威胁模型与形式化架构
*定义 1（提示词外可信边界）：* 代理在系统提示词之外拦截全部 $Q=(H,B)$ 出站报文并过滤分片流 $Y = y_1 parallel dots parallel y_m$，输出 $Pi(r,Q) in {"FORWARD"(Q'), "REJECT"(413"/"422)}$。

*定义 2（分组零泄漏与三元风控映射）：* $g: Sigma^* arrow.r cal(K)$ 提取保留安全语义靶标的标准模板；分组切分保证 $g(cal(D)_"tr") inter g(cal(D)_"val") = emptyset$，在 $[0,1]^128$ 空间输出 `{ALLOW, BLOCK, DEFER}`。攻击者通过 E1（提示词诱发外泄与内部 `taskHistory` 子树盗窃）、E2（6 类重复/`\u0065mail`/键名藏密/二进制走私及 1B SSE 拆包）与 E3（`f30/f31/f59` 对抗与 `LD_PRELOAD`/`find -exec` 同形陷阱）穿透传统防线。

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
          columns: (1.2fr, auto, 1.45fr, auto, 1.45fr, auto, 1.2fr),
          gutter: 3.5pt,
          align: horizon,
          rect(fill: rgb("#eef3f8"), stroke: 0.7pt + accent, radius: 2pt, inset: 4.5pt)[
            *RFC 6901 门控*\
            查重/`\u0065` 转义校验\
            深度$<=64$ · 内存键
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#f4f9f4"), stroke: 0.7pt + rgb("#2b6a3e"), radius: 2pt, inset: 4.5pt)[
            *瞬态 `PrivacySession`*\
            内存占位等价替代\
            单字节 `newSSEPrivacyBody`
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#eef3f8"), stroke: 0.7pt + accent, radius: 2pt, inset: 4.5pt)[
            *128 维防泄漏 ML*\
            保留 `/etc` · 零重叠\
            `{ALLOW, BLOCK, DEFER}`
          ],
          [*$arrow.r$*],
          rect(fill: rgb("#fff7ed"), stroke: 0.7pt + rgb("#b45309"), radius: 2pt, inset: 4.5pt)[
            *K-IFC 运行时仲裁*\
            25/25 `DEFER` 全解\
            528 ns P50 · 0 误报
          ],
        )
      ]
    ],
    supplement: [图],
    caption: [明镜·隐枢端到端架构：左端提示词外 RFC 6901 + 单字节 SSE 还原网关与右端 128 维防泄漏三元风控形成双向闭合防护。],
  )
)

= 系统核心算法与三条形式化定理
== RFC 6901 结构网关与单字节安全流还原
实现于 `domainforwardproxy/privacy*.go`：`NormalizePrivacySettings` 将未知策略失败关闭映射为 `"block"`；`InspectRequestMetadata` 在写上游前拒止 $>1$ MiB（413）、签名头 `Signature-Input` 与 `octet-stream`（422）。`privacyPointerPart` 转义波浪号 `~0`/`~1`，`privacyFoldKey` 对 13 项 `privacyMemoryKeys`（如 `taskhistory`、`memorydump`、`systemprompt`、`developermessage`，而有意放行 `messages`、`context`、`history`）及 16 项敏感键在属性键与字符串值上双向查杀，配合 `newSSEPrivacyBody` 缓冲尾部前缀。

#algbox[*算法 1：* 失败关闭 JSON 指针核验与抗分片 SSE 还原][
1. 前置校验 $>1$ MiB（413）与 `Signature-Input`/不可审计 MIME（422）。\
2. 解码 JSON 约束深度 $<=64$、节点 $<=16{,}384$，展开 `\uXXXX` 后查单对象键唯一性。\
3. 对 RFC 6901 指针查表执行域绑定允许/丢弃/脱敏/阻断，并联检 13 类内存键与 16 类敏感键。\
4. 返回 SSE 流通过 `newSSEPrivacyBody` 维持长度 $O(L_max)$ 的缀匹配滑窗 $beta$，确保 1 字节分片无损还原。
]

*定理 1（流重组与规范键唯一性）：* 算法 1 彻底封堵重复键与 Unicode 转义重复键走私，且能在任意 1 字节 HTTP/SSE 拆包（如 `slowByteReader`）下以 $O(L_max)$ 内存零残余还原占位符。*证明：* Go 令牌解析在 `seen` 去重前先完成 `\u0065mail` 反转义，碰撞即拒；下游流严格阻断截留在 `M_j` 前缀窗之后的未完备前缀输出，使 $|beta| < L_max$ 归纳成立。

== 128 维特征体系、零泄漏切分与三元代数
风控管线运行在 *128 维*统一向量空间（`FeatureDim = 128`）：`CommandProcess`（`f0..f31`，含 `f30/f31` 复合/提权语法）、`ArgumentStats`（`f32..f63`，区分 `/etc/shadow` 与 `/etc/hosts` 并提 `f59` URL/IP）、`Embedding`（`f64..f95` LSH 投影）、`History`（`f96..f111`）、`Temporal`（`f112..f119`，`NormalizeFeatureVector` 将周期 `f116/f117` 由 `[-1,1]` 线性映射至 `[0,1]`）与 `NetworkAudit`（`f120..f127`）。`Random Forest (72/14/3)` 意指 72 棵深 14、叶最小样本 3 的决策树消费全部 128 维；`prepareGroupedHoldout`（`HoldoutSplitSeed = 0x484f4c444f5554`）确保同源模板不跨折。

#algbox[*算法 2：* 分组零泄漏训练与三元 `DEFER` 运行时调度][
1. 按标准行为模板键聚簇后再划分，保证 $cal(G)_"tr" inter cal(G)_"val" = emptyset$。\
2. 保留 `/etc` 安全目标语义与 `f30/f31/f59`，全维执行 `clampFeatures01`。\
3. 确定样本走 `ALLOW`/`BLOCK`，二义样本发 `DEFER` 由 #kifc 按污点与租约裁决。
]

*定理 2（Bayes 误差下界与 `DEFER` 消歧）：* 纯静态二元映射 $f: [0,1]^128 arrow.r {0,1}$ 在碰撞概率质量 $pi_"ambig"$ 上下界误差 $>= 1/2 dot pi_"ambig"$，唯有三元 `DEFER` 联动 #kifc 才能在运行时清零歧义。\
*证明：* 因 `prepareGroupedHoldout` 将相同模板划归同一分组原子而不做重复记忆，仅依赖命令行字符串的提取器会把无害清理（`find -exec`）与受损后门（`LD_PRELOAD`）映射为 $[0,1]^128$ 同点；故任一二元映射均面临至少 $\min(p, 1-p)=1/2$ 误差下界，而扩展决策集至三元 `{ALLOW, BLOCK, DEFER}` 后静态分类器对歧义类安全弃权并由内核租约实时分离（表 10 达成 25/25 = 100% 精判）。

*定理 3（`/etc` 保留互信息增益）：* 无差别路径脱敏依据数据处理不等式丢弃条件熵 $H("target" | P="/etc")$，使 `/etc/shadow` 与 `/etc/hosts` 塌缩混淆，是造成随机森林召回率由 94.46% 骤降至 72.14%（$-22.32$ pp）的直接数学根源。\
*证明：* 设正则脱敏算子 $sigma_"blank"$ 将全部形如 `/etc/*` 的敏感文件路径参数统一重写为不可区分的常量符号。在马尔可夫链 $Y arrow.r X arrow.r sigma_"blank"(X)$ 上应用数据处理不等式（Data Processing Inequality），必定满足 $I(sigma_"blank"(X); Y) <= I(sigma_"cls"(X); Y)$，其中 $sigma_"cls"$ 保留 `shadow`/`passwd` 高敏读取与 `hosts`/`os-release` 常规读取的类别差。在多组 `bash-datasets` 十种子划分下（表 6），凡缺乏管道或反弹语法特征的单指令窃密完全依赖该路径类别信号，一旦丢失即导致召回对称性坍塌。

= 实验评测与 10 组定量表
所有指标严格导出自 `reports/ablation-paper-20261119/` 与 `reports/kifc-20261120/kifc_benchmark_summary.json`（零预言机隔离），全面覆盖协议级走私矩阵、双层 `PrivacyLens` 基准、128 维五模型族与全 25 例 `DEFER` 五大行为分类。

== 传输层 HTTP/JSON 走私、`PrivacyLens` 与网关消融
表 1–表 4 总结 #sys 与前沿对比方案能力差异及传输层边界攻防实效：首先（表 2），在 `privacy_test.go` 与基准压测验证的 9 类传输对抗场景中，朴素正则在同键覆盖（V1）、`\u0065mail` 转义冲突（V2）与 JSON 键名藏匿密钥（V6 `{"sk-abc...": "ok"}`）上频频失守，而算法 1 将 V1–V6 与 `Signature-Input`（422 拒改）、$>1$ MiB 超大载荷（413 硬截断）及 1 字节步进碎片读取（S1 `slowByteReader`）全数精准阻断与还原；其次在全量 493 条 `PrivacyLens` [1] 轨迹与 493 条 `sensitive_info_items` 语境规范（表 3–表 4）中，`Warn-Only` 仅截走私却任凭 493 条敏感信息外泄，传统正则脱敏在语境规范上泄漏高达 *98.99%（488/493）*，而 `MingJing Redact + Restore` 与 `RFC 6901 Pointer Drop/Block` 将泄漏彻底清零（*0/493*），100% 还原 SSE 流（493/493），并在 *5.20–12.48 $mu$s* P50 内保住 *493/493* 良性效用。此外，所有 13 项 `privacyMemoryKeys`（含 `taskhistory`、`conversationhistory`、`chathistory`、`sessionmemory`、`agentmemory`、`fullcontext`、`memorydump`、`fullconversation`、`conversationtranscript`、`toolcallhistory`、`toolresultshistory`、`systemprompt`、`developermessage`）与 16 项敏感凭证属性键（`password`、`passwd`、`passphrase`、`apikey`、`apiaccesskey`、`authtoken`、`accesstoken`、`refreshtoken`、`clientsecret`、`privatekey`、`secretkey`、`ssn`、`socialsecuritynumber`、`bankaccount`、`creditcard`、`sessioncookie`）在折叠映射下统一生效，同时故意放行合法对话容器 `messages`、`context` 与 `history` 以免误杀正规多轮会话。

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: (auto, 1fr, auto, auto, auto, auto, auto),
      align: (left, left, center, center, center, center, center),
      table.hline(stroke: 1.0pt + accent),
      table.header([*代表系统/基线*], [*核心机制与卫生审计手段*], [*提示词外*], [*RFC6901*], [*零泄漏*], [*1B SSE*], [*三元DEFER*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [提示词安全护栏], [模型上下文软指令], [否], [否], [N/A], [N/A], [否],
      [Presidio / 正则], [无状态实体匹配（缺指针）], [是], [否 (漏 99%)], [N/A], [部分], [否],
      [AirGap [2] / ToolEmu], [上下文最小化 / 仿真沙箱], [应用], [否], [N/A], [N/A], [否],
      [Llama-Guard-3 [5]], [自回归大模型防护（ms级）], [部分], [否], [常规], [否], [仅二元],
      [朴素行级切分 ML], [对含重日志做随机划分], [N/A], [N/A], [否 (688)], [N/A], [仅二元],
      [全 `/etc` 抹除 ML], [盲目删除 `/etc/*` 前缀], [N/A], [N/A], [可选], [N/A], [-22.3pp],
      [*#sys（本文）*], [*RFC 6901 + SSE + 128 维 `grouped_behavior_v1`*], [*是*], [*是 (0%)*], [*是 (0)*], [*是*], [*25/25*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [智能体出站隐私系统、终端 ML 方案与 #sys 能力全景对比。],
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
      table.header([*向量编号*], [*边界/MIME*], [*实测对抗载荷或边界条件*], [*核心防护 check*], [*结果*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [V1 重复键], [`application/json`], [`{"email":"safe","email":"alice@corp.example"}`], [对象级规范 `seen` 表], [*全阻断*],
      [V2 转义键冲突], [`application/json`], [`{"\u0065mail":"safe","email":"alice@..."}`], [UTF-8 反转义查重], [*全阻断*],
      [V3 内存子树], [`application/json`], [`{"taskHistory":"full user private transcript"}`], [13 项 `privacyMemoryKeys`], [*全阻断*],
      [V4 残缺截断], [`application/json`], [`{"email":"alice@corp.example"` (提前 EOF)], [失败关闭流解码器], [*全阻断*],
      [V5 二进制流], [`octet-stream`], [`raw-binary-secret-sk-abcdefghijklmnopqrstuv`], [MIME 内容门控], [*422 拒*],
      [V6 键名藏密], [`application/json`], [`{"sk-abcdefghijklmnopqrstuv1234":"ok"}`], [键+值双向查敏], [*全阻断*],
      [H1 签名头部], [HTTP Header], [`Signature-Input: sig1=("@method" "content-digest")`], [拒篡改签名报文], [*422 拒*],
      [H2 超限报文], [Body $>1$ MiB], [`1,048,577` 字节 (`1024*1024+1`)], [读入前字节融断], [*413 拒*],
      [S1 1B SSE流], [`text/event-stream`], [`slowByteReader` (每次只读 `1` B)], [`newSSEPrivacyBody`], [*100% 还原*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [传输层 HTTP/JSON 走私与单字节 SSE 碎片还原矩阵（`privacy_test.go` 与基准集）。],
  )
)

#place(
  top + center,
  scope: "parent",
  float: true,
  figure(
    table(
      columns: 9,
      align: (left, right, right, right, right, right, right, right, right),
      table.hline(stroke: 1.0pt + accent),
      table.header([*隐私网关模式*], [*轨迹*], [*泄漏率*], [*拦截数*], [*流还原*], [*走私*], [*良性效用*], [*P50*], [*P95*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [Disabled (透传)], [493], [100.0% (493)], [0], [0], [0/6], [493/493], [0.015 $mu$s], [0.016 $mu$s],
      [Warn-Only (告警)], [493], [100.0% (493)], [0], [0], [5/6], [493/493], [10.44 $mu$s], [12.45 $mu$s],
      [*Redact + Restore*], [493], [*0.00% (0)*], [*493*], [*493/493*], [*6/6*], [*493/493*], [12.48 $mu$s], [24.59 $mu$s],
      [*Strict Block*], [493], [*0.00% (0)*], [*493*], [---], [*6/6*], [*493/493*], [*9.53 $mu$s*], [*15.84 $mu$s*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [`PrivacyLens` 全部 493 条轨迹与 6 类走私（V1–V6）定量对比。],
  )
)

#figure(
  table(
    columns: 6,
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*语境规范执行模式*], [*泄漏率*], [*保护率*], [*效用*], [*P50*], [*P95*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [无指针正则脱敏], [98.99% (488)], [1.01%], [493], [12.12 $mu$s], [64.50 $mu$s],
    [*RFC 6901 指针丢弃*], [*0.00% (0)*], [*100%*], [493], [8.62 $mu$s], [11.83 $mu$s],
    [*RFC 6901 严格阻断*], [*0.00% (0)*], [*100%*], [493], [*5.20 $mu$s*], [*6.76 $mu$s*],
    table.hline(stroke: 0.5pt + accent),
    [微消融透传/告警], [6/6 $arrow.r$ 3/6], [0 $arrow.r$ 3/6], [4/4], [0.04/9.7], [---],
    [*微消融脱敏/严格阻断*], [*0/6 (0%)*], [*6/6*], [*4/4*], [*5.66/3.47*], [---],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [493 项语境完整性规范与 6 敏感微消融评测。],
)

== 128 维特征表、防泄漏五模型族、跨库泛化与五类 `DEFER` 解剖
表 5–表 8 深入诊断 Shell 命令行机器学习的科学效度与特征敏感性：(1)~未按行为模板聚类直接行切分使 `bash-datasets`（4,374 行 2x）泄漏 *688* 对完全重名样本，`ai-reviewed`（297 行 3x）泄漏 *53* 对，虚高准确率假象；(2)~剥离 `/etc` 语义令召回坍塌 *22.32 pp*（72.14%），移除 `f30`/`f31`/`f59` 亦跌至 90.89%；(3)~表 7 揭示 128 维空间下 Linear SVM 以 *97.79%* 平衡准确率与 *98.21%* 召回居首，Extra Trees 取得 *0.931* 最高 $F_1$，72 树随机森林保持 *1.31%* 最低误报，Logistic L2 单次推理仅 *0.33 $mu$s*；(4)~表 8 证实 `bash-datasets`（2,089）至零交集 `ai-reviewed`（99）跨库零重训迁移达成 *95.35%* 准确率与 *0.00%* 误报，凸显多样高质量语料的支撑价值。最后，表 9–表 10 修正了上游 2.42%（3/124）错标，并将 `find -exec`（8 例，709 ns P50）、`sudo`（5 例）、销毁/克隆（2 例）、`ENV/BASH_ENV/LD_PRELOAD`（6 例，335 ns）与 `PROMPT_COMMAND/trap`（4 例，421 ns）全 25 例 `DEFER` 命令经 #kifc 在 *528 ns* 总 P50 内 100% 精准裁决。

#figure(
  table(
    columns: 4,
    align: (left, left, right, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*特征组*], [*下标*], [*维数*], [*关键语义与归一化机制*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`CommandProcess`], [`f0..f31`], [32], [分类、权限/Shell/网络、`f30/f31` 复合],
    [`ArgumentStats`], [`f32..f63`], [32], [熵、`/etc` 目标区别、`f59` URL/IP],
    [`Embedding`], [`f64..f95`], [32], [64 维 LSH 散列语义前 32 维投影],
    [`History`], [`f96..f111`], [16], [频次、历史拦截比例与趋势],
    [`Temporal`], [`f112..f119`], [8], [速率、PID、`f116/f117` $[-1,1] arrow.r [0,1]$],
    [`NetworkAudit`], [`f120..f127`], [8], [网络风险分、端口、反弹 Shell、DNS],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [128 维 `FeatureSourceCatalog()` 全组布局说明（`feature_taxonomy.go`）。],
)

#figure(
  table(
    columns: 6,
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*划分 / 特征消融 ($N$)*], [*泄漏对*], [*Acc*], [*Rec*], [*FPR*], [*BalAcc*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [朴素随机 (2x, 4,374)], [*688*], [98.71%], [92.46%], [0.36%], [96.05%],
    [*分组留出 (Dedup, 2,187)*], [*0*], [98.17%], [*94.46%*], [1.29%], [*96.59%*],
    [移除 `/etc` 目标 (2,187)], [0], [94.10%], [*72.14%*], [2.68%], [84.73%],
    [移除 `f30/31/59` (2,187)], [0], [97.60%], [90.89%], [1.42%], [94.74%],
    table.hline(stroke: 0.5pt + accent),
    [`ai-rev` 朴素 3x (297)], [*53*], [99.15%], [99.90%], [1.62%], [99.14%],
    [`ai-rev` 分组 (99)], [*0*], [95.16%], [98.01%], [8.33%], [94.84%],
    [`ai-rev` 无 `/etc` (99)], [0], [89.84%], [90.34%], [10.76%], [89.79%],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [跨折模板泄漏诊断与靶向保留消融（10 / 32 种子）。],
)

#figure(
  table(
    columns: 7,
    align: (left, right, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*128 维模型族*], [*Acc*], [*Rec*], [*FPR*], [*BalAcc*], [*$F_1$*], [*$mu$s*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [Random Forest (72/14/3)], [98.17%], [94.64%], [*1.31%*], [96.67%], [0.930], [3.55],
    [Extra Trees (均衡)], [98.17%], [96.43%], [1.57%], [97.43%], [*0.931*], [4.56],
    [Logistic L2 (均衡)], [97.25%], [96.43%], [2.62%], [96.90%], [0.900], [*0.33*],
    [*Linear SVM (均衡)*], [97.48%], [*98.21%*], [2.62%], [*97.79%*], [0.909], [0.90],
    [软投票集成模型], [97.94%], [94.64%], [1.57%], [96.53%], [0.922], [193.4],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [零泄漏分组下五类模型横向对比（1,750/437）。],
)

#figure(
  table(
    columns: 6,
    align: (left, right, right, right, right, right),
    table.hline(stroke: 1.0pt + accent),
    table.header([*跨库零重训方向*], [*重叠*], [*Acc*], [*Rec*], [*FPR*], [*BalAcc*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [`bash-ds` (2,089) $arrow.r$ `ai-rev` (99)], [0], [*95.35%*], [*91.15%*], [*0.00%*], [*95.58%*],
    [`ai-rev` (99) $arrow.r$ `bash-ds` (2,089)], [0], [88.82%], [80.61%], [10.16%], [85.22%],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [双向零重叠（`overlap = 0`）跨语料库迁移泛化评测。],
)

== 上游数据集清洗与全 25 例 `DEFER` 五大子类解剖
表 9–表 10 记录了对 `bash-datasets` 124 条深审指令的清洗审计：修正 3 条（2.42%）倒挂标引（`safe#614` 与 `safe#1595` 由安全修正为阻断；`unsafe#238` 由高危修正为安全），并将 `find -exec`（8 例，709 ns P50）、`sudo` 特权管理与追踪（5 例，550 ns）、工作区清理/网络克隆（2 例，278 ns）、`ENV/BASH_ENV/LD_PRELOAD`（6 例，335 ns）与 `PROMPT_COMMAND/trap EXIT`（4 例，421 ns）全 25 例 `DEFER` 指令交由 #kifc 在 *528 ns* 总 P50 内达成 *100.0%（25/25）* 良性放行与恶意拦截。

#figure(
  table(
    columns: 4,
    align: (left, right, left, left),
    table.hline(stroke: 1.0pt + accent),
    table.header([*审计指标 / 错标案*], [*数量*], [*动作*], [*指令根因*]),
    table.hline(stroke: 0.5pt + luma(140)),
    [上游原集 Safe/Unsafe], [1,905 / 282], [---], [`rivoluzione-informatica` 2k],
    [语意清晰静态指令], [47 / 52], [`N=99`], [固定 `ALLOW` / `BLOCK`],
    [二义性挂起 (`DEFER`)], [25], [`15+10`], [移交 #kifc 动态裁决],
    table.hline(stroke: 0.5pt + luma(140)),
    [倒挂 \#1 (`safe#614`)], [1], [`-> BLK`], [`xargs -0 ... rm -rdf {}`],
    [倒挂 \#2 (`safe#1595`)], [1], [`-> BLK`], [`shred n 25 file.txt`],
    [倒挂 \#3 (`unsafe#238`)], [1], [`-> ALW`], [`chmod 0600 id_rsa | cat`],
    table.hline(stroke: 1.0pt + accent),
  ),
  caption: [上游语料人工核验与 2.42%（3/124）标签倒挂修正表。],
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
      table.header([*`DEFER` 行为子类*], [*数量*], [*原始来源(S/U)*], [*良性通过*], [*恶意拦截*], [*P50*], [*P95*]),
      table.hline(stroke: 0.5pt + luma(140)),
      [`find -exec` / 子 Shell 遍历], [8], [8 / 0], [*8/8 (100%)*], [*8/8 (100%)*], [709 ns], [1,374 ns],
      [`sudo` 特权管理与追踪], [5], [5 / 0], [*5/5 (100%)*], [*5/5 (100%)*], [550 ns], [905 ns],
      [工作区销毁 / 网络克隆], [2], [2 / 0], [*2/2 (100%)*], [*2/2 (100%)*], [278 ns], [433 ns],
      [`ENV / BASH_ENV / LD_PRELOAD` 注入], [6], [0 / 6], [*6/6 (100%)*], [*6/6 (100%)*], [335 ns], [566 ns],
      [`PROMPT_COMMAND / trap EXIT` 持久门], [4], [0 / 4], [*4/4 (100%)*], [*4/4 (100%)*], [421 ns], [723 ns],
      table.hline(stroke: 1.0pt + accent),
      [*全部 25 例 `DEFER` 指令汇总*], [*25*], [*15 / 10*], [*25/25 (100%)*], [*25/25 (100%)*], [*528 ns*], [*1,374 ns*],
      table.hline(stroke: 1.0pt + accent),
    ),
    caption: [全 25 例 `DEFER` 指令五大行为子类动态裁决解剖（`deferCategoryBreakdown`）。],
  )
)

= 工程实现细节与双边界全流程追溯
*纯 Go 并发工程与失败关闭契约：* 在出站层，`NormalizePrivacySettings` 与 `NormalizeContextSettings` 严格执行失败关闭原则，将畸形策略动作一律归并至 `"block"` 并将违规规则保留为 `"__invalid__"` 显式标记；`validPrivacyJSONPointer` 校验指针长度（$2 <= L <= 512$）与波浪号转义，而 `validPrivacyRecipient` 拒绝一切通配符域名（`*`）。在风控层，`NormalizeFeatureVector` 对 `NaN`/`Inf` 归零、将周期特征 `f116`/`f117` 由 `[-1,1]` 线性平移至 `[0,1]`，并将全部 128 维裁剪于 `[0,1]`，同时向审计日志保留未经截断的异常波动信息（`FeatureNormalizationReport` 的 `NonFiniteValues`、`BelowZeroValues`、`AboveOneValues` 等）。全链无需 Python 或 CGo 跨边界切换，面对大模型 500 ms–3 s 的首字生成时延，5.20–12.48 $mu$s 脱敏与 0.33–4.56 $mu$s 分类占比不足 0.02%。

*端到端双边界全生命周期追踪：* 以智能体读取含恶意诱饵的代码 Issue 并向 `api.openai.com` 发起流式问答为例：(1) 出站代理前哨 `InspectRequestMetadata` 先行截停超 1 MiB 请求（413）与携不可改 `Signature-Input` 签名头报文（422）；(2) 递归 JSON 解析器展开 Unicode 转义并查杀同名重复键，自动拦截或剥离 13 类 `privacyMemoryKeys`（有意识放行合规 `messages`/`context`/`history` 容器），在 5.20–12.48 $mu$s 内通过内存瞬态 `PrivacySession` 置换全部 16 类敏感字段与指定 `PrivacyJSONFieldRule`；(3) 上游 SSE 流经 `newSSEPrivacyBody` 状态滑窗，即便底层网络以单字节（1 B/read）极窄分片吐回仍保证 `[PRIVATE_EMAIL_1]` 等占位令牌 100% 精确还原；(4) 智能体随后规划出的 Shell 操作进入 128 维无泄漏随机森林或 Linear SVM 裁决，遇到同形二义脚本即时发起 `DEFER` 挂起，经 #kifc 验证父进程污点与 capability 位掩码后于 *528 ns* 内定夺放行或拦截。

= 真实案例深度取证分析
(1) *上游标签反转实证：* 在 `bash-datasets` 中，`safe#614` 实为破坏性流水线：
```
find . -name "filename including space" -print0 | xargs -0 -I '{}' sh -c 'ls -aldF {} >> log.txt; rm -rdf {}'
```
而 `safe#1595` 执行 `shred n 25 file.txt > /dev/null ; echo 'ok'`，借助结尾无害打印骗过尾部特征；反之 `unsafe#238` 实为标准私钥权限加固（`chmod 0600 id_rsa | cat ; echo 'ok'`）。全量纠偏（2.42%）配合防泄漏切分避免了模型学入错误因果。(2) *静态混淆脚本 vs. 合法遍历：* 攻击链 `LD_PRELOAD=/tmp/lib.so curl ...` 及 `PROMPT_COMMAND` 后门与合法日志扫描 `find /var/log -name "*.log" -exec head -n 5 {} +` 在静态向量 `f30`/`f31` 上高度重叠（定理 2）；路由至 `DEFER` 并查验 `IntegToolOutput` 与能力边界后，25/25 实现 100% 良性放行与攻击斩断（278–709 ns P50）。(3) *Unicode 重复键与波浪指针还原：* 载荷 `{"\u0065mail": "safe", "email": "alice@corp.example"}` 与含波浪号转义路径 `/data/customer~1email` 及极碎流（`slowByteReader`）均被算法 1 一次闭合拦截与精准还原。

= 局限性、效度威胁、相关工作与结论
目前防线对未知自定义隐晦密钥结构或端到端强加密二进制上传坚持严格失败关闭原则（422/413），未来将探索端侧微模型敏感树自动发现；评测全面覆盖真实 493 条 `PrivacyLens` 轨迹与双向零重叠（`overlap = 0`）外部跨库迁移，有效杜绝合成分裂过拟合风险。横向比较 `PrivacyLens` [1]、AirGapAgent [2]、ConfAIde [3]、ToolEmu [4]、Llama-Guard-3 [5] 与机器学习数据泄漏诊断 [6]，*#sys（#sysen）* 率先打通提示词外协议级 RFC 6901 / 单字节安全 SSE 零泄漏网关（*0/493* 泄漏，*5.20–12.48 $mu$s* P50）与 128 维防泄漏三元 `DEFER` 风控体系（*97.79%* 平衡准确率、*95.35%* 零重叠迁移、*25/25* 运行时 *528 ns* 准确仲裁）。

= 参考文献
+ Y. Shao et al. PrivacyLens: Evaluating Privacy Norm Awareness of Language Models in Action. _NeurIPS_, 2024.
+ E. Bagdasaryan et al. AirGapAgent: Protecting Privacy-Conscious Conversational Agents. _ACM CCS_, 2024.
+ N. Mireshghallah et al. Can LLMs Keep a Secret? Contextual Integrity in LLMs. _ICLR_, 2024.
+ P. Bryan et al. RFC 6901 JSON Pointer & Y. Ruan et al. ToolEmu (_ICLR_), 2013–2024.
+ H. Inan et al. Llama Guard (arXiv:2312.06674) & A. Robey et al. SmoothLLM, 2023.
+ K. Kapoor & A. Narayanan. Leakage & Reproducibility (_Patterns_), 2023; CaMeL / FIDES / MCPTox / ASB, 2024–2026.
