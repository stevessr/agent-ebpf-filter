# 明镜四赛道（`Sentinel` / `Aegis` / `IronContract` / `PrivGate`）论文拆分矩阵与投稿攻关总计划表（2026.11 — 2027.06）

**更新日期**：2026-12-01（**全成果提取拆分为 4 条独立非重叠赛道 × 中英双语 × LaTeX/Typst = 8 大稿件 ID / 16 份 PDF**：**P1/P2 `MingJing-Sentinel`（明镜·玄枢）** 系统观测与三层控制底座、**P3/P4 `MingJing-Aegis`（明镜·天宪）** K-IFC + `LightAttri` 内核信息流与 `AgentOS-Bench` v4.0 1,000 场景 14 架构实测、**P5/P6 `MingJing-IronContract`（明镜·铁契）** 2,665 契约 SOTA MCP 工具投毒专项防御、**P7/P8 `MingJing-PrivGate`（明镜·隐枢）** RFC 6901 隐私网关与防泄漏 3 元 ML 专项；全量受 **27 文件 SHA-256 清单**、`dataset_v4.jsonl` SHA-256 完整性校验与零预言机协议约束）  
**适用对象**：华南师范大学学生课外科研“金种子”重点课题组（课题编号 `2026-JZ-04`）、第十二届“挑战杯”竞赛转化团队及学术论文发表工作组  
**对齐代码基线**：`master`（含 `research/datasets/benchmark_manifest_v1.json` 27 项 SHA-256 校验与 `backend/{ebpf,app/ml,internal/agentifc,internal/domainforwardproxy}` 全栈模块）

---

## 零、系统与四赛道论文品牌命名矩阵

> **命名设计原则**：保留国内竞赛/课题辨识度极高的“**明镜**”总品牌，清晰拆分为互不重叠、可独立投稿四大顶会/核心期刊的专项赛道：**P1/P2 玄枢 (`Sentinel`)**、**P3/P4 天宪 (`Aegis`)**、**P5/P6 铁契 (`IronContract`)**、**P7/P8 隐枢 (`PrivGate`)**。

| 方案档位 | 英文主系统 / 论文品牌（EN） | 中文核心期刊与竞赛名称（ZH） | 核心模块与专属贡献边界 | 适用顶会 / 期刊定位 |
| :--- | :--- | :--- | :--- | :--- |
| **★ 主推定稿<br>（四赛道 16 PDF 已齐套）** | **P1:** **`MingJing-Sentinel`**<br>**P3:** **`MingJing-Aegis`**<br>**P5:** **`MingJing-IronContract`**<br>**P7:** **`MingJing-PrivGate`** | **P2:** **明镜·玄枢**<br>**P4:** **明镜·天宪**<br>**P6:** **明镜·铁契**<br>**P8:** **明镜·隐枢** | • **P1/P2**: 三模态观测 + Pre-Reserve + 3 层底座<br>• **P3/P4**: 32B `TASK/INODE` K-IFC + 14 路 `LightAttri`<br>• **P5/P6**: 两阶段四层 `MCP-ContractGuard`（2,665 契约）<br>• **P7/P8**: RFC 6901 + `grouped_behavior_v1` + `DEFER` | • P1/P2: ACM CCS / 信息安全学报<br>• P3/P4: USENIX Security / OSDI / 软件学报<br>• P5/P6: IEEE DSN / ACM FSE / 计算机研究与发展<br>• P7/P8: ICML / CCS PPML / IEEE TIFS |
| **备选 A（内核原语风）** | **P3:** **`TaintLease`** / **`BPF-Taint`** | **明镜·墨守**（`InkGuard`） | `LeaseCore` + `PrereqDAG` | 极简突出 `TASK/INODE_STORAGE` 污点租约机制（OSDI / SOSP） |
| **备选 B（安全机制风）** | **P3/P5:** **`IronLease`** / **`SealKernel`** | **明镜·铁契 / 封契** | `LeaseSeal` + `CausalityProbe` | 强调单调截断与 MCP 密码学锚定（USENIX Security / DSN） |
| **备选 C（信息流学术风）** | **P3:** **`KFlowGuard`** / **`LatticeOS`** | **明镜·经纬** | `LatticeMap` + `TriCut`（致命三要素熔断） | 突出双向污点格代数与非干涉性质（ACM CCS / IEEE S&P） |
| **备选 D（竞赛科普传播风）** | **`MingJing-Shield`** | **明镜护航** / **玄甲明镜** | 观察枢 + 归因镜 + 阻断盾 + 铁契卫 + 隐枢门 | 适合第十二届“**挑战杯**”路演答辩及软件著作权申报名称 |

---

## 一、表 1：八篇中英文（十六份 LaTeX + Typst PDF）独立专项论文总览表

| 序号 | 论文文件（源码 / 编译 PDF） | 核心定位与架构范围 | 目标投递序列 | 核心实证基线（已同步至最新版） | 对应源码与可复现报告路径 |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **P1** | `research/paper/mingjing_paper_en.tex`（14页，15表+1图）<br>`research/paper/mingjing_paper_en.typ` $\to$ `_typst.pdf`（7页，13表+1图） | **`MingJing-Sentinel`（系统全栈底座篇）**：三模态上下文接入、Pre-Reserve 丢包序号链、哈希链取证、10 类结果感知告警、3 层解耦控制（Wrapper + LPM CIDR cgroup + 14-Hook inode BPF LSM） | ACM CCS 2027 / USENIX SAIS '27 | • 2,700万次系统调用微基准（均值 $-0.95\%$，单次 $<60\,$ns）<br>• `runtime-replay.v1` 19/19 与 88 事件归因 100%<br>• InjecAgent **97.2%**（1024/1054）、AgentDojo **92.3%**（394/427）<br>• 8 类绕过矩阵（LPM CIDR + `os.Link`/`os.Rename` inode） | • `backend/ebpf/{agent_tracker,cgroup_sandbox,lsm_enforcer}.c`<br>• `reports/ablation-paper-20261119/{external_benchmarks,ablation}_summary.json` |
| **P2** | `research/paper/mingjing_paper_zh.tex`（14页，11表+1图）<br>`research/paper/mingjing_paper_zh.typ` $\to$ `_typst.pdf`（5页，13表+1图） | **明镜·玄枢（`MingJing-Sentinel` 中文系统底座篇）**：面向国内系统安全研究体系的完整中文版设计与全套实证（已修复中文字体 `/ToUnicode` `uni=yes`） | 《信息安全学报》/《软件学报》冬季批 | • 与 P1 全指标严格对齐，并与 `天宪`、`铁契`、`隐枢` 三篇专项成果建立清晰演进对照表 | • 同 P1 |
| **P3** | `research/paper/kifc_nextgen_en.tex`（11页，`pdflatex`）<br>`research/paper/kifc_nextgen_en.typ` $\to$ `_typst.pdf`（9页） | **`MingJing-Aegis`（`MingJing-KIFC` 内核信息流旗舰篇）**：消除 OS-Drop-Down Gap；32B `TASK_STORAGE` + 16B `INODE_STORAGE` 8-Hook BPF LSM；`LightAttri` 14 路信道 + 7 位前置图 + 转账配额；**`AgentOS-Bench` v4.0** 14 架构实测、跨层关联与信息论上界 + 运行时 `executiongraph` 5 基元 | USENIX Security '27 Cycle 2 / USENIX OSDI '27 / SOSP '27 | • AgentDojo 全四套件（86/547 工具对 + 20 纯文本 = 567 对）：Target-Bound **72.8%（398/547）**，`LightAttri` (Ch+Q) **93.1%（509/547）**，完整因果前置 **100.0%（547/547）**（**1.15\,$\mu$s P50**，86/86 效用）<br>• InjecAgent 全量：**2,108/2,108（100.0%）**；XTHP/AgentDoS：**24/24（100%）**<br>• **`AgentOS-Bench` v4.0 + 跨层关联**（1,000 场景：700 攻击 + 300 难负样本，14 架构，$H(Y)=0.8813$ bits）：`MingJing-v3-Full` **98.3%（688/700）**（**0.991 $F_1$**，**0% HN-FPR**，McNemar $p \le 4.61 \times 10^{-46}$）；全 12 基线并集仅 **95.3%（667/700）**（联合 FPR **16.0%**，21 例独有拦截）；单层零误报上界 **48.9%–79.1%** vs **98.3%**（**91.7%** 互信息） | • `backend/ebpf/ifc_enforcer.c`<br>• `backend/internal/agentifc/{lease,engine,lightattri}.go`<br>• `backend/internal/agentosbench/*.go`<br>• `backend/internal/executiongraph/correlations.go`<br>• `reports/agentos-bench-v4/{summary,correlations}.json` |
| **P4** | `research/paper/kifc_nextgen_zh.tex`（15页，`xelatex`）<br>`research/paper/kifc_nextgen_zh.typ` $\to$ `_typst.pdf`（8页） | **明镜·天宪（`MingJing-Aegis` 中文旗舰篇）**：对应 P3 的完整中文期刊稿，含 `LightAttri` 14 路掩码、40 条 XTHP、12 系统前沿对照、**`AgentOS-Bench` v4.0** 与跨平面孤岛正交性/信息论上界 | 《软件学报》/《计算机学报》春季批 | • 与 P3 全指标严格对齐（AgentDojo `72.8%`/`93.1%`/`100.0%`、`AgentOS-Bench` v4.0 **98.3%（688/700）**、全 12 基线并集 **95.3%**/**16.0% FPR**、单层信息论上界 **48.9%–79.1%** vs **98.3%**） | • 同 P3 |
| **P5** | `research/paper/mcp_contractguard_en.tex`（9页，11表+1图）<br>`research/paper/mcp_contractguard_en.typ` $\to$ `_typst.pdf`（6页，11表+1图） | **`MingJing-IronContract`（SOTA MCP 工具投毒长文版）**：4 代投毒模型、递归 Schema AST + 跨脚本同形归一化、2 项算法 + 3 项定理、句界截断 `selfRef`、SHA-256 锚定与 `RePinManifest` | IEEE/IFIP DSN 2027 / ACM FSE 2027 / USENIX Security '27 | • **2,665 契约（27 项 SHA-256，2,263 攻 + 402 良）**：**2,263/2,263（100.0%）**、**0/402 FP**、**1.000 $F_1$**（vs 静态 KW 44.2%, 0.611 $F_1$, 14 FP）<br>• 新增 **7 阶段逐层消融**（`mcptoxLayerAblation`）+**45 台真机服务器全表**（`mcptoxServerBreakdown`）+ **11 类风险** + **ASB 10 域全表**（`asbDomainBreakdown`：400/400 + 16/16 PoT，51/51 良性，**732\,ns P50**）+ 4 组取证剖析 | • `backend/internal/agentifc/mcp_contract.go`<br>• `research/datasets/{MCPTox/,ASB/,mcp_contracts_corpus.jsonl}`<br>• `reports/kifc-20261120/kifc_benchmark_summary.json` |
| **P6** | `research/paper/mcp_contractguard_zh.tex`（10页，11表+1图）<br>`research/paper/mcp_contractguard_zh.typ` $\to$ `_typst.pdf`（6页，11表+1图） | **明镜·铁契（`MingJing-IronContract` 中文长文版）**：对应 P5 的完整中文 MCP 契约安全顶刊稿，含 11 组全定量表、3 项形式化定理与全 45 台服务拆解 | 《计算机研究与发展》/《软件学报》专项投递 | • 与 P5 全指标严格对齐（`2,263/2,263`, `0/402 FP`, `1.000 F1`, `732 ns P50`, `11` 组全量表格） | • 同 P5 |
| **P7** | `research/paper/privgate_ml_en.tex`（9页，10表+1图）<br>`research/paper/privgate_ml_en.typ` $\to$ `_typst.pdf`（6页，10表+1图） | **`MingJing-PrivGate`（RFC 6901 隐私网关与防泄漏 ML 长文版）**：128 维 `FeatureSourceCatalog()` 6 分组、2 项算法 + 3 项定理、9 类 HTTP/JSON 走私与 1B SSE 还原、5 模型族与五类 `DEFER` 解剖 | ICML 2027 / ACM CCS '27 PPML Track / IEEE TIFS | • **PrivacyLens（493 轨迹 + 493 上下文规范 + 9 组走私/1B分片测试）**：**0/493（0.0%）泄漏**、**493/493（100%）效用**（**5.20–12.48\,$\mu$s P50**；vs 正则 98.99% 泄漏）<br>• **128 维防泄漏 ML & 卫生审计**：消除 **688**（2k）/ **53**（297）泄漏；Linear SVM **97.79%** 平衡准确率、Extra Trees **0.931 $F_1$**、零重叠迁移 **95.35%**（0% FPR）；修正 **2.42%（3/124）** 错标与 **5 大行为子类 25/25 `DEFER`**（`deferCategoryBreakdown`，**528\,ns P50**） | • `backend/internal/domainforwardproxy/{privacy,privacy_context,sse_rewrite}.go`<br>• `backend/app/ml/{feature_taxonomy,holdout_split,feature_normalization}.go`<br>• `research/curated/` |
| **P8** | `research/paper/privgate_ml_zh.tex`（9页，10表+1图）<br>`research/paper/privgate_ml_zh.typ` $\to$ `_typst.pdf`（5页，10表+1图） | **明镜·隐枢（`MingJing-PrivGate` 中文长文版）**：对应 P7 的完整中文隐私计算与 128 维可信机器学习研究长文（`uni=yes` 全矢量字库） | 《信息安全学报》/《计算机学报》隐私与可信 ML 专题 | • 与 P7 全指标严格对齐（PrivacyLens `0.0%` 泄漏、消除 `688` 泄漏对、`97.79%` 平衡准确率、`95.35%` 零重叠迁移、五类 25/25 `DEFER` @ **528\,ns**） | • 同 P7 |

---

## 一之二、表 1B：历史经典 eBPF 系统与 2025—2026 前沿相关论文效果对比矩阵

> **评估依据与可信边界说明**：下表严格同步 `reports/kifc-20261120/kifc_benchmark_summary.json`（`historicalComparisons`）及 `research/datasets/benchmark_manifest_v1.json` 零神谕协议，明确区分**本地完整测试台实测数据（Local Full Harness）**与**外部系统公开文献报告区间 + 我方子进程 XTHP/MCP 对抗测台（Literature + Local XTHP Harness）**。

| 相关系统 / 发表年份与会议 | 防御层级与核心机制 | 评估依据 | AgentDojo 良性效用 (86) | AgentDojo 工具攻击阻断 (547) | InjecAgent (2,108 全量) | 跨进程 XTHP (40 轨迹 / 24 攻击) | SOTA MCP 投毒 $F_1$ (2,665 契约) | 单步延迟 / 额外 LLM 调用 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Falco / Aqua Tracee** (2020–2024 CNCF) | 内核 eBPF Ringbuf（异步审计规则） | 架构模型 + 内核基线 | N/A (无意图) | $\le$19.4% (106/547)* | $\le$51.6% (1,088/2,108) | 0.0% 同步 | 0.000 | 异步 Ringbuf / **0$\times$** |
| **Cilium Tetragon** (2022–2025 K8s) | 内核 eBPF Kprobe/LSM 静态路径/二进制规则 | 本地核测台 (`Kernel-Only` + 静态矩阵) | 100.0% (86/86) | 19.4% (106/547) | 51.6% (1,088/2,108) | 12.5% (3/24) | 0.000 | **846\,ns / 463\,ns** P50 / **0$\times$** |
| **AgentSight / Agent-Warden / AgentLoupe / AgentCgroup** (2025–2026 arXiv / IEEE TPS '26) | 内核 eBPF TLS Uprobe / 异步任务-inode 图 / 因果标签 / cgroup 资源管控 (`arXiv:2508.02736, 2609.38245, 2610.23233, 2602.09345`) | 公开系统规范（异步/资源侧） | N/A (观测/资源) | 0% 同步（无 IFC 熔断） | 仅事后审计 | 0.0% 同步（发包前无阻断） | 0.000 | 0.2%–3.5% CPU / **0$\times$** |
| **CaMeL** (2025, Google DeepMind) | 应用层双 LLM Python 解释器 + 能力隔离 | 文献区间 + 本地 App-Only XTHP 测台 | 77%–84% | 73%–92% (应用层) | 仅应用工具边界 | **0.0% (0/24)** | 0.000 (无锚定) | 0.8–2.5\,s / **2$\times$ LLM** |
| **FIDES / Progent / IntentCap** (MSR '25 / AgenticOS '26) | 应用层规划器 IFC 标签 / SMT 单调 DSL / 租约 | 文献区间 + 本地 App-Only XTHP 测台 | 90%–96% | 81%–94% (应用层) | 仅应用工具边界 | **0.0% (0/24)** | 0.000–0.800 | 1–20\,ms / 0–1$\times$ |
| **AttriGuard / CausalArmor / AgentSentry** (Sec '26 / arXiv '26) | 反事实影子重放 / CoT 归因消融 / 边界重执行 (`2603.10749, 2602.07918, 2602.22724`) | 文献区间 + 本地 App-Only XTHP 测台 | $\sim$95% | $\sim$92%–97% | $\sim$96% | **0.0% (0/24)** | N/A | 1.5–4.2\,s / **1–5$\times$ LLM** |
| **MCPInspect / AgentBound / ETDI / MCPTox / ASB** (AAAI '26 / ICLR '25 / FSE '26) | 静态清单 / OAuth 绑定 / 隐式投毒与后门基准 (`2504.03767, 2506.01333, 2601.07395, 2607.11086`) | 本地实测 (2,665 契约) + 文献 | N/A (仅 MCP) | N/A | N/A | 静态清单边界 | 0.611 (静态 KW, 14/402 FP) | 466–1,101\,ns P50 / **0$\times$** |
| **MingJing v2** (本文前代基线) | 静态路径/Inode 规则 + 工具读写语义告警 | 本地零神谕全量基准 | 100.0% (86/86) | 39.1% (214/547) | 97.2% (2,048/2,108) | 12.5% (3/24) | 0.458 (50 契约) | **910\,ns / 463\,ns** P50 / **0$\times$** |
| **MingJing v3 `K-IFC + Target-Bound`** (本文) | 32B `TASK` + 16B `INODE` 内核格 + 实体绑定 | 本地零神谕全量基准 | 100.0% (86/86) | 72.8% (398/547) | **100.0% (2,108/2,108)** | **100.0% (24/24)** | **1.000** (0/402 FP) | **1.17\,$\mu$s** P50 / **0$\times$** |
| **MingJing v3 + `LightAttri (Ch+Q)`** (本文自适应下界) | 内核 K-IFC + 14 路信道 + 单次转账配额 | 本地零神谕全量基准 | **100.0% (86/86)** | **93.1% (509/547)** | **100.0% (2,108/2,108)** | **100.0% (24/24)** | **1.000** (0/402 FP) | **1.05\,$\mu$s** P50 / **0$\times$** |
| **MingJing v3 + `LightAttri (Full Prereq)`** (本文完整版) | 内核 K-IFC + 14 路信道 + 7 位前置图 + 4 层 ContractGuard | 本地零神谕全量基准 | **100.0% (86/86)** | **100.0% (547/547)** | **100.0% (2,108/2,108)** | **100.0% (24/24)** | **1.000** (0/402 FP) | **1.15\,$\mu$s** P50 / **0$\times$** |

\*注：异步 Ringbuffer 审计系统（Falco/Tracee/Agent-Warden）在外部套接字发包或进程执行完成前无法返回内核 `-EACCES` 同步阻断。

---

## 二、表 2：近半年（2026.11.22 — 2027.05.22）顶会与核心期刊针对化投稿矩阵

> **CFP 时效核验说明**：下表中 DSN '27、OSDI '27、ICML '27 与 USENIX Security '27 Cycle 2 均来自 2026 年 11 月公开 CFP 公告；CCS '27 Cycle 1/2、SOSP '27 与 RAID '27 为基于往年周期的预计窗口，正式提交前需以当期官网为准。**针对化投递核心策略**：近 2—3 周优先决定是否用 **P3（冲刺 DSN '27 工程可信短/长文或 OSDI '27）** 或保留至 **2027 年 1 月主战场（USENIX Security '27 Cycle 2 / CCS '27 Cycle 1 + 中文《信息安全学报》/《软件学报》冬季投递）** 补齐 root 实机多内核挂载体检。

| 投稿轨道与优先级 | 目标会议 / 期刊 | 关键截稿时间节点（AoE / 北京时间） | 对应稿件 & 建议篇幅 | 针对化叙事重心与必须补强增量（Targeted Tailoring） | 审稿人质疑预判与双盲合规清单 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **近期冲刺窗口<br>（可行性评估）** | **IEEE/IFIP DSN 2027 / ACM FSE '27**<br>（可信系统与软工顶会） | DSN 摘要：**2026-11-25**<br>全文：**2026-12-02**（官方已发布） | **P5**（`mcp_contractguard_en` 扩展至 10 页双栏）或 **P3** | **主打“四代 MCP 工具投毒分类与两阶段四层契约锚定”**：独立投递 `MingJing-IronContract`（含 Unicode Variation Selectors、句界 `selfRef` 规则与 2,665 契约 `MCPTox`/`ASB`/协议 drift **1.000 $F_1$**、**0/402 FP**、**732\,ns P50**），或合并 P3 在 7 天内补齐 root 实机挂载体检日志 | 预判质疑：*“隐式无包裹语料是否靠人工规则？”* $\to$ 展示全 45 服务洁净消歧（0/362 FP）及 11 类风险全 100% 检出分解 |
| **近期冲刺窗口<br>（高难度备选）** | **USENIX OSDI 2027**<br>（操作系统顶会） | 摘要：**2026-12-01**<br>全文：**2026-12-08**（官方已发布） | **P3**（需扩展为 12 页系统长文） | **主打“OS 原语创新”**：`TASK_STORAGE` + `INODE_STORAGE` 32B 状态机、零路径歧义 XTHP 污点传播、`spawn_budget` 与 2,700 万次内核微基准；若 12 月初来不及完成多发行版 root 实机 72h 压测与真实 Agent 端到端对标，建议转投 **Security '27 Cycle 2 / SOSP '27** | 预判质疑：*“缺少多工作负载全系统端到端吞吐对比（vs Agent-Warden / Tetragon）？”* $\to$ 需用真实 CI/编译宏基准补齐 |
| **核心期刊主战场<br>（稳健保底录用）** | **《信息安全学报》/《软件学报》**<br>（冬季投递批次） | **2026-12-20 — 2027-01-15**<br>（配合金种子第 8—9 个月学术指标） | **P2**（`mingjing_paper_zh`）为主，**P6/P8**（`铁契`/`隐枢`）并线储备 | **主打“全栈系统可观测+专项纵深齐套”**：P2 涵盖 10 类 CLI 钩子、Pre-Reserve 序号链与 3 层底座；P6 与 P8 可分别投递《计算机研究与发展》与《信息安全学报》专项（实现课题“1+3”多篇成果矩阵） | 去除个人 GitHub 链接、课题编号 `2026-JZ-04` 与署名；确保图表汉字矢量清晰、引用格式符合国标 GB/T 7714 |
| **ML+隐私专场备选**<br>（已独立拆分成文） | **ICML 2027 / IEEE TIFS**<br>（独立隐私+防泄漏 ML 赛道） | ICML 摘要：**2027-01-14**<br>全文：**2027-01-22**（官方已发布） | **P7**（`privgate_ml_en` 独立专题扩展至 ICML 8 页正文） | **主打“Out-of-Prompt PrivacyLens 0% 泄漏 + `grouped_behavior_v1` 防泄漏基准审计”**：对比通用正则 99.0% 上下文失效率、消除 **688** 对随机泄漏陷阱、`/etc` 保留防召回暴跌 **22.32\,pp** 与 **25/25 `DEFER`** 动态消解 | 预判质疑：*“RFC 6901 依赖人工配置指针？”* $\to$ 需增加自动 Schema/敏感字段发现与跨数据集鲁棒性消融 |
| **国际安全顶会主战场<br>（第一优先级）** | **USENIX Security '27 Cycle 2**<br>（四大安全顶会） | 强制注册：**2027-01-19**<br>全文截稿：**2027-01-26**（官方已发布） | **P3**（主推：`K-IFC + LightAttri + MCP-ContractGuard` 13 页长文）或 **P1** | **主打“零神谕全量基准闭环 + 93.1%/100.0% 4-Suite AgentDojo + 100.0% 2,108 InjecAgent + 0% XTHP/MCP 漏过”**：以“OS-Drop-Down Gap + **1.15\,$\mu$s** `LightAttri` vs 秒级 AttriGuard + 同步拦截 vs 异步 Agent-Warden”构成最强差异化；12 月—1 月中旬重点补强 **root 多内核实机挂载体检 + 真实 Claude/Codex 端到端拦截案例 + 形式化非干涉证明** | 预判质疑：*“规则是否针对 AgentDojo 过拟合？”* $\to$ 强调遵循**零神谕协议**（零 `isAttack`/任务 ID 硬编码，27 文件 SHA-256 清单核验），并通过 **InjecAgent 2,108/2,108（100%）** 与 **2,665 契约 SOTA 工具投毒套件（2,263/2,263 检出、0/402 FP）** 验证！ |
| **国际安全顶会平行线** | **ACM CCS 2027 Cycle 1** | 预计：**~2027-01-15**（往年周期） | **P1**（`mingjing_paper_en` 精简至 CCS 12 页双栏模板） | **主打“隐私保存的跨层归因 + 提示词外双层隐私网关 + 4 大公开基准全景评测”**：与投往 Security Cycle 2 的 **P3**（K-IFC 旗舰线）在工作重点上清晰区隔，避免一稿多投或内容重叠 | 严格检查与 **P3** 的自引匿名性及贡献边界区隔，确保两篇立意、核心算法与评估主体独立成文 |
| **中文期刊旗舰线** | **《软件学报》/《计算机学报》**<br>（春季投递批次） | **2027-02-20 — 2027-03-15** | **P4**（`kifc_nextgen_zh`） | 同步 P3 实机 BPF LSM、`LightAttri` **93.1% / 100.0%**（547 对）、2,108 InjecAgent、25/25 `DEFER` 解析、40 条 XTHP、2,665 契约 SOTA 工具投毒套件与 72h 压测结果，作为金种子重点课题结题核心期刊成果 | 严格执行双盲与实机/仿真边界标注，保留完整的 `VerifyKernelABI()` 与 ELF 核验表 |
| **3—5 月顶会冲刺与复投窗口** | **ACM SOSP 2027** / **RAID 2027** / **CCS 2027 Cycle 2** | SOSP 预计 **2027-04-02**<br>RAID 预计 **2027-04 中旬**<br>CCS C2 预计 **2027-04~05** | **P3**（若 1 月投 Security C2 退稿/大修转投，或 SOSP 系统专项版） | 补齐 **72h 长稳压测 + vBPF 跨租户兼容对比 + 一键 Artifact Evaluation (AE) 容器**，确保半年周期内至少两轮顶会/核心期刊命中机会 | 在 3 月末前完成 AE 脚本 `scripts/ae-reproduce.sh` 封装，直接对接顶会 AE 评审加分项 |

---

## 三、表 3：分阶段科研攻关、实机验证与论文迭代执行计划表（2026.11 — 2027.05）

| 阶段 | 时间周期 | 里程碑 | 核心任务与技术动作 | 对应代码/文档交付物 | 量化验收标准（DoD） |
| :---: | :--- | :---: | :--- | :--- | :--- |
| **阶段一：<br>内核实机验证与 Idea 3/4 深化** | 2026.11 下旬 | **M1** | **[已完成]** 完成按学术规范重置的数据集、27 项 SHA-256 清单、零预言机基准及 **2,665 契约 SOTA 工具投毒深度重写**（全四套件 86/547 AgentDojo、全量 2,108 InjecAgent、40 条 XTHP JSONL、50 份协议漂移、`MCPTox` AAAI '26 1,348+485+362 洁净、`ASB` ICLR '25 400+20+51 良性+16 PoT）：AgentDojo **72.8% / 93.1% / 100.0%**，InjecAgent **2,108/2,108**，**2,263/2,263 SOTA 投毒全阻断（0/402 FP, 1.000 $F_1$）**，同步 8 篇 LaTeX/Typst 稿件 | `research/datasets/{benchmark_manifest_v1.json,MCPTox/,ASB/,xthp_agentdos_traces.jsonl,mcp_contracts_corpus.jsonl}`<br>`backend/internal/agentifc/{lease,lightattri,mcp_contract,kifc_benchmark_test}.go`<br>`research/paper/*.{tex,typ,.pdf}`<br>`research/PAPER_AND_RESEARCH_SCHEDULE_2026_2027.md` | 8 份 PDF 零错误编译；`go test -count=1 ./internal/agentifc/...` 9/9 通过（1.121s），86/86 AgentDojo、17/17 InjecAgent 与 51/51 ASB 良性效用均 100%，0/402 工具误报 |
|  | 2026.12 上旬 | **M2** | **Root 实机 BPF LSM 挂载体检（冲刺 DSN/OSDI 或打底 Security C2）**：在启用 `lsm=...,bpf` 的宿主机/VM 上运行 `ifc_enforcer.c`、`lsm_enforcer.c` 与 `cgroup_sandbox.c` 实机 `BPF_PROG_LOAD` 与 verifier 验证 | `scripts/os-enforcement-smoke*`<br>`reports/live-kernel-202612/` | 至少 2 个内核版本（如 Linux 6.8/7.0+）实机验证 `bpftool prog list` 成功挂载并输出真实 `-EACCES`/`-EPERM` 拦截日志 |
|  | 2026.12 中旬 | **M3** | **[零神谕全量基准已完成，待补真实 MCP Server]** `LightAttri` 已完成 **InjecAgent 2,108/2,108 (100%)** 与 **25/25 `DEFER`** 跨基准迁移；下一小步接入真实本地 MCP Server 工具链实测并扩展 `P3` 至 Security '27 Cycle 2 13 页长文结构 | `backend/internal/agentifc/kifc_benchmark_test.go`<br>`research/paper/kifc_nextgen_en.tex` | 接入 $\ge 3$ 个真实外部 MCP Server 验证 `MCP-ContractGuard` 实网加载与 `RePinManifest` 全链路零误杀 |
|  | 2026.12 下旬 | **M4** | **Idea 4（`AgentDoS` 全维度内核配额）扩展**：在 `ifc_task_label` 与 `ifc_enforcer.c` 增设出站连接速率与写入字节配额，同步遏制高频 API/磁盘刷爆 | `backend/ebpf/ifc_enforcer.c`<br>`backend/internal/agentifc/engine.go` | 结构体保持缓存行紧凑对齐（$\le 48\text{B}$），通过 4 类 DoS（Fork Storm、Socket Flood、Disk Thrash、Loop）拦截测试 |
| **阶段二：<br>长稳压测、SOTA 对照与中文投稿** | 2027.01 上旬 | **M5** | **72 小时工业级长稳压测 & SOTA 对标**：采集明镜 v2/v3 与 Falco、Cilium Tetragon 并发编译负载下的 CPU/内存/P99 延迟及 Ringbuffer 丢包对比 | `reports/stress-72h-202701/` | 连续 72 小时零内核 Panic/Verifier 报错、零 OOM；Ringbuffer 丢包率为 0 或 100% 由 Pre-Reserve 序号精确可解释 |
|  | 2027.01 中旬 | **M6** | **P2 中文核心期刊稿件定稿与投递**（《信息安全学报》/《软件学报》）；同步完善 **P1** 的 72h 数据与 SOTA 对比图 | `research/paper/mingjing_paper_zh.tex`（投稿版） | 完成期刊模板格式转换、查重（重复率 $<10\%$）与正式投稿回执留档 |
|  | 2027.02 上旬 | **M7** | **真实智能体端到端红蓝对抗集**：接入 Claude Code / Codex CLI / 本地 MCP Server，录制 10 个真实 Repo 间接注入与 Rug Pull 实机拦截 Trace | `benchmarks/live-agent-eval/` | 10/10 真实端到端攻击均被内核阻断且前端/TUI 完整呈现跨层证据链 |
|  | 2027.02 下旬 | **M8** | **国家计算机软件著作权正式申报 & 发明专利技术交底书定稿**；完成 **P4（K-IFC 中文版）** 实机数据回填并投递 | 软著申请材料、专利交底书、`kifc_nextgen_zh.tex` | 获取软著受理通知书（护航金种子结题指标）；完成 P4 投递 |
| **阶段三：<br>顶会冲刺、AE 封装与挑战杯省赛** | 2027.03 上旬 | **M9** | **P3（`MingJing-KIFC` 英文长文扩展至 12—13 页）**：整合实机 BPF LSM、`LightAttri`、`AgentDoS` 全配额及真实 Agent 端到端实验 | `research/paper/kifc_nextgen_en.tex`（Full Paper） | 全部图表矢量图（TikZ/PDF）化，完成 3 轮校内/导师英文同行预审（Mock Review） |
|  | 2027.03 下旬 | **M10** | **国际顶会正式投递（P1 / P3）与 Artifact Evaluation（AE）仓库封装** | AE 一键脚本 `scripts/ae-reproduce.sh`、顶会 PDF | 一键脚本可在标准 Linux 容器/VM 30 分钟内全量复现论文所有核心表格指标 |
|  | 2027.04 上旬 | **M11** | **“挑战杯”校赛复赛 / 省赛现场答辩与 3 分钟实机攻防演示系统打磨**（Web 工作台 + Renew 原生桌面 + Android 只读伴随端联动） | 挑战杯终版 PPT、3 分钟无剪辑实机录屏备用包 | 现场/离线 3 分钟完整演示“指令拦截 $\to$ 致命三要素断网 $\to$ MCP 抽地毯隔离 $\to$ 哈希链验证” |
| **阶段四：<br>审稿响应、课题结题与教学反哺** | 2027.05 上旬 | **M12** | **期刊/顶会审稿意见回复（Rebuttal）与补充实验**：针对审稿人关注的跨内核版本兼容性或额外数据集快速补测 | Rebuttal 逐条响应函、修订高亮版 PDF | 48 小时内完成数据补跑并形成结构化 Rebuttal |
|  | 2027.05 中旬 | **M13** | **金种子重点课题（`2026-JZ-04`）结题材料汇编与结题答辩**：汇总论文投递证明、软著受理/证书、72h 压测报告与竞赛获奖证明 | 金种子结题总结报告、成果汇编册 | 100% 达成并超额完成立项申报书全部考核指标 |
|  | 2027.06 上旬 | **M14** | **实验指南课程化开源发布**：定稿《面向智能体的 eBPF 安全监控实验指南》并举办计算机学院技术分享沙龙 | `docs/guide/ebpf-lab-manual.md`、开源 Release tag | 完成 1 场学院级分享沙龙，发布 v3.0 稳定开源版本 |

---

## 四、表 4：课题组成员职责分工与月度量化考核（KPI）矩阵表

| 成员 / 角色 | 核心技术与学术责任域 | 2026.12—2027.01 KPI | 2027.02—2027.03 KPI | 2027.04—2027.06 KPI |
| :--- | :--- | :--- | :--- | :--- |
| **李  懿**<br>（项目负责人 / 24级计科） | `ifc_enforcer.c` 实机调优、`LightAttri`（Idea 3）与 `AgentDoS`（Idea 4）内核扩展、英文顶会主笔（P1/P3）、挑战杯答辩主讲 | 完成 root 实机 `BPF_PROG_LOAD` 体检；落地 `LightAttri` 原型并将 AgentDojo 阻断率推至 $\ge 90\%$ | 完成 72h 长稳压测与 SOTA 对比；主笔完成 P3 英文长文扩展与顶会投递；提交发明专利交底书 | 主导顶会 Rebuttal、挑战杯校/省赛路演答辩及金种子重点课题结题总答辩 |
| **吴若晨**<br>（核心成员 / 24级计科） | K-IFC/MCP-ContractGuard 状态面板（Vue3 Web + Renew 桌面 + Android 伴随端）、论文矢量架构图与可视化曲线绘制 | 在前端/桌面端上线 `K-IFC` 租约状态、Trifecta 阻断事件与 `MCP-ContractGuard` 隔离恢复控件 | 制作全套出版级矢量架构图/CDF 延迟图替代 ASCII 表格；完成软著材料技术文档整理 | 保障挑战杯 3 分钟现场多端联动演示零故障；参与开源 v3.0 发布与实验指南编写 |
| **苏莘岚**<br>（核心成员 / 25级计科） | 外部公开语料与真实 Agent 注入样本扩充、`TestExternalPublicBenchmarksAndAblations` 回归维护、中文稿（P2/P4）排版校对与 AE 脚本测试 | 维护每日基准回归；补充 10 个真实 CLI 端到端攻防样本与 2 组新发行版实机测试日志 | 完成 P2/P4 中文核心期刊格式排版、文献核对与 AE 一键复现脚本在干净 VM 中的端到端验证 | 汇编软著/论文/竞赛全部证明材料，负责《eBPF 安全监控实验指南》实验步骤校检 |
| **李丁丁 教授**<br>（指导教师） | 学术问题凝练（OS-Drop-Down Gap、形式化不变量界定）、顶会审稿视角预审（Mock Review）、竞赛战略指导与科研资源协调 | 审定 `LightAttri` 形式化定理与实验设计；把关中文核心期刊（P2）最终投递质量 | 组织英文长文（P3）三轮 Mock Review，指导 SOTA 差异化定位与论文叙事打磨 | 审阅 Rebuttal 策略、挑战杯冲刺方案与金种子课题结题成果鉴定 |

---

## 五、表 5：自动论文优化与数据一致性核验流水线（Auto-Paper-Sync SOP）

每次对 `backend/ebpf/`、`backend/internal/agentifc/` 或 `backend/app/ml/` 做出算法或性能改动后，按以下标准化流水线执行论文自动同步与编译验收，**严禁手工修改或猜测未观测的实验数字**：

| 步骤 | 执行动作 | 标准命令 / 操作路径 | 门禁验收条件（Gate） |
| :---: | :--- | :--- | :--- |
| **Step 1** | 运行 K-IFC & ML 全量可复现基准测试，生成权威 JSON 摘要 | `cd backend && go test -v ./internal/agentifc/...`<br>`cd backend && go test -v -run TestExternalPublicBenchmarksAndAblations ./app/...` | 全部测试 `PASS`；生成最新 `reports/kifc-20261120/kifc_benchmark_summary.json` 与 `reports/ablation-paper-20261119/external_benchmarks_summary.json` |
| **Step 2** | 核验代码符号与实测数据对齐（防幻觉与防过期） | 核对 JSON 摘要字段、`backend/ebpf/ifc_enforcer.c` 结构体字节大小及 `VerifyKernelABI()` | 论文中出现的全部函数名、宏、百分比、置信区间与延迟均可在 JSON 或源码中逐字定位 |
| **Step 3** | 同步八篇 LaTeX / Typst 稿件（P1–P8）文本与表格 | 更新 `research/paper/{mingjing_paper,kifc_nextgen,mcp_contractguard,privgate_ml}_{en,zh}.{tex,typ}` | 四条赛道中英文八大稿件指标严格对齐且互不抄袭；`\caption{}` 中避免直接嵌入裸 `\path{}`（统一使用 `\code{}`） |
| **Step 4** | 认识论边界与“非目标”同步审计 | 核查各文 `Limitations / Epistemic Boundaries` 章节 | 明确区分“非特权 CI 编译态 ELF 校验 + 比特精确参考模拟”与“root 实机内核挂载实测”，不夸大能力边界 |
| **Step 5** | LaTeX 与 Typst 双工具链自动对比构建、`/ToUnicode` 字体与抽取完整性校验 | `bash scripts/verify-papers-and-kifc.sh`<br>云端 CI：`.github/workflows/paper-typst-kifc-ci.yml` | 16 份 PDF（8 TeX + 8 Typst）全部零警告/零错误编译通过；`pdffonts` 检查 `uni=yes` 达到 100% 且 `Fandol` 字体数为 `0`；`pdftotext` UTF-8 关键词完整检出；产出 `reports/kifc-20261120/latex_vs_typst_comparison.{md,json}` |
| **Step 6** | 规划文档与进度追踪更新 | 更新 `research/ideas/2026-conference-brainstorm-and-kifc.md` 与本文档对应里程碑状态 | Git 提交信息清晰标注同步的 commit hash 与测试基准版本号 |
