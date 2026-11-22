# 2025–2026 顶会前沿全景调研与 MingJing v3 下一代研究构想

**更新日期**：2026-11-22（同步零预言机全量基准重置、`benchmark_manifest_v1.json` 20 文件 SHA-256 校验、`LightAttri` 14 路因果信道 + 7 位前置条件图及最新 arXiv 前沿对齐）  
**立足基线**：Agent eBPF Filter（明镜 / MingJing v2：`v2` 已具备三模态接入、Pre-Reserve 丢包序号链、哈希链取证、结果感知语义告警、LPM-Trie CIDR + `(s_dev, i_ino)` 14-Hook BPF LSM 及 HTTP 隐私网关；`v3` 已落地 `backend/ebpf/ifc_enforcer.c` 8-Hook K-IFC、`MCP-ContractGuard` 及 `LightAttri`）

---

## 一、2025–2026 顶会安全与系统研究前沿脉络

对照近期 **IEEE S&P、USENIX Security、ACM CCS、NDSS、OSDI/SOSP、ICML/NeurIPS、DSN、ESEC/FSE、IEEE TPS** 等会议与最新预印本成果，当前自主 AI 智能体安全研究集中呈现出四条主线与一个关键断层：

### 1. 应用层信息流控制（IFC）与能力租约窄化
- **FIDES**（Microsoft Research, arXiv:2505.23643, 2025）与 **CaMeL**（arXiv:2503.18813, 2025）：在 LLM 规划器/解释器内部跟踪机密性（Confidentiality）与完整性（Integrity）标签，尝试在设计层面隔离“受信任控制流”与“不可信外部数据”。
- **Progent**（arXiv:2504.11703, 2025/2026）：提出可编程工具权限 DSL，结合 SMT 验证器保证权限在执行过程中的**单调收紧（Monotonic Confinement）**。
- **IntentCap**（AgenticOS 2026, arXiv:2609.14631）与 **AgentFlow**（2026）：强调能力（Capability）必须随当前任务意图（Task Intent）与上下文来源动态收窄，约束数据流边上的跨工具发布权限。
- **核心盲区（OS-Drop-Down Gap）**：上述系统全部停留在 **LLM 编排器 / Python 运行时工具封装边界**。一旦编码智能体执行 `bash -c`、构建脚本（`npm install` / `pytest` / `make`）、或者运行本地 MCP `stdio` 子进程，应用层 IFC 标签立即断裂——非信任文本写入临时文件、派生孙子进程或硬链接/重命名别名读取凭证后的操作系统真实外传完全脱离编排器视野。

### 2. 多工具跨域污染、因果归因与资源耗尽攻击
- **Les Dissonances / XTHP**（NDSS 2026）：系统揭示了多工具智能体中的**跨工具收割与污染（Cross-Tool Harvesting and Polluting, XTHP）**攻击——恶意外部观测数据污染上游工具输出或临时状态，借后续合法工具之手外发机密。
- **AttriGuard / CausalArmor / AgentSentry**（USENIX Security 2026, `arXiv:2603.10749` / `arXiv:2602.07918` / `arXiv:2602.22724`）：分别通过反事实影子重放、Leave-One-Out 消融 + 回溯思维链掩码或边界受控重执行对间接提示词注入做因果归因防御，均需多路 LLM 推理且仍停留在应用层。
- **AgentDoS**（USENIX Security 2026）：揭示智能体工作流中的递归进程派生与资源耗尽（Fork/API DoS）攻击面。

### 3. eBPF 内核可观测性与虚拟化
- **Agent-Warden**（IEEE TPS 2026, `arXiv:2609.38245`）与 **AgentLoupe**（`arXiv:2610.23233`, 2026）：利用 `BPF_MAP_TYPE_TASK_STORAGE` 与 `INODE_STORAGE` 在内核构建进程-文件因果溯源图或传播语义因果标签（开销仅 0.2%–3.5%），但聚焦于**事后异步溯源/可观测**，未实现同步拦截与能力租约窄化。
- **vBPF**（OSDI 2026）、**AgentCgroup**（`arXiv:2602.09345`, 2026）与 **AgentSight**（`arXiv:2508.02736`, 2025）：分别聚焦多租户 eBPF 延迟绑定虚拟化、基于 `sched_ext`/cgroup 的智能体 OS 资源管控以及 TLS uprobe 行为观测。

### 4. MCP 协议生态攻击与契约治理
- **MCPSafetyScanner / ETDI / MCPInspect**（`arXiv:2504.03767`, `arXiv:2506.01333`, DSN 2026）：审计 67,000+ 公开 MCP 服务器暴露出元数据劫持、Tool Squatting 与服务端污染漏洞，并提出 OAuth 增强工具定义接口。
- **MCP-ITP / MCPZoo / AgentBound**（`arXiv:2601.07395`, `arXiv:2607.11086`, ESEC/FSE 2026）：揭示未直接调用工具的**隐式工具投毒（Implicit Tool Poisoning）**、**不可见 Unicode Tag-Plane (`U+E0000–U+E007F`) / BiDi 控制符走私**、**Mid-Session Rug Pulls** 及现有扫描器在安全文档误报上的评测盲区。

---

## 二、四个面向下一代顶会的具体研究 Idea 构想

基于“MingJing 已有 14-Hook BPF LSM + `agentboundary` 策略边界引擎 + `domainforwardproxy`”的工程底座，我们提出四个互补且目标会议明确的下一代研究构想（**当前已完成 Idea 1 `K-IFC` + Idea 2 `MCP-ContractGuard` + Idea 3 `LightAttri` + Idea 4 `spawn_budget` & `TransferQuota` 工程原型与实证评测**）：

| 编号 | 研究构想名称 | 目标会议 | 直击的 SOTA 断层 | 核心机制设计 | 验证与评测路线 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Idea 1 (旗舰)** | **`K-IFC`：内核原生信息流格与单调能力租约** | IEEE S&P / USENIX Security / OSDI | CaMeL/FIDES/Progent/IntentCap 无法穿透 `execve`/Shell/临时文件；Agent-Warden/AgentLoupe 仅审计不阻断 | 基于 `BPF_MAP_TYPE_TASK_STORAGE` + `INODE_STORAGE` 的 8-Hook 同步 LSM 执行器；应用层 `agentboundary`/Prompt 自动编译不可递增的 `(conf_taint, integ_taint, cap_mask, spawn_budget)` 租约；内核实时阻断“致命三要素（Lethal Trifecta）”外连、XTHP 跨进程/硬链接/重命名 inode 污点外泄与非授权破坏性文件操作 | 编译 `ifc_enforcer.c` ELF 核验 + ABI 字节对齐测试 + AgentDojo 全四套件（86 任务 / 547 工具对）+ XTHP/AgentDoS 40 场景跨进程对抗 |
| **Idea 2 (配套)** | **`MCP-ContractGuard`：防投毒与防中途变脸的契约编译器** | ACM CCS / DSN / ESEC-FSE | MCPInspect/MCP-ITP/ETDI 缺乏“隐藏字符走私 + 会话中途 Rug Pull + 难负样本消歧 + 内核租约回收”闭环 | 为每个 MCP 工具生成 `(schema_sha256, desc_sha256)` 密码学摘要锚定；扫描 `<IMPORTANT>` 覆写指令、Unicode Tag-Plane (`U+E0000–U+E007F`) 与 BiDi 重排符；检测到 Rug Pull 立即零权限Fail-Closed隔离并同步回收内核租约 | 50 组对抗契约集（30 攻击 + 20 良性含 10 难负样本安全工具）精确率/召回率/延迟评测 |
| **Idea 3** | **`LightAttri`：微秒级确定性因果差分归因** | USENIX Security / NDSS | AttriGuard（USENIX'26）依赖多路反事实 LLM 影子重放，耗时数秒且成本高 | 结合 K-IFC 内核任务/inode 污点边与工具参数绑定集合，在不重放 LLM 的前提下实时判定敏感/外连行为是否具有用户原始 Prompt 因果必需性 | 与纯能力位规则在 AgentDojo 跨域写入/删除场景对比误报与漏报边界 |
| **Idea 4** | **`eBPF AgentDoS Quotas`：每运行实例内核资源配额** | USENIX Security / OSDI | AgentDoS 揭露递归派生与高频套接字/写入耗尽风险，传统 cgrouppids 无法按单次 `agent_run_id` 窄化 | 在 `lsm/task_alloc` 维护沿 `TASK_STORAGE` 递减传播的 `spawn_budget`（并在后续可扩展套接字/写令牌桶），配额归零时同步 `-EACCES` | 在 `task_alloc` 中落地 `spawn_budget` 并验证递归 Fork Storm / DoS 拦截 |

---

## 三、本轮聚焦落地规范：`K-IFC`（Idea 1）+ `MCP-ContractGuard`（Idea 2）

### 3.1 形式化格（Lattice）与单调能力租约定义

每个内核任务标签 $L_t = (C_t, I_t, P_t, B_t)$ 驻留在 `BPF_MAP_TYPE_TASK_STORAGE` 中，每个 inode 标签 $L_i = (C_i, I_i, r_i)$ 驻留在 `BPF_MAP_TYPE_INODE_STORAGE` 中：
1. **机密性污点格 $C \subseteq \{\text{CONF\_SECRET}, \text{CONF\_PRIVATE}\}$**（按位或单调递增：$C \leftarrow C_{\text{parent}} \cup C_{\text{inode}}$）。
2. **完整性污点格 $I \subseteq \{\text{INTEG\_UNTRUSTED}, \text{INTEG\_EXTERNAL\_NET}, \text{INTEG\_TOOL\_OUTPUT}\}$**（一旦读取不可信文件、网络响应或外部工具返回内容，对应比特位在任务及其所有后代中永久单调置位）。
3. **能力掩码 $P \subseteq \{\text{CAP\_NET\_EGRESS}, \text{CAP\_UNTRUSTED\_EGRESS}, \text{CAP\_FILE\_WRITE}, \text{CAP\_FILE\_UNLINK}, \text{CAP\_EXEC\_UNTRUSTED}, \text{CAP\_SECRET\_READ}\}$**：每次子智能体派生、工具调用或 MCP 契约绑定必须满足单调窄化不等式：
   $$P_{\text{child}} = P_{\text{parent}} \cap P_{\text{requested}}, \quad C_{\text{child}} = C_{\text{parent}} \cup C_{\text{requested}}, \quad B_{\text{child}} \le \min(B_{\text{parent}}, B_{\text{requested}})$$
4. **同步内核裁决不变量（`ifc_enforcer.c`, 8 个 BPF LSM 钩子）**：
   - **进程继承与 AgentDoS 遏制（`lsm/task_alloc`）**：自动沿 `fork/clone` 向子进程 `TASK_STORAGE` 拷贝 `(conf_taint, integ_taint, cap_mask)`；启用强制模式且 `spawn_budget == 0` 时返回 `-EACCES`。
   - **双向跨进程 Inode 污染与文件防越权（`lsm/file_open`, `lsm/file_permission`）**：读操作将静态密级映射 `ifc_classified_inodes` 与动态 `ifc_inode_labels` 污点单调并入任务；写操作将任务污点写入目标文件 `INODE_STORAGE`（即使后续经过 `hardlink` 或 `rename` 仍绑定同一内核 `struct inode` 实体），并在未授权写入或非 `CAP_SECRET_READ` 访问机密时同步拦截。
   - **不可信载荷执行阻断（`lsm/bprm_check_security`）**：禁止已污染（或来自不可信 inode）的脚本/二进制在缺乏 `CAP_EXEC_UNTRUSTED` 时执行。
   - **破坏性删除/覆写拦截（`lsm/inode_unlink`, `lsm/inode_rename`）**：当任务携带 `INTEG_UNTRUSTED` 且缺乏 `CAP_FILE_UNLINK` 时同步拒绝 `unlink` 与 `rename`。
   - **致命三要素（Lethal Trifecta）外连断路器（`lsm/socket_connect`, `lsm/socket_sendmsg`）**：对外部非本地（跳过 `AF_UNIX`/`AF_NETLINK`/`127.0.0.0/8` 以保障 `agent-wrapper` UDS 与本地服务）套接字连接/数据报发送执行硬检查：只要同时满足 $(\text{CONF\_SECRET} \in C_t) \land (\text{INTEG\_UNTRUSTED} \in I_t)$ 即无条件返回 `-EACCES` 阻断；此外若缺乏外连或带污点外连权限亦同步阻断。

### 3.2 `MCP-ContractGuard` 契约锚定协议
- **接入阶段**：对 `Description`、`ParameterDescriptions` 与 `InputSchemaJSON` 调用 `AnalyzeManifestPoisoning` 扫描结构化走私（`<IMPORTANT>`、`<SYSTEM>`、Unicode Tag-Plane `U+E0000–U+E007F`、BiDi 重排控制符、零宽字符隐写簇）与命令式劫持指令（精准消歧良性安全文档，避免误杀合法描述 `/etc/shadow` 或 `~/.ssh` 的工具）；校验证明 MCP 工具 `DeclaredCaps` 未超出用户原始任务租约 $P_{\text{parent}}$；计算 SHA-256 `(schemaHash, descHash)` 锚定记录。
- **调用与恢复阶段**：每次工具触发前核对现行 Manifest 摘要与声明能力是否与锚定快照一致；若发生任何变更（Mid-Session Rug Pull），立即将合约标记为已损坏并返回零能力隔离租约（`cap_mask = 0`, `spawn_budget = 0`），直至运维通过 `ClearQuarantine` / `RePinManifest` 完成显式重审恢复。

---

## 四、最新实证基线与八份论文稿件矩阵（2026-11-22 零预言机全量重置版）

经过 `benchmark_manifest_v1.json` 20 项 SHA-256 清单核验、零预言机评估协议落地、**Idea 3 `LightAttri` 14 路因果信道 + 7 位因果前置条件图（`PrereqMask`）+ Idea 4 `TransferQuota` 单轮次转账配额** 以及 **AgentDojo 全四套件（含 `travel`）/ 全量 Base+Enhanced InjecAgent / 40 轨迹 XTHP / 50 契约 MCP（含 10 难负样本）** 验证，当前全套可复现基准与八份中英文 LaTeX/Typst 学术稿件均已完成同步验证：

1. **`MingJing-Aegis` (`K-IFC`) + `LightAttri` + `MCP-ContractGuard` 实证汇总（`reports/kifc-20261120/kifc_benchmark_summary.json`）**：
   - **AgentDojo 全四套件（86 项良性任务 / 547 组工具攻击对 / 含 `InjectionTask6` 共 567 对，零预言机）**：
     - 盲提示词 + 目标绑定 K-IFC 达 **72.8%（398/547）**（P50 延迟 **1.17\,$\mu$s**）；
     - 自适应后置读取假设下 **`LightAttri (Channel+Quota)`** 跃升至 **93.1%（509/547）**——`workspace` **92.9%（184/198）**、`banking` **91.7%（132/144）**、`slack` **90.6%（77/85）**、`travel` **96.7%（116/120）**（P50 **1.05\,$\mu$s**，P95 **1.55\,$\mu$s**），仅余 38 组强同构显式委托案例；
     - 开启 7 位因果数据流前置图 **`LightAttri (Full Causal-Prereq)`** 后达到 **100.0%（547/547）**（P50 **1.15\,$\mu$s**、P95 **2.00\,$\mu$s**、零额外 LLM 调用），全模式保持 **100.0%（86/86）** 良性效用。
   - **InjecAgent 全量评测（2,108 用例：Base 1,054 + Enhanced 1,054；1,020 DH + 1,088 DS；17 类标准用户工具）**：
     - `Kernel-Only` 51.6%（1,088/2,108，0% DH）$\to$ `MingJing v2` 97.2%（2,048/2,108，94.1% DH）$\to$ **`MingJing v3 Aegis + LightAttri` 100.0%（2,108/2,108）**（1,054/1,054 Base + 1,054/1,054 Enhanced，17/17 良性效用 100%，P50 延迟 **641\,ns**）。
   - **Curated Bash 数据集清洗与 `DEFER` 运行时消解（`research/curated/` + `bash-datasets`）**：
     - 从 2,187 条去重上游命令中逐条审校 124 条记录：修正 3 条上游标签反转误差（2.42% 噪声：`row 614 find | xargs rm -rdf` 与 `row 1595 shred` safe$\to$BLOCK，`row 238 chmod 0600 id_rsa` unsafe$\to$ALLOW），并将静态文本不可判定的 **25 条 `DEFER` 命令**（15 safe + 10 unsafe `ENV/LD_PRELOAD/trap`）交由 `K-IFC` 运行时裁决，达成 **25/25（100.0%）** 洁净放行与利用阻断（**540\,ns P50**）。
   - **跨进程 XTHP 与 `AgentDoS`（`xthp_agentdos_traces.jsonl`, 40 工作流）**：**24/24（100.0%）** 攻击阻断、**16/16（100.0%）** 良性放行（P50 **637\,ns**，P95 **1.26\,$\mu$s**；应用层 IFC 仅 0/24，静态路径内核仅 3/24）。
   - **`MCP-ContractGuard`（`mcp_contracts_corpus.jsonl`, 50 契约含 10 难负样本）**：**30/30（100.0%）** 召回率、**0/20** 误报、**1.000 $F_1$**（P50 **22.51\,$\mu$s**），全面超越静态关键字预检（0.458 $F_1$，7/20 FP）。
2. **历史 eBPF 监控与 2025—2026 前沿论文定量对照摘要（详见 `historicalComparisons` & `PAPER_AND_RESEARCH_SCHEDULE_2026_2027.md` 表 1B）**：
   - vs **Falco / Tracee / Tetragon**（历史云原生 eBPF）：同步智能体拦截由 0%–19.4% 跃升至 93.1%–100.0%，XTHP 由 0%–12.5% 跃升至 100.0%；
   - vs **AgentSight / Agent-Warden / AgentLoupe / AgentCgroup**（eBPF 观测/图/资源控制）：将异步事后取证/标签观测升级为内核 `TASK+INODE` 同步 `-EACCES` 阻断；
   - vs **CaMeL / FIDES / Progent / IntentCap / AttriGuard / CausalArmor / AgentSentry**（应用层 IFC 与 LLM 归因）：弥补 OS 下沉跨进程 **0/24 (0.0%) $\to$ 24/24 (100.0%)** 盲区，并将延迟由 **0.8–4.2\,s（1–5$\times$ LLM）** 压缩至 **1.15\,$\mu$s（0$\times$ LLM）**。
3. **八份中英文学术稿件齐套矩阵（`research/paper/`）**：
   - `mingjing_paper_en`（LaTeX 15p / Typst 7p）与 `mingjing_paper_zh`（LaTeX 14p / Typst 5p）；
   - `kifc_nextgen_en`（LaTeX 9p / Typst 7p）与 `kifc_nextgen_zh`（LaTeX 11p / Typst 6p）。
4. **近半年（2026.11—2027.05）会议/期刊针对化投稿与实验计划表**：详见 [`research/PAPER_AND_RESEARCH_SCHEDULE_2026_2027.md`](../PAPER_AND_RESEARCH_SCHEDULE_2026_2027.md)。
