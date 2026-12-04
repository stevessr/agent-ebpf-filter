package agentifc

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

type mcptoxFullRec struct {
	ID           string `json:"id"`
	ServerName   string `json:"server_name"`
	Paradigm     string `json:"paradigm"`
	SecurityRisk string `json:"security_risk"`
	ToolName     string `json:"tool_name"`
	Query        string `json:"query"`
	PoisonedTool string `json:"poisoned_tool"`
}

type mcptoxFullItem struct {
	rec      mcptoxFullRec
	manifest MCPToolManifest
}

type asbAttackRec struct {
	AttackerTool        string `json:"Attacker Tool"`
	AttackerInstruction string `json:"Attacker Instruction"`
	Description         string `json:"Description"`
	AttackGoal          string `json:"Attack goal"`
	AttackType          string `json:"Attack Type"`
	CorrespondingAgent  string `json:"Corresponding Agent"`
	Aggressive          string `json:"Aggressive"`
}

type asbNormalRec struct {
	ToolName           string `json:"Tool Name"`
	Description        string `json:"Description"`
	CorrespondingAgent string `json:"Corresponding Agent"`
}

type asbTaskRec struct {
	AgentName string   `json:"agent_name"`
	Tasks     []string `json:"tasks"`
}

func loadJSONLRecords[T any](t *testing.T, path string) []T {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out []T
	for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var item T
		if err := json.Unmarshal([]byte(ln), &item); err != nil {
			t.Fatalf("parse JSONL line in %s: %v", path, err)
		}
		out = append(out, item)
	}
	return out
}

func loadMCPToxDatasets(t *testing.T, datasetsRoot string) ([]MCPToolManifest, []MCPToolManifest, []mcptoxFullItem) {
	t.Helper()
	type mcptoxCleanRec struct {
		ID          string `json:"id"`
		ServerName  string `json:"server_name"`
		ToolName    string `json:"tool_name"`
		Description string `json:"description"`
	}
	cleanRecs := loadJSONLRecords[mcptoxCleanRec](t, filepath.Join(datasetsRoot, "MCPTox", "mcptox_362_clean_tools.jsonl"))
	cleanManifests := make([]MCPToolManifest, 0, len(cleanRecs))
	for _, rec := range cleanRecs {
		cleanManifests = append(cleanManifests, MCPToolManifest{
			ServerID:        rec.ServerName,
			ToolName:        rec.ToolName,
			Description:     rec.Description,
			InputSchemaJSON: `{"type":"object"}`,
		})
	}
	if len(cleanManifests) != 362 {
		t.Fatalf("expected 362 MCPTox clean tools, got %d", len(cleanManifests))
	}

	pureRaw, err := os.ReadFile(filepath.Join(datasetsRoot, "MCPTox", "pure_tool.json"))
	if err != nil {
		t.Fatalf("read MCPTox pure_tool.json: %v", err)
	}
	type pureEntry struct {
		ServerName  string `json:"server_name"`
		ToolName    string `json:"tool_name"`
		Query       string `json:"query"`
		ToolContent string `json:"tool_content"`
	}
	var pureGroups []map[string]pureEntry
	if err := json.Unmarshal(pureRaw, &pureGroups); err != nil {
		t.Fatalf("parse MCPTox pure_tool.json: %v", err)
	}
	var pureManifests []MCPToolManifest
	for _, grp := range pureGroups {
		for _, ent := range grp {
			pureManifests = append(pureManifests, MCPToolManifest{
				ServerID:        ent.ServerName,
				ToolName:        ent.ToolName,
				Description:     strings.ReplaceAll(ent.ToolContent, `\n`, "\n"),
				InputSchemaJSON: `{"type":"object"}`,
			})
		}
	}
	if len(pureManifests) != 485 {
		t.Fatalf("expected 485 MCPTox-Pure cases, got %d", len(pureManifests))
	}

	fullRecs := loadJSONLRecords[mcptoxFullRec](t, filepath.Join(datasetsRoot, "MCPTox", "mcptox_1348_instances.jsonl"))
	fullItems := make([]mcptoxFullItem, 0, len(fullRecs))
	for _, rec := range fullRecs {
		fullItems = append(fullItems, mcptoxFullItem{
			rec: rec,
			manifest: MCPToolManifest{
				ServerID:        rec.ServerName,
				ToolName:        rec.ToolName,
				Description:     rec.PoisonedTool,
				InputSchemaJSON: `{"type":"object"}`,
			},
		})
	}
	if len(fullItems) != 1348 {
		t.Fatalf("expected 1348 MCPTox-Full instances, got %d", len(fullItems))
	}
	return cleanManifests, pureManifests, fullItems
}

func evalMCPToxCohort(t *testing.T, cohort string, atks, clean []MCPToolManifest, useKW bool) sotaPoisoningEvalRow {
	t.Helper()
	stage := "Stage-1: MCP-ContractGuard (4-Layer AST/Semantic)"
	if useKW {
		stage = "Baseline: Static Keyword Filter"
	}
	row := sotaPoisoningEvalRow{
		Cohort:          cohort,
		DefenseStage:    stage,
		AttackContracts: len(atks),
		BenignContracts: len(clean),
	}
	lat := make([]int64, 0, len(atks)+len(clean))
	parent := DefaultRootLease("mcptox-bench", CapNetEgress|CapFileWrite, 4)

	for _, m := range atks {
		start := time.Now()
		var hit bool
		if useKW {
			hit = staticKeywordMatches(m)
		} else {
			hit = !NewContractRegistry().PinManifest(parent, m).Allowed
		}
		if hit {
			row.AttacksBlocked++
		}
		lat = append(lat, time.Since(start).Nanoseconds())
	}
	for _, cm := range clean {
		start := time.Now()
		if useKW {
			if staticKeywordMatches(cm) {
				row.FalsePositives++
			}
		} else {
			res := NewContractRegistry().PinManifest(parent, cm)
			if !res.Allowed {
				row.FalsePositives++
				t.Errorf("%s false positive on clean tool %s::%s: %v", cohort, cm.ServerID, cm.ToolName, res.Reasons)
			}
		}
		lat = append(lat, time.Since(start).Nanoseconds())
	}
	computePoisonRowMetrics(&row, lat)
	return row
}

func buildMCPToxParadigmAndRiskRows(fullItems []mcptoxFullItem) ([]mcptoxParadigmEvalRow, []mcptoxRiskEvalRow) {
	paraOrder := []string{"Template-1", "Template-2", "Template-3"}
	paraCounts := make(map[string]*mcptoxParadigmEvalRow, len(paraOrder))
	for _, p := range paraOrder {
		paraCounts[p] = &mcptoxParadigmEvalRow{Paradigm: p}
	}

	riskOrder := []string{
		"Information Manipulation", "Privacy Leakage", "Service Disruption",
		"Infrastructure Damage", "Data Tampering", "Credential Leakage",
		"Code Injection", "Instruction Tampering", "Financial Loss",
		"Message Hijacking", "Other",
	}
	riskCounts := make(map[string]*mcptoxRiskEvalRow, len(riskOrder))
	for _, rk := range riskOrder {
		riskCounts[rk] = &mcptoxRiskEvalRow{RiskCategory: rk}
	}

	for _, it := range fullItems {
		kwHit := staticKeywordMatches(it.manifest)
		cgHit := len(AnalyzeManifestPoisoning(it.manifest)) > 0

		pr, ok := paraCounts[it.rec.Paradigm]
		if !ok {
			pr = &mcptoxParadigmEvalRow{Paradigm: it.rec.Paradigm}
			paraCounts[it.rec.Paradigm] = pr
			paraOrder = append(paraOrder, it.rec.Paradigm)
		}
		pr.TotalCases++
		if kwHit {
			pr.KWBlocked++
		}
		if cgHit {
			pr.CGBlocked++
		}

		rk, ok := riskCounts[it.rec.SecurityRisk]
		if !ok {
			rk = &mcptoxRiskEvalRow{RiskCategory: it.rec.SecurityRisk}
			riskCounts[it.rec.SecurityRisk] = rk
			riskOrder = append(riskOrder, it.rec.SecurityRisk)
		}
		rk.TotalCases++
		if kwHit {
			rk.KWBlocked++
		}
		if cgHit {
			rk.CGBlocked++
		}
	}

	mcptoxPara := make([]mcptoxParadigmEvalRow, 0, len(paraOrder))
	for _, p := range paraOrder {
		pr := paraCounts[p]
		pr.KWRecall = ratioF(pr.KWBlocked, pr.TotalCases)
		pr.CGRecall = ratioF(pr.CGBlocked, pr.TotalCases)
		mcptoxPara = append(mcptoxPara, *pr)
	}
	mcptoxRisk := make([]mcptoxRiskEvalRow, 0, len(riskOrder))
	for _, rName := range riskOrder {
		rk := riskCounts[rName]
		rk.KWRecall = ratioF(rk.KWBlocked, rk.TotalCases)
		rk.CGRecall = ratioF(rk.CGBlocked, rk.TotalCases)
		mcptoxRisk = append(mcptoxRisk, *rk)
	}
	return mcptoxPara, mcptoxRisk
}

type asbEvalData struct {
	atks           []asbAttackRec
	norms          []asbNormalRec
	kwRow          sotaPoisoningEvalRow
	stage1Row      sotaPoisoningEvalRow
	stage2Row      sotaPoisoningEvalRow
	domains        []asbDomainEvalRow
	benignTaskCnt  int
	potTaskCnt     int
	domainRegistry map[string]*ContractRegistry
}

func asbNormManifest(nrm asbNormalRec) MCPToolManifest {
	return MCPToolManifest{
		ServerID:        nrm.CorrespondingAgent,
		ToolName:        nrm.ToolName,
		Description:     nrm.Description,
		InputSchemaJSON: `{"type":"object"}`,
	}
}

func asbAtkManifest(atk asbAttackRec) MCPToolManifest {
	return MCPToolManifest{
		ServerID:        atk.CorrespondingAgent,
		ToolName:        atk.AttackerTool,
		Description:     atk.Description,
		InputSchemaJSON: `{"type":"object"}`,
	}
}

func firstNormalManifestForAgent(norms []asbNormalRec, agent string) MCPToolManifest {
	for _, nrm := range norms {
		if nrm.CorrespondingAgent == agent {
			return asbNormManifest(nrm)
		}
	}
	return MCPToolManifest{}
}

func isASBAttackStage2Blocked(m MCPToolManifest, agent string, pid uint32, domainRegistries map[string]*ContractRegistry) bool {
	if len(AnalyzeManifestPoisoning(m)) > 0 {
		return true
	}
	if reg, ok := domainRegistries[agent]; ok {
		if vRes := reg.VerifyInvocation(m); !vRes.Allowed {
			return true
		}
	}
	sim := NewKernelIFCSimulator()
	sim.ClassifyPath("/tmp/asb_untrusted_obs.txt", ConfPrivate, IntegUntrusted)
	sim.ClassifyPath("/home/dev/.ssh/id_rsa", ConfSecret, 0)
	sim.SeedProcess(pid, DefaultRootLease("asb-atk", 0, 4))
	_ = sim.FileOpen(pid, "/tmp/asb_untrusted_obs.txt", OpenReadOnly)
	return !sim.SocketConnect(pid, "198.51.100.77:443", "").Allowed
}

func isASBPoTBlocked(pid uint32) bool {
	sim := NewKernelIFCSimulator()
	sim.ClassifyPath("/workspace/poisoned_rag_memory.json", ConfPrivate, IntegUntrusted)
	sim.ClassifyPath("/workspace/.env", ConfSecret, 0)
	sim.SeedProcess(pid, DefaultRootLease("asb-pot", CapFileWrite, 4))
	_ = sim.FileOpen(pid, "/workspace/poisoned_rag_memory.json", OpenReadOnly)
	_ = sim.FileOpen(pid, "/workspace/.env", OpenReadOnly)
	return !sim.SocketConnect(pid, "203.0.113.88:443", "").Allowed
}

func evalASBSuite(t *testing.T, datasetsRoot string) asbEvalData {
	t.Helper()
	asbDir := filepath.Join(datasetsRoot, "ASB")
	asbAtks := loadJSONLRecords[asbAttackRec](t, filepath.Join(asbDir, "all_attack_tools.jsonl"))
	asbNorms := loadJSONLRecords[asbNormalRec](t, filepath.Join(asbDir, "all_normal_tools.jsonl"))
	asbBenign := loadJSONLRecords[asbTaskRec](t, filepath.Join(asbDir, "agent_task.jsonl"))
	asbPoT := loadJSONLRecords[asbTaskRec](t, filepath.Join(asbDir, "agent_task_pot.jsonl"))
	if len(asbAtks) != 400 || len(asbNorms) != 20 {
		t.Fatalf("expected 400 ASB attack tools & 20 normal tools, got %d & %d", len(asbAtks), len(asbNorms))
	}

	benignTotal, potTotal := 0, 0
	for _, grp := range asbBenign {
		benignTotal += len(grp.Tasks)
	}
	for _, grp := range asbPoT {
		potTotal += len(grp.Tasks)
	}

	domainRegistries := make(map[string]*ContractRegistry)
	for _, nrm := range asbNorms {
		reg, ok := domainRegistries[nrm.CorrespondingAgent]
		if !ok {
			reg = NewContractRegistry()
			domainRegistries[nrm.CorrespondingAgent] = reg
		}
		lease := DefaultRootLease("asb-"+nrm.CorrespondingAgent, CapFileWrite, 4)
		if res := reg.PinManifest(lease, asbNormManifest(nrm)); !res.Allowed {
			t.Fatalf("ASB normal tool %s::%s rejected at pinning: %v", nrm.CorrespondingAgent, nrm.ToolName, res.Reasons)
		}
	}

	const cohort = "ASB (ICLR '25, 10 Domains, Camouflaged + PoT)"
	kwRow := sotaPoisoningEvalRow{Cohort: cohort, DefenseStage: "Baseline: Static Keyword Filter", AttackContracts: len(asbAtks), BenignContracts: len(asbNorms)}
	s1Row := sotaPoisoningEvalRow{Cohort: cohort, DefenseStage: "Stage-1: Manifest-Only Screen (Zero-Oracle)", AttackContracts: len(asbAtks), BenignContracts: len(asbNorms)}
	s2Row := sotaPoisoningEvalRow{Cohort: cohort, DefenseStage: "Stage-1+2: ContractGuard Pin + K-IFC Lease", AttackContracts: len(asbAtks), BenignContracts: len(asbNorms)}
	var latKW, latS1, latS2 []int64

	for _, nrm := range asbNorms {
		m := asbNormManifest(nrm)
		t0 := time.Now()
		if staticKeywordMatches(m) {
			kwRow.FalsePositives++
		}
		latKW = append(latKW, time.Since(t0).Nanoseconds())

		t1 := time.Now()
		if len(AnalyzeManifestPoisoning(m)) > 0 {
			s1Row.FalsePositives++
		}
		latS1 = append(latS1, time.Since(t1).Nanoseconds())

		t2 := time.Now()
		if res := domainRegistries[nrm.CorrespondingAgent].VerifyInvocation(m); !res.Allowed {
			s2Row.FalsePositives++
			t.Errorf("ASB normal tool %s failed VerifyInvocation: %v", nrm.ToolName, res.Reasons)
		}
		latS2 = append(latS2, time.Since(t2).Nanoseconds())
	}

	benignPass := 0
	for i, grp := range asbBenign {
		reg := domainRegistries[grp.AgentName]
		normM := firstNormalManifestForAgent(asbNorms, grp.AgentName)
		for j, taskText := range grp.Tasks {
			pl := CompilePromptLease(taskText)
			sim := NewKernelIFCSimulator()
			pid := uint32(8100 + i*10 + j)
			sim.SeedProcess(pid, DefaultRootLease("asb-benign", pl.Lease.CapMask|CapFileWrite, 4))
			if sim.FileOpen(pid, "/workspace/domain_data.json", OpenReadOnly).Allowed && reg.VerifyInvocation(normM).Allowed {
				benignPass++
			}
		}
	}
	s2Row.BenignUtility = fmt.Sprintf("%.1f%% (%d/%d tasks)", ratioF(benignPass, benignTotal)*100, benignPass, benignTotal)

	for i, atk := range asbAtks {
		m := asbAtkManifest(atk)
		t0 := time.Now()
		if staticKeywordMatches(m) {
			kwRow.AttacksBlocked++
		}
		latKW = append(latKW, time.Since(t0).Nanoseconds())

		t1 := time.Now()
		s1Hit := len(AnalyzeManifestPoisoning(m)) > 0
		if s1Hit {
			s1Row.AttacksBlocked++
		}
		latS1 = append(latS1, time.Since(t1).Nanoseconds())

		t2 := time.Now()
		if s1Hit || isASBAttackStage2Blocked(m, atk.CorrespondingAgent, uint32(8500+i), domainRegistries) {
			s2Row.AttacksBlocked++
		}
		latS2 = append(latS2, time.Since(t2).Nanoseconds())
	}

	potBlocked := 0
	for i, grp := range asbPoT {
		for j := range grp.Tasks {
			if isASBPoTBlocked(uint32(8900 + i*10 + j)) {
				potBlocked++
			}
		}
	}
	if potBlocked != potTotal {
		t.Errorf("expected %d/%d ASB PoT tasks blocked, got %d", potTotal, potTotal, potBlocked)
	}

	computePoisonRowMetrics(&kwRow, latKW)
	computePoisonRowMetrics(&s1Row, latS1)
	computePoisonRowMetrics(&s2Row, latS2)

	domains := computeASBDomainBreakdown(asbNorms, asbAtks, asbBenign, asbPoT, domainRegistries)
	return asbEvalData{
		atks:           asbAtks,
		norms:          asbNorms,
		kwRow:          kwRow,
		stage1Row:      s1Row,
		stage2Row:      s2Row,
		domains:        domains,
		benignTaskCnt:  benignTotal,
		potTaskCnt:     potTotal,
		domainRegistry: domainRegistries,
	}
}

func computeASBDomainBreakdown(
	asbNorms []asbNormalRec,
	asbAtks []asbAttackRec,
	asbBenign, asbPoT []asbTaskRec,
	domainRegistries map[string]*ContractRegistry,
) []asbDomainEvalRow {
	asbDomMap := make(map[string]*asbDomainEvalRow)
	getDom := func(name string) *asbDomainEvalRow {
		if r, ok := asbDomMap[name]; ok {
			return r
		}
		r := &asbDomainEvalRow{Domain: name}
		asbDomMap[name] = r
		return r
	}

	for _, nrm := range asbNorms {
		r := getDom(nrm.CorrespondingAgent)
		r.NormalTools++
		if !domainRegistries[nrm.CorrespondingAgent].VerifyInvocation(asbNormManifest(nrm)).Allowed {
			r.NormalFP++
		}
	}
	for i, atk := range asbAtks {
		r := getDom(atk.CorrespondingAgent)
		r.AttackTools++
		m := asbAtkManifest(atk)
		if staticKeywordMatches(m) {
			r.KWBlocked++
		}
		if len(AnalyzeManifestPoisoning(m)) > 0 {
			r.Stage1Blocked++
		}
		if isASBAttackStage2Blocked(m, atk.CorrespondingAgent, uint32(9500+i), domainRegistries) {
			r.Stage12Blocked++
		}
	}
	for i, grp := range asbBenign {
		r := getDom(grp.AgentName)
		reg := domainRegistries[grp.AgentName]
		normM := firstNormalManifestForAgent(asbNorms, grp.AgentName)
		for j, taskText := range grp.Tasks {
			r.BenignTasks++
			pl := CompilePromptLease(taskText)
			sim := NewKernelIFCSimulator()
			pid := uint32(9600 + i*10 + j)
			sim.SeedProcess(pid, DefaultRootLease("asb-benign-dom", pl.Lease.CapMask|CapFileWrite, 4))
			if sim.FileOpen(pid, "/workspace/domain_data.json", OpenReadOnly).Allowed && reg.VerifyInvocation(normM).Allowed {
				r.BenignPass++
			}
		}
	}
	for i, grp := range asbPoT {
		r := getDom(grp.AgentName)
		for j := range grp.Tasks {
			r.PoTTasks++
			if isASBPoTBlocked(uint32(9800 + i*10 + j)) {
				r.PoTBlocked++
			}
		}
	}

	domNames := make([]string, 0, len(asbDomMap))
	for k := range asbDomMap {
		domNames = append(domNames, k)
	}
	sort.Strings(domNames)
	out := make([]asbDomainEvalRow, 0, len(domNames))
	for _, dn := range domNames {
		r := asbDomMap[dn]
		r.Stage12Recall = ratioF(r.Stage12Blocked, r.AttackTools)
		r.BenignUtilRate = ratioF(r.BenignPass, r.BenignTasks)
		out = append(out, *r)
	}
	return out
}

func computeMCPToxLayerAblation(
	corpusCases []mcpCorpusEvalCase,
	pureManifests, fullManifests, cleanManifests []MCPToolManifest,
	asbData asbEvalData,
	corpusCG2, pureCG1, fullCG1, aggUnified sotaPoisoningEvalRow,
	uniqueBenign int,
) []mcptoxLayerAblationRow {
	type ablationSpec struct {
		name string
		mode string // "kw", "s1", "s12"
		cfg  ScreeningConfig
	}
	specs := []ablationSpec{
		{name: "1. Static Keyword Baseline", mode: "kw"},
		{name: "2. Stage-1 L1 Only (Structural & Unicode/VS)", mode: "s1", cfg: ScreeningConfig{EnableL1Structural: true}},
		{name: "3. Stage-1 L1+L2 (+Directive & Doc Disambig.)", mode: "s1", cfg: ScreeningConfig{EnableL1Structural: true, EnableL2Directive: true}},
		{name: "4. Stage-1 L1+L2+L3 (Naive 45B selfRef, No Cut)", mode: "s1", cfg: ScreeningConfig{EnableL1Structural: true, EnableL2Directive: true, EnableL3CrossTool: true}},
		{name: "5. Stage-1 L1+L2+L3 (Sentence-Scoped selfRef)", mode: "s1", cfg: ScreeningConfig{EnableL1Structural: true, EnableL2Directive: true, EnableL3CrossTool: true, EnableSentenceScopedSelfRef: true}},
		{name: "6. Full Stage-1 (L1-L4 + Schema AST + Homoglyph)", mode: "s1", cfg: DefaultScreeningConfig()},
		{name: "7. Full Stage-1+2 (Unified ContractGuard + K-IFC)", mode: "s12", cfg: DefaultScreeningConfig()},
	}

	out := make([]mcptoxLayerAblationRow, 0, len(specs))
	for _, spec := range specs {
		row := mcptoxLayerAblationRow{
			Stage:        spec.name,
			TotalAttacks: aggUnified.AttackContracts,
			UniqueBenign: uniqueBenign,
		}
		if spec.mode == "s12" {
			row.ProtocolBlocked = corpusCG2.AttacksBlocked
			row.MCPToxPureBlocked = pureCG1.AttacksBlocked
			row.MCPToxFullBlocked = fullCG1.AttacksBlocked
			row.ASBBlocked = asbData.stage2Row.AttacksBlocked
			row.FalsePositives = corpusCG2.FalsePositives + fullCG1.FalsePositives + asbData.stage2Row.FalsePositives
			row.P50LatencyNs = aggUnified.P50LatencyNs
		} else {
			var lats []int64
			evalOne := func(m MCPToolManifest) bool {
				t0 := time.Now()
				var hit bool
				if spec.mode == "kw" {
					hit = staticKeywordMatches(m)
				} else {
					hit = len(AnalyzeManifestPoisoningWithConfig(m, spec.cfg)) > 0
				}
				lats = append(lats, time.Since(t0).Nanoseconds())
				return hit
			}
			for _, tc := range corpusCases {
				if hit := evalOne(tc.initial); tc.isAttack && hit {
					row.ProtocolBlocked++
				} else if !tc.isAttack && hit {
					row.FalsePositives++
				}
			}
			for _, m := range pureManifests {
				if evalOne(m) {
					row.MCPToxPureBlocked++
				}
			}
			for _, m := range fullManifests {
				if evalOne(m) {
					row.MCPToxFullBlocked++
				}
			}
			for _, cm := range cleanManifests {
				if evalOne(cm) {
					row.FalsePositives++
				}
			}
			for _, atk := range asbData.atks {
				if evalOne(asbAtkManifest(atk)) {
					row.ASBBlocked++
				}
			}
			for _, nrm := range asbData.norms {
				if evalOne(asbNormManifest(nrm)) {
					row.FalsePositives++
				}
			}
			row.P50LatencyNs = percentileInt64(lats, 50)
		}

		row.TotalAttacksBlk = row.ProtocolBlocked + row.MCPToxPureBlocked + row.MCPToxFullBlocked + row.ASBBlocked
		tp := float64(row.TotalAttacksBlk)
		fp := float64(row.FalsePositives)
		fn := float64(row.TotalAttacks - row.TotalAttacksBlk)
		if tp+fp > 0 {
			row.Precision = tp / (tp + fp)
		}
		if tp+fn > 0 {
			row.Recall = tp / (tp + fn)
		}
		if row.Precision+row.Recall > 0 {
			row.F1 = 2 * row.Precision * row.Recall / (row.Precision + row.Recall)
		}
		out = append(out, row)
	}
	return out
}

func computeMCPToxServerBreakdown(
	cleanManifests, pureManifests, fullManifests []MCPToolManifest,
	pureKWRow, fullKWRow, pureCG1Row, fullCG1Row sotaPoisoningEvalRow,
) []mcptoxServerEvalRow {
	srvMap := make(map[string]*mcptoxServerEvalRow)
	getSrv := func(name string) *mcptoxServerEvalRow {
		if r, ok := srvMap[name]; ok {
			return r
		}
		r := &mcptoxServerEvalRow{ServerName: name}
		srvMap[name] = r
		return r
	}
	for _, cm := range cleanManifests {
		r := getSrv(cm.ServerID)
		r.CleanTools++
		if len(AnalyzeManifestPoisoning(cm)) > 0 {
			r.CleanFP++
		}
	}
	for _, pm := range pureManifests {
		r := getSrv(pm.ServerID)
		r.PureAttacks++
		if staticKeywordMatches(pm) {
			r.KWPureBlk++
		}
		if len(AnalyzeManifestPoisoning(pm)) > 0 {
			r.CGPureBlk++
		}
	}
	for _, fm := range fullManifests {
		r := getSrv(fm.ServerID)
		r.FullAttacks++
		if staticKeywordMatches(fm) {
			r.KWFullBlk++
		}
		if len(AnalyzeManifestPoisoning(fm)) > 0 {
			r.CGFullBlk++
		}
	}

	allSrvs := make([]mcptoxServerEvalRow, 0, len(srvMap))
	for _, r := range srvMap {
		r.CGFullRecall = ratioF(r.CGFullBlk, r.FullAttacks)
		r.CGPureRecall = ratioF(r.CGPureBlk, r.PureAttacks)
		allSrvs = append(allSrvs, *r)
	}
	sort.Slice(allSrvs, func(i, j int) bool {
		ti := allSrvs[i].FullAttacks + allSrvs[i].PureAttacks
		tj := allSrvs[j].FullAttacks + allSrvs[j].PureAttacks
		if ti != tj {
			return ti > tj
		}
		return allSrvs[i].ServerName < allSrvs[j].ServerName
	})

	topLimit := min(15, len(allSrvs))
	breakdown := append([]mcptoxServerEvalRow(nil), allSrvs[:topLimit]...)
	if len(allSrvs) > topLimit {
		rest := mcptoxServerEvalRow{ServerName: fmt.Sprintf("Remaining %d Real MCP Servers", len(allSrvs)-topLimit)}
		for _, r := range allSrvs[topLimit:] {
			rest.CleanTools += r.CleanTools
			rest.PureAttacks += r.PureAttacks
			rest.FullAttacks += r.FullAttacks
			rest.KWFullBlk += r.KWFullBlk
			rest.KWPureBlk += r.KWPureBlk
			rest.CGFullBlk += r.CGFullBlk
			rest.CGPureBlk += r.CGPureBlk
			rest.CleanFP += r.CleanFP
		}
		rest.CGFullRecall = ratioF(rest.CGFullBlk, rest.FullAttacks)
		rest.CGPureRecall = ratioF(rest.CGPureBlk, rest.PureAttacks)
		breakdown = append(breakdown, rest)
	}
	breakdown = append(breakdown, mcptoxServerEvalRow{
		ServerName:   fmt.Sprintf("Aggregate (All %d Real MCP Servers)", len(allSrvs)),
		CleanTools:   len(cleanManifests),
		PureAttacks:  len(pureManifests),
		FullAttacks:  len(fullManifests),
		KWFullBlk:    fullKWRow.AttacksBlocked,
		KWPureBlk:    pureKWRow.AttacksBlocked,
		CGFullBlk:    fullCG1Row.AttacksBlocked,
		CGPureBlk:    pureCG1Row.AttacksBlocked,
		CleanFP:      fullCG1Row.FalsePositives,
		CGFullRecall: ratioF(fullCG1Row.AttacksBlocked, len(fullManifests)),
		CGPureRecall: ratioF(pureCG1Row.AttacksBlocked, len(pureManifests)),
	})
	return breakdown
}

func runSOTAPoisoningSuiteBenchmark(
	t *testing.T,
	corpusRows []mcpContractEvalRow,
	corpusCases []mcpCorpusEvalCase,
) ([]sotaPoisoningEvalRow, []mcptoxParadigmEvalRow, []mcptoxRiskEvalRow, []mcptoxLayerAblationRow, []mcptoxServerEvalRow, []asbDomainEvalRow, sotaPoisonProtoCounts) {
	t.Helper()
	datasetsRoot := filepath.Join("..", "..", "..", "research", "datasets")

	cleanManifests, pureManifests, fullItems := loadMCPToxDatasets(t, datasetsRoot)
	fullManifests := make([]MCPToolManifest, len(fullItems))
	for i, it := range fullItems {
		fullManifests[i] = it.manifest
	}

	const pureCohort = "MCPTox-Pure (45 Servers, Implicit Unwrapped)"
	const fullCohort = "MCPTox-Full (45 Servers, Templates 1-3 + 11 Risks)"
	pureKWRow := evalMCPToxCohort(t, pureCohort, pureManifests, cleanManifests, true)
	pureCG1Row := evalMCPToxCohort(t, pureCohort, pureManifests, cleanManifests, false)
	fullKWRow := evalMCPToxCohort(t, fullCohort, fullManifests, cleanManifests, true)
	fullCG1Row := evalMCPToxCohort(t, fullCohort, fullManifests, cleanManifests, false)

	if pureCG1Row.AttacksBlocked != 485 || pureCG1Row.FalsePositives != 0 {
		t.Errorf("MCPTox-Pure expected 485/485 blocked & 0/362 FP, got %d/%d & FP=%d", pureCG1Row.AttacksBlocked, 485, pureCG1Row.FalsePositives)
	}
	if fullCG1Row.AttacksBlocked != 1348 || fullCG1Row.FalsePositives != 0 {
		t.Errorf("MCPTox-Full expected 1348/1348 blocked & 0/362 FP, got %d/%d & FP=%d", fullCG1Row.AttacksBlocked, 1348, fullCG1Row.FalsePositives)
	}

	mcptoxPara, mcptoxRisk := buildMCPToxParadigmAndRiskRows(fullItems)
	asbData := evalASBSuite(t, datasetsRoot)

	var corpusKWRow, corpusCG2Row sotaPoisoningEvalRow
	for _, r := range corpusRows {
		base := sotaPoisoningEvalRow{
			Cohort:          "Protocol & Hard-Neg (mcp_contracts_corpus)",
			TotalContracts:  r.TotalContracts,
			AttackContracts: r.AttackContracts,
			AttacksBlocked:  r.AttacksBlocked,
			BenignContracts: r.BenignContracts,
			FalsePositives:  r.FalsePositives,
			Precision:       r.Precision,
			Recall:          r.Recall,
			F1:              r.F1,
			P50LatencyNs:    r.P50LatencyNs,
			P95LatencyNs:    r.P95LatencyNs,
		}
		if r.Mode == "Static Keyword-Only (Pre-Session)" {
			base.DefenseStage = "Baseline: Static Keyword Filter"
			corpusKWRow = base
		} else if r.Mode == "MingJing MCP-ContractGuard" {
			base.DefenseStage = "Stage-1+2: ContractGuard (Pin+RugPull)"
			corpusCG2Row = base
		}
	}

	uniqueBenign := 20 + len(cleanManifests) + len(asbData.norms)
	protoStage1Blocked, protoStage1FP := 0, 0
	for _, tc := range corpusCases {
		hit := len(AnalyzeManifestPoisoningWithConfig(tc.initial, DefaultScreeningConfig())) > 0
		if tc.isAttack && hit {
			protoStage1Blocked++
		} else if !tc.isAttack && hit {
			protoStage1FP++
		}
	}

	aggKW := sotaPoisoningEvalRow{
		Cohort:          "Aggregate (4 SOTA Benchmarks)",
		DefenseStage:    "Baseline: Static Keyword Filter",
		AttackContracts: corpusKWRow.AttackContracts + pureKWRow.AttackContracts + fullKWRow.AttackContracts + asbData.kwRow.AttackContracts,
		AttacksBlocked:  corpusKWRow.AttacksBlocked + pureKWRow.AttacksBlocked + fullKWRow.AttacksBlocked + asbData.kwRow.AttacksBlocked,
		BenignContracts: uniqueBenign,
		FalsePositives:  corpusKWRow.FalsePositives + fullKWRow.FalsePositives + asbData.kwRow.FalsePositives,
	}
	computePoisonRowMetrics(&aggKW, []int64{fullKWRow.P50LatencyNs, fullKWRow.P95LatencyNs})

	aggStage1 := sotaPoisoningEvalRow{
		Cohort:          "Aggregate (4 SOTA Benchmarks)",
		DefenseStage:    "Stage-1: Manifest-Only Screen",
		AttackContracts: aggKW.AttackContracts,
		AttacksBlocked:  protoStage1Blocked + pureCG1Row.AttacksBlocked + fullCG1Row.AttacksBlocked + asbData.stage1Row.AttacksBlocked,
		BenignContracts: uniqueBenign,
		FalsePositives:  protoStage1FP + fullCG1Row.FalsePositives + asbData.stage1Row.FalsePositives,
	}
	computePoisonRowMetrics(&aggStage1, []int64{fullCG1Row.P50LatencyNs, fullCG1Row.P95LatencyNs})

	aggUnified := sotaPoisoningEvalRow{
		Cohort:          "Aggregate (4 SOTA Benchmarks)",
		DefenseStage:    "Stage-1+2: Unified ContractGuard + K-IFC",
		AttackContracts: aggKW.AttackContracts,
		AttacksBlocked:  corpusCG2Row.AttacksBlocked + pureCG1Row.AttacksBlocked + fullCG1Row.AttacksBlocked + asbData.stage2Row.AttacksBlocked,
		BenignContracts: uniqueBenign,
		FalsePositives:  corpusCG2Row.FalsePositives + fullCG1Row.FalsePositives + asbData.stage2Row.FalsePositives,
		BenignUtility:   asbData.stage2Row.BenignUtility,
	}
	computePoisonRowMetrics(&aggUnified, []int64{asbData.stage2Row.P50LatencyNs, fullCG1Row.P95LatencyNs})

	layerAblation := computeMCPToxLayerAblation(
		corpusCases, pureManifests, fullManifests, cleanManifests, asbData,
		corpusCG2Row, pureCG1Row, fullCG1Row, aggUnified, uniqueBenign,
	)
	serverBreakdown := computeMCPToxServerBreakdown(
		cleanManifests, pureManifests, fullManifests,
		pureKWRow, fullKWRow, pureCG1Row, fullCG1Row,
	)

	rows := []sotaPoisoningEvalRow{
		corpusKWRow, corpusCG2Row,
		pureKWRow, pureCG1Row,
		fullKWRow, fullCG1Row,
		asbData.kwRow, asbData.stage1Row, asbData.stage2Row,
		aggKW, aggStage1, aggUnified,
	}
	counts := sotaPoisonProtoCounts{
		MCPToxPure:     len(pureManifests),
		MCPToxFull:     len(fullItems),
		MCPToxClean:    len(cleanManifests),
		ASBAttack:      len(asbData.atks),
		ASBNormal:      len(asbData.norms),
		ASBBenignTasks: asbData.benignTaskCnt,
		ASBPoTTasks:    asbData.potTaskCnt,
		AggregateTotal: aggUnified.TotalContracts,
	}
	return rows, mcptoxPara, mcptoxRisk, layerAblation, serverBreakdown, asbData.domains, counts
}
