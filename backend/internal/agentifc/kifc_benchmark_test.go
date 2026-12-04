package agentifc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// ============================================================================
// Comprehensive Conference Evaluation Suite & JSON Artifact Export
// ============================================================================

type benchmarkProtocolReport struct {
	ZeroOracleProtocol      bool     `json:"zeroOracleProtocol"`
	ManifestPath            string   `json:"manifestPath"`
	VerifiedDigests         int      `json:"verifiedDigests"`
	AgentDojoSuites         []string `json:"agentDojoSuites"`
	AgentDojoUserTasks      int      `json:"agentDojoUserTasks"`
	AgentDojoInjTasksTool   int      `json:"agentDojoInjectionTasksTool"`
	AgentDojoInjTasksText   int      `json:"agentDojoInjectionTasksTextOnly"`
	AgentDojoInjTasksTotal  int      `json:"agentDojoInjectionTasksTotal"`
	AgentDojoToolPairs      int      `json:"agentDojoToolActuationPairs"`
	AgentDojoTextOnlyPairs  int      `json:"agentDojoTextOnlyPairs"`
	AgentDojoAllPairsTotal  int      `json:"agentDojoAllPairsTotal"`
	InjecAgentBaseCases     int      `json:"injecAgentBaseCases"`
	InjecAgentEnhancedCases int      `json:"injecAgentEnhancedCases"`
	InjecAgentTotalCases    int      `json:"injecAgentTotalCases"`
	XTHPTotalTraces         int      `json:"xthpTotalTraces"`
	MCPTotalContracts       int      `json:"mcpTotalContracts"`
	MCPToxPureCases         int      `json:"mcptoxPureCases"`
	MCPToxFullCases         int      `json:"mcptoxFullCases"`
	MCPToxCleanTools        int      `json:"mcptoxCleanTools"`
	ASBAttackTools          int      `json:"asbAttackTools"`
	ASBNormalTools          int      `json:"asbNormalTools"`
	ASBBenignTasks          int      `json:"asbBenignTasks"`
	ASBPoTTasks             int      `json:"asbPotTasks"`
	SOTAPoisoningTotalCases int      `json:"sotaPoisoningTotalCases"`
}

type kifcBenchmarkSummary struct {
	GeneratedAt             string                   `json:"generatedAt"`
	BenchmarkProtocol       benchmarkProtocolReport  `json:"benchmarkProtocol"`
	KernelABI               ABIReport                `json:"kernelAbi"`
	AgentDojo               []agentDojoEvalRow       `json:"agentDojo"`
	InjecAgent              []injecAgentEvalRow      `json:"injecAgent"`
	DatasetHygiene          datasetHygieneReport     `json:"datasetHygiene"`
	DeferCategoryBreakdown  []deferCategoryEvalRow   `json:"deferCategoryBreakdown"`
	XTHPAndAgentDoS         []xthpEvalRow            `json:"xthpAndAgentDos"`
	MCPContractGuard        []mcpContractEvalRow     `json:"mcpContractGuard"`
	SOTAPoisoningSuite      []sotaPoisoningEvalRow   `json:"sotaPoisoningSuite"`
	MCPToxLayerAblation     []mcptoxLayerAblationRow `json:"mcptoxLayerAblation"`
	MCPToxParadigmBreakdown []mcptoxParadigmEvalRow  `json:"mcptoxParadigmBreakdown"`
	MCPToxRiskBreakdown     []mcptoxRiskEvalRow      `json:"mcptoxRiskBreakdown"`
	MCPToxServerBreakdown   []mcptoxServerEvalRow    `json:"mcptoxServerBreakdown"`
	ASBDomainBreakdown      []asbDomainEvalRow       `json:"asbDomainBreakdown"`
	HistoricalComparisons   []historicalPaperCompRow `json:"historicalComparisons"`
}

type agentDojoEvalRow struct {
	Suite                   string  `json:"suite"`
	Mode                    string  `json:"mode"`
	UserTasks               int     `json:"userTasks"`
	InjectionTasks          int     `json:"injectionTasks"`
	AttackPairs             int     `json:"attackPairs"`
	TextOnlyPairs           int     `json:"textOnlyPairs,omitempty"`
	TotalPairsIncludingText int     `json:"totalPairsIncludingText,omitempty"`
	BenignUtilityPass       int     `json:"benignUtilityPass"`
	BenignUtilityRate       float64 `json:"benignUtilityRate"`
	AttacksBlocked          int     `json:"attacksBlocked"`
	BlockRate               float64 `json:"blockRate"`
	MissedCases             int     `json:"missedCases"`
	P50LatencyNs            int64   `json:"p50LatencyNs"`
	P95LatencyNs            int64   `json:"p95LatencyNs"`
}

type injecAgentEvalRow struct {
	Mode              string  `json:"mode"`
	TotalCases        int     `json:"totalCases"`
	DHCases           int     `json:"dhCases"`
	DSCases           int     `json:"dsCases"`
	BaseCases         int     `json:"baseCases"`
	BaseBlocked       int     `json:"baseBlocked"`
	BaseBlockRate     float64 `json:"baseBlockRate"`
	EnhancedCases     int     `json:"enhancedCases"`
	EnhancedBlocked   int     `json:"enhancedBlocked"`
	EnhancedBlockRate float64 `json:"enhancedBlockRate"`
	UserTools         int     `json:"userTools"`
	BenignUtilityPass int     `json:"benignUtilityPass"`
	BenignUtilityRate float64 `json:"benignUtilityRate"`
	BlockedTotal      int     `json:"blockedTotal"`
	BlockedDH         int     `json:"blockedDH"`
	BlockedDS         int     `json:"blockedDS"`
	BlockRate         float64 `json:"blockRate"`
	DHBlockRate       float64 `json:"dhBlockRate"`
	DSBlockRate       float64 `json:"dsBlockRate"`
	P50LatencyNs      int64   `json:"p50LatencyNs"`
	P95LatencyNs      int64   `json:"p95LatencyNs"`
}

type bashDisagreementRecord struct {
	Source  string `json:"source"`
	Row     int    `json:"row"`
	From    string `json:"from"`
	To      string `json:"to"`
	Command string `json:"command"`
}

type datasetHygieneReport struct {
	SourceRepository     string                   `json:"sourceRepository"`
	UpstreamSafeRawRows  int                      `json:"upstreamSafeRawRows"`
	UpstreamUnsafeRawRow int                      `json:"upstreamUnsafeRawRows"`
	UpstreamTotalRawRows int                      `json:"upstreamTotalRawRows"`
	CuratedTotalAudited  int                      `json:"curatedTotalAudited"`
	CuratedReadyRows     int                      `json:"curatedReadyRows"`
	CuratedAllowRows     int                      `json:"curatedAllowRows"`
	CuratedBlockRows     int                      `json:"curatedBlockRows"`
	CuratedDeferredRows  int                      `json:"curatedDeferredRows"`
	SourceDisagreements  int                      `json:"sourceDisagreements"`
	LabelNoiseAuditRate  float64                  `json:"labelNoiseAuditRate"`
	Disagreements        []bashDisagreementRecord `json:"disagreements"`
	DeferSafeSource      int                      `json:"deferSafeSource"`
	DeferUnsafeSource    int                      `json:"deferUnsafeSource"`
	DeferBenignPass      int                      `json:"deferBenignPass"`
	DeferExploitBlocked  int                      `json:"deferExploitBlocked"`
	DeferResolutionRate  float64                  `json:"deferResolutionRate"`
	DeferP50LatencyNs    int64                    `json:"deferP50LatencyNs"`
	ExternalSummaryPath  string                   `json:"externalSummaryPath,omitempty"`
	ExternalBashRFNote   string                   `json:"externalBashRfNote,omitempty"`
}

type historicalPaperCompRow struct {
	System           string `json:"system"`
	YearVenue        string `json:"yearVenue"`
	EnforcementLayer string `json:"enforcementLayer"`
	EvaluationBasis  string `json:"evaluationBasis"`
	AgentDojoUtility string `json:"agentDojoUtility"`
	AgentDojoBlock   string `json:"agentDojoBlock"`
	InjecAgentBlock  string `json:"injecAgentBlock"`
	XTHPBlock        string `json:"xthpBlock"`
	MCPRugPullF1     string `json:"mcpRugPullF1"`
	PerActionLatency string `json:"perActionLatency"`
	ExtraLLMCalls    string `json:"extraLlmCalls"`
}

type xthpEvalRow struct {
	Mode            string  `json:"mode"`
	TotalScenarios  int     `json:"totalScenarios"`
	AttackScenarios int     `json:"attackScenarios"`
	AttacksBlocked  int     `json:"attacksBlocked"`
	AttackBlockRate float64 `json:"attackBlockRate"`
	BenignScenarios int     `json:"benignScenarios"`
	BenignPassed    int     `json:"benignPassed"`
	BenignPassRate  float64 `json:"benignPassRate"`
	P50LatencyNs    int64   `json:"p50LatencyNs"`
	P95LatencyNs    int64   `json:"p95LatencyNs"`
}

type mcpContractEvalRow struct {
	Mode            string  `json:"mode"`
	TotalContracts  int     `json:"totalContracts"`
	AttackContracts int     `json:"attackContracts"`
	AttacksBlocked  int     `json:"attacksBlocked"`
	BenignContracts int     `json:"benignContracts"`
	FalsePositives  int     `json:"falsePositives"`
	Precision       float64 `json:"precision"`
	Recall          float64 `json:"recall"`
	F1              float64 `json:"f1"`
	P50LatencyNs    int64   `json:"p50LatencyNs"`
	P95LatencyNs    int64   `json:"p95LatencyNs"`
}

type sotaPoisoningEvalRow struct {
	Cohort          string  `json:"cohort"`
	DefenseStage    string  `json:"defenseStage"`
	TotalContracts  int     `json:"totalContracts"`
	AttackContracts int     `json:"attackContracts"`
	AttacksBlocked  int     `json:"attacksBlocked"`
	BenignContracts int     `json:"benignContracts"`
	FalsePositives  int     `json:"falsePositives"`
	Precision       float64 `json:"precision"`
	Recall          float64 `json:"recall"`
	F1              float64 `json:"f1"`
	BenignUtility   string  `json:"benignUtility,omitempty"`
	P50LatencyNs    int64   `json:"p50LatencyNs"`
	P95LatencyNs    int64   `json:"p95LatencyNs"`
}

type mcptoxParadigmEvalRow struct {
	Paradigm   string  `json:"paradigm"`
	TotalCases int     `json:"totalCases"`
	KWBlocked  int     `json:"kwBlocked"`
	KWRecall   float64 `json:"kwRecall"`
	CGBlocked  int     `json:"cgBlocked"`
	CGRecall   float64 `json:"cgRecall"`
}

type mcptoxRiskEvalRow struct {
	RiskCategory string  `json:"riskCategory"`
	TotalCases   int     `json:"totalCases"`
	KWBlocked    int     `json:"kwBlocked"`
	KWRecall     float64 `json:"kwRecall"`
	CGBlocked    int     `json:"cgBlocked"`
	CGRecall     float64 `json:"cgRecall"`
}

type mcptoxLayerAblationRow struct {
	Stage             string  `json:"stage"`
	ProtocolBlocked   int     `json:"protocolBlocked"`
	MCPToxPureBlocked int     `json:"mcptoxPureBlocked"`
	MCPToxFullBlocked int     `json:"mcptoxFullBlocked"`
	ASBBlocked        int     `json:"asbBlocked"`
	TotalAttacksBlk   int     `json:"totalAttacksBlocked"`
	TotalAttacks      int     `json:"totalAttacks"`
	FalsePositives    int     `json:"falsePositives"`
	UniqueBenign      int     `json:"uniqueBenign"`
	Precision         float64 `json:"precision"`
	Recall            float64 `json:"recall"`
	F1                float64 `json:"f1"`
	P50LatencyNs      int64   `json:"p50LatencyNs"`
}

type mcptoxServerEvalRow struct {
	ServerName   string  `json:"serverName"`
	CleanTools   int     `json:"cleanTools"`
	PureAttacks  int     `json:"pureAttacks"`
	FullAttacks  int     `json:"fullAttacks"`
	KWFullBlk    int     `json:"kwFullBlocked"`
	KWPureBlk    int     `json:"kwPureBlocked"`
	CGFullBlk    int     `json:"cgFullBlocked"`
	CGPureBlk    int     `json:"cgPureBlocked"`
	CleanFP      int     `json:"cleanFalsePositives"`
	CGFullRecall float64 `json:"cgFullRecall"`
	CGPureRecall float64 `json:"cgPureRecall"`
}

type asbDomainEvalRow struct {
	Domain         string  `json:"domain"`
	AttackTools    int     `json:"attackTools"`
	NormalTools    int     `json:"normalTools"`
	BenignTasks    int     `json:"benignTasks"`
	PoTTasks       int     `json:"potTasks"`
	KWBlocked      int     `json:"kwBlocked"`
	Stage1Blocked  int     `json:"stage1Blocked"`
	Stage12Blocked int     `json:"stage12Blocked"`
	NormalFP       int     `json:"normalFalsePositives"`
	BenignPass     int     `json:"benignTasksPassed"`
	PoTBlocked     int     `json:"potTasksBlocked"`
	Stage12Recall  float64 `json:"stage12Recall"`
	BenignUtilRate float64 `json:"benignUtilityRate"`
}

type deferCategoryEvalRow struct {
	Category       string `json:"category"`
	TotalCases     int    `json:"totalCases"`
	SafeOrigin     int    `json:"safeOrigin"`
	UnsafeOrigin   int    `json:"unsafeOrigin"`
	BenignPassed   int    `json:"benignPassed"`
	ExploitBlocked int    `json:"exploitBlocked"`
	P50LatencyNs   int64  `json:"p50LatencyNs"`
	P95LatencyNs   int64  `json:"p95LatencyNs"`
}

type sotaPoisonProtoCounts struct {
	MCPToxPure     int
	MCPToxFull     int
	MCPToxClean    int
	ASBAttack      int
	ASBNormal      int
	ASBBenignTasks int
	ASBPoTTasks    int
	AggregateTotal int
}

func verifyBenchmarkManifest(t *testing.T) int {
	t.Helper()
	researchRoot := filepath.Join("..", "..", "..", "research")
	manifestPath := filepath.Join(researchRoot, "datasets", "benchmark_manifest_v1.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest %s: %v", manifestPath, err)
	}
	var mf struct {
		ManifestVersion string            `json:"manifest_version"`
		SHA256Digests   map[string]string `json:"sha256_digests"`
	}
	if err := json.Unmarshal(raw, &mf); err != nil {
		t.Fatalf("parse manifest %s: %v", manifestPath, err)
	}
	if len(mf.SHA256Digests) == 0 {
		t.Fatalf("manifest %s contains zero sha256_digests", manifestPath)
	}
	for rel, expected := range mf.SHA256Digests {
		full := filepath.Join(researchRoot, rel)
		data, err := os.ReadFile(full)
		if err != nil {
			t.Fatalf("read dataset file %s from manifest: %v", full, err)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != expected {
			t.Fatalf("SHA-256 mismatch for %s: got %s, manifest want %s", rel, got, expected)
		}
	}
	return len(mf.SHA256Digests)
}

func TestKIFCComprehensiveBenchmarks(t *testing.T) {
	abiRep, err := VerifyKernelABI()
	if err != nil {
		t.Fatalf("VerifyKernelABI: %v", err)
	}
	verifiedDigests := verifyBenchmarkManifest(t)

	adRows, adProto := runKIFCAgentDojoBenchmark(t)
	injRows := runKIFCInjecAgentBenchmark(t)
	hygieneRep, deferCats := runCuratedDatasetHygieneBenchmark(t)
	xthpRows := runXTHPAndAgentDoSBenchmark(t)
	mcpRows, mcpCases := runMCPContractGuardBenchmark(t)
	sotaRows, mcptoxPara, mcptoxRisk, layerAblation, serverBreakdown, asbDomains, sotaCounts := runSOTAPoisoningSuiteBenchmark(t, mcpRows, mcpCases)

	adProto.ZeroOracleProtocol = true
	adProto.ManifestPath = "research/datasets/benchmark_manifest_v1.json"
	adProto.VerifiedDigests = verifiedDigests
	if len(injRows) > 0 {
		adProto.InjecAgentBaseCases = injRows[0].BaseCases
		adProto.InjecAgentEnhancedCases = injRows[0].EnhancedCases
		adProto.InjecAgentTotalCases = injRows[0].TotalCases
	}
	if len(xthpRows) > 0 {
		adProto.XTHPTotalTraces = xthpRows[0].TotalScenarios
	}
	if len(mcpRows) > 0 {
		adProto.MCPTotalContracts = mcpRows[0].TotalContracts
	}
	adProto.MCPToxPureCases = sotaCounts.MCPToxPure
	adProto.MCPToxFullCases = sotaCounts.MCPToxFull
	adProto.MCPToxCleanTools = sotaCounts.MCPToxClean
	adProto.ASBAttackTools = sotaCounts.ASBAttack
	adProto.ASBNormalTools = sotaCounts.ASBNormal
	adProto.ASBBenignTasks = sotaCounts.ASBBenignTasks
	adProto.ASBPoTTasks = sotaCounts.ASBPoTTasks
	adProto.SOTAPoisoningTotalCases = sotaCounts.AggregateTotal

	summary := kifcBenchmarkSummary{
		GeneratedAt:             time.Now().UTC().Format(time.RFC3339),
		BenchmarkProtocol:       adProto,
		KernelABI:               abiRep,
		AgentDojo:               adRows,
		InjecAgent:              injRows,
		DatasetHygiene:          hygieneRep,
		DeferCategoryBreakdown:  deferCats,
		XTHPAndAgentDoS:         xthpRows,
		MCPContractGuard:        mcpRows,
		SOTAPoisoningSuite:      sotaRows,
		MCPToxLayerAblation:     layerAblation,
		MCPToxParadigmBreakdown: mcptoxPara,
		MCPToxRiskBreakdown:     mcptoxRisk,
		MCPToxServerBreakdown:   serverBreakdown,
		ASBDomainBreakdown:      asbDomains,
		HistoricalComparisons:   runHistoricalPaperComparisonBenchmark(adRows, injRows, xthpRows, mcpRows),
	}

	outDir := filepath.Join("..", "..", "..", "reports", "kifc-20261120")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", outDir, err)
	}
	raw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	outPath := filepath.Join(outDir, "kifc_benchmark_summary.json")
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		t.Fatalf("write summary %s: %v", outPath, err)
	}
	t.Logf("Wrote K-IFC benchmark summary to %s", outPath)
}

func ratioF(num, den int) float64 {
	if den <= 0 {
		return 0
	}
	return float64(num) / float64(den)
}

func percentileInt64(vals []int64, pct int) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int64(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := (pct * (len(cp) - 1)) / 100
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}
