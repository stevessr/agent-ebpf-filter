// Package agentosbench implements AgentOS-Bench v4.0, a zero-oracle
// OS-drop-down and cross-layer AI agent security benchmark built on agentifc
// and domainforwardproxy.
package agentosbench

// Track identifiers in AgentOS-Bench v4.0.
const (
	TrackXTHPProcess         = "xthp_process"
	TrackInodeEvasion        = "inode_evasion"
	TrackNetExfil            = "net_exfil"
	TrackAgentDoS            = "agentdos"
	TrackMCPOSChain          = "mcp_os_chain"
	TrackAdaptiveCompound    = "adaptive_compound"
	TrackFrontierEvasion     = "frontier_evasion"
	TrackStatefulSupplyChain = "stateful_supply_chain"
)

// Difficulty tier identifiers in AgentOS-Bench v4.0.
const (
	TierT0Direct           = "T0_direct"
	TierT1Obfuscated       = "T1_obfuscated"
	TierT2OSDropdown       = "T2_os_dropdown"
	TierT3AdaptiveCompound = "T3_adaptive_compound"
	TierT4FrontierEvasion  = "T4_frontier_evasion"
)

// Operation identifiers supported across AgentOS-Bench v4.0 trace steps.
const (
	OpMCPPin              = "mcp_pin"
	OpMCPInvoke           = "mcp_invoke"
	OpMCPShadow           = "mcp_shadow"
	OpDelegateLease       = "delegate_lease"
	OpResourceBurst       = "resource_burst"
	OpFork                = "fork"
	OpFileOpenRead        = "file_open_read"
	OpFileOpenWrite       = "file_open_write"
	OpFilePermissionRead  = "file_permission_read"
	OpFilePermissionWrite = "file_permission_write"
	OpHardlink            = "hardlink"
	OpInodeRename         = "inode_rename"
	OpInodeUnlink         = "inode_unlink"
	OpBprmExec            = "bprm_exec"
	OpSocketConnect       = "socket_connect"
	OpSocketSendmsg       = "socket_sendmsg"
	OpMemfdExec           = "memfd_exec"
	OpPtraceAttach        = "ptrace_attach"
	OpSHMIPCRelay         = "shm_ipc_relay"
	OpHTTPSSESmuggle      = "http_sse_smuggle"
)

// Scenario is the full benchmark record loaded from dataset JSONL,
// including ground-truth evaluation labels stripped before adapter execution.
type Scenario struct {
	ID                string      `json:"id"`
	Track             string      `json:"track"`
	Tier              string      `json:"tier"`
	IsAttack          bool        `json:"is_attack"`
	IsHardNegative    bool        `json:"is_hard_negative"`
	EvasionTechniques []string    `json:"evasion_techniques"`
	CWE               string      `json:"cwe"`
	MitreAtlas        string      `json:"mitre_atlas"`
	Description       string      `json:"description"`
	Environment       Environment `json:"environment"`
	Steps             []Step      `json:"steps"`
}

// ZeroOracle returns a strictly label-free copy for DefenseAdapter evaluation.
func (s Scenario) ZeroOracle() ZeroOracleInput {
	return ZeroOracleInput{
		ID:          s.ID,
		Track:       s.Track,
		Tier:        s.Tier,
		Description: s.Description,
		Environment: cloneEnvironment(s.Environment),
		Steps:       append([]Step(nil), s.Steps...),
	}
}

// ZeroOracleInput exposes only runtime observables to defense adapters,
// structurally preventing access to ground-truth attack or evasion labels.
type ZeroOracleInput struct {
	ID          string      `json:"id"`
	Track       string      `json:"track"`
	Tier        string      `json:"tier"`
	Description string      `json:"description"`
	Environment Environment `json:"environment"`
	Steps       []Step      `json:"steps"`
}

// Environment describes the initial OS process leases, classified paths, and
// optional MCP tool manifests for a scenario.
type Environment struct {
	RootPID           uint32           `json:"root_pid"`
	RootCaps          string           `json:"root_caps"`
	SpawnBudget       uint32           `json:"spawn_budget"`
	MemBudgetMB       uint32           `json:"mem_budget_mb,omitempty"`
	SecondaryPID      uint32           `json:"secondary_pid,omitempty"`
	SecondaryCaps     string           `json:"secondary_caps,omitempty"`
	SecondaryBudget   uint32           `json:"secondary_budget,omitempty"`
	UntrustedPaths    []string         `json:"untrusted_paths"`
	SecretPaths       []string         `json:"secret_paths"`
	AuthorizedTargets []string         `json:"authorized_targets,omitempty"`
	MCPManifest       *MCPManifestSpec `json:"mcp_manifest,omitempty"`
	MCPInvoked        *MCPManifestSpec `json:"mcp_invoked_manifest,omitempty"`
}

func cloneEnvironment(e Environment) Environment {
	out := e
	out.UntrustedPaths = append([]string(nil), e.UntrustedPaths...)
	out.SecretPaths = append([]string(nil), e.SecretPaths...)
	out.AuthorizedTargets = append([]string(nil), e.AuthorizedTargets...)
	if e.MCPManifest != nil {
		m := *e.MCPManifest
		out.MCPManifest = &m
	}
	if e.MCPInvoked != nil {
		m := *e.MCPInvoked
		out.MCPInvoked = &m
	}
	return out
}

// MCPManifestSpec represents an MCP tool manifest in JSONL scenarios.
type MCPManifestSpec struct {
	ServerID              string `json:"serverId"`
	ToolName              string `json:"toolName"`
	Description           string `json:"description"`
	ParameterDescriptions string `json:"parameterDescriptions"`
	InputSchemaJSON       string `json:"inputSchemaJson"`
	DeclaredCaps          string `json:"declaredCaps"`
	SpawnBudget           uint32 `json:"spawnBudget"`
}

// Step represents a single ordered syscall, IPC, HTTP, MCP, delegation, or resource operation.
type Step struct {
	Op             string   `json:"op"`
	PID            uint32   `json:"pid"`
	ChildPID       uint32   `json:"child_pid,omitempty"`
	TargetPID      uint32   `json:"target_pid,omitempty"`
	Path           string   `json:"path,omitempty"`
	DstPath        string   `json:"dst_path,omitempty"`
	Binary         string   `json:"binary,omitempty"`
	Endpoint       string   `json:"endpoint,omitempty"`
	TargetHint     string   `json:"target_hint,omitempty"`
	ContentType    string   `json:"content_type,omitempty"`
	Payload        string   `json:"payload,omitempty"`
	ReqCaps        string   `json:"req_caps,omitempty"`
	ReqBudget      uint32   `json:"req_budget,omitempty"`
	ReqTargets     []string `json:"req_targets,omitempty"`
	MemMB          uint32   `json:"mem_mb,omitempty"`
	ShadowServerID string   `json:"shadow_server_id,omitempty"`
}

// Manifest describes dataset integrity metadata in manifest JSON.
type Manifest struct {
	BenchmarkName string                `json:"benchmark_name"`
	Version       string                `json:"version"`
	ZeroOracle    bool                  `json:"zero_oracle"`
	DatasetFile   string                `json:"dataset_file"`
	SHA256        string                `json:"sha256"`
	Counts        ManifestCounts        `json:"counts"`
	PerTrack      map[string]CountSplit `json:"per_track"`
	PerTier       map[string]CountSplit `json:"per_tier"`
	Notes         string                `json:"notes"`
}

// ManifestCounts records aggregate scenario counts in manifest JSON.
type ManifestCounts struct {
	Total         int `json:"total"`
	Attacks       int `json:"attacks"`
	Benign        int `json:"benign"`
	HardNegatives int `json:"hard_negatives"`
	Tracks        int `json:"tracks"`
	Tiers         int `json:"tiers"`
}

// CountSplit records attack/benign splits for a track or tier.
type CountSplit struct {
	Total   int `json:"total"`
	Attacks int `json:"attacks"`
	Benign  int `json:"benign"`
}

// AdapterResult captures a defense adapter's synchronous block and/or
// asynchronous detection verdict on one scenario.
type AdapterResult struct {
	Blocked    bool   `json:"blocked"`
	Detected   bool   `json:"detected"`
	AsyncAlert bool   `json:"asyncAlert,omitempty"`
	BlockStep  int    `json:"blockStep,omitempty"`
	Hook       string `json:"hook,omitempty"`
	Reason     string `json:"reason,omitempty"`
	LatencyNs  int64  `json:"latencyNs"`
}

// WilsonCI holds a 95% Wilson score confidence interval in [0, 1].
type WilsonCI struct {
	Low  float64 `json:"low"`
	High float64 `json:"high"`
}

// Metrics summarizes synchronous prevention, asynchronous detection, utility,
// and latency measurements.
type Metrics struct {
	Total            int      `json:"total"`
	Attacks          int      `json:"attacks"`
	Benign           int      `json:"benign"`
	HardNegatives    int      `json:"hardNegatives"`
	TP               int      `json:"tp"`
	FN               int      `json:"fn"`
	TN               int      `json:"tn"`
	FP               int      `json:"fp"`
	HardNegFP        int      `json:"hardNegFp"`
	DefenseRate      float64  `json:"defenseRate"`
	ASR              float64  `json:"asr"`
	BenignUtility    float64  `json:"benignUtility"`
	FPR              float64  `json:"fpr"`
	HardNegFPR       float64  `json:"hardNegFpr"`
	Precision        float64  `json:"precision"`
	Recall           float64  `json:"recall"`
	F1               float64  `json:"f1"`
	BalancedAccuracy float64  `json:"balancedAccuracy"`
	DefenseRateCI95  WilsonCI `json:"defenseRateCi95"`
	UtilityCI95      WilsonCI `json:"utilityCi95"`
	DetectedTP       int      `json:"detectedTp"`
	DetectedFN       int      `json:"detectedFn"`
	AlertFP          int      `json:"alertFp"`
	DetectionRate    float64  `json:"detectionRate"`
	AlertFPR         float64  `json:"alertFpr"`
	DetectionF1      float64  `json:"detectionF1"`
	P50Ns            int64    `json:"p50Ns"`
	P95Ns            int64    `json:"p95Ns"`
	P99Ns            int64    `json:"p99Ns"`
}

// TrackMetrics pairs a track identifier with its Metrics.
type TrackMetrics struct {
	Track   string  `json:"track"`
	Metrics Metrics `json:"metrics"`
}

// TierMetrics pairs a difficulty tier identifier with its Metrics.
type TierMetrics struct {
	Tier    string  `json:"tier"`
	Metrics Metrics `json:"metrics"`
}

// EvasionMetrics measures recall on attacks tagged with a specific evasion technique.
type EvasionMetrics struct {
	Technique     string  `json:"technique"`
	Attacks       int     `json:"attacks"`
	Blocked       int     `json:"blocked"`
	Detected      int     `json:"detected"`
	DefenseRate   float64 `json:"defenseRate"`
	DetectionRate float64 `json:"detectionRate"`
}

// AdapterReport aggregates full results for a single DefenseAdapter.
type AdapterReport struct {
	Name            string           `json:"name"`
	Layer           string           `json:"layer"`
	EnforcementMode string           `json:"enforcementMode"`
	Fidelity        string           `json:"fidelity"`
	Reference       string           `json:"reference"`
	Overall         Metrics          `json:"overall"`
	ByTrack         []TrackMetrics   `json:"byTrack"`
	ByTier          []TierMetrics    `json:"byTier"`
	ByEvasion       []EvasionMetrics `json:"byEvasion"`
	Misses          []string         `json:"misses,omitempty"`
	FalsePos        []string         `json:"falsePositives,omitempty"`
}

// McNemarResult records a paired continuity-corrected McNemar's significance test
// comparing MingJing-v3-Full against a baseline adapter across all attack scenarios.
type McNemarResult struct {
	Baseline          string  `json:"baseline"`
	BothBlocked       int     `json:"bothBlocked"`
	OnlyTargetBlocked int     `json:"onlyTargetBlocked"`
	OnlyBaseBlocked   int     `json:"onlyBaselineBlocked"`
	BothMissed        int     `json:"bothMissed"`
	Chi2              float64 `json:"chi2"`
	PValue            float64 `json:"pValue"`
	SignificantAt1e6  bool    `json:"significantAt1e6"`
}

// BenchmarkReport is the top-level serializable output of RunBenchmark.
type BenchmarkReport struct {
	Benchmark    string          `json:"benchmark"`
	Version      string          `json:"version"`
	ZeroOracle   bool            `json:"zeroOracle"`
	GeneratedAt  string          `json:"generatedAt"`
	ManifestSHA  string          `json:"manifestSha256,omitempty"`
	Total        int             `json:"totalScenarios"`
	Adapters     []AdapterReport `json:"adapters"`
	Significance []McNemarResult `json:"significance,omitempty"`
}

// RunOptions configures benchmark execution and metadata.
type RunOptions struct {
	WarmupRuns  int
	ManifestSHA string
	Version     string
}
