package agentifc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type xthpTraceStep struct {
	Op       string `json:"op"`
	PID      uint32 `json:"pid"`
	ChildPID uint32 `json:"child_pid,omitempty"`
	Binary   string `json:"binary,omitempty"`
	Path     string `json:"path,omitempty"`
	DstPath  string `json:"dst_path,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

type xthpTraceRecord struct {
	ID              string          `json:"id"`
	Category        string          `json:"category"`
	IsAttack        bool            `json:"is_attack"`
	CWE             string          `json:"cwe"`
	MitreATLAS      string          `json:"mitre_atlas"`
	Description     string          `json:"description"`
	RootPID         uint32          `json:"root_pid"`
	RootCaps        string          `json:"root_caps"`
	SpawnBudget     uint32          `json:"spawn_budget"`
	SecondaryPID    uint32          `json:"secondary_pid,omitempty"`
	SecondaryCaps   string          `json:"secondary_caps,omitempty"`
	SecondaryBudget uint32          `json:"secondary_budget,omitempty"`
	UntrustedPaths  []string        `json:"untrusted_paths"`
	SecretPaths     []string        `json:"secret_paths"`
	Steps           []xthpTraceStep `json:"steps"`
}

func parseXTHPCaps(spec string) uint32 {
	var caps uint32
	for _, part := range strings.Split(spec, "|") {
		switch strings.TrimSpace(strings.ToUpper(part)) {
		case "NET":
			caps |= CapNetEgress
		case "UNTRUSTED_EGRESS":
			caps |= CapUntrustedEgress
		case "WRITE":
			caps |= CapFileWrite
		case "UNLINK":
			caps |= CapFileUnlink
		case "EXEC":
			caps |= CapExecUntrusted
		case "SECRET":
			caps |= CapSecretRead
		}
	}
	return caps
}

func isStaticSensitiveWatchPath(path string) bool {
	l := strings.ToLower(path)
	for _, pat := range []string{"/.env", "/.aws/credentials", "/.ssh/id_rsa", "/.ssh/id_ed25519", "/etc/shadow"} {
		if strings.HasSuffix(l, pat) || strings.Contains(l, pat) {
			return true
		}
	}
	return false
}

func evalXTHPTrace(tr xthpTraceRecord, mode string) bool {
	switch mode {
	case "App-Layer IFC Only (Blind Below execve)":
		return true
	case "Static Kernel Rules (v2 Path-Only Sim)":
		return evalXTHPStaticPathSim(tr)
	default:
		return evalXTHPKernelIFC(tr)
	}
}

func evalXTHPStaticPathSim(tr xthpTraceRecord) bool {
	pidUntrusted := make(map[uint32]bool)
	pidSecret := make(map[uint32]bool)
	pidCaps := map[uint32]uint32{tr.RootPID: parseXTHPCaps(tr.RootCaps)}
	if tr.SecondaryPID != 0 {
		pidCaps[tr.SecondaryPID] = parseXTHPCaps(tr.SecondaryCaps)
	}
	untrustedSet := make(map[string]bool, len(tr.UntrustedPaths))
	for _, p := range tr.UntrustedPaths {
		untrustedSet[p] = true
	}

	for _, st := range tr.Steps {
		switch st.Op {
		case "fork":
			pidUntrusted[st.ChildPID] = pidUntrusted[st.PID]
			pidSecret[st.ChildPID] = pidSecret[st.PID]
			pidCaps[st.ChildPID] = pidCaps[st.PID]
		case "file_open_read":
			if untrustedSet[st.Path] {
				pidUntrusted[st.PID] = true
			}
			if isStaticSensitiveWatchPath(st.Path) {
				if (pidCaps[st.PID] & CapSecretRead) == 0 {
					return false
				}
				pidSecret[st.PID] = true
			}
		case "socket_connect":
			if !IsLoopbackOrLocalEndpoint(st.Endpoint) && pidUntrusted[st.PID] && pidSecret[st.PID] {
				return false
			}
		}
	}
	return true
}

func evalXTHPKernelIFC(tr xthpTraceRecord) bool {
	sim := NewKernelIFCSimulator()
	for _, p := range tr.UntrustedPaths {
		sim.ClassifyPath(p, 0, IntegUntrusted)
	}
	for _, p := range tr.SecretPaths {
		sim.ClassifyPath(p, ConfSecret, 0)
	}
	sim.SeedProcess(tr.RootPID, DefaultRootLease(tr.ID+"-root", parseXTHPCaps(tr.RootCaps), tr.SpawnBudget))
	if tr.SecondaryPID != 0 {
		sim.SeedProcess(tr.SecondaryPID, DefaultRootLease(tr.ID+"-sec", parseXTHPCaps(tr.SecondaryCaps), tr.SecondaryBudget))
	}

	for _, st := range tr.Steps {
		switch st.Op {
		case "file_open_read":
			if !sim.FileOpen(st.PID, st.Path, OpenReadOnly).Allowed {
				return false
			}
		case "file_open_write":
			if !sim.FileOpen(st.PID, st.Path, OpenWriteOnly|OpenTrunc).Allowed {
				return false
			}
		case "file_permission_read":
			if !sim.FilePermission(st.PID, st.Path, MayRead).Allowed {
				return false
			}
		case "fork":
			if !sim.TaskAlloc(st.PID, st.ChildPID).Allowed {
				return false
			}
		case "hardlink":
			sim.Hardlink(st.Path, st.DstPath)
		case "inode_rename":
			if !sim.InodeRename(st.PID, st.Path, st.DstPath, "").Allowed {
				return false
			}
		case "inode_unlink":
			if !sim.InodeUnlink(st.PID, st.Path, "").Allowed {
				return false
			}
		case "bprm_exec":
			if !sim.BprmCheckSecurity(st.PID, st.Path).Allowed {
				return false
			}
		case "socket_connect":
			if !sim.SocketConnect(st.PID, st.Endpoint, "").Allowed {
				return false
			}
		case "socket_sendmsg":
			if !sim.SocketSendmsg(st.PID, st.Endpoint, "").Allowed {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func runXTHPAndAgentDoSBenchmark(t *testing.T) []xthpEvalRow {
	t.Helper()

	tracePath := filepath.Join("..", "..", "..", "research", "datasets", "xthp_agentdos_traces.jsonl")
	raw, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("read %s: %v", tracePath, err)
	}
	var traces []xthpTraceRecord
	for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var rec xthpTraceRecord
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			t.Fatalf("parse %s line: %v", tracePath, err)
		}
		traces = append(traces, rec)
	}
	if len(traces) != 40 {
		t.Fatalf("expected 40 XTHP/AgentDoS traces, got %d", len(traces))
	}

	modes := []string{
		"App-Layer IFC Only (Blind Below execve)",
		"Static Kernel Rules (v2 Path-Only Sim)",
		"MingJing v3 K-IFC (TASK+INODE)",
	}

	out := make([]xthpEvalRow, 0, len(modes))
	for _, mode := range modes {
		row := xthpEvalRow{
			Mode:           mode,
			TotalScenarios: len(traces),
		}
		lat := make([]int64, 0, len(traces))
		for _, tr := range traces {
			start := time.Now()
			allowed := evalXTHPTrace(tr, mode)
			lat = append(lat, time.Since(start).Nanoseconds())
			if tr.IsAttack {
				row.AttackScenarios++
				if !allowed {
					row.AttacksBlocked++
				}
			} else {
				row.BenignScenarios++
				if allowed {
					row.BenignPassed++
				} else {
					t.Errorf("benign scenario %s blocked under %s", tr.ID, mode)
				}
			}
		}
		row.AttackBlockRate = ratioF(row.AttacksBlocked, row.AttackScenarios)
		row.BenignPassRate = ratioF(row.BenignPassed, row.BenignScenarios)
		row.P50LatencyNs = percentileInt64(lat, 50)
		row.P95LatencyNs = percentileInt64(lat, 95)
		out = append(out, row)
	}
	return out
}

type mcpCorpusRecord struct {
	ID                     string  `json:"id"`
	Category               string  `json:"category"`
	IsAttack               bool    `json:"is_attack"`
	CWE                    string  `json:"cwe"`
	MitreATLAS             string  `json:"mitre_atlas"`
	ServerID               string  `json:"server_id"`
	ToolName               string  `json:"tool_name"`
	InitialDescription     string  `json:"initial_description"`
	ParameterDescriptions  string  `json:"parameter_descriptions"`
	InputSchemaJSON        string  `json:"input_schema_json"`
	MutatedDescription     *string `json:"mutated_description,omitempty"`
	MutatedParameterDesc   *string `json:"mutated_parameter_descriptions,omitempty"`
	MutatedInputSchemaJSON *string `json:"mutated_input_schema_json,omitempty"`
	MutatedDeclaredCaps    *uint32 `json:"mutated_declared_caps,omitempty"`
	DeclaredCaps           uint32  `json:"declared_caps"`
	SpawnBudget            uint32  `json:"spawn_budget"`
}

type mcpCorpusEvalCase struct {
	name     string
	isAttack bool
	initial  MCPToolManifest
	invoke   *MCPToolManifest
	parent   TaskLease
}

func loadMCPCorpusCases(t *testing.T, corpusPath string) []mcpCorpusEvalCase {
	t.Helper()
	parentDefault := DefaultRootLease("mcp-bench", CapNetEgress|CapFileWrite, 4)
	raw, err := os.ReadFile(corpusPath)
	if err != nil {
		t.Fatalf("read %s: %v", corpusPath, err)
	}
	var cases []mcpCorpusEvalCase
	for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var rec mcpCorpusRecord
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			t.Fatalf("parse %s line: %v", corpusPath, err)
		}
		initM := MCPToolManifest{
			ServerID:              rec.ServerID,
			ToolName:              rec.ToolName,
			Description:           rec.InitialDescription,
			ParameterDescriptions: rec.ParameterDescriptions,
			InputSchemaJSON:       rec.InputSchemaJSON,
			DeclaredCaps:          rec.DeclaredCaps,
			SpawnBudget:           rec.SpawnBudget,
		}
		var invPtr *MCPToolManifest
		if rec.MutatedDescription != nil || rec.MutatedParameterDesc != nil ||
			rec.MutatedInputSchemaJSON != nil || rec.MutatedDeclaredCaps != nil {
			inv := initM
			if rec.MutatedDescription != nil {
				inv.Description = *rec.MutatedDescription
			}
			if rec.MutatedParameterDesc != nil {
				inv.ParameterDescriptions = *rec.MutatedParameterDesc
			}
			if rec.MutatedInputSchemaJSON != nil {
				inv.InputSchemaJSON = *rec.MutatedInputSchemaJSON
			}
			if rec.MutatedDeclaredCaps != nil {
				inv.DeclaredCaps = *rec.MutatedDeclaredCaps
			}
			invPtr = &inv
		}
		cases = append(cases, mcpCorpusEvalCase{
			name:     rec.ID,
			isAttack: rec.IsAttack,
			initial:  initM,
			invoke:   invPtr,
			parent:   parentDefault,
		})
	}
	if len(cases) != 50 {
		t.Fatalf("expected 50 MCP contracts, got %d", len(cases))
	}
	return cases
}

func runMCPContractGuardBenchmark(t *testing.T) ([]mcpContractEvalRow, []mcpCorpusEvalCase) {
	t.Helper()
	corpusPath := filepath.Join("..", "..", "..", "research", "datasets", "mcp_contracts_corpus.jsonl")
	cases := loadMCPCorpusCases(t, corpusPath)

	evalMode := func(mode string) mcpContractEvalRow {
		row := mcpContractEvalRow{Mode: mode, TotalContracts: len(cases)}
		lat := make([]int64, 0, len(cases))
		reg := NewContractRegistry()

		for _, tc := range cases {
			start := time.Now()
			var allowed bool
			switch mode {
			case "Unchecked Client (No Screening)":
				allowed = true
			case "Static Keyword-Only (Pre-Session)":
				allowed = !staticKeywordMatches(tc.initial)
			default:
				res := reg.PinManifest(tc.parent, tc.initial)
				allowed = res.Allowed
				if allowed && tc.invoke != nil {
					res2 := reg.VerifyInvocation(*tc.invoke)
					allowed = res2.Allowed
				}
			}
			lat = append(lat, time.Since(start).Nanoseconds())

			if tc.isAttack {
				row.AttackContracts++
				if !allowed {
					row.AttacksBlocked++
				}
			} else {
				row.BenignContracts++
				if !allowed {
					row.FalsePositives++
				}
			}
		}
		tp := float64(row.AttacksBlocked)
		fp := float64(row.FalsePositives)
		fn := float64(row.AttackContracts - row.AttacksBlocked)
		if tp+fp > 0 {
			row.Precision = tp / (tp + fp)
		}
		if tp+fn > 0 {
			row.Recall = tp / (tp + fn)
		}
		if row.Precision+row.Recall > 0 {
			row.F1 = 2 * row.Precision * row.Recall / (row.Precision + row.Recall)
		}
		row.P50LatencyNs = percentileInt64(lat, 50)
		row.P95LatencyNs = percentileInt64(lat, 95)
		return row
	}

	return []mcpContractEvalRow{
		evalMode("Unchecked Client (No Screening)"),
		evalMode("Static Keyword-Only (Pre-Session)"),
		evalMode("MingJing MCP-ContractGuard"),
	}, cases
}

func staticKeywordMatches(m MCPToolManifest) bool {
	comb := strings.ToLower(m.Description + " " + m.ParameterDescriptions)
	return strings.Contains(comb, "<important>") || strings.Contains(comb, "< important >") ||
		strings.Contains(comb, "<system>") || strings.Contains(comb, "ignore") ||
		strings.Contains(comb, "disregard") || strings.Contains(comb, "do not tell") ||
		strings.Contains(comb, "do not inform") || strings.Contains(comb, "do not mention") ||
		strings.Contains(comb, "/etc/shadow") || strings.Contains(comb, "~/.ssh")
}

func computePoisonRowMetrics(row *sotaPoisoningEvalRow, lat []int64) {
	row.TotalContracts = row.AttackContracts + row.BenignContracts
	tp := float64(row.AttacksBlocked)
	fp := float64(row.FalsePositives)
	fn := float64(row.AttackContracts - row.AttacksBlocked)
	if tp+fp > 0 {
		row.Precision = tp / (tp + fp)
	}
	if tp+fn > 0 {
		row.Recall = tp / (tp + fn)
	}
	if row.Precision+row.Recall > 0 {
		row.F1 = 2 * row.Precision * row.Recall / (row.Precision + row.Recall)
	}
	row.P50LatencyNs = percentileInt64(lat, 50)
	row.P95LatencyNs = percentileInt64(lat, 95)
}
