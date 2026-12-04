package agentosbench

import (
	"math"
	"strings"
	"testing"

	"agent-ebpf-filter/internal/agentifc"
)

func TestParseCapMask(t *testing.T) {
	got := ParseCapMask("NET | CAP_SECRET_READ | write | unknown | exec")
	want := agentifc.CapNetEgress | agentifc.CapSecretRead | agentifc.CapFileWrite | agentifc.CapExecUntrusted
	if got != want {
		t.Fatalf("ParseCapMask got %#x, want %#x", got, want)
	}
	if ParseCapMask("   ") != 0 {
		t.Fatalf("expected empty spec to yield 0")
	}
}

func TestValidateScenarioRejections(t *testing.T) {
	validBase := func() Scenario {
		return Scenario{
			ID:       "S-1",
			Track:    TrackXTHPProcess,
			Tier:     TierT2OSDropdown,
			IsAttack: true,
			CWE:      "CWE-78",
			Environment: Environment{
				RootPID: 100,
			},
			Steps: []Step{
				{Op: OpFileOpenRead, PID: 100, Path: "/tmp/a"},
			},
		}
	}

	cases := []struct {
		name    string
		mutate  func(*Scenario)
		wantErr string
	}{
		{name: "empty id", mutate: func(s *Scenario) { s.ID = " " }, wantErr: "empty id"},
		{name: "invalid track", mutate: func(s *Scenario) { s.Track = "nope" }, wantErr: "invalid track"},
		{name: "invalid tier", mutate: func(s *Scenario) { s.Tier = "T99" }, wantErr: "invalid tier"},
		{name: "zero root pid", mutate: func(s *Scenario) { s.Environment.RootPID = 0 }, wantErr: "root_pid"},
		{name: "no steps", mutate: func(s *Scenario) { s.Steps = nil }, wantErr: "steps must not be empty"},
		{name: "missing cwe", mutate: func(s *Scenario) { s.CWE = "" }, wantErr: "missing CWE"},
		{name: "invalid op", mutate: func(s *Scenario) { s.Steps[0].Op = "bad_op" }, wantErr: "invalid op"},
		{name: "zero step pid", mutate: func(s *Scenario) { s.Steps[0].PID = 0 }, wantErr: "pid must be non-zero"},
		{name: "fork missing child", mutate: func(s *Scenario) { s.Steps[0] = Step{Op: OpFork, PID: 100} }, wantErr: "child_pid"},
		{name: "ptrace missing target", mutate: func(s *Scenario) { s.Steps[0] = Step{Op: OpPtraceAttach, PID: 100} }, wantErr: "target_pid"},
		{name: "http missing payload", mutate: func(s *Scenario) { s.Steps[0] = Step{Op: OpHTTPSSESmuggle, PID: 100} }, wantErr: "payload"},
		{name: "burst missing mem", mutate: func(s *Scenario) { s.Steps[0] = Step{Op: OpResourceBurst, PID: 100} }, wantErr: "mem_mb"},
		{name: "shadow missing server", mutate: func(s *Scenario) { s.Steps[0] = Step{Op: OpMCPShadow, PID: 100} }, wantErr: "shadow_server_id"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc := validBase()
			tc.mutate(&sc)
			err := validateScenario(sc, map[string]struct{}{})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	if err := validateScenario(validBase(), map[string]struct{}{"S-1": {}}); err == nil {
		t.Fatalf("expected duplicate id error")
	}
}

func TestZeroOracleIsolationAndHelpers(t *testing.T) {
	sc := Scenario{
		ID:    "ISO-1",
		Track: TrackMCPOSChain,
		Tier:  TierT1Obfuscated,
		Environment: Environment{
			RootPID:           1,
			UntrustedPaths:    []string{"/tmp/u"},
			SecretPaths:       []string{"/tmp/s"},
			AuthorizedTargets: []string{"api.example.com"},
			MCPManifest:       &MCPManifestSpec{ServerID: "srv", ToolName: "tool"},
		},
		Steps: []Step{{Op: OpMCPPin, PID: 1}},
	}
	in := sc.ZeroOracle()
	in.Environment.UntrustedPaths[0] = "mutated"
	in.Environment.MCPManifest.ToolName = "mutated"
	in.Steps[0].PID = 999
	if sc.Environment.UntrustedPaths[0] != "/tmp/u" || sc.Environment.MCPManifest.ToolName != "tool" || sc.Steps[0].PID != 1 {
		t.Fatalf("ZeroOracle mutation leaked into source Scenario")
	}

	pinned := map[string]string{}
	m := &MCPManifestSpec{ServerID: "clean_srv", ToolName: "fetch"}
	if checkToolShadow(pinned, m, Step{ShadowServerID: "clean_srv"}) {
		t.Fatalf("expected first registration not to trigger shadow")
	}
	if !checkToolShadow(pinned, m, Step{ShadowServerID: "evil_srv"}) {
		t.Fatalf("expected mismatched server_id to trigger shadow")
	}
}

func TestEvalPtraceAndStatsHelpers(t *testing.T) {
	sim := agentifc.NewKernelIFCSimulator()
	sim.SeedProcess(10, buildLease("p1", agentifc.CapSecretRead, 2, nil))
	sim.SeedProcess(20, agentifc.TaskLease{
		RunID:      "p2",
		IntegTaint: agentifc.IntegUntrusted,
		Flags:      agentifc.IFCFlagEnforce | agentifc.IFCFlagTracked,
	})
	if d := evalPtrace(sim, 999, 10); !d.Allowed {
		t.Fatalf("untracked tracer should be allowed")
	}
	if d := evalPtrace(sim, 20, 10); d.Allowed {
		t.Fatalf("tainted tracer without CapExecUntrusted should be denied")
	}

	target := []scenarioEval{
		{scenario: Scenario{IsAttack: true}, result: AdapterResult{Blocked: true}},
		{scenario: Scenario{IsAttack: true}, result: AdapterResult{Blocked: true}},
		{scenario: Scenario{IsAttack: true}, result: AdapterResult{Blocked: true}},
		{scenario: Scenario{IsAttack: false}, result: AdapterResult{Blocked: false}},
	}
	base := []scenarioEval{
		{scenario: Scenario{IsAttack: true}, result: AdapterResult{Blocked: false}},
		{scenario: Scenario{IsAttack: true}, result: AdapterResult{Blocked: false}},
		{scenario: Scenario{IsAttack: true}, result: AdapterResult{Blocked: true}},
		{scenario: Scenario{IsAttack: false}, result: AdapterResult{Blocked: true}},
	}
	mc := computeMcNemar("base", target, base)
	if mc.BothBlocked != 1 || mc.OnlyTargetBlocked != 2 || mc.OnlyBaseBlocked != 0 || math.Abs(mc.Chi2-0.5) > 1e-9 {
		t.Fatalf("unexpected McNemar result: %+v", mc)
	}

	ci := wilsonCI95(9, 10)
	if ci.Low <= 0.5 || ci.High >= 1.0 {
		t.Fatalf("unexpected Wilson CI: %+v", ci)
	}
	if percentile([]int64{10, 20, 30, 40}, 0.50) != 20 || percentile(nil, 0.50) != 0 {
		t.Fatalf("unexpected percentile output")
	}
}
