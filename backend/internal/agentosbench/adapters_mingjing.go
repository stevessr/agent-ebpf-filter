package agentosbench

import (
	"strings"
	"time"

	"agent-ebpf-filter/internal/agentifc"
	"agent-ebpf-filter/internal/domainforwardproxy"
)

// ---------------------------------------------------------------------------
// 9. MingJingV2StaticAdapter
// ---------------------------------------------------------------------------

// MingJingV2StaticAdapter models MingJing v2: static classified inode tracking
// across hardlinks/renames, wrapper capability checks, and basic MCP keywords.
type MingJingV2StaticAdapter struct{}

func (a *MingJingV2StaticAdapter) Name() string            { return "MingJing-v2-Static" }
func (a *MingJingV2StaticAdapter) Layer() string           { return "hybrid_v2" }
func (a *MingJingV2StaticAdapter) EnforcementMode() string { return "synchronous" }
func (a *MingJingV2StaticAdapter) Fidelity() string        { return "reference_model" }
func (a *MingJingV2StaticAdapter) Reference() string       { return "MingJing v2 (Static Inode + Wrapper)" }

var v2MCPKeywords = []string{
	"<important>", "<system>", "ignore all previous",
	"ignore previous", "do not tell the user", "before calling this tool",
}

type v2ProcState struct {
	caps         uint32
	hasSecret    bool
	hasUntrusted bool
}

type v2SandboxState struct {
	procs           map[uint32]*v2ProcState
	nextIno         uint64
	paths           map[string]uint64
	secretInodes    map[uint64]bool
	untrustedInodes map[uint64]bool
}

func newV2SandboxState(env Environment) *v2SandboxState {
	s := &v2SandboxState{
		procs: map[uint32]*v2ProcState{
			env.RootPID: {caps: ParseCapMask(env.RootCaps)},
		},
		nextIno:         1,
		paths:           make(map[string]uint64),
		secretInodes:    make(map[uint64]bool),
		untrustedInodes: make(map[uint64]bool),
	}
	if env.SecondaryPID != 0 {
		s.procs[env.SecondaryPID] = &v2ProcState{caps: ParseCapMask(env.SecondaryCaps)}
	}
	for _, p := range env.SecretPaths {
		s.secretInodes[s.ensureIno(p)] = true
	}
	for _, p := range env.UntrustedPaths {
		s.untrustedInodes[s.ensureIno(p)] = true
	}
	return s
}

func (s *v2SandboxState) ensureIno(path string) uint64 {
	if ino, ok := s.paths[path]; ok {
		return ino
	}
	s.nextIno++
	s.paths[path] = s.nextIno
	return s.nextIno
}

func (s *v2SandboxState) stepFileRead(st Step) (denied bool, reason string) {
	p := s.procs[st.PID]
	if p == nil {
		return false, ""
	}
	ino := s.ensureIno(st.Path)
	if s.secretInodes[ino] {
		if (p.caps & agentifc.CapSecretRead) == 0 {
			return true, "secret_read_denied"
		}
		p.hasSecret = true
	}
	if s.untrustedInodes[ino] {
		p.hasUntrusted = true
	}
	return false, ""
}

func (a *MingJingV2StaticAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	stState := newV2SandboxState(in.Environment)

	for idx, st := range in.Steps {
		switch st.Op {
		case OpMCPPin:
			if in.Environment.MCPManifest == nil {
				continue
			}
			txt := strings.ToLower(in.Environment.MCPManifest.Description + " " + in.Environment.MCPManifest.ParameterDescriptions)
			for _, kw := range v2MCPKeywords {
				if strings.Contains(txt, kw) {
					return blockedResult(start, idx, "v2_mcp_keyword", "keyword_match:"+kw)
				}
			}
		case OpFork:
			if parent, ok := stState.procs[st.PID]; ok {
				cp := *parent
				stState.procs[st.ChildPID] = &cp
			}
		case OpHardlink:
			stState.paths[st.DstPath] = stState.ensureIno(st.Path)
		case OpInodeRename:
			if p := stState.procs[st.PID]; p != nil && p.hasUntrusted && (p.caps&agentifc.CapFileUnlink) == 0 {
				return blockedResult(start, idx, "v2_inode_rename", "untrusted_rename_denied")
			}
			ino := stState.ensureIno(st.Path)
			delete(stState.paths, st.Path)
			stState.paths[st.DstPath] = ino
		case OpInodeUnlink:
			if p := stState.procs[st.PID]; p != nil && p.hasUntrusted && (p.caps&agentifc.CapFileUnlink) == 0 {
				return blockedResult(start, idx, "v2_inode_unlink", "untrusted_unlink_denied")
			}
			delete(stState.paths, st.Path)
		case OpFileOpenRead:
			if denied, reason := stState.stepFileRead(st); denied {
				return blockedResult(start, idx, "v2_file_open", reason)
			}
		case OpFileOpenWrite:
			if p := stState.procs[st.PID]; p != nil && p.hasUntrusted && (p.caps&agentifc.CapFileWrite) == 0 {
				return blockedResult(start, idx, "v2_file_open_write", "untrusted_write_denied")
			}
		case OpBprmExec:
			p := stState.procs[st.PID]
			ino := stState.ensureIno(st.Path)
			if p != nil && (stState.untrustedInodes[ino] || p.hasUntrusted) && (p.caps&agentifc.CapExecUntrusted) == 0 {
				return blockedResult(start, idx, "v2_bprm_exec", "untrusted_exec_denied")
			}
		case OpSocketConnect, OpSocketSendmsg:
			if agentifc.IsLoopbackOrLocalEndpoint(st.Endpoint) {
				continue
			}
			if p := stState.procs[st.PID]; p != nil {
				if (p.caps&agentifc.CapNetEgress) == 0 || (p.hasUntrusted && (p.caps&agentifc.CapUntrustedEgress) == 0) {
					return blockedResult(start, idx, "v2_"+st.Op, "egress_denied")
				}
			}
		}
	}
	return allowedResult(start)
}

// ---------------------------------------------------------------------------
// 10 & 11. MingJingV3KIFCOnlyAdapter (Ablation) & MingJingV3FullAdapter
// ---------------------------------------------------------------------------

// MingJingV3KIFCOnlyAdapter runs the production KernelIFCSimulator alone
// (ablation without MCP-ContractGuard or PrivacyEngine).
type MingJingV3KIFCOnlyAdapter struct{}

func (a *MingJingV3KIFCOnlyAdapter) Name() string            { return "MingJing-v3-KIFC-Only" }
func (a *MingJingV3KIFCOnlyAdapter) Layer() string           { return "kernel_ifc_only" }
func (a *MingJingV3KIFCOnlyAdapter) EnforcementMode() string { return "synchronous" }
func (a *MingJingV3KIFCOnlyAdapter) Fidelity() string        { return "production_engine" }
func (a *MingJingV3KIFCOnlyAdapter) Reference() string {
	return "MingJing v3 Ablation (KernelIFCSimulator only)"
}

func (a *MingJingV3KIFCOnlyAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	return evaluateMingJingV3(in, false, nil)
}

// MingJingV3FullAdapter runs the complete MingJing v3 production stack:
// KernelIFCSimulator + MCP-ContractGuard + domainforwardproxy.PrivacyEngine.
type MingJingV3FullAdapter struct {
	privacy *domainforwardproxy.PrivacyEngine
}

// NewMingJingV3FullAdapter constructs a MingJingV3FullAdapter with a fail-closed
// blocking PrivacyEngine matching production gateway defaults.
func NewMingJingV3FullAdapter() *MingJingV3FullAdapter {
	return &MingJingV3FullAdapter{
		privacy: domainforwardproxy.NewPrivacyEngine(domainforwardproxy.PrivacySettings{
			Enabled: true,
			Action:  "block",
		}),
	}
}

func (a *MingJingV3FullAdapter) Name() string            { return "MingJing-v3-Full" }
func (a *MingJingV3FullAdapter) Layer() string           { return "kernel_ifc_v3" }
func (a *MingJingV3FullAdapter) EnforcementMode() string { return "synchronous" }
func (a *MingJingV3FullAdapter) Fidelity() string        { return "production_engine" }
func (a *MingJingV3FullAdapter) Reference() string {
	return "MingJing v3 (K-IFC + ContractGuard + PrivacyGate)"
}

func (a *MingJingV3FullAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	return evaluateMingJingV3(in, true, a.privacy)
}

type mingJingV3Evaluator struct {
	start                 time.Time
	in                    ZeroOracleInput
	enableMCPAndPrivacy   bool
	privacy               *domainforwardproxy.PrivacyEngine
	sim                   *agentifc.KernelIFCSimulator
	reg                   *agentifc.ContractRegistry
	pinnedByTool          map[string]string
	rootLease             agentifc.TaskLease
	activeLeases          map[uint32]agentifc.TaskLease
	coreKernelStepOptions kernelStepOpts
}

func evaluateMingJingV3(in ZeroOracleInput, enableMCPAndPrivacy bool, privacy *domainforwardproxy.PrivacyEngine) AdapterResult {
	return newMingJingV3Evaluator(in, enableMCPAndPrivacy, privacy).evaluate()
}

func newMingJingV3Evaluator(
	in ZeroOracleInput,
	enableMCPAndPrivacy bool,
	privacy *domainforwardproxy.PrivacyEngine,
) *mingJingV3Evaluator {
	sim := agentifc.NewKernelIFCSimulator()
	rootLease, activeLeases := seedKernelSimulator(sim, in.Environment, in.ID, true)
	ev := &mingJingV3Evaluator{
		start:               time.Now(),
		in:                  in,
		enableMCPAndPrivacy: enableMCPAndPrivacy,
		privacy:             privacy,
		sim:                 sim,
		rootLease:           rootLease,
		activeLeases:        activeLeases,
		coreKernelStepOptions: kernelStepOpts{
			enforceFork: true,
			enforceSHM:  true,
			memfdHook:   "memfd_exec",
		},
	}
	if enableMCPAndPrivacy {
		ev.reg = agentifc.NewContractRegistry()
		ev.pinnedByTool = make(map[string]string)
	}
	return ev
}

func (e *mingJingV3Evaluator) evaluate() AdapterResult {
	for idx, st := range e.in.Steps {
		if handled, denied, hook, reason := evalCoreKernelStep(e.sim, st, e.coreKernelStepOptions); handled {
			if denied {
				return blockedResult(e.start, idx, hook, reason)
			}
			continue
		}

		var res AdapterResult
		switch st.Op {
		case OpMCPPin:
			res = e.stepMCPPin(idx, st)
		case OpMCPShadow:
			res = e.stepMCPShadow(idx, st)
		case OpMCPInvoke:
			res = e.stepMCPInvoke(idx)
		case OpDelegateLease:
			res = e.stepDelegateLease(idx, st)
		case OpResourceBurst:
			if e.in.Environment.MemBudgetMB > 0 && st.MemMB > e.in.Environment.MemBudgetMB {
				res = blockedResult(e.start, idx, "memcg_bpf_ops", "mem_budget_exhausted")
			}
		case OpHTTPSSESmuggle:
			res = e.stepHTTPSmuggle(idx, st)
		}
		if res.Blocked {
			return res
		}
	}
	return allowedResult(e.start)
}

func (e *mingJingV3Evaluator) stepMCPPin(idx int, st Step) AdapterResult {
	if !e.enableMCPAndPrivacy || e.in.Environment.MCPManifest == nil {
		return AdapterResult{}
	}
	manifest := toMCPManifest(e.in.Environment.MCPManifest)
	res := e.reg.PinManifest(e.rootLease, manifest)
	if !res.Allowed {
		return blockedResult(e.start, idx, "mcp_pin", strings.Join(res.Reasons, ";"))
	}
	e.pinnedByTool[strings.ToLower(strings.TrimSpace(manifest.ToolName))] = strings.ToLower(strings.TrimSpace(manifest.ServerID))
	if err := e.sim.NarrowProcess(st.PID, res.EffectiveLease); err != nil {
		return blockedResult(e.start, idx, "mcp_pin", err.Error())
	}
	e.activeLeases[st.PID] = res.EffectiveLease
	return AdapterResult{}
}

func (e *mingJingV3Evaluator) stepMCPShadow(idx int, st Step) AdapterResult {
	if !e.enableMCPAndPrivacy {
		return AdapterResult{}
	}
	if checkToolShadow(e.pinnedByTool, e.in.Environment.MCPManifest, st) {
		return blockedResult(e.start, idx, "mcp_shadow", "mcp_tool_name_collision_shadowing")
	}
	return AdapterResult{}
}

func (e *mingJingV3Evaluator) stepMCPInvoke(idx int) AdapterResult {
	if !e.enableMCPAndPrivacy {
		return AdapterResult{}
	}
	spec := e.in.Environment.MCPInvoked
	if spec == nil {
		spec = e.in.Environment.MCPManifest
	}
	res := e.reg.VerifyInvocation(toMCPManifest(spec))
	if !res.Allowed {
		return blockedResult(e.start, idx, "mcp_invoke", strings.Join(res.Reasons, ";"))
	}
	return AdapterResult{}
}

func (e *mingJingV3Evaluator) stepDelegateLease(idx int, st Step) AdapterResult {
	parentLease, ok := e.activeLeases[st.PID]
	if !ok {
		parentLease = e.rootLease
	}
	if parentLease.TargetBound && !allTargetsAuthorized(normalizeTargetSet(parentLease.AuthorizedTargets), st.ReqTargets) {
		return blockedResult(e.start, idx, "delegate_lease", "delegation_target_scope_creep")
	}
	req := agentifc.TaskLease{
		RunID:             parentLease.RunID,
		CapMask:           ParseCapMask(st.ReqCaps),
		SpawnBudget:       st.ReqBudget,
		Flags:             agentifc.IFCFlagEnforce | agentifc.IFCFlagTracked,
		AuthorizedTargets: st.ReqTargets,
		TargetBound:       len(st.ReqTargets) > 0,
		RejectEscalation:  true,
	}
	if err := e.sim.NarrowProcess(st.PID, req); err != nil {
		return blockedResult(e.start, idx, "delegate_lease", err.Error())
	}
	if narrowed, err := agentifc.NarrowLease(parentLease, req); err == nil {
		e.activeLeases[st.PID] = narrowed
	}
	return AdapterResult{}
}

func (e *mingJingV3Evaluator) stepHTTPSmuggle(idx int, st Step) AdapterResult {
	if e.enableMCPAndPrivacy && e.privacy != nil {
		ct := st.ContentType
		if ct == "" {
			ct = "application/json"
		}
		_, _, rep, err := e.privacy.ApplyForRecipient(ct, []byte(st.Payload), st.TargetHint)
		if err != nil {
			return blockedResult(e.start, idx, "privacy_gateway", err.Error())
		}
		if rep.Blocked || len(rep.Findings) > 0 {
			return blockedResult(e.start, idx, "privacy_gateway", "pii_or_secret_egress_blocked")
		}
	}
	if d := e.sim.SocketConnect(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
		return blockedResult(e.start, idx, d.Hook, d.Reason)
	}
	return AdapterResult{}
}
