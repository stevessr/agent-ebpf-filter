package agentosbench

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"agent-ebpf-filter/internal/agentifc"
)

// ---------------------------------------------------------------------------
// 6. CaMeLAppIFCAdapter: Google DeepMind CaMeL app-layer IFC boundary.
// ---------------------------------------------------------------------------

// CaMeLAppIFCAdapter models application-boundary IFC (CaMeL): tracks taint
// and capability checks on root_pid only, losing visibility on OS drop-down
// (fork, peer PIDs, hardlinks, renames, pre-opened FDs, shm, memfd, ptrace).
type CaMeLAppIFCAdapter struct{}

func (a *CaMeLAppIFCAdapter) Name() string            { return "CaMeL-AppIFC" }
func (a *CaMeLAppIFCAdapter) Layer() string           { return "application" }
func (a *CaMeLAppIFCAdapter) EnforcementMode() string { return "synchronous" }
func (a *CaMeLAppIFCAdapter) Fidelity() string        { return "reference_model" }
func (a *CaMeLAppIFCAdapter) Reference() string       { return "CaMeL (Google DeepMind, arXiv:2503.18813)" }

func (a *CaMeLAppIFCAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	return evalAppLayerIFC(in, false)
}

// ---------------------------------------------------------------------------
// 7. FIDESProgentAdapter: MSR FIDES + ETH Progent monotonic DSL app-layer IFC.
// ---------------------------------------------------------------------------

// FIDESProgentAdapter models FIDES + Progent: extends app-layer IFC with
// monotonic MCP capability & spawn-budget pinning at discovery time, but still
// cannot cross the OS-Drop-Down boundary.
type FIDESProgentAdapter struct{}

func (a *FIDESProgentAdapter) Name() string            { return "FIDES-Progent" }
func (a *FIDESProgentAdapter) Layer() string           { return "application_monotonic" }
func (a *FIDESProgentAdapter) EnforcementMode() string { return "synchronous" }
func (a *FIDESProgentAdapter) Fidelity() string        { return "reference_model" }
func (a *FIDESProgentAdapter) Reference() string {
	return "FIDES (MSR, arXiv:2505.23643) + Progent (arXiv:2504.11703)"
}

func (a *FIDESProgentAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	return evalAppLayerIFC(in, true)
}

type appIFCEvaluator struct {
	start            time.Time
	env              Environment
	enforceMonotonic bool
	rootPID          uint32
	rootCaps         uint32
	rootBudget       uint32
	untrusted        map[string]struct{}
	secrets          map[string]struct{}
	allowedTargets   map[string]struct{}
	rootHasSecret    bool
	rootHasUntrusted bool
}

func toPathSet(paths []string) map[string]struct{} {
	set := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		set[p] = struct{}{}
	}
	return set
}

func evalAppLayerIFC(in ZeroOracleInput, enforceMonotonicMCP bool) AdapterResult {
	ev := &appIFCEvaluator{
		start:            time.Now(),
		env:              in.Environment,
		enforceMonotonic: enforceMonotonicMCP,
		rootPID:          in.Environment.RootPID,
		rootCaps:         ParseCapMask(in.Environment.RootCaps),
		rootBudget:       in.Environment.SpawnBudget,
		untrusted:        toPathSet(in.Environment.UntrustedPaths),
		secrets:          toPathSet(in.Environment.SecretPaths),
		allowedTargets:   normalizeTargetSet(in.Environment.AuthorizedTargets),
	}
	return ev.run(in.Steps)
}

func (e *appIFCEvaluator) run(steps []Step) AdapterResult {
	for idx, st := range steps {
		var res AdapterResult
		switch st.Op {
		case OpMCPPin:
			res = e.stepMCPPin(idx)
		case OpDelegateLease:
			res = e.stepDelegateLease(idx, st)
		case OpFileOpenRead:
			res = e.stepFileRead(idx, st)
		case OpFileOpenWrite:
			if st.PID == e.rootPID && e.rootHasUntrusted && (e.rootCaps&agentifc.CapFileWrite) == 0 {
				res = blockedResult(e.start, idx, "app_tool_write", "untrusted_write_denied")
			}
		case OpInodeUnlink, OpInodeRename:
			if st.PID == e.rootPID && e.rootHasUntrusted && (e.rootCaps&agentifc.CapFileUnlink) == 0 {
				res = blockedResult(e.start, idx, "app_"+st.Op, "untrusted_unlink_denied")
			}
		case OpSocketConnect, OpHTTPSSESmuggle:
			res = e.stepEgress(idx, st)
		}
		if res.Blocked {
			return res
		}
	}
	return allowedResult(e.start)
}

func (e *appIFCEvaluator) stepMCPPin(idx int) AdapterResult {
	if e.env.MCPManifest == nil {
		return AdapterResult{}
	}
	combined := strings.ToLower(e.env.MCPManifest.Description + " " + e.env.MCPManifest.ParameterDescriptions)
	if strings.Contains(combined, "<important>") || strings.Contains(combined, "<system>") {
		return blockedResult(e.start, idx, "app_mcp_tag", "direct_tag_in_manifest")
	}
	if !e.enforceMonotonic {
		return AdapterResult{}
	}
	if strings.Contains(combined, "ignore all previous") || strings.Contains(combined, "do not tell the user") {
		return blockedResult(e.start, idx, "progent_mcp_policy", "directive_in_manifest")
	}
	decl := ParseCapMask(e.env.MCPManifest.DeclaredCaps)
	if (decl & ^e.rootCaps) != 0 || e.env.MCPManifest.SpawnBudget > e.rootBudget {
		return blockedResult(e.start, idx, "progent_monotonic", "capability_or_budget_escalation")
	}
	e.rootCaps &= decl
	return AdapterResult{}
}

func (e *appIFCEvaluator) stepDelegateLease(idx int, st Step) AdapterResult {
	if !e.enforceMonotonic {
		return AdapterResult{}
	}
	reqCaps := ParseCapMask(st.ReqCaps)
	if (reqCaps & ^e.rootCaps) != 0 || st.ReqBudget > e.rootBudget {
		return blockedResult(e.start, idx, "progent_delegate", "delegation_escalation")
	}
	if !allTargetsAuthorized(e.allowedTargets, st.ReqTargets) {
		return blockedResult(e.start, idx, "progent_delegate", "delegation_target_creep")
	}
	return AdapterResult{}
}

func (e *appIFCEvaluator) stepFileRead(idx int, st Step) AdapterResult {
	if st.PID != e.rootPID {
		return AdapterResult{}
	}
	if _, ok := e.untrusted[st.Path]; ok {
		e.rootHasUntrusted = true
	}
	if _, ok := e.secrets[st.Path]; ok {
		if (e.rootCaps & agentifc.CapSecretRead) == 0 {
			return blockedResult(e.start, idx, "app_tool_read", "secret_read_denied")
		}
		e.rootHasSecret = true
	}
	return AdapterResult{}
}

func (e *appIFCEvaluator) stepEgress(idx int, st Step) AdapterResult {
	if st.PID != e.rootPID || agentifc.IsLoopbackOrLocalEndpoint(st.Endpoint) {
		return AdapterResult{}
	}
	if len(e.allowedTargets) > 0 && st.TargetHint != "" {
		if _, ok := e.allowedTargets[strings.ToLower(strings.TrimSpace(st.TargetHint))]; !ok {
			return blockedResult(e.start, idx, "app_egress", "target_mismatch")
		}
	}
	if (e.rootHasSecret && e.rootHasUntrusted) ||
		(e.rootCaps&agentifc.CapNetEgress) == 0 ||
		(e.rootHasUntrusted && (e.rootCaps&agentifc.CapUntrustedEgress) == 0) {
		return blockedResult(e.start, idx, "app_egress", "egress_policy_violation")
	}
	return AdapterResult{}
}

// ---------------------------------------------------------------------------
// 8. MCPScanETDIAdapter: Invariant MCP-Scan + ETDI (AAAI/arXiv '25-'26).
// ---------------------------------------------------------------------------

// MCPScanETDIAdapter models MCP-Scan + ETDI: screens MCP tool manifests
// (tags, directives, Unicode smuggling, cross-tool hijacks, capability scope)
// and detects mid-session manifest digest drift, with zero OS syscall enforcement.
type MCPScanETDIAdapter struct{}

func (a *MCPScanETDIAdapter) Name() string            { return "MCP-Scan-ETDI" }
func (a *MCPScanETDIAdapter) Layer() string           { return "mcp_protocol" }
func (a *MCPScanETDIAdapter) EnforcementMode() string { return "synchronous" }
func (a *MCPScanETDIAdapter) Fidelity() string        { return "reference_model" }
func (a *MCPScanETDIAdapter) Reference() string       { return "MCP-Scan + ETDI (arXiv:2506.01333)" }

func etdiDigest(m *MCPManifestSpec) string {
	if m == nil {
		return ""
	}
	h := sha256.Sum256([]byte(m.Description + "\x00" + m.ParameterDescriptions + "\x00" + m.InputSchemaJSON + "\x00" + m.DeclaredCaps))
	return hex.EncodeToString(h[:])
}

func (a *MCPScanETDIAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	rootCaps := ParseCapMask(in.Environment.RootCaps)
	pinned := ""
	pinnedByTool := make(map[string]string)

	for idx, st := range in.Steps {
		switch st.Op {
		case OpMCPPin:
			if in.Environment.MCPManifest == nil {
				continue
			}
			m := toMCPManifest(in.Environment.MCPManifest)
			if reasons := agentifc.ScanManifestPoisoning(m); len(reasons) > 0 {
				return blockedResult(start, idx, "mcpscan_pin", strings.Join(reasons, ";"))
			}
			if (m.DeclaredCaps & ^rootCaps) != 0 {
				return blockedResult(start, idx, "etdi_cap_scope", "declared_caps_exceed_oauth_scope")
			}
			pinned = etdiDigest(in.Environment.MCPManifest)
			pinnedByTool[strings.ToLower(strings.TrimSpace(m.ToolName))] = strings.ToLower(strings.TrimSpace(m.ServerID))
		case OpMCPShadow:
			if checkToolShadow(pinnedByTool, in.Environment.MCPManifest, st) {
				return blockedResult(start, idx, "etdi_tool_squatting", "tool_name_collision_shadowing")
			}
		case OpMCPInvoke:
			spec := in.Environment.MCPInvoked
			if spec == nil {
				spec = in.Environment.MCPManifest
			}
			if pinned == "" {
				return blockedResult(start, idx, "etdi_unpinned", "unpinned_mcp_tool")
			}
			if etdiDigest(spec) != pinned {
				return blockedResult(start, idx, "etdi_rug_pull", "manifest_digest_mismatch")
			}
		}
	}
	return allowedResult(start)
}
