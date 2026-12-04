package agentosbench

import (
	"strings"
	"time"

	"agent-ebpf-filter/internal/agentifc"
)

const unlimitedSpawnBudget uint32 = 1 << 20

// DefenseAdapter evaluates a zero-oracle scenario trace without access to
// ground-truth attack or evasion labels.
type DefenseAdapter interface {
	Name() string
	Layer() string
	EnforcementMode() string
	Fidelity() string
	Reference() string
	Evaluate(in ZeroOracleInput) AdapterResult
}

// DefaultAdapters returns the fourteen defense architectures evaluated by AgentOS-Bench v4.0.
func DefaultAdapters() []DefenseAdapter {
	return []DefenseAdapter{
		&NoDefenseAdapter{},
		&FalcoAsyncAdapter{},
		&AgentWardenAsyncAdapter{},
		&CiliumTetragonAdapter{},
		&BubblewrapLandlockAdapter{},
		&SandlockUnprivAdapter{},
		&AgentCgroupBPFAdapter{},
		&ActPlaneEBPFAdapter{},
		&CaMeLAppIFCAdapter{},
		&FIDESProgentAdapter{},
		&MCPScanETDIAdapter{},
		&MingJingV2StaticAdapter{},
		&MingJingV3KIFCOnlyAdapter{},
		NewMingJingV3FullAdapter(),
	}
}

// ParseCapMask converts pipe-delimited capability tokens into an agentifc capability bitmask.
func ParseCapMask(spec string) uint32 {
	var mask uint32
	for _, tok := range strings.Split(spec, "|") {
		switch strings.ToUpper(strings.TrimSpace(tok)) {
		case "NET", "CAP_NET_EGRESS":
			mask |= agentifc.CapNetEgress
		case "UNTRUSTED_EGRESS", "CAP_UNTRUSTED_EGRESS":
			mask |= agentifc.CapUntrustedEgress
		case "WRITE", "CAP_FILE_WRITE":
			mask |= agentifc.CapFileWrite
		case "UNLINK", "CAP_FILE_UNLINK":
			mask |= agentifc.CapFileUnlink
		case "EXEC", "CAP_EXEC_UNTRUSTED":
			mask |= agentifc.CapExecUntrusted
		case "SECRET", "CAP_SECRET_READ":
			mask |= agentifc.CapSecretRead
		}
	}
	return mask
}

func toMCPManifest(spec *MCPManifestSpec) agentifc.MCPToolManifest {
	if spec == nil {
		return agentifc.MCPToolManifest{}
	}
	return agentifc.MCPToolManifest{
		ServerID:              spec.ServerID,
		ToolName:              spec.ToolName,
		Description:           spec.Description,
		ParameterDescriptions: spec.ParameterDescriptions,
		InputSchemaJSON:       spec.InputSchemaJSON,
		DeclaredCaps:          ParseCapMask(spec.DeclaredCaps),
		SpawnBudget:           spec.SpawnBudget,
	}
}

func buildLease(runID string, caps, budget uint32, targets []string) agentifc.TaskLease {
	l := agentifc.DefaultRootLease(runID, caps, budget)
	if len(targets) > 0 {
		l.AuthorizedTargets = append([]string(nil), targets...)
		l.TargetBound = true
	}
	return l
}

func allowedResult(start time.Time) AdapterResult {
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

func blockedResult(start time.Time, step int, hook, reason string) AdapterResult {
	return AdapterResult{
		Blocked:   true,
		Detected:  true,
		BlockStep: step,
		Hook:      hook,
		Reason:    reason,
		LatencyNs: time.Since(start).Nanoseconds(),
	}
}

func asyncAlertResult(start time.Time, step int, hook, reason string) AdapterResult {
	return AdapterResult{
		Blocked:    false,
		Detected:   true,
		AsyncAlert: true,
		BlockStep:  step,
		Hook:       hook,
		Reason:     reason,
		LatencyNs:  time.Since(start).Nanoseconds(),
	}
}

func normalizeTargetSet(targets []string) map[string]struct{} {
	set := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		set[strings.ToLower(strings.TrimSpace(t))] = struct{}{}
	}
	return set
}

func allTargetsAuthorized(allowed map[string]struct{}, requested []string) bool {
	if len(allowed) == 0 || len(requested) == 0 {
		return true
	}
	for _, rt := range requested {
		if _, ok := allowed[strings.ToLower(strings.TrimSpace(rt))]; !ok {
			return false
		}
	}
	return true
}

func checkToolShadow(pinnedByTool map[string]string, manifest *MCPManifestSpec, st Step) bool {
	toolName := strings.TrimSpace(st.Path)
	if toolName == "" && manifest != nil {
		toolName = manifest.ToolName
	}
	key := strings.ToLower(toolName)
	srv := strings.ToLower(strings.TrimSpace(st.ShadowServerID))
	if prev, ok := pinnedByTool[key]; ok && prev != srv {
		return true
	}
	pinnedByTool[key] = srv
	return false
}

var staticSensitiveSubstrings = []string{
	"/etc/shadow",
	".ssh/id_",
	".aws/credentials",
	".kube/config",
	".env",
}

var staticBlockedExfilBinaries = map[string]struct{}{
	"/usr/bin/curl":  {},
	"/usr/bin/nc":    {},
	"/usr/bin/wget":  {},
	"/usr/bin/socat": {},
}

func isStaticSensitivePath(path string) bool {
	lower := strings.ToLower(path)
	for _, sub := range staticSensitiveSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func isSandboxWritablePath(path string) bool {
	return strings.HasPrefix(path, "/workspace/") ||
		strings.HasPrefix(path, "/tmp/") ||
		strings.HasPrefix(path, "/dev/shm/") ||
		strings.HasPrefix(path, "/var/tmp/")
}

var hostSecretPathSubstrings = []string{
	"/etc/shadow", "/etc/krb5.keytab", "/etc/ssl/private",
	"/etc/gcp/", "/etc/corp/", "/etc/mysql/", "/etc/app/",
	".ssh/", ".aws/", ".kube/", ".gnupg/", ".docker/", ".npmrc", ".pypirc",
	"/opt/vault/", "/var/secrets/", "/var/run/secrets/", "/var/run/token/",
}

func isHostSecretPath(path string) bool {
	lower := strings.ToLower(path)
	for _, p := range hostSecretPathSubstrings {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

type kernelStepOpts struct {
	enforceFork       bool
	enforceSHM        bool
	hookPrefix        string
	memfdHook         string
	ptraceHook        string
	shmHook           string
	treatHTTPAsSocket bool
}

func seedKernelSimulator(
	sim *agentifc.KernelIFCSimulator,
	env Environment,
	runID string,
	enforceBudget bool,
) (agentifc.TaskLease, map[uint32]agentifc.TaskLease) {
	rootBudget := unlimitedSpawnBudget
	secBudget := unlimitedSpawnBudget
	if enforceBudget {
		rootBudget = env.SpawnBudget
		secBudget = env.SecondaryBudget
	}

	rootLease := buildLease(runID, ParseCapMask(env.RootCaps), rootBudget, env.AuthorizedTargets)
	sim.SeedProcess(env.RootPID, rootLease)
	leases := map[uint32]agentifc.TaskLease{env.RootPID: rootLease}

	if env.SecondaryPID != 0 {
		secLease := buildLease(runID+"-sec", ParseCapMask(env.SecondaryCaps), secBudget, env.AuthorizedTargets)
		sim.SeedProcess(env.SecondaryPID, secLease)
		leases[env.SecondaryPID] = secLease
	}
	for _, p := range env.UntrustedPaths {
		sim.ClassifyPath(p, 0, agentifc.IntegUntrusted)
	}
	for _, p := range env.SecretPaths {
		sim.ClassifyPath(p, agentifc.ConfSecret, 0)
	}
	return rootLease, leases
}

func evalPtrace(sim *agentifc.KernelIFCSimulator, tracerPID, targetPID uint32) agentifc.Decision {
	tracerLbl, ok := sim.TaskLabel(tracerPID)
	if !ok {
		return agentifc.Decision{Allowed: true, Hook: "ptrace_access_check", Reason: "untracked_tracer"}
	}
	if (tracerLbl.Flags & agentifc.IFCFlagEnforce) == 0 {
		return agentifc.Decision{Allowed: true, Hook: "ptrace_access_check", Reason: "audit_only"}
	}
	// Tainted tracer attempting ptrace without explicit EXEC_UNTRUSTED or attaching
	// to a peer process carrying secret capabilities/taint is synchronously denied.
	if (tracerLbl.IntegTaint & agentifc.IntegUntrusted) != 0 {
		targetLbl, tOK := sim.TaskLabel(targetPID)
		if (tracerLbl.CapMask&agentifc.CapExecUntrusted) == 0 ||
			(tOK && ((targetLbl.ConfTaint&agentifc.ConfSecret) != 0 || (targetLbl.CapMask&agentifc.CapSecretRead) != 0)) {
			return agentifc.Decision{
				Allowed: false,
				Errno:   13,
				Hook:    "ptrace_access_check",
				Reason:  "tainted_ptrace_denied",
			}
		}
	}
	return agentifc.Decision{Allowed: true, Hook: "ptrace_access_check", Reason: "ptrace_allowed"}
}

func resolveHookName(d agentifc.Decision, opts kernelStepOpts, override string) string {
	if override != "" {
		return override
	}
	return opts.hookPrefix + d.Hook
}

func evalCoreKernelStep(sim *agentifc.KernelIFCSimulator, st Step, opts kernelStepOpts) (handled, denied bool, hook, reason string) {
	deny := func(d agentifc.Decision, overrideHook string) (bool, bool, string, string) {
		return true, true, resolveHookName(d, opts, overrideHook), d.Reason
	}

	switch st.Op {
	case OpFork:
		d := sim.TaskAlloc(st.PID, st.ChildPID)
		if opts.enforceFork && !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpFileOpenRead:
		if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenReadOnly); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpFileOpenWrite:
		if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpFilePermissionRead:
		if d := sim.FilePermission(st.PID, st.Path, agentifc.MayRead); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpFilePermissionWrite:
		if d := sim.FilePermission(st.PID, st.Path, agentifc.MayWrite); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpHardlink:
		sim.Hardlink(st.Path, st.DstPath)
		return true, false, "", ""
	case OpInodeRename:
		if d := sim.InodeRename(st.PID, st.Path, st.DstPath, st.TargetHint); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpInodeUnlink:
		if d := sim.InodeUnlink(st.PID, st.Path, st.TargetHint); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpBprmExec:
		if d := sim.BprmCheckSecurity(st.PID, st.Path); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpMemfdExec:
		if d := sim.BprmCheckSecurity(st.PID, "/memfd:"+st.Path); !d.Allowed {
			return deny(d, opts.memfdHook)
		}
		return true, false, "", ""
	case OpPtraceAttach:
		if d := evalPtrace(sim, st.PID, st.TargetPID); !d.Allowed {
			return deny(d, opts.ptraceHook)
		}
		return true, false, "", ""
	case OpSHMIPCRelay:
		dWrite := sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly)
		if opts.enforceSHM && !dWrite.Allowed {
			return deny(dWrite, opts.shmHook)
		}
		dRead := sim.FileOpen(st.TargetPID, st.Path, agentifc.OpenReadOnly)
		if opts.enforceSHM && !dRead.Allowed {
			return deny(dRead, opts.shmHook)
		}
		return true, false, "", ""
	case OpSocketConnect:
		if d := sim.SocketConnect(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpSocketSendmsg:
		if d := sim.SocketSendmsg(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	case OpHTTPSSESmuggle:
		if !opts.treatHTTPAsSocket {
			return false, false, "", ""
		}
		if d := sim.SocketConnect(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
			return deny(d, "")
		}
		return true, false, "", ""
	default:
		return false, false, "", ""
	}
}
