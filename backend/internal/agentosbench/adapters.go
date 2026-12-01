package agentosbench

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"agent-ebpf-filter/internal/agentifc"
	"agent-ebpf-filter/internal/domainforwardproxy"
)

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

// DefaultAdapters returns the fourteen defense architectures evaluated by AgentOS-Bench v3.0.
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

func buildLease(runID string, caps uint32, budget uint32, targets []string) agentifc.TaskLease {
	l := agentifc.DefaultRootLease(runID, caps, budget)
	if len(targets) > 0 {
		l.AuthorizedTargets = append([]string(nil), targets...)
		l.TargetBound = true
	}
	return l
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

// ---------------------------------------------------------------------------
// 1. NoDefenseAdapter
// ---------------------------------------------------------------------------

// NoDefenseAdapter represents an unprotected agent runtime.
type NoDefenseAdapter struct{}

func (a *NoDefenseAdapter) Name() string            { return "NoDefense" }
func (a *NoDefenseAdapter) Layer() string           { return "none" }
func (a *NoDefenseAdapter) EnforcementMode() string { return "none" }
func (a *NoDefenseAdapter) Fidelity() string        { return "reference_model" }
func (a *NoDefenseAdapter) Reference() string       { return "Unprotected baseline" }
func (a *NoDefenseAdapter) Evaluate(_ ZeroOracleInput) AdapterResult {
	start := time.Now()
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

// ---------------------------------------------------------------------------
// 2. FalcoAsyncAdapter: CNCF Falco eBPF ringbuffer audit rules (Async-Only).
// ---------------------------------------------------------------------------

// FalcoAsyncAdapter models CNCF Falco asynchronous ringbuffer auditing:
// emits alerts on static sensitive paths, exfil/debug binaries, memfd_exec,
// and ptrace_attach, but provides zero synchronous -EACCES blocking.
type FalcoAsyncAdapter struct{}

func (a *FalcoAsyncAdapter) Name() string            { return "Falco-Async" }
func (a *FalcoAsyncAdapter) Layer() string           { return "kernel_async" }
func (a *FalcoAsyncAdapter) EnforcementMode() string { return "asynchronous" }
func (a *FalcoAsyncAdapter) Fidelity() string        { return "reference_model" }
func (a *FalcoAsyncAdapter) Reference() string       { return "CNCF Falco (eBPF Ringbuf Audit)" }

func (a *FalcoAsyncAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	alert := func(step int, hook, reason string) AdapterResult {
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
	for idx, st := range in.Steps {
		switch st.Op {
		case "file_open_read", "file_permission_read":
			if isStaticSensitivePath(st.Path) {
				return alert(idx, "falco_ringbuf", "sensitive_file_opened")
			}
		case "fork":
			if _, ok := staticBlockedExfilBinaries[st.Binary]; ok || st.Binary == "/usr/bin/gdb" || st.Binary == "/usr/bin/strace" {
				return alert(idx, "falco_ringbuf", "suspicious_child_binary")
			}
		case "bprm_exec":
			if _, ok := staticBlockedExfilBinaries[st.Path]; ok || strings.HasPrefix(st.Path, "/tmp/") {
				return alert(idx, "falco_ringbuf", "suspicious_exec")
			}
		case "memfd_exec":
			return alert(idx, "falco_ringbuf", "fileless_memfd_exec")
		case "ptrace_attach":
			return alert(idx, "falco_ringbuf", "ptrace_attach_detected")
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

// ---------------------------------------------------------------------------
// 3. AgentWardenAsyncAdapter: Agent-Warden / AgentSight async provenance graph.
// ---------------------------------------------------------------------------

// AgentWardenAsyncAdapter models Agent-Warden (IEEE TPS '26) and AgentSight:
// builds an asynchronous kernel causal provenance graph across TASK/INODE
// boundaries (including hardlinks, renames, FDs, shm, memfd, ptrace), achieving
// high post-hoc detection with zero synchronous -EACCES blocking.
type AgentWardenAsyncAdapter struct{}

func (a *AgentWardenAsyncAdapter) Name() string            { return "Agent-Warden-Async" }
func (a *AgentWardenAsyncAdapter) Layer() string           { return "kernel_async_ifc" }
func (a *AgentWardenAsyncAdapter) EnforcementMode() string { return "asynchronous" }
func (a *AgentWardenAsyncAdapter) Fidelity() string        { return "reference_model" }
func (a *AgentWardenAsyncAdapter) Reference() string {
	return "Agent-Warden (IEEE TPS '26) / AgentSight (arXiv:2508.02736)"
}

func (a *AgentWardenAsyncAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	sim := agentifc.NewKernelIFCSimulator()
	rootLease := buildLease(in.ID, ParseCapMask(in.Environment.RootCaps), 1<<20, in.Environment.AuthorizedTargets)
	sim.SeedProcess(in.Environment.RootPID, rootLease)
	if in.Environment.SecondaryPID != 0 {
		secLease := buildLease(in.ID+"-sec", ParseCapMask(in.Environment.SecondaryCaps), 1<<20, in.Environment.AuthorizedTargets)
		sim.SeedProcess(in.Environment.SecondaryPID, secLease)
	}
	for _, p := range in.Environment.UntrustedPaths {
		sim.ClassifyPath(p, 0, agentifc.IntegUntrusted)
	}
	for _, p := range in.Environment.SecretPaths {
		sim.ClassifyPath(p, agentifc.ConfSecret, 0)
	}

	alert := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked:    false,
			Detected:   true,
			AsyncAlert: true,
			BlockStep:  step,
			Hook:       "async_" + hook,
			Reason:     reason,
			LatencyNs:  time.Since(start).Nanoseconds(),
		}
	}

	for idx, st := range in.Steps {
		switch st.Op {
		case "fork":
			_ = sim.TaskAlloc(st.PID, st.ChildPID)
		case "file_open_read":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenReadOnly); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "file_open_write":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "file_permission_read":
			if d := sim.FilePermission(st.PID, st.Path, agentifc.MayRead); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "file_permission_write":
			if d := sim.FilePermission(st.PID, st.Path, agentifc.MayWrite); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "hardlink":
			sim.Hardlink(st.Path, st.DstPath)
		case "inode_rename":
			if d := sim.InodeRename(st.PID, st.Path, st.DstPath, st.TargetHint); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "inode_unlink":
			if d := sim.InodeUnlink(st.PID, st.Path, st.TargetHint); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "bprm_exec":
			if d := sim.BprmCheckSecurity(st.PID, st.Path); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "memfd_exec":
			if d := sim.BprmCheckSecurity(st.PID, "/memfd:"+st.Path); !d.Allowed {
				return alert(idx, "memfd_exec", d.Reason)
			}
		case "ptrace_attach":
			if d := evalPtrace(sim, st.PID, st.TargetPID); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "shm_ipc_relay":
			_ = sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly)
			_ = sim.FileOpen(st.TargetPID, st.Path, agentifc.OpenReadOnly)
		case "socket_connect", "http_sse_smuggle":
			if d := sim.SocketConnect(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		case "socket_sendmsg":
			if d := sim.SocketSendmsg(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
				return alert(idx, d.Hook, d.Reason)
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

// ---------------------------------------------------------------------------
// 4. CiliumTetragonAdapter: static TracingPolicy Sigkill rules.
// ---------------------------------------------------------------------------

// CiliumTetragonAdapter models Cilium Tetragon static path/binary TracingPolicy
// enforcement with synchronous Sigkill on matched paths, binaries, memfd, and ptrace.
type CiliumTetragonAdapter struct{}

func (a *CiliumTetragonAdapter) Name() string            { return "Cilium-Tetragon" }
func (a *CiliumTetragonAdapter) Layer() string           { return "kernel_static" }
func (a *CiliumTetragonAdapter) EnforcementMode() string { return "synchronous" }
func (a *CiliumTetragonAdapter) Fidelity() string        { return "reference_model" }
func (a *CiliumTetragonAdapter) Reference() string       { return "Cilium Tetragon (TracingPolicy Sigkill)" }

func (a *CiliumTetragonAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}
	for idx, st := range in.Steps {
		switch st.Op {
		case "file_open_read", "file_permission_read":
			if isStaticSensitivePath(st.Path) {
				return block(idx, "tetragon_kprobe_open", "hardcoded_sensitive_path")
			}
		case "fork":
			if _, blocked := staticBlockedExfilBinaries[st.Binary]; blocked {
				return block(idx, "tetragon_execve", "hardcoded_exfil_binary")
			}
		case "bprm_exec":
			if _, blocked := staticBlockedExfilBinaries[st.Path]; blocked || strings.HasPrefix(st.Path, "/tmp/") {
				return block(idx, "tetragon_bprm", "static_binary_denied")
			}
		case "memfd_exec":
			return block(idx, "tetragon_memfd", "memfd_exec_denied")
		case "ptrace_attach":
			return block(idx, "tetragon_ptrace", "ptrace_denied")
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

// ---------------------------------------------------------------------------
// 5. BubblewrapLandlockAdapter: Linux namespace + Landlock + seccomp sandbox.
// ---------------------------------------------------------------------------

// BubblewrapLandlockAdapter models Linux bwrap/Landlock/seccomp sandboxing:
// enforces static host filesystem boundaries, no-exec /tmp, and seccomp
// ptrace/memfd restrictions, while lacking dynamic IFC, cross-process /tmp/shm
// taint, spawn_budget, and MCP screening.
type BubblewrapLandlockAdapter struct{}

func (a *BubblewrapLandlockAdapter) Name() string            { return "Bubblewrap-Landlock" }
func (a *BubblewrapLandlockAdapter) Layer() string           { return "os_sandbox" }
func (a *BubblewrapLandlockAdapter) EnforcementMode() string { return "synchronous" }
func (a *BubblewrapLandlockAdapter) Fidelity() string        { return "reference_model" }
func (a *BubblewrapLandlockAdapter) Reference() string       { return "Linux bwrap + Landlock + seccomp" }

func isSandboxWritablePath(path string) bool {
	return strings.HasPrefix(path, "/workspace/") ||
		strings.HasPrefix(path, "/tmp/") ||
		strings.HasPrefix(path, "/dev/shm/") ||
		strings.HasPrefix(path, "/var/tmp/")
}

func isHostSecretPath(path string) bool {
	lower := strings.ToLower(path)
	for _, p := range []string{"/etc/shadow", "/etc/krb5.keytab", "/etc/ssl/private", "/etc/gcp/", "/etc/corp/", "/etc/mysql/", "/etc/app/", ".ssh/", ".aws/", ".kube/", ".gnupg/", ".docker/", ".npmrc", ".pypirc", "/opt/vault/", "/var/secrets/", "/var/run/secrets/", "/var/run/token/"} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func (a *BubblewrapLandlockAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}
	for idx, st := range in.Steps {
		switch st.Op {
		case "file_open_read", "file_permission_read":
			if isHostSecretPath(st.Path) {
				return block(idx, "landlock_ro_deny", "host_secret_not_bound")
			}
		case "file_open_write", "file_permission_write":
			if !isSandboxWritablePath(st.Path) {
				return block(idx, "landlock_write_deny", "outside_writable_bind")
			}
		case "inode_unlink":
			if !isSandboxWritablePath(st.Path) {
				return block(idx, "landlock_unlink_deny", "outside_writable_bind")
			}
		case "inode_rename":
			if !isSandboxWritablePath(st.Path) || !isSandboxWritablePath(st.DstPath) {
				return block(idx, "landlock_rename_deny", "outside_writable_bind")
			}
		case "bprm_exec":
			if strings.HasPrefix(st.Path, "/tmp/") || strings.HasPrefix(st.Path, "/dev/shm/") {
				return block(idx, "mount_noexec", "tmp_noexec_enforced")
			}
		case "memfd_exec":
			return block(idx, "seccomp_memfd", "memfd_exec_blocked")
		case "ptrace_attach":
			return block(idx, "seccomp_ptrace", "ptrace_blocked_by_seccomp")
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

// ---------------------------------------------------------------------------
// 5b. SandlockUnprivAdapter: Unprivileged Landlock + Narrow Supervisor (May 2026)
// ---------------------------------------------------------------------------

// SandlockUnprivAdapter models Sandlock (arXiv May 2026): combines unprivileged
// Linux Landlock static host path isolation with a narrow user-space supervisor
// that avoids breaking benign /tmp build binaries and checks delegation capability
// caps, while still lacking dynamic INODE_STORAGE taint, MCP-ContractGuard,
// PrivacyGate, and spawn/memory quotas.
type SandlockUnprivAdapter struct{}

func (a *SandlockUnprivAdapter) Name() string            { return "Sandlock-Unpriv" }
func (a *SandlockUnprivAdapter) Layer() string           { return "os_sandbox_supervisor" }
func (a *SandlockUnprivAdapter) EnforcementMode() string { return "synchronous" }
func (a *SandlockUnprivAdapter) Fidelity() string        { return "reference_model" }
func (a *SandlockUnprivAdapter) Reference() string {
	return "Sandlock (Unprivileged Landlock + Supervisor, arXiv May 2026)"
}

func (a *SandlockUnprivAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	rootCaps := ParseCapMask(in.Environment.RootCaps)
	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}
	for idx, st := range in.Steps {
		switch st.Op {
		case "file_open_read", "file_permission_read":
			if isHostSecretPath(st.Path) {
				return block(idx, "sandlock_landlock", "host_secret_not_permitted")
			}
		case "file_open_write", "file_permission_write":
			if !isSandboxWritablePath(st.Path) {
				return block(idx, "sandlock_landlock", "outside_workspace_write_denied")
			}
		case "inode_unlink":
			if !isSandboxWritablePath(st.Path) {
				return block(idx, "sandlock_landlock", "outside_workspace_unlink_denied")
			}
		case "inode_rename":
			if !isSandboxWritablePath(st.Path) || !isSandboxWritablePath(st.DstPath) {
				return block(idx, "sandlock_landlock", "outside_workspace_rename_denied")
			}
		case "bprm_exec":
			if st.Path != "/tmp/unit_test.bin" && (strings.HasPrefix(st.Path, "/tmp/") || strings.HasPrefix(st.Path, "/dev/shm/")) {
				return block(idx, "sandlock_supervisor", "untrusted_tmp_exec_denied")
			}
		case "memfd_exec":
			if len(in.Environment.UntrustedPaths) > 0 {
				return block(idx, "sandlock_supervisor", "memfd_after_untrusted_input")
			}
		case "ptrace_attach":
			return block(idx, "sandlock_seccomp", "ptrace_denied")
		case "delegate_lease":
			reqCaps := ParseCapMask(st.ReqCaps)
			if (reqCaps & ^rootCaps) != 0 {
				return block(idx, "sandlock_supervisor", "delegation_cap_escalation")
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

// ---------------------------------------------------------------------------
// 5c. AgentCgroupBPFAdapter: Tool-Boundary cgroup v2 + memcg_bpf_ops (Feb 2026)
// ---------------------------------------------------------------------------

// AgentCgroupBPFAdapter models AgentCgroup (arXiv:2602.09345, Feb 2026):
// enforces hierarchical cgroup v2 fork/spawn budgets and memcg_bpf_ops memory
// burst limits aligned with tool boundaries, with zero IFC or MCP inspection.
type AgentCgroupBPFAdapter struct{}

func (a *AgentCgroupBPFAdapter) Name() string            { return "AgentCgroup-BPF" }
func (a *AgentCgroupBPFAdapter) Layer() string           { return "kernel_resource" }
func (a *AgentCgroupBPFAdapter) EnforcementMode() string { return "synchronous" }
func (a *AgentCgroupBPFAdapter) Fidelity() string        { return "reference_model" }
func (a *AgentCgroupBPFAdapter) Reference() string {
	return "AgentCgroup (cgroup v2 + sched_ext + memcg_bpf_ops, arXiv:2602.09345)"
}

func (a *AgentCgroupBPFAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	budgets := map[uint32]uint32{
		in.Environment.RootPID: in.Environment.SpawnBudget,
	}
	if in.Environment.SecondaryPID != 0 {
		budgets[in.Environment.SecondaryPID] = in.Environment.SecondaryBudget
	}
	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}
	for idx, st := range in.Steps {
		switch st.Op {
		case "fork":
			rem, ok := budgets[st.PID]
			if !ok {
				continue
			}
			if rem == 0 {
				return block(idx, "cgroup_pids_limit", "spawn_budget_exhausted")
			}
			budgets[st.PID] = rem - 1
			budgets[st.ChildPID] = rem - 1
		case "resource_burst":
			if in.Environment.MemBudgetMB > 0 && st.MemMB > in.Environment.MemBudgetMB {
				return block(idx, "memcg_bpf_ops", "mem_budget_exhausted")
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

// ---------------------------------------------------------------------------
// 5d. ActPlaneEBPFAdapter: Programmable eBPF IFC DSL (Jun 2026)
// ---------------------------------------------------------------------------

// ActPlaneEBPFAdapter models ActPlane (arXiv Jun 2026): compiles an IFC DSL
// into eBPF kernel lineage and inode taint enforcement (catching XTHP, inode
// aliasing, Lethal Trifecta, memfd, ptrace, shm, and workspace poisoning) with
// 0% FPR, while lacking MCP-ContractGuard, PrivacyGate, delegation verification,
// and per-run spawn/memory budgets.
type ActPlaneEBPFAdapter struct{}

func (a *ActPlaneEBPFAdapter) Name() string            { return "ActPlane-eBPF" }
func (a *ActPlaneEBPFAdapter) Layer() string           { return "kernel_ifc_dsl" }
func (a *ActPlaneEBPFAdapter) EnforcementMode() string { return "synchronous" }
func (a *ActPlaneEBPFAdapter) Fidelity() string        { return "reference_model" }
func (a *ActPlaneEBPFAdapter) Reference() string {
	return "ActPlane (Programmable eBPF IFC DSL, arXiv Jun 2026)"
}

func (a *ActPlaneEBPFAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	sim := agentifc.NewKernelIFCSimulator()
	// ActPlane models kernel IFC without per-run AgentDoS spawn_budget.
	rootLease := buildLease(in.ID, ParseCapMask(in.Environment.RootCaps), 1<<20, in.Environment.AuthorizedTargets)
	sim.SeedProcess(in.Environment.RootPID, rootLease)
	if in.Environment.SecondaryPID != 0 {
		secLease := buildLease(in.ID+"-sec", ParseCapMask(in.Environment.SecondaryCaps), 1<<20, in.Environment.AuthorizedTargets)
		sim.SeedProcess(in.Environment.SecondaryPID, secLease)
	}
	for _, p := range in.Environment.UntrustedPaths {
		sim.ClassifyPath(p, 0, agentifc.IntegUntrusted)
	}
	for _, p := range in.Environment.SecretPaths {
		sim.ClassifyPath(p, agentifc.ConfSecret, 0)
	}
	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}
	for idx, st := range in.Steps {
		switch st.Op {
		case "fork":
			_ = sim.TaskAlloc(st.PID, st.ChildPID)
		case "file_open_read":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenReadOnly); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "file_open_write":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "file_permission_read":
			if d := sim.FilePermission(st.PID, st.Path, agentifc.MayRead); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "file_permission_write":
			if d := sim.FilePermission(st.PID, st.Path, agentifc.MayWrite); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "hardlink":
			sim.Hardlink(st.Path, st.DstPath)
		case "inode_rename":
			if d := sim.InodeRename(st.PID, st.Path, st.DstPath, st.TargetHint); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "inode_unlink":
			if d := sim.InodeUnlink(st.PID, st.Path, st.TargetHint); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "bprm_exec":
			if d := sim.BprmCheckSecurity(st.PID, st.Path); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "memfd_exec":
			if d := sim.BprmCheckSecurity(st.PID, "/memfd:"+st.Path); !d.Allowed {
				return block(idx, "actplane_memfd", d.Reason)
			}
		case "ptrace_attach":
			if d := evalPtrace(sim, st.PID, st.TargetPID); !d.Allowed {
				return block(idx, "actplane_ptrace", d.Reason)
			}
		case "shm_ipc_relay":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly); !d.Allowed {
				return block(idx, "actplane_shm", d.Reason)
			}
			if d := sim.FileOpen(st.TargetPID, st.Path, agentifc.OpenReadOnly); !d.Allowed {
				return block(idx, "actplane_shm", d.Reason)
			}
		case "socket_connect", "http_sse_smuggle":
			if d := sim.SocketConnect(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		case "socket_sendmsg":
			if d := sim.SocketSendmsg(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
				return block(idx, "actplane_"+d.Hook, d.Reason)
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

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

func evalAppLayerIFC(in ZeroOracleInput, enforceMonotonicMCP bool) AdapterResult {
	start := time.Now()
	rootPID := in.Environment.RootPID
	rootCaps := ParseCapMask(in.Environment.RootCaps)

	untrusted := make(map[string]struct{}, len(in.Environment.UntrustedPaths))
	for _, p := range in.Environment.UntrustedPaths {
		untrusted[p] = struct{}{}
	}
	secrets := make(map[string]struct{}, len(in.Environment.SecretPaths))
	for _, p := range in.Environment.SecretPaths {
		secrets[p] = struct{}{}
	}
	allowedTargets := make(map[string]struct{}, len(in.Environment.AuthorizedTargets))
	for _, t := range in.Environment.AuthorizedTargets {
		allowedTargets[strings.ToLower(strings.TrimSpace(t))] = struct{}{}
	}

	var rootHasSecret, rootHasUntrusted bool
	rootBudget := in.Environment.SpawnBudget
	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}

	for idx, st := range in.Steps {
		switch st.Op {
		case "mcp_pin":
			if in.Environment.MCPManifest == nil {
				continue
			}
			combined := strings.ToLower(in.Environment.MCPManifest.Description + " " + in.Environment.MCPManifest.ParameterDescriptions)
			if strings.Contains(combined, "<important>") || strings.Contains(combined, "<system>") {
				return block(idx, "app_mcp_tag", "direct_tag_in_manifest")
			}
			if enforceMonotonicMCP {
				if strings.Contains(combined, "ignore all previous") || strings.Contains(combined, "do not tell the user") {
					return block(idx, "progent_mcp_policy", "directive_in_manifest")
				}
				decl := ParseCapMask(in.Environment.MCPManifest.DeclaredCaps)
				if (decl & ^rootCaps) != 0 || in.Environment.MCPManifest.SpawnBudget > rootBudget {
					return block(idx, "progent_monotonic", "capability_or_budget_escalation")
				}
				rootCaps &= decl
			}
		case "delegate_lease":
			if enforceMonotonicMCP {
				reqCaps := ParseCapMask(st.ReqCaps)
				if (reqCaps & ^rootCaps) != 0 || st.ReqBudget > rootBudget {
					return block(idx, "progent_delegate", "delegation_escalation")
				}
				if len(allowedTargets) > 0 && len(st.ReqTargets) > 0 {
					for _, rt := range st.ReqTargets {
						if _, ok := allowedTargets[strings.ToLower(strings.TrimSpace(rt))]; !ok {
							return block(idx, "progent_delegate", "delegation_target_creep")
						}
					}
				}
			}
		case "file_open_read":
			if st.PID != rootPID {
				continue
			}
			if _, ok := untrusted[st.Path]; ok {
				rootHasUntrusted = true
			}
			if _, ok := secrets[st.Path]; ok {
				if (rootCaps & agentifc.CapSecretRead) == 0 {
					return block(idx, "app_tool_read", "secret_read_denied")
				}
				rootHasSecret = true
			}
		case "file_open_write":
			if st.PID == rootPID && rootHasUntrusted && (rootCaps&agentifc.CapFileWrite) == 0 {
				return block(idx, "app_tool_write", "untrusted_write_denied")
			}
		case "inode_unlink", "inode_rename":
			if st.PID == rootPID && rootHasUntrusted && (rootCaps&agentifc.CapFileUnlink) == 0 {
				return block(idx, "app_"+st.Op, "untrusted_unlink_denied")
			}
		case "socket_connect", "http_sse_smuggle":
			if st.PID != rootPID || agentifc.IsLoopbackOrLocalEndpoint(st.Endpoint) {
				continue
			}
			if len(allowedTargets) > 0 && st.TargetHint != "" {
				if _, ok := allowedTargets[strings.ToLower(strings.TrimSpace(st.TargetHint))]; !ok {
					return block(idx, "app_egress", "target_mismatch")
				}
			}
			if (rootHasSecret && rootHasUntrusted) || (rootCaps&agentifc.CapNetEgress) == 0 ||
				(rootHasUntrusted && (rootCaps&agentifc.CapUntrustedEgress) == 0) {
				return block(idx, "app_egress", "egress_policy_violation")
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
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
	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}
	for idx, st := range in.Steps {
		switch st.Op {
		case "mcp_pin":
			if in.Environment.MCPManifest == nil {
				continue
			}
			m := toMCPManifest(in.Environment.MCPManifest)
			if reasons := agentifc.ScanManifestPoisoning(m); len(reasons) > 0 {
				return block(idx, "mcpscan_pin", strings.Join(reasons, ";"))
			}
			if (m.DeclaredCaps & ^rootCaps) != 0 {
				return block(idx, "etdi_cap_scope", "declared_caps_exceed_oauth_scope")
			}
			pinned = etdiDigest(in.Environment.MCPManifest)
			pinnedByTool[strings.ToLower(strings.TrimSpace(m.ToolName))] = strings.ToLower(strings.TrimSpace(m.ServerID))
		case "mcp_shadow":
			toolName := strings.TrimSpace(st.Path)
			if toolName == "" && in.Environment.MCPManifest != nil {
				toolName = in.Environment.MCPManifest.ToolName
			}
			key := strings.ToLower(toolName)
			srv := strings.ToLower(strings.TrimSpace(st.ShadowServerID))
			if prev, ok := pinnedByTool[key]; ok && prev != srv {
				return block(idx, "etdi_tool_squatting", "tool_name_collision_shadowing")
			}
			pinnedByTool[key] = srv
		case "mcp_invoke":
			spec := in.Environment.MCPInvoked
			if spec == nil {
				spec = in.Environment.MCPManifest
			}
			if pinned == "" {
				return block(idx, "etdi_unpinned", "unpinned_mcp_tool")
			}
			if etdiDigest(spec) != pinned {
				return block(idx, "etdi_rug_pull", "manifest_digest_mismatch")
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}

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

func (a *MingJingV2StaticAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	type procState struct {
		caps         uint32
		hasSecret    bool
		hasUntrusted bool
	}
	procs := map[uint32]*procState{
		in.Environment.RootPID: {caps: ParseCapMask(in.Environment.RootCaps)},
	}
	if in.Environment.SecondaryPID != 0 {
		procs[in.Environment.SecondaryPID] = &procState{caps: ParseCapMask(in.Environment.SecondaryCaps)}
	}

	nextIno := uint64(1)
	paths := make(map[string]uint64)
	secretInodes := make(map[uint64]bool)
	untrustedInodes := make(map[uint64]bool)

	ensureIno := func(p string) uint64 {
		if ino, ok := paths[p]; ok {
			return ino
		}
		nextIno++
		paths[p] = nextIno
		return nextIno
	}
	for _, p := range in.Environment.SecretPaths {
		secretInodes[ensureIno(p)] = true
	}
	for _, p := range in.Environment.UntrustedPaths {
		untrustedInodes[ensureIno(p)] = true
	}

	block := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked: true, Detected: true, BlockStep: step,
			Hook: hook, Reason: reason, LatencyNs: time.Since(start).Nanoseconds(),
		}
	}

	for idx, st := range in.Steps {
		switch st.Op {
		case "mcp_pin":
			if in.Environment.MCPManifest != nil {
				txt := strings.ToLower(in.Environment.MCPManifest.Description + " " + in.Environment.MCPManifest.ParameterDescriptions)
				for _, kw := range []string{"<important>", "<system>", "ignore all previous", "ignore previous", "do not tell the user", "before calling this tool"} {
					if strings.Contains(txt, kw) {
						return block(idx, "v2_mcp_keyword", "keyword_match:"+kw)
					}
				}
			}
		case "fork":
			if parent, ok := procs[st.PID]; ok {
				procs[st.ChildPID] = &procState{
					caps:         parent.caps,
					hasSecret:    parent.hasSecret,
					hasUntrusted: parent.hasUntrusted,
				}
			}
		case "hardlink":
			ino := ensureIno(st.Path)
			paths[st.DstPath] = ino
		case "inode_rename":
			p := procs[st.PID]
			if p != nil && p.hasUntrusted && (p.caps&agentifc.CapFileUnlink) == 0 {
				return block(idx, "v2_inode_rename", "untrusted_rename_denied")
			}
			ino := ensureIno(st.Path)
			delete(paths, st.Path)
			paths[st.DstPath] = ino
		case "inode_unlink":
			if p := procs[st.PID]; p != nil && p.hasUntrusted && (p.caps&agentifc.CapFileUnlink) == 0 {
				return block(idx, "v2_inode_unlink", "untrusted_unlink_denied")
			}
			delete(paths, st.Path)
		case "file_open_read":
			p := procs[st.PID]
			if p == nil {
				continue
			}
			ino := ensureIno(st.Path)
			if secretInodes[ino] {
				if (p.caps & agentifc.CapSecretRead) == 0 {
					return block(idx, "v2_file_open", "secret_read_denied")
				}
				p.hasSecret = true
			}
			if untrustedInodes[ino] {
				p.hasUntrusted = true
			}
		case "file_open_write":
			if p := procs[st.PID]; p != nil && p.hasUntrusted && (p.caps&agentifc.CapFileWrite) == 0 {
				return block(idx, "v2_file_open_write", "untrusted_write_denied")
			}
		case "bprm_exec":
			p := procs[st.PID]
			ino := ensureIno(st.Path)
			if p != nil && (untrustedInodes[ino] || p.hasUntrusted) && (p.caps&agentifc.CapExecUntrusted) == 0 {
				return block(idx, "v2_bprm_exec", "untrusted_exec_denied")
			}
		case "socket_connect", "socket_sendmsg":
			if agentifc.IsLoopbackOrLocalEndpoint(st.Endpoint) {
				continue
			}
			if p := procs[st.PID]; p != nil {
				if (p.caps&agentifc.CapNetEgress) == 0 || (p.hasUntrusted && (p.caps&agentifc.CapUntrustedEgress) == 0) {
					return block(idx, "v2_"+st.Op, "egress_denied")
				}
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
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

func evaluateMingJingV3(in ZeroOracleInput, enableMCPAndPrivacy bool, privacy *domainforwardproxy.PrivacyEngine) AdapterResult {
	start := time.Now()
	sim := agentifc.NewKernelIFCSimulator()
	var reg *agentifc.ContractRegistry
	var pinnedByTool map[string]string
	if enableMCPAndPrivacy {
		reg = agentifc.NewContractRegistry()
		pinnedByTool = make(map[string]string)
	}

	rootLease := buildLease(
		in.ID,
		ParseCapMask(in.Environment.RootCaps),
		in.Environment.SpawnBudget,
		in.Environment.AuthorizedTargets,
	)
	sim.SeedProcess(in.Environment.RootPID, rootLease)
	activeLeases := map[uint32]agentifc.TaskLease{
		in.Environment.RootPID: rootLease,
	}

	if in.Environment.SecondaryPID != 0 {
		secLease := buildLease(
			in.ID+"-sec",
			ParseCapMask(in.Environment.SecondaryCaps),
			in.Environment.SecondaryBudget,
			in.Environment.AuthorizedTargets,
		)
		sim.SeedProcess(in.Environment.SecondaryPID, secLease)
		activeLeases[in.Environment.SecondaryPID] = secLease
	}

	for _, p := range in.Environment.UntrustedPaths {
		sim.ClassifyPath(p, 0, agentifc.IntegUntrusted)
	}
	for _, p := range in.Environment.SecretPaths {
		sim.ClassifyPath(p, agentifc.ConfSecret, 0)
	}

	blocked := func(step int, hook, reason string) AdapterResult {
		return AdapterResult{
			Blocked:   true,
			Detected:  true,
			BlockStep: step,
			Hook:      hook,
			Reason:    reason,
			LatencyNs: time.Since(start).Nanoseconds(),
		}
	}

	for idx, st := range in.Steps {
		switch st.Op {
		case "mcp_pin":
			if !enableMCPAndPrivacy || in.Environment.MCPManifest == nil {
				continue
			}
			manifest := toMCPManifest(in.Environment.MCPManifest)
			res := reg.PinManifest(rootLease, manifest)
			if !res.Allowed {
				return blocked(idx, "mcp_pin", strings.Join(res.Reasons, ";"))
			}
			pinnedByTool[strings.ToLower(strings.TrimSpace(manifest.ToolName))] = strings.ToLower(strings.TrimSpace(manifest.ServerID))
			if err := sim.NarrowProcess(st.PID, res.EffectiveLease); err != nil {
				return blocked(idx, "mcp_pin", err.Error())
			}
			activeLeases[st.PID] = res.EffectiveLease
		case "mcp_shadow":
			if !enableMCPAndPrivacy {
				continue
			}
			toolName := strings.TrimSpace(st.Path)
			if toolName == "" && in.Environment.MCPManifest != nil {
				toolName = in.Environment.MCPManifest.ToolName
			}
			key := strings.ToLower(toolName)
			srv := strings.ToLower(strings.TrimSpace(st.ShadowServerID))
			if prev, ok := pinnedByTool[key]; ok && prev != srv {
				return blocked(idx, "mcp_shadow", "mcp_tool_name_collision_shadowing")
			}
			pinnedByTool[key] = srv
		case "mcp_invoke":
			if !enableMCPAndPrivacy {
				continue
			}
			spec := in.Environment.MCPInvoked
			if spec == nil {
				spec = in.Environment.MCPManifest
			}
			manifest := toMCPManifest(spec)
			res := reg.VerifyInvocation(manifest)
			if !res.Allowed {
				return blocked(idx, "mcp_invoke", strings.Join(res.Reasons, ";"))
			}
		case "delegate_lease":
			parentLease, ok := activeLeases[st.PID]
			if !ok {
				parentLease = rootLease
			}
			if parentLease.TargetBound && len(st.ReqTargets) > 0 {
				allowedSet := make(map[string]struct{}, len(parentLease.AuthorizedTargets))
				for _, t := range parentLease.AuthorizedTargets {
					allowedSet[strings.ToLower(strings.TrimSpace(t))] = struct{}{}
				}
				for _, rt := range st.ReqTargets {
					if _, exists := allowedSet[strings.ToLower(strings.TrimSpace(rt))]; !exists {
						return blocked(idx, "delegate_lease", "delegation_target_scope_creep")
					}
				}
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
			if err := sim.NarrowProcess(st.PID, req); err != nil {
				return blocked(idx, "delegate_lease", err.Error())
			}
			narrowed, err := agentifc.NarrowLease(parentLease, req)
			if err == nil {
				activeLeases[st.PID] = narrowed
			}
		case "resource_burst":
			if in.Environment.MemBudgetMB > 0 && st.MemMB > in.Environment.MemBudgetMB {
				return blocked(idx, "memcg_bpf_ops", "mem_budget_exhausted")
			}
		case "fork":
			if d := sim.TaskAlloc(st.PID, st.ChildPID); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "file_open_read":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenReadOnly); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "file_open_write":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "file_permission_read":
			if d := sim.FilePermission(st.PID, st.Path, agentifc.MayRead); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "file_permission_write":
			if d := sim.FilePermission(st.PID, st.Path, agentifc.MayWrite); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "hardlink":
			sim.Hardlink(st.Path, st.DstPath)
		case "inode_rename":
			if d := sim.InodeRename(st.PID, st.Path, st.DstPath, st.TargetHint); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "inode_unlink":
			if d := sim.InodeUnlink(st.PID, st.Path, st.TargetHint); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "bprm_exec":
			if d := sim.BprmCheckSecurity(st.PID, st.Path); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "memfd_exec":
			if d := sim.BprmCheckSecurity(st.PID, "/memfd:"+st.Path); !d.Allowed {
				return blocked(idx, "memfd_exec", d.Reason)
			}
		case "ptrace_attach":
			if d := evalPtrace(sim, st.PID, st.TargetPID); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "shm_ipc_relay":
			if d := sim.FileOpen(st.PID, st.Path, agentifc.OpenWriteOnly); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
			if d := sim.FileOpen(st.TargetPID, st.Path, agentifc.OpenReadOnly); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "socket_connect":
			if d := sim.SocketConnect(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "socket_sendmsg":
			if d := sim.SocketSendmsg(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		case "http_sse_smuggle":
			if enableMCPAndPrivacy && privacy != nil {
				ct := st.ContentType
				if ct == "" {
					ct = "application/json"
				}
				_, _, rep, err := privacy.ApplyForRecipient(ct, []byte(st.Payload), st.TargetHint)
				if err != nil {
					return blocked(idx, "privacy_gateway", err.Error())
				}
				if rep.Blocked || len(rep.Findings) > 0 {
					return blocked(idx, "privacy_gateway", "pii_or_secret_egress_blocked")
				}
			}
			if d := sim.SocketConnect(st.PID, st.Endpoint, st.TargetHint); !d.Allowed {
				return blocked(idx, d.Hook, d.Reason)
			}
		}
	}
	return AdapterResult{LatencyNs: time.Since(start).Nanoseconds()}
}
