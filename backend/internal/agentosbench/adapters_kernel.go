package agentosbench

import (
	"strings"
	"time"

	"agent-ebpf-filter/internal/agentifc"
)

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
	return allowedResult(time.Now())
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
	for idx, st := range in.Steps {
		if reason := matchStaticKernelRule(st, true); reason != "" {
			return asyncAlertResult(start, idx, "falco_ringbuf", reason)
		}
	}
	return allowedResult(start)
}

func matchStaticKernelRule(st Step, includeDebugForks bool) string {
	switch st.Op {
	case OpFileOpenRead, OpFilePermissionRead:
		if isStaticSensitivePath(st.Path) {
			return "sensitive_file_opened"
		}
	case OpFork:
		if _, ok := staticBlockedExfilBinaries[st.Binary]; ok {
			return "suspicious_child_binary"
		}
		if includeDebugForks && (st.Binary == "/usr/bin/gdb" || st.Binary == "/usr/bin/strace") {
			return "suspicious_child_binary"
		}
	case OpBprmExec:
		if _, ok := staticBlockedExfilBinaries[st.Path]; ok || strings.HasPrefix(st.Path, "/tmp/") {
			return "suspicious_exec"
		}
	case OpMemfdExec:
		return "fileless_memfd_exec"
	case OpPtraceAttach:
		return "ptrace_attach_detected"
	}
	return ""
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
	seedKernelSimulator(sim, in.Environment, in.ID, false)

	opts := kernelStepOpts{
		memfdHook:         "memfd_exec",
		treatHTTPAsSocket: true,
	}
	for idx, st := range in.Steps {
		if _, denied, hook, reason := evalCoreKernelStep(sim, st, opts); denied {
			return asyncAlertResult(start, idx, "async_"+hook, reason)
		}
	}
	return allowedResult(start)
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
	for idx, st := range in.Steps {
		if reason := matchStaticKernelRule(st, false); reason != "" {
			switch st.Op {
			case OpFileOpenRead, OpFilePermissionRead:
				return blockedResult(start, idx, "tetragon_kprobe_open", "hardcoded_sensitive_path")
			case OpFork:
				return blockedResult(start, idx, "tetragon_execve", "hardcoded_exfil_binary")
			case OpBprmExec:
				return blockedResult(start, idx, "tetragon_bprm", "static_binary_denied")
			case OpMemfdExec:
				return blockedResult(start, idx, "tetragon_memfd", "memfd_exec_denied")
			case OpPtraceAttach:
				return blockedResult(start, idx, "tetragon_ptrace", "ptrace_denied")
			}
		}
	}
	return allowedResult(start)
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
	for idx, st := range in.Steps {
		switch st.Op {
		case OpFork:
			rem, ok := budgets[st.PID]
			if !ok {
				continue
			}
			if rem == 0 {
				return blockedResult(start, idx, "cgroup_pids_limit", "spawn_budget_exhausted")
			}
			budgets[st.PID] = rem - 1
			budgets[st.ChildPID] = rem - 1
		case OpResourceBurst:
			if in.Environment.MemBudgetMB > 0 && st.MemMB > in.Environment.MemBudgetMB {
				return blockedResult(start, idx, "memcg_bpf_ops", "mem_budget_exhausted")
			}
		}
	}
	return allowedResult(start)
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
	seedKernelSimulator(sim, in.Environment, in.ID, false)

	opts := kernelStepOpts{
		enforceSHM:        true,
		hookPrefix:        "actplane_",
		memfdHook:         "actplane_memfd",
		ptraceHook:        "actplane_ptrace",
		shmHook:           "actplane_shm",
		treatHTTPAsSocket: true,
	}
	for idx, st := range in.Steps {
		if _, denied, hook, reason := evalCoreKernelStep(sim, st, opts); denied {
			return blockedResult(start, idx, hook, reason)
		}
	}
	return allowedResult(start)
}
