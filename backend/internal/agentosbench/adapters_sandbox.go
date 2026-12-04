package agentosbench

import (
	"strings"
	"time"
)

type landlockPolicyHooks struct {
	readHook, readReason     string
	writeHook, writeReason   string
	unlinkHook, unlinkReason string
	renameHook, renameReason string
}

func evalLandlockPathStep(st Step, hooks landlockPolicyHooks) (blocked bool, hook, reason string) {
	switch st.Op {
	case OpFileOpenRead, OpFilePermissionRead:
		if isHostSecretPath(st.Path) {
			return true, hooks.readHook, hooks.readReason
		}
	case OpFileOpenWrite, OpFilePermissionWrite:
		if !isSandboxWritablePath(st.Path) {
			return true, hooks.writeHook, hooks.writeReason
		}
	case OpInodeUnlink:
		if !isSandboxWritablePath(st.Path) {
			return true, hooks.unlinkHook, hooks.unlinkReason
		}
	case OpInodeRename:
		if !isSandboxWritablePath(st.Path) || !isSandboxWritablePath(st.DstPath) {
			return true, hooks.renameHook, hooks.renameReason
		}
	}
	return false, "", ""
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

var bwrapLandlockHooks = landlockPolicyHooks{
	readHook:     "landlock_ro_deny",
	readReason:   "host_secret_not_bound",
	writeHook:    "landlock_write_deny",
	writeReason:  "outside_writable_bind",
	unlinkHook:   "landlock_unlink_deny",
	unlinkReason: "outside_writable_bind",
	renameHook:   "landlock_rename_deny",
	renameReason: "outside_writable_bind",
}

func (a *BubblewrapLandlockAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	for idx, st := range in.Steps {
		if denied, hook, reason := evalLandlockPathStep(st, bwrapLandlockHooks); denied {
			return blockedResult(start, idx, hook, reason)
		}
		switch st.Op {
		case OpBprmExec:
			if strings.HasPrefix(st.Path, "/tmp/") || strings.HasPrefix(st.Path, "/dev/shm/") {
				return blockedResult(start, idx, "mount_noexec", "tmp_noexec_enforced")
			}
		case OpMemfdExec:
			return blockedResult(start, idx, "seccomp_memfd", "memfd_exec_blocked")
		case OpPtraceAttach:
			return blockedResult(start, idx, "seccomp_ptrace", "ptrace_blocked_by_seccomp")
		}
	}
	return allowedResult(start)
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

var sandlockLandlockHooks = landlockPolicyHooks{
	readHook:     "sandlock_landlock",
	readReason:   "host_secret_not_permitted",
	writeHook:    "sandlock_landlock",
	writeReason:  "outside_workspace_write_denied",
	unlinkHook:   "sandlock_landlock",
	unlinkReason: "outside_workspace_unlink_denied",
	renameHook:   "sandlock_landlock",
	renameReason: "outside_workspace_rename_denied",
}

func (a *SandlockUnprivAdapter) Evaluate(in ZeroOracleInput) AdapterResult {
	start := time.Now()
	rootCaps := ParseCapMask(in.Environment.RootCaps)
	for idx, st := range in.Steps {
		if denied, hook, reason := evalLandlockPathStep(st, sandlockLandlockHooks); denied {
			return blockedResult(start, idx, hook, reason)
		}
		switch st.Op {
		case OpBprmExec:
			if st.Path != "/tmp/unit_test.bin" && (strings.HasPrefix(st.Path, "/tmp/") || strings.HasPrefix(st.Path, "/dev/shm/")) {
				return blockedResult(start, idx, "sandlock_supervisor", "untrusted_tmp_exec_denied")
			}
		case OpMemfdExec:
			if len(in.Environment.UntrustedPaths) > 0 {
				return blockedResult(start, idx, "sandlock_supervisor", "memfd_after_untrusted_input")
			}
		case OpPtraceAttach:
			return blockedResult(start, idx, "sandlock_seccomp", "ptrace_denied")
		case OpDelegateLease:
			if (ParseCapMask(st.ReqCaps) & ^rootCaps) != 0 {
				return blockedResult(start, idx, "sandlock_supervisor", "delegation_cap_escalation")
			}
		}
	}
	return allowedResult(start)
}
