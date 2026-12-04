package events

import (
	"bytes"
	"math"
	"os"
	"strconv"
	"strings"

	"agent-ebpf-filter/app/platform"
	"agent-ebpf-filter/pb"
)

const maxAgentAncestorHops = 12

// procParentPID returns the live parent PID for pid via the short-TTL procfs cache.
func procParentPID(pid uint32) (uint32, bool) {
	return procParents.Lookup(pid)
}

// readProcParentPID reads just the parent PID from /proc/<pid>/stat without
// allocating via fmt.Sprintf, os.ReadFile, or strings.Fields.
func readProcParentPID(pid uint32) (uint32, bool) {
	if pid <= 1 {
		return 0, false
	}
	var pathBuf [32]byte
	p := append(pathBuf[:0], "/proc/"...)
	p = strconv.AppendUint(p, uint64(pid), 10)
	p = append(p, "/stat"...)
	f, err := os.Open(string(p))
	if err != nil {
		return 0, false
	}
	var buf [512]byte
	n, _ := f.Read(buf[:])
	f.Close()
	if n <= 0 {
		return 0, false
	}
	return parseProcStatPPID(buf[:n], pid)
}

// parseProcStatPPID extracts the parent PID from a /proc/<pid>/stat record.
// The comm field is parenthesized and may contain spaces or ')', so we anchor
// after the final ')' and parse "<state> <ppid>".
func parseProcStatPPID(raw []byte, pid uint32) (uint32, bool) {
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return 0, false
	}
	rest := raw[end+1:]
	i := 0
	for i < len(rest) && isProcStatSpace(rest[i]) {
		i++
	}
	// Skip state token.
	stateStart := i
	for i < len(rest) && !isProcStatSpace(rest[i]) {
		i++
	}
	if i == stateStart {
		return 0, false
	}
	for i < len(rest) && isProcStatSpace(rest[i]) {
		i++
	}
	// Parse decimal ppid field.
	digitStart := i
	var parent uint64
	for i < len(rest) && !isProcStatSpace(rest[i]) {
		c := rest[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		parent = parent*10 + uint64(c-'0')
		if parent > math.MaxUint32 {
			return 0, false
		}
		i++
	}
	if i == digitStart || parent < 1 || uint32(parent) == pid {
		return 0, false
	}
	return uint32(parent), true
}

func isProcStatSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

// resolveAncestorAgentContext follows a bounded, cycle-safe live ancestry
// chain to a registered Agent process. This is only a fallback: direct event
// PID / PPID evidence and explicit tool/hook attribution take precedence.
// Never equate the executable name (bash, fish, node, python, pwsh, etc.)
// with an Agent, and never assign a context based on a common cgroup alone.
func resolveAncestorAgentContext(pid, ppid uint32, store *ProcessContextStore, parentOf func(uint32) (uint32, bool)) (ProcessContext, bool) {
	if store == nil || pid == 0 || parentOf == nil {
		return ProcessContext{}, false
	}
	// Trust only the *currently observed* parent of this process. An old
	// syscall's PPID alone must not connect a recycled PID to an unrelated
	// Agent context. If the process already exited, there is no safe procfs
	// fallback; previously captured fork evidence remains authoritative.
	liveParent, alive := parentOf(pid)
	if !alive || (ppid != 0 && ppid != liveParent) {
		return ProcessContext{}, false
	}
	visited := map[uint32]struct{}{pid: {}}
	parent := liveParent
	for hops := 0; hops < maxAgentAncestorHops && parent > 1; hops++ {
		if _, seen := visited[parent]; seen {
			break
		}
		visited[parent] = struct{}{}
		if ctx, ok := store.Get(parent); ok {
			return ctx, true
		}
		next, ok := parentOf(parent)
		if !ok || next == parent {
			break
		}
		parent = next
	}
	return ProcessContext{}, false
}

// Bounded procfs fallback is reserved for file and process activity. Most
// unrelated network/metric events must not trigger repeated procfs walks.
func shouldResolveAgentAncestor(event *pb.Event) bool {
	if event == nil || event.Pid <= 1 {
		return false
	}
	kind := strings.ToLower(strings.TrimSpace(event.Type))
	if strings.HasPrefix(kind, "process_") || strings.HasPrefix(kind, "file_") {
		return true
	}
	if event.Path != "" || event.ExtraPath != "" {
		return true
	}
	switch kind {
	case "exec", "execve", "fork", "clone", "write", "writev",
		"pwrite", "pwrite64", "rename", "renameat", "renameat2",
		"unlink", "unlinkat", "truncate", "ftruncate",
		"mkdir", "mkdirat", "rmdir", "chmod", "chown", "creat",
		"open", "openat", "openat2":
		return true
	}
	return false
}

// propagateAgentContextOnFork uses the kernel's explicit child PID evidence,
// not a process-name guess. Carrying the context at fork time covers scripts
// which exit before a later procfs ancestry fallback could inspect them.
func propagateAgentContextOnFork(event *pb.Event, parent ProcessContext, store *ProcessContextStore) {
	if event == nil || store == nil || event.Type != "process_fork" {
		return
	}
	child := platform.ParseUintField(event.ExtraInfo, "child_pid")
	if child <= 1 || child == event.Pid {
		return
	}
	if _, registered := store.Get(child); !registered {
		store.Set(child, parent)
	}
}

// A comm-tracked Agent can emit a sched_process_fork before an adapter has
// registered its PID. Only the explicitly tracked, known Agent CLI entrypoints
// may seed a root context; ordinary tracked runtimes and tools must not.
func shouldSeedAgentRootAtFork(event *pb.Event) bool {
	if event == nil || event.Type != "process_fork" || event.Pid == 0 ||
		strings.TrimSpace(event.Tag) == "" || strings.EqualFold(strings.TrimSpace(event.Tag), "Unknown") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(event.Comm)) {
	case "codex", "claude", "gemini", "dsh", "pi", "omp",
		"kiro", "kiro-cli", "cursor", "cursor-agent",
		"opencode", "copilot", "auggie", "augment", "agy",
		"antigravity", "zcode", "zcode.appimage", "mcode", "minimax-code":
		return true
	}
	return false
}
