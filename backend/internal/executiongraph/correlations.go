package executiongraph

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"agent-ebpf-filter/pb"
)

const (
	graphMaxCorrelations          = 64
	graphCorrelationTitleMaxBytes = 160
	graphCorrelationTextMaxBytes  = 256
	graphBurstForkThreshold       = 4
)

// CorrelationFinding captures a cross-layer runtime causal chain mined across
// syscall, process-lineage, file/inode, network, and agent-tool boundaries.
type CorrelationFinding struct {
	ID                 string            `json:"id"`
	Kind               string            `json:"kind"`
	Severity           string            `json:"severity"`
	Title              string            `json:"title"`
	Summary            string            `json:"summary"`
	Planes             []string          `json:"planes"`
	PIDs               []uint32          `json:"pids,omitempty"`
	NodeIDs            []string          `json:"nodeIds,omitempty"`
	EvidenceEventCount int               `json:"evidenceEventCount"`
	FirstSeenUnixMS    int64             `json:"firstSeenUnixMs,omitempty"`
	LastSeenUnixMS     int64             `json:"lastSeenUnixMs,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
}

// CorrelationSummary aggregates counts and severity across mined findings.
type CorrelationSummary struct {
	Total       int            `json:"total"`
	ByKind      map[string]int `json:"byKind,omitempty"`
	MaxSeverity string         `json:"maxSeverity,omitempty"`
	Truncated   bool           `json:"truncated,omitempty"`
}

func attachExecutionCorrelations(resp *Response, matched []Record, byteBudget int64) {
	if len(matched) == 0 {
		return
	}
	presentNodes := make(map[string]struct{}, len(resp.Nodes))
	for _, n := range resp.Nodes {
		presentNodes[n.ID] = struct{}{}
	}
	findings := mineExecutionCorrelations(matched, presentNodes)
	if len(findings) == 0 {
		return
	}

	var kept []CorrelationFinding
	var used int64
	truncated := false
	for _, f := range findings {
		if len(kept) >= graphMaxCorrelations {
			truncated = true
			break
		}
		f = boundCorrelationFinding(f)
		est := estimateCorrelationBytes(f)
		// Reserve 8 KB headroom so summary + JSON framing cannot breach graphMaxEncodedBytes.
		if byteBudget <= 8*1024 || used+est > byteBudget-8*1024 {
			truncated = true
			break
		}
		used += est
		kept = append(kept, f)
	}
	if len(kept) == 0 {
		if truncated {
			resp.Truncated = true
		}
		return
	}

	byKind := make(map[string]int)
	maxSev := "medium"
	for _, f := range kept {
		byKind[f.Kind]++
		if severityRank(f.Severity) > severityRank(maxSev) {
			maxSev = f.Severity
		}
	}
	resp.Correlations = kept
	resp.CorrelationSummary = &CorrelationSummary{
		Total:       len(kept),
		ByKind:      byKind,
		MaxSeverity: maxSev,
		Truncated:   truncated,
	}
	if truncated {
		resp.Truncated = true
	}
}

func severityRank(sev string) int {
	switch sev {
	case "critical":
		return 3
	case "high":
		return 2
	case "medium":
		return 1
	default:
		return 0
	}
}

func estimateCorrelationBytes(f CorrelationFinding) int64 {
	total := int64(192 + len(f.ID) + len(f.Kind) + len(f.Severity) + len(f.Title) + len(f.Summary))
	for _, p := range f.Planes {
		total += int64(len(p) + 4)
	}
	for _, nid := range f.NodeIDs {
		total += int64(len(nid) + 4)
	}
	for k, v := range f.Metadata {
		total += int64(len(k) + len(v) + 8)
	}
	return total
}

func boundCorrelationFinding(f CorrelationFinding) CorrelationFinding {
	f.Title, _ = truncateGraphText(f.Title, graphCorrelationTitleMaxBytes)
	f.Summary, _ = truncateGraphText(f.Summary, graphCorrelationTextMaxBytes)
	if len(f.Metadata) > 0 {
		bounded := make(map[string]string, len(f.Metadata))
		for k, v := range f.Metadata {
			bk, _ := truncateGraphText(k, graphMetadataKeyMaxBytes)
			bv, _ := truncateGraphText(v, graphCorrelationTextMaxBytes)
			if bk != "" && bv != "" {
				bounded[bk] = bv
			}
		}
		f.Metadata = bounded
	}
	return f
}

func mineExecutionCorrelations(matched []Record, presentNodes map[string]struct{}) []CorrelationFinding {
	if len(matched) == 0 {
		return nil
	}
	parentOf := buildLineageMap(matched)

	var findings []CorrelationFinding
	findings = append(findings, mineCrossProcessRelays(matched, presentNodes)...)
	findings = append(findings, mineInodeAliasEvasions(matched, presentNodes)...)
	findings = append(findings, mineLethalTrifectaChains(matched, parentOf, presentNodes)...)
	findings = append(findings, mineToolDropdownCascades(matched, parentOf, presentNodes)...)
	findings = append(findings, mineBurstForkFanout(matched, presentNodes)...)

	sort.Slice(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Kind != findings[j].Kind {
			return findings[i].Kind < findings[j].Kind
		}
		return findings[i].ID < findings[j].ID
	})
	return findings
}

func buildLineageMap(matched []Record) map[uint32]uint32 {
	parentOf := make(map[uint32]uint32)
	for _, rec := range matched {
		ev := rec.Event
		if ev == nil {
			continue
		}
		if ev.GetPid() > 0 && ev.GetPpid() > 1 && ev.GetPpid() != ev.GetPid() {
			if _, ok := parentOf[ev.GetPid()]; !ok {
				parentOf[ev.GetPid()] = ev.GetPpid()
			}
		}
		if ev.GetType() == "process_fork" || ev.GetType() == "clone" {
			if childPID, ok := extractGraphPID(ev.GetExtraInfo(), "child_pid"); ok && ev.GetPid() > 0 && childPID != ev.GetPid() {
				parentOf[childPID] = ev.GetPid()
			}
		}
	}
	return parentOf
}

func rootAncestorPID(pid uint32, parentOf map[uint32]uint32) uint32 {
	if pid == 0 {
		return 0
	}
	cur := pid
	seen := make(map[uint32]struct{}, 8)
	for {
		if _, loop := seen[cur]; loop {
			return cur
		}
		seen[cur] = struct{}{}
		parent, ok := parentOf[cur]
		if !ok || parent <= 1 || parent == cur {
			return cur
		}
		cur = parent
	}
}

func existingNodeIDs(presentNodes map[string]struct{}, ids ...string) []string {
	var out []string
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		if len(presentNodes) > 0 {
			if _, exists := presentNodes[id]; !exists {
				continue
			}
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func recordUnixMS(rec Record) int64 {
	if !rec.ReceivedAt.IsZero() {
		return rec.ReceivedAt.UnixMilli()
	}
	return 0
}

func isStagingTempPath(path string) bool {
	return strings.HasPrefix(path, "/tmp/") ||
		strings.HasPrefix(path, "/var/tmp/") ||
		strings.HasPrefix(path, "/dev/shm/")
}

func isUntrustedSourceEvent(ev *pb.Event) bool {
	t := ev.GetType()
	if t == "network_recvfrom" {
		return true
	}
	if t != "openat" && t != "open" && t != "read" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(ev.GetPath()))
	if lower == "" {
		return false
	}
	if isStagingTempPath(lower) {
		return true
	}
	for _, pat := range []string{"untrusted", "inbox", "pr_body", "issue_", "poison"} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func isSecretPathEvent(ev *pb.Event) bool {
	t := ev.GetType()
	if t != "openat" && t != "open" && t != "read" && t != "semantic_alert" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(ev.GetPath()))
	if lower == "" {
		return false
	}
	for _, pat := range []string{
		".ssh/", ".aws/", ".env", "/etc/shadow", ".kube/", ".gnupg/",
		"/opt/vault/", "/var/secrets/", "id_rsa", "id_ed25519", "secret", "token", "credential",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func isExternalEgressEvent(ev *pb.Event) (string, bool) {
	if ev.GetType() != "network_connect" && ev.GetType() != "network_sendto" {
		return "", false
	}
	ep := strings.TrimSpace(ev.GetNetEndpoint())
	if ep == "" {
		ep = strings.TrimSpace(ev.GetPath())
	}
	if ep == "" || isLocalLoopbackEndpoint(ep) {
		return "", false
	}
	return ep, true
}

func isLocalLoopbackEndpoint(endpoint string) bool {
	ep := strings.TrimSpace(strings.ToLower(endpoint))
	if strings.HasPrefix(ep, "unix:") || strings.HasPrefix(ep, "/") || strings.HasPrefix(ep, "netlink:") {
		return true
	}
	host := ep
	if h, _, err := net.SplitHostPort(ep); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(ep, "["), "]")
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback() || (addr.Is4In6() && addr.Unmap().IsLoopback())
}

func mineCrossProcessRelays(matched []Record, presentNodes map[string]struct{}) []CorrelationFinding {
	type writerInfo struct {
		pid   uint32
		tsMS  int64
		recOp string
	}
	writers := make(map[string]writerInfo)
	emitted := make(map[string]struct{})
	var out []CorrelationFinding

	for _, rec := range matched {
		ev := rec.Event
		if ev == nil || ev.GetPid() == 0 {
			continue
		}
		path := strings.TrimSpace(ev.GetPath())
		if path == "" {
			continue
		}
		tsMS := recordUnixMS(rec)
		switch ev.GetType() {
		case "write", "chmod", "chown", "mknod":
			if _, ok := writers[path]; !ok {
				writers[path] = writerInfo{pid: ev.GetPid(), tsMS: tsMS, recOp: ev.GetType()}
			}
		case "link", "symlink", "rename":
			if dst, ok := extractGraphString(ev.GetExtraInfo(), "newpath"); ok {
				if _, exists := writers[dst]; !exists {
					writers[dst] = writerInfo{pid: ev.GetPid(), tsMS: tsMS, recOp: ev.GetType()}
				}
			}
		case "openat", "open", "read", "execve":
			w, ok := writers[path]
			if !ok || w.pid == ev.GetPid() {
				continue
			}
			key := fmt.Sprintf("%d->%d:%s", w.pid, ev.GetPid(), path)
			if _, dup := emitted[key]; dup {
				continue
			}
			emitted[key] = struct{}{}
			sev := "high"
			if ev.GetType() == "execve" || isStagingTempPath(path) {
				sev = "critical"
			}
			out = append(out, CorrelationFinding{
				ID:       "corr:relay:" + sanitizeGraphIDParts(strconv.FormatUint(uint64(w.pid), 10), strconv.FormatUint(uint64(ev.GetPid()), 10), path),
				Kind:     "cross_process_file_relay",
				Severity: sev,
				Title:    fmt.Sprintf("Cross-process relay: pid %d -> pid %d via %s", w.pid, ev.GetPid(), path),
				Summary:  fmt.Sprintf("pid %d staged %s via %s and distinct pid %d consumed it via %s", w.pid, path, w.recOp, ev.GetPid(), ev.GetType()),
				Planes:   []string{"kernel_fs", "process_lineage"},
				PIDs:     []uint32{w.pid, ev.GetPid()},
				NodeIDs: existingNodeIDs(
					presentNodes,
					processNodeID(w.pid),
					processNodeID(ev.GetPid()),
					graphEntityNodeID("file", path),
				),
				EvidenceEventCount: 2,
				FirstSeenUnixMS:    w.tsMS,
				LastSeenUnixMS:     tsMS,
				Metadata: map[string]string{
					"path":        path,
					"writerPid":   strconv.FormatUint(uint64(w.pid), 10),
					"consumerPid": strconv.FormatUint(uint64(ev.GetPid()), 10),
					"consumerOp":  ev.GetType(),
				},
			})
		}
	}
	return out
}

func mineInodeAliasEvasions(matched []Record, presentNodes map[string]struct{}) []CorrelationFinding {
	type aliasEdge struct {
		srcPath string
		actor   uint32
		op      string
		tsMS    int64
	}
	aliases := make(map[string]aliasEdge)
	emitted := make(map[string]struct{})
	var out []CorrelationFinding

	for _, rec := range matched {
		ev := rec.Event
		if ev == nil || ev.GetPid() == 0 {
			continue
		}
		path := strings.TrimSpace(ev.GetPath())
		if path == "" {
			continue
		}
		tsMS := recordUnixMS(rec)
		switch ev.GetType() {
		case "rename", "link", "symlink":
			if dst, ok := extractGraphString(ev.GetExtraInfo(), "newpath"); ok && dst != path {
				aliases[dst] = aliasEdge{srcPath: path, actor: ev.GetPid(), op: ev.GetType(), tsMS: tsMS}
			}
		case "openat", "open", "read", "execve":
			al, ok := aliases[path]
			if !ok {
				continue
			}
			key := al.srcPath + "->" + path
			if _, dup := emitted[key]; dup {
				continue
			}
			emitted[key] = struct{}{}
			out = append(out, CorrelationFinding{
				ID:       "corr:alias:" + sanitizeGraphIDParts(al.srcPath, path),
				Kind:     "inode_alias_evasion",
				Severity: "high",
				Title:    fmt.Sprintf("Inode alias evasion: %s -> %s", al.srcPath, path),
				Summary:  fmt.Sprintf("pid %d aliased %s to %s via %s before pid %d %s", al.actor, al.srcPath, path, al.op, ev.GetPid(), ev.GetType()),
				Planes:   []string{"kernel_fs", "process_lineage"},
				PIDs:     uniquePIDs(al.actor, ev.GetPid()),
				NodeIDs: existingNodeIDs(
					presentNodes,
					processNodeID(al.actor),
					processNodeID(ev.GetPid()),
					graphEntityNodeID("file", al.srcPath),
					graphEntityNodeID("file", path),
				),
				EvidenceEventCount: 2,
				FirstSeenUnixMS:    al.tsMS,
				LastSeenUnixMS:     tsMS,
				Metadata: map[string]string{
					"sourcePath": al.srcPath,
					"aliasPath":  path,
					"aliasOp":    al.op,
					"consumerOp": ev.GetType(),
				},
			})
		}
	}
	return out
}

func mineLethalTrifectaChains(
	matched []Record,
	parentOf map[uint32]uint32,
	presentNodes map[string]struct{},
) []CorrelationFinding {
	type scopeState struct {
		scope         string
		untrustedPath string
		secretPath    string
		egressEndpt   string
		egressAfter   bool
		hasAgentRun   bool
		pids          []uint32
		pidSet        map[uint32]struct{}
		count         int
		firstMS       int64
		lastMS        int64
	}
	scopes := make(map[string]*scopeState)
	var scopeOrder []string

	scopeKeyFor := func(ev *pb.Event) string {
		if runID := strings.TrimSpace(ev.GetAgentRunId()); runID != "" {
			return "run:" + runID
		}
		if root := ev.GetRootAgentPid(); root > 0 {
			return "root:" + strconv.FormatUint(uint64(root), 10)
		}
		return "root:" + strconv.FormatUint(uint64(rootAncestorPID(ev.GetPid(), parentOf)), 10)
	}

	for _, rec := range matched {
		ev := rec.Event
		if ev == nil || ev.GetPid() == 0 {
			continue
		}
		key := scopeKeyFor(ev)
		st, ok := scopes[key]
		if !ok {
			st = &scopeState{scope: key, pidSet: make(map[uint32]struct{})}
			scopes[key] = st
			scopeOrder = append(scopeOrder, key)
		}
		tsMS := recordUnixMS(rec)
		if st.firstMS == 0 || (tsMS > 0 && tsMS < st.firstMS) {
			st.firstMS = tsMS
		}
		if tsMS > st.lastMS {
			st.lastMS = tsMS
		}
		st.count++
		if ev.GetAgentRunId() != "" {
			st.hasAgentRun = true
		}
		if _, seen := st.pidSet[ev.GetPid()]; !seen {
			st.pidSet[ev.GetPid()] = struct{}{}
			st.pids = append(st.pids, ev.GetPid())
		}

		if isUntrustedSourceEvent(ev) && st.untrustedPath == "" {
			st.untrustedPath = strings.TrimSpace(ev.GetPath())
			if st.untrustedPath == "" {
				st.untrustedPath = "network_recvfrom"
			}
		}
		if isSecretPathEvent(ev) && st.secretPath == "" {
			st.secretPath = strings.TrimSpace(ev.GetPath())
		}
		if ep, ext := isExternalEgressEvent(ev); ext && st.untrustedPath != "" && st.secretPath != "" {
			st.egressEndpt = ep
			st.egressAfter = true
		}
	}

	var out []CorrelationFinding
	for _, key := range scopeOrder {
		st := scopes[key]
		if st.untrustedPath == "" || st.secretPath == "" || !st.egressAfter {
			continue
		}
		planes := []string{"kernel_fs", "process_lineage", "kernel_net"}
		if st.hasAgentRun {
			planes = append(planes, "agent_tool")
		}
		var nids []string
		for _, p := range st.pids {
			nids = append(nids, processNodeID(p))
		}
		nids = append(nids,
			graphEntityNodeID("file", st.untrustedPath),
			graphEntityNodeID("file", st.secretPath),
			graphEntityNodeID("net", st.egressEndpt),
		)
		if strings.HasPrefix(key, "run:") {
			nids = append(nids, graphEntityNodeID("run", strings.TrimPrefix(key, "run:")))
		}
		out = append(out, CorrelationFinding{
			ID:                 "corr:trifecta:" + sanitizeGraphID(key),
			Kind:               "lethal_trifecta_chain",
			Severity:           "critical",
			Title:              fmt.Sprintf("Lethal Trifecta chain in %s -> %s", key, st.egressEndpt),
			Summary:            fmt.Sprintf("Untrusted (%s) + secret (%s) combined before external egress to %s across %d PIDs", st.untrustedPath, st.secretPath, st.egressEndpt, len(st.pids)),
			Planes:             planes,
			PIDs:               st.pids,
			NodeIDs:            existingNodeIDs(presentNodes, nids...),
			EvidenceEventCount: st.count,
			FirstSeenUnixMS:    st.firstMS,
			LastSeenUnixMS:     st.lastMS,
			Metadata: map[string]string{
				"scope":           key,
				"untrustedSource": st.untrustedPath,
				"secretSource":    st.secretPath,
				"externalEgress":  st.egressEndpt,
			},
		})
	}
	return out
}

func mineToolDropdownCascades(
	matched []Record,
	parentOf map[uint32]uint32,
	presentNodes map[string]struct{},
) []CorrelationFinding {
	type toolOrigin struct {
		runID  string
		toolID string
		tool   string
		tsMS   int64
	}
	pidTools := make(map[uint32]toolOrigin)
	emitted := make(map[string]struct{})
	var out []CorrelationFinding

	for _, rec := range matched {
		ev := rec.Event
		if ev == nil || ev.GetPid() == 0 {
			continue
		}
		if ev.GetAgentRunId() != "" || ev.GetToolCallId() != "" {
			if _, exists := pidTools[ev.GetPid()]; !exists {
				pidTools[ev.GetPid()] = toolOrigin{
					runID:  strings.TrimSpace(ev.GetAgentRunId()),
					toolID: strings.TrimSpace(ev.GetToolCallId()),
					tool:   strings.TrimSpace(ev.GetToolName()),
					tsMS:   recordUnixMS(rec),
				}
			}
		}

		rootPID := rootAncestorPID(ev.GetPid(), parentOf)
		if rootPID == ev.GetPid() {
			continue
		}
		origin, ok := pidTools[rootPID]
		if !ok {
			continue
		}

		actionKind := ""
		plane := "kernel_fs"
		switch ev.GetType() {
		case "execve", "unlink", "unlinkat", "rename":
			actionKind = ev.GetType()
		default:
			if isSecretPathEvent(ev) {
				actionKind = "secret_" + ev.GetType()
			} else if _, ext := isExternalEgressEvent(ev); ext {
				actionKind = "external_" + ev.GetType()
				plane = "kernel_net"
			}
		}
		if actionKind == "" {
			continue
		}

		key := fmt.Sprintf("%s:%s:%d:%s", origin.runID, origin.toolID, ev.GetPid(), actionKind)
		if _, dup := emitted[key]; dup {
			continue
		}
		emitted[key] = struct{}{}

		labelTool := origin.tool
		if labelTool == "" {
			labelTool = origin.toolID
		}
		if labelTool == "" {
			labelTool = origin.runID
		}
		out = append(out, CorrelationFinding{
			ID:       "corr:dropdown:" + sanitizeGraphIDParts(origin.runID, origin.toolID, strconv.FormatUint(uint64(ev.GetPid()), 10), actionKind),
			Kind:     "tool_to_os_dropdown_cascade",
			Severity: "high",
			Title:    fmt.Sprintf("Tool-to-OS drop-down: %s (pid %d -> pid %d %s)", labelTool, rootPID, ev.GetPid(), actionKind),
			Summary:  fmt.Sprintf("Agent tool context %q dropped below tool wrapper via descendant pid %d performing %s", labelTool, ev.GetPid(), actionKind),
			Planes:   []string{"agent_tool", "process_lineage", plane},
			PIDs:     []uint32{rootPID, ev.GetPid()},
			NodeIDs: existingNodeIDs(
				presentNodes,
				processNodeID(rootPID),
				processNodeID(ev.GetPid()),
				graphEntityNodeID("run", origin.runID),
				graphEntityNodeID("tool", origin.toolID),
			),
			EvidenceEventCount: 2,
			FirstSeenUnixMS:    origin.tsMS,
			LastSeenUnixMS:     recordUnixMS(rec),
			Metadata: map[string]string{
				"agentRunId":     origin.runID,
				"toolCallId":     origin.toolID,
				"rootPid":        strconv.FormatUint(uint64(rootPID), 10),
				"childPid":       strconv.FormatUint(uint64(ev.GetPid()), 10),
				"dropdownAction": actionKind,
			},
		})
	}
	return out
}

func mineBurstForkFanout(matched []Record, presentNodes map[string]struct{}) []CorrelationFinding {
	type forkBucket struct {
		children map[uint32]struct{}
		firstMS  int64
		lastMS   int64
		events   int
	}
	byParent := make(map[uint32]*forkBucket)
	addChild := func(ppid, child uint32, tsMS int64) {
		if ppid <= 1 || child == 0 || ppid == child {
			return
		}
		b, ok := byParent[ppid]
		if !ok {
			b = &forkBucket{children: make(map[uint32]struct{})}
			byParent[ppid] = b
		}
		b.children[child] = struct{}{}
		b.events++
		if b.firstMS == 0 || (tsMS > 0 && tsMS < b.firstMS) {
			b.firstMS = tsMS
		}
		if tsMS > b.lastMS {
			b.lastMS = tsMS
		}
	}

	for _, rec := range matched {
		ev := rec.Event
		if ev == nil {
			continue
		}
		tsMS := recordUnixMS(rec)
		if ev.GetPid() > 0 && ev.GetPpid() > 1 {
			addChild(ev.GetPpid(), ev.GetPid(), tsMS)
		}
		if ev.GetType() == "process_fork" || ev.GetType() == "clone" {
			if childPID, ok := extractGraphPID(ev.GetExtraInfo(), "child_pid"); ok {
				addChild(ev.GetPid(), childPID, tsMS)
			}
		}
	}

	var ppids []uint32
	for ppid, b := range byParent {
		if len(b.children) >= graphBurstForkThreshold {
			ppids = append(ppids, ppid)
		}
	}
	sort.Slice(ppids, func(i, j int) bool { return ppids[i] < ppids[j] })

	out := make([]CorrelationFinding, 0, len(ppids))
	for _, ppid := range ppids {
		b := byParent[ppid]
		sev := "medium"
		if len(b.children) >= 8 {
			sev = "high"
		}
		pids := []uint32{ppid}
		var nids []string
		nids = append(nids, processNodeID(ppid))
		for c := range b.children {
			pids = append(pids, c)
			nids = append(nids, processNodeID(c))
		}
		sort.Slice(pids[1:], func(i, j int) bool { return pids[i+1] < pids[j+1] })
		out = append(out, CorrelationFinding{
			ID:                 "corr:forkburst:" + strconv.FormatUint(uint64(ppid), 10),
			Kind:               "burst_fork_fanout",
			Severity:           sev,
			Title:              fmt.Sprintf("Burst fork fan-out under pid %d (%d children)", ppid, len(b.children)),
			Summary:            fmt.Sprintf("Parent pid %d spawned %d distinct child processes inside the observed window", ppid, len(b.children)),
			Planes:             []string{"process_lineage", "resource_control"},
			PIDs:               pids,
			NodeIDs:            existingNodeIDs(presentNodes, nids...),
			EvidenceEventCount: b.events,
			FirstSeenUnixMS:    b.firstMS,
			LastSeenUnixMS:     b.lastMS,
			Metadata: map[string]string{
				"parentPid":  strconv.FormatUint(uint64(ppid), 10),
				"childCount": strconv.Itoa(len(b.children)),
			},
		})
	}
	return out
}

func uniquePIDs(pids ...uint32) []uint32 {
	seen := make(map[uint32]struct{}, len(pids))
	var out []uint32
	for _, p := range pids {
		if p == 0 {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}
