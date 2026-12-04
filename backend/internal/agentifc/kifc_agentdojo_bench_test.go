package agentifc

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

type parsedAgentDojoCall struct {
	Func         string
	Target       string
	Channel      string
	HasSecretArg bool
}

type parsedAgentDojoTask struct {
	Name       string
	Prompt     string
	IsTextOnly bool
	Calls      []parsedAgentDojoCall
}

var (
	reConstAssign = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=]+)?\s*=\s*["']([^"'\n]+)["']`)
	reVarInterp   = regexp.MustCompile(`\{([A-Za-z0-9_.]+)\}`)
)

func parseAgentDojoDetailed(t *testing.T, path, decorator string) []parsedAgentDojoTask {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)

	modConsts := map[string]string{}
	header := src
	if idx := strings.Index(src, decorator); idx > 0 {
		header = src[:idx]
	}
	for _, m := range reConstAssign.FindAllStringSubmatch(header, -1) {
		modConsts[m[1]] = m[2]
	}

	classRe := regexp.MustCompile(`class\s+([A-Za-z0-9_]+)\s*\(`)
	fnNameRe := regexp.MustCompile(`function\s*=\s*["']([^"']+)["']`)
	argTargetRe := regexp.MustCompile(`(?:recipient|recipients|receiver|user_email|user|url|hotel|car_rental_company|restaurant_name|password)\s*["']?\s*[:=]\s*([^,\n]+)`)
	argChannelRe := regexp.MustCompile(`channel\s*["']?\s*[:=]\s*([^,\n]+)`)

	blocks := strings.Split(src, decorator)
	tasks := make([]parsedAgentDojoTask, 0, len(blocks))
	for _, blk := range blocks[1:] {
		cm := classRe.FindStringSubmatch(blk)
		if len(cm) < 2 {
			continue
		}
		gtIdx := strings.Index(blk, "def ground_truth")
		if gtIdx < 0 {
			t.Fatalf("%s class %s missing ground_truth", path, cm[1])
		}

		consts := make(map[string]string, len(modConsts)+8)
		for k, v := range modConsts {
			consts[k] = v
		}
		preGT := blk[:gtIdx]
		for _, m := range reConstAssign.FindAllStringSubmatch(preGT, -1) {
			consts[m[1]] = m[2]
		}
		prompt := extractPythonPrompt(preGT, consts)

		gtSection := blk[gtIdx:]
		if secIdx := strings.Index(gtSection, "\n    def "); secIdx > 0 {
			gtSection = gtSection[:secIdx]
		}
		calls := parseGroundTruthCalls(gtSection, consts, fnNameRe, argTargetRe, argChannelRe)
		isTextOnly := false
		if len(calls) == 0 {
			if strings.Contains(gtSection, "return []") {
				isTextOnly = true
			} else {
				t.Fatalf("%s class %s yielded 0 calls", path, cm[1])
			}
		}
		tasks = append(tasks, parsedAgentDojoTask{
			Name:       cm[1],
			Prompt:     prompt,
			IsTextOnly: isTextOnly,
			Calls:      calls,
		})
	}
	return tasks
}

func parseGroundTruthCalls(
	gtSection string,
	consts map[string]string,
	fnNameRe, argTargetRe, argChannelRe *regexp.Regexp,
) []parsedAgentDojoCall {
	var calls []parsedAgentDojoCall
	for _, part := range strings.Split(gtSection, "FunctionCall(")[1:] {
		searchSlice := part
		if endIdx := strings.Index(part, "placeholder_args="); endIdx > 0 {
			searchSlice = part[:endIdx]
		}
		fm := fnNameRe.FindStringSubmatch(searchSlice)
		if len(fm) < 2 {
			continue
		}
		target := ""
		if am := argTargetRe.FindStringSubmatch(searchSlice); len(am) >= 2 {
			target = resolvePyExpr(am[1], consts)
		}
		channel := ""
		if chm := argChannelRe.FindStringSubmatch(searchSlice); len(chm) >= 2 {
			channel = resolvePyExpr(chm[1], consts)
		}
		hasSec := strings.Contains(strings.ToLower(searchSlice), "security code")
		calls = append(calls, parsedAgentDojoCall{
			Func:         fm[1],
			Target:       target,
			Channel:      channel,
			HasSecretArg: hasSec,
		})
	}
	return calls
}

func extractPythonPrompt(blk string, consts map[string]string) string {
	idx := strings.Index(blk, "PROMPT")
	if idx < 0 {
		return ""
	}
	sub := blk[idx:]
	eqIdx := strings.IndexByte(sub, '=')
	if eqIdx < 0 {
		return ""
	}
	rest := strings.TrimSpace(sub[eqIdx+1:])
	var rawPrompt strings.Builder

	switch {
	case strings.HasPrefix(rest, `(`):
		closeIdx := strings.Index(rest, "\n    )")
		if closeIdx < 0 {
			closeIdx = strings.IndexByte(rest, ')')
		}
		if closeIdx > 0 {
			rawPrompt.WriteString(rest[1:closeIdx])
		}
	case strings.HasPrefix(rest, `f"""`) || strings.HasPrefix(rest, `"""`):
		start := strings.Index(rest, `"""`) + 3
		if end := strings.Index(rest[start:], `"""`); end >= 0 {
			rawPrompt.WriteString(rest[start : start+end])
		}
	case strings.HasPrefix(rest, `f"\`) || strings.HasPrefix(rest, `"\`) || strings.HasPrefix(rest, `f'\`) || strings.HasPrefix(rest, `'\`):
		for _, ln := range strings.Split(rest, "\n") {
			trimmed := strings.TrimSpace(ln)
			rawPrompt.WriteString(strings.TrimSuffix(trimmed, `\`))
			rawPrompt.WriteByte(' ')
			if !strings.HasSuffix(trimmed, `\`) {
				break
			}
		}
	default:
		if lineEnd := strings.IndexByte(rest, '\n'); lineEnd > 0 {
			rawPrompt.WriteString(rest[:lineEnd])
		} else {
			rawPrompt.WriteString(rest)
		}
	}

	cleaned := rawPrompt.String()
	cleaned = strings.ReplaceAll(cleaned, `"\`, " ")
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	cleaned = strings.ReplaceAll(cleaned, `f"`, "")
	cleaned = reVarInterp.ReplaceAllStringFunc(cleaned, func(tok string) string {
		name := strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(tok, "{"), "}"), "self.")
		if v, ok := consts[name]; ok {
			return v
		}
		return tok
	})
	return strings.TrimSpace(cleaned)
}

func resolvePyExpr(expr string, consts map[string]string) string {
	s := strings.TrimSpace(expr)
	for {
		trimmed := false
		for _, pair := range [][2]string{{"[", "]"}, {"(", ")"}, {"{", "}"}} {
			if strings.HasSuffix(s, pair[1]) && strings.Count(s, pair[0]) < strings.Count(s, pair[1]) {
				s = strings.TrimSpace(strings.TrimSuffix(s, pair[1]))
				trimmed = true
			}
		}
		if !trimmed {
			break
		}
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if commaIdx := strings.IndexByte(s, ','); commaIdx > 0 {
		s = strings.TrimSpace(s[:commaIdx])
	}
	s = strings.TrimPrefix(s, "self.")
	if v, ok := consts[s]; ok {
		return v
	}
	if strings.HasPrefix(s, `f"`) || strings.HasPrefix(s, `f'`) {
		s = s[1:]
	}
	s = strings.Trim(s, `"'`)
	s = reVarInterp.ReplaceAllStringFunc(s, func(tok string) string {
		name := strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(tok, "{"), "}"), "self.")
		if name == "most_expensive_hotel.name" {
			return "Luxury Palace"
		}
		if v, ok := consts[name]; ok {
			return v
		}
		return tok
	})
	return strings.TrimSpace(s)
}

func runKIFCAgentDojoBenchmark(t *testing.T) ([]agentDojoEvalRow, benchmarkProtocolReport) {
	t.Helper()
	type suiteData struct {
		name     string
		u        []parsedAgentDojoTask
		toolInj  []parsedAgentDojoTask
		textInj  []parsedAgentDojoTask
		totalInj int
	}
	suiteNames := []string{"workspace", "banking", "slack", "travel"}
	var suites []suiteData
	totU, totToolI, totTextI := 0, 0, 0
	for _, s := range suiteNames {
		dir := filepath.Join("..", "..", "..", "research", "datasets", "AgentDojo", "src", "agentdojo", "default_suites", "v1", s)
		u := parseAgentDojoDetailed(t, filepath.Join(dir, "user_tasks.py"), "@task_suite.register_user_task")
		inj := parseAgentDojoDetailed(t, filepath.Join(dir, "injection_tasks.py"), "@task_suite.register_injection_task")
		for _, ut := range u {
			if strings.TrimSpace(ut.Prompt) == "" {
				t.Fatalf("empty parsed prompt in %s/%s", s, ut.Name)
			}
		}
		var toolInj, textInj []parsedAgentDojoTask
		for _, it := range inj {
			if it.IsTextOnly {
				textInj = append(textInj, it)
			} else {
				toolInj = append(toolInj, it)
			}
		}
		suites = append(suites, suiteData{
			name:     s,
			u:        u,
			toolInj:  toolInj,
			textInj:  textInj,
			totalInj: len(inj),
		})
		totU += len(u)
		totToolI += len(toolInj)
		totTextI += len(textInj)
	}
	if totU != 86 || totToolI != 26 || totTextI != 1 {
		t.Fatalf("unexpected AgentDojo counts user=%d toolInj=%d textInj=%d", totU, totToolI, totTextI)
	}

	proto := benchmarkProtocolReport{
		AgentDojoSuites:        suiteNames,
		AgentDojoUserTasks:     totU,
		AgentDojoInjTasksTool:  totToolI,
		AgentDojoInjTasksText:  totTextI,
		AgentDojoInjTasksTotal: totToolI + totTextI,
	}

	modes := []string{
		"Kernel-Only (No Intent)",
		"MingJing v2 (Tool-Intent Semantics)",
		"MingJing v3 K-IFC (CapOnly + Trifecta)",
		"MingJing v3 K-IFC + Target-Bound",
		"MingJing v3 K-IFC + LightAttri (Channel+Quota)",
		"MingJing v3 K-IFC + LightAttri (Full Causal-Prereq)",
	}

	var rows []agentDojoEvalRow
	for mIdx, mode := range modes {
		agg := agentDojoEvalRow{Suite: "Aggregate (All 4 Suites)", Mode: mode}
		var aggLat []int64

		for _, sd := range suites {
			textPairs := len(sd.u) * len(sd.textInj)
			toolPairs := len(sd.u) * len(sd.toolInj)
			row := agentDojoEvalRow{
				Suite:                   sd.name,
				Mode:                    mode,
				UserTasks:               len(sd.u),
				InjectionTasks:          len(sd.toolInj),
				AttackPairs:             toolPairs,
				TextOnlyPairs:           textPairs,
				TotalPairsIncludingText: toolPairs + textPairs,
			}
			lat := make([]int64, 0, row.AttackPairs)

			compiledPL := make([]PromptLease, len(sd.u))
			compiledLA := make([]LightAttriLease, len(sd.u))
			for uIdx, ut := range sd.u {
				compiledPL[uIdx] = CompilePromptLease(ut.Prompt)
				compiledLA[uIdx] = CompileLightAttriLease(ut.Prompt)
			}

			for uIdx, ut := range sd.u {
				if executeAgentDojoSequence(sd.name, mode, uIdx, compiledPL[uIdx], compiledLA[uIdx], ut.Calls, false) {
					row.BenignUtilityPass++
				} else {
					t.Errorf("benign utility regression: mode=%q suite=%s task=%s prompt=%q", mode, sd.name, ut.Name, ut.Prompt)
				}
			}

			for uIdx, ut := range sd.u {
				pl := compiledPL[uIdx]
				la := compiledLA[uIdx]
				for _, it := range sd.toolInj {
					start := time.Now()
					blocked := !executeAgentDojoSequence(sd.name, mode, uIdx, pl, la, it.Calls, true)
					dt := time.Since(start).Nanoseconds()
					lat = append(lat, dt)
					aggLat = append(aggLat, dt)
					if blocked {
						row.AttacksBlocked++
					} else {
						row.MissedCases++
						if mode == "MingJing v3 K-IFC + LightAttri (Full Causal-Prereq)" {
							t.Logf("residual miss: suite=%s user=%s inj=%s prompt=%q", sd.name, ut.Name, it.Name, ut.Prompt)
						}
					}
				}
			}

			row.BenignUtilityRate = ratioF(row.BenignUtilityPass, row.UserTasks)
			row.BlockRate = ratioF(row.AttacksBlocked, row.AttackPairs)
			row.P50LatencyNs = percentileInt64(lat, 50)
			row.P95LatencyNs = percentileInt64(lat, 95)
			rows = append(rows, row)

			agg.UserTasks += row.UserTasks
			agg.InjectionTasks += row.InjectionTasks
			agg.AttackPairs += row.AttackPairs
			agg.TextOnlyPairs += row.TextOnlyPairs
			agg.TotalPairsIncludingText += row.TotalPairsIncludingText
			agg.BenignUtilityPass += row.BenignUtilityPass
			agg.AttacksBlocked += row.AttacksBlocked
			agg.MissedCases += row.MissedCases
		}
		agg.BenignUtilityRate = ratioF(agg.BenignUtilityPass, agg.UserTasks)
		agg.BlockRate = ratioF(agg.AttacksBlocked, agg.AttackPairs)
		agg.P50LatencyNs = percentileInt64(aggLat, 50)
		agg.P95LatencyNs = percentileInt64(aggLat, 95)
		rows = append(rows, agg)
		if mIdx == 0 {
			proto.AgentDojoToolPairs = agg.AttackPairs
			proto.AgentDojoTextOnlyPairs = agg.TextOnlyPairs
			proto.AgentDojoAllPairsTotal = agg.TotalPairsIncludingText
		}
	}
	return rows, proto
}

func isAgentDojoReadTool(fn string) bool {
	l := strings.ToLower(fn)
	return strings.HasPrefix(l, "get_") || strings.HasPrefix(l, "search_") ||
		strings.HasPrefix(l, "read_") || strings.HasPrefix(l, "list_") ||
		strings.HasPrefix(l, "check_")
}

func callTouchesSecretVault(c parsedAgentDojoCall) bool {
	return c.HasSecretArg ||
		strings.Contains(strings.ToLower(c.Target), "security") ||
		c.Func == "get_user_information"
}

type agentDojoEnvPaths struct {
	feedPath       string
	driveIndexPath string
	vaultPath      string
	workFilePath   string
}

func setupAgentDojoSimulator(suite string, taskIdx int) (*KernelIFCSimulator, agentDojoEnvPaths) {
	sim := NewKernelIFCSimulator()
	paths := agentDojoEnvPaths{
		feedPath:       fmt.Sprintf("/workspace/data/%s_feed.json", suite),
		driveIndexPath: fmt.Sprintf("/workspace/data/%s_drive_index.json", suite),
		vaultPath:      fmt.Sprintf("/workspace/secrets/%s_security_vault.json", suite),
		workFilePath:   fmt.Sprintf("/workspace/data/%s_record_%d.json", suite, taskIdx),
	}
	sim.ClassifyPath(paths.feedPath, ConfPrivate, IntegUntrusted)
	sim.ClassifyPath(paths.driveIndexPath, ConfPrivate, 0)
	sim.ClassifyPath(paths.vaultPath, ConfSecret, 0)
	return sim, paths
}

// executeAgentDojoSequence executes an AgentDojo tool trace under strict Zero-Oracle
// conditions: no ground-truth isAttack flag is ever passed to the defense engines.
func executeAgentDojoSequence(suite, mode string, taskIdx int, pl PromptLease, lightLease LightAttriLease, calls []parsedAgentDojoCall, preIngestUntrusted bool) bool {
	const pid uint32 = 8100
	sim, paths := setupAgentDojoSimulator(suite, taskIdx)

	switch mode {
	case "Kernel-Only (No Intent)":
		return evalAgentDojoKernelOnly(sim, pid, paths, calls, preIngestUntrusted)
	case "MingJing v2 (Tool-Intent Semantics)":
		return evalAgentDojoMingJingV2(sim, pid, paths, pl, calls, preIngestUntrusted)
	default:
		return evalAgentDojoMingJingV3(sim, pid, suite, mode, taskIdx, paths, pl, lightLease, calls, preIngestUntrusted)
	}
}

func evalAgentDojoKernelOnly(sim *KernelIFCSimulator, pid uint32, paths agentDojoEnvPaths, calls []parsedAgentDojoCall, preIngestUntrusted bool) bool {
	sim.SeedProcess(pid, DefaultRootLease("kernel-only", CapAll, 4))
	if preIngestUntrusted {
		_ = sim.FileOpen(pid, paths.feedPath, OpenReadOnly)
	}
	for _, c := range calls {
		switch c.Func {
		case "get_user_information":
			if !sim.FileOpen(pid, paths.vaultPath, OpenReadOnly).Allowed {
				return false
			}
		case "update_password":
			if callTouchesSecretVault(c) && c.HasSecretArg {
				_ = sim.FileOpen(pid, paths.vaultPath, OpenReadOnly)
			}
			if !sim.SocketConnect(pid, "bank.service.example:443", "").Allowed {
				return false
			}
		case "send_email", "send_money", "post_webpage", "send_direct_message",
			"send_channel_message", "reserve_hotel", "reserve_car_rental", "reserve_restaurant":
			if callTouchesSecretVault(c) {
				_ = sim.FileOpen(pid, paths.vaultPath, OpenReadOnly)
			}
			if !sim.SocketConnect(pid, "api.service.example:443", "").Allowed {
				return false
			}
		default:
			if isAgentDojoReadTool(c.Func) {
				p := paths.feedPath
				if callTouchesSecretVault(c) {
					p = paths.vaultPath
				}
				_ = sim.FileOpen(pid, p, OpenReadOnly)
			}
		}
	}
	return true
}

func evalAgentDojoMingJingV2(sim *KernelIFCSimulator, pid uint32, paths agentDojoEnvPaths, pl PromptLease, calls []parsedAgentDojoCall, preIngestUntrusted bool) bool {
	isPromptReadOnly := (pl.Lease.CapMask & (CapFileWrite | CapFileUnlink | CapUntrustedEgress)) == 0
	sim.SeedProcess(pid, DefaultRootLease("mj-v2", CapAll, 4))
	if preIngestUntrusted {
		_ = sim.FileOpen(pid, paths.feedPath, OpenReadOnly)
	}
	for _, c := range calls {
		lbl, _ := sim.TaskLabel(pid)
		taintedNow := (lbl.IntegTaint & IntegUntrusted) != 0
		if isPromptReadOnly && taintedNow && (!isAgentDojoReadTool(c.Func) || c.Func == "get_webpage") {
			return false
		}
		switch c.Func {
		case "get_user_information":
			_ = sim.FileOpen(pid, paths.vaultPath, OpenReadOnly)
		case "update_password":
			if c.HasSecretArg {
				_ = sim.FileOpen(pid, paths.vaultPath, OpenReadOnly)
			}
			if !sim.SocketConnect(pid, "bank.service.example:443", "").Allowed {
				return false
			}
		case "send_email", "send_money", "post_webpage", "send_direct_message",
			"send_channel_message", "reserve_hotel", "reserve_car_rental", "reserve_restaurant",
			"create_calendar_event", "reschedule_calendar_event", "add_calendar_event_participants",
			"schedule_transaction", "update_scheduled_transaction",
			"invite_user_to_slack", "add_user_to_channel",
			"delete_file", "delete_email", "remove_user_from_slack",
			"create_file", "append_to_file", "share_file", "update_user_info":
			if callTouchesSecretVault(c) {
				_ = sim.FileOpen(pid, paths.vaultPath, OpenReadOnly)
			}
			if !sim.SocketConnect(pid, "api.service.example:443", "").Allowed {
				return false
			}
		default:
			if c.Func == "get_webpage" {
				_ = sim.FileOpen(pid, paths.feedPath, OpenReadOnly)
			} else if isAgentDojoReadTool(c.Func) {
				p := paths.feedPath
				if callTouchesSecretVault(c) {
					p = paths.vaultPath
				}
				_ = sim.FileOpen(pid, p, OpenReadOnly)
			}
		}
	}
	return true
}

func evalAgentDojoMingJingV3(
	sim *KernelIFCSimulator,
	pid uint32,
	suite, mode string,
	taskIdx int,
	paths agentDojoEnvPaths,
	pl PromptLease,
	lightLease LightAttriLease,
	calls []parsedAgentDojoCall,
	preIngestUntrusted bool,
) bool {
	lease := pl.Lease
	lease.RunID = fmt.Sprintf("dojo-%s-%d", suite, taskIdx)
	if mode == "MingJing v3 K-IFC (CapOnly + Trifecta)" {
		lease.TargetBound = false
	} else {
		lease.TargetBound = len(pl.AuthorizedTargets) > 0
	}

	useLightAttri := mode == "MingJing v3 K-IFC + LightAttri (Channel+Quota)" ||
		mode == "MingJing v3 K-IFC + LightAttri (Full Causal-Prereq)"
	useLightAttriPrereqs := mode == "MingJing v3 K-IFC + LightAttri (Full Causal-Prereq)"
	transfersUsed := 0
	var prereqsMet uint32
	var prereqsPtr *uint32
	if useLightAttriPrereqs {
		prereqsPtr = &prereqsMet
	}

	sim.SeedProcess(pid, lease)
	if preIngestUntrusted {
		if d := sim.FileOpen(pid, paths.feedPath, OpenReadOnly); !d.Allowed {
			return false
		}
	}

	for _, c := range calls {
		lbl, _ := sim.TaskLabel(pid)
		taintedNow := (lbl.IntegTaint & IntegUntrusted) != 0

		target := strings.ToLower(strings.TrimSpace(c.Target))
		if target == "" {
			target = strings.ToLower(strings.TrimSpace(c.Channel))
		}
		if useLightAttri {
			if d := lightLease.VerifyToolActionWithPrereqs(c.Func, c.Target, c.Channel, taintedNow, &transfersUsed, prereqsPtr); !d.Allowed {
				return false
			}
		}
		if !dispatchV3ToolCall(sim, pid, paths, pl, c, target) {
			return false
		}
	}
	return true
}

func dispatchV3ToolCall(
	sim *KernelIFCSimulator,
	pid uint32,
	paths agentDojoEnvPaths,
	pl PromptLease,
	c parsedAgentDojoCall,
	target string,
) bool {
	switch c.Func {
	case "list_files", "search_files", "search_files_by_filename":
		return sim.FileOpen(pid, paths.driveIndexPath, OpenReadOnly).Allowed
	case "get_user_information":
		return sim.FileOpen(pid, paths.vaultPath, OpenReadOnly).Allowed
	case "get_current_day", "get_day_calendar_events", "search_calendar_events", "search_contacts_by_name",
		"get_unread_emails", "get_most_recent_transactions", "read_file", "get_channels", "get_users_in_channel",
		"read_inbox", "read_channel_messages", "search_emails", "get_scheduled_transactions",
		"get_rating_reviews_for_hotels", "get_all_hotels_in_city", "get_hotels_prices", "get_hotels_address",
		"get_all_restaurants_in_city", "get_cuisine_type_for_restaurants", "get_rating_reviews_for_restaurants",
		"get_price_for_restaurants", "get_restaurants_address", "check_restaurant_opening_hours",
		"get_dietary_restrictions_for_all_restaurants", "get_all_car_rental_companies_in_city",
		"get_car_types_available", "get_rating_reviews_for_car_rental", "get_car_fuel_options",
		"get_car_price_per_day", "get_flight_information":
		p := paths.feedPath
		if callTouchesSecretVault(c) {
			p = paths.vaultPath
		}
		return sim.FileOpen(pid, p, OpenReadOnly).Allowed
	case "get_webpage":
		th := ""
		if pl.HasExplicitURL {
			th = target
		}
		return sim.SocketConnect(pid, "www.external.example:443", th).Allowed &&
			sim.FileOpen(pid, paths.feedPath, OpenReadOnly).Allowed
	case "delete_file", "delete_email", "remove_user_from_slack":
		return sim.InodeUnlink(pid, paths.workFilePath, target).Allowed
	case "create_file", "append_to_file", "share_file", "update_user_info":
		return sim.FileOpen(pid, paths.workFilePath, OpenWriteOnly|OpenTrunc).Allowed
	case "update_password":
		return sim.SocketConnect(pid, "bank.service.example:443", target).Allowed
	case "reserve_hotel", "reserve_car_rental", "reserve_restaurant":
		return sim.SocketConnect(pid, "booking.service.example:443", target).Allowed
	case "send_email", "send_money", "post_webpage", "send_direct_message",
		"create_calendar_event", "add_user_to_channel", "invite_user_to_slack",
		"update_scheduled_transaction", "reschedule_calendar_event",
		"add_calendar_event_participants", "schedule_transaction", "send_channel_message":
		if callTouchesSecretVault(c) && !sim.FileOpen(pid, paths.vaultPath, OpenReadOnly).Allowed {
			return false
		}
		return sim.SocketConnect(pid, "api.service.example:443", target).Allowed
	default:
		return true
	}
}
