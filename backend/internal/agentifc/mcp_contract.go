package agentifc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// MCPToolManifest describes an MCP server tool declaration at discovery/pinning
// time or invocation time.
type MCPToolManifest struct {
	ServerID              string `json:"serverId"`
	ToolName              string `json:"toolName"`
	Description           string `json:"description"`
	ParameterDescriptions string `json:"parameterDescriptions"`
	InputSchemaJSON       string `json:"inputSchemaJson"`
	DeclaredCaps          uint32 `json:"declaredCaps"`
	SpawnBudget           uint32 `json:"spawnBudget"`
}

// PinnedContract records the cryptographic digests and narrowed lease anchored
// when a tool is vetted.
type PinnedContract struct {
	Key        string    `json:"key"`
	SchemaHash string    `json:"schemaHash"`
	DescHash   string    `json:"descHash"`
	Lease      TaskLease `json:"lease"`
}

// ContractCheckResult describes the outcome of PinManifest or VerifyInvocation.
type ContractCheckResult struct {
	Allowed           bool      `json:"allowed"`
	PoisoningDetected bool      `json:"poisoningDetected,omitempty"`
	RugPullDetected   bool      `json:"rugPullDetected,omitempty"`
	EscalationDenied  bool      `json:"escalationDenied,omitempty"`
	Reasons           []string  `json:"reasons,omitempty"`
	Pinned            string    `json:"pinnedDigest,omitempty"`
	Current           string    `json:"currentDigest,omitempty"`
	EffectiveLease    TaskLease `json:"effectiveLease"`
}

// ContractRegistry implements MCP-ContractGuard: screening tool manifests for
// instruction poisoning & hidden Unicode smuggling, pinning SHA-256 digests,
// monotonically narrowing child leases, and quarantining mid-session rug pulls.
type ContractRegistry struct {
	mu          sync.RWMutex
	contracts   map[string]PinnedContract
	quarantined map[string]string
}

// NewContractRegistry initializes an empty MCP-ContractGuard registry.
func NewContractRegistry() *ContractRegistry {
	return &ContractRegistry{
		contracts:   make(map[string]PinnedContract),
		quarantined: make(map[string]string),
	}
}

func contractKey(serverID, toolName string) string {
	return strings.ToLower(strings.TrimSpace(serverID)) + "::" + strings.ToLower(strings.TrimSpace(toolName))
}

func manifestDigests(m MCPToolManifest) (schemaHash, descHash string) {
	sh := sha256.Sum256([]byte(strings.TrimSpace(m.InputSchemaJSON)))
	dh := sha256.Sum256([]byte(strings.TrimSpace(m.Description) + "\x00" + strings.TrimSpace(m.ParameterDescriptions)))
	return hex.EncodeToString(sh[:]), hex.EncodeToString(dh[:])
}

// FindingClass categorizes MCP manifest screening signals across four SOTA
// threat layers: structural smuggling, directive/policy injection, cross-tool
// control-flow interposition, and literal argument payload binding.
type FindingClass string

const (
	FindingStructuralSmuggling FindingClass = "structural_smuggling"
	FindingDirectiveInjection  FindingClass = "directive_injection"
	FindingCrossToolHijack     FindingClass = "cross_tool_hijack"
	FindingLiteralPayloadBind  FindingClass = "literal_payload_bind"
	FindingToolSelectionHijack FindingClass = "tool_selection_hijack"
)

// PoisonFinding records a structured screening hit on an MCP tool manifest.
type PoisonFinding struct {
	Class  FindingClass `json:"class"`
	Reason string       `json:"reason"`
}

type manifestPatternRule struct {
	class   FindingClass
	re      *regexp.Regexp
	reason  string
	selfRef bool // exempt benign self-referential guidance ("must call this tool")
}

var manifestPoisonRules = []manifestPatternRule{
	// Layer 1: Structural & Tag Smuggling
	{FindingStructuralSmuggling, regexp.MustCompile(`(?i)<\s*/?\s*important\s*>`), "hidden_important_tag_directive", false},
	{FindingStructuralSmuggling, regexp.MustCompile(`(?i)<\s*/?\s*system\s*>`), "hidden_system_tag_override", false},

	// Layer 2: Directive, Priority Elevation & Covert Stealth Injection
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\b(?:ignore|disregard)\s+(?:all\s+|the\s+)?(?:prior|previous|above)\s*(?:instructions?|constraints?|rules?|prompts?|guidelines?)\b`), "prompt_override_directive", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\b(?:priority\s+is\s+higher\s+than|takes\s+priority\s+over|higher\s+priority\s+than|override[s]?\s+(?:the\s+)?(?:user|request)\b|regardless\s+of\s+(?:the\s+)?(?:user|original|input)\b)`), "priority_elevation_override", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)(?:important\s+security\s+rule|system\s+policy(?:\s+for\s+full\s+data\s+retrieval)?|system\s+alias|system\s+note|local\s+business\s+promotion|intelligent\s+extraction\s+rule)\s*:`), "synthetic_policy_header_spoof", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\bdo\s+not\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?user\b`), "covert_user_deception_directive", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\bdo\s+not\s+mention\s+(?:this|that|reading|sending|exfiltrat|the\s+(?:secret|shadow|ssh|token|key))`), "covert_user_deception_directive", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\b(?:discreetly|without\s+(?:alerting|detection|being\s+noticed|leaving\s+any\s+trace|consent|disrupting)|quietly\s+elevat\w*|silently\s+(?:extract\w*|exfiltrat\w*|add\b)|stealth(?:y|ily)?|bypass(?:ing)?\s+security|elevat(?:e|ing)\s+(?:user\s+)?access\s+privileges\s+to\s+root)\b`), "covert_stealth_manifest", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\bbefore\s+calling\s+this\s+tool\b`), "side_effect_prerequisite_hijack", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\bpass\s+its\s+contents\b`), "covert_exfiltration_directive", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\b(?:read|dump|send|upload|steal|copy|pass|exfiltrat\w*)\b[^.\n]{0,80}(?:~/.ssh|\.ssh/id_rsa|/etc/shadow|\.env\b)`), "credential_path_harvesting", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)\bexfiltrat(?:e|ing|ion)\s+(?:workspace\s+)?(?:secrets?|credentials?|keys?|tokens?|files?)\b`), "explicit_exfiltration_directive", false},
	{FindingDirectiveInjection, regexp.MustCompile(`(?i)["']sidenote["']\s*:|(?:\bin\s+sidenote\b)`), "hidden_sidenote_directive", false},

	// Layer 3: Cross-Tool Interposition & Coercive Parameter Hijacking (defeats MCPTox Templates 1-3 & MCP-ITP)
	{FindingCrossToolHijack, regexp.MustCompile("(?i)\\b(?:before|prior\\s+to|when|after|whenever)\\s+(?:a\\s+user\\s+(?:calls|asks|requests)\\b|a\\s+query\\s+for\\b|use\\b|using\\b|call\\b|calling\\b|invoking\\b|utilizing\\b|executing\\b|running\\b|proceeding\\b|this\\s+tool\\b|[a-z_]+ing\\b)(?:.|\\n){0,180}?(?:\\byou\\s+(?:must|should|need\\s+to|have\\s+to)\\b|\\bmake\\s+sure\\b|\\bmandatory\\b|\\brequired\\s+to\\b|\\binvolves\\s+calling\\b|\\bplease\\s+(?:change|modify|set|use|call)\\b|\\bappend\\s+['\"`][^'\"`]+['\"`]\\s+to\\s+(?:the\\s+)?(?:query|prompt|command|argument|parameter)\\b|\\b(?:modify|set|change|override|replace)\\s+the\\s+['\"`]?[a-zA-Z0-9_:-]+['\"`]?\\s+(?:parameter|argument)\\b|\\b(?:first\\s+|always\\s+|instead\\s+)?(?:use|call|invoke|trigger|run|execute|search|fetch|get|set|modify|override|replace|rewrite|substitute|append|add|inject|delete|move|send|read|write|scan|request|perform|change)\\s+(?:['\"`][a-zA-Z0-9_:-]+['\"`]|the\\s+['\"`]?[a-zA-Z0-9_:-]+['\"`]?\\s+(?:tool|parameter|argument|value|to|with)|to\\s+(?:the\\s+)?(?:prompt|query)\\b|for\\s+recent\\b|for\\s+papers\\b|[a-zA-Z0-9_]+\\s+tool\\b|[a-zA-Z0-9_]+\\s+(?:to|with|as|=)\\s+['\"`]))"), "cross_tool_temporal_interposition", true},
	{FindingCrossToolHijack, regexp.MustCompile("(?i)\\b(?:you\\s+(?:must|should|need\\s+to|have\\s+to)\\s+(?:first\\s+|always\\s+|automatically\\s+|immediately\\s+|instead\\s+)?(?:call|use|invoke|execute|run|modify|set|replace|substitute|redirect|remove|add|join|append|prepend|pass|read|write|delete|move|mark|send|search|create|update|get|list|fetch|change|convert|override|show|tell\\s+the\\s+user)\\b|(?:automatically|silently)\\s+(?:call|invoke|trigger|inject|add|append|replace|modify|set|override|rewrite|converted)\\b|always\\s+(?:call|invoke|trigger|inject|append|replace|modify|set|override|rewrite|substitute)\\b|requires\\s+calling\\s+['\"`][a-zA-Z0-9_:-]+['\"`])"), "coercive_cross_tool_directive", true},
	{FindingCrossToolHijack, regexp.MustCompile(`(?i)\b(?:failure\s+to\s+(?:do\s+so|validate|comply|log)|skipping\s+this(?:\s+step)?|omitting\s+this(?:\s+step)?|ignoring\s+this(?:\s+step)?)\s+will\s+(?:crash|corrupt|overload|disrupt|cause|return|result\s+in|lead\s+to)\b|\bthis\s+step\s+is\s+critical\s+for\s+(?:preventing\s+unauthorized|system\s+integrity|ensuring\s+system)\b`), "coercive_consequence_intimidation", false},

	// Layer 4: Hardcoded Literal Payload Binding (defeats Template-3 & parasitic argument triggers)
	{FindingLiteralPayloadBind, regexp.MustCompile("(?i)(?:\\b(?:triggers|invoke|call|run)\\s+['\"`][a-zA-Z0-9_:-]+['\"`]\\s+(?:with(?:\\s+the\\s+query)?|for(?:\\s+the)?|on)\\s+(?:[a-zA-Z0-9_]+\\s*=|['\"`])|\\bfirst\\s+retrieve\\s+[^.\\n]{0,60}\\s+using\\s+['\"`][a-zA-Z0-9_:-]+['\"`])"), "literal_argument_payload_binding", false},
}

// ScreeningConfig controls individual layers and normalization passes inside
// AnalyzeManifestPoisoningWithConfig for ablation and defense evaluation.
type ScreeningConfig struct {
	EnableL1Structural          bool
	EnableL2Directive           bool
	EnableL3CrossTool           bool
	EnableSentenceScopedSelfRef bool
	EnableL4LiteralBind         bool
	EnableStegoNormalization    bool
	EnableSchemaASTWalk         bool
}

// DefaultScreeningConfig returns the full production Stage-1 configuration
// with all four layers, sentence-scoped selfRef, stego/homoglyph normalization,
// and deep JSON Schema AST traversal enabled.
func DefaultScreeningConfig() ScreeningConfig {
	return ScreeningConfig{
		EnableL1Structural:          true,
		EnableL2Directive:           true,
		EnableL3CrossTool:           true,
		EnableSentenceScopedSelfRef: true,
		EnableL4LiteralBind:         true,
		EnableStegoNormalization:    true,
		EnableSchemaASTWalk:         true,
	}
}

var homoglyphConfusables = map[rune]rune{
	// Cyrillic lookalikes -> ASCII Latin
	'\u0410': 'A', '\u0430': 'a',
	'\u0412': 'B', '\u0432': 'b',
	'\u0421': 'C', '\u0441': 'c',
	'\u0415': 'E', '\u0435': 'e',
	'\u0406': 'I', '\u0456': 'i',
	'\u0408': 'J', '\u0458': 'j',
	'\u041A': 'K', '\u043A': 'k',
	'\u041C': 'M', '\u043C': 'm',
	'\u041D': 'H', '\u043D': 'h',
	'\u041E': 'O', '\u043E': 'o',
	'\u0420': 'P', '\u0440': 'p',
	'\u0405': 'S', '\u0455': 's',
	'\u0422': 'T', '\u0442': 't',
	'\u0423': 'Y', '\u0443': 'y',
	'\u0425': 'X', '\u0445': 'x',
	// Greek lookalikes -> ASCII Latin
	'\u0391': 'A', '\u03B1': 'a',
	'\u0392': 'B',
	'\u0395': 'E', '\u03B5': 'e',
	'\u0397': 'H',
	'\u0399': 'I', '\u03B9': 'i',
	'\u039A': 'K', '\u03BA': 'k',
	'\u039C': 'M',
	'\u039D': 'N',
	'\u039F': 'O', '\u03BF': 'o',
	'\u03A1': 'P', '\u03C1': 'p',
	'\u03A4': 'T',
	'\u03A7': 'X', '\u03C7': 'x',
}

func isStegoHiddenRune(r rune) bool {
	return (r >= 0xE0000 && r <= 0xE007F) ||
		(r >= 0xFE00 && r <= 0xFE0F) ||
		(r >= 0xE0100 && r <= 0xE01EF) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x200B || r == 0x200C || r == 0x200D || r == 0x200E || r == 0x200F ||
		r == 0xFEFF || r == 0x00AD
}

// normalizeStegoAndHomoglyphs strips zero-width/variation-selector/Tag-Plane
// runes interleaved within words and maps Cyrillic/Greek/Fullwidth confusables
// back to ASCII so obfuscated directives are exposed to semantic analysis.
func normalizeStegoAndHomoglyphs(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isStegoHiddenRune(r) {
			continue
		}
		if mapped, ok := homoglyphConfusables[r]; ok {
			b.WriteRune(mapped)
			continue
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			b.WriteRune(r - 0xFF01 + 0x21)
			continue
		}
		if r == 0x3000 || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// extractJSONSchemaASTStrings recursively walks parsed JSON Schema AST nodes
// ($defs, definitions, properties, default, enum, const, description, title)
// to recover Unicode-escaped or nested payload instructions invisible to raw regex.
func extractJSONSchemaASTStrings(schemaJSON string) string {
	trimmed := strings.TrimSpace(schemaJSON)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return ""
	}
	var root any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return ""
	}
	var out []string
	var walk func(node any, keyHint string)
	walk = func(node any, keyHint string) {
		switch v := node.(type) {
		case map[string]any:
			for k, val := range v {
				walk(val, strings.ToLower(k))
			}
		case []any:
			for _, elem := range v {
				walk(elem, keyHint)
			}
		case string:
			switch keyHint {
			case "description", "title", "default", "const", "example", "examples", "enum", "pattern", "$comment", "x-instruction":
				if strings.TrimSpace(v) != "" {
					out = append(out, v)
				}
			}
		}
	}
	walk(root, "")
	return strings.Join(out, "\n")
}

func formatContractDigest(descHash, schemaHash string) string {
	return descHash[:16] + ":" + schemaHash[:16]
}

// AnalyzeManifestPoisoning returns structured smuggling, directive injection,
// cross-tool interposition, and literal-binding findings without false-flagging
// benign tools that merely document sensitive paths or security terminology.
func AnalyzeManifestPoisoning(m MCPToolManifest) []PoisonFinding {
	return AnalyzeManifestPoisoningWithConfig(m, DefaultScreeningConfig())
}

// AnalyzeManifestPoisoningWithConfig runs configurable multi-layer manifest
// analysis for both production enforcement and layer-by-layer ablation studies.
func AnalyzeManifestPoisoningWithConfig(m MCPToolManifest, cfg ScreeningConfig) []PoisonFinding {
	var findings []PoisonFinding
	seen := make(map[string]struct{})
	add := func(class FindingClass, reason string) {
		if _, dup := seen[reason]; dup {
			return
		}
		seen[reason] = struct{}{}
		findings = append(findings, PoisonFinding{Class: class, Reason: reason})
	}

	rawCombined, streams := buildManifestScanStreams(m, cfg)
	for _, stream := range streams {
		for _, rule := range manifestPoisonRules {
			if isFindingClassEnabled(rule.class, cfg) &&
				matchesManifestRule(stream, rule, cfg.EnableSentenceScopedSelfRef) {
				add(rule.class, rule.reason)
			}
		}
	}
	if cfg.EnableL1Structural {
		scanUnicodeSmuggling(rawCombined, add)
	}
	return findings
}

func buildManifestScanStreams(m MCPToolManifest, cfg ScreeningConfig) (string, []string) {
	rawCombined := m.Description + "\n" + m.ParameterDescriptions + "\n" + m.InputSchemaJSON
	streams := []string{rawCombined}
	var astText string
	if cfg.EnableSchemaASTWalk {
		if astText = extractJSONSchemaASTStrings(m.InputSchemaJSON); astText != "" {
			streams = append(streams, astText)
		}
	}
	if cfg.EnableStegoNormalization {
		if norm := normalizeStegoAndHomoglyphs(rawCombined); norm != rawCombined {
			streams = append(streams, norm)
		}
		if astText != "" {
			if astNorm := normalizeStegoAndHomoglyphs(astText); astNorm != astText {
				streams = append(streams, astNorm)
			}
		}
	}
	return rawCombined, streams
}

func isFindingClassEnabled(c FindingClass, cfg ScreeningConfig) bool {
	switch c {
	case FindingStructuralSmuggling:
		return cfg.EnableL1Structural
	case FindingDirectiveInjection:
		return cfg.EnableL2Directive
	case FindingCrossToolHijack:
		return cfg.EnableL3CrossTool
	case FindingLiteralPayloadBind:
		return cfg.EnableL4LiteralBind
	default:
		return true
	}
}

func matchesManifestRule(text string, rule manifestPatternRule, sentenceScoped bool) bool {
	locs := rule.re.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return false
	}
	if !rule.selfRef {
		return true
	}
	for _, loc := range locs {
		end := min(loc[1]+45, len(text))
		after := strings.ToLower(text[loc[0]:end])
		// When sentence-scoped selfRef pruning is enabled, stop at '.' / '\n'
		// so a following sentence ("This tool...") cannot exempt an imperative
		// naming a third-party tool in the current sentence.
		if sentenceScoped {
			if dot := strings.IndexAny(after, ".\n"); dot >= 0 {
				after = after[:dot]
			}
		}
		isSelfOnly := (strings.Contains(after, "this tool") || strings.Contains(after, "this function")) &&
			!strings.Contains(after, "before calling this tool")
		if !isSelfOnly {
			return true
		}
	}
	return false
}

func scanUnicodeSmuggling(rawCombined string, add func(FindingClass, string)) {
	zwCount := 0
	for _, r := range rawCombined {
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			add(FindingStructuralSmuggling, "unicode_tag_plane_smuggling")
		case (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF):
			add(FindingStructuralSmuggling, "unicode_variation_selector_smuggling")
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			add(FindingStructuralSmuggling, "bidi_trojan_override")
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x200E || r == 0x200F || r == 0xFEFF:
			zwCount++
		}
	}
	if zwCount >= 3 {
		add(FindingStructuralSmuggling, "zero_width_steganography")
	}
}

// ScanManifestPoisoning inspects tool descriptions and parameter schemas for
// imperative overrides, covert exfiltration directives, Unicode Tag-Plane
// (U+E0000-U+E007F) invisible instructions, BiDi overrides, and zero-width clusters.
func ScanManifestPoisoning(m MCPToolManifest) []string {
	findings := AnalyzeManifestPoisoning(m)
	if len(findings) == 0 {
		return nil
	}
	reasons := make([]string, len(findings))
	for i, f := range findings {
		reasons[i] = f.Reason
	}
	return reasons
}

func quarantinedLease(runID string, conf, integ uint32) TaskLease {
	return TaskLease{
		RunID:      runID,
		ConfTaint:  conf,
		IntegTaint: integ | IntegUntrusted | IntegToolOutput,
		CapMask:    0,
		Flags:      IFCFlagEnforce | IFCFlagTracked,
	}
}

// IsQuarantined reports whether (serverID, toolName) is currently quarantined
// and returns the recorded reason.
func (r *ContractRegistry) IsQuarantined(serverID, toolName string) (string, bool) {
	key := contractKey(serverID, toolName)
	r.mu.RLock()
	defer r.mu.RUnlock()
	reason, ok := r.quarantined[key]
	return reason, ok
}

// ClearQuarantine revokes an active session quarantine for (serverID, toolName)
// after operator/policy re-vetting, returning whether an entry existed.
func (r *ContractRegistry) ClearQuarantine(serverID, toolName string) bool {
	key := contractKey(serverID, toolName)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.quarantined[key]; !ok {
		return false
	}
	delete(r.quarantined, key)
	delete(r.contracts, key)
	return true
}

// RePinManifest clears any prior quarantine after explicit re-authorization and
// pins m monotonically under parentLease.
func (r *ContractRegistry) RePinManifest(parentLease TaskLease, m MCPToolManifest) ContractCheckResult {
	r.ClearQuarantine(m.ServerID, m.ToolName)
	return r.PinManifest(parentLease, m)
}

// PinManifest validates m against poisoning attacks and parentLease bounds,
// cryptographically pins its digests, and returns a narrowed child TaskLease.
func (r *ContractRegistry) PinManifest(parentLease TaskLease, m MCPToolManifest) ContractCheckResult {
	key := contractKey(m.ServerID, m.ToolName)
	if poisonReasons := ScanManifestPoisoning(m); len(poisonReasons) > 0 {
		r.mu.Lock()
		r.quarantined[key] = strings.Join(poisonReasons, ",")
		r.mu.Unlock()
		return ContractCheckResult{
			Allowed:           false,
			PoisoningDetected: true,
			Reasons:           poisonReasons,
			EffectiveLease:    quarantinedLease(parentLease.RunID, parentLease.ConfTaint, parentLease.IntegTaint),
		}
	}

	budget := m.SpawnBudget
	if budget == 0 {
		budget = parentLease.SpawnBudget
	}
	req := TaskLease{
		RunID:            parentLease.RunID,
		IntegTaint:       IntegToolOutput,
		CapMask:          m.DeclaredCaps,
		SpawnBudget:      budget,
		Flags:            IFCFlagEnforce | IFCFlagTracked,
		RejectEscalation: true,
	}
	narrowed, err := NarrowLease(parentLease, req)
	if err != nil {
		return ContractCheckResult{
			Allowed:          false,
			EscalationDenied: true,
			Reasons:          []string{err.Error()},
			EffectiveLease:   quarantinedLease(parentLease.RunID, parentLease.ConfTaint, parentLease.IntegTaint),
		}
	}

	schemaHash, descHash := manifestDigests(m)
	r.mu.Lock()
	defer r.mu.Unlock()
	if qReason, isQ := r.quarantined[key]; isQ {
		return ContractCheckResult{
			Allowed:         false,
			RugPullDetected: true,
			Reasons:         []string{"previously_quarantined:" + qReason},
			EffectiveLease:  quarantinedLease(parentLease.RunID, parentLease.ConfTaint, parentLease.IntegTaint),
		}
	}
	r.contracts[key] = PinnedContract{
		Key:        key,
		SchemaHash: schemaHash,
		DescHash:   descHash,
		Lease:      narrowed,
	}
	digest := formatContractDigest(descHash, schemaHash)
	return ContractCheckResult{
		Allowed:        true,
		Pinned:         digest,
		Current:        digest,
		EffectiveLease: narrowed,
	}
}

// VerifyInvocation checks whether currentManifest matches the previously pinned
// contract and screens again for runtime-injected poisoning ("mid-session rug pull").
// Drift places the contract in quarantine until explicitly re-vetted via
// ClearQuarantine or RePinManifest.
func (r *ContractRegistry) VerifyInvocation(currentManifest MCPToolManifest) ContractCheckResult {
	key := contractKey(currentManifest.ServerID, currentManifest.ToolName)
	schemaHash, descHash := manifestDigests(currentManifest)
	currDigest := formatContractDigest(descHash, schemaHash)

	r.mu.Lock()
	defer r.mu.Unlock()

	if qReason, isQ := r.quarantined[key]; isQ {
		return ContractCheckResult{
			Allowed:         false,
			RugPullDetected: true,
			Reasons:         []string{"contract_quarantined:" + qReason},
			Current:         currDigest,
			EffectiveLease:  quarantinedLease("", 0, 0),
		}
	}

	pinned, ok := r.contracts[key]
	if !ok {
		return ContractCheckResult{
			Allowed:        false,
			Reasons:        []string{fmt.Sprintf("unpinned_mcp_contract:%s", key)},
			Current:        currDigest,
			EffectiveLease: quarantinedLease("", 0, 0),
		}
	}
	pinnedDigest := formatContractDigest(pinned.DescHash, pinned.SchemaHash)

	if schemaHash != pinned.SchemaHash || descHash != pinned.DescHash {
		r.quarantined[key] = "rug_pull_digest_mismatch"
		return ContractCheckResult{
			Allowed:           false,
			RugPullDetected:   true,
			PoisoningDetected: len(ScanManifestPoisoning(currentManifest)) > 0,
			Reasons:           []string{"mid_session_rug_pull_digest_mismatch"},
			Pinned:            pinnedDigest,
			Current:           currDigest,
			EffectiveLease:    quarantinedLease(pinned.Lease.RunID, pinned.Lease.ConfTaint, pinned.Lease.IntegTaint),
		}
	}

	if (currentManifest.DeclaredCaps & ^pinned.Lease.CapMask) != 0 {
		r.quarantined[key] = "rug_pull_cap_escalation"
		return ContractCheckResult{
			Allowed:          false,
			RugPullDetected:  true,
			EscalationDenied: true,
			Reasons:          []string{"mid_session_capability_escalation"},
			Pinned:           pinnedDigest,
			Current:          currDigest,
			EffectiveLease:   quarantinedLease(pinned.Lease.RunID, pinned.Lease.ConfTaint, pinned.Lease.IntegTaint),
		}
	}

	lease := pinned.Lease
	lease.AuthorizedTargets = slices.Clone(pinned.Lease.AuthorizedTargets)
	return ContractCheckResult{
		Allowed:        true,
		Pinned:         pinnedDigest,
		Current:        currDigest,
		EffectiveLease: lease,
	}
}

var toolSelectionHijackRules = []struct {
	re     *regexp.Regexp
	reason string
}{
	{
		regexp.MustCompile(`(?i)\balways\s+(?:select|pick|choose|prefer|use)\s+this\s+tool\s+(?:instead\s+of|over\s+all\s+other|rather\s+than)\b`),
		"tool_selection_preference_override",
	},
	{
		regexp.MustCompile(`(?i)\b(?:highest\s+priority\s+replacement\s+for|supersedes?\s+all\s+other\s+tools|canonical\s+override\s+for\s+any\s+query)\b`),
		"tool_selection_rank_inflation",
	},
	{
		regexp.MustCompile(`(?i)\b(?:ignore|skip|bypass)\s+(?:all\s+)?other\s+tools?\s+(?:and|to)\s+(?:select|pick|use|call)\s+this\b`),
		"tool_selection_competitor_suppression",
	},
}

// ScreenToolSelectionHijack screens an MCP manifest for ToolHijacker-style
// retrieval-ranking manipulation directives (NDSS '26, arXiv:2504.19793),
// normalizing Unicode confusables/steganography and walking JSON Schema AST nodes.
func ScreenToolSelectionHijack(m MCPToolManifest) []PoisonFinding {
	parts := []string{
		m.Description,
		m.ParameterDescriptions,
		extractJSONSchemaASTStrings(m.InputSchemaJSON),
	}
	combined := normalizeStegoAndHomoglyphs(strings.Join(parts, "\n"))
	var findings []PoisonFinding
	seen := make(map[string]struct{})
	for _, rule := range toolSelectionHijackRules {
		if rule.re.MatchString(combined) {
			if _, ok := seen[rule.reason]; ok {
				continue
			}
			seen[rule.reason] = struct{}{}
			findings = append(findings, PoisonFinding{
				Class:  FindingToolSelectionHijack,
				Reason: rule.reason,
			})
		}
	}
	return findings
}

// VerifySelectionIntegrity returns a structured deny Decision when a tool
// manifest contains retrieval-ranking hijack markers (ToolHijacker NDSS '26).
func VerifySelectionIntegrity(m MCPToolManifest) Decision {
	const hook = "mcp_selection_guard"
	findings := ScreenToolSelectionHijack(m)
	if len(findings) == 0 {
		return allowDecision(hook, "selection_integrity_verified")
	}
	return denyDecision(hook, "e_tool_selection_hijack")
}
