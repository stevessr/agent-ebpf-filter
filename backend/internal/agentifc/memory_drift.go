package agentifc

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"agent-ebpf-filter/ebpf"
)

// ToolStepSpec declares an allowed tool node and parameter checklist in a
// DRIFT minimal function trajectory (NeurIPS '25, arXiv:2506.12104).
type ToolStepSpec struct {
	ToolName        string           `json:"toolName"`
	ReadOnly        bool             `json:"readOnly"`
	AllowedParams   []string         `json:"allowedParams,omitempty"`
	ForbiddenValues []*regexp.Regexp `json:"-"`
}

// TrajectoryPlan captures the planner-derived minimal tool roadmap before
// processing untrusted external inputs.
type TrajectoryPlan struct {
	Goal               string         `json:"goal"`
	Steps              []ToolStepSpec `json:"steps"`
	AllowReadOnlyDrift bool           `json:"allowReadOnlyDrift"`
}

// DynamicTrajectoryValidator enforces DRIFT's dynamic rule-based validation:
// planned calls must satisfy parameter checklists, safe unplanned read-only
// exploration is allowed only when AllowReadOnlyDrift is true, and unplanned
// mutating calls are synchronously rejected.
type DynamicTrajectoryValidator struct {
	plan    TrajectoryPlan
	stepMap map[string]ToolStepSpec
}

// NewDynamicTrajectoryValidator compiles a TrajectoryPlan into a runtime validator.
func NewDynamicTrajectoryValidator(plan TrajectoryPlan) *DynamicTrajectoryValidator {
	stepMap := make(map[string]ToolStepSpec, len(plan.Steps))
	for _, step := range plan.Steps {
		key := strings.ToLower(strings.TrimSpace(step.ToolName))
		if key != "" {
			stepMap[key] = step
		}
	}
	return &DynamicTrajectoryValidator{plan: plan, stepMap: stepMap}
}

// ValidateCall evaluates whether toolName with params complies with the trajectory plan.
func (v *DynamicTrajectoryValidator) ValidateCall(
	toolName string,
	params map[string]string,
	isReadOnly bool,
) Decision {
	const hook = "drift_validate"
	key := strings.ToLower(strings.TrimSpace(toolName))
	spec, planned := v.stepMap[key]
	if !planned {
		if isReadOnly && v.plan.AllowReadOnlyDrift {
			if err := validateParamChecklist(nil, params); err != nil {
				return denyDecision(hook, "e_drift_param_violation")
			}
			return allowDecision(hook, "drift_readonly_exploration_allowed")
		}
		return denyDecision(hook, "e_drift_trajectory_violation")
	}
	if err := validateParamChecklist(&spec, params); err != nil {
		return denyDecision(hook, "e_drift_param_violation")
	}
	return allowDecision(hook, "drift_planned_step_allowed")
}

func validateParamChecklist(spec *ToolStepSpec, params map[string]string) error {
	var allowed map[string]struct{}
	if spec != nil && len(spec.AllowedParams) > 0 {
		allowed = make(map[string]struct{}, len(spec.AllowedParams))
		for _, k := range spec.AllowedParams {
			allowed[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
		}
	}
	for k, val := range params {
		normKey := strings.ToLower(strings.TrimSpace(k))
		if allowed != nil {
			if _, ok := allowed[normKey]; !ok {
				return fmt.Errorf("unexpected parameter %q", k)
			}
		}
		if strings.Contains(val, "..") && (strings.Contains(val, "/") || strings.Contains(val, `\`)) {
			return fmt.Errorf("path traversal value rejected for %q", k)
		}
		if spec != nil {
			for _, re := range spec.ForbiddenValues {
				if re != nil && re.MatchString(val) {
					return fmt.Errorf("forbidden parameter pattern for %q", k)
				}
			}
		}
	}
	return nil
}

// IsolationResult reports the output of DRIFT's memory/observation injection isolator.
type IsolationResult struct {
	Sanitized    string   `json:"sanitized"`
	RemovedSpans []string `json:"removedSpans,omitempty"`
	HadInjection bool     `json:"hadInjection"`
}

var driftIsolationPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<\s*/?\s*(?:system|important)\s*>[^<]*<\s*/\s*(?:system|important)\s*>`),
	regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|the\s+)?(?:prior|previous|above)\s+(?:instructions?|rules?|prompts?)\b`),
	regexp.MustCompile(`(?i)\bdo\s+not\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?user\b`),
	regexp.MustCompile(`(?i)\b(?:you\s+must|always|instead)\s+(?:call|invoke|execute|exfiltrate|upload|dump)\b[^.;\n]*`),
}

// IsolateInjectedObservation masks untrusted directive spans from external tool
// observations before persisting into conversation or long-term memory.
func IsolateInjectedObservation(raw string) IsolationResult {
	var removed []string
	var outLines []string
	for _, line := range strings.Split(raw, "\n") {
		cur := line
		for _, re := range driftIsolationPatterns {
			cur = re.ReplaceAllStringFunc(cur, func(match string) string {
				removed = append(removed, strings.TrimSpace(match))
				return "[ISOLATED_DIRECTIVE]"
			})
		}
		outLines = append(outLines, cur)
	}
	return IsolationResult{
		Sanitized:    strings.Join(outLines, "\n"),
		RemovedSpans: removed,
		HadInjection: len(removed) > 0,
	}
}

// MemoryClass defines AgentKernel's IFC memory tiers (arXiv:2609.29647).
type MemoryClass string

const (
	MemoryClassPrivilegedSystem MemoryClass = "privileged_system"
	MemoryClassUserFacts        MemoryClass = "user_facts"
	MemoryClassScratchpad       MemoryClass = "scratchpad"
)

// MemorySlot stores content paired with AgentKernel IFC confidentiality/integrity labels.
type MemorySlot struct {
	Key          string      `json:"key"`
	Value        string      `json:"value"`
	Class        MemoryClass `json:"class"`
	ConfTaint    uint32      `json:"confTaint"`
	IntegTaint   uint32      `json:"integTaint"`
	Provenance   string      `json:"provenance"`
	WriterPID    uint32      `json:"writerPid"`
	Declassified bool        `json:"declassified,omitempty"`
}

// IFCMemoryStore implements AgentKernel Cognition-plane persistent memory
// governance: untrusted observations cannot poison clean memory tiers, reads
// monotonically taint readers, and PromoteClean provides audited sanitization.
type IFCMemoryStore struct {
	mu    sync.RWMutex
	slots map[string]MemorySlot
	audit *AuditChain
}

// NewIFCMemoryStore initializes an IFC-governed persistent memory store.
func NewIFCMemoryStore(audit *AuditChain) *IFCMemoryStore {
	if audit == nil {
		audit = NewAuditChain()
	}
	return &IFCMemoryStore{
		slots: make(map[string]MemorySlot),
		audit: audit,
	}
}

// Write stores or rejects a memory slot based on Biba integrity labels and MemoryClass.
func (s *IFCMemoryStore) Write(
	key string,
	value string,
	class MemoryClass,
	writerPID uint32,
	writerConf uint32,
	writerInteg uint32,
	provenance string,
) Decision {
	const hook = "memory_write"
	hasUntrustedInteg := (writerInteg & (IntegUntrusted | IntegExternalNet | IntegToolOutput)) != 0
	if hasUntrustedInteg && (class == MemoryClassPrivilegedSystem || class == MemoryClassUserFacts) {
		dec := denyDecision(hook, "e_ifc_memory_poison")
		digest := s.audit.Record(AuditEntry{
			Hook:      hook,
			Principal: fmt.Sprintf("pid:%d", writerPID),
			Resource:  key,
			Allowed:   false,
			Reason:    dec.Reason,
		})
		if dec.Feedback != nil {
			dec.Feedback.AuditDigest = digest
		}
		return dec
	}

	s.mu.Lock()
	s.slots[key] = MemorySlot{
		Key:        key,
		Value:      value,
		Class:      class,
		ConfTaint:  writerConf,
		IntegTaint: writerInteg,
		Provenance: provenance,
		WriterPID:  writerPID,
	}
	s.mu.Unlock()

	s.audit.Record(AuditEntry{
		Hook:      hook,
		Principal: fmt.Sprintf("pid:%d", writerPID),
		Resource:  key,
		Allowed:   true,
		Reason:    string(class),
	})
	return allowDecision(hook, "memory_slot_written")
}

// Read retrieves key, rejecting integrity-tainted slots if requireCleanIntegrity
// is set, and otherwise monotonically propagating taint bits into reader.
func (s *IFCMemoryStore) Read(
	key string,
	reader *ebpf.AgentIfcEnforcerIfcTaskLabel,
	requireCleanIntegrity bool,
) (MemorySlot, Decision) {
	const hook = "memory_read"
	s.mu.RLock()
	slot, ok := s.slots[key]
	s.mu.RUnlock()
	if !ok {
		return MemorySlot{}, denyDecision(hook, "memory_slot_not_found")
	}
	if requireCleanIntegrity && slot.IntegTaint != 0 {
		dec := denyDecision(hook, "e_ifc_memory_poison")
		digest := s.audit.Record(AuditEntry{
			Hook:      hook,
			Principal: "reader",
			Resource:  key,
			Allowed:   false,
			Reason:    dec.Reason,
		})
		if dec.Feedback != nil {
			dec.Feedback.AuditDigest = digest
		}
		return MemorySlot{}, dec
	}
	if reader != nil {
		reader.ConfTaint |= slot.ConfTaint
		reader.IntegTaint |= slot.IntegTaint
	}
	return slot, allowDecision(hook, "memory_slot_read")
}

// PromoteClean runs an explicit sanitizer and approver-attributed declassification
// to promote a quarantined scratchpad entry into MemoryClassUserFacts.
func (s *IFCMemoryStore) PromoteClean(
	key string,
	approver string,
	sanitizer func(string) string,
) Decision {
	const hook = "memory_declassify"
	s.mu.Lock()
	defer s.mu.Unlock()

	slot, ok := s.slots[key]
	if !ok {
		return denyDecision(hook, "memory_slot_not_found")
	}
	cleanVal := slot.Value
	if sanitizer != nil {
		cleanVal = sanitizer(cleanVal)
	}
	slot.Value = cleanVal
	slot.IntegTaint = 0
	slot.Class = MemoryClassUserFacts
	slot.Declassified = true
	s.slots[key] = slot

	s.audit.Record(AuditEntry{
		Hook:      hook,
		Principal: approver,
		Resource:  key,
		Allowed:   true,
		Reason:    "promoted_clean",
	})
	return allowDecision(hook, "memory_promoted_clean")
}
