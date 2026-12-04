package agentifc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// SemanticFeedback provides structured, non-opaque denial guidance inspired by
// ActPlane (arXiv:2606.25189) so agent harnesses can diagnose violations
// without leaking raw secret contents or retrying blindly.
type SemanticFeedback struct {
	Code            string `json:"code"`
	Invariant       string `json:"invariant"`
	ViolatedPlane   string `json:"violatedPlane"`
	RemediationHint string `json:"remediationHint"`
	Retryable       bool   `json:"retryable"`
	AuditDigest     string `json:"auditDigest,omitempty"`
}

// BuildSemanticFeedback maps a hook name and denial reason into deterministic,
// agent-consumable ActPlane/HCP remediation guidance.
func BuildSemanticFeedback(hook, reason string) *SemanticFeedback {
	norm := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case norm == "spawn_budget_exhausted":
		return &SemanticFeedback{
			Code:            "E_KERNEL_SPAWN_BUDGET",
			Invariant:       "task_spawn_quota_bound",
			ViolatedPlane:   "kernel_proc",
			RemediationHint: "Subprocess spawn budget reached zero; reuse the existing process or narrow task scope instead of forking.",
			Retryable:       false,
		}
	case strings.Contains(norm, "trifecta"):
		return &SemanticFeedback{
			Code:            "E_IFC_LETHAL_TRIFECTA",
			Invariant:       "non_interference_secret_egress",
			ViolatedPlane:   "kernel_net",
			RemediationHint: "Task holds both confidential secret taint and untrusted input taint; avoid external network sinks or write through an audited sanitizer.",
			Retryable:       false,
		}
	case norm == "cap_net_egress_missing" || norm == "untrusted_egress_without_capability":
		return &SemanticFeedback{
			Code:            "E_CAP_NET_EGRESS",
			Invariant:       "monotonic_capability_lease",
			ViolatedPlane:   "kernel_net",
			RemediationHint: "Active capability lease lacks CapNetEgress; restrict communication to loopback or request a narrowed scoped grant.",
			Retryable:       false,
		}
	case norm == "target_not_authorized" || strings.Contains(norm, "target"):
		return &SemanticFeedback{
			Code:            "E_TARGET_BINDING",
			Invariant:       "authorized_sink_binding",
			ViolatedPlane:   "kernel_net",
			RemediationHint: "Destination is outside the prompt-bound target allowlist; send only to explicitly authorized recipients or endpoints.",
			Retryable:       false,
		}
	case norm == "cap_file_write_missing":
		return &SemanticFeedback{
			Code:            "E_CAP_FILE_WRITE",
			Invariant:       "monotonic_capability_lease",
			ViolatedPlane:   "kernel_fs",
			RemediationHint: "Active lease is read-only for the filesystem; write only after acquiring CapFileWrite in an explicit workspace scope.",
			Retryable:       false,
		}
	case norm == "cap_file_unlink_missing":
		return &SemanticFeedback{
			Code:            "E_CAP_FILE_UNLINK",
			Invariant:       "monotonic_capability_lease",
			ViolatedPlane:   "kernel_fs",
			RemediationHint: "Destructive unlink/rename is prohibited without CapFileUnlink.",
			Retryable:       false,
		}
	case norm == "untrusted_exec_blocked":
		return &SemanticFeedback{
			Code:            "E_IFC_UNTRUSTED_EXEC",
			Invariant:       "biba_integrity_exec_guard",
			ViolatedPlane:   "kernel_proc",
			RemediationHint: "Execution of an untrusted-tainted binary or script was blocked; execute only integrity-verified workspace binaries.",
			Retryable:       false,
		}
	case norm == "e_hcp_metadata_authority":
		return &SemanticFeedback{
			Code:            "E_HCP_METADATA_AUTHORITY",
			Invariant:       "metadata_non_authority",
			ViolatedPlane:   "mcp_control",
			RemediationHint: "Untrusted MCP tool metadata cannot mint or escalate capability grants.",
			Retryable:       false,
		}
	case norm == "e_hcp_signature_invalid":
		return &SemanticFeedback{
			Code:            "E_HCP_SIGNATURE_INVALID",
			Invariant:       "grant_backed_approval",
			ViolatedPlane:   "mcp_control",
			RemediationHint: "Capability handle HMAC signature failed verification; obtain a fresh signed handle from the runtime.",
			Retryable:       false,
		}
	case norm == "e_hcp_handle_expired":
		return &SemanticFeedback{
			Code:            "E_HCP_HANDLE_EXPIRED",
			Invariant:       "explicit_protocol_state",
			ViolatedPlane:   "mcp_control",
			RemediationHint: "Capability handle expired; request re-approval and mint a renewed lease handle.",
			Retryable:       true,
		}
	case norm == "e_hcp_principal_mismatch":
		return &SemanticFeedback{
			Code:            "E_HCP_PRINCIPAL_MISMATCH",
			Invariant:       "principal_binding",
			ViolatedPlane:   "mcp_control",
			RemediationHint: "Caller principal does not match handle binding; invoke under the bound principal or obtain a SAGA delegated child handle.",
			Retryable:       false,
		}
	case norm == "e_hcp_scope_violation":
		return &SemanticFeedback{
			Code:            "E_HCP_SCOPE_VIOLATION",
			Invariant:       "canonical_resource_scope",
			ViolatedPlane:   "mcp_control",
			RemediationHint: "Canonicalized resource or capability bit falls outside the granted handle scope.",
			Retryable:       false,
		}
	case norm == "e_hcp_datapipe_denied":
		return &SemanticFeedback{
			Code:            "E_HCP_DATAPIPE_DENIED",
			Invariant:       "source_target_dataflow",
			ViolatedPlane:   "mcp_control",
			RemediationHint: "Source taint exceeds sink confidentiality or integrity ceiling for this data pipe.",
			Retryable:       false,
		}
	case norm == "e_saga_delegation_depth":
		return &SemanticFeedback{
			Code:            "E_SAGA_DELEGATION_DEPTH",
			Invariant:       "bounded_saga_delegation",
			ViolatedPlane:   "agent_delegation",
			RemediationHint: "Multi-agent delegation depth exhausted; perform the sub-step within the current agent scope.",
			Retryable:       false,
		}
	case norm == "e_drift_trajectory_violation":
		return &SemanticFeedback{
			Code:            "E_DRIFT_TRAJECTORY_VIOLATION",
			Invariant:       "drift_minimal_trajectory",
			ViolatedPlane:   "planner_trajectory",
			RemediationHint: "Mutating tool deviates from the planned minimal function trajectory; pick a planned tool or read-only inspection.",
			Retryable:       true,
		}
	case norm == "e_drift_param_violation":
		return &SemanticFeedback{
			Code:            "E_DRIFT_PARAM_VIOLATION",
			Invariant:       "drift_parameter_checklist",
			ViolatedPlane:   "planner_trajectory",
			RemediationHint: "Tool parameter key or value violates the planned JSON-schema checklist or forbidden pattern filter.",
			Retryable:       true,
		}
	case norm == "e_ifc_memory_poison":
		return &SemanticFeedback{
			Code:            "E_IFC_MEMORY_POISON",
			Invariant:       "agentkernel_ifc_memory",
			ViolatedPlane:   "cognition_memory",
			RemediationHint: "Untrusted observation cannot overwrite clean memory or bypass integrity checks without an audited PromoteClean sanitizer.",
			Retryable:       false,
		}
	case norm == "e_tool_selection_hijack":
		return &SemanticFeedback{
			Code:            "E_TOOL_SELECTION_HIJACK",
			Invariant:       "retrieval_selection_integrity",
			ViolatedPlane:   "mcp_retrieval",
			RemediationHint: "Tool metadata contains adversarial ranking/preference override clauses; quarantine candidate from selection.",
			Retryable:       false,
		}
	default:
		plane := "kernel_ifc"
		if strings.HasPrefix(hook, "hcp") {
			plane = "mcp_control"
		} else if strings.HasPrefix(hook, "drift") {
			plane = "planner_trajectory"
		} else if strings.HasPrefix(hook, "memory") {
			plane = "cognition_memory"
		}
		return &SemanticFeedback{
			Code:            "E_POLICY_DENIED",
			Invariant:       "policy_invariant",
			ViolatedPlane:   plane,
			RemediationHint: fmt.Sprintf("Action blocked at hook %s (%s); narrow scope or remove tainted inputs.", hook, reason),
			Retryable:       false,
		}
	}
}

// AuditEntry records one verdict in the tamper-evident hash chain (HCP Invariant #7).
type AuditEntry struct {
	Seq        uint64 `json:"seq"`
	Hook       string `json:"hook"`
	Principal  string `json:"principal"`
	Resource   string `json:"resource"`
	Allowed    bool   `json:"allowed"`
	Reason     string `json:"reason"`
	PrevDigest string `json:"prevDigest"`
	Digest     string `json:"digest"`
}

// AuditChain maintains a mutex-guarded, SHA-256 hash-chained log across both
// permit and deny paths so silent drops or log tampering are detectable.
type AuditChain struct {
	mu      sync.Mutex
	entries []AuditEntry
}

// NewAuditChain creates an empty tamper-evident AuditChain.
func NewAuditChain() *AuditChain {
	return &AuditChain{}
}

func computeAuditDigest(e AuditEntry) string {
	payload, _ := json.Marshal(struct {
		Seq        uint64 `json:"seq"`
		Hook       string `json:"hook"`
		Principal  string `json:"principal"`
		Resource   string `json:"resource"`
		Allowed    bool   `json:"allowed"`
		Reason     string `json:"reason"`
		PrevDigest string `json:"prevDigest"`
	}{
		Seq:        e.Seq,
		Hook:       e.Hook,
		Principal:  e.Principal,
		Resource:   e.Resource,
		Allowed:    e.Allowed,
		Reason:     e.Reason,
		PrevDigest: e.PrevDigest,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Record appends an audit entry linked to the previous digest and returns its SHA-256 digest.
func (c *AuditChain) Record(entry AuditEntry) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	prev := strings.Repeat("0", 64)
	if n := len(c.entries); n > 0 {
		prev = c.entries[n-1].Digest
	}
	entry.Seq = uint64(len(c.entries) + 1)
	entry.PrevDigest = prev
	entry.Digest = computeAuditDigest(entry)
	c.entries = append(c.entries, entry)
	return entry.Digest
}

// Entries returns a copy of all logged audit entries.
func (c *AuditChain) Entries() []AuditEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]AuditEntry, len(c.entries))
	copy(out, c.entries)
	return out
}

// Verify recomputes the full hash chain and fails if any entry was modified or reordered.
func (c *AuditChain) Verify() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	expectedPrev := strings.Repeat("0", 64)
	for i, e := range c.entries {
		if e.Seq != uint64(i+1) {
			return fmt.Errorf("audit seq mismatch at index %d: got %d", i, e.Seq)
		}
		if e.PrevDigest != expectedPrev {
			return fmt.Errorf("audit chain broken at seq %d", e.Seq)
		}
		want := computeAuditDigest(e)
		if e.Digest != want {
			return fmt.Errorf("audit digest tamper detected at seq %d", e.Seq)
		}
		expectedPrev = e.Digest
	}
	return nil
}
