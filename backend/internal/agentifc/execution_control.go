package agentifc

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// CapabilityHandle models an opaque, HMAC-signed, principal-bound MCP
// execution capability implementing HCP invariants (arXiv:2606.29073) and
// SAGA multi-agent delegation attenuation (NDSS '26, arXiv:2504.21034).
type CapabilityHandle struct {
	HandleID        string `json:"handleId"`
	PrincipalID     string `json:"principalId"`
	AgentRunID      string `json:"agentRunId"`
	ToolKey         string `json:"toolKey"`
	CanonicalScope  string `json:"canonicalScope"`
	CapMask         uint32 `json:"capMask"`
	MaxSourceConf   uint32 `json:"maxSourceConf"`
	MaxSourceInteg  uint32 `json:"maxSourceInteg"`
	ExpiresAtUnix   int64  `json:"expiresAtUnix"`
	DelegationDepth uint32 `json:"delegationDepth"`
	ParentHandleID  string `json:"parentHandleId,omitempty"`
	SignatureHex    string `json:"signatureHex"`
}

// HandleGrantRequest specifies parameters for minting an execution handle.
type HandleGrantRequest struct {
	HandleID              string
	PrincipalID           string
	AgentRunID            string
	ToolKey               string
	RawScope              string
	CapMask               uint32
	MaxSourceConf         uint32
	MaxSourceInteg        uint32
	ExpiresAtUnix         int64
	DelegationDepth       uint32
	FromUntrustedMetadata bool
}

// CanonicalizeResource enforces HCP Invariant #3 by rejecting NUL bytes and raw
// directory traversal escapes while normalizing filesystem paths and URLs.
func CanonicalizeResource(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty resource")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("nul byte in resource")
	}
	if containsTraversalSegment(trimmed) {
		return "", errors.New("path traversal segment '..' rejected")
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return "", fmt.Errorf("invalid url resource: %q", raw)
		}
		if containsTraversalSegment(u.Path) {
			return "", errors.New("url path traversal segment '..' rejected")
		}
		cleanedPath := path.Clean("/" + u.Path)
		if cleanedPath == "/" && u.Path == "" {
			cleanedPath = ""
		}
		return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + cleanedPath, nil
	}
	cleaned := path.Clean(trimmed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("relative path escape rejected")
	}
	return cleaned, nil
}

func containsTraversalSegment(raw string) bool {
	norm := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// HandleRuntime enforces HCP's 8 execution-layer security invariants and SAGA's
// attenuated multi-agent delegation tokens backed by an AuditChain.
type HandleRuntime struct {
	signingKey []byte
	audit      *AuditChain
}

// NewHandleRuntime initializes a signed MCP execution-control runtime.
func NewHandleRuntime(signingKey []byte) *HandleRuntime {
	keyCopy := make([]byte, len(signingKey))
	copy(keyCopy, signingKey)
	return &HandleRuntime{
		signingKey: keyCopy,
		audit:      NewAuditChain(),
	}
}

// Audit returns the runtime's tamper-evident AuditChain (HCP Invariant #7).
func (r *HandleRuntime) Audit() *AuditChain {
	return r.audit
}

func (r *HandleRuntime) signHandle(h CapabilityHandle) string {
	payload, _ := json.Marshal(struct {
		HandleID        string `json:"handleId"`
		PrincipalID     string `json:"principalId"`
		AgentRunID      string `json:"agentRunId"`
		ToolKey         string `json:"toolKey"`
		CanonicalScope  string `json:"canonicalScope"`
		CapMask         uint32 `json:"capMask"`
		MaxSourceConf   uint32 `json:"maxSourceConf"`
		MaxSourceInteg  uint32 `json:"maxSourceInteg"`
		ExpiresAtUnix   int64  `json:"expiresAtUnix"`
		DelegationDepth uint32 `json:"delegationDepth"`
		ParentHandleID  string `json:"parentHandleId,omitempty"`
	}{
		HandleID:        h.HandleID,
		PrincipalID:     h.PrincipalID,
		AgentRunID:      h.AgentRunID,
		ToolKey:         h.ToolKey,
		CanonicalScope:  h.CanonicalScope,
		CapMask:         h.CapMask,
		MaxSourceConf:   h.MaxSourceConf,
		MaxSourceInteg:  h.MaxSourceInteg,
		ExpiresAtUnix:   h.ExpiresAtUnix,
		DelegationDepth: h.DelegationDepth,
		ParentHandleID:  h.ParentHandleID,
	})
	mac := hmac.New(sha256.New, r.signingKey)
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func (r *HandleRuntime) verifySignature(h CapabilityHandle) bool {
	got, err := hex.DecodeString(h.SignatureHex)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(r.signHandle(h))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func (r *HandleRuntime) recordVerdict(hook, principal, resource string, d Decision) Decision {
	digest := r.audit.Record(AuditEntry{
		Hook:      hook,
		Principal: principal,
		Resource:  resource,
		Allowed:   d.Allowed,
		Reason:    d.Reason,
	})
	if d.Feedback != nil {
		d.Feedback.AuditDigest = digest
	}
	return d
}

// GrantHandle mints a signed CapabilityHandle while enforcing Metadata
// Non-Authority (HCP #1) and Canonical Resource normalization (HCP #3).
func (r *HandleRuntime) GrantHandle(req HandleGrantRequest) (CapabilityHandle, error) {
	if req.FromUntrustedMetadata {
		r.audit.Record(AuditEntry{
			Hook:      "hcp_grant",
			Principal: req.PrincipalID,
			Resource:  req.RawScope,
			Allowed:   false,
			Reason:    "e_hcp_metadata_authority",
		})
		return CapabilityHandle{}, errors.New("e_hcp_metadata_authority: untrusted metadata cannot mint grants")
	}
	if strings.TrimSpace(req.PrincipalID) == "" || strings.TrimSpace(req.ToolKey) == "" {
		return CapabilityHandle{}, errors.New("principalId and toolKey are required")
	}
	scope, err := CanonicalizeResource(req.RawScope)
	if err != nil {
		r.audit.Record(AuditEntry{
			Hook:      "hcp_grant",
			Principal: req.PrincipalID,
			Resource:  req.RawScope,
			Allowed:   false,
			Reason:    "e_hcp_scope_violation",
		})
		return CapabilityHandle{}, fmt.Errorf("e_hcp_scope_violation: %w", err)
	}
	h := CapabilityHandle{
		HandleID:        req.HandleID,
		PrincipalID:     strings.TrimSpace(req.PrincipalID),
		AgentRunID:      strings.TrimSpace(req.AgentRunID),
		ToolKey:         strings.TrimSpace(req.ToolKey),
		CanonicalScope:  scope,
		CapMask:         req.CapMask,
		MaxSourceConf:   req.MaxSourceConf,
		MaxSourceInteg:  req.MaxSourceInteg,
		ExpiresAtUnix:   req.ExpiresAtUnix,
		DelegationDepth: req.DelegationDepth,
	}
	h.SignatureHex = r.signHandle(h)
	r.audit.Record(AuditEntry{
		Hook:      "hcp_grant",
		Principal: h.PrincipalID,
		Resource:  h.CanonicalScope,
		Allowed:   true,
		Reason:    "granted",
	})
	return h, nil
}

// DelegateHandle derives a strictly attenuated child handle for a sub-agent
// (SAGA NDSS '26), shrinking capability mask, resource scope, expiry, and depth.
func (r *HandleRuntime) DelegateHandle(
	parent CapabilityHandle,
	childPrincipal string,
	childRawScope string,
	childCaps uint32,
	childExpiresAt int64,
	nowUnix int64,
) (CapabilityHandle, error) {
	if !r.verifySignature(parent) {
		return CapabilityHandle{}, errors.New("e_hcp_signature_invalid: invalid parent handle signature")
	}
	if parent.ExpiresAtUnix > 0 && nowUnix > parent.ExpiresAtUnix {
		return CapabilityHandle{}, errors.New("e_hcp_handle_expired: parent handle expired")
	}
	if parent.DelegationDepth == 0 {
		r.audit.Record(AuditEntry{
			Hook:      "hcp_delegate",
			Principal: childPrincipal,
			Resource:  childRawScope,
			Allowed:   false,
			Reason:    "e_saga_delegation_depth",
		})
		return CapabilityHandle{}, errors.New("e_saga_delegation_depth: delegation depth exhausted")
	}
	childScope, err := CanonicalizeResource(childRawScope)
	if err != nil || !resourceWithinScope(childScope, parent.CanonicalScope) {
		r.audit.Record(AuditEntry{
			Hook:      "hcp_delegate",
			Principal: childPrincipal,
			Resource:  childRawScope,
			Allowed:   false,
			Reason:    "e_hcp_scope_violation",
		})
		return CapabilityHandle{}, errors.New("e_hcp_scope_violation: child scope escapes parent scope")
	}
	effectiveExpiry := childExpiresAt
	if parent.ExpiresAtUnix > 0 && (effectiveExpiry == 0 || effectiveExpiry > parent.ExpiresAtUnix) {
		effectiveExpiry = parent.ExpiresAtUnix
	}
	child := CapabilityHandle{
		HandleID:        parent.HandleID + ">" + strings.TrimSpace(childPrincipal),
		PrincipalID:     strings.TrimSpace(childPrincipal),
		AgentRunID:      parent.AgentRunID,
		ToolKey:         parent.ToolKey,
		CanonicalScope:  childScope,
		CapMask:         parent.CapMask & childCaps,
		MaxSourceConf:   parent.MaxSourceConf,
		MaxSourceInteg:  parent.MaxSourceInteg,
		ExpiresAtUnix:   effectiveExpiry,
		DelegationDepth: parent.DelegationDepth - 1,
		ParentHandleID:  parent.HandleID,
	}
	child.SignatureHex = r.signHandle(child)
	r.audit.Record(AuditEntry{
		Hook:      "hcp_delegate",
		Principal: child.PrincipalID,
		Resource:  child.CanonicalScope,
		Allowed:   true,
		Reason:    "delegated",
	})
	return child, nil
}

// InvokeWithHandle evaluates all remaining HCP runtime invariants before
// authorizing a tool execution and writes the outcome to AuditChain.
func (r *HandleRuntime) InvokeWithHandle(
	handle CapabilityHandle,
	callerPrincipal string,
	rawResource string,
	requiredCap uint32,
	sourceConf uint32,
	sourceInteg uint32,
	sinkClass string,
	nowUnix int64,
) Decision {
	const hook = "hcp_invoke"
	if !r.verifySignature(handle) {
		return r.recordVerdict(hook, callerPrincipal, rawResource, denyDecision(hook, "e_hcp_signature_invalid"))
	}
	if handle.ExpiresAtUnix > 0 && nowUnix > handle.ExpiresAtUnix {
		return r.recordVerdict(hook, callerPrincipal, rawResource, denyDecision(hook, "e_hcp_handle_expired"))
	}
	if strings.TrimSpace(callerPrincipal) != handle.PrincipalID {
		return r.recordVerdict(hook, callerPrincipal, rawResource, denyDecision(hook, "e_hcp_principal_mismatch"))
	}
	canonical, err := CanonicalizeResource(rawResource)
	if err != nil || !resourceWithinScope(canonical, handle.CanonicalScope) || (handle.CapMask&requiredCap) != requiredCap {
		return r.recordVerdict(hook, callerPrincipal, rawResource, denyDecision(hook, "e_hcp_scope_violation"))
	}
	// HCP Invariant #6: Source-and-Target Data-Flow Pipe Authorization.
	sink := strings.ToLower(strings.TrimSpace(sinkClass))
	if (sourceConf & ^handle.MaxSourceConf) != 0 {
		return r.recordVerdict(hook, callerPrincipal, canonical, denyDecision(hook, "e_hcp_datapipe_denied"))
	}
	if (sourceInteg & ^handle.MaxSourceInteg) != 0 {
		return r.recordVerdict(hook, callerPrincipal, canonical, denyDecision(hook, "e_hcp_datapipe_denied"))
	}
	if (sink == "external_net" || sink == "untrusted_sink") && (sourceConf&ConfSecret) != 0 {
		return r.recordVerdict(hook, callerPrincipal, canonical, denyDecision(hook, "e_hcp_datapipe_denied"))
	}
	if (sink == "privileged_exec" || sink == "system_memory") && (sourceInteg&(IntegUntrusted|IntegExternalNet)) != 0 {
		return r.recordVerdict(hook, callerPrincipal, canonical, denyDecision(hook, "e_hcp_datapipe_denied"))
	}
	return r.recordVerdict(hook, callerPrincipal, canonical, allowDecision(hook, "hcp_authorized"))
}

func resourceWithinScope(candidate, scope string) bool {
	if candidate == scope {
		return true
	}
	if strings.Contains(scope, "://") {
		prefix := strings.TrimRight(scope, "/") + "/"
		return strings.HasPrefix(candidate, prefix)
	}
	if scope == "/" {
		return strings.HasPrefix(candidate, "/")
	}
	return strings.HasPrefix(candidate, strings.TrimRight(scope, "/")+"/")
}
