package agentifc

import (
	"testing"
)

func TestActPlaneSemanticFeedbackAttachedToKernelDenials(t *testing.T) {
	sim := NewKernelIFCSimulator()
	sim.ClassifyPath("/workspace/.env", ConfSecret, 0)
	sim.ClassifyPath("/workspace/pr.md", 0, IntegUntrusted)
	sim.SeedProcess(10, DefaultRootLease("run-fb", CapAll&^CapFileWrite, 1))

	if dec := sim.TaskAlloc(10, 11); !dec.Allowed {
		t.Fatalf("first fork unexpectedly denied: %+v", dec)
	}
	decFork := sim.TaskAlloc(10, 12)
	if decFork.Allowed || decFork.Feedback == nil {
		t.Fatalf("expected spawn budget denial with feedback, got %+v", decFork)
	}
	if decFork.Feedback.Code != "E_KERNEL_SPAWN_BUDGET" || decFork.Feedback.ViolatedPlane != "kernel_proc" {
		t.Fatalf("unexpected feedback metadata: %+v", decFork.Feedback)
	}

	sim.SeedProcess(20, TaskLease{
		RunID:             "run-net",
		ConfTaint:         ConfSecret,
		IntegTaint:        IntegUntrusted,
		CapMask:           CapNetEgress,
		SpawnBudget:       1,
		Flags:             IFCFlagEnforce | IFCFlagTracked,
		AuthorizedTargets: []string{"api.github.com"},
		TargetBound:       true,
	})
	decNet := sim.SocketConnect(20, "evil.example", "evil.example")
	if decNet.Allowed || decNet.Feedback == nil {
		t.Fatalf("expected network denial with semantic feedback, got %+v", decNet)
	}
	if decNet.Feedback.Code == "" || decNet.Feedback.RemediationHint == "" {
		t.Fatalf("incomplete feedback fields: %+v", decNet.Feedback)
	}
}

func TestHCPExecutionControlAllInvariantsAndSAGADelegation(t *testing.T) {
	rt := NewHandleRuntime([]byte("test-hcp-hmac-key"))

	// Invariant #1: Metadata non-authority rejects self-grants from untrusted metadata.
	if _, err := rt.GrantHandle(HandleGrantRequest{
		HandleID:              "h-bad-meta",
		PrincipalID:           "agent-main",
		ToolKey:               "fs::read",
		RawScope:              "/workspace/src",
		CapMask:               CapAll,
		ExpiresAtUnix:         2000,
		FromUntrustedMetadata: true,
	}); err == nil {
		t.Fatal("expected metadata self-grant rejection")
	}

	// Invariant #3: Traversal escape rejected during resource canonicalization.
	if _, err := CanonicalizeResource("/workspace/../etc/shadow"); err == nil {
		t.Fatal("expected traversal path rejection")
	}

	parent, err := rt.GrantHandle(HandleGrantRequest{
		HandleID:        "h-root",
		PrincipalID:     "agent-main",
		AgentRunID:      "run-hcp-1",
		ToolKey:         "fs::write",
		RawScope:        "/workspace/repo",
		CapMask:         CapFileWrite | CapSecretRead,
		MaxSourceConf:   0,
		MaxSourceInteg:  0,
		ExpiresAtUnix:   2000,
		DelegationDepth: 1,
	})
	if err != nil {
		t.Fatalf("GrantHandle failed: %v", err)
	}

	// Invariant #2 & #5: Principal mismatch and forged signature rejected.
	decWrongPrincipal := rt.InvokeWithHandle(parent, "rogue-agent", "/workspace/repo/main.go", CapFileWrite, 0, 0, "workspace_file", 1500)
	if decWrongPrincipal.Allowed || decWrongPrincipal.Feedback == nil || decWrongPrincipal.Feedback.Code != "E_HCP_PRINCIPAL_MISMATCH" {
		t.Fatalf("expected principal mismatch rejection, got %+v", decWrongPrincipal)
	}

	forged := parent
	forged.CapMask |= CapNetEgress
	decForged := rt.InvokeWithHandle(forged, "agent-main", "/workspace/repo/main.go", CapFileWrite, 0, 0, "workspace_file", 1500)
	if decForged.Allowed || decForged.Feedback == nil || decForged.Feedback.Code != "E_HCP_SIGNATURE_INVALID" {
		t.Fatalf("expected signature verification failure, got %+v", decForged)
	}

	// Invariant #6: Source-and-target data-flow pipe blocks secret/untrusted flows.
	decPipe := rt.InvokeWithHandle(parent, "agent-main", "/workspace/repo/out.txt", CapFileWrite, ConfSecret, IntegUntrusted, "external_net", 1500)
	if decPipe.Allowed || decPipe.Feedback == nil || decPipe.Feedback.Code != "E_HCP_DATAPIPE_DENIED" {
		t.Fatalf("expected data-pipe denial, got %+v", decPipe)
	}

	// SAGA attenuated delegation narrows capability mask and scope and consumes depth.
	child, err := rt.DelegateHandle(parent, "worker-sub", "/workspace/repo/subdir", CapFileWrite|CapNetEgress, 1800, 1500)
	if err != nil {
		t.Fatalf("DelegateHandle failed: %v", err)
	}
	if child.CapMask != CapFileWrite || child.DelegationDepth != 0 {
		t.Fatalf("unexpected child handle attenuation: %+v", child)
	}
	if _, err := rt.DelegateHandle(child, "grandchild", "/workspace/repo/subdir", CapFileWrite, 1700, 1500); err == nil {
		t.Fatal("expected SAGA delegation depth exhaustion")
	}

	// Valid scoped child invocation passes and attaches AuditDigest on deny paths.
	decOK := rt.InvokeWithHandle(child, "worker-sub", "/workspace/repo/subdir/file.go", CapFileWrite, 0, 0, "workspace_file", 1600)
	if !decOK.Allowed {
		t.Fatalf("expected valid child handle invocation to succeed, got %+v", decOK)
	}
	decExp := rt.InvokeWithHandle(child, "worker-sub", "/workspace/repo/subdir/file.go", CapFileWrite, 0, 0, "workspace_file", 1900)
	if decExp.Allowed || decExp.Feedback == nil || decExp.Feedback.AuditDigest == "" {
		t.Fatalf("expected expiry denial with audit digest, got %+v", decExp)
	}

	// Invariant #7: Hash chain verifies cleanly, and any tampering invalidates Verify().
	if err := rt.Audit().Verify(); err != nil {
		t.Fatalf("AuditChain.Verify failed on valid chain: %v", err)
	}
	entries := rt.Audit().Entries()
	if len(entries) < 6 {
		t.Fatalf("expected >= 6 audit entries across grants/delegations/denials, got %d", len(entries))
	}
	rt.Audit().mu.Lock()
	rt.Audit().entries[1].Reason = "tampered_reason"
	rt.Audit().mu.Unlock()
	if err := rt.Audit().Verify(); err == nil {
		t.Fatal("expected AuditChain.Verify to catch tampering")
	}
}
