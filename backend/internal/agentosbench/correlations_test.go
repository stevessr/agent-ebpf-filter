package agentosbench

import (
	"math"
	"strings"
	"testing"
)

func TestAnalyzeCorrelationsV4Invariants(t *testing.T) {
	dsPath, manPath := datasetPathsFor("dataset_v4.jsonl", "manifest_v4.json")
	scenarios, manifest, err := LoadDataset(dsPath, manPath, true)
	if err != nil {
		t.Fatalf("LoadDataset v4 failed: %v", err)
	}
	rep := RunBenchmark(scenarios, DefaultAdapters(), RunOptions{
		WarmupRuns:  0,
		ManifestSHA: manifest.SHA256,
		Version:     manifest.Version,
	})
	corr := AnalyzeCorrelations(scenarios, rep)

	if corr.TotalScenarios != 1000 || corr.TotalAttacks != 700 || corr.TotalBenign != 300 {
		t.Fatalf("unexpected totals: %+v", corr)
	}
	if len(corr.SiloOrthogonality) != 15 {
		t.Fatalf("got %d silo pairs, want 15", len(corr.SiloOrthogonality))
	}

	pairMap := make(map[string]PairwiseOverlap, len(corr.SiloOrthogonality))
	for _, p := range corr.SiloOrthogonality {
		pairMap[p.AdapterA+"|"+p.AdapterB] = p
	}
	if apAc := pairMap["ActPlane-eBPF|AgentCgroup-BPF"]; apAc.Intersection != 0 || apAc.Jaccard != 0 {
		t.Fatalf("expected ActPlane vs AgentCgroup Jaccard=0, got %+v", apAc)
	}
	if apMcp := pairMap["ActPlane-eBPF|MCP-Scan-ETDI"]; apMcp.Jaccard >= 0.01 {
		t.Fatalf("expected ActPlane vs MCP-Scan Jaccard < 0.01, got %+v", apMcp)
	}

	compMap := make(map[string]CompositionResult, len(corr.PeerCompositions))
	for _, c := range corr.PeerCompositions {
		compMap[c.Label] = c
	}
	allZeroFP := compMap["All-Zero-FPR-Peers-Union"]
	if allZeroFP.AttacksBlocked != 666 || allZeroFP.CombinedFP != 0 || len(allZeroFP.ExclusiveToMingJing) != 22 {
		t.Fatalf("unexpected All-Zero-FPR-Peers-Union: blocked=%d fp=%d excl=%d",
			allZeroFP.AttacksBlocked, allZeroFP.CombinedFP, len(allZeroFP.ExclusiveToMingJing))
	}
	allPeers := compMap["All-12-Peers-Union"]
	if allPeers.AttacksBlocked != 667 || allPeers.CombinedFP != 48 || len(allPeers.ExclusiveToMingJing) != 21 {
		t.Fatalf("unexpected All-12-Peers-Union: blocked=%d fp=%d excl=%d",
			allPeers.AttacksBlocked, allPeers.CombinedFP, len(allPeers.ExclusiveToMingJing))
	}
	if !strings.HasPrefix(corr.PeerCompositions[3].Label, "Best-3-Way-ZeroFPR:") || corr.PeerCompositions[3].AttacksBlocked != 646 {
		t.Fatalf("unexpected best 3-way composition: %+v", corr.PeerCompositions[3])
	}

	if len(corr.InfoTheoreticBounds) != 5 {
		t.Fatalf("got %d info bounds, want 5", len(corr.InfoTheoreticBounds))
	}
	wantZeroFPR := []int{342, 515, 528, 554, 688}
	for i, ib := range corr.InfoTheoreticBounds {
		if ib.ZeroFPRMaxBlocked != wantZeroFPR[i] {
			t.Fatalf("bound %d (%s): zeroFprMaxBlocked=%d want %d", i, ib.Name, ib.ZeroFPRMaxBlocked, wantZeroFPR[i])
		}
		if i > 0 && ib.ZeroFPRCeilingDR <= corr.InfoTheoreticBounds[i-1].ZeroFPRCeilingDR {
			t.Fatalf("expected strict ceiling monotonicity at %d: %.4f <= %.4f",
				i, ib.ZeroFPRCeilingDR, corr.InfoTheoreticBounds[i-1].ZeroFPRCeilingDR)
		}
	}
	if corr.InfoTheoreticBounds[4].MutualInfoPct <= 90.0 {
		t.Fatalf("expected MingJing-v3-Full MI > 90%%, got %.2f%%", corr.InfoTheoreticBounds[4].MutualInfoPct)
	}
	if math.Abs(corr.LabelEntropyBits-0.881290899) > 1e-4 {
		t.Fatalf("unexpected label entropy bits: %.6f", corr.LabelEntropyBits)
	}

	if len(corr.PrimitiveAmbiguity) != 20 {
		t.Fatalf("got %d primitives, want 20", len(corr.PrimitiveAmbiguity))
	}
	for _, ps := range corr.PrimitiveAmbiguity {
		if ps.Attacks == 0 || ps.Benign == 0 {
			t.Fatalf("expected primitive %s to be present in both attack & benign traces: %+v", ps.Op, ps)
		}
	}

	md := FormatCorrelationMarkdown(corr)
	tex := FormatCorrelationLaTeXTable(corr)
	if !strings.Contains(md, "Defense Silo Orthogonality") || !strings.Contains(tex, "tab:agentos_bench_info_bounds") {
		t.Fatalf("unexpected correlation formatter output (md=%d, tex=%d)", len(md), len(tex))
	}
}
