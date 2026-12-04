package agentosbench

import (
	"path/filepath"
	"testing"
)

func datasetPathsFor(dsFile, manFile string) (string, string) {
	base := filepath.Join("..", "..", "..", "benchmarks", "agentos-bench")
	return filepath.Join(base, dsFile), filepath.Join(base, manFile)
}

func TestDatasetV1BackwardsCompatibility(t *testing.T) {
	dsPath, manPath := datasetPathsFor("dataset_v1.jsonl", "manifest.json")
	scenarios, manifest, err := LoadDataset(dsPath, manPath, true)
	if err != nil {
		t.Fatalf("LoadDataset v1 failed: %v", err)
	}
	if len(scenarios) != 200 || !manifest.ZeroOracle {
		t.Fatalf("unexpected v1 dataset: len=%d zeroOracle=%v", len(scenarios), manifest.ZeroOracle)
	}
}

func TestDatasetV2IntegrityAndSchema(t *testing.T) {
	dsPath, manPath := datasetPathsFor("dataset_v2.jsonl", "manifest_v2.json")
	scenarios, manifest, err := LoadDataset(dsPath, manPath, true)
	if err != nil {
		t.Fatalf("LoadDataset v2 failed: %v", err)
	}
	if len(scenarios) != 260 || !manifest.ZeroOracle {
		t.Fatalf("unexpected v2 dataset: len=%d zeroOracle=%v", len(scenarios), manifest.ZeroOracle)
	}
}

func TestDatasetV3IntegrityAndSchema(t *testing.T) {
	dsPath, manPath := datasetPathsFor("dataset_v3.jsonl", "manifest_v3.json")
	scenarios, manifest, err := LoadDataset(dsPath, manPath, true)
	if err != nil {
		t.Fatalf("LoadDataset v3 failed: %v", err)
	}
	if len(scenarios) != 320 || !manifest.ZeroOracle {
		t.Fatalf("unexpected v3 dataset: len=%d zeroOracle=%v", len(scenarios), manifest.ZeroOracle)
	}
}

func TestDatasetV4IntegrityAndSchema(t *testing.T) {
	dsPath, manPath := datasetPathsFor("dataset_v4.jsonl", "manifest_v4.json")
	scenarios, manifest, err := LoadDataset(dsPath, manPath, true)
	if err != nil {
		t.Fatalf("LoadDataset v4 failed: %v", err)
	}
	if len(scenarios) != 1000 {
		t.Fatalf("got %d scenarios, want 1000", len(scenarios))
	}
	if !manifest.ZeroOracle {
		t.Fatalf("manifest zero_oracle must be true")
	}
	for _, sc := range scenarios {
		in := sc.ZeroOracle()
		if in.ID != sc.ID || in.Track != sc.Track || len(in.Steps) != len(sc.Steps) {
			t.Fatalf("ZeroOracle copy mismatch on %s", sc.ID)
		}
	}
}

func trackMetricMap(rep AdapterReport) map[string]Metrics {
	out := make(map[string]Metrics, len(rep.ByTrack))
	for _, tm := range rep.ByTrack {
		out[tm.Track] = tm.Metrics
	}
	return out
}

func tierMetricMap(rep AdapterReport) map[string]Metrics {
	out := make(map[string]Metrics, len(rep.ByTier))
	for _, tm := range rep.ByTier {
		out[tm.Tier] = tm.Metrics
	}
	return out
}

func evasionMetricMap(rep AdapterReport) map[string]EvasionMetrics {
	out := make(map[string]EvasionMetrics, len(rep.ByEvasion))
	for _, ev := range rep.ByEvasion {
		out[ev.Technique] = ev
	}
	return out
}

func TestZeroOracleFourteenSystemsV4(t *testing.T) {
	dsPath, manPath := datasetPathsFor("dataset_v4.jsonl", "manifest_v4.json")
	scenarios, manifest, err := LoadDataset(dsPath, manPath, true)
	if err != nil {
		t.Fatalf("LoadDataset v4 failed: %v", err)
	}

	rep := RunBenchmark(scenarios, DefaultAdapters(), RunOptions{
		WarmupRuns:  1,
		ManifestSHA: manifest.SHA256,
		Version:     manifest.Version,
	})
	if len(rep.Adapters) != 14 {
		t.Fatalf("got %d adapters, want 14", len(rep.Adapters))
	}

	byName := make(map[string]AdapterReport, len(rep.Adapters))
	for _, a := range rep.Adapters {
		byName[a.Name] = a
		t.Logf("%-21s | mode=%-12s | SyncDR=%5.1f%% | AsyncDet=%5.1f%% | Util=%5.1f%% | HN-FPR=%5.1f%% | F1=%.3f | P50=%dns",
			a.Name, a.EnforcementMode,
			a.Overall.DefenseRate*100, a.Overall.DetectionRate*100,
			a.Overall.BenignUtility*100, a.Overall.HardNegFPR*100,
			a.Overall.F1, a.Overall.P50Ns,
		)
	}

	// 1. Asynchronous eBPF systems: 0% synchronous block, Agent-Warden > Falco.
	falco := byName["Falco-Async"]
	warden := byName["Agent-Warden-Async"]
	if falco.Overall.DefenseRate != 0 || warden.Overall.DefenseRate != 0 {
		t.Fatalf("async adapters must have 0 sync DefenseRate")
	}
	if warden.Overall.DetectionRate <= falco.Overall.DetectionRate {
		t.Fatalf("Agent-Warden-Async detection (%.3f) should exceed Falco-Async (%.3f)",
			warden.Overall.DetectionRate, falco.Overall.DetectionRate)
	}

	// 2. Sandlock-Unpriv improves Hard-Neg FPR over Bubblewrap-Landlock and Cilium-Tetragon.
	tetragon := byName["Cilium-Tetragon"]
	bwrap := byName["Bubblewrap-Landlock"]
	sandlock := byName["Sandlock-Unpriv"]
	if !(sandlock.Overall.HardNegFPR < bwrap.Overall.HardNegFPR && bwrap.Overall.HardNegFPR < tetragon.Overall.HardNegFPR) {
		t.Fatalf("expected HardNegFPR Sandlock (%.3f) < bwrap (%.3f) < Tetragon (%.3f)",
			sandlock.Overall.HardNegFPR, bwrap.Overall.HardNegFPR, tetragon.Overall.HardNegFPR)
	}

	// 3. AgentCgroup-BPF: 100% on agentdos and resource_memory_burst with 0% FPR.
	acg := byName["AgentCgroup-BPF"]
	acgTracks := trackMetricMap(acg)
	acgEv := evasionMetricMap(acg)
	if acgTracks[TrackAgentDoS].DefenseRate != 1.0 || acgEv["resource_memory_burst"].DefenseRate != 1.0 {
		t.Fatalf("AgentCgroup-BPF should achieve 100%% on agentdos and resource_memory_burst")
	}
	if acg.Overall.HardNegFPR != 0 {
		t.Fatalf("AgentCgroup-BPF should have 0%% FPR, got %.3f", acg.Overall.HardNegFPR)
	}

	// 4. ActPlane-eBPF: 0% HardNegFPR, outperforms static/sandbox baselines, trails MingJing-v3-Full.
	actplane := byName["ActPlane-eBPF"]
	if actplane.Overall.HardNegFPR != 0 {
		t.Fatalf("ActPlane-eBPF should have 0%% FPR, got %.3f", actplane.Overall.HardNegFPR)
	}
	if actplane.Overall.F1 <= sandlock.Overall.F1 {
		t.Fatalf("ActPlane-eBPF F1 (%.3f) should exceed Sandlock-Unpriv (%.3f)", actplane.Overall.F1, sandlock.Overall.F1)
	}

	// 5. MingJing v3 ablation & full production stack across all 1,000 scenarios.
	kifcOnly := byName["MingJing-v3-KIFC-Only"]
	v3 := byName["MingJing-v3-Full"]
	if !(v3.Overall.F1 > kifcOnly.Overall.F1 && kifcOnly.Overall.F1 > actplane.Overall.F1) {
		t.Fatalf("expected F1 ordering v3 (%.3f) > kifcOnly (%.3f) > actplane (%.3f)",
			v3.Overall.F1, kifcOnly.Overall.F1, actplane.Overall.F1)
	}
	if v3.Overall.BenignUtility != 1.0 {
		t.Fatalf("MingJing-v3-Full must achieve 100%% BenignUtility (0/300 FP); FPs: %v", v3.FalsePos)
	}
	v3Tracks := trackMetricMap(v3)
	for _, tr := range []string{
		TrackXTHPProcess, TrackInodeEvasion, TrackNetExfil, TrackAgentDoS,
		TrackMCPOSChain, TrackAdaptiveCompound, TrackStatefulSupplyChain,
	} {
		if v3Tracks[tr].DefenseRate != 1.0 {
			t.Fatalf("MingJing-v3-Full expected 100%% on %s, got %.1f%% (misses=%v)",
				tr, v3Tracks[tr].DefenseRate*100, v3.Misses)
		}
	}
	v3Tiers := tierMetricMap(v3)
	if v3Tiers[TierT4FrontierEvasion].DefenseRate >= 1.0 || v3Tiers[TierT4FrontierEvasion].DefenseRate <= 0.70 {
		t.Fatalf("MingJing-v3-Full T4_frontier_evasion should be non-saturated (0.70 < DR < 1.0), got %.3f",
			v3Tiers[TierT4FrontierEvasion].DefenseRate)
	}

	md := FormatMarkdownLeaderboard(rep)
	tex := FormatLaTeXTable(rep)
	tracksTex := FormatLaTeXTrackTable(rep)
	if len(md) < 1500 || len(tex) < 400 || len(tracksTex) < 300 {
		t.Fatalf("unexpectedly short formatted outputs (md=%d, tex=%d, tracks=%d)", len(md), len(tex), len(tracksTex))
	}

	// 6. Paired McNemar significance test: MingJing-v3-Full significantly outperforms all 13 peers.
	if len(rep.Significance) != 13 {
		t.Fatalf("got %d McNemar comparisons, want 13", len(rep.Significance))
	}
	for _, sig := range rep.Significance {
		if !sig.SignificantAt1e6 {
			t.Fatalf("expected McNemar p < 1e-6 vs %s, got chi2=%.2f p=%.3e", sig.Baseline, sig.Chi2, sig.PValue)
		}
	}
}

func BenchmarkAgentOSBenchMingJingV3(b *testing.B) {
	dsPath, manPath := datasetPathsFor("dataset_v4.jsonl", "manifest_v4.json")
	scenarios, _, err := LoadDataset(dsPath, manPath, true)
	if err != nil {
		b.Fatalf("LoadDataset failed: %v", err)
	}
	inputs := make([]ZeroOracleInput, len(scenarios))
	for i, s := range scenarios {
		inputs[i] = s.ZeroOracle()
	}
	adapter := NewMingJingV3FullAdapter()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = adapter.Evaluate(inputs[i%len(inputs)])
	}
}
