package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-ebpf-filter/internal/agentosbench"
)

func TestFilterScenariosAndSelectAdapters(t *testing.T) {
	scenarios := []agentosbench.Scenario{
		{ID: "1", Track: agentosbench.TrackXTHPProcess, Tier: agentosbench.TierT2OSDropdown},
		{ID: "2", Track: agentosbench.TrackNetExfil, Tier: agentosbench.TierT4FrontierEvasion},
	}
	got := filterScenarios(scenarios, "net_exfil", "")
	if len(got) != 1 || got[0].ID != "2" {
		t.Fatalf("filterScenarios unexpected result: %+v", got)
	}

	sel, err := selectAdapters("MingJing-v3-Full,NoDefense")
	if err != nil || len(sel) != 2 {
		t.Fatalf("selectAdapters failed: len=%d err=%v", len(sel), err)
	}
	if _, err := selectAdapters("nonexistent_adapter"); err == nil {
		t.Fatalf("expected error for unknown adapter filter")
	}
}

func TestRunCommandWritesArtifacts(t *testing.T) {
	outDir := t.TempDir()
	dsPath := filepath.Join("..", "..", "..", "benchmarks", "agentos-bench", "dataset_v4.jsonl")
	manPath := filepath.Join("..", "..", "..", "benchmarks", "agentos-bench", "manifest_v4.json")

	var stdout, stderr bytes.Buffer
	err := run([]string{
		"-dataset", dsPath,
		"-manifest", manPath,
		"-out-dir", outDir,
		"-track", "agentdos",
		"-adapters", "MingJing-v3-Full,AgentCgroup-BPF",
		"-warmup", "0",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run failed: %v (stderr=%s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "MingJing-v3-Full") {
		t.Fatalf("expected stdout summary to mention MingJing-v3-Full, got:\n%s", stdout.String())
	}
	for _, f := range []string{
		"summary.json", "leaderboard.md", "table_main.tex", "table_tracks.tex",
		"correlations.json", "correlations.md", "table_correlations.tex",
	} {
		info, statErr := os.Stat(filepath.Join(outDir, f))
		if statErr != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty output %s, err=%v", f, statErr)
		}
	}
}
