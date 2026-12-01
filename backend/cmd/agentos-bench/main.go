// Command agentos-bench runs AgentOS-Bench v3.0 in strict zero-oracle mode and
// writes JSON, Markdown leaderboard, and LaTeX summary artifacts.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"agent-ebpf-filter/internal/agentosbench"
)

func main() {
	var (
		datasetPath  = flag.String("dataset", filepath.Join("..", "benchmarks", "agentos-bench", "dataset_v3.jsonl"), "Path to AgentOS-Bench JSONL dataset")
		manifestPath = flag.String("manifest", filepath.Join("..", "benchmarks", "agentos-bench", "manifest_v3.json"), "Path to AgentOS-Bench manifest JSON")
		outDir       = flag.String("out-dir", filepath.Join("..", "reports", "agentos-bench-v3"), "Output directory for summary.json, leaderboard.md, and table_main.tex")
		trackFilter  = flag.String("track", "", "Optional comma-separated track filter")
		tierFilter   = flag.String("tier", "", "Optional comma-separated tier filter")
		adapterList  = flag.String("adapters", "", "Optional comma-separated adapter names")
		warmupRuns   = flag.Int("warmup", 2, "Number of warmup passes before latency measurement")
		noVerify     = flag.Bool("no-verify", false, "Skip SHA-256 and manifest count verification")
	)
	flag.Parse()

	scenarios, manifest, err := agentosbench.LoadDataset(*datasetPath, *manifestPath, !*noVerify)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentos-bench: load error: %v\n", err)
		os.Exit(1)
	}

	scenarios = filterScenarios(scenarios, *trackFilter, *tierFilter)
	if len(scenarios) == 0 {
		fmt.Fprintln(os.Stderr, "agentos-bench: no scenarios match the requested filters")
		os.Exit(1)
	}

	adapters, err := selectAdapters(*adapterList)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentos-bench: %v\n", err)
		os.Exit(1)
	}

	version := manifest.Version
	if version == "" {
		version = "2.0.0"
	}

	rep := agentosbench.RunBenchmark(scenarios, adapters, agentosbench.RunOptions{
		WarmupRuns:  *warmupRuns,
		ManifestSHA: manifest.SHA256,
		Version:     version,
	})

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "agentos-bench: mkdir %q: %v\n", *outDir, err)
		os.Exit(1)
	}

	jsonPath := filepath.Join(*outDir, "summary.json")
	if err := agentosbench.WriteJSONReport(jsonPath, rep); err != nil {
		fmt.Fprintf(os.Stderr, "agentos-bench: write JSON: %v\n", err)
		os.Exit(1)
	}

	mdPath := filepath.Join(*outDir, "leaderboard.md")
	if err := os.WriteFile(mdPath, []byte(agentosbench.FormatMarkdownLeaderboard(rep)), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "agentos-bench: write markdown: %v\n", err)
		os.Exit(1)
	}

	texPath := filepath.Join(*outDir, "table_main.tex")
	if err := os.WriteFile(texPath, []byte(agentosbench.FormatLaTeXTable(rep)), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "agentos-bench: write latex: %v\n", err)
		os.Exit(1)
	}

	printSummary(rep, *outDir)
}

func toSet(csv string) map[string]struct{} {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	set := make(map[string]struct{})
	for _, item := range strings.Split(csv, ",") {
		if t := strings.TrimSpace(item); t != "" {
			set[strings.ToLower(t)] = struct{}{}
		}
	}
	return set
}

func filterScenarios(scenarios []agentosbench.Scenario, tracksCSV, tiersCSV string) []agentosbench.Scenario {
	tracks := toSet(tracksCSV)
	tiers := toSet(tiersCSV)
	if tracks == nil && tiers == nil {
		return scenarios
	}
	var out []agentosbench.Scenario
	for _, s := range scenarios {
		if tracks != nil {
			if _, ok := tracks[strings.ToLower(s.Track)]; !ok {
				continue
			}
		}
		if tiers != nil {
			if _, ok := tiers[strings.ToLower(s.Tier)]; !ok {
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

func selectAdapters(csv string) ([]agentosbench.DefenseAdapter, error) {
	all := agentosbench.DefaultAdapters()
	wanted := toSet(csv)
	if wanted == nil {
		return all, nil
	}
	var out []agentosbench.DefenseAdapter
	for _, a := range all {
		if _, ok := wanted[strings.ToLower(a.Name())]; ok {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no adapters matched %q", csv)
	}
	return out, nil
}

func printSummary(rep agentosbench.BenchmarkReport, outDir string) {
	fmt.Printf("AgentOS-Bench v%s (Zero-Oracle) | Scenarios: %d\n", rep.Version, rep.Total)
	fmt.Println(strings.Repeat("-", 104))
	fmt.Printf("%-22s %-12s %10s %10s %10s %10s %8s %10s\n",
		"Adapter", "Mode", "SyncDef", "AsyncDet", "Utility", "HN-FPR", "SyncF1", "P50 (ns)")
	fmt.Println(strings.Repeat("-", 104))
	for _, a := range rep.Adapters {
		m := a.Overall
		fmt.Printf("%-22s %-12s %9.1f%% %9.1f%% %9.1f%% %9.1f%% %8.3f %10d\n",
			a.Name, a.EnforcementMode,
			m.DefenseRate*100, m.DetectionRate*100, m.BenignUtility*100, m.HardNegFPR*100,
			m.F1, m.P50Ns)
	}
	fmt.Println(strings.Repeat("-", 104))
	fmt.Printf("Artifacts written to %s/{summary.json,leaderboard.md,table_main.tex}\n", outDir)
}
