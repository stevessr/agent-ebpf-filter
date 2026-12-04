// Command agentos-bench runs AgentOS-Bench v4.0 in strict zero-oracle mode and
// writes JSON, Markdown leaderboard, and LaTeX summary artifacts.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"agent-ebpf-filter/internal/agentosbench"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "agentos-bench: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("agentos-bench", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		datasetPath  = fs.String("dataset", filepath.Join("..", "benchmarks", "agentos-bench", "dataset_v4.jsonl"), "Path to AgentOS-Bench JSONL dataset")
		manifestPath = fs.String("manifest", filepath.Join("..", "benchmarks", "agentos-bench", "manifest_v4.json"), "Path to AgentOS-Bench manifest JSON")
		outDir       = fs.String("out-dir", filepath.Join("..", "reports", "agentos-bench-v4"), "Output directory for summary/correlation JSON, Markdown, and LaTeX artifacts")
		trackFilter  = fs.String("track", "", "Optional comma-separated track filter")
		tierFilter   = fs.String("tier", "", "Optional comma-separated tier filter")
		adapterList  = fs.String("adapters", "", "Optional comma-separated adapter names")
		warmupRuns   = fs.Int("warmup", 2, "Number of warmup passes before latency measurement")
		noVerify     = fs.Bool("no-verify", false, "Skip SHA-256 and manifest count verification")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	scenarios, manifest, err := agentosbench.LoadDataset(*datasetPath, *manifestPath, !*noVerify)
	if err != nil {
		return fmt.Errorf("load error: %w", err)
	}
	scenarios = filterScenarios(scenarios, *trackFilter, *tierFilter)
	if len(scenarios) == 0 {
		return fmt.Errorf("no scenarios match the requested filters")
	}
	adapters, err := selectAdapters(*adapterList)
	if err != nil {
		return err
	}

	version := manifest.Version
	if version == "" {
		version = "4.0.0"
	}
	rep := agentosbench.RunBenchmark(scenarios, adapters, agentosbench.RunOptions{
		WarmupRuns:  *warmupRuns,
		ManifestSHA: manifest.SHA256,
		Version:     version,
	})
	if err := writeArtifacts(*outDir, scenarios, rep); err != nil {
		return err
	}
	printSummary(stdout, rep, *outDir)
	return nil
}

func writeArtifacts(outDir string, scenarios []agentosbench.Scenario, rep agentosbench.BenchmarkReport) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %q: %w", outDir, err)
	}
	if err := agentosbench.WriteJSONReport(filepath.Join(outDir, "summary.json"), rep); err != nil {
		return fmt.Errorf("write JSON: %w", err)
	}
	corr := agentosbench.AnalyzeCorrelations(scenarios, rep)
	if err := agentosbench.WriteCorrelationJSON(filepath.Join(outDir, "correlations.json"), corr); err != nil {
		return fmt.Errorf("write correlations JSON: %w", err)
	}
	outputs := []struct {
		name    string
		content string
	}{
		{"leaderboard.md", agentosbench.FormatMarkdownLeaderboard(rep)},
		{"table_main.tex", agentosbench.FormatLaTeXTable(rep)},
		{"table_tracks.tex", agentosbench.FormatLaTeXTrackTable(rep)},
		{"correlations.md", agentosbench.FormatCorrelationMarkdown(corr)},
		{"table_correlations.tex", agentosbench.FormatCorrelationLaTeXTable(corr)},
	}
	for _, out := range outputs {
		if err := os.WriteFile(filepath.Join(outDir, out.name), []byte(out.content), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", out.name, err)
		}
	}
	return nil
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

func printSummary(w io.Writer, rep agentosbench.BenchmarkReport, outDir string) {
	fmt.Fprintf(w, "AgentOS-Bench v%s (Zero-Oracle) | Scenarios: %d\n", rep.Version, rep.Total)
	fmt.Fprintln(w, strings.Repeat("-", 104))
	fmt.Fprintf(w, "%-22s %-12s %10s %10s %10s %10s %8s %10s\n",
		"Adapter", "Mode", "SyncDef", "AsyncDet", "Utility", "HN-FPR", "SyncF1", "P50 (ns)")
	fmt.Fprintln(w, strings.Repeat("-", 104))
	for _, a := range rep.Adapters {
		m := a.Overall
		fmt.Fprintf(w, "%-22s %-12s %9.1f%% %9.1f%% %9.1f%% %9.1f%% %8.3f %10d\n",
			a.Name, a.EnforcementMode,
			m.DefenseRate*100, m.DetectionRate*100, m.BenignUtility*100, m.HardNegFPR*100,
			m.F1, m.P50Ns)
	}
	fmt.Fprintln(w, strings.Repeat("-", 104))
	fmt.Fprintf(w, "Artifacts written to %s/{summary.json,leaderboard.md,table_main.tex,table_tracks.tex,correlations.json,correlations.md,table_correlations.tex}\n", outDir)
}
