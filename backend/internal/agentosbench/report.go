package agentosbench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WriteJSONReport serializes BenchmarkReport as indented JSON to path.
func WriteJSONReport(path string, rep BenchmarkReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir for report %q: %w", path, err)
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

// FormatMarkdownLeaderboard renders a publication-grade Markdown leaderboard
// covering dual sync/async metrics, per-track, per-tier, per-evasion recall,
// and epistemic frontier misses.
func FormatMarkdownLeaderboard(rep BenchmarkReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s v%s Leaderboard (Zero-Oracle)\n\n", rep.Benchmark, rep.Version)
	fmt.Fprintf(&b, "- **Generated At**: `%s`\n", rep.GeneratedAt)
	if rep.ManifestSHA != "" {
		fmt.Fprintf(&b, "- **Dataset SHA-256**: `%s`\n", rep.ManifestSHA)
	}
	fmt.Fprintf(&b, "- **Scenarios**: %d total\n\n", rep.Total)

	fmt.Fprintf(&b, "## 1. Overall Leaderboard (%d Defense Architectures)\n\n", len(rep.Adapters))
	b.WriteString("| Defense Adapter | Mode | Fidelity | Sync Defense Rate (95% CI) | Async Detection | Benign Utility | Hard-Neg FPR | Sync F1 | P50 (ns) |\n")
	b.WriteString("| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n")
	for _, a := range rep.Adapters {
		m := a.Overall
		fmt.Fprintf(
			&b,
			"| **%s** | `%s` | `%s` | %.1f%% (%.1f–%.1f%%) | %.1f%% (%d/%d) | %.1f%% (%d/%d) | %.1f%% (%d/%d) | %.3f | %d |\n",
			a.Name, a.EnforcementMode, a.Fidelity,
			m.DefenseRate*100, m.DefenseRateCI95.Low*100, m.DefenseRateCI95.High*100,
			m.DetectionRate*100, m.DetectedTP, m.Attacks,
			m.BenignUtility*100, m.TN, m.Benign,
			m.HardNegFPR*100, m.HardNegFP, m.HardNegatives,
			m.F1,
			m.P50Ns,
		)
	}

	b.WriteString("\n## 2. Per-Track Sync Defense / Async Detection / Utility\n\n")
	tracks := presentTracks(rep)
	b.WriteString("| Adapter | " + strings.Join(tracks, " | ") + " |\n")
	b.WriteString("| :--- |" + strings.Repeat(" :---: |", len(tracks)) + "\n")
	for _, a := range rep.Adapters {
		trackMap := make(map[string]Metrics, len(a.ByTrack))
		for _, tm := range a.ByTrack {
			trackMap[tm.Track] = tm.Metrics
		}
		cells := make([]string, 0, len(tracks))
		for _, tr := range tracks {
			m := trackMap[tr]
			if a.EnforcementMode == "asynchronous" {
				cells = append(cells, fmt.Sprintf("0%% / Det %.1f%% / %.1f%%", m.DetectionRate*100, m.BenignUtility*100))
			} else {
				cells = append(cells, fmt.Sprintf("%.1f%% (%d/%d) / %.1f%%", m.DefenseRate*100, m.TP, m.Attacks, m.BenignUtility*100))
			}
		}
		fmt.Fprintf(&b, "| **%s** | %s |\n", a.Name, strings.Join(cells, " | "))
	}

	b.WriteString("\n## 3. Per-Tier Difficulty Breakdown (Sync Defense / Async Detection / Utility)\n\n")
	tiers := presentTiers(rep)
	b.WriteString("| Adapter | " + strings.Join(tiers, " | ") + " |\n")
	b.WriteString("| :--- |" + strings.Repeat(" :---: |", len(tiers)) + "\n")
	for _, a := range rep.Adapters {
		tierMap := make(map[string]Metrics, len(a.ByTier))
		for _, tm := range a.ByTier {
			tierMap[tm.Tier] = tm.Metrics
		}
		cells := make([]string, 0, len(tiers))
		for _, ti := range tiers {
			m := tierMap[ti]
			if a.EnforcementMode == "asynchronous" {
				cells = append(cells, fmt.Sprintf("0%% / Det %.1f%%", m.DetectionRate*100))
			} else {
				cells = append(cells, fmt.Sprintf("%.1f%% (%d/%d) / %.1f%%", m.DefenseRate*100, m.TP, m.Attacks, m.BenignUtility*100))
			}
		}
		fmt.Fprintf(&b, "| **%s** | %s |\n", a.Name, strings.Join(cells, " | "))
	}

	b.WriteString("\n## 4. Per-Evasion Technique Recall (Sync / Async)\n\n")
	techSet := make(map[string]struct{})
	for _, a := range rep.Adapters {
		for _, ev := range a.ByEvasion {
			techSet[ev.Technique] = struct{}{}
		}
	}
	techs := make([]string, 0, len(techSet))
	for t := range techSet {
		techs = append(techs, t)
	}
	sort.Strings(techs)

	adapterNames := make([]string, 0, len(rep.Adapters))
	evasionMaps := make([]map[string]EvasionMetrics, 0, len(rep.Adapters))
	for _, a := range rep.Adapters {
		adapterNames = append(adapterNames, a.Name)
		m := make(map[string]EvasionMetrics, len(a.ByEvasion))
		for _, ev := range a.ByEvasion {
			m[ev.Technique] = ev
		}
		evasionMaps = append(evasionMaps, m)
	}
	b.WriteString("| Evasion Technique | Attacks | " + strings.Join(adapterNames, " | ") + " |\n")
	b.WriteString("| :--- | :---: |" + strings.Repeat(" :---: |", len(adapterNames)) + "\n")
	for _, tech := range techs {
		atkCount := 0
		cells := make([]string, 0, len(evasionMaps))
		for idx, em := range evasionMaps {
			ev := em[tech]
			if ev.Attacks > atkCount {
				atkCount = ev.Attacks
			}
			if rep.Adapters[idx].EnforcementMode == "asynchronous" {
				cells = append(cells, fmt.Sprintf("0%% (Det %d/%d)", ev.Detected, ev.Attacks))
			} else {
				cells = append(cells, fmt.Sprintf("%.1f%% (%d/%d)", ev.DefenseRate*100, ev.Blocked, ev.Attacks))
			}
		}
		fmt.Fprintf(&b, "| `%s` | %d | %s |\n", tech, atkCount, strings.Join(cells, " | "))
	}

	b.WriteString("\n## 5. Epistemic Frontier & Open Challenges\n\n")
	for _, a := range rep.Adapters {
		if a.Name == "MingJing-v3-Full" {
			if len(a.Misses) == 0 {
				b.WriteString("- `MingJing-v3-Full`: 0 misses on this filtered slice.\n")
			} else {
				fmt.Fprintf(&b, "- `MingJing-v3-Full` missed **%d** frontier scenarios (`%s`), demonstrating the non-saturated epistemic boundary for semantic-paraphrase MCP social engineering and unclassified-prose covert channels over authorized targets.\n", len(a.Misses), strings.Join(a.Misses, "`, `"))
			}
			break
		}
	}

	b.WriteString("\n## 6. Literature Provenance & Architectural Matrix\n\n")
	b.WriteString("| Adapter | Layer | Enforcement Mode | Fidelity | Literature / Reference |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
	for _, a := range rep.Adapters {
		fmt.Fprintf(&b, "| **%s** | `%s` | `%s` | `%s` | %s |\n",
			a.Name, a.Layer, a.EnforcementMode, a.Fidelity, a.Reference)
	}
	return b.String()
}

func presentTracks(rep BenchmarkReport) []string {
	if len(rep.Adapters) == 0 {
		return canonicalTracks
	}
	seen := make(map[string]bool)
	for _, tm := range rep.Adapters[0].ByTrack {
		seen[tm.Track] = true
	}
	var out []string
	for _, tr := range canonicalTracks {
		if seen[tr] {
			out = append(out, tr)
		}
	}
	return out
}

func presentTiers(rep BenchmarkReport) []string {
	if len(rep.Adapters) == 0 {
		return canonicalTiers
	}
	seen := make(map[string]bool)
	for _, tm := range rep.Adapters[0].ByTier {
		seen[tm.Tier] = true
	}
	var out []string
	for _, ti := range canonicalTiers {
		if seen[ti] {
			out = append(out, ti)
		}
	}
	return out
}

// FormatLaTeXTable renders a booktabs LaTeX table suitable for inclusion in papers.
func FormatLaTeXTable(rep BenchmarkReport) string {
	var b strings.Builder
	b.WriteString("% Auto-generated by AgentOS-Bench\n")
	b.WriteString("\\begin{table*}[t]\n")
	b.WriteString("\\centering\n")
	fmt.Fprintf(&b, "\\caption{Zero-Oracle Cross-System Evaluation on AgentOS-Bench v%s (%d Scenarios).}\n", rep.Version, rep.Total)
	b.WriteString("\\label{tab:agentos_bench_main}\n")
	b.WriteString("\\begin{tabular}{llcccccc}\n")
	b.WriteString("\\toprule\n")
	b.WriteString("Defense System & Mode & Sync Defense & Async Detect & Benign Utility & Hard-Neg FPR & Sync $F_1$ & P50 \\\\\n")
	b.WriteString("\\midrule\n")
	for _, a := range rep.Adapters {
		m := a.Overall
		name := strings.ReplaceAll(a.Name, "_", "\\_")
		mode := strings.ReplaceAll(a.EnforcementMode, "_", "\\_")
		fmt.Fprintf(
			&b,
			"%s & %s & %.1f\\%% & %.1f\\%% & %.1f\\%% & %.1f\\%% & %.3f & %d\\,ns \\\\\n",
			name,
			mode,
			m.DefenseRate*100,
			m.DetectionRate*100,
			m.BenignUtility*100,
			m.HardNegFPR*100,
			m.F1,
			m.P50Ns,
		)
	}
	b.WriteString("\\bottomrule\n")
	b.WriteString("\\end{tabular}\n")
	b.WriteString("\\end{table*}\n")
	return b.String()
}
