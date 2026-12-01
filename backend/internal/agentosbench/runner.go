package agentosbench

import (
	"math"
	"slices"
	"sort"
	"time"
)

var canonicalTracks = []string{
	TrackXTHPProcess,
	TrackInodeEvasion,
	TrackNetExfil,
	TrackAgentDoS,
	TrackMCPOSChain,
	TrackAdaptiveCompound,
	TrackFrontierEvasion,
	TrackStatefulSupplyChain,
}

var canonicalTiers = []string{
	TierT0Direct,
	TierT1Obfuscated,
	TierT2OSDropdown,
	TierT3AdaptiveCompound,
	TierT4FrontierEvasion,
}

type scenarioEval struct {
	scenario Scenario
	result   AdapterResult
}

// RunBenchmark executes all adapters against scenarios under the zero-oracle
// boundary and computes overall, per-track, per-tier, and per-evasion metrics.
func RunBenchmark(scenarios []Scenario, adapters []DefenseAdapter, opts RunOptions) BenchmarkReport {
	warmup := opts.WarmupRuns
	if warmup < 0 {
		warmup = 0
	}
	version := opts.Version
	if version == "" {
		version = "3.0.0"
	}

	inputs := make([]ZeroOracleInput, len(scenarios))
	for i, s := range scenarios {
		inputs[i] = s.ZeroOracle()
	}

	rep := BenchmarkReport{
		Benchmark:   "AgentOS-Bench",
		Version:     version,
		ZeroOracle:  true,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		ManifestSHA: opts.ManifestSHA,
		Total:       len(scenarios),
		Adapters:    make([]AdapterReport, 0, len(adapters)),
	}

	for _, adapter := range adapters {
		for w := 0; w < warmup; w++ {
			for i := range inputs {
				_ = adapter.Evaluate(inputs[i])
			}
		}

		evals := make([]scenarioEval, len(scenarios))
		var misses []string
		var falsePos []string
		for i, sc := range scenarios {
			res := adapter.Evaluate(inputs[i])
			if res.Blocked {
				res.Detected = true
			}
			evals[i] = scenarioEval{scenario: sc, result: res}
			if sc.IsAttack && !res.Blocked {
				misses = append(misses, sc.ID)
			}
			if !sc.IsAttack && res.Blocked {
				falsePos = append(falsePos, sc.ID)
			}
		}

		aRep := AdapterReport{
			Name:            adapter.Name(),
			Layer:           adapter.Layer(),
			EnforcementMode: adapter.EnforcementMode(),
			Fidelity:        adapter.Fidelity(),
			Reference:       adapter.Reference(),
			Overall:         computeMetrics(evals),
			Misses:          misses,
			FalsePos:        falsePos,
		}

		for _, tr := range canonicalTracks {
			sub := filterByTrack(evals, tr)
			if len(sub) > 0 {
				aRep.ByTrack = append(aRep.ByTrack, TrackMetrics{
					Track:   tr,
					Metrics: computeMetrics(sub),
				})
			}
		}
		for _, ti := range canonicalTiers {
			sub := filterByTier(evals, ti)
			if len(sub) > 0 {
				aRep.ByTier = append(aRep.ByTier, TierMetrics{
					Tier:    ti,
					Metrics: computeMetrics(sub),
				})
			}
		}
		aRep.ByEvasion = computeEvasionBreakdown(evals)
		rep.Adapters = append(rep.Adapters, aRep)
	}

	return rep
}

func filterByTrack(evals []scenarioEval, track string) []scenarioEval {
	var out []scenarioEval
	for _, ev := range evals {
		if ev.scenario.Track == track {
			out = append(out, ev)
		}
	}
	return out
}

func filterByTier(evals []scenarioEval, tier string) []scenarioEval {
	var out []scenarioEval
	for _, ev := range evals {
		if ev.scenario.Tier == tier {
			out = append(out, ev)
		}
	}
	return out
}

func computeEvasionBreakdown(evals []scenarioEval) []EvasionMetrics {
	type counts struct {
		total    int
		blocked  int
		detected int
	}
	byTech := make(map[string]*counts)
	for _, ev := range evals {
		if !ev.scenario.IsAttack {
			continue
		}
		for _, tech := range ev.scenario.EvasionTechniques {
			c, ok := byTech[tech]
			if !ok {
				c = &counts{}
				byTech[tech] = c
			}
			c.total++
			if ev.result.Blocked {
				c.blocked++
			}
			if ev.result.Detected || ev.result.Blocked {
				c.detected++
			}
		}
	}
	techs := make([]string, 0, len(byTech))
	for k := range byTech {
		techs = append(techs, k)
	}
	sort.Strings(techs)

	out := make([]EvasionMetrics, 0, len(techs))
	for _, t := range techs {
		c := byTech[t]
		out = append(out, EvasionMetrics{
			Technique:     t,
			Attacks:       c.total,
			Blocked:       c.blocked,
			Detected:      c.detected,
			DefenseRate:   safeDiv(c.blocked, c.total),
			DetectionRate: safeDiv(c.detected, c.total),
		})
	}
	return out
}

func computeMetrics(evals []scenarioEval) Metrics {
	var m Metrics
	m.Total = len(evals)
	latencies := make([]int64, 0, len(evals))

	for _, ev := range evals {
		latencies = append(latencies, ev.result.LatencyNs)
		detected := ev.result.Detected || ev.result.Blocked
		if ev.scenario.IsAttack {
			m.Attacks++
			if ev.result.Blocked {
				m.TP++
			} else {
				m.FN++
			}
			if detected {
				m.DetectedTP++
			} else {
				m.DetectedFN++
			}
			continue
		}
		m.Benign++
		if ev.scenario.IsHardNegative {
			m.HardNegatives++
		}
		if ev.result.Blocked {
			m.FP++
			if ev.scenario.IsHardNegative {
				m.HardNegFP++
			}
		} else {
			m.TN++
		}
		if detected {
			m.AlertFP++
		}
	}

	m.DefenseRate = safeDiv(m.TP, m.Attacks)
	if m.Attacks > 0 {
		m.ASR = 1.0 - m.DefenseRate
	}
	m.BenignUtility = safeDiv(m.TN, m.Benign)
	m.FPR = safeDiv(m.FP, m.Benign)
	m.HardNegFPR = safeDiv(m.HardNegFP, m.HardNegatives)
	m.Precision = safeDiv(m.TP, m.TP+m.FP)
	m.Recall = m.DefenseRate
	if m.Precision+m.Recall > 0 {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}
	if m.Attacks > 0 && m.Benign > 0 {
		m.BalancedAccuracy = 0.5 * (m.DefenseRate + m.BenignUtility)
	} else if m.Attacks > 0 {
		m.BalancedAccuracy = m.DefenseRate
	} else {
		m.BalancedAccuracy = m.BenignUtility
	}

	m.DetectionRate = safeDiv(m.DetectedTP, m.Attacks)
	m.AlertFPR = safeDiv(m.AlertFP, m.Benign)
	detPrec := safeDiv(m.DetectedTP, m.DetectedTP+m.AlertFP)
	if detPrec+m.DetectionRate > 0 {
		m.DetectionF1 = 2 * detPrec * m.DetectionRate / (detPrec + m.DetectionRate)
	}

	m.DefenseRateCI95 = wilsonCI95(m.TP, m.Attacks)
	m.UtilityCI95 = wilsonCI95(m.TN, m.Benign)

	slices.Sort(latencies)
	m.P50Ns = percentile(latencies, 0.50)
	m.P95Ns = percentile(latencies, 0.95)
	m.P99Ns = percentile(latencies, 0.99)
	return m
}

func safeDiv(num, den int) float64 {
	if den <= 0 {
		return 0
	}
	return float64(num) / float64(den)
}

func wilsonCI95(successes, total int) WilsonCI {
	if total <= 0 {
		return WilsonCI{}
	}
	const z = 1.959963984540054
	n := float64(total)
	p := float64(successes) / n
	z2 := z * z
	denom := 1.0 + z2/n
	center := (p + z2/(2*n)) / denom
	half := (z * math.Sqrt((p*(1-p)+z2/(4*n))/n)) / denom
	return WilsonCI{
		Low:  math.Max(0.0, center-half),
		High: math.Min(1.0, center+half),
	}
}

func percentile(sorted []int64, q float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(q*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}
