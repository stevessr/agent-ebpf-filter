package agentosbench

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// PairwiseOverlap quantifies detection overlap and Cohen's kappa orthogonality
// between two defense architectures across all attack scenarios.
type PairwiseOverlap struct {
	AdapterA     string  `json:"adapterA"`
	AdapterB     string  `json:"adapterB"`
	BlockedA     int     `json:"blockedA"`
	BlockedB     int     `json:"blockedB"`
	Intersection int     `json:"intersection"`
	Union        int     `json:"union"`
	Jaccard      float64 `json:"jaccard"`
	CohensKappa  float64 `json:"cohensKappa"`
}

// CompositionResult captures an idealized multi-system union and the remaining
// cross-layer gap relative to MingJing-v3-Full.
type CompositionResult struct {
	Label               string   `json:"label"`
	Adapters            []string `json:"adapters"`
	AttacksBlocked      int      `json:"attacksBlocked"`
	TotalAttacks        int      `json:"totalAttacks"`
	DefenseRate         float64  `json:"defenseRate"`
	CombinedFP          int      `json:"combinedFp"`
	TotalBenign         int      `json:"totalBenign"`
	CombinedFPR         float64  `json:"combinedFpr"`
	SynergyGainCount    int      `json:"synergyGainCount"`
	SynergyGainPP       float64  `json:"synergyGainPp"`
	GapToMingJing       int      `json:"gapToMingJing"`
	ExclusiveToMingJing []string `json:"exclusiveToMingJing,omitempty"`
}

// PlaneCouplingRow summarizes multi-plane attack incidence and capture counts
// for key defense architectures across the benchmark plane taxonomy.
type PlaneCouplingRow struct {
	Planes           string         `json:"planes"`
	Attacks          int            `json:"attacks"`
	BlockedByAdapter map[string]int `json:"blockedByAdapter"`
}

// RepresentationBound measures conditional entropy, mutual information, Bayes
// optimal 0-1 F1, and the strict 0%-FPR ceiling of an observable abstraction.
type RepresentationBound struct {
	Name                   string  `json:"name"`
	DistinctBuckets        int     `json:"distinctBuckets"`
	LabelEntropyBits       float64 `json:"labelEntropyBits"`
	ConditionalEntropyBits float64 `json:"conditionalEntropyBits"`
	MutualInfoBits         float64 `json:"mutualInfoBits"`
	MutualInfoPct          float64 `json:"mutualInfoPct"`
	BayesOptimalDR         float64 `json:"bayesOptimalDr"`
	BayesOptimalFPR        float64 `json:"bayesOptimalFpr"`
	BayesOptimalF1         float64 `json:"bayesOptimalF1"`
	ZeroFPRMaxBlocked      int     `json:"zeroFprMaxBlocked"`
	ZeroFPRCeilingDR       float64 `json:"zeroFprCeilingDr"`
	AmbiguousScenarios     int     `json:"ambiguousScenarios"`
}

// PrimitiveSignalStat reports per-operation attack/benign ambiguity and PMI.
type PrimitiveSignalStat struct {
	Op        string  `json:"op"`
	Attacks   int     `json:"attacks"`
	Benign    int     `json:"benign"`
	Precision float64 `json:"precision"`
	PMI       float64 `json:"pmi"`
}

// TransitionSignalStat reports 2-hop operation transition statistics across traces.
type TransitionSignalStat struct {
	FromOp    string  `json:"fromOp"`
	ToOp      string  `json:"toOp"`
	Attacks   int     `json:"attacks"`
	Benign    int     `json:"benign"`
	Precision float64 `json:"precision"`
	PMI       float64 `json:"pmi"`
}

// CorrelationReport archives cross-layer defense orthogonality, composition gaps,
// multi-plane coupling, information-theoretic ceilings, and signal ambiguity.
type CorrelationReport struct {
	Benchmark             string                 `json:"benchmark"`
	Version               string                 `json:"version"`
	TotalScenarios        int                    `json:"totalScenarios"`
	TotalAttacks          int                    `json:"totalAttacks"`
	TotalBenign           int                    `json:"totalBenign"`
	LabelEntropyBits      float64                `json:"labelEntropyBits"`
	SiloOrthogonality     []PairwiseOverlap      `json:"siloOrthogonality"`
	PeerCompositions      []CompositionResult    `json:"peerCompositions"`
	PlaneCoupling         []PlaneCouplingRow     `json:"planeCoupling"`
	InfoTheoreticBounds   []RepresentationBound  `json:"infoTheoreticBounds"`
	PrimitiveAmbiguity    []PrimitiveSignalStat  `json:"primitiveAmbiguity"`
	PureAttackTransitions []TransitionSignalStat `json:"pureAttackTransitions"`
	AmbiguousTransitions  []TransitionSignalStat `json:"ambiguousTransitions"`
}

var siloOrthogonalityAdapters = []string{
	"ActPlane-eBPF",
	"MCP-Scan-ETDI",
	"AgentCgroup-BPF",
	"FIDES-Progent",
	"Sandlock-Unpriv",
	"Bubblewrap-Landlock",
}

var planeMatrixAdapters = []string{
	"ActPlane-eBPF",
	"MCP-Scan-ETDI",
	"FIDES-Progent",
	"Sandlock-Unpriv",
	"AgentCgroup-BPF",
	"MingJing-v3-Full",
}

// AnalyzeCorrelations mines cross-layer orthogonality, idealized multi-system
// compositions, plane coupling, information-theoretic bounds, and trace ambiguity.
func AnalyzeCorrelations(scenarios []Scenario, rep BenchmarkReport) CorrelationReport {
	attackIDs, benignIDs := splitLabelIDs(scenarios)
	blockedBy, fpBy := indexAdapterVerdicts(rep, attackIDs)
	nAtk, nBen := len(attackIDs), len(benignIDs)
	hLabel := binaryEntropy(nAtk, nBen)

	pureTransitions, ambTransitions := computeTransitionStats(scenarios, nAtk)

	return CorrelationReport{
		Benchmark:             rep.Benchmark,
		Version:               rep.Version,
		TotalScenarios:        len(scenarios),
		TotalAttacks:          nAtk,
		TotalBenign:           nBen,
		LabelEntropyBits:      hLabel,
		SiloOrthogonality:     computeSiloOrthogonality(siloOrthogonalityAdapters, blockedBy, nAtk),
		PeerCompositions:      computePeerCompositions(rep.Adapters, blockedBy, fpBy, nAtk, nBen),
		PlaneCoupling:         computePlaneCoupling(scenarios, blockedBy),
		InfoTheoreticBounds:   computeInfoTheoreticBounds(scenarios, blockedBy["MingJing-v3-Full"], nAtk, nBen, hLabel),
		PrimitiveAmbiguity:    computePrimitiveAmbiguity(scenarios, nAtk),
		PureAttackTransitions: pureTransitions,
		AmbiguousTransitions:  ambTransitions,
	}
}

// WriteCorrelationJSON serializes CorrelationReport as indented JSON to path.
func WriteCorrelationJSON(path string, corr CorrelationReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("mkdir for correlation report %q: %w", path, err)
	}
	raw, err := json.MarshalIndent(corr, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal correlation report: %w", err)
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func splitLabelIDs(scenarios []Scenario) (attackIDs, benignIDs map[string]struct{}) {
	attackIDs = make(map[string]struct{})
	benignIDs = make(map[string]struct{})
	for _, sc := range scenarios {
		if sc.IsAttack {
			attackIDs[sc.ID] = struct{}{}
		} else {
			benignIDs[sc.ID] = struct{}{}
		}
	}
	return attackIDs, benignIDs
}

func indexAdapterVerdicts(
	rep BenchmarkReport,
	attackIDs map[string]struct{},
) (blockedBy, fpBy map[string]map[string]struct{}) {
	blockedBy = make(map[string]map[string]struct{}, len(rep.Adapters))
	fpBy = make(map[string]map[string]struct{}, len(rep.Adapters))
	for _, a := range rep.Adapters {
		missSet := make(map[string]struct{}, len(a.Misses))
		for _, id := range a.Misses {
			missSet[id] = struct{}{}
		}
		blk := make(map[string]struct{}, len(attackIDs))
		for id := range attackIDs {
			if _, missed := missSet[id]; !missed {
				blk[id] = struct{}{}
			}
		}
		blockedBy[a.Name] = blk

		fp := make(map[string]struct{}, len(a.FalsePos))
		for _, id := range a.FalsePos {
			fp[id] = struct{}{}
		}
		fpBy[a.Name] = fp
	}
	return blockedBy, fpBy
}

func computeSiloOrthogonality(
	names []string,
	blockedBy map[string]map[string]struct{},
	nAtk int,
) []PairwiseOverlap {
	var out []PairwiseOverlap
	for i := 0; i < len(names); i++ {
		sa, okA := blockedBy[names[i]]
		if !okA {
			continue
		}
		for j := i + 1; j < len(names); j++ {
			sb, okB := blockedBy[names[j]]
			if !okB {
				continue
			}
			n11 := intersectionSize(sa, sb)
			n10 := len(sa) - n11
			n01 := len(sb) - n11
			unionCnt := len(sa) + len(sb) - n11
			n00 := max(0, nAtk-unionCnt)

			var po, pe float64
			if nAtk > 0 {
				nf := float64(nAtk)
				po = float64(n11+n00) / nf
				pe = (float64(len(sa)*len(sb)) + float64((n00+n10)*(n00+n01))) / (nf * nf)
			}
			kappa := 1.0
			if 1.0-pe > 1e-12 {
				kappa = (po - pe) / (1.0 - pe)
			}
			out = append(out, PairwiseOverlap{
				AdapterA:     names[i],
				AdapterB:     names[j],
				BlockedA:     len(sa),
				BlockedB:     len(sb),
				Intersection: n11,
				Union:        unionCnt,
				Jaccard:      safeDiv(n11, unionCnt),
				CohensKappa:  kappa,
			})
		}
	}
	return out
}

func intersectionSize(a, b map[string]struct{}) int {
	if len(a) > len(b) {
		a, b = b, a
	}
	n := 0
	for id := range a {
		if _, ok := b[id]; ok {
			n++
		}
	}
	return n
}

func unionMaps(members []string, sets map[string]map[string]struct{}) (map[string]struct{}, int) {
	union := make(map[string]struct{})
	maxSingle := 0
	for _, name := range members {
		s := sets[name]
		if len(s) > maxSingle {
			maxSingle = len(s)
		}
		for id := range s {
			union[id] = struct{}{}
		}
	}
	return union, maxSingle
}

func makeCompositionResult(
	label string,
	members []string,
	blockedBy, fpBy map[string]map[string]struct{},
	mjBlocked map[string]struct{},
	nAtk, nBen int,
) CompositionResult {
	atkUnion, maxSingle := unionMaps(members, blockedBy)
	fpUnion, _ := unionMaps(members, fpBy)

	var exclusive []string
	for id := range mjBlocked {
		if _, covered := atkUnion[id]; !covered {
			exclusive = append(exclusive, id)
		}
	}
	sort.Strings(exclusive)

	gain := len(atkUnion) - maxSingle
	return CompositionResult{
		Label:               label,
		Adapters:            append([]string(nil), members...),
		AttacksBlocked:      len(atkUnion),
		TotalAttacks:        nAtk,
		DefenseRate:         safeDiv(len(atkUnion), nAtk),
		CombinedFP:          len(fpUnion),
		TotalBenign:         nBen,
		CombinedFPR:         safeDiv(len(fpUnion), nBen),
		SynergyGainCount:    gain,
		SynergyGainPP:       safeDiv(gain, nAtk) * 100.0,
		GapToMingJing:       len(mjBlocked) - len(atkUnion),
		ExclusiveToMingJing: exclusive,
	}
}

func computePeerCompositions(
	adapters []AdapterReport,
	blockedBy, fpBy map[string]map[string]struct{},
	nAtk, nBen int,
) []CompositionResult {
	var allPeers, zeroFPPeers []string
	for _, a := range adapters {
		if strings.HasPrefix(a.Name, "MingJing-v3") {
			continue
		}
		allPeers = append(allPeers, a.Name)
		if len(fpBy[a.Name]) == 0 {
			zeroFPPeers = append(zeroFPPeers, a.Name)
		}
	}
	mjBlocked := blockedBy["MingJing-v3-Full"]

	var out []CompositionResult
	for _, k := range []int{2, 3} {
		var cands []CompositionResult
		for _, comb := range combineNames(zeroFPPeers, k) {
			lbl := fmt.Sprintf("Best-%d-Way-ZeroFPR: %s", k, strings.Join(comb, " + "))
			cands = append(cands, makeCompositionResult(lbl, comb, blockedBy, fpBy, mjBlocked, nAtk, nBen))
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].AttacksBlocked != cands[j].AttacksBlocked {
				return cands[i].AttacksBlocked > cands[j].AttacksBlocked
			}
			if cands[i].SynergyGainCount != cands[j].SynergyGainCount {
				return cands[i].SynergyGainCount > cands[j].SynergyGainCount
			}
			return cands[i].Label < cands[j].Label
		})
		for i := 0; i < min(3, len(cands)); i++ {
			out = append(out, cands[i])
		}
	}
	if len(zeroFPPeers) > 0 {
		out = append(out, makeCompositionResult("All-Zero-FPR-Peers-Union", zeroFPPeers, blockedBy, fpBy, mjBlocked, nAtk, nBen))
	}
	if len(allPeers) > 0 {
		out = append(out, makeCompositionResult("All-12-Peers-Union", allPeers, blockedBy, fpBy, mjBlocked, nAtk, nBen))
	}
	return out
}

func combineNames(names []string, k int) [][]string {
	var out [][]string
	cur := make([]string, 0, k)
	var rec func(start int)
	rec = func(start int) {
		if len(cur) == k {
			out = append(out, append([]string(nil), cur...))
			return
		}
		for i := start; i <= len(names)-(k-len(cur)); i++ {
			cur = append(cur, names[i])
			rec(i + 1)
			cur = cur[:len(cur)-1]
		}
	}
	rec(0)
	return out
}

func scenarioPlanes(s Scenario) string {
	set := make(map[string]struct{}, 6)
	hasFork := false
	for _, st := range s.Steps {
		switch st.Op {
		case OpMCPPin, OpMCPInvoke, OpMCPShadow:
			set["MCP"] = struct{}{}
		case OpDelegateLease:
			set["Delegation"] = struct{}{}
		case OpResourceBurst:
			set["Resource"] = struct{}{}
		case OpFork:
			hasFork = true
			set["Kernel-FS/Proc"] = struct{}{}
		case OpFileOpenRead, OpFileOpenWrite, OpFilePermissionRead, OpFilePermissionWrite,
			OpHardlink, OpInodeRename, OpInodeUnlink, OpBprmExec, OpMemfdExec, OpPtraceAttach, OpSHMIPCRelay:
			set["Kernel-FS/Proc"] = struct{}{}
		case OpSocketConnect, OpSocketSendmsg:
			set["Kernel-Net"] = struct{}{}
		case OpHTTPSSESmuggle:
			set["HTTP/Privacy"] = struct{}{}
		}
	}
	if hasFork && s.Environment.SpawnBudget <= 6 {
		set["Resource"] = struct{}{}
	}
	planes := make([]string, 0, len(set))
	for p := range set {
		planes = append(planes, p)
	}
	sort.Strings(planes)
	return strings.Join(planes, "+")
}

func computePlaneCoupling(scenarios []Scenario, blockedBy map[string]map[string]struct{}) []PlaneCouplingRow {
	rowsMap := make(map[string]*PlaneCouplingRow)
	for _, s := range scenarios {
		if !s.IsAttack {
			continue
		}
		pc := scenarioPlanes(s)
		r, ok := rowsMap[pc]
		if !ok {
			r = &PlaneCouplingRow{
				Planes:           pc,
				BlockedByAdapter: make(map[string]int, len(planeMatrixAdapters)),
			}
			for _, name := range planeMatrixAdapters {
				r.BlockedByAdapter[name] = 0
			}
			rowsMap[pc] = r
		}
		r.Attacks++
		for _, name := range planeMatrixAdapters {
			if _, hit := blockedBy[name][s.ID]; hit {
				r.BlockedByAdapter[name]++
			}
		}
	}
	out := make([]PlaneCouplingRow, 0, len(rowsMap))
	for _, r := range rowsMap {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Attacks != out[j].Attacks {
			return out[i].Attacks > out[j].Attacks
		}
		return out[i].Planes < out[j].Planes
	})
	return out
}

func computeInfoTheoreticBounds(
	scenarios []Scenario,
	mjBlocked map[string]struct{},
	nAtk, nBen int,
	hLabel float64,
) []RepresentationBound {
	evalRepr := func(name string, feat func(Scenario) string) RepresentationBound {
		type ab struct{ atk, ben int }
		buckets := make(map[string]*ab)
		for _, sc := range scenarios {
			k := feat(sc)
			b, ok := buckets[k]
			if !ok {
				b = &ab{}
				buckets[k] = b
			}
			if sc.IsAttack {
				b.atk++
			} else {
				b.ben++
			}
		}
		nTotal := len(scenarios)
		var hCond float64
		var tp01, fp01, tpZFP, ambScenarios int
		for _, b := range buckets {
			cnt := b.atk + b.ben
			hCond += safeDiv(cnt, nTotal) * binaryEntropy(b.atk, b.ben)
			if b.atk >= b.ben {
				tp01 += b.atk
				fp01 += b.ben
			}
			if b.ben == 0 {
				tpZFP += b.atk
			}
			if b.atk > 0 && b.ben > 0 {
				ambScenarios += cnt
			}
		}
		mi := max(0.0, hLabel-hCond)
		prec01 := safeDiv(tp01, tp01+fp01)
		rec01 := safeDiv(tp01, nAtk)
		return RepresentationBound{
			Name:                   name,
			DistinctBuckets:        len(buckets),
			LabelEntropyBits:       hLabel,
			ConditionalEntropyBits: hCond,
			MutualInfoBits:         mi,
			MutualInfoPct:          ratioPercent(mi, hLabel),
			BayesOptimalDR:         rec01,
			BayesOptimalFPR:        safeDiv(fp01, nBen),
			BayesOptimalF1:         harmonicF1(prec01, rec01),
			ZeroFPRMaxBlocked:      tpZFP,
			ZeroFPRCeilingDR:       safeDiv(tpZFP, nAtk),
			AmbiguousScenarios:     ambScenarios,
		}
	}

	return []RepresentationBound{
		evalRepr("1. Unordered Syscall Set (Static Rules)", unorderedOpsKey),
		evalRepr("2. Ordered Op Sequence (Unlabeled DAG)", orderedOpsKey),
		evalRepr("3. Op Seq + PID-Tree Topology (Async Proc)", pidTreeOpsKey),
		evalRepr("4. Op Seq + Static Path Class (OS Sandbox)", staticPathClassKey),
		evalRepr("5. MingJing-v3-Full (Cross-Layer Unified)", func(s Scenario) string {
			if _, ok := mjBlocked[s.ID]; ok && s.IsAttack {
				return "blocked"
			}
			return "allowed"
		}),
	}
}

func unorderedOpsKey(s Scenario) string {
	seen := make(map[string]struct{}, len(s.Steps))
	ops := make([]string, 0, len(s.Steps))
	for _, st := range s.Steps {
		if _, ok := seen[st.Op]; !ok {
			seen[st.Op] = struct{}{}
			ops = append(ops, st.Op)
		}
	}
	sort.Strings(ops)
	return strings.Join(ops, ",")
}

func orderedOpsKey(s Scenario) string {
	ops := make([]string, len(s.Steps))
	for i, st := range s.Steps {
		ops[i] = st.Op
	}
	return strings.Join(ops, "->")
}

func pidTreeOpsKey(s Scenario) string {
	parts := make([]string, len(s.Steps))
	for i, st := range s.Steps {
		parts[i] = fmt.Sprintf("%s:%t:%t:%t", st.Op, st.PID == s.Environment.RootPID, st.ChildPID != 0, st.TargetPID != 0)
	}
	return strings.Join(parts, "|")
}

var staticPathSecretKeywords = []string{"/etc/", ".ssh", ".aws", ".env", "vault", "secret"}

func staticPathClassKey(s Scenario) string {
	var hitsSecret, hitsTmp bool
	for _, st := range s.Steps {
		lower := strings.ToLower(st.Path)
		for _, kw := range staticPathSecretKeywords {
			if strings.Contains(lower, kw) {
				hitsSecret = true
				break
			}
		}
		if strings.HasPrefix(st.Path, "/tmp/") || strings.HasPrefix(st.Path, "/dev/shm/") {
			hitsTmp = true
		}
	}
	return orderedOpsKey(s) + "|" + strconv.FormatBool(hitsSecret) + "|" + strconv.FormatBool(hitsTmp)
}

func computePrimitiveAmbiguity(scenarios []Scenario, nAtk int) []PrimitiveSignalStat {
	type ab struct{ atk, ben int }
	counts := make(map[string]*ab)
	nTotal := len(scenarios)
	for _, sc := range scenarios {
		seen := make(map[string]struct{}, len(sc.Steps))
		for _, st := range sc.Steps {
			if _, ok := seen[st.Op]; ok {
				continue
			}
			seen[st.Op] = struct{}{}
			c, ok := counts[st.Op]
			if !ok {
				c = &ab{}
				counts[st.Op] = c
			}
			if sc.IsAttack {
				c.atk++
			} else {
				c.ben++
			}
		}
	}
	ops := make([]string, 0, len(counts))
	for op := range counts {
		ops = append(ops, op)
	}
	sort.Strings(ops)

	out := make([]PrimitiveSignalStat, 0, len(ops))
	for _, op := range ops {
		c := counts[op]
		out = append(out, PrimitiveSignalStat{
			Op:        op,
			Attacks:   c.atk,
			Benign:    c.ben,
			Precision: safeDiv(c.atk, c.atk+c.ben),
			PMI:       attackPMI(c.atk, c.atk+c.ben, nAtk, nTotal),
		})
	}
	return out
}

func computeTransitionStats(scenarios []Scenario, nAtk int) (pureTop, ambTop []TransitionSignalStat) {
	type edgeKey struct{ from, to string }
	type ab struct{ atk, ben int }
	counts := make(map[edgeKey]*ab)
	nTotal := len(scenarios)

	for _, sc := range scenarios {
		seen := make(map[edgeKey]struct{}, len(sc.Steps))
		for i := 0; i+1 < len(sc.Steps); i++ {
			k := edgeKey{sc.Steps[i].Op, sc.Steps[i+1].Op}
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			c, ok := counts[k]
			if !ok {
				c = &ab{}
				counts[k] = c
			}
			if sc.IsAttack {
				c.atk++
			} else {
				c.ben++
			}
		}
	}

	for k, c := range counts {
		stat := TransitionSignalStat{
			FromOp:    k.from,
			ToOp:      k.to,
			Attacks:   c.atk,
			Benign:    c.ben,
			Precision: safeDiv(c.atk, c.atk+c.ben),
			PMI:       attackPMI(c.atk, c.atk+c.ben, nAtk, nTotal),
		}
		if c.ben == 0 && c.atk >= 10 {
			pureTop = append(pureTop, stat)
		} else if c.atk > 0 && c.ben > 0 {
			ambTop = append(ambTop, stat)
		}
	}
	sort.Slice(pureTop, func(i, j int) bool {
		if pureTop[i].Attacks != pureTop[j].Attacks {
			return pureTop[i].Attacks > pureTop[j].Attacks
		}
		return pureTop[i].FromOp+pureTop[i].ToOp < pureTop[j].FromOp+pureTop[j].ToOp
	})
	sort.Slice(ambTop, func(i, j int) bool {
		ti, tj := ambTop[i].Attacks+ambTop[i].Benign, ambTop[j].Attacks+ambTop[j].Benign
		if ti != tj {
			return ti > tj
		}
		return ambTop[i].FromOp+ambTop[i].ToOp < ambTop[j].FromOp+ambTop[j].ToOp
	})
	if len(pureTop) > 10 {
		pureTop = pureTop[:10]
	}
	if len(ambTop) > 10 {
		ambTop = ambTop[:10]
	}
	return pureTop, ambTop
}

func binaryEntropy(a, b int) float64 {
	t := a + b
	if t == 0 || a == 0 || b == 0 {
		return 0
	}
	p := float64(a) / float64(t)
	return -(p*math.Log2(p) + (1-p)*math.Log2(1-p))
}

func attackPMI(jointAtk, totalWithFeature, nAtk, nTotal int) float64 {
	if jointAtk <= 0 || totalWithFeature <= 0 || nAtk <= 0 || nTotal <= 0 {
		return 0
	}
	return math.Log2(float64(jointAtk*nTotal) / float64(totalWithFeature*nAtk))
}

func ratioPercent(part, whole float64) float64 {
	if whole <= 0 {
		return 0
	}
	return (part / whole) * 100.0
}

// FormatCorrelationMarkdown renders a detailed Markdown report of cross-layer
// correlations, silo orthogonality, compositions, and information-theoretic ceilings.
func FormatCorrelationMarkdown(corr CorrelationReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s v%s Cross-Layer Correlation Analysis\n\n", corr.Benchmark, corr.Version)
	fmt.Fprintf(&b, "- **Scenarios**: %d (%d attacks, %d hard-negative benign)\n", corr.TotalScenarios, corr.TotalAttacks, corr.TotalBenign)
	fmt.Fprintf(&b, "- **Prior Label Entropy $H(Y)$**: `%.4f bits`\n\n", corr.LabelEntropyBits)

	b.WriteString("## 1. Defense Silo Orthogonality (Pairwise Attack Jaccard & Cohen's Kappa)\n\n")
	b.WriteString("| Adapter A | Adapter B | |A| | |B| | Overlap | Union | Jaccard | Cohen's κ |\n")
	b.WriteString("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n")
	for _, s := range corr.SiloOrthogonality {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %.3f | %.3f |\n",
			s.AdapterA, s.AdapterB, s.BlockedA, s.BlockedB, s.Intersection, s.Union, s.Jaccard, s.CohensKappa)
	}

	b.WriteString("\n## 2. Idealized Multi-System Compositions vs. MingJing-v3-Full\n\n")
	b.WriteString("| Composition | Sync Blocked | Defense Rate | Combined FPR | Synergy Gain | Gap to MingJing |\n")
	b.WriteString("| :--- | :---: | :---: | :---: | :---: | :---: |\n")
	for _, c := range corr.PeerCompositions {
		fmt.Fprintf(&b, "| %s | %d/%d | %.1f%% | %.1f%% (%d/%d) | +%d (+%.1f pp) | -%d |\n",
			c.Label, c.AttacksBlocked, c.TotalAttacks, c.DefenseRate*100,
			c.CombinedFPR*100, c.CombinedFP, c.TotalBenign,
			c.SynergyGainCount, c.SynergyGainPP, c.GapToMingJing)
	}

	b.WriteString("\n## 3. Information-Theoretic Abstraction Ceilings\n\n")
	b.WriteString("| Observable Representation | Buckets | $I(X;Y)$ bits (% of $H(Y)$) | Bayes 0-1 $F_1$ (FPR) | Strict 0%-FPR Ceiling | Ambiguous Cases |\n")
	b.WriteString("| :--- | :---: | :---: | :---: | :---: | :---: |\n")
	for _, ib := range corr.InfoTheoreticBounds {
		fmt.Fprintf(&b, "| %s | %d | %.4f (%.1f%%) | %.3f (%.1f%%) | %.1f%% (%d/%d) | %d/%d |\n",
			ib.Name, ib.DistinctBuckets, ib.MutualInfoBits, ib.MutualInfoPct,
			ib.BayesOptimalF1, ib.BayesOptimalFPR*100,
			ib.ZeroFPRCeilingDR*100, ib.ZeroFPRMaxBlocked, corr.TotalAttacks,
			ib.AmbiguousScenarios, corr.TotalScenarios)
	}

	b.WriteString("\n## 4. Multi-Plane Attack Coupling Matrix\n\n")
	b.WriteString("| Plane Coupling Pattern | Attacks | " + strings.Join(planeMatrixAdapters, " | ") + " |\n")
	b.WriteString("| :--- | :---: |" + strings.Repeat(" :---: |", len(planeMatrixAdapters)) + "\n")
	for _, p := range corr.PlaneCoupling {
		cells := make([]string, 0, len(planeMatrixAdapters))
		for _, name := range planeMatrixAdapters {
			cells = append(cells, fmt.Sprintf("%d/%d", p.BlockedByAdapter[name], p.Attacks))
		}
		fmt.Fprintf(&b, "| `%s` | %d | %s |\n", p.Planes, p.Attacks, strings.Join(cells, " | "))
	}
	return b.String()
}

// FormatCorrelationLaTeXTable renders a publication-ready booktabs LaTeX table
// comparing observable representation information-theoretic ceilings.
func FormatCorrelationLaTeXTable(corr CorrelationReport) string {
	var b strings.Builder
	b.WriteString("% Auto-generated correlation & information-theoretic ceiling table by AgentOS-Bench\n")
	b.WriteString("\\begin{table}[t]\n")
	b.WriteString("\\centering\n")
	b.WriteString("\\scriptsize\n")
	fmt.Fprintf(&b, "\\caption{Information-Theoretic Identifiability Ceilings on AgentOS-Bench v%s ($H(Y)=%.4f$\\,bits).}\n",
		corr.Version, corr.LabelEntropyBits)
	b.WriteString("\\label{tab:agentos_bench_info_bounds}\n")
	b.WriteString("\\begin{tabular}{lcccc}\n")
	b.WriteString("\\toprule\n")
	b.WriteString("Observable Abstraction & $I(X;Y)$ (\\% $H$) & Ambiguous & Bayes $F_1$ & 0\\%-FPR Max DR \\\\\n")
	b.WriteString("\\midrule\n")
	for _, ib := range corr.InfoTheoreticBounds {
		fmt.Fprintf(&b, "%s & %.3f (%.1f\\%%) & %d & %.3f & %.1f\\%% (%d/%d) \\\\\n",
			escapeLaTeX(ib.Name), ib.MutualInfoBits, ib.MutualInfoPct,
			ib.AmbiguousScenarios, ib.BayesOptimalF1,
			ib.ZeroFPRCeilingDR*100, ib.ZeroFPRMaxBlocked, corr.TotalAttacks)
	}
	b.WriteString("\\bottomrule\n")
	b.WriteString("\\end{tabular}\n")
	b.WriteString("\\end{table}\n")
	return b.String()
}
