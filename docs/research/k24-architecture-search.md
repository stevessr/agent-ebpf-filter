# Automated constrained architecture search (K24/K26)

The prior real kernel CI (46552311484) passed: 12 controlled sessions,
1,180 pre-hook records, all eight hook types, zero reserve loss; both frozen
candidates replayed 1,180/1,180 events. The underlying kernel execution is
real; workloads and payloads are controlled fixtures. No independent risk
labels exist on these real captures.

## Search space and split discipline

11 learned configurations: K24/K26 depth 1,2,3,4 trees (8); K24-static16,
K24-R16 event loss and K24-R16 group loss (3). Nine neural fits (3 seeds
42/43/44, fixed 20 epochs). Fixed seed 42 artifact, not best-seed selection.
Static16 and K24 trees currently share the existing full recurrent/tree
Go runtime, respectively; do not credit zero weights or unused history
as removed runtime bytes. Tree bytes count actual nodes (5 bytes each),
not the 620-byte fixed-capacity Go node array; state payload 8 bytes.
RNN 802-byte parameters, 16-byte state. Exact synthetic history-rule
oracle is an explicit comparator, not a learned deployable candidate.

Separate procedural family IDs for training and validation; calibration
and selection use disjoint seeds and lengths. Long validation uses a
predeclared label-stratified pool (first 400 runs per family plus all
burst-negative runs from 2000/family) because natural 128-event sequences
contain very few negative burst runs. It is a stress sample, not a
population-prevalence estimate. New held-out template IDs 13–16 and seeds
9933/9944 are generated only AFTER choices are written to selection.json.
The generator and some hook distributions overlap with previous work;
this is not independent real-world generalization.

## Hard research constraints, then Pareto selection

All four heads, both selection lengths, all training seeds: at least
30 positive and negative runs/head, Wilson 95% lower bound of strict
positive-run recall >=90%, upper bound of negative-run alert rate <=10%.
Per-target native median <=1000 ns/step, zero allocations in all three
repetitions, payload <=802 bytes and per-run state <=16 bytes. These
are researcher-chosen exploration thresholds, NOT deployment gates.
Production remains disabled regardless of synthetic results.

Native Go profiles replay the actual same capture artifact for every
candidate, compare exported scores against Python integer fixtures
(and Go scalar recurrence), require full coverage, then benchmark Step
with sequence state reset, GOMAXPROCS=1, 3 repetitions, no capture or
I/O in timed loop. x86-64 v1 and ARM64 v8.0 required; v2/v3/v4 only
executed on supported hardware. No GPU or in-kernel timing inference.
Artifact digest binds each candidate to its profile.

For each measured target, filter hard failures, compute nondominated
frontier over worst recall lower bound, worst FPR upper bound, median
latency, parameter payload and state bytes. Among admissible Pareto
candidates choose lowest measured median latency, then parameter/state
size, then confidence bounds, then stable ID. No eligible candidate
means null (no selection). Near-tied timings may be noise, not a
significant speedup. Report all three timings in profile artifacts.
The final stage opens a fresh synthetic test only after the selection
is frozen; no test-driven reselection. A perfect synthetic rule oracle
means learned advantage is not established. Real capture coverage is
not accuracy; no independent labeled real data, BPF model verifier or
native LSM overhead here. Never automatically ship weights, change
IFC decisions, or enable production inference.

Workflow: K24 actual kernel capture -> architecture-search ->
architecture-profile (AMD64/ARM64) -> architecture-select. Artifacts
include candidate files, validation metrics, real-trace profiles,
selection.json and architecture-report.json.
