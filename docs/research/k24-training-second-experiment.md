# K24-R16 second experiment: session loss, length stress and K26 history tree

Status: experimental synthetic-only candidates. No production call sites,
weights, enforcement changes or promotion. Local run with torch 2.10.0+cpu,
NumPy 2.3.5; 30 epochs; seeds 42, 43, 44; one CPU thread.

## Design

Compared to v1, the training set grows from 1,200 to 2,400 sessions, and from
24,000 to 57,600 events. Validation: 1,200 x 24 = 28,800; test: 1,600 x 32 =
51,200; long stress: 1,600 x 128 = 204,800. Train/validation/test template
IDs are disjoint, but all are variants of one procedural generator and some
hook distributions recur. They are not independent real workloads.
Acquisition, untrusted taint and burst motifs vary separately. There are
816 negative disclosure runs and 502 negative burst runs in the main test.
The original four heads still predict synthetic proxies, not real leakage
or calibrated uncertainty.

Matched comparison trains K24-R16 with identical data, seed, epoch budget
and model dimensions. Add a 0.5-weighted loss on the lowest positive score
in positive runs and highest score in negative runs. Fit event or group
thresholds only on validation; event FPR <=5%, group calibration also
requires negative-run FPR <=5%. Threshold 128 (never flag) is allowed,
so report recall as well as false-positive rates. The group threshold
maximizes strict positive-run recall, then event F2. Test metrics are
computed from integer export. Wilson bounds apply to synthetic sessions
conditional on the generator, not to external security risk. Seed 42
exports a fixed parity candidate, not a test-selected best seed.

## Actual larger experiment (means across 3 seeds)

| Calibration / training | Disclosure recall | Disclosure negative-run FPR | Burst recall | Burst strict-run recall | Burst negative-run FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| Event / baseline | 98.68% | 1.23% | 91.90% | 80.21% | 24.90% |
| Event / group loss | 98.76% | 1.51% | 92.21% | 81.21% | 15.07% |
| Group / baseline | 99.91% | 1.76% | 64.79% | 42.50% | 2.59% |
| Group / group loss | 99.85% | 1.88% | 74.21% | 53.37% | 1.99% |

At group calibration the group loss improves burst recall by 9.42 percentage
points and strict-run recall by 10.87 points. Disclosure false alarms do not
improve. Burst recall ranges 53.25–94.80% across seeds, so stability is
insufficient. The same seed-42 model, fixed thresholds, 128-event stress:
disclosure event recall 99.17%, strict-run recall 92.87%, negative-run FPR
0.12%; burst event recall 61.02%, strict-run recall 17.00%, negative-run FPR
7.27%. An earlier smaller 128-per-template, 20-epoch trial also found group
loss was not a consistent improvement (group-calibrated burst recall
21.45% vs 21.58%). Neither neural candidate meets deployment criteria.
No direct comparison of v1 and v2 percentages as if data were identical.

## K26 history-aware shallow-tree challenger

Add two causal features to the existing K24 snapshot: saturated event count
since previous read, and count of current hook in the inclusive last-five
window. Four trained depth-4 trees have 11/9/7/7 nodes (34 x 5 = 170 bytes
actual node payload; bounded Go object reserves 620 node bytes plus ready
flag, JSON larger). Eight bytes per-run history; at most four branches/head,
no multiplication and no per-event allocation on valid inputs.

On the 51,200-event test AND 204,800-event long stress, all four heads have
100% event and strict-run recall and zero false positives. This is expected:
the features directly expose the synthetic labeling rule, and the explicit
oracle is also perfect. It does not establish that trees recognize actual
exfiltration, harmful actions or recipient authorization. Prefer explicit
history and deterministic enforcement for these known predicates; compare
learned candidates only on independently labeled traces where rules fail.
No feature ABI change to K24-R16 or IFC; K26 is separate.

Exported integer tree outputs exactly match scikit-learn on validation/test/
long-test (284,800 events x four heads). Local isolated Go 1.23.2 test of
the new history tree with the existing Features/Logits types mirrored
passed 4,096 steps across 80 runs, topology validation and zero allocation
check. Native repository CI will regenerate both model families and test
AMD64/ARM64. No actual BPF verifier, GPU or target-kernel timing in this run.

## Reproduce

    python research/train_k24_v2.py --output /tmp/k24-v2
    python research/export_k26_tree.py --output /tmp/k24-v2

The existing K24 CI also produces v1; v2 candidate, tree candidate, parity
fixtures and detailed JSON metrics are experimental artifacts only. Before
any operational adoption, collect complete pre-decision Hook snapshots
with separate outcome labels and loss/generation markers; prove state
lifecycle and verifier bounds; compare real benign/unsafe workflows,
calibration, group-level confidence bounds and actual end-to-end latency.
