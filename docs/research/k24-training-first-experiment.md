# K24-R16 first training experiment

Status: synthetic candidate only, NOT enabled or packaged. No policy change.
Local run 2026-11-30: Python NumPy 2.3.5, PyTorch 2.10.0 CPU,
scikit-learn 1.8.0, single thread, seed 42, 20 epochs, 400 runs/template.
K24 contract from tiny-decision-architecture.md; export uses the exact
integer reference with shifts 7/5. Training uses fake quantization with
straight-through gradients; metrics are from integer export, not float logits.

## Data and limitations

8 disjoint procedural template IDs (3 train, 2 validation, 3 test), varied
hook distributions and motif spacing. Each run has 20 ordered observations
and zero initial state. 1,200 train / 800 validation / 1,200 test runs
(24,000 / 16,000 / 24,000 events). These are variations of ONE synthetic
generator, not independent external datasets or actual LSM captures.
Repository runtime-replay events lack complete pre-hook task/inode label,
capability and destination snapshots; do not treat them as valid K24 records.
Targets are synthetic proxies: tainted external egress following a recent
read; untrusted write/exec/unlink/rename; repeated hook burst; tainted
external destination with authorization unknown. The last head is a
proxy for unavailable recipient context, not calibrated model uncertainty.
No real leakage labels, teacher supervision, or private data.

Thresholds selected only on validation by maximal F2 at event FPR <=5%.
The test is not used to fit thresholds. Tree is four depth-4 independent
trees. Stateless-16 zeroes recurrent weights and fixes alpha=128.
The explicit synthetic rule oracle exactly recovers 96,000 test binary
labels from observed history; this is tautological, not a real IFC benchmark.
It demonstrates that the generator cannot establish an advantage over
simple deterministic history counters.

## Actual local held-out integer metrics

| Model | Disclosure recall | FPR | Burst recall | FPR |
| --- | ---: | ---: | ---: | ---: |
| K24-R16 | 97.43% | 3.03% | 64.20% | 1.72% |
| Stateless-16 | 66.73% | 2.51% | 12.90% | 2.42% |
| Depth-4 tree | 39.57% | 1.35% | 10.69% | 1.57% |
| Synthetic rule oracle | 100% | 0% | 100% | 0% |

K24-R16 thresholds [29,25,44,33].
Disclosure proxy: TP=3570 FP=617 FN=94 TN=19719; strict run recall
92.57% (1084/1171), negative-run FPR 48.28% (14/29).
Unsafe-action proxy: TP=1557 FP=0 FN=0 TN=22443; strict run recall 100%,
negative-run FPR 0/801. This label is deterministic in the generator.
Burst proxy: TP=1135 FP=383 FN=633 TN=21849; strict run recall 45.29%,
negative-run FPR 10.53% (38/361).
Recipient-unknown proxy: TP=4724 FP=68 FN=0 TN=19208; strict run recall
100%, negative-run FPR 7.69% (1/13). Very small negative-run denominators
make reliability conclusions inappropriate. Models fail the proposed
group-level safety targets. Retain deterministic rules. Do not promote
any weight or threshold as a security policy, even for synthetic use.

## Reproduction and parity

    python -m venv /tmp/k24-env
    . /tmp/k24-env/bin/activate
    pip install -r research/requirements-k24.txt
    pip install torch==2.10.0 --index-url https://download.pytorch.org/whl/cpu
    python research/train_k24.py --output /tmp/k24-output
    cd backend/internal/tinydecision
    GO111MODULE=off GOWORK=off K24_PARITY_FILE=/tmp/k24-output/parity.json go test -run '^TestTrainedParity$' -v

Local isolated Go 1.23.2 x86 reference tests passed all v1/v2/v3/v4 and
purego: 64 ordered traces x 20 steps, every hidden state and logit exact
vs Python integer evaluation. ARM64 cross compilation passed; this
trained fixture has not yet been executed locally on ARM64.
CI trains from scratch, uploads explicitly experimental artifacts, and
checks generated fixtures on native x86/ARM64; no installation or promotion.
Local report and candidate are generated, not committed. The payload is
802 bytes; JSON encoding is larger. Not a BPF verifier result or GPU test.

## Next evidence

Collect consented or synthetic instrumented hook snapshots with complete
pre-decision features and independent run/outcome labels, not verdict
re-labeling. Compare against deterministic counters on the same traces.
Add independently sourced scenario families, long histories, drift,
missing-event/lease generation tests, matched benign workflows, multiple
training seeds and uncertainty calibration. Measure strict group recall,
confidence bounds and false-denial at fixed coverage. P-32 remains a
separate unimplemented architecture; this experiment does not train it.
