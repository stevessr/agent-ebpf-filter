# Offline tiny-decision replay contract

No production hook or policy change. The simulator adapter reads the actual
pre-operation task label, not a synthetic reconstruction from syscall names
or a post-decision verdict. A real LSM collector is not implemented here.
The eight hook indices and five taint/six capability bits were checked against
backend/ebpf/ifc_enforcer.c. The simulator also models target-binding logic
that is not in the eight kernel hooks; its verdicts are not independent labels.

One ReplayStream per verified task lifetime. An external collector must
provide a monotonically increasing epoch for that identity, attempted
observation sequence numbers (including missed attempts), monotonic timestamp,
lease generation and explicit fresh zero-state boundary. Do not treat raw
PID, per-CPU tracepoint sequence, random kernel generation, a reconnect or a
lease change as proof of a fresh task. Fork inheritance requires a future
explicit verified state transfer; do not silently reset a child with inherited
history. No live model reload in this object.

Flat JSON record: epoch, sequence, monotonic_ns, lease_generation, start,
hook, conf_taint, integ_taint, cap_mask, spawn_budget, read, write,
destination_known, non_loopback. Every field is required even when false/zero.
Reject duplicates, unknown/null fields, numeric overflow and trailing data.
No raw text, paths, endpoint, PID, run ID or policy verdict accepted.
Task identity is out-of-band, pseudonymous and must be established by caller.
The wire is a research schema, not a BPF ABI. Maximum 4096 bytes/record.

Abstain with an explicit reason and no logits on missing start, gaps,
duplicate start/sequence, time rollback, changed lease, unavailable feature or
model. Once history is incomplete, only a higher verified fresh epoch can
recover; old epochs are ignored without changing current state. A malformed
wire record must abort the stream at the caller; do not skip it. Neither
recurrent nor tree output may authorize, override IFC, or imply safety.
No assumed warmup length for recurrent state. Score pointers intentionally
distinguish absent scores from zero logits; this is offline replay, not the
allocation-free hot path. Inputs are trusted snapshots, not authenticated
evidence; provenance must be established separately.

TinyPreHookObservation is an explicit simulator-only helper that must be
called BEFORE the matching operation with validated IP/flags. It rejects
untracked tasks, zero generation, empty permissions and unknown destinations.
For non-IP/unavailable peer information, abstain; no attempt to infer an IP
from arbitrary strings. Pre-hook task label excludes the current inode's
new taint; this is the existing K24 contract, not a complete risk view.

Future collection: opt-in metadata-only per-task stream with verified birth,
generation, attempt counter and ring-buffer loss reporting. Collect independent
outcome annotations by blinded reviewers, not IFC verdicts or synthetic
oracle rules. Group split by workload family/host/time; measure coverage,
strict run recall and false alarms separately from abstentions. Do not log
payload or introduce additional permissions. Real kernel verifier and
collection overhead must be measured before enabling any hook instrumentation.

## Offline evaluation

Build the standard-library-only CLI from backend:
    
    go run ./cmd/k24-replay -kind tree -model /tmp/k24-v2/tree_candidate.json < snapshots.jsonl > scores.jsonl

Use one file per verified task lifetime; discard partial output if CLI exits
nonzero. No labels in snapshots. Candidate thresholds are checked but raw
scores are emitted; no decision is made. A separate evaluator joins independent
annotations by (epoch, sequence) for each run. Manifest is a JSON array of
objects with run, family, scores, labels strings. Labels are JSONL records with
epoch, sequence, labels (four binary labels). Paths relative to manifest.
    
    python research/eval_k24_replay.py --manifest manifest.json --candidate /tmp/k24-v2/tree_candidate.json --kind tree

Unmatched or duplicate records abort evaluation. Abstentions count as missed
positives for recall, and coverage/fully-scored negative runs are explicit;
observed alert rates are not evidence that unscored negatives were safe.
No independent labeled real traces were available in this change; these
tools establish the evaluation interface rather than claim a new accuracy.

## Performance evidence

Training CI also benchmarks both v2 K24 and K26 trained weights on the same
K26 fixture sequences (reset at boundaries), with allocation counts and three
repetitions on native AMD64/ARM64. This is model-only latency, not LSM hook
or whole replay latency. No timing claims before successful job logs.
Manifest evaluation rejects duplicate run IDs and reused resolved files;
it cannot detect duplicate content copied under different names or events
absent from both score and label streams. A verified capture manifest and
independently audited labels remain prerequisites for real-world metrics.
