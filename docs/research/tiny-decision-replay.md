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
