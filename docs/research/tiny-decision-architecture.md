# Tiny decision architecture: feature-driven research decision (ADR)

Status: selected experimental architecture; no trained candidate, no production
policy change. Research cut-off 2026-11-30. Based on published abstracts and
repository source, not a reproduction of paper results.

## Evidence and competing architectures

- [Hofmeyr et al., Intrusion detection using sequences of system calls (1998)](https://doi.org/10.3233/JCS-980109):
  short sequences carry behavioral evidence; retain ordered state.
- [Kumar et al., Bonsai, ICML 2017](https://proceedings.mlr.press/v70/kumar17a.html):
  sparse low-dimensional shallow trees fit constrained devices. Compare a
  shallow tree before adding recurrence, not the full existing forest in BPF.
- [Gupta et al., ProtoNN, ICML 2017](https://proceedings.mlr.press/v70/gupta17a.html):
  compressed learned prototypes are a compact non-recurrent comparator.
- [Kusupati et al., FastGRNN, NeurIPS 2018](https://proceedings.neurips.cc/paper_files/paper/2018/hash/ab013ca67cf2d50796b0c11d1b8bc95d-Abstract.html):
  residual/gate parameter reuse and quantization motivate cheap recurrent
  state. The proposed fixed per-channel gate below is an original simplification,
  not FastGRNN's input-dependent learned gate or a reproduction.
- [Hara and Sasabe, Computer Networks 2024](https://doi.org/10.1016/j.comnet.2024.110188):
  compare fixed-point NN and trees under actual eBPF constraints; their packet
  processing results do not establish Agent LSM latency.
- [Geifman and El-Yaniv, SelectiveNet, ICML 2019](https://proceedings.mlr.press/v97/geifman19a.html):
  learn rejection and measure risk versus coverage; raw logits are not calibrated probabilities.
- [Joulin et al., fastText, EACL 2017](https://aclanthology.org/E17-2068/):
  hashed local text features make efficient classification baselines.
- [Bai et al., TCN, 2018](https://arxiv.org/abs/1803.01271):
  temporal convolutions are a sequence-model alternative; compare against
  recurrent and stateless baselines. Depthwise character convolution below is
  an engineering adaptation, not their architecture.
- [Jiao et al., TinyBERT, Findings EMNLP 2020](https://aclanthology.org/2020.findings-emnlp.372/):
  motivates offline teacher/student distillation, not on-device Transformer deployment.
- [Yu et al., MINIM, ICML 2026](https://proceedings.mlr.press/v306/yu26bq.html)
  and [Shen et al., PII-Bench, ACL 2026](https://aclanthology.org/2026.acl-long.227/):
  separate detection from task necessity. PII-Bench evaluates 2,842 cases,
  including multi-subject relevance; exact recognition does not prove disclosure
  is necessary. MINIM targets UI observations, not this gateway.
- [llm.asm/05-ebpf-jev](https://github.com/alesha-pro/llm.asm/tree/main/05-ebpf-jev):
  engineering reference (not peer-reviewed evidence); bounded INT8 state,
  verifier and bit parity, no source or weights imported.

## Actual feature sources and placement

The stable userspace 128-dimensional catalog in
backend/app/ml/feature_taxonomy.go is 32 command/process, 32 argument stats,
32 LSH embedding, 16 history, 8 temporal, 8 network audit. Existing training
uses a tuned 72-tree depth-14 forest on its command corpus. Keep its ABI and
training pipeline unchanged; this is a userspace event-level baseline, not
a validated sequence teacher. A grouped command split does not prove run
or family generalization (see backend/app/ml/holdout_split.go).

The LSM IFC implementation already has 32-byte task labels, 16-byte inode
labels, 5 taint bits, 6 capabilities, spawn budget, eight hooks and task/inode
storage. It cannot access the full userspace vector synchronously. Do not
feed unavailable features as silently zero-valued observations. Kernel student
gets its own feature schema, computed at hook time, before model output or
policy outcome. Never use final verdict, teacher prediction, future events,
raw file paths, raw commands, recipient names, PID or run hash as predictors.

### K24 v1: 24 bounded INT8 features, 0..127

| Index | Source | Encoding |
| --- | --- | --- |
| 0..7 | task_alloc, file_open, file_permission, bprm_check_security, inode_unlink, inode_rename, socket_connect, socket_sendmsg | one-hot 127 |
| 8..9 | current task conf_taint | secret/private bits |
| 10..12 | current task integ_taint | untrusted/external_net/tool_output bits |
| 13..18 | current cap_mask | net_egress/untrusted_egress/file_write/file_unlink/exec_untrusted/secret_read bits |
| 19 | spawn_budget | min(budget,127), no normalization per dataset |
| 20..21 | file read/write intent | boolean 127; not applicable = 0 |
| 22 | network destination classification available | boolean 127 |
| 23 | classified non-loopback IP destination | boolean 127; zero when unknown/not applicable |

Use pre-decision task label; for file hooks use existing resolved operation
intent, not payload. A future v2 may add pre-read inode class if demonstrated
useful; avoid version drift. Known destination means a validated sockaddr or
connected socket peer; non-loopback is not the same as unapproved recipient.
For network hooks with missing destination, abstain independently of score.
For untracked tasks, unavailable required label or lost sequence state, no
model verdict; deterministic enforcement remains authoritative.

## K24-R16: primary kernel behavior candidate

x[24] + prior h[16] -> INT8 affine 40x16, INT32 bias -> clipped ReLU [0,127]
-> per-channel fixed residual gate (alpha 0..128)
-> h_next[16] -> INT8 affine 16x4 -> signed clipped logits [-128,127].
No sigmoid, exponent, division other than power-of-two shifts, dynamic
allocation, raw text, or user-space round trip in planned BPF inference.

candidate_j = clamp(floor((bias_j + dot(W_j,[x,h])) / 2^s1),0,127)
h_next_j = ((128-alpha_j)*h_j + alpha_j*candidate_j + 64) >> 7
logit_k = clamp(floor((bias_k + dot(V_k,h_next)) / 2^s2),-128,127)

Use signed floor shifts identically in Python, Go and BPF; constrain bias
to +/- 2^24 and shifts 0..15 to prove no INT32 accumulator overflow.
4 output heads: disclosure-risk, unsafe-action-risk, behavioral anomaly,
reject/uncertainty. Independent labels, not four mutually exclusive actions.
Raw logits are not probabilities. Fit thresholds/calibration on a disjoint
validation set. Unknown must not be translated into safe or allowed.

Exact parameter payload: 40*16+16*4=704 INT8 weight bytes; 20*4=80 bias bytes;
16 gate bytes; 2 shift bytes = 802 bytes, excluding version, integrity,
thresholds and storage alignment. 704 MACs plus 32 gate multiplies per
evaluated event. 16-byte hidden state plus proposed separate 4-byte model
generation, 4-byte lease generation, 8-byte last monotonic time = 32 bytes
payload/task (map overhead excluded). Do not modify existing IFC ABI.
A stateless 24->16->4 comparator has 448 weight bytes +80 bias +2 shifts=530
bytes. Further comparators: deterministic-only, depth-4 tree, sparse logistic,
compact oblivious forest, no-gate RNN, R8/R16/R32 and FastGRNN-inspired
input-dependent gate if the residual model is insufficient.

Lifecycle: inherit state on successful fork using task storage, preserve
on exec, do not transfer to unrelated tasks. Separate generation-scoped
state; on mismatch reset model state and mark warmup/abstention, never clear
IFC labels. Invalidate on lease change or clock discontinuity. Evaluate
only tracked, relevant events; state update must be bounded and auditable.
Do not add model decision to LSM return until verifier, live latency,
concurrency, generation swap and false-denial gates pass. No IPC wait inside
a non-sleepable hook. No new implicit loopback or gateway trust.

## U-128 behavior teacher and P-32 privacy student

U-128: retain the existing forest as an offline behavior teacher/baseline
where its features are available. Train a sequence teacher on real ordered
event sequences before distilling sequence labels; compare to forest on
identical inputs and report feature-availability mismatch. Do not distill
the deterministic policy verdict as if it were independent ground truth.

P-32 is a separate userspace contextual span detector candidate:
- Decode JSON values using the strict gateway parser; represent Unicode
  scalar positions with reversible byte-offset mapping. Use hashed character
  n-grams/character classes with 2,048 buckets x 16 INT8 embedding (32,768 B).
- 3 depthwise-separable Conv1D blocks, width 16, kernel 3, dilations 1,2,4;
  each depthwise+pointwise has 48+256 weights, total 912 bytes. Local
  receptive field 15 positions; bounded overlapped windows, overlap >=14,
  verify full span reconstruction and Unicode offsets. Longer structures
  require rules or fallback; avoid treating no match as safe.
- 17 BIO logits for eight initial entity classes (person, address, phone,
  email, account, payment card, credential, private identifier) plus O:
  272 weights. Train span tagging, not whole-token replacement.
- Separate field-level 24->16->3 INT8 MLP (432 weights) for sensitivity,
  task-necessity, reject score. Metadata includes trusted source class,
  resolved recipient class, JSON field category, explicit user intent
  availability and span summaries; use presence indicators. Freeze exact
  feature schema before training. Necessity is advice, not declassification.
- Total raw INT8 weights 34,384 B, excluding biases/scales/metadata and
  working memory. Target <64 KiB artifact; evaluate 8/16/32 channels and
  different hash budgets. Candidate only; no claim of accuracy.

Run known-pattern/strict context rules first, union model spans with rule
findings, then deterministic recipient-aware allow/drop/redact/block policy.
An optional local AstrLink Guard teacher/reviewer may label synthetic or
authorized public examples; uncertain cases use configured deterministic
block or explicit local reviewer. No remote plaintext inference, SSL
interception, logs or model-controlled authorization. Preserve authenticated
upstream TLS. A permitted local gateway is not automatically a safe sink.
The tiny two-head N-gram model from the previous experiment remains a baseline
(73.75% sensitive recall, 15.5% benign false-positive rate on its synthetic
held-out templates), not a mandatory classifier.

## ISA and deployment

eBPF JIT stays architecture neutral. K24 inference reference is scalar
fixed point. Userspace parity kernels: existing scalar, SSE4.1, AVX2,
AVX-512 and ARMv8 NEON. The new dense dot products warrant a separate
signed-INT8 dot primitive (not the previous label accumulator).
Compare AVX2 widening, AVX-512/VNNI only with correct signed correction and
feature detection; NEON widening, SDOT, I8MM (batched matrix work), and
SVE2 only when measured and safe. No special instruction requirement for
baseline x86-64-v1 / ARMv8.0. Do not choose based on ISA name alone.

## Experiments and decision gates (proposed, not measured)

Ablate state, feature groups, gates, input width, teacher supervision and
quantization. Compare parameter bytes, working memory, MACs, actual verifier
processed instructions, syscall p50/p99, ring drops, task storage overhead
and full gateway latency/allocations. Use same event stream for deterministic,
tree, stateless and recurrent models. Split by run, workflow family, agent
harness, recipient and time; fit calibration on separate groups, freeze the
test set. No raw secrets in data or artifacts; public/synthetic fixtures only.
Report group-level strict BLOCK recall and benign false-denial Wilson bounds
using existing group metric semantics. Also report risk-coverage, calibration,
privacy exact-span and character recall, per-class multilingual precision,
task utility and synthetic canary bytes at allowed/denied sinks.

Initial promotion targets (subject to owner review): 100% integer parity
across Go/Python/BPF and supported ISA builds; zero deterministic-policy
regression; no unapproved synthetic canary bytes; upper 95% benign group
false-denial <= 1%, lower 95% critical recall >= 99% on independent held-out
groups, with sample size/coverage explicit; incremental hook p99 <= 5 us
on specified reference CPU vs deterministic baseline. These are targets,
not guarantees. If recurrent model fails to improve risk-coverage at matched
latency, prefer tree/stateless. If tiny span model cannot meet per-category
recall and utility, retain rules plus optional local teacher rather than
relaxing the policy. No automatic promotion from this ADR.


## Accelerator implementation follow-up

See [CPU ISA and integrated GPU acceleration experiments](tiny-decision-accelerators.md)
for the implemented K24 dot kernels, scalar parity oracle, local standalone
CPU measurements and explicit GPU benchmark. P-32 remains unimplemented.
