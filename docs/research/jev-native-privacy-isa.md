# Independent Jev-inspired native privacy optimization

Status: experimental, not an enforcement or accuracy claim.

## Reference and separation

Study: https://github.com/alesha-pro/llm.asm/tree/main/05-ebpf-jev
and its SPEC_CONTRACT.md. Jev uses bounded INT8 recurrent computation, task
storage, explicit deterministic deny floor, model generation and parity tests.
Its README reports 21,280 bytes, 5.65 us median and 12.25 us p99 on its own
Linux 6.12 KVM testbed, not on this project. Its disjoint-family strict-gate
recall is 75%, so a model alone cannot guarantee confidentiality.
No upstream code or weights were copied.

Agent eBPF Filter already implements task/inode labels and synchronous
enforcement in backend/ebpf/ifc_enforcer.c. Keep that deterministic authority.
A future recurrent experiment should use a versioned feature/weight contract,
bounded integer math, generation-safe state and reader-safe publication.
Validate Python/C/BPF bit parity and verifier acceptance before even shadow
deployment. No native x86 SIMD inside standard eBPF: the kernel owns JIT code
generation, GOAMD64 changes only the userspace Go executable.

## Implemented userspace microkernel

The existing native inference rewrite kernel stores signed INT8 weights in
bucket-major layout and accumulates INT32 scores. Exactly 32 labels use a
specialized lane update; other label counts retain the previous scalar loop.
GOAMD64=v1 or purego uses scalar; v2 SSE4.1; v3 AVX2;
v4 AVX-512F. ARM64 uses the baseline NEON path described below; other architectures retain scalar. Every variant preserves signed widening and wraparound exactly.
Compile-time Go ISA levels are minimum CPU requirements, not runtime dispatch:
keep v1 as the default distributable. v4 may be slower than v3 depending on CPU,
frequency and working set; select based on end-to-end measurements. No release
installer or supported minimum CPU is changed by this experiment.

Run scripts/bench-native-privacy-isa.sh on compatible Linux hardware. It
checks CPU support by attempting the Go test binary itself; use a v4-capable
host to run all four levels. Compare the existing BenchmarkNativeInferenceJSON
at 1, 8 and 32 labels and the accumulation microbenchmark. Report hardware,
Go version, repeated measurements and allocations; do not infer hook latency
from userspace timings.

## Privacy boundary

AstrLink (https://github.com/Calcium-Ion/AstrLink) is a local AI API gateway,
not a TLS implementation. Existing Renew observer integration and optional
Magpie Guard sidecar are separate. Prefer explicit local endpoint routing,
pre-egress inspection, recipient-bound policy, and verified upstream TLS;
never introduce certificate interception, raw plaintext capture, or automatic
proxying of arbitrary processes. The built-in strict privacy middleware remains
authoritative and must not treat no model match as proof of safety.
The accelerated native rewrite model is optional and not a complete privacy
classifier (including escaped/structured input and multilingual PII).
It does not replace or disable SSL/TLS libraries or the mandatory policy.

Next experiments: synthetic-data student model with family-disjoint held-out
evaluation; compare deterministic rules, a tiny linear classifier and a bounded
recurrent metadata model. Measure per-category span recall, over-redaction,
unknown/abstention rate, end-to-end p50/p99, verifier processed instructions,
and isolated dummy-canary egress. Require deterministic deny precedence and
no plaintext in kernel events or persisted logs. Do not ship model weights or
enable enforcement until these gates pass.

## Measured standalone experiments (2026-11-30)

On Intel Xeon Platinum 8370C, Go 1.23.2, linux/amd64, one 100 ms run per
variant, the standalone 32-lane accumulator measured v1 17.77 ns/op,
v2 4.840 ns/op, v3 3.411 ns/op, v4 5.791 ns/op. Randomized parity
(512 trials x 32 updates, signed bytes and arbitrary INT32 initial values)
passed all four builds and purego. These are isolated kernel measurements,
not production proxy or eBPF hook timings. The BPF change defers per-CPU
stats lookup until counters need updates; verifier and live workload results
remain required.

Run the optional synthetic experiment from the repository root:

    python3 research/train_tiny_privacy.py --output /tmp/tiny-privacy.json

The 256-bucket, two-head linear model contains 512 INT8 weight bytes and
exports the existing v1 native rewrite format. No external data, models or
weights are imported; the model is not installed or enabled. On 1,200
synthetic training tokens and 800 tokens from different held-out templates,
183/200 emails and 112/200 secret tokens were detected; 62/400 benign tokens
were flagged. Sensitive recall 73.75%, false-positive rate 15.5%. This
negative result rules out standalone enforcement. The two-head model uses
the scalar path, not the 32-lane assembly path. Real multilingual/contextual
privacy, decoded JSON span parity and independent data evaluation are absent.
Do not use this fixture as a production policy or as proof of privacy.

## ARM64 specialization

AArch64 uses baseline ARMv8-A Advanced SIMD, not a higher minimum ISA.
The signed widening accumulator consumes sixteen labels per wide iteration,
then eight and four with exact-width tail loads. Scalar handles the final 0–3 labels.
This expands SIMD coverage to every label count from 4 through 32 while
preserving the 2-head student path. No changes to weight layout, score
ordering or policy semantics. The purego tag disables all assembly.

GOARM64=v8.0 remains the default for broad compatibility (including Cortex-A53).
LSE builds may improve unrelated runtime atomics on supported CPUs;
they do not change this accumulation routine. DotProd/I8MM apply to
multiply-accumulate/dense matrices, not the current independent signed add
lanes; SVE/SVE2 and SME are future experiments requiring feature detection,
runtime/OS register-state compatibility and real measurements. Do not infer
support from the architecture version alone, or enable them in a generic build.

CI runs native ARM64 baseline and purego parity and benchmarks, compiles
representative v8/v9 targets, and executes the LSE build only when advertised.
Local standalone GOARM64=v8.0/v8.1/v8.2/v8.4 builds succeeded (Go 1.23.2).
The baseline assembly was disassembled and signed widening verified;
the scalar parity test passed on the local x86 host. The final 16-lane unroll
was also cross-compiled at v8.0 and disassembled; the earlier higher-level
builds tested the 8-lane implementation. ARM64 execution and
performance remain unverified locally. No ARM64 speedup is claimed.
