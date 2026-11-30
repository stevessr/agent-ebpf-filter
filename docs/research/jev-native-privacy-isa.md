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
GOAMD64=v1 or non-amd64 or purego uses scalar; v2 SSE4.1; v3 AVX2;
v4 AVX-512F. Every variant preserves signed widening and wraparound exactly.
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
