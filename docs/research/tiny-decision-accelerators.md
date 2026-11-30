# CPU ISA and integrated GPU acceleration experiments

Status: isolated experimental model reference, not a production enforcement
path. No changes to eBPF JIT, IFC policy, release ISA baseline or TLS.
No learned weights are used; all fixtures are generated locally.

## CPU backend
K24-R16 now has a scalar oracle (StepScalar) and a native Step; the
16-lane signed dot kernels handle inputs 0..127 and signed INT8 weights,
preserving exact INT32 accumulation, shifts, gates and logits.
40-wide rows use two vector blocks plus an 8-element scalar tail.
No CGO, external runtime, implicit higher minimum ISA or heap allocation.

- amd64 v1: scalar; v2: SSE4.1 widening + PMADDWL; v3: AVX2 widening +
  VPMADDWD; v4: AVX512 VNNI only if CPUID leaf 7 ECX bit 11 is present,
  otherwise AVX-VNNI if advertised, else AVX2. GOAMD64 v4 runtime checks OS-enabled AVX512 state.
  v3 also checks CPUID (7,1).EAX[4] and uses VEX AVX-VNNI when available,
  without requiring AVX512VL.
- arm64 v8 baseline: NEON SMULL/SMULL2 and SADDLV; Linux uses SDOT only
  when AT_HWCAP bit 20 (ASIMDDP) is advertised; Darwin checks
  hw.optional.arm.FEAT_DotProd. Other OSes use NEON
  conservatively. purego is always available.
- AMX, I8MM, SVE/SVE2, SME and NPU are not
  implemented. They require measured larger/batched matrix kernels and
  appropriate OS feature gating. A higher GOARM64 level is not evidence of
  actual extension use. No SIMD in standard BPF programs.

## Local standalone measurements
Intel Xeon Platinum 8370C VM, Go 1.23.2, linux/amd64, GOMAXPROCS=1.
Median of three 150 ms benchmark runs on the standalone dot+model step
reference (random synthetic parameters, recurrent state carried over).
These are not full repo CI, real Agent workloads or LSM hook timings.

| Build | Backend | K24 step median ns/op | Heap allocations |
|---|---|---:|---:|
| v1 | scalar | 546.5 | 0 |
| v2 | SSE4.1 | 373.3 | 0 |
| v3 | AVX2 | 366.9 | 0 |
| v4 | AVX512 VNNI | 394.6 | 0 |

All four local standalone builds passed 8,320 dot cases (lengths 0..64,
128 trials each) and 8,192 recurrent step cases; v4 AVX2 fallback also
tested. Linux arm64 and Darwin arm64 cross compilation succeeded. No native
ARM64 execution available locally. CI now tests actual host capabilities,
not merely architecture version. Follow-up AVX-VNNI encoding was verified
by disassembly; CPUID reported unavailable on the local host, so its test
skipped execution. v3/v4 parity passed again and Darwin cross compilation
with sysctl detection succeeded. No Apple execution claimed.
Select the fastest measured backend, not
highest ISA. v4 may lose for short vectors.

## OpenCL iGPU experiment
Run in an optional isolated Python environment with numpy and pyopencl and
a working vendor OpenCL ICD. The script uses only synthetic K24 features,
never production plaintext. It compares NumPy int32 CPU and an OpenCL
integer GPU kernel for independent event/state pairs. GPU must be explicitly
selected and must pass exact hidden-state and logit parity; no CPU fallback.

    python research/bench_k24_opencl.py --cpu-only --runs 50
    python research/bench_k24_opencl.py --list-devices
    python research/bench_k24_opencl.py --gpu 0 --runs 100

Batches 1/8/32/128/512/1024, p50/p95/p99 wall time and events/sec.
Weights resident; GPU measurements include input copies, dispatch,
output readback and synchronization; compile time is reported separately.
No queue wait or actual request feature extraction included. The reported
host unified-memory flag is not a definitive iGPU identity; record actual
GPU model and driver. No same-task recurrent steps may be reordered/batched
as independent inputs. Compare to optimized native Go too, not just NumPy,
before adopting GPU. Never dispatch a synchronous BPF hook to GPU.

Local CPU-only benchmark and OpenCL 1.2 syntax check succeeded.
The container has no /dev/dri or /dev/kfd and OpenCL returns
CL_PLATFORM_NOT_FOUND_KHR (-1001); no GPU speed, crossover or power result
was measured. Standard GitHub-hosted runners verify CPU/syntax only.
Use an actual Intel/AMD iGPU, ARM Mali/Adreno with a vendor ICD, or appropriate
self-hosted runner. On Apple Silicon Metal/CoreML is a future route; OpenCL
availability is not assumed. Intel OpenVINO GPU is another useful comparator:
https://docs.openvino.ai/2026/openvino-workflow/running-inference/inference-devices-and-modes/gpu-device.html
Arm HWCAP feature guidance:
https://documentation-service.arm.com/static/672354bfd037e313ed5ab56f

K24 (802 B, 704 MAC/event) remains CPU-first. P-32 contextual convolution,
teacher inference and training may gain throughput on iGPU, but are separate
future benchmarks; this script does not implement P-32. GPU promotion
requires parity, real end-to-end throughput and p99 gains at a fixed maximum
queue delay, memory/energy evidence, and safe CPU fallback or policy-defined
abstention. GPU must never grant a policy exception or replace IFC.

## Native ARM64 CI evidence (2026-11-30)

[Native reference job](https://github.com/stevessr/agent-ebpf-filter/actions/runs/46452193228/job/141965411283)
passed scalar, NEON fallback, SDOT, recurrent parity and the LSE build.
Three-run median K24 step: SDOT 331.9 ns/op, scalar 312.2 ns/op, both
zero heap allocations. This host's scalar path is faster for the tiny
model; no general ARM acceleration claim. The domain forward proxy native
ARM64 job also passed. Real GPU execution and LSM verifier remain separate
from these tests.
