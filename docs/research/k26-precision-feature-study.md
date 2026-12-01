# Weight precision and causal feature engineering study

This is a separate paired, weight-only post-training quantization experiment,
not the existing INT8 QAT selection. Four nested feature dimensions
(24/26/32/40), four widths (affine/8/16/20), three seeds (42/43/44),
48 FP32 fits (30 epochs). Each fit yields nine paired precision variants:
FP32, FP16, BF16, symmetric INT8/INT4, OCP E4M3FN/E5M2, AMD-style
E4M3FNUZ/E5M2FNUZ. 432 evaluations, 144 seed-42 native profiles.
BF8 commonly means E5M2; FNUZ and OCP encodings must not be mixed.
References: https://rocm.blogs.amd.com/software-tools-optimization/matrix-cores-cdna/README.html
and https://rocmdocs.amd.com/projects/HIP/en/latest/reference/low_fp_types.html.

Weights per output row scaled for INT4/INT8/FP8; FP32/FP16/BF16 unscaled.
Scale and bias FP32, activations and accumulation FP32. INT4 packs two
signed nibbles per byte (-7..7); no fake one-byte storage. All payload
sizes include encoded weight rows, FP32 bias and scales where needed,
exclude descriptors/serialization. Do not compare this FP32-activation
scheme with the older INT8/INT32 QAT runtime as identical arithmetic.
Compare relative weight RMSE, raw logit RMSE, fixed FP32 threshold
and format-recalibrated metrics. Quantization of logits to int8 for
threshold calibration is common to all formats; no test-tuned thresholds.

K24 existing raw hook/taint/capability/intent features; K26 adds clipped
age since prior read and current hook count in inclusive 5-event window.
K32 adds inclusive 8-event read/write/network/fork counts, ages since
prior write and non-loopback network event; K40 adds eight hook counts
in inclusive 16-event window. All history resets per run, age excludes
current event, counts include it. Causal prefix test. Feature extraction
is an offline array implementation, not an in-kernel state ABI; do not
claim a per-task state payload or timing for new feature sets yet.
Feature values use only pre-hook metadata; no outcomes, payload or raw
addresses. Feature choices reflect research hypotheses, not proof of
generalization. New held-out synthetic family IDs 25..28; fixed seeds
39933/39944, long negative-burst enrichment. Test is descriptive for
all configurations; no automatic deployment or selection. Still same
procedural label oracle, no independent real-world risk labels.

CPU measurement: exact encoded seed42 weight buffers on captured
1,180-event (or current capture size) feature vectors. Native C++ decodes
on demand into FP32 before each multiply, or expands once to contiguous
FP32 resident weights before timing. Each mode has 3 repeated 30ms
measurements after warmup, all 4 outputs checked against Python logits
with absolute 1e-4 + relative 1e-5 tolerance. FP8 decoder uses a shared
256-entry FP32 lookup table (1 KiB per encoding, excluded from weight
payload). FP16 software conversion; no claim of native FP8/BF8 hardware
MAC. Benchmarked matrix only, excludes offline feature extraction, I/O,
weight load, and kernel hooks; packed mode is a simple reference, not an
optimized low-precision library. Resident weight footprint is FP32, not
packed size. Native timings are not comparable directly to prior Go Step
benchmarks, which included causal feature extraction. AMD64 and ARM64
runners; no GPU in this experiment. No production policy change.
