# Architecture exploration II: compact temporal feature models

Previous workflow 46559642496: all ten checks passed, all five native
targets selected K26 depth 4, the only eligible candidate among 11.
Actual controlled capture: 1,180 observations, 12 sessions, zero loss.
On that trace, native K26 median ns/step: amd64 v1 40.70, v2 46.76,
v3 46.76, v4 40.68; ARM64 52.12. K24 group R16: 503.81, 240.30,
283.61, 277.55, 364.85 respectively. Three repetitions, zero allocations.
These are Go Step timings, not in-kernel latency.

## Expanded search

17 configurations: previous eleven, two depth-4 history ablations
(age only, count only), and four compact 26-input affine/MLP candidates.
Compact widths 0, 4, 8, 16 have 122/154/290/562 B numerical payloads
(includes 32-bit biases and two shifts, excludes width tag, Go slice
headers, serialization and allocation at load). Actual row lengths,
no padded 802 B recurrent storage; hidden activation is transient.
Same eight-byte history state as K26. MAC counts 104, 120, 240, 480.
The K24 input is unchanged; shared history extraction computes age and
inclusive window count. Fixed age min(age,16)*7 and count*25 scaling.
Signed integer affine, clipped ReLU 0..127, shifts 7/5, four signed
outputs. QAT using the same event/group loss and seeds as earlier.
All 7 neural configurations use 3 seeds, 21 neural fits total.
No continuous NAS or R8/R32 implementation in this iteration.

Train, calibration and short/long selection follow the previous split.
Fresh synthetic test IDs 17..20, seeds 19933/19944, only generated
after freezing architecture choices. This is another generator variant,
not independent real risk annotation. Explicit one-feature ablations
do not credit reduced runtime state because the same extractor runs.
Fixed seed42 export, native parity, actual trace coverage, zero allocation
and Pareto criteria as before. New compact CLI uses -kind compact and
reports compact logits; models have no enforcement authority.
The new search results are pending CI at submission; previous timings
are evidence only for earlier candidates. No production promotion.
