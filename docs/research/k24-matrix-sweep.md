# Matrix dimension sweep (exploration III)

Previous 17-candidate workflow 46560990274: all ten checks passed.
Validation gate accepted K26 depth4, count-only tree, affine and MLP16;
all other candidates rejected. D4 selected on amd64 v1/v4; count-only
selected on v2/v3 and arm64. Treat near-tied timing as uncertain.

This experiment searches 27 configurations (previous 17 + 6 additional
MLP widths + 4 variable recurrent layouts). All neural models use the
same training/calibration/selection samples, fixed 20 epochs, three
seeds, common group loss for width comparisons. R16 variable matrix
uses precisely the existing R16 group-trained weights: zero extra fits.
Fixed seed 42 representative. Actual count: 3 original
K24 configurations + 10 K26 affine/MLP configurations + 3 new recurrent
widths = 16 configs x 3 seeds = 48 fits. R16 matrix reuses existing fits.

K26 affine 26->4: 104 MAC, 122 B numerical payload. MLP widths
2/4/6/8/12/16/20/24/32 use W=(w,26), V=(4,w), 30w MAC,
34w+18 B payload. 24/32 deliberately exceed existing 802 B research
budget; profile and report but cannot pass. History state 8 B.
K24 recurrent width 4/8/12/16: W=(w,24+w), V=(4,w), w(w+28)
MAC + 2w gate multiplies, w(w+33)+18 B parameters. Actual contiguous
row-major storage, no padded recurrent weight matrices. Active state w
bytes but common transport reserves 16 B; charge all 16 in selection.
Go slice/allocator metadata and width descriptor excluded from payload;
these are not total resident memory. Compare R16 fixed vs row-major
on exact same weights to isolate runtime layout. Scalar/native and
padded fixed reference parity on random models across all widths.
No precision changes (INT8 weights, signed INT32 accumulation).
No padding/SVE/iGPU/in-kernel timings implied.

All frozen candidates get descriptive per-head held-out metrics (not
only selected candidates). Logs include macro binary accuracy/F1,
worst head event recall/FPR, strict run recall/negative run FPR on
selection and fresh synthetic test IDs 21..24, seeds 29933/29944.
Selection uses validation only and actual captured Go Step cost,
writes selection.json before opening tests; held-out comparisons are
descriptive, cannot retroactively select. New validation constraints
unchanged. The same procedural generator supplies proxy risk labels;
real captures have no independent event labels. No real-world accuracy
claim. No production enablement or automatic merge.
