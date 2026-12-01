# Hybrid policy-budget experiment

This is a candidate-only experiment, separate from the production enforcement path.

## Reproduce

```sh
python -m pip install torch==2.10.0 --index-url https://download.pytorch.org/whl/cpu
# Install secilc and setools using the distribution package manager.
python scripts/ml-hybrid-policy-sweep.py --require-selinux --output artifacts/hybrid-policy-sweep.json
```

The CPU experiment uses four categorical access-request tokens (subject type, object type, class and permission), not policy statement keywords. Seven neural architectures are compared at maximum trainable parameter budgets of 1024, 4096, 16384 and 65536, with three seeds and fixed disjoint source/target-pair splits. Reported FP32 tensor bytes exclude runtime and allocator overhead. Batch-one latency is a local Python CPU measurement, not eBPF hot-path latency. GRU and convolution operate on the four request fields, not on historical events. The native Go companion job compares three base classifiers with five existing feature transforms and records serialized artifact sizes, which are not parameter counts.

## Policy semantics and limits

The synthetic fixture represents a deliberately small, explicit type-enforcement allowlist. Absent grants deny; auditallow/dontaudit do not grant access; a conflicting allow must fail a neverallow assertion at compilation. The compiler and sesearch verify the entire allow set without installing a policy or changing the host. The policy is not a reference distribution policy. It does not cover real SELinux kernel enforcement, MLS constraints, policy transitions, booleans, path resolution or syscall mediation.

A candidate's validation gate requires zero critical misses, at least 95% BLOCK recall, and at most 10% benign false positives. These are experimental thresholds, not a security standard. The test split is exploratory; comparisons across all candidates do not constitute a fresh final holdout. Small synthetic supports cannot establish production error bounds. Deny-all is not eligible because it blocks every benign request. Never deploy a neural candidate as an authority that can override deterministic policy or a kernel denial.

Next validation must use independently reviewed real traces and an isolated SELinux enforcing VM with upstream kernel regression tests, including audit-only/permissive modes, relabeling and subject/object identity changes. Production promotion additionally needs calibrated uncertainty, explicit resource ceilings, per-agent state isolation and measured end-to-end latency on x86-64 v1–v4.

References:
- https://github.com/SELinuxProject/selinux/blob/main/secilc/docs/cil_access_vector_rules.md
- https://github.com/SELinuxProject/selinux-testsuite
