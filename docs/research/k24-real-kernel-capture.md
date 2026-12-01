# Actual kernel K24 capture in GitHub Actions

Research-only opt-in IFC_RESEARCH_CAPTURE build of the existing eight-hook
LSM object. Default production compilation removes capture macros entirely;
no research maps or loader in production. The collector loads and attaches
the actual instrumented IFC object to a booted Linux kernel in a QEMU guest,
not a simulated hook engine. GitHub-host kernel LSM settings are irrelevant.
The generic kernel package must have CONFIG_BPF_LSM=y and BTF, and the guest
must report bpf in securityfs. A failure is a failed CI job, not a simulator
fallback. TCG performance is not representative of native hook latency.

Only a stopped, single-threaded controlled task is selected by TID/TGID and
initial run hash. Resume after seed and capture control are installed; this
is the experimental zero-model-state boundary, not process birth. Fork
children are excluded, parent task_alloc is captured. The collector verifies
actual label propagation, spawn budget decrement, eight hook counts,
loopback/nonloopback classification and exact sequence/count parity with
kernel reserve failures. Unknown destinations abstain; planned workloads
must have known IP destinations. No raw paths, bytes, addresses, PID, task
hash or verdict in record payload. Counts cover selected eligible hook
attempts after tracked label lookup, not all system calls; missing label or
hooks before early return are not counted. Guest is dedicated to generated
fixtures; no NIC, shared host filesystem or credentials. The nonloopback
TEST-NET address is assigned to guest lo, not an external recipient.
Mixed-taint connect and sendto must actually return EACCES; other cases
must succeed. These are controlled outcomes, not independent event labels.

12 controlled sessions (clean, confidential, untrusted, mixed; 4/8/16
repetitions each). Actual kernel execution, synthetic task content and
scenario selection. The workflow uploads serial log, kernel config, summary
and per-run metadata JSONL. Frozen K24 v1 and K26 tree are trained separately
on procedural data, then replay actual captured records. Score coverage and
status counts only: no accuracy, recall, real-world generalization or
training on actual traces claimed. Independent annotations and more diverse
Agent workloads are required before evaluating detection performance.

Previous synthetic-trained kernel-only benchmark (native hosted runners,
3 repetitions, median ns/op): AMD64 v1 K24 617.3, tree 95.00; AMD64 v2
K24 425.1, tree 98.44; ARM64 K24 364.2, tree 67.03. All zero allocations.
These are model Step costs on identical synthetic trace sequences, not
kernel or QEMU overhead. See Actions run 46549574375.

Reproduction (Ubuntu 24.04, Go toolchain, root only for package installation
and initramfs device nodes): bash scripts/k24-kernel-capture.sh /tmp/k24-live.
No host BPF attachment. The experiment is x86-64 guest only; ARM64
real-kernel capture and overhead measurement are separate follow-ups.
