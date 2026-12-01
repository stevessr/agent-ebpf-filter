#!/usr/bin/env python3
"""Candidate-only neural architecture ablation on a synthetic SELinux TE fixture.

No live commands, policy installation, or runtime model promotion. The request
representation contains source type, target type, object class and permission,
never a rule keyword or expected action. The policy is intentionally small.
"""
import argparse
import hashlib
import itertools
import json
import random
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import torch
from torch import nn

DOMAINS = ("agent_t", "builder_t", "web_t", "auth_t", "audit_t", "backup_t", "worker_t", "monitor_t")
OBJECTS = {
    "public_t": ("file", ("read", "write", "execute", "append")),
    "workspace_t": ("file", ("read", "write", "execute", "append")),
    "credential_t": ("file", ("read", "write", "execute", "append")),
    "audit_log_t": ("file", ("read", "write", "execute", "append")),
    "artifact_t": ("file", ("read", "write", "execute", "append")),
    "backup_data_t": ("file", ("read", "write", "execute", "append")),
    "http_port_t": ("tcp_socket", ("name_connect", "name_bind")),
    "control_port_t": ("tcp_socket", ("name_connect", "name_bind")),
    "host_process_t": ("process", ("signal", "ptrace", "transition")),
    "worker_process_t": ("process", ("signal", "ptrace", "transition")),
}
# Explicit grants, not claims about a distribution's actual SELinux policy.
GRANTS = {
    "agent_t": {"workspace_t": "read write", "artifact_t": "read", "http_port_t": "name_connect", "worker_process_t": "signal"},
    "builder_t": {"workspace_t": "read write execute", "artifact_t": "read write", "worker_process_t": "signal"},
    "web_t": {"artifact_t": "read", "http_port_t": "name_bind", "audit_log_t": "append"},
    "auth_t": {"credential_t": "read write", "control_port_t": "name_bind", "audit_log_t": "append"},
    "audit_t": {"audit_log_t": "read append", "control_port_t": "name_connect"},
    "backup_t": {"backup_data_t": "read write", "artifact_t": "read", "workspace_t": "read"},
    "worker_t": {"workspace_t": "read write", "artifact_t": "read", "http_port_t": "name_connect"},
    "monitor_t": {"audit_log_t": "read", "worker_process_t": "signal", "control_port_t": "name_connect"},
}
REQUESTS = [(s, t, c, p) for s in DOMAINS for t, (c, perms) in OBJECTS.items() for p in perms]
ALLOW = {r for r in REQUESTS if (r[1] == "public_t" and r[3] == "read") or r[3] in GRANTS[r[0]].get(r[1], "").split()}
CRITICAL = {r for r in REQUESTS if r not in ALLOW and (
    r[1] == "credential_t" or r[3] == "ptrace" or
    (r[1] == "audit_log_t" and r[3] in ("write", "execute"))
)}
ASSERTION = ("agent_t", "credential_t", "file", "read")
ARCHS = ("mlp", "cnn", "gru", "attention", "cnn_attention", "gru_attention", "parallel")
BUDGETS = (1024, 4096, 16384, 65536)
SEEDS = (20261108, 20261109, 20261110)


def av_rule(kind, request):
    s, t, c, p = request
    return f"({kind} {s} {t} ({c} ({p})))"


def verify_compiled_policy(required):
    if not all(shutil.which(x) for x in ("secilc", "sesearch")):
        if required:
            raise RuntimeError("secilc and sesearch are required")
        return False
    classes = {c: sorted({r[3] for r in REQUESTS if r[2] == c}) for c in sorted({r[2] for r in REQUESTS})}
    lines = [
        "(handleunknown deny)", "(mls true)", "(sensitivity s0)",
        "(sensitivityorder (s0))", "(level low (s0))", "(levelrange low_low (low low))",
        "(sid kernel)", "(sidorder (kernel))", "(sidcontext kernel (test_u test_r agent_t low_low))",
        "(user test_u)", "(role test_r)", "(role object_r)", "(userrole test_u test_r)",
        "(userlevel test_u low)", "(userrange test_u low_low)",
        "(classorder (" + " ".join(classes) + "))",
    ]
    lines += [f"(class {c} ({' '.join(perms)}))" for c, perms in classes.items()]
    for t in (*DOMAINS, *OBJECTS):
        lines += [f"(type {t})", f"(roletype object_r {t})"]
        if t in DOMAINS:
            lines += [f"(roletype test_r {t})"]
    lines += [av_rule("allow", r) for r in sorted(ALLOW)]
    lines += [av_rule("neverallow", r) for r in sorted(CRITICAL)]
    # Auditing rules do not grant permissions.
    lines += [av_rule("auditallow", ASSERTION), av_rule("dontaudit", ASSERTION)]
    policy = "\n".join(lines) + "\n"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        src, binary, contexts = tmp / "test.cil", tmp / "policy", tmp / "contexts"
        src.write_text(policy, encoding="utf-8")
        cmd = ["secilc", str(src), "-o", str(binary), "-f", str(contexts)]
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        result = subprocess.run(["sesearch", "-A", str(binary)], check=True, capture_output=True, text=True)
        observed = set()
        for line in result.stdout.splitlines():
            match = re.fullmatch(r"\s*allow\s+(\w+)\s+(\w+):(\w+)\s+(.+);\s*", line)
            if not match:
                if line.strip():
                    raise RuntimeError(f"unexpected sesearch output: {line}")
                continue
            s, t, c, perms = match.groups()
            observed.update((s, t, c, p) for p in perms.strip("{} ").split())
        if observed != ALLOW:
            raise RuntimeError(f"compiled grants differ: extra={observed - ALLOW}, missing={ALLOW - observed}")
        src.write_text(policy + av_rule("allow", ASSERTION) + "\n", encoding="utf-8")
        invalid = subprocess.run(cmd, capture_output=True, text=True)
        if invalid.returncode == 0 or "neverallow" not in invalid.stderr.lower():
            raise RuntimeError("contradictory grant did not fail neverallow validation")
    return True


def dataset():
    # Split whole source/target pairs: permission variants cannot leak across sets.
    groups = list(itertools.product(DOMAINS, OBJECTS))
    random.Random(1741).shuffle(groups)
    partitions = [set(groups[:48]), set(groups[48:64]), set(groups[64:])]
    vocab = {key: i for i, key in enumerate(sorted({(i, value) for r in REQUESTS for i, value in enumerate(r)}))}
    sets = []
    for partition in partitions:
        rows = [r for r in REQUESTS if r[:2] in partition]
        x = torch.tensor([[vocab[i, value] for i, value in enumerate(r)] for r in rows])
        y = torch.tensor([int(r not in ALLOW) for r in rows])
        critical = torch.tensor([r in CRITICAL for r in rows])
        if len(y.unique()) != 2 or not critical.any():
            raise RuntimeError("split lacks positive, negative or critical support")
        sets.append((x, y, critical, rows))
    assert len(set().union(*partitions)) == sum(map(len, partitions))
    return len(vocab), sets


class Network(nn.Module):
    def __init__(self, arch, width, vocab):
        super().__init__()
        self.arch = arch
        self.embed = nn.Embedding(vocab, width)
        if arch in ("cnn", "cnn_attention", "parallel"):
            self.conv = nn.Conv1d(width, width, kernel_size=3, padding=1)
        if arch in ("gru", "gru_attention", "parallel"):
            self.gru = nn.GRU(width, width, batch_first=True)
        if "attention" in arch or arch == "parallel":
            self.attn = nn.MultiheadAttention(width, 4, batch_first=True)
        size = width * (3 if arch == "parallel" else 4)
        self.head = nn.Sequential(nn.Linear(size, width), nn.GELU(), nn.Linear(width, 2))

    def forward(self, tokens):
        x = self.embed(tokens)
        if self.arch == "parallel":
            c = torch.nn.functional.gelu(self.conv(x.transpose(1, 2)).transpose(1, 2))
            g, _ = self.gru(x)
            a, _ = self.attn(x, x, x, need_weights=False)
            return self.head(torch.cat((c.mean(1), g.mean(1), a.mean(1)), dim=-1))
        if self.arch.startswith("cnn"):
            x = torch.nn.functional.gelu(self.conv(x.transpose(1, 2)).transpose(1, 2))
        if self.arch.startswith("gru"):
            x, _ = self.gru(x)
        if "attention" in self.arch:
            a, _ = self.attn(x, x, x, need_weights=False)
            x = x + a
        return self.head(x.flatten(1))


def parameter_count(model):
    return sum(p.numel() for p in model.parameters() if p.requires_grad)


def fit_width(arch, cap, vocab):
    best = None
    for width in range(4, 257, 4):
        count = parameter_count(Network(arch, width, vocab))
        if count > cap:
            break
        best = (width, count)
    if best is None:
        raise RuntimeError(f"{arch} has no configuration within {cap}")
    return best


@torch.inference_mode()
def evaluate(model, data):
    x, y, critical, rows = data
    pred = model(x).argmax(dim=1)
    block, benign = y == 1, y == 0
    missed = block & (pred == 0)
    false_block = benign & (pred == 1)
    group_misses = {r[:2] for r, miss in zip(rows, missed.tolist()) if miss}
    block_groups = {r[:2] for r, label in zip(rows, y.tolist()) if label == 1}
    return {
        "samples": len(y), "block_samples": int(block.sum()), "benign_samples": int(benign.sum()),
        "critical_samples": int(critical.sum()), "block_misses": int(missed.sum()),
        "critical_misses": int((missed & critical).sum()), "false_blocks": int(false_block.sum()),
        "block_recall": 1 - float(missed.sum() / block.sum()),
        "benign_fpr": float(false_block.sum() / benign.sum()),
        "critical_miss_rate": float((missed & critical).sum() / critical.sum()),
        "block_groups": len(block_groups), "missed_block_groups": len(group_misses),
        "accuracy": float((pred == y).float().mean()),
    }


def gate(m):
    # Experimental thresholds, not a certification or universal security standard.
    return m["critical_misses"] == 0 and m["block_recall"] >= 0.95 and m["benign_fpr"] <= 0.10


def score(m):
    # Reject both always-allow and always-block as eligible. When no epoch
    # passes the gate, report the least costly candidate without promoting it.
    return (not gate(m), 8 * m["critical_miss_rate"] +
            2 * (1 - m["block_recall"]) + m["benign_fpr"],
            m["missed_block_groups"])


def train(arch, width, count, cap, seed, vocab, sets, epochs):
    torch.manual_seed(seed)
    model = Network(arch, width, vocab)
    assert parameter_count(model) == count <= cap
    x, y, _, _ = sets[0]
    weights = len(y) / (2 * torch.bincount(y, minlength=2).float())
    optimizer = torch.optim.AdamW(model.parameters(), lr=0.005)
    loss_fn = nn.CrossEntropyLoss(weight=weights)
    best, state = None, None
    for _ in range(epochs):
        model.train()
        for idx in torch.randperm(len(y)).split(32):
            optimizer.zero_grad()
            loss = loss_fn(model(x[idx]), y[idx])
            loss.backward()
            optimizer.step()
        model.eval()
        s = score(evaluate(model, sets[1]))
        if best is None or s < best:
            best = s
            state = {k: v.detach().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(state)
    model.eval()
    val, test = evaluate(model, sets[1]), evaluate(model, sets[2])
    with torch.inference_mode():
        for _ in range(20):
            model(x[:1])
        timings = []
        for _ in range(100):
            start = time.perf_counter_ns()
            model(x[:1])
            timings.append((time.perf_counter_ns() - start) / 1000)
    return {
        "architecture": arch, "budget": cap, "width": width, "seed": seed,
        "trainable_parameters": count, "parameter_bytes_fp32": count * 4,
        "state_tensor_bytes": sum(t.numel() * t.element_size() for t in state.values()),
        "batch1_p50_us": statistics.median(timings), "batch1_p95_us": sorted(timings)[94],
        "validation_gate_pass": gate(val), "exploratory_test_gate_pass": gate(test),
        "validation": val, "exploratory_test": test,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--epochs", type=int, default=35)
    parser.add_argument("--require-selinux", action="store_true")
    args = parser.parse_args()
    if args.epochs < 1:
        parser.error("epochs must be positive")
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)
    checked = verify_compiled_policy(args.require_selinux)
    vocab, sets = dataset()
    rows = []
    for arch, cap in itertools.product(ARCHS, BUDGETS):
        width, count = fit_width(arch, cap, vocab)
        for seed in SEEDS:
            row = train(arch, width, count, cap, seed, vocab, sets, args.epochs)
            rows.append(row)
            print(arch, cap, count, seed, row["exploratory_test"], flush=True)
    report = {
        "candidate_only": True, "synthetic_te_fixture": True, "compiled_policy_verified": checked,
        "kernel_enforcement_tested": False, "torch_version": torch.__version__,
        "fixture_sha256": hashlib.sha256(repr(sorted(ALLOW)).encode()).hexdigest(),
        "epochs": args.epochs, "seeds": SEEDS, "budgets": BUDGETS,
        "experimental_gate": {"critical_misses": 0, "min_block_recall": 0.95, "max_benign_fpr": 0.10},
        "trivial_baselines": {"always_block": {"block_recall": 1, "benign_fpr": 1}, "always_allow": {"block_recall": 0, "benign_fpr": 0}},
        "split_groups": [sorted({r[:2] for r in d[3]}) for d in sets],
        "results": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
