#!/usr/bin/env python3
"""Benign OS-workload pilot plus offline metadata-attribution replay."""
import argparse
import collections
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

WINDOW = 15_000_000_000
CASES = (
    "same-path", "rename", "hard-link", "replaced-object", "failed-write",
    "delayed-read", "identity-unavailable", "event-gap", "in-place-overwrite",
)
WORKER = """
import json, os, sys
op, path, marker = sys.argv[1:]
expected = marker.encode('ascii')
assert len(expected) == 1
t = __import__('time').monotonic_ns()
try:
    mode = {'write': os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            'read': os.O_RDONLY, 'fail': os.O_WRONLY}[op]
    # This pilot owns the working directory and never receives an external path.
    with os.fdopen(os.open(path, mode, 0o600), 'rb' if op == 'read' else 'wb') as f:
        if op == 'read':
            actual = f.read()
            if len(actual) != 1 or actual != expected:
                raise RuntimeError('fixture read count or expected marker mismatch')
        else:
            if f.write(expected) != 1:
                raise RuntimeError('fixture write count mismatch')
            f.flush()
        s = os.fstat(f.fileno())
    out = {'key': [s.st_dev, s.st_ino], 'success': True}
except FileNotFoundError:
    out = {'key': None, 'success': False}
out.update(pid=os.getpid(), path=path, time_ns=t)
print(json.dumps(out))
"""


@dataclass(frozen=True)
class Observation:
    run: str
    pid: int
    path: str
    time_ns: int
    success: bool
    key: tuple[int, int] | None


def call(op, path, run, marker="x"):
    # New independent interpreter process per observation. The observer is this
    # workload shim (fstat on its actual fd), not the project's eBPF collector.
    output = subprocess.check_output([sys.executable, "-c", WORKER, op, str(path), marker], text=True)
    row = json.loads(output)
    return Observation(**{**row, "run": run, "key": tuple(row["key"]) if row["key"] else None})


def workload(case, root):
    source = root / "source"
    target = root / "target"
    gap = False
    if case == "failed-write":
        writer = call("fail", source, "writer")
        assert source.write_bytes(b"y") == 1  # Unrelated setup was the writer.
        return writer, call("read", source, "reader", marker="y"), False, gap
    writer = call("write", source, "writer")
    if not writer.success:
        raise RuntimeError("fixture write failed")
    if case == "rename":
        source.rename(target)
    elif case == "hard-link":
        target.hardlink_to(source)
    else:
        target = source
    if case == "replaced-object":
        # Keep the old inode alive, so this tests a different object, not inode reuse.
        with source.open("rb"):
            replacement = root / "replacement"
            assert replacement.write_bytes(b"y") == 1
            replacement.replace(source)
            reader = call("read", target, "reader", marker="y")
        if reader.key == writer.key:
            raise RuntimeError("replacement did not change file identity")
        return writer, reader, False, gap
    if case == "in-place-overwrite":
        intervening = call("write", source, "independent-writer", marker="y")
        reader = call("read", target, "reader", marker="y")
        if not (intervening.success and reader.success and intervening.key == reader.key == writer.key):
            raise RuntimeError("overwrite fixture did not preserve file identity")
        return writer, reader, False, gap
    reader = call("read", target, "reader")
    if not reader.success or writer.key != reader.key:
        raise RuntimeError(f"fixture did not preserve identity: {case}")
    if case == "delayed-read":
        # Replay transform with a known 30 s delta, not a wall-clock 30 s wait.
        reader = replace(reader, time_ns=writer.time_ns + 30_000_000_000)
    if case == "identity-unavailable":
        reader = replace(reader, key=None)
    if case == "event-gap":
        gap = True  # Injected loss flag; no ring-buffer loss was measured.
    return writer, reader, True, gap


def predict(a, b, gap):
    if not (a.success and b.success and a.run != b.run):
        return dict(pid_only="no-link", path_window="no-link", object_selective="no-link")
    path_window = a.path == b.path and 0 <= b.time_ns - a.time_ns <= WINDOW
    return dict(
        pid_only="link" if a.pid == b.pid else "no-link",
        path_window="link" if path_window else "no-link",
        object_selective=(
            "unknown" if gap or not (a.key and b.key) else
            "link" if a.key == b.key else "no-link"
        ),
    )


def fractions(c):
    def div(a, b):
        return a / b if b else None
    tp, fp, tn, fn, up, un = (c[k] for k in ("tp", "fp", "tn", "fn", "unknown_pos", "unknown_neg"))
    total = tp + fp + tn + fn + up + un
    return {
        **{key: c[key] for key in ("tp", "fp", "tn", "fn", "unknown_pos", "unknown_neg")},
        "n": total, "precision": div(tp, tp + fp),
        "recall_including_abstentions": div(tp, tp + fn + up),
        "false_link_rate": div(fp, fp + tn + un),
        "coverage": div(tp + fp + tn + fn, total),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=12)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 1000:
        parser.error("repeats must be between 1 and 1000")
    scores = collections.defaultdict(collections.Counter)
    common_scores = collections.defaultdict(collections.Counter)
    case_counts = collections.defaultdict(collections.Counter)
    started = time.time_ns()
    for _ in range(args.repeats):
        for case in CASES:
            with tempfile.TemporaryDirectory(prefix="provenance-pilot-") as d:
                a, b, positive, gap = workload(case, Path(d))
                if a.pid == b.pid:
                    raise RuntimeError("fixture unexpectedly reused a PID")
                outcomes = predict(a, b, gap)
                for method, result in outcomes.items():
                    k = {
                        ("link", True): "tp", ("link", False): "fp",
                        ("no-link", True): "fn", ("no-link", False): "tn",
                        ("unknown", True): "unknown_pos", ("unknown", False): "unknown_neg",
                    }[result, positive]
                    scores[method][k] += 1
                    if outcomes["object_selective"] != "unknown":
                        common_scores[method][k] += 1
                    case_counts[case][f"{method}:{k}"] += 1
    data = {
        "experiment": "paired-workload pilot, not production detector benchmark",
        "kernel": platform.release(), "arch": platform.machine(), "python": platform.python_version(),
        "started_unix_ns": started,
        "source": "independent OS subprocesses, successful fd observations, offline scorer",
        "simulated": ["30s timestamp transform", "file-identity suppression", "event-gap flag"],
        "not_measured": ["project collector", "live eBPF", "throughput", "latency", "PID reuse"],
        "repeats_per_case": args.repeats,
        "cases": {case: dict(counts) for case, counts in case_counts.items()},
        "methods": {method: fractions(c) for method, c in scores.items()},
        "same_evidence_available_subset": {
            method: fractions(c) for method, c in common_scores.items()
        },
    }
    encoded = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.json:
        args.json.write_text(encoded)
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()
