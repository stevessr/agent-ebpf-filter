"""Extract verified metadata-only runs from actual isolated guest serial output."""
import json
import re
import sys
from pathlib import Path
from collections import Counter


def extract(out):
    records = {}
    meta = {}
    ok = exit_ok = 0
    for line in (out / "guest.log").read_text(errors="replace").splitlines():
        if line.startswith("K24_RECORD "):
            _, run, payload = line.split(" ", 2)
            if not re.fullmatch(r"run-[0-9]{3}", run):
                raise ValueError("invalid run name")
            records.setdefault(run, []).append(json.loads(payload))
        elif line.startswith("K24_META "):
            row = json.loads(line[len("K24_META "):])
            if row["run"] in meta:
                raise ValueError("duplicate metadata")
            meta[row["run"]] = row
        elif line == "K24_CAPTURE_OK":
            ok += 1
        elif line == "K24_GUEST_EXIT 0":
            exit_ok += 1
    if ok != 1 or exit_ok != 1 or len(records) != 12 or records.keys() != meta.keys():
        raise ValueError("incomplete actual guest capture; inspect guest.log")
    expected = {"epoch", "sequence", "monotonic_ns", "lease_generation", "start",
                "hook", "conf_taint", "integ_taint", "cap_mask", "spawn_budget",
                "read", "write", "destination_known", "non_loopback"}
    total = Counter()
    for run, rows in records.items():
        m = meta[run]
        if m["dropped"] or m["attempted"] != len(rows) or m["records"] != len(rows):
            raise ValueError("ring loss or count mismatch")
        hooks = Counter()
        last = 0
        for i, r in enumerate(rows, 1):
            if set(r) != expected or r["epoch"] != 1 or r["sequence"] != i or r["start"] is not (i == 1) or r["monotonic_ns"] < last:
                raise ValueError("invalid captured record")
            last = r["monotonic_ns"]
            hooks[r["hook"]] += 1
        if [hooks[h] for h in range(8)] != m["hook_counts"] or not all(hooks[h] for h in range(8)):
            raise ValueError("hook coverage mismatch")
        total.update(hooks)
        (out / f"{run}.jsonl").write_text("".join(json.dumps(r, separators=(",", ":"))+"\n" for r in rows))
    summary = {"source": "actual Linux BPF LSM in isolated QEMU guest",
               "annotation": "controlled synthetic workloads; no independent event labels",
               "sessions": len(records), "events": sum(total.values()), "dropped": 0,
               "hook_counts": [total[h] for h in range(8)], "runs": list(meta.values())}
    (out / "capture-summary.json").write_text(json.dumps(summary, indent=2)+"\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    extract(Path(sys.argv[1]))
