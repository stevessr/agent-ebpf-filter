"""Replay captured traces with frozen synthetic candidates, no accuracy claim."""
import json
import subprocess
import sys
from pathlib import Path
from collections import Counter

out, binary, models = map(Path, sys.argv[1:])
summary = json.loads((out / "capture-summary.json").read_text())
result = {"capture": summary, "models": {}}
for kind, candidate in [("recurrent", models / "candidate.json"), ("tree", models / "tree_candidate.json")]:
    statuses = Counter()
    for run in summary["runs"]:
        trace = out / (run["run"] + ".jsonl")
        scored = subprocess.run([str(binary.resolve()), "-kind", kind, "-model", str(candidate.resolve())],
                                input=trace.read_bytes(), capture_output=True, check=True)
        rows = [json.loads(line) for line in scored.stdout.splitlines()]
        if len(rows) != run["records"]:
            raise ValueError("replay count mismatch")
        for i, r in enumerate(rows, 1):
            if r["epoch"] != 1 or r["sequence"] != i:
                raise ValueError("replay identity mismatch")
            statuses[r["status"]] += 1
        (out / f'{run["run"]}-{kind}-scores.jsonl').write_bytes(scored.stdout)
    result["models"][kind] = {"statuses": dict(statuses), "coverage": statuses["scored"]/summary["events"]}
    if statuses["scored"] != summary["events"]:
        raise ValueError(f"{kind}: incomplete replay coverage {statuses}")
(out / "replay-summary.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps(result, indent=2))
