"""Profile all frozen precision fixtures with a native C++ executable."""
import argparse
import json
import platform
import statistics
import subprocess
from pathlib import Path

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--fixtures",type=Path,required=True)
    p.add_argument("--binary",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    report=json.loads((a.fixtures/"precision-report.json").read_text())
    expected={r["id"] for r in report["results"] if r["seed"]==42}
    files={f.stem:f for f in a.fixtures.glob("*.bin")}
    if expected!=set(files):raise ValueError("missing or extra fixtures")
    result={}
    for name,path in sorted(files.items()):
        m=json.loads(subprocess.check_output([str(a.binary.resolve()),str(path.resolve())],text=True))
        if m["events"]!=report["real_events"]:raise ValueError("event count mismatch")
        m["packed_median_ns"]=statistics.median(m["packed_ns"])
        m["resident_median_ns"]=statistics.median(m["resident_fp32_ns"])
        result[name]=m
        print("PRECISION_NATIVE",json.dumps({"id":name,**m}),flush=True)
    a.output.write_text(json.dumps({"architecture":platform.machine(),"processor":platform.processor(),
        "mode":"native scalar weight decode to FP32, FP32 accumulation; precomputed causal features",
        "profiles":result},indent=2)+"\n")
if __name__=="__main__":main()
