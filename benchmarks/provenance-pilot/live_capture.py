#!/usr/bin/env python3
"""Hosted Linux capture canary: independent registered benign file operations."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import urllib.request

URL = "http://127.0.0.1:8080"


def api(path, body=None):
    request = urllib.request.Request(
        URL + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Accept": "application/json", "Content-Type": "application/json",
                 "X-API-KEY": os.environ["AGENT_API_KEY"]},
    )
    # The canary never sends credentials outside local loopback.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=2) as response:
        return json.load(response)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, url):
        return None


def worker(op, path):
    pid = os.getpid()
    run = f"provenance-ci-{op}"
    api("/register", {"pid": pid, "root_agent_pid": pid, "agent_run_id": run,
                      "tool_call_id": run, "tool_name": "benign-file-fixture"})
    try:
        with open(path, "wb" if op == "write" else "rb") as f:
            if op == "write":
                f.write(b"x")
                f.flush()
            else:
                assert f.read(1) == b"x"
            stat = os.fstat(f.fileno())
        totals = {"pid_records": 0, "openat": 0, "fixture_path": 0, "run_label": 0, "audit_generation": 0}
        for _ in range(40):
            records = api(f"/events/recent?limit=500&pid={pid}")["events"]
            totals["pid_records"] = max(totals["pid_records"], len(records))
            for record in records:
                event = record["Event"]
                totals["openat"] += event.get("type") == "openat"
                totals["fixture_path"] += event.get("path") == path
                totals["run_label"] += event.get("agent_run_id") == run
                totals["audit_generation"] += int(event.get("kernel_audit_generation", 0)) > 0
                if (event.get("type") == "openat" and event.get("path") == path
                        and event.get("agent_run_id") == run
                        and pid in (event.get("pid"), event.get("tgid"))
                        and int(event.get("retval", -1)) >= 0
                        and int(event.get("kernel_audit_generation", 0)) > 0):
                    return {"op": op, "run": run, "pid": pid,
                            "device": stat.st_dev, "inode": stat.st_ino,
                            "kernel_audit_generation": event["kernel_audit_generation"]}
            time.sleep(.2)
        raise RuntimeError(f"Missing successful kernel-audited openat for {op} fixture; aggregate poll counts: {totals}")
    finally:
        api("/unregister", {"pid": pid})


def main():
    if len(sys.argv) > 1:
        print(json.dumps(worker(*sys.argv[1:])))
        return
    # The project intentionally suppresses ordinary open/read events under
    # /tmp by default. Keep the private canary fixture in the checkout, rather
    # than changing the collector's path-noise policy.
    with tempfile.TemporaryDirectory(prefix="provenance-live-", dir=Path.cwd()) as root:
        original = Path(root) / "before.txt"
        renamed = Path(root) / "after.txt"
        writer = json.loads(subprocess.check_output([sys.executable, __file__, "write", original]))
        original.rename(renamed)
        reader = json.loads(subprocess.check_output([sys.executable, __file__, "read", renamed]))
    assert writer["pid"] != reader["pid"]
    assert (writer["device"], writer["inode"]) == (reader["device"], reader["inode"])
    print(json.dumps({"status": "captured", "kernel": platform.release(), "cases": [writer, reader],
                      "limitation": "capture and run-ID canary, not collector-side provenance"}, indent=2))


if __name__ == "__main__":
    main()
