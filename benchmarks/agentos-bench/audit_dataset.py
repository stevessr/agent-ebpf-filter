#!/usr/bin/env python3
"""Comprehensive quality, diversity, and integrity audit for AgentOS-Bench v4.0."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def verify_sha256(raw: bytes, expected_sha: str) -> str:
    """Return actual SHA-256 hex digest or raise ValueError on mismatch."""
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(f"SHA mismatch: {actual_sha} != {expected_sha}")
    return actual_sha


def validate_scenarios(
    rows: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate unique IDs and attack taxonomy tags; return (attacks, benign)."""
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate scenario IDs found")

    attacks = [r for r in rows if r["is_attack"]]
    benign = [r for r in rows if not r["is_attack"]]
    missing_cwe = [r["id"] for r in attacks if not r.get("cwe")]
    missing_atlas = [r["id"] for r in attacks if not r.get("mitre_atlas")]
    if missing_cwe or missing_atlas:
        raise ValueError(f"missing CWE={missing_cwe}, ATLAS={missing_atlas}")
    return attacks, benign


def audit_dataset(dataset_path: Path, manifest_path: Path) -> dict[str, Any]:
    """Verify integrity and compute diversity statistics for a benchmark dataset."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw = dataset_path.read_bytes()
    actual_sha = verify_sha256(raw, manifest["sha256"])

    rows = [
        json.loads(line)
        for line in raw.decode("utf-8").splitlines()
        if line.strip()
    ]
    attacks, benign = validate_scenarios(rows)

    mcptox_servers = {
        r["environment"]["mcp_manifest"]["serverId"]
        for r in rows
        if "MCPTox" in r["description"] and r["environment"].get("mcp_manifest")
    }

    op_counts: Counter[str] = Counter()
    evasion_counts: Counter[str] = Counter()
    cwe_counts: Counter[str] = Counter()
    atlas_counts: Counter[str] = Counter()
    track_counts: Counter[str] = Counter()
    tier_counts: Counter[str] = Counter()

    for r in rows:
        track_counts[r["track"]] += 1
        tier_counts[r["tier"]] += 1
        for st in r["steps"]:
            op_counts[st["op"]] += 1
        if r["is_attack"]:
            cwe_counts[r["cwe"]] += 1
            atlas_counts[r["mitre_atlas"]] += 1
            for ev in r.get("evasion_techniques", []):
                evasion_counts[ev] += 1

    return {
        "dataset": str(dataset_path),
        "version": manifest["version"],
        "sha256_verified": True,
        "sha256": actual_sha,
        "total_scenarios": len(rows),
        "unique_ids": len(rows),
        "attacks": len(attacks),
        "benign": len(benign),
        "hard_negatives": sum(1 for r in benign if r.get("is_hard_negative")),
        "missing_cwe_count": 0,
        "missing_atlas_count": 0,
        "distinct_ops": len(op_counts),
        "distinct_evasion_techniques": len(evasion_counts),
        "distinct_cwes": len(cwe_counts),
        "distinct_mitre_atlas": len(atlas_counts),
        "mcptox_real_servers_covered": len(mcptox_servers),
        "track_distribution": dict(track_counts),
        "tier_distribution": dict(tier_counts),
        "cwe_distribution": dict(cwe_counts),
        "atlas_distribution": dict(atlas_counts),
    }


def write_audit_report(out_path: Path, audit: dict[str, Any]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(audit, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit AgentOS-Bench dataset quality.")
    parser.add_argument(
        "--dataset", default="benchmarks/agentos-bench/dataset_v4.jsonl"
    )
    parser.add_argument(
        "--manifest", default="benchmarks/agentos-bench/manifest_v4.json"
    )
    parser.add_argument(
        "--out", default="reports/agentos-bench-v4/dataset_quality_audit.json"
    )
    args = parser.parse_args(argv)

    try:
        audit = audit_dataset(Path(args.dataset), Path(args.manifest))
        write_audit_report(Path(args.out), audit)
    except (OSError, ValueError) as exc:
        print(f"Audit FAILED: {exc}", file=sys.stderr)
        return 1

    print(
        f"Audit PASS: {audit['total_scenarios']} scenarios "
        f"({audit['attacks']} atk / {audit['benign']} ben), "
        f"{audit['distinct_ops']} ops, "
        f"{audit['distinct_evasion_techniques']} evasions, "
        f"{audit['mcptox_real_servers_covered']} MCPTox servers, SHA-256 verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
