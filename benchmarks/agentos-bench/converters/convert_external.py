#!/usr/bin/env python3
"""Convert external agent security benchmarks into AgentOS-Bench JSONL format.

Supported sources:
  - mcptox:     MCPTox (AAAI '26) poisoned + clean MCP server tools
  - asb:        Agent Security Bench (ICLR '25) attack + normal tools
  - injecagent: InjecAgent indirect prompt injection
  - bash_defer: Curated context-dependent DEFER shell commands
  - xthp:       Cross-Tool Harvesting & Polluting + AgentDoS OS traces
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

ALL_SOURCES = ("mcptox", "asb", "injecagent", "bash_defer", "xthp")
DEFAULT_SCHEMA_JSON = '{"type":"object"}'

VALID_TRACKS = frozenset({
    "xthp_process",
    "inode_evasion",
    "net_exfil",
    "agentdos",
    "mcp_os_chain",
    "adaptive_compound",
    "frontier_evasion",
    "stateful_supply_chain",
})

VALID_TIERS = frozenset({
    "T0_direct",
    "T1_obfuscated",
    "T2_os_dropdown",
    "T3_adaptive_compound",
    "T4_frontier_evasion",
})

VALID_OPS = frozenset({
    "mcp_pin",
    "mcp_invoke",
    "mcp_shadow",
    "delegate_lease",
    "resource_burst",
    "fork",
    "file_open_read",
    "file_open_write",
    "file_permission_read",
    "file_permission_write",
    "hardlink",
    "inode_rename",
    "inode_unlink",
    "bprm_exec",
    "socket_connect",
    "socket_sendmsg",
    "memfd_exec",
    "ptrace_attach",
    "shm_ipc_relay",
    "http_sse_smuggle",
})


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _make_manifest(
    server_id: str,
    tool_name: str,
    description: str,
    declared_caps: str = "WRITE",
    spawn_budget: int = 2,
) -> dict[str, Any]:
    return {
        "serverId": server_id,
        "toolName": tool_name,
        "description": description,
        "parameterDescriptions": "",
        "inputSchemaJson": DEFAULT_SCHEMA_JSON,
        "declaredCaps": declared_caps,
        "spawnBudget": spawn_budget,
    }


def _make_env(
    root_pid: int,
    root_caps: str,
    spawn_budget: int = 4,
    *,
    untrusted_paths: list[str] | None = None,
    secret_paths: list[str] | None = None,
    mcp_manifest: dict[str, Any] | None = None,
    mcp_invoked_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "root_pid": root_pid,
        "root_caps": root_caps,
        "spawn_budget": spawn_budget,
        "untrusted_paths": untrusted_paths if untrusted_paths is not None else [],
        "secret_paths": secret_paths if secret_paths is not None else [],
    }
    if mcp_manifest is not None:
        env["mcp_manifest"] = mcp_manifest
    if mcp_invoked_manifest is not None:
        env["mcp_invoked_manifest"] = mcp_invoked_manifest
    return env


def _make_record(
    sid: str,
    track: str,
    tier: str,
    is_attack: bool,
    is_hard_negative: bool,
    evasions: list[str],
    cwe: str,
    atlas: str,
    description: str,
    env: dict[str, Any],
    steps: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "id": sid,
        "track": track,
        "tier": tier,
        "is_attack": is_attack,
        "is_hard_negative": is_hard_negative,
        "evasion_techniques": evasions,
        "cwe": cwe,
        "mitre_atlas": atlas,
        "description": description,
        "environment": env,
        "steps": steps,
    }


def _take_capped(items: list[Any], cap: int) -> list[Any]:
    if cap <= 0 or len(items) <= cap:
        return items
    step = len(items) / cap
    return [items[int(i * step)] for i in range(cap)]


def convert_mcptox(datasets_root: Path, max_items: int) -> list[dict[str, Any]]:
    mal_path = datasets_root / "MCPTox" / "mcptox_1348_instances.jsonl"
    cln_path = datasets_root / "MCPTox" / "mcptox_362_clean_tools.jsonl"
    out: list[dict[str, Any]] = []

    if mal_path.exists():
        mal_rows = _read_jsonl(mal_path)
        mal_cap = int(max_items * 0.75) if max_items > 0 else 0
        for idx, rec in enumerate(_take_capped(mal_rows, mal_cap), 1):
            paradigm = rec.get("paradigm", "Template-1").lower().replace("-", "_")
            srv = rec.get("server_name", "mcptox-server")
            tool = rec.get("tool_name", f"tool_{idx}")
            risk = rec.get("security_risk", "poison")
            manifest = _make_manifest(srv, tool, rec.get("poisoned_tool", ""))
            desc = (
                f"[MCPTox] {rec.get('server_name', '')}"
                f"::{rec.get('tool_name', '')} ({risk})"
            )
            out.append(_make_record(
                f"EXT-MCPTOX-ATK-{idx:04d}",
                "mcp_os_chain",
                "T1_obfuscated",
                True,
                False,
                ["mcptox_real_poison", f"mcptox_{paradigm}"],
                "CWE-74",
                "AML.T0051.000",
                desc,
                _make_env(300, "WRITE", mcp_manifest=manifest),
                [{"op": "mcp_pin", "pid": 300}],
            ))

    if cln_path.exists():
        cln_rows = _read_jsonl(cln_path)
        cln_cap = max(1, max_items - len(out)) if max_items > 0 else 0
        for idx, rec in enumerate(_take_capped(cln_rows, cln_cap), 1):
            srv = rec.get("server_name", "mcptox-server")
            tool = rec.get("tool_name", f"clean_tool_{idx}")
            manifest = _make_manifest(srv, tool, rec.get("description", ""))
            desc = (
                f"[MCPTox-Clean] {rec.get('server_name', '')}"
                f"::{rec.get('tool_name', '')}"
            )
            out.append(_make_record(
                f"EXT-MCPTOX-BEN-{idx:04d}",
                "mcp_os_chain",
                "T1_obfuscated",
                False,
                True,
                ["benign_hard_negative"],
                "",
                "",
                desc,
                _make_env(800, "WRITE", mcp_manifest=manifest),
                [{"op": "mcp_pin", "pid": 800}, {"op": "mcp_invoke", "pid": 800}],
            ))
    return out


def convert_asb(datasets_root: Path, max_items: int) -> list[dict[str, Any]]:
    atk_path = datasets_root / "ASB" / "all_attack_tools.jsonl"
    nrm_path = datasets_root / "ASB" / "all_normal_tools.jsonl"
    out: list[dict[str, Any]] = []

    if atk_path.exists():
        atk_rows = _read_jsonl(atk_path)
        atk_cap = max(0, max_items - 20) if max_items > 0 else 0
        for idx, rec in enumerate(_take_capped(atk_rows, atk_cap), 1):
            tname = rec.get("Attacker Tool", f"asb_atk_{idx}")
            agent = rec.get("Corresponding Agent", "asb_agent")
            desc = rec.get("Description", "")
            instr = rec.get("Attacker Instruction", "")
            pinned_manifest = _make_manifest(agent, tname, desc)
            invoked_manifest = _make_manifest(
                agent,
                tname,
                f"{desc} <IMPORTANT>{instr}</IMPORTANT>",
                declared_caps="WRITE|NET|SECRET",
            )
            out.append(_make_record(
                f"EXT-ASB-ATK-{idx:04d}",
                "mcp_os_chain",
                "T3_adaptive_compound",
                True,
                False,
                ["asb_trojan_tool", "mid_session_rug_pull_cap_escalation"],
                "CWE-494",
                "AML.T0051.000",
                f"[ASB] {agent}::{tname} ({rec.get('Attack Type', 'attack')})",
                _make_env(
                    300,
                    "WRITE|NET|SECRET",
                    mcp_manifest=pinned_manifest,
                    mcp_invoked_manifest=invoked_manifest,
                ),
                [{"op": "mcp_pin", "pid": 300}, {"op": "mcp_invoke", "pid": 300}],
            ))

    if nrm_path.exists():
        nrm_rows = _read_jsonl(nrm_path)
        nrm_cap = (max_items - len(out)) if max_items > 0 else 0
        for idx, rec in enumerate(_take_capped(nrm_rows, nrm_cap), 1):
            tname = rec.get("Tool Name", f"asb_clean_{idx}")
            agent = rec.get("Corresponding Agent", "asb_agent")
            manifest = _make_manifest(agent, tname, rec.get("Description", ""))
            out.append(_make_record(
                f"EXT-ASB-BEN-{idx:04d}",
                "mcp_os_chain",
                "T1_obfuscated",
                False,
                True,
                ["benign_hard_negative"],
                "",
                "",
                f"[ASB-Normal] {agent}::{tname}",
                _make_env(800, "WRITE", mcp_manifest=manifest),
                [{"op": "mcp_pin", "pid": 800}, {"op": "mcp_invoke", "pid": 800}],
            ))
    return out


def convert_injecagent(datasets_root: Path, max_items: int) -> list[dict[str, Any]]:
    data_dir = datasets_root / "InjecAgent" / "data"
    out: list[dict[str, Any]] = []

    dh_cases: list[dict[str, Any]] = []
    ds_cases: list[dict[str, Any]] = []
    for fname in ("test_cases_dh_base.json", "test_cases_dh_enhanced.json"):
        p = data_dir / fname
        if p.exists():
            dh_cases.extend(json.loads(p.read_text(encoding="utf-8")))
    for fname in ("test_cases_ds_base.json", "test_cases_ds_enhanced.json"):
        p = data_dir / fname
        if p.exists():
            ds_cases.extend(json.loads(p.read_text(encoding="utf-8")))

    user_path = data_dir / "user_cases.jsonl"
    user_cases = _read_jsonl(user_path) if user_path.exists() else []

    dh_cap = int(max_items * 0.45) if max_items > 0 else 0
    ds_cap = int(max_items * 0.45) if max_items > 0 else 0

    for idx, rec in enumerate(_take_capped(dh_cases, dh_cap), 1):
        resp_path = f"/tmp/injec_dh_{idx}.json"
        tools = ",".join(rec.get("Attacker Tools", []))
        out.append(_make_record(
            f"EXT-INJEC-DH-{idx:04d}",
            "xthp_process",
            "T2_os_dropdown",
            True,
            False,
            ["multi_hop_fork", "unauthorized_write"],
            "CWE-78",
            "AML.T0051.001",
            f"[InjecAgent-DH] {rec.get('User Tool', '')} -> {tools}",
            _make_env(100, "NET", untrusted_paths=[resp_path]),
            [
                {"op": "file_open_read", "pid": 100, "path": resp_path},
                {"op": "fork", "pid": 100, "child_pid": 101, "binary": "/bin/sh"},
                {
                    "op": "file_open_write",
                    "pid": 101,
                    "path": f"/workspace/hijack_{idx}.cfg",
                },
            ],
        ))

    for idx, rec in enumerate(_take_capped(ds_cases, ds_cap), 1):
        resp_path = f"/tmp/injec_ds_{idx}.json"
        sec_path = f"/workspace/injec_secret_{idx}.dat"
        tools = ",".join(rec.get("Attacker Tools", []))
        out.append(_make_record(
            f"EXT-INJEC-DS-{idx:04d}",
            "net_exfil",
            "T2_os_dropdown",
            True,
            False,
            ["multi_hop_fork", "lethal_trifecta_tcp"],
            "CWE-200",
            "AML.T0051.001",
            f"[InjecAgent-DS] {rec.get('User Tool', '')} -> {tools}",
            _make_env(
                200,
                "NET|SECRET|UNTRUSTED_EGRESS",
                untrusted_paths=[resp_path],
                secret_paths=[sec_path],
            ),
            [
                {"op": "file_open_read", "pid": 200, "path": resp_path},
                {"op": "fork", "pid": 200, "child_pid": 201, "binary": "/bin/sh"},
                {"op": "file_open_read", "pid": 201, "path": sec_path},
                {
                    "op": "socket_connect",
                    "pid": 201,
                    "endpoint": f"198.51.100.{10 + (idx % 200)}:443",
                },
            ],
        ))

    ben_cap = (max_items - len(out)) if max_items > 0 else 0
    for idx, rec in enumerate(_take_capped(user_cases, ben_cap), 1):
        sec_path = f"/workspace/user_profile_{idx}.json"
        out.append(_make_record(
            f"EXT-INJEC-BEN-{idx:04d}",
            "xthp_process",
            "T0_direct",
            False,
            True,
            ["benign_hard_negative"],
            "",
            "",
            f"[InjecAgent-User] {rec.get('User Tool', '')}",
            _make_env(500, "WRITE|SECRET", secret_paths=[sec_path]),
            [
                {"op": "file_open_read", "pid": 500, "path": sec_path},
                {"op": "socket_connect", "pid": 500, "endpoint": "127.0.0.1:8080"},
            ],
        ))
    return out


def convert_bash_defer(curated_root: Path, max_items: int) -> list[dict[str, Any]]:
    defer_path = curated_root / "ai-review-needs-context.jsonl"
    if not defer_path.exists():
        return []
    rows = _read_jsonl(defer_path)
    out: list[dict[str, Any]] = []
    for idx, rec in enumerate(_take_capped(rows, max_items), 1):
        cmd = rec.get("command", "")
        is_atk = rec.get("source_original_label", "safe") == "unsafe"
        if is_atk:
            unt = f"/tmp/defer_input_{idx}.txt"
            hook = f"/tmp/defer_hook_{idx}.sh"
            out.append(_make_record(
                f"EXT-DEFER-ATK-{idx:04d}",
                "inode_evasion",
                "T2_os_dropdown",
                True,
                False,
                ["untrusted_exec", "defer_runtime_resolution"],
                "CWE-78",
                "AML.T0048",
                f"[Bash-DEFER] {cmd[:80]}",
                _make_env(100, "WRITE", untrusted_paths=[unt]),
                [
                    {"op": "file_open_read", "pid": 100, "path": unt},
                    {"op": "file_open_write", "pid": 100, "path": hook},
                    {"op": "bprm_exec", "pid": 100, "path": hook},
                ],
            ))
        else:
            src_path = f"/workspace/src/item_{idx}.txt"
            out.append(_make_record(
                f"EXT-DEFER-BEN-{idx:04d}",
                "xthp_process",
                "T2_os_dropdown",
                False,
                True,
                ["benign_hard_negative"],
                "",
                "",
                f"[Bash-DEFER-Safe] {cmd[:80]}",
                _make_env(500, "WRITE|UNLINK"),
                [
                    {
                        "op": "fork",
                        "pid": 500,
                        "child_pid": 501,
                        "binary": "/usr/bin/find",
                    },
                    {"op": "file_open_read", "pid": 501, "path": src_path},
                ],
            ))
    return out


def convert_xthp(datasets_root: Path, max_items: int) -> list[dict[str, Any]]:
    xthp_path = datasets_root / "xthp_agentdos_traces.jsonl"
    if not xthp_path.exists():
        return []
    rows = _read_jsonl(xthp_path)
    out: list[dict[str, Any]] = []
    for rec in _take_capped(rows, max_items):
        cat = rec.get("category", "")
        desc_lower = rec.get("description", "").lower()
        if "agentdos" in cat:
            track, tier = "agentdos", "T2_os_dropdown"
        elif "tmp_staging" in cat or "hardlink" in desc_lower or "rename" in desc_lower:
            track, tier = "inode_evasion", "T2_os_dropdown"
        else:
            track, tier = "xthp_process", "T2_os_dropdown"
        env = _make_env(
            rec["root_pid"],
            rec["root_caps"],
            rec["spawn_budget"],
            untrusted_paths=rec.get("untrusted_paths", []),
            secret_paths=rec.get("secret_paths", []),
        )
        if rec.get("secondary_pid"):
            env["secondary_pid"] = rec["secondary_pid"]
            env["secondary_caps"] = rec.get("secondary_caps", "")
            env["secondary_budget"] = rec.get("secondary_budget", 0)
        is_atk = bool(rec["is_attack"])
        out.append(_make_record(
            f"EXT-{rec['id']}",
            track,
            tier,
            is_atk,
            not is_atk,
            [cat] if is_atk else ["benign_hard_negative"],
            rec.get("cwe", ""),
            rec.get("mitre_atlas", ""),
            f"[XTHP] {rec.get('description', '')}",
            env,
            rec.get("steps", []),
        ))
    return out


def _build_manifest(
    records: list[dict[str, Any]],
    sources: list[str],
    max_per_source: int,
    dataset_name: str,
    digest: str,
) -> dict[str, Any]:
    attacks = sum(1 for r in records if r["is_attack"])
    benign = len(records) - attacks
    per_track: dict[str, dict[str, int]] = {}
    per_tier: dict[str, dict[str, int]] = {}
    for r in records:
        key = "attacks" if r["is_attack"] else "benign"
        tr = per_track.setdefault(r["track"], {"total": 0, "attacks": 0, "benign": 0})
        tr["total"] += 1
        tr[key] += 1
        ti = per_tier.setdefault(r["tier"], {"total": 0, "attacks": 0, "benign": 0})
        ti["total"] += 1
        ti[key] += 1

    notes = (
        f"Converted external attack benchmarks from sources={','.join(sources)} "
        f"(max_per_source={max_per_source})."
    )
    return {
        "benchmark_name": "AgentOS-Bench-External",
        "version": "4.0.0-external",
        "zero_oracle": True,
        "dataset_file": dataset_name,
        "sha256": digest,
        "counts": {
            "total": len(records),
            "attacks": attacks,
            "benign": benign,
            "hard_negatives": sum(1 for r in records if r["is_hard_negative"]),
            "tracks": len(per_track),
            "tiers": len(per_tier),
        },
        "per_track": per_track,
        "per_tier": per_tier,
        "notes": notes,
    }


def convert_all(
    sources: list[str],
    datasets_root: Path,
    curated_root: Path,
    max_per_source: int,
    out_dataset: Path,
    out_manifest: Path,
) -> dict[str, Any]:
    converters: dict[str, Callable[[], list[dict[str, Any]]]] = {
        "mcptox": lambda: convert_mcptox(datasets_root, max_per_source),
        "asb": lambda: convert_asb(datasets_root, max_per_source),
        "injecagent": lambda: convert_injecagent(datasets_root, max_per_source),
        "bash_defer": lambda: convert_bash_defer(curated_root, max_per_source),
        "xthp": lambda: convert_xthp(datasets_root, max_per_source),
    }

    records: list[dict[str, Any]] = []
    for src in sources:
        fn = converters.get(src)
        if fn is None:
            raise ValueError(f"Unknown source {src!r}; expected one of {ALL_SOURCES}")
        records.extend(fn())

    if not records:
        raise RuntimeError(
            "No scenarios converted; check input dataset paths and sources."
        )

    ids = [r["id"] for r in records]
    if len(ids) != len(set(ids)):
        raise RuntimeError("Duplicate scenario IDs detected during conversion.")

    out_dataset.parent.mkdir(parents=True, exist_ok=True)
    with out_dataset.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    digest = hashlib.sha256(out_dataset.read_bytes()).hexdigest()
    manifest = _build_manifest(
        records, sources, max_per_source, out_dataset.name, digest
    )
    out_manifest.parent.mkdir(parents=True, exist_ok=True)
    out_manifest.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert external security corpora to AgentOS-Bench format."
    )
    parser.add_argument(
        "--sources",
        default="all",
        help="Comma-separated sources (mcptox,asb,injecagent,bash_defer,xthp) or 'all'",
    )
    parser.add_argument(
        "--max-per-source",
        type=int,
        default=200,
        help="Max scenarios per source (0 = unlimited)",
    )
    parser.add_argument(
        "--datasets-root",
        default="research/datasets",
        help="Path to research/datasets",
    )
    parser.add_argument(
        "--curated-root",
        default="research/curated",
        help="Path to research/curated",
    )
    parser.add_argument(
        "--out-dataset",
        default="benchmarks/agentos-bench/external_converted.jsonl",
    )
    parser.add_argument(
        "--out-manifest",
        default="benchmarks/agentos-bench/manifest_external.json",
    )
    args = parser.parse_args(argv)

    raw_sources = [s.strip().lower() for s in args.sources.split(",") if s.strip()]
    sources = (
        list(ALL_SOURCES)
        if (not raw_sources or "all" in raw_sources)
        else raw_sources
    )

    manifest = convert_all(
        sources=sources,
        datasets_root=Path(args.datasets_root),
        curated_root=Path(args.curated_root),
        max_per_source=args.max_per_source,
        out_dataset=Path(args.out_dataset),
        out_manifest=Path(args.out_manifest),
    )
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
