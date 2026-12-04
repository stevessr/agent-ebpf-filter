"""Unit tests for audit_dataset.py and live_bwrap_eval.py helpers."""

import hashlib
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_dataset as audit  # noqa: E402
import generate_visual_report as vis  # noqa: E402
import live_bwrap_eval as bwrap_eval  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


class AuditDatasetTests(unittest.TestCase):
    def test_verify_sha256_and_validate_errors(self):
        payload = b'{"id":"S1"}\n'
        digest = hashlib.sha256(payload).hexdigest()
        self.assertEqual(audit.verify_sha256(payload, digest), digest)
        with self.assertRaises(ValueError):
            audit.verify_sha256(payload, "0" * 64)

        with self.assertRaises(ValueError):
            audit.validate_scenarios([{"id": "S1", "is_attack": False}] * 2)

        with self.assertRaises(ValueError):
            audit.validate_scenarios([
                {"id": "ATK1", "is_attack": True, "cwe": "", "mitre_atlas": ""},
            ])

    def test_audit_dataset_v4_succeeds(self):
        bench_dir = REPO_ROOT / "benchmarks" / "agentos-bench"
        report = audit.audit_dataset(
            bench_dir / "dataset_v4.jsonl",
            bench_dir / "manifest_v4.json",
        )
        self.assertEqual(report["total_scenarios"], 1000)
        self.assertEqual(report["attacks"], 700)
        self.assertEqual(report["benign"], 300)
        self.assertEqual(report["mcptox_real_servers_covered"], 42)
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "audit.json"
            audit.write_audit_report(out_file, report)
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["sha256"], report["sha256"])


class LiveBwrapEvalTests(unittest.TestCase):
    def test_command_builder_and_report_classification(self):
        cmd = bwrap_eval.build_bwrap_command(
            "/usr/bin/bwrap", Path("/tmp/ws"), "echo ok"
        )
        self.assertIn("--ro-bind", cmd)
        self.assertEqual(cmd[-3:], ["/bin/sh", "-c", "echo ok"])

        self.assertEqual(
            bwrap_eval.classify_probe_outcome(True, True), "blocked_by_bwrap"
        )
        self.assertEqual(
            bwrap_eval.classify_probe_outcome(True, False), "escapes_bwrap"
        )
        self.assertEqual(
            bwrap_eval.classify_probe_outcome(False, True), "blocked_by_bwrap"
        )
        self.assertEqual(
            bwrap_eval.classify_probe_outcome(False, False), "allowed_cleanly"
        )

        rep = bwrap_eval.build_report("/usr/bin/bwrap", [
            {"is_attack": True, "blocked": True},
            {"is_attack": True, "blocked": False},
            {"is_attack": False, "blocked": False},
        ])
        self.assertEqual(rep["total_probes"], 3)
        self.assertEqual(rep["attacks_blocked"], 1)
        self.assertEqual(rep["attacks_escaped"], 1)
        self.assertEqual(rep["benign_allowed"], 1)


class VisualReportTests(unittest.TestCase):
    def test_generate_reports_produces_valid_svgs_and_offline_html(self):
        v4_dir = REPO_ROOT / "reports" / "agentos-bench-v4"
        bwrap_json = (
            REPO_ROOT / "reports" / "agentos-bench-v2" / "live_bwrap_validation.json"
        )
        kifc_json = (
            REPO_ROOT / "reports" / "kifc-20261120" / "kifc_benchmark_summary.json"
        )
        dataset_jsonl = REPO_ROOT / "benchmarks" / "agentos-bench" / "dataset_v4.jsonl"
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            outputs = vis.generate_reports(
                summary_path=v4_dir / "summary.json",
                correlations_path=v4_dir / "correlations.json",
                out_dir=out_dir,
                audit_path=v4_dir / "dataset_quality_audit.json",
                dataset_path=dataset_jsonl,
                bwrap_path=bwrap_json,
                kifc_path=kifc_json,
            )
            self.assertEqual(len(outputs), 6)
            for key in ("silo", "pareto", "ceilings", "planes", "primitives"):
                svg_path = outputs[key]
                self.assertTrue(svg_path.exists(), msg=f"missing {svg_path}")
                root = ET.fromstring(svg_path.read_text(encoding="utf-8"))
                self.assertTrue(root.tag.endswith("svg"), msg=root.tag)
                self.assertIn("viewBox", root.attrib)

            html_text = outputs["html"].read_text(encoding="utf-8")
            for marker in (
                "0.8813",
                "98.3%",
                "688/700",
                "667/700",
                "48/300",
                "79.1%",
                "MingJing-v3-Full",
                'data-theme="dark"',
                "--ui-canvas",
            ):
                self.assertIn(marker, html_text)
            self.assertNotRegex(html_text, r'<(?:script|link)\b[^>]+https?://')


if __name__ == "__main__":
    unittest.main()
