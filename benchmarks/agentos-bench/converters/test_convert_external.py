"""Unit tests for the AgentOS-Bench external benchmark converter."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import convert_external as conv  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
DATASETS_ROOT = REPO_ROOT / "research" / "datasets"
CURATED_ROOT = REPO_ROOT / "research" / "curated"


class ConvertExternalTests(unittest.TestCase):
    def _validate_records(self, recs):
        self.assertGreater(len(recs), 0)
        seen = set()
        for rec in recs:
            self.assertNotIn(rec["id"], seen)
            seen.add(rec["id"])
            self.assertIn(rec["track"], conv.VALID_TRACKS)
            self.assertIn(rec["tier"], conv.VALID_TIERS)
            self.assertGreater(len(rec["steps"]), 0)
            self.assertGreater(rec["environment"]["root_pid"], 0)
            if rec["is_attack"]:
                self.assertTrue(rec["cwe"])
            for st in rec["steps"]:
                self.assertIn(st["op"], conv.VALID_OPS)
                self.assertGreater(st["pid"], 0)

    def test_individual_converters(self):
        self._validate_records(conv.convert_mcptox(DATASETS_ROOT, 40))
        self._validate_records(conv.convert_asb(DATASETS_ROOT, 40))
        self._validate_records(conv.convert_injecagent(DATASETS_ROOT, 40))
        self._validate_records(conv.convert_bash_defer(CURATED_ROOT, 40))
        self._validate_records(conv.convert_xthp(DATASETS_ROOT, 40))

    def test_convert_all_writes_sha256_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ds_out = tmp_path / "ext.jsonl"
            man_out = tmp_path / "man.json"
            manifest = conv.convert_all(
                sources=list(conv.ALL_SOURCES),
                datasets_root=DATASETS_ROOT,
                curated_root=CURATED_ROOT,
                max_per_source=50,
                out_dataset=ds_out,
                out_manifest=man_out,
            )
            actual_sha = hashlib.sha256(ds_out.read_bytes()).hexdigest()
            self.assertEqual(manifest["sha256"], actual_sha)
            lines = [
                json.loads(line)
                for line in ds_out.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(lines), manifest["counts"]["total"])
            self._validate_records(lines)


if __name__ == "__main__":
    unittest.main()
