import tempfile
import unittest
from pathlib import Path
from eval_k24_replay import evaluate,indexed

class ReplayEvalTest(unittest.TestCase):
    def test_abstention_not_success(self):
        m=evaluate([[(None,[1,0,0,0]),([1,0,0,0],[1,0,0,0])],[(None,[0,0,0,0])]], [1]*4)["disclosure_proxy"]
        self.assertEqual(m["recall_including_abstentions"],.5)
        self.assertEqual(m["strict_run_recall"],0)
        self.assertEqual(m["fully_scored_negative_runs"],0)
        self.assertAlmostEqual(m["coverage"],1/3)
    def test_duplicate_and_abstain_logits(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"x"
            row='{"epoch":1,"sequence":1,"labels":[1,0,0,0]}'
            p.write_text(row+"\n"+row+"\n")
            with self.assertRaises(ValueError): indexed(p,True,"tree")
            p.write_text('{"epoch":1,"sequence":1,"status":"incomplete_history","tree":[0,0,0,0]}\n')
            with self.assertRaises(ValueError): indexed(p,False,"tree")

if __name__=="__main__":unittest.main()
