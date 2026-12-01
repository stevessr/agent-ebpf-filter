import unittest
import numpy as np
from search_k24_architecture import gate, dominates, vector_tree
from export_k26_tree import predict

class SearchTest(unittest.TestCase):
    def test_gate(self):
        good={"positive_runs":100,"negative_runs":100,"strict_run_recall_ci":[.95,1],"negative_run_fpr_ci":[0,.04]}
        self.assertEqual(gate({"h":good},{"h":good}),[])
        self.assertIn("long_selection:h:insufficient_support",gate({"h":good},{"h":dict(good,negative_runs=0)}))
        self.assertIn("selection:h:risk_bounds",gate({"h":dict(good,strict_run_recall_ci=[.5,.8])},{"h":good}))
    def test_pareto(self):
        a={"objectives":[-.95,.03,80,100,8]}
        b={"objectives":[-.95,.03,90,100,8]}
        c={"objectives":[-.99,.03,90,100,8]}
        self.assertTrue(dominates(a,b))
        self.assertFalse(dominates(a,c))
        self.assertFalse(dominates(a,a))
    def test_vector_tree(self):
        nodes=[dict(feature=25,threshold=2,left=1,right=2,score=0),
               dict(feature=-1,threshold=0,left=0,right=0,score=-128),
               dict(feature=-1,threshold=0,left=0,right=0,score=127)]
        x=np.zeros((5,26),np.int32);x[:,25]=np.arange(5)
        np.testing.assert_array_equal(vector_tree(nodes,x),predict(nodes,x))

if __name__=="__main__":unittest.main()
