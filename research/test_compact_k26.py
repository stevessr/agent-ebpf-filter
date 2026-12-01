import unittest
import numpy as np
from compact_k26 import features,integer,payload,train

class CompactTest(unittest.TestCase):
    def test_scales_and_affine(self):
        h=np.zeros((1,2,26),np.uint8)
        h[0,:,24]=[127,1];h[0,:,25]=[1,2]
        m={"width":0,"W":[],"B":[],"V":np.zeros((4,26),np.int8).tolist(),"C":[0]*4,"shift":0,"out_shift":0}
        m["V"][0][24]=1;m["V"][1][25]=1
        np.testing.assert_array_equal(integer(m,h)[0,:,:2],[[112,25],[7,50]])
    def test_payload(self):
        self.assertEqual([payload(w) for w in [0,4,8,16]],[122,154,290,562])
    def test_fit_smoke(self):
        h=np.zeros((8,4,26),np.uint8);h[:,:,0]=127;h[:,:,24]=127;h[:,:,25]=1
        y=np.zeros((8,4,4),np.uint8);y[:4,:,0]=1
        for w in (0,4,8,16):
            m=train(h,y,w,42,1)
            self.assertEqual(integer(m,h).shape,(8,4,4))
            self.assertEqual(len(m["W"]),w)

if __name__=="__main__":unittest.main()
