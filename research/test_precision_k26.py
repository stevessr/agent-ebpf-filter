import unittest
import numpy as np
from precision_k26 import engineered,quantize,FORMATS,calibrate
from train_k24_v2 import calibrate as old_calibrate

class PrecisionTest(unittest.TestCase):
    def test_prefix_causality(self):
        rng=np.random.default_rng(42)
        x=np.zeros((4,32,24),np.uint8)
        hooks=rng.integers(0,8,(4,32))
        np.put_along_axis(x,hooks[:,:,None],127,axis=2)
        x[:,:,20]=127*(hooks==1)
        a=engineered(x)
        np.testing.assert_array_equal(a[:,:12],engineered(x[:,:12]))
        self.assertTrue((a<=127).all())
        self.assertEqual(a[0,0,24],112)
    def test_formats(self):
        w=np.array([[0,-1,.23,1,.00001]],np.float32);b=np.zeros(1,np.float32)
        for fmt in FORMATS:
            r=quantize(w,b,fmt)
            self.assertTrue(np.isfinite(r["weight"]).all())
            self.assertEqual(r["weight"][0,0],0)
            self.assertLess(abs(r["weight"][0,1]+1),.02)
        self.assertEqual(quantize(w,b,"int4")["raw"].nbytes,3)
    def test_calibration(self):
        rng=np.random.default_rng(42)
        q=rng.integers(-128,128,(60,20,4),dtype=np.int16).astype(np.int8)
        y=(rng.random(q.shape)<.08).astype(np.uint8)
        np.testing.assert_array_equal(calibrate(q,y),old_calibrate(q,y,True))

if __name__=="__main__":unittest.main()
