import unittest
import numpy as np
import torch
from matrix_k24 import train,integer,payload,macs,from_fixed
from train_k24 import integer as fixed_integer, Net

class MatrixTest(unittest.TestCase):
    def test_widths(self):
        torch.set_num_threads(1)
        x=np.zeros((8,4,24),np.uint8);x[:,:,0]=127
        y=np.zeros((8,4,4),np.uint8);y[:4,:,0]=1
        for w in (4,8,12,16):
            m=train(x,y,w,42,1)
            self.assertEqual(np.asarray(m["W"]).shape,(w,24+w))
            self.assertEqual(np.asarray(m["V"]).shape,(4,w))
            self.assertEqual(integer(m,x).shape,(8,4,4))
        self.assertEqual([payload(w) for w in (4,8,12,16)],[166,346,558,802])
        self.assertEqual([macs(w) for w in (4,8,12,16)],[128,288,480,704])
    def test_same_r16_weights(self):
        torch.manual_seed(42)
        m=Net(True).export()
        x=np.random.default_rng(2).integers(0,128,(4,128,24),dtype=np.uint8)
        np.testing.assert_array_equal(fixed_integer(m,x)[1],integer(from_fixed(m),x))

if __name__=="__main__":unittest.main()
