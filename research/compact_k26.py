"""Compact K26 affine/MLP quantization-aware training and integer oracle."""
import numpy as np
import torch
from torch import nn

def features(hx):
    z=hx.astype(np.int32,copy=True)
    z[:,:,24]=np.minimum(z[:,:,24],16)*7
    z[:,:,25]*=25
    return z

def ste(x,q):return x+(q-x).detach()
def weight(w):return ste(w,(w*128).round().clamp(-128,127)/128)
def bias(b):return ste(b,(b*16256).round().clamp(-2**24,2**24)/16256)

class Compact(nn.Module):
    def __init__(self,width):
        super().__init__()
        self.width=width
        self.w=nn.Parameter(torch.randn(width,26)*.12)
        self.b=nn.Parameter(torch.zeros(width))
        self.v=nn.Parameter(torch.randn(4,width or 26)*.12)
        self.c=nn.Parameter(torch.zeros(4))
    def forward(self,x):
        if self.width:
            h=(x@weight(self.w).T+bias(self.b)).clamp(0,1)
            x=ste(h,(h*127+1e-4).floor()/127)
        q=(x@weight(self.v).T+bias(self.c))*508
        return ste(q,(q+1e-4).floor()).clamp(-128,127)/16
    def export(self):
        def quant(p,scale,lo,hi):return (p.detach()*scale).round().clamp(lo,hi).to(torch.int32).tolist()
        return {"width":self.width,"W":quant(self.w,128,-128,127),"B":quant(self.b,16256,-2**24,2**24),
                "V":quant(self.v,128,-128,127),"C":quant(self.c,16256,-2**24,2**24),"shift":7,"out_shift":5}

def train(hx,y,width,seed,epochs):
    torch.manual_seed(seed)
    m=Compact(width); opt=torch.optim.Adam(m.parameters(),lr=.008)
    xx=torch.tensor(features(hx),dtype=torch.float32)/127
    yy=torch.tensor(y,dtype=torch.float32)
    pw=((1-yy.mean((0,1)))/yy.mean((0,1)).clamp_min(.001)).clamp(1,20)
    for _ in range(epochs):
        for ix in torch.randperm(len(xx)).split(128):
            q=m(xx[ix]);t=yy[ix]
            loss=nn.functional.binary_cross_entropy_with_logits(q,t,pos_weight=pw)
            has=t.bool().any(1)
            worst_pos=q.masked_fill(~t.bool(),16).amin(1)
            worst_neg=q.amax(1)
            loss+=.5*torch.where(has,nn.functional.softplus(-worst_pos),nn.functional.softplus(worst_neg)).mean()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(m.parameters(),2);opt.step()
    return m.export()

def integer(m,hx):
    x=features(hx)
    if m["width"]:
        x=np.clip((x@np.asarray(m["W"],np.int32).T+np.asarray(m["B"],np.int32))>>m["shift"],0,127)
    return np.clip((x@np.asarray(m["V"],np.int32).T+np.asarray(m["C"],np.int32))>>m["out_shift"],-128,127).astype(np.int8)

def payload(width):
    return (26*width+4*width+4*width+16+2) if width else (26*4+16+2)
