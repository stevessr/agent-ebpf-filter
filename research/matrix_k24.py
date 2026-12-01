"""QAT width sweep for exact K24 recurrent matrices (research only)."""
import numpy as np
import torch
from torch import nn
from compact_k26 import ste,weight,bias

class MatrixNet(nn.Module):
    def __init__(self,width):
        super().__init__()
        self.width=width
        self.w=nn.Parameter(torch.randn(width,24+width)*.12)
        self.b=nn.Parameter(torch.zeros(width))
        self.v=nn.Parameter(torch.randn(4,width)*.12)
        self.c=nn.Parameter(torch.zeros(4))
        self.g=nn.Parameter(torch.ones(width)*.8)
    def forward(self,x):
        w,b,v,c=weight(self.w),bias(self.b),weight(self.v),bias(self.c)
        g=self.g.sigmoid();g=ste(g,(g*128).round()/128)
        h=x.new_zeros((len(x),self.width));out=[]
        for xt in x.unbind(1):
            z=(torch.cat((xt,h),1)@w.T+b).clamp(0,1)
            z=ste(z,(z*127+1e-4).floor()/127)
            h=(1-g)*h+g*z
            h=ste(h,(h*127+.50001).floor()/127)
            q=(h@v.T+c)*508
            out.append(ste(q,(q+1e-4).floor()).clamp(-128,127)/16)
        return torch.stack(out,1)
    def export(self):
        def quant(p,scale,lo,hi):return (p.detach()*scale).round().clamp(lo,hi).to(torch.int32).tolist()
        return {"width":self.width,"W":quant(self.w,128,-128,127),"B":quant(self.b,16256,-2**24,2**24),
                "Alpha":quant(self.g.sigmoid(),128,0,128),"V":quant(self.v,128,-128,127),
                "C":quant(self.c,16256,-2**24,2**24),"shift":7,"out_shift":5}

def train(x,y,width,seed,epochs):
    torch.manual_seed(seed)
    m=MatrixNet(width);opt=torch.optim.Adam(m.parameters(),lr=.008)
    xx=torch.tensor(x,dtype=torch.float32)/127;yy=torch.tensor(y,dtype=torch.float32)
    pw=((1-yy.mean((0,1)))/yy.mean((0,1)).clamp_min(.001)).clamp(1,20)
    for _ in range(epochs):
        for ix in torch.randperm(len(xx)).split(128):
            q=m(xx[ix]);t=yy[ix]
            loss=nn.functional.binary_cross_entropy_with_logits(q,t,pos_weight=pw)
            has=t.bool().any(1)
            wp=q.masked_fill(~t.bool(),16).amin(1);wn=q.amax(1)
            loss+=.5*torch.where(has,nn.functional.softplus(-wp),nn.functional.softplus(wn)).mean()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(m.parameters(),2);opt.step()
    return m.export()

def integer(m,x):
    w,b,v,c,g=[np.asarray(m[k],np.int32) for k in ("W","B","V","C","Alpha")]
    h=np.zeros((len(x),m["width"]),np.int32);out=[]
    for xt in x.transpose(1,0,2):
        z=np.clip((np.concatenate((xt,h),1)@w.T+b)>>m["shift"],0,127)
        h=((128-g)*h+g*z+64)>>7
        out.append(np.clip((h@v.T+c)>>m["out_shift"],-128,127))
    return np.stack(out,1).astype(np.int8)

def payload(w):return w*(33+w)+18
def macs(w):return w*(28+w)

def from_fixed(m):
    # Identical R16 weights, identical recurrence; only storage/runtime changes.
    return {**{k:m[k] for k in ("W","B","Alpha","V","C")},"width":16,
            "shift":m["Shift"],"out_shift":m["OutShift"]}
