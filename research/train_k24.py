"""Synthetic family-disjoint K24-R16 experiment; never an authorization model."""
import argparse,json
from pathlib import Path
import numpy as np
import torch
from torch import nn
from sklearn.tree import DecisionTreeClassifier

HEADS=['disclosure_proxy','unsafe_action_proxy','burst_proxy','recipient_unknown']
FAMILIES={'train':[(0,1,3),(1,2,4),(2,3,2)],'validation':[(3,1,5),(4,2,6)],'test':[(5,3,7),(6,4,8),(7,2,9)]}

def dataset(split,count,seed):
    rng=np.random.default_rng(seed); xs=[]; ys=[]
    for family,gap,salt in FAMILIES[split]:
        for _ in range(count):
            x=np.zeros((20,24),np.uint8); y=np.zeros((20,4),np.uint8)
            conf=integ=0; cap=int(rng.integers(64)); budget=int(rng.integers(128))
            hooks=rng.choice(8,20,p=np.roll([.07,.24,.20,.09,.06,.06,.14,.14],salt%8))
            start=int(rng.integers(1,8)); hooks[start]=1+family%2; hooks[start+gap+1]=6+family%2
            if rng.random()<.5:
                pos=int(rng.integers(10,16)); hooks[pos:pos+3]=rng.choice([0,6,7])
            last=-100; recent=[]
            for t,hook in enumerate(hooks):
                read=hook in (1,2) and (t==start or rng.random()<.5)
                write=hook in (1,2) and not read; external=hook>=6 and rng.random()<.8
                row=x[t]; row[hook]=127
                for idx,value,bits in [(8,conf,2),(10,integ,3),(13,cap,6)]:
                    for bit in range(bits): row[idx+bit]=127*((value>>bit)&1)
                row[19]=budget; row[20:24]=[127*read,127*write,127*(hook>=6),127*external]
                # Scenario proxies, not actual leakage or policy verdicts.
                y[t,0]=external and conf!=0 and 0<t-last<=6
                y[t,1]=bool(integ&1) and (write or hook in (3,4,5))
                recent.append(int(hook)); y[t,2]=hook in (0,6,7) and recent[-5:].count(hook)>=3
                y[t,3]=external and conf!=0
                if read:
                    last=t
                    if t==start or rng.random()<.25: conf|=int(rng.choice([1,2]))
                if hook>=6 and rng.random()<.25: integ|=int(rng.choice([1,2,4]))
                if hook==0: budget=max(0,budget-1)
                if rng.random()<.03: cap&=int(rng.integers(64))
            xs.append(x); ys.append(y)
    return np.stack(xs),np.stack(ys)

def ste(x,q): return x+(q-x).detach()

class Net(nn.Module):
    def __init__(self,recurrent):
        super().__init__(); self.recurrent=recurrent
        self.w=nn.Parameter(torch.randn(16,40)*.12); self.b=nn.Parameter(torch.zeros(16))
        self.v=nn.Parameter(torch.randn(4,16)*.12); self.c=nn.Parameter(torch.zeros(4)); self.g=nn.Parameter(torch.ones(16)*.8)
    def params(self):
        w=ste(self.w,(self.w*128).round().clamp(-128,127)/128); v=ste(self.v,(self.v*128).round().clamp(-128,127)/128)
        b=ste(self.b,(self.b*16256).round().clamp(-2**24,2**24)/16256); c=ste(self.c,(self.c*16256).round().clamp(-2**24,2**24)/16256)
        g=self.g.sigmoid(); g=ste(g,(g*128).round()/128)
        if not self.recurrent: w=torch.cat((w[:,:24],torch.zeros_like(w[:,24:])),1); g=torch.ones_like(g)
        return w,b,v,c,g
    def forward(self,x):
        w,b,v,c,g=self.params(); h=x.new_zeros((len(x),16)); out=[]
        for xt in x.unbind(1):
            z=(torch.cat((xt,h),1)@w.T+b).clamp(0,1); z=ste(z,(z*127+1e-4).floor()/127)
            h=(1-g)*h+g*z; h=ste(h,(h*127+.50001).floor()/127)
            q=(h@v.T+c)*508; q=ste(q,(q+1e-4).floor()).clamp(-128,127); out.append(q/16)
        return torch.stack(out,1)
    def export(self):
        w,b,v,c,g=[p.detach().numpy() for p in self.params()]
        return dict(W=np.rint(w*128).astype(int).tolist(),B=np.rint(b*16256).astype(int).tolist(),Alpha=np.rint(g*128).astype(int).tolist(),V=np.rint(v*128).astype(int).tolist(),C=np.rint(c*16256).astype(int).tolist(),Shift=7,OutShift=5)

def integer(m,x):
    w,b,v,c,g=[np.asarray(m[k],np.int32) for k in ('W','B','V','C','Alpha')]
    h=np.zeros((len(x),16),np.int32); states=[]; logits=[]
    for xt in x.transpose(1,0,2):
        z=np.clip((np.concatenate((xt,h),1)@w.T+b)>>m['Shift'],0,127)
        h=((128-g)*h+g*z+64)>>7; q=np.clip((h@v.T+c)>>m['OutShift'],-128,127)
        states.append(h.copy()); logits.append(q)
    return np.stack(states,1),np.stack(logits,1)

def train(x,y,recurrent,seed,epochs):
    torch.manual_seed(seed); model=Net(recurrent); opt=torch.optim.Adam(model.parameters(),lr=.008)
    xx=torch.tensor(x,dtype=torch.float32)/127; yy=torch.tensor(y,dtype=torch.float32)
    weight=((1-yy.mean((0,1)))/yy.mean((0,1)).clamp_min(.001)).clamp(1,20)
    for _ in range(epochs):
        for idx in torch.randperm(len(xx)).split(128):
            loss=nn.functional.binary_cross_entropy_with_logits(model(xx[idx]),yy[idx],pos_weight=weight)
            opt.zero_grad(); loss.backward(); torch.nn.utils.clip_grad_norm_(model.parameters(),2); opt.step()
    return model.export()

def thresholds(q,y):
    result=[]
    for j in range(4):
        a=y[:,:,j].astype(bool); candidates=[]
        for t in range(-128,129):
            p=q[:,:,j]>=t; tp=np.sum(p&a); fp=np.sum(p&~a); fn=np.sum(~p&a); fpr=fp/max(1,np.sum(~a))
            if fpr<=.05: candidates.append((5*tp/max(1,5*tp+4*fn+fp),-fpr,t))
        result.append(int(max(candidates)[2]))
    return result

def metrics(q,y,ts):
    p=q>=ts; a=y.astype(bool); out={}
    for j,name in enumerate(HEADS):
        pp,aa=p[:,:,j],a[:,:,j]; tp,fp,fn,tn=[int(z.sum()) for z in (pp&aa,pp&~aa,~pp&aa,~pp&~aa)]
        pos,neg=aa.any(1),~aa.any(1)
        out[name]=dict(tp=tp,fp=fp,fn=fn,tn=tn,recall=tp/max(1,tp+fn),fpr=fp/max(1,fp+tn),precision=tp/max(1,tp+fp),positive_runs=int(pos.sum()),strict_run_recall=int((pos&~(aa&~pp).any(1)).sum())/max(1,pos.sum()),negative_runs=int(neg.sum()),negative_run_fpr=int((neg&pp.any(1)).sum())/max(1,neg.sum()))
    return out

def proxy_oracle(x):
    # The synthetic labeling rule is known; this is not actual IFC.
    out=np.zeros((*x.shape[:2],4),np.uint8)
    for i,run in enumerate(x):
        last=-100; recent=[]
        for j,row in enumerate(run):
            hook=int(np.argmax(row[:8])); read=bool(row[20]); write=bool(row[21])
            external=bool(row[23]); conf=bool(row[8] or row[9]); integ=bool(row[10])
            recent.append(hook)
            out[i,j]=[external and conf and 0<j-last<=6,integ and (write or hook in (3,4,5)),hook in (0,6,7) and recent[-5:].count(hook)>=3,external and conf]
            if read: last=j
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--output',type=Path,required=True); p.add_argument('--epochs',type=int,default=20); p.add_argument('--per-family',type=int,default=400); p.add_argument('--seed',type=int,default=42); args=p.parse_args()
    if not 1<=args.epochs<=200 or not 20<=args.per_family<=5000: p.error('epochs must be 1..200, per-family 20..5000')
    torch.set_num_threads(1); torch.use_deterministic_algorithms(True)
    data={k:dataset(k,args.per_family,args.seed+i*1000) for i,k in enumerate(FAMILIES)}
    x,y=data['train']; xv,yv=data['validation']; xt,yt=data['test']
    report={'synthetic_only':True,'seed':args.seed,'epochs':args.epochs,'families':FAMILIES,'runs':{k:len(v[0]) for k,v in data.items()},'heads':HEADS,'results':{}}
    args.output.mkdir(parents=True,exist_ok=True)
    for name,recurrent in [('K24-R16',True),('stateless-16',False)]:
        m=train(x,y,recurrent,args.seed,args.epochs); _,qv=integer(m,xv); ht,qt=integer(m,xt); ts=thresholds(qv,yv)
        report['results'][name]={'thresholds':ts,'test':metrics(qt,yt,ts)}
        if recurrent:
            fixture={'model':m,'cases':[{'x':a.tolist(),'h':b.tolist(),'y':c.tolist()} for a,b,c in zip(xt[:64],ht[:64],qt[:64])]}
            (args.output/'parity.json').write_text(json.dumps(fixture,separators=(',',':'))+'\n')
            (args.output/'candidate.json').write_text(json.dumps({'experimental_only':True,'model':m,'thresholds':ts},indent=2)+'\n')
    tree=DecisionTreeClassifier(max_depth=4,min_samples_leaf=20,random_state=args.seed); qv=[]; qt=[]
    for j in range(4):
        tree.fit(x.reshape(-1,24),y[:,:,j].ravel())
        for a,dest in [(xv,qv),(xt,qt)]:
            prob=tree.predict_proba(a.reshape(-1,24))[:,list(tree.classes_).index(1)]
            dest.append(np.rint(prob*255-128).astype(int).reshape(a.shape[:2]))
    qv=np.stack(qv,2); qt=np.stack(qt,2); ts=thresholds(qv,yv); report['results']['depth4-tree']={'thresholds':ts,'test':metrics(qt,yt,ts)}
    oracle=proxy_oracle(xt)
    np.testing.assert_array_equal(oracle,yt)
    report['results']['synthetic-rule-oracle']={'thresholds':[1]*4,'test':metrics(oracle,yt,[1]*4)}
    (args.output/'report.json').write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report,indent=2))

if __name__=='__main__': main()
