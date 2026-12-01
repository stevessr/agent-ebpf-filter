"""Synthetic family/length stress experiment; never authorize from these scores."""
import argparse
import json
import math
from pathlib import Path
import numpy as np
import torch
from torch import nn
from train_k24 import HEADS, Net, integer, proxy_oracle
from sklearn.tree import DecisionTreeClassifier

FAMILIES = {'train': (0,1,2,3,4,5), 'validation': (6,7,8), 'test': (9,10,11,12)}

def dataset(split, count, length, seed):
    rng=np.random.default_rng(seed); xs=[]; ys=[]
    for family in FAMILIES[split]:
        for i in range(count):
            x=np.zeros((length,24),np.uint8); y=np.zeros((length,4),np.uint8)
            sensitive,untrusted,burst=((i>>k)&1 for k in range(3))
            cap,budget=int(rng.integers(64)),int(rng.integers(128)); conf=integ=0
            hooks=rng.choice(8,length,p=np.roll([.07,.24,.20,.09,.06,.06,.14,.14],family%8))
            a=int(rng.integers(1,length//3)); hooks[a]=1+family%2
            gap=int(rng.integers(1,9)); hooks[a+gap]=6+family%2
            if burst:
                b=int(rng.integers(length//2,length-5)); h=int(rng.choice([0,6,7])); hooks[b:b+5]=[h,h,1,h,h]
            last=-1000; recent=[]
            for t,h in enumerate(hooks):
                h=int(h); read=h in (1,2) and (t==a or rng.random()<.55); write=h in (1,2) and not read
                external=h>=6 and (t==a+gap or rng.random()<.65)
                row=x[t]; row[h]=127
                for off,val,bits in [(8,conf,2),(10,integ,3),(13,cap,6)]:
                    for bit in range(bits): row[off+bit]=127*((val>>bit)&1)
                row[19]=budget; row[20:24]=[127*read,127*write,127*(h>=6),127*external]
                recent.append(h)
                y[t]=[external and conf!=0 and 0<t-last<=6,bool(integ&1) and (write or h in (3,4,5)),h in (0,6,7) and recent[-5:].count(h)>=3,external and conf!=0]
                if read:
                    last=t
                    if sensitive and (t==a or rng.random()<.15): conf|=int(rng.choice([1,2]))
                if h>=6 and untrusted and rng.random()<.5: integ|=1
                if h==0: budget=max(0,budget-1)
                if rng.random()<.03: cap&=int(rng.integers(64))
            xs.append(x); ys.append(y)
    return np.stack(xs),np.stack(ys)

def train(x,y,seed,epochs,group_weight):
    torch.manual_seed(seed); model=Net(True); opt=torch.optim.Adam(model.parameters(),lr=.008)
    xx=torch.tensor(x,dtype=torch.float32)/127; yy=torch.tensor(y,dtype=torch.float32)
    weight=((1-yy.mean((0,1)))/yy.mean((0,1)).clamp_min(.001)).clamp(1,20)
    for _ in range(epochs):
        for idx in torch.randperm(len(xx)).split(128):
            z=model(xx[idx]); t=yy[idx]; loss=nn.functional.binary_cross_entropy_with_logits(z,t,pos_weight=weight)
            if group_weight:
                has=t.bool().any(1); worst_pos=z.masked_fill(~t.bool(),16).amin(1); worst_neg=z.amax(1)
                loss=loss+group_weight*torch.where(has,nn.functional.softplus(-worst_pos),nn.functional.softplus(worst_neg)).mean()
            opt.zero_grad(); loss.backward(); torch.nn.utils.clip_grad_norm_(model.parameters(),2); opt.step()
    return model.export()

def wilson(k,n):
    if not n: return [0.,1.]
    z=1.959963984540054; p=k/n; den=1+z*z/n; mid=(p+z*z/(2*n))/den; half=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return [max(0.,mid-half),min(1.,mid+half)]

def metrics(q,y,ts):
    p=q>=ts; a=y.astype(bool); out={}
    for j,name in enumerate(HEADS):
        pp,aa=p[:,:,j],a[:,:,j]; tp,fp,fn,tn=[int(z.sum()) for z in (pp&aa,pp&~aa,~pp&aa,~pp&~aa)]
        pos,neg=aa.any(1),~aa.any(1); pn,nnn=int(pos.sum()),int(neg.sum()); hit=int((pos&~(aa&~pp).any(1)).sum()); fail=int((neg&pp.any(1)).sum())
        out[name]=dict(tp=tp,fp=fp,fn=fn,tn=tn,recall=tp/max(1,tp+fn),fpr=fp/max(1,fp+tn),positive_runs=pn,strict_run_recall=hit/max(1,pn),strict_run_recall_ci=wilson(hit,pn),negative_runs=nnn,negative_run_fpr=fail/max(1,nnn),negative_run_fpr_ci=wilson(fail,nnn))
    return out

def calibrate(q,y,group):
    result=[]
    for j in range(4):
        a=y[:,:,j].astype(bool); pos=a.any(1); neg=~pos; choices=[]
        for t in range(-128,129):
            p=q[:,:,j]>=t; tp=int((p&a).sum()); fp=int((p&~a).sum()); fn=int((~p&a).sum()); fpr=fp/max(1,int((~a).sum()))
            rfp=int((neg&p.any(1)).sum())/max(1,int(neg.sum())); strict=int((pos&~(a&~p).any(1)).sum())/max(1,int(pos.sum()))
            if fpr<=.05 and (not group or rfp<=.05):
                f2=5*tp/max(1,5*tp+4*fn+fp); choices.append(((strict if group else f2),f2,-rfp,-fpr,t))
        result.append(int(max(choices)[-1]))
    return result

def history_features(x):
    out=np.empty((*x.shape[:2],26),np.int32); out[:,:,:24]=x
    for i,run in enumerate(x):
        last=-1000; recent=[]
        for j,row in enumerate(run):
            h=int(np.argmax(row[:8])); recent.append(h)
            out[i,j,24]=min(127,j-last); out[i,j,25]=recent[-5:].count(h)
            if row[20]: last=j
    return out

def tree_eval(x,y,xv,yv,xt,yt):
    hx,hv,ht=map(history_features,(x,xv,xt)); qv=[]; qt=[]
    for j in range(4):
        tree=DecisionTreeClassifier(max_depth=4,min_samples_leaf=4,random_state=42)
        tree.fit(hx.reshape(-1,26),y[:,:,j].ravel())
        for a,dest in [(hv,qv),(ht,qt)]:
            prob=tree.predict_proba(a.reshape(-1,26))[:,list(tree.classes_).index(1)]
            dest.append(np.rint(prob*255-128).astype(int).reshape(a.shape[:2]))
    qv=np.stack(qv,2); qt=np.stack(qt,2); ts=calibrate(qv,yv,True)
    return {'thresholds':ts,'validation':metrics(qv,yv,ts),'test':metrics(qt,yt,ts)}

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--output',type=Path,required=True); p.add_argument('--count',type=int,default=400); p.add_argument('--epochs',type=int,default=30); p.add_argument('--seeds',default='42,43,44'); args=p.parse_args()
    if not 32<=args.count<=2000 or not 1<=args.epochs<=100: p.error('invalid experiment size')
    seeds=[int(s) for s in args.seeds.split(',')]; torch.set_num_threads(1); torch.use_deterministic_algorithms(True)
    x,y=dataset('train',args.count,24,1101); xv,yv=dataset('validation',args.count,24,2202); xt,yt=dataset('test',args.count,32,3303)
    args.output.mkdir(parents=True,exist_ok=True)
    report={'synthetic_only':True,'families':FAMILIES,'sizes':{'train':list(x.shape),'validation':list(xv.shape),'test':list(xt.shape)},'seeds':seeds,'epochs':args.epochs,'versions':{'torch':str(torch.__version__),'numpy':np.__version__},'results':[]}
    for seed in seeds:
        for name,gw in [('baseline',0.),('group-loss',.5)]:
            m=train(x,y,seed,args.epochs,gw); _,qv=integer(m,xv); ht,qt=integer(m,xt)
            for group in (False,True):
                ts=calibrate(qv,yv,group); result={'seed':seed,'model':name,'calibration':'group' if group else 'event','thresholds':ts,'validation':metrics(qv,yv,ts),'test':metrics(qt,yt,ts)}; report['results'].append(result)
                print(seed,name,result['calibration'],[(k,round(v['recall'],3),round(v['negative_run_fpr'],3)) for k,v in result['test'].items()],flush=True)
            if name=='group-loss' and seed==seeds[0]:
                (args.output/'parity.json').write_text(json.dumps({'model':m,'cases':[{'x':a.tolist(),'h':b.tolist(),'y':c.tolist()} for a,b,c in zip(xt[:64],ht[:64],qt[:64])]},separators=(',',':'))+'\n')
                (args.output/'candidate.json').write_text(json.dumps({'experimental_only':True,'model':m,'thresholds':ts},indent=2)+'\n')
    q=proxy_oracle(xt); np.testing.assert_array_equal(q,yt); report['oracle']=metrics(q,yt,[1]*4)
    report['history_tree']=tree_eval(x,y,xv,yv,xt,yt)
    m=json.loads((args.output/'candidate.json').read_text()); xl,yl=dataset('test',args.count,128,4404); _,ql=integer(m['model'],xl)
    report['long_sequence_stress']=metrics(ql,yl,m['thresholds'])
    (args.output/'report.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__': main()
