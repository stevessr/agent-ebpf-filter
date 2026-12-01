"""Paired weight-only precision and causal-feature ablations, research only."""
import argparse
import json
import math
import struct
from pathlib import Path
import numpy as np
import torch
from torch import nn
from train_k24_v2 import dataset, metrics, wilson

FORMATS = ("fp32","fp16","bf16","int8","int4","e4m3fn","e5m2","e4m3fnuz","e5m2fnuz")
DIMS=(24,26,32,40)
WIDTHS=(0,8,16,20)
SEEDS=(42,43,44)
DTYPES={k:getattr(torch,"float8_"+k) for k in FORMATS[5:]}
BITS={"fp32":32,"fp16":16,"bf16":16,"int8":8,"int4":4,**{k:8 for k in DTYPES}}

def engineered(x):
    # Nested, causal, integer features; no labels or future events.
    n,t,_=x.shape
    f=np.zeros((n,t,40),np.uint8);f[:,:,:24]=x
    hooks=x[:,:,:8].argmax(2)
    rd=x[:,:,20]!=0;wr=x[:,:,21]!=0;ext=x[:,:,23]!=0
    last_read=np.full(n,-1000);last_write=last_read.copy();last_ext=last_read.copy()
    for i in range(t):
        f[:,i,24]=np.minimum(16,i-last_read)*7
        f[:,i,25]=(hooks[:,max(0,i-4):i+1]==hooks[:,i,None]).sum(1)*25
        sl=slice(max(0,i-7),i+1)
        for j,a in enumerate((rd,wr,hooks>=6,hooks==0)):
            f[:,i,26+j]=a[:,sl].sum(1)*15
        f[:,i,30]=np.minimum(16,i-last_write)*7
        f[:,i,31]=np.minimum(16,i-last_ext)*7
        for h in range(8):
            f[:,i,32+h]=(hooks[:,max(0,i-15):i+1]==h).sum(1)*7
        last_read[rd[:,i]]=i;last_write[wr[:,i]]=i;last_ext[ext[:,i]]=i
    return f

def train(x,y,width,seed,epochs):
    torch.manual_seed(seed)
    d=x.shape[-1]
    m=nn.Sequential(nn.Linear(d,width),nn.Hardtanh(0,1),nn.Linear(width,4)) if width else nn.Sequential(nn.Linear(d,4))
    opt=torch.optim.Adam(m.parameters(),lr=.008)
    xx=torch.tensor(x,dtype=torch.float32)/127
    yy=torch.tensor(y,dtype=torch.float32)
    pw=((1-yy.mean((0,1)))/yy.mean((0,1)).clamp_min(.001)).clamp(1,20)
    for _ in range(epochs):
        for ix in torch.randperm(len(xx)).split(128):
            q=m(xx[ix]);t=yy[ix]
            loss=nn.functional.binary_cross_entropy_with_logits(q,t,pos_weight=pw)
            has=t.bool().any(1)
            wp=q.masked_fill(~t.bool(),1e6).amin(1);wn=q.amax(1)
            loss+=.5*torch.where(has,nn.functional.softplus(-wp),nn.functional.softplus(wn)).mean()
            opt.zero_grad();loss.backward();torch.nn.utils.clip_grad_norm_(m.parameters(),2);opt.step()
    return [(l.weight.detach().numpy().copy(),l.bias.detach().numpy().copy()) for l in m if isinstance(l,nn.Linear)]

def quantize(w,b,fmt):
    w=np.asarray(w,np.float32);b=np.asarray(b,np.float32)
    rows,cols=w.shape
    scale=np.ones(rows,np.float32)
    if fmt in ("int8","int4") or fmt in DTYPES:
        lim=127 if fmt=="int8" else 7 if fmt=="int4" else float(torch.finfo(DTYPES[fmt]).max)
        scale=np.maximum(np.abs(w).max(1)/lim,np.finfo(np.float32).tiny).astype(np.float32)
        z=w/scale[:,None]
        if fmt in DTYPES:
            t=torch.from_numpy(z.copy()).clamp(-lim,lim).to(DTYPES[fmt])
            raw=t.view(torch.uint8).numpy().copy()
            decoded=t.float().numpy()*scale[:,None]
        else:
            q=np.rint(z).clip(-lim,lim).astype(np.int8)
            decoded=q.astype(np.float32)*scale[:,None]
            if fmt=="int8":raw=q.view(np.uint8)
            else:
                u=q.astype(np.uint8)&15
                if cols%2:u=np.pad(u,((0,0),(0,1)))
                raw=u[:,::2]|(u[:,1::2]<<4)
    elif fmt=="fp32":raw=w.astype("<f4").view(np.uint8);decoded=w.copy()
    elif fmt=="fp16":raw=w.astype("<f2").view(np.uint8);decoded=w.astype(np.float16).astype(np.float32)
    elif fmt=="bf16":
        t=torch.from_numpy(w.copy()).to(torch.bfloat16)
        raw=t.view(torch.int16).numpy().astype("<i2").view(np.uint8);decoded=t.float().numpy()
    else:raise ValueError(fmt)
    if not np.isfinite(decoded).all():raise ValueError("nonfinite quantization")
    assert raw.nbytes==rows*((cols*BITS[fmt]+7)//8)
    scaled=fmt in ("int4","int8") or fmt in DTYPES
    return {"raw":raw,"scale":scale,"bias":b,"weight":decoded,"bytes":raw.nbytes+b.nbytes+(scale.nbytes if scaled else 0)}

def logits(layers,x):
    z=x.astype(np.float32)/127
    for i,l in enumerate(layers):
        z=z@l["weight"].T+l["bias"]
        if i+1<len(layers):z=np.clip(z,0,1)
    return z

def scores(z):
    return np.clip(np.rint(z*16),-128,127).astype(np.int8)

def calibrate(q,y):
    # Same group-calibration objective as existing sweep, vectorized
    # by score histogram. Index 256 means threshold 128 (never alert).
    out=[]
    for j in range(4):
        s=q[:,:,j].astype(np.int16)+128;a=y[:,:,j].astype(bool)
        pos=a.any(1);neg=~pos
        def tail(v):
            return np.r_[np.bincount(v,minlength=256)[::-1].cumsum()[::-1],0]
        tp=tail(s[a]);fp=tail(s[~a]);fn=int(a.sum())-tp
        strict=tail(np.where(a,s,256).min(1)[pos])
        alerts=tail(s[neg].max(1))
        fpr=fp/max(1,int((~a).sum()));rfp=alerts/max(1,int(neg.sum()))
        f2=5*tp/np.maximum(1,5*tp+4*fn+fp)
        choices=[(strict[i],f2[i],-rfp[i],-fpr[i],i-128) for i in range(257) if fpr[i]<=.05 and rfp[i]<=.05]
        out.append(int(max(choices)[-1]))
    return out

def summary(q,y,ts):
    m=metrics(q,y,ts);v=list(m.values())
    return {"accuracy":float(np.mean([(h["tp"]+h["tn"])/(h["tp"]+h["tn"]+h["fp"]+h["fn"]) for h in v])),
            "macro_f1":float(np.mean([2*h["tp"]/max(1,2*h["tp"]+h["fp"]+h["fn"]) for h in v])),
            "worst_event_recall":min(h["recall"] for h in v),"worst_strict_recall":min(h["strict_run_recall"] for h in v),
            "worst_run_fpr":max(h["negative_run_fpr"] for h in v),"heads":m}

def capture_features(path):
    meta=json.loads((path/"capture-summary.json").read_text())
    if meta["source"]!="actual Linux BPF LSM in isolated QEMU guest" or meta["dropped"]!=0:raise ValueError("invalid real capture")
    rows=[]
    for run in meta["runs"]:
        obs=[json.loads(s) for s in (path/(run["run"]+".jsonl")).read_text().splitlines()]
        if len(obs)!=run["records"]:raise ValueError("capture count mismatch")
        x=np.zeros((1,len(obs),24),np.uint8)
        last=0
        for i,r in enumerate(obs):
            h=r["hook"]
            if r["sequence"]!=i+1 or r["epoch"]!=1 or r["start"]!=(i==0) or r["monotonic_ns"]<last or not 0<=h<8:raise ValueError("invalid capture order")
            last=r["monotonic_ns"]
            x[0,i,h]=127
            for off,name,bits in ((8,"conf_taint",2),(10,"integ_taint",3),(13,"cap_mask",6)):
                v=r[name]
                if not 0<=v<2**bits:raise ValueError("invalid taint/caps")
                for bit in range(bits):x[0,i,off+bit]=127*((v>>bit)&1)
            x[0,i,19]=min(127,r["spawn_budget"])
            x[0,i,20:24]=[127*int(r[k]) for k in ("read","write","destination_known","non_loopback")]
            if h>=6 and not r["destination_known"]:raise ValueError("unknown peer")
        rows.append(engineered(x)[0])
    result=np.concatenate(rows)
    if len(result)!=meta["events"] or len(rows)!=meta["sessions"]:raise ValueError("capture totals")
    return result

def binary(path,fmt,layers,x,expected):
    # portable little-endian research fixture, not a production model ABI.
    with path.open("wb") as f:
        f.write(struct.pack("<5I",0x4b323650,FORMATS.index(fmt),x.shape[1],len(layers[0]["bias"]) if len(layers)==2 else 0,len(x)))
        lut=np.zeros(256,np.float32)
        if fmt in DTYPES:
            lut=torch.arange(256,dtype=torch.int16).to(torch.uint8).view(DTYPES[fmt]).float().numpy()
            lut=np.where(np.isfinite(lut),lut,0)
        f.write(lut.astype("<f4").tobytes())
        for l in layers:
            f.write(l["raw"].tobytes())
            f.write(l["scale"].astype("<f4").tobytes())
            f.write(l["bias"].astype("<f4").tobytes())
        f.write((x.astype(np.float32)/127).astype("<f4").tobytes())
        f.write(expected.astype("<f4").tobytes())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True);p.add_argument("--capture",type=Path,required=True)
    p.add_argument("--count",type=int,default=400);p.add_argument("--epochs",type=int,default=30)
    a=p.parse_args()
    if not 32<=a.count<=2000 or not 1<=a.epochs<=100:p.error("invalid budget")
    torch.set_num_threads(1);torch.use_deterministic_algorithms(True)
    a.output.mkdir(parents=True,exist_ok=True)
    live=capture_features(a.capture)
    # Same fixed synthetic train/calibration split for all candidates.
    # New validation seed; long selection negative burst enrichment.
    import train_k24_v2 as source
    source.FAMILIES["precision_holdout"]=(25,26,27,28)
    x,y=dataset("train",a.count,24,1101)
    xc,yc=dataset("validation",a.count,24,2202)
    xs,ys=dataset("precision_holdout",a.count,32,39933)
    pool=max(2000,a.count)
    xl,yl=dataset("precision_holdout",pool,128,39944)
    keep=(np.arange(len(xl))%pool<a.count)|(~yl[:,:,2].any(1))
    xl,yl=xl[keep],yl[keep]
    x,xc,xs,xl=map(engineered,(x,xc,xs,xl))
    report=[]
    for d in DIMS:
        for width in WIDTHS:
            for seed in SEEDS:
                model=train(x[:,:,:d],y,width,seed,a.epochs)
                base=[quantize(w,b,"fp32") for w,b in model]
                base_cal=scores(logits(base,xc[:,:,:d]));ts0=calibrate(base_cal,yc)
                base_short=logits(base,xs[:,:,:d]);base_long=logits(base,xl[:,:,:d])
                for fmt in FORMATS:
                    layers=[quantize(w,b,fmt) for w,b in model]
                    ts=calibrate(scores(logits(layers,xc[:,:,:d])),yc)
                    short=logits(layers,xs[:,:,:d]);long=logits(layers,xl[:,:,:d])
                    name=f"K{d}-W{width}-{fmt}"
                    row={"id":name,"dim":d,"width":width,"format":fmt,"seed":seed,
                         "payload_bytes":sum(l["bytes"] for l in layers),"macs":4*d if not width else width*(d+4),
                         "relative_weight_rmse":float(math.sqrt(sum(float(np.sum((l["weight"]-w)**2,dtype=np.float64)) for l,(w,b) in zip(layers,model))/max(1e-30,sum(float(np.sum(w*w,dtype=np.float64)) for w,b in model)))),
                         "logit_rmse":float(np.sqrt(np.mean((long-base_long)**2))),
                         "thresholds":ts,"fixed_threshold_short":summary(scores(short),ys,ts0),"fixed_threshold_long":summary(scores(long),yl,ts0),
                         "recalibrated_short":summary(scores(short),ys,ts),"recalibrated_long":summary(scores(long),yl,ts)}
                    report.append(row)
                    if seed==SEEDS[0]:
                        z=live[:,:d];binary(a.output/(name+".bin"),fmt,layers,z,logits(layers,z))
            for fmt in FORMATS:
                rs=[r for r in report if r["id"]==f"K{d}-W{width}-{fmt}"]
                v=[r["recalibrated_long"] for r in rs]
                print("PRECISION",json.dumps({"id":rs[0]["id"],"bytes":rs[0]["payload_bytes"],
                    "accuracy":float(np.mean([m["accuracy"] for m in v])),"f1":float(np.mean([m["macro_f1"] for m in v])),
                    "strict":min(m["worst_strict_recall"] for m in v),"fpr":max(m["worst_run_fpr"] for m in v),
                    "weight_rmse":float(np.mean([r["relative_weight_rmse"] for r in rs]))}),flush=True)
    (a.output/"precision-report.json").write_text(json.dumps({"synthetic_labels":True,"real_events":len(live),
        "seeds":SEEDS,"formats":FORMATS,"feature_dims":DIMS,"widths":WIDTHS,"epochs":a.epochs,
        "holdout_note":"descriptive synthetic holdout, long stress enriched for negative burst runs; no automatic selection",
        "results":report},indent=2,allow_nan=False)+"\n")

if __name__=="__main__":main()
