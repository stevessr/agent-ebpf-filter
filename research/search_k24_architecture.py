"""Bounded architecture search. All labels are procedural proxy labels.
Never select on held-out test metrics, authorize, or deploy a learned model.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import numpy as np
import torch
from torch import nn
from sklearn.tree import DecisionTreeClassifier
from train_k24 import Net, integer, proxy_oracle
import train_k24_v2 as data_source
from train_k24_v2 import dataset, history_features, metrics, calibrate
from export_k26_tree import export, predict
import compact_k26
import matrix_k24

SEEDS = (42, 43, 44)
RESEARCH_MIN_RECALL_LCB = .90
RESEARCH_MAX_FPR_UCB = .10
MIN_SUPPORT = 30
MAX_STEP_NS = 1000.0
MAX_PAYLOAD = 802
MAX_STATE = 16


def dump(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False)+"\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def train_net(x, y, recurrent, weight, seed, epochs):
    torch.manual_seed(seed)
    model = Net(recurrent)
    opt = torch.optim.Adam(model.parameters(), lr=.008)
    xx = torch.tensor(x, dtype=torch.float32)/127
    yy = torch.tensor(y, dtype=torch.float32)
    pos_weight = ((1-yy.mean((0,1)))/yy.mean((0,1)).clamp_min(.001)).clamp(1,20)
    for _ in range(epochs):
        for idx in torch.randperm(len(xx)).split(128):
            z = model(xx[idx]); t = yy[idx]
            loss = nn.functional.binary_cross_entropy_with_logits(z,t,pos_weight=pos_weight)
            if weight:
                has=t.bool().any(1)
                worst_pos=z.masked_fill(~t.bool(),16).amin(1)
                worst_neg=z.amax(1)
                loss += weight*torch.where(has,nn.functional.softplus(-worst_pos),nn.functional.softplus(worst_neg)).mean()
            opt.zero_grad(); loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(),2)
            opt.step()
    return model.export()


def vector_tree(nodes,flat):
    # Five bounded node visits; integer thresholds identical to the
    # scalar exporter. Verify against scalar evaluator in train_tree.
    feature=np.array([n["feature"] for n in nodes],dtype=np.int32)
    threshold=np.array([n["threshold"] for n in nodes],dtype=np.int32)
    left=np.array([n["left"] for n in nodes],dtype=np.int32)
    right=np.array([n["right"] for n in nodes],dtype=np.int32)
    scores=np.array([n["score"] for n in nodes],dtype=np.int8)
    pos=np.zeros(len(flat),dtype=np.int32)
    for _ in range(5):
        f=feature[pos]
        active=np.flatnonzero(f>=0)
        if not len(active):
            return scores[pos]
        n=pos[active]
        pos[active]=np.where(flat[active,f[active]]<=threshold[n],left[n],right[n])
    raise ValueError("nonterminal node after bounded traversal")


def score(kind, model, x, hx=None):
    if kind == "recurrent":
        return integer(model, x)[1]
    if kind=="matrix":
        return matrix_k24.integer(model,x)
    if hx is None:
        hx = history_features(x)
    if kind=="compact":
        return compact_k26.integer(model,hx)
    flat = hx.reshape(-1,26)
    return np.stack([vector_tree(nodes,flat).reshape(x.shape[:2]) for nodes in model["heads"]],2)


def train_tree(hx,y,features,depth):
    heads = []
    for j in range(4):
        tree = DecisionTreeClassifier(max_depth=depth,min_samples_leaf=4,random_state=42)
        tree.fit(hx[:,:,:features].reshape(-1,features),y[:,:,j].ravel())
        nodes = export(tree)
        flat = hx.reshape(-1,26)
        p = vector_tree(nodes,flat)
        np.testing.assert_array_equal(p[:1024],predict(nodes,flat[:1024]))
        expected = np.rint(tree.predict_proba(flat[:,:features])[:,list(tree.classes_).index(1)]*255-128).astype(np.int8)
        np.testing.assert_array_equal(p,expected)
        heads.append(nodes)
    return {"heads":heads}


def gate(short,long):
    # Long sequences can have few negative runs; insufficient support is
    # reported, not silently interpreted as a perfect confidence bound.
    failures=[]
    for split,result in (("selection",short),("long_selection",long)):
        for head,m in result.items():
            if m["positive_runs"] < MIN_SUPPORT or m["negative_runs"] < MIN_SUPPORT:
                failures.append(f"{split}:{head}:insufficient_support")
            elif (m["strict_run_recall_ci"][0] < RESEARCH_MIN_RECALL_LCB or
                  m["negative_run_fpr_ci"][1] > RESEARCH_MAX_FPR_UCB):
                failures.append(f"{split}:{head}:risk_bounds")
    return failures


def long_selection_data(count):
    # Predeclared label-stratified stress sample. The natural long sequence
    # generator makes negative burst sessions rare. Keep the first count
    # runs per family, plus every additional burst-negative run from a
    # fixed pool of 2000/family. No predictions used to select examples.
    pool=max(2000,count)
    x,y=dataset("validation",pool,128,8811)
    ix=np.arange(len(x))
    keep=(ix%pool<count)|(~y[:,:,2].any(1))
    return x[keep],y[keep]


def select_data(count):
    # Identical family generator, disjoint RNG streams. This is not
    # independent real-world data. No test arrays created in search stage.
    return (dataset("train",count,24,1101),
            dataset("validation",count,24,2202),
            dataset("validation",count,32,7711),
            long_selection_data(count))


def search(out,count,epochs):
    torch.set_num_threads(1); torch.use_deterministic_algorithms(True)
    (x,y),(xc,yc),(xs,ys),(xl,yl)=select_data(count)
    out.mkdir(parents=True,exist_ok=True)
    hc,hs,hl,hx=map(history_features,(xc,xs,xl,x))
    rows=[]
    def record(name,kind,models,payload,state,branches):
        seed_metrics=[]
        for seed,model in models:
            qc=score(kind,model,xc,hc)
            ts=calibrate(qc,yc,True)
            qs=score(kind,model,xs,hs); ql=score(kind,model,xl,hl)
            short,long=metrics(qs,ys,ts),metrics(ql,yl,ts)
            seed_metrics.append({"seed":seed,"thresholds":ts,"selection":short,"long_selection":long,"failures":gate(short,long)})
            # Fixed representative: first seed, not best test or val seed.
            if seed==models[0][0]:
                path=out/(name+".json")
                dump(path,{"experimental_only":True,"model":model,"thresholds":ts})
                dump(out/(name+".parity.json"),{"cases":[{"x":a.tolist(),"y":b.tolist()} for a,b in zip(xs[:8],qs[:8])]+[{"x":a.tolist(),"y":b.tolist()} for a,b in zip(xl[:4],ql[:4])]})
        row={"id":name,"kind":kind,"file":name+".json","sha256":digest(out/(name+".json")),"payload_bytes":payload,"state_bytes":state,"max_branches":branches,"seeds":seed_metrics}
        row["validation_pass"]=not any(m["failures"] for m in seed_metrics)
        rows.append(row)
        print(name,"validation_pass",row["validation_pass"],flush=True)
        for split in ("selection","long_selection"):
            heads=[h for seed in seed_metrics for h in seed[split].values()]
            acc=[(h["tp"]+h["tn"])/max(1,h["tp"]+h["tn"]+h["fp"]+h["fn"]) for h in heads]
            f1=[2*h["tp"]/max(1,2*h["tp"]+h["fp"]+h["fn"]) for h in heads]
            print("MATRIX_VALIDATION",json.dumps({"id":name,"split":split,"accuracy_macro_mean":float(np.mean(acc)),
                "f1_macro_mean":float(np.mean(f1)),"min_event_recall":min(h["recall"] for h in heads),
                "max_event_fpr":max(h["fpr"] for h in heads),"min_strict_recall":min(h["strict_run_recall"] for h in heads),
                "max_negative_run_fpr":max(h["negative_run_fpr"] for h in heads),
                "min_recall_lcb":min(h["strict_run_recall_ci"][0] for h in heads),
                "max_fpr_ucb":max(h["negative_run_fpr_ci"][1] for h in heads)}),flush=True)
    for dim in (24,26):
        for depth in (1,2,3,4):
            model=train_tree(hx,y,dim,depth)
            record(f"K{dim}-tree-d{depth}","tree",[(42,model)],5*sum(map(len,model["heads"])),8,4*depth)
    # Stateless model uses the same 802-byte/16-byte recurrent runtime;
    # zero weights are not credited as removed storage or instructions.
    fixed_group=None
    for name,recurrent,weight in (("K24-static16",False,.5),("K24-R16-event",True,0.),("K24-R16-group",True,.5)):
        models=[(seed,train_net(x,y,recurrent,weight,seed,epochs)) for seed in SEEDS]
        record(name,"recurrent",models,802,16,0)
        if name=="K24-R16-group":
            fixed_group=models
    # Ablations train on the same dataset with one history feature
    # constant. A tree cannot split on a constant feature; verify export.
    for name,masked in (("K26-tree-age-only",25),("K26-tree-count-only",24)):
        a=hx.copy();a[:,:,masked]=0
        model=train_tree(a,y,26,4)
        assert all(n["feature"]!=masked for h in model["heads"] for n in h)
        record(name,"tree",[(42,model)],5*sum(map(len,model["heads"])),8,16)
    for width in (0,2,4,6,8,12,16,20,24,32):
        models=[(seed,compact_k26.train(hx,y,width,seed,epochs)) for seed in SEEDS]
        name="K26-affine" if width==0 else f"K26-MLP{width}"
        record(name,"compact",models,compact_k26.payload(width),8,0)
    for width in (4,8,12):
        models=[(seed,matrix_k24.train(x,y,width,seed,epochs)) for seed in SEEDS]
        record(f"K24-R{width}-matrix","matrix",models,matrix_k24.payload(width),16,0)
    # R16 matched-weight layout comparison, no redundant training.
    assert fixed_group is not None
    models=[(seed,matrix_k24.from_fixed(m)) for seed,m in fixed_group]
    for (_,old),(_,new) in zip(fixed_group,models):
        np.testing.assert_array_equal(integer(old,xs)[1],matrix_k24.integer(new,xs))
    record("K24-R16-matrix","matrix",models,802,16,0)
    rule_short,rule_long=proxy_oracle(xs),proxy_oracle(xl)
    np.testing.assert_array_equal(rule_short,ys)
    np.testing.assert_array_equal(rule_long,yl)
    report={"synthetic_labels":True,"count_per_family":count,"epochs":epochs,"seeds":SEEDS,
            "test_used":False,"selection_sizes":{"train":list(x.shape),"calibration":list(xc.shape),"selection":list(xs.shape),"long_selection":list(xl.shape)},"long_selection_sampling":"first count per family plus all burst-negative runs from a fixed 2000/family pool; not natural prevalence","constraints":{"recall_lcb":RESEARCH_MIN_RECALL_LCB,"fpr_ucb":RESEARCH_MAX_FPR_UCB,"min_support":MIN_SUPPORT,"max_step_ns":MAX_STEP_NS,"max_payload":MAX_PAYLOAD,"max_state":MAX_STATE},
            "rule_oracle":{"selection":metrics(rule_short,ys,[1]*4),"long_selection":metrics(rule_long,yl,[1]*4),"definition":"exact generator predicate; not independently validated safety logic"},
            "candidates":rows}
    dump(out/"search.json",report)


def dominates(a,b):
    # Maximize worst recall lower bound; minimize worst FPR upper bound,
    # measured latency, payload and state. At least one strict improvement.
    x=a["objectives"]; y=b["objectives"]
    return all(i<=j for i,j in zip(x,y)) and any(i<j for i,j in zip(x,y))


def finalize(out,profiles):
    search_report=json.loads((out/"search.json").read_text())
    candidates=search_report["candidates"]; by_id={c["id"]:c for c in candidates}
    selected={}; report={}
    for path in profiles:
        profile=json.loads(path.read_text()); arch=profile["target"]
        if not ((arch in {"amd64-v1","amd64-v2","amd64-v3","amd64-v4"} and profile["architecture"]=="amd64") or (arch=="arm64-v8.0" and profile["architecture"]=="arm64")):
            raise ValueError("unexpected target")
        if arch in report or set(profile["candidates"])!=set(by_id):
            raise ValueError("duplicate architecture or incomplete profile")
        if profile["events"]<=0 or profile["sessions"]<=0:
            raise ValueError("missing real traces")
        ranked=[]
        for cid,c in by_id.items():
            p=profile["candidates"][cid]
            if digest(out/c["file"])!=c["sha256"] or p["sha256"]!=c["sha256"]:
                raise ValueError("candidate changed between search/profile")
            if p["coverage"]!=1 or p["parity_steps"]<=0 or len(p["ns_per_op"])!=3 or any(not math.isfinite(v) or v<=0 for v in p["ns_per_op"]):
                raise ValueError("invalid measured profile")
            cost=float(np.median(p["ns_per_op"]))
            ms=[h for s in c["seeds"] for split in ("selection","long_selection") for h in s[split].values()]
            recall=min(h["strict_run_recall_ci"][0] for h in ms)
            fpr=max(h["negative_run_fpr_ci"][1] for h in ms)
            failures=[]
            if not c["validation_pass"]: failures.append("validation_bounds")
            if cost>MAX_STEP_NS: failures.append("latency_budget")
            if p["allocs_per_op"]!=[0,0,0]: failures.append("allocation_budget")
            if c["payload_bytes"]>MAX_PAYLOAD or c["state_bytes"]>MAX_STATE: failures.append("memory_budget")
            ranked.append({"id":cid,"median_ns":cost,"failures":failures,"objectives":[-recall,fpr,cost,c["payload_bytes"],c["state_bytes"]]})
        eligible=[r for r in ranked if not r["failures"]]
        frontier=[r for r in eligible if not any(dominates(o,r) for o in eligible)]
        # Among admissible Pareto candidates, minimize measured latency,
        # then payload/state, then favor confidence bounds. Never use test.
        winner=min(frontier,key=lambda r:(r["median_ns"],r["objectives"][3],r["objectives"][4],r["objectives"][0],r["objectives"][1],r["id"])) if frontier else None
        selected[arch]=winner["id"] if winner else None
        report[arch]={"backend":profile["backend"],"events":profile["events"],"sessions":profile["sessions"],"candidates":ranked,"pareto":[r["id"] for r in frontier],"selected":selected[arch]}
    if not {"amd64-v1","arm64-v8.0"}<=set(selected):
        raise ValueError("both native baseline architectures required")
    # Freeze choice before reading any held-out test arrays.
    decision={"experimental_only":True,"production_promotion":False,"reason":"procedural labels, no independent real-world risk annotations; exact synthetic rule oracle already matches labels",
              "selection_only":True,"selected":selected,"profiles":report}
    dump(out/"selection.json",decision)
    n=search_report["count_per_family"]
    # New template IDs and seeds, never use the v2 reported test arrays.
    # The generator and some hook-frequency distributions still overlap.
    data_source.FAMILIES["architecture_test"]=(21,22,23,24)
    xt,yt=dataset("architecture_test",n,32,29933)
    xl,yl=dataset("architecture_test",n,128,29944)
    ht,hl=map(history_features,(xt,xl))
    tests={}
    # Descriptive held-out comparison of every frozen seed42 representative.
    # No reselection, no claim of unbiased future NAS performance.
    for cid in sorted(by_id):
        c=by_id[cid]; m=json.loads((out/c["file"]).read_text())
        tests[cid]={"test":metrics(score(c["kind"],m["model"],xt,ht),yt,m["thresholds"]),
                    "long_test":metrics(score(c["kind"],m["model"],xl,hl),yl,m["thresholds"])}
    for cid,sp in tests.items():
        for split,heads in sp.items():
            vals=list(heads.values())
            print("MATRIX_HELDOUT",json.dumps({"id":cid,"split":split,
                "accuracy_macro_mean":float(np.mean([(h["tp"]+h["tn"])/max(1,h["tp"]+h["tn"]+h["fp"]+h["fn"]) for h in vals])),
                "f1_macro_mean":float(np.mean([2*h["tp"]/max(1,2*h["tp"]+h["fp"]+h["fn"]) for h in vals])),
                "min_event_recall":min(h["recall"] for h in vals),"max_event_fpr":max(h["fpr"] for h in vals),
                "min_strict_recall":min(h["strict_run_recall"] for h in vals),"max_negative_run_fpr":max(h["negative_run_fpr"] for h in vals)}),flush=True)
    decision["heldout"]=tests
    decision["selection_only"]=False
    decision["rule_test"]=metrics(proxy_oracle(xt),yt,[1]*4)
    decision["rule_long_test"]=metrics(proxy_oracle(xl),yl,[1]*4)
    dump(out/"architecture-report.json",decision)
    print(json.dumps({"selected":selected,"promotion":False,"eligible":{k:v["pareto"] for k,v in report.items()}},indent=2))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase",choices=("search","finalize"))
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--count",type=int,default=400)
    p.add_argument("--epochs",type=int,default=20)
    p.add_argument("--profiles",type=Path,nargs="*")
    a=p.parse_args()
    if not 32<=a.count<=2000 or not 1<=a.epochs<=100:p.error("invalid experiment budget")
    if a.phase=="search":search(a.output,a.count,a.epochs)
    else:
        if not a.profiles:p.error("profile files required")
        finalize(a.output,a.profiles)

if __name__=="__main__":main()
