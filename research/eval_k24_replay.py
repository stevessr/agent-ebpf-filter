"""Evaluate one experimental model across independently annotated replay files.

Manifest is a JSON array of {run, family, scores, labels}. Paths are relative
to the manifest. Each scores file is output from k24-replay, each label file
is JSONL {epoch, sequence, labels:[0|1,0|1,0|1,0|1]}. No implicit alignment,
no missing labels, no skipped abstentions. Labels must originate independently
of the model/IFC; the evaluator cannot authenticate annotation provenance.
"""
import argparse
import json
from pathlib import Path
from collections import defaultdict
from math import sqrt

HEADS=("disclosure_proxy","unsafe_action_proxy","burst_proxy","recipient_unknown")


def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError("duplicate JSON field")
        out[k]=v
    return out


def load_json(path):
    return json.loads(path.read_text(),object_pairs_hook=unique_pairs)


def indexed(path, is_label, kind):
    result={}
    with path.open() as f:
        for line in f:
            obj=json.loads(line,object_pairs_hook=unique_pairs)
            key=(obj["epoch"],obj["sequence"])
            if any(type(v) is not int or not 0<v<2**64 for v in key) or key in result:
                raise ValueError("invalid/duplicate event key")
            if is_label:
                if set(obj)!={"epoch","sequence","labels"}: raise ValueError("unexpected label field")
                value=obj["labels"]
                if not isinstance(value,list) or len(value)!=4 or any(type(v) is not int or v not in (0,1) for v in value): raise ValueError("invalid labels")
            else:
                if not set(obj)<={"epoch","sequence","status","tree","recurrent","compact"}: raise ValueError("unexpected score field")
                status=obj["status"]
                if status=="scored":
                    value=obj[kind]
                    if not isinstance(value,list) or len(value)!=4 or any(type(v) is not int or not -128<=v<=127 for v in value): raise ValueError("invalid scores")
                elif status in {"invalid_snapshot","missing_start","sequence_discontinuity","stale_epoch","incomplete_history","model_unavailable"}:
                    if "tree" in obj or "recurrent" in obj or "compact" in obj: raise ValueError("abstention with logits")
                    value=None
                else: raise ValueError("unknown status")
            result[key]=value
    if not result: raise ValueError("empty stream")
    return result


def wilson(k,n):
    if not n: return None
    z=1.959963984540054; p=k/n; den=1+z*z/n
    mid=(p+z*z/(2*n))/den; half=z*sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return [max(0,mid-half),min(1,mid+half)]


def ratio(k,n): return k/n if n else None


def evaluate(runs, thresholds):
    out={}
    for j,head in enumerate(HEADS):
        tp=fp=fn=tn=ap=an=pos=neg=hit=fail=complete_neg=0
        for pairs in runs:
            positive=any(y[j] for _,y in pairs)
            strict=True; alert=False; covered=True
            for score,label in pairs:
                y=label[j]
                if score is None:
                    covered=False
                    if y: ap+=1; strict=False
                    else: an+=1
                    continue
                p=score[j]>=thresholds[j]
                alert|=p
                if y and p: tp+=1
                elif y: fn+=1; strict=False
                elif p: fp+=1
                else: tn+=1
            if positive: pos+=1; hit+=int(strict)
            else: neg+=1; fail+=int(alert); complete_neg+=int(covered)
        out[head]={"tp":tp,"fp":fp,"fn":fn,"tn":tn,"abstain_positive":ap,"abstain_negative":an,
                   "coverage":ratio(tp+fp+fn+tn,tp+fp+fn+tn+ap+an),
                   "recall_including_abstentions":ratio(tp,tp+fn+ap),
                   "scored_event_fpr":ratio(fp,fp+tn),
                   "positive_runs":pos,"strict_run_recall":ratio(hit,pos),"strict_run_recall_ci":wilson(hit,pos),
                   "negative_runs":neg,"observed_negative_run_alert_rate":ratio(fail,neg),
                   "observed_negative_run_alert_ci":wilson(fail,neg),
                   "fully_scored_negative_runs":complete_neg}
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest",type=Path,required=True);p.add_argument("--candidate",type=Path,required=True)
    p.add_argument("--kind",choices=["tree","recurrent","compact"],required=True)
    a=p.parse_args()
    candidate=load_json(a.candidate); thresholds=candidate["thresholds"]
    if candidate.get("experimental_only") is not True or not isinstance(thresholds,list) or len(thresholds)!=4 or any(type(t) is not int or not -128<=t<=128 for t in thresholds): p.error("invalid candidate thresholds")
    manifest=load_json(a.manifest); families=defaultdict(list); runs=[]; ids=set(); seen_files=set()
    if not isinstance(manifest,list) or not manifest: p.error("empty manifest")
    for row in manifest:
        if set(row)!={"run","family","scores","labels"} or any(not isinstance(v,str) or not v for v in row.values()) or row["run"] in ids: raise ValueError("invalid/duplicate manifest run")
        ids.add(row["run"])
        score_path=(a.manifest.parent/row["scores"]).resolve()
        label_path=(a.manifest.parent/row["labels"]).resolve()
        if score_path==label_path or score_path in seen_files or label_path in seen_files: raise ValueError("reused score/label file")
        seen_files.update((score_path,label_path))
        scores=indexed(score_path,False,a.kind)
        labels=indexed(label_path,True,a.kind)
        if scores.keys()!=labels.keys(): raise ValueError("score/label key mismatch; cannot evaluate partial stream")
        pairs=[(scores[k],labels[k]) for k in labels]
        runs.append(pairs);families[row["family"]].append(pairs)
    print(json.dumps({"experimental_only":True,"annotation_provenance":"caller-supplied, unverified","thresholds":thresholds,"overall":evaluate(runs,thresholds),"families":{k:evaluate(v,thresholds) for k,v in families.items()}},indent=2))

if __name__=="__main__":main()
