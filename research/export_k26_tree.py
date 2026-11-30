"""Export a bounded experimental K26 tree; only synthetic data, never deploy."""
import argparse
import json
from pathlib import Path
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from train_k24_v2 import dataset, history_features, calibrate, metrics


def predict(nodes, x):
    scores = np.empty(len(x), np.int8)
    for i, row in enumerate(x):
        n = 0
        for _ in range(5):
            node = nodes[n]
            if node['feature'] == -1:
                scores[i] = node['score']
                break
            n = node['left'] if row[node['feature']] <= node['threshold'] else node['right']
        else:
            raise ValueError('tree depth exceeds 4')
    return scores


def export(tree):
    t = tree.tree_; nodes = []
    for i in range(t.node_count):
        if t.children_left[i] < 0:
            value = t.value[i,0]; score = int(np.rint(value[1]/value.sum()*255-128))
            nodes.append(dict(feature=-1,threshold=0,left=0,right=0,score=score))
        else:
            nodes.append(dict(feature=int(t.feature[i]),threshold=int(np.floor(t.threshold[i])),left=int(t.children_left[i]),right=int(t.children_right[i]),score=0))
    assert len(nodes) <= 31 and tree.get_depth() <= 4
    return nodes


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--output',type=Path,required=True); p.add_argument('--count',type=int,default=400); args=p.parse_args()
    if not 32<=args.count<=2000: p.error('invalid count')
    x,y=dataset('train',args.count,24,1101); xv,yv=dataset('validation',args.count,24,2202); xt,yt=dataset('test',args.count,32,3303); xl,yl=dataset('test',args.count,128,4404)
    hx,hv,ht,hl=map(history_features,(x,xv,xt,xl)); heads=[]; qv=[]; qt=[]; ql=[]
    for j in range(4):
        tree=DecisionTreeClassifier(max_depth=4,min_samples_leaf=4,random_state=42)
        tree.fit(hx.reshape(-1,26),y[:,:,j].ravel()); nodes=export(tree); heads.append(nodes)
        for a,dest in [(hv,qv),(ht,qt),(hl,ql)]:
            flat=a.reshape(-1,26); score=predict(nodes,flat)
            expected=np.rint(tree.predict_proba(flat)[:,list(tree.classes_).index(1)]*255-128).astype(np.int8)
            np.testing.assert_array_equal(score,expected); dest.append(score.reshape(a.shape[:2]))
    qv=np.stack(qv,2); qt=np.stack(qt,2); ql=np.stack(ql,2); ts=calibrate(qv,yv,True)
    args.output.mkdir(parents=True,exist_ok=True)
    model={'heads':heads}; candidate={'experimental_only':True,'model':model,'thresholds':ts}
    (args.output/'tree_candidate.json').write_text(json.dumps(candidate,indent=2)+'\n')
    (args.output/'tree_parity.json').write_text(json.dumps({'model':model,'cases':[{'x':a.tolist(),'y':b.tolist()} for a,b in zip(xt[:64],qt[:64])]+[{'x':a.tolist(),'y':b.tolist()} for a,b in zip(xl[:16],ql[:16])]},separators=(',',':'))+'\n')
    report={'synthetic_only':True,'nodes':[len(h) for h in heads],'node_payload_bytes':5*sum(map(len,heads)),'thresholds':ts,'test':metrics(qt,yt,ts),'long_test':metrics(ql,yl,ts)}
    (args.output/'tree_report.json').write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report,indent=2))

if __name__=='__main__': main()
