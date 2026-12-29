import main as m
import json, random, tempfile, os, statistics as st
from pathlib import Path
from collections import defaultdict
base=Path.cwd()
fixed=json.loads(Path('rules.json').read_text())
out=[]
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for seed in range(3101,3131):
        m.generate(seed)
        m.log=defaultdict(list)
        for e,t,h,u,c in m.read('events'):
            m.log[e].append((int(t),h,u,c))
        for rows in m.log.values(): rows.sort()
        labels=m.read('labels')
        def data(part,i=None):
            return [(e,int(y)) for e,b,f,y in labels
                    if b==part and (i is None or int(f)==i)]
        m.audit=[]
        learned=[m.learn(data('train',i),data('val',i),i)
                 for i in range(1,5)]
        for mode,rs in [('single',fixed),('fixed',fixed),
                        ('extra',fixed+[dict(pattern=['LOGIN','GROUP','ADMIN'],user=1,seconds=43)]),
                        ('new',learned)]:
            def alarm(e):
                for r in rs:
                    if not r: continue
                    p=r['pattern']
                    if mode=='single':
                        if any(row[-1]==p[-1] for row in m.log[e]):return True
                    elif m.span(m.log[e],p,r['user'])<=r['seconds']:return True
                return False
            out.append([seed,mode,*m.score(data('test'),alarm),
                        *[r['seconds'] if r else 0 for r in rs+[None]*(4-len(rs))]])
    os.chdir(base)
m.save('series','seed mode TP FP FN TN Precision Recall F1 FPR R1 R2 R3 R4',out)
for mode in ['single','fixed','extra','new']:
    a=[x for x in out if x[1]==mode]
    print(mode,'TP FP FN TN P R F1 FPR')
    print(*[round(st.mean(x[j] for x in a),2) for j in range(2,10)])
    print('F1 min/max',min(x[8] for x in a),max(x[8] for x in a))
    if mode=='new':
        for j in range(10,14):
            z=[x[j] for x in a if x[j]]
            print('R',j-9,len(z),min(z),max(z))
