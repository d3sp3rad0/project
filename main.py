import random,csv,json,sys,statistics as st
from itertools import combinations
from collections import Counter,defaultdict
from pathlib import Path
import os
os.chdir(Path(__file__).resolve().parent)
def save(file,head,rows):
    with open(file+'.csv','w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f)
        w.writerow(head.split())
        w.writerows(rows)
def generate(seed=2312):
    r=random.Random(seed)
    logs=[]; labels=[]
    for part,size in [('train',120),('val',40),('test',40)]:
        for i,seq in enumerate(['FAIL LOGIN SHELL','DOC SHELL NET','WRITE TASK RUN','LOGIN GROUP ADMIN']):
            for j in range(size*3):
                eid=len(labels)+1
                y=int(j<size)
                labels.append((eid,part,i+1,y))
                a,b,c=seq.split()
                n=r.randint(4,8) if not i and y else r.randint(1,3) if not i else 1
                chain=[a]*n+[b,c]
                mode=r.randrange(100)
                if y:
                    if mode<6: chain.pop(r.randrange(len(chain)))
                elif mode<35: chain.pop(r.randrange(len(chain)))
                elif mode<55: chain.reverse()
                elif mode<75: pass
                elif mode<97: pass
                elif not i: chain=[a]*5+[b,c]
                t=0
                for k,s in enumerate(chain):
                    t+=r.randint(2,8+i*4)
                    if k==1 and ((not y and 75<=mode<97) or (y and 6<=mode<8)): t+=90
                    user='u'+str(eid%13)
                    if not y and 55<=mode<75 and k==len(chain)-1: user='guest'
                    logs.append((eid,t,'pc'+str(eid%31),user,s))
                    if r.random()<.35: logs.append((eid,t+1,logs[-1][2],user,r.choice(['READ','PING','SYNC'])))
    save('events','id sec host user event',logs)
    save('labels','id split family attack',labels)
def read(name):
    with open(name+'.csv',encoding='utf-8-sig') as f:return list(csv.reader(f))[1:]
def span(rows,p,key):
    best=10**9
    for i,(t,h,u,c) in enumerate(rows):
        if c!=p[0]:continue
        k=1
        for z,g,v,d in rows[i+1:]:
            if h==g and (not key or u==v) and d==p[k]:
                k+=1
                if k==len(p):
                    best=min(best,z-t)
                    break
    return best
def score(data,fn):
    tp,fp,fnn,tn=[0]*4
    for e,y in data:
        hit=fn(e)
        tp+=hit*y;fp+=hit*(1-y);fnn+=(1-hit)*y;tn+=(1-hit)*(1-y)
    return [tp,fp,fnn,tn]+[round(100*x,2) for x in (tp/max(tp+fp,1),tp/(tp+fnn),2*tp/(2*tp+fp+fnn),fp/(fp+tn))]
def learn(train,val,fam):
    freq=Counter()
    for e,y in train:
        if y:
            a=[x[-1] for x in log[e]]
            freq.update(set(p for l in range(2,5) for p in combinations(a,l) if len(set(p))>1))
    options=[]
    for p,s in sorted(freq.items()):
        if s<.8*sum(y for e,y in train):continue
        for key in [0,1]:
            ds=sorted(span(log[e],p,key) for e,y in train if y)
            ds=[d for d in ds if d<10**9]
            if len(ds)<.8*sum(y for e,y in train):continue
            q=lambda a:sorted(a)[(9*len(a)-1)//10]
            rng=random.Random(7)
            qs=[q(rng.choices(ds,k=len(ds))) for _ in range(100)]
            cv=round(100*st.pstdev(qs)/st.mean(qs),2)
            for w in sorted(set(ds+[q(ds)+5,q(ds)+10])):
                m=score(val,lambda e:span(log[e],p,key)<=w)
                ok=m[4]>=70 and m[5]>=80 and m[7]<=10 and cv<=25
                audit.append([fam,' '.join(p),key,s,q(ds),cv,w,*m,ok])
                if ok:options.append((m[6]-.25*(len(p)+key),-w,p,key,s,q(ds),cv,m))
    if not options:return None
    _,w,p,k,s,q90,cv,m=max(options)
    return dict(pattern=p,user=k,seconds=-w,support=s,q90=q90,cv=cv,validation=m)
if __name__=='__main__':
    if '--generate' in sys.argv:generate()
    log=defaultdict(list)
    for e,t,h,u,c in read('events'):log[e].append((int(t),h,u,c))
    for rows in log.values():rows.sort()
    labels=read('labels')
    def data(part,i=None):return [(e,int(y)) for e,b,f,y in labels if b==part and (i==None or int(f)==i)]
    audit=[];rules=[]
    print('Эпизодов:',len(log),'  Записей:',sum(map(len,log.values())))
    for i in range(1,5):
        rule=learn(data('train',i),data('val',i),i)
        if not rule: print("Отказ",i); continue
        rules.append(rule)
        print('R'+str(i),' → '.join(rule['pattern']),rule['seconds'],'с')
        print('  Поддержка:',rule['support'],'  CV:',rule['cv'],'%')
    Path('rules.json').write_text(json.dumps(rules,indent=2))
    head='TP FP FN TN Precision Recall F1 FPR'
    save('audit','family pattern user support q90 cv seconds '+head+' ok',audit)
    def hits(e,mode):
        for i,r in enumerate(rules,1):
            p=r['pattern']
            if mode=='single':
                if any(x[-1]==p[-1] for x in log[e]):yield i
            elif span(log[e],p,r['user'] and mode!='host')<=r['seconds']*mode_scale.get(mode,1):yield i
    mode_scale={'half':.5,'double':2,'wide':100}
    results=[]
    for mode in ['single','host','half','double','wide','full']:
        for i in [None,1,2,3,4]:
            m=score(data('test',i),lambda e:bool(list(hits(e,mode))))
            results.append([mode,i or 0,*m])
            if not i:print(mode,*m[:4],'F1',m[6])
    save('metrics','mode family '+head,results)
    save('decisions','id attack rules',[(e,y,' '.join(map(str,hits(e,'full')))) for e,y in data('test')])
    # Diagnostic only. Restore the best rejected pattern for family 4.
    pool=[a for a in audit if a[0]==4 and not a[-1]]
    if pool and len(rules)==3:
        best=max(pool,key=lambda a:a[13])
        rules.append(dict(pattern=best[1].split(),user=best[2],seconds=best[6]))
        print('Диагностика R4:',best[1],best[6],'с')
        for i in [4,None]:
            print('Группа',i or 'все',*score(data('test',i),lambda e:bool(list(hits(e,'full')))))
