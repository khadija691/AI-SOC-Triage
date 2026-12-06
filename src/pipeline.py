import json, hashlib, time, statistics, os, platform
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import pandas as pd
import joblib
from .storage import merge
from .model import MODEL

def read(file,limit=2000):
    name=str(getattr(file,'name',file))
    if name.lower().endswith('.csv'):
        d=pd.read_csv(file,nrows=limit); return json.loads(d.to_json(orient='records'))
    if name.lower().endswith('.json'):
        d=json.load(file) if hasattr(file,'read') else json.loads(Path(file).read_text()); d=d.get('alerts',[]) if isinstance(d,dict) else d
        if not isinstance(d,list): raise ValueError('Expected a list of alerts')
        return d[:limit]
    raise ValueError('Use CSV or JSON')
def prepare(records,use_ml=True):
    valid=[]; errors=[]
    for i,r in enumerate(records):
        if not isinstance(r,dict) or not any(r.get(k) is not None for k in ('proto','event_type','event','description','message')):
            errors.append({'row':i+1,'reason':'Missing flow or event fields'}); continue
        valid.append(r)
    probs=[None]*len(valid)
    if use_ml and MODEL.exists() and valid:
        m=joblib.load(MODEL); ix=[i for i,r in enumerate(valid) if all(c in r for c in m['features'])]
        if ix:
            p=m['pipeline'].predict_proba(pd.DataFrame([valid[i] for i in ix])[m['features']])[:,1]
            for i,z in zip(ix,p): probs[i]=float(z)
    return list(zip(valid,probs)),errors

def score(severity,confidence,asset,context):
    s=round(.35*severity+.30*confidence+.20*asset+.15*context,2)
    return s, 'Critical' if s>=80 else 'High' if s>=60 else 'Medium' if s>=35 else 'Low'
def analyze(item):
    r,p=item; flow='proto' in r; event=str(r.get('event_type') or r.get('event') or ('network_flow' if flow else 'unknown')).lower(); desc=str(r.get('description') or r.get('message') or ('Network flow: '+str(r.get('proto'))+' / '+str(r.get('service')) if flow else ''))
    hits=[]; maps=[]
    def hit(id,reason,evidence,confidence): hits.append(dict(rule_id=id,reason=reason,evidence=evidence,confidence=confidence))
    def num(k):
        try: return float(r.get(k) or 0)
        except (ValueError,TypeError): return 0
    if event=='failed_login':
        hit('AUTH-001','Failed authentication observed',[event],40)
        if num('failed_attempts')>=5:
            hit('AUTH-002','Repeated failed authentication',[r['failed_attempts']],85); maps.append(dict(id='T1110',name='Brute Force',rationale='Repeated authentication failures',evidence=[r['failed_attempts']],confidence='medium'))
    if 'powershell' in desc.lower() and 'encodedcommand' in desc.lower():
        hit('EXEC-002','Encoded PowerShell observed',['powershell','encodedcommand'],80); maps.append(dict(id='T1059.001',name='PowerShell',rationale='Explicit PowerShell command evidence',evidence=['powershell','encodedcommand'],confidence='medium'))
    if flow and num('ct_dst_src_ltm')>=30: hit('NET-001','High recent connection count for endpoint pair',[r['ct_dst_src_ltm']],55)
    if flow and num('rate')>=10000 and num('spkts')>=10: hit('NET-002','High packet rate',[r['rate'],r['spkts']],60)
    conf=max([h['confidence'] for h in hits]+[100*p if p is not None else 0]); raw=str(r.get('severity') or 'unknown').lower(); severity={'critical':100,'high':80,'medium':50,'low':20}.get(raw,80 if conf>=80 else 50 if conf>=50 else 10)
    context=70 if len(hits)>=2 else 40 if hits else 0; asset=0; s,t=score(severity,conf,asset,context)
    key=json.dumps({k:v for k,v in r.items() if k not in ('label','attack_cat')},sort_keys=True); aid='AL-'+hashlib.sha256(key.encode()).hexdigest()[:20]
    return dict(alert_id=aid,timestamp=r.get('timestamp') or r.get('@timestamp'),source=r.get('source') or ('UNSW-NB15' if flow else 'unknown'),event_type=event,description=desc,src_ip=r.get('src_ip') or r.get('source_ip'),dest_ip=r.get('dest_ip') or r.get('destination_ip'),user=r.get('user'),host=r.get('host'),raw_severity=raw,label=r.get('label'),raw_record=r,enrichment={'protocol':r.get('proto'),'service':r.get('service'),'asset_importance':None,'source':'input record; no external lookup'},analysis=dict(rules=hits,mitre=maps,ml_probability=p,prediction=int(p>=.5) if p is not None else None,score=s,priority=t,components=dict(severity=severity,confidence=conf,asset=asset,context=context)),case_status='New',analyst_notes='')
def process(items,workers=1):
    if workers==1: return list(map(analyze,items))
    with ProcessPoolExecutor(max_workers=workers) as pool: return list(pool.map(analyze,items,chunksize=64))
def benchmark(items,workers=2,repeats=3):
    times={1:[],workers:[]}; equal=True
    for _ in range(repeats):
        start=time.perf_counter(); a=process(items); times[1].append(time.perf_counter()-start)
        start=time.perf_counter(); b=process(items,workers); times[workers].append(time.perf_counter()-start); equal &= a==b
    s,p=map(statistics.median,[times[1],times[workers]])
    return dict(records=len(items),workers=workers,sequential_seconds=s,parallel_seconds=p,speedup=s/p,efficiency=s/p/workers,equivalent=equal,cpu=platform.processor() or platform.machine(),logical_cpus=os.cpu_count(),sequential_alerts_per_second=len(items)/s,parallel_alerts_per_second=len(items)/p)
