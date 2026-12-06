import json, os, tempfile
from pathlib import Path
from datetime import datetime, timezone
from filelock import FileLock
ROOT=Path(__file__).resolve().parents[1]
ALERTS=ROOT/'data/processed/analyzed_alerts.json'; DECISIONS=ROOT/'data/state/analyst_decisions.json'
def load(path,default=None):
    p=Path(path)
    return json.loads(p.read_text(encoding='utf-8')) if p.exists() else ([] if default is None else default)
def save(path,data):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump(data,f,indent=2,allow_nan=False); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def merge(alerts):
    with FileLock(str(ALERTS)+'.lock'):
        old={a['alert_id']:a for a in load(ALERTS)}
        old.update({a['alert_id']:a for a in alerts}); save(ALERTS,list(old.values()))
def review(alert_id,status,notes,analyst):
    with FileLock(str(DECISIONS)+'.lock'):
        d=load(DECISIONS); d.append(dict(alert_id=alert_id,decision=status,notes=notes,analyst=analyst,reviewed_at=datetime.now(timezone.utc).isoformat())); save(DECISIONS,d)
def queue():
    d={x['alert_id']:x for x in load(DECISIONS)}; a=load(ALERTS)
    for x in a:
        if x['alert_id'] in d:
            x['case_status']=d[x['alert_id']]['decision']; x['analyst_notes']=d[x['alert_id']]['notes']
    return a
