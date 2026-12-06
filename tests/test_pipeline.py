from src.pipeline import analyze,score,process,prepare,read
from src.storage import save,load

def test_scores():
    assert score(0,0,0,0)==(0,'Low'); assert score(100,100,100,100)==(100,'Critical')
def test_mapping():
    a=analyze(({'event_type':'failed_login'},None)); assert not a['analysis']['mitre']; assert a['src_ip'] is None
    assert analyze(({'event_type':'failed_login','failed_attempts':8},None))['analysis']['mitre'][0]['id']=='T1110'
def test_parallel():
    items,_=prepare(read('data/sample/demo_alerts.json'),False); assert process(items)==process(items,2)
def test_storage(tmp_path):
    p=tmp_path/'x.json'; save(p,[{'x':1}]); assert load(p)==[{'x':1}]
def test_validation():
    items,errors=prepare([{},'bad'],False); assert not items and len(errors)==2
