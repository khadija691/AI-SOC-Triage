import json
from pdf_export import build_pdf
import pandas as pd
import streamlit as st
from src.storage import ROOT, queue, merge, review, load
from src.model import TRAIN, TEST, MODEL, train
from src.pipeline import read, prepare, process, benchmark

st.set_page_config(page_title='SOC Sentinel | AI Triage', page_icon='🛡️', layout='wide', initial_sidebar_state='collapsed')
st.markdown('''<style>
.stApp {background:#0b1220;color:#e2e8f0;}
[data-testid="stHeader"] {background:#0b1220;}
.block-container {max-width:1500px;padding-top:2.8rem;padding-bottom:3rem;}
[data-testid="stMetric"] {background:#142135;border:1px solid #293b53;border-radius:12px;padding:18px;}
[data-testid="stMetricValue"] {color:#e2e8f0;}
[data-testid="stMetricLabel"] {color:#a5b8d0;}
.stButton button {border-radius:8px;}
.hero {background:linear-gradient(110deg,#142b45,#102033);border:1px solid #29445f;border-radius:14px;padding:22px 26px;margin-bottom:18px;}
.hero h1 {font-size:32px;margin:0;color:#f1f5f9;}
.hero p {color:#a9c2da;margin:8px 0 0;}
.eyebrow {color:#67e8f9;font-size:12px;letter-spacing:2px;font-weight:700;}
</style>''', unsafe_allow_html=True)
st.markdown('<div class="hero"><div class="eyebrow">SECURITY OPERATIONS / AI DECISION SUPPORT</div><h1> SOC Sentinel</h1><p>Network threat detection · Risk prioritization · Analyst investigation</p></div>', unsafe_allow_html=True)
PAGES=['Overview','Detection','Investigation','MITRE ATT&CK','Datasets','Model performance','Benchmark']
page=st.radio('Workspace',PAGES,horizontal=True,label_visibility='collapsed',key='workspace')
TIERS=['Critical','High','Medium','Low']
COLORS={'Critical':'#f87171','High':'#fb923c','Medium':'#facc15','Low':'#4ade80'}

def frame(alerts):
    return pd.DataFrame([{'Alert ID':a['alert_id'],'Description':a['description'],'Priority':a['analysis']['priority'],'Risk':a['analysis']['score'],'AI prediction':{0:'Normal',1:'Malicious',None:'Not evaluated'}[a['analysis']['prediction']],'Status':a['case_status']} for a in sorted(alerts,key=lambda a:-a['analysis']['score'])])

def summary(alerts):
    cols=st.columns(5)
    vals=[('Records',len(alerts)),('AI malicious',sum(a['analysis']['prediction']==1 for a in alerts)),('High',sum(a['analysis']['priority']=='High' for a in alerts)),('Critical',sum(a['analysis']['priority']=='Critical' for a in alerts)),('Under review',sum(a['case_status']=='In Review' for a in alerts))]
    for c,(k,v) in zip(cols,vals): c.metric(k,f'{v:,}')
    if not alerts: st.info('No records yet. Run an analysis in Detection.'); return
    left,right=st.columns(2)
    with left:
        st.subheader('Risk distribution')
        counts=pd.Series([a['analysis']['priority'] for a in alerts]).value_counts().reindex(TIERS,fill_value=0)
        st.bar_chart(counts.rename('Records'),color='#38bdf8')
    with right:
        st.subheader('AI classification')
        counts=pd.Series([{0:'Normal',1:'Malicious',None:'Not evaluated'}[a['analysis']['prediction']] for a in alerts]).value_counts()
        st.bar_chart(counts.rename('Records'),color='#2dd4bf')

def table(alerts):
    if not alerts: st.info('No matching records.'); return
    df=frame(alerts)
    def tint(v): return 'color: '+COLORS.get(v,'#e2e8f0')+'; font-weight:bold'
    st.dataframe(df.style.map(tint,subset=['Priority']),hide_index=True,use_container_width=True,column_config={'Risk':st.column_config.ProgressColumn('Risk / 100',min_value=0,max_value=100,format='%.2f')})

def details(a):
    z=a['analysis']; p=z['ml_probability']; c=z['components']
    st.subheader(a['description']); cols=st.columns(3)
    cols[0].metric('Risk score',f"{z['score']:.2f}/100"); cols[1].metric('Priority',z['priority']); cols[2].metric('AI malicious probability','Not evaluated' if p is None else f'{p:.1%}')
    st.caption('Risk contributions (weighted points)')
    st.dataframe(pd.DataFrame([{'Factor':k.title(),'Input':c[k],'Weight':w,'Points':round(c[k]*w,2)} for k,w in [('severity',.35),('confidence',.30),('asset',.20),('context',.15)]]),hide_index=True)
    st.write('**Rule evidence**')
    if z['rules']:
        st.dataframe(pd.DataFrame(z['rules']),hide_index=True)
    else:
        st.caption('No rule matched.')
    st.write('**MITRE candidates**')
    if z['mitre']:
        st.dataframe(pd.DataFrame(z['mitre']),hide_index=True)
    else:
        st.caption('No supported mapping.')
    st.subheader('Network and event details')
    raw = a.get('raw_record', {})
    def display(value):
        return 'Not available' if value is None or value == '' or value == '-' else str(value)
    cols = st.columns(3)
    for i, (label, value) in enumerate([('Protocol', raw.get('proto')), ('Source packets', raw.get('spkts')), ('Destination packets', raw.get('dpkts')), ('Source bytes', raw.get('sbytes')), ('Destination bytes', raw.get('dbytes')), ('Dataset label', {0:'Normal',1:'Malicious'}.get(a.get('label'), 'Not available'))]):
        cols[i % 3].metric(label, display(value))
    st.caption('Dataset label is ground truth, not the AI prediction. Missing values are not inferred.')
    fields = [('Alert ID',a.get('alert_id')),('Source',a.get('source')),('Event type',a.get('event_type')),('Service',raw.get('service')),('Duration (seconds)',raw.get('dur')),('Packet rate',raw.get('rate')),('Source IP',a.get('src_ip')),('Destination IP',a.get('dest_ip')),('Timestamp',a.get('timestamp')),('User',a.get('user')),('Host',a.get('host')),('Status',a.get('case_status'))]
    st.dataframe(pd.DataFrame([(k,display(v)) for k,v in fields],columns=['Field','Value']),hide_index=True,use_container_width=True)
    with st.expander('Advanced technical details (JSON)', expanded=False):
        st.json(a, expanded=False)

def criteria():
    with st.expander('How risk scoring works'):
        st.write('Risk = 0.35 × severity + 0.30 × confidence + 0.20 × asset + 0.15 × context.')
        st.write('Critical ≥ 80; High ≥ 60; Medium ≥ 35; otherwise Low. Confidence is the maximum of matched rule confidence and AI malicious probability × 100. Context is 70 for two or more rule hits, 40 for one, and 0 otherwise.')
        st.info('Asset importance is fixed at zero. Current maximum score is 75.5. Critical is unreachable with the existing rules. Risk is not the same as AI probability.')

def inputs(prefix, bench=False):
    source=st.radio('Data source',['UNSW-NB15 test dataset','Synthetic demo','Upload CSV/JSON'],horizontal=True,key=prefix+'source')
    upload=st.file_uploader('Choose input',type=['csv','json'],key=prefix+'upload') if source=='Upload CSV/JSON' else None
    file=TEST if source.startswith('UNSW') else ROOT/'data/sample/demo_alerts.json' if source=='Synthetic demo' else upload
    missing=file is not None and not hasattr(file,'read') and not file.exists()
    if missing: st.warning('Dataset is missing on this server. Select Upload CSV/JSON or Synthetic demo.')
    a,b=st.columns(2); limit=a.number_input('Maximum records',1,20000,2000,key=prefix+'limit'); workers=b.slider('Workers',2 if bench else 1,4,2 if bench else 1,key=prefix+'workers')
    return file,int(limit),workers,missing
