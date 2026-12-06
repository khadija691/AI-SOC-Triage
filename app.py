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

alerts=queue()
if page=='Overview':
    st.header('Operations overview'); summary(alerts); criteria(); st.subheader('Highest priority records'); table(sorted(alerts,key=lambda a:-a['analysis']['score'])[:30])
elif page=='Detection':
    st.header('Threat detection'); st.caption('Analyze network flows or event records and inspect the results here.')
    file,limit,workers,missing=inputs('detect')
    if st.button('Analyze alerts',type='primary',disabled=file is None or missing):
        try:
            with st.spinner('Preparing and analyzing records...'):
                items,errors=prepare(read(file,limit))
                if not items: raise ValueError('No valid records')
                result=process(items,workers); merge(result)
                st.session_state['last_ids']=list(dict.fromkeys(a['alert_id'] for a in result)); st.session_state['last_count']=len(result); st.session_state['last_errors']=errors
            st.success('Analysis completed and saved.')
        except Exception as e: st.error(str(e))
    if 'last_ids' in st.session_state:
        ids=set(st.session_state['last_ids']); batch=[a for a in queue() if a['alert_id'] in ids]
        st.subheader('Latest analysis'); st.caption(f"{st.session_state['last_count']} processed rows · {len(batch)} unique stored records")
        summary(batch); criteria(); table(batch)
        if batch:
            selected=st.selectbox('Inspect a record',[a['alert_id'] for a in sorted(batch,key=lambda a:-a['analysis']['score'])]); details(next(a for a in batch if a['alert_id']==selected))
            if st.button('Prepare PDF report', key='analysis_prepare'):
                st.session_state['analysis_pdf'] = (json.dumps(batch,sort_keys=True), build_pdf(batch, 'Latest analysis'))
            saved = st.session_state.get('analysis_pdf')
            if saved and saved[0] == json.dumps(batch,sort_keys=True):
                st.download_button('Download PDF Report',saved[1],'SOC_Sentinel_analysis.pdf','application/pdf',key='analysis_download')
        if st.session_state['last_errors']: st.dataframe(st.session_state['last_errors'])
elif page=='Investigation':
    st.header('Analyst investigation'); criteria()
    a,b,c=st.columns(3); tiers=a.multiselect('Priority',TIERS,default=TIERS); status=b.selectbox('Status',['All','New','In Review','Escalated','Closed']); search=c.text_input('Search ID or description').lower()
    filtered=[a for a in alerts if a['analysis']['priority'] in tiers and (status=='All' or a['case_status']==status) and search in (a['alert_id']+' '+a['description']).lower()]; filtered.sort(key=lambda a:-a['analysis']['score']); table(filtered)
    if filtered:
        aid=st.selectbox('Investigate record',[a['alert_id'] for a in filtered]); a=next(a for a in filtered if a['alert_id']==aid); details(a)
        with st.form('review_'+aid):
            analyst=st.text_input('Analyst','Student analyst'); options=['New','In Review','Escalated','Closed']; decision=st.selectbox('Decision',options,index=options.index(a['case_status'])); notes=st.text_area('Notes',a['analyst_notes']); submitted=st.form_submit_button('Save review',type='primary')
        if submitted: review(aid,decision,notes,analyst); st.rerun()
        if st.button('Prepare PDF report', key='investigation_prepare'):
            st.session_state['investigation_pdf'] = (json.dumps(filtered,sort_keys=True), build_pdf(filtered, 'Filtered investigation records'))
        saved = st.session_state.get('investigation_pdf')
        if saved and saved[0] == json.dumps(filtered,sort_keys=True):
            st.download_button('Download PDF Report',saved[1],'SOC_Sentinel_investigation.pdf','application/pdf',key='investigation_download')
elif page=='MITRE ATT&CK':
    st.header('Technique mapping'); rows=[dict(alert=a['alert_id'],**m) for a in alerts for m in a['analysis']['mitre']]; a,b=st.columns(2); a.metric('Candidate mappings',len(rows)); b.metric('Records without mapping',sum(not a['analysis']['mitre'] for a in alerts)); st.info('Mappings require explicit supporting evidence. Flow predictions and attack labels alone do not establish a technique.')
    if rows:
        st.dataframe(pd.DataFrame(rows),hide_index=True)
    else:
        st.caption('No candidate mappings yet.')
elif page=='Datasets':
    st.header('Dataset and training'); st.caption('UNSW-NB15 · supervised binary classification')
    for name,path in [('Training',TRAIN),('Testing',TEST)]:
        st.subheader(name)
        if not path.exists(): st.warning(f'{path.name} is missing on this server.'); continue
        d=pd.read_csv(path); a,b=st.columns(2); a.metric('Rows',f'{len(d):,}'); b.metric('Columns',len(d.columns)); st.bar_chart(d.label.value_counts().rename(index={0:'Normal',1:'Malicious'})); st.dataframe(d.head(10),hide_index=True)
    st.write('Random Forest and Logistic Regression. ID, label and attack_cat excluded. Training split: 80% fit, 20% validation; separate test file.')
    if st.button('Retrain both models',disabled=not (TRAIN.exists() and TEST.exists())):
        try:
            with st.spinner('Training models...'): train()
            st.success('Models saved on this server.')
        except Exception as e: st.error(str(e))
elif page=='Model performance':
    st.header('Model evaluation'); metrics=load(ROOT/'models/metrics.json',{}); split=st.radio('Evaluation split',['test','validation'],horizontal=True); rows=[]
    for name,m in metrics.items():
        r=m[split]; rows.append({'Model':name,'Accuracy':r['report']['accuracy'],'Attack F1':r['report']['1']['f1-score']})
    if rows:
        st.bar_chart(pd.DataFrame(rows).set_index('Model')); cols=st.columns(len(rows))
        for col,(name,m) in zip(cols,metrics.items()):
            with col:
                r=m[split]; st.subheader(name); st.metric('Accuracy',f"{r['report']['accuracy']:.2%}"); st.metric('Attack F1',f"{r['report']['1']['f1-score']:.3f}"); st.write('Confusion matrix'); st.dataframe(pd.DataFrame(r['confusion'],index=['Actual normal','Actual attack'],columns=['Predicted normal','Predicted attack'])); st.caption(f"Average precision: {r['average_precision']:.3f}"); st.dataframe(pd.DataFrame(r['report']).T)
    else: st.info('Train the models first.')
elif page=='Benchmark':
    st.header('Parallel processing benchmark'); file,limit,workers,missing=inputs('bench',True)
    if st.button('Run benchmark',type='primary',disabled=file is None or missing):
        try:
            with st.spinner('Measuring three runs...'):
                items,errors=prepare(read(file,limit))
                if not items: raise ValueError('No valid records')
                st.session_state['benchmark']=benchmark(items,workers)
        except Exception as e: st.error(str(e))
    if 'benchmark' in st.session_state:
        b=st.session_state['benchmark']; cols=st.columns(4); cols[0].metric('Sequential',f"{b['sequential_seconds']:.3f} s"); cols[1].metric('Parallel',f"{b['parallel_seconds']:.3f} s"); cols[2].metric('Speedup',f"{b['speedup']:.2f}×"); cols[3].metric('Efficiency',f"{b['efficiency']:.1%}"); st.bar_chart(pd.Series({'Sequential':b['sequential_seconds'],'Parallel':b['parallel_seconds']}).rename('Seconds')); st.caption('Median of three runs. Includes worker startup; excludes shared model inference and file writes.')
        st.subheader('Benchmark interpretation')
        if b['speedup'] > 1:
            st.success(f"Parallel processing was {b['speedup']:.2f} times faster in this run.")
        elif b['speedup'] < 1:
            st.info(f"Sequential processing was {1/b['speedup']:.2f} times faster in this run. Worker startup and data transfer overhead may outweigh the benefit for lightweight workloads.")
        else:
            st.info('Both methods took the same time.')
        if b['equivalent']:
            st.success('Both methods produced equivalent results.')
        else:
            st.error('The outputs differ. Investigate before relying on the comparison.')
        st.subheader('Processing throughput')
        left,right=st.columns(2)
        left.metric('Sequential records / second',f"{b['sequential_alerts_per_second']:,.1f}")
        right.metric('Parallel records / second',f"{b['parallel_alerts_per_second']:,.1f}")
        st.bar_chart(pd.Series({'Sequential':b['sequential_alerts_per_second'],'Parallel':b['parallel_alerts_per_second']}).rename('Records per second'))
        st.subheader('Experiment configuration')
        st.dataframe(pd.DataFrame([('Records processed',str(b['records'])),('Parallel workers',str(b['workers'])),('Logical CPUs',str(b['logical_cpus'])),('Processor',str(b['cpu'])),('Speedup (sequential / parallel)',f"{b['speedup']:.4f}x"),('Efficiency (speedup / workers)',f"{b['efficiency']:.2%}")],columns=['Parameter','Value']),hide_index=True,use_container_width=True)
        with st.expander('Advanced benchmark data (JSON)',expanded=False):
            st.json(b,expanded=False)
st.divider(); st.caption('SOC Sentinel | Academic prototype · Local JSON storage · Cloud storage is not durable · No external AI API')
