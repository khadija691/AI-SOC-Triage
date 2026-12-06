import json
import pandas as pd
import streamlit as st
from src.storage import ROOT,queue,merge,review,load,DECISIONS
from src.model import TRAIN,TEST,MODEL,train
from src.pipeline import read,prepare,process,benchmark
st.set_page_config(page_title='AI SOC Triage',page_icon='🛡️',layout='wide')
st.sidebar.title('AI SOC | Triage')
page=st.sidebar.radio('Navigation',['Overview','Dataset & Training','Alert Detection','Alert Triage','MITRE ATT&CK','Model Evaluation','PDC Benchmark'])
st.sidebar.caption('Academic decision support • Local JSON storage')
st.title(page)
alerts=queue()
if page=='Overview':
    cols=st.columns(4)
    for c,(name,value) in zip(cols,[('Total alerts',len(alerts)),('Critical',sum(a['analysis']['priority']=='Critical' for a in alerts)),('High',sum(a['analysis']['priority']=='High' for a in alerts)),('Under review',sum(a['case_status']=='In Review' for a in alerts))]): c.metric(name,value)
    if alerts:
        st.bar_chart(pd.Series([a['analysis']['priority'] for a in alerts]).value_counts()); st.dataframe(pd.DataFrame([dict(ID=a['alert_id'],Description=a['description'],Priority=a['analysis']['priority'],Score=a['analysis']['score']) for a in sorted(alerts,key=lambda a:-a['analysis']['score'])[:20]]),hide_index=True)
    else: st.info('Open Alert Detection to load the sample or test dataset.')
elif page=='Dataset & Training':
    for name,path in [('Training',TRAIN),('Testing',TEST)]:
        d=pd.read_csv(path); st.subheader(name); st.write(f'{len(d):,} rows • {len(d.columns)} columns'); st.bar_chart(d.label.value_counts()); st.dataframe(d.head())
    st.write('Random Forest and Logistic Regression. ID, label and attack_cat excluded. Training split: 80% fit, 20% validation; separate test file.')
    if st.button('Retrain both models'):
        with st.spinner('Training models...'): train()
        st.success('Models saved.')
elif page in ['Alert Detection','PDC Benchmark']:
    source=st.radio('Input',['UNSW-NB15 test dataset','Synthetic demo','Upload CSV/JSON']); upload=st.file_uploader('Input file',type=['csv','json']) if source=='Upload CSV/JSON' else None
    file=TEST if source.startswith('UNSW') else ROOT/'data/sample/demo_alerts.json' if source=='Synthetic demo' else upload
    limit=st.number_input('Maximum records',1,20000,2000); workers=st.slider('Workers',2 if page=='PDC Benchmark' else 1,4,2)
    if st.button('Run benchmark' if page=='PDC Benchmark' else 'Analyze alerts',disabled=file is None):
        try:
            with st.spinner('Processing...'):
                items,errors=prepare(read(file,int(limit)))
                if not items: raise ValueError('No valid records')
                if page=='PDC Benchmark': st.session_state['benchmark']=benchmark(items,workers)
                else: merge(process(items,workers)); st.success(f'{len(items)} records processed and saved.')
                if errors: st.dataframe(errors)
        except Exception as e: st.error(str(e))
    if page=='PDC Benchmark' and 'benchmark' in st.session_state:
        b=st.session_state['benchmark']; st.json(b); st.bar_chart(pd.Series({'Sequential':b['sequential_seconds'],'Parallel':b['parallel_seconds']})); st.caption('Median of three runs. Includes worker startup, excludes shared model inference and file writes. Parallel execution is not guaranteed to be faster.')
elif page=='Alert Triage':
    tiers=st.multiselect('Priority',['Critical','High','Medium','Low'],default=['Critical','High','Medium','Low']); status=st.selectbox('Status',['All','New','In Review','Escalated','Closed']); filtered=sorted([a for a in alerts if a['analysis']['priority'] in tiers and (status=='All' or a['case_status']==status)],key=lambda a:-a['analysis']['score'])
    if filtered:
        st.dataframe(pd.DataFrame([dict(ID=a['alert_id'],Description=a['description'],Score=a['analysis']['score'],Priority=a['analysis']['priority'],Status=a['case_status']) for a in filtered]),hide_index=True)
        aid=st.selectbox('Select alert',[a['alert_id'] for a in filtered]); a=next(a for a in filtered if a['alert_id']==aid); st.json(a)
        with st.form('review'):
            analyst=st.text_input('Analyst','Student analyst'); decision=st.selectbox('Decision',['New','In Review','Escalated','Closed']); notes=st.text_area('Notes',a['analyst_notes']); submitted=st.form_submit_button('Save review')
        if submitted: review(aid,decision,notes,analyst); st.rerun()
        st.download_button('Export filtered alerts',json.dumps(filtered,indent=2),'alerts.json','application/json')
    else: st.info('No matching alerts.')
elif page=='MITRE ATT&CK':
    rows=[dict(alert=a['alert_id'],**m) for a in alerts for m in a['analysis']['mitre']]; st.metric('Candidate mappings',len(rows)); st.write('No technique is inferred from attack labels or flow-only predictions. Synthetic events demonstrate evidence-based mapping.'); st.dataframe(pd.DataFrame(rows)); st.write('Alerts without mapping:',sum(not a['analysis']['mitre'] for a in alerts))
elif page=='Model Evaluation':
    metrics=load(ROOT/'models/metrics.json',{}); split=st.radio('Split',['test','validation']); rows=[]
    for name,m in metrics.items():
        r=m[split]; st.subheader(name); st.dataframe(pd.DataFrame(r['report']).T); st.write('Average precision:',r['average_precision']); st.dataframe(pd.DataFrame(r['confusion'],index=['Actual normal','Actual attack'],columns=['Predicted normal','Predicted attack'])); rows.append(dict(Model=name,Accuracy=r['report']['accuracy'],F1=r['report']['1']['f1-score']))
    if rows: st.bar_chart(pd.DataFrame(rows).set_index('Model'))
    else: st.info('Train the models first.')
