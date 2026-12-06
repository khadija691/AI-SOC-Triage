from pathlib import Path
import pandas as pd
import joblib
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, average_precision_score
from .storage import save
ROOT=Path(__file__).resolve().parents[1]
TRAIN=ROOT/'data/raw/UNSW_NB15_training-set.csv'
TEST=ROOT/'data/raw/UNSW_NB15_testing-set.csv'
MODEL=ROOT/'models/model.joblib'
def train():
    a=pd.read_csv(TRAIN); b=pd.read_csv(TEST)
    cols=[c for c in a if c not in ['id','label','attack_cat']]
    cat=['proto','service','state']; num=[c for c in cols if c not in cat]
    x,v,y,w=train_test_split(a[cols],a.label,test_size=.2,stratify=a.label,random_state=42)
    results={}
    for name,est in [('Logistic Regression',LogisticRegression(max_iter=300,class_weight='balanced')),('Random Forest',RandomForestClassifier(n_estimators=60,max_depth=18,min_samples_leaf=2,n_jobs=2,random_state=42,class_weight='balanced'))]:
        prep=ColumnTransformer([('num',Pipeline([('impute',SimpleImputer(strategy='median')),('scale',StandardScaler())]),num),('cat',Pipeline([('impute',SimpleImputer(strategy='most_frequent')),('encode',OneHotEncoder(handle_unknown='ignore'))]),cat)])
        pipe=Pipeline([('prep',prep),('model',est)]); pipe.fit(x,y)
        results[name]={}
        for split,xx,yy in [('validation',v,w),('test',b[cols],b.label)]:
            pred=pipe.predict(xx); prob=pipe.predict_proba(xx)[:,1]
            results[name][split]={'report':classification_report(yy,pred,output_dict=True,zero_division=0),'confusion':confusion_matrix(yy,pred,labels=[0,1]).tolist(),'average_precision':float(average_precision_score(yy,prob))}
        if name=='Random Forest':
            joblib.dump({'pipeline':pipe,'features':cols},MODEL,compress=3)
    save(ROOT/'models/metrics.json',results)
    return results
