"""Thuc nghiem Phan loai Phishing URL: baseline Logistic Regression vs LightGBM.
- Nguon: dataset_clean.csv (url, label, observed_at [tuy chon])
- Domain leakage: gop URL theo registered domain (tldextract PSL offline)
- Split mac dinh domain; temporal-domain chi khi NGAY QUAN SAT CUA TUNG MAU tin cay
- Khong truy cap website, khong tai du lieu tu mang.
- Khong tu dong ghi de bao cao cu.
"""
from __future__ import annotations
import argparse
import json
import math
import re
import unicodedata
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score,
                             confusion_matrix, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
import lightgbm as lgb


def extractor():
    try:
        import tldextract
        return tldextract.TLDExtract(suffix_list_urls=())
    except ImportError:
        raise SystemExit('Thieu tldextract. Chay: python -m pip install -r requirements.txt')


def clean_url(v):
    s=str(v).strip()
    if not s or s.lower() in {'nan','none'}: return ''
    if '://' not in s:s='http://'+s.lstrip('/')
    try:
        u=urlsplit(s)
        return s if u.hostname and u.scheme in {'http','https'} else ''
    except ValueError:return ''


def domain_of(url, ext):
    u=urlsplit(url)
    host=(u.hostname or '').lower().strip('.')
    if not host:return ''
    r=ext(host)
    if r.domain and r.suffix:return (r.domain+'.'+r.suffix).lower()
    if r.domain:return r.domain.lower()  # IP hoac domain noi bo: su dung host toan ven
    return host


def features(url):
    try:
        u=urlsplit(url)
        host=u.hostname or ''
        p=u.path or ''
        q=u.query or ''
        digits=sum(x.isdigit() for x in url)
        alpha=sum(x.isalpha() for x in url)
        dots=host.count('.')
        special=sum(url.count(x) for x in ['@','-','_','%','=','&','?','#'])
        keys=('login','verify','secure','account','bank','update','signin','confirm','password','wallet','free','gift')
        low=url.lower()
        return {'url_length':len(url),'host_length':len(host),'path_length':len(p),
                'query_length':len(q),'digit_count':digits,'digit_ratio':digits/max(1,len(url)),
                'letter_ratio':alpha/max(1,len(url)),'special_count':special,'dot_count':dots,
                'hyphen_count':url.count('-'),'at_count':url.count('@'),'slash_count':url.count('/'),
                'equals_count':url.count('='),'question_count':url.count('?'),
                'subdomain_depth':max(0,dots-1),'has_ip_like_host':int(bool(re.fullmatch(r'\d+\.\d+\.\d+\.\d+',host))),
                'has_https':int(u.scheme=='https'),'has_port':int(u.port is not None),
                'has_punycode':int('xn--' in host),'suspicious_words':sum(int(k in low) for k in keys),
                'path_depth':len([v for v in p.split('/') if v]),'host_has_digit':int(any(c.isdigit() for c in host))}
    except ValueError:return dict.fromkeys(features('http://example.com/').keys(),0)


def check_labels(df):
    df=df.dropna(subset=['url','label']).copy()
    df['url']=df.url.map(clean_url)
    df=df[df.url.ne('')].copy()
    df['label']=pd.to_numeric(df.label, errors='coerce')
    df=df[df.label.isin([0,1])].copy()
    df['label']=df.label.astype(int)
    df=df.drop_duplicates(subset=['url','label'])
    # Cung URL voi hai nhan mau thuan: loai toan bo, bao cao so luong
    byurl=df.groupby('url').label.nunique()
    conflicts=set(byurl[byurl>1].index)
    df=df[~df.url.isin(conflicts)].copy()
    if df.label.nunique()!=2:
        raise ValueError('Du lieu can co hai nhan 0 va 1 sau khi lam sach.')
    return df, len(conflicts)


def split_group(df, seed=42):
    g=df.registered_domain.to_numpy();y=df.label.to_numpy()
    for attempt in range(30):
        seed0=seed+attempt
        sp=GroupShuffleSplit(n_splits=1,test_size=.30,random_state=seed0)
        train,hold=next(sp.split(df,y,groups=g))
        if len(set(y[train]))<2 or len(set(y[hold]))<2:continue
        sp2=GroupShuffleSplit(n_splits=1,test_size=.50,random_state=seed0+1000)
        val0,test0=next(sp2.split(hold,y[hold],groups=g[hold]))
        valid=hold[val0];test=hold[test0]
        if all(len(set(y[x]))==2 for x in [train,valid,test]):
            return train,valid,test, {'seed_used':seed0,'policy':'group_by_registered_domain'}
    raise ValueError('Khong tach duoc 3 tap co du hai nhan. Kiem tra so registered domain moi lop.')


def split_random(df, seed=42):
    # CHI DUNG LAM DOI CHUNG DE KIEM TRA RUI RO LEAKAGE; KHONG PHAI KET QUA CHINH.
    indices=np.arange(len(df))
    y=df.label.to_numpy()
    tr,held=train_test_split(indices,test_size=.30,stratify=y,random_state=seed)
    va,te=train_test_split(held,test_size=.50,stratify=y[held],random_state=seed+1)
    return tr,va,te, {'seed_used':seed,'policy':'random_control_may_co_domain_leakage',
                      'WARNING':'KHONG duoc dung lam ket qua chinh neu trung domain.'}


def split_time_domain(df):
    # Noi dung observed_at phai co ngay quan sat that cua TUNG mau, khong phai ngay snapshot/list Tranco.
    ts=pd.to_datetime(df.observed_at,errors='coerce',utc=True)
    if ts.isna().any():
        raise SystemExit('Khong the chia theo thoi gian: mot so dong chua co observed_at hop le. Tranco thuong khong co ngay URL quan sat.')
    if len(df)<30:
        raise SystemExit('Du lieu qua it de chia train/validation/test theo thoi gian.')
    a=np.argsort(ts.to_numpy(),kind='stable')
    n=len(a)
    d=np.full(n,'test',dtype=object)
    d[a[:int(n*.70)]]='train';d[a[int(n*.70):int(n*.85)]]='valid'
    # Bao dam khong co registered_domain xuat hien nhieu period: loai tat ca domain xuyen ranh gioi.
    wd=pd.DataFrame({'domain':df.registered_domain.to_numpy(),'part':d})
    crossing=set(wd.groupby('domain').part.nunique().loc[lambda x:x>1].index)
    keep=~df.registered_domain.isin(crossing).to_numpy()
    sets=[np.where(keep & (d==kind))[0] for kind in ['train','valid','test']]
    y=df.label.to_numpy()
    if min(map(len,sets))==0 or not all(len(set(y[i]))==2 for i in sets):
        raise SystemExit('Sau khi loai domain xuyen ranh gioi, co tap rong / thieu nhan. Can thu thap du lieu thoi gian tot hon.')
    tr,va,te=sets
    if not(ts.iloc[tr].max() <= ts.iloc[va].min() and ts.iloc[va].max() <= ts.iloc[te].min()):
        raise ValueError('Thu tu thoi gian train/valid/test khong hop le.')
    return tr,va,te,{'policy':'strict_chronological_plus_domain_purge','crossing_domains_removed':len(crossing),'rows_dropped_due_crossing':int((~keep).sum()),'train_latest':str(ts.iloc[tr].max()),'valid_earliest':str(ts.iloc[va].min()),'valid_latest':str(ts.iloc[va].max()),'test_earliest':str(ts.iloc[te].min())}


def metrics(y_true,proba):
    y_pred=(proba>=.5).astype(int)
    cm=confusion_matrix(y_true,y_pred,labels=[0,1])
    out={'accuracy':round(float(accuracy_score(y_true,y_pred)),5),
         'precision':round(float(precision_score(y_true,y_pred,zero_division=0)),5),
         'recall':round(float(recall_score(y_true,y_pred,zero_division=0)),5),
         'f1':round(float(f1_score(y_true,y_pred,zero_division=0)),5),
         'tn':int(cm[0,0]),'fp':int(cm[0,1]),'fn':int(cm[1,0]),'tp':int(cm[1,1]),
         'samples':len(y_true),'positives':int(sum(y_true))}
    if len(np.unique(y_true))>1:
        out['roc_auc']=round(float(roc_auc_score(y_true,proba)),5)
    return out


def main():
    ap=argparse.ArgumentParser(description='Huấn luyện Logistic Regression & LightGBM')
    ap.add_argument('--dataset',required=True,help='CSV co cot url,label va observed_at neu co')
    ap.add_argument('--out',default='cuoi_ky_outputs/model_run',help='Thu muc moi cho bao cao')
    ap.add_argument('--split',choices=['domain','random','time-domain'],default='domain')
    ap.add_argument('--confirm-timestamps-reliable',action='store_true',help='Xac nhan observed_at la ngay QUAN SAT THUC cua tung URL')
    ap.add_argument('--seed',type=int,default=42)
    args=ap.parse_args()
    path=Path(args.dataset);out=Path(args.out)
    if not path.is_file(): raise SystemExit(f'Khong tim thay file du lieu: {path}')
    if out.exists():raise SystemExit(f'Thu muc ket qua da ton tai; khong ghi de: {out}. Chon --out ten moi.')
    df=pd.read_csv(path,encoding='utf-8-sig',low_memory=False)
    if not {'url','label'}.issubset(df.columns):raise SystemExit('Can 2 cot url,label; voi time-domain can them observed_at.')
    df,conflicts=check_labels(df)
    if len(df)<30:raise SystemExit('Du lieu qua it (<30).')
    ext=extractor()  # dung ban PSL di kem tldextract offline, khong truy cap Internet
    df['registered_domain']=[domain_of(u,ext) for u in df.url]
    df=df[df.registered_domain.ne('')].reset_index(drop=True)
    if args.split=='time-domain':
        if not args.confirm_timestamps_reliable:
            raise SystemExit('Chi dung --split time-domain khi co ngay quan sat tin cay cho tung URL. Them --confirm-timestamps-reliable neu da xac minh.')
        if 'observed_at' not in df.columns:
            raise SystemExit('Thieu cot observed_at. KHONG duoc tao ngay gia de chia theo thoi gian.')
        tr,va,te,splitinfo=split_time_domain(df)
    elif args.split=='random':
        tr,va,te,splitinfo=split_random(df,args.seed)
    else:
        tr,va,te,splitinfo=split_group(df,args.seed)

    groups=[set(df.registered_domain.iloc[ix]) for ix in [tr,va,te]]
    leakage={'train_validation':len(groups[0]&groups[1]),'train_test':len(groups[0]&groups[2]),'validation_test':len(groups[1]&groups[2])}
    if args.split!='random' and any(leakage.values()):
        raise ValueError('PHAT HIEN LEAKAGE; DUNG THUC NGHIEM')
    X=pd.DataFrame([features(s) for s in df.url]).fillna(0)
    y=df.label.to_numpy(dtype=int)
    baseline=Pipeline([('standardize',StandardScaler()),('classifier',LogisticRegression(max_iter=1000,class_weight='balanced',random_state=args.seed))])
    lgb_model=lgb.LGBMClassifier(n_estimators=160,learning_rate=.05,num_leaves=15,max_depth=-1,
                                  min_child_samples=12,random_state=args.seed,class_weight='balanced',verbosity=-1,n_jobs=2)
    baseline.fit(X.iloc[tr],y[tr]);lgb_model.fit(X.iloc[tr],y[tr])
    evaluation=[]
    for name,model in [('LogisticRegression',baseline),('LightGBM',lgb_model)]:
        for name_split,ix in [('validation',va),('test',te)]:
            proba=model.predict_proba(X.iloc[ix])[:,1]
            evaluation.append({'model':name,'split':name_split,**metrics(y[ix],proba)})
    counts={name:{'n':len(ix),'phishing':int(y[ix].sum()),'non_phishing':int((1-y[ix]).sum()),'domains':len(groups[j])}
            for j,(name,ix) in enumerate([('train',tr),('validation',va),('test',te)])}
    audit={'created_at':datetime.now().astimezone().isoformat(),'input_dataset':str(path.resolve()),
           'total_records_after_clean':len(df),'total_registered_domains':df.registered_domain.nunique(),
           'conflicting_exact_urls_removed':conflicts,'split':splitinfo,'counts':counts,
           'domain_leakage':leakage,
           'feature_count':X.shape[1],
           'caveats':['LightGBM va LR la thuc nghiem rieng cua nghien cuu, KHONG phai mo hinh bai bao Agarwal/Vasek.',
                      'Neu nhan 0 lay tu Tranco, day la proxy benign khong duoc xac minh URL an toan.',
                      'Gia tri trong output chi la ket qua bo du lieu thuc te duoc truyen vao.']}
    out.mkdir(parents=True,exist_ok=False)
    (out/'audit.json').write_text(json.dumps(audit,indent=2,ensure_ascii=False),encoding='utf-8')
    pd.DataFrame(evaluation).to_csv(out/'danh_gia_mo_hinh.csv',index=False,encoding='utf-8-sig')
    pd.DataFrame({'feature':X.columns,'importance':lgb_model.feature_importances_}).sort_values('importance',ascending=False).to_csv(out/'muc_do_dac_trung_lightgbm.csv',index=False,encoding='utf-8-sig')
    summary=[]
    for row in evaluation:
        summary.append(f"{row['model']} / {row['split']}: P={row['precision']:.4f} R={row['recall']:.4f} F1={row['f1']:.4f} (n={row['samples']})")
    output=f"{'='*65}\nTHUC NGHIEM PHAN LOAI PHISHING URL\n{'='*65}\nTach: {args.split}\nTrain: {counts['train']}\nValidation: {counts['validation']}\nTest: {counts['test']}\nDomain trung giua cac tap: {leakage}\n\n"+'\n'.join(summary)+'\n'
    (out/'ket_qua_terminal.txt').write_text(output,encoding='utf-8')
    print(output)
    if args.split=='random' and any(leakage.values()):
        print('CANH BAO: random split co domain leakage; CHI DUNG LAM DOI CHUNG, khong dung la ket qua chinh.')
    print('Bao cao duoc luu tai:',out.resolve())
    print('LUU Y: Model chua tai lap phuong phap hay ket qua goc cua Agarwal & Vasek.')

if __name__=='__main__':main()
