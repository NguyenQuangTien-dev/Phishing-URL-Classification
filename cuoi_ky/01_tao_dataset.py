"""Tao dataset thanh vien cho nghien cuu Phan loai Phishing URL tu PhishTank va Tranco.
Luu y: Tranco chi la proxy nhan am; khong phai nhan benign da xac minh.
Khong goi mang, khong truy cap URL; bao toan tep dau vao.
"""
from __future__ import annotations
import argparse
from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd
import json

URL_COLS = ['url', 'phish_url', 'link', 'website', 'uri']
DATE_COLS = ['submission_time', 'verification_time', 'observed_at', 'collected_at', 'date']
YES = {'yes','true','1','y','verified'}


def norm_url(s):
    if pd.isna(s):return ''
    s = str(s).strip()
    if not s: return ''
    if '://' not in s: s = 'http://' + s.lstrip('/')
    try:
        u = urlsplit(s)
        if u.scheme not in ('http','https') or not u.hostname:return ''
        return s
    except (TypeError, ValueError):return ''


def phish_data(filename):
    df = pd.read_csv(filename, encoding='utf-8-sig', low_memory=False, on_bad_lines='skip')
    colmap = {str(c).lower().strip(): c for c in df.columns}
    url_col = next((colmap[c] for c in URL_COLS if c in colmap), None)
    if not url_col:raise ValueError(f'PhishTank thieu cot URL. Cot hien co: {list(df.columns)[:20]}')
    if 'verified' in colmap:
        col = df[colmap['verified']].astype(str).str.strip().str.lower()
        df = df[col.isin(YES)].copy()
    dt = next((colmap[c] for c in DATE_COLS if c in colmap), None)
    out = pd.DataFrame({'url': df[url_col].map(norm_url), 'label': 1, 'source': 'PhishTank'})
    out['observed_at'] = pd.to_datetime(df[dt], errors='coerce', utc=True).dt.strftime('%Y-%m-%dT%H:%M:%SZ').fillna('') if dt else ''
    return out


def tranco_data(filename, nmax):
    # Tranco: thuong rank,domain khong co header; nhieu file csv co header tuy nguon.
    with open(filename, 'r', encoding='utf-8-sig', errors='replace') as f:
        first = f.readline().strip().split(',')
    header_present = (len(first) >= 2 and first[0].strip().lower() in {'rank','ranking'}) or 'domain' in [x.lower().strip() for x in first]
    if header_present:
        df = pd.read_csv(filename, encoding='utf-8-sig', low_memory=False, on_bad_lines='skip')
        cols = {str(c).lower().strip(): c for c in df.columns}
        domain = cols.get('domain') or cols.get('hostname')
        if not domain: raise ValueError('Tranco can co cot domain hoac hai cot (rank,domain) khong header.')
    else:
        df = pd.read_csv(filename, encoding='utf-8-sig', header=None, names=['rank','domain'], low_memory=False, on_bad_lines='skip')
        domain = 'domain'
    df = df.head(nmax)
    out = pd.DataFrame({'url': df[domain].astype(str).map(norm_url), 'label': 0, 'source': 'Tranco_proxy'})
    out['observed_at'] = ''  # KHONG su dung ngay xuat ban danh sach la ngay quan sat cua URL
    return out


def main():
    ap = argparse.ArgumentParser(description='Tao CSV dataset tu PhishTank/Tranco, khong ghi de tep goc.')
    ap.add_argument('--phish', required=True, help='File CSV PhishTank')
    ap.add_argument('--tranco', required=True, help='File CSV Tranco')
    ap.add_argument('--out', default='cuoi_ky_outputs/dataset_clean.csv')
    ap.add_argument('--tranco-limit', type=int, default=30000)
    args = ap.parse_args()
    outfile = Path(args.out)
    if outfile.exists():
        raise SystemExit(f'Tep ket qua da ton tai, khong ghi de: {outfile}. Chon --out ten khac.')
    a = phish_data(args.phish)
    b = tranco_data(args.tranco, args.tranco_limit)
    df = pd.concat([a,b],ignore_index=True)
    initial = len(df)
    df = df[df.url.ne('')].drop_duplicates(subset=['url','label']).copy()
    conflicting_urls = set(df.loc[df.label.eq(1),'url']).intersection(df.loc[df.label.eq(0),'url'])
    if conflicting_urls:
        df = df[~df.url.isin(conflicting_urls)]
    if df.label.nunique() != 2:
        raise SystemExit('Sau lam sach, can co ca nhan 0 va 1.')
    outfile.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(outfile,index=False,encoding='utf-8-sig')
    info={'total_before_clean':initial,'total_after_clean':len(df),'phishing_count':int((df.label==1).sum()),'tranco_proxy_count':int((df.label==0).sum()),'conflicting_urls_removed':len(conflicting_urls),'warning':'Tranco_proxy la proxy cho benign, chua duoc kiem chung URL an toan; thoi gian phish khong duoc xem la ngay cua Tranco.'}
    outfile.with_suffix('.audit.json').write_text(json.dumps(info,indent=2,ensure_ascii=False),encoding='utf-8')
    print('DA TAO:',outfile,'\n',json.dumps(info,indent=2,ensure_ascii=False))

if __name__=='__main__':main()
