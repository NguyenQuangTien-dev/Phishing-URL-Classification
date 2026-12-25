"""Phishing URL Classification - Tai hien CO CHON LOC phep thong ke phan bo TLD trong bai bao.

Bai tham chieu: Agarwal & Vasek (2026), "Examining newly registered
phishing domains at scale", Journal of Cybersecurity, DOI:10.1093/cybsec/tyag020.

Tuyet doi KHONG coi file PhishTank la tap 'newly registered domains':
PhishTank co the gom ca website hop phap bi xam nhap. Tranco chi la nhom
negative proxy, KHONG phai nhan an toan da duoc kiem chung.

Cach chay (tai thu muc Phishing_URL_Classification):
    python 06_tai_lap_bai_bao.py

Chi doc tep CSV offline, khong ket noi den domain/URL nghi van.
"""
from pathlib import Path
import argparse
import json
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import tldextract

EXTRACT = tldextract.TLDExtract(suffix_list_urls=())  # khong truy van internet


def get_suffix(domain):
    text = str(domain or '').strip().lower()
    try:
        ext = EXTRACT(text)
        return ext.suffix.lower() if ext.suffix else '(khong xac dinh)'
    except Exception:
        return '(khong xac dinh)'


def main():
    parser = argparse.ArgumentParser(description='Thong ke TLD - tai lap co chon loc')
    parser.add_argument('--input', default='data/processed/domains_3thang.csv')
    parser.add_argument('--out', default='results/3thang/paper_reproduction')
    args = parser.parse_args()
    source = Path(args.input)
    if not source.exists():
        raise SystemExit(f'Khong tim thay {source}. Hay chay lenh trong thu muc Phishing_URL_Classification.')
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(source, dtype={'domain': 'string'})
    needed = {'domain', 'label'}
    if not needed.issubset(df.columns):
        raise SystemExit(f'Thieu cot {sorted(needed - set(df.columns))}. CSV can co domain va label.')
    df = df.loc[df['label'].isin([0, 1]) & df['domain'].notna()].copy()
    df['domain'] = df['domain'].str.strip().str.lower()
    df = df.loc[df['domain'].ne('')].drop_duplicates('domain')
    if df.empty or df['label'].nunique() != 2:
        raise SystemExit('Can ca hai nhom label 0 (Tranco proxy) va 1 (PhishTank).')
    df['tld'] = df['domain'].map(get_suffix)
    df['group'] = df['label'].map({0: 'Tranco (doi chung)', 1: 'PhishTank (phishing)'})
    counts = df.groupby(['group', 'tld'], as_index=False).size().rename(columns={'size': 'so_domain'})
    totals = df.groupby('group').size().to_dict()
    counts['ty_le_%'] = (counts['so_domain'] / counts['group'].map(totals) * 100).round(3)
    counts.sort_values(['group', 'so_domain', 'tld'], ascending=[True, False, True]).to_csv(
        out / 'phan_bo_tld_chi_tiet.csv', index=False, encoding='utf-8-sig')

    # Compare TLDs across groups without equating their label definitions or sampling designs.
    phish = counts[counts['group'] == 'PhishTank (phishing)'].nlargest(10, 'so_domain')
    top = phish['tld'].to_list()
    pivot = counts.pivot(index='tld', columns='group', values='ty_le_%').fillna(0)
    comp = pivot.reindex(top).fillna(0)
    comp.index.name = 'tld'
    comp.round(3).to_csv(out / 'top10_tld_doi_chieu.csv', encoding='utf-8-sig')

    ax = comp.plot(kind='bar', figsize=(11, 5.5), width=.78)
    ax.set_title('Phishing URL Classification: TLD Pho Bien Trong Hai Nhom Du Lieu (08-10/2026)')
    ax.set_ylabel('Ty le trong tung nhom (%)')
    ax.set_xlabel('Duoi ten mien (public suffix)')
    ax.tick_params(axis='x', rotation=35)
    ax.grid(axis='y', alpha=.2)
    ax.legend(title='Nguon / nhan', fontsize=9)
    fig = ax.get_figure()
    fig.tight_layout()
    fig.savefig(out / '01_so_sanh_tld.png', dpi=170, bbox_inches='tight')
    plt.close(fig)

    breakdown = {}
    for label, groupname in [(1, 'PhishTank (phishing)'), (0, 'Tranco (doi chung)')]:
        sample = df[df['label'] == label]
        n = len(sample)
        com = int((sample['tld'] == 'com').sum())
        breakdown[groupname] = {'total_domains': n, 'distinct_tlds': int(sample['tld'].nunique()),
                                'dot_com_count': com, 'dot_com_percent': round(com * 100 / n, 3)}
    (out / 'thong_ke.json').write_text(json.dumps(breakdown, ensure_ascii=False, indent=2), encoding='utf-8')
    lines = [
        'Phishing URL Classification - TAI LAP CO CHON LOC (THONG KE PHAN BO TLD)',
        'Bai tham chieu: Agarwal & Vasek, Journal of Cybersecurity (2026), DOI: 10.1093/cybsec/tyag020.',
        'Nghien cuu goc: 15.126 ten mien phishing MOI DANG KY, tap du lieu cua doi tac 2023-2024.',
        'Phan tai hien: trich xuat public suffix va thong ke tan suat / ty le TLD nhu muc TLDs cua bai bao.',
        '',
    ]
    for groupname, val in breakdown.items():
        lines.append(f"{groupname}: {val['total_domains']} domain, {val['distinct_tlds']} TLD, .com = {val['dot_com_count']} ({val['dot_com_percent']}%).")
    lines += [
        '',
        'GIOI HAN BAT BUOC GHI TRONG BAO CAO:',
        '1. Day la tai hien PHUONG PHAP THONG KE TLD, khong tai lap day du bai bao.',
        '2. PhishTank online-valid la snapshot cac URL phishing dang hoat dong; KHONG xac minh domain moi dang ky.',
        '3. Tranco la proxy doi chung, KHONG xac nhan domain an toan.',
        '4. Danh sach PhishTank va Tranco co khung lay mau khac nhau; khong so sanh truc tiep ty le nay voi 55.18% .com cua nghien cuu goc nhu cung mot tong the.',
        '5. Bai bao goc con phan tich registrar, DNS, TLS, lifetime... chua duoc tai lap boi script nay.',
        '6. Du lieu khong tu dong duoc truy cap website nghi van hoac cap nhat tu Internet.',
        '',
        'Tap tin: 01_so_sanh_tld.png, top10_tld_doi_chieu.csv, phan_bo_tld_chi_tiet.csv, thong_ke.json',
    ]
    (out / 'GIAI_THICH_DOI_CHIEU.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('DA HOAN THANH PHAN TAI LAP CO CHON LOC - TLD')
    for groupname, info in breakdown.items():
        print(f"- {groupname}: {info['total_domains']} domain; .com = {info['dot_com_percent']}%")
    print('Da luu PNG va CSV tai:', out)
    print('Luu y: KHONG ket luan PhishTank gom toan bo domain moi dang ky; khong so sanh truc tiep voi tap du lieu bai bao.')


if __name__ == '__main__':
    main()
