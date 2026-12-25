"""Phishing URL Classification - DOI CHIEU SO LIEU DA CONG BO (KHONG PHAI TAI LAP DU LIEU GOC)

Paper: Agarwal & Vasek (2026), Examining newly registered phishing domains at scale.
DOI: https://doi.org/10.1093/cybsec/tyag020

This script transcribes published aggregate tables 1, 2, 3, 4 and verifies totals,
percentages. It does NOT infer or simulate unseen observations, scrape phishing
sites, or claim to reproduce the private original CDA dataset.
No external packages required.
"""
from __future__ import annotations

from pathlib import Path
from csv import writer
from html import escape
import json

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'results' / 'bai_bao_goc' / 'doi_chieu_so_lieu_cong_bo'
DOI = 'https://doi.org/10.1093/cybsec/tyag020'

# Table 1: 15,975 FQDN records; 15,126 unique registered domains.
FQDN = 15975
UNIQUE_DOMAINS = 15126
TLD_KINDS = 190
REGISTRARS = 209
ASNS = 395
BRANDS = 58
CAS = 34
DATE_RANGE = '2023-07-05 to 2024-05-23'

# Table 2: counts from Table 2, i.e., published monthly AGGREGATE counts.
# These counts include repeats across months, as the article explicitly notes.
MONTHS = [
    ('07/2023',  983, 19847),
    ('08/2023', 1601, 23325),
    ('09/2023', 1892, 22327),
    ('10/2023', 1633, 24478),
    ('11/2023', 1270, 20338),
    ('12/2023', 1293, 16085),
    ('01/2024', 1679, 15360),
    ('02/2024', 1464,  8548),
    ('03/2024', 1233, 12843),
    ('04/2024', 1632, 12229),
    ('05/2024', 1295, 16543),
]
# Table 3: top TLDs, with 11 items because .delivery and .ru tie at 143.
TLDS = [
    ('.com', 8347), ('.top', 1103), ('.info', 849),
    ('.online', 556), ('.xyz', 476), ('.net', 291),
    ('.bond', 237), ('.shop', 182), ('.site', 165),
    ('.delivery', 143), ('.ru', 143),
]


def write_csv(path, header, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        out = writer(f)
        out.writerow(header)
        out.writerows(rows)


def diagram(path, labels, values, heading, max_items=11):
    # Offline SVG visualization of *published* aggregate counts.
    w, row_h, top = 1060, 37, 95
    chosen = list(zip(labels, values))[:max_items]
    height = top + 60 + row_h*len(chosen)
    peak = max(values) if values else 1
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{height}" viewBox="0 0 {w} {height}">',
             f'<rect width="{w}" height="{height}" fill="#fffdfa"/>',
             f'<text x="35" y="47" fill="#343434" font-family="Arial" font-size="24" font-weight="bold">{escape(heading)}</text>',
             '<text x="35" y="72" fill="#666" font-family="Arial" font-size="13">Nguồn: bảng số liệu tác giả công bố • Đồ thị được vẽ lại, không tính từ dữ liệu gốc</text>']
    for i, (lbl, val) in enumerate(chosen):
        y = top+i*row_h
        length = int(val/peak*675)
        parts += [f'<text x="40" y="{y+18}" font-size="15" font-family="Arial" fill="#434343">{escape(str(lbl))}</text>',
                  f'<rect x="157" y="{y+4}" width="675" height="22" rx="3" fill="#f3e8df"/>',
                  f'<rect x="157" y="{y+4}" width="{length}" height="22" rx="3" fill="#bf9275"/>',
                  f'<text x="847" y="{y+20}" font-size="15" font-weight="bold" font-family="Arial" fill="#434343">{val:,}</text>']
    parts.append('</svg>')
    path.write_text('\n'.join(parts),encoding='utf-8')


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    total_feed = sum(n for _,n,_ in MONTHS)
    total_apwg = sum(n for _,_,n in MONTHS)
    rep = FQDN - UNIQUE_DOMAINS
    pct_com = 100*TLDS[0][1]/UNIQUE_DOMAINS
    pct_top = 100*TLDS[1][1]/UNIQUE_DOMAINS
    assert total_feed == FQDN, f'Sum Table 2 CDA does not match Table 1: {total_feed}'
    assert total_apwg == 191923, f'Sum Table 2 APWG does not match article: {total_apwg}'
    assert rep == 849, f'Repeated domain count mismatch: {rep}'
    assert round(pct_com,2) == 55.18, f'Published .com % not matched: {pct_com}'
    assert round(pct_top,2) == 7.29, f'Published .top % not matched: {pct_top}'

    write_csv(OUT/'Bang_1_tong_quan.csv',['Chi tieu','Gia tri','Nguon'],[
        ['FQDN (co lap)', FQDN, 'Table 1'],['Ten mien duy nhat',UNIQUE_DOMAINS,'Table 1'],
        ['Ban ghi lap (theo phep tru)',rep,'Table 1/2'],['TLD',TLD_KINDS,'Table 1'],
        ['Registrar',REGISTRARS,'Table 1'],['Autonomous systems',ASNS,'Table 1'],
        ['CA',CAS,'Table 1'],['Thuong hieu',BRANDS,'Table 1'],['Giai doan',DATE_RANGE,'Table 1']
    ])
    write_csv(OUT/'Bang_2_thong_ke_theo_thang.csv',
              ['Thang','Ten mien moi dang ky phishing (CDA)','Website phishing hon hop (APWG eCX)'],
              MONTHS+[('TONG',total_feed,total_apwg)])
    write_csv(OUT/'Bang_3_TLD.csv',['TLD','So ten mien bai bao','Ty le trong 15126 ten mien (%)'],
              [(t,n,round(100*n/UNIQUE_DOMAINS,2)) for t,n in TLDS])
    checks = {
        'bao_cao':'Agarwal and Vasek 2026','DOI':DOI,
        'loai_tai_hien':'DOI CHIEU TU BANG THONG KE DUOC CONG BO; KHONG TAI HIEN DU LIEU GOC',
        'fqdns_theo_bai':FQDN,'ten_mien_duy_nhat':UNIQUE_DOMAINS,
        'ban_ghi_lap':rep,'tong_thang_cda':total_feed,'tong_thang_apwg':total_apwg,
        'com_so_luong':8347,'com_ty_le_phan_tram':round(pct_com,2),
        'top_so_luong':1103,'top_ty_le_phan_tram':round(pct_top,2),
        'doi_chieu_dat':True
    }
    (OUT/'kiem_tra_cong_bo.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2),encoding='utf-8')
    diagram(OUT/'Bieu_do_Bang_2_CDA.svg', [x[0] for x in MONTHS], [x[1] for x in MONTHS],
            'Số tên miền phishing báo cáo theo tháng – Bảng 2')
    diagram(OUT/'Bieu_do_Bang_3_TLD.svg', [x[0] for x in TLDS], [x[1] for x in TLDS],
            'Thống kê TLD – Bảng 3')

    report=f'''DOI CHIEU CAC BANG SO LIEU CONG BO
Nguon bai: Agarwal & Vasek (2026) Examining newly registered phishing domains at scale
{DOI}

BANG 1:
 - FQDN trong feed: {FQDN:,}
 - Ten mien duy nhat: {UNIQUE_DOMAINS:,}
 - Ban ghi lap: {rep:,}
 - 190 TLD, 209 registrar, 395 AS, 34 CA, 58 thuong hieu
 - Khoang thoi gian: 05/07/2023 - 23/05/2024
BANG 2:
 - Cong dong CDA theo 11 thang: {total_feed:,}
 - Cong dong APWG eCX theo 11 thang: {total_apwg:,}
BANG 3/4:
 - .com: 8,347 / 15,126 = {pct_com:.2f}% (trong bai 55.18%)
 - .top: 1,103 / 15,126 = {pct_top:.2f}% (trong bai 7.29%)

QUAN TRONG:
 - Day la PHEP KIEM TRA va TAI DUNG tu cac SO LIEU TONG HOP da cong bo.
 - KHONG PHAI ket qua tu thong tin ten mien goc CDA va APWG.
 - Khong tu nhan da tai hien doc lap toan bo phuong phap neu chua co du lieu goc va tai nguyen lich su.
 - Du lieu PhishTank/Tranco 2026 va mo hinh LightGBM cua nghien cuu la nghien cuu MO RONG RIENG.
'''
    (OUT/'DOC_TRUOC_KHI_BAO_VE.txt').write_text(report,encoding='utf-8')
    print(report)
    print('Da xuat file tai:',OUT)

if __name__=='__main__':
    main()
