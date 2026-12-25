"""Kiem tra file du an Phan loai Phishing URL; khong sua du lieu goc, khong truy cap URL."""
from __future__ import annotations
import csv
import json
from pathlib import Path
import argparse
from datetime import datetime

CANDIDATES = ('.csv', '.tsv', '.py', '.ipynb', '.json', '.zip', '.parquet', '.xlsx')
TIME_FIELDS = ('submission_time', 'verification_time', 'observed_at', 'timestamp', 'date', 'collected_at')
LABEL_FIELDS = ('label', 'class', 'target', 'is_phishing', 'y')
URL_FIELDS = ('url', 'domain', 'hostname', 'link')


def inspect_csv(path: Path) -> dict:
    data = {'name': str(path), 'file_size_bytes': path.stat().st_size}
    for encoding in ('utf-8-sig', 'utf-8', 'cp1258', 'latin1'):
        try:
            with path.open('r', encoding=encoding, newline='') as f:
                sample = f.read(8192)
                f.seek(0)
                try:
                    dialect = csv.Sniffer().sniff(sample, delimiters=',;\t|')
                except csv.Error:
                    dialect = csv.excel
                rows = csv.reader(f, dialect)
                first = next(rows, [])
                second = next(rows, [])
            data['encoding'] = encoding
            data['first_row'] = first[:18]
            data['second_row_cell_count'] = len(second)
            lower = {str(x).lower().strip() for x in first}
            data['likely_url_columns'] = sorted(lower.intersection(URL_FIELDS))
            data['likely_label_columns'] = sorted(lower.intersection(LABEL_FIELDS))
            data['likely_date_columns'] = sorted(lower.intersection(TIME_FIELDS))
            data['unlabeled_rank_domain'] = (len(first) == 2 and first[0].strip().isdigit())
            return data
        except (UnicodeError, OSError):
            pass
    data['error'] = 'Khong doc duoc bang ma van ban pho bien.'
    return data


def main():
    p = argparse.ArgumentParser(description='Kiem ke file du an (chi doc)')
    p.add_argument('--project', default='.', help='Thu muc goc cua Phishing_URL_Classification')
    p.add_argument('--max-files', type=int, default=1200)
    args = p.parse_args()
    root = Path(args.project).resolve()
    if not root.is_dir():
        raise SystemExit(f'Khong tim thay thu muc: {root}')
    items = []
    skipdirs = {'.venv', 'venv', 'node_modules', '.git', '__pycache__', '.mypy_cache'}
    for f in root.rglob('*'):
        if any(x in skipdirs for x in f.relative_to(root).parts):
            continue
        if not f.is_file() or f.suffix.lower() not in CANDIDATES:
            continue
        r = {'path': str(f.relative_to(root)).replace('\\','/'), 'bytes': f.stat().st_size}
        if f.suffix.lower() in ('.csv', '.tsv'):
            r['csv_overview'] = inspect_csv(f)
        items.append(r)
        if len(items) >= args.max_files:
            break
    report = {'inspected_at': datetime.now().astimezone().isoformat(), 'project': str(root), 'file_count': len(items), 'files': items}
    out_dir = root / 'cuoi_ky_outputs'
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / 'kiem_ke_du_an.json'
    out_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f'\nDU AN: {root}\nSO FILE: {len(items)}')
    print(f'Bao cao: {out_file}\n')
    for it in items:
        print(' -', it['path'])
        if 'csv_overview' in it:
            ov = it['csv_overview']
            print('   cot URL:', ov.get('likely_url_columns'), '| nhan:', ov.get('likely_label_columns'), '| ngay:', ov.get('likely_date_columns'))
    print('\nChuong trinh chi doc file, khong thay doi du lieu goc.')

if __name__ == '__main__':
    main()
