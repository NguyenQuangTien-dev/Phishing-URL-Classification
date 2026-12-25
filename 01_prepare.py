"""Prepare domain-level samples without opening/visiting any URL.

Run: python 01_prepare.py --phish data/raw/online-valid.csv \
     --tranco 2026-08-01:data/raw/tranco_2026-08-01.csv \
     --tranco 2026-09-01:data/raw/tranco_2026-09-01.csv \
     --tranco 2026-10-01:data/raw/tranco_2026-10-01.csv
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile
import pandas as pd
from features import host_domain


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def load_tranco_domains(path):
    path = Path(path)
    if path.suffix.lower() == '.zip':
        with zipfile.ZipFile(path) as z:
            member = next((x for x in z.namelist() if x.lower().endswith('.csv')), None)
            if not member:
                raise ValueError(f'ZIP {path} has no CSV file')
            with z.open(member) as f:
                rows = list(csv.reader(io.TextIOWrapper(f, encoding='utf-8-sig')))
    else:
        with path.open('r', encoding='utf-8-sig', newline='') as f:
            rows = list(csv.reader(f))
    result = []
    for row in rows:
        if not row:
            continue
        candidate = row[1] if len(row) >= 2 and row[0].strip().isdigit() else row[0]
        domain = host_domain(candidate)
        if domain and domain not in {'domain', 'domain.name'}:
            result.append(domain)
    return list(dict.fromkeys(result))


def main():
    a = argparse.ArgumentParser()
    a.add_argument('--phish', required=True, help='PhishTank official online-valid.csv (manual download)')
    a.add_argument('--tranco', required=True, action='append', help='repeat DATE:CSV_OR_ZIP, e.g. 2026-09-01:data/raw/list.csv')
    a.add_argument('--benign-per-list', type=int, default=3000)
    a.add_argument('--seed', type=int, default=42)
    a.add_argument('--output', default='data/processed/domains.csv')
    opt = a.parse_args()
    phish = Path(opt.phish)
    df = pd.read_csv(phish, dtype=str)
    required = {'url', 'submission_time'}
    if not required.issubset(df.columns):
        raise ValueError(f'PhishTank CSV requires columns: {sorted(required)}; got {list(df.columns)}')
    if 'verified' in df:
        df = df.loc[df['verified'].astype(str).str.lower() == 'yes']
    if 'online' in df:
        df = df.loc[df['online'].astype(str).str.lower() == 'yes']
    df = df[['url', 'submission_time']].copy()
    df['timestamp'] = pd.to_datetime(df['submission_time'], errors='coerce', utc=True)
    df['domain'] = df['url'].map(host_domain)
    df = df.loc[df['domain'].ne('') & df['timestamp'].notna()].copy()
    bad = df[['domain', 'timestamp']].assign(label=1, source='PhishTank')
    benign_parts = []
    manifest = {'phish_sha256': sha256(phish), 'phishtank_file': str(phish), 'tranco_files': [], 'seed': opt.seed, 'caveat': 'PhishTank online-valid is a current-active snapshot, not a complete historical feed. Tranco rank does not prove safety.'}
    for item in opt.tranco:
        try:
            date_text, file_name = item.split(':', 1)
            day = pd.to_datetime(date_text, utc=True, errors='raise')
        except Exception as ex:
            raise ValueError(f'Invalid --tranco {item}; use YYYY-MM-DD:path/to/list.csv') from ex
        file_path = Path(file_name)
        domains = load_tranco_domains(file_path)
        subset = pd.Series(domains, dtype=str)
        if len(subset) > opt.benign_per_list:
            subset = subset.sample(n=opt.benign_per_list, random_state=opt.seed)
        benign_parts.append(pd.DataFrame({'domain': subset.to_list(), 'timestamp': day, 'label': 0, 'source': 'Tranco'}))
        manifest['tranco_files'].append({'file': str(file_path), 'list_date': date_text, 'sha256': sha256(file_path), 'sampled': len(subset)})
    good = pd.concat(benign_parts, ignore_index=True)
    # Conflicting domains are not trustworthy negative samples.
    conflict = set(bad['domain']) & set(good['domain'])
    good = good.loc[~good['domain'].isin(conflict)]
    combined = pd.concat([bad, good], ignore_index=True).sort_values('timestamp')
    # Keep first observation of any registrable domain, so no domain ever crosses splits.
    combined = combined.drop_duplicates(subset=['domain'], keep='first')
    combined = combined[['domain', 'timestamp', 'label', 'source']]
    out = Path(opt.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    combined['timestamp'] = combined['timestamp'].dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    combined.to_csv(out, index=False)
    manifest['dropped_conflicting_benign_domains'] = len(conflict)
    manifest['output_rows'] = len(combined)
    manifest['label_counts'] = {str(k): int(v) for k, v in combined['label'].value_counts().items()}
    (out.parent / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f'Saved {len(combined)} unique domains to {out}')
    print('Labels (1 phishing; 0 Tranco proxy):', manifest['label_counts'])
    print('IMPORTANT: store feed/list download dates and check their terms; do not visit phishing URLs.')


if __name__ == '__main__':
    main()
