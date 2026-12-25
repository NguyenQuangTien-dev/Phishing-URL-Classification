"""Phishing URL Classification — Export charts from saved real-data experiment results.

Reads existing local files only. Does NOT visit any URL, train a model,
or overwrite existing experiment metrics.

Windows / VS Code:
    python -m pip install matplotlib
    python 04_visualize.py

Optional:
    python 04_visualize.py --data data/processed/domains_3thang.csv \
        --metrics results/3thang/metrics.csv --out results/3thang/figures
"""
from __future__ import annotations

import argparse
from pathlib import Path
import textwrap

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def save(fig, path: Path) -> None:
    fig.tight_layout()
    fig.savefig(path, dpi=180, bbox_inches='tight')
    plt.close(fig)
    print(f'  Created: {path}')


def main() -> None:
    p = argparse.ArgumentParser(description='Phishing URL Classification - create research figures from local CSVs')
    p.add_argument('--data', default='data/processed/domains_3thang.csv')
    p.add_argument('--metrics', default='results/3thang/metrics.csv')
    p.add_argument('--out', default='results/3thang/figures')
    args = p.parse_args()
    data_path = Path(args.data)
    metrics_path = Path(args.metrics)
    out = Path(args.out)
    for file in (data_path, metrics_path):
        if not file.exists():
            raise SystemExit(f'ERROR: Cannot find {file}. Are you in Phishing_URL_Classification?')
    out.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(data_path)
    required_data = {'timestamp', 'label', 'domain'}
    if not required_data.issubset(df.columns):
        raise SystemExit(f'ERROR: {data_path} needs columns: {sorted(required_data)}')
    df['timestamp'] = pd.to_datetime(df['timestamp'], utc=True, errors='coerce')
    df['label'] = pd.to_numeric(df['label'], errors='coerce')
    if df['timestamp'].isna().any() or df['label'].isna().any():
        raise SystemExit('ERROR: Invalid timestamp or label in processed data')
    df['month'] = df['timestamp'].dt.strftime('%Y-%m')

    metrics = pd.read_csv(metrics_path)
    needed = {'model', 'seed', 'test.pr_auc', 'test_fpr',
              'test_recall_at_validation_1pct_fpr',
              'drift.test_early.pr_auc', 'drift.test_late.pr_auc'}
    missing = needed - set(metrics.columns)
    if missing:
        raise SystemExit(f'ERROR: metrics.csv missing: {sorted(missing)}')

    # Keep a single representative per model for comparison. Different LightGBM
    # seeds are not independent temporal/data-split replications.
    comparison = metrics.drop_duplicates(subset=['model'], keep='first').copy()
    comparison['name'] = comparison['model'].replace({'LogisticRegression_baseline': 'Logistic Regression'})
    labels = comparison['name'].tolist()
    x = np.arange(len(comparison))

    # 01 - Per-month class counts.
    counts = pd.crosstab(df['month'], df['label']).reindex(columns=[0, 1], fill_value=0)
    counts.columns = ['Tranco (proxy benign)', 'PhishTank phishing']
    fig, ax = plt.subplots(figsize=(9, 5))
    xmonths = np.arange(len(counts))
    width = .36
    ax.bar(xmonths - width / 2, counts.iloc[:, 0], width, label=counts.columns[0])
    ax.bar(xmonths + width / 2, counts.iloc[:, 1], width, label=counts.columns[1])
    ax.set_xticks(xmonths, counts.index.tolist())
    ax.set_ylabel('Number of domains')
    ax.set_title('Phishing URL Classification - Domain counts by month and source label')
    ax.legend(loc='best')
    ax.grid(axis='y', alpha=.2)
    save(fig, out / '01_so_luong_ten_mien_theo_thang.png')

    # 02 - Test PR-AUC.
    fig, ax = plt.subplots(figsize=(7, 4.5))
    v = comparison['test.pr_auc'].to_numpy(dtype=float)
    bars = ax.bar(labels, v)
    ax.bar_label(bars, fmt='%.4f', padding=3)
    ax.set_ylim(0, max(.8, np.max(v) * 1.18))
    ax.set_ylabel('Average precision / PR-AUC')
    ax.set_title('Phishing URL Classification - Test PR-AUC (same test split)')
    ax.grid(axis='y', alpha=.2)
    save(fig, out / '02_so_sanh_PR_AUC.png')

    # 03 - FPR: FPR 1% is a *target*, not a deployment guarantee.
    fig, ax = plt.subplots(figsize=(7, 4.5))
    fpr_pct = comparison['test_fpr'].to_numpy(dtype=float) * 100
    bars = ax.bar(labels, fpr_pct)
    ax.bar_label(bars, fmt='%.2f%%', padding=3)
    ax.axhline(1.0, linestyle='--', linewidth=1.5, label='FPR target = 1%')
    ax.set_ylim(0, max(1.6, float(np.max(fpr_pct) * 1.25)))
    ax.set_ylabel('Test false positive rate (%)')
    ax.set_title('Phishing URL Classification - Observed test FPR')
    ax.legend(loc='best')
    ax.grid(axis='y', alpha=.2)
    save(fig, out / '03_so_sanh_FPR.png')

    # 04 - Recall at threshold chosen on validation only.
    fig, ax = plt.subplots(figsize=(7, 4.5))
    recall_pct = comparison['test_recall_at_validation_1pct_fpr'].to_numpy(dtype=float) * 100
    bars = ax.bar(labels, recall_pct)
    ax.bar_label(bars, fmt='%.2f%%', padding=3)
    ax.set_ylim(0, max(45, float(np.max(recall_pct) * 1.25)))
    ax.set_ylabel('Test phishing recall (%)')
    ax.set_title('Phishing URL Classification - Recall at validation-selected threshold')
    ax.grid(axis='y', alpha=.2)
    save(fig, out / '04_so_sanh_Recall.png')

    # 05 - Descriptive half-test AP, NOT a causal drift result.
    fig, ax = plt.subplots(figsize=(8, 4.8))
    half_x = np.array([0, 1])
    for _, row in comparison.iterrows():
        ax.plot(half_x, [float(row['drift.test_early.pr_auc']),
                         float(row['drift.test_late.pr_auc'])], marker='o', linewidth=2,
                label=row['name'])
    ax.set_xticks(half_x, ['First half of Test', 'Second half of Test'])
    ax.set_ylim(0, 1)
    ax.set_ylabel('Average precision / PR-AUC')
    ax.set_title('Phishing URL Classification - Descriptive Test PR-AUC, not proven temporal drift')
    ax.legend(loc='best')
    ax.grid(axis='y', alpha=.2)
    save(fig, out / '05_PR_AUC_hai_nua_Test.png')

    # 06 - Show why label date is not comparable: Tranco timestamps are all
    # list snapshot dates, while PhishTank timestamps are submissions.
    tranco = df.loc[df['label'] == 0].copy()
    tranco_dates = tranco.groupby(tranco['timestamp'].dt.strftime('%Y-%m-%d')).size()
    fig, ax = plt.subplots(figsize=(8, 4.5))
    bars = ax.bar(tranco_dates.index.tolist(), tranco_dates.to_numpy())
    ax.bar_label(bars, padding=3)
    ax.set_ylabel('Number of Tranco proxy domains')
    ax.set_title('Phishing URL Classification - Tranco samples concentrated on list dates')
    ax.grid(axis='y', alpha=.2)
    save(fig, out / '06_ngay_danh_sach_Tranco.png')

    # Export a concise, machine-readable subset for the Word report.
    select = ['name', 'seed', 'validation.pr_auc', 'test.pr_auc', 'test_fpr',
              'test_recall_at_validation_1pct_fpr',
              'drift.test_early.pr_auc', 'drift.test_late.pr_auc']
    select = [c for c in select if c in comparison.columns]
    comparison[select].to_csv(out / 'bang_tom_tat_ket_qua.csv', index=False, encoding='utf-8-sig')
    note = textwrap.dedent('''\
    Phishing URL Classification - NOTES FOR RESEARCH REPORT
    ==================================
    1. PhishTank timestamp: original URL submission time. This data is a snapshot
       of URLs still online on download day, with survivorship/selection bias.
    2. Tranco timestamp: daily list date, NOT the date each domain became benign.
       Tranco domains are PROXY negatives, not guaranteed verified safe.
    3. Train/validation/test have no duplicated full domains in this pipeline;
       this does not rule out other leakages or source/time confounding.
    4. Changing LightGBM seeds on the same split is not independent replication.
    5. Test FPR is observed at a threshold fixed from validation data; 1% is a
       TARGET, not a guarantee that future deployment FPR will stay below 1%.
    6. Different class prevalence across time/test halves can change PR-AUC.
       Do not claim concept/data drift solely from the early/late PR-AUC chart.
    7. For defensible chronological evaluation, collect dated historical
       snapshots with comparable observation times for both classes, verify
       label quality, and report uncertainty intervals (e.g., bootstrap).
    8. Current starter model uses only domain text. It is NOT a full URL detector.
       It never requests the submitted URLs; do not open phishing links.
    ''')
    (out / 'GHI_CHU_HAN_CHE_THUC_NGHIEM.txt').write_text(note, encoding='utf-8')
    print(f'\nDONE: 6 PNG figures and 2 supporting files saved to {out}')
    print('IMPORTANT: Early/late Test figures are descriptive, NOT proof of temporal drift.')


if __name__ == '__main__':
    main()
