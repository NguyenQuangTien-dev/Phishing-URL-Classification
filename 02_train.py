"""Domain-leakage-free chronological evaluation; no online URL requests."""
import argparse
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import average_precision_score, roc_auc_score
from features import domain_features


def score_at_low_fpr(yval, pval, ytest, ptest, target=0.01):
    """Choose the conservative threshold on validation negatives only."""
    neg = np.asarray(pval)[np.asarray(yval) == 0]
    if not len(neg):
        raise ValueError('Validation has no benign samples')
    max_fp = int(np.floor(target * len(neg)))
    ordered = np.sort(neg)
    if max_fp >= len(neg):
        threshold = float('-inf')
    else:
        threshold = float(np.nextafter(ordered[-(max_fp + 1)], np.inf))
    val_fpr = float(np.mean(neg >= threshold))
    test_neg = np.asarray(ptest)[np.asarray(ytest) == 0]
    test_pos = np.asarray(ptest)[np.asarray(ytest) == 1]
    return threshold, val_fpr, float(np.mean(test_neg >= threshold)), float(np.mean(test_pos >= threshold))


def metrics(y, scores):
    return {'pr_auc': round(float(average_precision_score(y, scores)), 5),
            'roc_auc': round(float(roc_auc_score(y, scores)), 5)}


def main():
    a = argparse.ArgumentParser()
    a.add_argument('--data', default='data/processed/domains.csv')
    a.add_argument('--train-end', required=True, help='YYYY-MM-DD end of training period')
    a.add_argument('--val-end', required=True, help='YYYY-MM-DD end of validation period')
    a.add_argument('--out', default='results')
    opt = a.parse_args()
    out = Path(opt.out)
    out.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(opt.data)
    if not {'domain', 'timestamp', 'label'}.issubset(df):
        raise ValueError('Expected columns: domain,timestamp,label')
    df['timestamp'] = pd.to_datetime(df['timestamp'], utc=True)
    df = df.drop_duplicates(subset=['domain'], keep='first').sort_values('timestamp')
    train_end = pd.to_datetime(opt.train_end + 'T23:59:59Z', utc=True)
    val_end = pd.to_datetime(opt.val_end + 'T23:59:59Z', utc=True)
    if val_end <= train_end:
        raise ValueError('--val-end must be strictly later than --train-end')
    train = df[df.timestamp <= train_end].copy()
    val = df[(df.timestamp > train_end) & (df.timestamp <= val_end)].copy()
    test = df[df.timestamp > val_end].copy()
    for name, split in [('train', train), ('validation', val), ('test', test)]:
        labels = split.label.value_counts().to_dict()
        print(f'{name}: {len(split)} rows, labels={labels}')
        if set(split.label.unique()) != {0, 1}:
            raise ValueError(f'{name} requires positive and negative examples; collect more dated snapshots')
    assert not (set(train.domain) & set(val.domain))
    assert not (set(train.domain) & set(test.domain))
    assert not (set(val.domain) & set(test.domain))
    print('No domain overlap between train/validation/test: PASS')
    x_train = pd.DataFrame([domain_features(d) for d in train.domain]).reset_index(drop=True)
    columns = list(x_train.columns)
    x_val = pd.DataFrame([domain_features(d) for d in val.domain])[columns]
    x_test = pd.DataFrame([domain_features(d) for d in test.domain])[columns]
    y_train, y_val, y_test = train.label.to_numpy(), val.label.to_numpy(), test.label.to_numpy()
    methods = []
    methods.append(('LogisticRegression_baseline', 42,
                    make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight='balanced', random_state=42))))
    try:
        from lightgbm import LGBMClassifier
        for seed in [42, 43, 44]:
            methods.append(('LightGBM', seed, LGBMClassifier(n_estimators=220, learning_rate=.05,
                            num_leaves=15, max_depth=6, class_weight='balanced',
                            random_state=seed, verbosity=-1, n_jobs=2)))
    except ImportError:
        print('LightGBM unavailable: install it with: pip install lightgbm')
    results = []
    best = None
    for name, seed, model in methods:
        model.fit(x_train, y_train)
        pv = model.predict_proba(x_val)[:, 1]
        pt = model.predict_proba(x_test)[:, 1]
        threshold, fpr_val, fpr_test, recall_test = score_at_low_fpr(y_val, pv, y_test, pt)
        rec = {'model': name, 'seed': seed, 'validation': metrics(y_val, pv), 'test': metrics(y_test, pt),
               'threshold_val': threshold, 'val_fpr': fpr_val, 'test_fpr': fpr_test,
               'test_recall_at_validation_1pct_fpr': recall_test,
               'n_train': len(train), 'n_val': len(val), 'n_test': len(test)}
        # Test drift: chronological halves (descriptive only, not used in model selection)
        sort_idx = np.argsort(test.timestamp.to_numpy())
        halfway = len(sort_idx) // 2
        drift = {}
        for title, positions in [('test_early', sort_idx[:halfway]), ('test_late', sort_idx[halfway:])]:
            if len(set(y_test[positions])) == 2:
                drift[title] = metrics(y_test[positions], pt[positions])
            else:
                drift[title] = {'note': 'Insufficient both classes to estimate PR-AUC'}
        rec['drift'] = drift
        results.append(rec)
        print(name, seed, '| Test PR-AUC:', rec['test']['pr_auc'], '| Test FPR:', round(fpr_test, 4), '| Recall:', round(recall_test, 4))
        # Selection uses validation PR-AUC only. Test is not used to choose a model.
        val_ap = average_precision_score(y_val, pv)
        if best is None or val_ap > best[0]:
            best = (val_ap, model, columns, threshold, name, seed)
    joblib.dump({'model': best[1], 'columns': best[2], 'threshold': best[3], 'type': best[4], 'seed': best[5]}, out / 'best_model.joblib')
    (out / 'metrics.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
    pd.json_normalize(results).to_csv(out / 'metrics.csv', index=False)
    (out / 'split_statistics.json').write_text(json.dumps({
        name: {'n': len(data), 'positive': int((data.label == 1).sum()), 'negative': int((data.label == 0).sum())}
        for name, data in [('train', train), ('validation', val), ('test', test)]}, indent=2), encoding='utf-8')
    print(f'Artifacts saved to {out}/. Threshold selected on validation, never test.')
    if len(val[val.label == 0]) < 100:
        print('WARNING: <100 validation benign examples; 1% FPR estimate is unstable.')


if __name__ == '__main__':
    main()
