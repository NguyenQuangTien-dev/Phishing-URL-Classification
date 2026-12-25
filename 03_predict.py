"""Offline domain-level predictor. It does not visit the URL."""
import argparse
from pathlib import Path
import joblib
import pandas as pd
from features import domain_features, host_domain


def main():
    a = argparse.ArgumentParser()
    a.add_argument('url', help='URL or domain for offline lexical assessment')
    a.add_argument('--model', default='results/best_model.joblib')
    opt = a.parse_args()
    bundle = joblib.load(Path(opt.model))  # load only trusted model artifacts
    domain = host_domain(opt.url)
    if not domain:
        raise ValueError('Could not parse domain')
    features = pd.DataFrame([domain_features(domain)])[bundle['columns']]
    p = float(bundle['model'].predict_proba(features)[:, 1][0])
    decision = 'CO DAU HIEU NGUY CO' if p >= bundle['threshold'] else 'CHUA PHAT HIEN NGUY CO QUA NGUONG'
    print(f'Domain: {domain}')
    print(f'Score: {p:.4f} | Threshold: {bundle["threshold"]:.4f}')
    print(f'Result: {decision}')
    print('Warning: This is a research model, NOT a guarantee of safety. URLs are never opened.')


if __name__ == '__main__':
    main()
