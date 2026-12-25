"""Phishing URL Classification - Ba lan huan luyen LightGBM co lay mau ngau nhien.

Chay tai thu muc goc Phishing_URL_Classification:
    python 08_thu_nghiem_3_seed.py

Thiet ke: cung mot phep chia theo moc thoi gian, 3 seed [42,43,44],
bagging va feature subsampling duoc bat de seed co the anh huong den mo hinh.
Nguong duoc chon CHI tren Validation, khong lua chon theo Test.
Chi luu bang ket qua; KHONG ghi de best_model.joblib cua website.

GIOI HAN: day la 3 lan train tren cung mot dataset/split, KHONG phai
3 tap test doc lap va KHONG khac phuc duoc temporal/selection bias
cua PhishTank snapshot va danh sach Tranco.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score
from lightgbm import LGBMClassifier
from features import domain_features


def threshold_from_validation(y_valid, scores, target_fpr=0.01):
    negatives = np.asarray(scores)[np.asarray(y_valid) == 0]
    if not len(negatives):
        raise ValueError("Tap Validation khong co nhan 0")
    max_fp = int(np.floor(target_fpr * len(negatives)))
    sorted_neg = np.sort(negatives)
    # strict-boundary threshold: allow at most max_fp on Validation
    if max_fp >= len(negatives):
        return float("-inf")
    return float(np.nextafter(sorted_neg[-(max_fp + 1)], np.inf))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="data/processed/domains_3thang.csv")
    parser.add_argument("--out", default="results/3thang/seed_stability")
    args = parser.parse_args()
    output = Path(args.out)
    output.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(args.data)
    required = {"domain", "timestamp", "label"}
    if not required.issubset(df.columns):
        raise ValueError(f"Thieu cot: {sorted(required - set(df.columns))}")
    if df["domain"].isna().any() or df["timestamp"].isna().any():
        raise ValueError("Du lieu co domain/timestamp rong")
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="raise")
    if df["domain"].duplicated().any():
        raise ValueError("Co domain trung, can xu ly truoc khi huan luyen")
    train_end = pd.Timestamp("2026-08-31T23:59:59Z")
    val_end = pd.Timestamp("2026-09-30T23:59:59Z")
    train = df.loc[df.timestamp <= train_end].copy()
    valid = df.loc[(df.timestamp > train_end) & (df.timestamp <= val_end)].copy()
    test = df.loc[df.timestamp > val_end].copy()
    if not all(set(s.label) == {0, 1} for s in (train, valid, test)):
        raise ValueError("Moi tap can co du nhan 0 va 1")
    if (set(train.domain) & set(valid.domain)) or (set(train.domain) & set(test.domain)) or (set(valid.domain) & set(test.domain)):
        raise ValueError("PHAT HIEN DOMAIN LEAKAGE giua cac tap")

    x_train = pd.DataFrame([domain_features(d) for d in train.domain])
    cols = list(x_train.columns)
    x_valid = pd.DataFrame([domain_features(d) for d in valid.domain])[cols]
    x_test = pd.DataFrame([domain_features(d) for d in test.domain])[cols]
    y_train = train.label.to_numpy(dtype=int)
    y_valid = valid.label.to_numpy(dtype=int)
    y_test = test.label.to_numpy(dtype=int)

    print(f"Train={len(train)} | Validation={len(valid)} | Test={len(test)}")
    print("Domain overlap: 0 (PASS)")
    rows = []
    for seed in (42, 43, 44):
        model = LGBMClassifier(
            n_estimators=220,
            learning_rate=0.05,
            num_leaves=15,
            max_depth=6,
            class_weight="balanced",
            subsample=0.80,
            subsample_freq=1,
            colsample_bytree=0.80,
            random_state=seed,
            verbosity=-1,
            n_jobs=2,
        )
        model.fit(x_train, y_train)
        score_valid = model.predict_proba(x_valid)[:, 1]
        score_test = model.predict_proba(x_test)[:, 1]
        threshold = threshold_from_validation(y_valid, score_valid, 0.01)
        val_pred = score_valid >= threshold
        test_pred = score_test >= threshold
        val_neg = y_valid == 0
        test_neg, test_pos = y_test == 0, y_test == 1
        row = {
            "seed": seed,
            "validation_pr_auc": float(average_precision_score(y_valid, score_valid)),
            "test_pr_auc": float(average_precision_score(y_test, score_test)),
            "test_roc_auc": float(roc_auc_score(y_test, score_test)),
            "threshold_selected_on_validation": threshold,
            "validation_fpr": float(np.mean(val_pred[val_neg])),
            "test_fpr": float(np.mean(test_pred[test_neg])),
            "test_recall": float(np.mean(test_pred[test_pos])),
            "test_fp": int(np.sum(test_pred[test_neg])),
            "test_fn": int(np.sum(~test_pred[test_pos])),
            "n_train": len(train),
            "n_validation": len(valid),
            "n_test": len(test),
        }
        rows.append(row)
        print(f"Seed {seed}: val PR-AUC={row['validation_pr_auc']:.5f} | "
              f"test PR-AUC={row['test_pr_auc']:.5f} | "
              f"Test FPR={row['test_fpr']:.2%} | Recall={row['test_recall']:.2%}")

    frame = pd.DataFrame(rows)
    frame.to_csv(output / "ket_qua_3_seed.csv", index=False, encoding="utf-8-sig")
    summary = {}
    for metric in ("validation_pr_auc", "test_pr_auc", "test_roc_auc", "test_fpr", "test_recall"):
        summary[metric] = {
            "mean": float(frame[metric].mean()),
            "std_sample": float(frame[metric].std(ddof=1)),
            "min": float(frame[metric].min()),
            "max": float(frame[metric].max()),
        }
    (output / "thong_ke_3_seed.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    caveats = (
        "Phishing URL Classification - Ghi chu 3 lan huan luyen LightGBM\n"
        "- Moi lan su dung cung du lieu va chia tap theo thang 08/09/10-2026.\n"
        "- Co bat subsample=0.8, subsample_freq=1 va colsample_bytree=0.8 nen seed anh huong den viec lay mau.\n"
        "- Nguong moi lan duoc chon tren Validation voi FPR muc tieu 1%; Test khong dung de chon nguong.\n"
        "- Day khong phai 3 bo Test doc lap, va khong giai quyet sai lech moc thoi gian giua PhishTank/Tranco.\n"
        "- Khong chon mo hinh dua vao chi so Test; ket qua chi mo ta do on dinh tren split hien tai.\n"
        "- Khong ghi de mo hinh best_model.joblib cua website.\n"
    )
    (output / "GHI_CHU.txt").write_text(caveats, encoding="utf-8")
    print(f"DA LUU ket qua tai: {output}")
    print("Khong thay doi mo hinh/website dang chay.")


if __name__ == "__main__":
    main()
