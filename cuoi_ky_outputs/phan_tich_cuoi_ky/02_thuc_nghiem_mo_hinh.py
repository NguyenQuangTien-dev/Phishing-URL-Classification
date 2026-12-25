"""Phishing URL Classification - Thuc nghiem cuoi ky: So sanh Logistic Regression va LightGBM (3 seed).

Quy tac nghiem ngat:
- Giu nguyen du lieu goc, KHONG ghi de 01_prepare.py, 02_train.py, best_model.joblib
  hay cac ket qua trong results/3thang/.
- Dung cung du lieu (data/processed/domains_3thang.csv), cung 13 dac trung tu vung
  (features.py), cung chia tap Train/Validation/Test, khong trung domain/eTLD+1.
- Chi chon nguong tren Validation voi FPR muc tieu 1% (khong nhin Test de chon nguong
  hay chon mo hinh).
- LightGBM bat bagging (subsample=0.8, subsample_freq=1) va feature subsampling
  (colsample_bytree=0.8) nhat quan cho ca so sanh chinh (seed=42) va phan tich
  do on dinh 3 seed (42, 43, 44), KHONG tron ket qua giua cac cau hinh khac nhau.

Chay tu thu muc goc Phishing_URL_Classification:
    .\\.venv\\Scripts\\python.exe cuoi_ky_outputs/phan_tich_cuoi_ky/02_thuc_nghiem_mo_hinh.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract
from lightgbm import LGBMClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from features import domain_features, host_domain  # noqa: E402

DATA_PATH = ROOT / "data" / "processed" / "domains_3thang.csv"
OUT_DIR = Path(__file__).resolve().parent / "ket_qua" / "mo_hinh"
EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

TRAIN_END = pd.Timestamp("2026-08-31T23:59:59Z")
VAL_END = pd.Timestamp("2026-09-30T23:59:59Z")
TARGET_VAL_FPR = 0.01
SEEDS_LGBM = (42, 43, 44)


def select_threshold_on_validation(y_val: np.ndarray, p_val: np.ndarray, target_fpr: float = 0.01) -> float:
    """Chon nguong bao thu chi dua tren cac mau am tinh cua tap Validation
    sao cho FPR(Validation) <= target_fpr.
    """
    neg = np.asarray(p_val, dtype=float)[np.asarray(y_val) == 0]
    if len(neg) == 0:
        raise ValueError("Tap Validation khong co mau am tinh.")
    max_fp = int(np.floor(target_fpr * len(neg)))
    ordered = np.sort(neg)
    if max_fp >= len(neg):
        return float("-inf")
    return float(np.nextafter(ordered[-(max_fp + 1)], np.inf))


def evaluate_predictions(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict:
    """Tinh day du 8 chi so va ma tran nham lan (TN, FP, FN, TP)."""
    y_true = np.asarray(y_true, dtype=int)
    scores = np.asarray(scores, dtype=float)
    y_pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    specificity = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "specificity": specificity,
        "fpr": fpr,
        "pr_auc": float(average_precision_score(y_true, scores)),
        "roc_auc": float(roc_auc_score(y_true, scores)),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def exploratory_test_halves(test_df: pd.DataFrame, scores: np.ndarray, threshold: float) -> dict:
    """Danh gia tham do tren nua dau / nua cuoi tap Test theo timestamp.
    Chi mang tinh mo ta (KHONG dung chon mo hinh va KHONG chung minh du doan theo thoi gian).
    """
    order = np.argsort(test_df["timestamp"].to_numpy())
    y_sorted = test_df["label"].to_numpy(dtype=int)[order]
    s_sorted = np.asarray(scores, dtype=float)[order]
    mid = len(order) // 2
    out = {}
    for label_part, sl in [("test_early", slice(0, mid)), ("test_late", slice(mid, None))]:
        yp = y_sorted[sl]
        sp = s_sorted[sl]
        res = evaluate_predictions(yp, sp, threshold)
        res["n"] = int(len(yp))
        res["phishing_count"] = int((yp == 1).sum())
        res["tranco_count"] = int((yp == 0).sum())
        res["phishing_ratio"] = float(yp.mean())
        out[label_part] = res
    return out


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(DATA_PATH, dtype={"domain": "string", "source": "string"})
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="raise")
    df["label"] = pd.to_numeric(df["label"], errors="raise").astype(int)
    df = df.sort_values("timestamp").reset_index(drop=True)

    # Kiem tra lai khong trung ten mien / eTLD+1 truoc khi huan luyen
    df["etld1"] = df["domain"].map(lambda d: EXTRACT(host_domain(d)).top_domain_under_public_suffix or host_domain(d))
    train = df.loc[df["timestamp"] <= TRAIN_END].copy().reset_index(drop=True)
    val = df.loc[(df["timestamp"] > TRAIN_END) & (df["timestamp"] <= VAL_END)].copy().reset_index(drop=True)
    test = df.loc[df["timestamp"] > VAL_END].copy().reset_index(drop=True)

    assert len(set(train["domain"]) & set(val["domain"])) == 0
    assert len(set(train["domain"]) & set(test["domain"])) == 0
    assert len(set(val["domain"]) & set(test["domain"])) == 0
    assert len(set(train["etld1"]) & set(val["etld1"])) == 0
    assert len(set(train["etld1"]) & set(test["etld1"])) == 0
    assert len(set(val["etld1"]) & set(test["etld1"])) == 0

    x_train = pd.DataFrame([domain_features(d) for d in train["domain"]])
    feature_cols = list(x_train.columns)
    x_val = pd.DataFrame([domain_features(d) for d in val["domain"]])[feature_cols]
    x_test = pd.DataFrame([domain_features(d) for d in test["domain"]])[feature_cols]

    y_train = train["label"].to_numpy(dtype=int)
    y_val = val["label"].to_numpy(dtype=int)
    y_test = test["label"].to_numpy(dtype=int)

    # 1. Logistic Regression (Baseline)
    lr_model = make_pipeline(
        StandardScaler(),
        LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
    )
    lr_model.fit(x_train, y_train)
    lr_pval = lr_model.predict_proba(x_val)[:, 1]
    lr_ptest = lr_model.predict_proba(x_test)[:, 1]
    lr_thr = select_threshold_on_validation(y_val, lr_pval, TARGET_VAL_FPR)
    lr_val_metrics = evaluate_predictions(y_val, lr_pval, lr_thr)
    lr_test_metrics = evaluate_predictions(y_test, lr_ptest, lr_thr)
    lr_halves = exploratory_test_halves(test, lr_ptest, lr_thr)

    lr_coefs = pd.DataFrame(
        {
            "feature": feature_cols,
            "standardized_coef": lr_model.named_steps["logisticregression"].coef_[0],
            "abs_coef": np.abs(lr_model.named_steps["logisticregression"].coef_[0]),
        }
    ).sort_values("abs_coef", ascending=False)
    lr_coefs.to_csv(OUT_DIR / "he_so_logistic_regression.csv", index=False, encoding="utf-8-sig")

    # 2. LightGBM (Mo hinh chinh - co bagging & feature subsampling cho ca 3 seed)
    lgbm_runs = []
    lgbm_test_scores_by_seed = {}
    lgbm_val_scores_by_seed = {}
    gain_importances = []
    split_importances = []

    for seed in SEEDS_LGBM:
        lgbm_model = LGBMClassifier(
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
        lgbm_model.fit(x_train, y_train)
        pval = lgbm_model.predict_proba(x_val)[:, 1]
        ptest = lgbm_model.predict_proba(x_test)[:, 1]
        thr = select_threshold_on_validation(y_val, pval, TARGET_VAL_FPR)
        val_m = evaluate_predictions(y_val, pval, thr)
        test_m = evaluate_predictions(y_test, ptest, thr)
        halves_m = exploratory_test_halves(test, ptest, thr)

        lgbm_val_scores_by_seed[seed] = pval
        lgbm_test_scores_by_seed[seed] = ptest
        gain_importances.append(lgbm_model.booster_.feature_importance(importance_type="gain"))
        split_importances.append(lgbm_model.booster_.feature_importance(importance_type="split"))

        lgbm_runs.append(
            {
                "model": "LightGBM",
                "config": "subsample=0.80, subsample_freq=1, colsample_bytree=0.80",
                "seed": seed,
                "threshold_val": thr,
                "validation": val_m,
                "test": test_m,
                "exploratory_test_halves": halves_m,
            }
        )

    # Feature importance LightGBM (seed 42 va trung binh 3 seed)
    gain_arr = np.vstack(gain_importances)
    split_arr = np.vstack(split_importances)
    fi_df = pd.DataFrame(
        {
            "feature": feature_cols,
            "gain_seed42": gain_arr[0],
            "gain_mean_3seed": gain_arr.mean(axis=0),
            "gain_std_3seed": gain_arr.std(axis=0, ddof=1),
            "split_seed42": split_arr[0],
            "split_mean_3seed": split_arr.mean(axis=0),
        }
    ).sort_values("gain_mean_3seed", ascending=False)
    fi_df.to_csv(OUT_DIR / "muc_do_quan_trong_dac_trung_lgbm.csv", index=False, encoding="utf-8-sig")

    # Luu bang so sanh chinh: Logistic Regression (seed=42) vs LightGBM (seed=42, cung cau hinh)
    lgbm_s42 = lgbm_runs[0]
    comparison_rows = []
    for label_name, seed, thr, val_m, test_m in [
        ("Logistic Regression (Baseline)", 42, lr_thr, lr_val_metrics, lr_test_metrics),
        ("LightGBM (Main, bagging+subsampling)", 42, lgbm_s42["threshold_val"], lgbm_s42["validation"], lgbm_s42["test"]),
    ]:
        row = {
            "model": label_name,
            "seed": seed,
            "threshold_val": thr,
            "val_fpr": val_m["fpr"],
            "val_recall": val_m["recall"],
            "val_pr_auc": val_m["pr_auc"],
            "val_roc_auc": val_m["roc_auc"],
            "test_accuracy": test_m["accuracy"],
            "test_precision": test_m["precision"],
            "test_recall": test_m["recall"],
            "test_f1_score": test_m["f1_score"],
            "test_specificity": test_m["specificity"],
            "test_fpr": test_m["fpr"],
            "test_pr_auc": test_m["pr_auc"],
            "test_roc_auc": test_m["roc_auc"],
            "test_tn": test_m["tn"],
            "test_fp": test_m["fp"],
            "test_fn": test_m["fn"],
            "test_tp": test_m["tp"],
        }
        comparison_rows.append(row)
    comp_df = pd.DataFrame(comparison_rows)
    comp_df.to_csv(OUT_DIR / "bang_so_sanh_lr_va_lgbm.csv", index=False, encoding="utf-8-sig")

    # Luu ma tran nham lan rieng cho tung mo hinh (tren Test va Validation)
    cm_rows = []
    for model_name, seed, split_name, m in [
        ("Logistic Regression", 42, "validation", lr_val_metrics),
        ("Logistic Regression", 42, "test", lr_test_metrics),
        ("LightGBM", 42, "validation", lgbm_s42["validation"]),
        ("LightGBM", 42, "test", lgbm_s42["test"]),
        ("LightGBM", 43, "test", lgbm_runs[1]["test"]),
        ("LightGBM", 44, "test", lgbm_runs[2]["test"]),
    ]:
        cm_rows.append(
            {
                "model": model_name,
                "seed": seed,
                "split": split_name,
                "TN": m["tn"],
                "FP": m["fp"],
                "FN": m["fn"],
                "TP": m["tp"],
            }
        )
    pd.DataFrame(cm_rows).to_csv(OUT_DIR / "ma_tran_nham_lan_cac_mo_hinh.csv", index=False, encoding="utf-8-sig")

    # Bang ket qua LightGBM qua 3 seed (42, 43, 44)
    seed_rows = []
    for run in lgbm_runs:
        vm = run["validation"]
        tm = run["test"]
        seed_rows.append(
            {
                "seed": run["seed"],
                "threshold_val": run["threshold_val"],
                "val_fpr": vm["fpr"],
                "val_pr_auc": vm["pr_auc"],
                "val_roc_auc": vm["roc_auc"],
                "test_accuracy": tm["accuracy"],
                "test_precision": tm["precision"],
                "test_recall": tm["recall"],
                "test_f1_score": tm["f1_score"],
                "test_specificity": tm["specificity"],
                "test_fpr": tm["fpr"],
                "test_pr_auc": tm["pr_auc"],
                "test_roc_auc": tm["roc_auc"],
                "test_tn": tm["tn"],
                "test_fp": tm["fp"],
                "test_fn": tm["fn"],
                "test_tp": tm["tp"],
            }
        )
    seed_df = pd.DataFrame(seed_rows)
    seed_df.to_csv(OUT_DIR / "bang_on_dinh_lightgbm_3_seed.csv", index=False, encoding="utf-8-sig")

    # Tinh Mean va Sample Std (ddof=1) cho 3 seed
    stat_cols = [
        "threshold_val",
        "val_fpr",
        "val_pr_auc",
        "val_roc_auc",
        "test_accuracy",
        "test_precision",
        "test_recall",
        "test_f1_score",
        "test_specificity",
        "test_fpr",
        "test_pr_auc",
        "test_roc_auc",
        "test_tn",
        "test_fp",
        "test_fn",
        "test_tp",
    ]
    seed_summary_rows = []
    seed_summary_dict = {}
    for col in stat_cols:
        vals = seed_df[col].astype(float)
        entry = {
            "metric": col,
            "mean": float(vals.mean()),
            "std_sample": float(vals.std(ddof=1)),
            "min": float(vals.min()),
            "max": float(vals.max()),
        }
        seed_summary_rows.append(entry)
        seed_summary_dict[col] = {k: v for k, v in entry.items() if k != "metric"}
    pd.DataFrame(seed_summary_rows).to_csv(
        OUT_DIR / "thong_ke_3_seed_lightgbm.csv", index=False, encoding="utf-8-sig"
    )

    # Luu du bao tren tap Test de ve duong cong PR, ROC va phan tich loi/thoi gian
    test_pred_df = pd.DataFrame(
        {
            "domain": test["domain"],
            "timestamp": test["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "date": test["timestamp"].dt.strftime("%Y-%m-%d"),
            "source": test["source"],
            "label": y_test,
            "score_lr_seed42": lr_ptest,
            "pred_lr_seed42": (lr_ptest >= lr_thr).astype(int),
            "score_lgbm_seed42": lgbm_test_scores_by_seed[42],
            "pred_lgbm_seed42": (lgbm_test_scores_by_seed[42] >= lgbm_runs[0]["threshold_val"]).astype(int),
            "score_lgbm_seed43": lgbm_test_scores_by_seed[43],
            "pred_lgbm_seed43": (lgbm_test_scores_by_seed[43] >= lgbm_runs[1]["threshold_val"]).astype(int),
            "score_lgbm_seed44": lgbm_test_scores_by_seed[44],
            "pred_lgbm_seed44": (lgbm_test_scores_by_seed[44] >= lgbm_runs[2]["threshold_val"]).astype(int),
        }
    )
    test_pred_df.to_csv(OUT_DIR / "du_bao_tap_test.csv", index=False, encoding="utf-8-sig")

    # Phan tich tham do Recall PhishTank theo ngay trong thang 10/2026 (chi lop phishing=1)
    phish_test = test_pred_df.loc[test_pred_df["label"] == 1].copy()
    daily_phish = (
        phish_test.groupby("date", as_index=False)
        .agg(
            n_phishing=("label", "size"),
            lr_detected=("pred_lr_seed42", "sum"),
            lgbm_detected=("pred_lgbm_seed42", "sum"),
            lr_mean_score=("score_lr_seed42", "mean"),
            lgbm_mean_score=("score_lgbm_seed42", "mean"),
        )
        .sort_values("date")
    )
    daily_phish["lr_recall"] = daily_phish["lr_detected"] / daily_phish["n_phishing"]
    daily_phish["lgbm_recall"] = daily_phish["lgbm_detected"] / daily_phish["n_phishing"]
    daily_phish.to_csv(OUT_DIR / "recall_phishing_theo_ngay_test.csv", index=False, encoding="utf-8-sig")

    # Luu JSON tong hop day du
    full_json = {
        "experiment_note": (
            "Danh gia tham do tren bo du lieu hien co domains_3thang.csv (12,550 mau). "
            "Khong tuyen bo giai quyet hoan toan Temporal Leakage do khac biet ban chat moc thoi gian "
            "giua PhishTank submission_time (snapshot thang 10/2026) va Tranco list_date."
        ),
        "data_path": "data/processed/domains_3thang.csv",
        "features": feature_cols,
        "split_sizes": {
            "train": {"n": int(len(train)), "pos": int(y_train.sum()), "neg": int((y_train == 0).sum())},
            "validation": {"n": int(len(val)), "pos": int(y_val.sum()), "neg": int((y_val == 0).sum())},
            "test": {"n": int(len(test)), "pos": int(y_test.sum()), "neg": int((y_test == 0).sum())},
        },
        "threshold_rule": "Chon nguong duy nhat tren Validation negatives sao cho Validation FPR <= 1.0%",
        "logistic_regression_baseline": {
            "seed": 42,
            "hyperparameters": {"max_iter": 1000, "class_weight": "balanced", "scaler": "StandardScaler"},
            "threshold_val": lr_thr,
            "validation": lr_val_metrics,
            "test": lr_test_metrics,
            "exploratory_test_halves": lr_halves,
        },
        "lightgbm_main_3_seeds": {
            "note": (
                "Ba lan huan luyen LightGBM tren cung 1 tap chia du lieu voi bagging (subsample=0.8, subsample_freq=1) "
                "va feature subsampling (colsample_bytree=0.8) o cac seed 42, 43, 44. "
                "Day KHONG phai 3 tap Test doc lap."
            ),
            "hyperparameters": {
                "n_estimators": 220,
                "learning_rate": 0.05,
                "num_leaves": 15,
                "max_depth": 6,
                "class_weight": "balanced",
                "subsample": 0.80,
                "subsample_freq": 1,
                "colsample_bytree": 0.80,
            },
            "runs": lgbm_runs,
            "summary_3_seeds": seed_summary_dict,
        },
    }
    (OUT_DIR / "ket_qua_thuc_nghiem_day_du.json").write_text(
        json.dumps(full_json, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # In tom tat ro rang ra terminal
    print("Phishing URL Classification - KET QUA THUC NGHIEM CUOI KY (KHONG GHI DE FILE CU)")
    print("=" * 78)
    print(f"Split: Train={len(train)} | Validation={len(val)} | Test={len(test)} | Domain/eTLD+1 overlap=0")
    print("\n1. SO SANH TREN TAP TEST (Nguong chon tren Validation voi FPR muc tieu <= 1%):")
    for _, r in comp_df.iterrows():
        print(
            f"  - {r['model']:38s} | Acc={r['test_accuracy']:.4f} | Prec={r['test_precision']:.4f} "
            f"| Rec={r['test_recall']:.4f} | F1={r['test_f1_score']:.4f} | Spec={r['test_specificity']:.4f} "
            f"| FPR={r['test_fpr']:.4f} | PR-AUC={r['test_pr_auc']:.5f} | ROC-AUC={r['test_roc_auc']:.5f}"
        )
        print(
            f"    CM(Test): TN={int(r['test_tn'])}, FP={int(r['test_fp'])}, "
            f"FN={int(r['test_fn'])}, TP={int(r['test_tp'])} | Thr(Val)={r['threshold_val']:.6f} (Val FPR={r['val_fpr']:.4%})"
        )
    print("\n2. DO ON DINH LIGHTGBM QUA 3 SEED (42, 43, 44 - cung split, bat bagging+subsampling):")
    for _, r in seed_df.iterrows():
        print(
            f"  - Seed {int(r['seed'])}: PR-AUC={r['test_pr_auc']:.5f} | ROC-AUC={r['test_roc_auc']:.5f} "
            f"| Acc={r['test_accuracy']:.4f} | Prec={r['test_precision']:.4f} | Rec={r['test_recall']:.4f} "
            f"| F1={r['test_f1_score']:.4f} | FPR={r['test_fpr']:.4%} | FP={int(r['test_fp'])}, FN={int(r['test_fn'])}"
        )
    print("\n  Trung binh +/- Do lech chuan mau (ddof=1):")
    for k in ["test_pr_auc", "test_roc_auc", "test_accuracy", "test_precision", "test_recall", "test_f1_score", "test_specificity", "test_fpr"]:
        s = seed_summary_dict[k]
        print(f"    * {k:18s}: {s['mean']:.5f} +/- {s['std_sample']:.5f} (min={s['min']:.5f}, max={s['max']:.5f})")
    print(f"\nDa luu toan bo ket qua tai: {OUT_DIR}")


if __name__ == "__main__":
    main()
