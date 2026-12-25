"""Phishing URL Classification - Tao toan bo bieu do minh hoa PNG (300 DPI) tu so lieu thuc nghiem vua chay.

Tat ca so lieu deu doc truc tiep tu ket qua cua:
  - 01_kiem_toan_du_lieu_va_leakage.py
  - 02_thuc_nghiem_mo_hinh.py
  - results/bai_bao_goc/doi_chieu_so_lieu_cong_bo/ (cho hinh doi chieu bai bao goc)

Chay tu thu muc goc Phishing_URL_Classification:
    .\\.venv\\Scripts\\python.exe cuoi_ky_outputs/phan_tich_cuoi_ky/03_ve_bieu_do.py
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve, roc_curve

BASE_DIR = Path(__file__).resolve().parent
ROOT = BASE_DIR.parents[1]
AUDIT_DIR = BASE_DIR / "ket_qua" / "audit"
MODEL_DIR = BASE_DIR / "ket_qua" / "mo_hinh"
PAPER_DIR = ROOT / "results" / "bai_bao_goc" / "doi_chieu_so_lieu_cong_bo"
FIG_DIR = BASE_DIR / "bieu_do"

# Cau hinh phong cach hoc thuat sach, phu hop dua vao PowerPoint
plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 10.5,
        "axes.titlesize": 12.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 11,
        "axes.edgecolor": "#4B5563",
        "axes.linewidth": 0.9,
        "xtick.color": "#1F2937",
        "ytick.color": "#1F2937",
        "legend.frameon": True,
        "legend.facecolor": "white",
        "legend.edgecolor": "#D1D5DB",
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.dpi": 300,
    }
)

NAVY = "#1B365D"
TEAL = "#1F7A8C"
AMBER = "#C86D2D"
SLATE = "#64748B"
RED_ACCENT = "#B91C1C"
LIGHT_BG = "#F8FAFC"


def add_source_footer(fig: plt.Figure, text: str) -> None:
    fig.text(
        0.5,
        0.01,
        text,
        ha="center",
        va="bottom",
        fontsize=8.5,
        color="#4B5563",
        style="italic",
    )


def plot_01_data_distribution(split_df: pd.DataFrame) -> None:
    fig, ax = plt.subplots(figsize=(9.5, 5.6))
    labels = ["Train\n(Tháng 08/2026)", "Validation\n(Tháng 09/2026)", "Test\n(01–15/10/2026)"]
    x = np.arange(len(labels))
    w = 0.36

    phish = split_df["phishing_1"].to_numpy()
    tranco = split_df["tranco_proxy_0"].to_numpy()
    totals = split_df["total"].to_numpy()
    ratios = split_df["phishing_ratio_pct"].to_numpy()

    b1 = ax.bar(x - w / 2, tranco, width=w, label="Tranco proxy (Nhãn 0)", color=NAVY, edgecolor="white")
    b2 = ax.bar(x + w / 2, phish, width=w, label="PhishTank (Nhãn 1 - Phishing)", color=AMBER, edgecolor="white")

    for rect in b1:
        h = rect.get_height()
        ax.text(rect.get_x() + rect.get_width() / 2, h + 55, f"{int(h):,}", ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=NAVY)
    for rect, pct in zip(b2, ratios):
        h = rect.get_height()
        ax.text(rect.get_x() + rect.get_width() / 2, h + 55, f"{int(h):,}\n({pct:.1f}%)", ha="center", va="bottom", fontsize=9.2, fontweight="bold", color=AMBER)

    for i, tot in enumerate(totals):
        ax.text(i, max(tranco[i], phish[i]) + 430, f"Tổng: {int(tot):,} mẫu", ha="center", va="bottom", fontsize=9.8, fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.25", facecolor="#EEF2F7", edgecolor="#CBD5E1"))

    ax.set_title("Phân bố dữ liệu theo tập Train / Validation / Test (Tổng 12.550 tên miền)", pad=28)
    ax.set_ylabel("Số lượng tên miền duy nhất (mẫu)")
    ax.set_xlabel("Tập dữ liệu (chia theo mốc thời gian, 0 tên miền trùng eTLD+1)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 3950)
    ax.yaxis.grid(True, linestyle="--", alpha=0.45, color="#9CA3AF")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.00), ncol=2, fontsize=9.8, frameon=True)

    add_source_footer(
        fig,
        "Nguồn dữ liệu: data/processed/domains_3thang.csv (PhishTank snapshot tháng 10/2026 + 3 danh sách Tranco 15/08, 15/09, 14/10/2026).",
    )
    fig.tight_layout(rect=[0, 0.04, 1, 1])
    fig.savefig(FIG_DIR / "01_phan_bo_du_lieu_train_val_test.png")
    plt.close(fig)


def plot_02_model_comparison(comp_df: pd.DataFrame) -> None:
    metrics_map = [
        ("test_pr_auc", "PR-AUC"),
        ("test_roc_auc", "ROC-AUC"),
        ("test_precision", "Precision"),
        ("test_recall", "Recall"),
        ("test_f1_score", "F1-score"),
    ]
    lr_row = comp_df.iloc[0]
    lgb_row = comp_df.iloc[1]

    lr_vals = [float(lr_row[k]) for k, _ in metrics_map]
    lgb_vals = [float(lgb_row[k]) for k, _ in metrics_map]
    metric_labels = [lbl for _, lbl in metrics_map]

    x = np.arange(len(metric_labels))
    w = 0.35

    fig, ax = plt.subplots(figsize=(9.8, 5.6))
    b1 = ax.bar(x - w / 2, lr_vals, width=w, label="Logistic Regression (Baseline, seed=42)", color=SLATE, edgecolor="white")
    b2 = ax.bar(x + w / 2, lgb_vals, width=w, label="LightGBM (Mô hình chính, seed=42)", color=TEAL, edgecolor="white")

    for rect in b1:
        h = rect.get_height()
        ax.text(rect.get_x() + rect.get_width() / 2, h + 0.014, f"{h:.4f}", ha="center", va="bottom", fontsize=9.2, color="#334155", fontweight="bold")
    for rect, lv, gv in zip(b2, lr_vals, lgb_vals):
        h = rect.get_height()
        diff = gv - lv
        ax.text(
            rect.get_x() + rect.get_width() / 2,
            h + 0.014,
            f"{h:.4f}\n(+{diff:.4f})",
            ha="center",
            va="bottom",
            fontsize=8.9,
            color="#0F4C5C",
            fontweight="bold",
        )

    ax.set_title("So sánh hiệu năng Logistic Regression và LightGBM trên tập Test (n = 3.708)", pad=14)
    ax.set_ylabel("Giá trị chỉ số (thang đo 0 – 1)")
    ax.set_xlabel("Chỉ số đánh giá (ngưỡng chọn trên Validation với FPR mục tiêu ≤ 1%)")
    ax.set_xticks(x)
    ax.set_xticklabels(metric_labels)
    ax.set_ylim(0, 1.07)
    ax.yaxis.grid(True, linestyle="--", alpha=0.45, color="#9CA3AF")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="upper right", fontsize=9.8)

    add_source_footer(
        fig,
        f"Nguồn dữ liệu: Thực nghiệm Phân loại Phishing URL (domains_3thang.csv, 13 đặc trưng từ vựng). Test FPR: LR = {lr_row['test_fpr']*100:.2f}%, LightGBM = {lgb_row['test_fpr']*100:.2f}%.",
    )
    fig.tight_layout(rect=[0, 0.04, 1, 1])
    fig.savefig(FIG_DIR / "02_so_sanh_chi_so_lr_vs_lgbm.png")
    plt.close(fig)


def _draw_single_cm(ax: plt.Axes, tn: int, fp: int, fn: int, tp: int, title: str, cmap: str) -> None:
    mat = np.array([[tn, fp], [fn, tp]], dtype=int)
    row_sums = mat.sum(axis=1, keepdims=True)
    pct = 100.0 * mat / np.maximum(row_sums, 1)

    ax.imshow(mat, interpolation="nearest", cmap=cmap, vmin=0, vmax=max(tn, tp) * 1.05)
    cell_tags = [["TN", "FP"], ["FN", "TP"]]
    thresh = mat.max() * 0.45
    for i in range(2):
        for j in range(2):
            color = "white" if mat[i, j] > thresh else "#111827"
            ax.text(
                j,
                i,
                f"{cell_tags[i][j]}\n{mat[i, j]:,}\n({pct[i, j]:.2f}%)",
                ha="center",
                va="center",
                fontsize=11.5,
                fontweight="bold",
                color=color,
            )

    ax.set_title(title, pad=10, fontsize=11.8)
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Dự đoán 0\n(Tranco proxy)", "Dự đoán 1\n(Phishing)"])
    ax.set_yticklabels(["Thực tế 0\n(Tranco proxy)", "Thực tế 1\n(Phishing)"])
    ax.set_xlabel("Nhãn dự đoán")
    ax.set_ylabel("Nhãn thực tế")


def plot_03_confusion_matrices(comp_df: pd.DataFrame) -> None:
    lr = comp_df.iloc[0]
    lgb = comp_df.iloc[1]

    # Hinh ghep 2 ma tran nham lan de dua vao bao cao / slide
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 5.2))
    _draw_single_cm(
        axes[0],
        int(lr["test_tn"]),
        int(lr["test_fp"]),
        int(lr["test_fn"]),
        int(lr["test_tp"]),
        f"Logistic Regression (seed=42)\nFPR = {lr['test_fpr']*100:.2f}% | Recall = {lr['test_recall']*100:.2f}%",
        "Blues",
    )
    _draw_single_cm(
        axes[1],
        int(lgb["test_tn"]),
        int(lgb["test_fp"]),
        int(lgb["test_fn"]),
        int(lgb["test_tp"]),
        f"LightGBM (seed=42, bagging+subsampling)\nFPR = {lgb['test_fpr']*100:.2f}% | Recall = {lgb['test_recall']*100:.2f}%",
        "GnBu",
    )
    fig.suptitle("Ma trận nhầm lẫn trên tập Test (n = 3.708; ngưỡng chọn tại Validation FPR ≤ 1%)", fontsize=13, fontweight="bold", y=0.98)
    add_source_footer(
        fig,
        "Nguồn dữ liệu: Thực nghiệm Phân loại Phishing URL trên domains_3thang.csv (724 mẫu PhishTank, 2.984 mẫu Tranco proxy trong tập Test). Tỷ lệ % tính theo hàng thực tế.",
    )
    fig.tight_layout(rect=[0, 0.05, 1, 0.93])
    fig.savefig(FIG_DIR / "03_ma_tran_nham_lan_lr_lgbm.png")
    plt.close(fig)

    # Luu them 2 hinh rieng cho tung mo hinh
    for fname, row, title_m, cmap in [
        (
            "03a_ma_tran_nham_lan_logistic_regression.png",
            lr,
            f"Ma trận nhầm lẫn – Logistic Regression (Test, n = 3.708)\nNgưỡng Val = {lr['threshold_val']:.4f} | FPR = {lr['test_fpr']*100:.2f}% | Recall = {lr['test_recall']*100:.2f}%",
            "Blues",
        ),
        (
            "03b_ma_tran_nham_lan_lightgbm.png",
            lgb,
            f"Ma trận nhầm lẫn – LightGBM seed=42 (Test, n = 3.708)\nNgưỡng Val = {lgb['threshold_val']:.4f} | FPR = {lgb['test_fpr']*100:.2f}% | Recall = {lgb['test_recall']*100:.2f}%",
            "GnBu",
        ),
    ]:
        fig_s, ax_s = plt.subplots(figsize=(6.2, 5.2))
        _draw_single_cm(
            ax_s,
            int(row["test_tn"]),
            int(row["test_fp"]),
            int(row["test_fn"]),
            int(row["test_tp"]),
            title_m,
            cmap,
        )
        add_source_footer(fig_s, "Nguồn dữ liệu: Thực nghiệm Phân loại Phishing URL (domains_3thang.csv, Test 01–15/10/2026).")
        fig_s.tight_layout(rect=[0, 0.05, 1, 1])
        fig_s.savefig(FIG_DIR / fname)
        plt.close(fig_s)


def plot_04_pr_and_roc_curves(pred_df: pd.DataFrame, comp_df: pd.DataFrame) -> None:
    y_true = pred_df["label"].to_numpy(dtype=int)
    s_lr = pred_df["score_lr_seed42"].to_numpy(dtype=float)
    s_lgb = pred_df["score_lgbm_seed42"].to_numpy(dtype=float)

    lr_row = comp_df.iloc[0]
    lgb_row = comp_df.iloc[1]

    prec_lr, rec_lr, _ = precision_recall_curve(y_true, s_lr)
    prec_lgb, rec_lgb, _ = precision_recall_curve(y_true, s_lgb)
    fpr_lr, tpr_lr, _ = roc_curve(y_true, s_lr)
    fpr_lgb, tpr_lgb, _ = roc_curve(y_true, s_lgb)

    prevalence = float(y_true.mean())

    fig, axes = plt.subplots(1, 2, figsize=(12.0, 5.4))

    # Subplot 1: Precision-Recall
    ax = axes[0]
    ax.plot(rec_lgb, prec_lgb, color=TEAL, lw=2.3, label=f"LightGBM (PR-AUC = {lgb_row['test_pr_auc']:.5f})")
    ax.plot(rec_lr, prec_lr, color=SLATE, lw=2.0, linestyle="--", label=f"Logistic Regression (PR-AUC = {lr_row['test_pr_auc']:.5f})")
    ax.axhline(prevalence, color="#9CA3AF", linestyle=":", lw=1.3, label=f"Ngẫu nhiên / tỷ lệ dương ({prevalence:.3f})")
    ax.scatter([lgb_row["test_recall"]], [lgb_row["test_precision"]], color=TEAL, s=75, zorder=5, edgecolor="white", linewidth=1.2)
    ax.scatter([lr_row["test_recall"]], [lr_row["test_precision"]], color=AMBER, s=75, zorder=5, edgecolor="white", linewidth=1.2)
    ax.annotate(
        f"Điểm vận hành LGBM\n(Rec={lgb_row['test_recall']*100:.1f}%, Prec={lgb_row['test_precision']*100:.1f}%)",
        xy=(lgb_row["test_recall"], lgb_row["test_precision"]),
        xytext=(0.50, 0.90),
        arrowprops=dict(arrowstyle="->", color=TEAL, lw=1.2),
        fontsize=8.6,
        color="#0F4C5C",
        fontweight="bold",
        bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor="#CBD5E1", alpha=0.9),
    )
    ax.annotate(
        f"Điểm vận hành LR\n(Rec={lr_row['test_recall']*100:.1f}%, Prec={lr_row['test_precision']*100:.1f}%)",
        xy=(lr_row["test_recall"], lr_row["test_precision"]),
        xytext=(0.52, 0.72),
        arrowprops=dict(arrowstyle="->", color=AMBER, lw=1.2),
        fontsize=8.6,
        color="#9A3412",
        fontweight="bold",
        bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor="#CBD5E1", alpha=0.9),
    )
    ax.set_title("Đường cong Precision–Recall (Tập Test)")
    ax.set_xlabel("Recall (Độ phủ phát hiện phishing)")
    ax.set_ylabel("Precision (Độ chính xác dự báo dương)")
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(0.0, 1.04)
    ax.grid(True, linestyle="--", alpha=0.4, color="#9CA3AF")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower left", fontsize=8.8)

    # Subplot 2: ROC
    ax = axes[1]
    ax.plot(fpr_lgb, tpr_lgb, color=TEAL, lw=2.3, label=f"LightGBM (ROC-AUC = {lgb_row['test_roc_auc']:.5f})")
    ax.plot(fpr_lr, tpr_lr, color=SLATE, lw=2.0, linestyle="--", label=f"Logistic Regression (ROC-AUC = {lr_row['test_roc_auc']:.5f})")
    ax.plot([0, 1], [0, 1], color="#9CA3AF", linestyle=":", lw=1.3, label="Đường ngẫu nhiên (AUC = 0.500)")
    ax.axvline(0.01, color=RED_ACCENT, linestyle="-.", lw=1.2, alpha=0.75, label="Mục tiêu FPR = 1% (trên Val)")
    ax.scatter([lgb_row["test_fpr"]], [lgb_row["test_recall"]], color=TEAL, s=75, zorder=5, edgecolor="white", linewidth=1.2)
    ax.scatter([lr_row["test_fpr"]], [lr_row["test_recall"]], color=AMBER, s=75, zorder=5, edgecolor="white", linewidth=1.2)
    ax.set_title("Đường cong ROC (Tập Test)")
    ax.set_xlabel("False Positive Rate (FPR)")
    ax.set_ylabel("True Positive Rate (Recall)")
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(0.0, 1.04)
    ax.grid(True, linestyle="--", alpha=0.4, color="#9CA3AF")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", fontsize=8.8)

    fig.suptitle("Đường cong Precision–Recall và ROC: Logistic Regression vs LightGBM (seed=42)", fontsize=13, fontweight="bold", y=0.98)
    add_source_footer(
        fig,
        "Nguồn dữ liệu: Thực nghiệm Phân loại Phishing URL trên domains_3thang.csv (Test n = 3.708: 724 PhishTank, 2.984 Tranco proxy). Điểm tròn đánh dấu ngưỡng chọn tại Validation FPR ≤ 1%.",
    )
    fig.tight_layout(rect=[0, 0.05, 1, 0.93])
    fig.savefig(FIG_DIR / "04_duong_cong_pr_va_roc.png")
    plt.close(fig)


def plot_05_seed_stability(seed_df: pd.DataFrame) -> None:
    metrics = [
        ("test_pr_auc", "PR-AUC"),
        ("test_roc_auc", "ROC-AUC"),
        ("test_precision", "Precision"),
        ("test_recall", "Recall"),
        ("test_f1_score", "F1-score"),
        ("test_fpr", "FPR"),
    ]
    fig, axes = plt.subplots(2, 3, figsize=(12.0, 6.8))
    seeds = seed_df["seed"].astype(int).to_list()
    x = np.arange(len(seeds))
    colors = [NAVY, TEAL, AMBER]

    for ax, (col, title) in zip(axes.ravel(), metrics):
        vals = seed_df[col].to_numpy(dtype=float)
        mean_v = float(vals.mean())
        std_v = float(vals.std(ddof=1))
        bars = ax.bar(x, vals, width=0.52, color=colors, edgecolor="white")
        ax.axhline(mean_v, color="#111827", linestyle="--", lw=1.3, label=f"TB = {mean_v:.4f}")
        ax.axhspan(mean_v - std_v, mean_v + std_v, color="#CBD5E1", alpha=0.35, label=f"±1 SD ({std_v:.4f})")

        span = max(vals.max() - vals.min(), 0.004)
        low = max(0.0, vals.min() - span * 1.4)
        high = min(1.02, vals.max() + span * 2.1)
        if col == "test_fpr":
            low = 0.0
            high = 0.0158
            ax.axhline(0.01, color=RED_ACCENT, linestyle=":", lw=1.2, label="Mốc 1.00%")

        ax.set_ylim(low, high)
        for rect, v in zip(bars, vals):
            lbl = f"{v*100:.2f}%" if col == "test_fpr" else f"{v:.4f}"
            ax.text(rect.get_x() + rect.get_width() / 2, v + (high - low) * 0.03, lbl, ha="center", va="bottom", fontsize=9.0, fontweight="bold")

        ax.set_title(title, fontsize=11.2)
        ax.set_xticks(x)
        ax.set_xticklabels([f"Seed {s}" for s in seeds])
        ax.set_ylabel("Tỷ lệ" if col == "test_fpr" else "Giá trị")
        ax.grid(True, axis="y", linestyle="--", alpha=0.4, color="#9CA3AF")
        ax.set_axisbelow(True)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.legend(loc="lower right" if col != "test_fpr" else "upper right", fontsize=7.8)

    fig.suptitle("Kiểm tra độ ổn định LightGBM qua 3 seed (42, 43, 44 – bật bagging & subsampling, cùng 1 tập chia)", fontsize=12.6, fontweight="bold", y=0.98)
    add_source_footer(
        fig,
        "Nguồn dữ liệu: Thực nghiệm Phân loại Phishing URL (domains_3thang.csv; subsample=0.80, subsample_freq=1, colsample_bytree=0.80). Lưu ý: 3 lần huấn luyện trên cùng tập chia, không phải 3 tập Test độc lập.",
    )
    fig.tight_layout(rect=[0, 0.05, 1, 0.94])
    fig.savefig(FIG_DIR / "05_on_dinh_lightgbm_3_seed.png")
    plt.close(fig)


def plot_06_exploratory_temporal(daily_df: pd.DataFrame, exp_json: dict) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(13.0, 5.4), gridspec_kw={"width_ratios": [1.35, 1.0]})

    # Panel A: Phan bo theo ngay cho thay su tap trung bat thuong cua Tranco
    ax = axes[0]
    phish_daily = daily_df.loc[daily_df["label"] == 1].copy()
    tranco_daily = daily_df.loc[daily_df["label"] == 0].copy()
    phish_daily["dt"] = pd.to_datetime(phish_daily["date"])
    tranco_daily["dt"] = pd.to_datetime(tranco_daily["date"])

    ax.bar(phish_daily["dt"], phish_daily["count"], width=0.8, color=AMBER, alpha=0.88, label="PhishTank (submission_time, trải đều theo ngày)")
    ax.bar(tranco_daily["dt"], tranco_daily["count"], width=1.2, color=NAVY, alpha=0.85, label="Tranco (list_date, dồn 100% vào 3 ngày cố định)")

    for _, r in tranco_daily.iterrows():
        ax.annotate(
            f"{r['date']}\n({int(r['count']):,})",
            xy=(r["dt"], r["count"]),
            xytext=(r["dt"], r["count"] + 130),
            ha="center",
            fontsize=8.3,
            fontweight="bold",
            color=NAVY,
        )

    ax.axvline(pd.Timestamp("2026-08-31"), color="#4B5563", linestyle="--", lw=1.1)
    ax.axvline(pd.Timestamp("2026-09-30"), color="#4B5563", linestyle="--", lw=1.1)
    ax.text(pd.Timestamp("2026-08-03"), 3600, "Train", fontsize=9.2, fontweight="bold", color="#374151")
    ax.text(pd.Timestamp("2026-09-03"), 3600, "Validation", fontsize=9.2, fontweight="bold", color="#374151")
    ax.text(pd.Timestamp("2026-10-02"), 3600, "Test", fontsize=9.2, fontweight="bold", color="#374151")

    ax.set_title("(a) Lệch phân bố mốc thời gian:\nPhishTank vs Tranco", fontsize=11.4)
    ax.set_ylabel("Số lượng tên miền / ngày (mẫu)")
    ax.set_xlabel("Ngày ghi nhận timestamp (UTC)")
    ax.set_ylim(0, 4600)
    ax.grid(True, axis="y", linestyle="--", alpha=0.4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="upper center", fontsize=8.3, ncol=1)
    plt.setp(ax.get_xticklabels(), rotation=25, ha="right", fontsize=8.8)

    # Panel B: Danh gia tham do Test Early vs Test Late (cho thay anh huong lech ty le lop)
    ax = axes[1]
    lr_h = exp_json["logistic_regression_baseline"]["exploratory_test_halves"]
    lgb_h = exp_json["lightgbm_main_3_seeds"]["runs"][0]["exploratory_test_halves"]

    cats = ["PR-AUC\nNửa đầu Test\n(34,84% phish)", "PR-AUC\nNửa sau Test\n(4,21% phish)", "ROC-AUC\nNửa đầu Test", "ROC-AUC\nNửa sau Test"]
    lr_v = [
        lr_h["test_early"]["pr_auc"],
        lr_h["test_late"]["pr_auc"],
        lr_h["test_early"]["roc_auc"],
        lr_h["test_late"]["roc_auc"],
    ]
    lgb_v = [
        lgb_h["test_early"]["pr_auc"],
        lgb_h["test_late"]["pr_auc"],
        lgb_h["test_early"]["roc_auc"],
        lgb_h["test_late"]["roc_auc"],
    ]
    x = np.arange(len(cats))
    w = 0.36
    b1 = ax.bar(x - w / 2, lr_v, width=w, color=SLATE, label="Logistic Regression")
    b2 = ax.bar(x + w / 2, lgb_v, width=w, color=TEAL, label="LightGBM (seed=42)")

    for bars, col in [(b1, "#334155"), (b2, "#0F4C5C")]:
        for rect in bars:
            h = rect.get_height()
            ax.text(rect.get_x() + rect.get_width() / 2, h + 0.015, f"{h:.3f}", ha="center", va="bottom", fontsize=8.4, fontweight="bold", color=col)

    ax.set_title("(b) Đánh giá thăm dò hai nửa tập Test\n(bị nhiễu bởi lệch tỷ lệ lớp)", fontsize=11.4)
    ax.set_ylabel("Giá trị chỉ số (0 – 1)")
    ax.set_xlabel("Phân đoạn thời gian trên tập Test (mỗi nửa n = 1.854)")
    ax.set_xticks(x)
    ax.set_xticklabels(cats, fontsize=8.6)
    ax.set_ylim(0, 1.05)
    ax.grid(True, axis="y", linestyle="--", alpha=0.4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="upper left", fontsize=8.5)

    fig.suptitle("Phân tích thăm dò theo thời gian và nguyên nhân chưa đủ điều kiện chứng minh Temporal Generalization", fontsize=12.4, fontweight="bold", y=0.98)
    add_source_footer(
        fig,
        "Nguồn dữ liệu: domains_3thang.csv. PR-AUC giảm mạnh ở nửa sau Test chủ yếu do tỷ lệ dương giảm từ 34,84% xuống 4,21% (do 2.984 Tranco dồn ngày 14/10), trong khi ROC-AUC tăng nhẹ.",
    )
    fig.tight_layout(rect=[0, 0.05, 1, 0.93])
    fig.savefig(FIG_DIR / "06_danh_gia_tham_do_theo_thoi_gian.png")
    plt.close(fig)


def plot_07_paper_baseline_tables() -> None:
    b2 = pd.read_csv(PAPER_DIR / "Bang_2_thong_ke_theo_thang.csv")
    b2 = b2.loc[b2["Thang"] != "TONG"].copy()
    b3 = pd.read_csv(PAPER_DIR / "Bang_3_TLD.csv")

    fig, axes = plt.subplots(1, 2, figsize=(12.6, 5.2))

    # Panel A: Bang 2 theo thang (CDA newly registered phishing domains)
    ax = axes[0]
    x = np.arange(len(b2))
    vals = b2["Ten mien moi dang ky phishing (CDA)"].to_numpy(dtype=int)
    bars = ax.bar(x, vals, color=NAVY, width=0.62, edgecolor="white")
    for rect, v in zip(bars, vals):
        ax.text(rect.get_x() + rect.get_width() / 2, v + 32, f"{v:,}", ha="center", va="bottom", fontsize=8.0, fontweight="bold", color=NAVY)
    ax.set_title("Bảng 2 bài báo gốc:\nTên miền phishing mới đăng ký theo tháng (CDA)", fontsize=11.2)
    ax.set_ylabel("Số bản ghi FQDN / tháng")
    ax.set_xlabel("Tháng quan sát (07/2023 – 05/2024; tổng 15.975 FQDN)")
    ax.set_xticks(x)
    ax.set_xticklabels(b2["Thang"], rotation=35, ha="right", fontsize=8.8)
    ax.set_ylim(0, 2200)
    ax.grid(True, axis="y", linestyle="--", alpha=0.4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    # Panel B: Bang 3 top 11 TLD
    ax = axes[1]
    b3_plot = b3.iloc[::-1].reset_index(drop=True)
    y = np.arange(len(b3_plot))
    pcts = b3_plot["Ty le trong 15126 ten mien (%)"].to_numpy(dtype=float)
    cnts = b3_plot["So ten mien bai bao"].to_numpy(dtype=int)
    bars = ax.barh(y, pcts, color=AMBER, height=0.68, edgecolor="white")
    for rect, p, c in zip(bars, pcts, cnts):
        ax.text(p + 0.8, rect.get_y() + rect.get_height() / 2, f"{p:.2f}% ({c:,})", va="center", ha="left", fontsize=8.4, fontweight="bold", color="#7C2D12")
    ax.set_title("Bảng 3 bài báo gốc:\nPhân bố Top TLD (15.126 tên miền duy nhất)", fontsize=11.2)
    ax.set_xlabel("Tỷ lệ phần trăm (%)")
    ax.set_ylabel("Tên miền cấp cao nhất (TLD)")
    ax.set_yticks(y)
    ax.set_yticklabels(b3_plot["TLD"], fontsize=9.2)
    ax.set_xlim(0, 68)
    ax.grid(True, axis="x", linestyle="--", alpha=0.4)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.suptitle("Đối chiếu số liệu tổng hợp đã công bố – Agarwal & Vasek (2026)", fontsize=12.8, fontweight="bold", y=0.98)
    add_source_footer(
        fig,
        "Nguồn: Tái dựng từ Bảng 1–3 công bố trong Agarwal & Vasek (2026), DOI: 10.1093/cybsec/tyag020 (đối chiếu số liệu công bố, KHÔNG phải tái lập từ dữ liệu gốc CDA).",
    )
    fig.tight_layout(rect=[0, 0.05, 1, 0.93])
    fig.savefig(FIG_DIR / "07_doi_chieu_bai_bao_goc_agarwal_vasek_2026.png")
    plt.close(fig)


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    split_df = pd.read_csv(AUDIT_DIR / "bang_phan_bo_chia_tap.csv")
    daily_df = pd.read_csv(AUDIT_DIR / "phan_bo_theo_ngay.csv")
    comp_df = pd.read_csv(MODEL_DIR / "bang_so_sanh_lr_va_lgbm.csv")
    seed_df = pd.read_csv(MODEL_DIR / "bang_on_dinh_lightgbm_3_seed.csv")
    pred_df = pd.read_csv(MODEL_DIR / "du_bao_tap_test.csv")
    exp_json = json.loads((MODEL_DIR / "ket_qua_thuc_nghiem_day_du.json").read_text(encoding="utf-8"))

    plot_01_data_distribution(split_df)
    plot_02_model_comparison(comp_df)
    plot_03_confusion_matrices(comp_df)
    plot_04_pr_and_roc_curves(pred_df, comp_df)
    plot_05_seed_stability(seed_df)
    plot_06_exploratory_temporal(daily_df, exp_json)
    plot_07_paper_baseline_tables()

    generated = sorted(p.name for p in FIG_DIR.glob("*.png"))
    print(f"Da tao {len(generated)} bieu do PNG tai {FIG_DIR}:")
    for name in generated:
        print(f"  - {name}")


if __name__ == "__main__":
    main()
