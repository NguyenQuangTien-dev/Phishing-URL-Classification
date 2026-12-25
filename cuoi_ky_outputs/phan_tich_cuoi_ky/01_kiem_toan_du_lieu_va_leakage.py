"""Phishing URL Classification - Kiem toan du lieu, Domain Leakage va rui ro thoi gian (Cuoi ky).

Chuong trinh chi doc du lieu hien co, KHONG sua doi du lieu goc, mo hinh cu
hay truy cap bat ky URL nao tren mang.

Chay tu thu muc goc Phishing_URL_Classification:
    .\\.venv\\Scripts\\python.exe cuoi_ky_outputs/phan_tich_cuoi_ky/01_kiem_toan_du_lieu_va_leakage.py
"""
from __future__ import annotations

import csv
import io
import json
import sys
import zipfile
from pathlib import Path

import pandas as pd
import tldextract

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from features import host_domain  # noqa: E402

OUT_DIR = Path(__file__).resolve().parent / "ket_qua" / "audit"
EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

DATA_3M = ROOT / "data" / "processed" / "domains_3thang.csv"
DATA_FULL = ROOT / "data" / "processed" / "domains.csv"
MANIFEST_PATH = ROOT / "data" / "processed" / "manifest.json"
RAW_PHISH = ROOT / "data" / "raw" / "verified_online.csv"
DEMO_PHISH = ROOT / "demo" / "online-valid.csv"

TRAIN_END = pd.Timestamp("2026-08-31T23:59:59Z")
VAL_END = pd.Timestamp("2026-09-30T23:59:59Z")


def extract_etld_plus_1(domain_text: str) -> str:
    """Trich xuat ten mien dang ky (eTLD+1) bang tldextract offline."""
    norm = host_domain(domain_text)
    if not norm:
        return ""
    ext = EXTRACT(norm)
    return ext.top_domain_under_public_suffix or norm


def load_tranco_zip_domains(path: Path) -> list[str]:
    with zipfile.ZipFile(path) as zf:
        member = next((x for x in zf.namelist() if x.lower().endswith(".csv")), None)
        if not member:
            raise ValueError(f"Khong tim thay file CSV trong {path}")
        with zf.open(member) as f:
            rows = list(csv.reader(io.TextIOWrapper(f, encoding="utf-8-sig")))
    out = []
    for row in rows:
        if not row:
            continue
        candidate = row[1] if len(row) >= 2 and row[0].strip().isdigit() else row[0]
        d = host_domain(candidate)
        if d and d not in {"domain", "domain.name"}:
            out.append(d)
    return list(dict.fromkeys(out))


def audit_preprocessing_lookahead() -> dict:
    """Mo phong lai logic loc xung dot cua 01_prepare.py tren du lieu tho de do luong
    muc do su dung thong tin tuong lai (look-ahead filtering) khi loai domain Tranco.
    """
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    phish_df = pd.read_csv(RAW_PHISH, dtype=str)
    if "verified" in phish_df:
        phish_df = phish_df.loc[phish_df["verified"].astype(str).str.lower() == "yes"]
    if "online" in phish_df:
        phish_df = phish_df.loc[phish_df["online"].astype(str).str.lower() == "yes"]

    phish_df = phish_df[["url", "submission_time"]].copy()
    phish_df["timestamp"] = pd.to_datetime(phish_df["submission_time"], errors="coerce", utc=True)
    phish_df["domain"] = phish_df["url"].map(host_domain)
    phish_df = phish_df.loc[phish_df["domain"].ne("") & phish_df["timestamp"].notna()].copy()

    # Thoi diem xuat hien som nhat va muon nhat cua moi domain trong PhishTank snapshot
    phish_first = phish_df.groupby("domain")["timestamp"].min()
    phish_last = phish_df.groupby("domain")["timestamp"].max()
    phish_domains_all = set(phish_first.index)

    seed = int(manifest.get("seed", 42))
    benign_per_list = 3000
    sampled_records = []
    per_list_stats = []

    for entry in manifest["tranco_files"]:
        rel_file = entry["file"].replace("\\", "/")
        list_date_str = entry["list_date"]
        list_day = pd.to_datetime(list_date_str, utc=True)
        tranco_path = ROOT / rel_file
        domains = load_tranco_zip_domains(tranco_path)
        subset = pd.Series(domains, dtype=str)
        if len(subset) > benign_per_list:
            subset = subset.sample(n=benign_per_list, random_state=seed)
        sampled_list = subset.to_list()
        sampled_set = set(sampled_list)
        conflicts = sorted(sampled_set & phish_domains_all)
        future_conflicts = [d for d in conflicts if phish_first[d] > list_day]
        past_or_same_conflicts = [d for d in conflicts if phish_first[d] <= list_day]
        after_train_end = [d for d in conflicts if phish_first[d] > TRAIN_END]
        after_val_end = [d for d in conflicts if phish_first[d] > VAL_END]

        per_list_stats.append(
            {
                "tranco_file": rel_file,
                "list_date": list_date_str,
                "total_domains_in_raw_list": len(domains),
                "sampled_count": len(sampled_list),
                "conflicts_with_full_phishtank": len(conflicts),
                "conflicts_first_seen_in_phishtank_after_list_date": len(future_conflicts),
                "conflicts_first_seen_in_phishtank_on_or_before_list_date": len(past_or_same_conflicts),
                "conflicts_first_seen_after_train_end": len(after_train_end),
                "conflicts_first_seen_after_val_end": len(after_val_end),
                "conflict_examples_count": len(conflicts),
                "conflict_details": [
                    {
                        "domain_masked_tld": f"*.{EXTRACT(d).suffix}" if EXTRACT(d).suffix else "unknown",
                        "tranco_list_date": list_date_str,
                        "phishtank_first_submission": phish_first[d].strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "phishtank_last_submission": phish_last[d].strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "is_future_relative_to_list_date": bool(phish_first[d] > list_day),
                    }
                    for d in conflicts
                ],
            }
        )
        for d in sampled_list:
            sampled_records.append({"domain": d, "list_date": list_date_str, "timestamp": list_day})

    tranco_all = pd.DataFrame(sampled_records)
    # Kiem tra muc do trung lap giua 3 danh sach Tranco duoc lay mau
    by_list = {
        dt: set(g["domain"])
        for dt, g in tranco_all.groupby("list_date")
    }
    dates = sorted(by_list.keys())
    cross_list_overlap = {}
    for i in range(len(dates)):
        for j in range(i + 1, len(dates)):
            k = f"{dates[i]}_vs_{dates[j]}"
            cross_list_overlap[k] = len(by_list[dates[i]] & by_list[dates[j]])

    total_sampled_rows = len(tranco_all)
    unique_tranco_sampled = tranco_all["domain"].nunique()
    duplicate_tranco_across_lists = total_sampled_rows - unique_tranco_sampled
    total_unique_conflicts = len(set(tranco_all["domain"]) & phish_domains_all)

    return {
        "raw_phishtank_total_rows": int(len(phish_df)),
        "raw_phishtank_unique_domains": int(len(phish_domains_all)),
        "raw_phishtank_min_submission": phish_df["timestamp"].min().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "raw_phishtank_max_submission": phish_df["timestamp"].max().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tranco_total_sampled_rows": int(total_sampled_rows),
        "tranco_unique_sampled_domains": int(unique_tranco_sampled),
        "tranco_duplicates_across_3_lists": int(duplicate_tranco_across_lists),
        "tranco_cross_list_overlap": cross_list_overlap,
        "total_unique_conflicting_domains_dropped": int(total_unique_conflicts),
        "manifest_dropped_conflicting_benign_domains": int(manifest.get("dropped_conflicting_benign_domains", -1)),
        "per_tranco_list_conflict_audit": per_list_stats,
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Kiem ke du lieu that vs du lieu demo
    df_3m = pd.read_csv(DATA_3M, dtype={"domain": "string", "source": "string"})
    df_full = pd.read_csv(DATA_FULL, dtype={"domain": "string", "source": "string"})
    df_demo = pd.read_csv(DEMO_PHISH, dtype=str)

    df_3m["timestamp"] = pd.to_datetime(df_3m["timestamp"], utc=True, errors="raise")
    df_3m["label"] = pd.to_numeric(df_3m["label"], errors="raise").astype(int)

    # 2. Kiem tra 3 cap do trung ten mien: chinh xac, sau chuan hoa chuoi, va eTLD+1
    df_3m["domain_exact"] = df_3m["domain"].astype(str)
    df_3m["domain_normalized"] = df_3m["domain_exact"].map(host_domain)
    df_3m["domain_etld1"] = df_3m["domain_exact"].map(extract_etld_plus_1)

    df_3m["split"] = "test"
    df_3m.loc[df_3m["timestamp"] <= TRAIN_END, "split"] = "train"
    df_3m.loc[(df_3m["timestamp"] > TRAIN_END) & (df_3m["timestamp"] <= VAL_END), "split"] = "validation"
    df_3m["month"] = df_3m["timestamp"].dt.strftime("%Y-%m")
    df_3m["date"] = df_3m["timestamp"].dt.strftime("%Y-%m-%d")

    splits = ["train", "validation", "test"]
    pairs = [("train", "validation"), ("train", "test"), ("validation", "test")]

    overlap_audit = {}
    for col_name, key in [
        ("domain_exact", "exact_domain"),
        ("domain_normalized", "normalized_domain"),
        ("domain_etld1", "registrable_etld_plus_1"),
    ]:
        sets = {s: set(df_3m.loc[df_3m["split"] == s, col_name]) for s in splits}
        overlap_audit[key] = {
            "total_duplicates_in_dataset": int(df_3m[col_name].duplicated().sum()),
            "unique_values_in_dataset": int(df_3m[col_name].nunique()),
            "contradictory_labels_count": int((df_3m.groupby(col_name)["label"].nunique() > 1).sum()),
            "train_vs_validation": len(sets["train"] & sets["validation"]),
            "train_vs_test": len(sets["train"] & sets["test"]),
            "validation_vs_test": len(sets["validation"] & sets["test"]),
            "all_three_splits": len(sets["train"] & sets["validation"] & sets["test"]),
        }

    # Kiem tra IP literal hoac domain khong co suffix cong khai
    has_suffix = df_3m["domain_normalized"].map(lambda d: bool(EXTRACT(d).suffix))
    no_suffix_count = int((~has_suffix).sum())
    subdomain_diff = int((df_3m["domain_normalized"] != df_3m["domain_etld1"]).sum())
    exact_vs_norm_diff = int((df_3m["domain_exact"] != df_3m["domain_normalized"]).sum())

    # 3. Thong ke chia tap va phan bo thoi gian
    split_rows = []
    for s in splits:
        sub = df_3m.loc[df_3m["split"] == s]
        pos = sub.loc[sub["label"] == 1]
        neg = sub.loc[sub["label"] == 0]
        split_rows.append(
            {
                "split": s,
                "total": int(len(sub)),
                "phishing_1": int(len(pos)),
                "tranco_proxy_0": int(len(neg)),
                "phishing_ratio_pct": round(100.0 * len(pos) / len(sub), 2),
                "min_timestamp": sub["timestamp"].min().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "max_timestamp": sub["timestamp"].max().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "phish_unique_dates": int(pos["date"].nunique()),
                "tranco_unique_dates": int(neg["date"].nunique()),
                "tranco_dates": sorted(neg["date"].unique().tolist()),
                "tranco_single_day_concentration_pct": round(
                    100.0 * float(neg["date"].value_counts(normalize=True).iloc[0]), 2
                ),
            }
        )
    split_df = pd.DataFrame(split_rows)
    split_df.to_csv(OUT_DIR / "bang_phan_bo_chia_tap.csv", index=False, encoding="utf-8-sig")

    # Phan bo theo ngay cho bieu do thoi gian
    daily_df = (
        df_3m.groupby(["date", "split", "source", "label"], as_index=False)
        .size()
        .rename(columns={"size": "count"})
        .sort_values(["date", "source"])
    )
    daily_df.to_csv(OUT_DIR / "phan_bo_theo_ngay.csv", index=False, encoding="utf-8-sig")

    # Kiem tra hai nua tap Test theo timestamp (giai thich hien tuong lech ty le lop)
    test_sorted = df_3m.loc[df_3m["split"] == "test"].sort_values("timestamp").reset_index(drop=True)
    mid = len(test_sorted) // 2
    test_halves = {}
    for name, part in [("test_early", test_sorted.iloc[:mid]), ("test_late", test_sorted.iloc[mid:])]:
        test_halves[name] = {
            "n": int(len(part)),
            "phishing_1": int((part["label"] == 1).sum()),
            "tranco_proxy_0": int((part["label"] == 0).sum()),
            "phishing_ratio_pct": round(100.0 * float(part["label"].mean()), 2),
            "min_timestamp": part["timestamp"].min().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "max_timestamp": part["timestamp"].max().strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    # 4. Kiem toan look-ahead filtering trong 01_prepare.py tren du lieu tho
    lookahead_audit = audit_preprocessing_lookahead()

    summary = {
        "dataset_inventory": {
            "real_data": {
                "raw_phishtank": {
                    "path": "data/raw/verified_online.csv",
                    "rows": lookahead_audit["raw_phishtank_total_rows"],
                    "unique_domains": lookahead_audit["raw_phishtank_unique_domains"],
                    "time_range": f"{lookahead_audit['raw_phishtank_min_submission']} -> {lookahead_audit['raw_phishtank_max_submission']}",
                    "note": "Snapshot PhishTank cac URL verified=yes, online=yes tai thoi diem tai (~2026-10-15).",
                },
                "raw_tranco_lists": [
                    "data/raw/tranco_645ZX-1m.csv.zip (list_date=2026-08-15, 1,000,000 domains)",
                    "data/raw/tranco_N2PYW-1m.csv.zip (list_date=2026-09-15, 1,000,000 domains)",
                    "data/raw/tranco_N26XW-1m.csv.zip (list_date=2026-10-14, 1,000,000 domains)",
                ],
                "processed_full": {
                    "path": "data/processed/domains.csv",
                    "rows": int(len(df_full)),
                },
                "processed_3months_primary": {
                    "path": "data/processed/domains_3thang.csv",
                    "rows": int(len(df_3m)),
                    "phishing_1": int((df_3m["label"] == 1).sum()),
                    "tranco_proxy_0": int((df_3m["label"] == 0).sum()),
                },
            },
            "demo_synthetic_data": {
                "paths": [
                    "demo/make_fake_data.py",
                    "demo/online-valid.csv",
                    "demo/tranco_2026-08-15.csv",
                    "demo/tranco_2026-09-15.csv",
                    "demo/tranco_2026-10-15.csv",
                ],
                "demo_phishtank_rows": int(len(df_demo)),
                "note": "Du lieu gia lap .test chi dung kiem thu ky thuat; KHONG dung trong bao cao.",
            },
        },
        "domain_leakage_audit": overlap_audit,
        "normalization_checks": {
            "exact_vs_normalized_diff": exact_vs_norm_diff,
            "normalized_vs_etld1_diff": subdomain_diff,
            "domains_without_public_suffix_e_g_ip": no_suffix_count,
        },
        "split_statistics": split_rows,
        "test_chronological_halves": test_halves,
        "preprocessing_lookahead_audit": lookahead_audit,
        "critical_risks_and_caveats": [
            "1. Khong co Domain Leakage (0 trung chinh xac, 0 trung sau chuan hoa, 0 trung eTLD+1) giua Train, Validation va Test tren domains_3thang.csv.",
            "2. Co rui ro Look-ahead Filtering khi tien xu ly trong 01_prepare.py: script loai domain Tranco xuat hien trong TOAN BO PhishTank snapshot (gom ca cac URL nop trong thang 09-10/2026) truoc khi chia tap Train/Val/Test.",
            "3. Sai lech ban chat moc thoi gian: PhishTank su dung submission_time (rai lien tuc theo ngay trong 1 snapshot con hoat dong tai thang 10/2026, gay survivorship bias), trong khi Tranco su dung list_date (100% mau am tinh moi tap don vao dung 1 ngay: 2026-08-15, 2026-09-15, 2026-10-14).",
            "4. Hau qua truc tiep tren tap Test: nua dau Test (truoc/tai 2026-10-14) co 34.84% phishing, con nua sau Test chi co 4.21% phishing do toan bo 2.984 domain Tranco tap trung tai 2026-10-14T00:00:00Z. Do do khong the tuyen bo da chung minh kha nang du doan theo thoi gian nghiem ngat.",
            "5. Nhan am tinh (label=0) tu Tranco chi la nhan proxy (ten mien pho bien), khong phai tap URL hop phap duoc xac minh doc lap; mo hinh co nguy co hoc khac biet giua hai nguon lay mau (selection/source bias).",
        ],
    }

    (OUT_DIR / "kiem_toan_leakage_va_thoi_gian.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # Xuat bao cao dang van ban de doc nhanh
    lines = [
        "Phishing URL Classification - BAO CAO KIEM TOAN DU LIEU, DOMAIN LEAKAGE VA RUI RO THOI GIAN",
        "=" * 78,
        f"Du lieu chinh: data/processed/domains_3thang.csv ({len(df_3m):,} mau)",
        f"  - PhishTank (label=1): {(df_3m['label'] == 1).sum():,}",
        f"  - Tranco proxy (label=0): {(df_3m['label'] == 0).sum():,}",
        "",
        "1. KIEM TRA DOMAIN LEAKAGE (3 CAP DO):",
    ]
    for key, vals in overlap_audit.items():
        lines.append(
            f"  - {key}: dup_total={vals['total_duplicates_in_dataset']}, "
            f"train-val={vals['train_vs_validation']}, "
            f"train-test={vals['train_vs_test']}, "
            f"val-test={vals['validation_vs_test']}, "
            f"label_conflict={vals['contradictory_labels_count']}"
        )
    lines += [
        f"  - Domain khac biet exact vs normalized: {exact_vs_norm_diff}",
        f"  - Domain khac biet normalized vs eTLD+1: {subdomain_diff}",
        f"  - Domain khong co public suffix (vd: IP): {no_suffix_count}",
        "",
        "2. PHAN BO CHIA TAP:",
    ]
    for r in split_rows:
        lines.append(
            f"  - {r['split']:10s}: n={r['total']:4d} | phishing={r['phishing_1']:4d} ({r['phishing_ratio_pct']:5.2f}%) "
            f"| tranco={r['tranco_proxy_0']:4d} | phish_days={r['phish_unique_dates']:2d} "
            f"| tranco_days={r['tranco_unique_dates']} ({r['tranco_dates']})"
        )
    lines += [
        "",
        "3. KIEM TRA LOOK-AHEAD FILTERING TRONG 01_prepare.py:",
        f"  - Tong domain Tranco lay mau (3 danh sach x 3.000): {lookahead_audit['tranco_total_sampled_rows']:,} "
        f"(duy nhat: {lookahead_audit['tranco_unique_sampled_domains']:,}, trung giua 3 danh sach: {lookahead_audit['tranco_duplicates_across_3_lists']})",
        f"  - Tong domain Tranco xung dot voi toan bo PhishTank snapshot bi loai: {lookahead_audit['total_unique_conflicting_domains_dropped']} "
        f"(khop manifest.json: {lookahead_audit['manifest_dropped_conflicting_benign_domains']})",
    ]
    for item in lookahead_audit["per_tranco_list_conflict_audit"]:
        lines.append(
            f"    * Tranco {item['list_date']}: {item['conflicts_with_full_phishtank']} xung dot voi full PhishTank "
            f"(trong do {item['conflicts_first_seen_in_phishtank_after_list_date']} xuat hien o PhishTank SAU ngay list_date, "
            f"{item['conflicts_first_seen_after_train_end']} SAU train_end, "
            f"{item['conflicts_first_seen_after_val_end']} SAU val_end)"
        )
    lines += [
        "",
        "4. PHAN BO HAI NUA TAP TEST (THEO TIMESTAMP):",
        f"  - Nua dau Test: n={test_halves['test_early']['n']}, phishing={test_halves['test_early']['phishing_1']} "
        f"({test_halves['test_early']['phishing_ratio_pct']}%) | {test_halves['test_early']['min_timestamp']} -> {test_halves['test_early']['max_timestamp']}",
        f"  - Nua sau Test: n={test_halves['test_late']['n']}, phishing={test_halves['test_late']['phishing_1']} "
        f"({test_halves['test_late']['phishing_ratio_pct']}%) | {test_halves['test_late']['min_timestamp']} -> {test_halves['test_late']['max_timestamp']}",
        "",
        "5. CANH BAO PHUONG PHAP:",
    ]
    lines.extend(f"  {c}" for c in summary["critical_risks_and_caveats"])

    txt_path = OUT_DIR / "bao_cao_kiem_toan_chi_tiet.txt"
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nDa luu ket qua audit tai: {OUT_DIR}")


if __name__ == "__main__":
    main()
