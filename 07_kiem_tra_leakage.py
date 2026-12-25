"""Phishing URL Classification: audit of domain identity and temporal/source limitations.

Offline diagnostic only: DOES NOT alter datasets, trained models, or access URLs.
Run from Phishing_URL_Classification: python 07_kiem_tra_leakage.py
"""
import argparse
from pathlib import Path

import pandas as pd

from features import host_domain


def line(title, value):
    return f"{title}: {value}"


def count_table(data, keys):
    tab = data.groupby(keys, dropna=False).size().rename("count").reset_index()
    return tab.sort_values(keys).reset_index(drop=True)


def main():
    parser = argparse.ArgumentParser(description="Offline leakage/temporal audit")
    parser.add_argument("--data", default="data/processed/domains_3thang.csv")
    parser.add_argument("--train-end", default="2026-08-31")
    parser.add_argument("--val-end", default="2026-09-30")
    parser.add_argument("--out", default="results/3thang/leakage_audit")
    args = parser.parse_args()

    input_path = Path(args.data)
    if not input_path.is_file():
        raise FileNotFoundError(f"Missing data: {input_path}")
    data = pd.read_csv(input_path, dtype={"domain": "string", "source": "string"})
    mandatory = {"domain", "timestamp", "label", "source"}
    absent = mandatory - set(data.columns)
    if absent:
        raise ValueError(f"Missing columns: {sorted(absent)}")
    data["timestamp"] = pd.to_datetime(data["timestamp"], utc=True, errors="coerce")
    data["label"] = pd.to_numeric(data["label"], errors="coerce")
    bad_dates = int(data["timestamp"].isna().sum())
    bad_labels = int((~data["label"].isin([0, 1])).sum())
    if bad_dates or bad_labels:
        raise ValueError(f"Invalid dates={bad_dates}; invalid labels={bad_labels}. Correct before auditing.")

    # Input-domain identity: direct repetitions AND normalized registrable domains.
    data["normalized_domain"] = data["domain"].fillna("").map(host_domain)
    invalid_domains = int((data["normalized_domain"] == "").sum())
    normalization_mismatch = int(
        (data["normalized_domain"] != data["domain"].fillna("").str.lower().str.strip()).sum()
    )
    repeated_exact = int(data["domain"].duplicated().sum())
    repeated_normalized = int(data["normalized_domain"].duplicated().sum())
    contradictory_labels = int((data.groupby("normalized_domain")["label"].nunique() > 1).sum())

    train_end = pd.Timestamp(args.train_end, tz="UTC") + pd.Timedelta(days=1) - pd.Timedelta(seconds=1)
    val_end = pd.Timestamp(args.val_end, tz="UTC") + pd.Timedelta(days=1) - pd.Timedelta(seconds=1)
    if val_end <= train_end:
        raise ValueError("Validation cutoff must be later than training cutoff")

    data["split"] = "test"
    data.loc[data.timestamp <= train_end, "split"] = "train"
    data.loc[(data.timestamp > train_end) & (data.timestamp <= val_end), "split"] = "validation"
    data["month"] = data["timestamp"].dt.strftime("%Y-%m")
    data["date"] = data["timestamp"].dt.strftime("%Y-%m-%d")
    order = ["train", "validation", "test"]
    domains_by_split = {k: set(data.loc[data.split == k, "normalized_domain"]) for k in order}
    overlaps = {
        "train_validation": len(domains_by_split["train"] & domains_by_split["validation"]),
        "train_test": len(domains_by_split["train"] & domains_by_split["test"]),
        "validation_test": len(domains_by_split["validation"] & domains_by_split["test"]),
    }

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    by_month = count_table(data, ["split", "month", "source", "label"])
    by_month.to_csv(out / "phan_bo_theo_thang.csv", index=False, encoding="utf-8-sig")
    neg_by_date = count_table(data.loc[data.label == 0], ["date", "source"])
    neg_by_date.to_csv(out / "ngay_ghi_nhan_nhan_0.csv", index=False, encoding="utf-8-sig")

    report = [
        "Phishing URL Classification - BAO CAO KIEM TRA RUI RO LEAKAGE VA SAI LECH THOI GIAN",
        "(Chuong trinh chi doc du lieu, khong sua data/model, khong mo URL)",
        "",
        line("Nguon file", str(input_path)),
        line("Tong so ban ghi", len(data)),
        line("So domain trung chinh xac", repeated_exact),
        line("So domain trung sau khi chuan hoa", repeated_normalized),
        line("So domain co nhan xung dot", contradictory_labels),
        line("Domain khong hop le/rong", invalid_domains),
        line("Domain khac biet sau chuan hoa", normalization_mismatch),
        "",
        "CHIA TAP (cung logic thoi gian voi 02_train.py)",
    ]
    for group in order:
        x = data[data.split == group]
        report.append(f"{group}: n={len(x)}; phishing (1)={int((x.label==1).sum())}; "
                      f"Tranco proxy (0)={int((x.label==0).sum())}")
    report += [
        line("Trung train-validation", overlaps["train_validation"]),
        line("Trung train-test", overlaps["train_test"]),
        line("Trung validation-test", overlaps["validation_test"]),
        "",
        "NGUON DU LIEU THEO THANG",
        by_month.to_string(index=False),
        "",
        "NGAY GAN CHO CAC MAU NHAN 0 (TRANCO)",
        neg_by_date.to_string(index=False),
    ]

    for group in order:
        negatives = data[(data.split == group) & (data.label == 0)]
        if len(negatives):
            concentration = negatives.date.value_counts(normalize=True).iloc[0]
            report.append(f"{group}: {concentration*100:.2f}% mau nhan 0 nam cung mot ngay")

    test = data[data.split == "test"].sort_values("timestamp")
    if len(test):
        mid = len(test) // 2
        for title, subset in [("nua dau Test", test.iloc[:mid]), ("nua cuoi Test", test.iloc[mid:])]:
            report.append(f"{title}: {len(subset)} mau, {int((subset.label==1).sum())} phishing "
                          f"({100*subset.label.mean():.2f}%)")

    report += [
        "",
        "DANH GIA CAC RUI RO CHUA DUOC PHEP KIEM TRA TRUNG LOAI TRU:",
        "[CANH BAO] PhishTank verified_online.csv (online-valid) la snapshot cac URL con hoat dong o ngay tai, "
        "khong phai bo mau lich su dong thoi voi ba Tranco lists.",
        "[CANH BAO] timestamp PhishTank = submission_time; timestamp Tranco = list_date. "
        "Hai loai thoi gian khac nhau; viec cat theo thoi gian co the gay sai lech.",
        "[CANH BAO] 01_prepare.py loai domain Tranco co mat trong TOAN BO PhishTank snapshot "
        "truoc khi chia thoi gian: co nguy co su dung thong tin tuong lai de loc tap am tinh.",
        "[CANH BAO] Tranco la proxy nhan 0, khong phai tap benign da xac minh; "
        "dac trung co the hoc khac biet nguon lay mau.",
        "[CANH BAO] 02_train.py thay seed LightGBM 42/43/44 nhung khong bat sampling ngau nhien, "
        "nen ket qua giong nhau khong phai bang chung 3 lan thu doc lap.",
        "[GIOI HAN] Zero-trung-domain khong chung minh temporal generalization, khong "
        "chung minh khong co selection bias va khong chung minh domain nhan 0 an toan.",
        "",
        "KET LUAN: Day la bao cao audit ban dau. Khong thay doi ket qua huan luyen hien tai.",
        "Can thiet ke lai cach thu thap historical snapshots cho ca hai nhom neu muon "
        "khai bao danh gia du doan theo thoi gian mot cach chat che.",
    ]
    (out / "bao_cao_kiem_tra.txt").write_text("\n".join(report) + "\n", encoding="utf-8-sig")
    print("DA HOAN THANH AUDIT (khong thay doi mo hinh hay website)")
    print(f"SO BAN GHI: {len(data)}")
    print(f"TRUNG DOMAIN: {repeated_exact} | SAU CHUAN HOA: {repeated_normalized}")
    print(f"XUNG DOT NHAN: {contradictory_labels}")
    print(f"TRUNG GIUA 3 TAP: {overlaps}")
    print(f"DA LUU BAO CAO: {out / 'bao_cao_kiem_tra.txt'}")
    print("LUU Y: Co rui ro temporal/selection bias du khong trung domain.")


if __name__ == "__main__":
    main()
