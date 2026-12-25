"""Phishing URL Classification - Demo URL analysis in VS Code and save each prediction to a CSV.

Place this file next to 03_predict.py inside Phishing_URL_Classification.
Run: python 10_demo_xuat_ket_qua_csv.py
Uses the existing 3-month model; does not open or visit submitted URLs.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
PREDICT_SCRIPT = ROOT / "03_predict.py"
MODEL = ROOT / "results" / "3thang" / "best_model.joblib"
OUTPUT = ROOT / "results" / "demo_url" / "ket_qua_du_doan.csv"

COLUMNS = ["thoi_gian", "url_nhap", "domain", "diem_ai", "nguong_canh_bao", "ket_qua"]


def extract_result(output: str):
    domain_match = re.search(r"(?im)^Domain:\s*(.+?)\s*$", output)
    score_match = re.search(
        r"(?im)^Score:\s*([0-9]+(?:\.[0-9]+)?)\s*\|\s*Threshold:\s*([0-9]+(?:\.[0-9]+)?)",
        output,
    )
    result_match = re.search(r"(?im)^Result:\s*(.*?)\s*$", output)
    if not (domain_match and score_match and result_match):
        return None
    return {
        "domain": domain_match.group(1).strip(),
        "diem_ai": score_match.group(1),
        "nguong_canh_bao": score_match.group(2),
        "ket_qua": result_match.group(1).strip(),
    }


def save_row(url: str, data: dict[str, str]):
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig allows Excel to display Vietnamese column headings correctly.
    needs_header = not OUTPUT.exists() or OUTPUT.stat().st_size == 0
    with OUTPUT.open("a", encoding="utf-8-sig" if needs_header else "utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        if needs_header:
            writer.writeheader()
        writer.writerow({
            "thoi_gian": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "url_nhap": url,
            **data,
        })


def main():
    print("=" * 65)
    print("Phishing URL Classification - DU DOAN PHISHING TREN VS CODE + TU DONG XUAT CSV")
    print("Mo hinh: LightGBM | Bo du lieu nghien cuu 3 thang")
    print("Phan tich offline, KHONG mo hay truy cap URL duoc nhap.")
    print("Nhap 0 hoac exit de thoat.\n")

    if not PREDICT_SCRIPT.is_file():
        print("LOI: Khong tim thay 03_predict.py. Hay de file nay trong Phishing_URL_Classification.")
        return 1
    if not MODEL.is_file():
        print("LOI: Khong tim thay results/3thang/best_model.joblib.")
        return 1

    while True:
        try:
            url = input("Nhap URL hoac ten mien: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nDa thoat.")
            break
        if url.lower() in {"0", "exit", "quit"}:
            print("Da thoat.")
            break
        if not url:
            print("Vui long nhap URL hoac ten mien.\n")
            continue

        command = [sys.executable, str(PREDICT_SCRIPT), "--model", str(MODEL), url]
        try:
            proc = subprocess.run(
                command, cwd=ROOT, capture_output=True,
                text=True, encoding="utf-8", errors="replace", timeout=60,
            )
        except subprocess.TimeoutExpired:
            print("LOI: Chuong trinh du doan qua thoi gian gioi han, khong luu dong nay.\n")
            continue

        print("\n" + "-" * 65)
        print("KET QUA PHAN TICH")
        print("-" * 65)
        print(proc.stdout.strip() or "(Khong co dau ra)")
        if proc.returncode != 0:
            print("LOI khi du doan:")
            print(proc.stderr.strip() or f"Exit code {proc.returncode}")
            print("Khong luu dong bi loi.\n")
            continue

        data = extract_result(proc.stdout)
        if data is None:
            print("Khong doc duoc cau truc ket qua; khong ghi CSV de tranh sai so.")
            print("Hay kiem tra output cua 03_predict.py.\n")
            continue

        save_row(url, data)
        print(f"DA LUU KET QUA: {OUTPUT.relative_to(ROOT)}")
        print("Luu y: Diem AI KHONG phai bang chung URL an toan.\n")

    if OUTPUT.exists():
        print(f"File ket qua: {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
