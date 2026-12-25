"""Phishing URL Classification: Xuất mẫu True Positive / False Negative từ Test sang Excel.

Không truy cập URL, không huấn luyện lại, không thay đổi tệp gốc.
Chạy trong thư mục Phishing_URL_Classification: python 11_xuat_mau_phishing_test.py
Chỉ sử dụng thư viện chuẩn Python, không cần pip install.
"""

import argparse
import csv
import re
import sys
import unicodedata
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

BASE = Path(__file__).resolve().parent
DEFAULT_SOURCE = BASE / "results" / "3thang" / "error_analysis" / "test_predictions.csv"
DEFAULT_OUTPUT = BASE / "results" / "3thang" / "error_analysis" / "Phan_Tich_Phishing_Test.xlsx"
N_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
N_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
N_PKG = "http://schemas.openxmlformats.org/package/2006/relationships"


def norm(s):
    s = unicodedata.normalize("NFKD", str(s or ""))
    s = "".join(c for c in s if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def find_col(cols, variants):
    normalized = {norm(c): c for c in cols}
    for item in variants:
        if item in normalized:
            return normalized[item]
    return None


def to_label(value):
    s = str(value or "").strip().lower()
    if s in {"1", "1.0", "true", "yes", "positive", "malicious", "phishing", "phish"}:
        return 1
    if s in {"0", "0.0", "false", "no", "negative", "benign", "safe", "tranco", "legitimate"}:
        return 0
    if "phishing" in s or "phish" in s:
        return 1
    if "benign" in s or "tranco" in s or "legit" in s:
        return 0
    return None


def to_number(value):
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def get_summary_threshold():
    path = BASE / "results" / "3thang" / "error_analysis" / "summary.txt"
    if path.exists():
        content = path.read_text(encoding="utf-8-sig", errors="replace")
        m = re.search(r"threshold\s*[:=]\s*(0?\.\d+|1(?:\.0+)?)", content, flags=re.I)
        if m:
            return float(m.group(1))
    return None


def safe_domain(value):
    """Chỉ hiển thị tên miền ở dạng vô hiệu hóa, không xuất URL phishing có thể bấm."""
    raw = str(value or "").strip()
    if not raw:
        return "(không có tên miền)"
    try:
        value = raw if "://" in raw else "https://" + raw
        host = urlsplit(value).hostname or raw
    except ValueError:
        host = raw
    host = host.strip().strip(".")[:180]
    host = "".join(c for c in host if c.isalnum() or c in ".-_")
    # Vô hiệu hóa dấu chấm để không khuyến khích truy cập thử domain phishing
    return host.replace(".", "[.]") if host else "(không xác định)"


def load_predictions(path, provided_threshold):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        cols = reader.fieldnames or []
        rows = list(reader)
    if not cols or not rows:
        raise ValueError("CSV rỗng hoặc thiếu hàng tiêu đề.")

    true_col = find_col(cols, ["y_true", "true_label", "actual_label", "label", "actual", "target", "ground_truth", "is_phishing", "dataset_label"])
    pred_col = find_col(cols, ["y_pred", "pred_label", "predicted_label", "prediction", "predicted", "pred", "prediction_label", "model_prediction", "predicted_class", "y_hat", "yhat", "is_alert", "alert"])
    score_col = find_col(cols, ["score", "phishing_score", "phish_score", "risk_score", "y_score", "probability", "phishing_probability", "prob_phishing", "prob_1", "p_phishing", "proba", "pred_proba", "pred_score", "score_phishing"])
    domain_col = find_col(cols, ["domain", "registered_domain", "host_domain", "hostname", "host", "url", "original_url", "input_url"])
    threshold_col = find_col(cols, ["threshold", "decision_threshold", "threshold_selected", "selected_threshold"])

    if true_col is None:
        raise ValueError(f"Không tìm được cột nhãn thật. Các cột CSV: {cols}")
    if pred_col is None and score_col is None:
        raise ValueError(f"Không tìm được cột dự đoán hay điểm AI. Các cột CSV: {cols}")

    threshold = provided_threshold if provided_threshold is not None else get_summary_threshold()
    if pred_col is None and threshold is None and threshold_col is None:
        raise ValueError("CSV thiếu cột dự đoán. Hãy cung cấp --threshold theo ngưỡng thực tế trên Test.")

    out, invalid = [], 0
    for i, r in enumerate(rows, start=2):
        truth = to_label(r.get(true_col))
        score = to_number(r.get(score_col)) if score_col else None
        pred = to_label(r.get(pred_col)) if pred_col else None
        if pred is None and score is not None:
            row_threshold = to_number(r.get(threshold_col)) if threshold_col else None
            th = row_threshold if row_threshold is not None else threshold
            if th is not None:
                pred = int(score >= th)
        if truth is None or pred is None:
            invalid += 1
            continue
        out.append({"truth": truth, "pred": pred, "score": score, "domain": safe_domain(r.get(domain_col) if domain_col else f"Mau_{i}"), "line": i})
    if not out:
        raise ValueError(f"Không đọc được nhãn dự đoán hợp lệ. Các cột CSV: {cols}")
    return out, invalid, cols


def cell(parent, ref, value, style=0):
    attrs = {"r": ref}
    if style:
        attrs["s"] = str(style)
    if isinstance(value, str) and value.startswith("="):
        el = ET.SubElement(parent, "c", attrs)
        ET.SubElement(el, "f").text = value[1:]
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        el = ET.SubElement(parent, "c", attrs)
        ET.SubElement(el, "v").text = str(value)
    else:
        attrs["t"] = "inlineStr"
        el = ET.SubElement(parent, "c", attrs)
        isa = ET.SubElement(el, "is")
        t = ET.SubElement(isa, "t")
        t.text = str(value if value is not None else "")[:500]


def col_letter(n):
    s = ""
    while n:
        n, rem = divmod(n - 1, 26)
        s = chr(65 + rem) + s
    return s


def make_sheet(sheet_rows, widths, filters=False, freeze=1):
    root = ET.Element("worksheet", {"xmlns": N_MAIN})
    ET.SubElement(root, "sheetViews").append(
        ET.Element("sheetView", {"workbookViewId": "0"})
    )
    view = root.find("sheetViews/sheetView")
    if freeze:
        ET.SubElement(view, "pane", {"ySplit": str(freeze), "topLeftCell": f"A{freeze+1}", "activePane": "bottomLeft", "state": "frozen"})
    ET.SubElement(root, "sheetFormatPr", {"defaultRowHeight": "18"})
    cols_el = ET.SubElement(root, "cols")
    for i, width in enumerate(widths, 1):
        ET.SubElement(cols_el, "col", {"min": str(i), "max": str(i), "width": str(width), "customWidth": "1"})
    data = ET.SubElement(root, "sheetData")
    for idx, row in enumerate(sheet_rows, start=1):
        row_el = ET.SubElement(data, "row", {"r": str(idx), "ht": "23" if idx == 1 else "20", "customHeight": "1"})
        for j, item in enumerate(row, start=1):
            if isinstance(item, tuple):
                value, style = item
            else:
                value, style = item, (1 if idx == 1 else (3 if idx % 2 == 0 else 0))
            cell(row_el, f"{col_letter(j)}{idx}", value, style)
    if filters and len(sheet_rows) >= 2:
        ET.SubElement(root, "autoFilter", {"ref": f"A1:{col_letter(len(sheet_rows[0]))}{len(sheet_rows)}"})
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


# Styles: 0 regular, 1 header, 2 numeric, 3 striped, 4 percent, 5 highlight
STYLES = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="3"><font><sz val="11"/><name val="Aptos"/><color rgb="FF18324C"/></font><font><b/><sz val="11"/><name val="Aptos"/><color rgb="FFFFFFFF"/></font><font><b/><sz val="11"/><name val="Aptos"/><color rgb="FF155E75"/></font></fonts>
<fills count="4"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF17659A"/><bgColor indexed="64"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFEDF6FC"/><bgColor indexed="64"/></patternFill></fill></fills>
<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style="thin"><color rgb="FFE1E9F0"/></left><right style="thin"><color rgb="FFE1E9F0"/></right><top style="thin"><color rgb="FFE1E9F0"/></top><bottom style="thin"><color rgb="FFE1E9F0"/></bottom><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="6"><xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0"/><xf numFmtId="2" fontId="0" fillId="0" borderId="1" xfId="0"/><xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0"/><xf numFmtId="10" fontId="2" fillId="3" borderId="1" xfId="0"/><xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0"/></cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'''


def export_xlsx(path, sheets):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        types = ET.Element("Types", xmlns="http://schemas.openxmlformats.org/package/2006/content-types")
        ET.SubElement(types, "Default", Extension="rels", ContentType="application/vnd.openxmlformats-package.relationships+xml")
        ET.SubElement(types, "Default", Extension="xml", ContentType="application/xml")
        ET.SubElement(types, "Override", PartName="/xl/workbook.xml", ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml")
        ET.SubElement(types, "Override", PartName="/xl/styles.xml", ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml")
        for i in range(1, len(sheets) + 1):
            ET.SubElement(types, "Override", PartName=f"/xl/worksheets/sheet{i}.xml", ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml")
        z.writestr("[Content_Types].xml", ET.tostring(types, encoding="utf-8", xml_declaration=True))
        root_rels = ET.Element("Relationships", xmlns=N_PKG)
        ET.SubElement(root_rels, "Relationship", Id="rId1", Type=f"{N_REL}/officeDocument", Target="xl/workbook.xml")
        z.writestr("_rels/.rels", ET.tostring(root_rels, encoding="utf-8", xml_declaration=True))
        workbook = ET.Element("workbook", {"xmlns": N_MAIN, "xmlns:r": N_REL})
        ss = ET.SubElement(workbook, "sheets")
        rels = ET.Element("Relationships", xmlns=N_PKG)
        for i, (name, sheet_bytes) in enumerate(sheets, 1):
            ET.SubElement(ss, "sheet", {"name": name, "sheetId": str(i), f"{{{N_REL}}}id": f"rId{i}"})
            ET.SubElement(rels, "Relationship", Id=f"rId{i}", Type=f"{N_REL}/worksheet", Target=f"worksheets/sheet{i}.xml")
            z.writestr(f"xl/worksheets/sheet{i}.xml", sheet_bytes)
        ET.SubElement(rels, "Relationship", Id=f"rId{len(sheets)+1}", Type=f"{N_REL}/styles", Target="styles.xml")
        ET.SubElement(workbook, "calcPr", {"calcId": "191029", "fullCalcOnLoad": "1"})
        z.writestr("xl/workbook.xml", ET.tostring(workbook, encoding="utf-8", xml_declaration=True))
        z.writestr("xl/_rels/workbook.xml.rels", ET.tostring(rels, encoding="utf-8", xml_declaration=True))
        z.writestr("xl/styles.xml", STYLES)


def main():
    parser = argparse.ArgumentParser(description="Xuất minh họa mẫu phishing TP và FN từ kết quả Test của nghiên cứu")
    parser.add_argument("--input", default=str(DEFAULT_SOURCE), help="Đường dẫn file test_predictions.csv")
    parser.add_argument("--out", default=str(DEFAULT_OUTPUT), help="Đường dẫn .xlsx sẽ tạo")
    parser.add_argument("--limit", type=int, default=20, help="Số mẫu minh họa mỗi nhóm (mặc định 20)")
    parser.add_argument("--threshold", type=float, help="Chỉ dùng nếu CSV chưa có cột nhãn dự đoán")
    args = parser.parse_args()
    path = Path(args.input)
    if not path.is_file():
        print(f"KHONG TIM THAY FILE: {path}")
        sys.exit(1)
    try:
        records, skipped, fields = load_predictions(path, args.threshold)
    except (ValueError, OSError) as e:
        print(f"KHONG THE DOC DU LIEU: {e}")
        sys.exit(1)
    counts = Counter((r["truth"], r["pred"]) for r in records)
    tn, fp, fn, tp = counts[(0, 0)], counts[(0, 1)], counts[(1, 0)], counts[(1, 1)]
    print(f"Tong mau duoc doc: {len(records)} | TP={tp} | FN={fn} | TN={tn} | FP={fp} | Dong bo qua={skipped}")
    if skipped:
        print("CANH BAO: Mot so dong khong doc duoc nhan/du doan, can kiem tra lai CSV.")
    print("LUU Y: Tranco la nhom doi chung, khong phai chung nhan ten mien an toan.")

    summary = [
        ["Phishing URL Classification - TONG QUAN KET QUA TEST", "Gia tri"],
        ["Tep nguon", str(path.relative_to(BASE)) if path.is_relative_to(BASE) else str(path)],
        ["So mau doc duoc", len(records)],
        ["So dong bo qua", skipped],
        ["Phishing phat hien dung (TP)", tp],
        ["Phishing bi bo sot (FN)", fn],
        ["Doi chung bi canh bao nham (FP)", fp],
        ["Doi chung nhan dien dung (TN)", tn],
        ["So mau Test", len(records)],
        ["Recall", ("=IFERROR(B5/(B5+B6),0)", 4)],
        ["FPR", ("=IFERROR(B7/(B7+B8),0)", 4)],
        ["Ghi chu", "Mau minh hoa: toi da " + str(max(args.limit, 0)) + " ten mien / nhom"],
        ["Canh bao", "Khong mo URL phishing; ten mien da duoc vo hieu hoa bang [.]"],
        ["Gioi han", "Nhan Tranco khong xac nhan URL an toan"],
        ["Gioi han", "Ket qua tren bo Test nghien cuu, khong phai kiem thu thuc dia"],
    ]

    def sample_rows(kind):
        data = [r for r in records if (r["truth"], r["pred"]) == kind][:max(args.limit, 0)]
        out = [["STT", "Ten mien (da vo hieu hoa)", "Nhan that", "AI du doan", "Diem AI", "Dong trong CSV"]]
        for i, r in enumerate(data, 1):
            out.append([i, r["domain"], "Phishing (1)", "Phishing (1)" if kind == (1, 1) else "Khong canh bao (0)", round(r["score"], 6) if r["score"] is not None else "Khong co diem", r["line"]])
        if not data:
            out.append(["", "Khong tim thay mau trong CSV", "", "", "", ""])
        return out

    sheets = [
        ("Tong_quan", make_sheet(summary, [42, 95], False, 1)),
        ("Phat_hien_dung", make_sheet(sample_rows((1, 1)), [9, 45, 19, 25, 16, 19], True, 1)),
        ("Bo_sot_phishing", make_sheet(sample_rows((1, 0)), [9, 45, 19, 25, 16, 19], True, 1)),
    ]
    output_path = Path(args.out)
    export_xlsx(output_path, sheets)
    print("DA XUAT FILE EXCEL:", output_path)
    print("3 SHEET: Tong_quan | Phat_hien_dung | Bo_sot_phishing")
    print("So luong 222 TP va 502 FN la tham chieu cu; hay dung so lieu vua doc neu khac.")


if __name__ == "__main__":
    main()
