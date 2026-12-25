"""Phishing URL Classification - Tao slide trinh chieu cuoi ky (.pptx, 14 trang, chinh sua truc tiep duoc).

Bo cuc hoc thuat toi gian nhu bai bao cao sinh vien:
  - Khong dung Canva, khong do hoa trang tri ruom ra.
  - Su dung bang native cua PowerPoint, hop van ban chinh sua truc tiep
    va cac bieu do PNG 300 DPI vua tao tu so lieu thuc nghiem that.

Chay tu thu muc goc Phishing_URL_Classification:
    .\\.venv\\Scripts\\python.exe cuoi_ky_outputs/phan_tich_cuoi_ky/04_tao_slide_pptx.py
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

BASE_DIR = Path(__file__).resolve().parent
AUDIT_DIR = BASE_DIR / "ket_qua" / "audit"
MODEL_DIR = BASE_DIR / "ket_qua" / "mo_hinh"
FIG_DIR = BASE_DIR / "bieu_do"
OUT_PPTX = BASE_DIR / "BAO_CAO_CUOI_KY.pptx"

NAVY = RGBColor(0x1B, 0x36, 0x5D)
TEAL = RGBColor(0x1F, 0x7A, 0x8C)
TEXT_DARK = RGBColor(0x1F, 0x29, 0x37)
TEXT_MUTED = RGBColor(0x4B, 0x55, 0x63)
BORDER_GRAY = RGBColor(0xCB, 0xD5, 0xE1)
ROW_ALT = RGBColor(0xF1, 0xF5, 0xF9)
ROW_HI = RGBColor(0xE6, 0xF4, 0xF1)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
FONT_NAME = "Calibri"


def add_header(slide, title: str, subtitle: str, page_no: int, total_pages: int = 14) -> None:
    # Duong ke mong phia tren va tieu de sach se
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.10))
    bar.fill.solid()
    bar.fill.fore_color.rgb = NAVY
    bar.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(0.55), Inches(0.22), Inches(11.6), Inches(0.65))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = title
    p.font.name = FONT_NAME
    p.font.size = Pt(22)
    p.font.bold = True
    p.font.color.rgb = NAVY

    if subtitle:
        p2 = tf.add_paragraph()
        p2.text = subtitle
        p2.font.name = FONT_NAME
        p2.font.size = Pt(11.5)
        p2.font.color.rgb = TEXT_MUTED

    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.55), Inches(0.95), Inches(12.23), Inches(0.02))
    line.fill.solid()
    line.fill.fore_color.rgb = BORDER_GRAY
    line.line.fill.background()

    # Footer
    ft = slide.shapes.add_textbox(Inches(0.55), Inches(7.12), Inches(12.23), Inches(0.28))
    ftf = ft.text_frame
    ftf.margin_left = ftf.margin_top = ftf.margin_right = ftf.margin_bottom = 0
    fp = ftf.paragraphs[0]
    fp.text = f"Đề tài: Phân loại Phishing URL theo thời gian và tránh Domain Leakage   |   Trang {page_no}/{total_pages}"
    fp.font.name = FONT_NAME
    fp.font.size = Pt(9.5)
    fp.font.color.rgb = TEXT_MUTED
    fp.alignment = PP_ALIGN.RIGHT


def add_bullets(slide, left, top, width, height, items: list[tuple[str, str]], font_size: float = 13.0) -> None:
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.05)
    tf.margin_right = Inches(0.05)
    tf.margin_top = Inches(0.04)
    tf.margin_bottom = Inches(0.04)

    for idx, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(7)
        p.line_spacing = 1.15
        if lead:
            r1 = p.add_run()
            r1.text = f"• {lead}: "
            r1.font.name = FONT_NAME
            r1.font.size = Pt(font_size)
            r1.font.bold = True
            r1.font.color.rgb = NAVY
            r2 = p.add_run()
            r2.text = body
            r2.font.name = FONT_NAME
            r2.font.size = Pt(font_size)
            r2.font.color.rgb = TEXT_DARK
        else:
            r = p.add_run()
            r.text = f"• {body}"
            r.font.name = FONT_NAME
            r.font.size = Pt(font_size)
            r.font.color.rgb = TEXT_DARK


def add_table(slide, left, top, width, height, headers: list[str], rows: list[list[str]], col_widths: list[float] | None = None, font_size: float = 10.5, highlight_row: int | None = None) -> None:
    shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(left), Inches(top), Inches(width), Inches(height))
    tbl = shape.table
    if col_widths:
        for i, cw in enumerate(col_widths):
            tbl.columns[i].width = Inches(cw)

    # Header row
    for j, h in enumerate(headers):
        cell = tbl.cell(0, j)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = cell.text_frame.paragraphs[0]
        p.text = h
        p.font.name = FONT_NAME
        p.font.size = Pt(font_size)
        p.font.bold = True
        p.font.color.rgb = WHITE
        p.alignment = PP_ALIGN.CENTER if j > 0 else PP_ALIGN.LEFT

    # Body rows
    for i, row in enumerate(rows):
        bg = ROW_HI if (highlight_row is not None and i == highlight_row) else (ROW_ALT if i % 2 == 1 else WHITE)
        for j, val in enumerate(row):
            cell = tbl.cell(i + 1, j)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.text = str(val)
            p.font.name = FONT_NAME
            p.font.size = Pt(font_size)
            p.font.bold = (highlight_row is not None and i == highlight_row) or (j == 0)
            p.font.color.rgb = TEXT_DARK
            p.alignment = PP_ALIGN.CENTER if j > 0 else PP_ALIGN.LEFT


def add_picture_fit(slide, img_path: Path, left: float, top: float, max_w: float, max_h: float) -> None:
    from PIL import Image
    with Image.open(img_path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    w = iw * ratio
    h = ih * ratio
    x = left + (max_w - w) / 2
    y = top + (max_h - h) / 2
    slide.shapes.add_picture(str(img_path), Inches(x), Inches(y), width=Inches(w), height=Inches(h))


def main() -> None:
    comp_df = pd.read_csv(MODEL_DIR / "bang_so_sanh_lr_va_lgbm.csv")
    seed_df = pd.read_csv(MODEL_DIR / "bang_on_dinh_lightgbm_3_seed.csv")
    exp_json = json.loads((MODEL_DIR / "ket_qua_thuc_nghiem_day_du.json").read_text(encoding="utf-8"))
    audit_json = json.loads((AUDIT_DIR / "kiem_toan_leakage_va_thoi_gian.json").read_text(encoding="utf-8"))

    lr = comp_df.iloc[0]
    lgb = comp_df.iloc[1]
    s_sum = exp_json["lightgbm_main_3_seeds"]["summary_3_seeds"]

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # --- SLIDE 1: TRANG BIA ---
    s1 = prs.slides.add_slide(blank)
    top_band = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.28))
    top_band.fill.solid()
    top_band.fill.fore_color.rgb = NAVY
    top_band.line.fill.background()

    tb = s1.shapes.add_textbox(Inches(0.9), Inches(1.55), Inches(11.5), Inches(3.2))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "BÁO CÁO KẾT QUẢ THỰC NGHIỆM CUỐI KỲ – PHÂN LOẠI PHISHING URL"
    p.font.name = FONT_NAME
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = TEAL

    p2 = tf.add_paragraph()
    p2.space_before = Pt(14)
    p2.text = "Phân loại Phishing URL theo thời gian và tránh Domain Leakage"
    p2.font.name = FONT_NAME
    p2.font.size = Pt(34)
    p2.font.bold = True
    p2.font.color.rgb = NAVY

    p3 = tf.add_paragraph()
    p3.space_before = Pt(16)
    p3.text = (
        "Kiểm toán dữ liệu & rò rỉ tên miền (12.550 mẫu) • So sánh Logistic Regression và LightGBM "
        "tại ngưỡng Validation FPR ≤ 1% • Kiểm tra độ ổn định 3 seed • Liên hệ Agarwal & Vasek (2026)"
    )
    p3.font.name = FONT_NAME
    p3.font.size = Pt(14.5)
    p3.font.color.rgb = TEXT_MUTED

    box = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.9), Inches(5.05), Inches(11.5), Inches(1.45))
    box.fill.solid()
    box.fill.fore_color.rgb = ROW_ALT
    box.line.color.rgb = BORDER_GRAY
    btf = box.text_frame
    btf.word_wrap = True
    btf.margin_left = Inches(0.25)
    btf.margin_top = Inches(0.18)
    bp = btf.paragraphs[0]
    bp.text = "Tóm tắt kết quả chính (tập Test n = 3.708; 0 trùng eTLD+1 giữa Train/Validation/Test):"
    bp.font.name = FONT_NAME
    bp.font.size = Pt(12.5)
    bp.font.bold = True
    bp.font.color.rgb = NAVY
    bp2 = btf.add_paragraph()
    bp2.space_before = Pt(6)
    bp2.text = (
        f"• LightGBM (seed=42): Test PR-AUC = {lgb['test_pr_auc']:.5f} | ROC-AUC = {lgb['test_roc_auc']:.5f} | "
        f"FPR = {lgb['test_fpr']*100:.2f}% | Recall = {lgb['test_recall']*100:.2f}% | Precision = {lgb['test_precision']*100:.2f}%\n"
        f"• Logistic Regression (Baseline): Test PR-AUC = {lr['test_pr_auc']:.5f} | ROC-AUC = {lr['test_roc_auc']:.5f} | "
        f"FPR = {lr['test_fpr']*100:.2f}% | Recall = {lr['test_recall']*100:.2f}%"
    )
    bp2.font.name = FONT_NAME
    bp2.font.size = Pt(12)
    bp2.font.color.rgb = TEXT_DARK

    # --- SLIDE 2: BOI CANH & MUC TIEU ---
    s2 = prs.slides.add_slide(blank)
    add_header(s2, "1. Bối cảnh và mục tiêu nghiên cứu", "Đặt vấn đề về Domain Leakage, Temporal Leakage và phạm vi thực nghiệm Phân loại Phishing URL", 2)
    add_bullets(
        s2,
        0.65,
        1.25,
        12.0,
        5.5,
        [
            ("Bài toán thực tiễn", "Các chiến dịch phishing liên tục tạo tên miền mới với vòng đời ngắn (~8,6 ngày theo Agarwal & Vasek, 2026), làm giảm hiệu lực của danh sách chặn tĩnh."),
            ("Hai nguồn đánh giá lạc quan sai lệch", "(1) Domain Leakage: cùng eTLD+1 xuất hiện ở cả Train và Test khi chia ngẫu nhiên; (2) Temporal Leakage: dùng thông tin tương lai khi tiền xử lý hoặc gộp mốc thời gian không tương thích."),
            ("Mục tiêu 1 – Kiểm toán dự án & dữ liệu", "Phân tách dữ liệu thật với dữ liệu demo; kiểm tra trùng tên miền 3 cấp độ, rò rỉ look-ahead trong 01_prepare.py và sai lệch thời gian giữa PhishTank và Tranco."),
            ("Mục tiêu 2 – So sánh mô hình công bằng", "Đánh giá Logistic Regression (baseline) và LightGBM (mô hình chính) trên cùng dữ liệu, cùng 13 đặc trưng từ vựng ngoại tuyến và ngưỡng chọn duy nhất trên Validation (FPR ≤ 1%)."),
            ("Mục tiêu 3 – Kiểm tra độ ổn định & liên hệ khoa học", "Đo biến thiên LightGBM qua 3 seed (42, 43, 44) khi bật bagging/subsampling; đối chiếu bảng công bố Agarwal & Vasek (2026) và tổng hợp 5 công trình liên quan có DOI."),
        ],
        font_size=14.0,
    )

    # --- SLIDE 3: DU LIEU & PHAN BO ---
    s3 = prs.slides.add_slide(blank)
    add_header(s3, "2. Dữ liệu thật, phân tách demo và chia tập Train/Val/Test", "Xác minh trực tiếp trên data/processed/domains_3thang.csv (12.550 tên miền duy nhất)", 3)
    add_table(
        s3,
        0.55,
        1.20,
        5.55,
        2.55,
        ["Tập dữ liệu", "Tổng", "PhishTank (1)", "Tranco (0)", "% Phish"],
        [
            ["Train (08/2026)", "4.406", "1.412", "2.994", "32,05%"],
            ["Validation (09/2026)", "4.436", "1.446", "2.990", "32,60%"],
            ["Test (01–15/10/2026)", "3.708", "724", "2.984", "19,53%"],
            ["Tổng cộng", "12.550", "3.582", "8.968", "28,54%"],
        ],
        col_widths=[1.85, 0.85, 1.05, 0.95, 0.85],
        font_size=10.5,
        highlight_row=3,
    )
    add_bullets(
        s3,
        0.55,
        3.95,
        5.55,
        3.0,
        [
            ("Dữ liệu thật", "PhishTank verified_online.csv (64.256 dòng, snapshot ~15/10/2026) và 3 danh sách Tranco Top-1M (15/08, 15/09, 14/10/2026)."),
            ("Dữ liệu demo (loại trừ)", "Thư mục demo/ chứa 450 URL .test giả lập chỉ dùng kiểm thử kỹ thuật, không dùng báo cáo."),
            ("An toàn thực nghiệm", "Không mở/truy cập bất kỳ URL nào; chỉ trích xuất đặc trưng chuỗi ngoại tuyến."),
        ],
        font_size=11.5,
    )
    add_picture_fit(s3, FIG_DIR / "01_phan_bo_du_lieu_train_val_test.png", 6.25, 1.15, 6.60, 5.75)

    # --- SLIDE 4: KIEM TOAN LEAKAGE & THOI GIAN ---
    s4 = prs.slides.add_slide(blank)
    add_header(s4, "3. Kiểm toán Domain Leakage và rủi ro thời gian", "Không trùng tên miền là điều kiện cần, chưa phải điều kiện đủ để chứng minh dự đoán theo thời gian", 4)
    add_table(
        s4,
        0.55,
        1.18,
        12.23,
        1.85,
        ["Cấp độ kiểm tra Domain Leakage", "Trùng toàn tập", "Xung đột nhãn", "Train–Val", "Train–Test", "Val–Test", "Kết luận"],
        [
            ["Tên miền chính xác (exact_domain)", "0", "0", "0", "0", "0", "Đạt (0 trùng)"],
            ["Sau chuẩn hóa chuỗi & IDNA (host_domain)", "0", "0", "0", "0", "0", "Đạt (0 trùng)"],
            ["Tên miền đăng ký (eTLD+1)", "0", "0", "0", "0", "0", "Đạt (0 trùng)"],
        ],
        col_widths=[3.63, 1.3, 1.4, 1.25, 1.35, 1.25, 2.05],
        font_size=10.5,
    )
    add_bullets(
        s4,
        0.55,
        3.25,
        12.23,
        3.75,
        [
            ("Rủi ro Look-ahead Filtering (01_prepare.py)", "Loại domain Tranco có mặt trong TOÀN BỘ snapshot PhishTank trước khi chia thời gian (10 domain bị loại trên 9.000 mẫu Tranco; trong snapshot này 0 ca nộp lần đầu sau list_date nhưng vẫn dùng snapshot tương lai tháng 10/2026)."),
            ("Khác biệt bản chất mốc thời gian", "PhishTank dùng submission_time rải đều 76 ngày (chịu survivorship bias vì chỉ giữ URL còn sống tới 15/10); Tranco dùng list_date khiến 100% nhãn 0 dồn vào đúng 3 ngày (15/08, 15/09, 14/10/2026)."),
            ("Nhãn proxy Tranco", "Tranco chỉ phản ánh độ phổ biến, không phải tập URL hợp pháp xác minh độc lập; tồn tại rủi ro source/selection bias."),
            ("Định vị phương pháp", "Thực nghiệm Phân loại Phishing URL được báo cáo là đánh giá thăm dò trên dữ liệu hiện có, không tạo timestamp giả và không tuyên bố đã giải quyết hoàn toàn Temporal Leakage."),
        ],
        font_size=12.5,
    )

    # --- SLIDE 5: PHUONG PHAP & THIET LAP ---
    s5 = prs.slides.add_slide(blank)
    add_header(s5, "4. Phương pháp, đặc trưng và thiết lập huấn luyện", "Đánh giá tương đương giữa Logistic Regression (baseline) và LightGBM (mô hình chính)", 5)
    add_bullets(
        s5,
        0.55,
        1.20,
        6.0,
        5.7,
        [
            ("13 đặc trưng từ vựng ngoại tuyến (features.py)", "domain_length, stem_length, dot_count, hyphen_count, digit_count, digit_ratio, vowel_ratio, entropy, longest_label, tld_length, punycode, starts_digit, double_hyphen."),
            ("Logistic Regression (Baseline, seed=42)", "StandardScaler + LogisticRegression(max_iter=1000, class_weight='balanced', random_state=42)."),
            ("LightGBM (Mô hình chính, seeds 42/43/44)", "n_estimators=220, learning_rate=0.05, num_leaves=15, max_depth=6, class_weight='balanced', bật subsample=0.80, subsample_freq=1, colsample_bytree=0.80."),
            ("Quy tắc chọn ngưỡng nghiêm ngặt", "Chỉ chọn ngưỡng trên tập âm tính Validation (n = 2.990) sao cho Validation FPR ≤ 1% (29/2.990 = 0,97%). Tuyệt đối không dùng Test để chọn ngưỡng hay mô hình."),
        ],
        font_size=12.5,
    )
    # Bang top dac trung quan trong cua LightGBM
    fi_df = pd.read_csv(MODEL_DIR / "muc_do_quan_trong_dac_trung_lgbm.csv").head(8)
    fi_rows = [[r["feature"], f"{r['gain_mean_3seed']:,.1f}", f"{r['split_mean_3seed']:.1f}"] for _, r in fi_df.iterrows()]
    tb_fi = s5.shapes.add_textbox(Inches(6.85), Inches(1.18), Inches(5.9), Inches(0.4))
    p_fi = tb_fi.text_frame.paragraphs[0]
    p_fi.text = "Top 8 đặc trưng quan trọng nhất của LightGBM (TB 3 seed):"
    p_fi.font.name = FONT_NAME
    p_fi.font.size = Pt(12.5)
    p_fi.font.bold = True
    p_fi.font.color.rgb = NAVY
    add_table(
        s5,
        6.85,
        1.65,
        5.9,
        4.45,
        ["Đặc trưng từ vựng", "Gain trung bình", "Số lần tách (Split)"],
        fi_rows,
        col_widths=[2.5, 1.75, 1.65],
        font_size=11.0,
        highlight_row=0,
    )
    tb_note = s5.shapes.add_textbox(Inches(6.85), Inches(6.22), Inches(5.9), Inches(0.65))
    tf_n = tb_note.text_frame
    tf_n.word_wrap = True
    pn = tf_n.paragraphs[0]
    pn.text = "Ghi chú: 2 đặc trưng nhị phân hiếm (punycode, double_hyphen) có Gain = 0 trên tập huấn luyện hiện tại."
    pn.font.name = FONT_NAME
    pn.font.size = Pt(10.5)
    pn.font.color.rgb = TEXT_MUTED

    # --- SLIDE 6: BANG SO SANH MO HINH ---
    s6 = prs.slides.add_slide(blank)
    add_header(s6, "5. Bảng so sánh Logistic Regression và LightGBM (Tập Test)", "Cùng dữ liệu (n_test = 3.708), cùng 13 đặc trưng, ngưỡng chọn tại Validation FPR ≤ 1%", 6)
    add_table(
        s6,
        0.55,
        1.20,
        12.23,
        2.35,
        ["Mô hình (seed=42)", "Ngưỡng Val", "Acc", "Prec", "Recall", "F1", "Spec", "FPR", "PR-AUC", "ROC-AUC"],
        [
            [
                "Logistic Regression",
                f"{lr['threshold_val']:.4f}",
                f"{lr['test_accuracy']:.4f}",
                f"{lr['test_precision']:.4f}",
                f"{lr['test_recall']:.4f}",
                f"{lr['test_f1_score']:.4f}",
                f"{lr['test_specificity']:.4f}",
                f"{lr['test_fpr']*100:.2f}%",
                f"{lr['test_pr_auc']:.5f}",
                f"{lr['test_roc_auc']:.5f}",
            ],
            [
                "LightGBM (Chính)",
                f"{lgb['threshold_val']:.4f}",
                f"{lgb['test_accuracy']:.4f}",
                f"{lgb['test_precision']:.4f}",
                f"{lgb['test_recall']:.4f}",
                f"{lgb['test_f1_score']:.4f}",
                f"{lgb['test_specificity']:.4f}",
                f"{lgb['test_fpr']*100:.2f}%",
                f"{lgb['test_pr_auc']:.5f}",
                f"{lgb['test_roc_auc']:.5f}",
            ],
            [
                "Chênh lệch (LGBM − LR)",
                f"+{lgb['threshold_val']-lr['threshold_val']:.4f}",
                f"+{lgb['test_accuracy']-lr['test_accuracy']:.4f}",
                f"+{lgb['test_precision']-lr['test_precision']:.4f}",
                f"+{lgb['test_recall']-lr['test_recall']:.4f}",
                f"+{lgb['test_f1_score']-lr['test_f1_score']:.4f}",
                f"+{lgb['test_specificity']-lr['test_specificity']:.4f}",
                f"{(lgb['test_fpr']-lr['test_fpr'])*100:.2f}%",
                f"+{lgb['test_pr_auc']-lr['test_pr_auc']:.5f}",
                f"+{lgb['test_roc_auc']-lr['test_roc_auc']:.5f}",
            ],
        ],
        col_widths=[2.53, 1.15, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 1.42, 1.43],
        font_size=10.5,
        highlight_row=1,
    )
    add_bullets(
        s6,
        0.55,
        3.85,
        12.23,
        3.1,
        [
            ("Vượt trội toàn diện trên cả 8 chỉ số", "LightGBM tăng Test PR-AUC thêm +0,04382 (0,66690 vs 0,62308) và ROC-AUC thêm +0,02874 (0,82605 vs 0,79731)."),
            ("Kiểm soát báo động giả tốt hơn", "LightGBM giữ Test FPR ở mức 0,80% (24 FP, dưới trần 1%), trong khi Logistic Regression nhích lên 1,07% (32 FP)."),
            ("Tăng độ phủ phát hiện phishing", "LightGBM bắt được 235/724 tên miền phishing (+24 ca so với 211 của LR), nâng Precision từ 86,83% lên 90,73% và F1 từ 0,4364 lên 0,4781."),
            ("Giới hạn cần lưu ý", "Dưới trần FPR 1% với chỉ 13 đặc trưng từ vựng, cả hai mô hình vẫn bỏ sót trên 67% số ca phishing (489 ca với LightGBM, 513 ca với LR)."),
        ],
        font_size=12.5,
    )

    # --- SLIDE 7: BIEU DO SO SANH ---
    s7 = prs.slides.add_slide(blank)
    add_header(s7, "6. Biểu đồ so sánh hiệu năng trên tập Test", "PR-AUC, ROC-AUC, Precision, Recall và F1-score giữa Logistic Regression và LightGBM", 7)
    add_picture_fit(s7, FIG_DIR / "02_so_sanh_chi_so_lr_vs_lgbm.png", 0.55, 1.08, 12.23, 5.92)

    # --- SLIDE 8: MA TRAN NHAM LAN ---
    s8 = prs.slides.add_slide(blank)
    add_header(s8, "7. Ma trận nhầm lẫn (TN, FP, FN, TP) trên tập Test", "Phân tích chi tiết báo động giả (FP) và số trường hợp phishing bị bỏ sót (FN)", 8)
    add_picture_fit(s8, FIG_DIR / "03_ma_tran_nham_lan_lr_lgbm.png", 0.55, 1.06, 12.23, 4.95)
    add_bullets(
        s8,
        0.55,
        6.05,
        12.23,
        1.0,
        [
            ("Tóm tắt lỗi", "LightGBM giảm 25% số báo động giả (FP: 32 → 24) và giảm 24 ca phishing bị bỏ sót (FN: 513 → 489), nhưng 67,54% phishing vẫn chưa thể nhận diện chỉ bằng đặc trưng từ vựng tên miền."),
        ],
        font_size=11.8,
    )

    # --- SLIDE 9: DUONG CONG PR & ROC ---
    s9 = prs.slides.add_slide(blank)
    add_header(s9, "8. Đường cong Precision–Recall và ROC (Tập Test)", "LightGBM duy trì ưu thế ổn định trên toàn miền xếp hạng và tại điểm vận hành FPR ≤ 1%", 9)
    add_picture_fit(s9, FIG_DIR / "04_duong_cong_pr_va_roc.png", 0.55, 1.08, 12.23, 5.92)

    # --- SLIDE 10: ON DINH 3 SEED ---
    s10 = prs.slides.add_slide(blank)
    add_header(s10, "9. Kiểm tra độ ổn định LightGBM qua 3 seed (42, 43, 44)", "Bật bagging (0,8) & feature subsampling (0,8) trên cùng 1 tập chia — không phải 3 tập Test độc lập", 10)
    seed_rows = []
    for _, r in seed_df.iterrows():
        seed_rows.append(
            [
                f"Seed {int(r['seed'])}",
                f"{r['test_pr_auc']:.5f}",
                f"{r['test_roc_auc']:.5f}",
                f"{r['test_precision']:.4f}",
                f"{r['test_recall']:.4f}",
                f"{r['test_f1_score']:.4f}",
                f"{r['test_fpr']*100:.2f}%",
                f"{int(r['test_fp'])} / {int(r['test_fn'])}",
            ]
        )
    seed_rows.append(
        [
            "TB ± SD",
            f"{s_sum['test_pr_auc']['mean']:.5f} ± {s_sum['test_pr_auc']['std_sample']:.5f}",
            f"{s_sum['test_roc_auc']['mean']:.5f} ± {s_sum['test_roc_auc']['std_sample']:.5f}",
            f"{s_sum['test_precision']['mean']:.4f} ± {s_sum['test_precision']['std_sample']:.4f}",
            f"{s_sum['test_recall']['mean']:.4f} ± {s_sum['test_recall']['std_sample']:.4f}",
            f"{s_sum['test_f1_score']['mean']:.4f} ± {s_sum['test_f1_score']['std_sample']:.4f}",
            f"{s_sum['test_fpr']['mean']*100:.2f}% ± {s_sum['test_fpr']['std_sample']*100:.2f}%",
            f"{s_sum['test_fp']['mean']:.1f} / {s_sum['test_fn']['mean']:.1f}",
        ]
    )
    add_table(
        s10,
        0.55,
        1.10,
        12.23,
        1.95,
        ["Lần chạy", "PR-AUC", "ROC-AUC", "Precision", "Recall", "F1-score", "Test FPR", "FP / FN"],
        seed_rows,
        col_widths=[1.25, 1.95, 1.95, 1.55, 1.45, 1.45, 1.53, 1.10],
        font_size=9.8,
        highlight_row=3,
    )
    add_picture_fit(s10, FIG_DIR / "05_on_dinh_lightgbm_3_seed.png", 0.80, 3.12, 11.7, 3.92)

    # --- SLIDE 11: PHAN TICH THAM DO THEO THOI GIAN ---
    s11 = prs.slides.add_slide(blank)
    add_header(s11, "10. Phân tích thăm dò theo thời gian và nguyên nhân nhiễu", "Lý do không được kết luận đã chứng minh khả năng dự đoán theo thời gian (Temporal Generalization)", 11)
    add_picture_fit(s11, FIG_DIR / "06_danh_gia_tham_do_theo_thoi_gian.png", 0.55, 1.08, 12.23, 4.95)
    add_bullets(
        s11,
        0.55,
        6.08,
        12.23,
        0.98,
        [
            ("Giải thích hiện tượng", "PR-AUC giảm từ 0,765 xuống 0,567 ở nửa sau Test nhưng ROC-AUC tăng (0,816 → 0,869): nguyên nhân chính là tỷ lệ phishing giảm từ 34,84% xuống 4,21% do 2.984 Tranco dồn ngày 14/10/2026."),
        ],
        font_size=11.5,
    )

    # --- SLIDE 12: LIEN HE BAI BAO GOC ---
    s12 = prs.slides.add_slide(blank)
    add_header(s12, "11. Liên hệ bài báo gốc: Agarwal & Vasek (2026)", "Đối chiếu Bảng 1–3 công bố (DOI: 10.1093/cybsec/tyag020) — không phải tái lập từ dữ liệu thô CDA", 12)
    add_picture_fit(s12, FIG_DIR / "07_doi_chieu_bai_bao_goc_agarwal_vasek_2026.png", 0.55, 1.08, 12.23, 4.75)
    add_bullets(
        s12,
        0.55,
        5.88,
        12.23,
        1.15,
        [
            ("Đối chiếu Bảng 1–3", "Bài báo gốc ghi nhận 15.975 FQDN (15.126 tên miền duy nhất, 190 TLD, 209 registrar, 395 AS, 34 CA, 58 thương hiệu) từ 07/2023–05/2024; .com chiếm 55,18% và .top 7,29%. Trên PhishTank thực nghiệm (2026), .com cũng dẫn đầu (36,07%) cùng các gTLD giá rẻ (.sbs, .info, .cfd, .top)."),
        ],
        font_size=11.3,
    )

    # --- SLIDE 13: TONG QUAN 5 BAI BAO LIEN QUAN ---
    s13 = prs.slides.add_slide(blank)
    add_header(s13, "12. Tổng quan 5 công trình khoa học liên quan (đã kiểm chứng DOI/link)", "Cơ sở lý thuyết cho đặc trưng từ vựng, nhãn proxy Tranco và kiểm toán sai lệch thời gian", 13)
    add_table(
        s13,
        0.55,
        1.15,
        12.23,
        5.70,
        ["Công trình & DOI / Link", "Phương pháp & Kết quả chính", "Hạn chế & Liên hệ trực tiếp với nghiên cứu"],
        [
            [
                "Ma et al. (2009), ACM KDD\nDOI: 10.1145/1557019.1557153",
                "Đặc trưng từ vựng URL + host/WHOIS với LR, SVM; đạt độ chính xác 95%–99% và FPR thấp.",
                "Cần tra cứu WHOIS/DNS trực tuyến. Là cơ sở chọn đặc trưng từ vựng ngoại tuyến & LR baseline trong nghiên cứu.",
            ],
            [
                "Hao et al. (2016), ACM CCS\nDOI: 10.1145/2976749.2978317",
                "PREDATOR: 22 đặc trưng tại thời điểm đăng ký; Recall ~70% tại FPR < 0,35%, Precision > 80,95%.",
                "Cần nhật ký đăng ký cấp registry. Lý giải khoảng trống Recall (~32,5%) khi Phishing URL Classification chỉ dùng 13 biến từ vựng.",
            ],
            [
                "Le Pochat et al. (2019), NDSS\nDOI: 10.14722/ndss.2019.23386",
                "Xây dựng danh sách Tranco tổng hợp 30 ngày ổn định và chống thao túng hơn Alexa/Umbrella.",
                "Đo độ phổ biến, không chứng minh an toàn. Cơ sở khẳng định nhãn 0 Tranco trong nghiên cứu chỉ là nhãn proxy.",
            ],
            [
                "Pendlebury et al. (2019), USENIX\nDOI: 10.48550/arXiv.1807.07838",
                "TESSERACT: chỉ ra spatial/temporal bias làm hiệu năng giảm mạnh (>50%) khi đánh giá đúng thời gian; đề xuất AUT.",
                "Cần mốc thời gian đồng nhất cho cả hai lớp. Căn cứ để Phishing URL Classification không tuyên bố temporal generalization khi dữ liệu lệch mốc.",
            ],
            [
                "Arp et al. (2022), USENIX Sec.\nusenix.org/.../arp",
                "Tổng hợp 10 cạm bẫy ML trong an ninh mạng (data snooping, sampling bias, base-rate fallacy) qua 30 bài báo.",
                "Áp dụng trực tiếp vào kiểm toán thực nghiệm: phát hiện look-ahead filtering, source bias và ràng buộc ngưỡng FPR ≤ 1% trên Val.",
            ],
        ],
        col_widths=[3.15, 4.35, 4.73],
        font_size=10.2,
    )

    # --- SLIDE 14: HAN CHE & KET LUAN ---
    s14 = prs.slides.add_slide(blank)
    add_header(s14, "13. Hạn chế, kết luận và hướng phát triển", "Phân biệt rõ kết quả đã kiểm chứng với các rủi ro còn tồn tại khi triển khai thực tế", 14)
    add_bullets(
        s14,
        0.55,
        1.20,
        5.95,
        5.7,
        [
            ("Kết quả đã kiểm chứng", "0 tên miền trùng ở cả 3 cấp độ (exact, normalized, eTLD+1) trên 12.550 mẫu (4.406 / 4.436 / 3.708)."),
            ("Hiệu năng mô hình", "LightGBM vượt Logistic Regression trên mọi chỉ số Test: PR-AUC 0,66690 (+0,0438), ROC-AUC 0,82605 (+0,0287), Precision 90,73%, Recall 32,46%, FPR 0,80% (≤ 1%)."),
            ("Độ ổn định 3 seed", "Khi bật bagging/subsampling, LightGBM rất ổn định qua seed 42–44 (PR-AUC 0,66474 ± 0,00188; FPR 0,89% ± 0,08%)."),
            ("Vai trò thực tế phù hợp", "Với 13 đặc trưng từ vựng ngoại tuyến (Recall ~32,5%), mô hình phù hợp làm tầng sàng lọc sơ bộ chi phí thấp, không thay thế bộ lọc toàn diện."),
        ],
        font_size=12.5,
    )
    add_bullets(
        s14,
        6.80,
        1.20,
        5.95,
        5.7,
        [
            ("Hạn chế 1 – Thiếu snapshot lịch sử đồng bộ", "PhishTank snapshot tháng 10/2026 chịu survivorship bias; Tranco dồn 3 ngày list_date nên chưa chứng minh được temporal generalization."),
            ("Hạn chế 2 – Nhãn proxy & Base-rate", "Tranco không phải tập benign xác minh độc lập; tỷ lệ dương Test (19,53%) cao hơn thực tế nên Precision ngoài thực địa sẽ giảm."),
            ("Hạn chế 3 – Look-ahead trong tiền xử lý cũ", "Cần sửa thiết kế lọc xung đột chỉ dùng dữ liệu quá khứ khi xây dựng pipeline mới."),
            ("Hướng phát triển", "Thu thập snapshot đồng bộ theo ngày cho cả hai lớp, bổ sung đặc trưng đường dẫn URL, tuổi miền WHOIS/DNS thụ động và chứng chỉ TLS để nâng Recall tại FPR ≤ 1%."),
        ],
        font_size=12.5,
    )

    prs.save(str(OUT_PPTX))
    print(f"Da tao thanh cong slide PowerPoint ({len(prs.slides)} trang): {OUT_PPTX}")


if __name__ == "__main__":
    main()
