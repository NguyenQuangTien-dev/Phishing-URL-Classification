# HƯỚNG DẪN CHẠY LẠI THỰC NGHIỆM CUỐI KỲ – ĐỀ TÀI DT089

Tài liệu này hướng dẫn cách chạy lại toàn bộ quy trình kiểm toán dữ liệu, huấn luyện – đánh giá mô hình, vẽ biểu đồ PNG và xuất slide PowerPoint `.pptx` trong thư mục `dt089_cuoi_ky_outputs/phan_tich_cuoi_ky`. Toàn bộ chương trình cũ (`01_prepare.py`, `02_train.py`, `app.py`, `best_model.joblib`, `results/3thang/`) được giữ nguyên, không bị sửa hoặc ghi đè.

---

## 1. Các lệnh cần nhập trong Terminal VS Code (Windows PowerShell)

Mở thư mục gốc dự án `DT089_starter` trong VS Code, mở Terminal PowerShell và chạy tuần tự từng lệnh sau:

```powershell
# (Tùy chọn) Kiểm tra môi trường ảo .venv và các thư viện cần thiết
.\.venv\Scripts\python.exe -c "import pandas, numpy, sklearn, lightgbm, matplotlib, tldextract, pptx; print('OK')"

# Bước 1: Kiểm toán dữ liệu, kiểm tra Domain Leakage 3 cấp độ và rủi ro thời gian
.\.venv\Scripts\python.exe dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/01_kiem_toan_du_lieu_va_leakage.py

# Bước 2: Huấn luyện và so sánh Logistic Regression vs LightGBM (kèm 3 seed 42, 43, 44)
.\.venv\Scripts\python.exe dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/02_thuc_nghiem_mo_hinh.py

# Bước 3: Tạo toàn bộ biểu đồ PNG (300 DPI) từ kết quả thực nghiệm vừa chạy
.\.venv\Scripts\python.exe dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/03_ve_bieu_do.py

# Bước 4: Tạo tệp PowerPoint cuối kỳ (.pptx, tối đa 14 trang, chỉnh sửa trực tiếp được)
.\.venv\Scripts\python.exe dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/04_tao_slide_pptx.py
```

Nếu môi trường mới chưa có thư viện `python-pptx` (chỉ cần cho Bước 4), cài đặt bổ sung bằng lệnh:

```powershell
.\.venv\Scripts\python.exe -m pip install python-pptx
```

---

## 2. Chức năng của từng chương trình mới

| Chương trình | Chức năng chính |
|---|---|
| `01_kiem_toan_du_lieu_va_leakage.py` | Kiểm kê dữ liệu thật và dữ liệu demo; kiểm tra trùng tên miền ở 3 cấp độ (`exact`, `normalized`, `eTLD+1`) giữa Train/Validation/Test; tái kiểm tra số lượng xung đột look-ahead giữa 3 tệp Tranco thô và toàn bộ snapshot PhishTank; thống kê phân bố theo ngày và hai nửa tập Test. |
| `02_thuc_nghiem_mo_hinh.py` | Huấn luyện Logistic Regression (baseline, `seed=42`) và LightGBM (mô hình chính bật `subsample=0.80`, `subsample_freq=1`, `colsample_bytree=0.80` cho 3 seed `42, 43, 44`) trên cùng tập `domains_3thang.csv` và 13 đặc trưng `features.py`; chọn ngưỡng duy nhất trên Validation tại FPR mục tiêu 1%; xuất đầy đủ 8 chỉ số, ma trận nhầm lẫn, độ ổn định 3 seed (Mean ± SD mẫu), độ quan trọng đặc trưng và đánh giá thăm dò hai nửa Test. |
| `03_ve_bieu_do.py` | Đọc trực tiếp các tệp CSV/JSON thực nghiệm từ Bước 1–2 và các bảng đối chiếu bài báo gốc (`results/bai_bao_goc/doi_chieu_so_lieu_cong_bo/`) để xuất 9 biểu đồ PNG độ phân giải 300 DPI bằng Matplotlib. |
| `04_tao_slide_pptx.py` | Tự động dựng tệp trình chiếu `BAO_CAO_CUOI_KY_DT089.pptx` gồm 14 trang theo bố cục học thuật tối giản, sử dụng bảng gốc PowerPoint, hộp văn bản chỉnh sửa được và các biểu đồ PNG thật từ Bước 3. |

---

## 3. Vị trí lưu toàn bộ kết quả

Tất cả đầu ra nằm gọn trong `dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/`:

- **Kiểm toán dữ liệu và Leakage (`ket_qua/audit/`):**
  - `kiem_toan_leakage_va_thoi_gian.json` – Báo cáo kiểm toán có cấu trúc JSON.
  - `bao_cao_kiem_toan_chi_tiet.txt` – Tóm tắt kết quả kiểm toán dạng văn bản.
  - `bang_phan_bo_chia_tap.csv` – Số lượng mẫu, tỷ lệ phishing và ngày Tranco theo Train/Validation/Test.
  - `phan_bo_theo_ngay.csv` – Số lượng bản ghi theo từng ngày và nguồn (PhishTank / Tranco).
- **Thực nghiệm mô hình (`ket_qua/mo_hinh/`):**
  - `bang_so_sanh_lr_va_lgbm.csv` – Bảng so sánh Logistic Regression và LightGBM (8 chỉ số + TN/FP/FN/TP).
  - `ma_tran_nham_lan_cac_mo_hinh.csv` – Ma trận nhầm lẫn của từng mô hình trên Validation và Test.
  - `bang_on_dinh_lightgbm_3_seed.csv` – Kết quả chi tiết LightGBM qua 3 seed 42, 43, 44.
  - `thong_ke_3_seed_lightgbm.csv` – Trung bình, độ lệch chuẩn mẫu (`ddof=1`), min và max qua 3 seed.
  - `ket_qua_thuc_nghiem_day_du.json` – Toàn bộ số liệu thực nghiệm và phân tích thăm dò hai nửa Test.
  - `du_bao_tap_test.csv` – Điểm xác suất và nhãn dự đoán trên 3.708 mẫu Test (dùng vẽ đường cong PR/ROC).
  - `muc_do_quan_trong_dac_trung_lgbm.csv` và `he_so_logistic_regression.csv` – Độ quan trọng đặc trưng / hệ số chuẩn hóa.
  - `recall_phishing_theo_ngay_test.csv` – Độ phủ phát hiện phishing thăm dò theo ngày trong tháng 10/2026.
- **Biểu đồ PNG 300 DPI (`bieu_do/`):**
  - `01_phan_bo_du_lieu_train_val_test.png`
  - `02_so_sanh_chi_so_lr_vs_lgbm.png`
  - `03_ma_tran_nham_lan_lr_lgbm.png` (và 2 hình riêng `03a_ma_tran_nham_lan_logistic_regression.png`, `03b_ma_tran_nham_lan_lightgbm.png`)
  - `04_duong_cong_pr_va_roc.png`
  - `05_on_dinh_lightgbm_3_seed.png`
  - `06_danh_gia_tham_do_theo_thoi_gian.png`
  - `07_doi_chieu_bai_bao_goc_agarwal_vasek_2026.png`
- **Tài liệu nộp cuối kỳ (thư mục gốc `phan_tich_cuoi_ky/`):**
  - `BAO_CAO_CUOI_KY_DT089.md` – Báo cáo kết quả thực nghiệm đầy đủ bằng tiếng Việt.
  - `BAO_CAO_CUOI_KY_DT089.pptx` – Slide trình chiếu cuối kỳ (14 trang, chỉnh sửa trực tiếp trong PowerPoint).
  - `HUONG_DAN_CHAY_LAI.md` – Tài liệu hướng dẫn chạy lại này.

---

## 4. Những kết quả đã được chạy và kiểm chứng trực tiếp

- Đã xác minh số lượng mẫu thật trên `data/processed/domains_3thang.csv`: **12.550 mẫu** (Train 4.406, Validation 4.436, Test 3.708); xác nhận **0 tên miền trùng** ở cả 3 cấp độ (`exact`, `normalized`, `eTLD+1`) và 0 xung đột nhãn giữa 3 tập.
- Đã định lượng trên dữ liệu thô (`verified_online.csv` + 3 tệp zip Tranco): 9.000 mẫu Tranco có 22 trùng giữa 3 tháng và **10 tên miền xung đột** với toàn bộ PhishTank bị loại trong `01_prepare.py`; 100% mẫu Tranco mỗi tập dồn vào 1 ngày duy nhất (`15/08`, `15/09`, `14/10/2026`), gây lệch tỷ lệ phishing giữa nửa đầu Test (34,84%) và nửa sau Test (4,21%).
- Đã chạy và xác minh kết quả thực nghiệm trên tập Test (n = 3.708, ngưỡng chọn duy nhất trên Validation tại `Val FPR = 0,97%`):
  - **Logistic Regression (seed=42):** Accuracy 85,30%, Precision 86,83%, Recall 29,14%, F1 0,43640, Specificity 98,93%, FPR 1,07%, PR-AUC 0,62308, ROC-AUC 0,79731 (`TN=2.952, FP=32, FN=513, TP=211`).
  - **LightGBM (seed=42, cấu hình bagging+subsampling):** Accuracy 86,17%, Precision 90,73%, Recall 32,46%, F1 0,47813, Specificity 99,20%, FPR 0,80%, PR-AUC 0,66690, ROC-AUC 0,82605 (`TN=2.960, FP=24, FN=489, TP=235`).
  - **LightGBM 3 seed (42, 43, 44):** PR-AUC `0,66474 ± 0,00188`, ROC-AUC `0,82563 ± 0,00043`, Precision `0,89720 ± 0,00900`, Recall `0,32136 ± 0,00558`, F1 `0,47321 ± 0,00654`, FPR `0,89% ± 0,08%`, FN `491,33 ± 4,04`.
- Đã kiểm tra trực quan các tệp PNG biểu đồ đã xuất và xác minh tệp `.pptx` mở/đọc lại hợp lệ bằng `python-pptx`.
- Đã kiểm chứng DOI/liên kết chính thức cho bài báo nền Agarwal & Vasek (2026) và 5 bài báo liên quan.

---

## 5. Những phần chưa thực hiện được và nguyên nhân

1. **Chứng minh khả năng dự đoán theo thời gian nghiêm ngặt (Strict Temporal Generalization / chỉ số AUT):** Chưa thực hiện được vì không có chuỗi snapshot lịch sử PhishTank thu thập từng ngày/tháng đồng thời với Tranco; dữ liệu PhishTank hiện có là một snapshot đơn lẻ tại tháng 10/2026 (chịu survivorship bias), còn Tranco dồn 100% vào 3 ngày `list_date`.
2. **Đánh giá trên tập URL hợp pháp được xác minh độc lập:** Chưa thực hiện được vì dự án chỉ có danh sách xếp hạng độ phổ biến Tranco làm nhãn proxy (nhãn 0).
3. **Tái lập độc lập từ dữ liệu thô CDA / APWG eCX của bài báo gốc Agarwal & Vasek (2026):** Không thực hiện được do dữ liệu nguồn CDA/APWG eCX không công khai trong dự án; phần liên hệ bài báo gốc chỉ thực hiện đối chiếu, kiểm tra và minh họa từ các bảng tổng hợp đã công bố.
4. **Kiểm tra rò rỉ mức hạ tầng mạng (IP/ASN/Registrar/Chiến dịch) và trích xuất đặc trưng nội dung/WHOIS/DNS trực tuyến:** Không thực hiện vì bộ dữ liệu chỉ lưu tên miền cấp `eTLD+1` và quy tắc an toàn của đề tài cấm truy cập trực tiếp các URL phishing.
