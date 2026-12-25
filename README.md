# DT089 – Phân loại Phishing URL theo thời gian và hạn chế Domain Leakage

Kho mã nguồn và kết quả thực nghiệm cuối kỳ cho đề tài **DT089: Phân loại Phishing URL theo thời gian và hạn chế Domain Leakage**.

> **Lưu ý an toàn & phạm vi khoa học:**
> - Toàn bộ chương trình phân tích **ngoại tuyến trên chuỗi tên miền** (`eTLD+1`), **tuyệt đối không gửi yêu cầu DNS/HTTP hay truy cập bất kỳ URL phishing nào**.
> - Dữ liệu thô PhishTank và danh sách URL/tên miền phishing sống **không được phân phối trực tiếp** trong kho công khai này nhằm tuân thủ điều khoản nguồn dữ liệu và đảm bảo an toàn; hướng dẫn tải chính thức và kiểm tra checksum SHA-256 được trình bày đầy đủ tại Mục 3.
> - Nhãn `0` lấy từ danh sách phổ biến **Tranco** chỉ là **nhãn proxy** (không phải tập URL hợp pháp được xác minh độc lập). Do khác biệt bản chất mốc thời gian giữa `submission_time` của PhishTank và `list_date` của Tranco, thực nghiệm hiện tại được báo cáo trung thực là **đánh giá thăm dò trên bộ dữ liệu 3 tháng**, chưa tuyên bố đã giải quyết hoàn toàn Temporal Leakage.

---

## 1. Mục tiêu đề tài

1. **Kiểm toán dữ liệu & Domain Leakage:** Phân tách rõ dữ liệu thật và dữ liệu demo giả lập; kiểm tra trùng lặp tên miền ở 3 cấp độ (`exact`, `normalized`, `eTLD+1`) giữa Train / Validation / Test; định lượng rủi ro lọc theo thông tin tương lai (*look-ahead filtering*) khi tiền xử lý và độ lệch thời gian giữa hai nguồn dữ liệu.
2. **So sánh công bằng hai mô hình học máy:** Đánh giá **Logistic Regression** (mô hình cơ sở) và **LightGBM** (mô hình chính) trên cùng bộ dữ liệu, cùng 13 đặc trưng từ vựng ngoại tuyến (`features.py`), cùng phép chia Train/Validation/Test và quy tắc chọn ngưỡng duy nhất trên tập Validation tại mục tiêu `FPR ≤ 1%`.
3. **Đánh giá độ ổn định huấn luyện:** Huấn luyện LightGBM qua 3 seed (`42, 43, 44`) có bật bagging (`subsample=0.80, subsample_freq=1`) và feature subsampling (`colsample_bytree=0.80`) trên cùng phép chia để đo độ biến thiên (Mean ± SD mẫu).
4. **Liên hệ tài liệu khoa học gốc:** Đối chiếu Bảng 1–3 số liệu tổng hợp đã công bố trong bài báo nền **Agarwal & Vasek (2026)** ([DOI: 10.1093/cybsec/tyag020](https://doi.org/10.1093/cybsec/tyag020)) cùng tổng quan 5 công trình khoa học liên quan có DOI/liên kết đã kiểm chứng.
5. **Trực quan hóa & Website demo cục bộ:** Xuất 9 biểu đồ PNG độ phân giải 300 DPI, báo cáo cuối kỳ, slide trình chiếu PowerPoint (14 trang) và giao diện web demo Streamlit (`app.py`).

---

## 2. Cấu trúc thư mục

```text
DT089-Phishing-URL-Classification/
├── 01_prepare.py                           # Tiền xử lý, chuẩn hóa eTLD+1, tạo manifest.json
├── 02_train.py                             # Huấn luyện gốc (LR + LightGBM) và lưu best_model.joblib
├── 03_predict.py                           # Dự đoán offline cho một URL/tên miền
├── 04_visualize.py                         # Vẽ biểu đồ bước đầu
├── 05_error_analysis.py                    # Phân tích lỗi trên tập Test
├── 06_tai_lap_bai_bao.py                   # Đối chiếu phân bố TLD trên tập DT089
├── 07_kiem_tra_leakage.py                  # Kiểm toán Domain Leakage & thời gian bản đầu
├── 08_thu_nghiem_3_seed.py                 # Kiểm tra 3 seed LightGBM bản đầu
├── 09_demo_tren_vscode.py                  # Demo chạy nhanh trên Terminal VS Code
├── 10_demo_xuat_ket_qua_csv.py             # Demo xuất kết quả dự đoán CSV/Excel
├── 11_xuat_mau_phishing_test.py            # Xuất thống kê mẫu phishing tập Test
├── 12_doi_chieu_so_lieu_bai_bao.py         # Kiểm tra số liệu Bảng 1–3 Agarwal & Vasek (2026)
├── features.py                             # Trích xuất 13 đặc trưng từ vựng ngoại tuyến
├── app.py                                  # Website demo Streamlit cục bộ
├── CHAY_WEB.bat                            # Tệp khởi chạy nhanh website trên Windows
├── .streamlit/config.toml                  # Cấu hình giao diện Streamlit
├── requirements.txt                        # Thư viện lõi (pandas, scikit-learn, lightgbm, ...)
├── requirements_web.txt                    # Thư viện website demo (streamlit)
├── HUONG_DAN_CHAY_WEB.md                   # Hướng dẫn cài đặt và demo website
├── KE_HOACH_BAO_CAO.md                     # Kế hoạch cấu trúc báo cáo
├── data/
│   ├── raw/.gitkeep                        # Nơi đặt dữ liệu thô sau khi tự tải (bị gitignore)
│   └── processed/manifest.json             # Checksum SHA-256, ID Tranco và siêu dữ liệu chuẩn bị
├── demo/                                   # Dữ liệu giả lập .test (chỉ dùng kiểm thử kỹ thuật)
├── dt089_cuoi_ky/                          # Bộ mã hỗ trợ kiểm kê và thực nghiệm bổ sung
├── dt089_cuoi_ky_outputs/
│   ├── phan_tich_cuoi_ky/                  # *** KẾT QUẢ THỰC NGHIỆM CUỐI KỲ CHÍNH THỨC ***
│   │   ├── 01_kiem_toan_du_lieu_va_leakage.py
│   │   ├── 02_thuc_nghiem_mo_hinh.py
│   │   ├── 03_ve_bieu_do.py
│   │   ├── 04_tao_slide_pptx.py
│   │   ├── BAO_CAO_CUOI_KY_DT089.md        # Báo cáo kết quả thực nghiệm đầy đủ
│   │   ├── BAO_CAO_CUOI_KY_DT089.pptx      # Slide trình chiếu cuối kỳ (14 trang)
│   │   ├── HUONG_DAN_CHAY_LAI.md           # Hướng dẫn tái lập chi tiết từng lệnh
│   │   ├── bieu_do/                        # 9 biểu đồ PNG (300 DPI)
│   │   └── ket_qua/
│   │       ├── audit/                      # Kết quả kiểm toán Leakage & thời gian
│   │       └── mo_hinh/                    # Bảng so sánh, ma trận nhầm lẫn, 3-seed, feature importance
│   └── seed_stability_moi/                 # Kết quả chạy 3 seed bổ sung
└── results/
    ├── 3thang/                             # Kết quả nền và best_model.joblib dùng cho app.py
    ├── bai_bao_goc/doi_chieu_so_lieu_cong_bo/  # Bảng 1–3 & SVG đối chiếu bài báo gốc
    └── demo_url/                           # Ví dụ kết quả dự đoán trên 8 URL an toàn
```

---

## 3. Nguồn dữ liệu, điều khoản phân phối và cách tái tạo

### 3.1. Nguồn dữ liệu chính thức

| Nguồn | Vai trò | Đường dẫn chính thức | Điều khoản & xử lý trong repository |
|---|---|---|---|
| **PhishTank** (`verified_online.csv`) | Lớp dương (`label=1`, phishing đã xác minh và đang online) | https://phishtank.org/developer_info.php | Miễn phí nghiên cứu nhưng hạn chế phát tán lại feed thô và chứa trực tiếp URL phishing đang hoạt động → **không đưa lên GitHub**; tự tải về `data/raw/verified_online.csv`. |
| **Tranco Top-1M** (3 danh sách) | Lớp âm proxy (`label=0`, độ phổ biến tên miền) | https://tranco-list.eu/ | Tổng hợp từ nhiều nguồn bên thứ ba (CC BY / CC BY-SA / CC BY-NC) và dung lượng lớn (~9,7 MB/tệp) → **không đưa 3 tệp ZIP thô lên GitHub**; giữ `data/processed/manifest.json` ghi nhận 3 mã danh sách (`645ZX` ngày `2026-08-15`, `N2PYW` ngày `2026-09-15`, `N26XW` ngày `2026-10-14`) cùng checksum SHA-256. |
| **Dữ liệu giả lập kiểm thử** (`demo/`) | Smoke-test quy trình chạy mã | Sinh cục bộ bởi `demo/make_fake_data.py` | Chỉ gồm tên miền `.test` dành riêng theo RFC 2606; **tuyệt đối không dùng số liệu demo trong báo cáo**. |

### 3.2. Tái tạo tập dữ liệu thực nghiệm

Sau khi tải tệp PhishTank và 3 danh sách Tranco vào `data/raw/`, chạy lệnh chuẩn bị dữ liệu (không mở URL):

```powershell
python 01_prepare.py --phish data/raw/verified_online.csv `
  --tranco 2026-08-15:data/raw/tranco_645ZX-1m.csv.zip `
  --tranco 2026-09-15:data/raw/tranco_N2PYW-1m.csv.zip `
  --tranco 2026-10-14:data/raw/tranco_N26XW-1m.csv.zip
```

Hoặc kiểm thử nhanh pipeline ngay lập tức mà không cần tải dữ liệu ngoài bằng tập `.test` giả lập trong `demo/`:

```powershell
python demo/make_fake_data.py
python 01_prepare.py --phish demo/online-valid.csv `
  --tranco 2026-08-15:demo/tranco_2026-08-15.csv `
  --tranco 2026-09-15:demo/tranco_2026-09-15.csv `
  --tranco 2026-10-15:demo/tranco_2026-10-15.csv --benign-per-list 300 --output data/processed/demo_domains.csv
```

---

## 4. Phương pháp và tóm tắt kết quả thực nghiệm cuối kỳ

### 4.1. Thiết lập thực nghiệm

- **Tập dữ liệu 3 tháng (`domains_3thang.csv`):** **12.550** tên miền duy nhất gồm Train **4.406** (1.412 PhishTank, 2.994 Tranco), Validation **4.436** (1.446 PhishTank, 2.990 Tranco) và Test **3.708** (724 PhishTank, 2.984 Tranco).
- **Kiểm tra Domain Leakage:** **0 tên miền trùng** giữa Train, Validation và Test ở cả 3 cấp độ (`exact_domain`, `normalized_domain`, `eTLD+1`) và 0 xung đột nhãn.
- **Đặc trưng:** 13 đặc trưng từ vựng ngoại tuyến (`domain_length`, `stem_length`, `dot_count`, `hyphen_count`, `digit_count`, `digit_ratio`, `vowel_ratio`, `entropy`, `longest_label`, `tld_length`, `punycode`, `starts_digit`, `double_hyphen`).
- **Quy tắc chọn ngưỡng:** Chọn ngưỡng duy nhất trên các mẫu nhãn 0 của tập **Validation** (n = 2.990) sao cho `Validation FPR ≤ 1%` (`29/2.990 = 0,97%`). Tập Test không tham gia chọn ngưỡng hay mô hình.

### 4.2. Bảng kết quả chính trên tập Test (n = 3.708)

*Nguồn số liệu kiểm chứng:* `dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/ket_qua/mo_hinh/`

| Mô hình | Accuracy | Precision | Recall | F1-score | Specificity | FPR | PR-AUC | ROC-AUC | TN / FP / FN / TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Logistic Regression** (Baseline, `seed=42`) | 0,85302 | 0,86831 | 0,29144 | 0,43640 | 0,98928 | 1,07% | 0,62308 | 0,79731 | 2.952 / 32 / 513 / 211 |
| **LightGBM** (Chính, bagging+subsampling, `seed=42`) | **0,86165** | **0,90734** | **0,32459** | **0,47813** | **0,99196** | **0,80%** | **0,66690** | **0,82605** | 2.960 / 24 / 489 / 235 |
| **LightGBM (TB ± SD mẫu, 3 seed 42–44)** | 0,86030 ± 0,00135 | 0,89720 ± 0,00900 | 0,32136 ± 0,00558 | 0,47321 ± 0,00654 | 0,99106 ± 0,00084 | 0,89% ± 0,08% | 0,66474 ± 0,00188 | 0,82563 ± 0,00043 | FP: 26,7 ± 2,5 \| FN: 491,3 ± 4,0 |

### 4.3. Biểu đồ minh họa chính

Các biểu đồ độ phân giải cao (300 DPI) lưu tại `dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/bieu_do/`:

- `01_phan_bo_du_lieu_train_val_test.png` – Phân bố dữ liệu Train/Validation/Test
- `02_so_sanh_chi_so_lr_vs_lgbm.png` – So sánh PR-AUC, ROC-AUC, Precision, Recall, F1-score
- `03_ma_tran_nham_lan_lr_lgbm.png` (và `03a`, `03b` riêng cho từng mô hình) – Ma trận nhầm lẫn
- `04_duong_cong_pr_va_roc.png` – Đường cong Precision–Recall và ROC
- `05_on_dinh_lightgbm_3_seed.png` – Độ ổn định LightGBM qua 3 seed 42, 43, 44
- `06_danh_gia_tham_do_theo_thoi_gian.png` – Phân tích thăm dò theo thời gian và độ lệch mốc Tranco
- `07_doi_chieu_bai_bao_goc_agarwal_vasek_2026.png` – Đối chiếu số liệu công bố Bảng 2–3 Agarwal & Vasek (2026)

![So sánh hiệu năng Logistic Regression và LightGBM](dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/bieu_do/02_so_sanh_chi_so_lr_vs_lgbm.png)

---

## 5. Hướng dẫn cài đặt và chạy chương trình

### 5.1. Cài đặt môi trường (Windows PowerShell)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install matplotlib python-pptx
pip install -r requirements_web.txt
```

### 5.2. Chạy lại bộ thực nghiệm cuối kỳ

*(Yêu cầu đã đặt dữ liệu thô vào `data/raw/` và tạo `data/processed/domains_3thang.csv` theo Mục 3.2)*

```powershell
python dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/01_kiem_toan_du_lieu_va_leakage.py
python dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/02_thuc_nghiem_mo_hinh.py
python dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/03_ve_bieu_do.py
python dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/04_tao_slide_pptx.py
```

Xem chi tiết tại [`dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/HUONG_DAN_CHAY_LAI.md`](dt089_cuoi_ky_outputs/phan_tich_cuoi_ky/HUONG_DAN_CHAY_LAI.md).

### 5.3. Chạy dự đoán offline và Website demo Streamlit

```powershell
# Dự đoán nhanh 1 URL ngoại tuyến (không truy cập mạng)
python 03_predict.py "https://www.example.com/login"

# Khởi chạy Website demo cục bộ (dùng mô hình lưu sẵn tại results/3thang/best_model.joblib)
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

Truy cập `http://127.0.0.1:8501` trên trình duyệt (hoặc chạy trực tiếp `CHAY_WEB.bat`). Chi tiết xem [`HUONG_DAN_CHAY_WEB.md`](HUONG_DAN_CHAY_WEB.md).

---

## 6. Tài liệu nền và tham khảo chính

1. **Agarwal, S., & Vasek, M. (2026).** *Examining newly registered phishing domains at scale.* Journal of Cybersecurity, 12(1), tyag020. DOI: https://doi.org/10.1093/cybsec/tyag020
2. **Ma, J., Saul, L. K., Savage, S., & Voelker, G. M. (2009).** *Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs.* ACM KDD '09. DOI: https://doi.org/10.1145/1557019.1557153
3. **Hao, S., Kantchelian, A., Miller, B., Paxson, V., & Feamster, N. (2016).** *PREDATOR: Proactive Recognition and Elimination of Domain Abuse at Time-of-Registration.* ACM CCS '16. DOI: https://doi.org/10.1145/2976749.2978317
4. **Le Pochat, V., Van Goethem, T., Tajalizadehkhoob, S., Korczyński, M., & Joosen, W. (2019).** *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation.* NDSS 2019. DOI: https://doi.org/10.14722/ndss.2019.23386
5. **Pendlebury, F., Pierazzi, F., Jordaney, R., Kinder, J., & Cavallaro, L. (2019).** *TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time.* USENIX Security '19. DOI: https://doi.org/10.48550/arXiv.1807.07838
6. **Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L., & Rieck, K. (2022).** *Dos and Don'ts of Machine Learning in Computer Security.* USENIX Security '22. Link: https://www.usenix.org/conference/usenixsecurity22/presentation/arp
