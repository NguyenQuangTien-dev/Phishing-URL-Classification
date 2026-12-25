# BÁO CÁO KẾT QUẢ THỰC NGHIỆM CUỐI KỲ – PHÂN LOẠI PHISHING URL

**Tên đề tài:** Phân loại Phishing URL theo thời gian và tránh Domain Leakage  
**Phạm vi tài liệu:** Báo cáo kiểm toán dữ liệu, thực nghiệm so sánh mô hình học máy, đánh giá độ ổn định và đối chiếu tài liệu khoa học (bộ chương trình và kết quả độc lập tại `cuoi_ky_outputs/phan_tich_cuoi_ky`, giữ nguyên toàn bộ mã nguồn và kết quả cũ của dự án).

---

## 1. Giới thiệu và mục tiêu nghiên cứu

Các chiến dịch tấn công giả mạo (phishing) liên tục đăng ký và luân chuyển tên miền mới với vòng đời ngắn nhằm né tránh các danh sách chặn tĩnh (blacklist). Trong nghiên cứu học máy ứng dụng cho an toàn thông tin, việc phân loại tên miền/URL phishing thường đạt chỉ số rất cao trên phòng thí nghiệm nhưng suy giảm mạnh khi triển khai thực tế. Hai nguyên nhân phương pháp học cốt lõi dẫn đến đánh giá lạc quan quá mức gồm:

1. **Rò rỉ tên miền (Domain Leakage):** Cùng một tên miền đăng ký (`eTLD+1`) hoặc các tên miền con của cùng một hệ thống xuất hiện đồng thời trong tập huấn luyện và tập kiểm thử khi chia ngẫu nhiên, khiến mô hình ghi nhớ tên miền thay vì học đặc trưng khái quát.
2. **Rò rỉ và sai lệch theo thời gian (Temporal Leakage & Temporal Bias):** Sử dụng thông tin từ tương lai trong bước tiền xử lý, chia dữ liệu bất chấp thứ tự thời gian, hoặc gộp các nguồn dữ liệu có bản chất mốc thời gian không tương thích.

Mục tiêu của nghiên cứu gồm năm nội dung chính:

- **Kiểm kê và kiểm toán dự án hiện có:** Phân tách rạch ròi dữ liệu thật và dữ liệu demo, kiểm tra quy trình tiền xử lý, trích xuất đặc trưng và huấn luyện cũ.
- **Kiểm toán Domain Leakage và rủi ro thời gian:** Kiểm tra trùng lặp tên miền ở ba cấp độ (chính xác, sau chuẩn hóa, `eTLD+1`) giữa Train/Validation/Test, đồng thời định lượng rủi ro lọc theo thông tin tương lai (*look-ahead filtering*) và sự không đồng nhất mốc thời gian giữa PhishTank và Tranco.
- **Huấn luyện và so sánh công bằng hai mô hình:** So sánh **Logistic Regression** (mô hình cơ sở tuyến tính) và **LightGBM** (mô hình chính cây tăng cường độ dốc) trên cùng tập dữ liệu, cùng 13 đặc trưng từ vựng, cùng phép chia và quy tắc chọn ngưỡng duy nhất trên Validation với mục tiêu FPR ≤ 1%.
- **Đánh giá độ ổn định LightGBM qua 3 seed (42, 43, 44):** Bật cơ chế bagging và feature subsampling để đo độ biến thiên thực sự giữa các lần huấn luyện trên cùng tập chia, không trộn số liệu giữa các cấu hình khác nhau.
- **Liên hệ tài liệu nền và tổng quan khoa học:** Đối chiếu số liệu tổng hợp đã công bố trong bài báo gốc *Examining newly registered phishing domains at scale* (Agarwal & Vasek, 2026) và tổng hợp 5 công trình khoa học liên quan có DOI/liên kết đã kiểm chứng.

---

## 2. Tổng quan tài liệu và liên hệ bài báo khoa học gốc

### 2.1. Bài báo nền: Agarwal & Vasek (2026)

Nghiên cứu nền của đề tài là bài báo **Agarwal, S., & Vasek, M. (2026)**, *"Examining newly registered phishing domains at scale"*, *Journal of Cybersecurity*, Vol. 12, Issue 1, tyag020 ([DOI: 10.1093/cybsec/tyag020](https://doi.org/10.1093/cybsec/tyag020)). Nghiên cứu khảo sát quy mô lớn các tên miền mới đăng ký phục vụ phishing trong giai đoạn 11 tháng (`05/07/2023 – 23/05/2024`), phân tích vòng đời trung bình ngắn (khoảng 8,6 ngày), sự tập trung theo TLD, nhà đăng ký (registrar), hệ thống tự trị (AS) và tổ chức cấp chứng chỉ (CA).

> **Lưu ý phương pháp học:** Các Bảng 1, Bảng 2 và Bảng 3 dưới đây là kết quả **tái dựng và kiểm tra đối chiếu từ số liệu tổng hợp đã công bố** trong bài báo (lưu tại `results/bai_bao_goc/doi_chieu_so_lieu_cong_bo/`). Đây **không phải** là tái lập toàn bộ thực nghiệm từ dữ liệu thô gốc của nguồn CDA hay APWG eCX (vốn không công khai đầy đủ cho phạm vi bài tập này). Thực nghiệm học máy trên PhishTank/Tranco 2026 của nghiên cứu là nhánh nghiên cứu mở rộng độc lập.

#### Bảng 1 (Đối chiếu số liệu công bố – Tổng quan tập dữ liệu CDA, Agarwal & Vasek 2026)

| Chỉ tiêu | Giá trị công bố | Nguồn trong bài báo |
|---|---:|---|
| Số bản ghi FQDN (có lặp) | 15.975 | Table 1 |
| Số tên miền đăng ký duy nhất | 15.126 | Table 1 |
| Số bản ghi lặp (15.975 − 15.126) | 849 | Table 1 / Table 2 |
| Số lượng TLD | 190 | Table 1 |
| Số nhà đăng ký (Registrar) | 209 | Table 1 |
| Số hệ thống tự trị (AS) | 395 | Table 1 |
| Số tổ chức cấp chứng chỉ (CA) | 34 | Table 1 |
| Số thương hiệu bị giả mạo | 58 | Table 1 |
| Giai đoạn quan sát | 05/07/2023 – 23/05/2024 | Table 1 |

#### Bảng 2 (Đối chiếu số liệu công bố – Số bản ghi phishing theo tháng, Agarwal & Vasek 2026)

| Tháng | Tên miền mới đăng ký phishing (CDA) | Website phishing hỗn hợp (APWG eCX) |
|---|---:|---:|
| 07/2023 | 983 | 19.847 |
| 08/2023 | 1.601 | 23.325 |
| 09/2023 | 1.892 | 22.327 |
| 10/2023 | 1.633 | 24.478 |
| 11/2023 | 1.270 | 20.338 |
| 12/2023 | 1.293 | 16.085 |
| 01/2024 | 1.679 | 15.360 |
| 02/2024 | 1.464 | 8.548 |
| 03/2024 | 1.233 | 12.843 |
| 04/2024 | 1.632 | 12.229 |
| 05/2024 | 1.295 | 16.543 |
| **Tổng cộng** | **15.975** | **191.923** |

#### Bảng 3 (Đối chiếu số liệu công bố – Top 11 TLD trên 15.126 tên miền duy nhất, Agarwal & Vasek 2026)

| TLD | Số tên miền công bố | Tỷ lệ trên 15.126 tên miền (%) |
|---|---:|---:|
| `.com` | 8.347 | 55,18% |
| `.top` | 1.103 | 7,29% |
| `.info` | 849 | 5,61% |
| `.online` | 556 | 3,68% |
| `.xyz` | 476 | 3,15% |
| `.net` | 291 | 1,92% |
| `.bond` | 237 | 1,57% |
| `.shop` | 182 | 1,20% |
| `.site` | 165 | 1,09% |
| `.delivery` | 143 | 0,95% |
| `.ru` | 143 | 0,95% |

![Đối chiếu số liệu bài báo gốc Agarwal & Vasek (2026)](bieu_do/07_doi_chieu_bai_bao_goc_agarwal_vasek_2026.png)

*Nhận xét đối chiếu:* Trên tập PhishTank 3 tháng của nghiên cứu (3.582 tên miền phishing duy nhất, trích từ `results/3thang/paper_reproduction/`), `.com` vẫn chiếm tỷ trọng lớn nhất (36,07%), tiếp theo là các gTLD chi phí thấp thường bị lạm dụng như `.sbs` (6,51%), `.info` (6,37%), `.cfd` (5,00%), `.top` (4,72%) và `.shop` (4,36%). Xu hướng tập trung vào `.com` cùng nhóm gTLD giá rẻ tương đồng về mặt định tính với Bảng 3 của Agarwal & Vasek (2026), song tỷ lệ cụ thể khác biệt do khác nguồn thu thập (PhishTank hỗn hợp so với feed CDA tên miền mới đăng ký) và khác giai đoạn (2026 so với 2023–2024).

### 2.2. Tổng quan 5 công trình khoa học liên quan (đã kiểm chứng DOI/link)

| STT | Công trình & DOI / Link chính thức | Phương pháp chính | Kết quả nổi bật | Hạn chế chính | Liên hệ trực tiếp với nghiên cứu |
|---|---|---|---|---|---|
| 1 | **Ma et al. (2009)**, *Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs*, ACM KDD '09. [DOI: 10.1145/1557019.1557153](https://doi.org/10.1145/1557019.1557153) | Kết hợp đặc trưng từ vựng URL (độ dài, dấu câu, token) và đặc trưng máy chủ (WHOIS, DNS, IP/AS) với các bộ phân loại thống kê (Logistic Regression, SVM, Naive Bayes). | Đạt độ chính xác 95%–99% với FPR thấp; chứng minh đặc trưng từ vựng đơn thuần đã mang nhiều tín hiệu mà không cần truy cập trang đích. | Cần tra cứu WHOIS/DNS trực tuyến để đạt hiệu năng tối ưu; dễ suy giảm khi phân bố URL thay đổi theo thời gian nếu không cập nhật. | Đặt nền tảng cho thiết kế trích xuất đặc trưng từ vựng ngoại tuyến (không truy cập URL) và lựa chọn Logistic Regression làm baseline trong nghiên cứu; đồng thời lý giải vì sao chỉ dùng 13 đặc trưng tên miền cho Recall thấp hơn nhiều so với hệ thống có đủ đường dẫn URL và WHOIS. |
| 2 | **Hao et al. (2016)**, *PREDATOR: Proactive Recognition and Elimination of Domain Abuse at Time-of-Registration*, ACM CCS '16. [DOI: 10.1145/2976749.2978317](https://doi.org/10.1145/2976749.2978317) | Xây dựng 22 đặc trưng tại thời điểm đăng ký (từ vựng, khoảng cách chỉnh sửa tới miền độc hại đã biết, hành vi đăng ký hàng loạt và đặc trưng registrar) trên nhật ký đăng ký `.com`/`.net`. | Phát hiện ~70% tên miền lạm dụng (Recall) tại ngưỡng FPR < 0,35% và Precision > 80,95%, sớm hơn danh sách chặn nhiều ngày đến nhiều tuần. | Đòi hỏi quyền truy cập nhật ký đăng ký cấp registry/registrar và lịch sử đăng ký hàng loạt vốn không có sẵn trong feed công khai. | Kết nối trực tiếp bài báo nền (Agarwal & Vasek, 2026) với nghiên cứu: cho thấy khoảng trống tính năng khiến bộ đặc trưng chỉ gồm 13 biến từ vựng của nghiên cứu chỉ đạt Recall ~32,5% ở FPR ~0,80%. |
| 3 | **Le Pochat et al. (2019)**, *Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation*, NDSS 2019. [DOI: 10.14722/ndss.2019.23386](https://doi.org/10.14722/ndss.2019.23386) | Tổng hợp nhiều bảng xếp hạng lưu lượng truy cập (Alexa, Umbrella, Majestic, ...) trong cửa sổ trượt 30 ngày để tạo danh sách xếp hạng ổn định và khó thao túng (`tranco-list.eu`). | Giảm mạnh biến động thứ hạng hàng ngày và chỉ ra khả năng thao túng dễ dàng trên các bảng xếp hạng cũ. | Tranco đo **độ phổ biến**, không xác minh tính an toàn/hợp pháp của tên miền; ngày phát hành danh sách (`list_date`) phản ánh tổng hợp 30 ngày chứ không phải thời điểm tạo miền hay quan sát URL. | Khẳng định cơ sở khoa học cho cảnh báo bắt buộc trong nghiên cứu: nhãn 0 từ Tranco chỉ là **nhãn proxy**, không phải tập lành tính đã xác minh, và `list_date` không đồng nghĩa với `submission_time`. |
| 4 | **Pendlebury et al. (2019)**, *TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time*, USENIX Security '19. [Link USENIX](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) / [DOI: 10.48550/arXiv.1807.07838](https://doi.org/10.48550/arXiv.1807.07838) | Hình thức hóa sai lệch không gian (*spatial bias* – tỷ lệ lớp phi thực tế) và sai lệch thời gian (*temporal bias* – vi phạm thứ tự thời gian), đề xuất khung đánh giá theo thời gian và chỉ số Area Under Time (AUT). | Chứng minh các bộ phân loại từng báo cáo F1 tới 0,99 có thể suy giảm mạnh (nhiều trường hợp >50%) khi loại bỏ sai lệch không gian và thời gian. | Đòi hỏi mốc thời gian đồng nhất và đáng tin cậy cho cả lớp dương và lớp âm mới tính được AUT hợp lệ. | Cung cấp cơ sở lý thuyết trực tiếp cho phần kiểm toán thời gian của nghiên cứu: giải thích vì sao không được tuyên bố đã chứng minh *temporal generalization* khi hai nguồn dữ liệu lệch bản chất thời gian. |
| 5 | **Arp et al. (2022)**, *Dos and Don'ts of Machine Learning in Computer Security*, USENIX Security '22 (Distinguished Paper). [Link USENIX](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) | Khảo sát 30 công trình hàng đầu về học máy trong an ninh mạng, hệ thống hóa 10 cạm bẫy phương pháp luận (sampling bias, data snooping, spurious correlations, base-rate fallacy, ...). | Chỉ ra các lỗi thiết kế thực nghiệm xuất hiện phổ biến và làm phồng chỉ số đánh giá so với triển khai thực tế. | Là khung chẩn đoán và khuyến nghị phương pháp, không cung cấp sẵn bộ dữ liệu sạch cho từng bài toán cụ thể. | Áp dụng trực tiếp vào quy trình kiểm toán Phishing URL Classification: phát hiện lỗi *data snooping / look-ahead filtering* trong `01_prepare.py`, nhận diện *sampling/source bias* giữa PhishTank và Tranco, và áp dụng chọn ngưỡng khống chế FPR ≤ 1% chỉ trên Validation. |

---

## 3. Nguồn dữ liệu, kiểm kê dự án và kiểm toán Leakage / Thời gian

### 3.1. Kiểm kê dữ liệu thật và dữ liệu demo trong dự án Phân loại Phishing URL

Quá trình đọc trực tiếp mã nguồn (`01_prepare.py`, `02_train.py`, `features.py`, `07_kiem_tra_leakage.py`, `08_thu_nghiem_3_seed.py`) và kiểm toán tự động bằng `01_kiem_toan_du_lieu_va_leakage.py` cho thấy phân loại dữ liệu trong workspace như sau:

| Nhóm dữ liệu | Tệp tin trong dự án | Quy mô xác minh | Vai trò & ghi chú |
|---|---|---|---|
| **Dữ liệu thật (Thô)** | `data/raw/verified_online.csv` | 64.256 dòng (64.231 dòng có domain & timestamp hợp lệ, 12.075 tên miền duy nhất) | Snapshot PhishTank (`verified=yes`, `online=yes`), `submission_time` từ `2011-02-18` đến `2026-10-15`. |
| **Dữ liệu thật (Thô)** | `data/raw/tranco_645ZX-1m.csv.zip`, `tranco_N2PYW-1m.csv.zip`, `tranco_N26XW-1m.csv.zip` | 1.000.000 dòng mỗi tệp | Ba danh sách Tranco Top-1M được gán `list_date` lần lượt là `2026-08-15`, `2026-09-15`, `2026-10-14` trong `manifest.json`. |
| **Dữ liệu thật (Đã xử lý – toàn bộ)** | `data/processed/domains.csv` | 21.043 mẫu (12.075 PhishTank, 8.968 Tranco) | Đầu ra trực tiếp của `01_prepare.py` (`2011-02-18` → `2026-10-15`). |
| **Dữ liệu thật (Đã xử lý – 3 tháng, dữ liệu chính)** | `data/processed/domains_3thang.csv` | **12.550 mẫu** (3.582 PhishTank, 8.968 Tranco) | Lọc 3 tháng (`2026-08-01` → `2026-10-15`). Chia Train **4.406**, Validation **4.436**, Test **3.708** (khớp hoàn toàn thông tin đối chiếu). |
| **Dữ liệu demo / giả lập** | `demo/make_fake_data.py`, `demo/online-valid.csv` (450 dòng), `demo/tranco_2026-{08,09,10}-15.csv` (300 dòng/tệp) | Tên miền `.test` tự sinh | Chỉ dùng kiểm thử kỹ thuật (smoke-test); **tuyệt đối không sử dụng** trong thực nghiệm hay báo cáo. |
| **Bảng đối chiếu bài báo** | `results/bai_bao_goc/doi_chieu_so_lieu_cong_bo/Bang_{1,2,3}_*.csv` | Tổng hợp từ Agarwal & Vasek (2026) | Số liệu công bố đã kiểm tra tổng; không phải dữ liệu huấn luyện. |

### 3.2. Phân bố chia tập Train / Validation / Test

Tập `data/processed/domains_3thang.csv` được chia theo mốc thời gian nhất quán với `02_train.py`: Train (`≤ 2026-08-31 23:59:59Z`), Validation (`2026-09-01` – `2026-09-30 23:59:59Z`) và Test (`> 2026-09-30 23:59:59Z`).

| Tập dữ liệu | Tổng số mẫu | PhishTank (Nhãn 1) | Tranco proxy (Nhãn 0) | Tỷ lệ Phishing (%) | Số ngày có PhishTank | Ngày ghi nhận Tranco (`list_date`) | Mức dồn 1 ngày của Tranco |
|---|---:|---:|---:|---:|---:|---|---:|
| **Train** (Tháng 08/2026) | 4.406 | 1.412 | 2.994 | 32,05% | 31 ngày | `2026-08-15` | 100,00% |
| **Validation** (Tháng 09/2026) | 4.436 | 1.446 | 2.990 | 32,60% | 30 ngày | `2026-09-15` | 100,00% |
| **Test** (01–15/10/2026) | 3.708 | 724 | 2.984 | 19,53% | 15 ngày | `2026-10-14` | 100,00% |
| **Tổng cộng** | **12.550** | **3.582** | **8.968** | **28,54%** | **76 ngày** | **3 ngày cố định** | **100,00%** |

![Phân bố dữ liệu Train/Validation/Test](bieu_do/01_phan_bo_du_lieu_train_val_test.png)

### 3.3. Kết quả kiểm toán Domain Leakage và rủi ro thời gian

#### (a) Kiểm tra Domain Leakage ở 3 cấp độ (Kết quả thực nghiệm đã kiểm chứng)

| Cấp độ định danh tên miền | Trùng trong toàn tập | Xung đột nhãn | Trùng Train–Val | Trùng Train–Test | Trùng Val–Test | Kết luận |
|---|---:|---:|---:|---:|---:|---|
| Tên miền chính xác (`exact_domain`) | 0 | 0 | 0 | 0 | 0 | Đạt (0 trùng) |
| Sau chuẩn hóa chuỗi & IDNA (`host_domain`) | 0 | 0 | 0 | 0 | 0 | Đạt (0 trùng) |
| Tên miền đăng ký (`eTLD+1`) | 0 | 0 | 0 | 0 | 0 | Đạt (0 trùng) |

Ngoài ra, kiểm tra chuẩn hóa ghi nhận 0 tên miền sai khác giữa `exact`, `normalized` và `eTLD+1` (do `01_prepare.py` đã quy đổi toàn bộ về `eTLD+1`), và có đúng **2 mẫu** không có public suffix (dạng địa chỉ IP).

#### (b) Kiểm tra rủi ro rò rỉ thông tin tương lai khi tiền xử lý (*Look-ahead Filtering*)

Trong `01_prepare.py` (dòng 89–90), câu lệnh `conflict = set(bad['domain']) & set(good['domain'])` loại bỏ các tên miền Tranco xuất hiện trong **toàn bộ snapshot PhishTank** trước khi chia tập theo thời gian. Khi chạy tái kiểm toán trên dữ liệu thô (`01_kiem_toan_du_lieu_va_leakage.py`):

- Từ 3 danh sách Tranco × 3.000 mẫu = **9.000** bản ghi, có **22** tên miền trùng lặp giữa các danh sách tháng (còn 8.978 tên miền duy nhất).
- Có đúng **10** tên miền Tranco duy nhất xung đột với toàn bộ PhishTank snapshot bị loại (khớp hoàn toàn với `manifest.json`: 6 ở danh sách `2026-08-15`, 2 ở `2026-09-15`, 3 ở `2026-10-14`, trong đó 1 tên miền trùng giữa tháng 09 và tháng 10), để lại đúng `8.978 − 10 = 8.968` mẫu nhãn 0.
- **Chi tiết thực nghiệm quan trọng:** Trong snapshot cụ thể này, cả 10 tên miền xung đột đều có `submission_time` *sớm nhất* nằm trước hoặc bằng `list_date` tương ứng (`0` trường hợp xuất hiện lần đầu sau `list_date`). Tuy nhiên, về mặt phương pháp luận, **lỗi cấu trúc look-ahead filtering vẫn tồn tại**: (i) một số tên miền xung đột vẫn tiếp tục có báo cáo mới trong tháng 09–10/2026 (`last_submission` tới `2026-09-17` và `2026-10-14`), và (ii) bản thân tệp `verified_online.csv` là một snapshot duy nhất tải tại tháng 10/2026, nên việc một tên miền xuất hiện trong tệp đã mang thông tin tương lai (*survivorship*: URL vẫn còn hoạt động tới ngày 15/10/2026).

#### (c) Khác biệt bản chất giữa `submission_time` (PhishTank) và `list_date` (Tranco)

- **`submission_time` (PhishTank):** Thời điểm người dùng báo cáo URL vào PhishTank, phân bố liên tục trên 76 ngày (31 ngày tháng 08, 30 ngày tháng 09, 15 ngày tháng 10). Do tệp `verified_online.csv` chỉ lưu các URL *còn đang hoạt động* tại thời điểm tải (~15/10/2026), các mẫu tháng 08–09 tồn tại trong dữ liệu chịu **thiên lệch sống sót (survivorship bias)** — các tên miền phishing vòng đời ngắn (~8,6 ngày theo Agarwal & Vasek, 2026) đã bị gỡ bỏ trước tháng 10 không xuất hiện.
- **`list_date` (Tranco):** Ngày xuất bản danh sách tổng hợp thứ hạng 30 ngày, không phải ngày tạo tên miền hay thời điểm truy cập URL. Toàn bộ **100%** mẫu nhãn 0 của mỗi tập dồn vào đúng 1 mốc giờ (`2026-08-15T00:00:00Z`, `2026-09-15T00:00:00Z`, `2026-10-14T00:00:00Z`).
- **Hệ quả định lượng trên tập Test:** Khi sắp xếp tập Test (3.708 mẫu) theo `timestamp` và chia đôi:
  - Nửa đầu Test (`2026-10-01 02:49:58Z` → `2026-10-14 00:00:00Z`, n = 1.854) có **646 phishing (34,84%)** và 1.208 Tranco.
  - Nửa sau Test (`2026-10-14 00:00:00Z` → `2026-10-15 00:53:35Z`, n = 1.854) chỉ có **78 phishing (4,21%)** và 1.776 Tranco.
- **Tranco chỉ là nhãn proxy:** Như Le Pochat et al. (2019) chỉ ra, Tranco phản ánh độ phổ biến, không phải tập URL hợp pháp được xác minh độc lập; mô hình có nguy cơ học đặc trưng phân biệt nguồn lấy mẫu (*source/selection bias*).

**Kết luận kiểm toán:** Vì thiếu chuỗi snapshot lịch sử đồng thời cho cả hai lớp, các thực nghiệm dưới đây được định vị rõ là **đánh giá thăm dò (exploratory evaluation) trên bộ dữ liệu hiện có**, không tạo timestamp giả và **không tuyên bố đã giải quyết hoàn toàn Temporal Leakage hay chứng minh khả năng dự đoán theo thời gian nghiêm ngặt**.

---

## 4. Phương pháp, kiến trúc mô hình và thiết lập huấn luyện

### 4.1. Trích xuất 13 đặc trưng từ vựng ngoại tuyến (`features.py`)

Toàn bộ quá trình trích xuất chỉ xử lý chuỗi tên miền đã chuẩn hóa (`eTLD+1`), **tuyệt đối không gửi truy vấn DNS/HTTP hay truy cập URL**:

1. `domain_length`: độ dài chuỗi tên miền đầy đủ.
2. `stem_length`: độ dài phần thân tên miền (không gồm TLD).
3. `dot_count`: số dấu chấm `.`.
4. `hyphen_count`: số dấu gạch ngang `-`.
5. `digit_count`: số ký tự chữ số.
6. `digit_ratio`: tỷ lệ chữ số trên tổng độ dài tên miền.
7. `vowel_ratio`: tỷ lệ nguyên âm (`a, e, i, o, u`) trong phần thân.
8. `entropy`: entropy Shannon của các ký tự chữ và số trong tên miền.
9. `longest_label`: độ dài nhãn dài nhất khi tách theo dấu chấm.
10. `tld_length`: độ dài phần hậu tố công khai (TLD).
11. `punycode`: chỉ báo nhị phân có chứa `xn--`.
12. `starts_digit`: chỉ báo nhị phân ký tự đầu tiên là chữ số.
13. `double_hyphen`: chỉ báo nhị phân có chứa `--`.

### 4.2. Kiến trúc hai mô hình và quy tắc đánh giá tương đương

Cả hai mô hình dùng cùng tệp `data/processed/domains_3thang.csv` (sắp xếp theo `timestamp`), cùng 13 đặc trưng, cùng phép chia 4.406 / 4.436 / 3.708 và cùng quy tắc chọn ngưỡng duy nhất trên tập Validation:

- **Mô hình cơ sở – Logistic Regression (`seed=42`):** Pipeline gồm `StandardScaler()` + `LogisticRegression(max_iter=1000, class_weight='balanced', random_state=42)`.
- **Mô hình chính – LightGBM (`seeds = 42, 43, 44`):** `LGBMClassifier(n_estimators=220, learning_rate=0.05, num_leaves=15, max_depth=6, class_weight='balanced', subsample=0.80, subsample_freq=1, colsample_bytree=0.80, random_state=seed, n_jobs=2)`.
  - *Lưu ý nhất quán cấu hình:* Trong chương trình cũ `02_train.py`, LightGBM không bật `subsample` và `colsample_bytree` nên 3 seed 42/43/44 tạo ra 3 mô hình hoàn toàn giống hệt nhau. Trong chương trình thực nghiệm cuối kỳ mới (`02_thuc_nghiem_mo_hinh.py`), cấu hình bật `subsample=0.80, subsample_freq=1, colsample_bytree=0.80` được áp dụng **thống nhất** cho cả bảng so sánh chính (tại `seed=42`) lẫn bảng kiểm tra độ ổn định 3 seed (`42, 43, 44`), đảm bảo **không trộn kết quả giữa các cấu hình khác nhau**.
- **Quy tắc chọn ngưỡng (Thresholding):** Chỉ dùng các mẫu nhãn 0 trên tập **Validation** (n = 2.990) để chọn ngưỡng bảo thủ sao cho `FP_val ≤ floor(0.01 × 2990) = 29` (tương ứng `Validation FPR = 29 / 2.990 = 0,9699% ≤ 1%`). Tập Test hoàn toàn không tham gia vào quá trình chọn ngưỡng hay chọn mô hình.

---

## 5. Kết quả thực nghiệm

### 5.1. Bảng so sánh Logistic Regression và LightGBM (trên tập Test, n = 3.708)

*Nguồn dữ liệu kiểm chứng:* `ket_qua/mo_hinh/bang_so_sanh_lr_va_lgbm.csv` và `ket_qua/mo_hinh/ket_qua_thuc_nghiem_day_du.json` (chạy trực tiếp từ `02_thuc_nghiem_mo_hinh.py`).

| Mô hình (cùng `seed=42`) | Ngưỡng (Val) | Val FPR | Val PR-AUC | Val ROC-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test Specificity | Test FPR | Test PR-AUC | Test ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Logistic Regression** (Baseline) | 0,897155 | 0,97% | 0,74202 | 0,81898 | 0,85302 | 0,86831 | 0,29144 | 0,43640 | 0,98928 | 1,07% | 0,62308 | 0,79731 |
| **LightGBM** (Chính, bagging+subsampling) | 0,901537 | 0,97% | 0,79176 | 0,84513 | **0,86165** | **0,90734** | **0,32459** | **0,47813** | **0,99196** | **0,80%** | **0,66690** | **0,82605** |
| *Chênh lệch (LightGBM − LR)* | +0,004382 | 0,00% | +0,04974 | +0,02615 | +0,00863 | +0,03902 | +0,03315 | +0,04173 | +0,00268 | −0,27% | +0,04382 | +0,02874 |

#### Ma trận nhầm lẫn trên tập Test (n = 3.708: 2.984 Tranco proxy, 724 PhishTank)

| Mô hình | TN (Đúng nhãn 0) | FP (Báo động giả) | FN (Phishing bị bỏ sót) | TP (Phishing phát hiện được) | Tỷ lệ bỏ sót phishing (FNR) |
|---|---:|---:|---:|---:|---:|
| **Logistic Regression (seed=42)** | 2.952 | 32 | 513 | 211 | 70,86% (513 / 724) |
| **LightGBM (seed=42)** | 2.960 | 24 | 489 | 235 | 67,54% (489 / 724) |

![So sánh chỉ số Logistic Regression vs LightGBM](bieu_do/02_so_sanh_chi_so_lr_vs_lgbm.png)

![Ma trận nhầm lẫn Logistic Regression và LightGBM](bieu_do/03_ma_tran_nham_lan_lr_lgbm.png)

![Đường cong Precision-Recall và ROC](bieu_do/04_duong_cong_pr_va_roc.png)

### 5.2. Bảng kiểm tra độ ổn định LightGBM qua 3 seed (42, 43, 44)

*Nguồn dữ liệu kiểm chứng:* `ket_qua/mo_hinh/bang_on_dinh_lightgbm_3_seed.csv` và `ket_qua/mo_hinh/thong_ke_3_seed_lightgbm.csv`.

> **Giải thích phạm vi:** Đây là **3 lần huấn luyện trên cùng một bộ dữ liệu và cùng một phép chia Train/Validation/Test** (4.406 / 4.436 / 3.708) khi bật `subsample=0.80`, `subsample_freq=1`, `colsample_bytree=0.80`. Kết quả đo độ ổn định của quá trình huấn luyện ngẫu nhiên, **không phải 3 tập Test độc lập**.

| Seed | Ngưỡng (Val) | Val PR-AUC | Test Accuracy | Test Precision | Test Recall | Test F1 | Test Specificity | Test FPR | Test PR-AUC | Test ROC-AUC | TN | FP | FN | TP |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **42** | 0,901537 | 0,79176 | 0,86165 | 0,90734 | 0,32459 | 0,47813 | 0,99196 | 0,80% | 0,66690 | 0,82605 | 2.960 | 24 | 489 | 235 |
| **43** | 0,894352 | 0,79005 | 0,86030 | 0,89015 | 0,32459 | 0,47571 | 0,99028 | 0,97% | 0,66387 | 0,82519 | 2.955 | 29 | 489 | 235 |
| **44** | 0,900408 | 0,79196 | 0,85895 | 0,89412 | 0,31492 | 0,46578 | 0,99095 | 0,90% | 0,66345 | 0,82565 | 2.957 | 27 | 496 | 228 |
| **Trung bình (Mean)** | **0,898766** | **0,79126** | **0,86030** | **0,89720** | **0,32136** | **0,47321** | **0,99106** | **0,89%** | **0,66474** | **0,82563** | **2.957,33** | **26,67** | **491,33** | **232,67** |
| **Độ lệch chuẩn (SD mẫu, ddof=1)** | **0,003863** | **0,00105** | **0,00135** | **0,00900** | **0,00558** | **0,00654** | **0,00084** | **0,08%** | **0,00188** | **0,00043** | **2,52** | **2,52** | **4,04** | **4,04** |

![Độ ổn định LightGBM qua 3 seed](bieu_do/05_on_dinh_lightgbm_3_seed.png)

### 5.3. Phân tích thăm dò theo thời gian trên tập Test

| Phân đoạn tập Test (mỗi nửa n = 1.854) | Tỷ lệ Phishing | LR PR-AUC | LightGBM PR-AUC | LR ROC-AUC | LightGBM ROC-AUC |
|---|---:|---:|---:|---:|---:|
| **Nửa đầu Test** (`01/10` → `14/10 00:00Z`) | 34,84% (646 / 1.854) | 0,73492 | 0,76531 | 0,78832 | 0,81630 |
| **Nửa sau Test** (`14/10 00:00Z` → `15/10 00:53Z`) | 4,21% (78 / 1.854) | 0,48334 | 0,56688 | 0,83777 | 0,86865 |

![Đánh giá thăm dò theo thời gian](bieu_do/06_danh_gia_tham_do_theo_thoi_gian.png)

---

## 6. Phân tích và thảo luận kết quả nghiên cứu

Phần phân tích dưới đây tách bạch rõ **kết quả thực nghiệm đã kiểm chứng** với **giải thuyết và nhận định khoa học**:

### 6.1. Giải đáp các câu hỏi trọng tâm dựa trên số liệu thực tế

1. **Mô hình nào có PR-AUC và ROC-AUC cao hơn?** *(Đã kiểm chứng)*  
   **LightGBM** vượt trội rõ rệt so với Logistic Regression trên cả hai chỉ số xếp hạng: Test PR-AUC đạt **0,66690** (trung bình 3 seed **0,66474 ± 0,00188**) so với **0,62308** của Logistic Regression (+0,04382 tại seed 42); Test ROC-AUC đạt **0,82605** (trung bình 3 seed **0,82563 ± 0,00043**) so với **0,79731** (+0,02874). Trên đường cong PR và ROC (Hình 4), đường LightGBM nằm phía trên Logistic Regression gần như trên toàn bộ miền vận hành.

2. **Mô hình nào có FPR thấp hơn?** *(Đã kiểm chứng)*  
   Khi cố định ngưỡng trên Validation ở `Val FPR = 0,97%` (29/2.990), trên tập Test **LightGBM đạt FPR thấp hơn** ở cả 3 seed: **0,80%** (seed 42: 24 FP), **0,97%** (seed 43: 29 FP), **0,90%** (seed 44: 27 FP), trung bình **0,89% ± 0,08%** — tất cả đều giữ dưới trần 1,00%. Ngược lại, **Logistic Regression có Test FPR = 1,07%** (32/2.984 FP), hơi vượt ngưỡng mục tiêu 1%.

3. **Số trường hợp phishing bị bỏ sót (False Negatives) là bao nhiêu?** *(Đã kiểm chứng)*  
   Trong 724 tên miền phishing ở tập Test:
   - **Logistic Regression** bỏ sót **513 mẫu** (70,86%), chỉ bắt được 211 mẫu (Recall = 29,14%).
   - **LightGBM (seed 42)** bỏ sót **489 mẫu** (67,54%), bắt được 235 mẫu (Recall = 32,46%). Qua 3 seed, số mẫu phishing bị bỏ sót của LightGBM dao động **489 – 496 mẫu** (trung bình **491,33 ± 4,04**).

4. **LightGBM cải thiện được gì so với Logistic Regression?** *(Kết quả kiểm chứng + giải thích kỹ thuật)*  
   - *Kết quả kiểm chứng:* LightGBM tăng đồng thời toàn bộ chỉ số trên Test: PR-AUC (+0,0438), ROC-AUC (+0,0287), Precision (+3,90 điểm %, từ 86,83% lên 90,73%), Recall (+3,31 điểm %, phát hiện thêm 24 tên miền phishing) và F1-score (+0,0417), đồng thời **giảm 8 báo động giả** (FP giảm từ 32 xuống 24, tương đương giảm 25% số ca cảnh báo nhầm).
   - *Giải thích từ mức độ quan trọng đặc trưng (`muc_do_quan_trong_dac_trung_lgbm.csv` & `he_so_logistic_regression.csv`):* Logistic Regression bị ảnh hưởng bởi đa cộng tuyến giữa `longest_label` (hệ số chuẩn hóa −3,54), `stem_length` (+2,11) và `domain_length` (+2,00), đồng thời chỉ học ranh giới tuyến tính. LightGBM khai thác được quan hệ phi tuyến và tương tác giữa `digit_count` (gain trung bình 5.732), `vowel_ratio` (3.294), `hyphen_count` (2.824), `entropy` (2.767) và `tld_length` (2.502). Hai biến nhị phân hiếm (`punycode`, `double_hyphen`) có gain bằng 0 trong LightGBM trên tập huấn luyện hiện tại.

5. **Kết quả có thay đổi giữa ba seed không?** *(Đã kiểm chứng)*  
   **Có thay đổi nhẹ nhưng độ ổn định rất cao** sau khi bật bagging (`subsample=0.80, subsample_freq=1`) và feature subsampling (`colsample_bytree=0.80`): độ lệch chuẩn mẫu của Test ROC-AUC chỉ **0,00043**, Test PR-AUC **0,00188**, Test Accuracy **0,00135**, Test FPR **0,00084** (0,08 điểm %) và Recall **0,00558**. Điều này khắc phục nhược điểm của `02_train.py` cũ (nơi 3 seed ra kết quả giống hệt nhau do không bật lấy mẫu ngẫu nhiên).

6. **Domain Leakage đã được kiểm tra đến mức nào?** *(Đã kiểm chứng)*  
   Đã kiểm tra đầy đủ ở **ba cấp độ định danh** (tên miền chính xác, sau chuẩn hóa `host_domain` và tên miền đăng ký `eTLD+1`) trên toàn tập 12.550 mẫu và từng cặp Train–Val, Train–Test, Val–Test: tất cả đều bằng **0 trùng lặp** và **0 xung đột nhãn**. Ngoài ra đã kiểm tra định lượng bước lọc xung đột trong `01_prepare.py` trên dữ liệu thô (10 tên miền Tranco bị loại). Tuy nhiên, chưa kiểm tra được rò rỉ mức hạ tầng sâu hơn (như cùng IP/ASN, cùng mẫu đặt tên chiến dịch phishing hoặc cùng tài khoản đăng ký) do dữ liệu hiện có không chứa metadata hạ tầng.

7. **Những rủi ro nào khiến kết quả chưa phản ánh đầy đủ khả năng hoạt động trong thực tế?** *(Phân biệt rõ: nhận định phương pháp luận dựa trên bằng chứng kiểm toán)*  
   - **Tỷ lệ bỏ sót cao (~67,5% – 70,9%):** Chỉ dùng 13 đặc trưng từ vựng trên `eTLD+1` (bỏ qua đường dẫn URL, tuổi tên miền WHOIS, DNS thụ động, chứng chỉ TLS, nội dung trang) không đủ để phân biệt các tên miền phishing có hình thức giống tên miền bình thường hoặc các tên miền hợp pháp bị xâm nhập.
   - **Lệch bản chất thời gian và hiện tượng giảm PR-AUC giả tạo ở nửa sau Test:** PR-AUC của LightGBM giảm từ 0,765 (nửa đầu Test) xuống 0,567 (nửa sau Test) nhưng ROC-AUC lại *tăng* từ 0,816 lên 0,869. Nguyên nhân chủ yếu do tỷ lệ dương giảm đột ngột từ 34,84% xuống 4,21% vì 2.984 tên miền Tranco dồn vào đúng mốc `2026-10-14T00:00:00Z` — minh họa rõ lý do không thể diễn giải biểu đồ hai nửa Test như bằng chứng về *concept drift* thực sự.
   - **Thiên lệch sống sót (Survivorship Bias):** Snapshot PhishTank tháng 10/2026 bỏ sót phần lớn các tên miền phishing tháng 08–09 đã bị gỡ bỏ.
   - **Thiên lệch nguồn và nhãn proxy (Source/Selection Bias):** Nhãn 0 là tên miền phổ biến Tranco (thường ngắn, dễ nhớ, ít chữ số/gạch nối), không đại diện cho toàn bộ URL hợp pháp ít phổ biến ngoài thực tế. Do đó hiệu năng thực tế trên lưu lượng web tổng quát nhiều khả năng thấp hơn hoặc có FPR cao hơn so với kết quả trên tập đối chứng Tranco.
   - **Tỷ lệ lớp (Base-rate Fallacy):** Tỷ lệ phishing trong tập Test là 19,53%, cao hơn nhiều so với tỷ lệ phishing thực tế trên Internet (thường <1%), nên Precision thực tế tại cùng mức FPR 0,80% sẽ thấp hơn đáng kể so với mức 90,73% quan sát được trong thực nghiệm (Arp et al., 2022; Pendlebury et al., 2019).

---

## 7. Hạn chế và kết luận

### 7.1. Hạn chế còn tồn tại

1. **Chưa có chuỗi snapshot lịch sử đồng bộ theo ngày/tuần cho cả hai lớp**, nên chưa thể đánh giá khả năng tổng quát hóa theo thời gian nghiêm ngặt (như chỉ số AUT của TESSERACT) hay loại bỏ hoàn toàn survivorship bias.
2. **Bước tiền xử lý gốc (`01_prepare.py`)** vẫn tồn tại thiết kế lọc xung đột toàn cục trước khi chia tập; mặc dù giữ nguyên mã cũ theo yêu cầu, cần sửa quy tắc lọc chỉ dùng dữ liệu quá khứ khi xây dựng pipeline sản xuất mới.
3. **Nhãn âm tính Tranco chỉ là proxy độ phổ biến**, chưa có tập URL/tên miền lành tính được xác minh độc lập và phân bố độ phổ biến đa dạng.
4. **Không gian đặc trưng giới hạn ở 13 biến từ vựng mức `eTLD+1`**, khiến Recall tại FPR ≤ 1% chỉ đạt ~32,5%, chưa đủ làm bộ lọc độc lập mà chỉ phù hợp vai trò tầng sàng lọc sơ bộ (pre-filter) chi phí thấp.

### 7.2. Kết luận

Thực nghiệm cuối kỳ đã hoàn thiện quy trình kiểm toán dữ liệu, kiểm tra Domain Leakage 3 cấp độ, đánh giá công bằng Logistic Regression và LightGBM dưới ràng buộc FPR ≤ 1% chọn hoàn toàn trên Validation, và kiểm tra độ ổn định LightGBM qua 3 seed có bật bagging/feature subsampling. Trên tập dữ liệu hiện có (12.550 tên miền duy nhất, 0 trùng `eTLD+1` giữa Train/Validation/Test), **LightGBM vượt trội toàn diện so với Logistic Regression** (Test PR-AUC 0,66690 vs 0,62308; ROC-AUC 0,82605 vs 0,79731; Recall 32,46% vs 29,14%; Precision 90,73% vs 86,83%; FPR 0,80% vs 1,07%), đồng thời duy trì độ ổn định cao qua 3 seed (PR-AUC 0,66474 ± 0,00188; FPR 0,89% ± 0,08%).

Quan trọng không kém, kết quả kiểm toán chỉ rõ rằng **không trùng tên miền mới chỉ là điều kiện cần, chưa phải điều kiện đủ** để khẳng định khả năng dự đoán theo thời gian ngoài thực tế. Hướng phát triển tiếp theo của đề tài là thu thập chuỗi snapshot lịch sử đồng bộ cho cả lớp phishing và tập benign xác minh độc lập, lọc xung đột nghiêm ngặt theo trục thời gian nhân quả, và bổ sung các đặc trưng mức đường dẫn URL cùng metadata đăng ký (tuổi miền, registrar, chứng chỉ TLS) để nâng cao Recall mà vẫn giữ FPR ở mức rất thấp.

---

## 8. Tài liệu tham khảo

1. **Agarwal, S., & Vasek, M. (2026).** Examining newly registered phishing domains at scale. *Journal of Cybersecurity*, 12(1), tyag020. DOI: [https://doi.org/10.1093/cybsec/tyag020](https://doi.org/10.1093/cybsec/tyag020)
2. **Ma, J., Saul, L. K., Savage, S., & Voelker, G. M. (2009).** Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs. *Proceedings of the 15th ACM SIGKDD International Conference on Knowledge Discovery and Data Mining (KDD '09)*, pp. 1245–1254. DOI: [https://doi.org/10.1145/1557019.1557153](https://doi.org/10.1145/1557019.1557153)
3. **Hao, S., Kantchelian, A., Miller, B., Paxson, V., & Feamster, N. (2016).** PREDATOR: Proactive Recognition and Elimination of Domain Abuse at Time-of-Registration. *Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security (CCS '16)*, pp. 1568–1579. DOI: [https://doi.org/10.1145/2976749.2978317](https://doi.org/10.1145/2976749.2978317)
4. **Le Pochat, V., Van Goethem, T., Tajalizadehkhoob, S., Korczyński, M., & Joosen, W. (2019).** Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation. *Proceedings of the 26th Annual Network and Distributed System Security Symposium (NDSS 2019)*. DOI: [https://doi.org/10.14722/ndss.2019.23386](https://doi.org/10.14722/ndss.2019.23386)
5. **Pendlebury, F., Pierazzi, F., Jordaney, R., Kinder, J., & Cavallaro, L. (2019).** TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time. *Proceedings of the 28th USENIX Security Symposium (USENIX Security '19)*, pp. 729–746. Link chính thức: [https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) | arXiv DOI: [https://doi.org/10.48550/arXiv.1807.07838](https://doi.org/10.48550/arXiv.1807.07838)
6. **Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L., & Rieck, K. (2022).** Dos and Don'ts of Machine Learning in Computer Security. *Proceedings of the 31st USENIX Security Symposium (USENIX Security '22)*, pp. 3971–3988. Link chính thức: [https://www.usenix.org/conference/usenixsecurity22/presentation/arp](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)
