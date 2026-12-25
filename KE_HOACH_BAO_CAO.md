# Hướng triển khai và đề cương báo cáo Phân loại Phishing URL

**Tên đề tài:** Phân loại phishing URL theo thời gian và tránh leakage domain

## Câu hỏi nghiên cứu

RQ1. Việc chia ngẫu nhiên và chia theo thời gian + domain làm thay đổi PR-AUC, recall ở FPR thấp đến mức nào?  
RQ2. LightGBM với đặc trưng tên miền cải thiện gì so với Logistic Regression?  
RQ3. Khi dữ liệu chuyển sang giai đoạn thời gian mới, mô hình có bị drift không?

Giả thuyết gợi ý (cần kiểm nghiệm, không viết như kết luận): chia ngẫu nhiên có thể đánh giá lạc quan do trùng tên miền; khi áp dụng split thời gian/domain, kết quả có thể thấp hơn.

## Bảng công việc theo thứ tự

| Thứ tự | Việc cần làm | Minh chứng nộp |
|---|---|---|
| 1 | Đọc bài báo DOI 10.1093/cybsec/tyag020 | Phiếu nghiên cứu 1–2 trang; bảng so sánh paper/đề tài |
| 2 | Tải PhishTank + Tranco có kiểm soát | Ảnh trang nguồn, ngày tải, manifest SHA-256, ID Tranco |
| 3 | Làm sạch/EDA | Số domain, phân bố nhãn, ngày, bản ghi trùng, xung đột |
| 4 | Split temporal và domain | Bảng train/validation/test, ảnh kiểm tra overlap=0 |
| 5 | Logistic Regression | Baseline + log tham số và kết quả |
| 6 | LightGBM 3 seed | Ma trận kết quả seed 42/43/44 |
| 7 | Threshold điều khiển FPR | Biểu đồ PR, bảng recall và FPR trên test |
| 8 | Drift, lỗi, tốc độ | PR-AUC theo thời gian, FN/FP, thời gian huấn luyện |
| 9 | Demo dự đoán offline | Ảnh terminal chạy thử, giới hạn của hệ thống |
| 10 | Báo cáo, slide, code | PDF/Word, source zip, logs, README, requirements lock |

## Dàn ý 20–30 trang

1. Bìa, mục lục, danh mục từ viết tắt (~2 trang, tùy giảng viên)
2. Chương 1 — Tổng quan phishing URL, tính cấp thiết, mục tiêu, RQ, phạm vi (3–4 trang)
3. Chương 2 — Cơ sở lý thuyết, bài báo Agarwal & Vasek (2026), khoảng trống nghiên cứu (4–5 trang)
4. Chương 3 — Dữ liệu PhishTank/Tranco, lưu manifest, xử lý URL/domain, EDA, ràng buộc an toàn (4–5 trang)
5. Chương 4 — Phương pháp thời gian + domain-disjoint split; baseline, LightGBM, threshold (4–5 trang)
6. Chương 5 — Kết quả PR-AUC, recall@1%FPR, drift, ablation, thời gian chạy, phân tích FN/FP (5–6 trang)
7. Chương 6 — Kết luận, hạn chế, hướng phát triển (2 trang)
8. Tài liệu tham khảo, phụ lục code/hướng dẫn/tập lệnh (tùy giới hạn trang)

## 5 hạn chế nên phân tích

1. **Lệch nguồn phishing:** PhishTank chỉ có các URL được báo cáo/xác minh; không phải mọi vụ phishing. Trong bài báo gốc, các tác giả cũng thảo luận độ lệch và giới hạn từ nguồn threat intelligence cụ thể.
2. **Survivorship bias:** bản `online-valid` phản ánh phishing còn online tại thời điểm tải, không đại diện cho tất cả dữ liệu lịch sử.
3. **Benign label noise:** Tranco cho biết mức phổ biến, không bảo đảm website an toàn; website nổi tiếng vẫn có thể bị chiếm quyền hoặc chứa đường dẫn độc hại.
4. **Domain vs URL:** phiên bản starter dùng tên miền, bỏ qua path/query; do đó có thể không phát hiện được URL phishing trên miền vốn hợp pháp.
5. **Khả năng tái lập và drift:** thời gian nộp, thời gian xác minh, thời gian đăng ký miền là các mốc KHÁC nhau; chia theo `submission_time` chỉ đại diện một cách quan sát thời gian, không phải thời điểm tên miền vừa được tạo.

## Chỗ nào là phần paper, chỗ nào là đóng góp của sinh viên?

- Paper 2026: phân tích quy mô lớn hạ tầng phishing trên miền mới đăng ký (registrars, hosting, chứng thư, tuổi thọ domain, v.v.).
- Đề tài sinh viên: xây baseline dự đoán lexical domain + LightGBM, chống overlap domain, đánh giá mô hình theo thời gian với PR-AUC, FPR, recall, drift.
- Tuyệt đối không viết "tái lập toàn bộ paper" hoặc "vượt kết quả paper" khi khác dữ liệu, bài toán, metric.

## Tham khảo nguồn chính thức

- PhishTank Developer Information: https://phishtank.org/developer_info.php
- Tranco: https://tranco-list.eu/
- Agarwal & Vasek, *Examining newly registered phishing domains at scale*, Journal of Cybersecurity 2026: https://doi.org/10.1093/cybsec/tyag020
