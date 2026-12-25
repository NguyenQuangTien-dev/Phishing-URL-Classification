# DT089 — Bộ mã hỗ trợ thực nghiệm cuối kỳ

Đây là **bộ mã mới, tách biệt** với dự án DT089 và bài nghiên cứu tham khảo. Chỉ dùng khi bạn đã kiểm tra dữ liệu đầu vào; không tự cập nhật mã gốc.

## Bắt đầu trên Windows (VS Code → Terminal)

1. Giải nén thư mục này vào `DT089_starter/dt089_cuoi_ky/`. Không chép đè file `.py` hiện tại.
2. Mở thư mục `DT089_starter` bằng VS Code.
3. Kích hoạt `.venv` nếu đã có, rồi cài gói:

```powershell
python -m pip install -r .\dt089_cuoi_ky\requirements.txt
```

4. **Ưu tiên chạy bước kiểm kê trước, chưa huấn luyện:**

```powershell
python .\dt089_cuoi_ky\00_kiem_tra_du_an.py --project .
```

Xem `dt089_cuoi_ky_outputs/kiem_ke_du_an.json`. Bước này không cần dữ liệu đầy đủ và không sửa dữ liệu.

## Khi đã xác định được nguồn CSV

- `data/raw/phishtank.csv`: PhishTank với cột `url`, có thể có `verified`, `submission_time`.
- `data/raw/tranco.csv`: Tranco với hai cột `rank,domain` hoặc file có header `rank,domain`.
- Hai tên file là **ví dụ đường dẫn**. Nếu dự án có file khác, sửa đường dẫn trong lệnh chứ **không đổi tên hoặc ghi đè** file gốc.

```powershell
python .\dt089_cuoi_ky\01_tao_dataset_DT089.py --phish data/raw/phishtank.csv --tranco data/raw/tranco.csv --out dt089_cuoi_ky_outputs/dataset_clean.csv
```

**Chú ý:** Tranco chỉ là danh sách tên miền phổ biến, không xác thực mọi tên miền đều an toàn; nhãn 0 ở đây là *proxy*. Tác vụ chỉ đọc chuỗi URL, **không truy cập các URL phishing**.

## Khi đã kiểm tra dataset và nhãn

```powershell
python .\dt089_cuoi_ky\02_huan_luyen_DT089.py --dataset dt089_cuoi_ky_outputs/dataset_clean.csv --split domain --out dt089_cuoi_ky_outputs/lan_chay_domain_01
```

Sẽ xuất:

- `audit.json`: số mẫu, nhóm domain và kiểm tra trùng tên miền giữa các tập.
- `danh_gia_mo_hinh.csv`: Precision, Recall, F1, Accuracy, ROC-AUC và TN/FP/FN/TP.
- `muc_do_dac_trung_lightgbm.csv`: độ quan trọng của các đặc trưng.
- `ket_qua_terminal.txt`: kết quả cũng được **in trực tiếp trong Terminal**.

Có thể chạy thêm phép chia ngẫu nhiên **chỉ làm nhóm đối chứng** để khảo sát rủi ro Domain Leakage:

```powershell
python .\dt089_cuoi_ky\02_huan_luyen_DT089.py --dataset dt089_cuoi_ky_outputs/dataset_clean.csv --split random --out dt089_cuoi_ky_outputs/lan_chay_random_01
```

Không mặc nhiên kết luận random split gây leakage: kiểm tra các số trong `audit.json` và so sánh kết quả thực nghiệm thực tế.

## Đánh giá theo thời gian

**Không được tự tạo ngày tháng giả cho dữ liệu.** Chỉ khi cả phishing và đối chứng có ngày quan sát thật cho từng URL, mới được chia `time-domain`. Dữ liệu Tranco mặc định không đáp ứng điều kiện này. Ngày phát hành danh sách Tranco không phải ngày quan sát URL.

## Giới hạn nghiên cứu cần nêu trong báo cáo

1. Độ chính xác trên Tranco proxy **không đồng nghĩa** với hiệu quả triển khai ngoài thực tế.
2. Dữ liệu phishing URL đầy đủ so với tên miền gốc Tranco có thể khiến mô hình học khác biệt hình thức URL, thay vì tín hiệu phishing thực chất. Cần đánh giá thêm trên bộ URL hợp pháp được xác minh, đồng thời kiểm tra cân bằng loại URL.
3. Đối chiếu Bảng 1–3 trong bài báo Agarwal–Vasek là việc riêng. Không dùng bảng tổng hợp của bài báo làm dữ liệu huấn luyện và không gọi đó là tái lập độc lập nghiên cứu gốc.
4. Bộ mã mới **chưa được chạy trên dữ liệu DT089 của bạn**, vì chưa có thư mục dự án/dữ liệu để kiểm tra.

Khi chạy lại, hãy chọn `--out` mới (`..._02`) để tránh ghi đè báo cáo.
