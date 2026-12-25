# WEBSITE DEMO – Phishing URL Detector

## 1. Đưa file vào đúng chỗ

Giải nén file ZIP bổ sung này. Chép **toàn bộ nội dung bên trong** gồm `app.py`, `requirements_web.txt`, `CHAY_WEB.bat`, và thư mục `.streamlit` vào thư mục dự án **`Phishing_URL_Classification`** đã làm từ đầu.

**Không xóa** các file hiện có, đặc biệt là `features.py`, `.venv` và `results/3thang/best_model.joblib`.

Kiểm tra vị trí cần có:

```text
Phishing_URL_Classification/
  app.py
  features.py
  01_prepare.py
  02_train.py
  03_predict.py
  results/
    3thang/
      best_model.joblib
      metrics.json
      split_statistics.json
      figures/
      error_analysis/
  .venv/
  .streamlit/config.toml
  CHAY_WEB.bat
  requirements_web.txt
```

## 2. Cài Streamlit (chỉ cần một lần)

Mở VS Code tại `Phishing_URL_Classification` → Terminal → New Terminal. Nếu Terminal chưa có dấu `(.venv)` thì nhập:

```powershell
.\.venv\Scripts\Activate.ps1
```

Cài thêm thư viện website:

```powershell
python -m pip install -r requirements_web.txt
```

Cần có sẵn các thư viện bạn đã cài: pandas, scikit-learn, lightgbm, joblib, tldextract (nằm trong `requirements.txt` gốc của dự án).

## 3. Chạy web trên máy

Nhập:

```powershell
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

Chờ Terminal báo `Local URL: http://127.0.0.1:8501`, sau đó nhấn Ctrl + Click vào đường dẫn. Nếu Chrome chưa mở, vào `http://127.0.0.1:8501`.

Lần sau bạn cũng có thể bấm đúp file `CHAY_WEB.bat` (sau khi đã cài Streamlit).

**Tắt website:** Quay lại Terminal đang chạy web → nhấn Ctrl + C.

**Nếu cổng 8501 bị chiếm:** Đổi `--server.port 8501` thành `--server.port 8502` và mở `http://127.0.0.1:8502`.

## 4. Cách demo với thầy

1. Mở tab “Kiểm tra URL”. Nhập `https://www.example.com/login` → nhấn “Phân tích với AI”.
2. Giải thích website trích ra `example.com` rồi tính 13 đặc trưng. Điểm phải so sánh với ngưỡng của mô hình; **không phải xác suất rủi ro đã hiệu chuẩn**.
3. Mở tab “Kết quả thực nghiệm” để xem 6 biểu đồ, ma trận nhầm lẫn và các chỉ số.
4. Mở tab “Phương pháp & giới hạn”. Giải thích dữ liệu Tranco chỉ là đối chứng, và cách gắn ngày của PhishTank/Tranco không giống nhau.

## 5. Lưu ý an toàn

- Chỉ dùng file `best_model.joblib` do chính bạn tạo / tin cậy. `joblib.load` có thể thực thi mã nếu đọc file độc hại.
- Website phân tích URL ngoại tuyến, **không truy cập DNS/HTTP** của địa chỉ người dùng nhập.
- Không được coi trạng thái “chưa vượt ngưỡng” là chứng nhận an toàn. Mô hình chỉ quan sát tên miền đăng ký, không kiểm tra đường dẫn, subdomain, nội dung web.
- Mô hình đang là **prototype học thuật chạy cục bộ**, không công bố rộng như sản phẩm bảo mật thực tế.
