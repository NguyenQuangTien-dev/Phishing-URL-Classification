"""Phishing URL Classification • Local phishing-domain demo, using the trained model only.

No DNS or HTTP requests are made to submitted URLs. Run using:
    python -m streamlit run app.py
Only load joblib artifacts you created/trust.
"""
from __future__ import annotations

import html
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import pandas as pd
import streamlit as st

from features import EXTRACT, domain_features, host_domain

ROOT = Path(__file__).resolve().parent
PREFERRED = ROOT / "results" / "3thang"
FALLBACK = ROOT / "results"

st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CSS = """
<style>
[data-testid="stAppViewContainer"] {background: radial-gradient(circle at 95% 0%, #15354d 0%, #0b1729 32%, #081321 90%);}
[data-testid="stSidebar"] {background: #0d2034; border-right: 1px solid #244057;}
.block-container {max-width: 1190px; padding-top: 2.3rem; padding-bottom: 3rem;}
h1, h2, h3, h4, p, label {font-family: "Segoe UI", Inter, sans-serif;}
.hero {padding: 28px 30px; border: 1px solid #2b5668; border-radius: 18px;
       background: linear-gradient(110deg, #153747 0%, #10263b 60%, #112338 100%); margin-bottom: 22px;}
.hero .overline {color: #67e9cf; font-size: .82rem; letter-spacing: .17em; font-weight: 700;}
.hero h1 {color: #f1fafc; margin: 9px 0 7px; font-size: 2.15rem; line-height: 1.2; font-weight: 800;}
.hero p {color: #b4ccdb; margin: 0; font-size: .98rem; max-width: 760px; line-height: 1.6;}
.info-card {padding: 18px 20px; border: 1px solid #294559; border-radius: 14px; background: #10273a; margin: 12px 0 16px;}
.info-card h3 {margin: 0 0 9px; font-size: 1.1rem; color: #e9fbff;}
.info-card p {margin: 0; color: #b9d4df; font-size: .94rem; line-height: 1.65;}
.verdict {border-radius: 15px; padding: 20px 23px; margin: 15px 0; border: 1px solid;}
.verdict.risk {background: #3d2733; border-color: #d36a85;}
.verdict.quiet {background: #123c3c; border-color: #268a7d;}
.verdict .name {font-size: 1.15rem; color: #ffffff; font-weight: 700; margin-bottom: 8px;}
.verdict .hint {font-size: .96rem; color: #d5e7ed; line-height: 1.5;}
.small-tag {display:inline-block; background:#164e54; color:#99f0df; border:1px solid #25777a;
  border-radius:40px; padding: 5px 11px; font-size: .78rem; font-weight:700; margin-bottom: 14px;}
[data-testid="stMetric"] {background: #10283d; border:1px solid #29485f; border-radius: 12px; padding: 14px 18px;}
[data-testid="stMetricLabel"] {color: #b9d4df;}
[data-testid="stMetricValue"] {color: #e8ffff;}
div[data-testid="stForm"] {background: #11283b; padding: 21px; border-radius: 14px; border: 1px solid #305065;}
div[data-testid="stButton"] button[kind="primary"], div[data-testid="stFormSubmitButton"] button {background: #1bbfa9; color: #06272d; border: none; font-weight: 800; border-radius: 10px;}
div[data-testid="stButton"] button:hover, div[data-testid="stFormSubmitButton"] button:hover {background: #58dbc7; color:#06272d;}
[data-testid="stAlert"] {border-radius: 12px;}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


def select_result_folder() -> Path:
    if (PREFERRED / "best_model.joblib").is_file():
        return PREFERRED
    return FALLBACK


@st.cache_resource(show_spinner="Đang tải mô hình AI...")
def load_bundle(model_file: str, stamp: int):
    # The path is fixed within the local project. Never let users upload joblib files.
    bundle = joblib.load(model_file)
    expected = {"model", "columns", "threshold"}
    if not isinstance(bundle, dict) or not expected.issubset(bundle):
        raise ValueError("Cấu trúc mô hình không hợp lệ")
    if not hasattr(bundle["model"], "predict_proba"):
        raise ValueError("Mô hình không hỗ trợ dự đoán điểm")
    return bundle


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default
    except (ValueError, OSError):
        return default


def normalize_input(value: str) -> tuple[str, str]:
    """Validate string without making any network call; extract registrable domain."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Bạn chưa nhập địa chỉ URL hoặc tên miền.")
    if len(raw) > 2048 or any(ord(char) < 32 for char in raw):
        raise ValueError("Liên kết quá dài hoặc chứa ký tự không hợp lệ.")
    if "\\" in raw or any(char.isspace() for char in raw):
        raise ValueError("URL không được chứa dấu cách hoặc dấu gạch chéo ngược.")
    if "://" in raw:
        if not raw.lower().startswith(("http://", "https://")):
            raise ValueError("Demo chỉ hỗ trợ http://, https:// hoặc tên miền thuần.")
        candidate = raw
    else:
        # Guard against non-web URL schemes such as javascript:, file:, mailto:.
        lower = raw.lower()
        if lower.startswith(("javascript:", "data:", "file:", "mailto:", "ftp:", "about:")):
            raise ValueError("Không hỗ trợ loại liên kết này.")
        candidate = "https://" + raw
    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").rstrip(".")
        _ = parsed.port  # raise on invalid ports
    except ValueError as exc:
        raise ValueError("URL không đúng định dạng.") from exc
    if parsed.scheme not in {"http", "https"} or not hostname or parsed.username or parsed.password:
        raise ValueError("Vui lòng nhập URL HTTP(S) hợp lệ, không chứa thông tin đăng nhập.")
    if hostname.lower() == "localhost":
        raise ValueError("Demo chưa hỗ trợ localhost hoặc địa chỉ mạng nội bộ.")
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        raise ValueError("Mô hình chỉ được huấn luyện trên tên miền; không hỗ trợ địa chỉ IP.")
    except ValueError as exc:
        if "không hỗ trợ địa chỉ IP" in str(exc):
            raise
    domain = host_domain(candidate)
    ext = EXTRACT(domain)
    if not domain or not ext.domain or not ext.suffix:
        raise ValueError("Không xác định được tên miền công khai hợp lệ trong URL.")
    return domain, hostname.lower()


def predict(bundle, url: str):
    domain, full_host = normalize_input(url)
    feat = domain_features(domain)
    x = pd.DataFrame([feat]).reindex(columns=bundle["columns"])
    if x.isna().any().any():
        raise ValueError("Thiếu đặc trưng cần thiết cho mô hình.")
    value = float(bundle["model"].predict_proba(x)[0, 1])
    return domain, full_host, value, float(bundle["threshold"]), feat


def result_metric(metrics, model_type, seed):
    if not isinstance(metrics, list):
        return None
    preferred = [m for m in metrics if m.get("model") == model_type and m.get("seed") == seed]
    if preferred:
        return preferred[0]
    return next((m for m in metrics if m.get("model") == "LightGBM"), None)


folder = select_result_folder()
model_file = folder / "best_model.joblib"
if not model_file.is_file():
    st.error("Chưa tìm thấy mô hình AI đã huấn luyện.")
    st.code("results/3thang/best_model.joblib", language="text")
    st.info("Hãy chạy ứng dụng trong thư mục Phishing_URL_Classification có sẵn results/3thang/. Không cần huấn luyện lại.")
    st.stop()

try:
    bundle = load_bundle(str(model_file), model_file.stat().st_mtime_ns)
except Exception as exc:
    st.error("Không đọc được mô hình AI. Chỉ dùng file joblib do bạn tự huấn luyện và tin cậy.")
    st.code(f"{type(exc).__name__}: {exc}")
    st.stop()

all_metrics = read_json(folder / "metrics.json", [])
selected_metric = result_metric(all_metrics, bundle.get("type", "LightGBM"), bundle.get("seed", 42))
split = read_json(folder / "split_statistics.json", {})
model_name = bundle.get("type", "Machine Learning")

with st.sidebar:
    st.markdown("## 🛡️ Phishing URL Detector")
    st.caption("AN TOÀN & BẢO MẬT HỆ THỐNG THÔNG TIN")
    st.markdown("---")
    st.markdown("**Trạng thái ứng dụng**")
    st.success("Mô hình đã được tải")
    st.markdown(f"**Mô hình:** `{model_name}`")
    st.markdown(f"**Bộ kết quả:** `{folder.relative_to(ROOT).as_posix()}`")
    st.markdown("**Chạy:** Trên máy tính (localhost)")
    st.markdown("---")
    st.markdown("**Lưu ý an toàn**")
    st.caption("Không gửi yêu cầu đến URL đang kiểm tra. Chỉ tính đặc trưng của tên miền và chạy mô hình đã lưu trên máy.")
    st.caption("Mô hình học thuật. Kết quả KHÔNG xác nhận một liên kết chắc chắn an toàn hoặc nguy hiểm.")

st.markdown(
    '<div class="hero"><div class="overline">DEMO AN TOÀN THÔNG TIN · PHISHING URL DETECTOR</div>'
    '<h1>🛡️ Phishing URL Detector</h1>'
    '<p>Hệ thống phân tích dấu hiệu tên miền phishing bằng Machine Learning. '
    'Kiểm tra URL mà không truy cập trang web, trực quan hóa kết quả và xem thực nghiệm của đồ án.</p></div>',
    unsafe_allow_html=True,
)

tab_check, tab_stats, tab_about = st.tabs(["🔎 Kiểm tra URL", "📊 Kết quả thực nghiệm", "📘 Phương pháp & giới hạn"])

with tab_check:
    st.markdown("### Kiểm tra một liên kết")
    st.caption("Ví dụ: https://www.example.com/login — URL chỉ được phân tích ngoại tuyến, không được mở.")
    with st.form("predict_form"):
        raw_url = st.text_input("Địa chỉ URL hoặc tên miền", value="https://www.example.com/login", max_chars=2048,
                                help="Chỉ sử dụng phần tên miền. Đường dẫn sau dấu / không được mô hình phân tích.")
        submitted = st.form_submit_button("🛡️ Phân tích với AI", use_container_width=True, type="primary")
    st.markdown(
        '<div class="info-card"><h3>🔒 Cách hệ thống hoạt động</h3>'
        '<p>Tách tên miền đăng ký → tính 13 đặc trưng ký tự → LightGBM chấm điểm → '
        'so sánh với ngưỡng đã chọn trên Validation. Không tải nội dung trang web, không truy vấn DNS.</p></div>',
        unsafe_allow_html=True,
    )
    if submitted:
        try:
            domain, hostname, score, threshold, feat = predict(bundle, raw_url)
        except ValueError as exc:
            st.error(str(exc))
        except Exception as exc:
            st.error("Có lỗi khi chạy mô hình. Kiểm tra lại file best_model.joblib và features.py.")
            st.caption(f"Chi tiết kỹ thuật: {type(exc).__name__}: {exc}")
        else:
            risk_flag = score >= threshold
            st.markdown("### Kết quả phân tích")
            st.caption("Tên miền phân tích (không phải toàn bộ URL):")
            st.code(domain, language="text")
            if hostname != domain:
                st.caption("Lưu ý: các tên miền phụ và đường dẫn không đi vào đặc trưng của mô hình này.")
            cls = "risk" if risk_flag else "quiet"
            title = "⚠️ Đã vượt ngưỡng cảnh báo" if risk_flag else "ℹ️ Chưa vượt ngưỡng cảnh báo"
            hint = ("Tên miền có dấu hiệu thuộc nhóm phishing theo mô hình. Không nên nhập mật khẩu hoặc dữ liệu nhạy cảm."
                    if risk_flag else
                    "Mô hình chưa phát hiện tín hiệu đủ mạnh để gắn cờ. Đây KHÔNG phải xác nhận URL an toàn.")
            st.markdown(
                f'<div class="verdict {cls}"><div class="name">{html.escape(title)}</div>'
                f'<div class="hint">{html.escape(hint)}</div></div>', unsafe_allow_html=True)
            c1, c2, c3 = st.columns(3)
            with c1:
                st.metric("Điểm của mô hình", f"{score * 100:.2f}/100")
            with c2:
                st.metric("Ngưỡng cảnh báo", f"{threshold * 100:.2f}/100")
            with c3:
                st.metric("Số đặc trưng", str(len(feat)))
            st.progress(min(1.0, max(0.0, score)))
            st.caption("Điểm chưa được hiệu chuẩn thành xác suất thực tế. Không diễn giải 80/100 là 80% khả năng lừa đảo.")
            with st.expander("Xem đặc trưng được dùng để dự đoán"):
                descriptions = {
                    "domain_length": "Độ dài tên miền", "stem_length": "Độ dài phần tên chính",
                    "dot_count": "Số dấu chấm", "hyphen_count": "Số dấu gạch ngang",
                    "digit_count": "Số chữ số", "digit_ratio": "Tỷ lệ chữ số",
                    "vowel_ratio": "Tỷ lệ nguyên âm", "entropy": "Độ đa dạng ký tự (entropy)",
                    "longest_label": "Độ dài nhãn dài nhất", "tld_length": "Độ dài đuôi tên miền",
                    "punycode": "Có punycode", "starts_digit": "Bắt đầu bằng số",
                    "double_hyphen": "Có gạch ngang kép",
                }
                rows = [{"Đặc trưng": descriptions.get(k, k), "Giá trị": round(float(v), 4)} for k, v in feat.items()]
                st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)

with tab_stats:
    st.markdown("### Đánh giá mô hình trên tập Test")
    if selected_metric:
        test = selected_metric.get("test", {})
        a, b, c, d = st.columns(4)
        a.metric("PR-AUC", f"{test.get('pr_auc', 0):.4f}")
        b.metric("FPR", f"{selected_metric.get('test_fpr', 0) * 100:.2f}%")
        c.metric("Recall", f"{selected_metric.get('test_recall_at_validation_1pct_fpr', 0) * 100:.2f}%")
        d.metric("Tên miền Test", f"{selected_metric.get('n_test', 0):,}")
    else:
        st.info("Không tìm thấy metrics.json. Bạn vẫn có thể dùng tab Kiểm tra URL.")
    st.warning("Chỉ số đo trên bộ dữ liệu nghiên cứu. Tranco là nhóm đối chứng, không chứng minh an toàn; dữ liệu không phải bộ kiểm thử triển khai thực tế.")
    st.markdown("#### Biểu đồ thí nghiệm")
    figs = folder / "figures"
    pairs = [
        ("02_so_sanh_PR_AUC.png", "PR-AUC"),
        ("03_so_sanh_FPR.png", "Tỷ lệ cảnh báo nhầm"),
        ("04_so_sanh_Recall.png", "Recall"),
        ("05_PR_AUC_hai_nua_Test.png", "PR-AUC hai nửa Test"),
        ("01_so_luong_ten_mien_theo_thang.png", "Phân bố mẫu theo tháng"),
        ("06_ngay_danh_sach_Tranco.png", "Ngày ghi nhận nhóm Tranco"),
    ]
    for start in range(0, len(pairs), 2):
        left, right = st.columns(2, gap="large")
        for col, (fname, label) in zip([left, right], pairs[start:start+2]):
            file = figs / fname
            with col:
                if file.is_file():
                    st.image(str(file), caption=label, use_container_width=True)
                else:
                    st.info(f"Chưa có biểu đồ: {fname}. Hãy chạy python 04_visualize.py")
    matrix_file = folder / "error_analysis" / "confusion_matrix.png"
    st.markdown("#### Phân tích các dự đoán sai")
    if matrix_file.is_file():
        left, right = st.columns([1.2, 1], gap="large")
        with left:
            st.image(str(matrix_file), use_container_width=True)
        with right:
            st.markdown("**Ma trận nhầm lẫn (Test)**")
            matrix_csv = folder / "error_analysis" / "confusion_matrix.csv"
            if matrix_csv.is_file():
                st.dataframe(pd.read_csv(matrix_csv), use_container_width=True, hide_index=True)
            st.caption("FP = cảnh báo nhầm trên nhóm Tranco; FN = phishing bị bỏ sót.")
    else:
        st.info("Chưa có ma trận nhầm lẫn. Hãy chạy python 05_error_analysis.py")

with tab_about:
    st.markdown("### Phương pháp xây dựng hệ thống")
    st.markdown("""
**Dữ liệu:** PhishTank (mẫu URL phishing đã xác minh còn hoạt động trong bản tải) và Tranco (danh sách tên miền phổ biến dùng làm nhóm đối chứng).

**Pipeline:** Chuẩn hóa URL → lấy tên miền đăng ký → loại trùng domain giữa các tập → tính đặc trưng ký tự → huấn luyện Logistic Regression và LightGBM → chọn mô hình/ngưỡng trên tập Validation → kiểm tra trên Test.

**Giới hạn phải nói rõ khi bảo vệ:**
- Đây là **mô hình theo tên miền**; đường dẫn URL, trang đăng nhập, nội dung và các tên miền phụ không được phân tích.
- Một tên miền uy tín có thể chứa đường dẫn lừa đảo. **Không bị gắn cờ không đồng nghĩa với an toàn.**
- Tranco không chứng minh một tên miền là hoàn toàn lành tính.
- Thời gian PhishTank là ngày báo cáo; thời gian Tranco là ngày danh sách. Hai mốc không tương đương, nên các biểu đồ *early/late* chỉ mang tính mô tả, **không chứng minh temporal drift**.
- Điểm mô hình chưa được hiệu chuẩn thành xác suất phishing ngoài thực tế; bộ dữ liệu được chọn mẫu và có thể có sai lệch.
- Không truy cập thử URL phishing. Mọi phân tích của ứng dụng diễn ra ngoại tuyến.
""")
    if split:
        st.markdown("#### Quy mô dữ liệu theo tập")
        rows = []
        for key in ("train", "validation", "test"):
            obj = split.get(key, {})
            if obj:
                rows.append({"Tập": key.title(), "Tổng": obj.get("n"), "Phishing": obj.get("positive"), "Tranco": obj.get("negative")})
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
    st.markdown('<div class="info-card"><h3>📚 Gợi ý khi trình bày với thầy</h3><p>Cho thầy xem chức năng nhập URL, giải thích điểm mô hình và ngưỡng 0.01 FPR trên tập Validation; tiếp đó mở trang Kết quả thực nghiệm và chỉ rõ hạn chế về lệch nhãn và thời gian. Không nên khẳng định đây là sản phẩm bảo mật triển khai thực tế.</p></div>', unsafe_allow_html=True)

st.markdown("---")
st.caption("Phishing URL Detector · Local research prototype · Không truy cập URL được nhập")
