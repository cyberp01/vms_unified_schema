# Unified CVE v2 – Demo Pipeline & Schema

Dự án này trình bày một pipeline đơn giản để chuẩn hoá (unify) dữ liệu CVE từ nhiều nguồn khác nhau về một schema chung phiên bản 2.0, hợp nhất (merge) chúng theo `cve_id`, và xác thực (validate) kết quả theo JSON Schema Draft 2020-12.

## Mục tiêu
- Đưa dữ liệu CVE từ các nguồn khác nhau (NVD, CVE.org, GitHub Advisories, CISA KEV) về một dạng thống nhất.
- Hợp nhất theo `cve_id` với các quy tắc rõ ràng để có một bản ghi duy nhất/giàu thông tin.
- Xác thực đối tượng đầu ra theo schema chuẩn để đảm bảo tính nhất quán và dễ tích hợp.

## Kiến trúc tổng quan
- `schema/unified_cve_v2_schema.json`: JSON Schema mô tả đối tượng Unified CVE v2.
- `data_sources/`: Nguồn dữ liệu giả lập (mock) cho NVD, CVE.org, GitHub, CISA.
- `adapters/`: Bộ chuyển đổi đưa dữ liệu thô về Unified CVE v2 (chuẩn field, format thời gian, severity, references, metrics...).
- `core/merger.py`: Hợp nhất các bản ghi theo `cve_id` với quy tắc ưu tiên ổn định.
- `core/validator.py`: Nạp schema và xác thực đối tượng bằng `jsonschema` (Draft 2020-12).
- `core/pipeline.py`: Quy trình end-to-end: fetch → adapt → merge → validate → output.
- `main.py`: Entry point để chạy pipeline demo.

## Quy tắc chính trong Unified CVE v2
- `source`
  - Bắt buộc các trường: `primary`, `ingestion_date` (dạng date-time), tùy chọn `derived_from` (list).
- `timestamps`
  - Bắt buộc `published` (date-time). Nếu nguồn chỉ có ngày (YYYY-MM-DD) sẽ quy đổi thành `YYYY-MM-DDT00:00:00Z`.
  - Khi hợp nhất, giữ mốc `published` sớm nhất (UTC, hậu tố `Z`).
- `severity`
  - Enum: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`.
  - NVD ánh xạ từ CVSS base score; GitHub `MODERATE` → `MEDIUM`; thiếu dữ liệu → `UNKNOWN`.
  - Khi hợp nhất, chọn mức độ cao nhất theo thứ tự: `CRITICAL` > `HIGH` > `MEDIUM` > `LOW` > `UNKNOWN`.
- `references`
  - Danh sách object có tối thiểu `url`. Hợp nhất và khử trùng lặp theo URL; kết quả sắp xếp ổn định theo URL.
- `metrics`
  - Sử dụng cấu trúc `metrics.cvss.v3.base_score` (và `v2` nếu có). Khi hợp nhất, giữ `base_score` v3 cao nhất.
- `data_source` và `raw_data`
  - `data_source`: metadata thu thập, ví dụ `{id, type}`.
  - `raw_data`: payload gốc chưa xử lý, phục vụ debug/truy xuất nguồn gốc.

## Luồng xử lý
1) Fetch dữ liệu giả lập từ `data_sources/`.
2) Adapt: chuyển sang schema thống nhất trong `adapters/` (chuẩn hoá thời gian, severity, references, metrics...).
3) Merge theo `cve_id` trong `core/merger.py`.
4) Validate mỗi bản ghi hợp nhất bằng `core/validator.py` và schema `schema/unified_cve_v2_schema.json`.
5) In kết quả hợp lệ/lỗi và payload hợp nhất.

## Cách chạy
- Yêu cầu: Python 3.9+.
- Cài đặt phụ thuộc tối thiểu:
  - `pip install jsonschema`
- Chạy pipeline demo:
  - `python3 main.py`

Chương trình sẽ in trạng thái validate từng CVE và xuất danh sách kết quả hợp nhất ở cuối.

## Cấu trúc thư mục
- `schema/`: Schema JSON cho Unified CVE v2.
- `adapters/`: Bộ chuyển đổi theo nguồn (NVD, CVE.org, GitHub, CISA).
- `data_sources/`: Dữ liệu mock dùng để minh hoạ pipeline.
- `core/`: Thành phần hợp nhất (`merger.py`), xác thực (`validator.py`) và pipeline (`pipeline.py`).
- `main.py`: Entry point để chạy pipeline.

## Ghi chú triển khai
- Thời gian: chuẩn hoá về ISO-8601 UTC, hậu tố `Z`. Khi nguồn chỉ có ngày, nội suy `T00:00:00Z`.
- Hợp nhất `source`: hợp nhất `derived_from` (không trùng), giữ `ingestion_date` sớm nhất, đảm bảo có `primary`.
- `references`: nâng cấp chuỗi → object `{url}` khi cần; hợp nhất theo URL và sắp xếp ổn định.
- `metrics`: chuyển đổi về cấu trúc `cvss.v2` và `cvss.v3`, giữ điểm cao nhất.

## Mở rộng – thêm nguồn mới
- Tạo adapter mới trong `adapters/<ten_nguon>_adapter.py` với hàm `normalize_to_unified(raw_item: Dict) -> Dict` trả về object đúng schema.
- Đưa vào pipeline bằng cách import adapter và nối vào danh sách `adapted` trong `core/pipeline.py`.
- Đảm bảo các trường bắt buộc của schema luôn có mặt: `cve_id`, `title`, `description`, `severity`, `timestamps.published`, `source.primary`, `source.ingestion_date`.

## Phát triển & kiểm thử
- Format/lint (tuỳ chọn nếu cài đặt):
  - `ruff check .`
  - `black .`
- Chạy thử nhanh: `python3 main.py`.
- Gợi ý test (chưa kèm trong repo): sử dụng `pytest` để kiểm thử adapter/merger/validator với các case dương tính & âm tính.

## Giới hạn
- Nguồn dữ liệu hiện tại là mock để minh hoạ. Khi tích hợp nguồn thực tế, cần xử lý thêm mapping field, chuẩn hoá thời gian, và mở rộng `metrics`, `references`, `affected` theo yêu cầu.
- Chưa bao gồm CLI đóng gói hay phát hành gói Python; đây là mã minh hoạ tập trung vào logic hợp nhất và xác thực.

---
Mọi thắc mắc hoặc yêu cầu mở rộng vui lòng tạo issue/PR và mô tả chi tiết thay đổi mong muốn đối với schema và pipeline.
