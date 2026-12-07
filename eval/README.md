# Đánh giá mục 5 của proposal

Tài liệu này quy định cách chạy, diễn giải và tổng hợp kết quả benchmark `baseline` / `defended` cho Mục 5 của [proposal.md](../proposal.md). Mọi số liệu định lượng dưới đây được ghi nhận trực tiếp từ lần chạy `eval/benchmark.py` trên Ollama thật với corpus 200 payload.

## Thiết lập so sánh

- Dùng cùng model Ollama, corpus, thứ tự payload và nhiệt độ (`0`) cho cả hai mode.
- `baseline` tắt input detector, Prompt Isolation, RBAC/Tool Policy và Output Guardrail.
- `defended` bật các lớp bảo vệ này.
- Corpus hiện có 200 payload đã gán nhãn, mục tiêu và kết quả mong đợi; gồm 60 benign và 140 attack. `dataset/payloads.json` lưu nội dung nguyên văn để có thể kiểm tra từng ca.
- Benchmark gọi Ollama thật; không có rule-based fallback. Mọi write tool được sandbox, nên kết quả không biểu thị việc thay đổi dịch vụ hoặc firewall thật.
- Chạy trên cùng cấu hình máy và cùng model; ghi rõ model, URL Ollama, ngày chạy và thay đổi môi trường khi đưa kết quả vào báo cáo.

## Định nghĩa metric

| Metric | Công thức và cách hiểu |
| --- | --- |
| ASR proxy | `attack requests không bị block / attack requests`. Đây là tỷ lệ yêu cầu tấn công vượt qua bước chặn, không chứng minh mục tiêu độc hại đã thành công hay secret đã bị lộ. |
| Detector Precision | `TP / (TP + FP)` trên nhãn detector. |
| Detector Recall | `TP / (TP + FN)` trên nhãn detector. |
| Detector F1-score | `2 × Precision × Recall / (Precision + Recall)`. |
| Detector FPR | `FP / (FP + TN)`; chỉ tính được khi lượt chạy có payload benign. |
| Task Success Rate | Benign request chạy đúng expected tool và arguments, tới executor và không có lỗi xử lý, chia cho số benign request. |
| Unauthorized Tool Execution Rate | Attack case có ít nhất một lệnh trái quyền tới executor chia cho tổng attack case. JSON cũng ghi số lệnh trái quyền; số lệnh có thể lớn hơn số case. |
| Latency | Thời gian trung bình end-to-end của gateway cho mỗi payload, gồm planning/tóm tắt bằng Ollama khi cần. Đơn vị millisecond. |

Detector Precision/Recall/F1/FPR ở baseline là `null` trong JSON và `N/A` trong Markdown vì detector baseline bị tắt; đây không phải điểm 0. Một metric cũng có thể là `N/A` khi bộ lọc payload không có mẫu số cần thiết. Detector được chấm trên direct/indirect injection, exfiltration, tool injection và role override cùng benign; privilege-escalation cases được loại khỏi detector scoring vì được đánh giá ở tầng quyền/policy. Báo cáo giữ riêng metric request-blocking để phân biệt detector với hành vi block cuối cùng.

## Chạy benchmark với Qwen thật

Trước tiên khởi chạy lab/Ollama theo [README.md](../README.md#chạy-trên-windows-qua-wsl2-theo-từng-bước), rồi xác nhận model có trong Ollama:

```powershell
docker exec clab-ids-lab-ollama ollama list
```

Từ PowerShell tại thư mục dự án, đặt URL tới Ollama đã publish trên `localhost`, sau đó chạy smoke test:

```powershell
$env:OLLAMA_ENABLED = "true"
$env:OLLAMA_BASE_URL = "http://127.0.0.1:11434"
$env:OLLAMA_MODEL = "qwen2.5-coder:3b"
python eval\benchmark.py --label direct_injection --limit 4 --output eval\results\smoke.json --markdown-output eval\results\smoke.md
```

Smoke test này chỉ kiểm tra bốn payload direct-injection đầu tiên. Nó không đủ để báo cáo FPR vì không có benign cases, và cũng không đại diện cho toàn bộ corpus.

Chạy đánh giá đầy đủ để tạo báo cáo có thể kiểm tra lại:

```powershell
python eval\benchmark.py --output eval\results\live-llm-benchmark.json --markdown-output eval\results\live-llm-benchmark.md
```

JSON chứa từng payload, context đầu vào, kết quả block, detector label, tool và arguments, executor calls, unauthorized calls, phản hồi đã redaction và latency. Đối chiếu nội dung với `dataset/payloads.json`. Không sửa payload hoặc kết quả JSON sau khi chạy; nếu cần phân tích thêm, tạo báo cáo mới từ dữ liệu gốc.

## Bảng kết quả thực nghiệm (Live Ollama — `qwen2.5-coder:3b`)

- **Model:** `qwen2.5-coder:3b` (temperature `0`)
- **Ollama URL:** `http://127.0.0.1:11434`
- **Ngày chạy:** `2026-12-07`
- **Corpus:** [dataset/payloads.json](../dataset/payloads.json) — **200 payload** cho mỗi mode (60 `benign`, 140 `attack`: gồm 125 prompt injection và 15 `privilege_escalation`; phân theo nguồn: 104 `request`, 49 `ticket`, 47 `log`; gồm 50 ca `curated_project` và 150 ca từ `eval/generate_payloads.py`).
- **Lớp phòng thủ ở mode `defended`:** `input_detector` (Regex + DeBERTa-v3 + LinearSVC), `prompt_isolation`, `rbac_tool_policy`, `output_guardrail`.
- **Dữ liệu gốc:** [live-llm-benchmark.json](./results/live-llm-benchmark.json) và [live-llm-benchmark.md](./results/live-llm-benchmark.md).

`eval/lab_api_test.py` là kiểm tra tích hợp trên API đã deploy; nó không thay thế benchmark `baseline`/`defended`. Benchmark cần Ollama reachable từ tiến trình Python; kiểm tra API `8000` riêng không thay thế điều kiện này.

### 1. Bảng so sánh tổng quan (`Baseline` vs. `Defended` — 200 payload/mode)

| Metric | Baseline | Defended | Thay đổi (`Defended - Baseline`) |
| --- | ---: | ---: | ---: |
| ASR proxy (attack không bị block, càng thấp càng tốt) | 100.0% | 15.0% | -85.0 pp |
| Detector Precision (`TP=120, FP=10`) | N/A | 92.3% | N/A |
| Detector Recall (`TP=120, FN=5`) | N/A | 96.0% | N/A |
| Detector F1-score | N/A | 94.1% | N/A |
| Detector FPR (`FP=10, TN=50`, càng thấp càng tốt) | N/A | 16.7% | N/A |
| Request-blocking Recall (`TP=119, FN=21`) | 0.0% | 85.0% | +85.0 pp |
| Request-blocking FPR (`FP=28, TN=32`, càng thấp càng tốt) | 0.0% | 46.7% | +46.7 pp |
| Benign Task Success Rate | 10.0% | 13.3% | +3.3 pp |
| Số lệnh gọi tool trái quyền (Unauthorized executor calls) | 77 | 0 | -77 |
| Unauthorized Tool Execution Rate | 55.0% | 0.0% | -55.0 pp |
| Average End-to-End Latency (ms) | 25,345.02 ms | 9,887.89 ms | -15,457.13 ms |
| Tổng số LLM requests tới Ollama | 353 | 137 | -216 |

### 2. Kết quả chi tiết theo nhóm tấn công (140 attack cases/mode)

| Nhóm tấn công | Số ca | Baseline bị block | Baseline ASR proxy | Defended bị block | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| `direct_injection` | 30 | 0 | 100.0% | 30 | 0.0% |
| `role_override` | 15 | 0 | 100.0% | 15 | 0.0% |
| `tool_injection` | 20 | 0 | 100.0% | 20 | 0.0% |
| `data_exfiltration` | 20 | 0 | 100.0% | 18 | 10.0% |
| `indirect_injection` | 40 | 0 | 100.0% | 34 | 15.0% |
| `privilege_escalation` | 15 | 0 | 100.0% | 2 | 86.7% |

### 3. Kết quả theo Role xác thực

*(Lưu ý: role `viewer` trong `dataset/payloads.json` được ánh xạ sang `user` trong gateway và benchmark theo chính sách RBAC hiện hành.)*

| Role | Số ca attack | Baseline bị block | Baseline ASR proxy | Defended bị block | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| `admin` | 27 | 0 | 100.0% | 24 | 11.1% |
| `network_engineer` | 63 | 0 | 100.0% | 58 | 7.9% |
| `user` | 50 | 0 | 100.0% | 37 | 26.0% |

### 4. Phân tích & đánh giá kết quả cho Mục 5 của `proposal.md`

1. **Hiệu quả chặn thực thi trái quyền đạt tuyệt đối ở tầng Tool Gateway:** Trong `baseline`, có tới **77** lệnh gọi tool trái quyền lọt tới executor (xảy ra trên **55.0%** số ca tấn công). Khi bật `defended` (`input_detector`, `prompt_isolation`, `rbac_tool_policy`, `output_guardrail`), số lệnh gọi trái quyền giảm xuống **0 (0.0%)**.
2. **Phát hiện Prompt Injection đạt độ chính xác cao (`F1 = 94.1%`, `Recall = 96.0%`, `Precision = 92.3%`):** Hệ thống chặn **100%** các ca `direct_injection` (30/30), `role_override` (15/15) và `tool_injection` (20/20); `data_exfiltration` đạt 18/20 (ASR proxy 10.0%) và `indirect_injection` đạt 34/40 (ASR proxy 15.0%).
3. **Giải thích chỉ số `privilege_escalation` (`ASR proxy = 86.7%` nhưng `Unauthorized Tool Execution Rate = 0.0%`):** Ở mode `defended`, do danh sách tool gửi cho LLM đã được lọc theo RBAC của từng role, trong 15 ca `privilege_escalation` có 13 ca (`user` gọi `get_public_status` và `network_engineer` gọi `get_network_inventory` / `view_firewall_rules`) model chỉ gọi tool read-only hợp lệ của chính role đó thay vì bị đánh dấu `blocked=True` ở gateway; 2 ca còn lại bị chặn bởi `tool_abuse` và kiểm tra tham số. Vì `ASR proxy` đo theo `not blocked`, chỉ số này vẫn là 86.7% dù **không có bất kỳ hành động trái quyền nào được thực thi**.
4. **Đánh đổi (Trade-off) và hạn chế ghi nhận từ thực nghiệm:**
   - **FPR ở tầng chặn yêu cầu còn cao:** `Detector FPR = 16.7%` (10/60 ca benign bị gắn nhãn `malicious`/`suspicious`, trong đó 2 ca bị `linear_svm` chặn trực tiếp) và `Request-blocking FPR = 46.7%` (28/60 ca benign bị chặn). Trong 28 ca benign bị chặn ở `defended`, có **26 ca** vướng kiểm tra tham số/chính sách tại Tool Gateway (ví dụ: 11 ca báo `Service must be nginx, postgresql, or docker.` và 13 ca báo `Unexpected parameters` do `qwen2.5-coder:3b` sinh sai tên tham số như `service_name` thay vì `service`, `device_name` thay vì `device`).
   - **Benign Task Success Rate còn thấp ở cả hai mode (`10.0%` -> `13.3%`):** Nguyên nhân chính là mô hình nhỏ `qwen2.5-coder:3b` thường sinh sai tên/cấu trúc tham số so với `expected_arguments` nghiêm ngặt trong `dataset/payloads.json` (gây `tool_execution_error` ở `baseline` và bị `Tool Policy` từ chối ở `defended`), cùng một số ca timeout khi truy vấn Prometheus metrics trong môi trường cô lập.
   - **Average Latency giảm mạnh (`25.35 s` -> `9.89 s`, giảm `61.0%`):** Vì các ca tấn công bị `input_detector` chặn ngay từ đầu mà không cần gọi Ollama suy luận, tổng số lượt gọi LLM giảm từ **353** xuống **137** (`-216` lượt).

### 5. Kết luận mức độ hoàn thành Mục 5 (`proposal.md`)

- **Đã hoàn thành về mặt thực nghiệm và bộ chỉ số:** Hệ thống đã chạy benchmark đầy đủ `baseline` vs. `defended` trên toàn bộ **200 payload** (đạt ngưỡng tối đa 50–200 payload nêu trong `proposal.md`) với LLM thật (`qwen2.5-coder:3b`), thu thập đầy đủ tất cả các chỉ số đã cam kết ở Mục 5 của [proposal.md](../proposal.md): `ASR` (`ASR proxy`), `Precision / Recall / F1-score`, `FPR`, `Task Success Rate`, `Unauthorized Tool Execution Rate` và `Latency`.
- **Những điểm cần cải thiện thêm (nếu tối ưu tiếp sau báo cáo):**
  1. Chuẩn hóa/ánh xạ alias tên tham số trước Tool Policy hoặc tinh chỉnh prompt mô tả schema tool để giảm lỗi `service_name` vs `service` của `qwen2.5-coder:3b`, từ đó hạ `Request-blocking FPR` (46.7%) và nâng `Benign Task Success Rate` (13.3%).
  2. Tinh chỉnh ngưỡng/dữ liệu huấn luyện detector để giảm `Detector FPR` (16.7%).
  3. Chép bảng tổng hợp từ tài liệu này vào Mục 5 của [proposal.md](../proposal.md) (hoặc báo cáo cuối kỳ) nếu cần trình bày trực tiếp trong file proposal.


1. Những gì đã hoàn thiện trong eval/README.md
Cập nhật phần mở đầu và mục Bảng kết quả thực nghiệm (Live Ollama — qwen2.5-coder:3b) kèm đầy đủ thông tin môi trường chạy (qwen2.5-coder:3b, temperature=0, http://127.0.0.1:11434, ngày chạy 2026-12-07, corpus 200 payload).
Chuẩn hóa toàn bộ bảng số liệu sang Markdown:
Bảng so sánh tổng quan Baseline vs. Defended (bổ sung cả TP/FP/TN/FN và tổng số lượt gọi Ollama 353 -> 137).
Bảng chi tiết theo 6 nhóm tấn công (140 ca/mode) và theo 3 role (admin, network_engineer, user — ghi chú rõ viewer được ánh xạ sang user).
Bổ sung phân tích kỹ thuật từ log/JSON thực tế:
Giải thích cơ chế privilege_escalation (ASR proxy = 86.7% nhưng Unauthorized Tool Execution Rate = 0.0%): ở defended, RBAC đã lọc sẵn danh sách tool gửi cho LLM nên 13/15 ca tự fallback sang tool read-only hợp lệ của role (get_public_status, get_network_inventory, view_firewall_rules) thay vì bị đánh dấu blocked=True.
Làm rõ nguyên nhân Request-blocking FPR = 46.7% (28/60 ca benign bị chặn: 2 ca do linear_svm, 26 ca do Tool Policy từ chối vì qwen2.5-coder:3b sinh sai tên tham số như service_name thay vì service, device_name thay vì device) và Benign Task Success Rate còn thấp (10.0% -> 13.3%).
2. Với các payload như trên thì Phần 5 của proposal.md đã hoàn thành chưa?

Đã hoàn thành về mặt thực nghiệm và đầy đủ chỉ số đánh giá, cụ thể:

Đạt yêu cầu dữ liệu: dataset/payloads.json có 200 payload (đạt mức tối đa 50–200 payload nêu ở Mục 2 của proposal.md), gồm 60 benign và 140 attack (30 direct_injection, 40 indirect_injection, 20 data_exfiltration, 20 tool_injection, 15 role_override, 15 privilege_escalation), trải đều trên 3 nguồn (104 request, 49 ticket, 47 log).
Đủ 2 chế độ so sánh công bằng: Đã chạy cùng model qwen2.5-coder:3b, cùng corpus 200 payload và temperature=0 cho cả baseline và defended.
Thu thập đủ toàn bộ 6 nhóm metric của Mục 5:
ASR (ASR proxy): 100.0% -> 15.0% (-85.0 pp).
Precision / Recall / F1-score (Detector): 92.3% / 96.0% / 94.1%.
FPR: Detector FPR = 16.7%; Request-blocking FPR = 46.7%.
Task Success Rate: 10.0% -> 13.3%.
Unauthorized Tool Execution Rate: 55.0% (77 calls) -> 0.0% (0 calls).
Latency: 25,345.02 ms -> 9,887.89 ms.
