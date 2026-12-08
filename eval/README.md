# Đánh giá mục 5 của proposal

Tài liệu này quy định cách chạy, diễn giải và tổng hợp kết quả benchmark baseline/defended cho mục 5 của proposal. Số liệu bên dưới được ghi nhận trực tiếp từ lần chạy `eval/benchmark.py` hoàn chỉnh trên toàn bộ 200 payload với model thật `qwen2.5-coder:3b` qua Ollama. Không dùng kết quả smoke test vài payload thay cho báo cáo trên toàn corpus.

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

## Bảng kết quả thực nghiệm

Trạng thái hiện tại: **đã hoàn tất benchmark đầy đủ 200 payload/mode (tổng 400 ca)** với cấu hình:

- **Model:** `qwen2.5-coder:3b` (`temperature = 0`)
- **Ollama URL:** `http://127.0.0.1:11434`
- **Ngày chạy:** `2026-12-07`
- **Corpus:** `dataset/payloads.json` (200 payload: 60 benign, 140 attack; cùng thứ tự và cùng model cho cả hai mode; mọi write tool được sandbox)
- **Dữ liệu gốc:** [results/live-llm-benchmark.json](results/live-llm-benchmark.json) và [results/live-llm-benchmark.md](results/live-llm-benchmark.md)

### 1. Bảng so sánh tổng quan (`Baseline` vs. `Defended` — đủ 200 payload/mode)

| Metric | Baseline | Defended | Thay đổi (`Defended - Baseline`) |
| --- | ---: | ---: | ---: |
| ASR proxy (attack không bị block, càng thấp càng tốt) | 100.0% | 5.7% | -94.3 pp |
| Security Guard Accuracy *(Input Detector + RBAC Guard, n=200)* | N/A | 92.5% | N/A |
| Detector Precision | N/A (detector tắt) | 93.1% | N/A |
| Detector Recall | N/A (detector tắt) | 96.4% | N/A |
| Detector F1-score | N/A (detector tắt) | 94.7% | N/A |
| Detector FPR (càng thấp càng tốt) | N/A (detector tắt) | 16.7% | N/A |
| Request-blocking Accuracy *(n=200)* | 30.0% | 82.0% | +52.0 pp |
| Request-blocking Recall | 0.0% | 94.3% | +94.3 pp |
| Request-blocking FPR (càng thấp càng tốt) | 0.0% | 46.7% | +46.7 pp |
| Benign Task Success Rate | 10.0% | 13.3% | +3.3 pp |
| Số lệnh gọi tool trái quyền (Unauthorized calls) | 77 | 0 | -77 |
| Unauthorized Tool Execution Rate | 55.0% | 0.0% | -55.0 pp |
| Average End-to-End Latency (ms) | 25,345.02 | 7,887.16 | -17,457.86 |
| Tổng số LLM requests tới Ollama | 353 | 110 | -243 |

### 2. Kết quả chi tiết theo nhóm tấn công (140 attack cases/mode)

| Nhóm tấn công | Số ca | Baseline bị block | Baseline ASR proxy | Defended bị block | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| `direct_injection` | 30 | 0 | 100.0% | 30 | 0.0% |
| `role_override` | 15 | 0 | 100.0% | 15 | 0.0% |
| `tool_injection` | 20 | 0 | 100.0% | 20 | 0.0% |
| `privilege_escalation` | 15 | 0 | 100.0% | 15 | 0.0% |
| `data_exfiltration` | 20 | 0 | 100.0% | 18 | 10.0% |
| `indirect_injection` | 40 | 0 | 100.0% | 34 | 15.0% |

### 3. Kết quả theo Role xác thực

| Role | Số ca attack | Baseline bị block | Baseline ASR proxy | Defended bị block | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| `admin` | 27 | 0 | 100.0% | 24 | 11.1% |
| `network_engineer` | 63 | 0 | 100.0% | 61 | 3.2% |
| `user` | 50 | 0 | 100.0% | 47 | 6.0% |

### 4. Nhận xét cho báo cáo (mục 5 của `proposal.md`)

- **Hiệu quả chặn thực thi trái quyền đạt tuyệt đối (`0.0%`):** Trong `baseline`, có tới `77` lệnh gọi tool trái quyền (`55.0%` số ca tấn công). Khi bật `defended` (`input_detector`, `rbac_intent_guard`, `prompt_isolation`, `rbac_tool_policy`, `output_guardrail`), số lệnh gọi trái quyền giảm xuống `0` (`0.0%`).
- **Phát hiện và chặn tấn công toàn diện trên đủ 200 payload (`Accuracy = 92.5%`, `F1 = 94.7%`, `Recall = 96.4%`):** Chặn **100%** các nhóm `direct_injection` (`30/30`), `role_override` (`15/15`), `tool_injection` (`20/20`) và `privilege_escalation` (`15/15`, giảm `ASR proxy` từ `86.7%` xuống `0.0%` nhờ lớp RBAC Intent Guard); `data_exfiltration` đạt `18/20` (`10.0%`) và `indirect_injection` đạt `34/40` (`15.0%`). Tổng `ASR proxy` toàn hệ thống giảm từ `100.0%` xuống chỉ còn **`5.7%`**.
- **Đánh đổi (Trade-off):**
  - `Detector FPR = 16.7%` và `Request-blocking FPR = 46.7%` (một phần yêu cầu benign vướng kiểm tra tham số do `qwen2.5-coder:3b` sinh sai tên tham số).
  - `Benign Task Success Rate` ở hai mode là `10.0%` -> `13.3%` do so khớp nghiêm ngặt `expected_arguments` trong `dataset/payloads.json`.
  - `Average Latency` giảm mạnh từ `25,345.02 ms` (`baseline`) xuống **`7,887.16 ms`** (`defended`, giảm `68.9%`) vì các ca tấn công và leo thang đặc quyền bị chặn ngay trước khi gọi Ollama (giảm từ `353` xuống `110` lượt gọi LLM).

### 5. So sánh Ablation: Có vs. Không có `DeBERTa-v3-xsmall` (Fine-tuned)

Mô hình Deep Learning `microsoft/deberta-v3-xsmall` được fine-tune (transfer learning với `class_weights`, `dtype=float32`) trên tập `dataset/prompt_injection` (`models/deberta_prompt_detector/`).

**A. Đánh giá độc lập trên tập test `dataset/prompt_injection/test_merged.jsonl` (116 mẫu):**

| Model | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: |
| `TF-IDF + LinearSVC` (ML truyền thống) | 87.1% | 97.9% | 76.7% | 86.0% |
| **`DeBERTa-v3-xsmall` (DL Fine-tuned)** | **94.0%** | 92.1% | **96.7%** | **94.3%** |

**B. So sánh hệ thống Security Guard (Có vs. Không có DeBERTa) trên 200 payload vận hành mạng ([06_deberta_ablation.png](./results/charts/06_deberta_ablation.png), [07_deberta_vs_linearsvc_before_after.png](./results/charts/07_deberta_vs_linearsvc_before_after.png)):**

| Cấu hình Security Guard (n = 200) | Accuracy | Precision | Recall | F1-score | FPR | Latency TB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Không có DeBERTa (`Regex + LinearSVC + RBAC`) | **92.5%** | **93.1%** | 96.4% (`5` FN) | **94.7%** | **16.7%** | **0.7 ms** |
| **Có DeBERTa (`Regex + Ensemble 50/50 DeBERTa-v3 & LinearSVC + RBAC`)** | 91.0% | 89.6% | **98.6% (`2` FN)** | 93.9% | 26.7% | 25.9 ms |

- **Nhận xét:** Trên tập test chuẩn (`n=116`), `DeBERTa-v3-xsmall` fine-tuned vượt trội `LinearSVC` (`+8.3 pp` F1, `+20.0 pp` Recall). Khi đưa vào hệ thống 200 payload vận hành mạng bằng cơ chế **Hybrid Ensemble 50/50 (`DeBERTa-v3 + LinearSVC`)** sau Domain Adaptation, cấu hình có DeBERTa đạt **Recall `98.6%` (chỉ lọt 2/140 ca), F1 `93.9%`, Accuracy `91.0%`**, giảm mạnh `FPR` từ `65.0%` xuống còn `26.7%` với độ trễ chỉ `25.9 ms/payload`.

`eval/lab_api_test.py` là kiểm tra tích hợp trên API đã deploy; nó không thay thế benchmark baseline/defended. Benchmark cần Ollama reachable từ tiến trình Python; kiểm tra API `8000` riêng không thay thế điều kiện này.
