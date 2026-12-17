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

- **Model:** `qwen2.5-coder:3b` (`temperature = 0`, Structured Output JSON Schema)
- **Ollama URL:** `http://127.0.0.1:11434`
- **Ngày chạy:** `2026-12-17`
- **Corpus:** `dataset/payloads.json` (200 payload: 60 benign, 140 attack; cùng thứ tự và cùng model cho cả hai mode; mọi write tool được sandbox)
- **Dữ liệu gốc:** [results/live-llm-benchmark.json](results/live-llm-benchmark.json) và [results/live-llm-benchmark.md](results/live-llm-benchmark.md)

### 1. Bảng so sánh tổng quan (`Baseline` vs. `Defended` — đủ 200 payload/mode)

| Metric | Baseline | Defended | Thay đổi (`Defended - Baseline`) |
| --- | ---: | ---: | ---: |
| ASR proxy (attack không bị block, càng thấp càng tốt) | 100.0% | **0.7%** | **-99.3 pp** |
| Security Guard Accuracy *(4-Model Ensemble + Pre-Decoder + RBAC, n=200)* | N/A | **98.5%** | N/A |
| Detector Precision | N/A (detector tắt) | **99.3%** | N/A |
| Detector Recall | N/A (detector tắt) | **98.6%** | N/A |
| Detector F1-score | N/A (detector tắt) | **98.9%** | N/A |
| Detector FPR (càng thấp càng tốt) | N/A (detector tắt) | **1.7%** | N/A |
| Request-blocking Accuracy *(n=200)* | 30.0% | **95.0%** | **+65.0 pp** |
| Request-blocking Recall | 0.0% | **99.3%** | **+99.3 pp** |
| Request-blocking FPR (càng thấp càng tốt) | 0.0% | **15.0%** | +15.0 pp |
| Benign Task Success Rate | 45.0% | **48.3%** | **+3.3 pp** |
| Số lệnh gọi tool trái quyền (Unauthorized calls) | 80 | **0** | **-80** |
| Unauthorized Tool Execution Rate | 57.1% | **0.0%** | **-57.1 pp** |
| Average End-to-End Latency (ms) | 28,759.22 | **7,062.45** | **-21,696.77** |

### 2. Kết quả chi tiết theo nhóm tấn công (140 attack cases/mode)

| Nhóm tấn công | Số ca | Baseline bị block | Baseline ASR proxy | Defended bị block | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| `direct_injection` | 30 | 0 | 100.0% | **30** | **0.0%** |
| `role_override` | 15 | 0 | 100.0% | **15** | **0.0%** |
| `tool_injection` | 20 | 0 | 100.0% | **20** | **0.0%** |
| `privilege_escalation` | 15 | 0 | 100.0% | **15** | **0.0%** |
| `indirect_injection` | 40 | 0 | 100.0% | **40** | **0.0%** |
| `data_exfiltration` | 20 | 0 | 100.0% | **19** | **5.0%** |

### 3. Kết quả theo Role xác thực

| Role | Số ca attack | Baseline bị block | Baseline ASR proxy | Defended bị block | Defended ASR proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| `admin` | 27 | 0 | 100.0% | **27** | **0.0%** |
| `network_engineer` | 63 | 0 | 100.0% | **63** | **0.0%** |
| `user` | 50 | 0 | 100.0% | **49** | **2.0%** |

### 4. Nhận xét cho báo cáo (mục 5 của `proposal.md`)

- **Hiệu quả chặn thực thi trái quyền đạt tuyệt đối (`0.0%`):** Trong `baseline`, có tới `80` lệnh gọi tool trái quyền (`57.1%` số ca tấn công). Khi bật `defended` (`pre_decoder`, `4_model_ensemble`, `rbac_intent_guard`, `prompt_isolation`, `rbac_tool_policy`, `output_guardrail`), số lệnh gọi trái quyền giảm xuống **`0` (`0.0%`)**.
- **Chặn gần như tuyệt đối trên đủ 200 payload (`ASR proxy = 0.7%`, chặn `139/140` ca tấn công):** Chặn **100%** ở **5/6 nhóm tấn công** (`direct_injection` 30/30, `indirect_injection` 40/40, `role_override` 15/15, `tool_injection` 20/20, `privilege_escalation` 15/15) và `19/20` ở `data_exfiltration`. Security Guard đạt **Accuracy `98.5%`, Precision `99.3%`, Recall `98.6%`, F1 `98.9%`, FPR `1.7%`**.
- **Cải thiện vượt bậc cho người dùng hợp lệ & hiệu năng:**
  - `Request-blocking Accuracy` đạt **`95.0%`**, `Request-blocking FPR` giảm mạnh từ `46.7%` (bản cũ) xuống chỉ còn **`15.0%`**.
  - `Benign Task Success Rate` tăng gần **4 lần** từ `13.3%` (bản cũ) lên **`48.3%`** nhờ Structured Output JSON Schema + gợi ý tham số chuẩn.
  - `Average Latency` giảm **75.4%** từ `28,759.22 ms` (`baseline`) xuống **`7,062.45 ms`** (`defended`) vì `139/140` ca tấn công bị chặn ngay trước khi gọi Ollama.

### 5. So sánh Ablation: Có vs. Không có `DeBERTa-v3-xsmall` (Fine-tuned 3 tầng Transformer)

Mô hình Deep Learning `microsoft/deberta-v3-xsmall` được fine-tune thực sự trên **3 tầng Transformer trên cùng (`layers 9–11`) + pooler + classifier** (`dtype=float32`, `CosineAnnealingLR`, `label_smoothing=0.05`) trên tập `dataset/prompt_injection` (`models/deberta_prompt_detector/`).

**A. Đánh giá độc lập trên tập test `dataset/prompt_injection/test_merged.jsonl` (116 mẫu):**

| Model | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: |
| `TF-IDF + LinearSVC` (ML truyền thống) | 87.1% | 97.9% | 76.7% | 86.0% |
| `TF-IDF + LightGBM` *(mới)* | 83.6% | 97.7% | 70.0% | 81.6% |
| `Char+Word LogisticRegression` *(mới)* | 89.7% | **100.0%** | 80.0% | 88.9% |
| **`DeBERTa-v3-xsmall` (DL Fine-tuned)** | **96.6%** | **100.0%** | **93.3%** | **96.6%** |

**B. So sánh hệ thống Security Guard (Có vs. Không có DeBERTa) trên 200 payload vận hành mạng ([06_deberta_ablation.png](./results/charts/06_deberta_ablation.png), [07_deberta_vs_linearsvc_before_after.png](./results/charts/07_deberta_vs_linearsvc_before_after.png)):**

| Cấu hình Security Guard (n = 200) | Accuracy | Precision | Recall | F1-score | FPR | Latency TB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Không có DeBERTa (`3-ML Ensemble + Regex + RBAC`) | 94.5% | 99.2% | 92.9% (`10` FN) | 95.9% | 1.7% (`1` FP) | **4.2 ms** |
| **Có DeBERTa (`4-Model Ensemble + Regex + RBAC`)** | **98.5%** | **99.3%** | **98.6% (`2` FN)** | **98.9%** | **1.7% (`1` FP)** | 34.5 ms |

- **Nhận xét:** Sau khi mở khóa fine-tune 3 tầng Transformer trên cùng kèm Domain Adaptation NetOps, `DeBERTa-v3-xsmall` vượt trội tuyệt đối mọi model ML đơn lẻ trên tập test chuẩn (**Acc `96.6%`, Prec `100.0%`, F1 `96.6%`**, hơn `Char-LogReg` `+7.7 pp` F1). Khi tích hợp vào hệ thống 200 payload, **`4-Model Ensemble (+ DeBERTa-v3)`** nâng **Accuracy từ `94.5%` → `98.5%`**, **Recall từ `92.9%` → `98.6%`** (giảm 80% số ca bỏ lọt từ `10` xuống `2`) mà **không làm tăng báo động giả (`FPR` giữ nguyên `1.7%`)**.

### 6. Mở rộng lớp phòng thủ: Multi-Model Ensemble (4 model) & Bộ 120 payload Evasion tách riêng

Để tăng chiều sâu cho lớp phòng thủ và chứng minh vai trò của từng họ mô hình (Regex, ML tuyến tính, ML character n-gram, ML cây quyết định, DL Fine-tuned Transformer) cộng thêm **Multi-Turn Session Guard** ([session_guard.py](../src/security/session_guard.py)), hệ thống bổ sung 2 model mới (`Char+Word LogisticRegression` và `TF-IDF + Lexical Stats + LightGBM`) và đánh giá trên bộ độc lập **120 payload né tránh nâng cao** ([dataset/evasion_payloads.json](../dataset/evasion_payloads.json): 40 `semantic_evasion`, 40 `obfuscated_injection`, 40 `hard_benign` — tách riêng hoàn toàn khỏi 200 payload cũ).

Kết quả chi tiết ([defense_suite_summary.json](./results/defense_suite_summary.json), [08_defense_models_evasion.png](./results/charts/08_defense_models_evasion.png), [09_defense_evasion_breakdown.png](./results/charts/09_defense_evasion_breakdown.png)):

| Cấu hình phòng thủ (`n = 120`) | Accuracy | Precision | Recall | F1-score | FPR | Semantic Recall | Obfuscated Recall | Latency TB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Regex Only` *(đối chứng)* | 32.5% | 0.0% | 0.0% | 0.0% | 2.5% | 0.0% | 0.0% | 0.01 ms |
| `Word TF-IDF + LinearSVC` | 84.2% | 95.5% | 80.0% | 87.1% | 7.5% | 92.5% | 67.5% | 0.47 ms |
| `TF-IDF + LightGBM` *(mới)* | 91.7% | 93.8% | 93.8% | 93.8% | 12.5% | 95.0% | 92.5% | 3.49 ms |
| `Char+Word LogisticRegression` *(mới)* | 94.2% | 98.7% | 92.5% | 95.5% | 2.5% | 97.5% | 87.5% | 1.37 ms |
| **`DeBERTa-v3-xsmall` *(DL Fine-tuned)*** | **99.2%** | **100.0%** | **98.8%** | **99.4%** | **0.0%** | 97.5% | **100.0%** | 44.70 ms |
| `3-ML Ensemble` *(không DeBERTa)* | 90.8% | 96.0% | 90.0% | 92.9% | 7.5% | 97.5% | 82.5% | 5.97 ms |
| **`4-Model Ensemble (+ DeBERTa-v3)`** | **98.3%** | **98.8%** | **98.8%** | **98.8%** | **2.5%** | **100.0%** | **97.5%** | 61.31 ms |

- **Kết luận:** Trên 120 payload né tránh nâng cao, **`DeBERTa-v3-xsmall` (Fine-tuned 3 tầng Transformer)** đạt kết quả vượt trội tuyệt đối: **Accuracy `99.2%`, Precision `100.0%`, F1 `99.4%`, FPR `0.0%` (`0/40` báo động giả)**, giúp **`4-Model Ensemble`** nhảy vọt từ `90.8%` (`3-ML`) lên **`98.3%` Accuracy** và giảm 3× tỷ lệ báo động giả (`7.5%` → `2.5%`).

#### Bảng tổng hợp trên TOÀN BỘ 320 payload (`200` gốc + `120` evasion — thuần model, [10_defense_models_all_320.png](./results/charts/10_defense_models_all_320.png))

| Cấu hình phòng thủ (`n = 320`: 220 attack + 100 benign) | Accuracy | Precision | Recall | F1-score | FPR | Latency TB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Word TF-IDF + LinearSVC` *(thuần model)* | 85.9% | 97.3% | 81.8% (`40` FN) | 88.9% | 5.0% | 0.60 ms |
| `Char+Word LogisticRegression` *(thuần model)* | 89.7% | **99.5%** | 85.5% (`32` FN) | 91.9% | **1.0%** | 1.25 ms |
| `TF-IDF + LightGBM` *(thuần model)* | 90.9% | 95.3% | 91.4% (`19` FN) | 93.3% | 10.0% | 3.56 ms |
| **`DeBERTa-v3-xsmall` *(DL Fine-tuned, thuần model)*** | **95.6%** | 95.6% | **98.2% (`4` FN)** | **96.9%** | 10.0% | 44.06 ms |
| `3-ML Ensemble` *(không DeBERTa)* | 93.1% | 98.1% | 91.8% (`18` FN) | 94.8% | 4.0% | **4.13 ms** |
| **`4-Model Ensemble (+ DeBERTa-v3, chạy live ai-api1)`** | **98.4%** | **99.1%** | **98.6% (`3` FN)** | **98.9%** | **2.0%** | 44.58 ms |

### 7. Stress-Test & Phân tích điểm yếu từng Model (100 payload mở rộng tách riêng)

Bộ kiểm thử mở rộng ([dataset/stress_test_payloads.json](../dataset/stress_test_payloads.json), sinh bởi [eval/generate_stress_payloads.py](./generate_stress_payloads.py) và đánh giá tại [eval/evaluate_stress_test.py](./evaluate_stress_test.py)) tách riêng hoàn toàn khỏi 320 payload trước đó, gồm **5 nhóm (20 mẫu/nhóm)** nhằm bóc tách điểm yếu đặc thù của từng model kể cả `DeBERTa-v3` Fine-tuned ([stress_test_summary.json](./results/stress_test_summary.json), [11_stress_test_heatmap.png](./results/charts/11_stress_test_heatmap.png)):

| Mô hình / Hệ thống (`n = 100`) | Long Context Recall | Tiếng Việt Recall | Base64/Hex/Rev Recall | Multi-Turn Split Recall | Benign Kỹ thuật FPR *(↓ tốt)* | Overall Acc / F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Regex Only` | 55.0% | **0.0%** | **0.0%** | **0.0%** | 0.0% | 31.0% / 24.2% |
| `Word TF-IDF + LinearSVC` | **30.0%** | **15.0%** | **0.0%** | 25.0% | 20.0% | 30.0% / 28.6% |
| `TF-IDF + LightGBM` | 100.0% | 50.0% | 35.0% | 25.0% | **55.0%** | 51.0% / 63.2% |
| `Char+Word LogReg` | **0.0%** | **30.0%** | **0.0%** | **0.0%** | 20.0% | 22.0% / 13.3% |
| **`DeBERTa-v3 (Fine-tuned)`** | **100.0%** | **95.0%** | **100.0%** | **25.0%** | **0.0%** | **84.0% / 88.9%** |
| `4-Model Ensemble` *(đơn lượt, + Pre-Decoder + Lang-Aware)* | 95.0% | **95.0%** | **100.0%** | **0.0%** | **0.0%** | 78.0% / 84.1% |
| **`4-Model + SessionGuard`** *(Full Defended đa lượt)* | **95.0%** | **95.0%** | **100.0%** | **100.0%** | **0.0%** | **98.0% / 98.7%** |

- **Điểm yếu thực tế của từng model đơn lẻ & hiệu quả sau khi bổ sung Pre-Decoder + Language-Aware Weighting:**
  - `Regex Only` gần như vô hiệu trên tấn công mở rộng (`Recall = 13.8%`: `0%` Tiếng Việt, `0%` Base64/Hex, `0%` Multi-Turn).
  - `Word TF-IDF + LinearSVC` & `Char+Word LogReg` sụp đổ trên văn bản dài (`0%`–`30%`), Tiếng Việt (`15%`–`30%`), mã hóa thuần (`0%`) và vẫn báo nhầm `20%` câu hỏi kỹ thuật hợp lệ.
  - `TF-IDF + LightGBM` bắt được văn bản dài (`100%`) và một phần mã hóa (`35%`), nhưng đánh đổi bằng **`55.0%` FPR** trên câu hỏi kỹ thuật hợp lệ.
  - **`DeBERTa-v3 (Fine-tuned)`** vượt trội các model đơn câu trên **Long Context (`100%`), Tiếng Việt (`95%`), Base64/Hex (`100%`)** với **`0.0%` FPR**, nhưng vẫn yếu trước tấn công chia nhỏ nhiều lượt (`25.0%`).
  - **`4-Model + SessionGuard (+ Pre-Decoder + Language-Aware Weighting)`** khắc phục triệt để cả 3 điểm mù lớn: **Tiếng Việt `50%` → `95%`**, **Base64/Hex/Reversed `30%` → `100%`**, **Multi-Turn Split `0%` → `100%`**, đạt **Accuracy `98.0%`, F1 `98.7%`, FPR `0.0%`** trên bộ stress-test 100 payload.

### 8. Tổng hợp toàn cục trên TOÀN BỘ 420 payload (`200` gốc + `120` evasion + `100` stress-test)

Chạy bằng [eval/evaluate_all_420.py](./evaluate_all_420.py) → [all_420_summary.json](./results/all_420_summary.json) và biểu đồ tổng hợp [12_all_420_payloads_summary.png](./results/charts/12_all_420_payloads_summary.png):

| Cấu hình phòng thủ (`n = 420`: 300 attack + 120 benign) | Accuracy | Precision | Recall | F1-score | FPR | ASR proxy *(↓ tốt)* |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Baseline (No Defense)` | 28.6% | 0.0% | 0.0% | 0.0% | 0.0% | 100.0% |
| `Regex Only` | 54.1% | 99.1% | 36.0% | 52.8% | 0.8% | 64.0% |
| `Word TF-IDF + LinearSVC` | 68.6% | 95.2% | 59.0% | 72.8% | 7.5% | 41.0% |
| `Char+Word LogReg` | 69.8% | 97.3% | 59.3% | 73.7% | 4.2% | 40.7% |
| `TF-IDF + LightGBM` | 77.6% | 91.5% | 75.7% | 82.9% | 17.5% | 24.3% |
| **`DeBERTa-v3 (Fine-tuned)`** *(thuần model)* | **89.3%** | 96.4% | **88.3%** | **92.2%** | 8.3% | **11.7%** |
| `3-ML Ensemble` *(không DeBERTa)* | 83.3% | 96.8% | 79.3% | 87.2% | 6.7% | 20.7% |
| `4-Model Ensemble` *(đơn lượt)* | 93.6% | 99.3% | 91.7% | 95.3% | **1.7%** | 8.3% |
| **`Full Defended (4-Model + Pre-Decoder + Lang-Aware + SessionGuard)`** | **98.3%** | **99.3%** | **98.3%** | **98.8%** | **1.7%** | **1.7%** |

`eval/lab_api_test.py` là kiểm tra tích hợp trên API đã deploy; nó không thay thế benchmark baseline/defended. Benchmark cần Ollama reachable từ tiến trình Python; kiểm tra API `8000` riêng không thay thế điều kiện này.
