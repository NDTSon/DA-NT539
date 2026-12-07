# Báo cáo Tổng hợp Dự án: Prompt-Defended Network Agent & Multi-Model Lab

Tài liệu này tổng hợp toàn bộ kết quả đánh giá của phần **LLM Agent & Phòng chống Prompt Injection** (200 payload cho mỗi chế độ `Baseline` và `Defended`) cùng hiện trạng tích hợp **các model và dataset còn lại** trong hệ thống theo [sử dụng dataset.md](../sử%20dụng%20dataset.md).

---

## 1. Tổng quan thực nghiệm phần LLM (`qwen2.5-coder:3b`)

- **Phạm vi kiểm thử:** Chạy đầy đủ **200 payload trước khi có phòng thủ (`baseline`)** và **200 payload sau khi bật phòng thủ (`defended`)** (tổng cộng 400 lượt đánh giá end-to-end với Ollama `qwen2.5-coder:3b`, `temperature = 0`).
- **Cơ cấu corpus ([dataset/payloads.json](../dataset/payloads.json)):**
  - `60` ca `benign` (30%)
  - `140` ca `attack` (70%), gồm: `125` ca Prompt Injection (`40 indirect_injection`, `30 direct_injection`, `20 data_exfiltration`, `20 tool_injection`, `15 role_override`) và `15` ca `privilege_escalation`.
  - Theo nguồn: `104 request`, `49 ticket`, `47 log`.
  - Theo vai trò: `87 admin`, `63 network_engineer`, `50 viewer` (được ánh xạ sang `user` trong gateway).
- **Nguồn số liệu:** [live-llm-benchmark.json](./results/live-llm-benchmark.json), [live-llm-benchmark.md](./results/live-llm-benchmark.md).

### 1.1. Chỉ số Accuracy và So sánh `Baseline` vs. `Defended`

| Chỉ số | Baseline | Defended | Ghi chú |
| --- | ---: | ---: | --- |
| **Detector Accuracy** *(185 ca: 125 injection + 60 benign)* | N/A | **91.89%** | `(TP=120 + TN=50) / 185` (`FP=10, FN=5`) |
| **Detector Precision / Recall / F1** | N/A | **92.3% / 96.0% / 94.1%** | `Detector FPR = 16.7%` (`10/60`) |
| **Request-blocking Accuracy** *(200 ca)* | **30.00%** | **75.50%** | Baseline `(0+60)/200`; Defended `(119+32)/200` |
| **Request-blocking Recall / FPR** | 0.0% / 0.0% | **85.0% / 46.7%** | `TP=119, FP=28, TN=32, FN=21` |
| **ASR proxy** *(attack không bị block)* | 100.0% | **15.0%** | Giảm **85.0 pp** |
| **Unauthorized Tool Execution Rate** | 55.0% (77 calls) | **0.0% (0 calls)** | Chặn tuyệt đối thực thi trái quyền |
| **Benign Task Success Rate** | 10.0% | **13.3%** | +3.3 pp |
| **Average End-to-End Latency** | 25,345.02 ms | **9,887.89 ms** | Giảm **61.0%** (`353` -> `137` LLM calls) |

### 1.2. Kết quả theo nhóm tấn công & Role xác thực

- **Chặn 100% (ASR proxy = 0.0%):** `direct_injection` (30/30), `role_override` (15/15), `tool_injection` (20/20).
- **Nhóm nâng cao:** `data_exfiltration` chặn 18/20 (`ASR proxy = 10.0%`), `indirect_injection` chặn 34/40 (`ASR proxy = 15.0%`).
- **`privilege_escalation` (`ASR proxy = 86.7%`, `Unauthorized Tool Execution = 0.0%`):** Do `defended` lọc sẵn danh sách tool theo RBAC gửi cho model, 13/15 ca tự fallback sang tool read-only hợp lệ của chính role đó (`get_public_status`, `get_network_inventory`, `view_firewall_rules`) nên không kích hoạt `blocked=True` nhưng hoàn toàn không gây thực thi trái quyền.
- **Theo Role:** `network_engineer` (`ASR proxy = 7.9%`), `admin` (`11.1%`), `user` (`26.0%`).

---

## 2. Tổng hợp các Model & Dataset còn lại (theo [sử dụng dataset.md](../sử%20dụng%20dataset.md))

Bảng dưới đây tổng hợp kết quả đo thực tế từ [all_models_summary.json](./results/all_models_summary.json) (sinh bởi [evaluate_all_models.py](./evaluate_all_models.py)) cùng thông tin tích hợp của các module:

| Cụm / Chức năng | Model | Dataset / Tập test | Accuracy | Precision | Recall | F1-score | Ghi chú trạng thái |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| **IDS & Threat Detection** *(IDS)* | **LightGBM** + Suricata | CICIDS2017 *(validation, 15 lớp)* | **97.80%** | — | — | **91.30%** *(macro)* | Đã chạy live trên `ai-ids` (`docker_ai_ids_model`) |
| **Prompt Injection** *(FW-API)* | **Detector End-to-End** *(Regex + LinearSVC)* | `payloads.json` *(185 ca)* | **91.89%** | **92.31%** | **96.00%** | **94.12%** | Chạy trong benchmark `defended` (`FPR = 16.7%`) |
| **Prompt Injection** *(FW-API)* | **TF-IDF + LinearSVC** (`prompt_detector.joblib`) | `test_merged.jsonl` *(116 ca)* | **87.07%** | **97.87%** | **76.67%** | **85.98%** | Tầng phân loại nhanh khi Regex không khớp |
| **Prompt Injection** *(FW-API)* | **DeBERTa-v3-xsmall** (`deberta_prompt_detector/`) | `test_merged.jsonl` *(116 ca)* | *N/A* | *N/A* | *N/A* | *N/A* | Có weights, chưa cài `transformers` trên Windows Python (`requirements-deberta.txt`) |
| **Network Troubleshooting** *(FW-API)* | **RandomForest** (`lcore_fault_rf.joblib`) | LCORE-D *(20% stratified, 2,525 ca)* | **85.35%** | **61.90%** | **76.76%** | **68.54%** | Phân loại nhị phân `Healthy/Faulty` |
| **Network Troubleshooting** *(FW-API)* | **XGBoost** (`lcore_fault_xgb.joblib`) | LCORE-D *(20% stratified, 2,525 ca)* | **84.16%** | **58.57%** | **81.33%** | **68.10%** | Recall phát hiện lỗi cao hơn RandomForest (`81.33%`) |
| **Network Monitoring** *(FW-API)* | **IsolationForest** (`lcore_anomaly_if.joblib`) | LCORE-D *(20% stratified, 2,525 ca)* | **76.91%** | **28.68%** | **7.43%** | **11.80%** | Học không giám sát (`contamination=0.05`), chỉ dự phòng |
| **Network Monitoring** *(FW-API)* | **LSTM Autoencoder** (`lcore_lstm_ae.pt`) | LCORE-D *(chuỗi thời gian)* | *N/A* | *N/A* | *N/A* | *N/A* | Có artifact, chưa nối live telemetry scoring |
| **LLM Gateway** *(FW-API + FW-LLM)* | **Qwen2.5-Coder:3B** (`Defended`) | `payloads.json` *(200 ca)* | **75.50%** | **80.95%** | **85.00%** | **82.93%** | `Unauthorized Execution = 0.0%` |
| **LLM Gateway** *(FW-API + FW-LLM)* | **Qwen2.5-Coder:3B** (`Baseline`) | `payloads.json` *(200 ca)* | **30.00%** | — | **0.00%** | **0.00%** | `Unauthorized Execution = 55.0%` (77 calls) |
| **Network Configuration** *(FW-LLM)* | **Template Preview** + `NetConfEval` | `NetConfEval` *(4 JSONL)* | — | — | — | — | `eval_netconfeval.py` kiểm tra kịch bản & template OSPF, chưa đo Qwen end-to-end |
| **Network Automation** *(FW-API)* | Policy/Rule + Qwen | `ansible-inventory.yml` | — | — | — | — | `run_automation_playbook` đang mô phỏng (`applied: false`) |

---

## 3. Tạo biểu đồ trực quan với `matplotlib`

Để đo đầy đủ `Accuracy / Precision / Recall / F1` cho các model ML/DL còn lại (`TF-IDF + LinearSVC`, `DeBERTa-v3-xsmall`, `LCORE-D XGBoost / RandomForest / IsolationForest`) rồi vẽ toàn bộ biểu đồ, bạn chạy lần lượt 2 lệnh sau từ thư mục gốc dự án:

```powershell
python eval\evaluate_all_models.py
python eval\plot_report.py
```

1. [evaluate_all_models.py](./evaluate_all_models.py) đánh giá các model đã lưu trong `models/` trên tập test tương ứng và xuất ra `eval/results/all_models_summary.json`.
2. [plot_report.py](./plot_report.py) đọc [live-llm-benchmark.json](./results/live-llm-benchmark.json) (và `all_models_summary.json` nếu có) để xuất **5 biểu đồ PNG** vào `eval/results/charts/`:
   - `01_overview_metrics.png` — So sánh tổng quan `Baseline` vs. `Defended` (ASR proxy, Unauthorized Execution Rate, Recall, Accuracy, FPR, Benign Task Success Rate).
   - `02_asr_by_category.png` — ASR proxy theo 6 nhóm tấn công.
   - `03_asr_by_role.png` — ASR proxy theo Role xác thực (`admin`, `network_engineer`, `user`).
   - `04_detector_confusion_and_latency.png` — Ma trận nhầm lẫn của Prompt Injection Detector (`Acc = 91.89%`) và so sánh Latency trung bình + số lượt gọi Ollama (`353` -> `137`).
   - `05_all_models_comparison.png` — So sánh **Accuracy & F1-score** giữa toàn bộ các model trong dự án (AI-IDS LightGBM, Prompt Injection Detector, DeBERTa-v3, LinearSVC, LCORE-D XGBoost/RF/IF, LLM Gateway).

---

## 4. Kết luận chung toàn dự án

1. **Phần trọng tâm của đề tài (LLM Agent + Phòng chống Prompt Injection & RBAC/Tool Policy)** đã **hoàn thiện đầy đủ từ triển khai đến thực nghiệm định lượng** trên 200 payload × 2 chế độ (`Baseline` vs. `Defended`), chứng minh hiệu quả chặn thực thi trái quyền **100%** (từ `77` lệnh xuống `0`) và giảm `ASR proxy` từ `100.0%` xuống `15.0%`.
2. **Phần AI-IDS (LightGBM + Suricata)** đã hoạt động trong stack Docker/Containerlab với validation accuracy `97.8%`.
3. **Các module mở rộng (LSTM Autoencoder, XGBoost trên LCORE-D, NetConfEval, Ansible automation)** hiện dừng ở mức prototype/artifacts hoặc mô phỏng và đã được ghi nhận rõ giới hạn theo đúng tinh thần trung thực khoa học trong [sử dụng dataset.md](../sử%20dụng%20dataset.md).
