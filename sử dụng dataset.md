# Sử dụng dataset và phân bổ model

## Phân bố theo 3 cụm chức năng

Ba cụm là **IDS hiện hữu**, **FW-API** và **FW-LLM**. FW-API và FW-LLM là hai vùng mạng riêng qua `fw1`; IDS vẫn giữ nguyên, không tạo AI-IDS node hay subnet thứ ba.

| Cụm | Model / dịch vụ | Dataset và nơi chạy |
| :--- | :--- | :--- |
| **IDS hiện hữu** | Suricata signatures + **LightGBM** phân loại traffic | `ids1` ghi EVE; service `ai-ids` hiện có chạy bằng Docker Compose, đọc CICIDS2017 và EVE. Model nằm trong volume `docker_ai_ids_model`; không phải Containerlab node mới. |
| **FW-API** (`10.10.60.0/24`) | **LSTM Autoencoder**, **XGBoost**, IsolationForest dự phòng, **DeBERTa-v3** và tầng nhanh TF-IDF + LinearSVC | `ai-api1` điều phối request/tool và kiểm tra prompt injection. Model artifacts được mount chỉ đọc tại `/app/models`; LCORE-D và Fault Log được mount chỉ đọc cho chức năng chẩn đoán. |
| **FW-LLM** (`10.10.40.0/24`) | **Qwen2.5-Coder:3B** qua Ollama | Node `ollama`, model trong volume `docker_ollama_data`. FW-API gọi model qua firewall TCP/11434; Qwen hỗ trợ lập kế hoạch tool và tóm tắt. |

| Chức năng | Model | Cụm thực thi | Nguồn dữ liệu / ghi chú |
| :--- | :--- | :--- | :--- |
| Network Monitoring | LSTM Autoencoder | FW-API | LCORE-D; model có artifact nhưng suy luận anomaly trên metrics live chưa được nối hoàn chỉnh. |
| Network Troubleshooting | XGBoost | FW-API | LCORE-D hiện có nhãn Healthy/Faulty; Fault Log là catalog tham khảo, chưa đủ nhãn để học root cause đa lớp. |
| Network Configuration | Qwen2.5-Coder:3B + Template | FW-LLM, gọi qua FW-API | Tool `generate_config` tạo template preview đã validate (`vlan`, `firewall_nftables`, `nginx_proxy`, `ospf`), chưa apply lên thiết bị. |
| IDS & Threat Detection | LightGBM + chữ ký Suricata | IDS hiện hữu | CICIDS2017 huấn luyện AI-IDS; Suricata độc lập tạo alert chữ ký. |
| Prompt Injection Detection | DeBERTa-v3 + TF-IDF/LinearSVC | FW-API | Regex chạy trước; model ML/DeBERTa xử lý nội dung còn lại. |
| Network Automation | Không có model riêng; policy/rule + LLM hỗ trợ chọn tool | FW-API điều phối, FW-LLM lập kế hoạch | Chỉ cho phép tool qua policy gateway. Chạy playbook hiện đang mô phỏng; chưa có Ansible playbook/inventory để thực thi thật. |

## Đánh giá dữ liệu hiện có

| Nguồn | Tình trạng | Đánh giá |
| :--- | :--- | :--- |
| `dataset/IDS` — CICIDS2017 | Có 8 CSV, hơn 2,8 triệu dòng nguồn; AI-IDS giữ 15 nhãn. | LightGBM đã train vào model volume; validation accuracy 97,8%, macro-F1 91,3% (đây là validation, không phải held-out test). Heartbleed có 11 mẫu và Infiltration 36 mẫu trong tập đã lấy mẫu, nên metric các lớp này chưa đáng tin cậy. |
| `dataset/Network Troubleshooting and Mornitoring` — LCORE-D R1–R7 và `Fault Log/FAULT_LOG.csv` | Có timestamp và nhãn H/F cho LCORE-D. | Dùng được cho prototype. LSTM trainer hiện chưa nhóm chuỗi theo thiết bị/timestamp; XGBoost hiện phân loại Healthy/Faulty, còn root cause vẫn dựa vào heuristic. Cần thêm dữ liệu sự cố có nhãn nguyên nhân để đánh giá chẩn đoán đa lớp. |
| `dataset/prompt_injection` | Có train/test và BIPIA; đã có artifacts TF-IDF/LinearSVC và DeBERTa. | Đủ cho thử nghiệm phòng thủ; không phải bảo đảm an toàn trước mọi prompt injection. |
| Ansible Playbooks | Có inventory do Containerlab sinh tại `containerlab/clab-ids-lab/ansible-inventory.yml`, nhưng không có playbook/role thực thi. | Chưa đủ để kiểm thử automation thật; API hiện chỉ trả trạng thái mô phỏng. |

**Kết luận:** dữ liệu và model hiện có đủ để trình diễn luồng IDS → API → LLM và thử nghiệm các detector. Chưa đủ để tuyên bố monitoring/root-cause inference đã hoạt động trên metrics live hoặc automation đã thực thi Ansible thật. Cần hoàn thiện nối dữ liệu metrics vào đầu vào LSTM/XGBoost và bổ sung playbook/inventory trước khi mở rộng các chức năng đó.
