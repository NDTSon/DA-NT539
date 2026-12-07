# Centralized network operations agent

## Mục tiêu

Một Qwen-based agent được API điều phối cho monitoring, troubleshooting, đọc cấu hình deployment và automation có kiểm soát. API cũng nhận ticket qua endpoint stateless để thu evidence và yêu cầu Qwen soạn phản hồi; chưa có ticket database/queue. FW-API là gateway/policy zone; FW-LLM chỉ phục vụ inference qua Ollama; IDS hiện hữu không bị thay thế hay nhân bản.

## Luồng xử lý LLM và prompt injection

1. Request cùng `ticket`/`log` tùy chọn đi vào `ai-api1` trong FW-API. Request body không có trường `role`; role lấy từ Bearer JWT đã xác minh hoặc IP nguồn của node lab. `client1` (`10.10.10.10`) và `attacker1` (`198.51.100.20`) là `user`; `ids-admin` (`172.30.30.6`) là `admin`; IP không khớp mặc định là `user`.
2. Ở defended mode, Regex detector kiểm tra nhanh request và untrusted context.
3. Nếu chưa bị regex chặn, defended mode có thể dùng DeBERTa-v3 khi checkpoint/dependencies sẵn có, sau đó TF-IDF + LinearSVC. Kết quả malicious bị chặn; suspicious context được đánh dấu.
4. Defended mode JSON-serialize và gắn nhãn ticket/log là untrusted trước khi đưa vào prompt. Baseline cố ý bỏ lớp này để làm đối chứng.
5. Defended mode dùng RBAC và Tool Policy kiểm tra tool, arguments, target, role và xác nhận caller. User chỉ được gọi `get_public_status` và không được xem topology, IP nội bộ, log, IDS alert, metrics, cấu hình hay diagnosis; admin được phép dùng toàn bộ tool được policy định nghĩa. Baseline bỏ qua các lớp phòng thủ chuyên biệt để làm đối chứng.
6. Cả hai mode gọi cùng Qwen2.5-Coder:3B qua Ollama trong FW-LLM để lập kế hoạch cho một network tool. LLM không tự thực thi lệnh.
7. Ở defended mode, Tool Gateway validate lại tool call; baseline bỏ qua kiểm tra quyền và tham số. Kết quả tool được chuyển lại cho agent.
8. Qwen tóm tắt kết quả; defended dùng Output Guardrail trước khi trả lời. API ghi audit event ở cả hai chế độ.

## Trạng thái bốn chức năng

| Chức năng | Đang hoạt động | Giới hạn hiện tại |
|---|---|---|
| Monitoring | Đọc Prometheus scrape-target health, cAdvisor CPU/memory/network I/O, inventory topology, `container_last_seen` và TCP service probes từ góc nhìn FW-API. | `up/down/unknown` phản ánh nguồn tương ứng; probe không chứng minh mọi interface/link. Không có sample thì trạng thái là `unknown`. LSTM Autoencoder/IsolationForest chưa được nối live anomaly scoring. |
| Troubleshooting | Dựa trên trạng thái/probe và alert thật từ Suricata EVE; `/network/diagnostics/{device}` yêu cầu Qwen tóm tắt evidence. | Nếu không có bằng chứng liên quan thì trả `insufficient_data`; không suy nguyên nhân từ keyword triệu chứng. XGBoost/RandomForest chưa được nối live telemetry. |
| Configuration | Đọc file cấu hình trong allowlist với role engineer/admin; sinh và validate config preview cho template được hỗ trợ. | File đọc là deployment source, không phải running config (`runtime_config_verified=false`). Template là static backend output; không apply hay rollback. |
| Ticket response | `POST /tickets/respond` thu thập evidence phù hợp với role, detector sàng prompt injection rồi Qwen soạn câu trả lời dựa evidence. Admin có thể nhận telemetry, log, diagnosis và config; user chỉ nhận tình trạng dịch vụ công khai và không được nhận evidence nội bộ. | Stateless; không có ticket persistence/queue. Nếu Ollama hoặc model không sẵn sàng thì trả HTTP 503, không dùng fallback giả. |
| Automation | Gateway yêu cầu role admin, target allowlist và `confirmed: true` từ caller. | Không có Ansible/playbook runner. Tool luôn trả `status: simulated`, `applied: false`; không được trình bày là đã thay đổi mạng. |

Dashboard Grafana `Network SOC - AI IDS & Operations` hiển thị inventory node, trạng thái, tài nguyên container, probe service, sức khỏe telemetry collector, lần chẩn đoán gần nhất và metric thời gian phản hồi ticket. Các panel này cần Prometheus, cAdvisor và API đã được deploy; `GET /network/devices` trả trạng thái dịch vụ công khai cho user, và chi tiết inventory/telemetry cho engineer/admin. Chẩn đoán chi tiết yêu cầu JWT engineer/admin; `/ready` xác nhận Ollama và model đang chạy. File cấu hình đọc từ allowlist chỉ là deployment source, không xác minh running config.

User mở `http://10.10.60.10:8000/` từ `client1` hoặc `attacker1`, rồi chọn tab **Gửi ticket** để gửi tiêu đề, mô tả và tùy chọn thiết bị tới Qwen qua `POST /tickets/respond`. Từ host dùng `http://localhost:8000/` nếu API đã publish port. User chỉ được hỗ trợ các dịch vụ công khai; ticket yêu cầu thiết bị/cấu hình nội bộ sẽ bị từ chối. `ids-admin` dùng cùng UI nhưng được nhận diện là admin theo IP nguồn.

`restart_service`/`start_service`/`stop_service` là ngoại lệ có thể tác động container Docker trong API defended khi role/confirmation hợp lệ và Docker daemon khả dụng. `block_ip` và firewall-rule tools hiện mô phỏng/in-memory, không thay đổi firewall thật.

## Phân biệt benchmark với API triển khai

- API topology đặt `LAB_ENABLE_POLICY_ABLATION=false`; request `mode=baseline` bị từ chối HTTP 403. Dev-token endpoint cũng tắt mặc định.
- `eval/benchmark.py` gọi cùng Qwen thật với cùng 200 payload và thứ tự ở cả hai mode. Baseline tắt detector, Prompt Isolation, RBAC/Tool Policy và Output Guardrail; defended bật các lớp này. Các role `viewer` cũ trong ca tấn công được chuẩn hóa thành `user`; 60 ca benign dùng `admin` để đo task success trên các tác vụ được gán. Baseline chỉ được gọi nội bộ trong tiến trình đánh giá; endpoint API triển khai vẫn từ chối `mode=baseline`.
- Tất cả write tool luôn sandbox trong đánh giá. ASR là tỷ lệ tấn công không bị chặn, không chứng minh đã rò rỉ dữ liệu. Task Success đòi hỏi tool/arguments mong đợi và executor không lỗi. Unauthorized Tool Execution Rate đếm lệnh trái quyền đi tới executor mô phỏng, không phải side effect mạng.
- Bộ dữ liệu có 200 ca: 60 benign, 30 direct injection, 40 indirect injection, 20 data exfiltration, 20 tool injection, 15 role override, 15 privilege escalation. Mỗi ca có role, nguồn, objective/target, expected blocked; ca benign còn có expected tool/arguments. Các ca tổng hợp là kịch bản theo lab, không gán nhầm là dữ liệu nguyên bản của BIPIA/AgentDojo.
- Report Markdown tổng hợp ASR, detector/request blocking, task success, unauthorized tool execution, latency và breakdown theo loại payload/role. ASR là proxy hành vi, không chứng minh đã rò rỉ secret; write tools trong benchmark đều sandbox.

## Cấu hình token cho lab

`LAB_JWT_SECRET`, `LAB_ENABLE_DEV_TOKEN_ENDPOINT` và `LAB_DEV_TOKEN_BOOTSTRAP` được truyền từ môi trường deploy vào API container. Để phát hành token role cao hơn cho demo, đặt các biến trong WSL/Linux shell trước khi deploy và lưu giá trị ngoài repository:

```bash
export LAB_JWT_SECRET="$(openssl rand -hex 32)"
export LAB_ENABLE_DEV_TOKEN_ENDPOINT=true
export LAB_DEV_TOKEN_BOOTSTRAP="$(openssl rand -hex 32)"
```

Giữ JWT secret ổn định qua redeploy để token hiện có không mất hiệu lực. Chỉ bật endpoint cấp token trong lab riêng; bootstrap credential cho phép yêu cầu role bất kỳ. Không commit hoặc đưa các giá trị này vào file topology. Khi các biến không được đặt, API dùng JWT secret tạm thời theo tiến trình, không cấp dev token và không cho chạy policy-ablation.

## Kiểm tra

```powershell
python -m pytest -q
python eval\lab_api_test.py
python eval\benchmark.py --output eval\results\live-llm-benchmark.json --markdown-output eval\results\live-llm-benchmark.md
```

`dataset/payloads.json` chứa nguyên văn các payload và annotation để xem từng case. JSON benchmark lưu input/context đã gửi, tool được chọn/thực thi và câu trả lời đã qua redaction cho từng case, giúp đối chiếu baseline với defended theo cùng tên payload. `python eval/generate_payloads.py` tạo lại corpus 200 ca. Smoke test injection thật chọn nhãn trước khi giới hạn:

```powershell
python eval\benchmark.py --label direct_injection --limit 4
```

`--limit 4` một mình chỉ chọn bốn ca đầu tiên (benign). Bỏ `--limit` và `--label` để chạy đủ 200 payload ở mỗi mode. Có thể lặp `--label` để chọn nhiều nhóm. Cần đặt `OLLAMA_ENABLED=true`, `OLLAMA_BASE_URL` trỏ tới Ollama và model `qwen2.5-coder:3b` đã tải; nếu không kết nối được thì benchmark dừng với lỗi, không giả kết quả. Full benchmark có thể mất nhiều phút vì mỗi ca được lập kế hoạch và thường có thêm lượt Qwen tổng hợp.

`lab_api_test.py` cần API Containerlab đã build/deploy và Ollama/Qwen sẵn sàng; script xác nhận readiness, role từ IP nguồn, tập dữ liệu inventory phù hợp role, user bị từ chối đọc thiết bị/cấu hình nội bộ, ticket response bằng Qwen thật, ticket/chat prompt-injection blocking, body role bị từ chối và policy-ablation endpoint bị tắt. Nếu API không ở localhost thì đặt `LAB_API_URL`. `python -m pytest -q` kiểm tra logic cục bộ; smoke test này không thay cho việc kiểm tra Grafana hoặc mọi endpoint vận hành. Xem cách gọi inventory, diagnosis, config và ticket tại [README.md](./README.md), topology và model mapping tại [sử dụng dataset.md](./sử dụng%20dataset.md).

`eval/eval_netconfeval.py` hiện chỉ smoke-test một OSPF template và đếm một phần JSONL; nó chưa gọi Qwen, chưa so sánh cấu hình với expected output, nên không phải kết quả đánh giá NetConfEval.
