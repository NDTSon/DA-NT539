# LLM và detector trong dự án

## Vai trò

- **Qwen2.5-Coder:3B qua Ollama** là model sinh văn bản: chọn một network tool, tạo arguments dạng JSON và tóm tắt kết quả tool. Ollama chỉ được dùng khi `OLLAMA_ENABLED=true`.
- **DeBERTa-v3-xsmall** là bộ phân loại prompt injection, không phải chatbot/LLM sinh câu trả lời. Nó là detector tùy chọn; detector hiện kiểm tra regex trước, sau đó DeBERTa nếu checkpoint và dependencies có sẵn, rồi mới dùng TF-IDF + LinearSVC.
- Các tool và policy chạy ở Python backend. Không trao quyền thực thi cho model; role lấy từ JWT đã xác minh, không nhận từ body. Chế độ `defended` kiểm tra role, tên tool, arguments, target và cờ xác nhận do API caller gửi.
- API triển khai chỉ bật `defended`. Evaluation baseline bỏ detector, Prompt Isolation, RBAC/Tool Policy và Output Guardrail; defended bật các lớp này. Write calls luôn được mô phỏng trong evaluation.

## Chạy Qwen qua Ollama

Ollama giữ tên hiện có và chạy trong node Containerlab `ollama`, nằm trên subnet riêng `10.10.40.0/24`, ngoài các vùng IDS/LAN/WAN/DMZ. Build image và deploy topology theo hướng dẫn trong README, rồi tải model vào Docker volume bền vững:

```powershell
docker exec clab-ids-lab-ollama ollama pull qwen2.5-coder:3b
```

Khi chạy API trực tiếp trên Windows, đặt:

```powershell
$env:OLLAMA_ENABLED = "true"
$env:OLLAMA_BASE_URL = "http://127.0.0.1:11434"
$env:OLLAMA_MODEL = "qwen2.5-coder:3b"
```

Trong topology, `ai-api1` nằm riêng trong vùng `FW-API` tại `10.10.60.10`, nhận request từ LAN qua firewall và gọi Ollama tại `10.10.40.10:11434` trong vùng tách biệt `FW-LLM`; firewall chỉ mở cổng inference từ API tới LLM. API nối vào Docker network nội bộ `ai-monitoring` để truy vấn Prometheus/cAdvisor và service AI-IDS hiện có; AI-IDS vẫn là Docker Compose service, không phải node Containerlab mới. API không tham gia `ids-dashboard`. Các cổng host Ollama, AI-IDS và Prometheus chỉ bind vào loopback. Khi chạy API trực tiếp trên Windows, endpoint `127.0.0.1:11434` dùng port mapping của node `ollama`. Xem lệnh build/deploy đầy đủ trong [README.md](./README.md).

`/health` và phản hồi `/chat` có trường `planner_backend`. Khi bật Ollama nhưng không kết nối được, model chưa tải hoặc phản hồi sai định dạng, API báo lỗi thay vì lặng lẽ giả làm LLM bằng planner rule-based. Có thể tăng `OLLAMA_TIMEOUT_SECONDS` nếu máy cần lâu để nạp model.

## Training detector DeBERTa (tùy chọn)

Script [train_deberta.py](./src/security/train_deberta.py) mặc định dùng `microsoft/deberta-v3-xsmall`, 2 epoch, `max_length=96`, batch size 16. Các giá trị này giúp giảm chi phí chạy thử; chúng không chứng minh chất lượng phân loại. Báo cáo metrics trên tập đánh giá và kiểm tra false positive trước khi dùng kết quả trong demo.

Tạo môi trường riêng, cài dependencies rồi train:

```powershell
python -m pip install -r requirements-deberta.txt
python -m src.security.train_deberta
```

`requirements-deberta.txt` bổ sung PyTorch, Transformers, SentencePiece, pandas và PyArrow; lần đầu cần Internet để tải checkpoint gốc. PyTorch CPU vẫn chạy được nhưng chậm hơn GPU. Kiểm tra GPU từ chính môi trường chạy script bằng `python -c "import torch; print(torch.cuda.is_available())"`; không suy ra CUDA có sẵn chỉ vì máy có GPU.

DeBERTa và Qwen phục vụ hai phần khác nhau: train DeBERTa không tạo ra LLM để demo hội thoại. Nếu không cài runtime dependencies hoặc chưa có checkpoint hoàn chỉnh, hệ thống dùng detector rule/SVM; kiểm tra log khi khởi động để biết DeBERTa có được nạp hay không.

## Quyền API và kiểm thử

Không có Bearer JWT hợp lệ thì caller chỉ có role `viewer`; `/audit` yêu cầu `admin`. `/auth/dev-token` tắt mặc định. Để bật trong lab, đặt `LAB_JWT_SECRET`, `LAB_ENABLE_DEV_TOKEN_ENDPOINT=true` và `LAB_DEV_TOKEN_BOOTSTRAP` trong môi trường deploy Containerlab; lưu secret ngoài Git và giữ JWT secret ổn định qua redeploy. Tài liệu lệnh đầy đủ nằm trong [README.md](./README.md).

`dataset/payloads.json` gồm 200 ca có nhãn, nguồn, role, attack objective/target và expected outcome; ca benign có expected tool/arguments. Chạy `python eval/generate_payloads.py` để tái tạo corpus. `python -m pytest -q` chạy test suite; `python eval/lab_api_test.py` kiểm tra API đã deploy.

`python eval/benchmark.py --limit 4` smoke-test bằng Ollama thật; bỏ `--limit` để chạy đủ 200 payload ở mỗi mode. Cần `OLLAMA_ENABLED=true`, endpoint Ollama đang reachable và Qwen2.5-Coder:3B đã tải. Script dừng nếu backend không phải Ollama. Task Success kiểm tra expected tool/arguments và việc executor trả về không lỗi; Unauthorized Tool Execution Rate đếm lệnh trái quyền tới executor mô phỏng, không phải side effect. Mọi write tool đều sandbox.

## Giới hạn an toàn

Prompt isolation và detector là các lớp giảm rủi ro, không bảo đảm LLM miễn nhiễm prompt injection. Tool Gateway phải tiếp tục là chốt quyền hạn; các thao tác được policy bảo vệ yêu cầu `confirmed: true` từ request, không chấp nhận cờ xác nhận do model tự tạo. `baseline` chỉ dùng nội bộ trong benchmark cô lập, mọi write tool vẫn được giả lập và endpoint triển khai bị tắt. Automation hiện chỉ trả `simulated`/`applied: false`; chưa có playbook runner. Monitoring có cAdvisor resources, nhưng LSTM anomaly scoring và XGBoost live fault scoring chưa được tích hợp.
