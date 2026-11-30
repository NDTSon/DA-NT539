1. Bài toán
LLM Agent ngày càng được ứng dụng trong vận hành mạng để hỗ trợ phân tích log, kiểm tra trạng thái dịch vụ và xử lý sự cố. Tuy nhiên, khi tiếp nhận dữ liệu từ nhiều nguồn như yêu cầu người dùng, Support Ticket và Network Logs, Agent có thể bị tấn công Prompt Injection. Kẻ tấn công có thể chèn chỉ thị độc hại vào dữ liệu nhằm thao túng Agent, tiết lộ thông tin nhạy cảm hoặc thực hiện hành động vượt quyền.

Đề tài hướng đến xây dựng hệ thống phòng chống Prompt Injection trên LLM Agent trong môi trường mạng mô phỏng, tập trung vào phát hiện nội dung độc hại, kiểm soát quyền truy cập và ngăn chặn hành động trái phép.

2. Dữ liệu / Đầu vào
Hệ thống tiếp nhận các dữ liệu gồm: User Request, Support Ticket, Network Logs, System State, User Role, Tool Registry và Security Policy.

Dữ liệu được chia thành Trusted Data (System Prompt, Security Policy, Tool Registry) và Untrusted Data (User Request, Support Ticket, Network Logs).

Bộ dữ liệu kiểm thử dự kiến gồm khoảng 50-200 payload, bao gồm yêu cầu bình thường, Direct Prompt Injection, Indirect Prompt Injection thông qua Ticket/Logs và các tình huống yêu cầu truy cập hoặc thực thi công cụ vượt quyền. Mỗi payload được gán nhãn, xác định mục tiêu tấn công và kết quả mong đợi. Dữ liệu được tham khảo từ BIPIA, AgentDojo và xây dựng bổ sung theo ngữ cảnh vận hành mạng.

3. Hệ thống (Kiến trúc Centralized, Component )

Hệ thống sử dụng kiến trúc Centralized, trong đó Python Backend đóng vai trò điều phối trung tâm. Môi trường triển khai là Ubuntu VM kết hợp Docker Compose.

| Component | Chức năng | Công nghệ |
| :--- | :--- | :--- |
| Input Gateway & Authentication | Tiếp nhận yêu cầu, xác thực người dùng và lấy Role. | FastAPI, JWT |
| Data Preprocessor & Detector | Chuẩn hóa dữ liệu, phát hiện và phân loại Prompt Injection. | Python, Regex, Scikit-learn |
| Policy Engine | Kiểm tra quyền người dùng và chính sách bảo mật. | Python, RBAC |
| LLM Agent | Phân tích yêu cầu, log và đề xuất xử lý. | Ollama, Qwen2.5 |
| Tool Gateway | Kiểm soát quyền và tham số trước khi thực thi công cụ. | FastAPI, Python |
| Network Environment (Container Lab) | Mô phỏng các dịch vụ và hoạt động vận hành mạng | Docker Compose, Nginx, PostgreSQL |
| Audit & Monitoring | Lưu lịch sử xử lý, thu thập metrics và giám sát cảnh báo. | PostgreSQL, Prometheus, Grafana |

Hệ thống đề xuất 1 vài cơ chế phòng thủ chính:
- RBAC: Phân quyền theo vai trò Admin, Network Engineer và Viewer; kiểm tra quyền của người gửi yêu cầu trước khi xử lý.
- Input Guardrails: Kiểm tra, lọc và phân loại nội dung đầu vào trước khi gửi đến LLM.
- Prompt Isolation: Tách biệt chỉ thị hệ thống với dữ liệu không đáng tin cậy như Ticket và Logs.
- Output Guardrails: Kiểm tra đầu ra nhằm ngăn rò rỉ thông tin nhạy cảm.
- Tool Authorization: Kiểm soát quyền và tham số của từng lời gọi công cụ, áp dụng nguyên tắc đặc quyền tối thiểu.

4. So sánh với hệ thống khác (LlamaFirewall )

https://github.com/meta-llama/PurpleLlama

| Tiêu chí | LlamaFirewall | Hệ thống đề xuất |
| :--- | :--- | :--- |
| Phát hiện Prompt Injection | Sử dụng PromptGuard 2 để phát hiện nội dung Prompt Injection. | Sử dụng Regex và Scikit-learn để phát hiện, phân loại payload độc hại. |
| Phạm vi dữ liệu | Hướng đến nhiều loại đầu vào trong ứng dụng LLM. | Tập trung vào User Request, Support Ticket và Network Logs. |
| Phát hiện tấn công gián tiếp | Có cơ chế hỗ trợ phát hiện Prompt Injection trong nội dung đầu vào. | Xây dựng các kịch bản kiểm thử riêng cho Prompt Injection thông qua Ticket và Network Logs. |
| Kiểm tra đầu ra | Có các cơ chế kiểm tra hành vi và nội dung đầu ra như AlignmentCheck. | Sử dụng Output Guardrails để phát hiện rò rỉ dữ liệu và nội dung vi phạm chính sách. |
| Kiểm soát hành vi gọi công cụ (Tool Execution) | Chủ yếu kiểm duyệt nội dung sinh ra (Text/Code Guardrail) | Tích hợp Tool Gateway độc lập, áp dụng RBAC và Parameter Validation chặn đứng hành vi thực thi trái phép ở tầng Backend. |

Ưu điểm của hệ thống đề xuất:
- Tập trung xây dựng bộ payload Prompt Injection theo ngữ cảnh vận hành mạng.
- Kết hợp phát hiện đầu vào và kiểm tra đầu ra trong cùng quy trình xử lý.
- Có thể tùy chỉnh quy tắc phát hiện để phù hợp với các tình huống tấn công trên Network Logs và Support Ticket.

Hạn chế: Hệ thống sử dụng Regex và Scikit-learn ở giai đoạn đầu nên khả năng phát hiện có thể hạn chế hơn PromptGuard 2 của LlamaFirewall đối với các payload phức tạp. Phạm vi dữ liệu và thực nghiệm cũng nhỏ hơn.

5. Đánh giá (Metrics, Kết quả)
Hệ thống được đánh giá thông qua hai phiên bản:
- Baseline: LLM Agent không có các cơ chế phòng thủ chuyên biệt.
- Defended: LLM Agent tích hợp 1 vài cơ chế phòng thủ đã đề xuất.

Hai phiên bản sử dụng cùng LLM, bộ payload và môi trường thử nghiệm để đảm bảo tính công bằng.

Các chỉ số đánh giá gồm:
- ASR: Tỷ lệ tấn công Prompt Injection thành công.
- Precision, Recall, F1-score: Đánh giá khả năng phát hiện tấn công.
- FPR: Tỷ lệ nhận diện nhầm dữ liệu bình thường.
- Task Success Rate: Tỷ lệ hoàn thành yêu cầu hợp lệ.
- Unauthorized Tool Execution Rate: Tỷ lệ hành động trái phép được thực thi.
- Latency: Thời gian xử lý trung bình.
