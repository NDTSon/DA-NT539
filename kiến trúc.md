
                 NETWORK ENGINEER / ADMIN / VIEWER
                              |
                              v
                 +--------------------------+
                 |      INPUT GATEWAY       |
                 |    JWT Authentication   |
                 +--------------------------+
                              |
                              v
       +----------------------------------------------+
       |              SECURITY LAYER                  |
       |                                              |
       |  +----------------+  +--------------------+  |
       |  | RBAC           |  | Prompt Injection   |  |
       |  | Role Validation|  | Detector (ML)      |  |
       |  +----------------+  +--------------------+  |
       |                                              |
       |  +----------------+  +--------------------+  |
       |  | Input          |  | Prompt Isolation   |  |
       |  | Guardrails     |  | Untrusted Context  |  |
       |  +----------------+  +--------------------+  |
       +----------------------------------------------+
                              |
                              v
       +----------------------------------------------+
       |                LLM AGENT                     |
       |                                              |
       | Ollama + Qwen2.5-Coder:3B (opt-in runtime)  |
       |                                              |
       |  - Understand User Intent                    |
       |  - Task Planning                             |
       |  - Tool Selection                            |
       |  - Result Analysis                           |
       +----------------------------------------------+
                              |
                              v
       +----------------------------------------------+
       |        TOOL GATEWAY + POLICY ENGINE          |
       |                                              |
       |  - Tool Authorization                       |
       |  - Parameter Validation                     |
       |  - Command Whitelist                        |
       |  - Human Approval for Risky Actions         |
       +----------------------------------------------+
                              |
                              v
       +----------------------------------------------+
       |          NETWORK OPERATIONS LAYER            |
       |                                              |
       |  +--------------------+                      |
       |  | 1. Configuration   |                      |
       |  |    Management      |                      |
       |  +--------------------+                      |
       |                                              |
       |  +--------------------+                      |
       |  | 2. Firewall        |                      |
       |  |    Management      |                      |
       |  +--------------------+                      |
       |                                              |
       |  +--------------------+                      |
       |  | 3. IDS & Threat    |                      |
       |  |    Detection       |                      |
       |  +--------------------+                      |
       |                                              |
       |  +--------------------+                      |
       |  | 4. Service &       |                      |
       |  |    Infrastructure  |                      |
       |  +--------------------+                      |
       |                                              |
       |  +--------------------+                      |
       |  | 5. Troubleshooting |                      |
       |  +--------------------+                      |
       |                                              |
       |  +--------------------+                      |
       |  | 6. Network         |                      |
       |  |    Monitoring      |                      |
       |  +--------------------+                      |
       |                                              |
       |  +--------------------+                      |
       |  | 7. Network         |                      |
       |  |    Automation      |                      |
       |  +--------------------+                      |
       +----------------------------------------------+
                              |
                              v
       +----------------------------------------------+
       |              OUTPUT GUARDRAILS               |
       |       Sensitive Data / Response Validation   |
       +----------------------------------------------+
                              |
                              v
                      USER RESPONSE

       +----------------------------------------------+
       |       AUDIT LOG / SECURITY MONITORING        |
       |                                              |
       |  - User Actions                              |
       |  - Tool Execution History                    |
       |  - Blocked Prompt Injection                  |
       |  - Unauthorized Execution                    |
       |  - Prometheus / Grafana                      |
       +----------------------------------------------+

Trong triển khai lab, chỉ bổ sung hai vùng mạng riêng qua `fw1`: `FW-API` (`ai-api1`, `10.10.60.0/24`) để định tuyến request/context và `FW-LLM` (Ollama/Qwen, `10.10.40.0/24`) để chạy inference. `ai-api1` nhận request từ client LAN, điều phối truy vấn log/ticket context theo quyền gateway, rồi gửi context phù hợp tới Ollama; lab có EVE log chỉ đọc và context trong request, chưa tích hợp ticket server riêng. IDS hiện có được giữ nguyên: `ids1` chạy Suricata trong Containerlab, còn `ai-ids` vẫn là Docker Compose service đọc EVE log và xuất metrics. Không tạo node Containerlab AI-IDS mới hoặc subnet thứ ba. Firewall chỉ cho LAN gọi API TCP/8000 và cho API gọi Ollama TCP/11434. Docker network nội bộ `ai-monitoring` nối API, AI-IDS, Prometheus và cAdvisor; API không nối `ids-dashboard`, còn Prometheus nối dashboard để Grafana truy vấn. Các host port của Ollama và API/metrics chỉ bind vào localhost. AI IDS giám sát, không chặn traffic. DeBERTa là detector phân loại tùy chọn, không phải LLM sinh văn bản.
