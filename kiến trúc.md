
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
       |          Qwen2.5 - Ollama                    |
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
