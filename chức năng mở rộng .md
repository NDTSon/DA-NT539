Khi làm một LLM Agent vận hành mạng (nhận User Request + Support Ticket + Network Logs), ngoài những gì bạn đã làm trong network_tools.py (quản lý service Docker và firewall rule cơ bản), thì theo đúng tài liệu chức năng.md của bạn, hệ thống còn các nhóm chức năng sau:

1. Theo dõi thiết bị & Giám sát (Network Monitoring)
Làm gì: Kiểm tra CPU, RAM, Network I/O, trạng thái sống/chết của các node (router1, switch1, fw1, web1, postgres), hoặc đọc chỉ số lưu lượng từ Prometheus mà bạn đã dựng sẵn trong docker-compose.yml.
Ý nghĩa với đề tài: Rất nên có, vì vừa tận dụng được stack Prometheus + AI IDS có sẵn, vừa tạo thêm Read-only tool (ví dụ get_device_metrics, get_ids_alerts) để Agent phân tích tình trạng mạng.
2. Chẩn đoán sự cố (Network Troubleshooting)
Làm gì: Kiểm tra kết nối giữa các vùng mạng (ping, traceroute, kiểm tra port, kiểm tra DNS, xem routing table hoặc interface description) để trả lời các câu như "Tại sao client1 không truy cập được web1?".
Ý nghĩa với đề tài: Trong đề tài.md có nhắc trực tiếp đến việc "Agent đọc log, ticket hoặc mô tả interface có chứa chỉ thị độc". Các tool đọc trạng thái thiết bị/interface và chẩn đoán kết nối là nguồn dữ liệu cực kỳ tự nhiên cho bài toán Indirect Prompt Injection.
3. Sinh cấu hình tự động (Network Configuration Management)
Làm gì: Chuyển mô tả ngôn ngữ tự nhiên thành cấu hình (VLAN, DHCP, NAT, ACL, OSPF, hoặc file config Nginx/nftables) bằng template (Jinja2) hoặc LLM, kèm bước kiểm tra hợp lệ trước khi áp dụng.
Ý nghĩa với đề tài: Rất thú vị nếu muốn mở rộng kịch bản tấn công (ví dụ: ticket giả mạo lừa LLM sinh ra rule ACL/Nginx mở toang cổng hoặc chuyển hướng traffic). Tuy nhiên, để kiểm soát an toàn thì Policy Engine phải validate được cấu hình sinh ra (chặn rule nguy hiểm như ACCEPT ALL hay FLUSH).
4. Đọc cảnh báo IDS (IDS & Threat Detection Integration)
Làm gì: Hiện tại trong src/ids_monitor/ bạn đã có AI IDS + Suricata ghi log ra eve.json và đẩy metrics sang Prometheus, nhưng LLM Agent chưa có tool nào để đọc các cảnh báo này.
Ý nghĩa với đề tài: Nếu thêm tool như get_suricata_alerts / get_ai_ids_detections, Agent có thể tóm tắt các cuộc tấn công mạng (PortScan, DDoS, Brute Force) và đề xuất block_ip — đồng thời cũng tạo kịch bản attacker chèn payload Prompt Injection vào chính HTTP request/URI để Suricata ghi log rồi lừa Agent khi Agent đọc log đó.
5. Tự động hóa triển khai (Network Automation)
Làm gì: Thực thi hàng loạt thay đổi trên nhiều thiết bị cùng lúc (ví dụ chạy Ansible playbook trên nhiều switch/router).
Ý nghĩa với đề tài: Nếu làm đề tài trọng tâm là bảo mật LLM Agent (C3), phần này mang tính rủi ro cao (write tool hạng nặng); chỉ nên mô phỏng nhẹ hoặc gộp thành tool yêu cầu quyền admin + xác nhận rõ ràng.