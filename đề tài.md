C3. Prompt injection lên agent vận hành mạng ★★★
• Bài toán: Agent đọc log, ticket hoặc mô tả interface có chứa chỉ thị độc (indirect prompt injection). 
Đo mức độ agent bị điều khiển và thử ít nhất hai cách phòng thủ.
• Dữ liệu và môi trường gợi ý: Agent vận hành tự xây trong lab với các tool chỉ đọc và một tool ghi 
giả lập; bộ payload tự thiết kế; tham khảo AgentDojo (NeurIPS 2024).
• Hướng kỹ thuật: Agent có tool; phòng thủ như tách dữ liệu khỏi chỉ thị, lọc đầu vào, giới hạn 
quyền tool.
• Baseline: Agent không có phòng thủ.
• Đánh giá bắt buộc: Attack success rate có và không có phòng thủ; utility trên tác vụ bình thường; 
đánh đổi giữa hai chỉ số. Toàn bộ chạy trong lab, agent không có quyền ra ngoài.