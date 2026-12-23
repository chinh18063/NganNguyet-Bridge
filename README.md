# Ngân Nguyệt Bridge 1.4.2 — quản lý cập nhật và phần mềm

## Cài đặt lần đầu (Windows 64-bit)
- Giữ nguyên bản 1.2/1.3; bản 1.4 cài riêng vào %LOCALAPPDATA%\NganNguyetBridge14,
  chạy loopback 127.0.0.1:8768. Không thay đổi Firewall/UAC, không mở Internet.
- Giải nén ZIP, kiểm tra mã nguồn, chạy INSTALL.cmd bằng quyền thông thường.
  Dùng Python đã cài, không tải lại Python, Git, Ollama hoặc Docker.
- Khi được hỏi tự khởi động, gõ YES nếu muốn. Không bắt buộc. Khóa dashboard
  được đưa vào clipboard cục bộ; mở Chrome, dán vào ô khóa rồi xóa clipboard.
  Nếu không tự mở Chrome, tự nhập http://127.0.0.1:8768/ui.
- Không gửi khóa hoặc ảnh chứa khóa. Không cài lại nếu thư mục đã tồn tại.
  START.cmd mở dashboard khi health đã đạt; STOP.cmd yêu cầu xác nhận STOP.
- MAINTENANCE.cmd mở menu cập nhật và kiểm tra/cài phần mềm.
- Tất cả dữ liệu, nhật ký và khóa nằm ở data và updates, ngoài thư mục versions.
  Các bản cũ giữ nguyên; không tự chuyển dữ liệu từ v1.2/v1.3.

## Trạng thái phần mềm

Dashboard có Kiểm tra dịch vụ (Ollama/n8n), Trạng thái cập nhật và Kiểm tra bản cập nhật.
Menu Maintenance kiểm tra Python, Git, Ollama, Docker, WinGet trong PATH.
Đây là kiểm tra hiện diện PATH, không phải kiểm tra mọi phần mềm trong Registry.
Cài Git hoặc Ollama chỉ khi chưa tìm thấy và WinGet list xác nhận không có gói.
WinGet ID cố định Git.Git hoặc Ollama.Ollama, nguồn winget, exact ID,
x64, user scope, không override hash, không tự chấp nhận thỏa thuận.
Quản lý hiển thị WinGet show, yêu cầu chủ nhân gõ INSTALL, sau đó chạy WinGet,
kiểm tra lại danh sách và báo kết quả. Không cài lại hoặc nâng cấp chương trình
đã tồn tại. Nếu WinGet, nguồn, user-scope hoặc thỏa thuận không hỗ trợ,
dừng và báo lỗi. Một số installer có thể yêu cầu UAC; không tự chấp nhận.
Docker Desktop, Power Automate Desktop, Python, n8n và driver không được tự cài
trong phiên bản này. Không cho AI cung cấp URL, file thực thi hoặc lệnh shell tùy ý.

## Cơ chế tự kiểm tra và tải cập nhật Bridge

Các bản cài mới từ kho này có cấu hình kênh phát hành HTTPS và khóa công khai đã ghim. Các bản cài 1.4.0 trước đó cần thiết lập release-policy.json một lần, sau khi xác minh fingerprint độc lập. Không bật qua dashboard:

    {
      "enabled": false,
      "manifest_url": "",
      "public_key_xml": ""
    }

Đặt manifest_url thành đường dẫn HTTPS trực tiếp tới manifest.json trên máy chủ
tin cậy (không redirect). public_key_xml là RSA public key do đơn vị phát hành
chuyển giao qua kênh tin cậy. Không lấy khóa công khai từ cùng URL không xác thực.
Sau khi xác minh khóa, đặt enabled=true. Client kiểm tra lúc khởi động và mỗi 6h
khi worker chạy, hoặc qua nút Kiểm tra bản cập nhật. Không có cuộc gọi Internet
khi chưa bật cấu hình. Không yêu cầu người dùng cung cấp token Internet.

Máy chủ phải có ba file: manifest.json, manifest.json.sig (chữ ký nhị phân RSA
PKCS#1 v1.5 + SHA-256) và NganNguyetBridge-X.Y.Z.zip. Client kiểm tra chữ ký bằng
.NET trên PowerShell, kiểm tra version/schema, kích thước và SHA-256, từ chối
downgrade/replay và ZIP có đường dẫn/file lạ. Tải vào updates/X.Y.Z, không chạy mã
trước khi người dùng duyệt. Bản cập nhật chỉ được phép thay 7 file ứng dụng
(bridge.py, dashboard.py, file_tasks.py, excel_tasks.py, win_token.py, scripts/status.ps1,
scripts/demo.ps1). Không update manager/updater, không ghi đè dữ liệu/khóa/chính sách.
Kênh sản xuất: https://raw.githubusercontent.com/chinh18063/NganNguyet-Bridge/main/release/manifest.json. Không dùng tests/https-fixture làm kênh sản xuất.

Tại MAINTENANCE.cmd, mục Apply staged signed update: xem version/hash/size, gõ
UPDATE nếu đồng ý. Manager kiểm tra lại chữ ký và bytes, giải nén vào phiên bản riêng,
kiểm tra cú pháp, dừng worker cũ nếu không còn yêu cầu pending/running, thử chạy mới.
Chỉ đổi active.json khi health xác minh đúng phiên bản, local_only và token thường.
Nếu không đạt, tự khởi lại bản cũ; nếu rollback cũng lỗi, giữ transaction.json để
thử phục hồi khi START.cmd chạy lần sau. Không xóa phiên bản hoặc dữ liệu.
Trong trường hợp dừng worker giữa chừng, mở START.cmd, kiểm tra data/startup.log
và updates/maintenance.jsonl. Nếu phiên bản cùng tên đã tồn tại sau lần thất bại,
không ghi đè; quản trị viên phải kiểm tra/chuyển nó ra thư mục sao lưu.

## Dành cho người phát hành (KHÔNG chạy trên máy người sử dụng)

release_builder.py cần thư viện cryptography ở máy phát hành. Khóa riêng RSA 3072 được lưu trong GitHub Actions Secret BRIDGE_SIGNING_KEY_PEM do chủ kho phê duyệt; không lưu trong mã nguồn hoặc gói ZIP. Workflow publish.yml chạy thủ công, verify_only mặc định bật; chỉ phát hành khi tắt verify_only, tăng version và kiểm thử đạt.
Ví dụ: python release_builder.py <source> 1.4.1 <new-output-dir> <private-key.pem>
Nguồn bridge.py cần VERSION="1.4.1" và giữ tương thích schema 1. Upload manifest,
signature và ZIP sang kho HTTPS; chuyển public-key.xml riêng qua kênh tin cậy và
kiểm tra fingerprint ngoài băng. Máy phát hành phải có quy trình kiểm tra mã/
ký phát hành. Installer trong kho này có khóa công khai được ghim, không chứa khóa riêng.

## Thực hiện tác vụ dữ liệu (giữ từ v1.3)

- Dashboard đọc CSV, XLSX, phân tích Imax, xuất Word/Excel sau phê duyệt.
- Mẫu sample_imax.xlsx, map {"sheet":"Imax","header_row":1,"station":1,
  "imax":2,"rated":3,"owner":4}. Chỉ số Imax/rated cùng đơn vị A, sơ bộ,
  không thay thế ngưỡng nghiệp vụ, không tự san tải/cân pha hay thao tác điện.
- Tệp nhập ở data/inbox, kết quả data/output. XLSX không macro/mật khẩu,
  không tính công thức; tối đa 10MiB, 20 sheet, 100 cột, 50.000 dòng.
- Khi tác vụ ghi có ID, mở PowerShell thông thường:
  cd "$env:LOCALAPPDATA\NganNguyetBridge14"
  python -E -s .\manager.py bridge approve ID
  Gõ APPROVE. Lệnh pending, job, deny, ui-key cũng đi qua manager.py bridge.
- Khóa mỗi phiên bản riêng; dashboard session, CSRF, rate-limit và nhật ký
  cục bộ; không chống được mã độc hoặc người dùng có toàn quyền cùng tài khoản.
  Không cấp quyền admin hay chạy PowerShell không giới hạn qua mạng.

## Kết quả kiểm thử và giới hạn
TEST-RESULTS.txt ghi bài kiểm thử trên Linux; có kiểm tra chữ ký thật bằng thư viện
cryptography ở môi trường test, giả lập phục hồi phiên bản và kiểm tra gateway.
Chưa chạy trình cài đặt, WinGet, chữ ký RSA bằng .NET, UAC, startup và phục hồi
trên Windows thực tế. Bản 1.4.1 đã được tải qua HTTPS trong môi trường kiểm thử, xác minh RSA/SHA-256 và stage/replay thành công bằng curl + Python; kết nối trực tiếp không qua proxy và PowerShell .NET trên Windows của chủ nhân vẫn chưa được xác minh.
Không công bố cài đặt thành công cho đến khi Windows trả health và kiểm tra.

## 1.4.2 — hỗ trợ sàng lọc Imax

- Giao diện hiển thị phiên bản worker chính xác, kể cả trước đăng nhập.
- `imax_suggest` nhận diện tên cột theo bí danh chính xác trên 20 dòng đầu có dữ liệu mỗi sheet. Trả về ứng viên ánh xạ, không tự chọn khi mơ hồ; người dùng phải xác nhận đơn vị A.
- `imax_screen` thêm danh sách 20 dòng ưu tiên theo tỷ lệ Imax/định mức và số dòng đạt ngưỡng theo sở hữu. Không kết luận kỹ thuật, không tự thao tác lưới điện.
- 45 trường hợp kiểm thử Python đạt trên môi trường phát triển; kiểm thử Windows sau kích hoạt vẫn cần thực hiện.

## 1.4.3 — RAG, Playwright và Power Automate Desktop

- Giao diện cục bộ: Kiểm tra tích hợp, Thử RAG mẫu, Hỏi kho tri thức, Thử Playwright. N8n dùng các action JSON tương ứng: integration_status, rag_demo, rag_ask (prompt), playwright_smoke. Không có URL hoặc lệnh tùy ý.
- RAG dùng bge-m3:latest và qwen3:14b qua Ollama loopback; thư mục data/knowledge được tạo khi worker khởi động. Chỉ đưa bản sao TXT/MD UTF-8 đã chọn vào đây (tối đa 32 KiB mỗi tệp, tổng 24 đoạn). Tính embedding tại thời điểm hỏi, trả lời kèm đoạn nguồn và vị trí. Không đọc cả Google Drive, không gửi dữ liệu lên cloud, không có công cụ thực thi trong LLM. Kết quả cần đối chiếu. Thử mẫu bằng dữ liệu giả lập; không cần tệp thật.
- Playwright: từ PowerShell thường ở thư mục manager, chạy `python -E -s .\manager.py bridge setup-playwright`, nhập INSTALL. Tạo venv riêng; pip cài bản cố định 1.62.0 từ PyPI, sau đó tải Chromium chính thức. Không sử dụng hồ sơ Chrome hiện hữu. API chỉ kiểm tra fixture ngoại tuyến (launch, fill, click, read); không chạy URL do client cung cấp.
- Power Automate Desktop: `python -E -s .\manager.py bridge setup-pad`, nhập INSTALL nếu chưa đăng ký giao thức. WinGet tra đúng ID Microsoft.PowerAutomateDesktop; cài tương tác, không tự đồng ý EULA, yêu cầu UAC nếu cần. Flags tắt RDP, gateway, PiP và machine runtime theo tài liệu Microsoft. Kiểm tra tùy chọn trình cài đặt trước khi đồng ý. Nếu không tương thích, dừng/ dùng trình cài chính thức. Không bật unattended remote desktop.
- Chạy flow PAD đã tạo và được kiểm tra: `python -E -s .\manager.py bridge pad-run <workflow-UUID>` (thay placeholder, nhập RUN). PAD có thể yêu cầu xác nhận, đăng nhập hoặc giấy phép; kiểm tra kết quả ở run history. Bridge chỉ báo launch_requested, không khẳng định flow hoàn thành. Không có flow thực tế mặc định; không đưa lệnh này lên API.
- Không tự cài gói qua HTTP, không thêm cổng mạng, không thay đổi updater schema 1, không tự kích hoạt cập nhật. Việc áp dụng bản ký vẫn cần UPDATE.

## 1.4.4 — Khôi phục phiên đăng nhập và cài đặt có duyệt tại Windows

- Sau khi kích hoạt 1.4.4 cần đăng nhập lần cuối để tạo định dạng phiên mới. Phiên mới có hạn tuyệt đối 8 giờ, tồn tại qua khởi động lại và bản cập nhật nếu không đổi khóa UI. Tệp data/ui-sessions.json chứa chỉ HMAC của session ID, hạn dùng và chữ ký kiểm tra toàn vẹn; không chứa cookie hay mật khẩu. Nút Đăng xuất thu hồi phiên; đổi khóa UI làm toàn bộ phiên cũ vô hiệu. Không phục hồi các phiên RAM từ 1.4.3.
- Dashboard có nút Yêu cầu cài công cụ và Tiến độ cài đặt. Nút yêu cầu chỉ mở hộp thoại xác nhận tại desktop Windows, mặc định Không. Nó không tự phê duyệt, không nhận lệnh/tên gói/URL tùy ý. Sau khi chủ nhân bấm Yes trên Windows, Bridge chạy cài Playwright cố định nếu probe chưa đạt, rồi PAD nếu chưa phát hiện giao thức. PAD có thể cần UAC, EULA, đăng nhập và tạo flow riêng. Tác vụ chạy nền, trạng thái có thể đọc từ dashboard; một tác vụ cùng lúc. Không mở cổng hay thêm API phê duyệt.
- Kích hoạt bản ký vẫn phải qua manager.py apply (UPDATE). Luồng mới không tìm cách vượt qua bước này. Các thử nghiệm tự động kiểm tra phiên khởi động lại và logic duyệt; cần kiểm tra hộp thoại, trình cài thực và PAD flow trên Windows.

## 1.5.0 — Bảo trì phần mềm theo phạm vi được cấp phép

- Hợp nhất đúng nguồn phát hành 1.4.4. Giữ nguyên khóa UI/client, session 8 giờ,
  kho RAG, Playwright, PAD, dữ liệu/worker PMIS, manager schema 1 và bộ xác thực RSA.
- Dashboard: kiểm kê Python, Git, Ollama, WinGet và kiểm tra cổng localhost
  Bridge/PMIS Worker/Agent2/Ollama/n8n. Cổng mở chỉ chứng minh khả năng kết nối,
  không chứng minh phiên PMIS hợp lệ hoặc thiết bị đã được tạo.
- Chỉ ba gói WinGet cố định: Git.Git, Python.Python.3.13, Ollama.Ollama. Chỉ
  cài nếu chắc chắn thiếu, user-scope x64, không nâng cấp, không chạy shell tùy ý.
  Native Windows dialog cấp quyền một lần; mặc định từ chối. Không tự động chấp
  thuận điều khoản nhà cung cấp khi chưa được cấp quyền rõ ràng. Có thể thu hồi
  quyền ở dashboard; installer đang chạy có thể hoàn tất, tác vụ sau kiểm tra lại.
- Sau khi cấp quyền, Bridge tự kiểm tra khi khởi động hoặc khi gọi
  maintenance_reconcile (API đã xác thực hoặc dashboard). Hàng đợi nối tiếp,
  mã lỗi, kiểm kê trước/sau, lưu lịch sử SQLite trong data/maintenance-v2.
  Không báo đã cài khi chưa kiểm chứng. Lỗi bất định dừng riêng gói đó.
- Playwright và PAD vẫn dùng luồng phê duyệt Windows hiện hành. Không tự cài
  Docker/n8n/PAD yêu cầu quyền quản trị, không thay đổi firewall, cổng ngoài,
  khóa hoặc chính sách ký. Không thêm chức năng điều khiển vật lý thiết bị điện.
- Bản phát hành dùng nguyên bảy tệp trong allowlist schema 1; kích hoạt vẫn
  phải có xác nhận UPDATE tại manager trên Windows. Các kiểm thử được thực hiện
  bằng Python và backend WinGet giả lập, cần xác minh thực tế trên máy Windows.

## 1.5.1 — Giám sát Worker (Agent2 / PMIS)

- Chẩn đoán hai Worker tại 8770 và 8769; phân biệt không có mã cài đặt, thiếu file,
  phiên code không nhận diện, cổng bị chiếm, kết nối và trạng thái khởi động.
- Chỉ khởi động đúng hai ứng dụng đã cài trong thư mục cố định, kiểm tra SHA-256 mã
  đã rà soát của gói Agent2 2.0 và PMIS Worker 1.1. Không tải hoặc chạy lệnh tự do.
- Quyền tự phục hồi mặc định tắt; cấp một lần bằng hộp thoại Windows, thu hồi tại dashboard.
  Giám sát mỗi 60 giây, tối đa 3 lần khởi động trong một giờ, giãn ít nhất 5 phút.
- PMIS chỉ khôi phục khi có phiên cục bộ và xác định hàng đợi không có lô ghi đã
  duyệt/đang ghi/chưa đối chiếu. Không đọc token/cookie, không nộp, duyệt hoặc tự
  chạy lại lô ghi. Sau khi chạy, các công việc đọc đã xếp có thể tiếp tục.
- Không cài Worker nếu thiếu, không sửa hay thay thế code khác hash; không kết luận
  đăng nhập PMIS hợp lệ chỉ dựa trên port. Cần kiểm chứng trên máy Windows.
