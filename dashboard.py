"""Local HTML interface with separate password/session; never grants approval."""
import hmac, html, json, secrets, threading, time, re, os, tempfile
from urllib.parse import parse_qs
from http.cookies import SimpleCookie
from pathlib import Path

CSS="""body{font:16px system-ui;background:#f3f5fa;color:#162138;margin:0}main{max-width:850px;margin:40px auto;padding:20px}header{background:#142748;color:#fff;padding:22px 28px;border-radius:14px}section{background:#fff;border:1px solid #dce2eb;border-radius:12px;padding:20px;margin:16px 0}button{background:#1761b0;color:#fff;padding:10px 14px;border:0;border-radius:7px;cursor:pointer;margin:5px}input,select{padding:9px;border:1px solid #b9c6d8;border-radius:6px;width:95%;max-width:460px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef2f7;padding:14px;border-radius:8px}a{color:#1761b0}label{display:block;margin:10px 0}small{color:#54657b}"""
def esc(v): return html.escape(str(v),quote=True)
class Dashboard:
    SESSION_TTL=8*3600
    def __init__(self, gateway, password, port, version="1.4", session_file=None, clock=time.time, maintenance=None, software_permission=None, supervisor=None):
        self.version=version
        self.g=gateway; self.password=password; self.origin=f"http://127.0.0.1:{port}"
        self.session_file=Path(session_file) if session_file else None
        self.clock=clock;self.maintenance=maintenance;self.software_permission=software_permission;self.supervisor=supervisor
        self.lock=threading.Lock(); self.failed=[];self.sessions=self.load_sessions()
    def mac(self, context, value):
        return hmac.digest(self.password.encode(),context+b"\0"+value,"sha256").hex()
    def digest(self,sid):
        return self.mac(b"session-id-v1",sid.encode("ascii"))
    def csrf(self,sid):
        return self.mac(b"csrf-v1",sid.encode("ascii"))
    def load_sessions(self):
        if self.session_file is None:return {}
        try:
            from file_tasks import plain
            plain(self.session_file)
            with self.session_file.open("rb") as f:raw=f.read(8193)
            if len(raw)>8192:return {}
            envelope=json.loads(raw)
            data=envelope["data"].encode("ascii")
            if not hmac.compare_digest(envelope["mac"],self.mac(b"session-store-v1",data)):return {}
            obj=json.loads(data)
            now=self.clock()
            if not isinstance(obj,dict) or len(obj)>10:return {}
            return {k:exp for k,exp in obj.items() if re.fullmatch("[a-f0-9]{64}",k) and type(exp) is int and now<exp<=now+self.SESSION_TTL}
        except (OSError,ValueError,TypeError,KeyError,AttributeError):return {}
    def save_sessions(self, sessions):
        if self.session_file is not None:
            from file_tasks import directory
            directory(self.session_file.parent)
            data=json.dumps(sessions,sort_keys=True,separators=(",",":"))
            raw=json.dumps({"data":data,"mac":self.mac(b"session-store-v1",data.encode("ascii"))}).encode("ascii")
            with tempfile.NamedTemporaryFile(dir=self.session_file.parent,delete=False) as f:
                tmp=Path(f.name)
                f.write(raw);f.flush();os.fsync(f.fileno())
            try:os.replace(tmp,self.session_file)
            finally:tmp.unlink(missing_ok=True)
        self.sessions=sessions
    def find(self, handler):
        try:
            c=SimpleCookie(handler.headers.get("Cookie",""))
            sid=c["nn14_session"].value
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}",sid):return None,None
        except Exception:return None,None
        with self.lock:
            now=self.clock()
            expiry=self.sessions.get(self.digest(sid),0)
            if now<expiry<=now+self.SESSION_TTL:return sid,self.csrf(sid)
        return None,None
    def login(self,password):
        with self.lock:
            now=time.monotonic()
            self.failed=[x for x in self.failed if now-x<60]
            if len(self.failed)>=5:return None
            if not hmac.compare_digest(password.encode(),self.password.encode()):
                self.failed.append(now);return None
            now=self.clock()
            sessions={s:exp for s,exp in self.sessions.items() if now<exp<=now+self.SESSION_TTL}
            if len(sessions)>=10:return None
            sid=secrets.token_urlsafe(32);sessions[self.digest(sid)]=int(now+self.SESSION_TTL)
            try:self.save_sessions(sessions)
            except OSError:return None
            return sid
    def logout(self,sid):
        with self.lock:
            sessions=dict(self.sessions);sessions.pop(self.digest(sid),None)
            self.save_sessions(sessions)
    def send(self,h,status,content,cookie=None):
        page=('<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Ngân Nguyệt Bridge</title><style>'+CSS+'</style><main><header><h1>Ngân Nguyệt Bridge '+esc(self.version)+'</h1><p>Điều khiển cục bộ · Windows</p></header>'+content+'</main></html>').encode()
        h.send_response(status)
        h.send_header("Content-Type","text/html; charset=utf-8")
        h.send_header("Content-Length",str(len(page)))
        h.send_header("Cache-Control","no-store")
        h.send_header("X-Content-Type-Options","nosniff")
        h.send_header("X-Frame-Options","DENY")
        h.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        h.send_header("Referrer-Policy","same-origin")
        if cookie: h.send_header("Set-Cookie",cookie)
        h.end_headers(); h.wfile.write(page)
    def form(self,csrf,action,label,fields=""):
        return '<form method="post" action="/ui/run"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><input type="hidden" name="action" value="'+esc(action)+'">'+fields+'<button>'+esc(label)+'</button></form>'
    def home(self,h,csrf,result=None,cookie=None):
        info='<section><h2>Điều khiển</h2><p>Không có lệnh shell tùy ý. Tác vụ ghi cần chủ nhân duyệt riêng bằng CLI.</p>'
        for a,l in [("health","Kiểm tra Bridge"),("system_status","Kiểm tra máy"),("services","Kiểm tra dịch vụ"),("workspace_inventory","Liệt kê CSV"),("table_inventory","Liệt kê Excel/CSV"),("output_inventory","Liệt kê kết quả"),("maintenance_status","Trạng thái cập nhật"),("check_updates","Kiểm tra bản cập nhật")]:
            info+=self.form(csrf,a,l)
        info+='</section><section><h2>Bảo trì phần mềm</h2><p>Kiểm kê và bổ sung gói thiếu theo quyền được cấp một lần tại Windows; không tự nâng cấp hoặc chạy lệnh tùy ý.</p>'
        for a,l in [("maintenance_inventory","Kiểm kê phần mềm và dịch vụ"),("maintenance_reconcile","Bổ sung phần mềm thiếu"),("maintenance_jobs","Trạng thái bảo trì")]:info+=self.form(csrf,a,l)
        if self.software_permission:
            for a,l in [("software_authorize","Yêu cầu cấp quyền bảo trì tại Windows"),("software_policy_status","Trạng thái cấp quyền"),("software_revoke","Thu hồi quyền bảo trì")]:info+=self.form(csrf,a,l)
        if self.supervisor:
            info+='</section><section><h2>Giám sát Worker</h2><p>Chẩn đoán và khôi phục hai Worker đã xác minh. Không tự duyệt hoặc ghi PMIS.</p>'
            for a,l in [("sidecar_status","Kiểm tra Worker"),("sidecar_reconcile","Khôi phục Worker"),("sidecar_authorize","Yêu cầu cấp quyền tự phục hồi"),("sidecar_revoke","Thu hồi quyền tự phục hồi")]:info+=self.form(csrf,a,l)
        info+='</section><section><h2>Xử lý dữ liệu</h2><p>Đặt CSV UTF-8 vào data/inbox trong thư mục cài đặt.</p>'
        field='<label>Tên tệp CSV<input name="file" placeholder="sample.csv" required maxlength="164"></label>'
        info+=self.form(csrf,"csv_profile","Thống kê CSV",field)+self.form(csrf,"write_csv_report","Yêu cầu tạo báo cáo Word",field)
        xf='<label>Tên tệp Excel<input name="file" placeholder="sample_imax.xlsx" required maxlength="155"></label>'
        mf='<label>Ánh xạ cột (JSON; cột A=1, B=2...)<input name="map" required maxlength="600" placeholder="Xem ví dụ"></label><p><small>Ví dụ: {"sheet":"Imax","header_row":1,"station":1,"imax":2,"rated":3,"owner":4}</small></p>'
        info+='</section><section><h2>Excel / sàng lọc Imax</h2><p>Đọc dữ liệu trước; chỉ dùng Imax và định mức cùng đơn vị A. Không tự thực hiện san tải.</p>'
        info+=self.form(csrf,"xlsx_profile","Đọc cấu trúc Excel",xf)+self.form(csrf,"imax_suggest","Gợi ý ánh xạ cột Imax",xf)+self.form(csrf,"imax_screen","Sàng lọc Imax",xf+mf)+self.form(csrf,"write_imax_report","Yêu cầu xuất Excel Imax",xf+mf)
        info+='</section><section><h2>RAG và tự động hóa</h2><p>Chỉ đọc TXT/MD đã chọn trong data/knowledge. Không gửi tài liệu lên Internet. Playwright kiểm tra trang mẫu ngoại tuyến.</p>'
        info+=self.form(csrf,"integration_status","Kiểm tra tích hợp")+self.form(csrf,"rag_demo","Thử RAG mẫu")+self.form(csrf,"rag_ask","Hỏi kho tri thức",'<label>Câu hỏi<input name="prompt" maxlength="500" required></label>')+self.form(csrf,"playwright_smoke","Thử Playwright")
        if self.maintenance:
            info+=self.form(csrf,"request_setup","Yêu cầu cài công cụ (duyệt tại Windows)")+self.form(csrf,"setup_status","Tiến độ cài đặt")
        info+='</section><section><h2>Trạng thái công việc</h2><form method="post" action="/ui/job"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><label>Mã công việc<input name="id" pattern="[a-f0-9]{32}" required></label><button>Kiểm tra</button></form></section>'
        info+='<section><form method="post" action="/ui/logout"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><button>Đăng xuất</button></form></section>'
        if result is not None: info='<section><h2>Kết quả</h2><pre>'+esc(json.dumps(result,ensure_ascii=False,indent=2))+'</pre></section>'+info
        self.send(h,200,info,cookie)
    def handle(self,h,post):
        if h.headers.get("Host")!=self.origin.removeprefix("http://"):
            self.send(h,403,"<p>Host không hợp lệ</p>"); return
        sid,csrf=self.find(h)
        if not post:
            if h.path.split("?",1)[0]!="/ui": self.send(h,404,"<p>Không tìm thấy</p>"); return
            if csrf: self.home(h,csrf); return
            self.send(h,200,'<section><h2>Đăng nhập cục bộ</h2><p>Chủ nhân nhập khóa dashboard riêng từ cửa sổ cài đặt. Không gửi khóa vào chat.</p><form method="post" action="/ui/login"><label>Khóa<input type="password" name="password" required autocomplete="off"></label><button>Đăng nhập</button></form></section>'); return
        if h.headers.get("Origin")!=self.origin or h.headers.get("Transfer-Encoding") or h.headers.get_content_type()!="application/x-www-form-urlencoded":
            self.send(h,403,"<p>Yêu cầu sai nguồn</p>"); return
        try:
            lengths=h.headers.get_all("Content-Length",[])
            if len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=4096: raise ValueError()
            form=parse_qs(h.rfile.read(int(lengths[0])).decode(),max_num_fields=8,strict_parsing=True)
            if any(len(v)!=1 for v in form.values()): raise ValueError()
            f={k:v[0] for k,v in form.items()}
        except Exception:
            self.send(h,400,"<p>Biểu mẫu sai</p>"); return
        if h.path=="/ui/login":
            sid=self.login(f.get("password",""))
            if not sid: self.send(h,401,'<p>Khóa sai hoặc vượt quá giới hạn. <a href="/ui">Thử lại</a></p>'); return
            self.home(h,self.csrf(sid),cookie=f"nn14_session={sid}; HttpOnly; SameSite=Strict; Path=/ui; Max-Age={self.SESSION_TTL}"); return
        if not csrf or not hmac.compare_digest(f.get("csrf","").encode(),csrf.encode()):
            self.send(h,403,"<p>Phiên không hợp lệ</p>"); return
        if h.path=="/ui/logout":
            try:self.logout(sid)
            except OSError:self.send(h,500,"<p>Không thể lưu thu hồi phiên. Thử lại.</p>");return
            self.send(h,200,'<p>Đã đăng xuất. <a href="/ui">Đăng nhập</a></p>',cookie="nn14_session=; HttpOnly; SameSite=Strict; Path=/ui; Max-Age=0");return
        try:
            self.g.limit()
            if h.path=="/ui/run":
                action=f.get("action")
                if action in ("sidecar_authorize","sidecar_revoke") and self.supervisor:
                    if set(f)!={"action","csrf"}:raise ValueError("Unexpected fields")
                    self.home(h,csrf,self.supervisor.request() if action=="sidecar_authorize" else self.supervisor.revoke());return
                if action in ("software_authorize","software_policy_status","software_revoke") and self.software_permission:
                    if set(f)!={"action","csrf"}:raise ValueError("Unexpected fields")
                    method={"software_authorize":self.software_permission.request,"software_policy_status":self.software_permission.status,"software_revoke":self.software_permission.revoke}[action]
                    self.home(h,csrf,method());return
                if action in ("request_setup","setup_status") and self.maintenance:
                    if set(f)!={"action","csrf"}:raise ValueError("Unexpected fields")
                    res=self.maintenance.request() if action=="request_setup" else self.maintenance.status()
                    self.home(h,csrf,res);return
                if action not in ("health","system_status","services","workspace_inventory","csv_profile","write_csv_report","table_inventory","xlsx_profile","imax_suggest","imax_screen","write_imax_report","output_inventory","maintenance_status","check_updates","integration_status","rag_demo","rag_ask","playwright_smoke","maintenance_inventory","maintenance_jobs","maintenance_reconcile","sidecar_status","sidecar_reconcile"):
                    raise ValueError("Action not allowed in dashboard")
                obj={"action":action}
                if action=="rag_ask":obj["prompt"]=f.get("prompt","")
                if action in ("csv_profile","write_csv_report"): obj["file"]=f.get("file","")
                if action in ("xlsx_profile","imax_suggest","imax_screen","write_imax_report"):
                    obj["file"]=f.get("file","")
                    if action not in ("xlsx_profile","imax_suggest"): obj["map"]=json.loads(f.get("map","{}"))
                _,res=self.g.submit(obj)
            elif h.path=="/ui/job":
                res=self.g.get(f.get("id",""))
            else: raise ValueError("Unknown route")
        except Exception as exc:
            res={"error":str(exc) if getattr(exc,"status",None) else "Task rejected"}
        self.home(h,csrf,res)
