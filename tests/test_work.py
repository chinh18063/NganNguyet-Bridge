import http.client,json,re,tempfile,threading,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import bridge,file_tasks,dashboard

class WorkTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        (self.root/"inbox").mkdir(); (self.root/"output").mkdir()
        self.source=self.root/"inbox"/"sample.csv"
        self.source.write_text("Station,Load,Rated\nA,120,250\nB,80,250\nC,200,400\n",encoding="utf8")
        self.p=patch.object(bridge,"DATA",self.root); self.p.start()
        self.g=bridge.Gateway("client","approve")
    def tearDown(self):
        self.p.stop(); self.temp.cleanup()
    def test_profile(self):
        _,r=self.g.submit({"action":"csv_profile","file":"sample.csv"})
        self.assertEqual(r["state"],"completed")
        self.assertEqual(r["result"]["rows"],3)
        self.assertEqual(r["result"]["columns"][1]["max"],200)
    def test_approval_real_word(self):
        _,j=self.g.submit({"action":"write_csv_report","file":"sample.csv"})
        self.assertEqual(j["state"],"pending")
        self.assertEqual(list((self.root/"output").iterdir()),[])
        done=self.g.decide(j["id"],"approve")
        self.assertEqual(done["state"],"completed")
        path=self.root/"output"/done["result"]["file"]
        with zipfile.ZipFile(path) as z:
            self.assertIsNone(z.testzip())
            self.assertIn("max 200.0",z.read("word/document.xml").decode())
            self.assertIn("Dòng dữ liệu: 3",z.read("word/document.xml").decode())
        self.assertEqual(len(list((self.root/"output").iterdir())),1)
    def test_source_changed(self):
        _,j=self.g.submit({"action":"write_csv_report","file":"sample.csv"})
        self.source.write_text("changed\n11\n")
        self.assertEqual(self.g.decide(j["id"],"approve")["state"],"failed")
        self.assertEqual(list((self.root/"output").iterdir()),[])
    def test_paths(self):
        for n in ("../sample.csv","C:\\sample.csv","a/b.csv","a.csv:secret"):
            with self.assertRaises(bridge.Fault): self.g.submit({"action":"csv_profile","file":n})
    def test_symlink(self):
        (self.root/"inbox"/"link.csv").symlink_to(self.source)
        _,r=self.g.submit({"action":"csv_profile","file":"link.csv"})
        self.assertEqual(r["state"],"failed")
    def test_inventory(self):
        _,r=self.g.submit({"action":"workspace_inventory"})
        self.assertEqual(r["result"]["files"][0]["name"],"sample.csv")

class UiTests(unittest.TestCase):
    def test_login_origin_csrf_and_no_approval(self):
        old=bridge.PORT; bridge.PORT=0
        g=bridge.Gateway("client","approval",lambda obj: {"action":obj["action"]})
        server=bridge.Server(g); bridge.PORT=server.server_address[1]
        origin=f"http://127.0.0.1:{bridge.PORT}"
        server.dashboard=dashboard.Dashboard(g,"test-password",bridge.PORT)
        t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
        def req(path,body=None,cookie=None,orig=origin):
            c=http.client.HTTPConnection("127.0.0.1",bridge.PORT,timeout=3)
            heads={}
            if cookie: heads["Cookie"]=cookie
            if body is not None: heads.update({"Content-Type":"application/x-www-form-urlencoded","Origin":orig})
            c.request("POST" if body is not None else "GET",path,body,heads)
            r=c.getresponse(); ret=(r.status,r.getheader("Set-Cookie"),r.read().decode()); c.close(); return ret
        try:
            self.assertEqual(req("/ui")[0],200)
            self.assertEqual(req("/ui/login","password=test-password",orig="https://evil.example")[0],403)
            self.assertEqual(req("/ui/login","password=wrong")[0],401)
            status,cookie,html=req("/ui/login","password=test-password")
            self.assertEqual(status,200); self.assertIn("HttpOnly",cookie)
            cookie=cookie.split(";")[0]; csrf=re.search(r'name="csrf" value="([^"]+)"',html)[1]
            self.assertEqual(req("/ui/run","csrf=bad&action=health",cookie)[0],403)
            self.assertIn("completed",req("/ui/run","csrf="+csrf+"&action=health",cookie)[2])
            self.assertIn("Task rejected",req("/ui/run","csrf="+csrf+"&action=approve",cookie)[2])
            self.assertEqual(req("/ui/run","csrf="+csrf+"&action=health",cookie,orig="https://evil.example")[0],403)
        finally:
            server.shutdown(); server.server_close(); t.join(); bridge.PORT=old

if __name__=="__main__": unittest.main()
