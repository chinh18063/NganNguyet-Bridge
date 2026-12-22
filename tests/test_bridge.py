import concurrent.futures
import http.client
import json
import sys
import threading
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bridge

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        self.now=100
        self.g=bridge.Gateway("client", "approval", self.run_action, lambda:self.now)
    def run_action(self,obj):
        self.calls.append(obj)
        return {"ok":True}
    def test_auth(self):
        self.g.authenticate("Bearer client")
        with self.assertRaises(bridge.Fault): self.g.authenticate("Bearer client", True)
        with self.assertRaises(bridge.Fault): self.g.authenticate(None)
    def test_restart_removed(self):
        with self.assertRaises(bridge.Fault):
            self.g.submit({"action":"restart_n8n"})
        self.assertNotIn("restart_n8n", bridge.ACTIONS)
    def test_read(self):
        code, res=self.g.submit({"action":"health"})
        self.assertEqual((code,res["state"]),(200,"completed"))
    def test_injection_and_parameters(self):
        for obj in [{"action":"powershell","command":"whoami"}, {"action":"health; whoami"},
                    {"action":"system_status","path":"C:/Windows"}, {"action":[]},
                    {"action":"ollama_ask","model":"unapproved","prompt":"hi"},
                    {"action":"ollama_ask","model":"qwen3:14b","prompt":"x"*4001}]:
            with self.assertRaises(bridge.Fault): self.g.submit(obj)
        self.assertEqual(self.calls,[])
    def test_pending_and_approval(self):
        status,j=self.g.submit({"action":"write_demo_report"})
        self.assertEqual(status,202)
        self.assertEqual(self.calls,[])
        self.assertEqual(self.g.decide(j["id"],"approve")["state"],"completed")
        self.assertEqual(self.calls,[{"action":"write_demo_report"}])
        with self.assertRaises(bridge.Fault): self.g.decide(j["id"],"approve")
    def test_deny(self):
        _,j=self.g.submit({"action":"write_demo_report"})
        self.assertEqual(self.g.decide(j["id"],"deny")["state"],"denied")
        self.assertEqual(self.calls,[])
    def test_expiry(self):
        _,j=self.g.submit({"action":"write_demo_report"})
        self.now+=300
        self.assertEqual(self.g.get(j["id"])["state"],"expired")
        with self.assertRaises(bridge.Fault): self.g.decide(j["id"],"approve")
        self.assertEqual(self.calls,[])
    def test_queue_limit(self):
        for _ in range(10): self.g.submit({"action":"write_demo_report"})
        with self.assertRaises(bridge.Fault): self.g.submit({"action":"write_demo_report"})
    def test_concurrent_approval_one_execution(self):
        _,j=self.g.submit({"action":"write_demo_report"})
        def attempt():
            try: return self.g.decide(j["id"],"approve")["state"]
            except bridge.Fault: return "rejected"
        with concurrent.futures.ThreadPoolExecutor(2) as ex:
            self.assertCountEqual(list(ex.map(lambda _: attempt(), range(2))),["completed","rejected"])
        self.assertEqual(len(self.calls),1)
    def test_failure(self):
        self.g.runner=lambda _: (_ for _ in ()).throw(RuntimeError("secret"))
        _,res=self.g.submit({"action":"health"})
        self.assertEqual(res["state"],"failed")
        self.assertNotIn("secret",str(res))
    def test_rate(self):
        for _ in range(60): self.g.limit()
        with self.assertRaises(bridge.Fault): self.g.limit()
        self.now+=60
        self.g.limit()

class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_port=bridge.PORT
        bridge.PORT=0
        cls.server=bridge.Server(bridge.Gateway("client","approval",lambda obj: {"action":obj["action"]}))
        bridge.PORT=cls.server.server_address[1]
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        bridge.PORT=cls.old_port
    def req(self, path, token="client", body=None, extra=None):
        c=http.client.HTTPConnection("127.0.0.1",bridge.PORT,timeout=3)
        h={"Content-Type":"application/json"}
        if token: h["Authorization"]="Bearer "+token
        h.update(extra or {})
        try:
            c.request("POST" if body is not None else "GET",path,json.dumps(body) if body is not None else None,h)
            r=c.getresponse()
            return r.status,json.loads(r.read())
        finally: c.close()
    def test_bind(self):
        self.assertEqual(self.server.server_address[0],"127.0.0.1")
    def test_stop_requires_approval(self):
        self.assertEqual(self.req("/v1/local/stop",body={"confirm":"STOP"})[0],401)
        self.assertEqual(self.req("/v1/local/stop",token="approval",body={"confirm":"no"})[0],400)
    def test_http(self):
        self.assertEqual(self.req("/v1/actions",None,{"action":"health"})[0],401)
        self.assertEqual(self.req("/v1/actions",body={"action":"health"})[0],200)
        self.assertEqual(self.req("/v1/actions",body={"action":"health"},extra={"Origin":"https://example.org"})[0],403)
        self.assertEqual(self.req("/v1/actions",body={"action":"health"},extra={"Host":"evil.example"})[0],403)
        self.assertEqual(self.req("/v1/actions",body={"action":"health","cmd":"echo"})[0],400)
        self.assertEqual(self.req("/v1/actions",body={"action":"ollama_ask","prompt":"x"*40000})[0],413)
        code,j=self.req("/v1/actions",body={"action":"write_demo_report"})
        self.assertEqual(code,202)
        path="/v1/local/jobs/"+j["id"]
        self.assertEqual(self.req(path,body={"decision":"approve"})[0],401)
        self.assertEqual(self.req(path,token="approval",body={"decision":"approve"})[1]["state"],"completed")
        self.assertEqual(self.req(path,token="approval",body={"decision":"approve"})[0],409)

if __name__=="__main__": unittest.main()
