import tempfile,unittest,threading,time,json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch,Mock
import dashboard,bridge

class SessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/"sessions.json";self.now=1000000
        self.clock=lambda:self.now
    def tearDown(self):self.tmp.cleanup()
    def create(self,key="test"):return dashboard.Dashboard(None,key,8768,session_file=self.path,clock=self.clock)
    def req(self,sid):return SimpleNamespace(headers={"Cookie":"nn14_session="+sid})
    def test_restart_and_csrf(self):
        d=self.create(); sid=d.login("test");self.assertTrue(sid)
        old=d.find(self.req(sid))
        self.assertEqual(self.create().find(self.req(sid)),old)
        self.assertNotIn(sid,self.path.read_text())
        self.assertNotIn(old[1],self.path.read_text())
    def test_expiry(self):
        d=self.create();sid=d.login("test");self.now+=d.SESSION_TTL
        self.assertEqual(self.create().find(self.req(sid)),(None,None))
    def test_key_rotation(self):
        sid=self.create().login("test")
        self.assertEqual(self.create("new").find(self.req(sid)),(None,None))
    def test_logout_persisted(self):
        d=self.create();sid=d.login("test");d.logout(sid)
        self.assertEqual(self.create().find(self.req(sid)),(None,None))
    def test_tampering(self):
        sid=self.create().login("test")
        obj=json.loads(self.path.read_text());obj["data"]="{}";self.path.write_text(json.dumps(obj))
        self.assertEqual(self.create().find(self.req(sid)),(None,None))
    def test_cookie_rejected(self):
        d=self.create();self.assertEqual(d.find(self.req("wrong")),(None,None))
    def test_wrong_password_no_store(self):
        self.assertIsNone(self.create().login("wrong"));self.assertFalse(self.path.exists())

class SetupTests(unittest.TestCase):
    def wait(self,s):
        end=time.monotonic()+2
        while s.g.local_setup_busy and time.monotonic()<end:time.sleep(.01)
        self.assertFalse(s.g.local_setup_busy)
    def test_denied_no_installs(self):
        pw=Mock();pad=Mock();s=bridge.IntegrationSetup(bridge.Gateway("c","a"),lambda:False,pw,pad)
        s.request();self.wait(s);self.assertEqual(s.status()["state"],"cancelled");pw.assert_not_called();pad.assert_not_called()
    def test_native_only_single_request(self):
        event=threading.Event();pw=Mock(return_value={"state":"passed"});pad=Mock(return_value={"state":"already_registered"})
        s=bridge.IntegrationSetup(bridge.Gateway("c","a"),lambda:event.wait(1),pw,pad)
        with patch.object(bridge,"playwright_smoke",side_effect=RuntimeError("not installed")):
            s.request();self.assertEqual(s.request()["state"],"busy");pw.assert_not_called()
            event.set();self.wait(s)
        self.assertEqual(s.status()["state"],"finished");pw.assert_called_once_with(approved=True);pad.assert_called_once_with(approved=True)
    def test_not_api_actions(self):
        for a in ("request_setup","setup_status","setup-playwright","setup-pad"):
            with self.assertRaises(bridge.Fault):bridge.validate({"action":a})
    def test_stop_gate(self):
        s=bridge.IntegrationSetup(bridge.Gateway("c","a"),lambda:False)
        s.g.closing=True;self.assertEqual(s.request()["state"],"busy")
