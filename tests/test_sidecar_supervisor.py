import hashlib, json, sqlite3, tempfile, time, unittest
from pathlib import Path
from unittest.mock import Mock, patch
import bridge

class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.data=Path(self.tmp.name)
        self.g=bridge.Gateway("test","local")
        self.port=lambda n:"offline"
        self.info=lambda d,n:{"install":"verified","ready":True}
        self.launch=Mock(return_value=Mock(poll=lambda:1))
        self.clock=1000
        self.sup=bridge.SidecarSupervisor(self.data,self.g,self.port,self.info,self.launch,clock=lambda:self.clock)
    def tearDown(self):self.tmp.cleanup()
    def test_default_deny(self):
        self.sup.reconcile();self.launch.assert_not_called()
        self.assertEqual(self.sup.request_reconcile()["state"],"policy_required")
    def test_authorized_fixed_workers(self):
        bridge.save_sidecar_policy(self.data,True);self.sup.reconcile()
        self.assertEqual([c.args[1] for c in self.launch.call_args_list],["agent2","pmis_worker"])
        self.sup.reconcile();self.assertEqual(self.launch.call_count,2)
        self.clock+=301;self.sup.reconcile();self.assertEqual(self.launch.call_count,4)
    def test_busy_port_not_started(self):
        bridge.save_sidecar_policy(self.data,True);self.sup.probe=lambda n:"port_occupied"
        self.sup.reconcile();self.launch.assert_not_called()
    def test_unsafe_or_unverified_blocked(self):
        bridge.save_sidecar_policy(self.data,True);self.sup.inspect=lambda d,n:{"install":"unrecognized_version"}
        self.sup.reconcile();self.launch.assert_not_called()
    def test_pending_write_not_started(self):
        bridge.save_sidecar_policy(self.data,True);self.sup.inspect=lambda d,n:{"install":"verified","ready":False,"reason":"review_pending_write"}
        self.sup.reconcile();self.launch.assert_not_called()
    def test_revocation(self):
        bridge.save_sidecar_policy(self.data,True);self.sup.revoke();self.sup.reconcile();self.launch.assert_not_called()
    def test_max_attempts(self):
        bridge.save_sidecar_policy(self.data,True)
        for _ in range(5):self.sup.reconcile();self.clock+=301
        self.assertEqual(self.launch.call_count,6)
    def test_wrong_arguments(self):
        for obj in ({"action":"sidecar_reconcile","command":"cmd"},{"action":"sidecar_status","path":"x"},{"action":"sidecar_authorize"}):
            with self.assertRaises(bridge.Fault):bridge.validate(obj)
    def test_missing(self):
        self.assertEqual(bridge.sidecar_inspect(self.data,"pmis_worker")["install"],"missing")
    def test_file_hash_and_queue(self):
        root=self.data/"pmis-worker"/"app";root.mkdir(parents=True)
        state=root.parent/"state";state.mkdir()
        (state/"session.json").write_text("not inspected")
        venv=self.data/"playwright-venv"/"Scripts";venv.mkdir(parents=True);(venv/"python.exe").write_bytes(b"fake")
        path=state/"jobs.sqlite3"
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE jobs(state TEXT)");db.execute("INSERT INTO jobs VALUES('planned')")
        (root/"pmis_worker.py").write_bytes(b"known")
        manifest={"pmis_worker":{"pmis_worker.py":hashlib.sha256(b"known").hexdigest()}}
        with patch.object(bridge,"SIDECAR_HASHES",manifest):
            self.assertTrue(bridge.sidecar_inspect(self.data,"pmis_worker")["ready"])
            for st in ("queued_apply","applying","needs_reconcile"):
                with sqlite3.connect(path) as db:db.execute("UPDATE jobs SET state=?",(st,))
                info=bridge.sidecar_inspect(self.data,"pmis_worker")
                self.assertFalse(info["ready"]);self.assertEqual(info["reason"],"review_pending_write")
            (root/"pmis_worker.py").write_bytes(b"changed")
            self.assertEqual(bridge.sidecar_inspect(self.data,"pmis_worker")["install"],"unrecognized_version")
    def test_denied_native_prompt(self):
        self.sup.approve=lambda:False
        self.sup.request()
        deadline=time.monotonic()+2
        while self.g.local_setup_busy and time.monotonic()<deadline:time.sleep(.01)
        self.assertFalse(self.sup.enabled());self.launch.assert_not_called()
    def test_reparse_blocked(self):
        outside=self.data/"outside";outside.mkdir()
        (self.data/"agent2").symlink_to(outside,target_is_directory=True)
        self.assertEqual(bridge.sidecar_inspect(self.data,"agent2")["install"],"invalid_path")
    def test_catalog_exact(self):
        self.assertEqual(set(bridge.SIDECAR_HASHES),{"agent2","pmis_worker"})
        with self.assertRaises(ValueError):bridge.sidecar_inspect(self.data,"powershell")

class WindowsProbeTests(unittest.TestCase):
    def test_wsa_refusal(self):
        for exc in (ConnectionRefusedError("refused"), OSError(10061,"WSAECONNREFUSED")):
            with patch.object(bridge.http.client,"HTTPConnection") as factory:
                factory.return_value.connect.side_effect=exc
                self.assertEqual(bridge.sidecar_probe("agent2"),"offline")
                factory.assert_called_once_with("127.0.0.1",8770,timeout=5)
                factory.return_value.request.assert_not_called()
    def test_timeout_never_treated_as_free(self):
        for exc in (TimeoutError("timed out"),OSError(10060,"WSAETIMEDOUT"),PermissionError("blocked")):
            with patch.object(bridge.http.client,"HTTPConnection") as factory:
                factory.return_value.connect.side_effect=exc
                self.assertEqual(bridge.sidecar_probe("pmis_worker"),"probe_indeterminate")
    def test_protocol_refusal_not_free(self):
        with patch.object(bridge.http.client,"HTTPConnection") as factory:
            factory.return_value.request.side_effect=ConnectionRefusedError("closed")
            self.assertEqual(bridge.sidecar_probe("pmis_worker"),"probe_indeterminate")
    def test_agent_identity(self):
        with patch.object(bridge.http.client,"HTTPConnection") as factory:
            r=factory.return_value.getresponse.return_value;r.status=200;r.read.return_value=b'{"app":"NN Agent 2.0","mode":"read_only_plan"}'
            self.assertEqual(bridge.sidecar_probe("agent2"),"online")
            r.read.return_value=b'{"app":"other"}'
            self.assertEqual(bridge.sidecar_probe("agent2"),"port_occupied")
    def test_pmis_identity(self):
        with patch.object(bridge.http.client,"HTTPConnection") as factory:
            r=factory.return_value.getresponse.return_value;r.status=401;r.getheader.return_value="NNPMIS/1.1 Python"
            self.assertEqual(bridge.sidecar_probe("pmis_worker"),"online_unauthed")
            r.getheader.return_value="unknown"
            self.assertEqual(bridge.sidecar_probe("pmis_worker"),"port_occupied")
    def test_unknown_worker_code_safe_diagnostic(self):
        with tempfile.TemporaryDirectory() as d:
            data=Path(d);root=data/"pmis-worker"/"app";root.mkdir(parents=True)
            (root/"pmis_worker.py").write_text("not recognized")
            r=bridge.sidecar_inspect(data,"pmis_worker")
            self.assertEqual(r["install"],"unrecognized_version")
            self.assertEqual(r["code_status"]["pmis_worker.py"],"unrecognized")
            self.assertEqual(r["code_status"]["pmis_status.py"],"missing")
    def test_manager_status_restricted(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);self.assertFalse(bridge.windows_manager_status(root)["installed"])
            wm=root/"windows-manager";wm.mkdir()
            (wm/"grant.json").write_text(json.dumps({"schema":1,"enabled":True,"secret":"must not leave"}))
            (wm/"status.json").write_text(json.dumps({"manager":"2.0.0","state":"running","at":"2026-12-23T07:17:25+00:00","components":{"agent2_install":"existing_verified","pmis-worker_install":"secret value","playwright":"blocked:CalledProcessError"},"secret":"must not leave"}))
            status=bridge.windows_manager_status(root)
            self.assertTrue(status["authorized"]);self.assertEqual(status["version"],"2.0.0")
            self.assertEqual(status["components"],{"agent2_install":"existing_verified","playwright":"blocked:CalledProcessError"})
            self.assertNotIn("secret",json.dumps(status))
