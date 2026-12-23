import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import bridge

class SupervisorDiagnostics(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.data=Path(self.tmp.name)
        self.g=bridge.Gateway("test","local")
        self.now=10.0
        self.child=Mock()
        self.child.poll.return_value=71
        self.launch=Mock(return_value=self.child)
        self.sup=bridge.SidecarSupervisor(
            self.data,self.g,probe=lambda _: "offline",
            inspect=lambda *_: {"install":"verified","ready":True},
            launch=self.launch,clock=lambda:self.now,
        )
        bridge.save_sidecar_policy(self.data,True)
    def tearDown(self):
        self.tmp.cleanup()
    def worker(self):
        return self.sup.status()["workers"]["pmis_worker"]
    def test_diagnose_exit_before_and_after_reconcile(self):
        self.sup.reconcile()
        expected={"reason":"worker_lock_busy","exit_code":71}
        self.assertEqual(self.worker()["last_failure"],expected)
        self.assertEqual(self.worker()["last"]["state"],"backoff")
        self.assertEqual(self.worker()["next_retry_seconds"],300)
        with patch.object(bridge,"audit") as audit:
            self.now+=50
            self.sup.reconcile()
            self.assertEqual(self.worker()["last_failure"],expected)
            self.assertEqual(self.worker()["last"]["retry_after_seconds"],250)
            self.sup.reconcile()
            exits=[call for call in audit.call_args_list if call.args[0]=="sidecar_process_exited"]
            self.assertEqual(len(exits),2)  # exactly once for each worker
        self.assertEqual(self.launch.call_count,2)
    def test_max_three_per_hour_with_retry_countdown(self):
        for now in (10,311,612):
            self.now=now
            self.sup.reconcile()
        self.now=913
        self.sup.reconcile()
        result=self.worker()
        self.assertEqual(result["attempts_in_window"],3)
        self.assertEqual(result["next_retry_seconds"],3610-913)
        self.assertEqual(self.launch.call_count,6)
        self.now=3610
        self.sup.reconcile()
        self.assertEqual(self.launch.call_count,8)
    def test_stalled_never_terminated_or_restarted(self):
        self.child.poll.return_value=None
        self.sup.reconcile()
        self.now+=bridge.SIDECAR_STARTUP_GRACE+1
        self.sup.reconcile()
        self.assertEqual(self.worker()["last"]["state"],"startup_stalled")
        self.assertEqual(self.launch.call_count,2)
        self.child.terminate.assert_not_called()
        self.child.kill.assert_not_called()
    def test_launch_failure_reports_type_not_secret(self):
        marker="private-cookie-password-path: ABC123"
        self.launch.side_effect=PermissionError(marker)
        with patch.object(bridge,"audit") as audit:
            self.sup.reconcile()
            text=json.dumps(self.sup.status())
            self.assertNotIn(marker,text)
            self.assertNotIn(marker,str(audit.call_args_list))
        self.assertEqual(self.worker()["last_failure"],{"reason":"launch_access_denied"})
        self.assertEqual(self.worker()["last"]["state"],"start_failed")
    def test_status_preserves_safety_block(self):
        self.sup.reconcile()
        self.sup.inspect=lambda *_: {
            "install":"verified","ready":False,"reason":"review_pending_write"}
        result=self.worker()
        self.assertEqual(result["last"],{"state":"blocked","reason":"review_pending_write"})
        self.now+=301
        self.sup.reconcile()
        self.assertEqual(self.launch.call_count,2)
    def test_online_connection_clears_old_failure(self):
        self.sup.reconcile();self.sup.reconcile()
        self.assertIn("last_failure",self.worker())
        self.sup.probe=lambda _: "online_unauthed"
        self.sup.reconcile()
        self.assertNotIn("last_failure",self.worker())
    def test_unclassified_numeric_exit_bounded(self):
        self.assertEqual(bridge.sidecar_exit_failure(4294967295),
                         {"reason":"process_exit_unclassified","exit_code":4294967295})
        self.assertEqual(bridge.sidecar_exit_failure("SECRET"),
                         {"reason":"process_exit_unclassified"})
        self.assertEqual(bridge.sidecar_exit_failure(2**65),
                         {"reason":"process_exit_unclassified"})

class DiagnosticWrapperTests(unittest.TestCase):
    """Run the actual fixed isolated bootstrap, never a Windows/PMIS process."""
    def run_fixture(self,text):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.py"
            p.write_text(text,encoding="utf-8")
            r=subprocess.run([sys.executable,"-I","-B","-c",bridge.SIDECAR_WRAPPER,d,str(p)],
                              capture_output=True,text=True,timeout=10)
            self.assertEqual(r.stdout,"")
            self.assertEqual(r.stderr,"")
            return r.returncode
    def test_exact_worker_lock_failure(self):
        self.assertEqual(self.run_fixture(
            'import sys\nprint("Worker or login utility already running",file=sys.stderr)\nsys.exit(1)'),71)
    def test_exact_admin_failure(self):
        self.assertEqual(self.run_fixture(
            'import sys\nprint("Run as ordinary Windows user, not Administrator",file=sys.stderr)\nsys.exit(1)'),70)
    def test_unknown_error_is_not_echoed(self):
        self.assertEqual(self.run_fixture(
            'import sys\nprint("SECRETMARKER: example",file=sys.stderr)\nsys.exit("my-private-token")'),79)
    def test_exception_type_codes(self):
        for statement,code in [
            ('raise ImportError("private")',72),
            ('import sqlite3\nraise sqlite3.OperationalError("private")',73),
            ('raise PermissionError("private")',74),
            ('import errno\nraise OSError(errno.EADDRINUSE,"private")',75),
            ('raise FileNotFoundError("private")',76),
            ('raise ValueError("private")',77),
            ('raise RuntimeError("private")',79),
            ('raise KeyboardInterrupt()',130),
        ]:
            with self.subTest(statement=statement):
                self.assertEqual(self.run_fixture(statement),code)
    def test_normal_exit(self):
        self.assertEqual(self.run_fixture("pass"),0)

if __name__=="__main__":
    unittest.main()
