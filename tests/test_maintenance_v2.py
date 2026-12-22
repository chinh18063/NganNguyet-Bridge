import json,sqlite3,subprocess,sys,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import bridge as m
import bridge

class Fake:
    supported=True
    def __init__(self):
        self.present=set();self.list_result=("missing",m.MAINT_NOT_FOUND);self.calls=[]
        self.install_code=0;self.show_code=0;self.verify=True
    def executable_present(self,p): return p in self.present
    def listed(self,p):
        self.calls.append(("list",p))
        if ("install",p) in self.calls and self.verify:return "present",0
        return self.list_result
    def show(self,p): self.calls.append(("show",p));return self.show_code
    def install(self,p,agree): self.calls.append(("install",p));return self.install_code

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.fake=Fake()
        self.mgr=m.Maintenance(self.root,self.fake)
    def tearDown(self):
        if self.mgr.worker:self.mgr.worker.join(3)
        self.temp.cleanup()
    def grant(self,packages=("git",),terms=True):
        m.save_maintenance_policy(self.root,packages,True,terms,ask=lambda _: "AUTHORIZE")
    def run_jobs(self):
        self.assertEqual(self.mgr.reconcile()["state"],"queued")
        self.mgr.worker.join(3)
        self.assertFalse(self.mgr.worker.is_alive())
        return self.mgr.snapshot()["jobs"][0]
    def test_default_deny(self):
        self.assertEqual(self.mgr.reconcile()["state"],"policy_required")
        self.assertFalse(self.fake.calls)
    def test_cancel_policy(self):
        self.assertEqual(m.save_maintenance_policy(self.root,["git"],True,True,ask=lambda _:"no")["state"],"cancelled")
        self.assertFalse((self.root/m.MAINT_POLICY_NAME).exists())
    def test_only_missing_installed(self):
        self.grant();r=self.run_jobs()
        self.assertEqual(r["phase"],"verified")
        self.assertEqual(self.fake.calls,[("list","git"),("show","git"),("install","git"),("list","git")])
    def test_existing_exe(self):
        self.grant();self.fake.present.add("git")
        self.assertEqual(self.run_jobs()["phase"],"already_present");self.assertEqual(self.fake.calls,[])
    def test_existing_listed(self):
        self.grant();self.fake.list_result=("present",0)
        self.assertEqual(self.run_jobs()["phase"],"already_listed");self.assertEqual(self.fake.calls,[("list","git")])
    def test_unknown_list_stops(self):
        self.grant();self.fake.list_result=("unknown",999)
        self.assertEqual(self.run_jobs()["phase"],"inventory_indeterminate")
        self.assertNotIn(("install","git"),self.fake.calls)
    def test_no_license_acceptance_stops(self):
        self.grant(terms=False);self.assertEqual(self.run_jobs()["phase"],"vendor_terms_not_preauthorized")
        self.assertNotIn(("install","git"),self.fake.calls)
    def test_catalog_failure(self):
        self.grant();self.fake.show_code=123
        self.assertEqual(self.run_jobs()["phase"],"catalog_unavailable")
        self.assertNotIn(("install","git"),self.fake.calls)
    def test_install_failure(self):
        self.grant();self.fake.install_code=123
        self.assertEqual(self.run_jobs()["state"],"failed")
    def test_no_claim_without_verification(self):
        self.grant();self.fake.verify=False
        self.assertEqual(self.run_jobs()["phase"],"verification_indeterminate")
    def test_policy_revoked_midjob(self):
        self.grant()
        def revoke(p):
            m.save_maintenance_policy(self.root,[],False,False,ask=lambda _: "REVOKE")
            return 0
        self.fake.show=revoke
        self.assertEqual(self.run_jobs()["phase"],"policy_revoked")
        self.assertNotIn(("install","git"),self.fake.calls)
    def test_malformed_policy(self):
        (self.root/m.MAINT_POLICY_NAME).write_text('{"enabled":true,"packages":["cmd.exe"],"accept_vendor_terms":true}')
        with self.assertRaises(ValueError):self.mgr.reconcile()
        self.assertFalse(self.fake.calls)
    def test_arbitrary_fields_rejected(self):
        for payload in ({"action":"maintenance_reconcile","cmd":"powershell"}, {"action":"maintenance_reconcile","url":"https://example.org"},{"action":"maintenance_reconcile","package":"git"}):
            with self.assertRaises(bridge.Fault):bridge.validate(payload)
        self.assertEqual(bridge.validate({"action":"maintenance_reconcile"}),"maintenance_reconcile")
    def test_commands_exact_and_no_upgrade(self):
        b=m.WindowsBackend();b.winget=lambda:"C:/WindowsApps/winget.exe"
        cmd=b.command("ollama","install",True)
        self.assertIn("Ollama.Ollama",cmd);self.assertIn("--no-upgrade",cmd);self.assertIn("user",cmd)
        self.assertNotIn("--ignore-security-hash",cmd);self.assertNotIn("--force",cmd)
        with self.assertRaises(ValueError):b.command("powershell","install")
        with self.assertRaises(ValueError):b.command("git","upgrade")
    def test_serial_and_shutdown(self):
        self.grant();started=threading.Event();release=threading.Event()
        def slow(p,agree):
            started.set();release.wait(2);return 0
        self.fake.install=slow
        self.mgr.reconcile();self.assertTrue(started.wait(2))
        self.assertEqual(self.mgr.reconcile()["state"],"already_running")
        self.assertFalse(self.mgr.prevent_shutdown())
        release.set();self.mgr.worker.join(3)
        self.assertTrue(self.mgr.prevent_shutdown());self.assertEqual(self.mgr.reconcile()["state"],"closing")
    def test_restart_interrupted(self):
        with sqlite3.connect(self.mgr.db) as cx:
            cx.execute("INSERT INTO jobs VALUES('x','git','running','winget_install',NULL,'now')")
        other=m.Maintenance(self.root,self.fake)
        self.assertEqual(other.snapshot()["jobs"][0]["state"],"interrupted")
    def test_policy_symlink_rejected(self):
        other=self.root/"other.json";other.write_text("{}")
        (self.root/m.MAINT_POLICY_NAME).symlink_to(other)
        with self.assertRaises(ValueError):m.maintenance_policy(self.root)

if __name__=="__main__":unittest.main()

class LocalPermissionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.g=bridge.Gateway("test","local")
        self.fake=Fake()
        self.mgr=m.Maintenance(self.root,self.fake,self.g)
    def tearDown(self):
        if self.mgr.worker:self.mgr.worker.join(3)
        self.temp.cleanup()
    def wait(self):
        deadline=time.monotonic()+3
        while self.g.local_setup_busy and time.monotonic()<deadline:time.sleep(.01)
        self.assertFalse(self.g.local_setup_busy)
    def test_native_denial_does_not_install(self):
        p=m.MaintenancePermission(self.g,self.mgr,lambda:False)
        p.request();self.wait()
        self.assertEqual(p.status()["state"],"cancelled")
        self.assertFalse((self.root/m.MAINT_POLICY_NAME).exists())
        self.assertEqual(self.fake.calls,[])
    def test_native_grant_and_reconcile(self):
        p=m.MaintenancePermission(self.g,self.mgr,lambda:True)
        p.request();self.wait();self.mgr.worker.join(3)
        self.assertEqual(p.status()["state"],"authorized")
        self.assertEqual(len(self.mgr.snapshot()["jobs"]),3)
        self.assertTrue(all(x["state"]=="completed" for x in self.mgr.snapshot()["jobs"]))
        self.assertEqual(p.revoke()["state"],"revoked")
        self.assertEqual(self.mgr.reconcile()["state"],"policy_required")
    def test_http_cannot_grant(self):
        for a in ("software_authorize","software_policy_status","software_revoke"):
            with self.assertRaises(bridge.Fault):bridge.validate({"action":a})
    def test_setup_mutex(self):
        self.g.local_setup_busy=True
        p=m.MaintenancePermission(self.g,self.mgr,lambda:True)
        self.assertEqual(p.request()["state"],"busy")
        with patch.object(m,"MAINT",self.mgr):
            self.assertEqual(m.reconcile_maintenance()["state"],"busy")
    def test_update_compatible_package(self):
        import updater, tempfile, hashlib, zipfile, io
        from pathlib import Path
        source=Path(m.__file__).parent
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:
            for name in updater.FILES:z.write(source/name,name)
        data=b.getvalue()
        manifest={"version":"1.5.0","filename":"NganNguyetBridge-1.5.0.zip","size":len(data),"sha256":hashlib.sha256(data).hexdigest(),"manager_schema":1}
        self.assertEqual(updater.CURRENT_MANAGER,1)
        updater.verify_package(data,manifest)
