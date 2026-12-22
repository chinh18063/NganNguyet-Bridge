import base64, hashlib, io, json, tempfile, unittest, zipfile, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import updater as u,manager,software,bridge

class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        (self.root/"updates").mkdir()
        from cryptography.hazmat.primitives.asymmetric import rsa,padding
        from cryptography.hazmat.primitives import hashes
        self.private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.verify_key=self.private.public_key()
        def verify(root,key,raw,sig):self.verify_key.verify(sig,raw,padding.PKCS1v15(),hashes.SHA256())
        self.verify=verify
        def sign(raw):return self.private.sign(raw,padding.PKCS1v15(),hashes.SHA256())
        self.sign=sign
        b64=lambda n:base64.b64encode(n.to_bytes((n.bit_length()+7)//8,"big")).decode()
        pub=self.verify_key.public_numbers()
        key="<RSAKeyValue><Modulus>"+b64(pub.n)+"</Modulus><Exponent>"+b64(pub.e)+"</Exponent></RSAKeyValue>"
        self.url="https://release.example.test/bridge/manifest.json"
        u.write_json(self.root/"release-policy.json",{"enabled":True,"manifest_url":self.url,"public_key_xml":key})
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:
            for name in sorted(u.FILES):z.writestr(name,"# test")
        self.payload=b.getvalue()
        self.m={"version":"1.4.1","filename":"NganNguyetBridge-1.4.1.zip","size":len(self.payload),"sha256":hashlib.sha256(self.payload).hexdigest(),"manager_schema":1}
        self.raw=json.dumps(self.m).encode();self.sig=self.sign(self.raw)
    def tearDown(self):self.tmp.cleanup()
    def fetch(self,url,limit):
        return {self.url:self.raw,self.url+".sig":self.sig,"https://release.example.test/bridge/"+self.m["filename"]:self.payload}[url]
    def test_stage_and_reverify(self):
        self.assertEqual(u.stage(self.root,"1.4.0",self.fetch,self.verify)["state"],"verified_staged")
        m,data=u.staged(self.root,"1.4.0",self.verify);self.assertEqual(data,self.payload)
        dest=self.root/"extract";u.extract(data,m,dest);self.assertTrue((dest/"bridge.py").is_file())
    def test_bad_signature(self):
        self.sig=b"bad"
        with self.assertRaises(Exception):u.stage(self.root,"1.4.0",self.fetch,self.verify)
        self.assertFalse((self.root/"updates/staged.json").exists())
    def test_tampered_payload(self):
        self.payload+=b"bad"
        with self.assertRaises(ValueError):u.stage(self.root,"1.4.0",self.fetch,self.verify)
    def test_replay(self):
        self.assertEqual(u.stage(self.root,"1.4.1",self.fetch,self.verify)["state"],"up_to_date")
        self.assertFalse((self.root/"updates/staged.json").exists())
    def test_unsafe_archive(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:z.writestr("../evil.py","bad")
        d=b.getvalue();m=dict(self.m,size=len(d),sha256=hashlib.sha256(d).hexdigest())
        with self.assertRaises(ValueError):u.verify_package(d,m)
    def test_bad_policy(self):
        p=u.read_json(self.root/"release-policy.json");p["manifest_url"]="http://release.example.test/manifest.json";u.write_json(self.root/"release-policy.json",p)
        with self.assertRaises(ValueError):u.stage(self.root,"1.4.0",self.fetch,self.verify)
    def test_tampered_staging(self):
        u.stage(self.root,"1.4.0",self.fetch,self.verify)
        (self.root/"updates/1.4.1/package.zip").write_bytes(b"bad")
        with self.assertRaises(ValueError):u.staged(self.root,"1.4.0",self.verify)
    def test_rollback(self):
        journal=self.root/"transaction.json";events=[]
        def launch(v):
            events.append(("launch",v))
            if v=="1.4.1":raise RuntimeError("health failed")
        def stop(versions):events.append(("stop",versions))
        def set_version(v):events.append(("active",v))
        with self.assertRaises(RuntimeError):manager.activate("1.4.0","1.4.1",stop,launch,set_version,journal)
        self.assertIn(("active","1.4.0"),events)
        self.assertEqual(events[-1],("launch","1.4.0"))
        self.assertFalse(journal.exists())
    def test_commit(self):
        j=self.root/"transaction.json";events=[]
        manager.activate("1.4.0","1.4.1",lambda v:events.append("stop"),lambda v:events.append(v),lambda v:events.append("active:"+v),j)
        self.assertEqual(events,["stop","1.4.1","active:1.4.1"]);self.assertFalse(j.exists())
    def test_failed_rollback_keeps_journal(self):
        j=self.root/"transaction.json"
        def fail(v):raise RuntimeError("health failed")
        with self.assertRaises(RuntimeError):manager.activate("1.4.0","1.4.1",lambda v:None,fail,lambda v:None,j)
        self.assertTrue(j.exists())
    def test_refused_stop_no_transaction(self):
        j=self.root/"transaction.json"
        def fail(v):raise RuntimeError("pending work")
        with self.assertRaises(RuntimeError):manager.activate("1.4.0","1.4.1",fail,lambda v:None,lambda v:None,j)
        self.assertFalse(j.exists())
    def test_software_allowlist(self):
        with self.assertRaises(ValueError):software.command("cmd.exe","install")
        with self.assertRaises(ValueError):software.command("git","upgrade")
    def test_maintenance_no_arbitrary_args(self):
        with self.assertRaises(bridge.Fault):bridge.validate({"action":"check_updates","url":"https://bad.test"})
        with self.assertRaises(bridge.Fault):bridge.validate({"action":"install_software","package":"git"})
if __name__=="__main__":unittest.main()
