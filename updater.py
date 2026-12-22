"""Authenticated release staging. No network destination supplied through the API."""
import base64, hashlib, io, json, os, re, ssl, subprocess, tempfile, urllib.request, urllib.parse, zipfile, stat
from pathlib import Path
from xml.etree import ElementTree as ET

CURRENT_MANAGER=1
FILES={"bridge.py","dashboard.py","file_tasks.py","excel_tasks.py","win_token.py","scripts/status.ps1","scripts/demo.ps1"}
LIMIT=8*1024*1024
VRE=re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$")
def version(v):
    if not isinstance(v,str) or not VRE.fullmatch(v):raise ValueError("Invalid version")
    return tuple(map(int,v.split(".")))
def atomic(path,raw):
    path=Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name); f.write(raw); f.flush(); os.fsync(f.fileno())
    try: os.replace(tmp,path)
    finally: tmp.unlink(missing_ok=True)
def write_json(path,obj): atomic(path,json.dumps(obj,indent=2,ensure_ascii=False).encode("utf-8"))
def read_json(path): return json.loads(Path(path).read_text(encoding="utf-8"))
def policy(root):
    p=read_json(root/"release-policy.json")
    if set(p)!={"enabled","manifest_url","public_key_xml"} or type(p["enabled"]) is not bool:raise ValueError("Invalid policy")
    if not p["enabled"]: raise ValueError("Release source not configured/enabled")
    url=p["manifest_url"]; parsed=urllib.parse.urlsplit(url)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.port not in (None,443) or parsed.query or parsed.fragment or not parsed.path.endswith("/manifest.json"):
        raise ValueError("An exact HTTPS manifest.json URL is required")
    key=p["public_key_xml"]
    if not isinstance(key,str) or len(key)>4096 or "<!" in key:raise ValueError("Invalid pinned public key")
    el=ET.fromstring(key)
    if el.tag!="RSAKeyValue" or [x.tag for x in el]!=["Modulus","Exponent"] or any(x.attrib or len(x) for x in el): raise ValueError("Public RSA XML required")
    if len(base64.b64decode(el[0].text,validate=True))<256:raise ValueError("RSA key must be >=2048 bits")
    base64.b64decode(el[1].text,validate=True)
    return url,key
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("Redirects refused; configure direct HTTPS source")
def download(url,limit):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req=urllib.request.Request(url,headers={"User-Agent":"NganNguyetBridgeUpdater/1","Accept-Encoding":"identity"})
    with opener.open(req,timeout=20) as r:
        if r.geturl()!=url:raise ValueError("Unexpected URL")
        raw=r.read(limit+1)
    if len(raw)>limit:raise ValueError("Download limit exceeded")
    return raw
def verify_windows(root,key,raw,sig):
    if os.name!="nt":raise RuntimeError("Windows signature verification required")
    ps=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    with tempfile.TemporaryDirectory(dir=root/"updates") as d:
        t=Path(d);(t/"key.xml").write_text(key,encoding="utf-8");(t/"manifest.json").write_bytes(raw);(t/"manifest.sig").write_bytes(sig)
        result=subprocess.run([str(ps),"-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","RemoteSigned","-File",str(root/"verify_release.ps1"),"-Folder",str(t)],capture_output=True,timeout=20)
        if result.returncode or result.stdout.strip()!=b"VERIFIED":raise ValueError("Release signature verification failed")
def parse_manifest(raw):
    if len(raw)>16384:raise ValueError("Manifest too large")
    m=json.loads(raw)
    if not isinstance(m,dict) or set(m)!={"version","filename","size","sha256","manager_schema"}:raise ValueError("Unexpected manifest schema")
    version(m["version"])
    if m["filename"]!="NganNguyetBridge-"+m["version"]+".zip" or type(m["size"]) is not int or not 1<=m["size"]<=LIMIT or not isinstance(m["sha256"],str) or not re.fullmatch("[a-f0-9]{64}",m["sha256"]) or type(m["manager_schema"]) is not int or m["manager_schema"]!=CURRENT_MANAGER:raise ValueError("Invalid manifest fields")
    return m
def verify_package(data,m):
    if len(data)!=m["size"] or hashlib.sha256(data).hexdigest()!=m["sha256"]:raise ValueError("Package size/hash mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        items=z.infolist()
        if len(items)!=len(FILES) or {i.filename for i in items}!=FILES:raise ValueError("Package must contain exact allowed application files")
        if sum(i.file_size for i in items)>LIMIT or any(i.is_dir() or i.flag_bits&1 or stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG) for i in items):raise ValueError("Invalid archive entries")
        if z.testzip() is not None:raise ValueError("Corrupt archive")
def extract(data,m,dest):
    verify_package(data,m)
    dest.mkdir(exist_ok=False)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in sorted(FILES):
            p=dest/name;p.parent.mkdir(exist_ok=True,parents=True);p.write_bytes(z.read(name))
def stage(root,current,fetch=download,verify=verify_windows):
    url,key=policy(root)
    raw=fetch(url,16384);sig=fetch(url+".sig",4096)
    verify(root,key,raw,sig)
    m=parse_manifest(raw)
    if version(m["version"])<=version(current):return {"state":"up_to_date","version":current}
    payload=urllib.parse.urljoin(url,m["filename"])
    data=fetch(payload,LIMIT)
    verify_package(data,m)
    st=root/"updates"/m["version"];st.mkdir(exist_ok=True)
    atomic(st/"manifest.json",raw);atomic(st/"manifest.sig",sig);atomic(st/"package.zip",data)
    write_json(root/"updates"/"staged.json",{"version":m["version"]})
    return {"state":"verified_staged","version":m["version"],"sha256":m["sha256"]}
def staged(root,current,verify=verify_windows):
    _,key=policy(root)
    v=read_json(root/"updates"/"staged.json")["version"];version(v)
    d=root/"updates"/v
    raw=(d/"manifest.json").read_bytes();sig=(d/"manifest.sig").read_bytes()
    verify(root,key,raw,sig);m=parse_manifest(raw)
    if m["version"]!=v or version(v)<=version(current):raise ValueError("Downgrade/replay refused")
    data=(d/"package.zip").read_bytes();verify_package(data,m)
    return m,data
