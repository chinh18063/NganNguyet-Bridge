"""Local release manager. Only this local CLI can install/activate code."""
import argparse, contextlib, datetime, http.client, json, os, pathlib, shutil, subprocess, sys, tempfile, time, webbrowser
import updater, software

ROOT=pathlib.Path(__file__).resolve().parent
PORT=8768
BASELINE="1.4.0"
def log(event,**fields):
    entry={"at":datetime.datetime.now(datetime.timezone.utc).isoformat(),"event":event,**fields}
    with (ROOT/"updates"/"maintenance.jsonl").open("a",encoding="utf-8") as f:f.write(json.dumps(entry,ensure_ascii=False)+"\n")
def active():
    v=updater.read_json(ROOT/"active.json")["version"]; updater.version(v);return v
def set_active(v):updater.version(v);updater.write_json(ROOT/"active.json",{"version":v})
def worker_path(v):
    updater.version(v);return ROOT/"versions"/v/"bridge.py"
def child_env():
    e=os.environ.copy();e["NN_DATA_DIR"]=str(ROOT/"data");e["NN_MANAGER_ROOT"]=str(ROOT)
    return e
def token(name):return (ROOT/"data"/(name+".key")).read_text(encoding="ascii").strip()
def request(path,payload,approval=False,timeout=4):
    conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=timeout)
    try:
        conn.request("POST",path,json.dumps(payload),{"Content-Type":"application/json","Authorization":"Bearer "+token("approval" if approval else "client")})
        r=conn.getresponse();data=json.loads(r.read(1024*1024))
        if r.status!=200:raise RuntimeError("Bridge request rejected: "+str(r.status))
        return data
    finally:conn.close()
def health():
    try:
        r=request("/v1/actions",{"action":"health"})
    except (OSError,ValueError,RuntimeError):return None
    if r.get("state")!="completed":return None
    x=r.get("result",{})
    if x.get("local_only") is not True or x.get("worker_token",{}).get("administrator") is not False or type(x.get("worker_token",{}).get("integrity_rid")) is not int or x["worker_token"]["integrity_rid"]>8192:return None
    return x.get("bridge")
def ready(v,seconds=20):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if health()==v:return True
        time.sleep(.5)
    return False
def launch(v):
    present=health()
    if present==v:return
    if present is not None:raise RuntimeError("Another Bridge version running")
    exe=pathlib.Path(sys.executable);pw=exe.with_name("pythonw.exe")
    if not pw.is_file():pw=exe
    deadline=time.monotonic()+90
    while time.monotonic()<deadline:
        p=subprocess.Popen([str(pw),"-E","-s",str(worker_path(v)),"serve"],cwd=ROOT,env=child_env(),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=0x08000000)
        end=min(deadline,time.monotonic()+20)
        while time.monotonic()<end:
            if health()==v:return
            if p.poll() is not None:break
            time.sleep(.5)
        if p.poll() is None:raise RuntimeError("Worker still running without valid health; do not kill unknown process")
        # Windows exclusive listener can need time before rebinding after a graceful stop.
        time.sleep(2)
    raise RuntimeError("Worker health failed; check data/startup.log")
def stop(expected):
    h=health()
    if h is None:return
    if h not in expected:raise RuntimeError("Unexpected running version")
    r=request("/v1/local/stop",{"confirm":"STOP"},True)
    if r.get("state")!="stopping":raise RuntimeError("Bridge refused stop")
    for _ in range(40):
        if health() is None:
            time.sleep(1);return
        time.sleep(.5)
    raise RuntimeError("Old worker did not stop")
@contextlib.contextmanager
def lock():
    p=ROOT/"updates"/"manager.lock"
    with p.open("a+b") as f:
        f.seek(0,2)
        if f.tell()==0:f.write(b"0");f.flush()
        f.seek(0)
        if os.name=="nt":
            import msvcrt
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            try:yield
            finally:f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
        else:
            import fcntl
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            try:yield
            finally:fcntl.flock(f,fcntl.LOCK_UN)
def local_verify():
    if os.name!="nt":raise RuntimeError("Windows required")
    # Verify current token using known bootstrap source, not downloaded version.
    sys.path.insert(0,str(ROOT))
    import win_token
    if not win_token.safe():raise RuntimeError("Run as normal Windows user, not elevated")
def recover():
    journal=ROOT/"updates"/"transaction.json"
    if not journal.exists():return
    tx=updater.read_json(journal);old,new=tx["old"],tx["new"]
    updater.version(old);updater.version(new)
    stop({old,new});set_active(old);launch(old)
    journal.unlink()
    log("rollback_recovered",version=old)
def activate(old,new,stop_fn=stop,launch_fn=launch,set_fn=set_active,journal=None):
    """Transaction leaves a durable recovery record until health-confirmed success."""
    journal=journal or ROOT/"updates"/"transaction.json"
    stop_fn({old})
    updater.write_json(journal,{"old":old,"new":new})
    try:
        launch_fn(new)
        set_fn(new)
    except Exception:
        # No data/config overwritten. If rollback also fails, preserve journal for recovery.
        stop_fn({old,new})
        set_fn(old);launch_fn(old)
        journal.unlink()
        raise
    journal.unlink()
def apply():
    old=active();m,raw=updater.staged(ROOT,old);new=m["version"]
    print(json.dumps(m,indent=2))
    if input("Activate signed update "+old+" -> "+new+"? Type UPDATE: ")!="UPDATE":return {"state":"cancelled"}
    # Re-check after approval and bind to exact signed bytes.
    m2,raw2=updater.staged(ROOT,old)
    if m2!=m or raw2!=raw:raise RuntimeError("Staged update changed after review")
    dest=ROOT/"versions"/new
    if dest.exists():raise RuntimeError("Target version already exists; review before retry")
    updater.extract(raw,m,dest)
    # Syntax check, not arbitrary code before the local approval.
    for p in dest.glob("*.py"):compile(p.read_bytes(),str(p),"exec")
    try:
        activate(old,new)
    except Exception:
        log("activation_failed",old=old,new=new);raise
    log("activated",old=old,new=new)
    return {"state":"activated","version":new,"previous":old}
def check():
    try:r=updater.stage(ROOT,active())
    except Exception as e:r={"state":"not_staged","reason":str(e)[:250]}
    updater.write_json(ROOT/"updates"/"status.json",r)
    log("update_check",state=r["state"])
    return r
def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="cmd",required=True)
    for c in ("start","stop","status","check","apply","software","menu","background"):sub.add_parser(c)
    ins=sub.add_parser("install-software");ins.add_argument("name",choices=software.PACKAGES)
    cli=sub.add_parser("bridge");cli.add_argument("args",nargs=argparse.REMAINDER)
    a=p.parse_args();local_verify()
    if a.cmd=="bridge":return subprocess.call([sys.executable,"-E","-s",str(worker_path(active())),*a.args],env=child_env())
    if a.cmd=="menu":
        print("1. Start dashboard\n2. Check updates\n3. Apply staged signed update\n4. Software status\n5. Install Git\n6. Install Ollama\n7. Stop")
        choice=input("Choose: ").strip()
        cmds={"1":["start"],"2":["check"],"3":["apply"],"4":["software"],"5":["install-software","git"],"6":["install-software","ollama"],"7":["stop"]}
        if choice in cmds:return subprocess.call([sys.executable,"-E","-s",str(__file__),*cmds[choice]])
        return 0
    with lock():
        if a.cmd in ("start","background"):
            recover();launch(active())
            if a.cmd=="start": print("Ready: http://127.0.0.1:8768/ui");webbrowser.open("http://127.0.0.1:8768/ui")
            return 0
        if a.cmd=="stop":
            if input("Type STOP: ")=="STOP":stop({active()});log("stopped")
            return 0
        if a.cmd=="status":r={"active":active(),"running":health(),"software":software.inventory()}
        elif a.cmd=="check":r=check()
        elif a.cmd=="apply":recover();r=apply()
        elif a.cmd=="software":r=software.inventory()
        elif a.cmd=="install-software":
            r=software.install(a.name);log("software",package=a.name,state=r["state"])
        else:raise RuntimeError("Unsupported command")
        print(json.dumps(r,ensure_ascii=False,indent=2));return 0
if __name__=="__main__":
    try:sys.exit(main())
    except Exception as e:sys.exit("Maintenance failed: "+str(e))
