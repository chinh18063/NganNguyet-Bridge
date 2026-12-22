"""Windows restricted-token process launcher. No network, no arbitrary commands."""
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import subprocess
import sys

if os.name != "nt":
    raise ImportError("Windows only")

adv = c.WinDLL("advapi32", use_last_error=True)
ker = c.WinDLL("kernel32", use_last_error=True)
shell = c.WinDLL("shell32", use_last_error=True)
H = w.HANDLE
P = c.c_void_p
D = w.DWORD

class SID_ATTR(c.Structure):
    _fields_ = [("Sid", P), ("Attributes", D)]
class STARTUPINFO(c.Structure):
    _fields_ = [("cb",D), ("lpReserved",w.LPWSTR), ("lpDesktop",w.LPWSTR),
                ("lpTitle",w.LPWSTR), ("dwX",D), ("dwY",D), ("dwXSize",D),
                ("dwYSize",D), ("dwXCountChars",D), ("dwYCountChars",D),
                ("dwFillAttribute",D), ("dwFlags",D), ("wShowWindow",w.WORD),
                ("cbReserved2",w.WORD), ("lpReserved2",P),
                ("hStdInput",H), ("hStdOutput",H), ("hStdError",H)]
class PROCESS_INFORMATION(c.Structure):
    _fields_ = [("hProcess",H), ("hThread",H), ("dwProcessId",D), ("dwThreadId",D)]
def sig(lib, name, restype, *args):
    f = getattr(lib,name)
    f.restype, f.argtypes = restype, args
    return f
current = sig(ker,"GetCurrentProcess",H)
close = sig(ker,"CloseHandle",w.BOOL,H)
localfree = sig(ker,"LocalFree",H,H)
open_token = sig(adv,"OpenProcessToken",w.BOOL,H,D,c.POINTER(H))
get_info = sig(adv,"GetTokenInformation",w.BOOL,H,D,P,D,c.POINTER(D))
set_info = sig(adv,"SetTokenInformation",w.BOOL,H,D,P,D)
convert = sig(adv,"ConvertStringSidToSidW",w.BOOL,w.LPCWSTR,c.POINTER(P))
len_sid = sig(adv,"GetLengthSid",D,P)
subcount = sig(adv,"GetSidSubAuthorityCount",c.POINTER(c.c_ubyte),P)
subauth = sig(adv,"GetSidSubAuthority",c.POINTER(D),P,D)
restrict = sig(adv,"CreateRestrictedToken",w.BOOL,H,D,D,P,D,P,D,P,c.POINTER(H))
create = sig(adv,"CreateProcessAsUserW",w.BOOL,H,w.LPCWSTR,w.LPWSTR,P,P,w.BOOL,D,P,w.LPCWSTR,c.POINTER(STARTUPINFO),c.POINTER(PROCESS_INFORMATION))
wait = sig(ker,"WaitForSingleObject",D,H,D)
exitcode = sig(ker,"GetExitCodeProcess",w.BOOL,H,c.POINTER(D))
isadmin = sig(shell,"IsUserAnAdmin",w.BOOL)

def check(ok):
    if not ok:
        raise c.WinError(c.get_last_error())

def sid(value):
    p = P()
    check(convert(value,c.byref(p)))
    return p

def info(token, cls):
    n=D()
    get_info(token,cls,None,0,c.byref(n))
    if not n.value:
        raise c.WinError(c.get_last_error())
    buf=c.create_string_buffer(n.value)
    check(get_info(token,cls,buf,n.value,c.byref(n)))
    return buf

def integrity(token):
    b=info(token,25)  # TokenIntegrityLevel, TOKEN_MANDATORY_LABEL
    s=c.cast(b,c.POINTER(SID_ATTR)).contents.Sid
    return int(subauth(s,subcount(s)[0]-1)[0])

def status():
    t=H()
    check(open_token(current(),0x0008,c.byref(t))) # TOKEN_QUERY
    try:
        return {"administrator":bool(isadmin()),"integrity_rid":integrity(t)}
    finally:
        close(t)

def safe():
    s=status()
    return not s["administrator"] and s["integrity_rid"] <= 0x2000

def launch():
    """Only launches the installed bridge.py serve; no request supplied args."""
    base=Path(__file__).resolve().parent
    python=Path(sys.executable).resolve()
    script=base/"bridge.py"
    source=H()
    restricted=H()
    admin_sid=P()
    medium_sid=P()
    pi=PROCESS_INFORMATION()
    try:
        # TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT
        check(open_token(current(),0x008B,c.byref(source)))
        admin_sid=sid("S-1-5-32-544")
        deny=SID_ATTR(admin_sid,0)
        # DISABLE_MAX_PRIVILEGE; SID deny-only. Never inherit the admin token.
        check(restrict(source,0x1,1,c.byref(deny),0,None,0,None,c.byref(restricted)))
        medium_sid=sid("S-1-16-8192")
        label=SID_ATTR(medium_sid,0x20)  # SE_GROUP_INTEGRITY
        check(set_info(restricted,25,c.byref(label),c.sizeof(label)+len_sid(medium_sid)))
        if integrity(restricted)>0x2000:
            raise RuntimeError("Restricted token integrity verification failed")
        si=STARTUPINFO()
        si.cb=c.sizeof(si)
        cmd=c.create_unicode_buffer(subprocess.list2cmdline([str(python),"-E","-s",str(script),"serve"]))
        # CREATE_NO_WINDOW. No inherited handles; same user profile, fixed executable.
        check(create(restricted,str(python),cmd,None,None,False,0x08000000,None,str(base),c.byref(si),c.byref(pi)))
        # Detect early failure instead of declaring readiness just from creation.
        result=wait(pi.hProcess,2000)
        if result==0:
            code=D()
            check(exitcode(pi.hProcess,c.byref(code)))
            raise RuntimeError(f"Bridge exited early ({code.value}); check startup.log")
        if result!=258:
            raise RuntimeError("Could not verify child process")
        return int(pi.dwProcessId)
    finally:
        for h in (pi.hThread,pi.hProcess,restricted,source):
            if h: close(h)
        for p in (medium_sid,admin_sid):
            if p: localfree(p)

if __name__=="__main__":
    try:
        if len(sys.argv)!=1:
            raise RuntimeError("Launcher takes no parameters")
        print("Restricted bridge PID:",launch())
    except Exception as exc:
        sys.exit("Restricted launch failed: "+str(exc))
