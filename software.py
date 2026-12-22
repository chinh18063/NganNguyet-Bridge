"""Fixed WinGet package IDs; no arbitrary installer/URL/shell."""
import os, shutil, subprocess, sys
from pathlib import Path
PACKAGES={"git":"Git.Git","ollama":"Ollama.Ollama"}
def inventory():
    return {"python":sys.version.split()[0],"git_in_path":bool(shutil.which("git")),"ollama_in_path":bool(shutil.which("ollama")),"winget_in_path":bool(shutil.which("winget")),"docker_in_path":bool(shutil.which("docker")),"auto_install_allowlist":PACKAGES,"other_tools":"Docker, PAD, n8n: detect separately; no automatic admin install"}
def command(name,operation):
    if name not in PACKAGES:raise ValueError("Package not allowed")
    if operation not in ("list","install","show"):raise ValueError("Invalid operation")
    # Use Windows app execution alias registered for the current user, not PATH-supplied arbitrary binary.
    path=Path(os.environ["LOCALAPPDATA"])/"Microsoft/WindowsApps/winget.exe"
    if not path.exists():raise RuntimeError("WinGet app installer missing or disabled")
    args=[str(path),operation,"--id",PACKAGES[name],"--exact","--source","winget","--disable-interactivity"]
    if operation=="install": args+=["--scope","user","--architecture","x64"]
    return args
def install(name,ask=input,run=subprocess.run):
    if os.name!="nt":raise RuntimeError("Windows required")
    if name not in PACKAGES:raise ValueError("Package not allowed")
    # Check for existing executable and installed package. Never upgrade automatically.
    if shutil.which(name):return {"state":"present","package":PACKAGES[name]}
    existing=run(command(name,"list"),capture_output=True,timeout=90)
    if existing.returncode==0:return {"state":"present_or_listed","package":PACKAGES[name]}
    if existing.returncode & 0xffffffff != 0x8A150014:raise RuntimeError("WinGet list indeterminate; no install")
    shown=run(command(name,"show"),timeout=90)
    if shown.returncode!=0:raise RuntimeError("Package lookup failed")
    # WinGet checks package source and installer integrity; no hash override or auto agreement flag.
    if ask("Install "+PACKAGES[name]+" from WinGet, user scope x64? Type INSTALL: ")!="INSTALL":return {"state":"cancelled"}
    result=run(command(name,"install"),timeout=900)
    if result.returncode:raise RuntimeError("WinGet install failed: "+str(result.returncode))
    check=run(command(name,"list"),capture_output=True,timeout=90)
    return {"state":"installed_verified" if check.returncode==0 else "installer_returned_success_verification_unknown","package":PACKAGES[name]}
