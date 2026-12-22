"""One-time initial installation. Separate from existing Bridge installations."""
import os, pathlib, shutil, subprocess, sys, webbrowser
import updater, win_token
VERSION="1.4.2"

def main():
    if os.name!="nt" or not win_token.safe():raise RuntimeError("Normal Windows user required")
    src=pathlib.Path(__file__).resolve().parent
    root=pathlib.Path(os.environ["LOCALAPPDATA"])/"NganNguyetBridge14"
    if root.exists():raise RuntimeError("Already installed or partial install; use START.cmd or review README")
    root.mkdir()
    for name in ("manager.py","updater.py","software.py","win_token.py","verify_release.ps1","README.md","START.cmd","STOP.cmd","MAINTENANCE.cmd","APPROVE.cmd"):
        shutil.copyfile(src/name,root/name)
    (root/"updates").mkdir();(root/"versions").mkdir()
    ver=root/"versions"/VERSION;ver.mkdir()
    for name in sorted(updater.FILES):
        dest=ver/name;dest.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(src/name,dest)
    updater.write_json(root/"release-policy.json",{"enabled":True,"manifest_url":"https://raw.githubusercontent.com/chinh18063/NganNguyet-Bridge/main/release/manifest.json","public_key_xml":"<RSAKeyValue><Modulus>wU8G5CaSUtM3mDFDvn/8ZI0g1ACJFM+dj3qxaYJiSYoY+Oh4kieeWXQqpsk8x4M20dfcGRR8Qnq3lSAH6QuliMtS7tad1NVNs5iraTjeLuoka+xoUqZ8VM2iPpycDOldNUkNwp3pJ5SwbX7iiwX3nBGjEaXIivo6tLwFL0L0S2HKoYY7WgGs75zVVps0z/f+nhubNTTRvPP1alXZxhJuyJUxKqGl7L6d9ki3Gy/7mj5283VLK6odhNoet6LpiLEQyFTVO/8Xs0IROSYIwGx+RkKHXoPp68/hOOkoUOvJEBTv3OOIwych9Yta3+Y0f5OylXYWq0lJNCATd7IbRde6uNAiNDthvCd+NsXDYk520az45Iti2xMRnKEtEW441h3Z0kGcy53dT8jH5zwUeDRgH01JOCgVmGinfPXsWw92Pap+QrwgppjmxjP1SKCKTvIsidb19CxLm7x+GGHMJ6K4Z4XxNUFi1Yop2wCcTNWydbmCfarngW4vzDBhwteRBu8x</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"})
    updater.write_json(root/"active.json",{"version":VERSION})
    python=pathlib.Path(sys.executable).resolve()
    (root/"python-path.txt").write_text(str(python)+"\n",encoding="utf-8")
    env=os.environ.copy();env["NN_DATA_DIR"]=str(root/"data");env["NN_MANAGER_ROOT"]=str(root)
    subprocess.run([str(python),"-E","-s",str(ver/"bridge.py"),"init"],env=env,check=True)
    (root/"data/inbox/sample.csv").write_text("Tram,Thuc_te_A,Dinh_muc_A\nMau_A,120,250\nMau_B,80,250\nMau_C,200,400\n",encoding="utf-8-sig")
    import excel_tasks
    excel_tasks.write_xlsx(root/"data/inbox/sample_imax.xlsx",[
        ["Tram","Imax_A","Dinh_muc_A","So_huu"],["Mau_A",120,250,"Dien luc"],["Mau_B",260,250,"Khach hang"],["Mau_C",200,400,"Dien luc"]])
    subprocess.run([str(python),"-E","-s",str(root/"manager.py"),"background"],check=True)
    if input("Start automatically at Windows login? Type YES: ")=="YES":
        startup=pathlib.Path(os.environ["APPDATA"])/"Microsoft/Windows/Start Menu/Programs/Startup"/"NganNguyetBridge14.cmd"
        if startup.exists():raise RuntimeError("Existing startup entry; not overwritten")
        pw=python.with_name("pythonw.exe")
        if not pw.is_file():pw=python
        quote=lambda x:'"'+str(x).replace("%","%%")+'"'
        startup.write_text('@echo off\nstart "" '+quote(pw)+' -E -s '+quote(root/"manager.py")+' background\n',encoding="utf-8")
    clip=pathlib.Path(os.environ["SystemRoot"])/"System32/clip.exe"
    try:
        subprocess.run([str(clip)],input=(root/"data/ui.key").read_text().strip().encode("ascii"),check=True)
        print("Dashboard key copied locally. Paste then clear clipboard.")
    except (OSError,subprocess.CalledProcessError):print("Use manager.py bridge ui-key locally.")
    print("Installed:",root)
    webbrowser.open("http://127.0.0.1:8768/ui")
if __name__=="__main__":
    try:main()
    except Exception as e:sys.exit("Install failed: "+str(e))
