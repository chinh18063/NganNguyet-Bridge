# NN Remote Recovery — installation and acceptance (draft)

This independent recovery helper uses Windows PowerShell and built-in Windows APIs only. It does not install another remote-control agent, open ports, change AnyDesk permissions or disable security software. The existing signed Bridge update and local approval mechanism remains unchanged.

## One-time setup on an authorized Windows PC
1. Review scripts/anydesk-recovery.ps1 at the exact reviewed commit. Verify the source and save it locally. Do not run code directly from a URL or bypass execution policy.
2. From an approved administrator session, copy the reviewed file into a dedicated administrator-writable folder under Program Files (e.g. C:\Program Files\NN Recovery). Preserve the default access control. Use your organization's script signing and execution policy; stop if blocked.
3. In TRIGGERcmd configure four separate fixed commands with no user parameters. Use the full path to Windows PowerShell and the reviewed script; do not allow arbitrary PowerShell commands. Run Status and WakeDisplay in the logged-in user's foreground session. Configure RestartAnyDesk and RestartPC only if authorized and if the existing agent identity has the required Windows permissions; do not elevate automatically or change ACLs to make these commands work.

Example command lines (adjust paths to the installed location):
```
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -File "C:\Program Files\NN Recovery\anydesk-recovery.ps1" -Action Status
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -File "C:\Program Files\NN Recovery\anydesk-recovery.ps1" -Action WakeDisplay
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -File "C:\Program Files\NN Recovery\anydesk-recovery.ps1" -Action RestartAnyDesk
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -File "C:\Program Files\NN Recovery\anydesk-recovery.ps1" -Action RestartPC
```

Suggested command names: NN Recovery Status, NN Wake Display, NN Restart AnyDesk, NN Restart PC. Enable command output if supported. Reboot only after explicit operator approval for that operation and after work has been saved. Do not schedule automatic reboots or restart loops. Use only an approved authenticated account. Restrict who can trigger commands.

## Acceptance tests (not yet executed on Windows)
- Status returns JSON and reports AnyDesk service, process sessions, graphics and monitor activity. Missing WMI data is not proof of a disconnected monitor.
- WakeDisplay rejects session 0; a successful API return is a request only. Confirm physical display and AnyDesk video.
- RestartAnyDesk reports a running service within its wait period; verify AnyDesk video separately. Missing service or insufficient permissions must fail without bypass.
- RestartPC uses a non-forced Windows restart request. Confirm reconnect, new boot time, AnyDesk and Bridge availability after restart. Unsaved applications may block reboot.
- Validate that arguments outside the fixed action set are rejected and no secrets or screen images are returned.

## Deployment limitation
The helper is intentionally separate from the existing release ZIP allowlist. Publishing a source file does not install it. Existing Manager Sync cannot register new remote commands or run this script. A locally authorized one-time installation and configuration are required before the rescue commands are remotely callable. Do not modify the signed update bootstrap or automatically grant new permissions. No production deployment or Windows validation is claimed.
