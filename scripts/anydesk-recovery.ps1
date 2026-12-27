# Fixed-scope Windows recovery helper. Run only on an authorized PC.
# WakeDisplay must run in the interactive user's session, not session 0.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidateSet('Status','WakeDisplay','RestartAnyDesk','RestartPC')][string]$Action)
$ErrorActionPreference = 'Stop'
$sessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
function Get-RecoveryStatus {
    $svc = Get-Service -Name 'AnyDesk' -ErrorAction SilentlyContinue
    $procs = @(Get-Process -Name 'AnyDesk' -ErrorAction SilentlyContinue | ForEach-Object {
        @{ id = $_.Id; session = $_.SessionId }
    })
    $monitors = @(Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue | ForEach-Object {
        @{ active = $_.Active }
    })
    $gpu = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object {
        @{ name = $_.Name; status = $_.Status; driver = $_.DriverVersion }
    })
    [ordered]@{ session = $sessionId; anydesk_service = $(if($svc){[string]$svc.Status}else{'not_found'}); processes = $procs; monitors = $monitors; graphics = $gpu }
}
try {
    switch ($Action) {
        'Status' { $result = Get-RecoveryStatus }
        'WakeDisplay' {
            if ($sessionId -eq 0) { throw 'Interactive user session required; session 0 cannot wake the user display reliably.' }
            Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class NNDisplayWake {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern uint SetThreadExecutionState(uint flags);
}
'@
            # ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED; one-shot reset of idle timers.
            $ret = [NNDisplayWake]::SetThreadExecutionState([uint32]3)
            if ($ret -eq 0) { throw 'SetThreadExecutionState failed.' }
            $result = @{ state='wake_requested'; verified_screen_on=$false; status=(Get-RecoveryStatus) }
        }
        'RestartPC' {
            # No forced application shutdown. An application may block the restart.
            $shutdown = Join-Path ([Environment]::SystemDirectory) 'shutdown.exe'
            & $shutdown /r /t 0
            if ($LASTEXITCODE -ne 0) { throw "Windows restart request rejected: $LASTEXITCODE" }
            $result = @{ state='restart_requested'; verified_reboot=$false }
        }
        'RestartAnyDesk' {
            $svc = Get-Service -Name 'AnyDesk' -ErrorAction Stop
            $before = [string]$svc.Status
            # No forced stop, no process killing, no elevation attempt, no config edits.
            if ($svc.Status -eq 'Stopped') { Start-Service -Name 'AnyDesk' }
            elseif ($svc.Status -eq 'Running') { Restart-Service -Name 'AnyDesk' }
            else { throw "Service transitional state: $before" }
            $svc = Get-Service -Name 'AnyDesk'
            $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(20))
            $result = @{ state='service_running'; before=$before; verified_image=$false; status=(Get-RecoveryStatus) }
        }
    }
    @{ ok=$true; action=$Action; result=$result } | ConvertTo-Json -Depth 7 -Compress
    exit 0
} catch {
    @{ ok=$false; action=$Action; error=$_.Exception.Message; session=$sessionId } | ConvertTo-Json -Compress
    exit 1
}
