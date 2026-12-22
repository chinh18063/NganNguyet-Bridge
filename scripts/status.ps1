$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$os = Get-CimInstance Win32_OperatingSystem
$cpu = @(Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors)
$gpu = @(Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion)
$disk = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, Size, FreeSpace)
[ordered]@{
  windows = $os.Caption
  ram_total_mib = [math]::Round($os.TotalVisibleMemorySize / 1024)
  ram_free_mib = [math]::Round($os.FreePhysicalMemory / 1024)
  cpu = $cpu
  gpu = $gpu
  disk = $disk
} | ConvertTo-Json -Depth 5 -Compress
