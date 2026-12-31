$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
function Send-Lac($o) { '##LAC##' + ($o | ConvertTo-Json -Compress -Depth 6) }
$session = $null
try {
  $opt = New-CimSessionOption -Protocol Dcom
  $session = New-CimSession -ComputerName $env:LAC_TARGET -SessionOption $opt -OperationTimeoutSec 8
  $errors = New-Object 'System.Collections.Generic.List[string]'
  function Q($class, $filter) {
    $p = @{ CimSession = $session; ClassName = $class; OperationTimeoutSec = 8 }
    if ($filter) { $p.Filter = $filter }
    Get-CimInstance @p
  }
  function Try-Q($name, [scriptblock]$body) {
    try { & $body } catch { $errors.Add("${name}: $($_.Exception.Message)") }
  }
  $os = Q 'Win32_OperatingSystem'
  $cs = Q 'Win32_ComputerSystem'
  $cores = [math]::Max(1, [int]$cs.NumberOfLogicalProcessors)
  $cpuRows = Try-Q 'cpu' { Q 'Win32_PerfFormattedData_PerfOS_Processor' "Name='_Total'" }
  $cpu = if ($cpuRows) { [double]$cpuRows.PercentProcessorTime } else { $null }
  $disk = Try-Q 'disk' { Q 'Win32_PerfFormattedData_PerfDisk_PhysicalDisk' "Name='_Total'" }
  $volumes = Try-Q 'volumes' {
    Q 'Win32_LogicalDisk' 'DriveType=3' | ForEach-Object {
      @{ name = $_.DeviceID; size = [uint64]$_.Size; free = [uint64]$_.FreeSpace } }
  }
  $nics = Try-Q 'network' {
    Q 'Win32_PerfFormattedData_Tcpip_NetworkInterface' | ForEach-Object {
      @{ name = $_.Name; rx_bps = [uint64]$_.BytesReceivedPersec
         tx_bps = [uint64]$_.BytesSentPersec; link_bits = [uint64]$_.CurrentBandwidth } }
  }
  $procs = Try-Q 'processes' {
    Q 'Win32_PerfFormattedData_PerfProc_Process' |
      Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' } |
      ForEach-Object {
        @{ pid = [uint32]$_.IDProcess; name = ($_.Name -replace '#\d+$', '')
           cpu = if ($null -ne $_.PercentProcessorTime) { [math]::Round($_.PercentProcessorTime / $cores, 1) } else { $null }
           mem = [uint64]$_.WorkingSetPrivate; io_bps = [uint64]$_.IODataBytesPersec } }
  }
  $active = $null; $read = $null; $write = $null
  if ($disk) {
    $active = [math]::Max(0, [math]::Min(100, 100 - [double]$disk.PercentIdleTime))
    $read = [uint64]$disk.DiskReadBytesPersec
    $write = [uint64]$disk.DiskWriteBytesPersec
  }
  $info = Try-Q 'info' {
    $query = "SELECT * FROM Win32_Process WHERE Name='explorer.exe' OR Name='LogonUI.exe'"
    $shells = @(Get-CimInstance -CimSession $session -Query $query -OperationTimeoutSec 8)
    $lockedIds = @($shells | Where-Object { $_.Name -eq 'LogonUI.exe' } | ForEach-Object { $_.SessionId })
    $users = @($shells | Where-Object { $_.Name -eq 'explorer.exe' } |
      Sort-Object SessionId -Unique | ForEach-Object {
        $owner = Invoke-CimMethod -CimSession $session -InputObject $_ -MethodName GetOwner -OperationTimeoutSec 8
        if ($owner.User) {
          @{ user = "$($owner.Domain)\$($owner.User)"; session_id = [uint32]$_.SessionId
             locked = [bool]($lockedIds -contains $_.SessionId) }
        }
      })
    $battery = Q 'Win32_Battery' | Select-Object -First 1
    $charge = $null
    if ($battery) { $charge = [int][math]::Min(100, $battery.EstimatedChargeRemaining) }
    @{
      os = [string]$os.Caption
      model = "$($cs.Manufacturer) $($cs.Model)".Trim()
      uptime_min = [uint64][math]::Max(0, ($os.LocalDateTime - $os.LastBootUpTime).TotalMinutes)
      battery = $charge
      sessions = @($users | Where-Object { $_ })
    }
  }
  Send-Lac @{ data = @{
    cpu = $cpu
    mem_total_kb = [uint64]$os.TotalVisibleMemorySize
    mem_free_kb = [uint64]$os.FreePhysicalMemory
    disk_active = $active; disk_read_bps = $read; disk_write_bps = $write
    volumes = @($volumes | Where-Object { $_ })
    nics = @($nics | Where-Object { $_ })
    processes = @($procs | Where-Object { $_ })
    errors = $errors.ToArray()
    info = $info
  } }
} catch {
  Send-Lac @{ error = $_.Exception.Message }
} finally {
  if ($session) { Remove-CimSession $session }
}
