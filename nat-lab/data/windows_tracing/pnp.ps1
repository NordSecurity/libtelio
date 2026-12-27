# Collects the Plug and Play side of the adapter lifecycle: device configure /
# start / removal events, driver installs, service changes and network profile
# changes, plus snapshots of the WireGuard / Wintun devices.
#
#   pnp.ps1 -Action Start -OutDir <dir>
#   pnp.ps1 -Action Stop  -OutDir <dir>
#
# Stop restores the event log settings and leaves in <dir>:
#   pnp-events.csv  - events of $Logs since Start, in time order
#   pnp-devices.txt - WireGuard / Wintun / network devices at Start and at Stop,
#                     not present ones included, with arrival and removal times
# The matching driver install details are in setupapi.dev.log, which is
# collected together with the tcli logs.
param(
    [Parameter(Mandatory = $true)][ValidateSet('Start', 'Stop')][string]$Action,
    [Parameter(Mandatory = $true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'

# Logs missing on the VM are skipped, disabled ones are enabled for the test.
$Logs = @(
    'System',
    'Microsoft-Windows-Kernel-PnP/Configuration',
    'Microsoft-Windows-UserPnp/DeviceInstall',
    'Microsoft-Windows-DeviceSetupManager/Admin',
    'Microsoft-Windows-DeviceSetupManager/Operational',
    'Microsoft-Windows-NDIS/Operational',
    'Microsoft-Windows-NetworkProfile/Operational'
)
$DeviceProperties = @(
    'DEVPKEY_Device_LastArrivalDate',
    'DEVPKEY_Device_LastRemovalDate',
    'DEVPKEY_Device_InstallDate',
    'DEVPKEY_Device_DriverVersion'
)
$StatePath = Join-Path $OutDir 'pnp-state.json'
$DevicesPath = Join-Path $OutDir 'pnp-devices.txt'

function Write-Devices([string]$Title) {
    $devices = Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
        $_.InstanceId -match '^SWD\\(WireGuard|Wintun)\\' -or $_.Class -eq 'Net'
    }
    $rows = foreach ($device in $devices) {
        $values = Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName $DeviceProperties -ErrorAction SilentlyContinue
        $row = [ordered]@{
            InstanceId = $device.InstanceId
            Name       = $device.FriendlyName
            Present    = $device.Present
            Status     = $device.Status
            Problem    = $device.Problem
        }
        foreach ($value in $values) { $row[$value.KeyName -replace '^DEVPKEY_Device_', ''] = $value.Data }
        [pscustomobject]$row
    }
    "=== $Title $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')) ===" | Add-Content $DevicesPath
    $rows | Format-List | Out-String -Width 4096 | Add-Content $DevicesPath
}

function Restore-Logs {
    if (-not (Test-Path $StatePath)) { return }
    $state = Get-Content $StatePath -Raw | ConvertFrom-Json
    foreach ($name in $state.Enabled) {
        $log = Get-WinEvent -ListLog $name -ErrorAction SilentlyContinue
        if ($log -and $log.IsEnabled) {
            $log.IsEnabled = $false
            $log.SaveChanges()
        }
    }
    Remove-Item $StatePath -Force
}

function Start-Pnp {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    # Left behind by a run which never got to Stop.
    Restore-Logs

    $state = [ordered]@{ Start = (Get-Date).ToString('o'); Enabled = @() }
    try {
        foreach ($name in $Logs) {
            $log = Get-WinEvent -ListLog $name -ErrorAction SilentlyContinue
            if (-not $log) {
                Write-Output "Not collecting missing log $name"
            } elseif (-not $log.IsEnabled) {
                $log.IsEnabled = $true
                $log.SaveChanges()
                $state.Enabled += $name
            }
        }
    } finally {
        $state | ConvertTo-Json | Set-Content $StatePath
    }
    Remove-Item $DevicesPath -Force -ErrorAction SilentlyContinue
    Write-Devices 'Start'
}

function Stop-Pnp {
    if (-not (Test-Path $StatePath)) { throw "PnP collection was not started: $StatePath is missing" }
    try {
        Write-Devices 'Stop'

        $start = [datetime]::Parse((Get-Content $StatePath -Raw | ConvertFrom-Json).Start)
        $rows = foreach ($name in $Logs) {
            Get-WinEvent -FilterHashtable @{ LogName = $name; StartTime = $start } -ErrorAction SilentlyContinue |
                ForEach-Object {
                    [pscustomobject]@{
                        TimeCreated = $_.TimeCreated
                        Log         = $name
                        Provider    = $_.ProviderName
                        EventId     = $_.Id
                        Level       = $_.LevelDisplayName
                        Pid         = $_.ProcessId
                        Message     = ([string]$_.Message -replace '\s+', ' ').Trim()
                    }
                }
        }
        $rows | Sort-Object TimeCreated |
            Select-Object @{ n = 'Time'; e = { $_.TimeCreated.ToString('HH:mm:ss.fff') } }, Log, Provider, EventId, Level, Pid, Message |
            Export-Csv -NoTypeInformation (Join-Path $OutDir 'pnp-events.csv')
        Write-Output "Collected $(@($rows).Count) PnP related events"
    } finally {
        Restore-Logs
    }
}

if ($Action -eq 'Start') { Start-Pnp } else { Stop-Pnp }
