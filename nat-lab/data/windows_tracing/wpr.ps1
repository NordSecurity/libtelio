# Records registry, Plug and Play and NDIS activity with call stacks using the
# Windows Performance Recorder built into Windows, to show why the WireGuard
# adapter is removed and by which code path.
#
#   wpr.ps1 -Action Start -OutDir <dir>   # expects wireguard.wprp next to it
#   wpr.ps1 -Action Stop  -OutDir <dir>
#
# Stop leaves wpr.etl in <dir>; open it in Windows Performance Analyzer (Registry,
# Generic Events and Stacks views).
param(
    [Parameter(Mandatory = $true)][ValidateSet('Start', 'Stop')][string]$Action,
    [Parameter(Mandatory = $true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'

# Memory mode keeps only the most recent events in a circular buffer, which may
# no longer hold the start of a long test. File mode keeps the whole test, but
# makes the .etl hundreds of MB.
$FileMode = $false
$WprProfile = Join-Path $PSScriptRoot 'wireguard.wprp'
$Etl = Join-Path $OutDir 'wpr.etl'

function Invoke-Wpr {
    & wpr.exe @args
    if ($LASTEXITCODE -ne 0) { throw "wpr.exe $args failed with $LASTEXITCODE" }
}

if ($Action -eq 'Start') {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    # Left behind by a run which never got to Stop. Fails when there is none, and
    # stderr of a native command would be terminating with 'Stop'.
    $ErrorActionPreference = 'SilentlyContinue'
    & wpr.exe -cancel *> $null
    $ErrorActionPreference = 'Stop'
    $mode = if ($FileMode) { @('-filemode') } else { @() }
    Invoke-Wpr -start Registry -start "$WprProfile!NatlabWireGuard" @mode
} else {
    Remove-Item $Etl -Force -ErrorAction SilentlyContinue
    Invoke-Wpr -stop $Etl -skipPdbGen
    Write-Output "Saved $Etl ($([math]::Round((Get-Item $Etl).Length / 1MB)) MB)"
}
