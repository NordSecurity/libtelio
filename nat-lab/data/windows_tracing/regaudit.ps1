# Audits every access to the registry keys of the WireGuard / Wintun adapters,
# so the Security event log records which process created, read, changed or
# deleted them.
#
#   regaudit.ps1 -Action Start -OutDir <dir>
#   regaudit.ps1 -Action Stop  -OutDir <dir>
#
# Stop restores the original audit settings and leaves in <dir>:
#   regaudit.csv  - one row per audit event (process, key, access, old/new value)
#   regaudit.evtx - the same events, for Event Viewer
#   tasklist.csv  - services per PID, to tell apart the svchost.exe entries
# 4660 (key deleted) has no key name; match it to 4656 by Pid and Handle.
param(
    [Parameter(Mandatory = $true)][ValidateSet('Start', 'Stop')][string]$Action,
    [Parameter(Mandatory = $true)][string]$OutDir
)
$ErrorActionPreference = 'Stop'

# Relative to HKLM. Keys missing at Start are skipped. A key deleted during the
# test loses its audit settings when re-created, so keys which come and go with
# the adapter (Enum\SWD\WireGuard, Enum\SWD\Wintun) are audited via their parent.
$Keys = @(
    'SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}',
    'SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}',
    'SYSTEM\CurrentControlSet\Control\NetworkSetup2\Interfaces',
    'SYSTEM\CurrentControlSet\Control\DeviceClasses\{cac88484-7515-4c03-82e6-71a87abac361}',
    'SYSTEM\CurrentControlSet\Enum\SWD',
    'SYSTEM\CurrentControlSet\Services\WireGuard',
    'SYSTEM\CurrentControlSet\Services\Wintun',
    'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces',
    'SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces',
    'SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces',
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles'
)

# Everyone, all key rights, success and failure, inherited by subkeys (so
# adapter subkeys created during the test are audited too). Reads make most of
# the events; '(AU;CISAFA;SDKW;;;WD)' audits only writes and deletes.
$Ace = '(AU;CISAFA;KA;;;WD)'
# "Object Access > Registry" audit subcategory, by GUID to not depend on the
# system language.
$RegistrySubcategory = '{0CCE921E-69AE-11D9-BED3-505054503030}'
$EventIds = 4656, 4657, 4660, 4663
$StatePath = Join-Path $OutDir 'regaudit-state.json'

$Accesses = @{
    '%%1537' = 'DELETE'; '%%1538' = 'READ_CONTROL'; '%%1539' = 'WRITE_DAC'
    '%%1540' = 'WRITE_OWNER'; '%%1541' = 'SYNCHRONIZE'; '%%1542' = 'ACCESS_SYS_SEC'
    '%%4432' = 'QueryValue'; '%%4433' = 'SetValue'; '%%4434' = 'CreateSubKey'
    '%%4435' = 'EnumerateSubKeys'; '%%4436' = 'Notify'; '%%4437' = 'CreateLink'
    '%%1904' = 'ValueCreated'; '%%1905' = 'ValueModified'; '%%1906' = 'ValueDeleted'
}

# RegistryKey.SetAccessControl persists through a key handle, which needs write
# access that Administrators lack on keys like Enum\SWD. Persisting by name goes
# through SetNamedSecurityInfo, which needs only SeSecurityPrivilege for the
# SACL, and .NET enables that on demand.
Add-Type -TypeDefinition @'
using System;
using System.Security.AccessControl;
using System.Security.Principal;

public class NatlabRegistrySacl : NativeObjectSecurity
{
    public NatlabRegistrySacl(string name)
        : base(true, ResourceType.RegistryKey, name, AccessControlSections.Audit) { }

    public string Sddl
    {
        get { return GetSecurityDescriptorSddlForm(AccessControlSections.Audit); }
        set { SetSecurityDescriptorSddlForm(value, AccessControlSections.Audit); }
    }

    public void Save(string name) { Persist(name, AccessControlSections.Audit); }

    public override Type AccessRightType { get { return typeof(RegistryRights); } }
    public override Type AccessRuleType { get { return typeof(RegistryAccessRule); } }
    public override Type AuditRuleType { get { return typeof(RegistryAuditRule); } }

    public override AccessRule AccessRuleFactory(IdentityReference identity, int mask,
        bool isInherited, InheritanceFlags inheritance, PropagationFlags propagation,
        AccessControlType type)
    {
        return new RegistryAccessRule(identity, (RegistryRights)mask, inheritance, propagation, type);
    }

    public override AuditRule AuditRuleFactory(IdentityReference identity, int mask,
        bool isInherited, InheritanceFlags inheritance, PropagationFlags propagation,
        AuditFlags flags)
    {
        return new RegistryAuditRule(identity, (RegistryRights)mask, inheritance, propagation, flags);
    }
}
'@

function Get-KeySacl([string]$Key) {
    return (New-Object NatlabRegistrySacl "MACHINE\$Key").Sddl
}

function Set-KeySacl([string]$Key, [string]$Sddl) {
    $sacl = New-Object NatlabRegistrySacl "MACHINE\$Key"
    $sacl.Sddl = $Sddl
    $sacl.Save("MACHINE\$Key")
}

function Restore-Audit {
    if (-not (Test-Path $StatePath)) { return }
    $state = Get-Content $StatePath -Raw | ConvertFrom-Json
    foreach ($entry in $state.Saved.PSObject.Properties) {
        if (-not (Test-Path "Registry::HKEY_LOCAL_MACHINE\$($entry.Name)")) { continue }
        $original = if ($entry.Value) { $entry.Value } else { 'S:' }
        Set-KeySacl $entry.Name $original
    }
    $success = if ($state.Policy -match 'Success') { 'enable' } else { 'disable' }
    $failure = if ($state.Policy -match 'Failure') { 'enable' } else { 'disable' }
    auditpol.exe /set /subcategory:$RegistrySubcategory /success:$success /failure:$failure | Out-Null
    Remove-Item $StatePath -Force
}

function Start-Audit {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    # Left behind by a run which never got to Stop.
    Restore-Audit

    $policy = (auditpol.exe /get /subcategory:$RegistrySubcategory /r | ConvertFrom-Csv).'Inclusion Setting'
    $state = [ordered]@{ Start = (Get-Date).ToString('o'); Policy = $policy; Saved = [ordered]@{} }
    try {
        auditpol.exe /set /subcategory:$RegistrySubcategory /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol.exe failed with $LASTEXITCODE" }
        # 256 MB, so the events of a whole test fit.
        wevtutil.exe sl Security /ms:268435456

        foreach ($key in $Keys) {
            if (-not (Test-Path "Registry::HKEY_LOCAL_MACHINE\$key")) {
                Write-Output "Not auditing missing key HKLM\$key"
                continue
            }
            $original = Get-KeySacl $key
            # Record before changing, so Restore-Audit undoes a partial Start.
            $state.Saved[$key] = $original
            Set-KeySacl $key $(if ($original) { $original + $Ace } else { "S:$Ace" })
        }
    } finally {
        $state | ConvertTo-Json | Set-Content $StatePath
    }
}

function Get-EventField($Data, [string]$Name) {
    $field = $Data | Where-Object { $_.Name -eq $Name }
    if ($null -eq $field) { return '' }
    $value = [string]$field.'#text'
    foreach ($code in [regex]::Matches($value, '%%\d+')) {
        if ($Accesses.ContainsKey($code.Value)) {
            $value = $value.Replace($code.Value, $Accesses[$code.Value])
        }
    }
    return ($value -replace '\s+', ' ').Trim()
}

function Stop-Audit {
    if (-not (Test-Path $StatePath)) { throw "Audit was not started: $StatePath is missing" }
    $state = Get-Content $StatePath -Raw | ConvertFrom-Json
    try {
        tasklist.exe /svc /fo csv | Set-Content (Join-Path $OutDir 'tasklist.csv')

        $start = [datetime]::Parse($state.Start)
        $ids = ($EventIds | ForEach-Object { "EventID=$_" }) -join ' or '
        $since = $start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $query = "*[System[($ids) and TimeCreated[@SystemTime>='$since']]]"
        wevtutil.exe epl Security (Join-Path $OutDir 'regaudit.evtx') "/q:$query" /ow:true

        $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $EventIds; StartTime = $start } -ErrorAction SilentlyContinue
        $rows = foreach ($record in ($events | Sort-Object RecordId)) {
            $data = ([xml]$record.ToXml()).Event.EventData.Data
            $processId = Get-EventField $data 'ProcessId'
            [pscustomobject]@{
                Time      = $record.TimeCreated.ToString('HH:mm:ss.fff')
                EventId   = $record.Id
                Process   = Get-EventField $data 'ProcessName'
                Pid       = $(if ($processId) { [Convert]::ToInt64($processId, 16) } else { '' })
                User      = Get-EventField $data 'SubjectUserName'
                Key       = Get-EventField $data 'ObjectName'
                Access    = (Get-EventField $data 'AccessList') + (Get-EventField $data 'OperationType')
                Value     = Get-EventField $data 'ObjectValueName'
                OldValue  = Get-EventField $data 'OldValue'
                NewValue  = Get-EventField $data 'NewValue'
                Handle    = Get-EventField $data 'HandleId'
                Result    = $record.KeywordsDisplayNames -join ' '
            }
        }
        $rows | Export-Csv -NoTypeInformation (Join-Path $OutDir 'regaudit.csv')
        Write-Output "Collected $(@($rows).Count) registry audit events"
    } finally {
        Restore-Audit
    }
}

if ($Action -eq 'Start') { Start-Audit } else { Stop-Audit }
