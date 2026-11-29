<#
.SYNOPSIS
    End-to-end test of the GPO security settings, preference (registry, local users and groups, services) and advanced audit policy tools in a
    lab domain, with this computer as the Group Policy client.

.DESCRIPTION
    Starts the server in ReadWrite mode, pinned to the domain controller this computer uses for Group Policy, and talks MCP JSON-RPC to it
    over stdio (scripts/McpStdioClient.ps1). Creates a work OU below the seeded test OU and a GPO named admcp-e2e-sec-<time> linked to it,
    sets a user right, a security option, a restricted group, an account policy, two registry preferences (one a string with a space, which
    Set-GPPrefRegistryValue would cut), a local group, a local user and a service preference, and one advanced audit subcategory, and checks
    them in the server's own read tools and in the GPMC report. Restricted groups and the account policy are rolled back before the client sees
    them. Then it moves this computer into the work OU (ad_move_object), runs gpupdate until the settings are applied, changes the local group,
    user and service preferences once more (remove the member, delete the user, start the service) and waits for those, rolls everything back and
    waits until the computer has its previous values again, and removes everything with one ad_rollback_changes call for the server session.

    Only harmless settings reach the client: an extra group in SeTimeZonePrivilege, the number of cached logons (10 -> 11), two values under
    HKLM\Software\AdMcpE2EPref, auditing of the IPsec Driver subcategory, the seeded group in the local Remote Desktop Users group (then removed
    again), a local test account admcp-e2e-u that the test creates (changed, then deleted by the preference) and the Telephony service (TapiSrv:
    Disabled, then Manual and started). Preference results stay on a client after the GPO stops applying, so the test puts them back itself.
    Whatever happens, the computer is moved back to where it was and the values are put back or removed. Run on the lab management machine as an
    account that can create GPOs and move this computer.

.EXAMPLE
    .\Invoke-GpoSecurityTest.ps1 -ServerExe C:\ActiveDirectoryMCP\ActiveDirectoryMCP.exe -LabDomain corp.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$OuName = 'ActiveDirectoryMCP-Test',
    [string]$Group = 'admcp-g-level1',
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-gpo-security-test'),
    [int]$TimeoutSeconds = 180,
    [int]$ApplyTimeoutSeconds = 240
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\McpStdioClient.ps1')
Import-Module ActiveDirectory, GroupPolicy
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null
$securityCse = '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}'
$cacheKey = 'MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\CachedLogonsCount'
$winlogon = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
$prefKey = 'HKLM\Software\AdMcpE2EPref'
$prefPath = 'HKLM:\Software\AdMcpE2EPref'
$prefCse = '{B087BE9D-ED37-454F-AF9C-04291E351182}'
$auditCse = '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}'
$auditSub = '{0CCE9213-69AE-11D9-BED3-505054503030}'
$groupsCse = '{17D89FEC-5C44-4972-B12D-241CAEF74509}'
$servicesCse = '{91FBB303-0CD5-4055-BF42-E512A681B325}'
$rdu = 'S-1-5-32-555'
$localUser = 'admcp-e2e-u'
$service = 'TapiSrv'

function Check([string]$Name, [scriptblock]$Body) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $detail = & $Body
        $results.Add([pscustomobject]@{ Check = $Name; Result = 'PASS'; Ms = $sw.ElapsedMilliseconds; Detail = "$detail" })
    }
    catch {
        $results.Add([pscustomobject]@{ Check = $Name; Result = 'FAIL'; Ms = $sw.ElapsedMilliseconds; Detail = $_.Exception.Message })
    }
}

function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Invoke-Tool([string]$Tool, [hashtable]$Arguments = @{}) { Send-McpRequest $script:rw 'tools/call' @{ name = $Tool; arguments = $Arguments } }

function Call([string]$Tool, [hashtable]$Arguments = @{}) {
    $r = Invoke-Tool $Tool $Arguments
    if ($r.isError) { throw "$Tool error: $(($r.content | ForEach-Object text) -join ' ')" }
    return $r.structuredContent
}

function Expect-Error([string]$Tool, [hashtable]$Arguments, [string]$Pattern) {
    $r = Invoke-Tool $Tool $Arguments
    $text = ($r.content | ForEach-Object text) -join ' '
    Assert-True ([bool]$r.isError) "$Tool succeeded, expected an error"
    if ($Pattern) { Assert-True ($text -match $Pattern) "$Tool error text: $text" }
    return $text
}

function Rollback([string]$ChangeId) {
    $r = Call 'ad_rollback_change' @{ changeId = $ChangeId }
    Assert-True ([bool]$r.changeId) "rollback of $ChangeId returned no changeId"
    return $r
}

function Settings { Call 'ad_get_gpo_security_settings' @{ gpo = $state.GpoId; domain = $LabDomain } }

function UserRight([string]$Name) {
    $f = Join-Path $env:TEMP "admcp-ur-$stamp.inf"
    secedit /export /cfg $f /areas USER_RIGHTS /quiet | Out-Null
    $line = Get-Content $f | Where-Object { $_ -like "$Name *" }
    Remove-Item $f
    if ($line) { ($line -split '=', 2)[1].Trim() } else { '' }
}

function CachedLogons { "$((Get-ItemProperty $winlogon).CachedLogonsCount)" }

function IpsecAudit { (auditpol /get /subcategory:$auditSub /r | ConvertFrom-Csv).'Inclusion Setting' }

function RduHasGroup { [bool](Get-LocalGroupMember -SID $rdu | Where-Object { $_.SID.Value -eq $groupSid }) }

function TestUser { Get-LocalUser $localUser -ErrorAction SilentlyContinue }

function ServiceState { $s = Get-Service $service; "$($s.StartType)/$($s.Status)" }

# gpupdate until the condition holds: replication of the computer's move and of SYSVOL may take a moment.
function WaitFor([scriptblock]$Condition, [string]$What) {
    $deadline = (Get-Date).AddSeconds($ApplyTimeoutSeconds)
    do {
        gpupdate /target:computer /force 2>&1 | Out-Null
        if (& $Condition) { return }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    throw "the computer did not get $What within $ApplyTimeoutSeconds seconds (SeTimeZonePrivilege=[$(UserRight 'SeTimeZonePrivilege')] CachedLogonsCount=$(CachedLogons))"
}

function GpcState {
    $o = Get-ADObject "CN={$($state.GpoId)},CN=Policies,CN=System,$domainDn" -Properties versionNumber, gPCMachineExtensionNames -Server $dc
    $g = Get-GPO -Guid $state.GpoId -Domain $LabDomain -Server $dc
    $ext = "$($o.gPCMachineExtensionNames)"
    [pscustomobject]@{
        Security = $ext -like "*$securityCse*"; Preferences = $ext -like "*$prefCse*"; Audit = $ext -like "*$auditCse*"; Groups = $ext -like "*$groupsCse*"
        Services = $ext -like "*$servicesCse*"; Ds = $g.Computer.DSVersion; Sysvol = $g.Computer.SysvolVersion
    }
}

# This computer is the client. The server is pinned to the DC it uses for Group Policy, so the GPO files and the move are there when gpupdate runs.
$dc = ((nltest /dsgetdc:$LabDomain) | Select-String -Pattern 'DC: \\\\(\S+)').Matches[0].Groups[1].Value
$domainDn = (Get-ADDomain -Server $dc).DistinguishedName
$computer = Get-ADComputer $env:COMPUTERNAME -Server $dc
$originalDn = $computer.DistinguishedName
$groupSid = (Get-ADGroup $Group -Server $dc).SID.Value
$original = @{ TimeZone = UserRight 'SeTimeZonePrivilege'; Cache = CachedLogons; Audit = IpsecAudit; Rdu = RduHasGroup; Service = Get-Service $service }
$timeZoneSids = @($original.TimeZone -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ })
$editTools = 'ad_set_gpo_user_right', 'ad_set_gpo_restricted_group', 'ad_set_gpo_security_option', 'ad_set_gpo_security_policy', 'ad_set_gpo_preference_registry_value',
    'ad_set_gpo_preference_local_group', 'ad_set_gpo_preference_local_user', 'ad_set_gpo_preference_service', 'ad_set_gpo_audit_policy'
$readTools = 'ad_get_gpo_security_settings', 'ad_get_gpo_preference_registry', 'ad_get_gpo_preference_local_users_and_groups', 'ad_get_gpo_preference_services', 'ad_get_gpo_audit_policy'
$environment = @{
    ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit"
    ADMCP__Domains__0__Name = $LabDomain; ADMCP__Domains__0__Server = $dc; ADMCP__Domains__0__Default = 'true'
}

Check 'ReadOnly mode: the security read tool only' {
    $ro = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Audit__Path = "$run\audit-ro" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-gpo-security-test
    try { $names = @((Send-McpRequest $ro 'tools/list').tools | ForEach-Object name) } finally { Stop-McpServer $ro }
    $present = @($editTools | Where-Object { $names -contains $_ })
    $absent = @($readTools | Where-Object { $names -notcontains $_ })
    Assert-True ($absent.Count -eq 0 -and $present.Count -eq 0) "read tools missing: $($absent -join ','); edit tools present: $($present -join ',')"
    "$($names.Count) tools; client $originalDn, DC $dc, SeTimeZonePrivilege=[$($original.TimeZone)], CachedLogonsCount=$($original.Cache)"
}

$rw = Start-McpServer -Exe $ServerExe -Environment $environment -TimeoutSeconds $TimeoutSeconds -ClientName admcp-gpo-security-test
$state = @{}
try {
    Check 'ReadWrite mode lists the security edit tools' {
        $names = @((Send-McpRequest $rw 'tools/list').tools | ForEach-Object name)
        $missing = @($editTools | Where-Object { $names -notcontains $_ })
        Assert-True ($missing.Count -eq 0) "missing: $($missing -join ',')"
        "$($names.Count) tools"
    }

    Check 'work OU, GPO linked to it, no security settings yet' {
        $ou = Call 'ad_create_ou' @{ name = "admcp-e2e-secou-$stamp"; path = "OU=$OuName,$domainDn"; domain = $LabDomain }
        $state.Ou = $ou.target
        $g = Call 'ad_create_gpo' @{ name = "admcp-e2e-sec-$stamp"; comment = 'ActiveDirectoryMCP lab test'; domain = $LabDomain }
        $state.GpoId = "$($g.targetGuid)"
        Call 'ad_set_gpo_link' @{ gpo = $state.GpoId; target = $state.Ou; domain = $LabDomain } | Out-Null
        $s = Settings
        Assert-True (-not $s.configured -and @($s.userRights).Count -eq 0 -and $s.server -eq $dc) "settings: $($s | ConvertTo-Json -Compress -Depth 4)"
        "gpo=$($state.GpoId) ou=$($state.Ou)"
    }

    Check 'ad_set_gpo_user_right: dry run, then the whole list; read tool, report and version' {
        $set = @($timeZoneSids) + @($Group)
        $dry = Call 'ad_set_gpo_user_right' @{ gpo = $state.GpoId; right = 'SeTimeZonePrivilege'; set = $set; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and -not $dry.changeId -and -not (Settings).configured) "dry run: $($dry.note)"
        $r = Call 'ad_set_gpo_user_right' @{ gpo = $state.GpoId; right = 'SeTimeZonePrivilege'; set = $set; domain = $LabDomain }
        $state.Right = $r.changeId
        $right = @((Settings).userRights | Where-Object { $_.right -eq 'SeTimeZonePrivilege' })
        $sids = @($right[0].principals | ForEach-Object sid)
        Assert-True ($sids -contains $groupSid -and $sids.Count -eq $set.Count) "right: $($right | ConvertTo-Json -Compress -Depth 4)"
        Assert-True (@($right[0].principals | Where-Object { $_.name -like "*\$Group" }).Count -eq 1) 'the group has no name in the read tool'
        $report = (Call 'ad_get_gpo_report' @{ gpo = $state.GpoId; domain = $LabDomain }).report
        Assert-True ($report -match 'SeTimeZonePrivilege' -and $report -match [regex]::Escape($Group)) 'the GPMC report does not show the right'
        $v = GpcState
        Assert-True ($v.Security -and $v.Ds -ge 1) "extension or version: $($v | ConvertTo-Json -Compress)"
        Expect-Error 'ad_set_gpo_user_right' @{ gpo = $state.GpoId; right = 'SeTimeZonePrivilege'; add = @($Group); set = @(); domain = $LabDomain } 'exactly one' | Out-Null
        "principals=$($sids.Count) version DS=$($v.Ds) SYSVOL=$($v.Sysvol)"
    }

    Check 'ad_set_gpo_security_option: CachedLogonsCount 11' {
        $o = Call 'ad_set_gpo_security_option' @{ gpo = $state.GpoId; key = $cacheKey; type = 'String'; value = '11'; domain = $LabDomain }
        $state.Option = $o.changeId
        $opt = @((Settings).securityOptions | Where-Object { $_.key -eq $cacheKey })
        Assert-True ($opt.Count -eq 1 -and $opt[0].type -eq 'String' -and "$($opt[0].value)" -eq '11') "option: $($opt | ConvertTo-Json -Compress)"
        $same = Call 'ad_set_gpo_security_option' @{ gpo = $state.GpoId; key = $cacheKey; type = 'String'; value = '11'; domain = $LabDomain }
        Assert-True (-not $same.changeId -and $same.note -match 'Nothing to change') "second set: $($same.note)"
        "raw=$($opt[0].raw)"
    }

    Check 'ad_set_gpo_restricted_group and ad_set_gpo_security_policy: read tool and report, rolled back before the client sees them' {
        Expect-Error 'ad_set_gpo_restricted_group' @{ gpo = $state.GpoId; group = 'S-1-5-32-555'; members = @($Group); domain = $LabDomain } 'give both members and memberOf' | Out-Null
        $g = Call 'ad_set_gpo_restricted_group' @{ gpo = $state.GpoId; group = 'S-1-5-32-555'; members = @($Group); memberOf = @(); domain = $LabDomain }
        try {
            $p = Call 'ad_set_gpo_security_policy' @{ gpo = $state.GpoId; section = 'SystemAccess'; name = 'MinimumPasswordLength'; value = 14; domain = $LabDomain }
            $s = Settings
            $rg = @($s.restrictedGroups | Where-Object { $_.group.sid -eq 'S-1-5-32-555' })
            Assert-True ($rg.Count -eq 1 -and @($rg[0].members | ForEach-Object sid) -contains $groupSid -and @($rg[0].memberOf).Count -eq 0 -and $null -ne $rg[0].memberOf) "restricted: $($rg | ConvertTo-Json -Compress -Depth 4)"
            Assert-True (@($s.policies | Where-Object { $_.name -eq 'MinimumPasswordLength' -and "$($_.value)" -eq '14' }).Count -eq 1) 'policy not set'
            $report = (Call 'ad_get_gpo_report' @{ gpo = $state.GpoId; domain = $LabDomain }).report
            $node = @(([xml]$report).SelectNodes("//*[local-name()='ExtensionData'][*[local-name()='Name']='Security']/*[local-name()='Extension']"))
            $security = if ($node.Count -gt 0) { $node[0].InnerXml -replace '\s+xmlns(:\w+)?="[^"]*"', '' -replace '<(/?)\w+:', '<$1' } else { 'no Security extension' }
            Assert-True ($report -match 'RestrictedGroups' -and $report -match 'MinimumPasswordLength') "the GPMC report does not show them: $($security.Substring(0, [Math]::Min(1500, $security.Length)))"
        }
        finally {
            # Never let these two reach the client, also when a check above failed.
            if ($p.changeId) { Rollback $p.changeId | Out-Null }
            Rollback $g.changeId | Out-Null
        }
        $s = Settings
        Assert-True (@($s.restrictedGroups).Count -eq 0 -and @($s.policies).Count -eq 0 -and @($s.userRights).Count -eq 1) "after rollback: $($s | ConvertTo-Json -Compress -Depth 4)"
        'set, shown, rolled back'
    }

    Check 'ad_set_gpo_preference_registry_value: a string with a space and a DWord; read tool and report' {
        $dry = Call 'ad_set_gpo_preference_registry_value' @{ gpo = $state.GpoId; key = $prefKey; valueName = 'Text'; type = 'String'; value = 'hello world'; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and -not $dry.changeId) 'dry run returned a changeId'
        $t = Call 'ad_set_gpo_preference_registry_value' @{ gpo = $state.GpoId; key = $prefKey; valueName = 'Text'; type = 'String'; value = 'hello world'; domain = $LabDomain }
        $n = Call 'ad_set_gpo_preference_registry_value' @{ gpo = $state.GpoId; key = $prefKey; valueName = 'Count'; action = 'Replace'; type = 'DWord'; value = 7; domain = $LabDomain }
        $state.Prefs = @($t.changeId, $n.changeId)
        $items = @((Call 'ad_get_gpo_preference_registry' @{ gpo = $state.GpoId; key = $prefKey; domain = $LabDomain }).items)
        $text = @($items | Where-Object { $_.valueName -eq 'Text' })
        $count = @($items | Where-Object { $_.valueName -eq 'Count' })
        Assert-True ($text.Count -eq 1 -and $text[0].value -eq 'hello world' -and $text[0].action -eq 'Update' -and $count.Count -eq 1 -and "$($count[0].value)" -eq '7' -and $count[0].action -eq 'Replace') "items: $($items | ConvertTo-Json -Compress)"
        $report = (Call 'ad_get_gpo_report' @{ gpo = $state.GpoId; domain = $LabDomain }).report
        Assert-True ($report -match 'hello world') 'the GPMC report does not show the full string'
        $v = GpcState
        Assert-True ($v.Preferences) 'the preferences extension is not registered'
        Expect-Error 'ad_set_gpo_preference_registry_value' @{ gpo = $state.GpoId; key = $prefKey; valueName = 'Text'; domain = $LabDomain } 'type and value are required' | Out-Null
        "items=$($items.Count) version DS=$($v.Ds)"
    }

    Check 'ad_set_gpo_audit_policy: IPsec Driver Success and Failure; read tool and report' {
        $dry = Call 'ad_set_gpo_audit_policy' @{ gpo = $state.GpoId; subcategory = 'IPsec Driver'; setting = 'SuccessAndFailure'; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and -not $dry.changeId) 'dry run returned a changeId'
        $a = Call 'ad_set_gpo_audit_policy' @{ gpo = $state.GpoId; subcategory = 'IPsec Driver'; setting = 'SuccessAndFailure'; domain = $LabDomain }
        $state.Audit = $a.changeId
        $p = Call 'ad_get_gpo_audit_policy' @{ gpo = $state.GpoId; domain = $LabDomain }
        $row = @($p.settings | Where-Object { "$($_.guid)" -eq $auditSub.Trim('{}').ToLower() })
        Assert-True ($p.configured -and $row.Count -eq 1 -and $row[0].setting -eq 'SuccessAndFailure' -and $row[0].category -eq 'System') "audit: $($p | ConvertTo-Json -Compress -Depth 4)"
        $all = Call 'ad_get_gpo_audit_policy' @{ gpo = $state.GpoId; includeNotConfigured = $true; domain = $LabDomain }
        Assert-True (@($all.settings).Count -ge 59) "includeNotConfigured listed $(@($all.settings).Count)"
        $report = (Call 'ad_get_gpo_report' @{ gpo = $state.GpoId; domain = $LabDomain }).report
        Assert-True ($report -match 'Audit IPsec Driver') 'the GPMC report does not show the subcategory'
        Assert-True ((GpcState).Audit) 'the audit extension is not registered'
        Expect-Error 'ad_set_gpo_audit_policy' @{ gpo = $state.GpoId; subcategory = 'No such subcategory'; setting = 'Success'; domain = $LabDomain } 'not an Advanced Audit Policy subcategory' | Out-Null
        "client before: $($original.Audit)"
    }

    Check 'ad_set_gpo_preference_local_group, _local_user and _service: read tools and report' {
        if (-not (TestUser)) {
            New-LocalUser -Name $localUser -Password (ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'Aa1!') -AsPlainText -Force) -Description 'ActiveDirectoryMCP lab test' | Out-Null
        }
        $dry = Call 'ad_set_gpo_preference_local_group' @{ gpo = $state.GpoId; group = 'Remote Desktop Users'; addMembers = @($Group); dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and -not $dry.changeId) 'dry run returned a changeId'
        $g = Call 'ad_set_gpo_preference_local_group' @{ gpo = $state.GpoId; group = 'Remote Desktop Users'; addMembers = @($Group); domain = $LabDomain }
        $u = Call 'ad_set_gpo_preference_local_user' @{ gpo = $state.GpoId; userName = $localUser; fullName = 'AdMcp E2E'; description = 'set by the lab test'; accountDisabled = $true; passwordNeverExpires = $true; domain = $LabDomain }
        $s = Call 'ad_set_gpo_preference_service' @{ gpo = $state.GpoId; serviceName = $service; startupType = 'Disabled'; domain = $LabDomain }
        $state.Accounts = @($g.changeId, $u.changeId, $s.changeId)
        $lug = Call 'ad_get_gpo_preference_local_users_and_groups' @{ gpo = $state.GpoId; domain = $LabDomain }
        $grp = @($lug.groups)
        $usr = @($lug.users)
        Assert-True ($grp.Count -eq 1 -and $grp[0].groupSid -eq $rdu -and $grp[0].groupName -eq 'Remote Desktop Users (built-in)' -and @($grp[0].members).Count -eq 1 -and $grp[0].members[0].sid -eq $groupSid -and $grp[0].members[0].name -like "*\$Group" -and $grp[0].members[0].action -eq 'Add') "groups: $($grp | ConvertTo-Json -Compress -Depth 5)"
        Assert-True ($usr.Count -eq 1 -and $usr[0].userName -eq $localUser -and $usr[0].accountDisabled -and $usr[0].passwordNeverExpires -and $usr[0].fullName -eq 'AdMcp E2E' -and $usr[0].order -eq 2) "users: $($usr | ConvertTo-Json -Compress -Depth 5)"
        $svc = @((Call 'ad_get_gpo_preference_services' @{ gpo = $state.GpoId; serviceName = $service; domain = $LabDomain }).items)
        Assert-True ($svc.Count -eq 1 -and $svc[0].startupType -eq 'Disabled' -and $svc[0].serviceAction -eq 'NoChange' -and $svc[0].timeout -eq 30) "services: $($svc | ConvertTo-Json -Compress)"
        $report = (Call 'ad_get_gpo_report' @{ gpo = $state.GpoId; domain = $LabDomain }).report
        Assert-True ($report -match $rdu -and $report -match [regex]::Escape($localUser) -and $report -match $service) 'the GPMC report does not show the group, the user or the service'
        $v = GpcState
        Assert-True ($v.Groups -and $v.Services) "extensions: $($v | ConvertTo-Json -Compress)"
        Expect-Error 'ad_set_gpo_preference_service' @{ gpo = $state.GpoId; serviceName = $service; domain = $LabDomain } 'Give startupType' | Out-Null
        Expect-Error 'ad_set_gpo_preference_local_group' @{ gpo = $state.GpoId; group = "$LabDomain\$Group"; addMembers = @($Group); domain = $LabDomain } 'not a local group' | Out-Null
        "member $($grp[0].members[0].name); client before: RDU has group=$($original.Rdu), $service=$($original.Service.StartType)/$($original.Service.Status)"
    }

    Check 'the client applies the right, the option and the preferences after moving into the work OU' {
        $m = Call 'ad_move_object' @{ identity = $originalDn; targetPath = $state.Ou; domain = $LabDomain }
        $state.Moved = $true
        WaitFor { (UserRight 'SeTimeZonePrivilege') -match [regex]::Escape($groupSid) -and (CachedLogons) -eq '11' -and (Get-ItemProperty $prefPath -ErrorAction SilentlyContinue).Text -eq 'hello world' -and (IpsecAudit) -eq 'Success and Failure' -and (RduHasGroup) -and -not (TestUser).Enabled -and (TestUser).FullName -eq 'AdMcp E2E' -and (ServiceState) -like 'Disabled/*' } 'the GPO settings'
        $p = Get-ItemProperty $prefPath
        Assert-True ($p.Count -eq 7) "Count on the client: $($p.Count)"
        $lu = TestUser
        Assert-True ($lu.Description -eq 'set by the lab test' -and $null -eq $lu.PasswordExpires) "local user: description=[$($lu.Description)] passwordExpires=[$($lu.PasswordExpires)]"
        "moved ($($m.changeId)); SeTimeZonePrivilege=[$(UserRight 'SeTimeZonePrivilege')] CachedLogonsCount=$(CachedLogons) Text=[$($p.Text)] Count=$($p.Count) IPsec Driver=[$(IpsecAudit)] RDU has group, $localUser disabled, $service=$(ServiceState)"
    }

    Check 'the client applies a member removal, a user deletion and a service start' {
        $g = Call 'ad_set_gpo_preference_local_group' @{ gpo = $state.GpoId; group = $rdu; removeMembers = @($Group); domain = $LabDomain }
        $u = Call 'ad_set_gpo_preference_local_user' @{ gpo = $state.GpoId; userName = $localUser; action = 'Delete'; domain = $LabDomain }
        $s = Call 'ad_set_gpo_preference_service' @{ gpo = $state.GpoId; serviceName = $service; startupType = 'Manual'; serviceAction = 'Start'; domain = $LabDomain }
        $state.Accounts2 = @($g.changeId, $u.changeId, $s.changeId)
        $members = @((Call 'ad_get_gpo_preference_local_users_and_groups' @{ gpo = $state.GpoId; domain = $LabDomain }).groups[0].members)
        Assert-True ($members.Count -eq 1 -and $members[0].action -eq 'Remove') "members: $($members | ConvertTo-Json -Compress)"
        WaitFor { -not (RduHasGroup) -and -not (TestUser) -and (ServiceState) -eq 'Manual/Running' } 'the second preferences'
        "RDU has group=$(RduHasGroup), $localUser exists=$([bool](TestUser)), $service=$(ServiceState)"
    }

    Check 'rollback of all: template, preferences and extensions removed, the client gets its values back' {
        # Newest first: each rollback checks that its items are still the ones its change left.
        $accounts = @(@($state.Accounts) + @($state.Accounts2) | Where-Object { $_ })
        [array]::Reverse($accounts)
        foreach ($id in $accounts) { Rollback $id | Out-Null }
        Rollback $state.Audit | Out-Null
        foreach ($id in $state.Prefs[1], $state.Prefs[0]) { Rollback $id | Out-Null }
        Rollback $state.Option | Out-Null
        Rollback $state.Right | Out-Null
        $s = Settings
        $items = @((Call 'ad_get_gpo_preference_registry' @{ gpo = $state.GpoId; domain = $LabDomain }).items)
        $lug = Call 'ad_get_gpo_preference_local_users_and_groups' @{ gpo = $state.GpoId; domain = $LabDomain }
        $svc = @((Call 'ad_get_gpo_preference_services' @{ gpo = $state.GpoId; domain = $LabDomain }).items)
        $v = GpcState
        Assert-True (-not $s.configured -and -not $v.Security -and $items.Count -eq 0 -and -not $v.Preferences -and -not $v.Audit) "after rollback: configured=$($s.configured) security=$($v.Security) items=$($items.Count) preferences=$($v.Preferences) audit=$($v.Audit)"
        Assert-True (@($lug.groups).Count -eq 0 -and @($lug.users).Count -eq 0 -and $svc.Count -eq 0 -and -not $v.Groups -and -not $v.Services) "after rollback: groups=$(@($lug.groups).Count) users=$(@($lug.users).Count) services=$($svc.Count) groupsExt=$($v.Groups) servicesExt=$($v.Services)"
        WaitFor { (UserRight 'SeTimeZonePrivilege') -eq $original.TimeZone -and (CachedLogons) -eq $original.Cache -and (IpsecAudit) -eq $original.Audit } 'its previous values'
        "SeTimeZonePrivilege=[$(UserRight 'SeTimeZonePrivilege')] CachedLogonsCount=$(CachedLogons) IPsec Driver=[$(IpsecAudit)] preference values stay: Text=[$((Get-ItemProperty $prefPath -ErrorAction SilentlyContinue).Text)] version DS=$($v.Ds) SYSVOL=$($v.Sysvol)"
    }

    Check 'ad_rollback_changes session=current: computer back, GPO and OU removed' {
        $r = Call 'ad_rollback_changes' @{ session = 'current' }
        $failed = @($r.items | Where-Object { $_.status -in 'Failed', 'NotAttempted' })
        Assert-True (-not $r.stopped -and $failed.Count -eq 0) "stopped: $(($failed | ForEach-Object { "$($_.tool) $($_.status): $($_.note)" }) -join ' | ')"
        $dn = (Get-ADComputer $env:COMPUTERNAME -Server $dc).DistinguishedName
        Assert-True ($dn -eq $originalDn) "computer is at $dn"
        $state.Moved = $false
        Expect-Error 'ad_get_gpo' @{ gpo = $state.GpoId; domain = $LabDomain } $null | Out-Null
        Expect-Error 'ad_get_object' @{ identity = $state.Ou; domain = $LabDomain } $null | Out-Null
        "selected=$($r.selected) rolledBack=$($r.rolledBack) skipped=$($r.skipped)"
    }
}
finally {
    # The computer goes back first; the OU is deleted only when empty (never recursively).
    $dn = (Get-ADComputer $env:COMPUTERNAME -Server $dc).DistinguishedName
    if ($dn -ne $originalDn) {
        Move-ADObject -Identity $dn -TargetPath ($originalDn -replace '^CN=[^,]+,', '') -Server $dc
        Write-Warning "Cleanup: moved $($computer.Name) back to $originalDn"
    }
    if ($state.GpoId) {
        $left = Invoke-Tool 'ad_get_gpo' @{ gpo = $state.GpoId; domain = $LabDomain }
        if (-not $left.isError) { Invoke-Tool 'ad_delete_gpo' @{ gpo = $state.GpoId; domain = $LabDomain } | Out-Null; Write-Warning "Cleanup: deleted GPO $($state.GpoId)" }
    }
    if ($state.Ou) {
        $left = Invoke-Tool 'ad_get_object' @{ identity = $state.Ou; domain = $LabDomain }
        if (-not $left.isError) { Invoke-Tool 'ad_delete_object' @{ identity = $state.Ou; removeProtection = $true; domain = $LabDomain } | Out-Null; Write-Warning "Cleanup: deleted $($state.Ou)" }
    }
    Stop-McpServer $rw
    $rw.Stderr.Result | Set-Content -Path "$run\server-stderr.log" -Encoding UTF8
    # Security settings can stay on a client after their GPO is gone: put the two test values back if they did.
    gpupdate /target:computer /force 2>&1 | Out-Null
    if ((UserRight 'SeTimeZonePrivilege') -ne $original.TimeZone) {
        $f = Join-Path $env:TEMP "admcp-restore-$stamp.inf"
        $db = Join-Path $env:TEMP "admcp-restore-$stamp.sdb"
        [IO.File]::WriteAllText($f, ("[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeTimeZonePrivilege = $($original.TimeZone)`r`n"), [Text.Encoding]::Unicode)
        secedit /configure /db $db /cfg $f /areas USER_RIGHTS /quiet | Out-Null
        Remove-Item $f, $db -ErrorAction SilentlyContinue
        Write-Warning "Cleanup: SeTimeZonePrivilege put back to [$($original.TimeZone)]"
    }
    if ((CachedLogons) -ne $original.Cache) { Set-ItemProperty $winlogon -Name CachedLogonsCount -Value $original.Cache; Write-Warning "Cleanup: CachedLogonsCount put back to $($original.Cache)" }
    # Preference values stay on a client after the GPO stops applying: the test key, the test account, the membership and the service go back.
    if (Test-Path $prefPath) { Remove-Item $prefPath -Recurse }
    if (TestUser) { Remove-LocalUser $localUser; Write-Warning "Cleanup: deleted the local user $localUser" }
    if ((RduHasGroup) -and -not $original.Rdu) { Remove-LocalGroupMember -SID $rdu -Member $groupSid; Write-Warning "Cleanup: removed $Group from Remote Desktop Users" }
    $svcNow = Get-Service $service
    if ($svcNow.StartType -ne $original.Service.StartType) { Set-Service $service -StartupType $original.Service.StartType; Write-Warning "Cleanup: $service startup type put back to $($original.Service.StartType)" }
    if ($original.Service.Status -eq 'Stopped' -and (Get-Service $service).Status -ne 'Stopped') { Stop-Service $service -Force; Write-Warning "Cleanup: stopped $service" }
    if ((IpsecAudit) -ne $original.Audit) {
        $success = if ($original.Audit -match 'Success') { 'enable' } else { 'disable' }
        $failure = if ($original.Audit -match 'Failure') { 'enable' } else { 'disable' }
        auditpol /set /subcategory:$auditSub /success:$success /failure:$failure | Out-Null
        Write-Warning "Cleanup: IPsec Driver auditing put back to $($original.Audit)"
    }
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed. Logs: $run"
if ($failed -gt 0) { exit 1 }
