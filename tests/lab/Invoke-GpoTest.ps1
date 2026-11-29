<#
.SYNOPSIS
    End-to-end test of the ActiveDirectoryMCP GPO tools and the batch rollback in a lab domain.

.DESCRIPTION
    Starts the server in ReadWrite mode and talks MCP JSON-RPC to it over stdio (scripts/McpStdioClient.ps1). Creates a work OU
    below the seeded test OU and a GPO named admcp-e2e-gpo-<time>, runs every GPO tool against them and rolls each change back,
    deletes the GPO and brings it back with the same GUID, copies it to a staging GPO, changes the copy and imports its settings
    back into the original (and rolls that back), then removes everything with one ad_rollback_changes call for the server session.
    The GPO is linked only to the work OU. With -TargetDomain it also copies the GPO to that domain and deletes the copy again.
    Run on the lab management machine as an account that can create GPOs.

.EXAMPLE
    .\Invoke-GpoTest.ps1 -ServerExe C:\ActiveDirectoryMCP\ActiveDirectoryMCP.exe -LabDomain corp.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$OuName = 'ActiveDirectoryMCP-Test',
    [string]$FilterGroup = 'admcp-g-level1',
    # Optional: another domain of the forest or of a trust, for a cross-domain ad_copy_gpo.
    [string]$TargetDomain,
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-gpo-test'),
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\McpStdioClient.ps1')
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null
$machineKey = 'HKLM\Software\Policies\AdMcpE2E'
$userKey = 'HKCU\Software\Policies\AdMcpE2E'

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

function Gpo { (Call 'ad_get_gpo' @{ gpo = $state.GpoId; domain = $LabDomain }) }
# The leading comma keeps one-element arrays intact (Windows PowerShell 5.1 has no .Count on a single object).
function Reg([string]$Key, [string]$Name) { , @((Call 'ad_get_gpo_registry_value' @{ gpo = $state.GpoId; key = $Key; valueName = $Name; domain = $LabDomain }).values) }
function Inheritance { Call 'ad_get_gpo_inheritance' @{ target = $state.Ou; domain = $LabDomain } }
function Permission([string]$Trustee) { , @((Gpo).permissions | Where-Object { $_.trustee -eq $Trustee }) }

$gpoTools = 'ad_create_gpo', 'ad_delete_gpo', 'ad_set_gpo', 'ad_set_gpo_link', 'ad_set_gpo_inheritance', 'ad_set_gpo_permission', 'ad_set_gpo_registry_value',
'ad_backup_gpo', 'ad_restore_gpo', 'ad_copy_gpo', 'ad_import_gpo_settings', 'ad_rollback_changes'
$readTools = 'ad_get_gpo', 'ad_get_gpo_inheritance', 'ad_get_gpo_registry_value', 'ad_list_gpo_backups'

Check 'ReadOnly mode: GPO read tools only' {
    $ro = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Audit__Path = "$run\audit-ro" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-gpo-test
    try { $names = @((Send-McpRequest $ro 'tools/list').tools | ForEach-Object name) } finally { Stop-McpServer $ro }
    $missing = @($readTools | Where-Object { $names -notcontains $_ })
    $present = @($gpoTools | Where-Object { $names -contains $_ })
    Assert-True ($missing.Count -eq 0 -and $present.Count -eq 0) "missing read tools: $($missing -join ','); edit tools present: $($present -join ',')"
    "$($names.Count) tools"
}

$rw = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-gpo-test
$state = @{}
try {
    Check 'ReadWrite mode lists the GPO tools' {
        $names = @((Send-McpRequest $rw 'tools/list').tools | ForEach-Object name)
        $missing = @($gpoTools + $readTools | Where-Object { $names -notcontains $_ })
        Assert-True ($missing.Count -eq 0) "missing: $($missing -join ',')"
        "$($names.Count) tools"
    }

    Check 'domain, test OU and work OU' {
        $d = Call 'ad_get_domain_info' @{ domain = $LabDomain }
        Assert-True ([bool]$d.recycleBinEnabled) 'the AD Recycle Bin must be enabled'
        $state.TestOu = "OU=$OuName,$($d.domain.DistinguishedName)"
        $ou = Call 'ad_create_ou' @{ name = "admcp-e2e-gpou-$stamp"; path = $state.TestOu; domain = $LabDomain }
        $state.Ou = $ou.target
        $state.Ou
    }

    Check 'ad_create_gpo dryRun, then create' {
        $name = "admcp-e2e-gpo-$stamp"
        $dry = Call 'ad_create_gpo' @{ name = $name; comment = 'ActiveDirectoryMCP lab test'; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and -not $dry.changeId) 'dry run returned a changeId'
        Expect-Error 'ad_get_gpo' @{ gpo = $name; domain = $LabDomain } $null | Out-Null
        $r = Call 'ad_create_gpo' @{ name = $name; comment = 'ActiveDirectoryMCP lab test'; domain = $LabDomain }
        $state.GpoId = "$($r.targetGuid)"
        $state.Name = $name
        Assert-True ((Gpo).gpo.DisplayName -eq $name) 'GPO not found by GUID'
        "id=$($state.GpoId)"
    }

    Check 'ad_set_gpo_registry_value: Set DWord, Set MultiString, Disable; rollback one' {
        Call 'ad_set_gpo_registry_value' @{ gpo = $state.GpoId; key = $machineKey; valueName = 'Enabled'; type = 'DWord'; value = 1; domain = $LabDomain } | Out-Null
        $multi = Call 'ad_set_gpo_registry_value' @{ gpo = $state.GpoId; key = $machineKey; valueName = 'List'; type = 'MultiString'; value = @('a', 'b'); domain = $LabDomain }
        Call 'ad_set_gpo_registry_value' @{ gpo = $state.GpoId; key = $userKey; valueName = 'Off'; action = 'Disable'; domain = $LabDomain } | Out-Null
        $e = Reg $machineKey 'Enabled'
        Assert-True ($e.Count -eq 1 -and $e[0].policyState -eq 'Set' -and "$($e[0].value)" -eq '1' -and $e[0].type -eq 'DWord') "Enabled: $($e | ConvertTo-Json -Compress)"
        $l = Reg $machineKey 'List'
        Assert-True (($l[0].value -join '|') -eq 'a|b') "List: $($l | ConvertTo-Json -Compress)"
        Assert-True ((Reg $userKey 'Off')[0].policyState -eq 'Delete') 'Off not disabled'
        Rollback $multi.changeId | Out-Null
        Assert-True ((Reg $machineKey 'List').Count -eq 0) 'List still configured after rollback'
        'set, disabled, rolled back'
    }

    Check 'ad_set_gpo_link: link, enforce, rollback of the update' {
        Call 'ad_set_gpo_link' @{ gpo = $state.GpoId; target = $state.Ou; domain = $LabDomain } | Out-Null
        $link = @((Inheritance).links | Where-Object { "$($_.gpoId)" -eq $state.GpoId })
        Assert-True ($link.Count -eq 1 -and $link[0].order -eq 1 -and $link[0].enabled -and -not $link[0].enforced) "link: $($link | ConvertTo-Json -Compress)"
        $u = Call 'ad_set_gpo_link' @{ gpo = $state.GpoId; target = $state.Ou; action = 'Update'; enforced = $true; domain = $LabDomain }
        Assert-True ((@((Inheritance).links | Where-Object { "$($_.gpoId)" -eq $state.GpoId }))[0].enforced) 'not enforced'
        Rollback $u.changeId | Out-Null
        Assert-True (-not (@((Inheritance).links | Where-Object { "$($_.gpoId)" -eq $state.GpoId }))[0].enforced) 'still enforced after rollback'
        $inherited = @((Inheritance).inheritedLinks | ForEach-Object gpo)
        "inherited=$($inherited -join ', ')"
    }

    Check 'ad_set_gpo_inheritance: block and rollback' {
        $b = Call 'ad_set_gpo_inheritance' @{ target = $state.Ou; blocked = $true; domain = $LabDomain }
        Assert-True ((Inheritance).blocked) 'not blocked'
        Rollback $b.changeId | Out-Null
        Assert-True (-not (Inheritance).blocked) 'still blocked after rollback'
        'blocked, unblocked'
    }

    Check 'ad_set_gpo_permission: security filtering and rollback' {
        $g = Call 'ad_set_gpo_permission' @{ gpo = $state.GpoId; trustee = $FilterGroup; trusteeType = 'Group'; permission = 'GpoApply'; domain = $LabDomain }
        $a = Call 'ad_set_gpo_permission' @{ gpo = $state.GpoId; trustee = 'Authenticated Users'; trusteeType = 'Group'; permission = 'GpoRead'; domain = $LabDomain }
        Assert-True ((Permission $FilterGroup)[0].permission -eq 'GpoApply') 'group has no GpoApply'
        Assert-True ((Permission 'Authenticated Users')[0].permission -eq 'GpoRead') 'Authenticated Users not lowered to GpoRead'
        Rollback $a.changeId | Out-Null
        Rollback $g.changeId | Out-Null
        Assert-True ((Permission 'Authenticated Users')[0].permission -eq 'GpoApply') 'Authenticated Users not restored'
        Assert-True ((Permission $FilterGroup).Count -eq 0) 'group still present after rollback'
        'filtered, restored'
    }

    Check 'ad_set_gpo: rename and disable, rollback' {
        $s = Call 'ad_set_gpo' @{ gpo = $state.GpoId; newName = "$($state.Name)-renamed"; status = 'AllSettingsDisabled'; domain = $LabDomain }
        $g = (Gpo).gpo
        Assert-True ($g.DisplayName -eq "$($state.Name)-renamed" -and $g.GpoStatus -eq 'AllSettingsDisabled') "after: $($g.DisplayName) $($g.GpoStatus)"
        Rollback $s.changeId | Out-Null
        $g = (Gpo).gpo
        Assert-True ($g.DisplayName -eq $state.Name -and $g.GpoStatus -eq 'AllSettingsEnabled') "after rollback: $($g.DisplayName) $($g.GpoStatus)"
        'renamed and disabled, restored'
    }

    Check 'ad_backup_gpo, change, ad_restore_gpo, rollback of the restore' {
        $b = Call 'ad_backup_gpo' @{ gpo = $state.GpoId; comment = 'lab test'; domain = $LabDomain }
        Call 'ad_set_gpo_registry_value' @{ gpo = $state.GpoId; key = $machineKey; valueName = 'Enabled'; type = 'DWord'; value = 0; domain = $LabDomain } | Out-Null
        $r = Call 'ad_restore_gpo' @{ gpo = $state.GpoId; backupId = "$($b.backupId)"; domain = $LabDomain }
        Assert-True ("$((Reg $machineKey 'Enabled')[0].value)" -eq '1') 'restore did not bring Enabled=1 back'
        Rollback $r.changeId | Out-Null
        Assert-True ("$((Reg $machineKey 'Enabled')[0].value)" -eq '0') 'rollback of the restore did not bring Enabled=0 back'
        "backup=$($b.backupId)"
    }

    Check 'ad_delete_gpo, rollback brings it back with the same GUID and link' {
        $dry = Call 'ad_delete_gpo' @{ gpo = $state.GpoId; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.note -match 'link') "dry run note: $($dry.note)"
        $d = Call 'ad_delete_gpo' @{ gpo = $state.GpoId; domain = $LabDomain }
        Expect-Error 'ad_get_gpo' @{ gpo = $state.GpoId; domain = $LabDomain } $null | Out-Null
        Assert-True (@((Inheritance).links | Where-Object { "$($_.gpoId)" -eq $state.GpoId }).Count -eq 0) 'link still present after delete'
        Rollback $d.changeId | Out-Null
        $g = Gpo
        Assert-True ("$($g.gpo.Id)" -eq $state.GpoId -and $g.gpo.DisplayName -eq $state.Name) 'GPO not back with the same GUID and name'
        Assert-True (@($g.links | Where-Object { $_.target -eq $state.Ou }).Count -eq 1) 'link not restored'
        Assert-True ("$((Reg $machineKey 'Enabled')[0].value)" -eq '0' -and (Reg $userKey 'Off')[0].policyState -eq 'Delete') 'settings not restored'
        "restored id=$($g.gpo.Id) links=$(@($g.links).Count)"
    }

    Check 'ad_copy_gpo: staging copy with the settings, without links; copyAcl copy and its rollback' {
        $staging = "$($state.Name)-staging"
        $dry = Call 'ad_copy_gpo' @{ source = $state.GpoId; name = $staging; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and -not $dry.changeId -and $dry.note -match 'default permissions') "dry run: $($dry.note)"
        $c = Call 'ad_copy_gpo' @{ source = $state.GpoId; name = $staging; domain = $LabDomain }
        $state.StagingId = "$($c.targetGuid)"
        $s = Call 'ad_get_gpo' @{ gpo = $state.StagingId; domain = $LabDomain }
        Assert-True ($s.gpo.DisplayName -eq $staging -and @($s.links).Count -eq 0) "staging: $($s.gpo.DisplayName) links=$(@($s.links).Count)"
        $v = @((Call 'ad_get_gpo_registry_value' @{ gpo = $state.StagingId; key = $machineKey; valueName = 'Enabled'; domain = $LabDomain }).values)
        Assert-True ("$($v[0].value)" -eq '0') "staging Enabled: $($v | ConvertTo-Json -Compress)"
        Expect-Error 'ad_copy_gpo' @{ source = $state.GpoId; name = $staging; domain = $LabDomain } 'already exists' | Out-Null

        $p = Call 'ad_set_gpo_permission' @{ gpo = $state.GpoId; trustee = $FilterGroup; trusteeType = 'Group'; permission = 'GpoEdit'; domain = $LabDomain }
        $acl = Call 'ad_copy_gpo' @{ source = $state.GpoId; name = "$($state.Name)-acl"; copyAcl = $true; domain = $LabDomain }
        $aclPerm = @((Call 'ad_get_gpo' @{ gpo = "$($acl.targetGuid)"; domain = $LabDomain }).permissions | Where-Object { $_.trustee -eq $FilterGroup })
        $stagingPerm = @($s.permissions | Where-Object { $_.trustee -eq $FilterGroup })
        Assert-True ($aclPerm.Count -eq 1 -and $aclPerm[0].permission -eq 'GpoEdit' -and $stagingPerm.Count -eq 0) "copyAcl: $($aclPerm | ConvertTo-Json -Compress)"
        Rollback $acl.changeId | Out-Null
        Expect-Error 'ad_get_gpo' @{ gpo = "$($acl.targetGuid)"; domain = $LabDomain } $null | Out-Null
        Rollback $p.changeId | Out-Null
        "staging=$($state.StagingId); copyAcl copy deleted by its rollback"
    }

    if ($TargetDomain) {
        Check "ad_copy_gpo to another domain ($TargetDomain) and its rollback" {
            $x = Call 'ad_copy_gpo' @{ source = $state.GpoId; name = "$($state.Name)-x"; targetDomain = $TargetDomain; domain = $LabDomain }
            $v = @((Call 'ad_get_gpo_registry_value' @{ gpo = "$($x.targetGuid)"; key = $machineKey; valueName = 'Enabled'; domain = $TargetDomain }).values)
            Assert-True ("$($v[0].value)" -eq '0') "copy in ${TargetDomain}: $($v | ConvertTo-Json -Compress)"
            Rollback $x.changeId | Out-Null
            Expect-Error 'ad_get_gpo' @{ gpo = "$($x.targetGuid)"; domain = $TargetDomain } $null | Out-Null
            "copied to $TargetDomain and deleted again"
        }
    }

    Check 'ad_list_gpo_backups and ad_import_gpo_settings: the staging change goes into the original; rollback restores it' {
        Call 'ad_set_gpo_registry_value' @{ gpo = $state.StagingId; key = $machineKey; valueName = 'Enabled'; type = 'DWord'; value = 5; domain = $LabDomain } | Out-Null
        Call 'ad_set_gpo_registry_value' @{ gpo = $state.StagingId; key = $machineKey; valueName = 'Staged'; type = 'String'; value = 'yes'; domain = $LabDomain } | Out-Null
        $b = Call 'ad_backup_gpo' @{ gpo = $state.StagingId; comment = 'staging ready'; domain = $LabDomain }
        $list = Call 'ad_list_gpo_backups' @{ gpo = $state.StagingId }
        Assert-True ("$($list.items[0].backupId)" -eq "$($b.backupId)" -and $list.items[0].comment -eq 'staging ready') "list: $($list.items | ConvertTo-Json -Compress)"
        $staging = $list.items[0].gpoName

        $dry = Call 'ad_import_gpo_settings' @{ gpo = $state.GpoId; backupGpoName = $staging; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and $dry.note -match 'replace all' -and $dry.note -match "$($b.backupId)") "dry run: $($dry.note)"
        Assert-True ("$((Reg $machineKey 'Enabled')[0].value)" -eq '0') 'dry run changed the GPO'
        Expect-Error 'ad_import_gpo_settings' @{ gpo = $state.GpoId; domain = $LabDomain } 'backupId or backupGpoName' | Out-Null

        $i = Call 'ad_import_gpo_settings' @{ gpo = $state.GpoId; backupGpoName = $staging; domain = $LabDomain }
        $g = Gpo
        Assert-True ("$((Reg $machineKey 'Enabled')[0].value)" -eq '5' -and "$((Reg $machineKey 'Staged')[0].value)" -eq 'yes') 'import did not bring the staging settings'
        Assert-True ($g.gpo.DisplayName -eq $state.Name -and @($g.links | Where-Object { $_.target -eq $state.Ou }).Count -eq 1) "name or link changed: $($g.gpo.DisplayName)"
        Rollback $i.changeId | Out-Null
        Assert-True ("$((Reg $machineKey 'Enabled')[0].value)" -eq '0' -and (Reg $machineKey 'Staged').Count -eq 0) 'rollback of the import did not restore the settings'
        Assert-True (@((Gpo).links | Where-Object { $_.target -eq $state.Ou }).Count -eq 1) 'link lost after the rollback'
        "imported backup $($b.backupId) of $staging; rolled back"
    }

    Check 'ad_rollback_changes session=current: dry run, then everything' {
        $dry = Call 'ad_rollback_changes' @{ session = 'current'; dryRun = $true }
        Assert-True ($dry.dryRun -and $dry.selected -ge 20) "dry run selected $($dry.selected)"
        $r = Call 'ad_rollback_changes' @{ session = 'current' }
        $failed = @($r.items | Where-Object { $_.status -in 'Failed', 'NotAttempted' })
        Assert-True (-not $r.stopped -and $failed.Count -eq 0) "stopped: $(($failed | ForEach-Object { "$($_.tool) $($_.status): $($_.note)" }) -join ' | ')"
        Expect-Error 'ad_get_gpo' @{ gpo = $state.GpoId; domain = $LabDomain } $null | Out-Null
        Expect-Error 'ad_get_object' @{ identity = $state.Ou; domain = $LabDomain } $null | Out-Null
        if ($state.StagingId) { Expect-Error 'ad_get_gpo' @{ gpo = $state.StagingId; domain = $LabDomain } $null | Out-Null }
        "selected=$($r.selected) rolledBack=$($r.rolledBack) skipped=$($r.skipped)"
    }
}
finally {
    # Leave nothing behind if a check failed half-way.
    if ($state.StagingId) {
        $left = Invoke-Tool 'ad_get_gpo' @{ gpo = $state.StagingId; domain = $LabDomain }
        if (-not $left.isError) { Invoke-Tool 'ad_delete_gpo' @{ gpo = $state.StagingId; domain = $LabDomain } | Out-Null; Write-Warning "Cleanup: deleted GPO $($state.StagingId)" }
    }
    if ($state.GpoId) {
        $left = Invoke-Tool 'ad_get_gpo' @{ gpo = $state.GpoId; domain = $LabDomain }
        if (-not $left.isError) { Invoke-Tool 'ad_delete_gpo' @{ gpo = $state.GpoId; domain = $LabDomain } | Out-Null; Write-Warning "Cleanup: deleted GPO $($state.GpoId)" }
    }
    if ($state.Ou) {
        $left = Invoke-Tool 'ad_get_object' @{ identity = $state.Ou; domain = $LabDomain }
        if (-not $left.isError) { Invoke-Tool 'ad_delete_object' @{ identity = $state.Ou; recursive = $true; removeProtection = $true; domain = $LabDomain } | Out-Null; Write-Warning "Cleanup: deleted $($state.Ou)" }
    }
    Stop-McpServer $rw
    $rw.Stderr.Result | Set-Content -Path "$run\server-stderr.log" -Encoding UTF8
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed. Logs: $run"
if ($failed -gt 0) { exit 1 }
