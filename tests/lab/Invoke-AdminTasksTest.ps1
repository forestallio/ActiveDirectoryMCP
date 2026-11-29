<#
.SYNOPSIS
    End-to-end test of the permission, object creation and status tools (PLAN Phase 5) in a lab domain.

.DESCRIPTION
    Starts the server in ReadWrite mode over stdio (scripts/McpStdioClient.ps1). Creates a work OU below the seeded test OU, edits its
    permissions, owner and audit entries (SACL) and rolls the edits back, creates a computer, a contact, a subnet (198.18.x.0/24, configuration partition), a gMSA and a
    fine-grained password policy, reads replication status, per-DC last logon and LAPS data, then removes everything with one
    ad_rollback_changes call for the server session. LabDomain must be the forest root domain (for the subnet path).

.EXAMPLE
    .\Invoke-AdminTasksTest.ps1 -ServerExe C:\ActiveDirectoryMCP\ActiveDirectoryMCP.exe -LabDomain corp.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$OuName = 'ActiveDirectoryMCP-Test',
    [string]$Helpdesk = 'admcp-helpdesk',
    [string]$Group = 'admcp-g-level1',
    [string]$LogonUser = 'Administrator',
    [string]$Computer = 'admcp-c01$',
    # A computer that is a Windows LAPS client with encryption (optional). When it is this machine, the password is rotated
    # with Reset-LapsPassword and the decrypted password is checked against the local account.
    [string]$LapsComputer,
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-admin-test'),
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\McpStdioClient.ps1')
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null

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

# Leading comma: keep one-element arrays (Windows PowerShell 5.1 has no .Count on a single object).
function Aces { , @((Call 'ad_get_object_acl' @{ identity = $state.Ou; domain = $LabDomain }).aces) }
function Acl { Call 'ad_get_object_acl' @{ identity = $state.Ou; domain = $LabDomain } }
function TrusteeAces([string]$Name) { , @((Aces) | Where-Object { "$($_.trustee)" -like "*\$Name" -and -not $_.isInherited }) }

$editTools = 'ad_set_object_acl', 'ad_create_object', 'ad_create_computer', 'ad_create_service_account', 'ad_create_password_policy'
$readTools = 'ad_get_replication_status', 'ad_get_last_logon', 'ad_get_laps_password'

Check 'ReadOnly mode: new read tools only' {
    $ro = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Audit__Path = "$run\audit-ro" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-admin-test
    try { $names = @((Send-McpRequest $ro 'tools/list').tools | ForEach-Object name) } finally { Stop-McpServer $ro }
    $missing = @($readTools | Where-Object { $names -notcontains $_ })
    $present = @($editTools | Where-Object { $names -contains $_ })
    Assert-True ($missing.Count -eq 0 -and $present.Count -eq 0) "missing: $($missing -join ','); edit tools present: $($present -join ',')"
    "$($names.Count) tools"
}

$rw = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-admin-test
$state = @{}
try {
    Check 'ReadWrite mode lists the new tools' {
        $names = @((Send-McpRequest $rw 'tools/list').tools | ForEach-Object name)
        $missing = @($editTools + $readTools | Where-Object { $names -notcontains $_ })
        Assert-True ($missing.Count -eq 0) "missing: $($missing -join ',')"
        "$($names.Count) tools"
    }

    Check 'work OU' {
        $d = Call 'ad_get_domain_info' @{ domain = $LabDomain }
        $state.DomainDn = $d.domain.DistinguishedName
        $state.TestOu = "OU=$OuName,$($state.DomainDn)"
        $state.Ou = (Call 'ad_create_ou' @{ name = "admcp-e2e-adm-$stamp"; path = $state.TestOu; domain = $LabDomain }).target
        $acl = Acl
        $state.AceCount = @($acl.aces).Count
        $state.Owner = $acl.owner
        $state.ExplicitAudit = @((Call 'ad_get_object_acl' @{ identity = $state.Ou; includeAudit = $true; domain = $LabDomain }).auditAces | Where-Object { -not $_.isInherited }).Count
        "$($state.Ou) aces=$($state.AceCount) owner=$($state.Owner) explicitAudit=$($state.ExplicitAudit)"
    }

    Check 'ad_set_object_acl: dry run, add delegated rights' {
        $reset = @{ trustee = $Helpdesk; rights = @('ExtendedRight'); objectType = 'Reset Password'; inheritance = 'Descendents'; inheritedObjectType = 'user' }
        $phone = @{ trustee = $Group; rights = @('ReadProperty', 'WriteProperty'); objectType = 'telephoneNumber'; inheritance = 'Descendents'; inheritedObjectType = 'user' }
        $state.Phone = $phone
        $dry = Call 'ad_set_object_acl' @{ identity = $state.Ou; add = @($reset, $phone); dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and -not $dry.changeId -and (TrusteeAces $Helpdesk).Count -eq 0) 'dry run changed the ACL'
        $r = Call 'ad_set_object_acl' @{ identity = $state.Ou; add = @($reset, $phone); domain = $LabDomain }
        $state.AclChanges = @($r.changeId)
        $h = TrusteeAces $Helpdesk
        Assert-True ($h.Count -eq 1 -and $h[0].objectTypeName -match 'Reset' -and $h[0].inheritedObjectTypeName -eq 'user') "helpdesk aces: $($h | ConvertTo-Json -Compress)"
        Assert-True ((TrusteeAces $Group).Count -eq 1) 'group ace missing'
        $r.note
    }

    Check 'ad_set_object_acl: remove exact entry, remove trustee, disable inheritance' {
        $a = Call 'ad_set_object_acl' @{ identity = $state.Ou; remove = @($state.Phone); domain = $LabDomain }
        Assert-True ((TrusteeAces $Group).Count -eq 0) 'exact remove failed'
        $b = Call 'ad_set_object_acl' @{ identity = $state.Ou; removeTrustees = @($Helpdesk); domain = $LabDomain }
        Assert-True ((TrusteeAces $Helpdesk).Count -eq 0) 'trustee purge failed'
        $c = Call 'ad_set_object_acl' @{ identity = $state.Ou; inheritance = 'DisableKeepCopies'; domain = $LabDomain }
        $acl = Acl
        Assert-True ($acl.daclProtected -eq $true) 'DACL not protected'
        Assert-True (@($acl.aces | Where-Object { $_.isInherited }).Count -eq 0 -and @($acl.aces).Count -ge $state.AceCount - 2) "copies not kept: $(@($acl.aces).Count) aces"
        $state.AclChanges += @($a.changeId, $b.changeId, $c.changeId)
        "aces after protection=$(@($acl.aces).Count)"
    }

    Check 'ad_set_object_acl: owner' {
        $r = Call 'ad_set_object_acl' @{ identity = $state.Ou; owner = $Group; domain = $LabDomain }
        Assert-True ($r.note -match 'Parts written: owner\.') "note: $($r.note)"
        Assert-True ("$((Acl).owner)" -like "*\$Group") "owner: $((Acl).owner)"
        $state.AclChanges += @($r.changeId)
        "owner=$((Acl).owner)"
    }

    Check 'ad_set_object_acl: audit entries (SACL) added and removed' {
        $audit = @{ trustee = 'Everyone'; rights = @('WriteProperty'); audit = 'Success'; objectType = 'description' }
        $a = Call 'ad_set_object_acl' @{ identity = $state.Ou; addAudit = @($audit); domain = $LabDomain }
        Assert-True ($a.note -match 'Parts written: SACL\.') "note: $($a.note)"
        $sacl = Call 'ad_get_object_acl' @{ identity = $state.Ou; includeAudit = $true; domain = $LabDomain }
        $mine = @($sacl.auditAces | Where-Object { -not $_.isInherited -and $_.trusteeSid -eq 'S-1-1-0' -and $_.objectTypeName -eq 'description' -and $_.audit -eq 'Success' })
        Assert-True ($mine.Count -eq 1 -and $sacl.saclProtected -ne $null) "audit entries: $($sacl.auditAces | ConvertTo-Json -Compress)"
        $b = Call 'ad_set_object_acl' @{ identity = $state.Ou; removeAuditTrustees = @('Everyone'); domain = $LabDomain }
        $left = @((Call 'ad_get_object_acl' @{ identity = $state.Ou; includeAudit = $true; domain = $LabDomain }).auditAces | Where-Object { -not $_.isInherited })
        Assert-True ($left.Count -eq $state.ExplicitAudit) "explicit audit entries left: $($left.Count)"
        $state.AclChanges += @($a.changeId, $b.changeId)
        "added and removed; inherited audit entries=$(@($sacl.auditAces | Where-Object { $_.isInherited }).Count)"
    }

    Check 'ACL, owner and SACL changes rolled back together restore the security descriptor' {
        $r = Call 'ad_rollback_changes' @{ changeIds = $state.AclChanges }
        Assert-True (-not $r.stopped -and $r.rolledBack -eq $state.AclChanges.Count) "rolledBack=$($r.rolledBack)/$($state.AclChanges.Count) stopped=$($r.stopped) $(($r.items | ForEach-Object { "$($_.status): $($_.note)" }) -join ' | ')"
        $acl = Acl
        Assert-True ($acl.daclProtected -ne $true -and @($acl.aces).Count -eq $state.AceCount -and (TrusteeAces $Helpdesk).Count -eq 0) "aces=$(@($acl.aces).Count) protected=$($acl.daclProtected)"
        Assert-True ($acl.owner -eq $state.Owner) "owner $($acl.owner), expected $($state.Owner)"
        $explicitAudit = @((Call 'ad_get_object_acl' @{ identity = $state.Ou; includeAudit = $true; domain = $LabDomain }).auditAces | Where-Object { -not $_.isInherited }).Count
        Assert-True ($explicitAudit -eq $state.ExplicitAudit) "explicit audit entries $explicitAudit, expected $($state.ExplicitAudit)"
        "changes=$($state.AclChanges.Count) aces=$(@($acl.aces).Count) owner=$($acl.owner)"
    }

    Check 'ad_create_computer' {
        $name = "admcpc$stamp"
        $r = Call 'ad_create_computer' @{ name = $name; path = $state.Ou; description = 'pre-staged by lab test'; dnsHostName = "$name.$LabDomain"; domain = $LabDomain }
        $c = (Call 'ad_get_computer' @{ identity = "$name`$"; domain = $LabDomain }).object
        Assert-True ($c.Enabled -eq $true -and $c.DNSHostName -eq "$name.$LabDomain") "computer: $($c.Enabled) $($c.DNSHostName)"
        $r.target
    }

    Check 'ad_create_object: contact with attributes' {
        $r = Call 'ad_create_object' @{ type = 'contact'; name = "admcp-e2e-contact-$stamp"; path = $state.Ou; attributes = @{ mail = 'contact@example.com'; givenName = 'Lab' }; domain = $LabDomain }
        $o = (Call 'ad_get_object' @{ identity = "$($r.targetGuid)"; attributes = @('mail', 'givenName', 'objectClass'); domain = $LabDomain }).object
        Assert-True ($o.mail -eq 'contact@example.com' -and $o.givenName -eq 'Lab') "contact: $($o | ConvertTo-Json -Compress)"
        $r.target
    }

    Check 'ad_create_object: subnet in the configuration partition' {
        $subnet = "198.18.$([int]$stamp.Substring(4, 2) + 100).0/24"
        $path = "CN=Subnets,CN=Sites,CN=Configuration,$($state.DomainDn)"
        $r = Call 'ad_create_object' @{ type = 'subnet'; name = $subnet; path = $path; attributes = @{ description = 'ActiveDirectoryMCP lab test' }; domain = $LabDomain }
        $o = (Call 'ad_get_object' @{ identity = "$($r.targetGuid)"; domain = $LabDomain }).object
        Assert-True ($o.DistinguishedName -like "CN=$subnet,*") "subnet by GUID: $($o.DistinguishedName)"
        $byDn = (Call 'ad_get_object' @{ identity = $o.DistinguishedName; attributes = @('description'); domain = $LabDomain }).object
        Assert-True ($byDn.description -eq 'ActiveDirectoryMCP lab test') "subnet by DN: $($byDn | ConvertTo-Json -Compress)"
        $r.target
    }

    Check 'ad_create_service_account (gMSA)' {
        $name = "admcpg$stamp"
        $r = Call 'ad_create_service_account' @{ name = $name; dnsHostName = "$name.$LabDomain"; principalsAllowedToRetrieveManagedPassword = @($Group); servicePrincipalNames = @("HTTP/$name.$LabDomain"); path = $state.Ou; domain = $LabDomain }
        $o = (Call 'ad_get_object' @{ identity = "$name`$"; attributes = @('objectClass', 'servicePrincipalName', 'msDS-GroupMSAMembership'); domain = $LabDomain }).object
        Assert-True ($o.ObjectClass -eq 'msDS-GroupManagedServiceAccount' -and "$($o.servicePrincipalName)" -match 'HTTP/') "gMSA: $($o.ObjectClass) $($o.servicePrincipalName)"
        $r.target
    }

    Check 'ad_create_password_policy applied to a group' {
        $r = Call 'ad_create_password_policy' @{ name = "admcp-e2e-pso-$stamp"; precedence = 950; minPasswordLength = 14; lockoutThreshold = 5; appliesTo = @($Group); domain = $LabDomain }
        $o = (Call 'ad_get_object' @{ identity = "$($r.targetGuid)"; attributes = @('msDS-PSOAppliesTo', 'msDS-MinimumPasswordLength', 'msDS-PasswordSettingsPrecedence'); domain = $LabDomain }).object
        Assert-True ("$($o.'msDS-PSOAppliesTo')" -like "CN=$Group,*" -and $o.'msDS-MinimumPasswordLength' -eq 14) "pso: $($o | ConvertTo-Json -Compress)"
        $r.target
    }

    Check 'ad_get_replication_status' {
        $r = Call 'ad_get_replication_status' @{ domain = $LabDomain }
        Assert-True (@($r.partners).Count -ge 1 -and $r.partners[0].server -and $r.partners[0].partner -and $r.partners[0].partner -notlike 'CN=*') "partners: $(@($r.partners).Count)"
        $failing = @($r.partners | Where-Object { $_.consecutiveReplicationFailures -gt 0 }).Count
        "partners=$(@($r.partners).Count) failing=$failing failureRecords=$(@($r.failures).Count) firstError=$((@($r.failures) | Select-Object -First 1).lastErrorMessage)"
    }

    Check 'ad_get_last_logon from every DC' {
        $r = Call 'ad_get_last_logon' @{ identity = $LogonUser; domain = $LabDomain }
        $dcs = @((Call 'ad_get_domain_info' @{ domain = $LabDomain }).domainControllers).Count
        Assert-True (@($r.domainControllers).Count -eq $dcs -and $r.lastLogon -and $r.lastLogonDc) "rows=$(@($r.domainControllers).Count) dcs=$dcs last=$($r.lastLogon)"
        "last=$($r.lastLogon) on $($r.lastLogonDc); timestamp=$($r.lastLogonTimestamp)"
    }

    Check 'ad_get_laps_password (LAPS module loads; no password stored in this lab)' {
        $r = Invoke-Tool 'ad_get_laps_password' @{ identity = $Computer; domain = $LabDomain }
        $text = ($r.content | ForEach-Object text) -join ' '
        Assert-True (-not $r.isError) "error: $text"
        $p = $r.structuredContent
        "passwords=$(@($p.passwords).Count) source=$((@($p.passwords) | Select-Object -First 1).source) note=$($p.note)"
    }

    if ($LapsComputer) {
        Check 'ad_get_laps_password decrypts an encrypted Windows LAPS password (with history)' {
            $local = $LapsComputer.TrimEnd('$') -eq $env:COMPUTERNAME
            if ($local) { Reset-LapsPassword; Start-Sleep -Seconds 20 }
            $r = Call 'ad_get_laps_password' @{ identity = $LapsComputer; includeHistory = $true; domain = $LabDomain }
            $current = @($r.passwords)[0]
            Assert-True ($current.decryptionStatus -eq 'Success' -and $current.source -eq 'EncryptedPassword' -and "$($current.password)".Length -gt 0) "current: source=$($current.source) decryption=$($current.decryptionStatus)"
            $history = @($r.passwords).Count - 1
            $works = 'not checked (remote computer)'
            if ($local) {
                Assert-True ($history -ge 1) "history entries $history after a reset"
                Add-Type -AssemblyName System.DirectoryServices.AccountManagement
                $works = (New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine')).ValidateCredentials($current.account, "$($current.password)")
                Assert-True $works 'the decrypted password does not log on'
            }
            "account=$($current.account) decryptor=$($current.authorizedDecryptor) history=$history passwordWorks=$works"
        }
    }

    Check 'ad_rollback_changes session=current removes everything' {
        $r = Call 'ad_rollback_changes' @{ session = 'current' }
        $failed = @($r.items | Where-Object { $_.status -in 'Failed', 'NotAttempted' })
        Assert-True (-not $r.stopped -and $failed.Count -eq 0) "stopped: $(($failed | ForEach-Object { "$($_.tool) $($_.status): $($_.note)" }) -join ' | ')"
        $gone = Invoke-Tool 'ad_get_object' @{ identity = $state.Ou; domain = $LabDomain }
        Assert-True ([bool]$gone.isError) 'work OU still there'
        "selected=$($r.selected) rolledBack=$($r.rolledBack) skipped=$($r.skipped)"
    }
}
finally {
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
