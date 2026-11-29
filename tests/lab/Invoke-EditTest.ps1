<#
.SYNOPSIS
    End-to-end test of the ActiveDirectoryMCP edit and rollback tools in a lab domain.

.DESCRIPTION
    Starts the server in ReadWrite mode and talks MCP JSON-RPC to it over stdio (one process for the whole run, so
    nothing depends on an external client). Creates a work OU below the seeded test OU (tests/lab/Seed-Lab.ps1),
    runs every edit tool against objects in it, rolls each change back and checks the result, then removes the work
    OU again through rollbacks. Change log and audit files go to a fresh folder under -WorkFolder.
    Writes only below OU=<OuName>. Run on the lab management machine as an account that can manage that OU.

.EXAMPLE
    .\Invoke-EditTest.ps1 -ServerExe C:\ADMCP\server\ActiveDirectoryMCP.exe -LabDomain corp.example -TrustedDomain other.example -TrustedMember Administrator
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$TrustedDomain,
    [string]$TrustedMember = 'Administrator',
    [string]$OuName = 'ActiveDirectoryMCP-Test',
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-edit-test'),
    [int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null

#region minimal MCP stdio client
function Start-Server([hashtable]$Environment) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ServerExe
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding $false
    foreach ($k in $Environment.Keys) { $psi.EnvironmentVariables[$k] = $Environment[$k] }
    $p = [System.Diagnostics.Process]::Start($psi)
    $server = [pscustomobject]@{
        Process = $p
        Writer  = New-Object System.IO.StreamWriter($p.StandardInput.BaseStream, (New-Object System.Text.UTF8Encoding $false))
        Stderr  = $p.StandardError.ReadToEndAsync()
        NextId  = 1
    }
    $server.Writer.AutoFlush = $true
    $init = Send-Request $server 'initialize' @{ protocolVersion = '2025-06-18'; capabilities = @{}; clientInfo = @{ name = 'admcp-edit-test'; version = '1.0' } }
    if (-not $init.serverInfo) { throw 'initialize returned no serverInfo' }
    $server.Writer.WriteLine((@{ jsonrpc = '2.0'; method = 'notifications/initialized' } | ConvertTo-Json -Compress))
    return $server
}

function Send-Request($Server, [string]$Method, $Params) {
    $id = $Server.NextId
    $Server.NextId++
    $Server.Writer.WriteLine((@{ jsonrpc = '2.0'; id = $id; method = $Method; params = $Params } | ConvertTo-Json -Depth 30 -Compress))
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $read = $Server.Process.StandardOutput.ReadLineAsync()
        $left = [int][Math]::Max(1, ($deadline - (Get-Date)).TotalMilliseconds)
        if (-not $read.Wait($left)) { throw "Timeout waiting for $Method" }
        $line = $read.Result
        if ($null -eq $line) { throw "Server exited during ${Method}: $($Server.Stderr.Result)" }
        $message = $line | ConvertFrom-Json
        if ($message.id -eq $id) {
            if ($message.error) { throw "JSON-RPC error for ${Method}: $($message.error.message)" }
            return $message.result
        }
    }
}

function Stop-Server($Server) {
    try { $Server.Writer.Close() } catch { }
    if (-not $Server.Process.WaitForExit(10000)) { $Server.Process.Kill() }
}
#endregion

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

function Invoke-Tool([string]$Tool, [hashtable]$Arguments = @{}) {
    return Send-Request $script:rw 'tools/call' @{ name = $Tool; arguments = $Arguments }
}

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

function Rollback([string]$ChangeId, [bool]$Force = $false) {
    $r = Call 'ad_rollback_change' @{ changeId = $ChangeId; force = $Force }
    Assert-True ([bool]$r.changeId) "rollback of $ChangeId returned no changeId"
    return $r
}

function Get-Obj([string]$Identity, [string[]]$Attributes) {
    $a = @{ identity = $Identity; domain = $LabDomain }
    if ($Attributes) { $a.attributes = $Attributes }
    return (Call 'ad_get_object' $a).object
}

function Test-Gone([string]$Identity) {
    $r = Invoke-Tool 'ad_get_object' @{ identity = $Identity; domain = $LabDomain }
    return [bool]$r.isError
}

$editTools = 'ad_create_user', 'ad_create_group', 'ad_create_ou', 'ad_set_attributes', 'ad_set_account_state', 'ad_reset_password',
'ad_set_group_membership', 'ad_move_object', 'ad_rename_object', 'ad_delete_object', 'ad_restore_object', 'ad_rollback_change', 'ad_list_changes'

Check 'ReadOnly mode lists no edit tools' {
    $ro = Start-Server @{ ADMCP__Audit__Path = "$run\audit-ro" }
    try { $names = @((Send-Request $ro 'tools/list' @{}).tools | ForEach-Object name) } finally { Stop-Server $ro }
    $present = @($editTools | Where-Object { $names -contains $_ })
    Assert-True ($present.Count -eq 0) "edit tools in ReadOnly mode: $($present -join ',')"
    "$($names.Count) tools"
}

$rw = Start-Server @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit" }
$state = @{}

try {
    Check 'ReadWrite mode lists the edit tools with annotations' {
        $tools = (Send-Request $rw 'tools/list' @{}).tools
        $names = @($tools | ForEach-Object name)
        $missing = @($editTools | Where-Object { $names -notcontains $_ })
        Assert-True ($missing.Count -eq 0) "missing: $($missing -join ',')"
        $delete = $tools | Where-Object name -eq 'ad_delete_object'
        Assert-True ($delete.annotations.destructiveHint -eq $true -and $delete.annotations.readOnlyHint -eq $false) 'ad_delete_object annotations'
        "$($names.Count) tools"
    }

    Check 'domain and seed data' {
        $d = Call 'ad_get_domain_info' @{ domain = $LabDomain }
        $state.DomainDn = $d.domain.DistinguishedName
        $state.TestOu = "OU=$OuName,$($state.DomainDn)"
        $state.Manager = (Call 'ad_get_user' @{ identity = 'admcp-u001'; domain = $LabDomain }).object.DistinguishedName
        Assert-True ([bool]$d.recycleBinEnabled) 'the AD Recycle Bin must be enabled for the delete/restore checks'
        "testOu=$($state.TestOu)"
    }

    Check 'ad_create_ou dryRun writes nothing' {
        $r = Call 'ad_create_ou' @{ name = "admcp-e2e-ou-$stamp"; path = $state.TestOu; dryRun = $true; domain = $LabDomain }
        Assert-True ($r.dryRun -and -not $r.changeId) 'dry run returned a changeId'
        Assert-True (Test-Gone $r.target) "$($r.target) exists after a dry run"
        $r.note
    }

    Check 'ad_create_ou (protected)' {
        $r = Call 'ad_create_ou' @{ name = "admcp-e2e-ou-$stamp"; path = $state.TestOu; domain = $LabDomain }
        $state.Ou = $r.target
        $state.OuChange = $r.changeId
        $o = Get-Obj $state.Ou @('ProtectedFromAccidentalDeletion')
        Assert-True ($o.ProtectedFromAccidentalDeletion -eq $true) 'OU not protected'
        "$($r.target) change=$($r.changeId)"
    }

    Check 'ad_create_user with a generated password' {
        $sam = "admcp-e2e-$stamp"
        $r = Call 'ad_create_user' @{ name = $sam; path = $state.Ou; generatePassword = $true; description = 'e2e user'; domain = $LabDomain }
        Assert-True ("$($r.generatedPassword)".Length -eq 24) 'no generated password'
        $u = (Call 'ad_get_user' @{ identity = $sam; domain = $LabDomain }).object
        Assert-True ($u.Enabled -eq $true) 'user not enabled'
        $state.User = $sam
        $state.UserDn = $u.DistinguishedName
        $state.UserGuid = "$($u.ObjectGUID)"
        $state.UserChange = $r.changeId
        "$($u.DistinguishedName) upn=$($u.UserPrincipalName)"
    }

    Check 'ad_create_user refuses a duplicate sAMAccountName' {
        Expect-Error 'ad_create_user' @{ name = "dup-$stamp"; samAccountName = $state.User; path = $state.Ou; domain = $LabDomain } 'already exists' | Out-Null
        'refused'
    }

    Check 'ad_create_group (Global and DomainLocal)' {
        $g = Call 'ad_create_group' @{ name = "admcp-e2e-g-$stamp"; path = $state.Ou; domain = $LabDomain }
        $dl = Call 'ad_create_group' @{ name = "admcp-e2e-dl-$stamp"; scope = 'DomainLocal'; path = $state.Ou; domain = $LabDomain }
        $state.Group = "admcp-e2e-g-$stamp"
        $state.GroupChange = $g.changeId
        $state.DlGroup = "admcp-e2e-dl-$stamp"
        $state.DlChange = $dl.changeId
        "$($g.target); $($dl.target)"
    }

    Check 'ad_set_attributes and rollback' {
        $r = Call 'ad_set_attributes' @{ identity = $state.User; replace = @{ description = 'changed'; manager = $state.Manager; info = 'e2e' }; add = @{ otherTelephone = @('111', '222') }; domain = $LabDomain }
        $u = Get-Obj $state.User @('description', 'manager', 'info', 'otherTelephone')
        Assert-True ($u.description -eq 'changed' -and $u.manager -eq $state.Manager -and @($u.otherTelephone).Count -eq 2) "after: $($u | ConvertTo-Json -Compress)"
        Rollback $r.changeId | Out-Null
        $u = Get-Obj $state.User @('description', 'manager', 'info', 'otherTelephone')
        Assert-True ($u.description -eq 'e2e user') "description $($u.description)"
        Assert-True (-not $u.manager -and -not $u.info -and @($u.otherTelephone | Where-Object { $_ }).Count -eq 0) "rolled back: $($u | ConvertTo-Json -Compress)"
        "change=$($r.changeId)"
    }

    Check 'rollback refuses after a later change; force=true rolls back' {
        $one = Call 'ad_set_attributes' @{ identity = $state.User; replace = @{ title = 'one' }; domain = $LabDomain }
        Call 'ad_set_attributes' @{ identity = $state.User; replace = @{ title = 'two' }; domain = $LabDomain } | Out-Null
        $text = Expect-Error 'ad_rollback_change' @{ changeId = $one.changeId } 'changed after'
        Assert-True ((Get-Obj $state.User @('title')).title -eq 'two') 'refused rollback changed the object'
        Rollback $one.changeId $true | Out-Null
        Assert-True (-not (Get-Obj $state.User @('title')).title) 'title not cleared'
        'refused, then forced'
    }

    Check 'Disable and rollback' {
        $r = Call 'ad_set_account_state' @{ identity = $state.User; action = 'Disable'; domain = $LabDomain }
        Assert-True ((Call 'ad_get_user' @{ identity = $state.User; domain = $LabDomain }).object.Enabled -eq $false) 'not disabled'
        Rollback $r.changeId | Out-Null
        Assert-True ((Call 'ad_get_user' @{ identity = $state.User; domain = $LabDomain }).object.Enabled -eq $true) 'not enabled again'
        "change=$($r.changeId)"
    }

    Check 'Enable of an enabled account rolls back to enabled' {
        $r = Call 'ad_set_account_state' @{ identity = $state.User; action = 'Enable'; domain = $LabDomain }
        Rollback $r.changeId | Out-Null
        Assert-True ((Call 'ad_get_user' @{ identity = $state.User; domain = $LabDomain }).object.Enabled -eq $true) 'rollback disabled the account'
        'still enabled'
    }

    Check 'SetExpiration and rollback' {
        $before = "$((Get-Obj $state.User @('accountExpires')).accountExpires)"
        $r = Call 'ad_set_account_state' @{ identity = $state.User; action = 'SetExpiration'; expiration = '2030-01-31T00:00:00Z'; domain = $LabDomain }
        $set = "$((Get-Obj $state.User @('accountExpires')).accountExpires)"
        Assert-True ($set -ne $before) "accountExpires unchanged ($set)"
        Rollback $r.changeId | Out-Null
        $after = "$((Get-Obj $state.User @('accountExpires')).accountExpires)"
        Assert-True ($after -eq $before) "accountExpires $after, expected $before"
        "before=$before set=$set"
    }

    Check 'Unlock is recorded as irreversible' {
        $r = Call 'ad_set_account_state' @{ identity = $state.User; action = 'Unlock'; domain = $LabDomain }
        Assert-True ($r.reversible -eq $false) 'unlock marked reversible'
        Expect-Error 'ad_rollback_change' @{ changeId = $r.changeId } 'cannot be rolled back' | Out-Null
        'refused'
    }

    Check 'ad_reset_password: given password masked in audit, generated returned' {
        $secret = 'E2e!' + [guid]::NewGuid().ToString('N').Substring(0, 16) + 'aZ9'
        $r = Call 'ad_reset_password' @{ identity = $state.User; newPassword = $secret; changePasswordAtLogon = $true; domain = $LabDomain }
        Assert-True ($r.reversible -eq $false -and -not $r.generatedPassword) 'unexpected result'
        $g = Call 'ad_reset_password' @{ identity = $state.User; domain = $LabDomain }
        Assert-True ("$($g.generatedPassword)".Length -eq 24) 'no generated password'
        $audit = @(Get-ChildItem "$run\audit" -Filter *.jsonl | Get-Content -Raw) -join "`n"
        Assert-True ($audit -notmatch [regex]::Escape($secret) -and $audit -notmatch [regex]::Escape($g.generatedPassword)) 'password found in the audit log'
        Assert-True ($audit -match '"newPassword":"\*\*\*"') 'masked value not found in the audit log'
        $changes = @(Get-ChildItem "$run\changes" -Filter *.json | Get-Content -Raw) -join "`n"
        Assert-True ($changes -notmatch [regex]::Escape($secret)) 'password found in the change log'
        'masked'
    }

    Check 'ad_set_group_membership and rollback' {
        $r = Call 'ad_set_group_membership' @{ group = $state.Group; add = @($state.User, 'admcp-u001'); domain = $LabDomain }
        $members = @((Get-Obj $state.Group @('member')).member)
        Assert-True ($members.Count -eq 2) "members $($members.Count)"
        $again = Call 'ad_set_group_membership' @{ group = $state.Group; add = @($state.User); domain = $LabDomain }
        Assert-True (-not $again.changeId -and $again.note -match 'already a member') "repeat: $($again.note)"
        Rollback $r.changeId | Out-Null
        $members = @((Get-Obj $state.Group @('member')).member | Where-Object { $_ })
        Assert-True ($members.Count -eq 0) "members after rollback $($members.Count)"
        'added 2, skipped 1, rolled back'
    }

    if ($TrustedDomain) {
        Check 'member from a trusted forest (foreign security principal) and rollback' {
            $r = Call 'ad_set_group_membership' @{ group = $state.DlGroup; add = @($TrustedMember); memberDomain = $TrustedDomain; domain = $LabDomain }
            $members = @((Get-Obj $state.DlGroup @('member')).member)
            Assert-True ($members.Count -eq 1 -and $members[0] -match 'CN=ForeignSecurityPrincipals') "members: $($members -join '; ')"
            Rollback $r.changeId | Out-Null
            $left = @((Get-Obj $state.DlGroup @('member')).member | Where-Object { $_ })
            Assert-True ($left.Count -eq 0) "members after rollback: $($left -join '; ')"
            "fsp=$($members[0])"
        }
    }

    Check 'ad_rename_object and rollback' {
        $r = Call 'ad_rename_object' @{ identity = $state.User; newName = "admcp-e2e-renamed-$stamp"; domain = $LabDomain }
        Assert-True ($r.target -like "CN=admcp-e2e-renamed-$stamp,*") "target $($r.target)"
        Rollback $r.changeId | Out-Null
        Assert-True ((Get-Obj $state.UserGuid).DistinguishedName -eq $state.UserDn) 'DN not restored'
        'renamed and back'
    }

    Check 'ad_move_object and rollback' {
        $r = Call 'ad_move_object' @{ identity = $state.User; targetPath = $state.TestOu; domain = $LabDomain }
        Assert-True ($r.target -eq "CN=$($state.User),$($state.TestOu)") "target $($r.target)"
        Rollback $r.changeId | Out-Null
        Assert-True ((Get-Obj $state.UserGuid).DistinguishedName -eq $state.UserDn) 'not moved back'
        'moved and back'
    }

    Check 'ad_delete_object on the protected OU fails with the AD error' {
        $text = Expect-Error 'ad_delete_object' @{ identity = $state.Ou; recursive = $true; domain = $LabDomain } 'protected from accidental deletion'
        Assert-True (-not (Test-Gone $state.Ou)) 'protected OU was deleted'
        $text
    }

    Check 'ad_delete_object and rollback from the Recycle Bin' {
        $dry = Call 'ad_delete_object' @{ identity = $state.User; dryRun = $true; domain = $LabDomain }
        Assert-True ($dry.dryRun -and $dry.reversible) 'dry run'
        $r = Call 'ad_delete_object' @{ identity = $state.User; domain = $LabDomain }
        Assert-True (Test-Gone $state.UserGuid) 'user still there'
        Rollback $r.changeId | Out-Null
        $u = Get-Obj $state.UserGuid
        Assert-True ($u.DistinguishedName -eq $state.UserDn) "restored as $($u.DistinguishedName)"
        "restored $($u.DistinguishedName)"
    }

    Check 'ad_delete_object then ad_restore_object by name' {
        Call 'ad_delete_object' @{ identity = $state.Group; domain = $LabDomain } | Out-Null
        $listed = Call 'ad_list_deleted_objects' @{ name = $state.Group; domain = $LabDomain }
        Assert-True ($listed.total -ge 1) 'not in deleted objects'
        $r = Call 'ad_restore_object' @{ identity = $state.Group; domain = $LabDomain }
        Assert-True (-not (Test-Gone $state.Group)) 'group not restored'
        "restored $($r.target)"
    }

    Check 'ad_list_changes and admcp://changes/{changeId}' {
        $list = Call 'ad_list_changes' @{ target = $state.Ou; pageSize = 100 }
        Assert-True ($list.total -ge 15) "changes $($list.total)"
        $res = Send-Request $rw 'resources/read' @{ uri = "admcp://changes/$($state.UserChange)" }
        $record = $res.contents[0].text | ConvertFrom-Json
        Assert-True ($record.operation -eq 'Create' -and "$($record.targetGuid)" -eq $state.UserGuid) 'wrong change record'
        "changes=$($list.total)"
    }

    Check 'ad_delete_object removeProtection, rollback restores it protected' {
        $ou2 = Call 'ad_create_ou' @{ name = "admcp-e2e-ou2-$stamp"; path = $state.Ou; domain = $LabDomain }
        $d = Call 'ad_delete_object' @{ identity = $ou2.target; removeProtection = $true; domain = $LabDomain }
        Assert-True (Test-Gone $ou2.target) 'OU still there'
        Rollback $d.changeId | Out-Null
        Assert-True ((Get-Obj $ou2.target @('ProtectedFromAccidentalDeletion')).ProtectedFromAccidentalDeletion -eq $true) 'restored OU not protected'
        Rollback $ou2.changeId | Out-Null
        Assert-True (Test-Gone $ou2.target) 'create rollback left the OU'
        'deleted, restored protected, removed'
    }

    Check 'rollback of the creates removes the objects and the protected OU' {
        foreach ($c in $state.UserChange, $state.GroupChange, $state.DlChange) { Rollback $c | Out-Null }
        $r = Rollback $state.OuChange
        $state.OuRollback = $r.changeId
        Assert-True (Test-Gone $state.Ou) 'OU still there'
        'all removed'
    }

    Check 'rollback of the rollback restores the OU protected, and removes it again' {
        $r = Rollback $state.OuRollback
        $o = Get-Obj $state.Ou @('ProtectedFromAccidentalDeletion')
        Assert-True ($o.ProtectedFromAccidentalDeletion -eq $true) 'restored OU not protected'
        Rollback $r.changeId | Out-Null
        Assert-True (Test-Gone $state.Ou) 'OU still there'
        'restored protected, removed again'
    }
}
finally {
    Stop-Server $rw
    $rw.Stderr.Result | Set-Content -Path "$run\server-stderr.log" -Encoding UTF8
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed. Logs: $run"
if ($failed -gt 0) { exit 1 }
