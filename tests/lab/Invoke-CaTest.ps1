<#
.SYNOPSIS
    End-to-end test of the ActiveDirectoryMCP CA-side tools (AD CS step B) against a lab enterprise CA.

.DESCRIPTION
    Starts the server in ReadWrite mode and talks MCP JSON-RPC to it over stdio (scripts/McpStdioClient.ps1). Copies a template to
    admcp-e2e-pend-<time> that needs CA manager approval, grants Enroll to EnrollGroup and publishes it; requests three certificates with
    certreq (machine key set): one from WebServer (issued at once) and two from the copy (pending). Then reads the CA status and database,
    approves one pending request and denies the other, puts the issued certificate on hold and rolls that back, revokes certificates for
    good (irreversible), publishes a CRL, changes CA settings and a CA permission and rolls them back, restarts Certificate Services, and
    finally rolls back the whole session. Issued and revoked test certificates stay in the CA database (a CA keeps its history).
    Run on the lab management machine as an Enterprise Admin who is also in EnrollGroup.

.EXAMPLE
    .\Invoke-CaTest.ps1 -ServerExe C:\ActiveDirectoryMCP\ActiveDirectoryMCP.exe -LabDomain corp.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$EnrollGroup = 'Domain Admins',
    [string]$PermissionGroup = 'admcp-g-level1',
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-ca-test'),
    [int]$TimeoutSeconds = 240
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\McpStdioClient.ps1')
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null
$copyName = "admcp-e2e-pend-$stamp"
$subjectPrefix = "admcp-e2e-$stamp"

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
    if (-not $Arguments.ContainsKey('domain') -and $Tool -notlike 'ad_rollback*') { $Arguments.domain = $LabDomain }
    $r = Invoke-Tool $Tool $Arguments
    if ($r.isError) { throw "$Tool error: $(($r.content | ForEach-Object text) -join ' ')" }
    return $r.structuredContent
}

function Expect-Error([string]$Tool, [hashtable]$Arguments, [string]$Pattern) {
    if (-not $Arguments.ContainsKey('domain') -and $Tool -notlike 'ad_rollback*') { $Arguments.domain = $LabDomain }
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

function Status { Call 'ad_get_ca_status' @{ ca = $state.Ca } }
function Request([int]$Id) { (Call 'ad_get_ca_request' @{ ca = $state.Ca; requestId = $Id }) }

# certreq with a machine key; returns the request ID. The template goes in -attrib (an INF template is looked up in the client's template cache,
# which does not know a just-created template). Retries while the CA has not loaded a just-published template yet.
function Submit([string]$Template, [string]$Name) {
    $inf = Join-Path $run "$Name.inf"; $csr = Join-Path $run "$Name.csr"; $cer = Join-Path $run "$Name.cer"
    @"
[NewRequest]
Subject = "CN=$Name.$LabDomain"
KeyLength = 2048
MachineKeySet = TRUE
RequestType = PKCS10
"@ | Set-Content $inf -Encoding ascii
    $new = certreq -new -q -machine $inf $csr 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "certreq -new: $new" }
    for ($i = 0; $i -lt 18; $i++) {
        $out = certreq -submit -q -attrib "CertificateTemplate:$Template" -config $state.Ca $csr $cer 2>&1 | Out-String
        $m = [regex]::Match($out, 'RequestId:\s*"?(\d+)')
        if ($m.Success) { return [int]$m.Groups[1].Value }
        Start-Sleep -Seconds 5
    }
    throw "certreq -submit for $Template failed: $out"
}

$editTools = 'ad_revoke_certificate', 'ad_approve_certificate_request', 'ad_deny_certificate_request', 'ad_publish_crl', 'ad_set_ca_setting', 'ad_set_ca_permission', 'ad_restart_ca_service'
$readTools = 'ad_get_ca_status', 'ad_list_ca_requests', 'ad_get_ca_request'

Check 'ReadOnly mode: CA read tools only' {
    $ro = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Audit__Path = "$run\audit-ro" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-ca-test
    try { $names = @((Send-McpRequest $ro 'tools/list').tools | ForEach-Object name) } finally { Stop-McpServer $ro }
    $missing = @($readTools | Where-Object { $names -notcontains $_ })
    $present = @($editTools | Where-Object { $names -contains $_ })
    Assert-True ($missing.Count -eq 0 -and $present.Count -eq 0) "missing read tools: $($missing -join ','); edit tools present: $($present -join ',')"
    "$($names.Count) tools"
}

$rw = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-ca-test
$state = @{}
try {
    Check 'ReadWrite mode lists the CA tools' {
        $names = @((Send-McpRequest $rw 'tools/list').tools | ForEach-Object name)
        $missing = @($editTools + $readTools | Where-Object { $names -notcontains $_ })
        Assert-True ($missing.Count -eq 0) "missing: $($missing -join ',')"
        "$($names.Count) tools"
    }

    Check 'ad_get_ca_status: type, flags, periods, permissions, roles, service' {
        $s = Call 'ad_get_ca_status'
        $state.Ca = $s.ca.configString
        Assert-True ($s.settings.caType -like 'Enterprise*' -and @($s.settings.editFlags.flags).Count -gt 0 -and $s.settings.crlPeriod) "settings: $($s.settings | ConvertTo-Json -Compress -Depth 4)"
        Assert-True (@($s.permissions | Where-Object { $_.rights -contains 'ManageCA' }).Count -ge 1 -and @($s.callerRoles) -contains 'ManageCA') 'permissions or roles missing'
        Assert-True ($s.serviceState -eq 'Running') "service: $($s.serviceState) $($s.note)"
        $state.EditFlags = $s.settings.editFlags.value
        $state.Permissions = ($s.permissions | ConvertTo-Json -Compress -Depth 4)
        "$($state.Ca): $($s.settings.caType); EditFlags $(@($s.settings.editFlags.flags) -join '+'); CRL $($s.settings.crlPeriod); roles $(@($s.callerRoles) -join ',')"
    }

    Check 'setup: template copy that needs approval, Enroll, published' {
        $c = Call 'ad_copy_certificate_template' @{ source = 'WebServer'; name = $copyName }
        Call 'ad_set_certificate_template' @{ template = $copyName; requireManagerApproval = $true } | Out-Null
        $t = (Call 'ad_get_certificate_template' @{ template = $copyName }).template
        Call 'ad_set_object_acl' @{ identity = $t.distinguishedName; add = @(@{ trustee = $EnrollGroup; rights = @('ExtendedRight'); objectType = 'Certificate-Enrollment' }) } | Out-Null
        Call 'ad_publish_certificate_template' @{ template = $copyName; ca = $state.Ca } | Out-Null
        Assert-True ($t.managerApproval -or (Call 'ad_get_certificate_template' @{ template = $copyName }).template.managerApproval) 'approval not set'
        "copy $copyName ($($c.changeId))"
    }

    Check 'certreq: one issued (WebServer), two pending (approval template)' {
        $state.Issued = Submit 'WebServer' "$subjectPrefix-a"
        $state.Pending1 = Submit $copyName "$subjectPrefix-b"
        $state.Pending2 = Submit $copyName "$subjectPrefix-c"
        Assert-True ((Request $state.Issued).request.status -eq 'Issued') 'WebServer request not issued'
        Assert-True ((Request $state.Pending1).request.status -eq 'Pending' -and (Request $state.Pending2).request.status -eq 'Pending') 'requests not pending'
        "issued=$($state.Issued) pending=$($state.Pending1),$($state.Pending2)"
    }

    Check 'ad_list_ca_requests and ad_get_ca_request: filters and certificate details' {
        $pending = @((Call 'ad_list_ca_requests' @{ ca = $state.Ca; status = 'Pending'; pageSize = 200 }).items | ForEach-Object requestId)
        Assert-True ($pending -contains $state.Pending1 -and $pending -contains $state.Pending2) "pending: $($pending -join ',')"
        $byTemplate = @((Call 'ad_list_ca_requests' @{ ca = $state.Ca; template = $copyName }).items)
        Assert-True ($byTemplate.Count -eq 2 -and @($byTemplate | Where-Object template -eq $copyName).Count -eq 2) "by template: $($byTemplate.Count)"
        $all = @((Call 'ad_list_ca_requests' @{ ca = $state.Ca; pageSize = 5 }).items)
        Assert-True ($all[0].requestId -ge $all[-1].requestId) 'not newest first'
        $one = Request $state.Issued
        Assert-True ($one.certificate.subject -like "*$subjectPrefix-a*" -and @($one.certificate.extendedKeyUsages | ForEach-Object name) -contains 'Server Authentication') "cert: $($one.certificate | ConvertTo-Json -Compress -Depth 3)"
        Assert-True ($one.request.serialNumber -and $one.request.thumbprint -and $one.request.template -eq 'WebServer') "request: $($one.request | ConvertTo-Json -Compress)"
        $state.Serial = $one.request.serialNumber
        $exp = @((Call 'ad_list_ca_requests' @{ ca = $state.Ca; status = 'Issued'; expiresWithinDays = 800; requestId = $state.Issued }).items)
        Assert-True ($exp.Count -eq 1) 'expiresWithinDays did not match the 2-year certificate'
        "pending=$($pending.Count) serial=$($state.Serial)"
    }

    Check 'approve one pending request, deny the other: irreversible' {
        $a = Call 'ad_approve_certificate_request' @{ ca = $state.Ca; requestId = $state.Pending1 }
        Assert-True ((Request $state.Pending1).request.status -eq 'Issued' -and -not $a.reversible) "approve: $($a.note)"
        Expect-Error 'ad_rollback_change' @{ changeId = $a.changeId } 'cannot be rolled back' | Out-Null
        Expect-Error 'ad_approve_certificate_request' @{ ca = $state.Ca; requestId = $state.Pending1 } 'not pending' | Out-Null
        $d = Call 'ad_deny_certificate_request' @{ ca = $state.Ca; requestId = $state.Pending2 }
        Assert-True ((Request $state.Pending2).request.status -eq 'Denied' -and -not $d.reversible) 'deny failed'
        "approved $($state.Pending1), denied $($state.Pending2)"
    }

    Check 'hold, rollback releases it; a final revocation is irreversible' {
        $h = Call 'ad_revoke_certificate' @{ ca = $state.Ca; serialNumber = $state.Serial; reason = 'CertificateHold' }
        $r = (Request $state.Issued).request
        Assert-True ($r.status -eq 'Revoked' -and $r.revocationReason -eq 'CertificateHold' -and $h.reversible) "hold: $($r | ConvertTo-Json -Compress)"
        $rb = Rollback $h.changeId
        Assert-True ((Request $state.Issued).request.status -eq 'Issued') 'not released by the rollback'
        $f = Call 'ad_revoke_certificate' @{ ca = $state.Ca; requestId = $state.Issued; reason = 'Superseded' }
        Assert-True (-not $f.reversible -and (Request $state.Issued).request.revocationReason -eq 'Superseded') 'final revocation'
        Expect-Error 'ad_revoke_certificate' @{ ca = $state.Ca; requestId = $state.Issued; reason = 'ReleaseHold' } 'not on hold' | Out-Null
        Call 'ad_revoke_certificate' @{ ca = $state.Ca; requestId = $state.Pending1; reason = 'CessationOfOperation' } | Out-Null
        "hold $($h.changeId) released by $($rb.changeId); superseded is final"
    }

    Check 'ad_publish_crl: base and delta' {
        $b = Call 'ad_publish_crl' @{ ca = $state.Ca }
        $dl = Invoke-Tool 'ad_publish_crl' @{ ca = $state.Ca; delta = $true; domain = $LabDomain }
        Assert-True (-not $b.reversible) 'CRL publication marked reversible'
        "base ok; delta: $(if ($dl.isError) { 'error ' + (($dl.content | ForEach-Object text) -join ' ') } else { 'ok' })"
    }

    Check 'ad_set_ca_setting: EditFlags and AuditFilter flags, CRL period value; rollbacks' {
        $e = Call 'ad_set_ca_setting' @{ ca = $state.Ca; setting = 'EditFlags'; addFlags = @('AttributeSubjectAltName2') }
        Assert-True (@((Status).settings.editFlags.flags) -contains 'AttributeSubjectAltName2') 'EditFlags not set'
        Rollback $e.changeId | Out-Null
        Assert-True ((Status).settings.editFlags.value -eq $state.EditFlags) 'EditFlags not restored'
        $a = Call 'ad_set_ca_setting' @{ ca = $state.Ca; setting = 'AuditFilter'; addFlags = @('StartStop', 'ChangeConfiguration') }
        $af = (Status).settings.auditFilter
        Assert-True (@($af.flags) -contains 'StartStop' -and @($af.flags) -contains 'ChangeConfiguration') "AuditFilter: $($af | ConvertTo-Json -Compress)"
        $p = Call 'ad_set_ca_setting' @{ ca = $state.Ca; setting = 'CRLOverlapUnits'; value = 12 }
        Expect-Error 'ad_set_ca_setting' @{ ca = $state.Ca; setting = 'CRLOverlapUnits'; value = 12 } 'nothing to change' | Out-Null
        $state.SettingChanges = @($a.changeId, $p.changeId)
        "EditFlags set and restored; AuditFilter $($af.value); overlap 12 (rolled back by the session rollback)"
    }

    Check 'ad_set_ca_permission: grant ManageCertificates, rollback restores the permissions' {
        $g = Call 'ad_set_ca_permission' @{ ca = $state.Ca; trustee = $PermissionGroup; rights = @('ManageCertificates', 'Read') }
        $mine = @((Status).permissions | Where-Object { $_.trustee -like "*\$PermissionGroup" })
        Assert-True ($mine.Count -eq 1 -and @($mine[0].rights) -contains 'ManageCertificates') "permissions: $($mine | ConvertTo-Json -Compress)"
        Rollback $g.changeId | Out-Null
        Assert-True (((Status).permissions | ConvertTo-Json -Compress -Depth 4) -eq $state.Permissions) 'permissions not restored'
        "granted and restored"
    }

    Check 'ad_restart_ca_service: CertSvc stops and starts; the CA answers again' {
        $r = Call 'ad_restart_ca_service' @{ ca = $state.Ca }
        Assert-True ($r.after.state -eq 'Running' -and -not $r.reversible) "restart: $($r | ConvertTo-Json -Compress)"
        $s = Status
        Assert-True ($s.serviceState -eq 'Running' -and @($s.settings.auditFilter.flags) -contains 'StartStop') 'CA not answering after restart'
        "restarted: $($r.note)"
    }

    Check 'ad_rollback_changes session=current: everything reversible, irreversible ones reported' {
        $dry = Call 'ad_rollback_changes' @{ session = 'current'; dryRun = $true }
        Assert-True ($dry.dryRun -and $dry.selected -ge 1) "dry run selected $($dry.selected)"
        $r = Call 'ad_rollback_changes' @{ session = 'current' }
        $state.BatchDone = $true
        $failed = @($r.items | Where-Object { $_.status -in 'Failed', 'NotAttempted' })
        Assert-True (-not $r.stopped -and $failed.Count -eq 0) "stopped: $(($failed | ForEach-Object { "$($_.tool) $($_.status): $($_.note)" }) -join ' | ')"
        $s = Status
        Assert-True ($null -eq $s.settings.auditFilter.value -and $s.settings.editFlags.value -eq $state.EditFlags) "settings: audit $($s.settings.auditFilter.value) edit $($s.settings.editFlags.value)"
        Assert-True (($s.permissions | ConvertTo-Json -Compress -Depth 4) -eq $state.Permissions) 'permissions differ'
        Expect-Error 'ad_get_certificate_template' @{ template = $copyName } 'No certificate template' | Out-Null
        $irreversible = @($r.items | Where-Object { $_.status -eq 'Skipped' -and $_.note -like 'cannot be rolled back*' }).Count
        "selected=$($r.selected) rolledBack=$($r.rolledBack) skipped=$($r.skipped) (irreversible $irreversible); restart CertSvc again to load the restored settings"
    }

    Check 'final restart loads the restored settings' {
        $r = Call 'ad_restart_ca_service' @{ ca = $state.Ca }
        Assert-True ($r.after.state -eq 'Running') 'restart failed'
        'ok'
    }
}
finally {
    # A failed check must not leave CA settings, permissions or the template behind: roll back the session and reload the CA.
    if (-not $state.BatchDone) {
        try {
            $r = Invoke-Tool 'ad_rollback_changes' @{ session = 'current' }
            Write-Warning "Cleanup: session rollback: $(if ($r.isError) { ($r.content | ForEach-Object text) -join ' ' } else { "rolledBack=$($r.structuredContent.rolledBack) stopped=$($r.structuredContent.stopped)" })"
            if ($state.Ca) { Invoke-Tool 'ad_restart_ca_service' @{ ca = $state.Ca; domain = $LabDomain } | Out-Null; Write-Warning 'Cleanup: restarted Certificate Services' }
        }
        catch { Write-Warning "Cleanup: session rollback failed: $($_.Exception.Message)" }
    }
    try {
        $left = Invoke-Tool 'ad_get_certificate_template' @{ template = $copyName; domain = $LabDomain }
        if (-not $left.isError) {
            if (@($left.structuredContent.template.publishedOn).Count -gt 0 -and $state.Ca) { Invoke-Tool 'ad_publish_certificate_template' @{ template = $copyName; ca = $state.Ca; unpublish = $true; domain = $LabDomain } | Out-Null }
            Invoke-Tool 'ad_delete_object' @{ identity = $left.structuredContent.template.distinguishedName; domain = $LabDomain } | Out-Null
            Write-Warning "Cleanup: deleted template $copyName (check its OID object in CN=OID)"
        }
    }
    catch { Write-Warning "Cleanup through the server failed: $($_.Exception.Message)" }
    foreach ($c in @(Get-ChildItem Cert:\LocalMachine\REQUEST, Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object Subject -like "*$subjectPrefix*")) {
        Remove-Item -Path $c.PSPath -DeleteKey -Force -ErrorAction SilentlyContinue
    }
    Stop-McpServer $rw
    $rw.Stderr.Result | Set-Content -Path "$run\server-stderr.log" -Encoding UTF8
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed. Logs: $run"
if ($failed -gt 0) { exit 1 }
