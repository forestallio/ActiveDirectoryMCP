<#
.SYNOPSIS
    End-to-end test of the ActiveDirectoryMCP AD CS tools (AD side) in a lab forest with an enterprise CA.

.DESCRIPTION
    Starts the server in ReadWrite mode and talks MCP JSON-RPC to it over stdio (scripts/McpStdioClient.ps1). Reads the enterprise CAs,
    NTAuth and the templates, copies a template to admcp-e2e-tmpl-<time> (new OID), changes its settings, grants Enroll to a test group,
    publishes it on the CA and unpublishes it, rolls the copy back (template and OID object deleted) and the rollback back (both restored
    from the Recycle Bin), then removes everything with one ad_rollback_changes call for the server session. Only the copy is changed;
    the CA ends with the templates it had. Run on the lab management machine as an Enterprise Admin.

.EXAMPLE
    .\Invoke-AdcsTest.ps1 -ServerExe C:\ActiveDirectoryMCP\ActiveDirectoryMCP.exe -LabDomain corp.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$EnrollGroup = 'admcp-g-level1',
    [string]$Source = 'WebServer',
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-adcs-test'),
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\McpStdioClient.ps1')
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null
$copyName = "admcp-e2e-tmpl-$stamp"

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

function Template([string]$Name) { (Call 'ad_get_certificate_template' @{ template = $Name }).template }
function Cas { , @((Call 'ad_list_certificate_authorities').enterpriseCas) }
function Published { , @((Cas)[0].publishedTemplates) }
function Names($Items) { , @($Items | ForEach-Object name) }

$editTools = 'ad_publish_certificate_template', 'ad_set_certificate_template', 'ad_copy_certificate_template'
$readTools = 'ad_list_certificate_authorities', 'ad_list_certificate_templates', 'ad_get_certificate_template'

Check 'ReadOnly mode: AD CS read tools only' {
    $ro = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Audit__Path = "$run\audit-ro" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-adcs-test
    try { $names = @((Send-McpRequest $ro 'tools/list').tools | ForEach-Object name) } finally { Stop-McpServer $ro }
    $missing = @($readTools | Where-Object { $names -notcontains $_ })
    $present = @($editTools | Where-Object { $names -contains $_ })
    Assert-True ($missing.Count -eq 0 -and $present.Count -eq 0) "missing read tools: $($missing -join ','); edit tools present: $($present -join ',')"
    "$($names.Count) tools"
}

$rw = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-adcs-test
$state = @{}
try {
    Check 'ReadWrite mode lists the AD CS tools' {
        $names = @((Send-McpRequest $rw 'tools/list').tools | ForEach-Object name)
        $missing = @($editTools + $readTools | Where-Object { $names -notcontains $_ })
        Assert-True ($missing.Count -eq 0) "missing: $($missing -join ',')"
        "$($names.Count) tools"
    }

    Check 'ad_list_certificate_authorities: enterprise CA, certificate, NTAuth' {
        $r = Call 'ad_list_certificate_authorities'
        $ca = @($r.enterpriseCas)
        Assert-True ($ca.Count -ge 1) 'no enterprise CA'
        Assert-True ($ca[0].configString -match '\\' -and $ca[0].certificate.thumbprint -and $ca[0].inNtAuth) "CA: $($ca[0] | ConvertTo-Json -Compress -Depth 4)"
        Assert-True (@($r.ntAuthCertificates).Count -ge 1 -and @($r.rootCertificates).Count -ge 1) 'NTAuth or root certificates missing'
        Assert-True (@($ca[0].publishedTemplates) -contains $Source) "$Source is not published"
        $state.Ca = $ca[0].configString
        $state.InitialPublished = @($ca[0].publishedTemplates | Sort-Object)
        "$($state.Ca): $($ca[0].certificate.subject), $(@($ca[0].publishedTemplates).Count) templates, valid until $($ca[0].certificate.notAfter)"
    }

    Check 'ad_list_certificate_templates: decoded settings, rights and publication' {
        $all = @((Call 'ad_list_certificate_templates' @{ pageSize = 200 }).items)
        Assert-True ($all.Count -ge 30) "templates: $($all.Count)"
        $web = @($all | Where-Object name -eq $Source)[0]
        Assert-True ($web.validity -eq '2 years' -and $web.renewal -eq '6 weeks' -and $web.enrolleeSuppliesSubject) "web: $($web | ConvertTo-Json -Compress -Depth 4)"
        Assert-True (@($web.extendedKeyUsages | ForEach-Object name) -contains 'Server Authentication') 'EKU name missing'
        Assert-True (@($web.rights | Where-Object { $_.rights -contains 'Enroll' }).Count -ge 1) 'no Enroll right on the source'
        $published = @((Call 'ad_list_certificate_templates' @{ publishedOnly = $true; pageSize = 200 }).items)
        Assert-True ($published.Count -eq $state.InitialPublished.Count) "publishedOnly=$($published.Count) CA=$($state.InitialPublished.Count)"
        $user = @($all | Where-Object name -eq 'User')[0]
        "templates=$($all.Count) published=$($published.Count); User: $($user.validity), EKUs $((@($user.extendedKeyUsages | ForEach-Object name)) -join '/'), name flags $(@($user.nameFlags) -join '+')"
    }

    Check 'ad_get_certificate_template: key usage and raw attributes' {
        $t = Call 'ad_get_certificate_template' @{ template = 'Web Server' }
        Assert-True ($t.template.name -eq $Source -and @($t.template.keyUsage).Count -ge 1 -and $t.attributes.'pKIExpirationPeriod') "get: $($t | ConvertTo-Json -Compress -Depth 3)"
        Expect-Error 'ad_get_certificate_template' @{ template = "no-such-template-$stamp" } 'No certificate template' | Out-Null
        "keyUsage=$(@($t.template.keyUsage) -join ',') schema=$($t.template.schemaVersion)"
    }

    Check 'ad_copy_certificate_template: dry run, copy with a new OID' {
        $dry = Call 'ad_copy_certificate_template' @{ source = $Source; name = $copyName; displayName = "ADMCP E2E $stamp"; dryRun = $true }
        Assert-True ($dry.dryRun -and -not $dry.changeId) 'dry run recorded a change'
        Expect-Error 'ad_get_certificate_template' @{ template = $copyName } 'No certificate template' | Out-Null
        $c = Call 'ad_copy_certificate_template' @{ source = $Source; name = $copyName; displayName = "ADMCP E2E $stamp" }
        $state.Copy = $c.changeId
        $t = Template $copyName
        $src = Template $Source
        Assert-True ($t.schemaVersion -eq 2 -and $t.version -eq '100.0' -and $t.oid -ne $src.oid -and $t.oid.StartsWith(($src.oid -replace '\.\d+\.\d+$', ''))) "copy: $($t | ConvertTo-Json -Compress -Depth 3)"
        Assert-True (@($t.applicationPolicies | ForEach-Object oid) -contains '1.3.6.1.5.5.7.3.1' -and $t.validity -eq '2 years') 'settings not copied'
        Assert-True (@($t.rights | Where-Object { $_.rights -contains 'Enroll' }).Count -eq 0) 'the copy has Enroll rights'
        Assert-True (@($t.publishedOn).Count -eq 0) 'the copy is published'
        Expect-Error 'ad_copy_certificate_template' @{ source = $Source; name = $copyName } 'already exists' | Out-Null
        $state.Oid = $t.oid
        $state.Dn = $t.distinguishedName
        "oid=$($t.oid)"
    }

    Check 'ad_set_certificate_template: validity, approval, EKUs; rollback' {
        $s = Call 'ad_set_certificate_template' @{ template = $copyName; validityDays = 365; requireManagerApproval = $true; extendedKeyUsages = @('Server Authentication', 'Client Authentication') }
        $t = Template $copyName
        $ekus = @($t.applicationPolicies | ForEach-Object name | Sort-Object) -join ','
        Assert-True ($t.validity -eq '1 year' -and $t.managerApproval -and $ekus -eq 'Client Authentication,Server Authentication' -and $t.version -eq '100.1') "after set: $($t.validity) $($t.managerApproval) $ekus $($t.version)"
        Expect-Error 'ad_set_certificate_template' @{ template = $copyName; validityDays = 365 } 'nothing to change' | Out-Null
        Rollback $s.changeId | Out-Null
        $t = Template $copyName
        $ekus = @($t.applicationPolicies | ForEach-Object name) -join ','
        # The rollback is a new change to the template: it raises the minor revision again, so clients read it anew.
        Assert-True ($t.validity -eq '2 years' -and -not $t.managerApproval -and $ekus -eq 'Server Authentication' -and $t.version -eq '100.2') "after rollback: $($t.validity) $($t.managerApproval) $ekus $($t.version)"
        'set, restored'
    }

    Check 'Enroll for a group with ad_set_object_acl shows in the template rights' {
        $ace = @{ trustee = $EnrollGroup; rights = @('ExtendedRight'); objectType = 'Certificate-Enrollment' }
        Call 'ad_set_object_acl' @{ identity = $state.Dn; add = @($ace) } | Out-Null
        $t = Template $copyName
        $g = @($t.rights | Where-Object { $_.trustee -like "*\$EnrollGroup" -and $_.rights -contains 'Enroll' })
        Assert-True ($g.Count -eq 1) "rights: $($t.rights | ConvertTo-Json -Compress -Depth 3)"
        "$($g[0].trustee): $($g[0].rights -join ',')"
    }

    Check 'ad_publish_certificate_template: publish on the CA, unpublish; rollback' {
        $p = Call 'ad_publish_certificate_template' @{ template = $copyName; ca = $state.Ca }
        Assert-True ((Published) -contains $copyName) 'not published'
        Assert-True (@((Template $copyName).publishedOn).Count -eq 1) 'publishedOn empty'
        Expect-Error 'ad_publish_certificate_template' @{ template = $copyName; ca = $state.Ca } 'already' | Out-Null
        $certutil = & certutil.exe -config $state.Ca -CATemplates 2>&1 | Out-String
        $seen = $certutil -match [regex]::Escape($copyName)
        Rollback $p.changeId | Out-Null
        Assert-True (-not ((Published) -contains $copyName)) 'still published after rollback'
        $u = Call 'ad_publish_certificate_template' @{ template = $copyName; ca = $state.Ca }
        $state.Publish = $u.changeId
        "published, rolled back, published again; certutil -CATemplates lists it: $seen"
    }

    Check 'rollback of the copy: blocked while published, then template and OID object deleted' {
        Expect-Error 'ad_rollback_change' @{ changeId = $state.Copy } 'published on the CA' | Out-Null
        Call 'ad_publish_certificate_template' @{ template = $copyName; ca = $state.Ca; unpublish = $true } | Out-Null
        $d = Rollback $state.Copy
        Expect-Error 'ad_get_certificate_template' @{ template = $copyName } 'No certificate template' | Out-Null
        $oidBase = $state.Dn -replace '^CN=[^,]+,CN=Certificate Templates,', 'CN=OID,'
        $oids = @((Call 'ad_search_objects' @{ ldapFilter = "(msPKI-Cert-Template-OID=$($state.Oid))"; searchBase = $oidBase; scope = 'OneLevel' }).items)
        Assert-True ($oids.Count -eq 0) "OID object still there: $($oids.Count)"
        $state.Delete = $d.changeId
        "deleted ($($d.operation))"
    }

    Check 'rollback of the rollback: template and OID object back from the Recycle Bin' {
        $r = Rollback $state.Delete
        $t = Template $copyName
        Assert-True ($t.oid -eq $state.Oid -and @($t.rights | Where-Object { $_.trustee -like "*\$EnrollGroup" }).Count -eq 1) "restored: $($t | ConvertTo-Json -Compress -Depth 3)"
        "$($r.operation): same OID, Enroll right kept"
    }

    Check 'ad_rollback_changes session=current: dry run, then everything' {
        $dry = Call 'ad_rollback_changes' @{ session = 'current'; dryRun = $true }
        Assert-True ($dry.dryRun -and $dry.selected -ge 8) "dry run selected $($dry.selected)"
        $r = Call 'ad_rollback_changes' @{ session = 'current' }
        $failed = @($r.items | Where-Object { $_.status -in 'Failed', 'NotAttempted' })
        Assert-True (-not $r.stopped -and $failed.Count -eq 0) "stopped: $(($failed | ForEach-Object { "$($_.tool) $($_.status): $($_.note)" }) -join ' | ')"
        Expect-Error 'ad_get_certificate_template' @{ template = $copyName } 'No certificate template' | Out-Null
        $now = @((Published) | Sort-Object)
        Assert-True (($now -join ',') -eq ($state.InitialPublished -join ',')) "CA templates now: $($now -join ',')"
        "selected=$($r.selected) rolledBack=$($r.rolledBack) skipped=$($r.skipped)"
    }
}
finally {
    # Leave nothing behind if a check failed half-way.
    try {
        if ($state.Ca -and (Published) -contains $copyName) {
            Invoke-Tool 'ad_publish_certificate_template' @{ template = $copyName; ca = $state.Ca; unpublish = $true; domain = $LabDomain } | Out-Null
            Write-Warning "Cleanup: unpublished $copyName"
        }
        $left = Invoke-Tool 'ad_get_certificate_template' @{ template = $copyName; domain = $LabDomain }
        if (-not $left.isError) {
            Invoke-Tool 'ad_delete_object' @{ identity = $left.structuredContent.template.distinguishedName; domain = $LabDomain } | Out-Null
            Write-Warning "Cleanup: deleted template $copyName"
        }
        if ($state.Dn) {
            $oidBase = $state.Dn -replace '^CN=[^,]+,CN=Certificate Templates,', 'CN=OID,'
            $oids = Invoke-Tool 'ad_search_objects' @{ ldapFilter = "(displayName=$copyName)"; searchBase = $oidBase; scope = 'OneLevel'; domain = $LabDomain }
            foreach ($o in @($oids.structuredContent.items)) {
                Invoke-Tool 'ad_delete_object' @{ identity = $o.DistinguishedName; domain = $LabDomain } | Out-Null
                Write-Warning "Cleanup: deleted OID object $($o.DistinguishedName)"
            }
        }
    }
    catch { Write-Warning "Cleanup through the server failed: $($_.Exception.Message). Check template $copyName and its OID by hand." }
    Stop-McpServer $rw
    $rw.Stderr.Result | Set-Content -Path "$run\server-stderr.log" -Encoding UTF8
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed. Logs: $run"
if ($failed -gt 0) { exit 1 }
