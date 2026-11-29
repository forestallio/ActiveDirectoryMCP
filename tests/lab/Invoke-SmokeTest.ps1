<#
.SYNOPSIS
    End-to-end smoke test of the ActiveDirectoryMCP tools against the lab seed data (tests/lab/Seed-Lab.ps1).

.DESCRIPTION
    Starts the server through the MCP Inspector CLI for every call (an independent MCP client), checks the
    structured results and prints PASS/FAIL per check. Exit code 0 when every check passes.
    Run on the lab management machine (domain-joined, RSAT, Node.js 22+), as an account that can read the domain.

.EXAMPLE
    .\Invoke-SmokeTest.ps1 -ServerExe C:\ADMCP\server\ActiveDirectoryMCP.exe -LabDomain corp.example -TrustedDomain other.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$TrustedDomain,
    [string]$OuName = 'ActiveDirectoryMCP-Test',
    [string]$InspectorVersion = '2.15.0'
)

$ErrorActionPreference = 'Stop'
$results = New-Object System.Collections.Generic.List[object]

function Invoke-Mcp([string]$Method, [string]$Tool, [hashtable]$Arguments = @{}, [string[]]$Extra = @()) {
    $a = @('-y', "@modelcontextprotocol/inspector@$InspectorVersion", '--cli', $ServerExe, '--method', $Method) + $Extra
    if ($Tool) { $a += @('--tool-name', $Tool) }
    foreach ($k in $Arguments.Keys) { $a += @('--tool-arg', "$k=$($Arguments[$k])") }
    # Windows PowerShell 5.1 turns native stderr lines into terminating errors under 'Stop', even with 2>$null.
    $ErrorActionPreference = 'Continue'
    $lines = @(& npx.cmd @a 2>$null | ForEach-Object { "$_" })
    $ErrorActionPreference = 'Stop'
    # The Inspector mixes the server's stderr log lines and its own notices into stdout; the result is the pretty-printed JSON block.
    $start = [Array]::IndexOf($lines, '{')
    if ($start -lt 0) { throw "No JSON result for ${Method} ${Tool}: $($lines -join ' | ')" }
    $end = [Array]::LastIndexOf($lines, '}')
    try { return ($lines[$start..$end] -join "`n") | ConvertFrom-Json } catch { throw "Unparsable output for ${Method} ${Tool}: $($lines -join ' | ')" }
}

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

function Call([string]$Tool, [hashtable]$Arguments = @{}) {
    $r = Invoke-Mcp 'tools/call' $Tool $Arguments
    if ($r.isError) { throw "Tool error: $(($r.content | ForEach-Object text) -join ' ')" }
    return $r.structuredContent
}

function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }

$testOu = $null

Check 'tools/list returns the read-only tools' {
    $names = @((Invoke-Mcp 'tools/list').tools | ForEach-Object name)
    foreach ($t in 'ad_search_objects', 'ad_get_object', 'ad_get_user', 'ad_get_group_members', 'ad_get_object_acl', 'ad_list_gpos') { Assert-True ($names -contains $t) "missing $t" }
    "$($names.Count) tools"
}

Check 'ad_get_domain_info' {
    $r = Call 'ad_get_domain_info' @{ domain = $LabDomain }
    Assert-True ($r.domain.DNSRoot -eq $LabDomain) "DNSRoot $($r.domain.DNSRoot)"
    Assert-True (@($r.domainControllers).Count -ge 1) 'no domain controllers'
    $script:testOu = "OU=$OuName,$($r.domain.DistinguishedName)"
    "DCs=$(@($r.domainControllers).Count) trusts=$(@($r.trusts).Count) recycleBin=$($r.recycleBinEnabled) server=$($r.server)"
}

Check 'ad_search_objects returns a first page and a cursor' {
    # The Inspector CLI starts a new server process per call and cursors live in the server process,
    # so only the first page is checked here; paging itself is covered by the unit tests.
    $first = Call 'ad_search_objects' @{ type = 'User'; name = 'admcp-u0*'; pageSize = 20; domain = $LabDomain }
    Assert-True ($first.total -eq 50) "total $($first.total)"
    Assert-True ($first.returned -eq 20 -and $first.nextCursor) 'no cursor for the next page'
    "total=$($first.total) returned=$($first.returned)"
}

Check 'ad_search_objects enabled=false' {
    $r = Call 'ad_search_objects' @{ type = 'User'; name = 'admcp-u0*'; enabled = 'false'; domain = $LabDomain }
    Assert-True ($r.total -eq 5) "disabled users $($r.total)"
    "disabled=$($r.total)"
}

Check 'ad_get_user' {
    $r = Call 'ad_get_user' @{ identity = 'admcp-u011'; domain = $LabDomain }
    Assert-True ($r.object.SamAccountName -eq 'admcp-u011') 'wrong user'
    Assert-True ($r.object.Enabled -eq $true) 'not enabled'
    Assert-True ($r.object.Manager -like 'CN=admcp-u001,*') "manager $($r.object.Manager)"
    "department=$($r.object.Department) memberOf=$(@($r.object.MemberOf).Count)"
}

Check 'ad_get_computer' {
    $r = Call 'ad_get_computer' @{ identity = 'admcp-c01$'; domain = $LabDomain }
    Assert-True ($r.object.Name -eq 'admcp-c01') "name $($r.object.Name)"
    "os=$($r.object.OperatingSystem)"
}

Check 'ad_get_group' {
    $r = Call 'ad_get_group' @{ identity = 'admcp-g-level1'; domain = $LabDomain }
    Assert-True ($r.object.GroupScope -eq 'Global') "scope $($r.object.GroupScope)"
    "memberOf=$(@($r.object.MemberOf).Count)"
}

Check 'ad_get_group_members recursive' {
    $r = Call 'ad_get_group_members' @{ identity = 'admcp-g-level1'; recursive = 'true'; pageSize = 100; domain = $LabDomain }
    Assert-True ($r.total -eq 30) "recursive members $($r.total)"
    "members=$($r.total)"
}

Check 'ad_get_group_members >5000 explains the alternative' {
    $raw = Invoke-Mcp 'tools/call' 'ad_get_group_members' @{ identity = 'admcp-g-big'; domain = $LabDomain }
    $text = ($raw.content | ForEach-Object text) -join ' '
    Assert-True ([bool]$raw.isError) 'expected an error'
    Assert-True ($text -match 'memberOf:1\.2\.840\.113556\.1\.4\.1941') "message: $text"
    'error with alternative filters'
}

Check 'ad_search_objects nested members of the big group (alternative)' {
    $big = Call 'ad_get_group' @{ identity = 'admcp-g-big'; domain = $LabDomain }
    $r = Call 'ad_search_objects' @{ ldapFilter = "(memberOf:1.2.840.113556.1.4.1941:=$($big.object.DistinguishedName))"; pageSize = 10; domain = $LabDomain }
    Assert-True ($r.total -ge 1000 -and $r.truncated) "total $($r.total) truncated $($r.truncated)"
    "fetched=$($r.total) truncated=$($r.truncated)"
}

Check 'ad_get_member_of' {
    $r = Call 'ad_get_member_of' @{ identity = 'admcp-u001'; pageSize = 100; domain = $LabDomain }
    $names = @($r.items | ForEach-Object Name)
    foreach ($g in 'admcp-g-level3', 'admcp-g-level2', 'admcp-g-level1', 'Domain Users') { Assert-True ($names -contains $g) "missing $g in $($names -join ',')" }
    $direct = @($r.items | Where-Object { $_.Direct } | ForEach-Object Name)
    Assert-True ($direct -contains 'admcp-g-level3' -and $direct -notcontains 'admcp-g-level1') "direct $($direct -join ',')"
    "groups=$($names.Count) direct=$($direct -join ',')"
}

Check 'ad_get_ou_tree with object counts' {
    $r = Call 'ad_get_ou_tree' @{ root = $script:testOu; depth = 1; includeObjectCounts = 'true'; domain = $LabDomain }
    $bulk = $r.nodes | Where-Object Name -eq 'Bulk'
    Assert-True ($null -ne $bulk -and $bulk.objectCount -ge 1000) "bulk count $($bulk.objectCount)"
    "nodes=$(@($r.nodes).Count) bulk=$($bulk.objectCount)"
}

Check 'ad_get_password_policy' {
    $r = Call 'ad_get_password_policy' @{ user = 'admcp-user'; domain = $LabDomain }
    Assert-True ($null -ne $r.defaultPolicy.MinPasswordLength) 'no default policy'
    "minLength=$($r.defaultPolicy.MinPasswordLength) note=$($r.note)"
}

Check 'ad_get_object_acl shows the helpdesk delegation' {
    $r = Call 'ad_get_object_acl' @{ identity = $script:testOu; domain = $LabDomain }
    $ace = $r.aces | Where-Object { $_.trustee -like '*\admcp-helpdesk' -and $_.rights -contains 'GenericAll' }
    Assert-True ($null -ne $ace) 'helpdesk GenericAll ACE not found'
    $named = @($r.aces | Where-Object objectTypeName).Count
    "aces=$($r.aceCount) withObjectTypeName=$named owner=$($r.owner)"
}

Check 'ad_get_attribute_history' {
    $r = Call 'ad_get_attribute_history' @{ identity = 'admcp-u011'; domain = $LabDomain }
    $names = @($r.items | ForEach-Object AttributeName)
    Assert-True ($names -contains 'manager') "attributes: $($names -join ',')"
    "attributes=$($r.total)"
}

Check 'ad_list_gpos with links' {
    $r = Call 'ad_list_gpos' @{ domain = $LabDomain }
    $ddp = $r.items | Where-Object DisplayName -eq 'Default Domain Policy'
    Assert-True ($null -ne $ddp -and @($ddp.Links).Count -ge 1) 'Default Domain Policy or its link missing'
    "gpos=$($r.total)"
}

Check 'ad_get_gpo_report' {
    $r = Call 'ad_get_gpo_report' @{ gpo = 'Default Domain Policy'; domain = $LabDomain }
    Assert-True ($r.report -match '<GPO') 'no XML report'
    "length=$($r.report.Length)"
}

Check 'ad_list_deleted_objects' {
    $r = Call 'ad_list_deleted_objects' @{ name = 'admcp-del-*'; domain = $LabDomain }
    Assert-True ($r.total -ge 1) "deleted $($r.total)"
    "deleted=$($r.total)"
}

Check 'ad_get_object returns all attributes, trimmed' {
    $r = Call 'ad_get_object' @{ identity = 'admcp-g-big'; domain = $LabDomain }
    $members = @($r.object.member)
    Assert-True ($members.Count -le 201 -and "$($members[-1])" -match 'more values omitted') "member values $($members.Count)"
    "attributes=$(@($r.object.PSObject.Properties).Count) memberValues=$($members.Count)"
}

Check 'ad_search_objects forest-wide (Global Catalog)' {
    $r = Call 'ad_search_objects' @{ type = 'Group'; name = 'Domain Admins'; forest = 'true'; domain = $LabDomain }
    Assert-True ($r.total -ge 1) "groups $($r.total)"
    "matches=$($r.total) server=$($r.server)"
}

if ($TrustedDomain) {
    Check 'ad_get_domain_info for a trusted domain' {
        $r = Call 'ad_get_domain_info' @{ domain = $TrustedDomain }
        Assert-True ($r.domain.DNSRoot -eq $TrustedDomain) "DNSRoot $($r.domain.DNSRoot)"
        "server=$($r.server)"
    }
}

Check 'resources/read admcp://config/effective' {
    $r = Invoke-Mcp 'resources/read' $null @{} @('--uri', 'admcp://config/effective')
    $cfg = $r.contents[0].text | ConvertFrom-Json
    Assert-True ($cfg.mode -eq 'ReadOnly') "mode $($cfg.mode)"
    "identity=$($cfg.identity) defaultDomain=$($cfg.defaultDomain.dnsName)"
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed."
if ($failed -gt 0) { exit 1 }
