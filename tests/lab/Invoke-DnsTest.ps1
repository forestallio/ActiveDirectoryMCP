<#
.SYNOPSIS
    End-to-end test of the ActiveDirectoryMCP DNS tools in a lab domain.

.DESCRIPTION
    Starts the server in ReadWrite mode and talks MCP JSON-RPC to it over stdio (scripts/McpStdioClient.ps1). In the lab domain's own zone it
    only touches names that start with admcp-e2e-<time> (and _admcp-e2e-<time>._tcp); everything else happens in two temporary AD-integrated
    zones it creates: admcp-e2e-<time>.test and a reverse zone for 198.18.2xx.0/24. It adds, changes and removes every record type, rolls each
    change back, deletes the forward zone and brings it back from the AD Recycle Bin, then removes everything with one ad_rollback_changes
    call for the server session. Run on the lab management machine as an account that can manage DNS on the domain's DNS servers.

.EXAMPLE
    .\Invoke-DnsTest.ps1 -ServerExe C:\ActiveDirectoryMCP\ActiveDirectoryMCP.exe -LabDomain corp.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerExe,
    [Parameter(Mandatory)][string]$LabDomain,
    [string]$WorkFolder = (Join-Path $env:TEMP 'admcp-dns-test'),
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\scripts\McpStdioClient.ps1')
$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'HHmmss'
$run = Join-Path $WorkFolder (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Path $run -Force | Out-Null
$prefix = "admcp-e2e-$stamp"
$testZone = "$prefix.test"
$net = 200 + ([int]$stamp.Substring(4, 2) % 50)
$network = "198.18.$net.0/24"
$reverseZone = "$net.18.198.in-addr.arpa"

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
    if (-not $Arguments.ContainsKey('domain')) { $Arguments.domain = $LabDomain }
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

function Rollback([string]$ChangeId, [switch]$Force) {
    $r = Send-McpRequest $script:rw 'tools/call' @{ name = 'ad_rollback_change'; arguments = @{ changeId = $ChangeId; force = [bool]$Force } }
    if ($r.isError) { throw "rollback of $ChangeId failed: $(($r.content | ForEach-Object text) -join ' ')" }
    Assert-True ([bool]$r.structuredContent.changeId) "rollback of $ChangeId returned no changeId"
    return $r.structuredContent
}

# Data of the records of one name and type, sorted. The leading comma keeps one-element arrays intact (Windows PowerShell 5.1).
function RecordData([string]$Zone, [string]$Name, [string]$Type) {
    , @((Call 'ad_get_dns_records' @{ zone = $Zone; name = $Name; type = $Type; pageSize = 500 }).items | ForEach-Object data | Sort-Object)
}
function Recs([string]$Zone, [string]$Name, [string]$Type) {
    , @((Call 'ad_get_dns_records' @{ zone = $Zone; name = $Name; type = $Type; pageSize = 500 }).items)
}
function Zones { , @((Call 'ad_list_dns_zones').zones) }

$editTools = 'ad_add_dns_record', 'ad_remove_dns_record', 'ad_set_dns_record', 'ad_create_dns_zone', 'ad_delete_dns_zone'
$readTools = 'ad_list_dns_zones', 'ad_get_dns_records', 'ad_find_dns_records'

Check 'ReadOnly mode: DNS read tools only' {
    $ro = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Audit__Path = "$run\audit-ro" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-dns-test
    try { $names = @((Send-McpRequest $ro 'tools/list').tools | ForEach-Object name) } finally { Stop-McpServer $ro }
    $missing = @($readTools | Where-Object { $names -notcontains $_ })
    $present = @($editTools | Where-Object { $names -contains $_ })
    Assert-True ($missing.Count -eq 0 -and $present.Count -eq 0) "missing read tools: $($missing -join ','); edit tools present: $($present -join ',')"
    "$($names.Count) tools"
}

$rw = Start-McpServer -Exe $ServerExe -Environment @{ ADMCP__Mode = 'ReadWrite'; ADMCP__Changes__Path = "$run\changes"; ADMCP__Audit__Path = "$run\audit" } -TimeoutSeconds $TimeoutSeconds -ClientName admcp-dns-test
$state = @{}
try {
    Check 'ReadWrite mode lists the DNS tools' {
        $names = @((Send-McpRequest $rw 'tools/list').tools | ForEach-Object name)
        $missing = @($editTools + $readTools | Where-Object { $names -notcontains $_ })
        Assert-True ($missing.Count -eq 0) "missing: $($missing -join ',')"
        "$($names.Count) tools"
    }

    Check 'ad_list_dns_zones: the domain zone is AD-integrated' {
        $z = @((Zones) | Where-Object { $_.zoneName -eq $LabDomain })
        Assert-True ($z.Count -eq 1 -and $z[0].adIntegrated -and $z[0].distinguishedName) "zone: $($z | ConvertTo-Json -Compress)"
        $soa = Recs $LabDomain '@' 'SOA'
        Assert-True ($soa.Count -eq 1) "SOA records: $($soa.Count)"
        "$((Zones).Count) zones; $($z[0].replicationScope) $($z[0].dynamicUpdate)"
    }

    Check 'ad_add_dns_record: every type in the domain zone; dry run; duplicate' {
        $h = "$prefix-host"
        $dry = Call 'ad_add_dns_record' @{ zone = $LabDomain; name = $h; type = 'A'; ipAddress = "198.18.$net.10"; dryRun = $true }
        Assert-True ($dry.dryRun -and -not $dry.changeId -and (RecordData $LabDomain $h 'A').Count -eq 0) 'dry run wrote or recorded'
        $state.A1 = (Call 'ad_add_dns_record' @{ zone = $LabDomain; name = "$h.$LabDomain."; type = 'A'; ipAddress = "198.18.$net.10" }).changeId
        $state.A2 = (Call 'ad_add_dns_record' @{ zone = $LabDomain; name = $h; type = 'A'; ipAddress = "198.18.$net.11"; ttlSeconds = 300 }).changeId
        Call 'ad_add_dns_record' @{ zone = $LabDomain; name = $h; type = 'AAAA'; ipAddress = '2001:DB8:0:0::10' } | Out-Null
        Call 'ad_add_dns_record' @{ zone = $LabDomain; name = "$prefix-alias"; type = 'CNAME'; hostName = "$h.$LabDomain" } | Out-Null
        Call 'ad_add_dns_record' @{ zone = $LabDomain; name = "$prefix-txt"; type = 'TXT'; text = 'v=admcp e2e' } | Out-Null
        Call 'ad_add_dns_record' @{ zone = $LabDomain; name = "$prefix-mail"; type = 'MX'; hostName = "$h.$LabDomain"; preference = 10 } | Out-Null
        Call 'ad_add_dns_record' @{ zone = $LabDomain; name = "_$prefix._tcp"; type = 'SRV'; hostName = "$h.$LabDomain"; priority = 0; weight = 100; port = 389 } | Out-Null
        $a = RecordData $LabDomain $h 'A'
        Assert-True (($a -join ',') -eq "198.18.$net.10,198.18.$net.11") "A: $($a -join ',')"
        Assert-True ((RecordData $LabDomain $h 'AAAA')[0] -eq '2001:db8::10') 'AAAA missing'
        Assert-True ((RecordData $LabDomain "$prefix-alias" 'CNAME')[0] -eq "$h.$LabDomain.".ToLowerInvariant()) 'CNAME missing'
        Assert-True ((RecordData $LabDomain "$prefix-txt" 'TXT')[0] -eq 'v=admcp e2e') 'TXT missing'
        Assert-True ((RecordData $LabDomain "$prefix-mail" 'MX')[0] -eq "10 $h.$LabDomain.".ToLowerInvariant()) 'MX missing'
        Assert-True ((RecordData $LabDomain "_$prefix._tcp" 'SRV')[0] -eq "0 100 389 $h.$LabDomain.".ToLowerInvariant()) 'SRV missing'
        $ttl = @((Recs $LabDomain $h 'A') | Where-Object { $_.data -eq "198.18.$net.11" })[0].ttlSeconds
        Assert-True ($ttl -eq 300) "TTL $ttl"
        $again = Call 'ad_add_dns_record' @{ zone = $LabDomain; name = $h; type = 'A'; ipAddress = "198.18.$net.10" }
        Assert-True (-not $again.changeId) 'adding an existing record recorded a change'
        Expect-Error 'ad_add_dns_record' @{ zone = $LabDomain; name = $h; type = 'A'; ipAddress = "198.18.$net.11"; ttlSeconds = 60 } 'ad_set_dns_record' | Out-Null
        $state.Host = $h
        'A x2, AAAA, CNAME, TXT, MX, SRV'
    }

    Check 'ad_find_dns_records: by IP address and by host name' {
        $byIp = @((Call 'ad_find_dns_records' @{ text = "198.18.$net.11"; zone = $LabDomain }).items)
        Assert-True ($byIp.Count -eq 1 -and $byIp[0].name -eq $state.Host) "by IP: $($byIp | ConvertTo-Json -Compress)"
        $byHost = @((Call 'ad_find_dns_records' @{ text = "$($state.Host).$LabDomain" }).items | ForEach-Object type | Sort-Object -Unique)
        Assert-True ((@('A', 'AAAA', 'CNAME', 'MX', 'SRV') | Where-Object { $byHost -notcontains $_ }).Count -eq 0) "by host: $($byHost -join ',')"
        "byHost types: $($byHost -join ',')"
    }

    Check 'ad_set_dns_record: new address and TTL; rollback restores both records and TTLs' {
        $s = Call 'ad_set_dns_record' @{ zone = $LabDomain; name = $state.Host; type = 'A'; ipAddress = "198.18.$net.12"; ttlSeconds = 600 }
        $r = Recs $LabDomain $state.Host 'A'
        Assert-True ($r.Count -eq 1 -and $r[0].data -eq "198.18.$net.12" -and $r[0].ttlSeconds -eq 600) "after set: $($r | ConvertTo-Json -Compress)"
        Rollback $s.changeId | Out-Null
        $r = Recs $LabDomain $state.Host 'A'
        $ttl = @($r | Where-Object { $_.data -eq "198.18.$net.11" })[0].ttlSeconds
        Assert-True ($r.Count -eq 2 -and $ttl -eq 300) "after rollback: $($r | ConvertTo-Json -Compress)"
        'set, restored'
    }

    Check 'ad_remove_dns_record: by address, all; rollback keeps later records; a returned record blocks it' {
        $one = Call 'ad_remove_dns_record' @{ zone = $LabDomain; name = $state.Host; type = 'A'; ipAddress = "198.18.$net.10" }
        Assert-True (((RecordData $LabDomain $state.Host 'A') -join ',') -eq "198.18.$net.11") 'remove by address'
        Expect-Error 'ad_remove_dns_record' @{ zone = $LabDomain; name = $state.Host; type = 'A'; ipAddress = "198.18.$net.99" } 'No record' | Out-Null
        # Another record added later stays when the removal is rolled back.
        Call 'ad_add_dns_record' @{ zone = $LabDomain; name = $state.Host; type = 'A'; ipAddress = "198.18.$net.13" } | Out-Null
        Rollback $one.changeId | Out-Null
        $a = (RecordData $LabDomain $state.Host 'A') -join ','
        Assert-True ($a -eq "198.18.$net.10,198.18.$net.11,198.18.$net.13") "after rollback: $a"
        # The removed record comes back by other means: its removal cannot be rolled back without force.
        $two = Call 'ad_remove_dns_record' @{ zone = $LabDomain; name = $state.Host; type = 'A'; ipAddress = "198.18.$net.13" }
        Call 'ad_add_dns_record' @{ zone = $LabDomain; name = $state.Host; type = 'A'; ipAddress = "198.18.$net.13" } | Out-Null
        Expect-Error 'ad_rollback_change' @{ changeId = $two.changeId } 'there again' | Out-Null
        $all = Call 'ad_remove_dns_record' @{ zone = $LabDomain; name = $state.Host; type = 'A'; all = $true }
        Assert-True ((RecordData $LabDomain $state.Host 'A').Count -eq 0 -and (RecordData $LabDomain $state.Host 'AAAA').Count -eq 1) 'all=true removed too much or too little'
        Rollback $all.changeId | Out-Null
        Assert-True ((RecordData $LabDomain $state.Host 'A').Count -eq 3) 'all=true not rolled back'
        'removed, restored, blocked'
    }

    Check 'ad_create_dns_zone: forward zone and reverse zone' {
        $dry = Call 'ad_create_dns_zone' @{ name = $testZone; dryRun = $true }
        Assert-True ($dry.dryRun -and -not $dry.changeId -and -not (@(Zones) | Where-Object zoneName -eq $testZone)) 'dry run created the zone'
        $state.ZoneCreate = (Call 'ad_create_dns_zone' @{ name = $testZone; replicationScope = 'Domain'; dynamicUpdate = 'Secure' }).changeId
        $rev = Call 'ad_create_dns_zone' @{ networkId = $network }
        Assert-True ($rev.target -eq $reverseZone) "reverse zone name $($rev.target)"
        $state.ReverseCreate = $rev.changeId
        $z = @((Zones) | Where-Object { $_.zoneName -in $testZone, $reverseZone })
        Assert-True ($z.Count -eq 2 -and @($z | Where-Object { -not $_.adIntegrated }).Count -eq 0) "zones: $($z | ConvertTo-Json -Compress)"
        Call 'ad_add_dns_record' @{ zone = $testZone; name = '@'; type = 'MX'; hostName = "mx.$testZone"; preference = 5 } | Out-Null
        Call 'ad_add_dns_record' @{ zone = $testZone; name = 'web'; type = 'A'; ipAddress = "198.18.$net.20" } | Out-Null
        Call 'ad_add_dns_record' @{ zone = $testZone; name = 'x.web'; type = 'A'; ipAddress = "198.18.$net.21" } | Out-Null
        Call 'ad_add_dns_record' @{ zone = $reverseZone; name = '20'; type = 'PTR'; hostName = "web.$testZone" } | Out-Null
        $web = (RecordData $testZone 'web' 'A') -join ','
        Assert-True ($web -eq "198.18.$net.20") "node only: $web"
        Assert-True ((RecordData $reverseZone '20' 'PTR')[0] -eq "web.$testZone.") 'PTR missing'
        Expect-Error 'ad_rollback_change' @{ changeId = $state.ZoneCreate } 'records added' | Out-Null
        "$testZone, $reverseZone"
    }

    Check 'ad_delete_dns_zone: delete, rollback from the Recycle Bin with the same object and records' {
        $before = @((Zones) | Where-Object zoneName -eq $testZone)[0].distinguishedName
        $guid = (Call 'ad_get_object' @{ identity = $before }).object.ObjectGUID
        $dry = Call 'ad_delete_dns_zone' @{ zone = $testZone; dryRun = $true }
        Assert-True ($dry.dryRun -and $dry.reversible) "dry run: $($dry.note)"
        $d = Call 'ad_delete_dns_zone' @{ zone = $testZone }
        Assert-True (-not (@(Zones) | Where-Object zoneName -eq $testZone)) 'zone still served'
        Expect-Error 'ad_get_dns_records' @{ zone = $testZone; name = 'web' } 'not found' | Out-Null
        $r = Rollback $d.changeId
        Assert-True ((RecordData $testZone 'web' 'A')[0] -eq "198.18.$net.20" -and (RecordData $testZone 'x.web' 'A')[0] -eq "198.18.$net.21") 'records not back'
        Assert-True ((RecordData $testZone '@' 'MX')[0] -eq "5 mx.$testZone.") 'MX at the apex not back'
        $after = @((Zones) | Where-Object zoneName -eq $testZone)[0].distinguishedName
        $guidAfter = (Call 'ad_get_object' @{ identity = $after }).object.ObjectGUID
        Assert-True ("$guid" -eq "$guidAfter" -and "$($d.targetGuid)" -eq "$guid") "GUID before $guid after $guidAfter recorded $($d.targetGuid)"
        "restored $after; $($r.note)"
    }

    Check 'ad_rollback_changes session=current: dry run, then everything' {
        $dry = Call 'ad_rollback_changes' @{ session = 'current'; dryRun = $true }
        Assert-True ($dry.dryRun -and $dry.selected -ge 15) "dry run selected $($dry.selected)"
        $r = Call 'ad_rollback_changes' @{ session = 'current' }
        $failed = @($r.items | Where-Object { $_.status -in 'Failed', 'NotAttempted' })
        Assert-True (-not $r.stopped -and $failed.Count -eq 0) "stopped: $(($failed | ForEach-Object { "$($_.tool) $($_.status): $($_.note)" }) -join ' | ')"
        $left = @((Call 'ad_find_dns_records' @{ text = $prefix; zone = $LabDomain }).items)
        Assert-True ($left.Count -eq 0) "left in $($LabDomain): $(($left | ForEach-Object fqdn) -join ', ')"
        Assert-True (-not (@(Zones) | Where-Object { $_.zoneName -in $testZone, $reverseZone })) 'test zones still exist'
        "selected=$($r.selected) rolledBack=$($r.rolledBack) skipped=$($r.skipped)"
    }
}
finally {
    # Leave nothing behind if a check failed half-way.
    try {
        foreach ($z in $testZone, $reverseZone) {
            if (@((Call 'ad_list_dns_zones').zones | Where-Object zoneName -eq $z)) {
                Invoke-Tool 'ad_delete_dns_zone' @{ zone = $z; domain = $LabDomain } | Out-Null
                Write-Warning "Cleanup: deleted zone $z"
            }
        }
        $left = @((Call 'ad_find_dns_records' @{ text = $prefix; zone = $LabDomain }).items)
        foreach ($rec in $left) {
            Invoke-Tool 'ad_remove_dns_record' @{ zone = $LabDomain; name = $rec.name; type = $rec.type; all = $true; domain = $LabDomain } | Out-Null
            Write-Warning "Cleanup: removed $($rec.fqdn) $($rec.type)"
        }
    }
    catch { Write-Warning "Cleanup through the server failed: $($_.Exception.Message). Check zones $testZone, $reverseZone and names $prefix-* by hand." }
    Stop-McpServer $rw
    $rw.Stderr.Result | Set-Content -Path "$run\server-stderr.log" -Encoding UTF8
}

$results | Format-Table -AutoSize -Wrap | Out-String -Width 220
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Output "$($results.Count - $failed)/$($results.Count) checks passed. Logs: $run"
if ($failed -gt 0) { exit 1 }
