<#
.SYNOPSIS
    Read-only prerequisite check for the ActiveDirectoryMCP development / runtime environment.

.DESCRIPTION
    Installs nothing and changes nothing. Checks:
      - Operating system, PowerShell version, domain membership, current identity
      - ActiveDirectory and GroupPolicy modules (RSAT)
      - For each domain: ADWS domain controller discovery, TCP 9389, Get-ADDomain read
      - .NET 10 SDK, git, Node.js, winget
      - Outbound TCP 443 to nuget.org, github.com, api.anthropic.com

    Works on Windows PowerShell 5.1 and PowerShell 7.x.
    Exit code: 0 when no check FAILs, 1 otherwise.

.PARAMETER Domain
    Additional domains to check (multi-domain / multi-forest labs).
    The computer's own domain is always checked when the machine is domain-joined.

.PARAMETER SkipInternet
    Skip the outbound internet reachability checks.

.EXAMPLE
    .\Test-DevEnvironment.ps1

.EXAMPLE
    .\Test-DevEnvironment.ps1 -Domain child.corp.example, other-forest.example
#>
[CmdletBinding()]
param(
    [string[]] $Domain = @(),
    [switch] $SkipInternet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param(
        [Parameter(Mandatory)] [string] $Check,
        [Parameter(Mandatory)] [ValidateSet('OK', 'WARN', 'FAIL', 'INFO')] [string] $Status,
        [string] $Detail = ''
    )
    $results.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail })
}

function Test-TcpPort {
    param([string] $HostName, [int] $Port, [int] $TimeoutMs = 3000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        return ($task.Wait($TimeoutMs) -and $client.Connected)
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

# --- Operating system -------------------------------------------------------
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$isServer = ($os.ProductType -ne 1)
if ($os.Caption -match 'Home') {
    Add-Result 'Operating system' 'FAIL' "$($os.Caption) - Home edition cannot install RSAT or join a domain"
}
else {
    Add-Result 'Operating system' 'OK' "$($os.Caption) ($($os.Version))"
}

Add-Result 'PowerShell' 'INFO' "$($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"

# --- Domain membership and identity -----------------------------------------
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if ($cs.PartOfDomain) {
    Add-Result 'Domain membership' 'OK' $cs.Domain
}
else {
    Add-Result 'Domain membership' 'WARN' 'Not domain-joined; AD cmdlets would need -Server/-Credential (not recommended)'
}

Add-Result 'Current identity' 'INFO' ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)

# --- RSAT modules -----------------------------------------------------------
$moduleHints = @{
    'ActiveDirectory' = @{ Server = 'Install-WindowsFeature RSAT-AD-PowerShell'; Client = 'Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0' }
    'GroupPolicy'     = @{ Server = 'Install-WindowsFeature GPMC';               Client = 'Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0' }
}

$adModuleAvailable = $false
foreach ($name in 'ActiveDirectory', 'GroupPolicy') {
    $mod = Get-Module -ListAvailable -Name $name | Sort-Object Version -Descending | Select-Object -First 1
    if ($mod) {
        Add-Result "Module: $name" 'OK' "v$($mod.Version)"
        if ($name -eq 'ActiveDirectory') { $adModuleAvailable = $true }
    }
    else {
        $hint = if ($isServer) { $moduleHints[$name].Server } else { $moduleHints[$name].Client }
        Add-Result "Module: $name" 'FAIL' "Not installed. Install (elevated): $hint"
    }
}

# --- AD connectivity (read-only) --------------------------------------------
$targets = @()
if ($cs.PartOfDomain) { $targets += $cs.Domain }
$targets += $Domain
$targets = @($targets | Where-Object { $_ } | Select-Object -Unique)

if ($targets.Count -eq 0) {
    Add-Result 'AD connectivity' 'WARN' 'No domain to test (machine not joined and -Domain not given)'
}
elseif (-not $adModuleAvailable) {
    Add-Result 'AD connectivity' 'FAIL' 'Skipped: ActiveDirectory module is not installed'
}
else {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
        foreach ($d in $targets) {
            try {
                $dc = Get-ADDomainController -Discover -DomainName $d -Service ADWS -ErrorAction Stop
                $dcName = @($dc.HostName)[0]
                Add-Result "ADWS DC ($d)" 'OK' $dcName

                if (Test-TcpPort -HostName $dcName -Port 9389) {
                    Add-Result "TCP 9389 ($dcName)" 'OK' 'Reachable'
                }
                else {
                    Add-Result "TCP 9389 ($dcName)" 'FAIL' 'Connection failed (firewall?)'
                }

                $dom = Get-ADDomain -Server $dcName -ErrorAction Stop
                Add-Result "Get-ADDomain ($d)" 'OK' "$($dom.DNSRoot); mode: $($dom.DomainMode); forest: $($dom.Forest)"
            }
            catch {
                Add-Result "AD access ($d)" 'FAIL' $_.Exception.Message
            }
        }
    }
    catch {
        Add-Result 'ActiveDirectory import' 'FAIL' $_.Exception.Message
    }
}

# --- Development tools ------------------------------------------------------
if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    $sdks = @(& dotnet --list-sdks 2>$null | ForEach-Object { ($_ -split ' ')[0] })
    $sdk10 = @($sdks | Where-Object { $_ -match '^10\.' })
    if ($sdk10.Count -gt 0) {
        Add-Result '.NET SDK' 'OK' ($sdk10 -join ', ')
    }
    else {
        $found = if ($sdks.Count -gt 0) { $sdks -join ', ' } else { 'none' }
        Add-Result '.NET SDK' 'FAIL' ".NET 10 SDK missing (found: $found). Install: winget install Microsoft.DotNet.SDK.10"
    }
}
else {
    Add-Result '.NET SDK' 'FAIL' 'dotnet not found. Install: winget install Microsoft.DotNet.SDK.10'
}

$tools = @(
    @{ Command = 'git';    Status = 'FAIL'; Hint = 'winget install Git.Git' },
    @{ Command = 'node';   Status = 'WARN'; Hint = 'winget install OpenJS.NodeJS.LTS (needed for MCP Inspector)' },
    @{ Command = 'winget'; Status = 'WARN'; Hint = 'Not available; use official installers instead' }
)
foreach ($t in $tools) {
    $cmd = Get-Command $t.Command -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) {
        $version = (& $t.Command --version 2>$null | Select-Object -First 1)
        Add-Result "Tool: $($t.Command)" 'OK' "$version"
    }
    else {
        Add-Result "Tool: $($t.Command)" $t.Status $t.Hint
    }
}

# --- Outbound internet ------------------------------------------------------
if (-not $SkipInternet) {
    foreach ($h in 'api.nuget.org', 'github.com', 'api.anthropic.com') {
        if (Test-TcpPort -HostName $h -Port 443) {
            Add-Result "HTTPS $h" 'OK' 'Reachable'
        }
        else {
            Add-Result "HTTPS $h" 'WARN' 'Not reachable (proxy or isolated network?)'
        }
    }
}

# --- Summary ----------------------------------------------------------------
$results | Format-Table -AutoSize -Wrap

$failCount = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
if ($failCount -gt 0) {
    Write-Host "$failCount required check(s) failed." -ForegroundColor Red
    exit 1
}
Write-Host 'All required checks passed.' -ForegroundColor Green
exit 0
