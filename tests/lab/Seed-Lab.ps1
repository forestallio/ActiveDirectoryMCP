<#
.SYNOPSIS
    Creates or removes ActiveDirectoryMCP test data in a dedicated OU of a LAB domain.

.DESCRIPTION
    Refuses to run unless -LabDomain equals the DNS name of the domain it connects to.
    Everything is created under OU=<OuName>,<domain DN>. Only two changes are made outside that OU:
      - the test admin account (inside the OU) is added to Domain Admins,
      - nothing else; the helpdesk delegation ACE is set on the test OU itself.
    The script is idempotent: a second run only adds what is missing.
    Run it on a domain-joined machine with RSAT AD DS tools, as an admin of the LAB domain.
    Never run it against a production domain.

    Created objects (default sizes):
      OU=Accounts   admcp-user, admcp-helpdesk (GenericAll on the test OU subtree), admcp-admin (Domain Admins)
      OU=Users      admcp-u001..admcp-u050 with directory attributes, every 10th disabled, managers set
      OU=Groups     nested global groups (level1 > level2 > level3), a domain local group (optionally with a
                    member from a trusted forest, which creates a foreign security principal), a universal group,
                    an empty group, admcp-g-big (BigGroupSize members) and admcp-g-big-parent (contains admcp-g-big)
      OU=Computers  admcp-c01..admcp-c10
      OU=Contacts   admcp-contact01..05
      OU=Bulk       admcp-b00001.. (disabled, no password) for the big group
      Deleted       admcp-del-01..03 users, deleted after creation (AD Recycle Bin tests)

.PARAMETER LabDomain
    DNS name of the lab domain. Must match the connected domain exactly.

.PARAMETER TestAccountPassword
    Password for the three test accounts and the enabled test users. Required unless -Cleanup.

.PARAMETER ForeignMember
    Optional "<dns-domain>\<samAccountName>" of a principal in a trusted forest to add to the domain local group.

.EXAMPLE
    .\Seed-Lab.ps1 -LabDomain corp.example -TestAccountPassword (Read-Host -AsSecureString)

.EXAMPLE
    .\Seed-Lab.ps1 -LabDomain corp.example -Cleanup
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LabDomain,
    [ValidatePattern('^[A-Za-z0-9-]{3,40}$')][string]$OuName = 'ActiveDirectoryMCP-Test',
    [securestring]$TestAccountPassword,
    [ValidateRange(1, 500)][int]$UserCount = 50,
    [ValidateRange(0, 20000)][int]$BigGroupSize = 5100,
    [string]$ForeignMember,
    [string]$Server,
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module ActiveDirectory -WarningAction SilentlyContinue

$domain = if ($Server) { Get-ADDomain -Server $Server } else { Get-ADDomain }
if ($domain.DNSRoot -ne $LabDomain) { throw "Connected domain '$($domain.DNSRoot)' does not match -LabDomain '$LabDomain'. Nothing was changed." }
$srv = if ($Server) { $Server } else { $domain.PDCEmulator }
$root = "OU=$OuName,$($domain.DistinguishedName)"
$sw = [Diagnostics.Stopwatch]::StartNew()

function Test-Dn([string]$Dn) {
    try { $null = Get-ADObject -Identity $Dn -Server $srv; return $true } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] { return $false }
}

if ($Cleanup) {
    if (-not (Test-Dn $root)) { Write-Output "Nothing to clean: $root does not exist."; return }
    Get-ADOrganizationalUnit -SearchBase $root -LDAPFilter '(objectClass=organizationalUnit)' -Server $srv |
        Set-ADOrganizationalUnit -ProtectedFromAccidentalDeletion $false -Server $srv
    Remove-ADOrganizationalUnit -Identity $root -Recursive -Confirm:$false -Server $srv
    Write-Output "Removed $root (objects go to the Recycle Bin if it is enabled)."
    return
}

if (-not $TestAccountPassword) { throw '-TestAccountPassword is required unless -Cleanup is used.' }
$stats = [ordered]@{}

function Confirm-Ou([string]$Name, [string]$Parent) {
    $dn = "OU=$Name,$Parent"
    if (-not (Test-Dn $dn)) { New-ADOrganizationalUnit -Name $Name -Path $Parent -ProtectedFromAccidentalDeletion $false -Server $srv }
    return $dn
}

$null = Confirm-Ou $OuName $domain.DistinguishedName
$ou = @{}
foreach ($n in 'Accounts', 'Users', 'Groups', 'Computers', 'Contacts', 'Bulk') { $ou[$n] = Confirm-Ou $n $root }

function Confirm-User([string]$Sam, [string]$Path, [hashtable]$Extra = @{}, [bool]$Enabled = $true, [bool]$WithPassword = $true) {
    $existing = Get-ADUser -LDAPFilter "(sAMAccountName=$Sam)" -Server $srv
    if ($existing) { return $existing }
    $p = @{ Name = $Sam; SamAccountName = $Sam; UserPrincipalName = "$Sam@$LabDomain"; Path = $Path; Server = $srv; PassThru = $true }
    if ($WithPassword) { $p.AccountPassword = $TestAccountPassword; $p.Enabled = $Enabled }
    foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
    return New-ADUser @p
}

function Confirm-Group([string]$Name, [string]$Scope) {
    $existing = Get-ADGroup -LDAPFilter "(sAMAccountName=$Name)" -Server $srv
    if ($existing) { return $existing }
    return New-ADGroup -Name $Name -SamAccountName $Name -GroupScope $Scope -GroupCategory Security -Path $ou.Groups -Server $srv -PassThru
}

function Add-MissingMembers($Group, [string[]]$MemberDns) {
    $current = @{}
    foreach ($m in (Get-ADGroup -Identity $Group -Properties member -Server $srv).member) { $current[$m.ToLowerInvariant()] = $true }
    $missing = @($MemberDns | Where-Object { -not $current.ContainsKey($_.ToLowerInvariant()) })
    for ($i = 0; $i -lt $missing.Count; $i += 500) {
        $chunk = $missing[$i..([Math]::Min($i + 499, $missing.Count - 1))]
        Add-ADGroupMember -Identity $Group -Members $chunk -Server $srv
    }
    return $missing.Count
}

# Test accounts
$tu = Confirm-User 'admcp-user' $ou.Accounts @{ PasswordNeverExpires = $true; Description = 'ActiveDirectoryMCP test: standard user' }
$th = Confirm-User 'admcp-helpdesk' $ou.Accounts @{ PasswordNeverExpires = $true; Description = 'ActiveDirectoryMCP test: helpdesk delegated on the test OU' }
$ta = Confirm-User 'admcp-admin' $ou.Accounts @{ PasswordNeverExpires = $true; Description = 'ActiveDirectoryMCP test: domain admin' }
$null = Add-MissingMembers "$($domain.DomainSID)-512" @($ta.DistinguishedName)
$acl = & dsacls.exe "\\$srv\$root" /I:T /G "$($domain.NetBIOSName)\admcp-helpdesk:GA" 2>&1
if ($LASTEXITCODE -ne 0) { throw "dsacls failed: $($acl -join ' ')" }
$stats.TestAccounts = 3

# Users with directory attributes
$departments = 'Finance', 'IT', 'Sales', 'HR', 'Operations'
$users = @()
for ($i = 1; $i -le $UserCount; $i++) {
    $sam = 'admcp-u{0:000}' -f $i
    $dept = $departments[$i % $departments.Count]
    $users += Confirm-User $sam $ou.Users @{
        GivenName = "Test$i"; Surname = 'User'; DisplayName = "Test User $i"; Department = $dept; Title = "$dept Specialist"
        Description = "ActiveDirectoryMCP test user $i"; OfficePhone = ('+1 555 01{0:00}' -f ($i % 100)); Office = "Floor $((($i - 1) % 5) + 1)"
        EmailAddress = "$sam@$LabDomain"; Company = 'ActiveDirectoryMCP Lab'
    } -Enabled ($i % 10 -ne 0)
}
for ($i = 1; $i -lt $users.Count; $i++) {
    $mgr = $users[[Math]::Floor(($i - 1) / 10) * 10]
    if ($users[$i].DistinguishedName -ne $mgr.DistinguishedName) { Set-ADUser -Identity $users[$i] -Manager $mgr -Server $srv }
}
$stats.Users = $users.Count

# Groups
$l3 = Confirm-Group 'admcp-g-level3' Global
$l2 = Confirm-Group 'admcp-g-level2' Global
$l1 = Confirm-Group 'admcp-g-level1' Global
$dl = Confirm-Group 'admcp-dl-resources' DomainLocal
$un = Confirm-Group 'admcp-u-universal' Universal
$null = Confirm-Group 'admcp-g-empty' Global
$dn = { param($from, $to) @($users[($from - 1)..([Math]::Min($to, $users.Count) - 1)] | ForEach-Object DistinguishedName) }
$null = Add-MissingMembers $l3 (& $dn 1 10)
$null = Add-MissingMembers $l2 ((& $dn 11 20) + $l3.DistinguishedName)
$null = Add-MissingMembers $l1 ((& $dn 21 30) + $l2.DistinguishedName)
$null = Add-MissingMembers $un (& $dn 31 40)
$null = Add-MissingMembers $dl @($l1.DistinguishedName)
if ($ForeignMember) {
    $parts = $ForeignMember.Split('\')
    if ($parts.Count -ne 2) { throw '-ForeignMember must be <dns-domain>\<samAccountName>.' }
    $foreign = Get-ADUser -Identity $parts[1] -Server $parts[0]
    $members = @((Get-ADGroup -Identity $dl -Properties member -Server $srv).member)
    if (-not ($members | Where-Object { $_ -like "CN=$($foreign.SID.Value),*" })) { Add-ADGroupMember -Identity $dl -Members $foreign -Server $srv }
    $stats.ForeignMember = $foreign.SID.Value
}

# Computers and contacts
for ($i = 1; $i -le 10; $i++) {
    $name = 'admcp-c{0:00}' -f $i
    if (-not (Get-ADComputer -LDAPFilter "(sAMAccountName=$name`$)" -Server $srv)) {
        New-ADComputer -Name $name -SamAccountName $name -Path $ou.Computers -Enabled ($i % 5 -ne 0) -OperatingSystem ('Windows Server 2025 Standard', 'Windows 11 Enterprise')[$i % 2] -Description "ActiveDirectoryMCP test computer $i" -Server $srv
    }
}
for ($i = 1; $i -le 5; $i++) {
    $name = 'admcp-contact{0:00}' -f $i
    if (-not (Test-Dn "CN=$name,$($ou.Contacts)")) {
        New-ADObject -Type contact -Name $name -Path $ou.Contacts -OtherAttributes @{ mail = "$name@example.com"; displayName = "Test Contact $i" } -Server $srv
    }
}
$stats.Computers = 10; $stats.Contacts = 5

# Big group
if ($BigGroupSize -gt 0) {
    $existing = @{}
    Get-ADUser -SearchBase $ou.Bulk -LDAPFilter '(objectClass=user)' -ResultSetSize $null -Server $srv | ForEach-Object { $existing[$_.SamAccountName] = $_.DistinguishedName }
    $created = 0
    for ($i = 1; $i -le $BigGroupSize; $i++) {
        $sam = 'admcp-b{0:00000}' -f $i
        if (-not $existing.ContainsKey($sam)) {
            $u = New-ADUser -Name $sam -SamAccountName $sam -Path $ou.Bulk -Server $srv -PassThru
            $existing[$sam] = $u.DistinguishedName
            $created++
        }
    }
    $big = Confirm-Group 'admcp-g-big' Global
    $bigParent = Confirm-Group 'admcp-g-big-parent' Global
    $wanted = @(1..$BigGroupSize | ForEach-Object { $existing['admcp-b{0:00000}' -f $_] })
    $added = Add-MissingMembers $big $wanted
    $null = Add-MissingMembers $bigParent @($big.DistinguishedName, $users[0].DistinguishedName)
    $stats.BulkUsersCreated = $created
    $stats.BigGroupMembersAdded = $added
    $stats.BigGroupSize = $BigGroupSize
}

# Deleted objects (AD Recycle Bin)
$deleted = 0
for ($i = 1; $i -le 3; $i++) {
    $sam = 'admcp-del-{0:00}' -f $i
    $already = Get-ADObject -LDAPFilter "(&(isDeleted=TRUE)(sAMAccountName=$sam))" -IncludeDeletedObjects -Server $srv
    if (-not $already) {
        $u = Confirm-User $sam $ou.Users @{ Description = "ActiveDirectoryMCP test: deleted user $i" } -WithPassword $false
        Remove-ADUser -Identity $u -Confirm:$false -Server $srv
        $deleted++
    }
}
$stats.DeletedUsersAdded = $deleted
$stats.Server = $srv
$stats.Root = $root
$stats.Seconds = [int]$sw.Elapsed.TotalSeconds
[pscustomobject]$stats
