namespace ActiveDirectoryMCP.Core.Execution;

/// <summary>Compile-time allowlist of the cmdlets the server may run. Values from tool input only ever become parameter values.</summary>
public static class AdCmdlets
{
    public const string GetADObject = "Get-ADObject";
    public const string GetADUser = "Get-ADUser";
    public const string GetADComputer = "Get-ADComputer";
    public const string GetADGroup = "Get-ADGroup";
    public const string GetADGroupMember = "Get-ADGroupMember";
    public const string GetADOrganizationalUnit = "Get-ADOrganizationalUnit";
    public const string GetADDomain = "Get-ADDomain";
    public const string GetADForest = "Get-ADForest";
    public const string GetADDomainController = "Get-ADDomainController";
    public const string GetADTrust = "Get-ADTrust";
    public const string GetADRootDSE = "Get-ADRootDSE";
    public const string GetADOptionalFeature = "Get-ADOptionalFeature";
    public const string GetADDefaultDomainPasswordPolicy = "Get-ADDefaultDomainPasswordPolicy";
    public const string GetADFineGrainedPasswordPolicy = "Get-ADFineGrainedPasswordPolicy";
    public const string GetADUserResultantPasswordPolicy = "Get-ADUserResultantPasswordPolicy";
    public const string GetADReplicationAttributeMetadata = "Get-ADReplicationAttributeMetadata";
    public const string GetADReplicationPartnerMetadata = "Get-ADReplicationPartnerMetadata";
    public const string GetADReplicationFailure = "Get-ADReplicationFailure";
    public const string GetLapsADPassword = "Get-LapsADPassword";
    public const string GetDnsServerZone = "Get-DnsServerZone";
    public const string GetDnsServerResourceRecord = "Get-DnsServerResourceRecord";
    public const string AddDnsServerResourceRecord = "Add-DnsServerResourceRecord";
    public const string RemoveDnsServerResourceRecord = "Remove-DnsServerResourceRecord";
    public const string AddDnsServerPrimaryZone = "Add-DnsServerPrimaryZone";
    public const string RemoveDnsServerZone = "Remove-DnsServerZone";
    public const string GetCimInstance = "Get-CimInstance";
    public const string InvokeCimMethod = "Invoke-CimMethod";
    public const string GetGPO = "Get-GPO";
    public const string GetGPOReport = "Get-GPOReport";
    public const string GetGPInheritance = "Get-GPInheritance";
    public const string GetGPPermission = "Get-GPPermission";
    public const string GetGPRegistryValue = "Get-GPRegistryValue";

    // Edit cmdlets (registered tools only in ReadWrite mode).
    public const string NewADUser = "New-ADUser";
    public const string NewADGroup = "New-ADGroup";
    public const string NewADOrganizationalUnit = "New-ADOrganizationalUnit";
    public const string SetADObject = "Set-ADObject";
    public const string SetADUser = "Set-ADUser";
    public const string EnableADAccount = "Enable-ADAccount";
    public const string DisableADAccount = "Disable-ADAccount";
    public const string UnlockADAccount = "Unlock-ADAccount";
    public const string SetADAccountExpiration = "Set-ADAccountExpiration";
    public const string ClearADAccountExpiration = "Clear-ADAccountExpiration";
    public const string SetADAccountPassword = "Set-ADAccountPassword";
    public const string MoveADObject = "Move-ADObject";
    public const string RenameADObject = "Rename-ADObject";
    public const string RemoveADObject = "Remove-ADObject";
    public const string RestoreADObject = "Restore-ADObject";
    public const string NewADObject = "New-ADObject";
    public const string NewADComputer = "New-ADComputer";
    public const string NewADServiceAccount = "New-ADServiceAccount";
    public const string NewADFineGrainedPasswordPolicy = "New-ADFineGrainedPasswordPolicy";
    public const string NewGPO = "New-GPO";
    public const string RemoveGPO = "Remove-GPO";
    public const string RenameGPO = "Rename-GPO";
    public const string BackupGPO = "Backup-GPO";
    public const string RestoreGPO = "Restore-GPO";
    public const string ImportGPO = "Import-GPO";
    public const string CopyGPO = "Copy-GPO";
    public const string NewGPLink = "New-GPLink";
    public const string SetGPLink = "Set-GPLink";
    public const string RemoveGPLink = "Remove-GPLink";
    public const string SetGPInheritance = "Set-GPInheritance";
    public const string SetGPPermission = "Set-GPPermission";
    public const string SetGPRegistryValue = "Set-GPRegistryValue";
    public const string RemoveGPRegistryValue = "Remove-GPRegistryValue";

    private static readonly HashSet<string> GroupPolicyCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        GetGPO, GetGPOReport, GetGPInheritance, GetGPPermission, GetGPRegistryValue,
        NewGPO, RemoveGPO, RenameGPO, BackupGPO, RestoreGPO, ImportGPO, CopyGPO, NewGPLink, SetGPLink, RemoveGPLink, SetGPInheritance, SetGPPermission,
        SetGPRegistryValue, RemoveGPRegistryValue,
    };

    private static readonly HashSet<string> AllowedCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        GetADObject, GetADUser, GetADComputer, GetADGroup, GetADGroupMember, GetADOrganizationalUnit,
        GetADDomain, GetADForest, GetADDomainController, GetADTrust, GetADRootDSE, GetADOptionalFeature,
        GetADDefaultDomainPasswordPolicy, GetADFineGrainedPasswordPolicy, GetADUserResultantPasswordPolicy,
        GetADReplicationAttributeMetadata, GetADReplicationPartnerMetadata, GetADReplicationFailure, GetGPO, GetGPOReport,
        NewADUser, NewADGroup, NewADOrganizationalUnit, SetADObject, SetADUser, EnableADAccount, DisableADAccount, UnlockADAccount,
        SetADAccountExpiration, ClearADAccountExpiration, SetADAccountPassword, MoveADObject, RenameADObject, RemoveADObject, RestoreADObject,
        NewADObject, NewADComputer, NewADServiceAccount, NewADFineGrainedPasswordPolicy,
    };

    private static readonly HashSet<string> LapsCmdlets = new(StringComparer.OrdinalIgnoreCase) { GetLapsADPassword };

    private static readonly HashSet<string> DnsCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        GetDnsServerZone, GetDnsServerResourceRecord, AddDnsServerResourceRecord, RemoveDnsServerResourceRecord, AddDnsServerPrimaryZone, RemoveDnsServerZone,
    };

    /// <summary>CIM, only for the CA's Certificate Services service (status and restart, PLAN §7.8); the class and filter are fixed in code.</summary>
    private static readonly HashSet<string> CimCmdlets = new(StringComparer.OrdinalIgnoreCase) { GetCimInstance, InvokeCimMethod };

    public static bool IsAllowed(string name) =>
        AllowedCmdlets.Contains(name) || GroupPolicyCmdlets.Contains(name) || LapsCmdlets.Contains(name) || DnsCmdlets.Contains(name) || CimCmdlets.Contains(name);

    public static bool RequiresGroupPolicy(string name) => GroupPolicyCmdlets.Contains(name);

    /// <summary>Module that must be imported before the cmdlet runs (the ActiveDirectory module is always loaded).</summary>
    public static string? RequiredModule(string name) =>
        GroupPolicyCmdlets.Contains(name) ? "GroupPolicy" : LapsCmdlets.Contains(name) ? "LAPS" : DnsCmdlets.Contains(name) ? "DnsServer" : CimCmdlets.Contains(name) ? "CimCmdlets" : null;
}
