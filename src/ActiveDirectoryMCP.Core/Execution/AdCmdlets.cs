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
    public const string GetGPO = "Get-GPO";
    public const string GetGPOReport = "Get-GPOReport";

    private static readonly HashSet<string> GroupPolicyCmdlets = new(StringComparer.OrdinalIgnoreCase) { GetGPO, GetGPOReport };

    private static readonly HashSet<string> AllowedCmdlets = new(StringComparer.OrdinalIgnoreCase)
    {
        GetADObject, GetADUser, GetADComputer, GetADGroup, GetADGroupMember, GetADOrganizationalUnit,
        GetADDomain, GetADForest, GetADDomainController, GetADTrust, GetADRootDSE, GetADOptionalFeature,
        GetADDefaultDomainPasswordPolicy, GetADFineGrainedPasswordPolicy, GetADUserResultantPasswordPolicy,
        GetADReplicationAttributeMetadata, GetGPO, GetGPOReport,
    };

    public static bool IsAllowed(string name) => AllowedCmdlets.Contains(name);

    public static bool RequiresGroupPolicy(string name) => GroupPolicyCmdlets.Contains(name);
}
