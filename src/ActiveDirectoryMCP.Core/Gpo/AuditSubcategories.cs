using System.Globalization;

namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>An Advanced Audit Policy subcategory: Windows' name (auditpol) and the name GPMC writes in audit.csv.</summary>
public sealed record AuditSubcategory(Guid Guid, string Category, string Name, string GpoName);

/// <summary>Setting of a subcategory, as audit.csv stores it (Setting Value).</summary>
public enum AuditSetting
{
    NoAuditing = 0,
    Success = 1,
    Failure = 2,
    SuccessAndFailure = 3,
}

/// <summary>
/// The Advanced Audit Policy subcategories. The list was generated from auditpol /list /subcategory:* /v (Windows Server 2019 has 60, Windows
/// Server 2025 59: no Access Rights); the GPMC names are "Audit " + the Windows name, except the three GPMC names it shows differently.
/// </summary>
public static class AuditSubcategories
{
    public static readonly IReadOnlyList<AuditSubcategory> All =
    [
        new(new Guid("0cce9210-69ae-11d9-bed3-505054503030"), "System", "Security State Change", "Audit Security State Change"),
        new(new Guid("0cce9211-69ae-11d9-bed3-505054503030"), "System", "Security System Extension", "Audit Security System Extension"),
        new(new Guid("0cce9212-69ae-11d9-bed3-505054503030"), "System", "System Integrity", "Audit System Integrity"),
        new(new Guid("0cce9213-69ae-11d9-bed3-505054503030"), "System", "IPsec Driver", "Audit IPsec Driver"),
        new(new Guid("0cce9214-69ae-11d9-bed3-505054503030"), "System", "Other System Events", "Audit Other System Events"),
        new(new Guid("0cce9215-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Logon", "Audit Logon"),
        new(new Guid("0cce9216-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Logoff", "Audit Logoff"),
        new(new Guid("0cce9217-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Account Lockout", "Audit Account Lockout"),
        new(new Guid("0cce9218-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "IPsec Main Mode", "Audit IPsec Main Mode"),
        new(new Guid("0cce9219-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "IPsec Quick Mode", "Audit IPsec Quick Mode"),
        new(new Guid("0cce921a-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "IPsec Extended Mode", "Audit IPsec Extended Mode"),
        new(new Guid("0cce921b-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Special Logon", "Audit Special Logon"),
        new(new Guid("0cce921c-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Other Logon/Logoff Events", "Audit Other Logon/Logoff Events"),
        new(new Guid("0cce9243-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Network Policy Server", "Audit Network Policy Server"),
        new(new Guid("0cce9247-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "User / Device Claims", "Audit User / Device Claims"),
        new(new Guid("0cce9249-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Group Membership", "Audit Group Membership"),
        new(new Guid("0cce924b-69ae-11d9-bed3-505054503030"), "Logon/Logoff", "Access Rights", "Audit Access Rights"),
        new(new Guid("0cce921d-69ae-11d9-bed3-505054503030"), "Object Access", "File System", "Audit File System"),
        new(new Guid("0cce921e-69ae-11d9-bed3-505054503030"), "Object Access", "Registry", "Audit Registry"),
        new(new Guid("0cce921f-69ae-11d9-bed3-505054503030"), "Object Access", "Kernel Object", "Audit Kernel Object"),
        new(new Guid("0cce9220-69ae-11d9-bed3-505054503030"), "Object Access", "SAM", "Audit SAM"),
        new(new Guid("0cce9221-69ae-11d9-bed3-505054503030"), "Object Access", "Certification Services", "Audit Certification Services"),
        new(new Guid("0cce9222-69ae-11d9-bed3-505054503030"), "Object Access", "Application Generated", "Audit Application Generated"),
        new(new Guid("0cce9223-69ae-11d9-bed3-505054503030"), "Object Access", "Handle Manipulation", "Audit Handle Manipulation"),
        new(new Guid("0cce9224-69ae-11d9-bed3-505054503030"), "Object Access", "File Share", "Audit File Share"),
        new(new Guid("0cce9225-69ae-11d9-bed3-505054503030"), "Object Access", "Filtering Platform Packet Drop", "Audit Filtering Platform Packet Drop"),
        new(new Guid("0cce9226-69ae-11d9-bed3-505054503030"), "Object Access", "Filtering Platform Connection", "Audit Filtering Platform Connection"),
        new(new Guid("0cce9227-69ae-11d9-bed3-505054503030"), "Object Access", "Other Object Access Events", "Audit Other Object Access Events"),
        new(new Guid("0cce9244-69ae-11d9-bed3-505054503030"), "Object Access", "Detailed File Share", "Audit Detailed File Share"),
        new(new Guid("0cce9245-69ae-11d9-bed3-505054503030"), "Object Access", "Removable Storage", "Audit Removable Storage"),
        new(new Guid("0cce9246-69ae-11d9-bed3-505054503030"), "Object Access", "Central Policy Staging", "Audit Central Access Policy Staging"),
        new(new Guid("0cce9228-69ae-11d9-bed3-505054503030"), "Privilege Use", "Sensitive Privilege Use", "Audit Sensitive Privilege Use"),
        new(new Guid("0cce9229-69ae-11d9-bed3-505054503030"), "Privilege Use", "Non Sensitive Privilege Use", "Audit Non Sensitive Privilege Use"),
        new(new Guid("0cce922a-69ae-11d9-bed3-505054503030"), "Privilege Use", "Other Privilege Use Events", "Audit Other Privilege Use Events"),
        new(new Guid("0cce922b-69ae-11d9-bed3-505054503030"), "Detailed Tracking", "Process Creation", "Audit Process Creation"),
        new(new Guid("0cce922c-69ae-11d9-bed3-505054503030"), "Detailed Tracking", "Process Termination", "Audit Process Termination"),
        new(new Guid("0cce922d-69ae-11d9-bed3-505054503030"), "Detailed Tracking", "DPAPI Activity", "Audit DPAPI Activity"),
        new(new Guid("0cce922e-69ae-11d9-bed3-505054503030"), "Detailed Tracking", "RPC Events", "Audit RPC Events"),
        new(new Guid("0cce9248-69ae-11d9-bed3-505054503030"), "Detailed Tracking", "Plug and Play Events", "Audit PNP Activity"),
        new(new Guid("0cce924a-69ae-11d9-bed3-505054503030"), "Detailed Tracking", "Token Right Adjusted Events", "Audit Token Right Adjusted"),
        new(new Guid("0cce922f-69ae-11d9-bed3-505054503030"), "Policy Change", "Audit Policy Change", "Audit Audit Policy Change"),
        new(new Guid("0cce9230-69ae-11d9-bed3-505054503030"), "Policy Change", "Authentication Policy Change", "Audit Authentication Policy Change"),
        new(new Guid("0cce9231-69ae-11d9-bed3-505054503030"), "Policy Change", "Authorization Policy Change", "Audit Authorization Policy Change"),
        new(new Guid("0cce9232-69ae-11d9-bed3-505054503030"), "Policy Change", "MPSSVC Rule-Level Policy Change", "Audit MPSSVC Rule-Level Policy Change"),
        new(new Guid("0cce9233-69ae-11d9-bed3-505054503030"), "Policy Change", "Filtering Platform Policy Change", "Audit Filtering Platform Policy Change"),
        new(new Guid("0cce9234-69ae-11d9-bed3-505054503030"), "Policy Change", "Other Policy Change Events", "Audit Other Policy Change Events"),
        new(new Guid("0cce9235-69ae-11d9-bed3-505054503030"), "Account Management", "User Account Management", "Audit User Account Management"),
        new(new Guid("0cce9236-69ae-11d9-bed3-505054503030"), "Account Management", "Computer Account Management", "Audit Computer Account Management"),
        new(new Guid("0cce9237-69ae-11d9-bed3-505054503030"), "Account Management", "Security Group Management", "Audit Security Group Management"),
        new(new Guid("0cce9238-69ae-11d9-bed3-505054503030"), "Account Management", "Distribution Group Management", "Audit Distribution Group Management"),
        new(new Guid("0cce9239-69ae-11d9-bed3-505054503030"), "Account Management", "Application Group Management", "Audit Application Group Management"),
        new(new Guid("0cce923a-69ae-11d9-bed3-505054503030"), "Account Management", "Other Account Management Events", "Audit Other Account Management Events"),
        new(new Guid("0cce923b-69ae-11d9-bed3-505054503030"), "DS Access", "Directory Service Access", "Audit Directory Service Access"),
        new(new Guid("0cce923c-69ae-11d9-bed3-505054503030"), "DS Access", "Directory Service Changes", "Audit Directory Service Changes"),
        new(new Guid("0cce923d-69ae-11d9-bed3-505054503030"), "DS Access", "Directory Service Replication", "Audit Directory Service Replication"),
        new(new Guid("0cce923e-69ae-11d9-bed3-505054503030"), "DS Access", "Detailed Directory Service Replication", "Audit Detailed Directory Service Replication"),
        new(new Guid("0cce923f-69ae-11d9-bed3-505054503030"), "Account Logon", "Credential Validation", "Audit Credential Validation"),
        new(new Guid("0cce9240-69ae-11d9-bed3-505054503030"), "Account Logon", "Kerberos Service Ticket Operations", "Audit Kerberos Service Ticket Operations"),
        new(new Guid("0cce9241-69ae-11d9-bed3-505054503030"), "Account Logon", "Other Account Logon Events", "Audit Other Account Logon Events"),
        new(new Guid("0cce9242-69ae-11d9-bed3-505054503030"), "Account Logon", "Kerberos Authentication Service", "Audit Kerberos Authentication Service"),
    ];

    /// <summary>A subcategory by GUID, by its Windows name or by its GPMC name ("Logon", "Audit Logon", "{0cce9215-…}"); case does not matter.</summary>
    public static AuditSubcategory Find(string subcategory)
    {
        var text = (subcategory ?? string.Empty).Trim();
        if (Guid.TryParse(text.Trim('{', '}'), out var guid))
        {
            return All.FirstOrDefault(s => s.Guid == guid) ?? throw new ArgumentException($"{text} is not an Advanced Audit Policy subcategory GUID this server knows.");
        }

        return All.FirstOrDefault(s => string.Equals(s.Name, text, StringComparison.OrdinalIgnoreCase) || string.Equals(s.GpoName, text, StringComparison.OrdinalIgnoreCase)
                || string.Equals("Audit " + s.Name, text, StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException($"'{text}' is not an Advanced Audit Policy subcategory, for example 'Logon', 'Audit Process Creation' or a subcategory GUID.");
    }

    public static AuditSubcategory? TryGet(Guid guid) => All.FirstOrDefault(s => s.Guid == guid);

    /// <summary>Inclusion Setting text of audit.csv.</summary>
    public static string Inclusion(AuditSetting setting) => setting switch
    {
        AuditSetting.NoAuditing => "No Auditing",
        AuditSetting.Success => "Success",
        AuditSetting.Failure => "Failure",
        _ => "Success and Failure",
    };

    public static string Value(AuditSetting setting) => ((int)setting).ToString(CultureInfo.InvariantCulture);
}