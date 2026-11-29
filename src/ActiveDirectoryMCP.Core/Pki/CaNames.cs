using System.Globalization;
using System.Security.AccessControl;
using ActiveDirectoryMCP.Core.Execution;

namespace ActiveDirectoryMCP.Core.Pki;

/// <summary>Names of the CA's configuration flags, roles, request dispositions and revocation reasons ([MS-CSRA], certsrv.h, certadm.h).</summary>
public static class CaNames
{
    public static readonly IReadOnlyList<(string Name, uint Bit)> EditFlags =
    [
        ("EnableRequestExtensions", 0x1), ("RequestExtensionList", 0x2), ("DisableExtensionList", 0x4), ("AddOldKeyUsage", 0x8), ("AddOldCertType", 0x10), ("AttributeEndDate", 0x20),
        ("BasicConstraintsCritical", 0x40), ("BasicConstraintsCa", 0x80), ("EnableAkiKeyId", 0x100), ("AttributeCa", 0x200), ("IgnoreRequesterGroup", 0x400),
        ("EnableAkiIssuerName", 0x800), ("EnableAkiIssuerSerial", 0x1000), ("EnableAkiCritical", 0x2000), ("ServerUpgraded", 0x4000), ("AttributeEku", 0x8000),
        ("EnableDefaultSmime", 0x10000), ("EmailOptional", 0x20000), ("AttributeSubjectAltName2", 0x40000), ("EnableLdapReferrals", 0x80000),
        ("EnableChaseClientDc", 0x100000), ("AuditCertTemplateLoad", 0x200000), ("DisableOldOsCnUpn", 0x400000), ("DisableLdapPackageList", 0x800000),
        ("EnableUpnMap", 0x1000000), ("EnableOcspRevNoCheck", 0x2000000), ("EnableRenewOnBehalfOf", 0x4000000), ("EnableKeyEnciphermentCaCert", 0x8000000),
    ];

    public static readonly IReadOnlyList<(string Name, uint Bit)> InterfaceFlags =
    [
        ("LockICertRequest", 0x1), ("NoRemoteICertRequest", 0x2), ("NoLocalICertRequest", 0x4), ("NoRpcICertRequest", 0x8), ("NoRemoteICertAdmin", 0x10),
        ("NoLocalICertAdmin", 0x20), ("NoRemoteICertAdminBackup", 0x40), ("NoLocalICertAdminBackup", 0x80), ("NoSnapshotBackup", 0x100),
        ("EnforceEncryptICertRequest", 0x200), ("EnforceEncryptICertAdmin", 0x400), ("EnableExitKeyRetrieval", 0x800), ("EnableAdminAsAuditor", 0x1000),
    ];

    public static readonly IReadOnlyList<(string Name, uint Bit)> AuditFilter =
    [
        ("StartStop", 0x1), ("BackupRestore", 0x2), ("IssueAndManageRequests", 0x4), ("RevokeAndPublishCrl", 0x8), ("ChangeSecurity", 0x10),
        ("KeyArchival", 0x20), ("ChangeConfiguration", 0x40),
    ];

    public static readonly IReadOnlyList<(string Name, uint Bit)> CrlFlags =
    [
        ("DeleteExpiredCrls", 0x1), ("CrlNumberCritical", 0x2), ("IgnoreInvalidPolicies", 0x4), ("RebuildModifiedSubjectOnly", 0x8), ("SaveFailedCerts", 0x10),
        ("IgnoreUnknownCmcAttributes", 0x20), ("IgnoreCrossCertTrustError", 0x40), ("PublishExpiredCertCrls", 0x80), ("EnforceEnrollmentAgent", 0x100),
        ("DisableRdnReorder", 0x200), ("DisableRootCrossCerts", 0x400), ("LogFullResponse", 0x800), ("UseXchgCertTemplate", 0x1000),
        ("UseCrossCertTemplate", 0x2000), ("AllowRequestAttributeSubject", 0x4000), ("RevCheckIgnoreOffline", 0x8000), ("PreserveExpiredCaCerts", 0x10000),
        ("PreserveRevokedCaCerts", 0x20000), ("DisableChainVerification", 0x40000), ("BuildRootCaCrlEntriesBasedOnKey", 0x80000),
    ];

    /// <summary>Rights in the CA's security descriptor (CA_ACCESS_*).</summary>
    public static readonly IReadOnlyList<(string Name, uint Bit)> Rights =
    [
        ("ManageCA", 0x1), ("ManageCertificates", 0x2), ("Auditor", 0x4), ("Operator", 0x8), ("Read", 0x100), ("Enroll", 0x200),
    ];

    /// <summary>The flag map of a setting that holds flags, or null.</summary>
    public static IReadOnlyList<(string Name, uint Bit)>? FlagsOf(string entry) => entry.ToUpperInvariant() switch
    {
        "EDITFLAGS" => EditFlags,
        "INTERFACEFLAGS" => InterfaceFlags,
        "AUDITFILTER" => AuditFilter,
        "CRLFLAGS" => CrlFlags,
        _ => null,
    };

    /// <summary>Settings of the policy module (under PolicyModules\&lt;active module&gt;); the others are values of the CA's own configuration key.</summary>
    public static bool IsPolicySetting(string entry) => entry.ToUpperInvariant() is "EDITFLAGS" or "REQUESTDISPOSITION" or "ENABLEREQUESTEXTENSIONLIST" or "DISABLEEXTENSIONLIST" or "SUBJECTALTNAME" or "SUBJECTALTNAME2";

    /// <summary>The bit for a flag name of the map, or a number (decimal or 0x hex).</summary>
    public static uint ParseFlag(IReadOnlyList<(string Name, uint Bit)>? map, string value)
    {
        var v = (value ?? string.Empty).Trim();

        // "AttributeSubjectAltName2", "EDITF_ATTRIBUTESUBJECTALTNAME2" and "IF_ENFORCEENCRYPTICERTREQUEST" style names are all accepted.
        static string Bare(string s)
        {
            var upper = s.ToUpperInvariant();
            foreach (var prefix in new[] { "EDITF_", "IF_", "CRLF_", "AUDIT_FILTER_", "AUDIT_", "CA_ACCESS_" })
            {
                if (upper.StartsWith(prefix, StringComparison.Ordinal))
                {
                    upper = upper[prefix.Length..];
                    break;
                }
            }

            return upper.Replace("_", string.Empty, StringComparison.Ordinal);
        }

        var bare = Bare(v);
        foreach (var (name, bit) in map ?? [])
        {
            if (string.Equals(name.ToUpperInvariant(), bare, StringComparison.Ordinal))
            {
                return bit;
            }
        }

        if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && uint.TryParse(v[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var hex))
        {
            return hex;
        }

        return uint.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? number
            : throw new ArgumentException($"'{value}' is not a flag name{(map is null ? string.Empty : $" ({string.Join(", ", map.Select(m => m.Name))})")} or a number.");
    }

    public static string RequestDisposition(long? value)
    {
        if (value is not { } v)
        {
            return "Not set";
        }

        var action = (v & 0xFF) switch
        {
            0 => "Pending (CA manager approval for every request)",
            1 => "Issue (according to the template)",
            2 => "Deny",
            3 => "Use request attribute",
            var other => "0x" + other.ToString("X", CultureInfo.InvariantCulture),
        };
        return (v & 0x100) != 0 ? action + ", pending first" : action;
    }

    public static string? CaType(long? value) => value switch
    {
        0 => "Enterprise root CA",
        1 => "Enterprise subordinate CA",
        3 => "Standalone root CA",
        4 => "Standalone subordinate CA",
        null => null,
        var other => other.Value.ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>Request.Disposition values in the CA database (DB_DISP_*).</summary>
    public static string Disposition(long? value) => value switch
    {
        8 => "Active",
        9 => "Pending",
        15 => "CA certificate",
        16 => "CA certificate chain",
        17 => "KRA certificate",
        20 => "Issued",
        21 => "Revoked",
        30 => "Failed",
        31 => "Denied",
        null => "Unknown",
        var other => other.Value.ToString(CultureInfo.InvariantCulture),
    };

    public static readonly IReadOnlyDictionary<string, int> DispositionCodes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
    {
        ["Pending"] = 9, ["Issued"] = 20, ["Revoked"] = 21, ["Failed"] = 30, ["Denied"] = 31,
    };

    /// <summary>CRL reason codes as RevokeCertificate takes them.</summary>
    public static readonly IReadOnlyDictionary<string, int> ReasonCodes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
    {
        ["Unspecified"] = 0, ["KeyCompromise"] = 1, ["CaCompromise"] = 2, ["AffiliationChanged"] = 3, ["Superseded"] = 4,
        ["CessationOfOperation"] = 5, ["CertificateHold"] = 6,
    };

    public const int CertificateHold = 6;

    /// <summary>RevokeCertificate's reason for releasing a certificate from hold (MAXDWORD).</summary>
    public const int ReleaseHold = -1;

    public static string? Reason(long? code) => code switch
    {
        null => null,
        -1 or 0xFFFFFFFF => "Released from hold",
        8 => "RemoveFromCrl",
        var c => ReasonCodes.FirstOrDefault(r => r.Value == c).Key ?? c.ToString(),
    };

    /// <summary>The CA's permissions (the Security configuration value) as one row per entry.</summary>
    public static List<object?> Permissions(byte[]? securityDescriptor, Func<string, string?> translate)
    {
        if (securityDescriptor is not { Length: > 0 })
        {
            return [];
        }

        var sd = new RawSecurityDescriptor(securityDescriptor, 0);
        return (sd.DiscretionaryAcl ?? new RawAcl(GenericAcl.AclRevision, 0)).OfType<KnownAce>()
            .Select(a => (object?)new AdRecord
            {
                ["trustee"] = translate(a.SecurityIdentifier.Value),
                ["trusteeSid"] = a.SecurityIdentifier.Value,
                ["accessType"] = a.AceType is AceType.AccessDenied or AceType.AccessDeniedObject ? "Deny" : "Allow",
                ["rights"] = TemplateFlags.Decode(a.AccessMask, Rights).Select(r => (object?)r).ToList(),
            })
            .ToList();
    }
}

/// <summary>One restriction of a CA database view: column, comparison and value (CVR_SEEK_*).</summary>
public sealed record CaRestriction(string Column, CaSeek Seek, object Value);

public enum CaSeek
{
    Equal = 1,
    Less = 2,
    LessOrEqual = 4,
    GreaterOrEqual = 8,
    Greater = 16,
}

public sealed record CaViewResult(IReadOnlyList<AdRecord> Rows, bool Truncated);

/// <summary>
/// The CA itself through Windows' certadm COM API (ICertView2, ICertAdmin2), PLAN §2 #4 (second exception). Errors are <see cref="AdCommandException"/>s;
/// a configuration value that does not exist reads as null.
/// </summary>
public interface ICaAdministration
{
    /// <summary>Rows of the request/certificate table, newest first unless restricted by RequestID. Binary columns come as base64, dates as UTC.</summary>
    Task<CaViewResult> QueryAsync(string config, IReadOnlyList<string> columns, IReadOnlyList<CaRestriction> restrictions, int maxRows, CancellationToken ct);

    Task<object?> GetConfigEntryAsync(string config, string node, string entry, CancellationToken ct);

    /// <summary>Writes a configuration value (int, string, string[] or byte[]); null deletes it.</summary>
    Task SetConfigEntryAsync(string config, string node, string entry, object? value, CancellationToken ct);

    Task<object?> GetCaPropertyAsync(string config, int propertyId, int index, int propertyType, CancellationToken ct);

    Task<int> GetMyRolesAsync(string config, CancellationToken ct);

    /// <summary>Revokes with a CRL reason code, or releases from hold with <see cref="CaNames.ReleaseHold"/>. No date: effective now.</summary>
    Task RevokeAsync(string config, string serialNumber, int reason, DateTimeOffset? effective, CancellationToken ct);

    /// <summary>Resubmits (approves) a pending request; returns the CR_DISP_* result.</summary>
    Task<int> ResubmitAsync(string config, int requestId, CancellationToken ct);

    Task DenyAsync(string config, int requestId, CancellationToken ct);

    /// <summary>Publishes a base or delta CRL with the CA's own next-update period.</summary>
    Task PublishCrlAsync(string config, bool delta, CancellationToken ct);
}
