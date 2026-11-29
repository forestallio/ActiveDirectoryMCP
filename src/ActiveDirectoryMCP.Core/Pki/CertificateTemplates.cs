using System.Buffers.Binary;
using System.Globalization;
using ActiveDirectoryMCP.Core.Security;

namespace ActiveDirectoryMCP.Core.Pki;

/// <summary>Locations of the AD CS objects in the configuration partition ([MS-CRTD], [MS-ADTS]).</summary>
public static class PkiPaths
{
    public static string Configuration(string forestDnsName) =>
        "CN=Configuration," + string.Join(",", forestDnsName.Trim().TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries).Select(l => "DC=" + l));

    public static string PublicKeyServices(string configurationDn) => "CN=Public Key Services,CN=Services," + configurationDn;

    public static string Templates(string configurationDn) => "CN=Certificate Templates," + PublicKeyServices(configurationDn);

    public static string EnrollmentServices(string configurationDn) => "CN=Enrollment Services," + PublicKeyServices(configurationDn);

    public static string Oids(string configurationDn) => "CN=OID," + PublicKeyServices(configurationDn);

    public static string NtAuth(string configurationDn) => "CN=NTAuthCertificates," + PublicKeyServices(configurationDn);

    public static string CertificationAuthorities(string configurationDn) => "CN=Certification Authorities," + PublicKeyServices(configurationDn);
}

/// <summary>Flag names of certificate template attributes ([MS-CRTD] 2.4, 2.26, 2.27, 2.28). Bits without a name are returned as hex.</summary>
public static class TemplateFlags
{
    public static readonly IReadOnlyList<(string Name, uint Bit)> General =
    [
        ("AutoEnrollment", 0x20), ("MachineType", 0x40), ("IsCa", 0x80), ("AddTemplateName", 0x200), ("IsCrossCa", 0x800),
        ("IsDefault", 0x10000), ("IsModified", 0x20000), ("DoNotPersistInDb", 0x1000), ("AddEmailAddress", 0x2), ("PublishToDs", 0x8), ("ExportableKey", 0x10),
    ];

    public static readonly IReadOnlyList<(string Name, uint Bit)> Name =
    [
        ("EnrolleeSuppliesSubject", 0x1), ("OldCertSuppliesSubjectAndAltName", 0x8), ("EnrolleeSuppliesSubjectAltName", 0x10000),
        ("SubjectAltRequireDomainDns", 0x400000), ("SubjectAltRequireSpn", 0x800000), ("SubjectAltRequireDirectoryGuid", 0x1000000),
        ("SubjectAltRequireUpn", 0x2000000), ("SubjectAltRequireEmail", 0x4000000), ("SubjectAltRequireDns", 0x8000000),
        ("SubjectRequireDnsAsCn", 0x10000000), ("SubjectRequireEmail", 0x20000000), ("SubjectRequireCommonName", 0x40000000), ("SubjectRequireDirectoryPath", 0x80000000),
    ];

    public static readonly IReadOnlyList<(string Name, uint Bit)> Enrollment =
    [
        ("IncludeSymmetricAlgorithms", 0x1), ("PendAllRequests", 0x2), ("PublishToKraContainer", 0x4), ("PublishToDs", 0x8),
        ("AutoEnrollmentCheckUserDsCertificate", 0x10), ("AutoEnrollment", 0x20), ("PreviousApprovalValidateReenrollment", 0x40),
        ("UserInteractionRequired", 0x100), ("RemoveInvalidCertificateFromPersonalStore", 0x400), ("AllowEnrollOnBehalfOf", 0x800),
        ("AddOcspNocheck", 0x1000), ("EnableKeyReuseOnNtTokenKeysetStorageFull", 0x2000), ("NoRevocationInfoInIssuedCerts", 0x4000),
        ("IncludeBasicConstraintsForEeCerts", 0x8000), ("AllowPreviousApprovalKeyBasedRenewalValidateReenrollment", 0x10000),
        ("IssuancePoliciesFromRequest", 0x20000), ("SkipAutoRenewal", 0x40000), ("NoSecurityExtension", 0x80000),
    ];

    public static readonly IReadOnlyList<(string Name, uint Bit)> PrivateKey =
    [
        ("RequirePrivateKeyArchival", 0x1), ("ExportableKey", 0x10), ("StrongKeyProtectionRequired", 0x20), ("RequireAlternateSignatureAlgorithm", 0x40),
        ("RequireSameKeyRenewal", 0x80), ("UseLegacyProvider", 0x100), ("AttestRequired", 0x2000), ("AttestPreferred", 0x1000),
        ("AttestationWithoutPolicy", 0x4000), ("EkTrustOnUse", 0x200), ("EkValidateCert", 0x400), ("EkValidateKey", 0x800), ("HelloLogonKey", 0x200000),
    ];

    public static IReadOnlyList<string> Decode(long? value, IReadOnlyList<(string Name, uint Bit)> map)
    {
        if (value is not { } v)
        {
            return [];
        }

        var bits = unchecked((uint)v);
        var names = map.Where(m => m.Bit != 0 && (bits & m.Bit) == m.Bit).Select(m => m.Name).ToList();
        var known = map.Aggregate(0u, (acc, m) => acc | m.Bit);
        var unknown = bits & ~known;
        if (unknown != 0)
        {
            names.Add("0x" + unknown.ToString("X", CultureInfo.InvariantCulture));
        }

        return names;
    }

    public static uint Bit(IReadOnlyList<(string Name, uint Bit)> map, string name) => map.First(m => m.Name == name).Bit;

    /// <summary>The value with the bit set or cleared; null leaves it unchanged.</summary>
    public static long With(long value, uint bit, bool? on) => on switch
    {
        true => unchecked((int)((uint)value | bit)),
        false => unchecked((int)((uint)value & ~bit)),
        null => value,
    };
}

/// <summary>pKIExpirationPeriod and pKIOverlapPeriod: 8 bytes, little-endian, a negative interval in 100-nanosecond units.</summary>
public static class TemplatePeriod
{
    private const long TicksPerDay = 864_000_000_000;

    public static int? Days(object? value) =>
        value is byte[] { Length: 8 } bytes ? (int)(-BinaryPrimitives.ReadInt64LittleEndian(bytes) / TicksPerDay) : null;

    /// <summary>Like <see cref="Text(int?)"/>, but a period shorter than a day is shown in hours.</summary>
    public static string? TextOf(object? value) =>
        value is byte[] { Length: 8 } bytes && -BinaryPrimitives.ReadInt64LittleEndian(bytes) is var ticks && ticks > 0 && ticks < TicksPerDay
            ? $"{ticks / 36_000_000_000} hour{(ticks / 36_000_000_000 == 1 ? string.Empty : "s")}"
            : Text(Days(value));

    public static byte[] Encode(int days)
    {
        if (days < 1 || days > 36500)
        {
            throw new ArgumentException($"A period of {days} days is out of range (1-36500).");
        }

        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, -days * TicksPerDay);
        return bytes;
    }

    /// <summary>"2 years", "6 weeks" or "10 days", as the Certificate Templates console shows whole units.</summary>
    public static string? Text(int? days) => days switch
    {
        null => null,
        var d when d % 365 == 0 => Unit(d.Value / 365, "year"),
        var d when d % 7 == 0 => Unit(d.Value / 7, "week"),
        var d => Unit(d.Value, "day"),
    };

    private static string Unit(int n, string unit) => $"{n} {unit}{(n == 1 ? string.Empty : "s")}";
}

/// <summary>Names of the common extended key usage / application policy OIDs; enterprise OIDs come from the CN=OID container.</summary>
public static class KeyUsages
{
    public static readonly IReadOnlyDictionary<string, string> Names = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["1.3.6.1.5.5.7.3.1"] = "Server Authentication",
        ["1.3.6.1.5.5.7.3.2"] = "Client Authentication",
        ["1.3.6.1.5.5.7.3.3"] = "Code Signing",
        ["1.3.6.1.5.5.7.3.4"] = "Secure Email",
        ["1.3.6.1.5.5.7.3.5"] = "IP security end system",
        ["1.3.6.1.5.5.7.3.6"] = "IP security tunnel termination",
        ["1.3.6.1.5.5.7.3.7"] = "IP security user",
        ["1.3.6.1.5.5.7.3.8"] = "Time Stamping",
        ["1.3.6.1.5.5.7.3.9"] = "OCSP Signing",
        ["1.3.6.1.5.5.8.2.2"] = "IP security IKE intermediate",
        ["1.3.6.1.5.2.3.4"] = "PKINIT Client Authentication",
        ["1.3.6.1.5.2.3.5"] = "KDC Authentication",
        ["2.5.29.37.0"] = "Any Purpose",
        ["1.3.6.1.4.1.311.20.2.1"] = "Certificate Request Agent",
        ["1.3.6.1.4.1.311.20.2.2"] = "Smart Card Logon",
        ["1.3.6.1.4.1.311.10.3.1"] = "Microsoft Trust List Signing",
        ["1.3.6.1.4.1.311.10.3.4"] = "Encrypting File System",
        ["1.3.6.1.4.1.311.10.3.4.1"] = "File Recovery",
        ["1.3.6.1.4.1.311.10.3.12"] = "Document Signing",
        ["1.3.6.1.4.1.311.10.3.13"] = "Lifetime Signing",
        ["1.3.6.1.4.1.311.21.5"] = "Private Key Archival",
        ["1.3.6.1.4.1.311.21.6"] = "Key Recovery Agent",
        ["1.3.6.1.4.1.311.21.19"] = "Directory Service Email Replication",
        ["1.3.6.1.4.1.311.54.1.2"] = "Remote Desktop Authentication",
        ["1.3.6.1.4.1.311.10.3.11"] = "Key Recovery",
        ["1.3.6.1.4.1.311.10.3.5"] = "Windows Hardware Driver Verification",
        ["1.3.6.1.4.1.311.10.3.6"] = "Windows System Component Verification",
        ["1.3.6.1.4.1.311.64.1.1"] = "Domain Name System (DNS) Server Trust",
    };

    public static string? Name(string oid, IReadOnlyDictionary<string, string>? enterprise = null) =>
        Names.TryGetValue(oid, out var n) ? n : enterprise is not null && enterprise.TryGetValue(oid, out var e) ? e : null;

    /// <summary>A dotted OID as is, or the OID of a known name (case-insensitive).</summary>
    public static string ToOid(string value, IReadOnlyDictionary<string, string>? enterprise = null)
    {
        var v = (value ?? string.Empty).Trim();
        if (v.Length > 0 && v.All(c => char.IsAsciiDigit(c) || c == '.') && v.Contains('.') && !v.StartsWith('.') && !v.EndsWith('.') && !v.Contains("..", StringComparison.Ordinal))
        {
            return v;
        }

        var match = Names.Concat(enterprise ?? new Dictionary<string, string>()).Where(kv => string.Equals(kv.Value, v, StringComparison.OrdinalIgnoreCase)).Select(kv => kv.Key).FirstOrDefault();
        return match ?? throw new ArgumentException($"'{value}' is neither an OID nor a known key usage name.");
    }
}

/// <summary>One trustee's rights on a template that matter for enrollment and for changing the template, read from its DACL.</summary>
public sealed record TemplateRight(string TrusteeSid, string? Trustee, string AccessType, IReadOnlyList<string> Rights, bool IsInherited);

public static class TemplateRights
{
    public static readonly Guid Enroll = Guid.Parse("0e10c968-78fb-11d2-90d4-00c04f79dc55");
    public static readonly Guid AutoEnroll = Guid.Parse("a05b8cc2-17bc-4802-a710-e7c15ab866a2");

    /// <summary>schemaIDGUID of the pKICertificateTemplate class.</summary>
    public static readonly Guid TemplateClass = Guid.Parse("e5209ca2-3bba-11d2-90cc-00c04fd91ab1");

    /// <summary>Enroll, AutoEnroll, FullControl, WriteDacl, WriteOwner, WriteProperty (all or named attributes): one row per ACE that grants or denies one of them.</summary>
    public static IReadOnlyList<TemplateRight> From(ParsedSecurityDescriptor sd, Func<string, string?> translate, Func<Guid, string?>? attributeName = null)
    {
        var rows = new List<TemplateRight>();
        foreach (var ace in sd.Aces)
        {
            // An inherit-only entry, or one meant for another class of descendant, gives no rights on the template itself.
            if (ace.PropagationFlags.Contains("InheritOnly", StringComparison.OrdinalIgnoreCase)
                || (ace.InheritedObjectType is { } inheritedType && inheritedType != TemplateClass))
            {
                continue;
            }

            var rights = new List<string>();
            var all = ace.Rights.Contains("GenericAll");
            if (all)
            {
                rights.Add("FullControl");
            }

            if (ace.Rights.Contains("ExtendedRight") || all)
            {
                if (ace.ObjectType is null)
                {
                    rights.Add("AllExtendedRights");
                }
                else if (ace.ObjectType == Enroll)
                {
                    rights.Add("Enroll");
                }
                else if (ace.ObjectType == AutoEnroll)
                {
                    rights.Add("AutoEnroll");
                }
            }

            if (!all)
            {
                rights.AddRange(ace.Rights.Where(r => r is "WriteDacl" or "WriteOwner" or "GenericWrite"));
                if (ace.Rights.Contains("WriteProperty"))
                {
                    rights.Add(ace.ObjectType is { } o ? $"WriteProperty({attributeName?.Invoke(o) ?? o.ToString()})" : "WriteProperty");
                }
            }

            if (rights.Count > 0)
            {
                rows.Add(new TemplateRight(ace.TrusteeSid, translate(ace.TrusteeSid), ace.AccessType, rights, ace.IsInherited));
            }
        }

        return rows;
    }
}
