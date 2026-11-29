using System.Collections.Concurrent;
using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Core.Security;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

public sealed record CertificateAuthoritiesResult(
    string Forest,
    IReadOnlyList<AdRecord> EnterpriseCas,
    IReadOnlyList<AdRecord> NtAuthCertificates,
    IReadOnlyList<AdRecord> RootCertificates,
    string Server,
    string? Note);

public sealed record CertificateTemplateResult(AdRecord Template, AdRecord Attributes, string Server);

/// <summary>AD CS objects in the configuration partition (step A, PLAN §2 #26): enterprise CAs, NTAuth, certificate templates. Data only.</summary>
[McpServerToolType]
public sealed class PkiTools
{
    internal const string DomainText = "DNS name of a domain of the forest. Default: the configured default domain or the computer's domain.";
    internal const string TemplateText = "Certificate template: its name (cn), display name or OID.";
    private readonly AdContext _ad;
    private readonly SchemaGuidMap _schema;

    public PkiTools(AdContext ad, SchemaGuidMap schema)
    {
        _ad = ad;
        _schema = schema;
    }

    [McpServerTool(Name = "ad_list_certificate_authorities", Title = "List enterprise CAs and NTAuth", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the enterprise certification authorities of the forest (pKIEnrollmentService objects in Enrollment Services): name, host, configuration string "
        + "(host\\name, as certutil -config takes it), CA certificate (subject, issuer, thumbprint, validity), published templates and whether the CA certificate is in "
        + "NTAuthCertificates. Also lists the NTAuth certificates and the certificates in Certification Authorities (trusted roots published in AD).")]
    public Task<CertificateAuthoritiesResult> ListCertificateAuthorities(
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var config = PkiPaths.Configuration(target.Forest);
        var ntAuthRows = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("Identity", PkiPaths.NtAuth(config)).With("Properties", new[] { "cACertificate" }).With("Server", target.Server).Typed(),
            cancellationToken).ConfigureAwait(false);
        var ntAuth = Certificates(ntAuthRows.SingleOrDefault()?.GetValueOrDefault("cACertificate")).ToList();
        var thumbprints = ntAuth.Select(c => c.GetString("thumbprint")).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var cas = (await EnrollmentServicesAsync(_ad, target.Server, config, cancellationToken).ConfigureAwait(false))
            .Select(ca =>
            {
                var certificate = Certificates(ca.GetValueOrDefault("cACertificate")).FirstOrDefault();
                return new AdRecord
                {
                    ["name"] = ca.GetString("cn"),
                    ["dnsHostName"] = ca.GetString("dNSHostName"),
                    ["configString"] = $"{ca.GetString("dNSHostName")}\\{ca.GetString("cn")}",
                    ["certificate"] = certificate,
                    ["inNtAuth"] = certificate?.GetString("thumbprint") is { } t && thumbprints.Contains(t),
                    ["publishedTemplates"] = ca.GetStrings("certificateTemplates").Order(StringComparer.OrdinalIgnoreCase).Select(s => (object?)s).ToList(),
                    ["flags"] = ca.GetInt64("flags"),
                    ["whenCreated"] = ca.GetValueOrDefault("whenCreated"),
                    ["distinguishedName"] = ca.GetString("DistinguishedName"),
                };
            })
            .ToList();
        var roots = (await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", PkiPaths.CertificationAuthorities(config)).With("SearchScope", "OneLevel")
                    .With("LDAPFilter", "(objectClass=certificationAuthority)").With("Properties", new[] { "cn", "cACertificate" }).With("Server", target.Server).Typed(),
                cancellationToken).ConfigureAwait(false))
            .SelectMany(r => Certificates(r.GetValueOrDefault("cACertificate")).Select(c => { c["name"] = r.GetString("cn"); return c; }))
            .ToList();
        return new CertificateAuthoritiesResult(target.Forest, cas, ntAuth, roots, target.Server,
            cas.Count == 0 ? "No enterprise CA is registered in this forest (Enrollment Services is empty)." : null);
    });

    [McpServerTool(Name = "ad_list_certificate_templates", Title = "List certificate templates", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the certificate templates of the forest with their settings decoded: schema version, OID, extended key usages and application policies (with names), "
        + "validity and renewal periods, subject name flags (for example EnrolleeSuppliesSubject), enrollment flags (for example PendAllRequests = CA manager approval), "
        + "private key flags, authorized signatures, minimal key size, the CAs that publish it, and the trustees with Enroll, AutoEnroll, FullControl, WriteDacl, WriteOwner "
        + "or WriteProperty rights. Results come page by page.")]
    public Task<ListResult<AdRecord>> ListCertificateTemplates(
        [Description("Only templates whose name or display name contains this text.")] string? nameContains = null,
        [Description("true: only templates published on at least one enterprise CA.")] bool publishedOnly = false,
        [Description("Resolve trustee SIDs and attribute GUIDs to names.")] bool resolveNames = true,
        [Description(DomainText)] string? domain = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return _ad.Continue<AdRecord>(cursor);
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var context = await TemplateContext.LoadAsync(_ad, _schema, target, resolveNames, cancellationToken).ConfigureAwait(false);
        var filter = string.IsNullOrWhiteSpace(nameContains)
            ? "(objectClass=pKICertificateTemplate)"
            : LdapFilter.And("(objectClass=pKICertificateTemplate)",
                LdapFilter.Or($"(cn=*{LdapFilter.Escape(nameContains.Trim())}*)", $"(displayName=*{LdapFilter.Escape(nameContains.Trim())}*)"));
        var rows = await TemplatesAsync(_ad, target.Server, context.Configuration, filter, cancellationToken).ConfigureAwait(false);
        var templates = new List<AdRecord>();
        foreach (var row in rows)
        {
            templates.Add(await context.DescribeAsync(row, cancellationToken).ConfigureAwait(false));
        }

        var selected = templates.Where(t => !publishedOnly || t.GetStrings("publishedOn").Count > 0).OrderBy(t => t.GetString("name"), StringComparer.OrdinalIgnoreCase).ToList();
        return _ad.Paginate<AdRecord>(selected, pageSize, target.Server);
    });

    [McpServerTool(Name = "ad_get_certificate_template", Title = "Get one certificate template", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns one certificate template with the decoded settings of ad_list_certificate_templates plus key usage, critical extensions, issuance policies, "
        + "RA application policies, superseded templates and CSPs, and every pKI*/msPKI-* attribute as stored. The full DACL: ad_get_object_acl with the template's distinguished name.")]
    public Task<CertificateTemplateResult> GetCertificateTemplate(
        [Description(TemplateText)] string template,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var context = await TemplateContext.LoadAsync(_ad, _schema, target, resolveNames: true, cancellationToken).ConfigureAwait(false);
        var row = await FindTemplateAsync(_ad, target.Server, context.Configuration, template, cancellationToken).ConfigureAwait(false);
        var described = await context.DescribeAsync(row, cancellationToken).ConfigureAwait(false);
        described["keyUsage"] = KeyUsageNames(row.GetValueOrDefault("pKIKeyUsage") as byte[]).Select(s => (object?)s).ToList();
        described["criticalExtensions"] = Oids(row, "pKICriticalExtensions", context.OidNames);
        described["issuancePolicies"] = Oids(row, "msPKI-Certificate-Policy", context.OidNames);
        described["raApplicationPolicies"] = row.GetStrings("msPKI-RA-Application-Policies").Select(s => (object?)s).ToList();
        described["raIssuancePolicies"] = Oids(row, "msPKI-RA-Policies", context.OidNames);
        described["supersededTemplates"] = row.GetStrings("msPKI-Supersede-Templates").Select(s => (object?)s).ToList();
        described["cryptographicProviders"] = row.GetStrings("pKIDefaultCSPs").Select(s => (object?)s).ToList();
        var attributes = new AdRecord();
        foreach (var (key, value) in row.Where(kv => kv.Key.StartsWith("pKI", StringComparison.OrdinalIgnoreCase) || kv.Key.StartsWith("msPKI", StringComparison.OrdinalIgnoreCase)
            || kv.Key is "flags" or "revision").OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            attributes[key] = value is byte[] bytes ? Convert.ToHexString(bytes) : value;
        }

        return new CertificateTemplateResult(described, attributes, target.Server);
    });

    internal static readonly string[] TemplateAttributes =
    [
        "cn", "displayName", "flags", "revision", "nTSecurityDescriptor", "pKIDefaultKeySpec", "pKIKeyUsage", "pKIMaxIssuingDepth", "pKICriticalExtensions",
        "pKIExpirationPeriod", "pKIOverlapPeriod", "pKIExtendedKeyUsage", "pKIDefaultCSPs", "msPKI-RA-Signature", "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag",
        "msPKI-Certificate-Name-Flag", "msPKI-Minimal-Key-Size", "msPKI-Template-Schema-Version", "msPKI-Template-Minor-Revision", "msPKI-Cert-Template-OID",
        "msPKI-Certificate-Application-Policy", "msPKI-RA-Application-Policies", "msPKI-RA-Policies", "msPKI-Certificate-Policy", "msPKI-Supersede-Templates", "whenChanged",
    ];

    internal static async Task<IReadOnlyList<AdRecord>> TemplatesAsync(AdContext ad, string server, string config, string filter, CancellationToken ct) =>
        await ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", PkiPaths.Templates(config)).With("SearchScope", "OneLevel").With("LDAPFilter", filter)
                .With("Properties", TemplateAttributes).With("Server", server).Typed(),
            ct).ConfigureAwait(false);

    /// <summary>Exactly one template by name (cn), display name or OID.</summary>
    internal static async Task<AdRecord> FindTemplateAsync(AdContext ad, string server, string config, string identity, CancellationToken ct)
    {
        var value = (identity ?? string.Empty).Trim();
        if (value.Length == 0)
        {
            throw new ArgumentException("template is empty.");
        }

        var filter = LdapFilter.And("(objectClass=pKICertificateTemplate)",
            LdapFilter.Or(LdapFilter.Equal("cn", value), LdapFilter.Equal("displayName", value), LdapFilter.Equal("msPKI-Cert-Template-OID", value)));
        var rows = await TemplatesAsync(ad, server, config, filter, ct).ConfigureAwait(false);
        var exact = rows.Where(r => string.Equals(r.GetString("cn"), value, StringComparison.OrdinalIgnoreCase)).ToList();
        return (exact.Count == 1 ? exact : rows) switch
        {
            [var one] => one,
            [] => throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.GetADObject, $"No certificate template named '{value}' (name, display name or OID) was found."),
            var many => throw new ArgumentException($"'{value}' matches {many.Count} templates: {string.Join(", ", many.Select(m => m.GetString("cn")))}. Use the template name (cn)."),
        };
    }

    internal static async Task<IReadOnlyList<AdRecord>> EnrollmentServicesAsync(AdContext ad, string server, string config, CancellationToken ct) =>
        await ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", PkiPaths.EnrollmentServices(config)).With("SearchScope", "OneLevel")
                .With("LDAPFilter", "(objectClass=pKIEnrollmentService)").With("Properties", new[] { "cn", "dNSHostName", "cACertificate", "certificateTemplates", "flags", "whenCreated" })
                .With("Server", server).Typed(),
            ct).ConfigureAwait(false);

    /// <summary>Exactly one enterprise CA by name (cn), host name or configuration string (host\name).</summary>
    internal static async Task<AdRecord> FindCaAsync(AdContext ad, string server, string config, string identity, CancellationToken ct)
    {
        var value = (identity ?? string.Empty).Trim();
        var cas = await EnrollmentServicesAsync(ad, server, config, ct).ConfigureAwait(false);
        var matches = cas.Where(ca =>
            string.Equals(ca.GetString("cn"), value, StringComparison.OrdinalIgnoreCase)
            || string.Equals(ca.GetString("dNSHostName"), value, StringComparison.OrdinalIgnoreCase)
            || string.Equals($"{ca.GetString("dNSHostName")}\\{ca.GetString("cn")}", value, StringComparison.OrdinalIgnoreCase)).ToList();
        return matches switch
        {
            [var one] => one,
            [] => throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.GetADObject,
                $"No enterprise CA '{value}' was found. CAs: {(cas.Count == 0 ? "none" : string.Join(", ", cas.Select(c => $"{c.GetString("dNSHostName")}\\{c.GetString("cn")}")))}."),
            var many => throw new ArgumentException($"'{value}' matches {many.Count} CAs. Use the configuration string (host\\name)."),
        };
    }

    internal static IEnumerable<AdRecord> Certificates(object? value)
    {
        var list = value switch
        {
            byte[] one => [one],
            IEnumerable<object?> many => many.OfType<byte[]>().ToList(),
            _ => [],
        };
        foreach (var bytes in list)
        {
            AdRecord record;
            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(bytes);
                record = new AdRecord
                {
                    ["subject"] = certificate.Subject,
                    ["issuer"] = certificate.Issuer,
                    ["thumbprint"] = certificate.Thumbprint,
                    ["serialNumber"] = certificate.SerialNumber,
                    ["notBefore"] = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                    ["notAfter"] = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
                    ["signatureAlgorithm"] = certificate.SignatureAlgorithm.FriendlyName,
                    ["publicKey"] = $"{certificate.PublicKey.Oid.FriendlyName} {certificate.PublicKey.GetRSAPublicKey()?.KeySize ?? certificate.PublicKey.GetECDsaPublicKey()?.KeySize}".Trim(),
                };
            }
            catch (System.Security.Cryptography.CryptographicException ex)
            {
                record = new AdRecord { ["error"] = "The certificate could not be read: " + ex.Message };
            }

            yield return record;
        }
    }

    /// <summary>Display names of the enterprise OIDs (templates, issuance and application policies) in CN=OID.</summary>
    internal static async Task<IReadOnlyDictionary<string, string>> OidNamesAsync(AdContext ad, string server, string config, CancellationToken ct) =>
        (await ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", PkiPaths.Oids(config)).With("SearchScope", "OneLevel")
                .With("LDAPFilter", "(objectClass=msPKI-Enterprise-Oid)").With("Properties", new[] { "displayName", "msPKI-Cert-Template-OID" }).With("Server", server),
            ct).ConfigureAwait(false))
        .Where(o => o.GetString("msPKI-Cert-Template-OID") is not null && o.GetString("displayName") is not null)
        .GroupBy(o => o.GetString("msPKI-Cert-Template-OID")!, StringComparer.Ordinal)
        .ToDictionary(g => g.Key, g => g.First().GetString("displayName")!, StringComparer.Ordinal);

    internal static List<object?> Oids(AdRecord row, string attribute, IReadOnlyDictionary<string, string> enterprise) =>
        row.GetStrings(attribute).Select(o => (object?)new AdRecord { ["oid"] = o, ["name"] = KeyUsages.Name(o, enterprise) }).ToList();

    internal static IEnumerable<string> KeyUsageNames(byte[]? bytes)
    {
        if (bytes is null || bytes.Length == 0)
        {
            yield break;
        }

        (string Name, int Byte, byte Bit)[] map =
        [
            ("DigitalSignature", 0, 0x80), ("NonRepudiation", 0, 0x40), ("KeyEncipherment", 0, 0x20), ("DataEncipherment", 0, 0x10),
            ("KeyAgreement", 0, 0x08), ("KeyCertSign", 0, 0x04), ("CrlSign", 0, 0x02), ("EncipherOnly", 0, 0x01), ("DecipherOnly", 1, 0x80),
        ];
        foreach (var (name, index, bit) in map)
        {
            if (index < bytes.Length && (bytes[index] & bit) != 0)
            {
                yield return name;
            }
        }
    }

    /// <summary>What describing templates needs once per call: the configuration DN, publishing CAs, enterprise OID names and name resolution.</summary>
    internal sealed class TemplateContext
    {
        private static readonly ConcurrentDictionary<string, string?> SidNames = new(StringComparer.OrdinalIgnoreCase);
        private readonly SchemaGuidMap _schema;
        private readonly DomainTarget _target;
        private readonly bool _resolveNames;

        private TemplateContext(SchemaGuidMap schema, DomainTarget target, bool resolveNames, string configuration, ILookup<string, string> publishedOn, IReadOnlyDictionary<string, string> oidNames)
        {
            _schema = schema;
            _target = target;
            _resolveNames = resolveNames;
            Configuration = configuration;
            PublishedOn = publishedOn;
            OidNames = oidNames;
        }

        public string Configuration { get; }

        public ILookup<string, string> PublishedOn { get; }

        public IReadOnlyDictionary<string, string> OidNames { get; }

        public static async Task<TemplateContext> LoadAsync(AdContext ad, SchemaGuidMap schema, DomainTarget target, bool resolveNames, CancellationToken ct)
        {
            var config = PkiPaths.Configuration(target.Forest);
            var cas = await EnrollmentServicesAsync(ad, target.Server, config, ct).ConfigureAwait(false);
            var published = cas.SelectMany(ca => ca.GetStrings("certificateTemplates").Select(t => (Template: t, Ca: ca.GetString("cn") ?? "?")))
                .ToLookup(x => x.Template, x => x.Ca, StringComparer.OrdinalIgnoreCase);
            var oids = await OidNamesAsync(ad, target.Server, config, ct).ConfigureAwait(false);
            return new TemplateContext(schema, target, resolveNames, config, published, oids);
        }

        public async Task<AdRecord> DescribeAsync(AdRecord row, CancellationToken ct)
        {
            var name = row.GetString("cn") ?? string.Empty;
            var nameFlag = row.GetInt64("msPKI-Certificate-Name-Flag");
            var enrollmentFlag = row.GetInt64("msPKI-Enrollment-Flag");
            var privateKeyFlag = row.GetInt64("msPKI-Private-Key-Flag");
            var validity = TemplatePeriod.Days(row.GetValueOrDefault("pKIExpirationPeriod"));
            var renewal = TemplatePeriod.Days(row.GetValueOrDefault("pKIOverlapPeriod"));
            IReadOnlyList<TemplateRight> rights = [];
            if (row.GetValueOrDefault("nTSecurityDescriptor") is byte[] sd)
            {
                var parsed = AclParser.Parse(new RawSecurityDescriptor(sd, 0).GetSddlForm(AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access));
                var guids = parsed.Aces.Select(a => a.ObjectType).OfType<Guid>().Distinct().ToList();
                var names = _resolveNames && guids.Count > 0 ? await _schema.ResolveAsync(_target, guids, ct).ConfigureAwait(false) : new Dictionary<Guid, string>();
                rights = TemplateRights.From(parsed, sid => _resolveNames ? SidNames.GetOrAdd(sid, AclParser.TryTranslate) : null, g => names.GetValueOrDefault(g));
            }

            return new AdRecord
            {
                ["name"] = name,
                ["displayName"] = row.GetString("displayName"),
                ["schemaVersion"] = row.GetInt64("msPKI-Template-Schema-Version"),
                ["oid"] = row.GetString("msPKI-Cert-Template-OID"),
                ["version"] = $"{row.GetInt64("revision")}.{row.GetInt64("msPKI-Template-Minor-Revision") ?? 0}",
                ["publishedOn"] = PublishedOn[name].Select(c => (object?)c).ToList(),
                ["extendedKeyUsages"] = Oids(row, "pKIExtendedKeyUsage", OidNames),
                ["applicationPolicies"] = Oids(row, "msPKI-Certificate-Application-Policy", OidNames),
                ["validityDays"] = validity,
                ["validity"] = TemplatePeriod.TextOf(row.GetValueOrDefault("pKIExpirationPeriod")),
                ["renewalDays"] = renewal,
                ["renewal"] = TemplatePeriod.TextOf(row.GetValueOrDefault("pKIOverlapPeriod")),
                ["enrolleeSuppliesSubject"] = nameFlag is { } nf && (nf & 0x1) != 0,
                ["managerApproval"] = enrollmentFlag is { } ef && (ef & 0x2) != 0,
                ["authorizedSignatures"] = row.GetInt64("msPKI-RA-Signature") ?? 0,
                ["exportableKey"] = privateKeyFlag is { } pf && (pf & 0x10) != 0,
                ["minimalKeySize"] = row.GetInt64("msPKI-Minimal-Key-Size"),
                ["nameFlags"] = TemplateFlags.Decode(nameFlag, TemplateFlags.Name).Select(s => (object?)s).ToList(),
                ["enrollmentFlags"] = TemplateFlags.Decode(enrollmentFlag, TemplateFlags.Enrollment).Select(s => (object?)s).ToList(),
                ["privateKeyFlags"] = TemplateFlags.Decode(privateKeyFlag, TemplateFlags.PrivateKey).Select(s => (object?)s).ToList(),
                ["generalFlags"] = TemplateFlags.Decode(row.GetInt64("flags"), TemplateFlags.General).Select(s => (object?)s).ToList(),
                ["rights"] = rights.Select(r => (object?)new AdRecord
                {
                    ["trustee"] = r.Trustee,
                    ["trusteeSid"] = r.TrusteeSid,
                    ["accessType"] = r.AccessType,
                    ["rights"] = r.Rights.Select(x => (object?)x).ToList(),
                    ["inherited"] = r.IsInherited,
                }).ToList(),
                ["whenChanged"] = row.GetValueOrDefault("whenChanged"),
                ["distinguishedName"] = row.GetString("DistinguishedName"),
            };
        }
    }
}
