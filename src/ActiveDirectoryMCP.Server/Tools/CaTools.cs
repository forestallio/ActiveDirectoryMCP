using System.ComponentModel;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<CaRequestStatus>))]
public enum CaRequestStatus
{
    All,
    Issued,
    Pending,
    Revoked,
    Denied,
    Failed,
}

public sealed record CaStatusResult(
    AdRecord Ca,
    AdRecord Settings,
    IReadOnlyList<object?> Permissions,
    IReadOnlyList<string> CallerRoles,
    string? ServiceState,
    string Server,
    string? Note);

public sealed record CaRequestResult(AdRecord Request, AdRecord? Certificate, string Server);

/// <summary>The CA itself (adım B, PLAN §7.8): status, settings, permissions and the request/certificate database, through certadm COM. Data only.</summary>
[McpServerToolType]
public sealed class CaTools
{
    internal const string CaText = "Enterprise CA: its name, host name or configuration string (host\\name). Default: the only enterprise CA of the forest.";
    private readonly AdContext _ad;
    private readonly ICaAdministration _ca;

    public CaTools(AdContext ad, ICaAdministration ca)
    {
        _ad = ad;
        _ca = ca;
    }

    [McpServerTool(Name = "ad_get_ca_status", Title = "CA status, settings and permissions", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Reads an enterprise CA's own configuration over DCOM (certadm): CA type, policy module, EditFlags, request handling (RequestDisposition), "
        + "InterfaceFlags, AuditFilter and CRLFlags with their flag names, validity and CRL periods, CRL and CA certificate publication URLs, the CA's permissions "
        + "(ManageCA, ManageCertificates, Auditor, Operator, Read, Enroll per trustee), the caller's own CA roles, and the state of Certificate Services (CertSvc, over WinRM).")]
    public Task<CaStatusResult> GetCaStatus(
        [Description(CaText)] string? ca = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var c = await ResolveCaAsync(_ad, target, ca, cancellationToken).ConfigureAwait(false);
        Task<object?> Get(string node, string entry) => _ca.GetConfigEntryAsync(c.Config, node, entry, cancellationToken);
        var policy = await Get("PolicyModules", "Active").ConfigureAwait(false) as string;
        var policyNode = policy is null ? null : "PolicyModules\\" + policy;
        var settings = new AdRecord
        {
            ["caType"] = await _ca.GetCaPropertyAsync(c.Config, 0xA, 0, 1, cancellationToken).ConfigureAwait(false) is { } caType ? CaNames.CaType(Convert.ToInt64(caType, CultureInfo.InvariantCulture)) : null,
            ["policyModule"] = policy,
        };
        if (policyNode is not null)
        {
            settings["editFlags"] = Flags("EditFlags", await Get(policyNode, "EditFlags").ConfigureAwait(false));
            var disposition = await Get(policyNode, "RequestDisposition").ConfigureAwait(false);
            settings["requestDisposition"] = new AdRecord { ["value"] = disposition, ["meaning"] = CaNames.RequestDisposition(disposition is null ? null : Convert.ToInt64(disposition, CultureInfo.InvariantCulture)) };
        }

        foreach (var entry in new[] { "InterfaceFlags", "AuditFilter", "CRLFlags" })
        {
            settings[char.ToLowerInvariant(entry[0]) + entry[1..]] = Flags(entry, await Get(string.Empty, entry).ConfigureAwait(false));
        }

        foreach (var (key, units, period) in new[]
                 {
                     ("validityPeriod", "ValidityPeriodUnits", "ValidityPeriod"), ("crlPeriod", "CRLPeriodUnits", "CRLPeriod"),
                     ("crlDeltaPeriod", "CRLDeltaPeriodUnits", "CRLDeltaPeriod"), ("crlOverlapPeriod", "CRLOverlapUnits", "CRLOverlapPeriod"),
                 })
        {
            var u = await Get(string.Empty, units).ConfigureAwait(false);
            var p = await Get(string.Empty, period).ConfigureAwait(false);
            settings[key] = u is null && p is null ? null : $"{u} {p}".Trim();
        }

        settings["crlPublicationUrls"] = await Get(string.Empty, "CRLPublicationURLs").ConfigureAwait(false);
        settings["caCertPublicationUrls"] = await Get(string.Empty, "CACertPublicationURLs").ConfigureAwait(false);
        var permissions = CaNames.Permissions(await Get(string.Empty, "Security").ConfigureAwait(false) as byte[], AclParser.TryTranslate);
        var roles = TemplateFlags.Decode(await _ca.GetMyRolesAsync(c.Config, cancellationToken).ConfigureAwait(false), CaNames.Rights);
        string? state = null;
        string? note = null;
        try
        {
            var rows = await _ad.RunAsync(EditEngine.CertSvcQuery(c.Host), cancellationToken).ConfigureAwait(false);
            state = rows.FirstOrDefault()?.GetString("State");
        }
        catch (AdCommandException ex) when (ex.Kind is not AdErrorKind.ModuleMissing)
        {
            note = $"The state of Certificate Services could not be read over WinRM: {ex.Message}";
        }

        var caRecord = new AdRecord { ["name"] = c.Name, ["host"] = c.Host, ["configString"] = c.Config, ["objectGuid"] = c.ObjectGuid };
        return new CaStatusResult(caRecord, settings, permissions, roles, state, c.Host, note);
    });

    [McpServerTool(Name = "ad_list_ca_requests", Title = "List CA requests and certificates", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists rows of an enterprise CA's database (requests and the certificates issued for them), newest first: request ID, status (Issued, Pending, Revoked, "
        + "Denied, Failed), requester, template, serial number, subject, validity, revocation date and reason, disposition message. The filters are applied by the CA. "
        + "Results come page by page.")]
    public Task<ListResult<AdRecord>> ListCaRequests(
        [Description(CaText)] string? ca = null,
        [Description("Status of the rows to return.")] CaRequestStatus status = CaRequestStatus.All,
        [Description("Requester, as DOMAIN\\name (exact).")] string? requester = null,
        [Description(PkiTools.TemplateText)] string? template = null,
        [Description("Serial number (hex; spaces and colons are ignored).")] string? serialNumber = null,
        [Description("Request ID.")] int? requestId = null,
        [Description("Only certificates that expire within this many days (and have not expired).")] int? expiresWithinDays = null,
        [Description("Only requests submitted at or after this time (ISO 8601, for example 2026-11-01 or 2026-11-01T08:00:00Z).")] string? submittedAfter = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return _ad.Continue<AdRecord>(cursor);
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var c = await ResolveCaAsync(_ad, target, ca, cancellationToken).ConfigureAwait(false);
        var config = PkiPaths.Configuration(target.Forest);
        var restrictions = new List<CaRestriction>();
        if (status != CaRequestStatus.All)
        {
            restrictions.Add(new CaRestriction("Request.Disposition", CaSeek.Equal, CaNames.DispositionCodes[status.ToString()]));
        }

        if (!string.IsNullOrWhiteSpace(requester))
        {
            restrictions.Add(new CaRestriction("Request.RequesterName", CaSeek.Equal, requester.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(template))
        {
            var row = await PkiTools.FindTemplateAsync(_ad, target.Server, config, template, cancellationToken).ConfigureAwait(false);
            // The database stores the OID for version 2+ templates and the name for version 1 templates.
            var key = (row.GetInt64("msPKI-Template-Schema-Version") ?? 1) >= 2 ? row.GetString("msPKI-Cert-Template-OID") : row.GetString("cn");
            restrictions.Add(new CaRestriction("CertificateTemplate", CaSeek.Equal, key ?? template.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(serialNumber))
        {
            restrictions.Add(new CaRestriction("SerialNumber", CaSeek.Equal, EditEngine.NormalizeSerial(serialNumber)));
        }

        if (requestId is { } id)
        {
            restrictions.Add(new CaRestriction("RequestID", CaSeek.Equal, id));
        }

        if (expiresWithinDays is { } days)
        {
            var now = DateTimeOffset.UtcNow;
            restrictions.Add(new CaRestriction("NotAfter", CaSeek.GreaterOrEqual, now));
            restrictions.Add(new CaRestriction("NotAfter", CaSeek.LessOrEqual, now.AddDays(Math.Max(0, days))));
        }

        if (!string.IsNullOrWhiteSpace(submittedAfter))
        {
            var since = DateTimeOffset.TryParse(submittedAfter, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d)
                ? d : throw new ArgumentException($"submittedAfter '{submittedAfter}' is not a date.");
            restrictions.Add(new CaRestriction("Request.SubmittedWhen", CaSeek.GreaterOrEqual, since));
        }

        var result = await _ca.QueryAsync(c.Config, EditEngine.RequestColumns, restrictions, _ad.MaxResults, cancellationToken).ConfigureAwait(false);
        var oids = await PkiTools.OidNamesAsync(_ad, target.Server, config, cancellationToken).ConfigureAwait(false);
        var rows = result.Rows.Select(r => RequestRow(r, oids)).ToList();
        return _ad.Paginate<AdRecord>(rows, pageSize, c.Config,
            result.Truncated ? $"More than {_ad.MaxResults} rows match; only the newest {_ad.MaxResults} were read. Narrow the filters to see the rest." : null);
    });

    [McpServerTool(Name = "ad_get_ca_request", Title = "Get one CA request or certificate", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns one row of an enterprise CA's database by request ID or serial number: the fields of ad_list_ca_requests plus the requested subject and "
        + "request attributes, and for an issued or revoked certificate its subject, issuer, subject alternative names, key usages, template and SID extensions, thumbprint and key.")]
    public Task<CaRequestResult> GetCaRequest(
        [Description(CaText)] string? ca = null,
        [Description("Request ID. Give this or serialNumber.")] int? requestId = null,
        [Description("Serial number (hex). Give this or requestId.")] string? serialNumber = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (requestId is null == string.IsNullOrWhiteSpace(serialNumber))
        {
            throw new ArgumentException("Give either requestId or serialNumber.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var c = await ResolveCaAsync(_ad, target, ca, cancellationToken).ConfigureAwait(false);
        var restriction = requestId is { } id
            ? new CaRestriction("RequestID", CaSeek.Equal, id)
            : new CaRestriction("SerialNumber", CaSeek.Equal, EditEngine.NormalizeSerial(serialNumber!));
        var columns = EditEngine.RequestColumns.Concat(["Request.DistinguishedName", "Request.RequestAttributes", "RawCertificate"]).ToList();
        var rows = await _ca.QueryAsync(c.Config, columns, [restriction], 2, cancellationToken).ConfigureAwait(false);
        var raw = rows.Rows.FirstOrDefault() ?? throw new AdCommandException(AdErrorKind.NotFound, "certadm:ICertView2", $"No such request in the database of {c.Name}.");
        var oids = await PkiTools.OidNamesAsync(_ad, target.Server, PkiPaths.Configuration(target.Forest), cancellationToken).ConfigureAwait(false);
        var request = RequestRow(raw, oids);
        request["requestedSubject"] = raw.GetString("Request.DistinguishedName");
        request["requestAttributes"] = raw.GetString("Request.RequestAttributes");
        return new CaRequestResult(request, Certificate(raw.GetString("RawCertificate")), c.Config);
    });

    /// <summary>The CA named by the tool input, or the forest's only enterprise CA.</summary>
    internal static async Task<CaTarget> ResolveCaAsync(AdContext ad, DomainTarget target, string? ca, CancellationToken ct)
    {
        var config = PkiPaths.Configuration(target.Forest);
        AdRecord row;
        if (string.IsNullOrWhiteSpace(ca))
        {
            var all = await PkiTools.EnrollmentServicesAsync(ad, target.Server, config, ct).ConfigureAwait(false);
            row = all.Count switch
            {
                1 => all[0],
                0 => throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.GetADObject, "No enterprise CA is registered in this forest."),
                _ => throw new ArgumentException($"This forest has {all.Count} enterprise CAs: {string.Join(", ", all.Select(a => $"{a.GetString("dNSHostName")}\\{a.GetString("cn")}"))}. Name one with ca."),
            };
        }
        else
        {
            row = await PkiTools.FindCaAsync(ad, target.Server, config, ca, ct).ConfigureAwait(false);
        }

        var host = row.GetString("dNSHostName") ?? throw new ArgumentException($"The CA {row.GetString("cn")} has no dNSHostName.");
        var name = row.GetString("cn")!;
        return new CaTarget($"{host}\\{name}", host, name, row.GetGuid("ObjectGUID") ?? Guid.Empty);
    }

    internal static AdRecord RequestRow(AdRecord raw, IReadOnlyDictionary<string, string> oidNames)
    {
        var template = raw.GetString("CertificateTemplate");
        return new AdRecord
        {
            ["requestId"] = raw.GetInt64("RequestID"),
            ["status"] = CaNames.Disposition(raw.GetInt64("Request.Disposition")),
            ["requester"] = raw.GetString("Request.RequesterName"),
            ["caller"] = raw.GetString("Request.CallerName"),
            ["template"] = template is null ? null : oidNames.TryGetValue(template, out var name) ? name : template,
            ["templateOid"] = template is not null && template.Contains('.') ? template : null,
            ["serialNumber"] = raw.GetString("SerialNumber"),
            ["commonName"] = raw.GetString("CommonName"),
            ["subject"] = raw.GetString("DistinguishedName"),
            ["notBefore"] = raw.GetValueOrDefault("NotBefore"),
            ["notAfter"] = raw.GetValueOrDefault("NotAfter"),
            ["thumbprint"] = raw.GetString("CertificateHash")?.Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant(),
            ["submitted"] = raw.GetValueOrDefault("Request.SubmittedWhen"),
            ["resolved"] = raw.GetValueOrDefault("Request.ResolvedWhen"),
            ["revoked"] = raw.GetValueOrDefault("Request.RevokedWhen"),
            ["revokedEffective"] = raw.GetValueOrDefault("Request.RevokedEffectiveWhen"),
            ["revocationReason"] = raw.GetInt64("Request.Disposition") == 21 ? CaNames.Reason(raw.GetInt64("Request.RevokedReason")) : null,
            ["dispositionMessage"] = raw.GetString("Request.DispositionMessage")?.Trim(),
            ["statusCode"] = raw.GetInt64("Request.StatusCode") is { } code and not 0 ? "0x" + unchecked((uint)code).ToString("X8", CultureInfo.InvariantCulture) : null,
        };
    }

    internal static AdRecord? Certificate(string? base64)
    {
        if (string.IsNullOrWhiteSpace(base64))
        {
            return null;
        }

        try
        {
            using var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(base64.Replace("\r", string.Empty).Replace("\n", string.Empty)));
            string? Ext(string oid) => cert.Extensions[oid]?.Format(false);
            return new AdRecord
            {
                ["subject"] = cert.Subject,
                ["issuer"] = cert.Issuer,
                ["serialNumber"] = cert.SerialNumber,
                ["thumbprint"] = cert.Thumbprint,
                ["notBefore"] = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                ["notAfter"] = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero),
                ["subjectAlternativeNames"] = Ext("2.5.29.17"),
                ["extendedKeyUsages"] = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().SelectMany(e => e.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>())
                    .Select(o => (object?)new AdRecord { ["oid"] = o.Value, ["name"] = o.Value is { } v ? KeyUsages.Name(v) ?? o.FriendlyName : o.FriendlyName }).ToList(),
                ["applicationPolicies"] = Ext("1.3.6.1.4.1.311.21.10"),
                ["templateExtension"] = Ext("1.3.6.1.4.1.311.21.7") ?? Ext("1.3.6.1.4.1.311.20.2"),
                ["sidExtension"] = Ext("1.3.6.1.4.1.311.25.2"),
                ["keyUsage"] = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault()?.KeyUsages.ToString(),
                ["publicKey"] = $"{cert.PublicKey.Oid.FriendlyName} {cert.PublicKey.GetRSAPublicKey()?.KeySize ?? cert.PublicKey.GetECDsaPublicKey()?.KeySize}".Trim(),
                ["signatureAlgorithm"] = cert.SignatureAlgorithm.FriendlyName,
            };
        }
        catch (Exception ex) when (ex is FormatException or System.Security.Cryptography.CryptographicException)
        {
            return new AdRecord { ["error"] = "The certificate could not be read: " + ex.Message };
        }
    }

    private static AdRecord Flags(string entry, object? value) => new()
    {
        ["value"] = value,
        ["flags"] = value is int or long ? TemplateFlags.Decode(Convert.ToInt64(value, CultureInfo.InvariantCulture), CaNames.FlagsOf(entry)!).Select(f => (object?)f).ToList() : null,
    };
}
