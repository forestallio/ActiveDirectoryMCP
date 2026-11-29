using System.ComponentModel;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

/// <summary>AD CS edit tools, AD side (PLAN §2 #26). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class PkiEditTools
{
    private const string DryRunText = "true: only validate and show the current and intended values; nothing is written and nothing is recorded.";
    private const string Recorded = " The change is recorded (changeId in the result) and can be undone with ad_rollback_change.";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;

    public PkiEditTools(AdContext ad, EditEngine engine)
    {
        _ad = ad;
        _engine = engine;
    }

    [McpServerTool(Name = "ad_publish_certificate_template", Title = "Publish or unpublish a certificate template", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Publishes a certificate template on an enterprise CA, so the CA issues certificates from it, or unpublishes it: adds or removes the template name in the "
        + "certificateTemplates attribute of the CA's Enrollment Services object (what certutil -SetCATemplates and the Certification Authority console change)." + Recorded)]
    public Task<EditResult> PublishCertificateTemplate(
        [Description(PkiTools.TemplateText)] string template,
        [Description("Enterprise CA: its name, host name or configuration string (host\\name), as ad_list_certificate_authorities returns them.")] string ca,
        [Description("true: unpublish instead of publish.")] bool unpublish = false,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var config = PkiPaths.Configuration(target.Forest);
        var name = (await PkiTools.FindTemplateAsync(_ad, target.Server, config, template, cancellationToken).ConfigureAwait(false)).GetString("cn")!;
        var row = await PkiTools.FindCaAsync(_ad, target.Server, config, ca, cancellationToken).ConfigureAwait(false);
        var published = row.GetStrings("certificateTemplates").Contains(name, StringComparer.OrdinalIgnoreCase);
        if (published != unpublish)
        {
            throw new ArgumentException($"The template {name} is {(published ? "already" : "not")} published on {row.GetString("cn")}.");
        }

        var ops = new AttributeOps();
        (unpublish ? ops.Remove : ops.Add)["certificateTemplates"] = name;
        var caGuid = row.GetGuid("ObjectGUID") ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADObject, "The CA object has no objectGUID.");
        var result = await _engine.SetAttributesAsync(new EditTarget(target, target.Server, "ad_publish_certificate_template"), caGuid, ops, dryRun, cancellationToken).ConfigureAwait(false);
        return result with { Note = $"{(dryRun ? "Would " + (unpublish ? "unpublish" : "publish") : unpublish ? "Unpublished" : "Published")} {name} on {row.GetString("cn")}." };
    });

    [McpServerTool(Name = "ad_set_certificate_template", Title = "Change certificate template settings", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes settings of a certificate template object: display name, validity and renewal period, subject supplied in the request (EnrolleeSuppliesSubject), "
        + "CA manager approval (PendAllRequests), number of authorized signatures, extended key usages / application policies, exportable private key, minimal key size, "
        + "autoenrollment; or the raw flag attributes. Only the given settings change, and the minor revision is raised so that clients reload the template. "
        + "Schema version 1 (default) templates are meant to be copied (ad_copy_certificate_template) rather than changed." + Recorded)]
    public Task<EditResult> SetCertificateTemplate(
        [Description(PkiTools.TemplateText)] string template,
        [Description("New display name.")] string? displayName = null,
        [Description("Validity period in days (365 = 1 year).")] int? validityDays = null,
        [Description("Renewal period in days (42 = 6 weeks).")] int? renewalDays = null,
        [Description("Subject name supplied in the request (msPKI-Certificate-Name-Flag EnrolleeSuppliesSubject).")] bool? enrolleeSuppliesSubject = null,
        [Description("CA certificate manager approval (msPKI-Enrollment-Flag PendAllRequests).")] bool? requireManagerApproval = null,
        [Description("Number of authorized signatures required (msPKI-RA-Signature).")] int? authorizedSignatures = null,
        [Description("Extended key usages / application policies, as OIDs or names such as 'Client Authentication'. An empty list removes them all (any purpose).")]
        string[]? extendedKeyUsages = null,
        [Description("Private key exportable (msPKI-Private-Key-Flag ExportableKey).")] bool? exportableKey = null,
        [Description("Minimal key size in bits (msPKI-Minimal-Key-Size).")] int? minimalKeySize = null,
        [Description("Autoenrollment (msPKI-Enrollment-Flag AutoEnrollment).")] bool? autoEnrollment = null,
        [Description("Raw msPKI-Certificate-Name-Flag value; the boolean settings above are applied on top of it.")] int? nameFlags = null,
        [Description("Raw msPKI-Enrollment-Flag value; the boolean settings above are applied on top of it.")] int? enrollmentFlags = null,
        [Description("Raw msPKI-Private-Key-Flag value; the boolean settings above are applied on top of it.")] int? privateKeyFlags = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var config = PkiPaths.Configuration(target.Forest);
        var row = await PkiTools.FindTemplateAsync(_ad, target.Server, config, template, cancellationToken).ConfigureAwait(false);
        var oidNames = extendedKeyUsages is { Length: > 0 } ? await PkiTools.OidNamesAsync(_ad, target.Server, config, cancellationToken).ConfigureAwait(false) : null;

        var ops = TemplateChanges(row, new TemplateSettings(displayName, validityDays, renewalDays, enrolleeSuppliesSubject, requireManagerApproval, authorizedSignatures,
            extendedKeyUsages, exportableKey, minimalKeySize, autoEnrollment, nameFlags, enrollmentFlags, privateKeyFlags), oidNames);
        var guid = row.GetGuid("ObjectGUID") ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADObject, "The template has no objectGUID.");
        var result = await _engine.SetAttributesAsync(new EditTarget(target, target.Server, "ad_set_certificate_template"), guid, ops, dryRun, cancellationToken).ConfigureAwait(false);
        return (row.GetInt64("msPKI-Template-Schema-Version") ?? 1) < 2
            ? result with { Note = $"{row.GetString("cn")} is a schema version 1 template; CAs and clients may not use every changed setting of a version 1 template." }
            : result;
    });

    [McpServerTool(Name = "ad_copy_certificate_template", Title = "Copy a certificate template", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Copies a certificate template to a new one, as Duplicate Template in the Certificate Templates console: same settings, a new OID under the forest's "
        + "OID (with its object in CN=OID), schema version 2 at least, version 100.0. The copy is not published and has the default permissions of a new template "
        + "(no Enroll rights). ad_rollback_change deletes the copy and its OID object; rolling that back brings both back from the Recycle Bin.")]
    public Task<EditResult> CopyCertificateTemplate(
        [Description("Template to copy: " + PkiTools.TemplateText)] string source,
        [Description("Name (cn) of the new template, without spaces by convention.")] string name,
        [Description("Display name of the new template. Default: the name.")] string? displayName = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var n = (name ?? string.Empty).Trim();
        if (n.Length is 0 or > 64)
        {
            throw new ArgumentException("name must be 1 to 64 characters.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var config = PkiPaths.Configuration(target.Forest);
        var row = await PkiTools.FindTemplateAsync(_ad, target.Server, config, source, cancellationToken).ConfigureAwait(false);
        return await _engine.CopyCertTemplateAsync(new EditTarget(target, target.Server, "ad_copy_certificate_template"), config, row, n,
            string.IsNullOrWhiteSpace(displayName) ? n : displayName.Trim(), dryRun, cancellationToken).ConfigureAwait(false);
    });

    internal sealed record TemplateSettings(
        string? DisplayName, int? ValidityDays, int? RenewalDays, bool? EnrolleeSuppliesSubject, bool? RequireManagerApproval, int? AuthorizedSignatures,
        string[]? ExtendedKeyUsages, bool? ExportableKey, int? MinimalKeySize, bool? AutoEnrollment, int? NameFlags, int? EnrollmentFlags, int? PrivateKeyFlags);

    /// <summary>The attribute replacements for the settings that differ from the template's current values, plus the minor revision bump.</summary>
    internal static AttributeOps TemplateChanges(AdRecord row, TemplateSettings s, IReadOnlyDictionary<string, string>? oidNames)
    {
        var ops = new AttributeOps();
        void Set(string attribute, object value)
        {
            var current = row.GetValueOrDefault(attribute);
            var same = (current, value) switch
            {
                (byte[] a, byte[] b) => a.AsSpan().SequenceEqual(b),
                (null, _) => false,
                _ => string.Equals(Convert.ToString(current, System.Globalization.CultureInfo.InvariantCulture), Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal),
            };
            if (!same)
            {
                ops.Replace[attribute] = value;
            }
        }

        if (!string.IsNullOrWhiteSpace(s.DisplayName))
        {
            Set("displayName", s.DisplayName.Trim());
        }

        if (s.ValidityDays is { } validity)
        {
            Set("pKIExpirationPeriod", TemplatePeriod.Encode(validity));
        }

        if (s.RenewalDays is { } renewal)
        {
            Set("pKIOverlapPeriod", TemplatePeriod.Encode(renewal));
        }

        var nameFlag = TemplateFlags.With(s.NameFlags ?? row.GetInt64("msPKI-Certificate-Name-Flag") ?? 0, 0x1, s.EnrolleeSuppliesSubject);
        if (s.NameFlags is not null || s.EnrolleeSuppliesSubject is not null)
        {
            Set("msPKI-Certificate-Name-Flag", (int)nameFlag);
        }

        var enrollmentFlag = TemplateFlags.With(TemplateFlags.With(s.EnrollmentFlags ?? row.GetInt64("msPKI-Enrollment-Flag") ?? 0, 0x2, s.RequireManagerApproval), 0x20, s.AutoEnrollment);
        if (s.EnrollmentFlags is not null || s.RequireManagerApproval is not null || s.AutoEnrollment is not null)
        {
            Set("msPKI-Enrollment-Flag", (int)enrollmentFlag);
        }

        var privateKeyFlag = TemplateFlags.With(s.PrivateKeyFlags ?? row.GetInt64("msPKI-Private-Key-Flag") ?? 0, 0x10, s.ExportableKey);
        if (s.PrivateKeyFlags is not null || s.ExportableKey is not null)
        {
            Set("msPKI-Private-Key-Flag", (int)privateKeyFlag);
        }

        if (s.AuthorizedSignatures is { } signatures)
        {
            Set("msPKI-RA-Signature", signatures < 0 ? throw new ArgumentException("authorizedSignatures cannot be negative.") : signatures);
        }

        if (s.MinimalKeySize is { } keySize)
        {
            Set("msPKI-Minimal-Key-Size", keySize < 0 ? throw new ArgumentException("minimalKeySize cannot be negative.") : keySize);
        }

        if (s.ExtendedKeyUsages is { } ekus)
        {
            var oids = ekus.Select(e => KeyUsages.ToOid(e, oidNames)).Distinct(StringComparer.Ordinal).ToArray();
            var attributes = (row.GetInt64("msPKI-Template-Schema-Version") ?? 1) >= 2
                ? new[] { "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy" }
                : ["pKIExtendedKeyUsage"];
            foreach (var attribute in attributes)
            {
                var current = row.GetStrings(attribute);
                if (oids.Length == 0)
                {
                    if (current.Count > 0)
                    {
                        ops.Clear.Add(attribute);
                    }
                }
                else if (!current.Order(StringComparer.Ordinal).SequenceEqual(oids.Order(StringComparer.Ordinal)))
                {
                    ops.Replace[attribute] = oids;
                }
            }
        }

        if (ops.IsEmpty)
        {
            throw new ArgumentException("Every given setting already has that value; nothing to change.");
        }

        ops.Replace["msPKI-Template-Minor-Revision"] = (int)(row.GetInt64("msPKI-Template-Minor-Revision") ?? 0) + 1;
        return ops;
    }
}
