using System.Security.Cryptography;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// AD CS, AD side (PLAN §2 #26): publishing and template settings are attribute changes (SetAttributesAsync); a template copy creates two objects,
/// the template and its OID object in CN=OID (as the Certificate Templates console does), and is undone and redone as one change.
/// </summary>
public sealed partial class EditEngine
{
    /// <summary>Attributes copied from the source template; name, OID, versions and flags are set for the copy.</summary>
    internal static readonly string[] TemplateCopyAttributes =
    [
        "pKIDefaultKeySpec", "pKIKeyUsage", "pKIMaxIssuingDepth", "pKICriticalExtensions", "pKIExpirationPeriod", "pKIOverlapPeriod", "pKIExtendedKeyUsage",
        "pKIDefaultCSPs", "msPKI-RA-Signature", "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag", "msPKI-Certificate-Name-Flag", "msPKI-Minimal-Key-Size",
        "msPKI-Certificate-Application-Policy", "msPKI-RA-Application-Policies", "msPKI-RA-Policies", "msPKI-Certificate-Policy",
    ];

    public Task<EditResult> CopyCertTemplateAsync(EditTarget t, string config, AdRecord source, string name, string displayName, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var existing = await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", PkiPaths.Templates(config)).With("SearchScope", "OneLevel")
                    .With("LDAPFilter", LdapFilter.Or(LdapFilter.Equal("cn", name), LdapFilter.Equal("displayName", displayName))).With("Server", t.Server),
                ct).ConfigureAwait(false);
            if (existing.Count > 0)
            {
                throw new ArgumentException($"A template named '{name}' or displayed as '{displayName}' already exists.");
            }

            var forestOid = (await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.GetADObject).With("Identity", PkiPaths.Oids(config)).With("Properties", new[] { "msPKI-Cert-Template-OID" }).With("Server", t.Server),
                    ct).ConfigureAwait(false)).Single().GetString("msPKI-Cert-Template-OID")
                ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADObject, "The OID container has no forest OID (msPKI-Cert-Template-OID).");
            var (oid, oidName) = NewTemplateOid(forestOid);
            var sourceName = source.GetString("cn") ?? "?";
            var attributes = CopyAttributes(source);
            attributes["msPKI-Cert-Template-OID"] = oid;
            var planned = new AdRecord
            {
                ["name"] = name,
                ["displayName"] = displayName,
                ["copiedFrom"] = sourceName,
                ["oid"] = oid,
                ["schemaVersion"] = attributes["msPKI-Template-Schema-Version"],
            };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.CertTemplateCreate, $"CN={name},{PkiPaths.Templates(config)}", null, new AdRecord(), planned, true,
                    $"Would copy {sourceName} to {name} with the new OID {oid} (and its OID object in CN=OID).", t.Server, null);
            }

            var oidDn = $"CN={oidName},{PkiPaths.Oids(config)}";
            await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.NewADObject).With("Path", PkiPaths.Oids(config)).With("Type", "msPKI-Enterprise-Oid").With("Name", oidName)
                    .With("OtherAttributes", new System.Collections.Hashtable { ["displayName"] = name, ["flags"] = 1, ["msPKI-Cert-Template-OID"] = oid }).With("Server", t.Server).Writes(),
                ct).ConfigureAwait(false);
            var templateDn = $"CN={EditTools.EscapeRdn(name)},{PkiPaths.Templates(config)}";
            try
            {
                var table = new System.Collections.Hashtable(StringComparer.OrdinalIgnoreCase);
                foreach (var (key, value) in attributes)
                {
                    table[key] = value;
                }

                await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.NewADObject).With("Path", PkiPaths.Templates(config)).With("Type", "pKICertificateTemplate").With("Name", name)
                        .With("DisplayName", displayName).With("OtherAttributes", table).With("Server", t.Server).Writes(),
                    ct).ConfigureAwait(false);
            }
            catch (AdCommandException ex) when (ex.Kind != AdErrorKind.Timeout)
            {
                // The template was not created: remove the OID object again, best effort, and report the original error. (After a timeout the
                // template may exist, so nothing is removed; the edit is recorded as incomplete with both writes.)
                try
                {
                    await _ad.RunAsync(AdCommand.Create(AdCmdlets.RemoveADObject).With("Identity", oidDn).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
                }
                catch (AdCommandException)
                {
                }

                throw;
            }

            var templateGuid = await GuidOfAsync(t.Server, templateDn, ct).ConfigureAwait(false);
            var oidGuid = await GuidOfAsync(t.Server, oidDn, ct).ConfigureAwait(false);
            var after = new JsonObject
            {
                ["name"] = TypedValue.Encode(name),
                ["displayName"] = TypedValue.Encode(displayName),
                ["msPKI-Cert-Template-OID"] = TypedValue.Encode(oid),
                ["msPKI-Template-Schema-Version"] = TypedValue.Encode(attributes["msPKI-Template-Schema-Version"]),
            };
            var details = new JsonObject { ["oidGuid"] = oidGuid.ToString(), ["oidDn"] = oidDn, ["source"] = sourceName, ["configuration"] = config };
            var record = Save(t, ChangeOperations.CertTemplateCreate, templateGuid, templateDn, "pKICertificateTemplate", [], after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.CertTemplateCreate, templateDn, templateGuid, new AdRecord(), Display(after), true,
                $"Copied {sourceName} to {name} (OID {oid}). The copy has the default permissions of a new template: nobody may enroll until Enroll is granted "
                + "(ad_set_object_acl, extended right Certificate-Enrollment), and no CA issues it until it is published (ad_publish_certificate_template).",
                t.Server, null);
        }, ct);

    /// <summary>Deletes a copied template and its OID object (the rollback of a copy).</summary>
    private Task<EditResult> DeleteCertTemplateAsync(EditTarget t, Guid templateGuid, Guid? oidGuid, string config, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var row = await ReadAsync(t.Server, templateGuid, ["cn", "msPKI-Cert-Template-OID"], typed: false, ct).ConfigureAwait(false);
            var dn = row.GetString("DistinguishedName") ?? string.Empty;
            var name = row.GetString("cn") ?? string.Empty;
            var oidDn = oidGuid is { } og ? await TryDnAsync(t.Server, og, ct).ConfigureAwait(false) : null;
            var recycleBin = await RecycleBinEnabledAsync(t.Server, ct).ConfigureAwait(false);
            var reason = recycleBin ? null : "The AD Recycle Bin is not enabled, so the deleted template cannot be brought back.";
            var before = new JsonObject { ["name"] = TypedValue.Encode(name), ["msPKI-Cert-Template-OID"] = TypedValue.Encode(row.GetString("msPKI-Cert-Template-OID")) };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.CertTemplateDelete, dn, templateGuid, Display(before), null, recycleBin,
                    $"Would delete the template {name}{(oidDn is null ? string.Empty : " and its OID object")}.", t.Server, null);
            }

            await _ad.RunAsync(AdCommand.Create(AdCmdlets.RemoveADObject).With("Identity", templateGuid.ToString()).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            if (oidDn is not null)
            {
                await _ad.RunAsync(AdCommand.Create(AdCmdlets.RemoveADObject).With("Identity", oidGuid!.Value.ToString()).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            }

            var details = new JsonObject { ["oidGuid"] = oidDn is null ? null : oidGuid.ToString(), ["oidDn"] = oidDn, ["name"] = name, ["configuration"] = config };
            var after = new JsonObject { ["isDeleted"] = TypedValue.Encode(true) };
            var record = Save(t, ChangeOperations.CertTemplateDelete, templateGuid, dn, "pKICertificateTemplate", before, after, details, recycleBin, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.CertTemplateDelete, dn, templateGuid, Display(before), Display(after), recycleBin,
                reason ?? $"Deleted the template {name}{(oidDn is null ? string.Empty : " and its OID object")}.", t.Server, null);
        }, ct);

    private Task<EditResult> RestoreCertTemplateAsync(EditTarget t, ChangeRecord deleted, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var oidGuid = deleted.Details["oidGuid"]?.GetValue<string>() is { } og ? Guid.Parse(og) : (Guid?)null;
            var name = deleted.Details["name"]?.GetValue<string>() ?? deleted.TargetDn;
            var before = new JsonObject { ["isDeleted"] = TypedValue.Encode(true) };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.CertTemplateRestore, deleted.TargetDn, deleted.TargetGuid, Display(before), null, true,
                    $"Would bring the template {name}{(oidGuid is null ? string.Empty : " and its OID object")} back from the Recycle Bin.", t.Server, null);
            }

            if (oidGuid is { } oid)
            {
                await _ad.RunAsync(AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", oid.ToString()).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            }

            await _ad.RunAsync(AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", deleted.TargetGuid.ToString()).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            var row = await ReadAsync(t.Server, deleted.TargetGuid, ["cn", "msPKI-Cert-Template-OID"], typed: false, ct).ConfigureAwait(false);
            var dn = row.GetString("DistinguishedName") ?? deleted.TargetDn;
            var after = new JsonObject { ["name"] = TypedValue.Encode(row.GetString("cn")), ["msPKI-Cert-Template-OID"] = TypedValue.Encode(row.GetString("msPKI-Cert-Template-OID")) };
            var details = new JsonObject { ["oidGuid"] = oidGuid?.ToString(), ["configuration"] = deleted.Details["configuration"]?.GetValue<string>() };
            var record = Save(t, ChangeOperations.CertTemplateRestore, deleted.TargetGuid, dn, "pKICertificateTemplate", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.CertTemplateRestore, dn, deleted.TargetGuid, Display(before), Display(after), true,
                $"Brought the template {name} back with the same GUID, OID and permissions. It is not published on any CA.", t.Server, null);
        }, ct);

    private async Task<IReadOnlyList<string>> CheckPkiAsync(ChangeRecord record, CancellationToken ct)
    {
        var problems = new List<string>();
        var config = record.Details["configuration"]?.GetValue<string>();
        switch (record.Operation)
        {
            case ChangeOperations.CertTemplateCreate:
            case ChangeOperations.CertTemplateRestore:
                var dn = await TryDnAsync(record.Server, record.TargetGuid, ct).ConfigureAwait(false);
                if (dn is null)
                {
                    problems.Add("the template no longer exists");
                    break;
                }

                if (config is not null)
                {
                    var name = (await ReadAsync(record.Server, record.TargetGuid, ["cn"], typed: false, ct).ConfigureAwait(false)).GetString("cn");
                    var cas = await PkiTools.EnrollmentServicesAsync(_ad, record.Server, config, ct).ConfigureAwait(false);
                    problems.AddRange(cas.Where(ca => ca.GetStrings("certificateTemplates").Contains(name, StringComparer.OrdinalIgnoreCase))
                        .Select(ca => $"the template is published on the CA {ca.GetString("cn")} (unpublish it first)"));
                }

                break;
            case ChangeOperations.CertTemplateDelete:
                var rows = config is null ? [] : await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.GetADObject).Switch("IncludeDeletedObjects").With("SearchBase", config)
                        .With("LDAPFilter", $"(&(objectGUID={LdapFilter.EscapeBytes(record.TargetGuid.ToByteArray())})(isDeleted=TRUE))")
                        .With("Properties", new[] { "isRecycled" }).With("Server", record.Server),
                    ct).ConfigureAwait(false);
                if (rows.Count == 0)
                {
                    problems.Add("the template is not in the Deleted Objects container (it may have been restored or purged)");
                }
                else if (rows[0].GetBoolean("isRecycled") == true)
                {
                    problems.Add("the template is recycled and cannot be restored");
                }

                break;
        }

        return problems;
    }

    /// <summary>
    /// The copy's attributes: the source's settings, schema version 2 at least (a version 1 template becomes version 2, its EKUs also as application policies),
    /// revision 100.0, and the general flags with IsDefault cleared and IsModified set, as for a template duplicated in the console.
    /// </summary>
    internal static Dictionary<string, object> CopyAttributes(AdRecord source)
    {
        var attributes = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in TemplateCopyAttributes)
        {
            if (source.TryGetValue(name, out var value) && value is not null)
            {
                switch (value)
                {
                    case IEnumerable<object?> many when value is not byte[]:
                        var items = many.OfType<object>().ToArray();
                        if (items.Length > 0)
                        {
                            attributes[name] = items;
                        }

                        break;
                    default:
                        attributes[name] = value;
                        break;
                }
            }
        }

        var schema = Math.Max(2, (int)(source.GetInt64("msPKI-Template-Schema-Version") ?? 1));
        attributes["msPKI-Template-Schema-Version"] = schema;
        attributes["msPKI-Template-Minor-Revision"] = 0;
        attributes["revision"] = 100;
        attributes["flags"] = (int)TemplateFlags.With(TemplateFlags.With(source.GetInt64("flags") ?? 0, 0x10000, false), 0x20000, true);
        if (!attributes.ContainsKey("msPKI-Certificate-Application-Policy") && attributes.TryGetValue("pKIExtendedKeyUsage", out var ekus))
        {
            attributes["msPKI-Certificate-Application-Policy"] = ekus;
        }

        return attributes;
    }

    /// <summary>A template OID under the forest OID and the name of its OID object, built as the Certificate Templates console does.</summary>
    internal static (string Oid, string ObjectName) NewTemplateOid(string forestOid)
    {
        var p1 = RandomNumberGenerator.GetInt32(10_000_000, 100_000_000);
        var p2 = RandomNumberGenerator.GetInt32(10_000_000, 100_000_000);
        return ($"{forestOid}.{p1}.{p2}", $"{p2}.{RandomNumberGenerator.GetHexString(32)}");
    }

    private async Task<Guid> GuidOfAsync(string server, string dn, CancellationToken ct) =>
        (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADObject).With("Identity", dn).With("Server", server), ct).ConfigureAwait(false)).Single().GetGuid("ObjectGUID")
        ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADObject, $"{dn} has no objectGUID.");
}
