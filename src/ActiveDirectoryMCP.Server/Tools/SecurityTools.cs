using System.Collections.Concurrent;
using System.ComponentModel;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Core.Security;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

public sealed record AceView(
    string? Trustee,
    string TrusteeSid,
    string AccessType,
    IReadOnlyList<string> Rights,
    int AccessMask,
    string? ObjectType,
    string? ObjectTypeName,
    string? InheritedObjectType,
    string? InheritedObjectTypeName,
    bool IsInherited,
    string InheritanceFlags,
    string PropagationFlags);

public sealed record AuditAceView(
    string? Trustee,
    string TrusteeSid,
    string Audit,
    IReadOnlyList<string> Rights,
    int AccessMask,
    string? ObjectType,
    string? ObjectTypeName,
    string? InheritedObjectType,
    string? InheritedObjectTypeName,
    bool IsInherited,
    string InheritanceFlags,
    string PropagationFlags);

public sealed record AclResult(
    string DistinguishedName,
    string? OwnerSid,
    string? Owner,
    string? GroupSid,
    string? Group,
    bool DaclProtected,
    int AceCount,
    IReadOnlyList<AceView> Aces,
    bool? SaclProtected,
    IReadOnlyList<AuditAceView>? AuditAces,
    string Sddl,
    string Server);

[McpServerToolType]
public sealed class SecurityTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private static readonly ConcurrentDictionary<string, string?> SidNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly AdContext _ad;
    private readonly SchemaGuidMap _schema;
    private readonly Edit.ISecurityDescriptorAccess _securityDescriptors;

    public SecurityTools(AdContext ad, SchemaGuidMap schema, Edit.ISecurityDescriptorAccess securityDescriptors)
    {
        _ad = ad;
        _schema = schema;
        _securityDescriptors = securityDescriptors;
    }

    [McpServerTool(Name = "ad_get_object_acl", Title = "Object security descriptor", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the owner and the DACL of an object (nTSecurityDescriptor) as entries with trustee, allow/deny, rights, object type and inherited object type "
        + "(schema GUIDs resolved to attribute, class or extended-right names) and inheritance, plus the SDDL. With includeAudit, also the SACL (audit entries: success "
        + "and/or failure); reading it needs the 'Manage auditing and security log' privilege on the domain controller. Entries are listed as stored, without judgement.")]
    public Task<AclResult> GetObjectAcl(
        [Description("Any object: sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID. Use the domain's distinguished name for the domain root.")] string identity,
        [Description("Include inherited entries.")] bool includeInherited = true,
        [Description("Resolve SIDs to account names and schema GUIDs to names. Slower on first use.")] bool resolveNames = true,
        [Description("Also return the audit entries (SACL).")] bool includeAudit = false,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        string sddl;
        if (includeAudit)
        {
            var bytes = await _securityDescriptors.ReadAsync(target.Server, resolved.ObjectGuid,
                SdParts.Owner | SdParts.Group | SdParts.Dacl | SdParts.Sacl, cancellationToken).ConfigureAwait(false);
            sddl = new System.Security.AccessControl.RawSecurityDescriptor(bytes, 0).GetSddlForm(System.Security.AccessControl.AccessControlSections.All);
        }
        else
        {
            var row = (await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.GetADObject).With("Identity", resolved.ObjectGuid.ToString()).With("Properties", new[] { "nTSecurityDescriptor" }).With("Server", target.Server),
                cancellationToken).ConfigureAwait(false)).Single();
            sddl = row.GetString("nTSecurityDescriptor") ?? throw new AdCommandException(AdErrorKind.AccessDenied, AdCmdlets.GetADObject, "The security descriptor could not be read.");
        }

        var parsed = AclParser.Parse(sddl);
        var audit = includeAudit ? AclParser.ParseAudit(sddl) : ((bool, IReadOnlyList<RawAuditAce>)?)null;
        var guids = parsed.Aces.SelectMany(a => new[] { a.ObjectType, a.InheritedObjectType })
            .Concat(audit?.Item2.SelectMany(a => new[] { a.ObjectType, a.InheritedObjectType }) ?? [])
            .OfType<Guid>().ToList();
        var names = resolveNames && guids.Count > 0 ? await _schema.ResolveAsync(target, guids, cancellationToken).ConfigureAwait(false) : new Dictionary<Guid, string>();
        var aces = parsed.Aces
            .Where(a => includeInherited || !a.IsInherited)
            .Select(a => new AceView(
                resolveNames ? Translate(a.TrusteeSid) : null,
                a.TrusteeSid,
                a.AccessType,
                a.Rights,
                a.AccessMask,
                a.ObjectType?.ToString(),
                a.ObjectType is { } o ? names.GetValueOrDefault(o) : null,
                a.InheritedObjectType?.ToString(),
                a.InheritedObjectType is { } i ? names.GetValueOrDefault(i) : null,
                a.IsInherited,
                a.InheritanceFlags,
                a.PropagationFlags))
            .ToList();
        return new AclResult(
            resolved.DistinguishedName,
            parsed.OwnerSid,
            parsed.OwnerSid is { } owner && resolveNames ? Translate(owner) : null,
            parsed.GroupSid,
            parsed.GroupSid is { } group && resolveNames ? Translate(group) : null,
            parsed.DaclProtected,
            aces.Count,
            aces,
            audit?.Item1,
            audit?.Item2
                .Where(a => includeInherited || !a.IsInherited)
                .Select(a => new AuditAceView(
                    resolveNames ? Translate(a.TrusteeSid) : null,
                    a.TrusteeSid,
                    a.Audit,
                    a.Rights,
                    a.AccessMask,
                    a.ObjectType?.ToString(),
                    a.ObjectType is { } ao ? names.GetValueOrDefault(ao) : null,
                    a.InheritedObjectType?.ToString(),
                    a.InheritedObjectType is { } ai ? names.GetValueOrDefault(ai) : null,
                    a.IsInherited,
                    a.InheritanceFlags,
                    a.PropagationFlags))
                .ToList(),
            sddl,
            target.Server);
    });

    [McpServerTool(Name = "ad_get_attribute_history", Title = "Attribute replication metadata", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns replication metadata of an object (Get-ADReplicationAttributeMetadata): for each attribute the last originating change time, the originating DC, "
        + "USNs and version. Linked values (for example group members) are included with includeLinkedValues. Results come page by page.")]
    public Task<ListResult<AdRecord>> GetAttributeHistory(
        [Description("Any object: sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID.")] string identity,
        [Description("Only these attributes (LDAP display names). Default: all.")] string[]? attributes = null,
        [Description("Include per-value metadata of linked attributes such as member.")] bool includeLinkedValues = false,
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
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var filter = attributes?.Where(a => !string.IsNullOrWhiteSpace(a)).ToArray();
        var rows = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADReplicationAttributeMetadata)
                .With("Object", resolved.DistinguishedName)
                .With("Server", target.Server)
                .With("Attribute", filter is { Length: > 0 } ? filter : null)
                .Switch("ShowAllLinkedValues", includeLinkedValues)
                .Trimmed(),
            cancellationToken).ConfigureAwait(false);
        var ordered = rows.OrderByDescending(r => r.TryGetValue("LastOriginatingChangeTime", out var t) ? t as IComparable : null).ToList();
        return _ad.Paginate<AdRecord>(ordered, pageSize, target.Server, $"Object: {resolved.DistinguishedName}");
    });

    private static string? Translate(string sid) => SidNames.GetOrAdd(sid, AclParser.TryTranslate);
}
