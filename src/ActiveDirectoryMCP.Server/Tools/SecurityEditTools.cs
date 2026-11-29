using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<AceAccess>))]
public enum AceAccess
{
    Allow,
    Deny,
}

[JsonConverter(typeof(JsonStringEnumConverter<AclInheritanceChange>))]
public enum AclInheritanceChange
{
    /// <summary>Inherit permissions from the parent again.</summary>
    Enable,

    /// <summary>Stop inheriting; the inherited entries stay as explicit copies.</summary>
    DisableKeepCopies,

    /// <summary>Stop inheriting and drop the inherited entries.</summary>
    DisableRemoveInherited,
}

/// <summary>One access control entry in a tool call.</summary>
public sealed record AceSpec(
    [property: Description("User, group or computer (sAMAccountName, DN, UPN, DOMAIN\\name), a SID, or a well-known name such as 'Authenticated Users', 'Everyone' or 'SELF'.")] string Trustee,
    [property: Description("Rights: GenericAll, GenericRead, GenericWrite, GenericExecute, ReadProperty, WriteProperty, CreateChild, DeleteChild, DeleteTree, Delete, ListChildren, ListObject, Self, ExtendedRight, ReadControl, WriteDacl, WriteOwner.")] string[] Rights,
    [property: Description("Allow (default) or Deny.")] AceAccess Access = AceAccess.Allow,
    [property: Description("Limits the rights to one attribute, class (for CreateChild/DeleteChild), property set, extended right (for example 'Reset Password' or 'User-Force-Change-Password') or validated write: its name or GUID.")] string? ObjectType = null,
    [property: Description("Objects the entry applies to: None (this object, default), All (this object and all below), Descendents (all below only), Children, SelfAndChildren.")] AceInheritance Inheritance = AceInheritance.None,
    [property: Description("Applies the inherited entry only to objects of this class, for example 'user' or 'computer': its name or GUID.")] string? InheritedObjectType = null);

/// <summary>Permission (DACL) editing. Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class SecurityEditTools
{
    private static readonly Dictionary<string, string> WellKnown = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Everyone"] = "S-1-1-0",
        ["Authenticated Users"] = "S-1-5-11",
        ["SELF"] = "S-1-5-10",
        ["Principal Self"] = "S-1-5-10",
        ["Creator Owner"] = "S-1-3-0",
        ["SYSTEM"] = "S-1-5-18",
        ["Local System"] = "S-1-5-18",
        ["Anonymous Logon"] = "S-1-5-7",
        ["Enterprise Domain Controllers"] = "S-1-5-9",
        ["Administrators"] = "S-1-5-32-544",
        ["Users"] = "S-1-5-32-545",
        ["Account Operators"] = "S-1-5-32-548",
        ["Server Operators"] = "S-1-5-32-549",
        ["Print Operators"] = "S-1-5-32-550",
        ["Backup Operators"] = "S-1-5-32-551",
        ["Pre-Windows 2000 Compatible Access"] = "S-1-5-32-554",
    };

    private readonly AdContext _ad;
    private readonly EditEngine _engine;
    private readonly SchemaGuidMap _schema;

    public SecurityEditTools(AdContext ad, EditEngine engine, SchemaGuidMap schema)
    {
        _ad = ad;
        _engine = engine;
        _schema = schema;
    }

    [McpServerTool(Name = "ad_set_object_acl", Title = "Change an object's permissions", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes the DACL (permissions) of an object: adds entries, removes entries that match exactly, removes every explicit entry of some trustees, or disables / "
        + "enables inheritance. Entries are kept in canonical order. Removals run first, then additions, then the inheritance change. The owner and the audit entries (SACL) "
        + "are not changed. See the current entries with ad_get_object_acl. The change is recorded with the DACL before and after (changeId in the result) and can be undone "
        + "with ad_rollback_change, which writes the previous DACL back.")]
    public Task<EditResult> SetObjectAcl(
        [Description("sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID of the object whose permissions change.")] string identity,
        [Description("Entries to add.")] AceSpec[]? add = null,
        [Description("Entries to remove; each must match an explicit entry exactly (trustee, access, rights, object type, inheritance, inherited object type).")] AceSpec[]? remove = null,
        [Description("Trustees whose explicit entries are all removed.")] string[]? removeTrustees = null,
        [Description("Enable, DisableKeepCopies or DisableRemoveInherited.")] AclInheritanceChange? inheritance = null,
        [Description("DNS name of the domain. Default: the configured default domain or the computer's domain.")] string? domain = null,
        [Description("true: only validate and show the current and intended state; nothing is written and nothing is recorded.")] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if ((add?.Length ?? 0) + (remove?.Length ?? 0) + (removeTrustees?.Length ?? 0) == 0 && inheritance is null)
        {
            throw new ArgumentException("Nothing to change: give add, remove, removeTrustees or inheritance.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var toAdd = new List<AceChange>();
        foreach (var spec in add ?? [])
        {
            toAdd.Add(await AceAsync(target, spec, cancellationToken).ConfigureAwait(false));
        }

        var toRemove = new List<AceChange>();
        foreach (var spec in remove ?? [])
        {
            toRemove.Add(await AceAsync(target, spec, cancellationToken).ConfigureAwait(false));
        }

        var purge = new List<(SecurityIdentifier, string)>();
        foreach (var trustee in removeTrustees ?? [])
        {
            purge.Add(await TrusteeAsync(target, trustee, cancellationToken).ConfigureAwait(false));
        }

        bool? protect = inheritance switch { null => null, AclInheritanceChange.Enable => false, _ => true };
        return await _engine.SetAclAsync(new EditTarget(target, target.Server, "ad_set_object_acl"), resolved.ObjectGuid, toAdd, toRemove, purge, protect,
            inheritance == AclInheritanceChange.DisableKeepCopies, dryRun, cancellationToken).ConfigureAwait(false);
    });

    private async Task<AceChange> AceAsync(DomainTarget target, AceSpec spec, CancellationToken cancellationToken)
    {
        if (spec is null || string.IsNullOrWhiteSpace(spec.Trustee))
        {
            throw new ArgumentException("Every entry needs a trustee.");
        }

        var (sid, label) = await TrusteeAsync(target, spec.Trustee, cancellationToken).ConfigureAwait(false);
        var mask = AclEditor.ParseRights(spec.Rights ?? []);
        (Guid Guid, string Name)? objectType = string.IsNullOrWhiteSpace(spec.ObjectType) ? null : await _schema.ResolveNameAsync(target, spec.ObjectType, cancellationToken).ConfigureAwait(false);
        (Guid Guid, string Name)? inherited = string.IsNullOrWhiteSpace(spec.InheritedObjectType) ? null : await _schema.ResolveNameAsync(target, spec.InheritedObjectType, cancellationToken).ConfigureAwait(false);
        return new AceChange(
            sid,
            label,
            spec.Access == AceAccess.Deny ? AccessControlType.Deny : AccessControlType.Allow,
            mask,
            spec.Inheritance,
            objectType?.Guid,
            objectType?.Name,
            inherited?.Guid,
            inherited?.Name);
    }

    private async Task<(SecurityIdentifier Sid, string Label)> TrusteeAsync(DomainTarget target, string trustee, CancellationToken cancellationToken)
    {
        var text = trustee.Trim();
        if (text.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            var sid = new SecurityIdentifier(text);
            return (sid, $"{AclParser.TryTranslate(sid.Value) ?? sid.Value} ({sid.Value})");
        }

        if (WellKnown.TryGetValue(text, out var wellKnown))
        {
            return (new SecurityIdentifier(wellKnown), $"{text} ({wellKnown})");
        }

        if (text.Contains('\\'))
        {
            try
            {
                var sid = (SecurityIdentifier)new NTAccount(text).Translate(typeof(SecurityIdentifier));
                return (sid, $"{text} ({sid.Value})");
            }
            catch (IdentityNotMappedException)
            {
                text = text[(text.IndexOf('\\') + 1)..];
            }
        }

        var resolved = await _ad.Identities.ResolveAsync(text, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var value = resolved.Sid ?? throw new ArgumentException($"{resolved.DistinguishedName} has no SID and cannot be a trustee.");
        return (new SecurityIdentifier(value), $"{text} ({value})");
    }
}
