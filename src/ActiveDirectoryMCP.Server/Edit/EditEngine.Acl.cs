using System.Collections;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Security;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>DACL edits (PLAN §2 #22). The AD module writes only the DACL part of nTSecurityDescriptor; owner and SACL are not changed.</summary>
public sealed partial class EditEngine
{
    public Task<EditResult> SetAclAsync(
        EditTarget t,
        Guid guid,
        IReadOnlyList<AceChange> add,
        IReadOnlyList<AceChange> remove,
        IReadOnlyList<(SecurityIdentifier Sid, string Trustee)> purge,
        bool? protect,
        bool keepInheritedCopies,
        bool dryRun,
        CancellationToken ct) =>
        Serialized(() => ApplyAclAsync(t, guid, current =>
        {
            var sd = AclEditor.Load(current);
            var changes = new List<string>();
            foreach (var ace in remove)
            {
                if (!AclEditor.Remove(sd, ace))
                {
                    throw new ArgumentException($"No explicit ACE matches exactly: {ace.Describe()}. Check the current entries with ad_get_object_acl, or use removeTrustees.");
                }

                changes.Add("removed " + ace.Describe());
            }

            foreach (var (sid, trustee) in purge)
            {
                var count = AclEditor.Purge(sd, sid);
                if (count == 0)
                {
                    throw new ArgumentException($"{trustee} has no explicit ACE on this object.");
                }

                changes.Add($"removed all {count} explicit ACE(s) of {trustee}");
            }

            foreach (var ace in add)
            {
                AclEditor.Add(sd, ace);
                changes.Add("added " + ace.Describe());
            }

            if (protect is { } isProtected)
            {
                AclEditor.SetProtection(sd, isProtected, keepInheritedCopies);
                changes.Add(isProtected
                    ? keepInheritedCopies ? "inheritance disabled, inherited entries kept as explicit copies" : "inheritance disabled, inherited entries removed"
                    : "inheritance enabled");
            }

            return (AclEditor.Binary(sd), changes);
        }, dryRun, ct), ct);

    private Task<EditResult> RollbackAclAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct) =>
        Serialized(() => ApplyAclAsync(t, record.TargetGuid, _ =>
        {
            var previous = TypedValue.Decode(record.Before["securityDescriptor"]) as byte[]
                ?? throw new ArgumentException($"Change {record.ChangeId} has no recorded security descriptor.");
            return (previous, new List<string> { $"DACL written back as it was before change {record.ChangeId}" });
        }, dryRun, ct), ct);

    private async Task<EditResult> ApplyAclAsync(EditTarget t, Guid guid, Func<byte[], (byte[] Next, List<string> Changes)> edit, bool dryRun, CancellationToken ct)
    {
        var dn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
        var current = await SecurityDescriptorAsync(t.Server, guid, ct).ConfigureAwait(false);
        var (next, changes) = edit(current);
        var before = AclSnapshot(current);
        var intended = AclSnapshot(next);
        if (string.Equals(Text(before, "dacl"), Text(intended, "dacl"), StringComparison.Ordinal))
        {
            return new EditResult(null, dryRun, ChangeOperations.AclChange, dn, guid, AclDisplay(before), AclDisplay(before), true, "Nothing to change: the DACL already looks like this.", t.Server, null);
        }

        var note = string.Join("; ", changes) + ".";
        if (dryRun)
        {
            return new EditResult(null, true, ChangeOperations.AclChange, dn, guid, AclDisplay(before), AclDisplay(intended), true, "Would: " + note, t.Server, null);
        }

        await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.SetADObject).With("Identity", guid.ToString()).With("Replace", new Hashtable { ["nTSecurityDescriptor"] = next }).With("Server", t.Server).Writes(),
            ct).ConfigureAwait(false);
        var after = AclSnapshot(await SecurityDescriptorAsync(t.Server, guid, ct).ConfigureAwait(false));
        var details = new JsonObject { ["changes"] = new JsonArray(changes.Select(c => (JsonNode?)JsonValue.Create(c)).ToArray()) };
        var record = Save(t, ChangeOperations.AclChange, guid, dn, null, before, after, details, true, null);
        return new EditResult(record.ChangeId, false, ChangeOperations.AclChange, dn, guid, AclDisplay(before), AclDisplay(after), true,
            "Done: " + note + " The full entries: ad_get_object_acl.", t.Server, null);
    }

    private async Task<byte[]> SecurityDescriptorAsync(string server, Guid guid, CancellationToken ct)
    {
        var row = await ReadAsync(server, guid, ["nTSecurityDescriptor"], typed: true, ct).ConfigureAwait(false);
        return row.TryGetValue("nTSecurityDescriptor", out var value) && value is byte[] bytes
            ? bytes
            : throw new AdCommandException(AdErrorKind.AccessDenied, AdCmdlets.GetADObject, "The object's security descriptor could not be read (no READ_CONTROL access).");
    }

    private static JsonObject AclSnapshot(byte[] securityDescriptor)
    {
        var sd = new CommonSecurityDescriptor(isContainer: true, isDS: true, new RawSecurityDescriptor(securityDescriptor, 0));
        var dacl = sd.DiscretionaryAcl;
        return new JsonObject
        {
            ["dacl"] = TypedValue.Encode(sd.GetSddlForm(AccessControlSections.Access)),
            ["aces"] = TypedValue.Encode(dacl?.Count ?? 0),
            ["explicitAces"] = TypedValue.Encode(dacl?.Cast<GenericAce>().Count(a => !a.IsInherited) ?? 0),
            ["protected"] = TypedValue.Encode(sd.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected)),
            ["securityDescriptor"] = TypedValue.Encode(securityDescriptor),
        };
    }

    private static AdRecord AclDisplay(JsonObject snapshot) => new()
    {
        ["aces"] = TypedValue.Decode(snapshot["aces"]),
        ["explicitAces"] = TypedValue.Decode(snapshot["explicitAces"]),
        ["protected"] = TypedValue.Decode(snapshot["protected"]),
    };

    private async Task<IReadOnlyList<string>> CheckAclAsync(ChangeRecord record, CancellationToken ct)
    {
        var now = AclSnapshot(await SecurityDescriptorAsync(record.Server, record.TargetGuid, ct).ConfigureAwait(false));
        return string.Equals(TypedValue.Canonical(now["dacl"]), TypedValue.Canonical(record.After["dacl"]), StringComparison.Ordinal)
            ? []
            : ["the DACL changed after this change (compare with ad_get_object_acl)"];
    }
}
