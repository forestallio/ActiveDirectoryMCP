using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Security;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>What one ad_set_object_acl call changes. Removals run first, then additions, then inheritance and owner.</summary>
public sealed record AclEdit(
    IReadOnlyList<AceChange> Add,
    IReadOnlyList<AceChange> Remove,
    IReadOnlyList<(SecurityIdentifier Sid, string Trustee)> Purge,
    bool? Protect,
    bool KeepInheritedCopies,
    (SecurityIdentifier Sid, string Trustee)? Owner,
    IReadOnlyList<AuditChange> AddAudit,
    IReadOnlyList<AuditChange> RemoveAudit,
    IReadOnlyList<(SecurityIdentifier Sid, string Trustee)> PurgeAudit)
{
    public bool TouchesSacl => AddAudit.Count + RemoveAudit.Count + PurgeAudit.Count > 0;
}

/// <summary>
/// Security descriptor edits (PLAN §2 #22): owner, DACL and SACL. Only the parts that actually change are written
/// (<see cref="ISecurityDescriptorAccess"/>, LDAP SD flags), and the record keeps them so a rollback writes exactly those parts back.
/// </summary>
public sealed partial class EditEngine
{
    private const SdParts BaseParts = SdParts.Owner | SdParts.Group | SdParts.Dacl;

    public Task<EditResult> SetAclAsync(EditTarget t, Guid guid, AclEdit edit, bool dryRun, CancellationToken ct) =>
        Serialized(t, ct => ApplyAclAsync(t, guid, edit.TouchesSacl ? BaseParts | SdParts.Sacl : BaseParts, current =>
        {
            var sd = AclEditor.Load(current);
            var changes = new List<string>();
            foreach (var ace in edit.Remove)
            {
                if (!AclEditor.Remove(sd, ace))
                {
                    throw new ArgumentException($"No explicit ACE matches exactly: {ace.Describe()}. Check the current entries with ad_get_object_acl, or use removeTrustees.");
                }

                changes.Add("removed " + ace.Describe());
            }

            foreach (var (sid, trustee) in edit.Purge)
            {
                var count = AclEditor.Purge(sd, sid);
                if (count == 0)
                {
                    throw new ArgumentException($"{trustee} has no explicit ACE on this object.");
                }

                changes.Add($"removed all {count} explicit ACE(s) of {trustee}");
            }

            foreach (var audit in edit.RemoveAudit)
            {
                if (!AclEditor.RemoveAudit(sd, audit))
                {
                    throw new ArgumentException($"No explicit audit entry matches exactly: {audit.Describe()}. Check the current entries with ad_get_object_acl includeAudit=true.");
                }

                changes.Add("removed " + audit.Describe());
            }

            foreach (var (sid, trustee) in edit.PurgeAudit)
            {
                var count = AclEditor.PurgeAudit(sd, sid);
                if (count == 0)
                {
                    throw new ArgumentException($"{trustee} has no explicit audit entry on this object.");
                }

                changes.Add($"removed all {count} explicit audit entr{(count == 1 ? "y" : "ies")} of {trustee}");
            }

            foreach (var ace in edit.Add)
            {
                AclEditor.Add(sd, ace);
                changes.Add("added " + ace.Describe());
            }

            foreach (var audit in edit.AddAudit)
            {
                AclEditor.AddAudit(sd, audit);
                changes.Add("added " + audit.Describe());
            }

            if (edit.Protect is { } isProtected)
            {
                AclEditor.SetProtection(sd, isProtected, edit.KeepInheritedCopies);
                changes.Add(isProtected
                    ? edit.KeepInheritedCopies ? "inheritance disabled, inherited entries kept as explicit copies" : "inheritance disabled, inherited entries removed"
                    : "inheritance enabled");
            }

            if (edit.Owner is { } owner)
            {
                AclEditor.SetOwner(sd, owner.Sid);
                changes.Add($"owner set to {owner.Trustee}");
            }

            return (AclEditor.Binary(sd), changes);
        }, dryRun, ct), ct);

    private Task<EditResult> RollbackAclAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct) =>
        Serialized(t, ct => ApplyAclAsync(t, record.TargetGuid, RecordedParts(record) | BaseParts, _ =>
        {
            var previous = TypedValue.Decode(record.Before["securityDescriptor"]) as byte[]
                ?? throw new ArgumentException($"Change {record.ChangeId} has no recorded security descriptor.");
            return (previous, new List<string> { $"{Describe(RecordedParts(record))} written back as before change {record.ChangeId}" });
        }, dryRun, ct, onlyParts: RecordedParts(record)), ct);

    /// <param name="readParts">Parts read and compared; SACL only when the edit involves it (reading it needs SeSecurityPrivilege).</param>
    /// <param name="onlyParts">For a rollback: write at most these parts.</param>
    private async Task<EditResult> ApplyAclAsync(
        EditTarget t, Guid guid, SdParts readParts, Func<byte[], (byte[] Next, List<string> Changes)> edit, bool dryRun, CancellationToken ct, SdParts onlyParts = SdParts.None)
    {
        var dn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
        var current = await _securityDescriptors.ReadAsync(t.Server, guid, readParts, ct).ConfigureAwait(false);
        var (next, changes) = edit(current);
        var before = SdSnapshot(current, readParts);
        var intended = SdSnapshot(next, readParts);
        var changed = ChangedParts(before, intended);
        if (onlyParts != SdParts.None)
        {
            changed &= onlyParts;
        }

        if (changed == SdParts.None)
        {
            return new EditResult(null, dryRun, ChangeOperations.AclChange, dn, guid, SdDisplay(before), SdDisplay(before), true,
                "Nothing to change: the security descriptor already looks like this.", t.Server, null);
        }

        var note = string.Join("; ", changes) + $". Parts written: {Describe(changed)}.";
        if (dryRun)
        {
            return new EditResult(null, true, ChangeOperations.AclChange, dn, guid, SdDisplay(before), SdDisplay(intended), true, "Would: " + note, t.Server, null);
        }

        await _securityDescriptors.WriteAsync(t.Server, guid, next, changed, ct).ConfigureAwait(false);
        var after = SdSnapshot(await _securityDescriptors.ReadAsync(t.Server, guid, readParts, ct).ConfigureAwait(false), readParts);
        var details = new JsonObject
        {
            ["changes"] = new JsonArray(changes.Select(c => (JsonNode?)JsonValue.Create(c)).ToArray()),
            ["parts"] = Describe(changed),
        };
        var record = Save(t, ChangeOperations.AclChange, guid, dn, null, before, after, details, true, null);
        return new EditResult(record.ChangeId, false, ChangeOperations.AclChange, dn, guid, SdDisplay(before), SdDisplay(after), true,
            "Done: " + note + " The full entries: ad_get_object_acl.", t.Server, null);
    }

    private static JsonObject SdSnapshot(byte[] securityDescriptor, SdParts parts)
    {
        var sd = new CommonSecurityDescriptor(isContainer: true, isDS: true, new RawSecurityDescriptor(securityDescriptor, 0));
        var dacl = sd.DiscretionaryAcl;
        var snapshot = new JsonObject
        {
            ["owner"] = TypedValue.Encode(sd.Owner?.Value),
            ["dacl"] = TypedValue.Encode(sd.GetSddlForm(AccessControlSections.Access)),
            ["aces"] = TypedValue.Encode(dacl?.Count ?? 0),
            ["explicitAces"] = TypedValue.Encode(dacl?.Cast<GenericAce>().Count(a => !a.IsInherited) ?? 0),
            ["protected"] = TypedValue.Encode(sd.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected)),
        };
        if (parts.HasFlag(SdParts.Sacl))
        {
            snapshot["sacl"] = TypedValue.Encode(sd.GetSddlForm(AccessControlSections.Audit));
            snapshot["auditEntries"] = TypedValue.Encode(sd.SystemAcl?.Count ?? 0);
        }

        snapshot["securityDescriptor"] = TypedValue.Encode(securityDescriptor);
        return snapshot;
    }

    private static SdParts ChangedParts(JsonObject before, JsonObject after)
    {
        var parts = SdParts.None;
        if (!Same(before, after, "owner"))
        {
            parts |= SdParts.Owner;
        }

        if (!Same(before, after, "dacl"))
        {
            parts |= SdParts.Dacl;
        }

        if (before.ContainsKey("sacl") && !Same(before, after, "sacl"))
        {
            parts |= SdParts.Sacl;
        }

        return parts;
    }

    /// <summary>The explicit DACL entries and the protection flag of a snapshot, as a comparable text; null when the snapshot has no descriptor.</summary>
    private static string? ExplicitDacl(JsonObject snapshot)
    {
        if (TypedValue.Decode(snapshot["securityDescriptor"]) is not byte[] bytes)
        {
            return null;
        }

        var sd = new RawSecurityDescriptor(bytes, 0);
        var entries = (sd.DiscretionaryAcl ?? new RawAcl(GenericAcl.AclRevision, 0)).Cast<GenericAce>().Where(a => !a.IsInherited).Select(a =>
        {
            var ace = new byte[a.BinaryLength];
            a.GetBinaryForm(ace, 0);
            return Convert.ToBase64String(ace);
        });
        return $"{sd.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected)}|{string.Join(",", entries)}";
    }

    private static bool Same(JsonObject a, JsonObject b, string key) =>
        string.Equals(TypedValue.Canonical(a[key]), TypedValue.Canonical(b[key]), StringComparison.Ordinal);

    private static SdParts RecordedParts(ChangeRecord record)
    {
        var text = record.Details["parts"]?.GetValue<string>();
        if (string.IsNullOrEmpty(text))
        {
            return SdParts.Dacl;
        }

        var parts = SdParts.None;
        foreach (var name in text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            parts |= name switch { "owner" => SdParts.Owner, "DACL" => SdParts.Dacl, "SACL" => SdParts.Sacl, _ => SdParts.None };
        }

        return parts;
    }

    private static string Describe(SdParts parts) => string.Join(", ",
        new[] { (SdParts.Owner, "owner"), (SdParts.Dacl, "DACL"), (SdParts.Sacl, "SACL") }.Where(p => parts.HasFlag(p.Item1)).Select(p => p.Item2));

    private static AdRecord SdDisplay(JsonObject snapshot)
    {
        var display = new AdRecord
        {
            ["owner"] = TypedValue.Decode(snapshot["owner"]) is string sid ? $"{AclParser.TryTranslate(sid) ?? sid} ({sid})" : null,
            ["aces"] = TypedValue.Decode(snapshot["aces"]),
            ["explicitAces"] = TypedValue.Decode(snapshot["explicitAces"]),
            ["protected"] = TypedValue.Decode(snapshot["protected"]),
        };
        if (snapshot.ContainsKey("auditEntries"))
        {
            display["auditEntries"] = TypedValue.Decode(snapshot["auditEntries"]);
        }

        return display;
    }

    private async Task<IReadOnlyList<string>> CheckAclAsync(ChangeRecord record, CancellationToken ct)
    {
        var parts = RecordedParts(record);
        var now = SdSnapshot(await _securityDescriptors.ReadAsync(record.Server, record.TargetGuid, parts | BaseParts, ct).ConfigureAwait(false), parts | BaseParts);
        var problems = new List<string>();
        if (parts.HasFlag(SdParts.Owner) && !Same(now, record.After, "owner"))
        {
            problems.Add($"the owner is now {TypedValue.Decode(now["owner"])}, the change left {TypedValue.Decode(record.After["owner"])}");
        }

        // Only the explicit entries and the protection flag: the rollback writes those, and inherited entries change whenever a parent's ACL changes.
        if (parts.HasFlag(SdParts.Dacl) && (ExplicitDacl(now) is not { } nowDacl || ExplicitDacl(record.After) is not { } afterDacl ? !Same(now, record.After, "dacl") : nowDacl != afterDacl))
        {
            problems.Add("the DACL's explicit entries or its protection changed after this change (compare with ad_get_object_acl)");
        }

        if (parts.HasFlag(SdParts.Sacl) && !Same(now, record.After, "sacl"))
        {
            problems.Add("the SACL changed after this change (compare with ad_get_object_acl includeAudit=true)");
        }

        return problems;
    }
}
