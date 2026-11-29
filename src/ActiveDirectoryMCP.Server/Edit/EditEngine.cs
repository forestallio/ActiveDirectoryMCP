using System.Collections;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>Result of an edit (or its dry run). For a dry run, <see cref="After"/> shows the intended state where it can be computed.</summary>
public sealed record EditResult(
    string? ChangeId,
    bool DryRun,
    string Operation,
    string Target,
    Guid? TargetGuid,
    AdRecord Before,
    AdRecord? After,
    bool Reversible,
    string? Note,
    string Server,
    string? GeneratedPassword);

public sealed class AttributeOps
{
    public Dictionary<string, object> Replace { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, object> Add { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, object> Remove { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<string> Clear { get; } = [];

    public IReadOnlyList<string> Names => Replace.Keys.Concat(Add.Keys).Concat(Remove.Keys).Concat(Clear).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public bool IsEmpty => Names.Count == 0;
}

/// <summary>A group member as written to the group's member attribute.</summary>
/// <param name="Value">Value to add: the member's DN, or <c>&lt;SID=...&gt;</c> for a principal from another forest.</param>
/// <param name="DnInGroup">How the member appears in the group: its DN, or the foreign security principal DN.</param>
public sealed record MemberRef(string Identity, string Value, string DnInGroup, string? Sid, Guid Guid);

public enum AccountAction
{
    Enable,
    Disable,
    Unlock,
    SetExpiration,
    ClearExpiration,
    RestoreExpiration,
}

/// <summary>Where and on whose behalf an edit runs.</summary>
public sealed record EditTarget(DomainTarget Domain, string Server, string Tool, string? RollbackOf = null);

/// <summary>
/// Applies edits: read the before state on the pinned DC, apply (unless dry run), read the after state, write the change record.
/// Rollback replays the inverse operation through the same methods, so a rollback is itself a recorded, reversible change.
/// </summary>
public sealed partial class EditEngine
{
    private const string TemplateMinorRevision = "msPKI-Template-Minor-Revision";
    private static readonly string[] AccountAttributes = ["userAccountControl", "accountExpires", "lockoutTime"];
    private readonly AdContext _ad;
    private readonly ChangeStore _store;
    private readonly TimeProvider _time;
    private readonly ISecurityDescriptorAccess _securityDescriptors;
    private readonly ICaAdministration _ca;
    private readonly IGpoFiles _gpoFiles;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public EditEngine(AdContext ad, ChangeStore store, TimeProvider time, ISecurityDescriptorAccess securityDescriptors, ICaAdministration? ca = null, IGpoFiles? gpoFiles = null)
    {
        _ad = ad;
        _store = store;
        _time = time;
        _securityDescriptors = securityDescriptors;
        _ca = ca ?? new CaAdministration();
        _gpoFiles = gpoFiles ?? new GpoFiles(TimeSpan.FromSeconds(60));
    }

    public ChangeStore Store => _store;

    /// <summary>Identifies this server process in the change records (ad_rollback_changes session=current).</summary>
    public string Session { get; } = Guid.NewGuid().ToString("N")[..12];

    public Task<EditResult> CreateAsync(EditTarget t, AdCommand command, string objectClass, string plannedDn, AdRecord planned, bool protectedOu, bool dryRun, string? generatedPassword, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.Create, plannedDn, null, new AdRecord(), planned, true, $"Would create {objectClass} {plannedDn}.", t.Server, null);
            }

            var created = (await _ad.RunAsync(command.With("Server", t.Server).Switch("PassThru").Writes(), ct).ConfigureAwait(false)).Single();
            var guid = created.GetGuid("ObjectGUID") ?? throw new AdCommandException(AdErrorKind.Other, command.Name, "The new object returned no objectGUID.");
            var after = await SnapshotAsync(t.Server, guid, ["distinguishedName", "name", "objectClass", "sAMAccountName", "userPrincipalName", "userAccountControl", "groupType", "description"], ct).ConfigureAwait(false);
            var dn = Text(after, "distinguishedName") ?? plannedDn;
            var display = Display(after);
            var record = Save(t, ChangeOperations.Create, guid, dn, objectClass, [], after, new JsonObject { ["objectClass"] = objectClass, ["protectedFromAccidentalDeletion"] = protectedOu }, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.Create, dn, guid, new AdRecord(), display, true, null, t.Server, generatedPassword);
        }, ct);

    public Task<EditResult> SetAttributesAsync(EditTarget t, Guid guid, AttributeOps ops, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            if (ops.IsEmpty)
            {
                throw new ArgumentException("Nothing to change: give replace, add, remove or clear.");
            }

            var names = ops.Names;
            var secrets = names.Where(SecretAttributes.IsSecret).ToList();
            var oneWay = names.Where(SecretAttributes.IsOneWay).ToList();
            string? irreversible = secrets.Count > 0
                ? $"The values of {string.Join(", ", secrets)} are secrets and are not recorded, so this change cannot be rolled back."
                : oneWay.Count > 0 ? $"Active Directory does not accept the previous value of {string.Join(", ", oneWay)} back (pwdLastSet takes only 0 or -1, lockoutTime only 0)." : null;
            var dn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
            var before = Masked(await SnapshotAsync(t.Server, guid, names, ct).ConfigureAwait(false));
            var beforeDisplay = Display(before);
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.SetAttributes, dn, guid, beforeDisplay, Display(Masked(Intended(before, ops))), irreversible is null, irreversible, t.Server, null);
            }

            var command = AdCommand.Create(AdCmdlets.SetADObject).With("Identity", guid.ToString()).With("Server", t.Server).Writes();
            if (ops.Remove.Count > 0)
            {
                command.With("Remove", ToHashtable(ops.Remove));
            }

            if (ops.Add.Count > 0)
            {
                command.With("Add", ToHashtable(ops.Add));
            }

            if (ops.Replace.Count > 0)
            {
                command.With("Replace", ToHashtable(ops.Replace));
            }

            if (ops.Clear.Count > 0)
            {
                command.With("Clear", ops.Clear.ToArray());
            }

            await _ad.RunAsync(command, ct).ConfigureAwait(false);
            var after = Masked(await SnapshotAsync(t.Server, guid, names, ct).ConfigureAwait(false));
            var afterDisplay = Display(after);
            var details = new JsonObject
            {
                ["replace"] = Masked(EncodeOps(ops.Replace)),
                ["add"] = Masked(EncodeOps(ops.Add)),
                ["remove"] = Masked(EncodeOps(ops.Remove)),
                ["clear"] = new JsonArray(ops.Clear.Select(c => (JsonNode?)JsonValue.Create(c)).ToArray()),
            };
            var record = Save(t, ChangeOperations.SetAttributes, guid, dn, null, before, after, details, irreversible is null, irreversible);
            return new EditResult(record.ChangeId, false, ChangeOperations.SetAttributes, dn, guid, beforeDisplay, afterDisplay, irreversible is null, irreversible, t.Server, null);
        }, ct);

    /// <summary>The snapshot or operation list with secret attribute values replaced, so they never reach a change record.</summary>
    private static JsonObject Masked(JsonObject values)
    {
        foreach (var name in values.Select(kv => kv.Key).Where(SecretAttributes.IsSecret).ToList())
        {
            values[name] = values[name] is null ? null : TypedValue.Encode(SecretAttributes.Masked);
        }

        return values;
    }

    public Task<EditResult> AccountStateAsync(EditTarget t, Guid guid, AccountAction action, DateTime? expiration, long? restoreAccountExpires, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var dn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
            var before = await SnapshotAsync(t.Server, guid, AccountAttributes, ct).ConfigureAwait(false);
            var beforeDisplay = Display(before);
            var reversible = action != AccountAction.Unlock;
            var reason = reversible ? null : "An unlock cannot be undone: the previous lockout state is set only by failed logons.";
            if (dryRun)
            {
                var uac = TypedValue.Decode(before["userAccountControl"]) is long u ? u : (long?)null;
                AdRecord? intended = action switch
                {
                    AccountAction.Enable when uac is not null => new AdRecord { ["userAccountControl"] = uac & ~2L },
                    AccountAction.Disable when uac is not null => new AdRecord { ["userAccountControl"] = uac | 2L },
                    _ => null,
                };
                return new EditResult(null, true, ChangeOperations.AccountState, dn, guid, beforeDisplay, intended, reversible, $"Would {Describe(action, expiration)}.", t.Server, null);
            }

            var id = guid.ToString();
            var command = action switch
            {
                AccountAction.Enable => AdCommand.Create(AdCmdlets.EnableADAccount).With("Identity", id),
                AccountAction.Disable => AdCommand.Create(AdCmdlets.DisableADAccount).With("Identity", id),
                AccountAction.Unlock => AdCommand.Create(AdCmdlets.UnlockADAccount).With("Identity", id),
                AccountAction.SetExpiration => AdCommand.Create(AdCmdlets.SetADAccountExpiration).With("Identity", id)
                    .With("DateTime", expiration ?? throw new ArgumentException("expiration is required for SetExpiration.")),
                AccountAction.ClearExpiration => AdCommand.Create(AdCmdlets.ClearADAccountExpiration).With("Identity", id),
                AccountAction.RestoreExpiration => restoreAccountExpires is { } raw
                    ? AdCommand.Create(AdCmdlets.SetADObject).With("Identity", id).With("Replace", new Hashtable { ["accountExpires"] = raw })
                    : AdCommand.Create(AdCmdlets.ClearADAccountExpiration).With("Identity", id),
                _ => throw new ArgumentException($"Unknown action {action}."),
            };
            await _ad.RunAsync(command.With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            var after = await SnapshotAsync(t.Server, guid, AccountAttributes, ct).ConfigureAwait(false);
            var afterDisplay = Display(after);
            var record = Save(t, ChangeOperations.AccountState, guid, dn, null, before, after, new JsonObject { ["action"] = action.ToString() }, reversible, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.AccountState, dn, guid, beforeDisplay, afterDisplay, reversible, reason, t.Server, null);
        }, ct);

    public Task<EditResult> PasswordResetAsync(EditTarget t, Guid guid, string password, bool generated, bool changeAtLogon, bool unlock, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            const string reason = "A password reset cannot be undone: the previous password is not known.";
            var dn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
            var before = await SnapshotAsync(t.Server, guid, ["pwdLastSet", "lockoutTime"], ct).ConfigureAwait(false);
            var beforeDisplay = Display(before);
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.PasswordReset, dn, guid, beforeDisplay, null, false,
                    $"Would reset the password{(changeAtLogon ? ", require a change at next logon" : string.Empty)}{(unlock ? " and unlock the account" : string.Empty)}. {reason}", t.Server, null);
            }

            var id = guid.ToString();
            await _ad.RunAsync(AdCommand.Create(AdCmdlets.SetADAccountPassword).With("Identity", id).Switch("Reset").With("NewPassword", Secure(password)).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            if (changeAtLogon)
            {
                await _ad.RunAsync(AdCommand.Create(AdCmdlets.SetADUser).With("Identity", id).With("ChangePasswordAtLogon", true).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            }

            if (unlock)
            {
                await _ad.RunAsync(AdCommand.Create(AdCmdlets.UnlockADAccount).With("Identity", id).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            }

            var after = await SnapshotAsync(t.Server, guid, ["pwdLastSet", "lockoutTime"], ct).ConfigureAwait(false);
            var afterDisplay = Display(after);
            var record = Save(t, ChangeOperations.PasswordReset, guid, dn, null, before, after,
                new JsonObject { ["changePasswordAtLogon"] = changeAtLogon, ["unlock"] = unlock, ["password"] = "not recorded" }, false, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.PasswordReset, dn, guid, beforeDisplay, afterDisplay, false, reason, t.Server, generated ? password : null);
        }, ct);

    public Task<EditResult> MembershipAsync(EditTarget t, Guid groupGuid, IReadOnlyList<MemberRef> add, IReadOnlyList<MemberRef> remove, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var (groupDn, members) = await MembersAsync(t.Server, groupGuid, ct).ConfigureAwait(false);
            var toAdd = add.Where(m => !members.Contains(m.DnInGroup)).ToList();
            var toRemove = remove.Where(m => members.Contains(m.DnInGroup)).ToList();
            var skipped = add.Except(toAdd).Select(m => $"{m.Identity} (already a member)").Concat(remove.Except(toRemove).Select(m => $"{m.Identity} (not a member)")).ToList();
            var note = Describe(toAdd, toRemove, skipped);
            var before = new JsonObject { ["memberCount"] = TypedValue.Encode(members.Count) };
            var beforeDisplay = Display(before);
            if (dryRun || (toAdd.Count == 0 && toRemove.Count == 0))
            {
                var intended = new AdRecord { ["memberCount"] = members.Count + toAdd.Count - toRemove.Count };
                return new EditResult(null, dryRun, ChangeOperations.GroupMembership, groupDn, groupGuid, beforeDisplay, intended, true,
                    dryRun ? "Would change: " + note : "Nothing to change: " + note, t.Server, null);
            }

            var command = AdCommand.Create(AdCmdlets.SetADObject).With("Identity", groupGuid.ToString()).With("Server", t.Server).Writes();
            if (toRemove.Count > 0)
            {
                command.With("Remove", new Hashtable { ["member"] = toRemove.Select(m => (object)m.DnInGroup).ToArray() });
            }

            if (toAdd.Count > 0)
            {
                command.With("Add", new Hashtable { ["member"] = toAdd.Select(m => (object)m.Value).ToArray() });
            }

            await _ad.RunAsync(command, ct).ConfigureAwait(false);
            var (_, afterMembers) = await MembersAsync(t.Server, groupGuid, ct).ConfigureAwait(false);
            var after = new JsonObject { ["memberCount"] = TypedValue.Encode(afterMembers.Count) };
            var afterDisplay = Display(after);
            var details = new JsonObject { ["added"] = Refs(toAdd), ["removed"] = Refs(toRemove) };
            var record = Save(t, ChangeOperations.GroupMembership, groupGuid, groupDn, "group", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GroupMembership, groupDn, groupGuid, beforeDisplay, afterDisplay, true, note, t.Server, null);
        }, ct);

    public Task<EditResult> MoveAsync(EditTarget t, Guid guid, string targetPath, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var dn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
            await EnsureExistsAsync(t.Server, targetPath, ct).ConfigureAwait(false);
            var rdns = DirectoryNames.SplitRdns(dn);
            var fromParent = DirectoryNames.ParentDn(dn);
            var before = new JsonObject { ["distinguishedName"] = TypedValue.Encode(dn) };
            var beforeDisplay = Display(before);
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.Move, dn, guid, beforeDisplay, new AdRecord { ["distinguishedName"] = rdns[0] + "," + targetPath }, true, null, t.Server, null);
            }

            await _ad.RunAsync(AdCommand.Create(AdCmdlets.MoveADObject).With("Identity", guid.ToString()).With("TargetPath", targetPath).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            var newDn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
            var after = new JsonObject { ["distinguishedName"] = TypedValue.Encode(newDn) };
            var afterDisplay = Display(after);
            Guid? parentGuid = null;
            try
            {
                parentGuid = await GuidOfAsync(t.Server, fromParent, ct).ConfigureAwait(false);
            }
            catch (AdCommandException)
            {
            }

            var record = Save(t, ChangeOperations.Move, guid, newDn, null, before, after,
                new JsonObject { ["fromParent"] = fromParent, ["fromParentGuid"] = parentGuid?.ToString(), ["toParent"] = targetPath }, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.Move, newDn, guid, beforeDisplay, afterDisplay, true, null, t.Server, null);
        }, ct);

    public Task<EditResult> RenameAsync(EditTarget t, Guid guid, string newName, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var row = await ReadAsync(t.Server, guid, ["name"], typed: false, ct).ConfigureAwait(false);
            var dn = row.GetString("DistinguishedName") ?? string.Empty;
            var oldName = row.GetString("Name") ?? string.Empty;
            var before = new JsonObject { ["name"] = TypedValue.Encode(oldName), ["distinguishedName"] = TypedValue.Encode(dn) };
            var beforeDisplay = Display(before);
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.Rename, dn, guid, beforeDisplay, new AdRecord { ["name"] = newName }, true, null, t.Server, null);
            }

            await _ad.RunAsync(AdCommand.Create(AdCmdlets.RenameADObject).With("Identity", guid.ToString()).With("NewName", newName).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            var newDn = await DnAsync(t.Server, guid, ct).ConfigureAwait(false);
            var after = new JsonObject { ["name"] = TypedValue.Encode(newName), ["distinguishedName"] = TypedValue.Encode(newDn) };
            var afterDisplay = Display(after);
            var record = Save(t, ChangeOperations.Rename, guid, newDn, null, before, after, new JsonObject { ["fromName"] = oldName, ["toName"] = newName }, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.Rename, newDn, guid, beforeDisplay, afterDisplay, true, null, t.Server, null);
        }, ct);

    public Task<EditResult> DeleteAsync(EditTarget t, Guid guid, bool recursive, bool unprotectFirst, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var row = await ReadAsync(t.Server, guid, ["name", "objectClass", "ProtectedFromAccidentalDeletion"], typed: false, ct).ConfigureAwait(false);
            var dn = row.GetString("DistinguishedName") ?? string.Empty;
            var objectClass = row.GetStrings("ObjectClass").LastOrDefault();
            var descendants = new List<string>();
            if (recursive)
            {
                var rows = await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", dn).With("SearchScope", "Subtree").With("LDAPFilter", "(objectClass=*)").With("Server", t.Server),
                    ct).ConfigureAwait(false);
                descendants = rows
                    .Where(r => r.GetGuid("ObjectGUID") != guid)
                    .OrderBy(r => DirectoryNames.SplitRdns(r.GetString("DistinguishedName") ?? string.Empty).Count)
                    .Select(r => r.GetGuid("ObjectGUID")?.ToString())
                    .OfType<string>()
                    .ToList();
            }

            var recycleBin = await RecycleBinEnabledAsync(t.Server, ct).ConfigureAwait(false);
            var reason = recycleBin ? null : "The AD Recycle Bin is not enabled, so a deleted object cannot be restored.";
            var before = new JsonObject { ["distinguishedName"] = TypedValue.Encode(dn), ["objectClass"] = TypedValue.Encode(objectClass), ["name"] = TypedValue.Encode(row.GetString("Name")) };
            var beforeDisplay = Display(before);
            var summary = $"{dn}{(descendants.Count > 0 ? $" and {descendants.Count} objects below it" : string.Empty)}";
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.Delete, dn, guid, beforeDisplay, null, recycleBin, $"Would delete {summary}." + (reason is null ? " Recycle Bin is enabled: it can be restored." : " " + reason), t.Server, null);
            }

            var unprotect = unprotectFirst && row.GetBoolean("ProtectedFromAccidentalDeletion") == true;
            if (unprotect)
            {
                await _ad.RunAsync(AdCommand.Create(AdCmdlets.SetADObject).With("Identity", guid.ToString()).With("ProtectedFromAccidentalDeletion", false).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            }

            try
            {
                await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.RemoveADObject).With("Identity", guid.ToString()).Switch("Recursive", recursive).With("Confirm", false).With("Server", t.Server).Writes(),
                    ct).ConfigureAwait(false);
            }
            catch (AdCommandException ex) when (ex.Kind == AdErrorKind.AccessDenied && !unprotect && row.GetBoolean("ProtectedFromAccidentalDeletion") == true)
            {
                throw new AdCommandException(AdErrorKind.AccessDenied, ex.Command, ex.Message + " The object is protected from accidental deletion; pass removeProtection=true to delete it.", ex);
            }
            var after = new JsonObject { ["isDeleted"] = TypedValue.Encode(true) };
            var details = new JsonObject
            {
                ["recursive"] = recursive,
                ["recycleBin"] = recycleBin,
                ["unprotected"] = unprotect,
                ["partition"] = NamingContextOf(dn),
                ["descendants"] = new JsonArray(descendants.Select(d => (JsonNode?)JsonValue.Create(d)).ToArray()),
            };
            var record = Save(t, ChangeOperations.Delete, guid, dn, objectClass, before, after, details, recycleBin, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.Delete, dn, guid, beforeDisplay, Display(new JsonObject { ["isDeleted"] = TypedValue.Encode(true) }), recycleBin, reason ?? $"Deleted {summary}.", t.Server, null);
        }, ct);

    /// <param name="protect">Set protection from accidental deletion again after the restore (it was removed before the recorded delete).</param>
    /// <param name="partition">Naming context the objects were deleted from (Configuration, DomainDnsZones, ...); null: the domain partition.</param>
    public Task<EditResult> RestoreAsync(EditTarget t, IReadOnlyList<Guid> guids, string? newName, string? targetPath, bool dryRun, CancellationToken ct, bool protect = false, string? partition = null) =>
        Serialized(t, async ct =>
        {
            var main = guids[0];
            var deleted = await DeletedStateAsync(t.Server, main, ct, partition).ConfigureAwait(false)
                ?? throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.RestoreADObject, $"No deleted object with objectGUID {main} was found.");
            if (deleted.GetBoolean("isRecycled") == true)
            {
                throw new AdCommandException(AdErrorKind.InvalidArgument, AdCmdlets.RestoreADObject, $"Object {main} is recycled and can no longer be restored.");
            }

            var before = new JsonObject
            {
                ["isDeleted"] = TypedValue.Encode(true),
                ["msDS-LastKnownRDN"] = TypedValue.Encode(deleted.GetString("msDS-LastKnownRDN")),
                ["lastKnownParent"] = TypedValue.Encode(deleted.GetString("lastKnownParent")),
            };
            var beforeDisplay = Display(before);
            var label = deleted.GetString("msDS-LastKnownRDN") ?? main.ToString();
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.Restore, label, main, beforeDisplay, null, true,
                    $"Would restore {label}{(guids.Count > 1 ? $" and {guids.Count - 1} objects that were below it" : string.Empty)}.", t.Server, null);
            }

            // The main object first; then the objects below it. One of those that is already live (restored by hand) is skipped, and one that fails
            // is reported, so the record lists what really came back and the rest can still be restored with ad_restore_object.
            var restored = new List<Guid>();
            var failed = new List<string>();
            for (var i = 0; i < guids.Count; i++)
            {
                if (i > 0 && await TryDnAsync(t.Server, guids[i], ct).ConfigureAwait(false) is not null)
                {
                    continue;
                }

                var command = AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", guids[i].ToString()).With("Server", t.Server).Writes();
                if (i == 0)
                {
                    command.With("NewName", newName).With("TargetPath", targetPath);
                    await _ad.RunAsync(command, ct).ConfigureAwait(false);
                    restored.Add(guids[i]);
                    continue;
                }

                try
                {
                    await _ad.RunAsync(command, ct).ConfigureAwait(false);
                    restored.Add(guids[i]);
                }
                catch (AdCommandException ex)
                {
                    failed.Add($"{guids[i]}: {ex.Message}");
                }
            }

            if (protect)
            {
                await _ad.RunAsync(AdCommand.Create(AdCmdlets.SetADObject).With("Identity", main.ToString()).With("ProtectedFromAccidentalDeletion", true).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            }

            var dn = await DnAsync(t.Server, main, ct).ConfigureAwait(false);
            var after = new JsonObject { ["distinguishedName"] = TypedValue.Encode(dn) };
            var afterDisplay = Display(after);
            var details = new JsonObject
            {
                ["restored"] = new JsonArray(restored.Select(g => (JsonNode?)JsonValue.Create(g.ToString())).ToArray()),
                ["notRestored"] = new JsonArray(failed.Select(f => (JsonNode?)JsonValue.Create(f)).ToArray()),
                ["newName"] = newName,
                ["targetPath"] = targetPath,
                ["protected"] = protect,
            };
            var record = Save(t, ChangeOperations.Restore, main, dn, null, before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.Restore, dn, main, beforeDisplay, afterDisplay, true,
                failed.Count == 0 ? null : $"{failed.Count} of the objects below it were not restored: {string.Join("; ", failed)}", t.Server, null);
        }, ct);

    /// <summary>Applies the inverse of a recorded change, after checking that the object is still in the recorded after state.</summary>
    public async Task<EditResult> RollbackAsync(string changeId, bool dryRun, bool force, CancellationToken ct)
    {
        var known = _store.Get(changeId) ?? throw new ArgumentException($"Change '{changeId}' was not found in {_store.Folder}.");
        var domain = await _ad.Domains.ResolveAsync(known.Domain, ct).ConfigureAwait(false);
        var target = new EditTarget(domain, known.Server, "ad_rollback_change", known.ChangeId);

        // The record is read again, checked and rolled back under the edit gate, so no other edit can change the object between the check and the inverse.
        return await Serialized(target, ct => RollbackLockedAsync(target, changeId, dryRun, force, ct), ct).ConfigureAwait(false);
    }

    private async Task<EditResult> RollbackLockedAsync(EditTarget t, string changeId, bool dryRun, bool force, CancellationToken ct)
    {
        var record = _store.Get(changeId) ?? throw new ArgumentException($"Change '{changeId}' was not found in {_store.Folder}.");
        if (record.RolledBackBy is not null && !force && IsRolledBack(record, _store.Get))
        {
            throw new ArgumentException($"Change {changeId} was already rolled back by {record.RolledBackBy}. Roll back {record.RolledBackBy} to redo it, or pass force=true.");
        }

        if (!record.Reversible)
        {
            throw new ArgumentException($"Change {changeId} cannot be rolled back: {record.IrreversibleReason}");
        }

        var mismatches = await CheckAsync(record, ct).ConfigureAwait(false);
        if (mismatches.Count > 0 && !force)
        {
            throw new ArgumentException($"The object changed after change {changeId}: {string.Join("; ", mismatches)}. Nothing was changed. Pass force=true to roll back anyway.");
        }

        var guid = record.TargetGuid;
        switch (record.Operation)
        {
            case ChangeOperations.Create:
                return await DeleteAsync(t, guid, recursive: false, unprotectFirst: record.Details["protectedFromAccidentalDeletion"]?.GetValue<bool>() == true, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.SetAttributes:
                var ops = new AttributeOps();
                foreach (var (name, node) in record.Before)
                {
                    var value = TypedValue.Decode(node);
                    if (value is null || value is object[] { Length: 0 })
                    {
                        ops.Clear.Add(name);
                    }
                    else
                    {
                        ops.Replace[name] = value;
                    }
                }

                // A certificate template's minor revision tells CAs and clients to reload it: the rollback raises it again instead of moving it back.
                if (ops.Replace.ContainsKey(TemplateMinorRevision))
                {
                    var current = await ReadAsync(t.Server, guid, [TemplateMinorRevision], typed: false, ct).ConfigureAwait(false);
                    ops.Replace[TemplateMinorRevision] = (int)(current.GetInt64(TemplateMinorRevision) ?? 0) + 1;
                }

                return await SetAttributesAsync(t, guid, ops, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.AccountState:
                var action = Enum.Parse<AccountAction>(record.Details["action"]!.GetValue<string>());
                if (action is AccountAction.Enable or AccountAction.Disable)
                {
                    // Back to the recorded state, not the opposite action: enabling an enabled account must not roll back to disabled.
                    var wasDisabled = TypedValue.Decode(record.Before["userAccountControl"]) is long uac && (uac & 2L) != 0;
                    return await AccountStateAsync(t, guid, wasDisabled ? AccountAction.Disable : AccountAction.Enable, null, null, dryRun, ct).ConfigureAwait(false);
                }

                return await AccountStateAsync(t, guid, AccountAction.RestoreExpiration, null, TypedValue.Decode(record.Before["accountExpires"]) as long?, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GroupMembership:
                return await MembershipAsync(t, guid, await CurrentRefsAsync(t.Server, ReadRefs(record.Details["removed"]), ct).ConfigureAwait(false),
                    await CurrentRefsAsync(t.Server, ReadRefs(record.Details["added"]), ct).ConfigureAwait(false), dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.Move:
                // Back to the parent the object came from, found by its GUID: the parent may have been renamed or moved since.
                var fromParent = record.Details["fromParent"]!.GetValue<string>();
                if (Guid.TryParse(record.Details["fromParentGuid"]?.GetValue<string>(), out var parentGuid) && await TryDnAsync(t.Server, parentGuid, ct).ConfigureAwait(false) is { } parentDn)
                {
                    fromParent = parentDn;
                }

                return await MoveAsync(t, guid, fromParent, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.Rename:
                return await RenameAsync(t, guid, record.Details["fromName"]!.GetValue<string>(), dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.Delete:
                var order = new List<Guid> { guid };
                order.AddRange(((record.Details["descendants"] as JsonArray) ?? []).Select(n => Guid.Parse(n!.GetValue<string>())));
                return await RestoreAsync(t, order, null, null, dryRun, ct, protect: record.Details["unprotected"]?.GetValue<bool>() == true,
                    partition: record.Details["partition"]?.GetValue<string>() ?? NamingContextOf(record.TargetDn)).ConfigureAwait(false);
            case ChangeOperations.AclChange:
                return await RollbackAclAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoCreate:
            case ChangeOperations.GpoCopy:
            case ChangeOperations.GpoUndelete:
                return await DeleteGpoAsync(t, guid, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoDelete:
                return await UndeleteGpoAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoPermission:
                return await SetGpoPermissionAsync(
                    t, guid, record.Details["trustee"]!.GetValue<string>(), record.Details["trusteeType"]!.GetValue<string>(),
                    TypedValue.Decode(record.Before["permission"]) as string ?? "None", dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoRegistry:
                return await RollbackGpoRegistryAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoSecurity:
                return await RollbackGpoSecurityAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoPreference:
                return await RollbackGpoPreferenceAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoAudit:
                return await RollbackGpoAuditAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.GpoRestore:
            case ChangeOperations.GpoImport:
                return await RestoreGpoAsync(t, guid, Guid.Parse(record.Details["previousBackupId"]!.GetValue<string>()), record.Details["previousBackupPath"]!.GetValue<string>(), dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.Restore:
                var restored = (record.Details["restored"] as JsonArray)?.Count ?? 1;
                return await DeleteAsync(t, guid, recursive: restored > 1, unprotectFirst: record.Details["protected"]?.GetValue<bool>() == true, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.DnsRecord:
                return await RollbackDnsRecordsAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.DnsZoneCreate:
            case ChangeOperations.DnsZoneRestore:
                return await DeleteDnsZoneAsync(t, record.Details["server"]!.GetValue<string>(), record.Details["zone"]!.GetValue<string>(), dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.DnsZoneDelete:
                return await RestoreDnsZoneAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.CertTemplateCreate:
            case ChangeOperations.CertTemplateRestore:
                var oidGuid = record.Details["oidGuid"]?.GetValue<string>() is { } og ? Guid.Parse(og) : (Guid?)null;
                return await DeleteCertTemplateAsync(t, guid, oidGuid, record.Details["configuration"]?.GetValue<string>() ?? string.Empty, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.CertTemplateDelete:
                return await RestoreCertTemplateAsync(t, record, dryRun, ct).ConfigureAwait(false);
            case ChangeOperations.CaRevoke:
            case ChangeOperations.CaReleaseHold:
            case ChangeOperations.CaSetting:
                return await RollbackCaAsync(t, record, dryRun, ct).ConfigureAwait(false);
            default:
                throw new ArgumentException($"Change {changeId} ({record.Operation}) cannot be rolled back.");
        }
    }

    internal static string GeneratePassword(int length = 24)
    {
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        const string lower = "abcdefghijkmnopqrstuvwxyz";
        const string digits = "23456789";
        const string symbols = "!#%+=?@-_";
        var chars = new List<char>
        {
            RandomNumberGenerator.GetString(upper, 1)[0],
            RandomNumberGenerator.GetString(lower, 1)[0],
            RandomNumberGenerator.GetString(digits, 1)[0],
            RandomNumberGenerator.GetString(symbols, 1)[0],
        };
        chars.AddRange(RandomNumberGenerator.GetString(upper + lower + digits + symbols, length - chars.Count));
        var array = chars.ToArray();
        RandomNumberGenerator.Shuffle(array.AsSpan());
        return new string(array);
    }

    internal static SecureString Secure(string value)
    {
        var secure = new SecureString();
        foreach (var c in value)
        {
            secure.AppendChar(c);
        }

        secure.MakeReadOnly();
        return secure;
    }

    private async Task<IReadOnlyList<string>> CheckAsync(ChangeRecord record, CancellationToken ct)
    {
        var server = record.Server;
        var guid = record.TargetGuid;
        var problems = new List<string>();
        switch (record.Operation)
        {
            case ChangeOperations.Create:
            case ChangeOperations.Restore:
            case ChangeOperations.Move:
            case ChangeOperations.Rename:
                var dn = await TryDnAsync(server, guid, ct).ConfigureAwait(false);
                if (dn is null)
                {
                    problems.Add("the object no longer exists");
                }
                else if (record.Operation is ChangeOperations.Move or ChangeOperations.Rename or ChangeOperations.Restore && !string.Equals(dn, record.TargetDn, StringComparison.OrdinalIgnoreCase))
                {
                    problems.Add($"the object is now {dn}, not {record.TargetDn}");
                }
                else if (record.Operation == ChangeOperations.Restore && (record.Details["restored"] as JsonArray)?.Count > 1)
                {
                    // Rolling back a restore of a subtree deletes the subtree: objects created below it after the restore would go too.
                    var restoredGuids = ((JsonArray)record.Details["restored"]!).Select(n => n!.GetValue<string>()).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    var below = await _ad.RunAsync(
                        AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", dn).With("SearchScope", "Subtree").With("LDAPFilter", "(objectClass=*)").With("Server", server),
                        ct).ConfigureAwait(false);
                    var created = below.Where(r => r.GetGuid("ObjectGUID") is { } g && !restoredGuids.Contains(g.ToString())).Select(r => r.GetString("DistinguishedName")).ToList();
                    if (created.Count > 0)
                    {
                        problems.Add($"{created.Count} object(s) were created below it after the restore and would be deleted too: {string.Join("; ", created.Take(5))}");
                    }
                }

                break;
            case ChangeOperations.SetAttributes:
            case ChangeOperations.AccountState:
                var names = record.After.Select(kv => kv.Key).Where(n => !string.Equals(n, "lockoutTime", StringComparison.OrdinalIgnoreCase)).ToList();
                var current = await SnapshotAsync(server, guid, names, ct).ConfigureAwait(false);
                foreach (var name in names)
                {
                    var expected = TypedValue.Canonical(record.After[name]);
                    var now = TypedValue.Canonical(current[name]);
                    if (!string.Equals(expected, now, StringComparison.Ordinal))
                    {
                        problems.Add($"{name} is now {now}, the change left {expected}");
                    }
                }

                break;
            case ChangeOperations.GroupMembership:
                var (_, members) = await MembersAsync(server, guid, ct).ConfigureAwait(false);
                var added = await CurrentRefsAsync(server, ReadRefs(record.Details["added"]), ct).ConfigureAwait(false);
                var removed = await CurrentRefsAsync(server, ReadRefs(record.Details["removed"]), ct).ConfigureAwait(false);
                problems.AddRange(added.Where(m => !members.Contains(m.DnInGroup)).Select(m => $"{m.Identity} is no longer a member"));
                problems.AddRange(removed.Where(m => members.Contains(m.DnInGroup)).Select(m => $"{m.Identity} is a member again"));
                break;
            case ChangeOperations.GpoCreate:
            case ChangeOperations.GpoCopy:
            case ChangeOperations.GpoUndelete:
            case ChangeOperations.GpoDelete:
            case ChangeOperations.GpoPermission:
            case ChangeOperations.GpoRegistry:
            case ChangeOperations.GpoRestore:
            case ChangeOperations.GpoImport:
            case ChangeOperations.GpoSecurity:
            case ChangeOperations.GpoPreference:
            case ChangeOperations.GpoAudit:
                problems.AddRange(await CheckGpoAsync(record, ct).ConfigureAwait(false));
                break;
            case ChangeOperations.AclChange:
                problems.AddRange(await CheckAclAsync(record, ct).ConfigureAwait(false));
                break;
            case ChangeOperations.DnsRecord:
            case ChangeOperations.DnsZoneCreate:
            case ChangeOperations.DnsZoneDelete:
            case ChangeOperations.DnsZoneRestore:
                problems.AddRange(await CheckDnsAsync(record, ct).ConfigureAwait(false));
                break;
            case ChangeOperations.CertTemplateCreate:
            case ChangeOperations.CertTemplateDelete:
            case ChangeOperations.CertTemplateRestore:
                problems.AddRange(await CheckPkiAsync(record, ct).ConfigureAwait(false));
                break;
            case ChangeOperations.CaRevoke:
            case ChangeOperations.CaReleaseHold:
            case ChangeOperations.CaSetting:
                problems.AddRange(await CheckCaAsync(record, ct).ConfigureAwait(false));
                break;
            case ChangeOperations.Delete:
                var state = await DeletedStateAsync(server, guid, ct, record.Details["partition"]?.GetValue<string>() ?? NamingContextOf(record.TargetDn)).ConfigureAwait(false);
                if (state is null)
                {
                    problems.Add("the object is not in the Deleted Objects container (it may have been restored or purged)");
                }
                else if (state.GetBoolean("isRecycled") == true)
                {
                    problems.Add("the object is recycled and cannot be restored");
                }

                break;
        }

        return problems;
    }

    /// <summary>
    /// Runs one edit under the edit gate. Cancellation is honoured only while waiting for the gate: once an edit runs, its reads, writes and record
    /// are not cancelled halfway (the body gets <see cref="CancellationToken.None"/>). Re-entrant: a rollback runs its inverse inside its own gate.
    /// If the edit fails after it has sent a write and before it saved a record, an Incomplete record lists the writes (PLAN §2 #27 C).
    /// </summary>
    private async Task<T> Serialized<T>(EditTarget t, Func<CancellationToken, Task<T>> body, CancellationToken ct)
    {
        if (EditScope.Current is not null)
        {
            return await body(CancellationToken.None).ConfigureAwait(false);
        }

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        var scope = EditScope.Begin();
        try
        {
            return await body(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (!scope.Recorded && scope.Writes.Count > 0)
        {
            throw RecordIncomplete(t, scope, ex);
        }
        finally
        {
            EditScope.End(scope);
            _gate.Release();
        }
    }

    /// <summary>Records an edit that failed after it had started writing, and returns the error to raise (with the record's ID in its message).</summary>
    private Exception RecordIncomplete(EditTarget t, EditScope scope, Exception ex)
    {
        var writes = scope.Writes;
        string note;
        try
        {
            var details = new JsonObject
            {
                ["error"] = ex.Message,
                ["writes"] = new JsonArray(writes.Select(w => (JsonNode?)JsonValue.Create(w)).ToArray()),
                ["rollbackOf"] = t.RollbackOf,
            };
            var record = Save(t with { RollbackOf = null }, ChangeOperations.Incomplete, Guid.Empty, writes[0], null, [], [], details, false,
                "The edit failed after it had started writing; the outcome of the commands in details.writes is uncertain. Check the objects and correct them by hand.");
            note = $" The edit had already sent {writes.Count} write command(s); their outcome is uncertain and they were recorded as change {record.ChangeId}.";
        }
        catch (Exception saveError) when (saveError is IOException or UnauthorizedAccessException)
        {
            note = $" The edit had already sent {writes.Count} write command(s) ({string.Join("; ", writes)}); their outcome is uncertain, and the record could not be saved: {saveError.Message}";
        }

        return ex switch
        {
            AdCommandException a => new AdCommandException(a.Kind, a.Command, a.Message + note, a),
            ArgumentException => new ArgumentException(ex.Message + note, ex),
            _ => new AdCommandException(AdErrorKind.Other, "edit", ex.Message + note, ex),
        };
    }

    private ChangeRecord Save(EditTarget t, string operation, Guid guid, string dn, string? objectClass, JsonObject before, JsonObject after, JsonObject details, bool reversible, string? reason)
    {
        var now = _time.GetUtcNow();
        var record = new ChangeRecord
        {
            ChangeId = ChangeStore.NewId(now),
            Timestamp = now,
            User = $"{Environment.UserDomainName}\\{Environment.UserName}",
            Tool = t.Tool,
            Operation = operation,
            Domain = t.Domain.DnsName,
            Server = t.Server,
            TargetGuid = guid,
            TargetDn = dn,
            ObjectClass = objectClass,
            Before = before,
            After = after,
            Details = details,
            Reversible = reversible,
            IrreversibleReason = reason,
            RollbackOf = t.RollbackOf,
            Session = Session,
        };
        _store.Save(record);
        if (EditScope.Current is { } scope)
        {
            scope.Recorded = true;
        }

        if (t.RollbackOf is not null)
        {
            _store.MarkRolledBack(t.RollbackOf, record.ChangeId);
        }

        return record;
    }

    private async Task<AdRecord> ReadAsync(string server, Guid guid, IReadOnlyCollection<string> properties, bool typed, CancellationToken ct)
    {
        var command = AdCommand.Create(AdCmdlets.GetADObject).With("Identity", guid.ToString()).With("Properties", properties.ToArray()).With("Server", server);
        if (typed)
        {
            command.Typed();
        }

        var rows = await _ad.RunAsync(command, ct).ConfigureAwait(false);
        return rows.Count == 1 ? rows[0]
            : throw new AdCommandException(rows.Count == 0 ? AdErrorKind.NotFound : AdErrorKind.Other, AdCmdlets.GetADObject, $"Object {guid} was found {rows.Count} times on {server}.");
    }

    private async Task<JsonObject> SnapshotAsync(string server, Guid guid, IReadOnlyCollection<string> attributes, CancellationToken ct)
    {
        var row = await ReadAsync(server, guid, attributes, typed: true, ct).ConfigureAwait(false);
        var snapshot = new JsonObject();
        foreach (var name in attributes)
        {
            snapshot[name] = TypedValue.Encode(row.TryGetValue(name, out var value) ? value : null);
        }

        return snapshot;
    }

    private async Task<string> DnAsync(string server, Guid guid, CancellationToken ct) =>
        (await ReadAsync(server, guid, ["distinguishedName"], typed: false, ct).ConfigureAwait(false)).GetString("DistinguishedName") ?? string.Empty;

    internal async Task EnsureExistsAsync(string server, string dn, CancellationToken ct) =>
        await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADObject).With("Identity", dn).With("Server", server), ct).ConfigureAwait(false);

    private async Task<string?> TryDnAsync(string server, Guid guid, CancellationToken ct)
    {
        try
        {
            return await DnAsync(server, guid, ct).ConfigureAwait(false);
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            return null;
        }
    }

    /// <param name="partition">Naming context to search (deleted objects stay in their partition's Deleted Objects container); null: the domain partition.</param>
    private async Task<AdRecord?> DeletedStateAsync(string server, Guid guid, CancellationToken ct, string? partition = null)
    {
        var rows = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject)
                .Switch("IncludeDeletedObjects")
                .With("SearchBase", partition)
                .With("LDAPFilter", $"(&(objectGUID={LdapFilter.EscapeBytes(guid.ToByteArray())})(isDeleted=TRUE))")
                .With("Properties", new[] { "isRecycled", "msDS-LastKnownRDN", "lastKnownParent" })
                .With("Server", server),
            ct).ConfigureAwait(false);
        return rows.FirstOrDefault();
    }

    /// <summary>
    /// The naming context of an object outside the domain partition (Configuration, or a DNS application partition), so its deleted state is searched
    /// there; null for the domain partition.
    /// </summary>
    internal static string? NamingContextOf(string dn)
    {
        foreach (var marker in new[] { ",DC=DomainDnsZones,", ",DC=ForestDnsZones,", ",CN=Configuration," })
        {
            var at = dn.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (at >= 0)
            {
                return dn[(at + 1)..];
            }
        }

        return null;
    }

    private async Task<(string Dn, HashSet<string> Members)> MembersAsync(string server, Guid groupGuid, CancellationToken ct)
    {
        var row = await ReadAsync(server, groupGuid, ["member"], typed: false, ct).ConfigureAwait(false);
        return (row.GetString("DistinguishedName") ?? string.Empty, new HashSet<string>(row.GetStrings("member"), StringComparer.OrdinalIgnoreCase));
    }

    private async Task<bool> RecycleBinEnabledAsync(string server, CancellationToken ct)
    {
        try
        {
            var rows = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADOptionalFeature).With("Identity", "Recycle Bin Feature").With("Server", server), ct).ConfigureAwait(false);
            return rows.Count == 1 && rows[0].GetStrings("EnabledScopes").Count > 0;
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            // Any other error is raised: treating it as "disabled" would record a delete as irreversible that could be restored.
            return false;
        }
    }

    private static JsonObject Intended(JsonObject before, AttributeOps ops)
    {
        var result = new JsonObject();
        foreach (var name in ops.Names)
        {
            var values = ToList(TypedValue.Decode(before[name]));
            if (ops.Remove.TryGetValue(name, out var remove))
            {
                var drop = ToList(remove).Select(v => TypedValue.Canonical(TypedValue.Encode(v))).ToHashSet(StringComparer.Ordinal);
                values = values.Where(v => !drop.Contains(TypedValue.Canonical(TypedValue.Encode(v)))).ToList();
            }

            if (ops.Add.TryGetValue(name, out var add))
            {
                values.AddRange(ToList(add));
            }

            if (ops.Replace.TryGetValue(name, out var replace))
            {
                values = ToList(replace);
            }

            if (ops.Clear.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                values = [];
            }

            result[name] = values.Count switch { 0 => null, 1 => TypedValue.Encode(values[0]), _ => TypedValue.Encode(values) };
        }

        return result;
    }

    private static List<object?> ToList(object? value) => value switch
    {
        null => [],
        object?[] items => items.ToList(),
        _ => [value],
    };

    private static Hashtable ToHashtable(Dictionary<string, object> values)
    {
        var table = new Hashtable(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in values)
        {
            table[key] = value;
        }

        return table;
    }

    private static JsonObject EncodeOps(Dictionary<string, object> values)
    {
        var obj = new JsonObject();
        foreach (var (key, value) in values)
        {
            obj[key] = TypedValue.Encode(value);
        }

        return obj;
    }

    private static AdRecord Display(JsonObject snapshot)
    {
        var record = new AdRecord();
        foreach (var (key, value) in snapshot)
        {
            record[key] = TypedValue.ToDisplay(value);
        }

        return record;
    }

    private static string? Text(JsonObject snapshot, string key) => TypedValue.Decode(snapshot[key]) as string;

    private static JsonArray Refs(IEnumerable<MemberRef> members) => new(members.Select(m => (JsonNode?)new JsonObject
    {
        ["identity"] = m.Identity,
        ["value"] = m.Value,
        ["dnInGroup"] = m.DnInGroup,
        ["sid"] = m.Sid,
        ["guid"] = m.Guid.ToString(),
    }).ToArray());

    /// <summary>
    /// Members as they are now: a member of this forest is found again by its GUID, so a member that was moved or renamed since the change still
    /// matches. Foreign security principals keep their SID-based reference (stable); a member that cannot be found keeps its recorded DN.
    /// </summary>
    private async Task<List<MemberRef>> CurrentRefsAsync(string server, IReadOnlyList<MemberRef> refs, CancellationToken ct)
    {
        var current = new List<MemberRef>();
        foreach (var m in refs)
        {
            if (m.Guid != Guid.Empty && !m.Value.StartsWith("<SID=", StringComparison.OrdinalIgnoreCase) && await TryDnAsync(server, m.Guid, ct).ConfigureAwait(false) is { } dn)
            {
                current.Add(m with { Value = dn, DnInGroup = dn });
            }
            else
            {
                current.Add(m);
            }
        }

        return current;
    }

    private static List<MemberRef> ReadRefs(JsonNode? node) => ((node as JsonArray) ?? []).OfType<JsonObject>().Select(o => new MemberRef(
        o["identity"]?.GetValue<string>() ?? string.Empty,
        o["value"]?.GetValue<string>() ?? string.Empty,
        o["dnInGroup"]?.GetValue<string>() ?? string.Empty,
        o["sid"]?.GetValue<string>(),
        Guid.TryParse(o["guid"]?.GetValue<string>(), out var g) ? g : Guid.Empty)).ToList();

    private static string Describe(AccountAction action, DateTime? expiration) => action switch
    {
        AccountAction.Enable => "enable the account",
        AccountAction.Disable => "disable the account",
        AccountAction.Unlock => "unlock the account",
        AccountAction.SetExpiration => $"set the account expiration to {expiration:O}",
        AccountAction.ClearExpiration => "clear the account expiration",
        _ => "restore the previous account expiration",
    };

    private static string Describe(List<MemberRef> add, List<MemberRef> remove, List<string> skipped)
    {
        var parts = new List<string>();
        if (add.Count > 0)
        {
            parts.Add("add " + string.Join(", ", add.Select(m => m.Identity)));
        }

        if (remove.Count > 0)
        {
            parts.Add("remove " + string.Join(", ", remove.Select(m => m.Identity)));
        }

        if (skipped.Count > 0)
        {
            parts.Add("skipped " + string.Join(", ", skipped));
        }

        return parts.Count == 0 ? "nothing" : string.Join("; ", parts) + ".";
    }
}
