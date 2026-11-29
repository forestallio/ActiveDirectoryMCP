using System.Collections;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>GPO status, stored in the groupPolicyContainer flags attribute (0..3 in this order).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<GpoStatusOption>))]
public enum GpoStatusOption
{
    AllSettingsEnabled,
    UserSettingsDisabled,
    ComputerSettingsDisabled,
    AllSettingsDisabled,
}

[JsonConverter(typeof(JsonStringEnumConverter<GpoLinkAction>))]
public enum GpoLinkAction
{
    Link,
    Update,
    Unlink,
}

[JsonConverter(typeof(JsonStringEnumConverter<GpoRegistryAction>))]
public enum GpoRegistryAction
{
    Set,
    Disable,
    Remove,
}

public sealed record GpoBackupResult(Guid BackupId, Guid GpoId, string DisplayName, string BackupDirectory, DateTimeOffset? CreationTime, string Server);

/// <summary>
/// GPO edits through the GroupPolicy module (PLAN §2 #20, §6.4). GPO name, status, links and inheritance blocking are attributes of
/// the groupPolicyContainer or of the OU/domain and are recorded as attribute changes; the other operations have their own records.
/// </summary>
public sealed partial class EditEngine
{
    private static readonly string[] GpcAttributes = ["displayName", "flags"];

    private string GpoBackupFolder => Path.Combine(_store.Folder, "gpo-backups");

    public Task<EditResult> CreateGpoAsync(EditTarget t, string name, string? comment, string? starterGpo, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            if (await GpoLookup.TryGetAsync(_ad, t.Domain, t.Server, name, ct).ConfigureAwait(false) is { } existing)
            {
                throw new ArgumentException($"A GPO named '{name}' already exists ({GpoLookup.IdOf(existing)}).");
            }

            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoCreate, name, null, new AdRecord(), new AdRecord { ["displayName"] = name, ["description"] = comment },
                    true, $"Would create the GPO '{name}'. It is not linked until ad_set_gpo_link links it.", t.Server, null);
            }

            var created = (await _ad.RunAsync(Gp(AdCmdlets.NewGPO, t).With("Name", name).With("Comment", comment).With("StarterGpoName", starterGpo).Writes(), ct).ConfigureAwait(false)).Single();
            var id = GpoLookup.IdOf(created);
            var after = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var record = Save(t, ChangeOperations.GpoCreate, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", [], after, new JsonObject { ["name"] = name }, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoCreate, Label(name, id), id, new AdRecord(), Display(after), true,
                "The GPO is not linked yet; use ad_set_gpo_link.", t.Server, null);
        }, ct);

    public Task<EditResult> DeleteGpoAsync(EditTarget t, Guid id, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var gpcDn = GpoLookup.GpcDn(t.Domain, id);
            var before = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var name = Text(before, "displayName") ?? id.ToString();
            var gpc = await ReadByDnAsync(t.Server, gpcDn, ct).ConfigureAwait(false);
            var gpcGuid = gpc.GetGuid("ObjectGUID") ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADObject, $"{gpcDn} returned no objectGUID.");
            var below = await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", gpcDn).With("SearchScope", "Subtree").With("LDAPFilter", "(objectClass=*)").With("Server", t.Server),
                ct).ConfigureAwait(false);
            var descendants = below
                .Where(r => r.GetGuid("ObjectGUID") != gpcGuid)
                .OrderBy(r => DirectoryNames.SplitRdns(r.GetString("DistinguishedName") ?? string.Empty).Count)
                .Select(r => r.GetGuid("ObjectGUID")?.ToString())
                .OfType<string>()
                .ToList();
            var links = await GpoLookup.LinksAsync(_ad, t.Domain, t.Server, id, ct).ConfigureAwait(false);
            var recycleBin = await RecycleBinEnabledAsync(t.Server, ct).ConfigureAwait(false);
            var reason = recycleBin ? null : "The AD Recycle Bin is not enabled, so a deleted GPO cannot be brought back with the same GUID.";
            var linkText = links.Count == 0 ? "It is not linked." : $"Its {links.Count} link(s) are removed: {string.Join("; ", links.Select(l => l.Target))}.";
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoDelete, Label(name, id), id, Display(before), null, recycleBin,
                    $"Would back up and delete the GPO '{name}'. {linkText}" + (reason is null ? string.Empty : " " + reason), t.Server, null);
            }

            var backup = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before delete", ct).ConfigureAwait(false);
            await _ad.RunAsync(Gp(AdCmdlets.RemoveGPO, t).With("Guid", id).Writes(), ct).ConfigureAwait(false);
            var details = new JsonObject
            {
                ["name"] = name,
                ["backupId"] = backup.BackupId.ToString(),
                ["backupPath"] = GpoBackupFolder,
                ["gpcObjectGuid"] = gpcGuid.ToString(),
                ["descendants"] = new JsonArray(descendants.Select(d => (JsonNode?)JsonValue.Create(d)).ToArray()),
                ["links"] = LinksJson(links),
                ["recycleBin"] = recycleBin,
            };
            var after = new JsonObject { ["deleted"] = TypedValue.Encode(true) };
            var record = Save(t, ChangeOperations.GpoDelete, id, gpcDn, "groupPolicyContainer", before, after, details, recycleBin, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoDelete, Label(name, id), id, Display(before), Display(after), recycleBin,
                $"Deleted after backup {backup.BackupId}. {linkText}" + (reason is null ? string.Empty : " " + reason), t.Server, null);
        }, ct);

    /// <summary>Inverse of a GPO delete: groupPolicyContainer from the Recycle Bin, then Restore-GPO from the backup (SYSVOL, settings, permissions, same GUID), then the links.</summary>
    private Task<EditResult> UndeleteGpoAsync(EditTarget t, ChangeRecord deleted, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var id = deleted.TargetGuid;
            var d = deleted.Details;
            var name = d["name"]?.GetValue<string>() ?? id.ToString();
            var backupId = Guid.Parse(d["backupId"]!.GetValue<string>());
            var backupPath = d["backupPath"]!.GetValue<string>();
            var links = ReadLinks(d["links"]);
            var before = new JsonObject { ["deleted"] = TypedValue.Encode(true) };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoUndelete, Label(name, id), id, Display(before), null, true,
                    $"Would restore the GPO '{name}' from the Recycle Bin and backup {backupId}, and link it again to {links.Count} target(s).", t.Server, null);
            }

            var restore = new List<Guid> { Guid.Parse(d["gpcObjectGuid"]!.GetValue<string>()) };
            restore.AddRange(((d["descendants"] as JsonArray) ?? []).Select(n => Guid.Parse(n!.GetValue<string>())));
            foreach (var guid in restore)
            {
                await _ad.RunAsync(AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", guid.ToString()).With("Server", t.Server).Writes(), ct).ConfigureAwait(false);
            }

            await _ad.RunAsync(Gp(AdCmdlets.RestoreGPO, t).With("BackupId", backupId).With("Path", backupPath).Writes(), ct).ConfigureAwait(false);

            // The GPO is back from here on: a link that cannot be made is reported, not thrown, so the record is still written.
            var linked = new List<GpoLinkInfo>();
            var failed = new List<string>();
            foreach (var link in links)
            {
                try
                {
                    // The OU (or domain) is found by its GUID: it may have been renamed or moved since the delete.
                    var current = link.TargetGuid != Guid.Empty && await TryDnAsync(t.Server, link.TargetGuid, ct).ConfigureAwait(false) is { } dn ? link with { Target = dn } : link;
                    await LinkAsync(t, id, current, ct).ConfigureAwait(false);
                    linked.Add(current);
                }
                catch (AdCommandException ex)
                {
                    failed.Add($"{link.Target}: {ex.Message}");
                }
            }

            var after = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var details = new JsonObject { ["name"] = name, ["backupId"] = backupId.ToString(), ["links"] = LinksJson(linked) };
            var record = Save(t, ChangeOperations.GpoUndelete, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoUndelete, Label(name, id), id, Display(before), Display(after), true,
                $"Restored with the same GUID and linked again to {linked.Count} of {links.Count} target(s)."
                + (failed.Count == 0 ? string.Empty : $" Not linked: {string.Join("; ", failed)}"), t.Server, null);
        }, ct);

    /// <summary>Renames the GPO and/or sets its status; recorded as a change of the groupPolicyContainer's displayName and flags.</summary>
    public Task<EditResult> SetGpoAsync(EditTarget t, Guid id, string? newName, GpoStatusOption? status, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            if (string.IsNullOrWhiteSpace(newName) && status is null)
            {
                throw new ArgumentException("Nothing to change: give newName or status.");
            }

            var gpcDn = GpoLookup.GpcDn(t.Domain, id);
            var gpcGuid = (await ReadByDnAsync(t.Server, gpcDn, ct).ConfigureAwait(false)).GetGuid("ObjectGUID")!.Value;
            var before = await SnapshotAsync(t.Server, gpcGuid, GpcAttributes, ct).ConfigureAwait(false);
            var name = Text(before, "displayName") ?? id.ToString();
            var intended = new AdRecord
            {
                ["displayName"] = string.IsNullOrWhiteSpace(newName) ? name : newName,
                ["flags"] = status is null ? TypedValue.ToDisplay(before["flags"]) : (int)status.Value,
                ["status"] = status?.ToString(),
            };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.SetAttributes, Label(name, id), id, Display(before), intended, true, null, t.Server, null);
            }

            if (!string.IsNullOrWhiteSpace(newName))
            {
                await _ad.RunAsync(Gp(AdCmdlets.RenameGPO, t).With("Guid", id).With("TargetName", newName).Writes(), ct).ConfigureAwait(false);
            }

            if (status is not null)
            {
                await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.SetADObject).With("Identity", gpcGuid.ToString()).With("Replace", new Hashtable { ["flags"] = (int)status.Value }).With("Server", t.Server).Writes(),
                    ct).ConfigureAwait(false);
            }

            var after = await SnapshotAsync(t.Server, gpcGuid, GpcAttributes, ct).ConfigureAwait(false);
            var details = new JsonObject { ["gpoId"] = id.ToString(), ["via"] = "Rename-GPO / groupPolicyContainer flags" };
            var record = Save(t, ChangeOperations.SetAttributes, gpcGuid, gpcDn, "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.SetAttributes, Label(Text(after, "displayName") ?? name, id), id, Display(before), Display(after), true,
                "flags: 0 all settings enabled, 1 user settings disabled, 2 computer settings disabled, 3 all settings disabled.", t.Server, null);
        }, ct);

    /// <summary>Links, updates or unlinks a GPO on an OU or domain; recorded as a change of the target's gPLink attribute.</summary>
    public Task<EditResult> SetGpoLinkAsync(EditTarget t, Guid id, string targetDn, GpoLinkAction action, bool? enabled, bool? enforced, int? order, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var (somGuid, somDn, somClass) = await SomAsync(t, targetDn, ct).ConfigureAwait(false);
            var gpo = await GpoLookup.GetAsync(_ad, t.Domain, t.Server, id.ToString(), ct).ConfigureAwait(false);
            var name = gpo.GetString("DisplayName") ?? id.ToString();
            var current = (await GpoLookup.SomLinksAsync(_ad, t.Domain, t.Server, somDn, ct).ConfigureAwait(false)).FirstOrDefault(l => l.Guid == id);
            var linked = current.Guid == id;
            if (action == GpoLinkAction.Link && linked)
            {
                throw new ArgumentException($"'{name}' is already linked to {somDn} (order {current.Order}); use action Update to change the link.");
            }

            if (action != GpoLinkAction.Link && !linked)
            {
                throw new ArgumentException($"'{name}' is not linked to {somDn}.");
            }

            if (action == GpoLinkAction.Update && enabled is null && enforced is null && order is null)
            {
                throw new ArgumentException("Nothing to change: give enabled, enforced or order.");
            }

            var before = await SnapshotAsync(t.Server, somGuid, ["gPLink"], ct).ConfigureAwait(false);
            var what = action switch
            {
                GpoLinkAction.Link => $"link '{name}' to {somDn} (enabled {enabled ?? true}, enforced {enforced ?? false}{(order is null ? string.Empty : $", order {order}")})",
                GpoLinkAction.Update => $"change the link of '{name}' on {somDn}:{(enabled is null ? string.Empty : $" enabled {enabled}")}{(enforced is null ? string.Empty : $" enforced {enforced}")}{(order is null ? string.Empty : $" order {order}")}",
                _ => $"remove the link of '{name}' from {somDn}",
            };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.SetAttributes, somDn, somGuid, Display(before), null, true, "Would " + what + ".", t.Server, null);
            }

            var command = action switch
            {
                GpoLinkAction.Link => Gp(AdCmdlets.NewGPLink, t).With("Guid", id).With("Target", somDn).With("LinkEnabled", YesNo(enabled ?? true)).With("Enforced", YesNo(enforced ?? false)).With("Order", order),
                GpoLinkAction.Update => Gp(AdCmdlets.SetGPLink, t).With("Guid", id).With("Target", somDn).With("LinkEnabled", enabled is null ? null : YesNo(enabled.Value))
                    .With("Enforced", enforced is null ? null : YesNo(enforced.Value)).With("Order", order),
                _ => Gp(AdCmdlets.RemoveGPLink, t).With("Guid", id).With("Target", somDn),
            };
            await _ad.RunAsync(command.Writes(), ct).ConfigureAwait(false);
            var after = await SnapshotAsync(t.Server, somGuid, ["gPLink"], ct).ConfigureAwait(false);
            var details = new JsonObject { ["gpoId"] = id.ToString(), ["gpo"] = name, ["action"] = action.ToString(), ["via"] = command.Name };
            var record = Save(t, ChangeOperations.SetAttributes, somGuid, somDn, somClass, before, after, details, true, null);
            var links = await GpoLookup.SomLinksAsync(_ad, t.Domain, t.Server, somDn, ct).ConfigureAwait(false);
            return new EditResult(record.ChangeId, false, ChangeOperations.SetAttributes, somDn, somGuid, Display(before), Display(after), true,
                $"Done: {what}. Links on {somDn} now: " + (links.Count == 0 ? "none" : string.Join("; ", links.Select(l => $"{l.Order}. {l.Name}{(l.Enabled ? string.Empty : " (disabled)")}{(l.Enforced ? " (enforced)" : string.Empty)}"))) + ".",
                t.Server, null);
        }, ct);

    /// <summary>Blocks or unblocks inheritance on an OU or domain; recorded as a change of the target's gPOptions attribute.</summary>
    public Task<EditResult> SetGpoInheritanceAsync(EditTarget t, string targetDn, bool blocked, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var (somGuid, somDn, somClass) = await SomAsync(t, targetDn, ct).ConfigureAwait(false);
            var before = await SnapshotAsync(t.Server, somGuid, ["gPOptions"], ct).ConfigureAwait(false);
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.SetAttributes, somDn, somGuid, Display(before), new AdRecord { ["gPOptions"] = blocked ? 1 : 0 }, true,
                    $"Would {(blocked ? "block" : "unblock")} inheritance on {somDn}.", t.Server, null);
            }

            await _ad.RunAsync(Gp(AdCmdlets.SetGPInheritance, t).With("Target", somDn).With("IsBlocked", YesNo(blocked)).Writes(), ct).ConfigureAwait(false);
            var after = await SnapshotAsync(t.Server, somGuid, ["gPOptions"], ct).ConfigureAwait(false);
            var record = Save(t, ChangeOperations.SetAttributes, somGuid, somDn, somClass, before, after, new JsonObject { ["via"] = AdCmdlets.SetGPInheritance, ["blocked"] = blocked }, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.SetAttributes, somDn, somGuid, Display(before), Display(after), true, "gPOptions 1 = inheritance blocked.", t.Server, null);
        }, ct);

    /// <summary>Sets one trustee's permission level on a GPO (Set-GPPermission -Replace; None removes the trustee).</summary>
    public Task<EditResult> SetGpoPermissionAsync(EditTarget t, Guid id, string trustee, string trusteeType, string permission, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var name = await GpoNameAsync(t, id, ct).ConfigureAwait(false);
            var before = await PermissionSnapshotAsync(t, id, trustee, trusteeType, ct).ConfigureAwait(false);
            var current = TypedValue.Decode(before["permission"]) as string ?? "None";
            var reversible = !string.Equals(current, "GpoCustom", StringComparison.OrdinalIgnoreCase) && TypedValue.Decode(before["denied"]) is not true;
            var reason = reversible ? null : $"The current permission of {trustee} ({current}{(TypedValue.Decode(before["denied"]) is true ? ", deny" : string.Empty)}) cannot be set again with Set-GPPermission.";
            if (string.Equals(current, permission, StringComparison.OrdinalIgnoreCase))
            {
                return new EditResult(null, dryRun, ChangeOperations.GpoPermission, Label(name, id), id, Display(before), Display(before), true,
                    $"Nothing to change: {trustee} already has {current}.", t.Server, null);
            }

            var intended = new AdRecord { ["trustee"] = trustee, ["permission"] = permission };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoPermission, Label(name, id), id, Display(before), intended, reversible,
                    $"Would change {trustee} from {current} to {permission}." + (reason is null ? string.Empty : " " + reason), t.Server, null);
            }

            var backup = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before permission change", ct).ConfigureAwait(false);
            await _ad.RunAsync(
                Gp(AdCmdlets.SetGPPermission, t).With("Guid", id).With("TargetName", trustee).With("TargetType", trusteeType).With("PermissionLevel", permission).Switch("Replace").Writes(),
                ct).ConfigureAwait(false);
            var after = await PermissionSnapshotAsync(t, id, trustee, trusteeType, ct).ConfigureAwait(false);
            var details = new JsonObject
            {
                ["trustee"] = trustee,
                ["trusteeType"] = trusteeType,
                ["backupId"] = backup.BackupId.ToString(),
                ["backupPath"] = GpoBackupFolder,
            };
            var record = Save(t, ChangeOperations.GpoPermission, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, reversible, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoPermission, Label(name, id), id, Display(before), Display(after), reversible,
                reason ?? $"Backup {backup.BackupId} was taken first.", t.Server, null);
        }, ct);

    /// <summary>Sets, disables or removes one registry-based policy value in a GPO.</summary>
    public Task<EditResult> SetGpoRegistryValueAsync(EditTarget t, Guid id, string key, string valueName, GpoRegistryAction action, string? type, object? value, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var normalizedKey = NormalizeRegistryKey(key);
            if (action == GpoRegistryAction.Set && (type is null || value is null))
            {
                throw new ArgumentException("action Set needs type and value.");
            }

            var coerced = action == GpoRegistryAction.Set ? CoerceRegistryValue(type!, value) : null;
            var name = await GpoNameAsync(t, id, ct).ConfigureAwait(false);
            var before = await RegistrySnapshotAsync(t, id, normalizedKey, valueName, ct).ConfigureAwait(false);
            var present = TypedValue.Decode(before["policyState"]) is string;
            if (action == GpoRegistryAction.Remove && !present)
            {
                return new EditResult(null, dryRun, ChangeOperations.GpoRegistry, Label(name, id), id, Display(before), Display(before), true,
                    $"Nothing to change: {normalizedKey}\\{valueName} is not configured in this GPO.", t.Server, null);
            }

            var what = action switch
            {
                GpoRegistryAction.Set => $"set {normalizedKey}\\{valueName} = {DisplayValue(coerced)} ({type})",
                GpoRegistryAction.Disable => $"disable {normalizedKey}\\{valueName} (the value is deleted on clients)",
                _ => $"remove {normalizedKey}\\{valueName} from the GPO (not configured)",
            };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoRegistry, Label(name, id), id, Display(before), null, true, "Would " + what + ".", t.Server, null);
            }

            var backup = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before registry change", ct).ConfigureAwait(false);
            var command = action switch
            {
                GpoRegistryAction.Set => Gp(AdCmdlets.SetGPRegistryValue, t).With("Guid", id).With("Key", normalizedKey).With("ValueName", valueName).With("Type", type).With("Value", coerced),
                GpoRegistryAction.Disable => Gp(AdCmdlets.SetGPRegistryValue, t).With("Guid", id).With("Key", normalizedKey).With("ValueName", valueName).Switch("Disable"),
                _ => Gp(AdCmdlets.RemoveGPRegistryValue, t).With("Guid", id).With("Key", normalizedKey).With("ValueName", valueName),
            };
            await _ad.RunAsync(command.Writes(), ct).ConfigureAwait(false);
            var after = await RegistrySnapshotAsync(t, id, normalizedKey, valueName, ct).ConfigureAwait(false);
            var details = new JsonObject
            {
                ["key"] = normalizedKey,
                ["valueName"] = valueName,
                ["action"] = action.ToString(),
                ["backupId"] = backup.BackupId.ToString(),
                ["backupPath"] = GpoBackupFolder,
            };
            var record = Save(t, ChangeOperations.GpoRegistry, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoRegistry, Label(name, id), id, Display(before), Display(after), true,
                $"Done: {what}. Backup {backup.BackupId} was taken first.", t.Server, null);
        }, ct);

    public Task<GpoBackupResult> BackupGpoAsync(EditTarget t, Guid id, string? comment, CancellationToken ct) =>
        Serialized(t, ct => BackupCoreAsync(t, id, string.IsNullOrWhiteSpace(comment) ? "ActiveDirectoryMCP" : comment, ct), ct);

    /// <summary>Restores an existing GPO from a backup (Restore-GPO). The current state is backed up first, so the restore can be rolled back.</summary>
    public Task<EditResult> RestoreGpoAsync(EditTarget t, Guid id, Guid backupId, string? path, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var folder = string.IsNullOrWhiteSpace(path) ? GpoBackupFolder : path;
            var backupGpo = GpoBackupCatalog.Get(folder, backupId).GpoId;
            if (backupGpo != id)
            {
                throw new ArgumentException($"Backup {backupId} in {folder} is a backup of GPO {backupGpo}, not of {id}.");
            }

            var before = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var name = Text(before, "displayName") ?? id.ToString();
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoRestore, Label(name, id), id, Display(before), null, true,
                    $"Would back up the current state, then restore '{name}' from backup {backupId} (settings and permissions; links are not changed).", t.Server, null);
            }

            var previous = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before restore", ct).ConfigureAwait(false);
            await _ad.RunAsync(Gp(AdCmdlets.RestoreGPO, t).With("BackupId", backupId).With("Path", folder).Writes(), ct).ConfigureAwait(false);
            var after = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var details = new JsonObject
            {
                ["backupId"] = backupId.ToString(),
                ["backupPath"] = folder,
                ["previousBackupId"] = previous.BackupId.ToString(),
                ["previousBackupPath"] = GpoBackupFolder,
            };
            var record = Save(t, ChangeOperations.GpoRestore, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoRestore, Label(name, id), id, Display(before), Display(after), true,
                $"Restored from backup {backupId}; the state before it is in backup {previous.BackupId}. Rolling back restores that state as a whole.", t.Server, null);
        }, ct);

    /// <summary>
    /// Imports all settings of a backup into an existing GPO (Import-GPO; PLAN §2 #29): every client-side extension, plus the GPO status and comment.
    /// The GPO keeps its name, GUID, links and permissions. The target is backed up first, and rolling back restores that backup (like a restore).
    /// </summary>
    public Task<EditResult> ImportGpoSettingsAsync(
        EditTarget t, Guid id, string? path, Guid? backupIdOrNull, string? backupGpoName, string? migrationTable, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var folder = string.IsNullOrWhiteSpace(path) ? GpoBackupFolder : path.Trim();
            var backup = backupIdOrNull is { } given ? GpoBackupCatalog.Get(folder, given)
                : !string.IsNullOrWhiteSpace(backupGpoName) ? GpoBackupCatalog.NewestOf(folder, backupGpoName.Trim())
                : throw new ArgumentException("Give backupId or backupGpoName.");
            var backupId = backup.BackupId;
            var before = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var name = Text(before, "displayName") ?? id.ToString();
            var source = $"backup {backupId} of '{backup.GpoName}'" + (backup.Domain is null ? string.Empty : $" ({backup.Domain})")
                + (backup.BackupTime is null ? string.Empty : $", taken {backup.BackupTime}");
            var table = migrationTable is null ? string.Empty : $" Migration table: {migrationTable}.";
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoImport, Label(name, id), id, Display(before), null, true,
                    $"Would back up '{name}', then replace all of its settings, its status and its comment with those of {source}. "
                    + "Its name, GUID, links and permissions stay." + table, t.Server, null);
            }

            var previous = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before import", ct).ConfigureAwait(false);
            await _ad.RunAsync(
                Gp(AdCmdlets.ImportGPO, t).With("BackupId", backupId).With("Path", folder).With("TargetGuid", id).With("MigrationTable", migrationTable).Writes(),
                ct).ConfigureAwait(false);
            var after = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var details = new JsonObject
            {
                ["backupId"] = backupId.ToString(),
                ["backupPath"] = folder,
                ["backupGpoName"] = backup.GpoName,
                ["backupGpoId"] = backup.GpoId.ToString(),
                ["backupDomain"] = backup.Domain,
                ["migrationTable"] = migrationTable,
                ["previousBackupId"] = previous.BackupId.ToString(),
                ["previousBackupPath"] = GpoBackupFolder,
            };
            var record = Save(t, ChangeOperations.GpoImport, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoImport, Label(name, id), id, Display(before), Display(after), true,
                $"Imported the settings of {source}; the state before it is in backup {previous.BackupId}. Rolling back restores that state as a whole." + table,
                t.Server, null);
        }, ct);

    /// <summary>
    /// Copies a GPO with all its settings into a new GPO (Copy-GPO; PLAN §2 #29), in the same or another domain. Links are not copied; permissions only with
    /// copyAcl. Recorded in the target domain like a GPO creation: rolling back deletes the copy (after a backup, so that is reversible too).
    /// </summary>
    public Task<EditResult> CopyGpoAsync(EditTarget source, Guid sourceId, EditTarget t, string name, bool copyAcl, string? migrationTable, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            if (await GpoLookup.TryGetAsync(_ad, t.Domain, t.Server, name, ct).ConfigureAwait(false) is { } existing)
            {
                throw new ArgumentException($"A GPO named '{name}' already exists in {t.Domain.DnsName} ({GpoLookup.IdOf(existing)}).");
            }

            var sourceName = await GpoNameAsync(source, sourceId, ct).ConfigureAwait(false);
            var into = string.Equals(source.Domain.DnsName, t.Domain.DnsName, StringComparison.OrdinalIgnoreCase) ? string.Empty : $" in {t.Domain.DnsName}";
            var acl = copyAcl ? "with the permissions of the source" : "with default permissions";
            var table = migrationTable is null ? string.Empty : $" Migration table: {migrationTable}.";
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoCopy, name, null, new AdRecord(), new AdRecord { ["displayName"] = name }, true,
                    $"Would create the GPO '{name}'{into} with all settings of '{sourceName}' ({source.Domain.DnsName}), {acl}. Links are not copied." + table, t.Server, null);
            }

            var command = AdCommand.Create(AdCmdlets.CopyGPO)
                .With("SourceGuid", sourceId).With("TargetName", name)
                .With("SourceDomain", source.Domain.DnsName).With("TargetDomain", t.Domain.DnsName)
                .With("SourceDomainController", source.Server).With("TargetDomainController", t.Server)
                .With("MigrationTable", migrationTable).Switch("CopyAcl", copyAcl).Writes();
            var id = GpoLookup.IdOf((await _ad.RunAsync(command, ct).ConfigureAwait(false)).Single());
            var after = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
            var details = new JsonObject
            {
                ["name"] = name,
                ["sourceGuid"] = sourceId.ToString(),
                ["sourceName"] = sourceName,
                ["sourceDomain"] = source.Domain.DnsName,
                ["copyAcl"] = copyAcl,
                ["migrationTable"] = migrationTable,
            };
            var record = Save(t, ChangeOperations.GpoCopy, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", [], after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoCopy, Label(name, id), id, new AdRecord(), Display(after), true,
                $"Copied from '{sourceName}' ({source.Domain.DnsName}) {acl}.{table} The copy is not linked; use ad_set_gpo_link.", t.Server, null);
        }, ct);

    internal static object CoerceRegistryValue(string type, object? value)
    {
        static string[] Strings(object? v) => v switch
        {
            string s => [s],
            object?[] items when items.All(i => i is string) => items.Cast<string>().ToArray(),
            _ => throw new ArgumentException("A MultiString value is a string or an array of strings."),
        };

        return type switch
        {
            "String" or "ExpandString" => value as string ?? throw new ArgumentException($"A {type} value is a string."),
            "DWord" => value switch
            {
                int i => i,
                long l when l is >= int.MinValue and <= uint.MaxValue => l > int.MaxValue ? unchecked((int)(uint)l) : (int)l,
                _ => throw new ArgumentException("A DWord value is a whole number from 0 to 4294967295."),
            },
            "QWord" => value switch
            {
                int i => (long)i,
                long l => l,
                _ => throw new ArgumentException("A QWord value is a whole number."),
            },
            "MultiString" => Strings(value),
            "Binary" => value switch
            {
                byte[] b => b,
                string s => Convert.FromBase64String(s),
                object?[] items when items.All(i => i is long n && n is >= 0 and <= 255) => items.Select(i => (byte)(long)i!).ToArray(),
                _ => throw new ArgumentException("A Binary value is {\"base64\": \"...\"}, a base64 string or an array of bytes."),
            },
            _ => throw new ArgumentException($"Unsupported registry value type '{type}'. Use String, ExpandString, DWord, QWord, MultiString or Binary."),
        };
    }

    internal static string NormalizeRegistryKey(string key)
    {
        var k = (key ?? string.Empty).Trim().TrimEnd('\\');
        foreach (var (prefix, canonical) in new[] { ("HKEY_LOCAL_MACHINE\\", "HKLM\\"), ("HKEY_CURRENT_USER\\", "HKCU\\"), ("HKLM\\", "HKLM\\"), ("HKCU\\", "HKCU\\") })
        {
            if (k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && k.Length > prefix.Length)
            {
                return canonical + k[prefix.Length..];
            }
        }

        throw new ArgumentException($"Registry key '{key}' must start with HKLM\\ (Computer Configuration) or HKCU\\ (User Configuration).");
    }

    /// <summary>Order in which to roll back a selection of changes, and why some are skipped (PLAN §6.4, batch rollback).</summary>
    internal static IReadOnlyList<(ChangeRecord Record, string? SkipReason)> PlanRollback(IEnumerable<ChangeRecord> selected, Func<string, ChangeRecord?>? lookup = null)
    {
        var set = selected.ToList();
        var byId = set.ToDictionary(r => r.ChangeId, StringComparer.Ordinal);
        lookup ??= id => byId.GetValueOrDefault(id);
        return set
            .OrderByDescending(r => r.Timestamp)
            .ThenByDescending(r => r.ChangeId, StringComparer.Ordinal)
            .Select(r => (r, IsRolledBack(r, lookup) ? $"already rolled back by {r.RolledBackBy}"
                : r.RollbackOf is not null && byId.ContainsKey(r.RollbackOf) ? $"it rolled back {r.RollbackOf}, which is also selected; the two cancel out"
                : !r.Reversible ? "cannot be rolled back: " + r.IrreversibleReason
                : (string?)null))
            .ToList();
    }

    /// <summary>
    /// True when the change is undone now: it was rolled back, and that rollback was not itself rolled back (and so on along the chain).
    /// A change whose rollback was rolled back is in effect again and can be rolled back.
    /// </summary>
    internal static bool IsRolledBack(ChangeRecord record, Func<string, ChangeRecord?> lookup)
    {
        var undone = false;
        var current = record;
        for (var depth = 0; current?.RolledBackBy is { } next && depth < 256; depth++)
        {
            undone = !undone;
            current = lookup(next);
        }

        return undone;
    }

    private async Task<IReadOnlyList<string>> CheckGpoAsync(ChangeRecord record, CancellationToken ct)
    {
        var domain = await _ad.Domains.ResolveAsync(record.Domain, ct).ConfigureAwait(false);
        var t = new EditTarget(domain, record.Server, "check");
        var id = record.TargetGuid;
        var exists = await GpoLookup.TryGetAsync(_ad, domain, record.Server, id.ToString(), ct).ConfigureAwait(false) is not null;
        var problems = new List<string>();
        switch (record.Operation)
        {
            case ChangeOperations.GpoCreate:
            case ChangeOperations.GpoCopy:
            case ChangeOperations.GpoUndelete:
            case ChangeOperations.GpoRestore:
            case ChangeOperations.GpoImport:
            case ChangeOperations.GpoPermission:
            case ChangeOperations.GpoRegistry:
            case ChangeOperations.GpoSecurity:
            case ChangeOperations.GpoPreference:
            case ChangeOperations.GpoAudit:
                if (!exists)
                {
                    problems.Add("the GPO no longer exists");
                    break;
                }

                if (record.Operation is ChangeOperations.GpoCreate or ChangeOperations.GpoCopy)
                {
                    var links = await GpoLookup.LinksAsync(_ad, domain, record.Server, id, ct).ConfigureAwait(false);
                    problems.AddRange(links.Select(l => $"the GPO is linked to {l.Target}"));
                }
                else if (record.Operation == ChangeOperations.GpoPermission)
                {
                    var now = await PermissionSnapshotAsync(t, id, record.Details["trustee"]!.GetValue<string>(), record.Details["trusteeType"]!.GetValue<string>(), ct).ConfigureAwait(false);
                    Compare(record.After, now, "permission", problems);
                }
                else if (record.Operation == ChangeOperations.GpoAudit)
                {
                    problems.AddRange(await CheckGpoAuditAsync(t, record, ct).ConfigureAwait(false));
                }
                else if (record.Operation == ChangeOperations.GpoPreference)
                {
                    problems.AddRange(await CheckGpoPreferenceAsync(t, record, ct).ConfigureAwait(false));
                }
                else if (record.Operation == ChangeOperations.GpoSecurity)
                {
                    var now = SecuritySnapshot(await SecurityTemplateAsync(t, id, ct).ConfigureAwait(false), SecurityEntries(record.After));
                    foreach (var key in record.After.Select(kv => kv.Key).ToList())
                    {
                        Compare(record.After, now, key, problems);
                    }
                }
                else if (record.Operation == ChangeOperations.GpoRegistry)
                {
                    var now = await RegistrySnapshotAsync(t, id, record.Details["key"]!.GetValue<string>(), record.Details["valueName"]!.GetValue<string>(), ct).ConfigureAwait(false);
                    Compare(record.After, now, "policyState", problems);
                    Compare(record.After, now, "type", problems);
                    Compare(record.After, now, "value", problems);
                }
                else if (record.Operation is ChangeOperations.GpoRestore or ChangeOperations.GpoImport or ChangeOperations.GpoUndelete)
                {
                    // Rolling these back replaces the whole GPO from a backup. GPO versions only grow, so a version that moved since the change means
                    // settings were changed later: refused unless every later change of this GPO recorded here was itself rolled back.
                    var now = await GpoSnapshotAsync(t, id, ct).ConfigureAwait(false);
                    var moved = new[] { "userVersion", "computerVersion" }
                        .Where(k => !string.Equals(TypedValue.Canonical(record.After[k]), TypedValue.Canonical(now[k]), StringComparison.Ordinal)).ToList();
                    if (moved.Count > 0 && !LaterChangesUndone(record))
                    {
                        problems.Add($"the GPO's settings changed after this change ({string.Join(", ", moved.Select(k => $"{k} {TypedValue.Canonical(record.After[k])} -> {TypedValue.Canonical(now[k])}"))}); "
                            + "rolling back would overwrite them");
                    }
                }

                break;
            case ChangeOperations.GpoDelete:
                if (exists)
                {
                    problems.Add("a GPO with this GUID exists again");
                    break;
                }

                var state = await DeletedStateAsync(record.Server, Guid.Parse(record.Details["gpcObjectGuid"]!.GetValue<string>()), ct).ConfigureAwait(false);
                if (state is null)
                {
                    problems.Add("the GPO's groupPolicyContainer is not in the Deleted Objects container");
                }
                else if (state.GetBoolean("isRecycled") == true)
                {
                    problems.Add("the GPO's groupPolicyContainer is recycled and cannot be restored");
                }

                break;
        }

        return problems;
    }

    /// <summary>True when this store recorded later changes of the same object and every one of them is rolled back (or is the rollback of one of them).</summary>
    private bool LaterChangesUndone(ChangeRecord record)
    {
        var later = _store.List().Where(r => r.TargetGuid == record.TargetGuid && r.Timestamp >= record.Timestamp && r.ChangeId != record.ChangeId).ToList();
        var ids = later.Select(r => r.ChangeId).ToHashSet(StringComparer.Ordinal);
        return later.Count > 0 && later.All(r => IsRolledBack(r, _store.Get) || (r.RollbackOf is { } of && ids.Contains(of)));
    }

    private static void Compare(JsonObject expected, JsonObject now, string key, List<string> problems)
    {
        var e = TypedValue.Canonical(expected[key]);
        var n = TypedValue.Canonical(now[key]);
        if (!string.Equals(e, n, StringComparison.Ordinal))
        {
            problems.Add($"{key} is now {n}, the change left {e}");
        }
    }

    private Task<EditResult> RollbackGpoRegistryAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var key = record.Details["key"]!.GetValue<string>();
        var valueName = record.Details["valueName"]!.GetValue<string>();
        var state = TypedValue.Decode(record.Before["policyState"]) as string;
        var type = TypedValue.Decode(record.Before["type"]) as string;
        return state switch
        {
            null => SetGpoRegistryValueAsync(t, record.TargetGuid, key, valueName, GpoRegistryAction.Remove, null, null, dryRun, ct),
            "Delete" => SetGpoRegistryValueAsync(t, record.TargetGuid, key, valueName, GpoRegistryAction.Disable, null, null, dryRun, ct),
            _ => SetGpoRegistryValueAsync(t, record.TargetGuid, key, valueName, GpoRegistryAction.Set, type, TypedValue.Decode(record.Before["value"]), dryRun, ct),
        };
    }

    private async Task<GpoBackupResult> BackupCoreAsync(EditTarget t, Guid id, string comment, CancellationToken ct)
    {
        System.IO.Directory.CreateDirectory(GpoBackupFolder);
        var row = (await _ad.RunAsync(Gp(AdCmdlets.BackupGPO, t).With("Guid", id).With("Path", GpoBackupFolder).With("Comment", comment), ct).ConfigureAwait(false)).Single();
        var created = row.TryGetValue("CreationTime", out var c) ? c switch { DateTimeOffset d => d, DateTime d => new DateTimeOffset(d), _ => (DateTimeOffset?)null } : null;
        return new GpoBackupResult(
            row.GetGuid("Id") ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.BackupGPO, "Backup-GPO returned no backup Id."),
            row.GetGuid("GpoId") ?? id,
            row.GetString("DisplayName") ?? string.Empty,
            row.GetString("BackupDirectory") ?? GpoBackupFolder,
            created,
            t.Server);
    }

    private async Task<JsonObject> GpoSnapshotAsync(EditTarget t, Guid id, CancellationToken ct)
    {
        var gpo = await GpoLookup.GetAsync(_ad, t.Domain, t.Server, id.ToString(), ct).ConfigureAwait(false);
        var wmi = gpo.TryGetValue("WmiFilter", out var w) && w is AdRecord filter ? filter.GetString("Name") : null;
        return new JsonObject
        {
            ["displayName"] = TypedValue.Encode(gpo.GetString("DisplayName")),
            ["description"] = TypedValue.Encode(gpo.GetString("Description")),
            ["gpoStatus"] = TypedValue.Encode(gpo.GetString("GpoStatus")),
            ["userVersion"] = TypedValue.Encode(GpoLookup.Version(gpo, "User")),
            ["computerVersion"] = TypedValue.Encode(GpoLookup.Version(gpo, "Computer")),
            ["wmiFilter"] = TypedValue.Encode(wmi),
        };
    }

    private async Task<string> GpoNameAsync(EditTarget t, Guid id, CancellationToken ct) =>
        (await GpoLookup.GetAsync(_ad, t.Domain, t.Server, id.ToString(), ct).ConfigureAwait(false)).GetString("DisplayName") ?? id.ToString();

    private async Task<JsonObject> PermissionSnapshotAsync(EditTarget t, Guid id, string trustee, string trusteeType, CancellationToken ct)
    {
        try
        {
            var row = (await _ad.RunAsync(Gp(AdCmdlets.GetGPPermission, t).With("Guid", id).With("TargetName", trustee).With("TargetType", trusteeType), ct).ConfigureAwait(false)).Single();
            var p = GpoLookup.Permission(row);
            return new JsonObject
            {
                ["permission"] = TypedValue.Encode(p.GetString("permission")),
                ["denied"] = TypedValue.Encode(p.GetBoolean("denied") ?? false),
                ["sid"] = TypedValue.Encode(p.GetString("sid")),
            };
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            return new JsonObject { ["permission"] = null, ["denied"] = TypedValue.Encode(false), ["sid"] = null };
        }
    }

    private async Task<JsonObject> RegistrySnapshotAsync(EditTarget t, Guid id, string key, string valueName, CancellationToken ct)
    {
        try
        {
            var rows = await _ad.RunAsync(Gp(AdCmdlets.GetGPRegistryValue, t).With("Guid", id).With("Key", key).With("ValueName", valueName).Typed(), ct).ConfigureAwait(false);
            var row = rows.FirstOrDefault(r => string.Equals(r.GetString("ValueName"), valueName, StringComparison.OrdinalIgnoreCase));
            if (row is not null)
            {
                return new JsonObject
                {
                    ["policyState"] = TypedValue.Encode(row.GetString("PolicyState")),
                    ["type"] = TypedValue.Encode(row.GetString("Type")),
                    ["value"] = TypedValue.Encode(row.TryGetValue("Value", out var v) ? v : null),
                };
            }
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
        }

        return new JsonObject { ["policyState"] = null, ["type"] = null, ["value"] = null };
    }

    private async Task<(Guid Guid, string Dn, string Class)> SomAsync(EditTarget t, string targetDn, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(targetDn))
        {
            throw new ArgumentException("target is empty: give the distinguished name of an OU or of the domain.");
        }

        var row = await ReadByDnAsync(t.Server, targetDn.Trim(), ct).ConfigureAwait(false);
        var objectClass = row.GetStrings("ObjectClass").LastOrDefault() ?? string.Empty;
        if (objectClass is not ("organizationalUnit" or "domainDNS"))
        {
            throw new ArgumentException($"{targetDn} is a {objectClass}; GPOs are linked here to OUs and domains only (site links are not supported).");
        }

        return (row.GetGuid("ObjectGUID")!.Value, row.GetString("DistinguishedName") ?? targetDn, objectClass);
    }

    private async Task<AdRecord> ReadByDnAsync(string server, string dn, CancellationToken ct) =>
        (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADObject).With("Identity", dn).With("Server", server), ct).ConfigureAwait(false)).Single();

    private async Task LinkAsync(EditTarget t, Guid id, GpoLinkInfo link, CancellationToken ct)
    {
        var existing = await GpoLookup.SomLinksAsync(_ad, t.Domain, t.Server, link.Target, ct).ConfigureAwait(false);
        if (existing.Any(l => l.Guid == id))
        {
            return;
        }

        var order = Math.Min(Math.Max(1, link.Order), existing.Count + 1);
        await _ad.RunAsync(
            Gp(AdCmdlets.NewGPLink, t).With("Guid", id).With("Target", link.Target).With("LinkEnabled", YesNo(link.Enabled)).With("Enforced", YesNo(link.Enforced)).With("Order", order).Writes(),
            ct).ConfigureAwait(false);
    }

    private static AdCommand Gp(string cmdlet, EditTarget t) => GpoLookup.Command(cmdlet, t.Domain, t.Server);

    private static string YesNo(bool value) => value ? "Yes" : "No";

    private static string Label(string name, Guid id) => $"{name} {{{id}}}";

    private static string DisplayValue(object? value) => value switch
    {
        string[] items => "[" + string.Join(", ", items) + "]",
        byte[] bytes => Convert.ToBase64String(bytes),
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty,
    };

    private static JsonArray LinksJson(IEnumerable<GpoLinkInfo> links) => new(links.Select(l => (JsonNode?)new JsonObject
    {
        ["target"] = l.Target,
        ["targetGuid"] = l.TargetGuid.ToString(),
        ["order"] = l.Order,
        ["enabled"] = l.Enabled,
        ["enforced"] = l.Enforced,
    }).ToArray());

    private static List<GpoLinkInfo> ReadLinks(JsonNode? node) => ((node as JsonArray) ?? []).OfType<JsonObject>().Select(o => new GpoLinkInfo(
        o["target"]!.GetValue<string>(),
        Guid.TryParse(o["targetGuid"]?.GetValue<string>(), out var g) ? g : Guid.Empty,
        o["order"]?.GetValue<int>() ?? 1,
        o["enabled"]?.GetValue<bool>() ?? true,
        o["enforced"]?.GetValue<bool>() ?? false)).ToList();
}
