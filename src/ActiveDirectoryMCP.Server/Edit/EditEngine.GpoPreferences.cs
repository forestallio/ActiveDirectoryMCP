using System.Text;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// Group Policy Preferences items (PLAN §2 #30, §13): registry (Registry.xml), local users and groups (Groups.xml) and services (Services.xml) on the pinned
/// DC, changed for one value, group, user or service at a time, then the GPO editor's Save raises the version and registers the extension. The record holds
/// those items before and after (their XML); rolling back puts the items from before in place of the current ones and leaves the other items alone.
/// </summary>
public sealed partial class EditEngine
{
    /// <summary>The client-side extensions and snap-ins of the preference kinds, as the GPO's extension lists name them (read from a client's registry).</summary>
    internal static readonly Guid PreferenceRegistryExtension = new("B087BE9D-ED37-454F-AF9C-04291E351182");
    internal static readonly Guid PreferenceRegistrySnapin = new("BEE07A6A-EC9F-4659-B8C9-0B1937907C83");
    internal static readonly Guid PreferenceGroupsExtension = new("17D89FEC-5C44-4972-B12D-241CAEF74509");
    internal static readonly Guid PreferenceGroupsSnapin = new("79F92669-4224-476C-9C5C-6EFB4D87DF4A");
    internal static readonly Guid PreferenceServicesExtension = new("91FBB303-0CD5-4055-BF42-E512A681B325");
    internal static readonly Guid PreferenceServicesSnapin = new("CC5746A9-9B74-4BE5-AE2E-64379C86E0E4");

    internal static string PreferenceRegistryPath(bool machine) => (machine ? "Machine" : "User") + @"\Preferences\Registry\Registry.xml";

    internal static string PreferenceGroupsPath(bool machine) => (machine ? "Machine" : "User") + @"\Preferences\Groups\Groups.xml";

    internal const string PreferenceServicesPath = @"Machine\Preferences\Services\Services.xml";

    /// <summary>
    /// Changes the items of one registry value. <paramref name="change"/> runs under the edit gate on the file as it is now and returns a note for the result
    /// (or null).
    /// </summary>
    public Task<EditResult> SetGpoPreferenceRegistryAsync(
        EditTarget t, Guid id, bool machine, string hive, string key, string valueName, string what, Func<PreferenceRegistry, string?> change, bool dryRun, CancellationToken ct) =>
        SetGpoPreferenceAsync(t, id, new RegistrySpec(machine, hive, key, valueName), what, f => change((PreferenceRegistry)f), dryRun, ct);

    /// <summary>Changes the items of one local group in Groups.xml, as <see cref="SetGpoPreferenceRegistryAsync"/> does for a registry value.</summary>
    public Task<EditResult> SetGpoPreferenceLocalGroupAsync(
        EditTarget t, Guid id, bool machine, LocalGroupKey group, string what, Func<PreferenceGroups, string?> change, bool dryRun, CancellationToken ct) =>
        SetGpoPreferenceAsync(t, id, new LocalGroupSpec(machine, group), what, f => change((PreferenceGroups)f), dryRun, ct);

    /// <summary>Changes the items of one local user in Groups.xml.</summary>
    public Task<EditResult> SetGpoPreferenceLocalUserAsync(
        EditTarget t, Guid id, bool machine, LocalUserKey user, string what, Func<PreferenceGroups, string?> change, bool dryRun, CancellationToken ct) =>
        SetGpoPreferenceAsync(t, id, new LocalUserSpec(machine, user), what, f => change((PreferenceGroups)f), dryRun, ct);

    /// <summary>Changes the items of one service in Services.xml (computer side only).</summary>
    public Task<EditResult> SetGpoPreferenceServiceAsync(
        EditTarget t, Guid id, string serviceName, string what, Func<PreferenceServices, string?> change, bool dryRun, CancellationToken ct) =>
        SetGpoPreferenceAsync(t, id, new ServiceSpec(serviceName), what, f => change((PreferenceServices)f), dryRun, ct);

    private Task<EditResult> SetGpoPreferenceAsync(EditTarget t, Guid id, PreferenceSpec spec, string what, Func<PreferenceFile, string?> change, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var name = await GpoNameAsync(t, id, ct).ConfigureAwait(false);
            var file = spec.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, id, spec.Path, ct).ConfigureAwait(false));
            var beforeXml = spec.MatchingXml(file);
            var before = PreferenceSnapshot(spec, file);
            var note = change(file);
            var intended = PreferenceSnapshot(spec, file);
            var side = spec.Machine ? "computer" : "user";
            if (JsonNode.DeepEquals(before, intended))
            {
                return new EditResult(null, dryRun, ChangeOperations.GpoPreference, Label(name, id), id, Display(before), Display(before), true,
                    $"Nothing to change: the {side} preference items of {spec.Label} are already so.", t.Server, null);
            }

            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoPreference, Label(name, id), id, Display(before), Display(intended), true,
                    $"Would {what} in '{name}': back up the GPO, write its {spec.Path} on {t.Server}, then raise the GPO version." + Suffix(note), t.Server, null);
            }

            var backup = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before a preference change", ct).ConfigureAwait(false);
            if (file.HasItems)
            {
                await _gpoFiles.WriteTextAsync(t.Server, t.Domain.DnsName, id, spec.Path, file.Format(), Encoding.UTF8, ct).ConfigureAwait(false);
            }
            else
            {
                await _gpoFiles.DeleteAsync(t.Server, t.Domain.DnsName, id, spec.Path, ct).ConfigureAwait(false);
            }

            await _gpoFiles.SaveAsync(t.Server, t.Domain.DistinguishedName, id, spec.Machine, file.HasItems, spec.Extension, spec.Snapin, ct).ConfigureAwait(false);
            var written = spec.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, id, spec.Path, ct).ConfigureAwait(false));
            var after = PreferenceSnapshot(spec, written);
            var details = spec.Details();
            details["what"] = what;
            details["beforeItems"] = new JsonArray(beforeXml.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
            details["afterItems"] = new JsonArray(spec.MatchingXml(written).Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
            details["backupId"] = backup.BackupId.ToString();
            details["backupPath"] = GpoBackupFolder;
            var record = Save(t, ChangeOperations.GpoPreference, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoPreference, Label(name, id), id, Display(before), Display(after), true,
                $"Done: {what}. Backup {backup.BackupId} was taken first. Computers and users get it at their next Group Policy refresh." + Suffix(note), t.Server, null);
        }, ct);

    private Task<EditResult> RollbackGpoPreferenceAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var spec = PreferenceSpec.FromDetails(record.Details);
        var items = ((record.Details["beforeItems"] as JsonArray) ?? []).Select(n => n!.GetValue<string>()).ToList();
        return SetGpoPreferenceAsync(t, record.TargetGuid, spec, $"put back the preference items of {spec.Label} from before change {record.ChangeId}",
            f =>
            {
                spec.Restore(f, items);
                return null;
            },
            dryRun, ct);
    }

    /// <summary>Problems for a rollback: the items are no longer the ones the change left.</summary>
    private async Task<IReadOnlyList<string>> CheckGpoPreferenceAsync(EditTarget t, ChangeRecord record, CancellationToken ct)
    {
        var spec = PreferenceSpec.FromDetails(record.Details);
        var now = spec.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, record.TargetGuid, spec.Path, ct).ConfigureAwait(false));
        var expected = ((record.Details["afterItems"] as JsonArray) ?? []).Select(n => n!.GetValue<string>()).ToList();
        return spec.MatchingXml(now).SequenceEqual(expected, StringComparer.Ordinal)
            ? []
            : [$"the preference items of {spec.Label} changed after this change (now {spec.Summary(now) ?? "no items"})"];
    }

    /// <summary>The covered items as one readable line, for results and record display.</summary>
    private static JsonObject PreferenceSnapshot(PreferenceSpec spec, PreferenceFile file) => new()
    {
        [spec.Label] = TypedValue.Encode(spec.Summary(file)),
    };

    private static string Suffix(string? note) => string.IsNullOrEmpty(note) ? string.Empty : " " + note;
}
