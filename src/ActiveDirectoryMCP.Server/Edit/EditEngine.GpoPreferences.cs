using System.Text;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// Group Policy Preferences registry items (PLAN §2 #30, §13): Registry.xml on the pinned DC, changed for one value at a time, then the GPO editor's Save
/// raises the version and registers the preferences extension. The record holds that value's items before and after (their XML); rolling back puts the
/// items from before in place of the current ones and leaves the other items of the file alone.
/// </summary>
public sealed partial class EditEngine
{
    /// <summary>The Group Policy Preferences Registry client-side extension and its snap-in, as the GPO's extension lists name them.</summary>
    internal static readonly Guid PreferenceRegistryExtension = new("B087BE9D-ED37-454F-AF9C-04291E351182");
    internal static readonly Guid PreferenceRegistrySnapin = new("BEE07A6A-EC9F-4659-B8C9-0B1937907C83");

    internal static string PreferenceRegistryPath(bool machine) => (machine ? "Machine" : "User") + @"\Preferences\Registry\Registry.xml";

    /// <summary>
    /// Changes the items of one registry value. <paramref name="change"/> runs under the edit gate on the file as it is now and returns a note for the result
    /// (or null).
    /// </summary>
    public Task<EditResult> SetGpoPreferenceRegistryAsync(
        EditTarget t, Guid id, bool machine, string hive, string key, string valueName, string what, Func<PreferenceRegistry, string?> change, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var name = await GpoNameAsync(t, id, ct).ConfigureAwait(false);
            var path = PreferenceRegistryPath(machine);
            var preferences = PreferenceRegistry.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, id, path, ct).ConfigureAwait(false));
            var beforeXml = preferences.MatchingXml(hive, key, valueName);
            var before = PreferenceSnapshot(preferences, hive, key, valueName);
            var note = change(preferences);
            var intended = PreferenceSnapshot(preferences, hive, key, valueName);
            var label = $"{hive}\\{key}\\{valueName}";
            if (JsonNode.DeepEquals(before, intended))
            {
                return new EditResult(null, dryRun, ChangeOperations.GpoPreference, Label(name, id), id, Display(before), Display(before), true,
                    $"Nothing to change: the {(machine ? "computer" : "user")} preference items of {label} are already so.", t.Server, null);
            }

            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoPreference, Label(name, id), id, Display(before), Display(intended), true,
                    $"Would {what} in '{name}': back up the GPO, write its {path} on {t.Server}, then raise the GPO version." + Suffix(note), t.Server, null);
            }

            var backup = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before a preference change", ct).ConfigureAwait(false);
            if (preferences.HasItems)
            {
                await _gpoFiles.WriteTextAsync(t.Server, t.Domain.DnsName, id, path, preferences.Format(), Encoding.UTF8, ct).ConfigureAwait(false);
            }
            else
            {
                await _gpoFiles.DeleteAsync(t.Server, t.Domain.DnsName, id, path, ct).ConfigureAwait(false);
            }

            await _gpoFiles.SaveAsync(t.Server, t.Domain.DistinguishedName, id, machine, preferences.HasItems, PreferenceRegistryExtension, PreferenceRegistrySnapin, ct)
                .ConfigureAwait(false);
            var written = PreferenceRegistry.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, id, path, ct).ConfigureAwait(false));
            var after = PreferenceSnapshot(written, hive, key, valueName);
            var details = new JsonObject
            {
                ["what"] = what,
                ["machine"] = machine,
                ["hive"] = hive,
                ["key"] = key,
                ["valueName"] = valueName,
                ["beforeItems"] = new JsonArray(beforeXml.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()),
                ["afterItems"] = new JsonArray(written.MatchingXml(hive, key, valueName).Select(x => (JsonNode?)JsonValue.Create(x)).ToArray()),
                ["backupId"] = backup.BackupId.ToString(),
                ["backupPath"] = GpoBackupFolder,
            };
            var record = Save(t, ChangeOperations.GpoPreference, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoPreference, Label(name, id), id, Display(before), Display(after), true,
                $"Done: {what}. Backup {backup.BackupId} was taken first. Computers and users get it at their next Group Policy refresh." + Suffix(note), t.Server, null);
        }, ct);

    private Task<EditResult> RollbackGpoPreferenceAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var d = record.Details;
        var items = ((d["beforeItems"] as JsonArray) ?? []).Select(n => n!.GetValue<string>()).ToList();
        var hive = d["hive"]!.GetValue<string>();
        var key = d["key"]!.GetValue<string>();
        var valueName = d["valueName"]!.GetValue<string>();
        return SetGpoPreferenceRegistryAsync(t, record.TargetGuid, d["machine"]!.GetValue<bool>(), hive, key, valueName,
            $"put back the preference items of {hive}\\{key}\\{valueName} from before change {record.ChangeId}",
            p =>
            {
                p.RestoreMatching(hive, key, valueName, items);
                return null;
            },
            dryRun, ct);
    }

    /// <summary>Problems for a rollback: the value's items are no longer the ones the change left.</summary>
    private async Task<IReadOnlyList<string>> CheckGpoPreferenceAsync(EditTarget t, ChangeRecord record, CancellationToken ct)
    {
        var d = record.Details;
        var machine = d["machine"]!.GetValue<bool>();
        var (hive, key, valueName) = (d["hive"]!.GetValue<string>(), d["key"]!.GetValue<string>(), d["valueName"]!.GetValue<string>());
        var now = PreferenceRegistry.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, record.TargetGuid, PreferenceRegistryPath(machine), ct).ConfigureAwait(false));
        var expected = ((d["afterItems"] as JsonArray) ?? []).Select(n => n!.GetValue<string>()).ToList();
        return now.MatchingXml(hive, key, valueName).SequenceEqual(expected, StringComparer.Ordinal)
            ? []
            : [$"the preference items of {hive}\\{key}\\{valueName} changed after this change (now {Summary(now.Matching(hive, key, valueName))})"];
    }

    /// <summary>The value's items as one readable line, for results and record display.</summary>
    private static JsonObject PreferenceSnapshot(PreferenceRegistry preferences, string hive, string key, string valueName) => new()
    {
        [$"{hive}\\{key}\\{valueName}"] = TypedValue.Encode(preferences.Matching(hive, key, valueName) is { Count: > 0 } items ? Summary(items) : null),
    };

    private static string Summary(IReadOnlyList<PreferenceRegistryItem> items) =>
        items.Count == 0 ? "no items" : string.Join("; ", items.Select(i =>
            $"{i.Action} {i.Type} {Show(i.Value)}" + (i.Disabled ? " (disabled)" : string.Empty) + (i.HasTargeting ? " (item-level targeting)" : string.Empty)
            + (i.Collection is null ? string.Empty : $" (in {i.Collection})")));

    private static string Show(object? value) => value switch
    {
        null => "''",
        string s => "'" + s + "'",
        string[] items => "[" + string.Join(", ", items.Select(x => "'" + x + "'")) + "]",
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty,
    };

    private static string Suffix(string? note) => string.IsNullOrEmpty(note) ? string.Empty : " " + note;
}
