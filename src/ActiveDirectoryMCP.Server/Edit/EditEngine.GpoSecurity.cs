using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>One line of a GPO's security template: set to Value, or removed (not configured) when Value is null.</summary>
public sealed record GpoSecurityChange(string Section, string Key, string? Value);

/// <summary>
/// GPO security settings, one by one (PLAN §2 #30): the GPO's GptTmpl.inf on the pinned DC is changed line by line, then the GPO editor's Save raises
/// the version and registers the security extension. A backup comes first; the record holds the changed lines before and after, and rolling back
/// writes the lines from before (a line that did not exist is removed).
/// </summary>
public sealed partial class EditEngine
{
    internal const string SecurityTemplatePath = @"Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf";

    /// <summary>The Security client-side extension and the Security Settings snap-in, as gPCMachineExtensionNames lists them.</summary>
    internal static readonly Guid SecurityExtension = new("827D319E-6EAC-11D2-A4EA-00C04F79F83A");
    internal static readonly Guid SecuritySnapin = new("803E14A0-B4FB-11D0-A0D0-00A0C90F574B");

    /// <summary>
    /// Changes lines of the security template. <paramref name="plan"/> runs under the edit gate on the template as it is now and returns the lines to set,
    /// so additions and removals are computed from the current state. <paramref name="what"/> describes the change for the result.
    /// </summary>
    public Task<EditResult> SetGpoSecurityAsync(EditTarget t, Guid id, string what, Func<SecurityTemplate, IReadOnlyList<GpoSecurityChange>> plan, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var name = await GpoNameAsync(t, id, ct).ConfigureAwait(false);
            var template = await SecurityTemplateAsync(t, id, ct).ConfigureAwait(false);
            var changes = plan(template);
            if (changes.Count == 0)
            {
                throw new ArgumentException("Nothing to change.");
            }

            var entries = changes.Select(c => (c.Section, c.Key)).ToList();
            var before = SecuritySnapshot(template, entries);
            foreach (var change in changes)
            {
                template.Set(change.Section, change.Key, change.Value);
            }

            var intended = SecuritySnapshot(template, entries);
            if (JsonNode.DeepEquals(before, intended))
            {
                return new EditResult(null, dryRun, ChangeOperations.GpoSecurity, Label(name, id), id, Display(before), Display(before), true,
                    $"Nothing to change: {what} is already the GPO's setting.", t.Server, null);
            }

            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoSecurity, Label(name, id), id, Display(before), Display(intended), true,
                    $"Would {what} in '{name}': back up the GPO, write its GptTmpl.inf on {t.Server}, then raise the GPO version.", t.Server, null);
            }

            var backup = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before a security setting change", ct).ConfigureAwait(false);
            if (template.HasSettings)
            {
                await _gpoFiles.WriteTextAsync(t.Server, t.Domain.DnsName, id, SecurityTemplatePath, template.Format(), System.Text.Encoding.Unicode, ct).ConfigureAwait(false);
            }
            else
            {
                await _gpoFiles.DeleteAsync(t.Server, t.Domain.DnsName, id, SecurityTemplatePath, ct).ConfigureAwait(false);
            }

            // Removing the last security setting also takes the security extension out of the GPO's extension list.
            await _gpoFiles.SaveAsync(t.Server, t.Domain.DistinguishedName, id, machine: true, add: template.HasSettings, SecurityExtension, SecuritySnapin, ct)
                .ConfigureAwait(false);
            var after = SecuritySnapshot(await SecurityTemplateAsync(t, id, ct).ConfigureAwait(false), entries);
            var details = new JsonObject
            {
                ["what"] = what,
                ["backupId"] = backup.BackupId.ToString(),
                ["backupPath"] = GpoBackupFolder,
            };
            var record = Save(t, ChangeOperations.GpoSecurity, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoSecurity, Label(name, id), id, Display(before), Display(after), true,
                $"Done: {what}. Backup {backup.BackupId} was taken first. Computers apply it at their next Group Policy refresh.", t.Server, null);
        }, ct);

    private Task<EditResult> RollbackGpoSecurityAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var changes = SecurityEntries(record.Before)
            .Select(e => new GpoSecurityChange(e.Section, e.Key, TypedValue.Decode(record.Before[EntryKey(e.Section, e.Key)]) as string))
            .ToList();
        return SetGpoSecurityAsync(t, record.TargetGuid, $"put back the security settings from before change {record.ChangeId}", _ => changes, dryRun, ct);
    }

    private async Task<SecurityTemplate> SecurityTemplateAsync(EditTarget t, Guid id, CancellationToken ct) =>
        SecurityTemplate.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, id, SecurityTemplatePath, ct).ConfigureAwait(false));

    /// <summary>The raw values of the given lines ("Section|Key" -> value, null when not configured).</summary>
    private static JsonObject SecuritySnapshot(SecurityTemplate template, IEnumerable<(string Section, string Key)> entries)
    {
        var snapshot = new JsonObject();
        foreach (var (section, key) in entries)
        {
            snapshot[EntryKey(section, key)] = TypedValue.Encode(template.Get(section, key));
        }

        return snapshot;
    }

    private static IReadOnlyList<(string Section, string Key)> SecurityEntries(JsonObject snapshot) =>
        snapshot.Select(kv => kv.Key.Split('|', 2)).Where(p => p.Length == 2).Select(p => (p[0], p[1])).ToList();

    private static string EntryKey(string section, string key) => section + "|" + key;
}
