using System.Text;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// Advanced Audit Policy of a GPO, one subcategory at a time (PLAN §2 #30, B2): audit.csv on the pinned DC, then the GPO editor's Save raises the version
/// and registers the audit extension. The record holds the subcategory's line before and after; rolling back writes the line from before (or removes it).
/// </summary>
public sealed partial class EditEngine
{
    internal const string AuditPolicyPath = @"Machine\Microsoft\Windows NT\Audit\audit.csv";

    /// <summary>The Audit Policy Configuration client-side extension and its snap-in, as gPCMachineExtensionNames lists them (lab GPOs, 2026-11-29).</summary>
    internal static readonly Guid AuditExtension = new("F3CCC681-B74C-4060-9F26-CD84525DCA2A");
    internal static readonly Guid AuditSnapin = new("0F3F3735-573D-9804-99E4-AB2A69BA5FD4");

    /// <summary>Sets a subcategory (null: not configured).</summary>
    public Task<EditResult> SetGpoAuditAsync(EditTarget t, Guid id, AuditSubcategory subcategory, AuditSetting? setting, bool dryRun, CancellationToken ct) =>
        SetGpoAuditLineAsync(t, id, subcategory, setting is { } s ? AuditCsv.LineFor(subcategory, s) : null,
            setting is { } v ? $"set {subcategory.GpoName} to {AuditSubcategories.Inclusion(v)}" : $"make {subcategory.GpoName} not configured", dryRun, ct);

    private Task<EditResult> SetGpoAuditLineAsync(EditTarget t, Guid id, AuditSubcategory subcategory, string? line, string what, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var name = await GpoNameAsync(t, id, ct).ConfigureAwait(false);
            var csv = AuditCsv.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, id, AuditPolicyPath, ct).ConfigureAwait(false));
            var beforeLine = csv.Line(subcategory.Guid);
            var before = AuditSnapshot(subcategory, beforeLine);
            csv.SetLine(subcategory.Guid, line);
            var intended = AuditSnapshot(subcategory, csv.Line(subcategory.Guid));
            if (string.Equals(beforeLine, csv.Line(subcategory.Guid), StringComparison.Ordinal))
            {
                return new EditResult(null, dryRun, ChangeOperations.GpoAudit, Label(name, id), id, Display(before), Display(before), true,
                    $"Nothing to change: {subcategory.GpoName} is already so in the GPO.", t.Server, null);
            }

            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.GpoAudit, Label(name, id), id, Display(before), Display(intended), true,
                    $"Would {what} in '{name}': back up the GPO, write its audit.csv on {t.Server}, then raise the GPO version.", t.Server, null);
            }

            var backup = await BackupCoreAsync(t, id, "ActiveDirectoryMCP: before an audit policy change", ct).ConfigureAwait(false);
            if (csv.HasSettings)
            {
                await _gpoFiles.WriteTextAsync(t.Server, t.Domain.DnsName, id, AuditPolicyPath, csv.Format(), new UTF8Encoding(false), ct).ConfigureAwait(false);
            }
            else
            {
                await _gpoFiles.DeleteAsync(t.Server, t.Domain.DnsName, id, AuditPolicyPath, ct).ConfigureAwait(false);
            }

            await _gpoFiles.SaveAsync(t.Server, t.Domain.DistinguishedName, id, machine: true, add: csv.HasSettings, AuditExtension, AuditSnapin, ct).ConfigureAwait(false);
            var afterLine = AuditCsv.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, id, AuditPolicyPath, ct).ConfigureAwait(false)).Line(subcategory.Guid);
            var after = AuditSnapshot(subcategory, afterLine);
            var details = new JsonObject
            {
                ["what"] = what,
                ["subcategory"] = subcategory.Guid.ToString(),
                ["subcategoryName"] = subcategory.GpoName,
                ["beforeLine"] = beforeLine,
                ["afterLine"] = afterLine,
                ["backupId"] = backup.BackupId.ToString(),
                ["backupPath"] = GpoBackupFolder,
            };
            var record = Save(t, ChangeOperations.GpoAudit, id, GpoLookup.GpcDn(t.Domain, id), "groupPolicyContainer", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.GpoAudit, Label(name, id), id, Display(before), Display(after), true,
                $"Done: {what}. Backup {backup.BackupId} was taken first. Computers apply it at their next Group Policy refresh.", t.Server, null);
        }, ct);

    private Task<EditResult> RollbackGpoAuditAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var d = record.Details;
        var subcategory = SubcategoryOf(d);
        return SetGpoAuditLineAsync(t, record.TargetGuid, subcategory, d["beforeLine"]?.GetValue<string>(),
            $"put back {subcategory.GpoName} as it was before change {record.ChangeId}", dryRun, ct);
    }

    private async Task<IReadOnlyList<string>> CheckGpoAuditAsync(EditTarget t, ChangeRecord record, CancellationToken ct)
    {
        var d = record.Details;
        var subcategory = SubcategoryOf(d);
        var now = AuditCsv.Parse(await _gpoFiles.ReadTextAsync(t.Server, t.Domain.DnsName, record.TargetGuid, AuditPolicyPath, ct).ConfigureAwait(false)).Line(subcategory.Guid);
        var expected = d["afterLine"]?.GetValue<string>();
        return string.Equals(now, expected, StringComparison.Ordinal) ? [] : [$"{subcategory.GpoName} is now '{now ?? "not configured"}', the change left '{expected ?? "not configured"}'"];
    }

    private static AuditSubcategory SubcategoryOf(JsonObject details)
    {
        var guid = Guid.Parse(details["subcategory"]!.GetValue<string>());
        var name = details["subcategoryName"]?.GetValue<string>() ?? guid.ToString();
        return AuditSubcategories.TryGet(guid) ?? new AuditSubcategory(guid, string.Empty, name, name);
    }

    private static JsonObject AuditSnapshot(AuditSubcategory subcategory, string? line)
    {
        var row = line is null ? null : AuditCsv.Parse(line).Rows.FirstOrDefault();
        return new JsonObject { [subcategory.GpoName] = TypedValue.Encode(row is null ? null : row.Inclusion.Length > 0 ? row.Inclusion : row.SettingValue) };
    }
}
