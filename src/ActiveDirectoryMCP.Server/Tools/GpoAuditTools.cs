using System.ComponentModel;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

/// <summary>A subcategory of a GPO's Advanced Audit Policy; Setting is null when the GPO does not configure it.</summary>
public sealed record GpoAuditSetting(string Category, string Subcategory, Guid Guid, string? Setting, string? Inclusion, string? Value);

public sealed record GpoAuditPolicyResult(string Gpo, Guid GpoId, string Path, bool Configured, IReadOnlyList<GpoAuditSetting> Settings, IReadOnlyList<string> OtherLines, string Server);

[McpServerToolType]
public sealed class GpoAuditTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;
    private readonly IGpoFiles _files;

    public GpoAuditTools(AdContext ad, IGpoFiles files)
    {
        _ad = ad;
        _files = files;
    }

    [McpServerTool(Name = "ad_get_gpo_audit_policy", Title = "GPO advanced audit policy", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the Advanced Audit Policy a GPO configures (Security Settings > Advanced Audit Policy Configuration), read from its audit.csv on the domain "
        + "controller: each configured subcategory with its category, GUID and setting (NoAuditing, Success, Failure, SuccessAndFailure), and other lines of the file "
        + "(audit options, global object access auditing) as written. includeNotConfigured=true lists every subcategory, the ones the GPO does not configure with "
        + "setting null: these are the names ad_set_gpo_audit_policy takes.")]
    public Task<GpoAuditPolicyResult> GetGpoAuditPolicy(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("true: also list the subcategories the GPO does not configure.")] bool includeNotConfigured = false,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var row = await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(row);
        var csv = AuditCsv.Parse(await _files.ReadTextAsync(target.Server, target.DnsName, id, EditEngine.AuditPolicyPath, cancellationToken).ConfigureAwait(false));
        return Describe(csv, row.GetString("DisplayName") ?? gpo, id, GpoFiles.PathOf(target.Server, target.DnsName, id, EditEngine.AuditPolicyPath), includeNotConfigured, target.Server);
    });

    internal static GpoAuditPolicyResult Describe(AuditCsv csv, string gpo, Guid id, string path, bool includeNotConfigured, string server)
    {
        var rows = csv.Rows;
        var settings = rows.Select(r =>
        {
            var known = AuditSubcategories.TryGet(r.Guid);
            var setting = AuditCsv.SettingOf(r);
            return new GpoAuditSetting(known?.Category ?? string.Empty, known?.Name ?? r.Subcategory, r.Guid, setting?.ToString(), r.Inclusion, r.SettingValue);
        }).ToList();
        if (includeNotConfigured)
        {
            var configured = rows.Select(r => r.Guid).ToHashSet();
            settings.AddRange(AuditSubcategories.All.Where(s => !configured.Contains(s.Guid)).Select(s => new GpoAuditSetting(s.Category, s.Name, s.Guid, null, null, null)));
        }

        return new GpoAuditPolicyResult(gpo, id, path, csv.HasSettings, settings, csv.OtherLines, server);
    }
}
