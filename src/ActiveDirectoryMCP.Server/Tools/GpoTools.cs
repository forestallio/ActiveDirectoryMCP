using System.ComponentModel;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<GpoReportType>))]
public enum GpoReportType
{
    Xml,
    Html,
}

public sealed record GpoReportResult(string Gpo, string ReportType, string Report, string Server);

[McpServerToolType]
public sealed class GpoTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;
    private readonly ChangeStore _store;

    public GpoTools(AdContext ad, ChangeStore store)
    {
        _ad = ad;
        _store = store;
    }

    [McpServerTool(Name = "ad_list_gpo_backups", Title = "List GPO backups in a folder", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the GPO backups in a folder on this machine, newest first: backup ID, GPO name and GUID, domain, domain controller, backup time and comment, read from "
        + "each backup's bkupInfo.xml. The default folder is the server's own backup folder (ad_backup_gpo and the backups taken before GPO edits); any other folder, "
        + "for example an extracted Microsoft security baseline, can be given. The IDs are for ad_restore_gpo and ad_import_gpo_settings. Nothing is changed.")]
    public Task<ListResult<GpoBackupInfo>> ListGpoBackups(
        [Description("Folder that holds the backups. Default: the server's backup folder.")] string? path = null,
        [Description("Only backups of the GPO with this display name or GUID.")] string? gpo = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(() =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return Task.FromResult(_ad.Continue<GpoBackupInfo>(cursor));
        }

        var folder = string.IsNullOrWhiteSpace(path) ? GpoBackupCatalog.DefaultFolder(_store) : path.Trim();
        var backups = string.IsNullOrWhiteSpace(path) && !Directory.Exists(folder) ? [] : GpoBackupCatalog.List(folder);
        if (!string.IsNullOrWhiteSpace(gpo))
        {
            var filter = gpo.Trim();
            var byId = Guid.TryParse(filter.Trim('{', '}'), out var id);
            backups = backups.Where(b => byId ? b.GpoId == id : string.Equals(b.GpoName, filter, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        return Task.FromResult(_ad.Paginate(backups, pageSize, Environment.MachineName, $"Backups in {folder}."));
    });

    [McpServerTool(Name = "ad_list_gpos", Title = "List Group Policy Objects", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the Group Policy Objects of a domain (Get-GPO -All) with status, owner, versions, WMI filter and the domain/OU links (enabled, enforced) read from gPLink. "
        + "Site links are not included. Results come page by page.")]
    public Task<ListResult<AdRecord>> ListGpos(
        [Description(DomainText)] string? domain = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return _ad.Continue<AdRecord>(cursor);
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var gpos = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetGPO).Switch("All").With("Domain", target.DnsName).With("Server", target.Server), cancellationToken).ConfigureAwait(false);
        var linked = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", "(gPLink=*)").With("Properties", new[] { "gPLink" }).With("Server", target.Server),
            cancellationToken).ConfigureAwait(false);
        var links = linked
            .SelectMany(o => DirectoryNames.ParseGpLink(o.GetString("gPLink")).Select(l => (l, Target: o.GetString("DistinguishedName"))))
            .GroupBy(x => x.l.Guid)
            .ToDictionary(g => g.Key, g => g.Select(x => (object?)new AdRecord { ["Target"] = x.Target, ["Enabled"] = x.l.Enabled, ["Enforced"] = x.l.Enforced }).ToList());
        foreach (var gpo in gpos)
        {
            gpo["Links"] = gpo.GetGuid("Id") is { } id && links.TryGetValue(id, out var l) ? l : new List<object?>();
        }

        var ordered = gpos.OrderBy(g => g.GetString("DisplayName"), StringComparer.OrdinalIgnoreCase).ToList();
        return _ad.Paginate<AdRecord>(ordered, pageSize, target.Server);
    });

    [McpServerTool(Name = "ad_get_gpo_report", Title = "Group Policy report", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the settings report of one Group Policy Object (Get-GPOReport), XML by default. The report contains every configured setting and can be large.")]
    public Task<GpoReportResult> GetGpoReport(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Report format.")] GpoReportType reportType = GpoReportType.Xml,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (string.IsNullOrWhiteSpace(gpo))
        {
            throw new ArgumentException("gpo is empty.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var command = AdCommand.Create(AdCmdlets.GetGPOReport).With("ReportType", reportType.ToString()).With("Domain", target.DnsName).With("Server", target.Server);
        command = Guid.TryParse(gpo.Trim('{', '}', ' '), out var guid) ? command.With("Guid", guid) : command.With("Name", gpo.Trim());
        var rows = await _ad.RunAsync(command, cancellationToken).ConfigureAwait(false);
        var report = rows.Select(r => r.GetString("Value")).FirstOrDefault() ?? string.Empty;
        return new GpoReportResult(gpo, reportType.ToString(), report, target.Server);
    });

    [McpServerTool(Name = "ad_get_gpo", Title = "Get one Group Policy Object", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns one GPO (Get-GPO) with its status, user and computer versions and WMI filter, where it is linked in the domain (link order, enabled, enforced) "
        + "and its permissions (Get-GPPermission: trustee, permission level such as GpoApply or GpoEdit, denied). Settings: ad_get_gpo_report or ad_get_gpo_registry_value.")]
    public Task<GpoDetailResult> GetGpo(
        [Description("GPO display name or GUID.")] string gpo,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var row = await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(row);
        var links = await GpoLookup.LinksAsync(_ad, target, target.Server, id, cancellationToken).ConfigureAwait(false);
        var permissions = await GpoLookup.PermissionsAsync(_ad, target, target.Server, id, cancellationToken).ConfigureAwait(false);
        return new GpoDetailResult(row, links, permissions, target.DnsName, target.Server);
    });

    [McpServerTool(Name = "ad_get_gpo_inheritance", Title = "GPOs that apply to an OU or domain", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the Group Policy inheritance of an OU or domain (Get-GPInheritance): whether inheritance is blocked, the GPOs linked directly to it, "
        + "and every GPO that applies to objects in it, in precedence order (1 wins), with the container each link comes from. Site-linked GPOs are not included.")]
    public Task<GpoInheritanceResult> GetGpoInheritance(
        [Description("Distinguished name of the OU or of the domain, for example OU=Workstations,DC=corp,DC=example.")] string target,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var domainTarget = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var som = await GpoLookup.InheritanceAsync(_ad, domainTarget, domainTarget.Server, target, cancellationToken).ConfigureAwait(false);
        return new GpoInheritanceResult(
            som.GetString("Path") ?? target,
            som.GetBoolean("GpoInheritanceBlocked") ?? false,
            LinkRecords(som, "GpoLinks"),
            LinkRecords(som, "InheritedGpoLinks"),
            domainTarget.Server);
    });

    [McpServerTool(Name = "ad_get_gpo_registry_value", Title = "Registry-based setting in a GPO", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns registry-based policy settings (Administrative Templates) configured in a GPO under a key (Get-GPRegistryValue): value name, state "
        + "(Set, or Delete when the policy deletes the value on clients), type and value. HKLM keys are Computer Configuration, HKCU keys User Configuration. "
        + "An empty list means the value or key is not configured in this GPO.")]
    public Task<GpoRegistryResult> GetGpoRegistryValue(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Registry key, for example HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU.")] string key,
        [Description("Value name. Default: every value directly under the key.")] string? valueName = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var row = await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(row);
        var normalized = Edit.EditEngine.NormalizeRegistryKey(key);
        var command = GpoLookup.Command(AdCmdlets.GetGPRegistryValue, target, target.Server).With("Guid", id).With("Key", normalized);
        if (!string.IsNullOrWhiteSpace(valueName))
        {
            command.With("ValueName", valueName);
        }

        IReadOnlyList<AdRecord> rows;
        try
        {
            rows = await _ad.RunAsync(command, cancellationToken).ConfigureAwait(false);
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            rows = [];
        }

        var values = rows
            .Where(r => !string.IsNullOrEmpty(r.GetString("ValueName")))
            .Select(r => new AdRecord
            {
                ["valueName"] = r.GetString("ValueName"),
                ["policyState"] = r.GetString("PolicyState"),
                ["type"] = r.GetString("Type"),
                ["value"] = r.TryGetValue("Value", out var v) ? v : null,
                ["fullKeyPath"] = r.GetString("FullKeyPath"),
            })
            .ToList();
        return new GpoRegistryResult(row.GetString("DisplayName") ?? gpo, id, normalized, values, target.Server,
            values.Count == 0 ? "Not configured in this GPO." : null);
    });

    private static List<AdRecord> LinkRecords(AdRecord som, string property) =>
        (som.TryGetValue(property, out var value) && value is System.Collections.IEnumerable items and not string ? items.OfType<AdRecord>() : [])
            .Select(l => new AdRecord
            {
                ["order"] = l.GetInt64("Order"),
                ["gpo"] = l.GetString("DisplayName"),
                ["gpoId"] = l.GetGuid("GpoId"),
                ["enabled"] = l.GetBoolean("Enabled"),
                ["enforced"] = l.GetBoolean("Enforced"),
                ["linkedTo"] = l.GetString("Target"),
            })
            .ToList();
}

public sealed record GpoDetailResult(AdRecord Gpo, IReadOnlyList<GpoLinkInfo> Links, IReadOnlyList<AdRecord> Permissions, string Domain, string Server);

public sealed record GpoInheritanceResult(string Target, bool Blocked, IReadOnlyList<AdRecord> Links, IReadOnlyList<AdRecord> InheritedLinks, string Server);

public sealed record GpoRegistryResult(string Gpo, Guid GpoId, string Key, IReadOnlyList<AdRecord> Values, string Server, string? Note);
