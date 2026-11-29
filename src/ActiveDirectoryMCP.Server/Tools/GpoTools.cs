using System.ComponentModel;
using System.Text.Json.Serialization;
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
    private const string DomainText = "DNS name of the domain. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;

    public GpoTools(AdContext ad) => _ad = ad;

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
}
