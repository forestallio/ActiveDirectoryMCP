using System.ComponentModel;
using System.Globalization;
using ActiveDirectoryMCP.Core.Dns;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

public sealed record DnsZoneListResult(string Server, IReadOnlyList<AdRecord> Zones, string? Note);

/// <summary>DNS zones and records read from a DNS server (DnsServer module, CIM to the server): data only.</summary>
[McpServerToolType]
public sealed class DnsTools
{
    internal const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    internal const string ServerText = "DNS server to use: a domain controller of the domain (host name or short name) that runs the DNS Server role. Default: the domain's pinned domain controller.";
    internal const string ZoneText = "Zone name, for example corp.example or 10.in-addr.arpa.";
    private readonly AdContext _ad;

    public DnsTools(AdContext ad) => _ad = ad;

    [McpServerTool(Name = "ad_list_dns_zones", Title = "List DNS zones", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the zones of a DNS server (Get-DnsServerZone): type (Primary, Secondary, Stub, Forwarder), AD-integrated, replication scope "
        + "(Domain, Forest, Legacy, Custom) and directory partition, dynamic update setting, reverse lookup, auto-created, paused, signed and the zone's AD object.")]
    public Task<DnsZoneListResult> ListDnsZones(
        [Description(DomainText)] string? domain = null,
        [Description(ServerText)] string? dnsServer = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var server = await ServerAsync(domain, dnsServer, cancellationToken).ConfigureAwait(false);
        var zones = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerZone).With("ComputerName", server), cancellationToken).ConfigureAwait(false))
            .Select(ZoneRow)
            .OrderBy(z => z.GetBoolean("reverseLookup") == true)
            .ThenBy(z => z.GetString("zoneName"), StringComparer.OrdinalIgnoreCase)
            .ToList();
        return new DnsZoneListResult(server, zones, null);
    });

    [McpServerTool(Name = "ad_get_dns_records", Title = "Get DNS records", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the resource records of a zone (Get-DnsServerResourceRecord), or only those of one name and/or type: name relative to the zone, type, data, "
        + "TTL and the dynamic-registration timestamp (null for a static record). Results come page by page.")]
    public Task<ListResult<AdRecord>> GetDnsRecords(
        [Description(ZoneText)] string zone,
        [Description("Record name relative to the zone ('@' for the zone itself) or a full name in the zone. Default: every name.")] string? name = null,
        [Description("Record type, for example A, AAAA, CNAME, MX, NS, PTR, SRV, SOA or TXT. Default: every type.")] string? type = null,
        [Description(DomainText)] string? domain = null,
        [Description(ServerText)] string? dnsServer = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return _ad.Continue<AdRecord>(cursor);
        }

        var z = DnsNames.Zone(zone);
        var relative = string.IsNullOrWhiteSpace(name) ? null : DnsNames.Relative(name, z);
        var server = await ServerAsync(domain, dnsServer, cancellationToken).ConfigureAwait(false);
        var command = AdCommand.Create(AdCmdlets.GetDnsServerResourceRecord).With("ZoneName", z).With("Name", relative)
            .With("RRType", string.IsNullOrWhiteSpace(type) ? null : type.Trim().ToUpperInvariant()).With("ComputerName", server);
        IReadOnlyList<AdRecord> rows;
        try
        {
            rows = await _ad.RunAsync(command, cancellationToken).ConfigureAwait(false);
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound && relative is not null)
        {
            // A missing name is not an error; a missing zone is.
            if (!await ZoneExistsAsync(server, z, cancellationToken).ConfigureAwait(false))
            {
                throw;
            }

            rows = [];
        }

        var records = rows.Where(r => relative is null || DnsNames.IsNode(r, relative)).Select(r => RecordRow(r, z)).ToList();
        return _ad.Paginate<AdRecord>(records, pageSize, server);
    });

    [McpServerTool(Name = "ad_find_dns_records", Title = "Find DNS records by name or data", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Searches the records of every primary and secondary zone of a DNS server (or of one zone) whose full name or data contains the given text, "
        + "case-insensitive: for example an IP address, to find the A and PTR records that point to it, or a host name, to find the CNAME, MX and SRV records "
        + "that target it. Auto-created zones are skipped. Every record of every zone is read, so this can take a while on large servers.")]
    public Task<ListResult<AdRecord>> FindDnsRecords(
        [Description("Text to look for in the record's full name or data.")] string text,
        [Description("Record type to limit the search to. Default: every type.")] string? type = null,
        [Description("Zone to limit the search to. Default: every zone.")] string? zone = null,
        [Description(DomainText)] string? domain = null,
        [Description(ServerText)] string? dnsServer = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return _ad.Continue<AdRecord>(cursor);
        }

        var needle = (text ?? string.Empty).Trim().TrimEnd('.');
        if (needle.Length == 0)
        {
            throw new ArgumentException("text is empty.");
        }

        var server = await ServerAsync(domain, dnsServer, cancellationToken).ConfigureAwait(false);
        var zones = string.IsNullOrWhiteSpace(zone)
            ? (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerZone).With("ComputerName", server), cancellationToken).ConfigureAwait(false))
                .Where(z => z.GetBoolean("IsAutoCreated") != true && z.GetString("ZoneType") is "Primary" or "Secondary")
                .Select(z => z.GetString("ZoneName")).OfType<string>().ToList()
            : [DnsNames.Zone(zone)];
        var rrType = string.IsNullOrWhiteSpace(type) ? null : type.Trim().ToUpperInvariant();
        var found = new List<AdRecord>();
        var skipped = new List<string>();
        foreach (var z in zones)
        {
            IReadOnlyList<AdRecord> rows;
            try
            {
                rows = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerResourceRecord).With("ZoneName", z).With("RRType", rrType).With("ComputerName", server), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (AdCommandException ex) when (ex.Kind is not (AdErrorKind.Timeout or AdErrorKind.ModuleMissing))
            {
                skipped.Add($"{z} ({ex.Message})");
                continue;
            }

            found.AddRange(rows.Select(r => RecordRow(r, z)).Where(r =>
                (r.GetString("fqdn")?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false)
                || (r.GetString("data")?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false)));
        }

        return _ad.Paginate<AdRecord>(found, pageSize, server, skipped.Count == 0 ? null : $"Zones not read: {string.Join("; ", skipped)}.");
    });

    internal static AdRecord ZoneRow(AdRecord z) => new()
    {
        ["zoneName"] = z.GetString("ZoneName"),
        ["zoneType"] = z.GetString("ZoneType"),
        ["adIntegrated"] = z.GetBoolean("IsDsIntegrated") ?? false,
        ["replicationScope"] = z.GetString("ReplicationScope"),
        ["directoryPartition"] = z.GetString("DirectoryPartitionName"),
        ["dynamicUpdate"] = z.GetString("DynamicUpdate"),
        ["reverseLookup"] = z.GetBoolean("IsReverseLookupZone") ?? false,
        ["autoCreated"] = z.GetBoolean("IsAutoCreated") ?? false,
        ["paused"] = z.GetBoolean("IsPaused") ?? false,
        ["shutdown"] = z.GetBoolean("IsShutdown") ?? false,
        ["signed"] = z.GetBoolean("IsSigned") ?? false,
        ["zoneFile"] = z.GetString("ZoneFile") is { Length: > 0 } f ? f : null,
        ["distinguishedName"] = z.GetString("DistinguishedName") is { Length: > 0 } dn ? dn : null,
    };

    /// <summary>One record as the read tools return it. Data is the canonical text of the edit tools for A, AAAA, CNAME, PTR, MX, SRV and TXT.</summary>
    internal static AdRecord RecordRow(AdRecord r, string zone)
    {
        var name = r.GetString("HostName") ?? "@";
        var fields = r.TryGetValue("RecordData", out var d) && d is AdRecord data ? data : new AdRecord();
        var value = DnsRecordValue.FromRecord(r);
        var ttl = TimeSpan.TryParse(r.GetString("TimeToLive"), CultureInfo.InvariantCulture, out var span) ? (int?)span.TotalSeconds : null;
        var timestamp = r.TryGetValue("Timestamp", out var ts) ? ts : null;
        return new AdRecord
        {
            ["zone"] = zone,
            ["name"] = name,
            ["fqdn"] = DnsNames.Fqdn(name, zone),
            ["type"] = r.GetString("RecordType"),
            ["data"] = value?.Data ?? string.Join(" ", fields.Where(f => f.Value is not null).Select(f => $"{f.Key}={Text(f.Value)}")),
            ["ttlSeconds"] = ttl,
            ["timestamp"] = timestamp,
            ["static"] = timestamp is null,
        };
    }

    private static string Text(object? value) => value switch
    {
        IEnumerable<object?> list when value is not string => string.Join(",", list.Select(Text)),
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => value?.ToString() ?? string.Empty,
    };

    private async Task<string> ServerAsync(string? domain, string? dnsServer, CancellationToken ct) =>
        await DnsServerAsync(_ad, await _ad.Domains.ResolveAsync(domain, ct).ConfigureAwait(false), dnsServer, ct).ConfigureAwait(false);

    /// <summary>
    /// The DNS server to use: the domain's pinned DC, or the given one if it is a domain controller of that domain (PLAN §2 #27 A), so a tool argument
    /// cannot send the administrator's credentials to another host.
    /// </summary>
    internal static async Task<string> DnsServerAsync(AdContext ad, ActiveDirectoryMCP.Core.Directory.DomainTarget target, string? dnsServer, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(dnsServer))
        {
            return target.Server;
        }

        var wanted = dnsServer.Trim().TrimEnd('.');
        var hosts = (await ad.RunAsync(AdCommand.Create(AdCmdlets.GetADDomainController).With("Filter", "*").With("Server", target.Server), ct).ConfigureAwait(false))
            .Select(d => d.GetString("HostName")).OfType<string>().ToList();
        return hosts.FirstOrDefault(h => string.Equals(h, wanted, StringComparison.OrdinalIgnoreCase) || string.Equals(h.Split('.')[0], wanted, StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException($"dnsServer '{dnsServer}' is not a domain controller of {target.DnsName} ({string.Join(", ", hosts)}).");
    }

    private async Task<bool> ZoneExistsAsync(string server, string zone, CancellationToken ct)
    {
        try
        {
            await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerZone).With("Name", zone).With("ComputerName", server), ct).ConfigureAwait(false);
            return true;
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            return false;
        }
    }
}
