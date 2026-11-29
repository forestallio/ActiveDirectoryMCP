using System.Globalization;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Dns;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<DnsRecordType>))]
public enum DnsRecordType
{
    A,
    AAAA,
    CNAME,
    PTR,
    MX,
    SRV,
    TXT,
}

[JsonConverter(typeof(JsonStringEnumConverter<DnsReplicationScope>))]
public enum DnsReplicationScope
{
    Domain,
    Forest,
    Legacy,
}

[JsonConverter(typeof(JsonStringEnumConverter<DnsDynamicUpdate>))]
public enum DnsDynamicUpdate
{
    Secure,
    NonsecureAndSecure,
    None,
}

/// <summary>DNS edit tools (DnsServer module). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class DnsEditTools
{
    private const string DryRunText = "true: only validate and show the current and intended records; nothing is written and nothing is recorded.";
    private const string NameText = "Record name relative to the zone ('@' for the zone itself), or a full name in the zone.";
    private const string IpText = "A, AAAA: the IPv4 or IPv6 address.";
    private const string HostText = "CNAME: the target name; PTR: the host name; MX: the mail server; SRV: the target host.";
    private const string TtlText = "TTL in seconds. Default: the zone's default TTL.";
    private const string Recorded = " The records of the name and type before and after are recorded (changeId in the result); ad_rollback_change undoes exactly this change "
        + "(removes the records it added, adds back the records it removed) and keeps other records of the name.";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;

    public DnsEditTools(AdContext ad, EditEngine engine)
    {
        _ad = ad;
        _engine = engine;
    }

    [McpServerTool(Name = "ad_add_dns_record", Title = "Add a DNS record", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Adds a static resource record to a zone (Add-DnsServerResourceRecord): A, AAAA, CNAME, PTR, MX, SRV or TXT. The other records of the name stay. "
        + "Fields per type: A/AAAA ipAddress; CNAME/PTR hostName; MX hostName + preference; SRV hostName + priority + weight + port; TXT text." + Recorded)]
    public Task<EditResult> AddDnsRecord(
        [Description(DnsTools.ZoneText)] string zone,
        [Description(NameText)] string name,
        [Description("Record type.")] DnsRecordType type,
        [Description(IpText)] string? ipAddress = null,
        [Description(HostText)] string? hostName = null,
        [Description("MX: preference (lower is preferred).")] int? preference = null,
        [Description("SRV: priority.")] int? priority = null,
        [Description("SRV: weight.")] int? weight = null,
        [Description("SRV: port.")] int? port = null,
        [Description("TXT: the text.")] string? text = null,
        [Description(TtlText)] int? ttlSeconds = null,
        [Description(DnsTools.DomainText)] string? domain = null,
        [Description(DnsTools.ServerText)] string? dnsServer = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(zone, name, type, domain, dnsServer, "ad_add_dns_record", (t, z, n, ty) =>
    {
        var record = DnsRecordValue.Create(ty, ipAddress, hostName, preference, priority, weight, port, text, Ttl(ttlSeconds));
        return _engine.SetDnsRecordsAsync(t, t.Server, z, n, ty, current =>
        {
            var same = current.FirstOrDefault(c => c.SameData(record));
            if (same is not null && !same.SameAs(record))
            {
                throw new ArgumentException($"{EditEngine.DnsLabel(z, n, ty)} already has {record.Data} with TTL {same.TtlSeconds} s. Use ad_set_dns_record to change the TTL.");
            }

            return ([.. current.Where(c => !c.SameData(record)), same ?? record], $"add {ty} {record.Data} to {EditEngine.DnsLabel(z, n, ty)}");
        }, dryRun, cancellationToken);
    }, cancellationToken);

    [McpServerTool(Name = "ad_remove_dns_record", Title = "Remove DNS records", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Removes the records of one name and type that match the given fields (Remove-DnsServerResourceRecord), for example one A record by its ipAddress or "
        + "one MX record by its hostName, or every record of that name and type with all=true. Fields that are not given are not compared." + Recorded)]
    public Task<EditResult> RemoveDnsRecord(
        [Description(DnsTools.ZoneText)] string zone,
        [Description(NameText)] string name,
        [Description("Record type.")] DnsRecordType type,
        [Description(IpText)] string? ipAddress = null,
        [Description(HostText)] string? hostName = null,
        [Description("MX: preference.")] int? preference = null,
        [Description("SRV: priority.")] int? priority = null,
        [Description("SRV: weight.")] int? weight = null,
        [Description("SRV: port.")] int? port = null,
        [Description("TXT: the text.")] string? text = null,
        [Description("true: remove every record of this name and type; the data fields are then ignored.")] bool all = false,
        [Description(DnsTools.DomainText)] string? domain = null,
        [Description(DnsTools.ServerText)] string? dnsServer = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(zone, name, type, domain, dnsServer, "ad_remove_dns_record", (t, z, n, ty) =>
        _engine.SetDnsRecordsAsync(t, t.Server, z, n, ty, current =>
        {
            var label = EditEngine.DnsLabel(z, n, ty);
            if (all)
            {
                return current.Count == 0
                    ? throw new ArgumentException($"{label} has no records.")
                    : ([], $"remove the {current.Count} record(s) of {label}");
            }

            var matched = current.Where(c => c.Matches(ipAddress, hostName, preference, priority, weight, port, text)).ToList();
            if (matched.Count == 0)
            {
                throw new ArgumentException($"No record of {label} matches. Current records: {(current.Count == 0 ? "none" : string.Join(", ", current.Select(c => c.Data)))}.");
            }

            return ([.. current.Except(matched)], $"remove {string.Join(", ", matched.Select(m => m.Data))} from {label}");
        }, dryRun, cancellationToken), cancellationToken);

    [McpServerTool(Name = "ad_set_dns_record", Title = "Replace the DNS records of a name", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Makes the given record the only record of its name and type: the other records of that name and type are removed and the given one is added, "
        + "or kept when it already exists (its TTL is changed when ttlSeconds is given). Use it to change the address of a host, retarget a CNAME or change a TTL. "
        + "Fields per type as in ad_add_dns_record." + Recorded)]
    public Task<EditResult> SetDnsRecord(
        [Description(DnsTools.ZoneText)] string zone,
        [Description(NameText)] string name,
        [Description("Record type.")] DnsRecordType type,
        [Description(IpText)] string? ipAddress = null,
        [Description(HostText)] string? hostName = null,
        [Description("MX: preference (lower is preferred).")] int? preference = null,
        [Description("SRV: priority.")] int? priority = null,
        [Description("SRV: weight.")] int? weight = null,
        [Description("SRV: port.")] int? port = null,
        [Description("TXT: the text.")] string? text = null,
        [Description(TtlText + " An existing record with the same data keeps its TTL when this is not given.")] int? ttlSeconds = null,
        [Description(DnsTools.DomainText)] string? domain = null,
        [Description(DnsTools.ServerText)] string? dnsServer = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(zone, name, type, domain, dnsServer, "ad_set_dns_record", (t, z, n, ty) =>
    {
        var record = DnsRecordValue.Create(ty, ipAddress, hostName, preference, priority, weight, port, text, Ttl(ttlSeconds));
        return _engine.SetDnsRecordsAsync(t, t.Server, z, n, ty, current =>
        {
            var keep = ttlSeconds is null ? current.FirstOrDefault(c => c.SameData(record)) : null;
            return ([keep ?? record], $"set {EditEngine.DnsLabel(z, n, ty)} to {record.Data}" + (ttlSeconds is { } s ? $" with TTL {s} s" : string.Empty));
        }, dryRun, cancellationToken);
    }, cancellationToken);

    [McpServerTool(Name = "ad_create_dns_zone", Title = "Create an AD-integrated DNS zone", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates an AD-integrated primary zone (Add-DnsServerPrimaryZone): a forward zone by name, or a reverse lookup zone from a network ID such as 10.1.2.0/24. "
        + "The change is recorded; ad_rollback_change deletes the zone again if no records were added to it.")]
    public Task<EditResult> CreateDnsZone(
        [Description("Zone name, for example lab.corp.example. Give this or networkId.")] string? name = null,
        [Description("Network ID for a reverse lookup zone, for example 10.1.2.0/24 or 2001:db8::/64. Give this or name.")] string? networkId = null,
        [Description("Replication scope: Domain (every DNS server DC of the domain), Forest (of the forest) or Legacy (every DC of the domain, domain partition).")]
        DnsReplicationScope replicationScope = DnsReplicationScope.Domain,
        [Description("Dynamic updates: Secure (only authenticated clients), NonsecureAndSecure or None.")] DnsDynamicUpdate dynamicUpdate = DnsDynamicUpdate.Secure,
        [Description(DnsTools.DomainText)] string? domain = null,
        [Description(DnsTools.ServerText)] string? dnsServer = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (string.IsNullOrWhiteSpace(name) == string.IsNullOrWhiteSpace(networkId))
        {
            throw new ArgumentException("Give either name or networkId.");
        }

        var zone = string.IsNullOrWhiteSpace(name) ? null : DnsNames.Zone(name);
        var network = string.IsNullOrWhiteSpace(networkId) ? null : NetworkId(networkId);
        var t = await TargetAsync(domain, dnsServer, "ad_create_dns_zone", cancellationToken).ConfigureAwait(false);
        return await _engine.CreateDnsZoneAsync(t, t.Server, zone, network, replicationScope.ToString(), dynamicUpdate.ToString(), dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_delete_dns_zone", Title = "Delete a DNS zone", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Deletes a zone with all its records (Remove-DnsServerZone). For an AD-integrated primary zone with the AD Recycle Bin enabled, the zone object and its "
        + "record objects are recorded, and ad_rollback_change brings the zone back from the Recycle Bin with the same records, timestamps and permissions.")]
    public Task<EditResult> DeleteDnsZone(
        [Description(DnsTools.ZoneText)] string zone,
        [Description(DnsTools.DomainText)] string? domain = null,
        [Description(DnsTools.ServerText)] string? dnsServer = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var z = DnsNames.Zone(zone);
        var t = await TargetAsync(domain, dnsServer, "ad_delete_dns_zone", cancellationToken).ConfigureAwait(false);
        return await _engine.DeleteDnsZoneAsync(t, t.Server, z, dryRun, cancellationToken).ConfigureAwait(false);
    });

    /// <summary>"10.1.2.0/24" with a valid address and prefix length, as Add-DnsServerPrimaryZone -NetworkId takes it.</summary>
    internal static string NetworkId(string value)
    {
        var parts = value.Trim().Split('/');
        var ip = parts.Length != 2 ? null
            : parts[0].Contains('.') ? DnsRecordValue.StrictIPv4(parts[0])
            : IPAddress.TryParse(parts[0], out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6 ? v6 : null;
        if (ip is null || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var length)
            || length < 1 || length > (ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
        {
            throw new ArgumentException($"networkId '{value}' is not an address with a prefix length, for example 10.1.2.0/24.");
        }

        // The address must be the network itself (no host bits), as Add-DnsServerPrimaryZone derives the zone name from it.
        var bytes = ip.GetAddressBytes();
        for (var bit = length; bit < bytes.Length * 8; bit++)
        {
            if ((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0)
            {
                throw new ArgumentException($"networkId '{value}' has host bits set; give the network address, for example {Network(bytes, length)}/{length}.");
            }
        }

        return $"{ip}/{length}";
    }

    private static IPAddress Network(byte[] bytes, int length)
    {
        var copy = (byte[])bytes.Clone();
        for (var bit = length; bit < copy.Length * 8; bit++)
        {
            copy[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        }

        return new IPAddress(copy);
    }

    private static int Ttl(int? ttlSeconds) =>
        ttlSeconds is { } s ? s >= 1 ? s : throw new ArgumentException("ttlSeconds must be 1 or more; leave it out for the zone default.") : 0;

    private Task<EditResult> Run(string zone, string name, DnsRecordType type, string? domain, string? dnsServer, string tool,
        Func<EditTarget, string, string, string, Task<EditResult>> action, CancellationToken cancellationToken) =>
        ToolRunner.RunAsync(async () =>
        {
            var z = DnsNames.Zone(zone);
            var n = DnsNames.Relative(name, z);
            var t = await TargetAsync(domain, dnsServer, tool, cancellationToken).ConfigureAwait(false);
            return await action(t, z, n, type.ToString()).ConfigureAwait(false);
        });

    private async Task<EditTarget> TargetAsync(string? domain, string? dnsServer, string tool, CancellationToken ct)
    {
        var target = await _ad.Domains.ResolveAsync(domain, ct).ConfigureAwait(false);
        return new EditTarget(target, await DnsTools.DnsServerAsync(_ad, target, dnsServer, ct).ConfigureAwait(false), tool);
    }
}
