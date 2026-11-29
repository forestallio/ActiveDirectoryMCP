using System.Management.Automation;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Dns;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.PowerShell;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Tests;

/// <summary>
/// In-memory DnsServer cmdlets plus the AD objects behind AD-integrated zones. Like the real server, Get-DnsServerResourceRecord -Name also returns the
/// records of leaf child nodes with a HostName relative to the queried node, and a missing name is ObjectNotFound while a missing type is not.
/// </summary>
internal sealed class FakeDnsServer
{
    private const string Ttl = "01:00:00";

    public Dictionary<string, Zone> Zones { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<Guid, Zone> Deleted { get; } = [];

    public List<AdCommand> Commands { get; } = [];

    public bool RecycleBin { get; set; } = true;

    /// <summary>An A record address the server refuses to add (to test a change that stops halfway).</summary>
    public string? RejectIp { get; set; }

    public Zone AddZone(string name)
    {
        var zone = new Zone(name);
        zone.Rows.Add(new Row("@", "SOA", new AdRecord { ["PrimaryServer"] = "dc1.corp.example." }, Ttl, null));
        zone.Rows.Add(new Row("@", "NS", new AdRecord { ["NameServer"] = "dc1.corp.example." }, Ttl, null));
        Zones[name] = zone;
        return zone;
    }

    public IReadOnlyList<AdRecord> Handle(AdCommand command)
    {
        Commands.Add(command);
        string? P(string name) => command.GetParameter(name) as string;
        switch (command.Name)
        {
            case AdCmdlets.GetDnsServerZone:
                return P("Name") is { } zoneName
                    ? [ZoneInfo(Find(zoneName, command.Name))]
                    : Zones.Values.Select(ZoneInfo).ToList();
            case AdCmdlets.GetDnsServerResourceRecord:
                return Records(Find(P("ZoneName")!, command.Name), P("Name"), P("RRType"), command.Name);
            case AdCmdlets.AddDnsServerResourceRecord:
                if (RejectIp is not null && Equals(command.GetParameter("IPv4Address"), RejectIp))
                {
                    throw new AdCommandException(AdErrorKind.Other, command.Name, "Failed to create resource record.");
                }

                Add(Find(P("ZoneName")!, command.Name), command);
                return [];
            case AdCmdlets.RemoveDnsServerResourceRecord:
                var zone = Find(P("ZoneName")!, command.Name);
                var input = (AdRecord)command.GetParameter("InputObject")!;
                var row = zone.Rows.Single(r => r.Type == input.GetString("RecordType") && SameData(r.Data, (AdRecord)input["RecordData"]!)
                    && (r.Node == input.GetString("HostName") || input.GetString("DistinguishedName")!.StartsWith($"DC={r.Node},", StringComparison.Ordinal)));
                zone.Rows.Remove(row);
                return [];
            case AdCmdlets.AddDnsServerPrimaryZone:
                var name = P("Name") ?? ReverseName(P("NetworkId")!);
                if (Zones.ContainsKey(name))
                {
                    throw new AdCommandException(AdErrorKind.Other, command.Name, "The zone already exists.");
                }

                var back = Deleted.Values.FirstOrDefault(z => z.ObjectRestored && string.Equals(z.Name, name, StringComparison.OrdinalIgnoreCase));
                if (back is not null)
                {
                    // The DNS server loads the restored zone object with the record nodes that came back.
                    Deleted.Remove(back.Guid);
                    back.Rows.RemoveAll(r => !back.RestoredNodes.Contains(back.NodeGuid(r.Node)));
                    Zones[name] = back;
                    return [];
                }

                var created = AddZone(name);
                created.Scope = P("ReplicationScope") ?? "Domain";
                return [];
            case AdCmdlets.RemoveDnsServerZone:
                var removed = Find(P("Name")!, command.Name);
                Zones.Remove(removed.Name);
                Deleted[removed.Guid] = removed;
                return [];
            case AdCmdlets.GetADOptionalFeature:
                return [new AdRecord { ["EnabledScopes"] = RecycleBin ? new List<object?> { "CN=Partitions" } : new List<object?>() }];
            case AdCmdlets.GetADObject when command.HasSwitch("IncludeDeletedObjects"):
                var filter = P("LDAPFilter")!;
                return Deleted.Values.Where(z => filter.Contains(LdapFilter.EscapeBytes(z.Guid.ToByteArray()), StringComparison.Ordinal))
                    .Select(z => new AdRecord { ["ObjectGUID"] = z.Guid, ["isRecycled"] = false }).ToList();
            case AdCmdlets.GetADObject when P("SearchBase") is { } searchBase:
                var parent = Zones.Values.Single(z => string.Equals(z.Dn, searchBase, StringComparison.OrdinalIgnoreCase));
                return parent.Rows.Select(r => r.Node).Distinct().Select(n => new AdRecord { ["ObjectGUID"] = parent.NodeGuid(n) }).ToList();
            case AdCmdlets.GetADObject:
                var identity = P("Identity")!;
                var owner = Zones.Values.SingleOrDefault(z => string.Equals(z.Dn, identity, StringComparison.OrdinalIgnoreCase))
                    ?? throw new AdCommandException(AdErrorKind.NotFound, command.Name, "Cannot find an object with identity: " + identity);
                return [new AdRecord { ["ObjectGUID"] = owner.Guid, ["DistinguishedName"] = owner.Dn }];
            case AdCmdlets.RestoreADObject:
                var guid = Guid.Parse(P("Identity")!);
                if (Deleted.TryGetValue(guid, out var deletedZone))
                {
                    deletedZone.ObjectRestored = string.Equals(P("NewName"), deletedZone.Name, StringComparison.OrdinalIgnoreCase);
                    return [];
                }

                Deleted.Values.Single(z => z.NodeGuids.ContainsValue(guid)).RestoredNodes.Add(guid);
                return [];
            default:
                return [];
        }
    }

    public List<string> Data(string zone, string node, string type) =>
        Zones[zone].Rows.Where(r => r.Node == node && r.Type == type).Select(r => DnsRecordValue.FromRecord(Output(r, r.Node))!.Data).OrderBy(d => d, StringComparer.Ordinal).ToList();

    private Zone Find(string name, string command) =>
        Zones.TryGetValue(name, out var zone) ? zone : throw SerialRunspaceExecutor.Classify(command, null, $"The zone {name} was not found on server dc1.", ErrorCategory.ObjectNotFound);

    private static List<AdRecord> Records(Zone zone, string? name, string? type, string command)
    {
        IEnumerable<AdRecord> rows;
        if (name is null)
        {
            rows = zone.Rows.Select(r => Output(r, r.Node));
        }
        else
        {
            var own = zone.Rows.Where(r => string.Equals(r.Node, name, StringComparison.OrdinalIgnoreCase)).Select(r => Output(r, name)).ToList();
            var suffix = name == "@" ? string.Empty : "." + name;
            var children = zone.Rows
                .Where(r => r.Node != "@" && !string.Equals(r.Node, name, StringComparison.OrdinalIgnoreCase) && r.Node.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
                    && !r.Node[..^suffix.Length].Contains('.') && !zone.Rows.Any(o => o.Node.EndsWith("." + r.Node, StringComparison.OrdinalIgnoreCase)))
                .Select(r => Output(r, r.Node[..^suffix.Length]))
                .ToList();
            if (own.Count == 0 && children.Count == 0)
            {
                throw SerialRunspaceExecutor.Classify(command, null, $"Failed to get {name} record in {zone.Name} zone on dc1 server.", ErrorCategory.ObjectNotFound);
            }

            rows = own.Concat(children);
        }

        return rows.Where(r => type is null || r.GetString("RecordType") == type).ToList();
    }

    private static AdRecord Output(Row r, string hostName) => new()
    {
        ["HostName"] = hostName,
        ["RecordType"] = r.Type,
        ["RecordData"] = Copy(r.Data),
        ["TimeToLive"] = r.Ttl,
        ["Timestamp"] = r.Timestamp,
        ["DistinguishedName"] = $"DC={r.Node},DC=zone",
    };

    private static void Add(Zone zone, AdCommand c)
    {
        var (type, data) = c.HasSwitch("A") ? ("A", new AdRecord { ["IPv4Address"] = c.GetParameter("IPv4Address") })
            : c.HasSwitch("AAAA") ? ("AAAA", new AdRecord { ["IPv6Address"] = c.GetParameter("IPv6Address") })
            : c.HasSwitch("CName") ? ("CNAME", new AdRecord { ["HostNameAlias"] = c.GetParameter("HostNameAlias") })
            : c.HasSwitch("Ptr") ? ("PTR", new AdRecord { ["PtrDomainName"] = c.GetParameter("PtrDomainName") })
            : c.HasSwitch("MX") ? ("MX", new AdRecord { ["MailExchange"] = c.GetParameter("MailExchange"), ["Preference"] = Convert.ToInt64(c.GetParameter("Preference")) })
            : c.HasSwitch("Srv") ? ("SRV", new AdRecord
            {
                ["DomainName"] = c.GetParameter("DomainName"),
                ["Priority"] = Convert.ToInt64(c.GetParameter("Priority")),
                ["Weight"] = Convert.ToInt64(c.GetParameter("Weight")),
                ["Port"] = Convert.ToInt64(c.GetParameter("Port")),
            })
            : ("TXT", new AdRecord { ["DescriptiveText"] = c.GetParameter("DescriptiveText") });
        var node = (string)c.GetParameter("Name")!;
        if (zone.Rows.Any(r => r.Node == node && r.Type == type && SameData(r.Data, data)))
        {
            throw new AdCommandException(AdErrorKind.Other, c.Name, $"Failed to create resource record {node} in zone {zone.Name}.");
        }

        var ttl = c.GetParameter("TimeToLive") is TimeSpan span ? span.ToString() : Ttl;
        zone.Rows.Add(new Row(node, type, data, ttl, c.HasSwitch("AgeRecord") ? DateTime.UtcNow : null));
    }

    private static AdRecord Copy(AdRecord source)
    {
        var copy = new AdRecord();
        foreach (var (key, value) in source)
        {
            copy[key] = value;
        }

        return copy;
    }

    private static bool SameData(AdRecord a, AdRecord b) =>
        a.Count == b.Count && a.All(kv => b.TryGetValue(kv.Key, out var v) && string.Equals(Convert.ToString(kv.Value), Convert.ToString(v), StringComparison.OrdinalIgnoreCase));

    private static AdRecord ZoneInfo(Zone z) => new()
    {
        ["ZoneName"] = z.Name,
        ["ZoneType"] = "Primary",
        ["IsDsIntegrated"] = true,
        ["ReplicationScope"] = z.Scope,
        ["DirectoryPartitionName"] = "DomainDnsZones.corp.example",
        ["DynamicUpdate"] = "Secure",
        ["IsReverseLookupZone"] = z.Name.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase),
        ["IsAutoCreated"] = false,
        ["DistinguishedName"] = z.Dn,
    };

    private static string ReverseName(string networkId)
    {
        var octets = networkId.Split('/')[0].Split('.');
        return string.Join(".", octets.Take(3).Reverse()) + ".in-addr.arpa";
    }

    public sealed record Row(string Node, string Type, AdRecord Data, string Ttl, DateTime? Timestamp);

    public sealed class Zone(string name)
    {
        public string Name { get; } = name;

        public Guid Guid { get; } = Guid.NewGuid();

        public string Scope { get; set; } = "Domain";

        public string Dn => $"DC={Name},cn=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example";

        public List<Row> Rows { get; } = [];

        public Dictionary<string, Guid> NodeGuids { get; } = new(StringComparer.OrdinalIgnoreCase);

        public HashSet<Guid> RestoredNodes { get; } = [];

        public bool ObjectRestored { get; set; }

        public Guid NodeGuid(string node)
        {
            if (!NodeGuids.TryGetValue(node, out var guid))
            {
                NodeGuids[node] = guid = Guid.NewGuid();
            }

            return guid;
        }
    }
}

public sealed class DnsTests : IDisposable
{
    private const string Zone = "corp.example";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-dns-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeDnsServer _dns = new();
    private readonly EditEngine _engine;
    private readonly DnsEditTools _tools;
    private readonly DnsTools _read;
    private readonly ChangeStore _store;

    public DnsTests()
    {
        var executor = new FakeExecutor { Handler = _dns.Handle };
        var time = new ManualTime();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors());
        _tools = new DnsEditTools(context, _engine);
        _read = new DnsTools(context);
        _dns.AddZone(Zone);
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    [Fact]
    public void Record_values_are_normalised_for_comparison()
    {
        Assert.Equal("2001:db8::1", DnsRecordValue.Create("aaaa", "2001:DB8:0:0::1", null, null, null, null, null, null).Data);
        Assert.Equal("host.corp.example.", DnsRecordValue.Create("CNAME", null, " Host.Corp.Example ", null, null, null, null, null).Data);
        Assert.Equal("10 mx1.corp.example.", DnsRecordValue.Create("MX", null, "mx1.corp.example.", 10, null, null, null, null).Data);
        Assert.Equal("0 100 389 dc1.corp.example.", DnsRecordValue.Create("SRV", null, "dc1.corp.example", null, 0, 100, 389, null).Data);
        Assert.Throws<ArgumentException>(() => DnsRecordValue.Create("A", "2001:db8::1", null, null, null, null, null, null));
        Assert.Throws<ArgumentException>(() => DnsRecordValue.Create("MX", null, "mx1", null, null, null, null, null));
        Assert.Throws<ArgumentException>(() => DnsRecordValue.Create("NS", null, "ns1", null, null, null, null, null));

        var srv = DnsRecordValue.FromRecord(new AdRecord
        {
            ["HostName"] = "_ldap._tcp",
            ["RecordType"] = "SRV",
            ["RecordData"] = new AdRecord { ["DomainName"] = "DC1.corp.example.", ["Priority"] = 0L, ["Weight"] = 100L, ["Port"] = 389L },
            ["TimeToLive"] = "00:10:00",
            ["Timestamp"] = new DateTimeOffset(2026, 11, 29, 10, 0, 0, TimeSpan.Zero),
        })!;
        Assert.Equal("0 100 389 dc1.corp.example.", srv.Data);
        Assert.Equal(600, srv.TtlSeconds);
        Assert.True(srv.Aged);
        Assert.Equal(srv, DnsRecordValue.FromJson(srv.ToJson()));
        Assert.True(srv.Matches(null, "dc1.corp.example", null, null, null, 389, null));
        Assert.False(srv.Matches(null, null, null, null, null, 636, null));
        Assert.Throws<ArgumentException>(() => srv.Matches(null, null, null, null, null, null, null));
    }

    [Theory]
    [InlineData("", "@")]
    [InlineData("@", "@")]
    [InlineData("corp.example", "@")]
    [InlineData("CORP.example.", "@")]
    [InlineData("web.corp.example.", "web")]
    [InlineData("web.corp.example", "web")]
    [InlineData("_ldap._tcp", "_ldap._tcp")]
    public void Record_names_are_made_relative_to_the_zone(string name, string expected) => Assert.Equal(expected, DnsNames.Relative(name, Zone + "."));

    [Fact]
    public void A_full_name_outside_the_zone_is_rejected() => Assert.Throws<ArgumentException>(() => DnsNames.Relative("web.other.example.", Zone));

    [Fact]
    public void Dns_not_found_errors_are_classified_by_category()
    {
        Assert.Equal(AdErrorKind.NotFound, SerialRunspaceExecutor.Classify("Get-DnsServerResourceRecord", null, "Failed to get x record in z zone on s server.", ErrorCategory.ObjectNotFound).Kind);
        Assert.Equal(AdErrorKind.Other, SerialRunspaceExecutor.Classify("Get-DnsServerResourceRecord", null, "Failed to get x record in z zone on s server.").Kind);
        Assert.Equal(AdErrorKind.NotFound, SerialRunspaceExecutor.Classify("Get-DnsServerZone", null, "The zone z was not found on server s.", ErrorCategory.ObjectNotFound).Kind);
    }

    [Fact]
    public void Network_ids_are_validated()
    {
        Assert.Equal("10.1.2.0/24", DnsEditTools.NetworkId(" 10.1.2.0/24 "));
        Assert.Equal("2001:db8::/64", DnsEditTools.NetworkId("2001:DB8::/64"));
        Assert.Throws<ArgumentException>(() => DnsEditTools.NetworkId("10.1.2.0"));
        Assert.Throws<ArgumentException>(() => DnsEditTools.NetworkId("10.1.2.0/33"));
    }

    [Fact]
    public void Zone_location_comes_from_the_zone_or_its_scope()
    {
        var info = new AdRecord { ["DistinguishedName"] = "DC=corp.example,cn=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example" };
        Assert.Equal("DC=DomainDnsZones,DC=corp,DC=example", EditEngine.ZoneLocation(info, Zone, "DC=corp,DC=example", "corp.example").PartitionDn);
        var legacy = new AdRecord { ["ReplicationScope"] = "Legacy" };
        var (dn, partition) = EditEngine.ZoneLocation(legacy, "old.example", "DC=corp,DC=example", "corp.example");
        Assert.Equal("DC=old.example,CN=MicrosoftDNS,CN=System,DC=corp,DC=example", dn);
        Assert.Equal("DC=corp,DC=example", partition);
        var forest = new AdRecord { ["ReplicationScope"] = "Forest" };
        Assert.Equal("DC=ForestDnsZones,DC=corp,DC=example", EditEngine.ZoneLocation(forest, "f.example", "DC=child,DC=corp,DC=example", "corp.example").PartitionDn);
    }

    [Fact]
    public async Task Add_records_and_roll_back()
    {
        var dry = await _tools.AddDnsRecord(Zone, "web", DnsRecordType.A, ipAddress: "198.18.0.10", dryRun: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(dry.DryRun);
        Assert.Null(dry.ChangeId);
        Assert.Empty(_dns.Data(Zone, "web", "A"));

        var first = await _tools.AddDnsRecord(Zone, "web.corp.example.", DnsRecordType.A, ipAddress: "198.18.0.10", cancellationToken: TestContext.Current.CancellationToken);
        var second = await _tools.AddDnsRecord(Zone, "web", DnsRecordType.A, ipAddress: "198.18.0.11", ttlSeconds: 300, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(["198.18.0.10", "198.18.0.11"], _dns.Data(Zone, "web", "A"));
        Assert.Contains(_dns.Commands, c => c.Name == AdCmdlets.AddDnsServerResourceRecord && c.HasSwitch("A") && Equals(c.GetParameter("TimeToLive"), TimeSpan.FromSeconds(300)));
        var record = _store.Get(second.ChangeId!)!;
        Assert.Equal(ChangeOperations.DnsRecord, record.Operation);
        Assert.Equal("web", record.Details["name"]!.GetValue<string>());

        // Adding the same record again changes nothing; with another TTL it is refused.
        var again = await _tools.AddDnsRecord(Zone, "web", DnsRecordType.A, ipAddress: "198.18.0.10", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Null(again.ChangeId);
        await Assert.ThrowsAsync<McpException>(() => _tools.AddDnsRecord(Zone, "web", DnsRecordType.A, ipAddress: "198.18.0.11", ttlSeconds: 60, cancellationToken: TestContext.Current.CancellationToken));

        await _engine.RollbackAsync(second.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["198.18.0.10"], _dns.Data(Zone, "web", "A"));
        Assert.Contains(_dns.Commands, c => c.Name == AdCmdlets.RemoveDnsServerResourceRecord && c.GetParameter("InputObject") is AdRecord);
        await _engine.RollbackAsync(first.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Empty(_dns.Data(Zone, "web", "A"));
    }

    [Fact]
    public async Task Set_replaces_the_records_and_rollback_brings_them_back_with_their_ttl()
    {
        await _tools.AddDnsRecord(Zone, "app", DnsRecordType.A, ipAddress: "198.18.0.1", ttlSeconds: 120, cancellationToken: TestContext.Current.CancellationToken);
        await _tools.AddDnsRecord(Zone, "app", DnsRecordType.A, ipAddress: "198.18.0.2", cancellationToken: TestContext.Current.CancellationToken);
        var set = await _tools.SetDnsRecord(Zone, "app", DnsRecordType.A, ipAddress: "198.18.0.3", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(["198.18.0.3"], _dns.Data(Zone, "app", "A"));

        await _engine.RollbackAsync(set.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["198.18.0.1", "198.18.0.2"], _dns.Data(Zone, "app", "A"));
        Assert.Equal("00:02:00", _dns.Zones[Zone].Rows.Single(r => r.Node == "app" && r.Data["IPv4Address"] as string == "198.18.0.1").Ttl);

        // A TTL change is a remove + add of the same data.
        var ttl = await _tools.SetDnsRecord(Zone, "app", DnsRecordType.A, ipAddress: "198.18.0.1", ttlSeconds: 900, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("00:15:00", _dns.Zones[Zone].Rows.Single(r => r.Node == "app").Ttl);
        await _engine.RollbackAsync(ttl.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["198.18.0.1", "198.18.0.2"], _dns.Data(Zone, "app", "A"));
    }

    [Fact]
    public async Task Remove_touches_only_the_node_and_rollback_detects_later_changes()
    {
        await _tools.AddDnsRecord(Zone, "@", DnsRecordType.MX, hostName: "mx1.corp.example", preference: 10, cancellationToken: TestContext.Current.CancellationToken);
        await _tools.AddDnsRecord(Zone, "@", DnsRecordType.MX, hostName: "mx2.corp.example", preference: 20, cancellationToken: TestContext.Current.CancellationToken);
        // A leaf child node with the same type: Get-DnsServerResourceRecord -Name '@' returns it as well.
        await _tools.AddDnsRecord(Zone, "branch", DnsRecordType.MX, hostName: "mx2.corp.example", preference: 20, cancellationToken: TestContext.Current.CancellationToken);

        var removed = await _tools.RemoveDnsRecord(Zone, "@", DnsRecordType.MX, hostName: "MX2.corp.example.", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(["10 mx1.corp.example."], _dns.Data(Zone, "@", "MX"));
        Assert.Equal(["20 mx2.corp.example."], _dns.Data(Zone, "branch", "MX"));
        await Assert.ThrowsAsync<McpException>(() => _tools.RemoveDnsRecord(Zone, "@", DnsRecordType.MX, hostName: "mx9.corp.example", cancellationToken: TestContext.Current.CancellationToken));

        // Someone adds another record afterwards: the rollback undoes only its own removal and keeps that record.
        var other = await _tools.AddDnsRecord(Zone, "@", DnsRecordType.MX, hostName: "mx3.corp.example", preference: 30, cancellationToken: TestContext.Current.CancellationToken);
        var undo = await _engine.RollbackAsync(removed.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["10 mx1.corp.example.", "20 mx2.corp.example.", "30 mx3.corp.example."], _dns.Data(Zone, "@", "MX"));

        // A rolled-back change is not rolled back twice; a record the change removed being there again blocks its rollback.
        Assert.Equal(undo.ChangeId, _store.Get(removed.ChangeId!)!.RolledBackBy);
        var twice = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(removed.ChangeId!, dryRun: true, force: false, TestContext.Current.CancellationToken));
        Assert.Contains("already rolled back", twice.Message);
        var removeAgain = await _tools.RemoveDnsRecord(Zone, "@", DnsRecordType.MX, hostName: "mx2.corp.example", cancellationToken: TestContext.Current.CancellationToken);
        await _tools.AddDnsRecord(Zone, "@", DnsRecordType.MX, hostName: "mx2.corp.example", preference: 20, cancellationToken: TestContext.Current.CancellationToken);
        var blocked = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(removeAgain.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken));
        Assert.Contains("is there again", blocked.Message);

        var all = await _tools.RemoveDnsRecord(Zone, "@", DnsRecordType.MX, all: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Empty(_dns.Data(Zone, "@", "MX"));
        Assert.Equal(["20 mx2.corp.example."], _dns.Data(Zone, "branch", "MX"));
        await _engine.RollbackAsync(all.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["10 mx1.corp.example.", "20 mx2.corp.example.", "30 mx3.corp.example."], _dns.Data(Zone, "@", "MX"));
        Assert.NotNull(other.ChangeId);
        Assert.NotNull(undo.ChangeId);
    }

    [Fact]
    public void Undoing_a_delta_keeps_other_records_and_replaces_a_changed_ttl()
    {
        DnsRecordValue A(string ip, int ttl) => DnsRecordValue.Create("A", ip, null, null, null, null, null, null, ttl);
        var current = new List<DnsRecordValue> { A("198.18.0.3", 900), A("198.18.0.9", 3600) };
        var undone = EditEngine.UndoDelta(current, added: [A("198.18.0.3", 900)], removed: [A("198.18.0.1", 120), A("198.18.0.9", 600)]);
        Assert.Equal(["198.18.0.1/120", "198.18.0.9/600"], undone.Select(r => $"{r.Data}/{r.TtlSeconds}").Order(StringComparer.Ordinal).ToList());
    }

    [Fact]
    public async Task A_change_that_stops_halfway_is_recorded_and_rolls_back()
    {
        await _tools.AddDnsRecord(Zone, "app", DnsRecordType.A, ipAddress: "198.18.0.1", cancellationToken: TestContext.Current.CancellationToken);
        _dns.RejectIp = "198.18.0.9";
        var error = await Assert.ThrowsAsync<McpException>(() => _tools.SetDnsRecord(Zone, "app", DnsRecordType.A, ipAddress: "198.18.0.9", cancellationToken: TestContext.Current.CancellationToken));
        Assert.Contains("stopped halfway", error.Message);
        Assert.Empty(_dns.Data(Zone, "app", "A"));

        _dns.RejectIp = null;
        var partial = _store.List().Single(r => r.Details["error"] is not null);
        Assert.Equal(ChangeOperations.DnsRecord, partial.Operation);
        await _engine.RollbackAsync(partial.ChangeId, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["198.18.0.1"], _dns.Data(Zone, "app", "A"));
    }

    [Fact]
    public async Task Read_tools_return_the_node_only_and_find_by_data()
    {
        await _tools.AddDnsRecord(Zone, "h", DnsRecordType.A, ipAddress: "198.18.0.5", cancellationToken: TestContext.Current.CancellationToken);
        await _tools.AddDnsRecord(Zone, "x.h", DnsRecordType.A, ipAddress: "198.18.0.6", cancellationToken: TestContext.Current.CancellationToken);
        await _tools.AddDnsRecord(Zone, "alias", DnsRecordType.CNAME, hostName: "h.corp.example", cancellationToken: TestContext.Current.CancellationToken);

        var node = await _read.GetDnsRecords(Zone, "h", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(["198.18.0.5"], node.Items.Select(r => r.GetString("data")).ToList());
        var missing = await _read.GetDnsRecords(Zone, "nothing-here", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Empty(missing.Items);
        await Assert.ThrowsAsync<McpException>(() => _read.GetDnsRecords("no.such.zone", "h", cancellationToken: TestContext.Current.CancellationToken));

        var found = await _read.FindDnsRecords("h.corp.example", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Contains(found.Items, r => r.GetString("fqdn") == "alias.corp.example" && r.GetString("type") == "CNAME");
        Assert.Contains(found.Items, r => r.GetString("fqdn") == "x.h.corp.example");
        var zones = await _read.ListDnsZones(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(Zone, zones.Zones.Single().GetString("zoneName"));
    }

    [Fact]
    public async Task Zone_delete_rolls_back_from_the_recycle_bin_with_the_original_name()
    {
        await _tools.AddDnsRecord(Zone, "web", DnsRecordType.A, ipAddress: "198.18.0.10", cancellationToken: TestContext.Current.CancellationToken);
        var zoneGuid = _dns.Zones[Zone].Guid;

        var dry = await _tools.DeleteDnsZone(Zone, dryRun: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(dry.Reversible);
        Assert.True(_dns.Zones.ContainsKey(Zone));

        var deleted = await _tools.DeleteDnsZone(Zone, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(_dns.Zones.ContainsKey(Zone));
        var record = _store.Get(deleted.ChangeId!)!;
        Assert.Equal(zoneGuid, record.TargetGuid);
        Assert.Equal(2, record.Details["children"]!.AsArray().Count);
        Assert.Equal("DC=DomainDnsZones,DC=corp,DC=example", record.Details["partitionDn"]!.GetValue<string>());

        var restore = await _engine.RollbackAsync(deleted.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeOperations.DnsZoneRestore, restore.Operation);
        Assert.Equal(["198.18.0.10"], _dns.Data(Zone, "web", "A"));
        Assert.Equal(zoneGuid, _dns.Zones[Zone].Guid);
        Assert.Contains(_dns.Commands, c => c.Name == AdCmdlets.RestoreADObject && c.GetParameter("NewName") as string == Zone);

        // Rolling back the restore deletes the zone again.
        var again = await _engine.RollbackAsync(restore.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeOperations.DnsZoneDelete, again.Operation);
        Assert.False(_dns.Zones.ContainsKey(Zone));
    }

    [Fact]
    public async Task Zone_delete_without_the_recycle_bin_is_not_reversible()
    {
        _dns.RecycleBin = false;
        var deleted = await _tools.DeleteDnsZone(Zone, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(deleted.Reversible);
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(deleted.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Zone_create_rolls_back_only_while_the_zone_is_empty()
    {
        var created = await _tools.CreateDnsZone(networkId: "198.18.7.0/24", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("7.18.198.in-addr.arpa", _store.Get(created.ChangeId!)!.Details["zone"]!.GetValue<string>());
        await _tools.AddDnsRecord("7.18.198.in-addr.arpa", "5", DnsRecordType.PTR, hostName: "web.corp.example", cancellationToken: TestContext.Current.CancellationToken);
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(created.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken));

        var named = await _tools.CreateDnsZone(name: "lab.corp.example.", replicationScope: DnsReplicationScope.Forest, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("Forest", _dns.Zones["lab.corp.example"].Scope);
        await Assert.ThrowsAsync<McpException>(() => _tools.CreateDnsZone(name: "x.example", networkId: "10.0.0.0/8", cancellationToken: TestContext.Current.CancellationToken));
        await _engine.RollbackAsync(named.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.False(_dns.Zones.ContainsKey("lab.corp.example"));
    }
}
