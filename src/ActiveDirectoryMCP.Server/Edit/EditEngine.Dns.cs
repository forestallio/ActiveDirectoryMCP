using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Dns;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// DNS edits through the DnsServer module (PLAN §2 #25). Records: the records of one name and type are recorded before and after; a rollback
/// undoes only the change's own difference (like group membership), so records that others changed at the same name stay. Zones: a deleted
/// AD-integrated zone comes back from the AD Recycle Bin with its original name, GUID, records, timestamps and permissions (lab spike).
/// </summary>
public sealed partial class EditEngine
{
    /// <summary>Changes the records of one name and type. <paramref name="plan"/> gets the current records and returns the wanted ones.</summary>
    public Task<EditResult> SetDnsRecordsAsync(
        EditTarget t, string server, string zone, string name, string type, Func<IReadOnlyList<DnsRecordValue>, (List<DnsRecordValue> Desired, string What)> plan, bool dryRun, CancellationToken ct) =>
        Serialized(t, ct => ApplyDnsAsync(t, server, zone, name, type, plan, dryRun, ct), ct);

    public Task<EditResult> CreateDnsZoneAsync(EditTarget t, string server, string? name, string? networkId, string scope, string dynamicUpdate, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var before = await ZoneNamesAsync(server, ct).ConfigureAwait(false);
            var label = name ?? networkId ?? string.Empty;
            if (name is not null && before.Contains(name))
            {
                throw new ArgumentException($"Zone {name} already exists on {server}.");
            }

            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.DnsZoneCreate, label, null, new AdRecord(), new AdRecord { ["zone"] = label, ["replicationScope"] = scope, ["dynamicUpdate"] = dynamicUpdate },
                    true, $"Would create the AD-integrated primary zone {label} on {server} (replication scope {scope}, dynamic updates {dynamicUpdate}).", server, null);
            }

            await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.AddDnsServerPrimaryZone).With("Name", name).With("NetworkId", networkId).With("ReplicationScope", scope).With("DynamicUpdate", dynamicUpdate)
                    .With("ComputerName", server).Writes(),
                ct).ConfigureAwait(false);
            var zone = name ?? (await ZoneNamesAsync(server, ct).ConfigureAwait(false)).Except(before, StringComparer.OrdinalIgnoreCase).Single();
            var info = await ZoneAsync(server, zone, ct).ConfigureAwait(false);
            var (zoneDn, partitionDn, guid) = await ZoneObjectAsync(t, server, zone, info, ct).ConfigureAwait(false);
            var after = ZoneJson(info);
            var details = new JsonObject { ["server"] = server, ["zone"] = zone, ["replicationScope"] = scope, ["dynamicUpdate"] = dynamicUpdate, ["partitionDn"] = partitionDn };
            var record = Save(t, ChangeOperations.DnsZoneCreate, guid, zoneDn, "dnsZone", [], after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.DnsZoneCreate, zone, guid, new AdRecord(), Display(after), true, $"Created {zone} on {server}.", server, null);
        }, ct);

    public Task<EditResult> DeleteDnsZoneAsync(EditTarget t, string server, string zone, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var info = await ZoneAsync(server, zone, ct).ConfigureAwait(false);
            var records = await ZoneRecordCountAsync(server, zone, ct).ConfigureAwait(false);
            var adIntegrated = info.GetBoolean("IsDsIntegrated") == true && string.Equals(info.GetString("ZoneType"), "Primary", StringComparison.OrdinalIgnoreCase);
            string? zoneDn = null;
            string? partitionDn = null;
            var guid = Guid.Empty;
            var children = new List<string>();
            if (adIntegrated)
            {
                (zoneDn, partitionDn, guid) = await ZoneObjectAsync(t, server, zone, info, ct).ConfigureAwait(false);
                children = (await _ad.RunAsync(
                        AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", zoneDn).With("SearchScope", "OneLevel").With("LDAPFilter", "(objectClass=*)").With("Server", server),
                        ct).ConfigureAwait(false))
                    .Select(r => r.GetGuid("ObjectGUID")?.ToString()).OfType<string>().ToList();
            }

            var recycleBin = adIntegrated && await RecycleBinEnabledAsync(server, ct).ConfigureAwait(false);
            var reason = !adIntegrated
                ? "Only an AD-integrated primary zone can be brought back (from the AD Recycle Bin); this zone cannot."
                : recycleBin ? null : "The AD Recycle Bin is not enabled, so the deleted zone cannot be brought back.";
            var before = ZoneJson(info);
            before["records"] = TypedValue.Encode(records);
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.DnsZoneDelete, zone, guid == Guid.Empty ? null : guid, Display(before), null, reason is null,
                    $"Would delete the zone {zone} with its {records} records on {server}." + (reason is null ? " It can be brought back with ad_rollback_change." : " " + reason), server, null);
            }

            await _ad.RunAsync(AdCommand.Create(AdCmdlets.RemoveDnsServerZone).With("Name", zone).With("ComputerName", server).Switch("Force").Writes(), ct).ConfigureAwait(false);
            var details = new JsonObject
            {
                ["server"] = server,
                ["zone"] = zone,
                ["replicationScope"] = info.GetString("ReplicationScope"),
                ["directoryPartitionName"] = info.GetString("DirectoryPartitionName"),
                ["dynamicUpdate"] = info.GetString("DynamicUpdate"),
                ["partitionDn"] = partitionDn,
                ["records"] = records,
                ["children"] = new JsonArray(children.Select(c => (JsonNode?)JsonValue.Create(c)).ToArray()),
            };
            var after = new JsonObject { ["deleted"] = TypedValue.Encode(true) };
            var record = Save(t, ChangeOperations.DnsZoneDelete, guid, zoneDn ?? zone, "dnsZone", before, after, details, reason is null, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.DnsZoneDelete, zone, guid == Guid.Empty ? null : guid, Display(before), Display(after), reason is null,
                $"Deleted {zone} ({records} records) on {server}." + (reason is null ? string.Empty : " " + reason), server, null);
        }, ct);

    /// <summary>Inverse of a zone delete: zone object back from the Recycle Bin under its original name, its record nodes, then the DNS server loads it.</summary>
    private Task<EditResult> RestoreDnsZoneAsync(EditTarget t, ChangeRecord deleted, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var d = deleted.Details;
            var server = d["server"]!.GetValue<string>();
            var zone = d["zone"]!.GetValue<string>();
            var scope = d["replicationScope"]?.GetValue<string>() ?? "Domain";
            var children = ((d["children"] as JsonArray) ?? []).Select(n => Guid.Parse(n!.GetValue<string>())).ToList();
            var before = new JsonObject { ["deleted"] = TypedValue.Encode(true) };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.DnsZoneRestore, zone, deleted.TargetGuid, Display(before), null, true,
                    $"Would bring {zone} back from the Recycle Bin with {children.Count} record nodes and load it on {server}.", server, null);
            }

            // Restored on the DNS server itself, so the server finds the zone object at once (no replication wait).
            await _ad.RunAsync(AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", deleted.TargetGuid.ToString()).With("NewName", zone).With("Server", server).Writes(), ct).ConfigureAwait(false);
            var failed = 0;
            foreach (var child in children)
            {
                try
                {
                    await _ad.RunAsync(AdCommand.Create(AdCmdlets.RestoreADObject).With("Identity", child.ToString()).With("Server", server).Writes(), ct).ConfigureAwait(false);
                }
                catch (AdCommandException)
                {
                    failed++;
                }
            }

            // Loads the existing zone object instead of creating a new one (lab spike 2026-11-29).
            // A zone in a custom application partition is loaded with that partition's name.
            var partitionName = string.Equals(scope, "Custom", StringComparison.OrdinalIgnoreCase) ? d["directoryPartitionName"]?.GetValue<string>() : null;
            await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.AddDnsServerPrimaryZone).With("Name", zone).With("ReplicationScope", scope).With("DirectoryPartitionName", partitionName)
                    .With("DynamicUpdate", d["dynamicUpdate"]?.GetValue<string>()).With("ComputerName", server).Writes(),
                ct).ConfigureAwait(false);
            var info = await ZoneAsync(server, zone, ct).ConfigureAwait(false);
            var after = ZoneJson(info);
            after["records"] = TypedValue.Encode(await ZoneRecordCountAsync(server, zone, ct).ConfigureAwait(false));
            var details = new JsonObject { ["server"] = server, ["zone"] = zone, ["replicationScope"] = scope, ["partitionDn"] = d["partitionDn"]?.GetValue<string>() };
            var record = Save(t, ChangeOperations.DnsZoneRestore, deleted.TargetGuid, deleted.TargetDn, "dnsZone", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.DnsZoneRestore, zone, deleted.TargetGuid, Display(before), Display(after), true,
                $"Brought {zone} back with {children.Count - failed} of {children.Count} record nodes (same GUID, timestamps and permissions)." , server, null);
        }, ct);

    private async Task<EditResult> ApplyDnsAsync(
        EditTarget t, string server, string zone, string name, string type, Func<IReadOnlyList<DnsRecordValue>, (List<DnsRecordValue> Desired, string What)> plan, bool dryRun, CancellationToken ct)
    {
        await ZoneAsync(server, zone, ct).ConfigureAwait(false);
        var current = await DnsSetAsync(server, zone, name, type, ct).ConfigureAwait(false);
        var (desired, what) = plan(current);
        var toRemove = current.Where(c => !desired.Any(d => d.SameAs(c))).ToList();
        var toAdd = desired.Where(d => !current.Any(c => c.SameAs(d))).ToList();
        var label = DnsLabel(zone, name, type);
        var before = DnsJson(current);
        if (toRemove.Count == 0 && toAdd.Count == 0)
        {
            return new EditResult(null, dryRun, ChangeOperations.DnsRecord, label, null, DnsDisplay(current), DnsDisplay(current), true, "Nothing to change: " + what + ".", server, null);
        }

        if (dryRun)
        {
            return new EditResult(null, true, ChangeOperations.DnsRecord, label, null, DnsDisplay(current), DnsDisplay(desired), true, $"Would {what} on {server}.", server, null);
        }

        var details = new JsonObject { ["server"] = server, ["zone"] = zone, ["name"] = name, ["type"] = type, ["what"] = what };
        var wrote = false;
        try
        {
            foreach (var record in toRemove)
            {
                wrote = true;
                var removed = await _ad.Executor.InvokeForEachAsync(
                    DnsGet(server, zone, name, type),
                    row => DnsNames.IsNode(row, name) && DnsRecordValue.FromRecord(row) is { } v && v.SameData(record) && v.TtlSeconds == record.TtlSeconds,
                    AdCommand.Create(AdCmdlets.RemoveDnsServerResourceRecord).With("ZoneName", zone).With("ComputerName", server).Switch("Force").Writes(),
                    "InputObject",
                    ct).ConfigureAwait(false);
                if (removed.Matched == 0)
                {
                    throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.RemoveDnsServerResourceRecord, $"The {type} record {record.Data} of {label} was not found on {server}.");
                }
            }

            foreach (var record in toAdd)
            {
                wrote = true;
                await _ad.RunAsync(record.AddCommand(zone, name, server), ct).ConfigureAwait(false);
            }
        }
        catch (AdCommandException ex) when (wrote)
        {
            // Part of the change may be done (records removed, the new one not added): record what is there now, so the rollback can put the old records back.
            var actual = await DnsSetAsync(server, zone, name, type, ct).ConfigureAwait(false);
            details["error"] = ex.Message;
            var partial = Save(t, ChangeOperations.DnsRecord, Guid.Empty, label, "dnsRecord", before, DnsJson(actual), details, true, null);
            throw new AdCommandException(ex.Kind, ex.Command,
                $"{ex.Message} The change stopped halfway: {label} now has {(actual.Count == 0 ? "no records" : string.Join(", ", actual.Select(a => a.Data)))}. "
                + $"Recorded as change {partial.ChangeId}; ad_rollback_change restores the records from before.", ex);
        }

        var after = await DnsSetAsync(server, zone, name, type, ct).ConfigureAwait(false);
        var saved = Save(t, ChangeOperations.DnsRecord, Guid.Empty, label, "dnsRecord", before, DnsJson(after), details, true, null);
        return new EditResult(saved.ChangeId, false, ChangeOperations.DnsRecord, label, null, DnsDisplay(current), DnsDisplay(after), true, $"Done: {what} on {server}.", server, null);
    }

    /// <summary>Undoes the change's own difference: removes the records it added and adds back the records it removed; other records of the name stay.</summary>
    private Task<EditResult> RollbackDnsRecordsAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var d = record.Details;
        var (added, removed) = DnsDelta(record);
        var what = $"undo change {record.ChangeId}"
            + (added.Count > 0 ? $": remove {string.Join(", ", added.Select(a => a.Data))}" : string.Empty)
            + (removed.Count > 0 ? $"{(added.Count > 0 ? ";" : ":")} add back {string.Join(", ", removed.Select(r => r.Data))}" : string.Empty);
        return SetDnsRecordsAsync(t, d["server"]!.GetValue<string>(), d["zone"]!.GetValue<string>(), d["name"]!.GetValue<string>(), d["type"]!.GetValue<string>(),
            current => (UndoDelta(current, added, removed), what), dryRun, ct);
    }

    /// <summary>What a record change did: records in the after snapshot and not in the before one (same data and TTL), and the other way round.</summary>
    internal static (List<DnsRecordValue> Added, List<DnsRecordValue> Removed) DnsDelta(ChangeRecord record)
    {
        var before = ReadDnsJson(record.Before);
        var after = ReadDnsJson(record.After);
        return (after.Where(a => !before.Any(b => Exact(a, b))).ToList(), before.Where(b => !after.Any(a => Exact(a, b))).ToList());
    }

    internal static List<DnsRecordValue> UndoDelta(IReadOnlyList<DnsRecordValue> current, IReadOnlyList<DnsRecordValue> added, IReadOnlyList<DnsRecordValue> removed) =>
        [.. current.Where(c => !added.Any(a => Exact(a, c)) && !removed.Any(r => r.SameData(c))), .. removed];

    private static bool Exact(DnsRecordValue a, DnsRecordValue b) => a.SameData(b) && a.TtlSeconds == b.TtlSeconds;

    private async Task<IReadOnlyList<string>> CheckDnsAsync(ChangeRecord record, CancellationToken ct)
    {
        var d = record.Details;
        var server = d["server"]!.GetValue<string>();
        var zone = d["zone"]!.GetValue<string>();
        var problems = new List<string>();
        switch (record.Operation)
        {
            case ChangeOperations.DnsRecord:
                // Only the change's own records are compared: records that others added or removed at the same name do not block the rollback.
                var now = await DnsSetAsync(server, zone, d["name"]!.GetValue<string>(), d["type"]!.GetValue<string>(), ct).ConfigureAwait(false);
                var (added, removed) = DnsDelta(record);
                problems.AddRange(added.Where(a => !now.Any(n => Exact(a, n)))
                    .Select(a => now.Any(n => n.SameData(a)) ? $"{a.Data} now has another TTL" : $"{a.Data} (added by the change) is gone"));
                // A TTL change removes and adds the same data: the added record is not the removed one coming back.
                problems.AddRange(removed.Where(r => now.Any(n => n.SameData(r) && !added.Any(a => Exact(a, n))))
                    .Select(r => $"{r.Data} (removed by the change) is there again"));
                break;
            case ChangeOperations.DnsZoneCreate:
            case ChangeOperations.DnsZoneRestore:
                if (!await ZoneExistsAsync(server, zone, ct).ConfigureAwait(false))
                {
                    problems.Add($"the zone {zone} no longer exists on {server}");
                }
                else if (record.Operation == ChangeOperations.DnsZoneCreate)
                {
                    var extra = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerResourceRecord).With("ZoneName", zone).With("ComputerName", server), ct).ConfigureAwait(false))
                        .Count(r => !(r.GetString("HostName") == "@" && r.GetString("RecordType") is "SOA" or "NS"));
                    if (extra > 0)
                    {
                        problems.Add($"the zone has {extra} records added after it was created");
                    }
                }

                break;
            case ChangeOperations.DnsZoneDelete:
                if (await ZoneExistsAsync(server, zone, ct).ConfigureAwait(false))
                {
                    problems.Add($"a zone named {zone} exists again on {server}");
                    break;
                }

                var partition = d["partitionDn"]?.GetValue<string>();
                var rows = partition is null ? [] : await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.GetADObject).Switch("IncludeDeletedObjects").With("SearchBase", partition)
                        .With("LDAPFilter", $"(&(objectGUID={LdapFilter.EscapeBytes(record.TargetGuid.ToByteArray())})(isDeleted=TRUE))")
                        .With("Properties", new[] { "isRecycled" }).With("Server", server),
                    ct).ConfigureAwait(false);
                if (rows.Count == 0)
                {
                    problems.Add("the zone object is not in the Deleted Objects container (it may have been purged)");
                }
                else if (rows[0].GetBoolean("isRecycled") == true)
                {
                    problems.Add("the zone object is recycled and cannot be restored");
                }

                break;
        }

        return problems;
    }

    private async Task<List<DnsRecordValue>> DnsSetAsync(string server, string zone, string name, string type, CancellationToken ct)
    {
        try
        {
            return (await _ad.RunAsync(DnsGet(server, zone, name, type), ct).ConfigureAwait(false))
                .Where(row => DnsNames.IsNode(row, name))
                .Select(DnsRecordValue.FromRecord).OfType<DnsRecordValue>().Where(v => v.Type == type).ToList();
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            return [];
        }
    }

    private static AdCommand DnsGet(string server, string zone, string name, string type) =>
        AdCommand.Create(AdCmdlets.GetDnsServerResourceRecord).With("ZoneName", zone).With("Name", name).With("RRType", type).With("ComputerName", server);

    private async Task<AdRecord> ZoneAsync(string server, string zone, CancellationToken ct) =>
        (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerZone).With("Name", zone).With("ComputerName", server), ct).ConfigureAwait(false)).Single();

    private async Task<bool> ZoneExistsAsync(string server, string zone, CancellationToken ct)
    {
        try
        {
            await ZoneAsync(server, zone, ct).ConfigureAwait(false);
            return true;
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            return false;
        }
    }

    private async Task<HashSet<string>> ZoneNamesAsync(string server, CancellationToken ct) =>
        (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerZone).With("ComputerName", server), ct).ConfigureAwait(false))
            .Select(z => z.GetString("ZoneName")).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);

    private async Task<int> ZoneRecordCountAsync(string server, string zone, CancellationToken ct) =>
        (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetDnsServerResourceRecord).With("ZoneName", zone).With("ComputerName", server), ct).ConfigureAwait(false)).Count;

    /// <summary>
    /// The zone's dnsZone object (Get-DnsServerZone returns its DN: DC=zone,CN=MicrosoftDNS under the application partition, or under CN=System for
    /// legacy zones) and the naming context whose Deleted Objects container receives it.
    /// </summary>
    private async Task<(string ZoneDn, string PartitionDn, Guid Guid)> ZoneObjectAsync(EditTarget t, string server, string zone, AdRecord info, CancellationToken ct)
    {
        var (zoneDn, partitionDn) = ZoneLocation(info, zone, t.Domain.DistinguishedName, t.Domain.Forest);
        var row = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADObject).With("Identity", zoneDn).With("Server", server), ct).ConfigureAwait(false)).Single();
        return (zoneDn, partitionDn, row.GetGuid("ObjectGUID") ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADObject, $"{zoneDn} has no objectGUID."));
    }

    internal static (string ZoneDn, string PartitionDn) ZoneLocation(AdRecord info, string zone, string domainDn, string forest)
    {
        const string Container = ",CN=MicrosoftDNS,";
        var zoneDn = info.GetString("DistinguishedName");
        if (string.IsNullOrWhiteSpace(zoneDn))
        {
            var scope = info.GetString("ReplicationScope") ?? "Domain";
            var partitionName = info.GetString("DirectoryPartitionName");
            var parent = string.Equals(scope, "Legacy", StringComparison.OrdinalIgnoreCase) ? "CN=System," + domainDn
                : !string.IsNullOrWhiteSpace(partitionName) ? DnsNameToDn(partitionName)
                : string.Equals(scope, "Forest", StringComparison.OrdinalIgnoreCase) ? "DC=ForestDnsZones," + DnsNameToDn(forest)
                : "DC=DomainDnsZones," + domainDn;
            zoneDn = $"DC={EditTools.EscapeRdn(zone)}{Container}{parent}";
        }

        var at = zoneDn.IndexOf(Container, StringComparison.OrdinalIgnoreCase);
        var partitionDn = at < 0 ? domainDn : zoneDn[(at + Container.Length)..];
        if (partitionDn.StartsWith("CN=System,", StringComparison.OrdinalIgnoreCase))
        {
            partitionDn = partitionDn["CN=System,".Length..];
        }

        return (zoneDn, partitionDn);
    }

    internal static string DnsNameToDn(string dnsName) =>
        string.Join(",", dnsName.Trim().TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries).Select(label => "DC=" + label));

    internal static string DnsLabel(string zone, string name, string type) =>
        $"{(name is "@" or "" ? zone : $"{name}.{zone}")} ({type})";

    private static JsonObject ZoneJson(AdRecord info) => new()
    {
        ["zone"] = TypedValue.Encode(info.GetString("ZoneName")),
        ["zoneType"] = TypedValue.Encode(info.GetString("ZoneType")),
        ["adIntegrated"] = TypedValue.Encode(info.GetBoolean("IsDsIntegrated") ?? false),
        ["replicationScope"] = TypedValue.Encode(info.GetString("ReplicationScope")),
        ["dynamicUpdate"] = TypedValue.Encode(info.GetString("DynamicUpdate")),
        ["reverse"] = TypedValue.Encode(info.GetBoolean("IsReverseLookupZone") ?? false),
    };

    private static JsonObject DnsJson(IEnumerable<DnsRecordValue> records) =>
        new() { ["records"] = new JsonArray(records.Select(r => (JsonNode?)r.ToJson()).ToArray()) };

    private static List<DnsRecordValue> ReadDnsJson(JsonObject snapshot) =>
        ((snapshot["records"] as JsonArray) ?? []).OfType<JsonObject>().Select(DnsRecordValue.FromJson).ToList();

    private static AdRecord DnsDisplay(IEnumerable<DnsRecordValue> records) =>
        new() { ["records"] = records.Select(r => (object?)r.ToDisplay()).ToList() };
}
