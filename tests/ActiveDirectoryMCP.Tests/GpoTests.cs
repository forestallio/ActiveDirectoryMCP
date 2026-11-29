using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

/// <summary>One GPO of <see cref="FakeGroupPolicy"/>: settings are registry values; every write raises the computer version.</summary>
internal sealed class FakeGpo
{
    public required Guid Id { get; init; }

    public required string Name { get; set; }

    public string Status { get; set; } = "AllSettingsEnabled";

    public string? Description { get; set; }

    public int Version { get; set; }

    public Dictionary<string, (string State, string Type, object? Value)> Registry { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Settings, status and comment of another GPO (what Import-GPO and Restore-GPO take over).</summary>
    public void TakeSettings(FakeGpo from)
    {
        Registry.Clear();
        foreach (var (k, v) in from.Registry)
        {
            Registry[k] = v;
        }

        Status = from.Status;
        Description = from.Description;
        Version++;
    }

    public FakeGpo Snapshot(Guid id, string name)
    {
        var copy = new FakeGpo { Id = id, Name = name, Status = Status, Description = Description, Version = Version };
        foreach (var (k, v) in Registry)
        {
            copy.Registry[k] = v;
        }

        return copy;
    }
}

/// <summary>
/// Fake GroupPolicy cmdlets on top of <see cref="FakeDirectory"/>: GPOs with registry-based settings, backups written to disk as bkupInfo.xml
/// (as Backup-GPO does), Restore-GPO, Import-GPO, Copy-GPO and links for the link checks.
/// </summary>
internal sealed class FakeGroupPolicy
{
    public static readonly Guid GpoId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly DateTime BackupClock = new(2026, 11, 29, 10, 0, 0, DateTimeKind.Utc);

    public FakeGroupPolicy() => Gpos[GpoId] = new FakeGpo { Id = GpoId, Name = "Test GPO" };

    public Dictionary<Guid, FakeGpo> Gpos { get; } = [];

    public Dictionary<Guid, FakeGpo> Backups { get; } = [];

    /// <summary>GPO GUID -> distinguished name of the OU it is linked to.</summary>
    public Dictionary<Guid, string> Links { get; } = [];

    public Dictionary<string, (string State, string Type, object? Value)> Registry => Gpos[GpoId].Registry;

    public List<AdCommand> Commands { get; } = [];

    public FakeDirectory Directory { get; } = new();

    public FakeGpo Add(string name)
    {
        var gpo = new FakeGpo { Id = Guid.NewGuid(), Name = name };
        Gpos[gpo.Id] = gpo;
        return gpo;
    }

    public IReadOnlyList<AdRecord> Handle(AdCommand command)
    {
        Commands.Add(command);
        var key = command.GetParameter("Key") as string;
        var name = command.GetParameter("ValueName") as string;
        switch (command.Name)
        {
            case AdCmdlets.GetGPO:
                var gpo = command.GetParameter("Guid") is Guid id ? Gpos.GetValueOrDefault(id)
                    : Gpos.Values.FirstOrDefault(g => string.Equals(g.Name, command.GetParameter("Name") as string, StringComparison.OrdinalIgnoreCase));
                if (gpo is null)
                {
                    throw new AdCommandException(AdErrorKind.NotFound, command.Name, "The GPO was not found in the domain.");
                }

                return [new AdRecord
                {
                    ["Id"] = gpo.Id,
                    ["DisplayName"] = gpo.Name,
                    ["Description"] = gpo.Description,
                    ["GpoStatus"] = gpo.Status,
                    ["User"] = new AdRecord { ["DSVersion"] = 0 },
                    ["Computer"] = new AdRecord { ["DSVersion"] = gpo.Version },
                }];
            case AdCmdlets.BackupGPO:
                var source = Gpos[(Guid)command.GetParameter("Guid")!];
                var backupId = Guid.NewGuid();
                var folder = (string)command.GetParameter("Path")!;
                Backups[backupId] = source.Snapshot(source.Id, source.Name);
                WriteManifest(folder, backupId, source, command.GetParameter("Comment") as string);
                return [new AdRecord { ["Id"] = backupId, ["GpoId"] = source.Id, ["DisplayName"] = source.Name, ["BackupDirectory"] = folder }];
            case AdCmdlets.RestoreGPO:
                var restored = Backups[(Guid)command.GetParameter("BackupId")!];
                Gpos[restored.Id].TakeSettings(restored);
                return [];
            case AdCmdlets.ImportGPO:
                Gpos[(Guid)command.GetParameter("TargetGuid")!].TakeSettings(Backups[(Guid)command.GetParameter("BackupId")!]);
                return [];
            case AdCmdlets.CopyGPO:
                var original = Gpos[(Guid)command.GetParameter("SourceGuid")!];
                var copy = original.Snapshot(Guid.NewGuid(), (string)command.GetParameter("TargetName")!);
                copy.Version = 1;
                Gpos[copy.Id] = copy;
                return [new AdRecord { ["Id"] = copy.Id, ["DisplayName"] = copy.Name }];
            case AdCmdlets.GetADObject when command.GetParameter("LDAPFilter") is string filter && filter.StartsWith("(gPLink=", StringComparison.Ordinal):
                return Links.Where(l => filter.Contains(l.Key.ToString(), StringComparison.OrdinalIgnoreCase))
                    .Select(l => new AdRecord { ["DistinguishedName"] = l.Value, ["ObjectGUID"] = Guid.NewGuid() }).ToList();
            case AdCmdlets.GetGPInheritance:
                var som = (string)command.GetParameter("Target")!;
                var linked = Links.Where(l => l.Value == som).Select(l => (object?)new AdRecord
                {
                    ["GpoId"] = l.Key, ["DisplayName"] = Gpos[l.Key].Name, ["Order"] = 1, ["Enabled"] = true, ["Enforced"] = false,
                }).ToList();
                return [new AdRecord { ["Path"] = som, ["GpoLinks"] = linked }];
            case AdCmdlets.GetGPRegistryValue:
                if (!Of(command).Registry.TryGetValue($"{key}\\{name}", out var v))
                {
                    throw new AdCommandException(AdErrorKind.NotFound, command.Name, "The following Group Policy registry setting was not found.");
                }

                return [new AdRecord { ["ValueName"] = name, ["PolicyState"] = v.State, ["Type"] = v.Type, ["Value"] = v.Value }];
            case AdCmdlets.SetGPRegistryValue:
                Of(command).Registry[$"{key}\\{name}"] = command.HasSwitch("Disable") ? ("Delete", "String", string.Empty) : ("Set", (string)command.GetParameter("Type")!, command.GetParameter("Value"));
                Of(command).Version++;
                return [];
            case AdCmdlets.RemoveGPRegistryValue:
                Of(command).Registry.Remove($"{key}\\{name}");
                Of(command).Version++;
                return [];
            default:
                return Directory.Handle(command);
        }
    }

    private FakeGpo Of(AdCommand command) => Gpos[command.GetParameter("Guid") as Guid? ?? GpoId];

    private void WriteManifest(string folder, Guid backupId, FakeGpo gpo, string? comment)
    {
        var dir = System.IO.Directory.CreateDirectory(Path.Combine(folder, "{" + backupId.ToString().ToUpperInvariant() + "}"));
        var time = BackupClock.AddSeconds(Backups.Count).ToString("yyyy-MM-ddTHH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        File.WriteAllText(Path.Combine(dir.FullName, "bkupInfo.xml"),
            "<BackupInst xmlns=\"http://www.microsoft.com/GroupPolicy/GPOOperations/Manifest\">"
            + $"<GPOGuid><![CDATA[{{{gpo.Id}}}]]></GPOGuid><GPODomain><![CDATA[corp.example]]></GPODomain>"
            + $"<GPODomainController><![CDATA[dc1.corp.example]]></GPODomainController><BackupTime><![CDATA[{time}]]></BackupTime>"
            + $"<ID><![CDATA[{{{backupId.ToString().ToUpperInvariant()}}}]]></ID><Comment><![CDATA[{comment}]]></Comment>"
            + $"<GPODisplayName><![CDATA[{gpo.Name}]]></GPODisplayName></BackupInst>");
    }
}

public sealed class GpoTests : IDisposable
{
    private const string Key = "HKLM\\Software\\Policies\\Contoso";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-gpo-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeGroupPolicy _gp = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly ManualTime _time = new();

    public GpoTests()
    {
        var executor = new FakeExecutor { Handler = _gp.Handle };
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(_time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, _time, new FakeSecurityDescriptors());
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    private static EditTarget Target => new(FakeDomains.Target, FakeDomains.Target.Server, "test");

    [Theory]
    [InlineData("DWord", 1L, 1)]
    [InlineData("DWord", 4294967295L, -1)]
    [InlineData("QWord", 5L, 5L)]
    [InlineData("String", "x", "x")]
    public void Registry_values_are_coerced_to_the_type(string type, object input, object expected) =>
        Assert.Equal(expected, EditEngine.CoerceRegistryValue(type, input));

    [Fact]
    public void Registry_multi_string_and_binary_values_are_coerced()
    {
        Assert.Equal(new[] { "a", "b" }, EditEngine.CoerceRegistryValue("MultiString", new object?[] { "a", "b" }));
        Assert.Equal(new byte[] { 1, 2 }, EditEngine.CoerceRegistryValue("Binary", "AQI="));
        Assert.Throws<ArgumentException>(() => EditEngine.CoerceRegistryValue("DWord", 4294967296L));
        Assert.Throws<ArgumentException>(() => EditEngine.CoerceRegistryValue("DWord", "1"));
    }

    [Theory]
    [InlineData("HKEY_LOCAL_MACHINE\\Software\\Policies\\X\\", "HKLM\\Software\\Policies\\X")]
    [InlineData("hkcu\\Software\\Policies\\X", "HKCU\\Software\\Policies\\X")]
    public void Registry_keys_are_normalized(string key, string expected) => Assert.Equal(expected, EditEngine.NormalizeRegistryKey(key));

    [Fact]
    public void Registry_keys_outside_HKLM_and_HKCU_are_refused() => Assert.Throws<ArgumentException>(() => EditEngine.NormalizeRegistryKey("HKU\\.DEFAULT\\X"));

    [Fact]
    public async Task Registry_value_set_is_recorded_and_rolled_back_to_not_configured()
    {
        var change = await _engine.SetGpoRegistryValueAsync(Target, FakeGroupPolicy.GpoId, Key, "Enabled", GpoRegistryAction.Set, "DWord", 1L, dryRun: false, CancellationToken.None);

        Assert.Equal(("Set", "DWord", (object?)1), _gp.Registry[$"{Key}\\Enabled"]);
        Assert.Contains(_gp.Commands, c => c.Name == AdCmdlets.BackupGPO);
        var record = _store.Get(change.ChangeId!)!;
        Assert.Null(TypedValue.Decode(record.Before["policyState"]));

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        Assert.False(_gp.Registry.ContainsKey($"{Key}\\Enabled"));
        Assert.Contains(_gp.Commands, c => c.Name == AdCmdlets.RemoveGPRegistryValue);
    }

    [Fact]
    public async Task Registry_value_rollback_restores_the_previous_value_and_refuses_after_an_outside_change()
    {
        _gp.Registry[$"{Key}\\Mode"] = ("Set", "DWord", 2);
        var change = await _engine.SetGpoRegistryValueAsync(Target, FakeGroupPolicy.GpoId, Key, "Mode", GpoRegistryAction.Disable, null, null, dryRun: false, CancellationToken.None);
        Assert.Equal("Delete", _gp.Registry[$"{Key}\\Mode"].State);

        _gp.Registry[$"{Key}\\Mode"] = ("Set", "DWord", 7);
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: true, CancellationToken.None);
        Assert.Equal(("Set", "DWord", (object?)2), _gp.Registry[$"{Key}\\Mode"]);
    }

    [Fact]
    public async Task Registry_dry_run_writes_nothing()
    {
        var result = await _engine.SetGpoRegistryValueAsync(Target, FakeGroupPolicy.GpoId, Key, "X", GpoRegistryAction.Set, "String", "v", dryRun: true, CancellationToken.None);

        Assert.True(result.DryRun);
        Assert.Empty(_gp.Registry);
        Assert.DoesNotContain(_gp.Commands, c => !c.IsReadOnly || c.Name == AdCmdlets.BackupGPO);
        Assert.Empty(_store.List());
    }

    [Fact]
    public void Rollback_plan_runs_newest_first_and_skips_pairs_done_and_irreversible()
    {
        var t0 = new DateTimeOffset(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);
        var a = Record("20261129-100000-aaaaaa", t0, reversible: true);
        var b = Record("20261129-100100-bbbbbb", t0.AddMinutes(1), reversible: true, rolledBackBy: "20261129-100200-cccccc");
        var c = Record("20261129-100200-cccccc", t0.AddMinutes(2), reversible: true, rollbackOf: b.ChangeId);
        var d = Record("20261129-100300-dddddd", t0.AddMinutes(3), reversible: false);
        var e = Record("20261129-100400-eeeeee", t0.AddMinutes(4), reversible: true, rollbackOf: "20261128-090000-ffffff");

        var plan = EditEngine.PlanRollback([a, b, c, d, e]);

        Assert.Equal([e.ChangeId, d.ChangeId, c.ChangeId, b.ChangeId, a.ChangeId], plan.Select(p => p.Record.ChangeId));
        Assert.Null(plan[0].SkipReason);
        Assert.Contains("cannot be rolled back", plan[1].SkipReason);
        Assert.Contains("cancel out", plan[2].SkipReason);
        Assert.Contains("already rolled back", plan[3].SkipReason);
        Assert.Null(plan[4].SkipReason);
    }

    [Fact]
    public void A_change_whose_rollback_was_rolled_back_is_in_effect_again()
    {
        // x was rolled back by y, and y by z: x is in effect, y and z cancel out.
        var t0 = new DateTimeOffset(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);
        var x = Record("20261129-100000-aaaaaa", t0, reversible: true, rolledBackBy: "20261129-100100-bbbbbb");
        var y = Record("20261129-100100-bbbbbb", t0.AddMinutes(1), reversible: true, rollbackOf: x.ChangeId, rolledBackBy: "20261129-100200-cccccc");
        var z = Record("20261129-100200-cccccc", t0.AddMinutes(2), reversible: true, rollbackOf: y.ChangeId);
        var all = new[] { x, y, z }.ToDictionary(r => r.ChangeId);

        Assert.False(EditEngine.IsRolledBack(x, id => all.GetValueOrDefault(id)));
        Assert.True(EditEngine.IsRolledBack(y, id => all.GetValueOrDefault(id)));
        Assert.False(EditEngine.IsRolledBack(z, id => all.GetValueOrDefault(id)));

        var plan = EditEngine.PlanRollback([x, y, z]);
        Assert.Contains("cancel out", plan[0].SkipReason);
        Assert.Contains("already rolled back", plan[1].SkipReason);
        Assert.Null(plan[2].SkipReason);

        // Only x selected, the rest looked up in the change log: x is still rolled back once.
        Assert.Null(EditEngine.PlanRollback([x], id => all.GetValueOrDefault(id))[0].SkipReason);
        Assert.Contains("already rolled back", EditEngine.PlanRollback([y], id => all.GetValueOrDefault(id))[0].SkipReason);
    }

    [Fact]
    public async Task Batch_rollback_of_a_session_returns_to_the_state_before_it()
    {
        var guid = _gp.Directory.Add("CN=alice,OU=Test,DC=corp,DC=example", ("description", "original"), ("title", "t0"));
        foreach (var (attribute, value) in new[] { ("description", "one"), ("title", "t1"), ("description", "two") })
        {
            var ops = new AttributeOps();
            ops.Replace[attribute] = value;
            await _engine.SetAttributesAsync(Target, guid, ops, dryRun: false, CancellationToken.None);
            _time.Now = _time.Now.AddSeconds(1);
        }

        var newest = _store.List().First();
        await _engine.RollbackAsync(newest.ChangeId, dryRun: false, force: false, CancellationToken.None);
        _time.Now = _time.Now.AddSeconds(1);

        var session = _store.List().Where(r => r.Session == _engine.Session).ToList();
        var result = await _engine.RollbackManyAsync(session, dryRun: false, force: false, CancellationToken.None);

        Assert.False(result.Stopped);
        Assert.Equal(2, result.RolledBack);
        Assert.Equal(2, result.Skipped);
        Assert.Equal("original", _gp.Directory.Objects[guid]["description"]);
        Assert.Equal("t0", _gp.Directory.Objects[guid]["title"]);
    }

    private static ChangeRecord Record(string id, DateTimeOffset at, bool reversible, string? rollbackOf = null, string? rolledBackBy = null) => new()
    {
        ChangeId = id,
        Timestamp = at,
        User = "CORP\\admin",
        Tool = "test",
        Operation = ChangeOperations.SetAttributes,
        Domain = "corp.example",
        Server = "dc1.corp.example",
        TargetGuid = Guid.NewGuid(),
        TargetDn = "CN=x,DC=corp,DC=example",
        Reversible = reversible,
        IrreversibleReason = reversible ? null : "test",
        RollbackOf = rollbackOf,
        RolledBackBy = rolledBackBy,
    };
}
