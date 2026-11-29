using System.Xml.Linq;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

/// <summary>Phase 10: GPO settings moved between GPOs with Import-GPO and Copy-GPO, and the backup folder catalog (PLAN §2 #29).</summary>
public sealed class GpoTransferTests : IDisposable
{
    private const string Key = "HKLM\\Software\\Policies\\Contoso";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-gpo-transfer-" + Guid.NewGuid().ToString("N"));
    private readonly FakeGroupPolicy _gp = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly ManualTime _time = new();

    public GpoTransferTests()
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

    private FakeGpo TargetGpo => _gp.Gpos[FakeGroupPolicy.GpoId];

    private FakeGpo Baseline()
    {
        var source = _gp.Add("Baseline");
        source.Registry[$"{Key}\\A"] = ("Set", "DWord", 1);
        source.Description = "baseline";
        source.Status = "UserSettingsDisabled";
        _gp.Registry[$"{Key}\\C"] = ("Set", "DWord", 3);
        TargetGpo.Description = "target";
        return source;
    }

    [Fact]
    public async Task Import_replaces_all_settings_and_its_rollback_brings_back_the_previous_ones()
    {
        var source = Baseline();
        var backup = await _engine.BackupGpoAsync(Target, source.Id, "template", CancellationToken.None);

        var change = await _engine.ImportGpoSettingsAsync(Target, FakeGroupPolicy.GpoId, null, backup.BackupId, null, null, dryRun: false, CancellationToken.None);

        Assert.Equal([$"{Key}\\A"], TargetGpo.Registry.Keys);
        Assert.Equal(("baseline", "UserSettingsDisabled", "Test GPO"), (TargetGpo.Description, TargetGpo.Status, TargetGpo.Name));
        var record = _store.Get(change.ChangeId!)!;
        Assert.Equal(ChangeOperations.GpoImport, record.Operation);
        Assert.True(record.Reversible);
        Assert.Equal(backup.BackupId.ToString(), record.Details["backupId"]!.GetValue<string>());
        Assert.Equal("Baseline", record.Details["backupGpoName"]!.GetValue<string>());
        Assert.Equal("target", TypedValue.Decode(record.Before["description"]));
        Assert.Equal("baseline", TypedValue.Decode(record.After["description"]));
        var import = _gp.Commands.Single(c => c.Name == AdCmdlets.ImportGPO);
        Assert.False(import.IsReadOnly);
        Assert.Equal(FakeGroupPolicy.GpoId, import.GetParameter("TargetGuid"));

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        Assert.Equal([$"{Key}\\C"], TargetGpo.Registry.Keys);
        Assert.Equal(("target", "AllSettingsEnabled"), (TargetGpo.Description, TargetGpo.Status));
    }

    [Fact]
    public async Task Import_rollback_stops_when_the_GPO_changed_afterwards()
    {
        var source = Baseline();
        var backup = await _engine.BackupGpoAsync(Target, source.Id, null, CancellationToken.None);
        var change = await _engine.ImportGpoSettingsAsync(Target, FakeGroupPolicy.GpoId, null, backup.BackupId, null, null, dryRun: false, CancellationToken.None);

        // Someone changes the GPO outside this server: its version moves.
        TargetGpo.Registry[$"{Key}\\Later"] = ("Set", "DWord", 9);
        TargetGpo.Version++;

        var refused = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));
        Assert.Contains("settings changed after this change", refused.Message);

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: true, CancellationToken.None);
        Assert.Equal([$"{Key}\\C"], TargetGpo.Registry.Keys);
    }

    [Fact]
    public async Task Import_by_GPO_name_takes_the_newest_backup_and_a_dry_run_writes_nothing()
    {
        var source = Baseline();
        await _engine.BackupGpoAsync(Target, source.Id, "first", CancellationToken.None);
        source.Registry[$"{Key}\\A"] = ("Set", "DWord", 2);
        var newest = await _engine.BackupGpoAsync(Target, source.Id, "second", CancellationToken.None);
        var commands = _gp.Commands.Count;

        var dry = await _engine.ImportGpoSettingsAsync(Target, FakeGroupPolicy.GpoId, null, null, "baseline", null, dryRun: true, CancellationToken.None);

        Assert.True(dry.DryRun);
        Assert.Null(dry.ChangeId);
        Assert.Contains(newest.BackupId.ToString(), dry.Note);
        Assert.DoesNotContain(_gp.Commands.Skip(commands), c => !c.IsReadOnly || c.Name == AdCmdlets.BackupGPO);
        Assert.Empty(_store.List());

        await _engine.ImportGpoSettingsAsync(Target, FakeGroupPolicy.GpoId, null, null, "Baseline", null, dryRun: false, CancellationToken.None);
        Assert.Equal(("Set", "DWord", (object?)2), TargetGpo.Registry[$"{Key}\\A"]);
    }

    [Fact]
    public async Task Import_refuses_a_backup_that_is_not_in_the_folder()
    {
        Baseline();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _engine.ImportGpoSettingsAsync(Target, FakeGroupPolicy.GpoId, _folder, Guid.NewGuid(), null, null, dryRun: true, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _engine.ImportGpoSettingsAsync(Target, FakeGroupPolicy.GpoId, _folder, null, "No such GPO", null, dryRun: true, CancellationToken.None));
        Assert.DoesNotContain(_gp.Commands, c => !c.IsReadOnly);
    }

    [Fact]
    public async Task Copy_creates_a_recorded_GPO_and_its_rollback_stops_while_the_copy_is_linked()
    {
        _gp.Registry[$"{Key}\\A"] = ("Set", "DWord", 1);

        var change = await _engine.CopyGpoAsync(Target, FakeGroupPolicy.GpoId, Target, "Staging", copyAcl: true, migrationTable: null, dryRun: false, CancellationToken.None);

        var copy = _gp.Gpos.Values.Single(g => g.Name == "Staging");
        Assert.Equal(_gp.Registry.Keys, copy.Registry.Keys);
        var command = _gp.Commands.Single(c => c.Name == AdCmdlets.CopyGPO);
        Assert.True(command.HasSwitch("CopyAcl"));
        Assert.False(command.IsReadOnly);
        Assert.Equal((object?)FakeGroupPolicy.GpoId, command.GetParameter("SourceGuid"));
        Assert.Equal(("corp.example", "dc1.corp.example"), (command.GetParameter("TargetDomain"), command.GetParameter("TargetDomainController")));
        var record = _store.Get(change.ChangeId!)!;
        Assert.Equal((ChangeOperations.GpoCopy, copy.Id, true), (record.Operation, record.TargetGuid, record.Reversible));
        Assert.Equal(FakeGroupPolicy.GpoId.ToString(), record.Details["sourceGuid"]!.GetValue<string>());

        _gp.Links[copy.Id] = "OU=Staging,DC=corp,DC=example";
        var refused = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));
        Assert.Contains("linked to OU=Staging", refused.Message);
    }

    [Fact]
    public async Task Copy_without_copyAcl_and_dry_run_or_existing_name_write_nothing()
    {
        var dry = await _engine.CopyGpoAsync(Target, FakeGroupPolicy.GpoId, Target, "Staging", copyAcl: false, migrationTable: null, dryRun: true, CancellationToken.None);
        Assert.True(dry.DryRun);
        Assert.Contains("default permissions", dry.Note);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            _engine.CopyGpoAsync(Target, FakeGroupPolicy.GpoId, Target, "test gpo", copyAcl: false, migrationTable: null, dryRun: false, CancellationToken.None));
        Assert.DoesNotContain(_gp.Commands, c => !c.IsReadOnly);
        Assert.Empty(_store.List());

        await _engine.CopyGpoAsync(Target, FakeGroupPolicy.GpoId, Target, "Staging", copyAcl: false, migrationTable: null, dryRun: false, CancellationToken.None);
        Assert.False(_gp.Commands.Single(c => c.Name == AdCmdlets.CopyGPO).HasSwitch("CopyAcl"));
    }

    [Fact]
    public void A_backup_manifest_is_read_from_bkupInfo_xml()
    {
        var manifest = XDocument.Parse(
            "<BackupInst xmlns=\"http://www.microsoft.com/GroupPolicy/GPOOperations/Manifest\"><GPOGuid><![CDATA[{ee3078bd-3710-4716-876a-72874486d75a}]]></GPOGuid>"
            + "<GPODomain><![CDATA[corp.example]]></GPODomain><GPODomainController><![CDATA[dc1.corp.example]]></GPODomainController>"
            + "<BackupTime><![CDATA[2026-11-29T16:10:33]]></BackupTime><ID><![CDATA[{08C9E36B-11E2-41DA-9E3F-F0535B67E20E}]]></ID>"
            + "<Comment><![CDATA[spike source]]></Comment><GPODisplayName><![CDATA[Workstations]]></GPODisplayName></BackupInst>");

        var backup = GpoBackupCatalog.Parse(manifest)!;

        Assert.Equal(Guid.Parse("08c9e36b-11e2-41da-9e3f-f0535b67e20e"), backup.BackupId);
        Assert.Equal(Guid.Parse("ee3078bd-3710-4716-876a-72874486d75a"), backup.GpoId);
        Assert.Equal(("Workstations", "corp.example", "dc1.corp.example", "2026-11-29T16:10:33", "spike source"),
            (backup.GpoName, backup.Domain, backup.DomainController, backup.BackupTime, backup.Comment));
        Assert.Null(GpoBackupCatalog.Parse(XDocument.Parse("<BackupInst><GPOGuid>x</GPOGuid></BackupInst>")));
    }

    [Fact]
    public async Task The_catalog_lists_backups_newest_first_and_skips_folders_that_are_not_backups()
    {
        var source = Baseline();
        var first = await _engine.BackupGpoAsync(Target, source.Id, "first", CancellationToken.None);
        var second = await _engine.BackupGpoAsync(Target, FakeGroupPolicy.GpoId, "second", CancellationToken.None);
        var folder = GpoBackupCatalog.DefaultFolder(_store);
        Directory.CreateDirectory(Path.Combine(folder, "not-a-backup"));
        var broken = Directory.CreateDirectory(Path.Combine(folder, "{" + Guid.NewGuid() + "}"));
        File.WriteAllText(Path.Combine(broken.FullName, "bkupInfo.xml"), "<not xml");

        var list = GpoBackupCatalog.List(folder);

        Assert.Equal([second.BackupId, first.BackupId], list.Select(b => b.BackupId));
        Assert.Equal("Baseline", GpoBackupCatalog.NewestOf(folder, "BASELINE").GpoName);
        Assert.Throws<ArgumentException>(() => GpoBackupCatalog.List(Path.Combine(_folder, "missing")));
    }

    [Fact]
    public void Backups_of_the_same_second_are_ordered_by_when_their_manifest_was_written()
    {
        // Lab 2026-11-29: two backups before edits and the one asked for, all in one second, came out in the wrong order.
        var second = new DateTime(2026, 11, 29, 17, 47, 17, DateTimeKind.Utc);
        GpoBackupInfo Backup(string comment) => new(Guid.NewGuid(), Guid.Empty, "Staging", "corp.example", null, "2026-11-29T17:47:17", comment);
        var (first, ready, last) = (Backup("before an edit"), Backup("staging ready"), Backup("before the next edit"));

        var list = GpoBackupCatalog.Newest([(first, second.AddMilliseconds(324)), (last, second.AddMilliseconds(955)), (ready, second.AddMilliseconds(502))]);

        Assert.Equal([last, ready, first], list);
    }

    [Theory]
    [InlineData(AdCmdlets.ImportGPO)]
    [InlineData(AdCmdlets.CopyGPO)]
    public void Import_and_copy_are_allowed_GroupPolicy_cmdlets(string cmdlet)
    {
        Assert.True(AdCmdlets.IsAllowed(cmdlet));
        Assert.Equal("GroupPolicy", AdCmdlets.RequiredModule(cmdlet));
    }
}
