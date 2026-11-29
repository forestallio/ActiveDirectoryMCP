using System.Text;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Tests;

/// <summary>Advanced Audit Policy of a GPO, audit.csv (PLAN §2 #30, B2).</summary>
public sealed class GpoAuditTests : IDisposable
{
    private static readonly Guid Logon = new("0cce9215-69ae-11d9-bed3-505054503030");
    private static readonly Guid ProcessCreation = new("0cce922b-69ae-11d9-bed3-505054503030");
    private static readonly Guid IpsecDriver = new("0cce9213-69ae-11d9-bed3-505054503030");
    private const string Path = EditEngine.AuditPolicyPath;

    // As GPMC writes it, plus an audit option line and a global object access line that are kept as they are.
    private const string GpmcFile =
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n"
        + ",System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3\r\n"
        + ",System,Option:CrashOnAuditFail,,Disabled,,0\r\n"
        + ",System,Audit Process Creation,{0cce922b-69ae-11d9-bed3-505054503030},Success,,1\r\n"
        + ",File,Global Object Access Auditing,,,,\"S:(AU;SA;FA;;;WD)\"\r\n";

    private readonly string _folder = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "admcp-gpo-audit-" + Guid.NewGuid().ToString("N"));
    private readonly FakeGroupPolicy _gp = new();
    private readonly FakeGpoFiles _files = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly GpoAuditEditTools _tools;

    public GpoAuditTests()
    {
        var executor = new FakeExecutor { Handler = _gp.Handle };
        var time = new ManualTime();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors(), null, _files);
        _tools = new GpoAuditEditTools(context, _engine);
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string? File => _files.Files.GetValueOrDefault(FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path));

    private AuditCsv Csv => AuditCsv.Parse(File);

    [Fact]
    public void A_GPMC_file_is_read_and_written_back_with_its_other_lines()
    {
        var csv = AuditCsv.Parse("﻿" + GpmcFile);

        Assert.Equal([Logon, ProcessCreation], csv.Rows.Select(r => r.Guid));
        Assert.Equal(AuditSetting.SuccessAndFailure, AuditCsv.SettingOf(csv.Rows[0]));
        Assert.Equal(2, csv.OtherLines.Count);
        Assert.Equal(GpmcFile, csv.Format());
    }

    [Fact]
    public void Lines_are_written_as_GPMC_writes_them_and_changed_in_place()
    {
        var logon = AuditSubcategories.Find("logon");
        Assert.Equal(",System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},No Auditing,,0", AuditCsv.LineFor(logon, AuditSetting.NoAuditing));

        var csv = AuditCsv.Parse(GpmcFile);
        csv.SetLine(Logon, AuditCsv.LineFor(logon, AuditSetting.Failure));
        csv.SetLine(IpsecDriver, AuditCsv.LineFor(AuditSubcategories.Find("IPsec Driver"), AuditSetting.Success));
        csv.SetLine(ProcessCreation, null);

        Assert.Equal([Logon, IpsecDriver], csv.Rows.Select(r => r.Guid));
        Assert.Equal("Failure", csv.Rows[0].Inclusion);
        Assert.StartsWith(AuditCsv.Header + "\r\n,System,Audit Logon,", csv.Format());
        Assert.Throws<ArgumentException>(() => csv.SetLine(Logon, AuditCsv.LineFor(AuditSubcategories.Find("IPsec Driver"), AuditSetting.Success)));
    }

    [Theory]
    [InlineData("Process Creation")]
    [InlineData("audit process creation")]
    [InlineData("{0CCE922B-69AE-11D9-BED3-505054503030}")]
    public void Subcategories_are_found_by_Windows_name_GPMC_name_or_GUID(string text) => Assert.Equal(ProcessCreation, AuditSubcategories.Find(text).Guid);

    [Fact]
    public void The_subcategory_table_has_unique_GUIDs_and_the_GPMC_names_that_differ()
    {
        Assert.Equal(60, AuditSubcategories.All.Select(s => s.Guid).Distinct().Count());
        Assert.Equal("Audit PNP Activity", AuditSubcategories.Find("Plug and Play Events").GpoName);
        Assert.Equal("Plug and Play Events", AuditSubcategories.Find("Audit PNP Activity").Name);
        Assert.Throws<ArgumentException>(() => AuditSubcategories.Find("Logon Events"));
        Assert.Throws<ArgumentException>(() => AuditSubcategories.Find(Guid.NewGuid().ToString()));
    }

    [Fact]
    public async Task A_subcategory_is_written_saved_and_rolled_back_to_no_file()
    {
        var change = await _tools.SetGpoAuditPolicy("Test GPO", "Process Creation", GpoAuditChoice.Success, cancellationToken: Ct);

        Assert.Equal(AuditSetting.Success, AuditCsv.SettingOf(Csv.Rows.Single()));
        var encoding = _files.Encodings[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path)];
        Assert.True(encoding is UTF8Encoding && encoding.GetPreamble().Length == 0, "audit.csv is written without a byte order mark");
        Assert.Equal((FakeGroupPolicy.GpoId, true, EditEngine.AuditExtension), _files.Saves.Single());
        var record = _store.Get(change.ChangeId!)!;
        Assert.Equal((ChangeOperations.GpoAudit, true), (record.Operation, record.Reversible));
        Assert.Equal("Success", change.After!["Audit Process Creation"]);

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, Ct);

        Assert.Null(File);
        Assert.False(_files.Saves.Last().Add);
    }

    [Fact]
    public async Task A_rollback_puts_back_only_its_own_line_and_NoAuditing_is_not_NotConfigured()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path)] = GpmcFile;

        var noAuditing = await _tools.SetGpoAuditPolicy("Test GPO", "Audit Logon", GpoAuditChoice.NoAuditing, cancellationToken: Ct);
        var notConfigured = await _tools.SetGpoAuditPolicy("Test GPO", "Process Creation", GpoAuditChoice.NotConfigured, cancellationToken: Ct);
        Assert.Equal("0", Csv.Rows.Single().SettingValue);

        await _engine.RollbackAsync(noAuditing.ChangeId!, dryRun: false, force: false, Ct);

        Assert.Equal([Logon], Csv.Rows.Select(r => r.Guid));
        Assert.Equal(",System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3", Csv.Line(Logon));
        Assert.Equal(2, Csv.OtherLines.Count);
        Assert.NotNull(notConfigured.ChangeId);
    }

    [Fact]
    public async Task A_rollback_stops_when_the_line_changed_afterwards_and_a_dry_run_writes_nothing()
    {
        var dry = await _tools.SetGpoAuditPolicy("Test GPO", "Logon", GpoAuditChoice.SuccessAndFailure, dryRun: true, cancellationToken: Ct);
        Assert.True(dry.DryRun);
        Assert.Null(File);
        Assert.Empty(_files.Saves);

        var change = await _tools.SetGpoAuditPolicy("Test GPO", "Logon", GpoAuditChoice.SuccessAndFailure, cancellationToken: Ct);
        var same = await _tools.SetGpoAuditPolicy("Test GPO", "Logon", GpoAuditChoice.SuccessAndFailure, cancellationToken: Ct);
        Assert.Null(same.ChangeId);
        var edited = Csv;
        edited.SetLine(Logon, AuditCsv.LineFor(AuditSubcategories.Find("Logon"), AuditSetting.Failure));
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path)] = edited.Format();

        var refused = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, Ct));
        Assert.Contains("Audit Logon is now", refused.Message);
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoAuditPolicy("Test GPO", "No such thing", GpoAuditChoice.Success, cancellationToken: Ct));
    }

    [Fact]
    public void The_read_tool_lists_configured_and_on_request_all_subcategories()
    {
        var some = GpoAuditTools.Describe(AuditCsv.Parse(GpmcFile), "Test GPO", FakeGroupPolicy.GpoId, "x", includeNotConfigured: false, "dc1");
        var all = GpoAuditTools.Describe(AuditCsv.Parse(GpmcFile), "Test GPO", FakeGroupPolicy.GpoId, "x", includeNotConfigured: true, "dc1");

        Assert.Equal([("Logon/Logoff", "Logon", "SuccessAndFailure"), ("Detailed Tracking", "Process Creation", "Success")],
            some.Settings.Select(s => (s.Category, s.Subcategory, s.Setting!)));
        Assert.Equal(60, all.Settings.Count);
        Assert.Equal(58, all.Settings.Count(s => s.Setting is null));
        Assert.Equal(2, some.OtherLines.Count);
    }
}
