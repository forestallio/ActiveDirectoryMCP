using System.Text.Json;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Tests;

/// <summary>Group Policy Preferences registry items written to Registry.xml directly (PLAN §2 #30, §13).</summary>
public sealed class GpoPreferenceTests : IDisposable
{
    private const string Hklm = "HKEY_LOCAL_MACHINE";
    private const string Key = "Software\\Contoso";
    private static readonly string MachinePath = EditEngine.PreferenceRegistryPath(machine: true);

    // As Set-GPPrefRegistryValue wrote it in the lab (formats of the types it writes correctly), plus a collection, a filter and options.
    private const string CmdletFile = """
        <?xml version="1.0" encoding="utf-8"?>
        <RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">
          <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="D" status="D" image="2" changed="2026-11-29 5:39:10" uid="{16D8DD09-DCD5-4080-A6CD-AD78CFCF6AF4}" disabled="0">
            <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Contoso" name="D" type="REG_DWORD" value="0000000A" />
          </Registry>
          <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="Q" status="Q" image="1" changed="2026-11-29 5:39:10" uid="{FBB821F5-4772-4350-BAA6-C5F6048DBF9C}" disabled="0">
            <Properties action="R" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Contoso" name="Q" type="REG_QWORD" value="00000000000000FF" />
          </Registry>
          <Collection clsid="{53B533F5-224C-47e3-B01B-CA3B3F3FF4BF}" name="Team">
            <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="B" status="B" image="0" changed="2026-11-29 5:39:10" uid="{24ADC26C-E8BA-43CC-84B4-20ECD2DFDBFE}" disabled="0" removePolicy="1">
              <Properties action="C" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Contoso" name="B" type="REG_BINARY" value="AB01" />
              <Filters><FilterComputer bool="AND" not="0" type="NETBIOS" name="PC01" /></Filters>
            </Registry>
          </Collection>
          <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="M" status="M" image="2" changed="2026-11-29 5:39:10" uid="{E1BA4278-698D-4E44-9827-F46AB4280888}" disabled="1">
            <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Contoso" name="M" type="REG_MULTI_SZ" value="x y z">
              <Values><Value>x y</Value><Value>z</Value></Values>
            </Properties>
          </Registry>
        </RegistrySettings>
        """;

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-gpo-pref-" + Guid.NewGuid().ToString("N"));
    private readonly FakeGroupPolicy _gp = new();
    private readonly FakeGpoFiles _files = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly GpoPreferenceEditTools _tools;

    public GpoPreferenceTests()
    {
        var executor = new FakeExecutor { Handler = _gp.Handle };
        var time = new ManualTime();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors(), null, _files);
        _tools = new GpoPreferenceEditTools(context, _engine, time);
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string? File(string path) => _files.Files.GetValueOrDefault(FakeGpoFiles.Key(FakeGroupPolicy.GpoId, path));

    private PreferenceRegistry Machine => PreferenceRegistry.Parse(File(MachinePath));

    private static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement;

    [Fact]
    public void A_file_written_by_the_cmdlet_is_read_with_types_values_collections_and_options()
    {
        var items = PreferenceRegistry.Parse(CmdletFile).Items;

        Assert.Equal(["D", "Q", "B", "M"], items.Select(i => i.ValueName));
        Assert.Equal([1, 2, 3, 4], items.Select(i => i.Order));
        Assert.Equal(("DWord", (object?)10L, "Update"), (items[0].Type, items[0].Value, items[0].Action));
        Assert.Equal(("QWord", (object?)255L, "Replace"), (items[1].Type, items[1].Value, items[1].Action));
        Assert.Equal(("Binary", (object?)"AB01", "Team", true, true), (items[2].Type, items[2].Value, items[2].Collection, items[2].HasTargeting, items[2].RemoveWhenNotApplied));
        Assert.Equal(new[] { "x y", "z" }, (string[])items[3].Value!);
        Assert.True(items[3].Disabled);
    }

    [Fact]
    public void Setting_a_value_changes_its_first_item_in_place_and_keeps_targeting_and_options()
    {
        var preferences = PreferenceRegistry.Parse(CmdletFile);

        var removed = preferences.Set(Hklm, Key, "B", "Update", "Binary", "0102", disabled: false, new DateTime(2026, 11, 29, 12, 0, 0, DateTimeKind.Utc));

        Assert.Equal(0, removed);
        var b = Assert.Single(preferences.Matching(Hklm, Key, "b"));
        Assert.Equal(("Update", (object?)"0102", "Team", true, true, "{24ADC26C-E8BA-43CC-84B4-20ECD2DFDBFE}", "2026-11-29 12:00:00"),
            (b.Action, b.Value, b.Collection, b.HasTargeting, b.RemoveWhenNotApplied, b.Uid, b.Changed));
        Assert.Equal(["D", "Q", "B", "M"], preferences.Items.Select(i => i.ValueName));
    }

    [Fact]
    public void A_new_value_is_added_at_the_end_and_further_items_of_a_value_are_removed()
    {
        var preferences = PreferenceRegistry.Parse(CmdletFile);
        preferences.Set(Hklm, Key, "S", "Create", "String", "hello world", disabled: false, DateTime.UtcNow);
        preferences.Set(Hklm, Key, "S2", "Update", "String", "second", disabled: false, DateTime.UtcNow);
        var text = preferences.Format().Replace("name=\"S2\" status=\"S2\"", "name=\"S\" status=\"S\"").Replace("name=\"S2\" type", "name=\"S\" type");
        var twice = PreferenceRegistry.Parse(text);
        Assert.Equal(2, twice.Matching(Hklm, Key, "S").Count);

        var removed = twice.Set(Hklm, Key, "S", "Update", "ExpandString", "%windir%\\x & \"q\"", disabled: true, DateTime.UtcNow);

        Assert.Equal(1, removed);
        var s = Assert.Single(twice.Matching(Hklm, Key, "S"));
        Assert.Equal(("ExpandString", (object?)"%windir%\\x & \"q\"", true), (s.Type, s.Value, s.Disabled));
        Assert.Equal(["D", "Q", "B", "M", "S"], twice.Items.Select(i => i.ValueName));
        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<RegistrySettings clsid=\"{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}\">", twice.Format());
        Assert.Equal(JsonSerializer.Serialize(twice.Items), JsonSerializer.Serialize(PreferenceRegistry.Parse(twice.Format()).Items));
    }

    [Theory]
    [InlineData("REG_DWORD", 10L, "0000000A")]
    [InlineData("REG_QWORD", 255L, "00000000000000FF")]
    [InlineData("REG_BINARY", "ab01", "AB01")]
    [InlineData("REG_SZ", "hello world", "hello world")]
    public void Values_are_encoded_as_the_cmdlet_encodes_the_types_it_gets_right(string type, object value, string expected) =>
        Assert.Equal(expected, PreferenceRegistry.Encode(type, value));

    [Fact]
    public void Keys_and_values_are_checked()
    {
        Assert.Equal((Hklm, "Software\\Contoso"), PreferenceRegistry.SplitKey("HKLM\\Software\\Contoso\\"));
        Assert.Equal(("HKEY_CURRENT_USER", "Software\\X"), PreferenceRegistry.SplitKey("hkey_current_user\\Software\\X"));
        Assert.Throws<ArgumentException>(() => PreferenceRegistry.SplitKey("Software\\Contoso"));
        Assert.Throws<ArgumentException>(() => PreferenceRegistry.SplitKey("HKLM"));
        Assert.Throws<ArgumentException>(() => PreferenceRegistry.Encode("REG_DWORD", 4294967296L));
        Assert.Throws<ArgumentException>(() => PreferenceRegistry.Encode("REG_BINARY", "ABC"));
        Assert.Throws<ArgumentException>(() => PreferenceRegistry.Encode("REG_SZ", "a\0b"));
    }

    [Fact]
    public async Task A_computer_preference_is_written_saved_and_rolled_back_to_no_file()
    {
        var change = await _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "S", type: PreferenceValueType.String, value: Json("\"hello world\""), cancellationToken: Ct);

        Assert.Equal("hello world", Assert.Single(Machine.Matching(Hklm, Key, "S")).Value);
        Assert.Equal(System.Text.Encoding.UTF8, _files.Encodings[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, MachinePath)]);
        Assert.Equal((FakeGroupPolicy.GpoId, true, EditEngine.PreferenceRegistryExtension), _files.Saves.Single());
        Assert.True(_files.SavedMachine.Single());
        var record = _store.Get(change.ChangeId!)!;
        Assert.Equal((ChangeOperations.GpoPreference, true), (record.Operation, record.Reversible));
        Assert.Contains(_gp.Commands, c => c.Name == ActiveDirectoryMCP.Core.Execution.AdCmdlets.BackupGPO);

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, Ct);

        Assert.Null(File(MachinePath));
        Assert.False(_files.Saves.Last().Add);
    }

    [Fact]
    public async Task A_rollback_restores_only_its_own_value_and_its_exact_items()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, MachinePath)] = CmdletFile;
        var original = PreferenceRegistry.Parse(CmdletFile).MatchingXml(Hklm, Key, "B");

        var changeB = await _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "B", action: PreferenceAction.Delete, cancellationToken: Ct);
        var changeD = await _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "D", type: PreferenceValueType.DWord, value: Json("11"), cancellationToken: Ct);
        Assert.Equal("Delete", Machine.Matching(Hklm, Key, "B")[0].Action);

        await _engine.RollbackAsync(changeB.ChangeId!, dryRun: false, force: false, Ct);

        Assert.Equal(original, Machine.MatchingXml(Hklm, Key, "B"));
        Assert.Equal(11L, Machine.Matching(Hklm, Key, "D")[0].Value);
        Assert.NotNull(changeD.ChangeId);
    }

    [Fact]
    public async Task A_rollback_stops_when_the_value_changed_afterwards()
    {
        var change = await _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "D", type: PreferenceValueType.DWord, value: Json("1"), cancellationToken: Ct);
        var edited = Machine;
        edited.Set(Hklm, Key, "D", "Update", "DWord", 2L, disabled: false, DateTime.UtcNow);
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, MachinePath)] = edited.Format();

        var refused = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, Ct));
        Assert.Contains("changed after this change", refused.Message);
    }

    [Fact]
    public async Task User_preferences_go_to_the_user_file_and_the_user_side_is_saved()
    {
        await _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKCU\\Software\\Contoso", "Theme", GpoPreferenceContext.User, type: PreferenceValueType.MultiString,
            value: Json("[\"a\",\"b\"]"), cancellationToken: Ct);

        var user = PreferenceRegistry.Parse(File(EditEngine.PreferenceRegistryPath(machine: false)));
        Assert.Equal(new[] { "a", "b" }, (string[])Assert.Single(user.Matching("HKEY_CURRENT_USER", Key, "Theme")).Value!);
        Assert.Null(File(MachinePath));
        Assert.False(_files.SavedMachine.Single());
    }

    [Fact]
    public async Task A_dry_run_or_an_unchanged_value_writes_nothing_and_arguments_are_checked()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, MachinePath)] = CmdletFile;

        var dry = await _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "New", type: PreferenceValueType.String, value: Json("\"x\""), dryRun: true, cancellationToken: Ct);
        var same = await _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "D", type: PreferenceValueType.DWord, value: Json("10"), cancellationToken: Ct);

        Assert.True(dry.DryRun);
        Assert.Contains("Update String 'x'", dry.After!.Values.OfType<string>().Single());
        Assert.Null(same.ChangeId);
        Assert.Equal(CmdletFile, File(MachinePath));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "X", cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceRegistryValue("Test GPO", "HKLM\\Software\\Contoso", "Missing", remove: true, cancellationToken: Ct));
        Assert.Empty(_files.Saves);
        Assert.Empty(_store.List());
    }
}
