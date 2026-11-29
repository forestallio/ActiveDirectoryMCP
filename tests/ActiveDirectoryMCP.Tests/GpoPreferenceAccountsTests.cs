using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Tests;

/// <summary>Group Policy Preferences local users and groups (Groups.xml) and services (Services.xml), written directly (PLAN §2 #30, B3a).</summary>
public sealed class GpoPreferenceAccountsTests : IDisposable
{
    private const string Member = "S-1-5-21-1000000001-1000000002-1000000003-1105";
    private const string OtherMember = "S-1-5-21-1000000001-1000000002-1000000003-1106";
    private static readonly string GroupsPath = EditEngine.PreferenceGroupsPath(machine: true);
    private static readonly LocalGroupKey Rdu = new("S-1-5-32-555", "Remote Desktop Users (built-in)");

    // The format of the spike's files, which GPMC's report showed and the client applied (2026-11-29), plus a collection, a filter, a cpassword and options.
    private const string GroupsFile = """
        <?xml version="1.0" encoding="utf-8"?>
        <Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
          <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Remote Desktop Users (built-in)" image="2" changed="2026-11-29 18:30:15" uid="{4E0B68E1-8ABF-4D56-96C8-A4FC539279A9}">
            <Properties action="U" newName="" description="" deleteAllUsers="0" deleteAllGroups="0" removeAccounts="0" groupSid="S-1-5-32-555" groupName="Remote Desktop Users (built-in)">
              <Members><Member name="CONTOSO\Helpdesk" action="ADD" sid="S-1-5-21-1000000001-1000000002-1000000003-1105" /></Members>
            </Properties>
          </Group>
          <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator (built-in)" image="2" changed="2026-11-29 18:30:14" uid="{32440A9E-DECB-44AA-9227-4E2AC4D4BC16}">
            <Properties action="U" newName="LocalRoot" fullName="" description="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" subAuthority="RID_ADMIN" userName="Administrator (built-in)" />
          </User>
          <Collection clsid="{53B533F5-224C-47e3-B01B-CA3B3F3FF4BF}" name="Servers">
            <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="AppAdmins" image="0" changed="2026-11-29 18:30:15" uid="{0D5013C6-FEE5-444C-A669-C9A6AA58FC42}" removePolicy="1">
              <Properties action="C" newName="" description="App admins" deleteAllUsers="1" deleteAllGroups="0" removeAccounts="0" groupSid="" groupName="AppAdmins">
                <Members><Member name="%COMPUTERNAME%\svc-app" action="ADD" sid="" /><Member name="" action="REMOVE" sid="S-1-5-21-1000000001-1000000002-1000000003-1106" /></Members>
              </Properties>
              <Filters><FilterComputer bool="AND" not="0" type="NETBIOS" name="SRV01" /></Filters>
            </Group>
          </Collection>
          <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="kiosk" image="3" changed="2026-11-29 18:30:15" uid="{26935F05-A8E4-447F-82F5-125296795CBF}" disabled="1">
            <Properties action="D" newName="" fullName="Kiosk" description="" changeLogon="0" noChange="0" neverExpires="0" acctDisabled="1" expires="2027-01-31" userName="kiosk" />
          </User>
        </Groups>
        """;

    private const string ServicesFile = """
        <?xml version="1.0" encoding="utf-8"?>
        <NTServices clsid="{2CFB484A-4E96-4b5d-A0B6-093D2F91E6AE}">
          <NTService clsid="{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}" name="Spooler" image="2" changed="2026-11-29 18:30:15" uid="{38502AE8-7C1A-4DAF-A564-A5C2A94E0F5C}">
            <Properties startupType="DISABLED" serviceName="Spooler" serviceAction="STOP" timeout="30" />
          </NTService>
          <NTService clsid="{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}" name="AppSvc" image="2" changed="2026-11-29 18:30:15" uid="{E2BF1DB8-73BB-459F-A05A-2F1238361A54}">
            <Properties startupType="AUTODELAYED" serviceName="AppSvc" serviceAction="RESTART_IF_REQUIRED" timeout="60" accountName="CONTOSO\svc-app" cpassword="abc" firstFailure="RESTART" secondFailure="RESTART" thirdFailure="REBOOT" resetFailCountDelay="1" restartServiceDelay="60000" />
            <Filters><FilterOs bool="AND" not="0" class="NT" version="WIN10" type="NE" edition="NE" sp="NE" /></Filters>
          </NTService>
        </NTServices>
        """;

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-gpo-pref-accounts-" + Guid.NewGuid().ToString("N"));
    private readonly FakeGroupPolicy _gp = new();
    private readonly FakeGpoFiles _files = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly GpoPreferenceEditTools _tools;
    private readonly GpoPreferenceTools _read;

    public GpoPreferenceAccountsTests()
    {
        var executor = new FakeExecutor { Handler = _gp.Handle };
        var time = new ManualTime();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors(), null, _files);
        _tools = new GpoPreferenceEditTools(context, _engine, time);
        _read = new GpoPreferenceTools(context, _files);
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

    private PreferenceGroups Groups => PreferenceGroups.Parse(File(GroupsPath));

    private PreferenceServices Services => PreferenceServices.Parse(File(EditEngine.PreferenceServicesPath));

    [Fact]
    public void Groups_xml_is_read_with_members_built_in_accounts_collections_and_options()
    {
        var file = PreferenceGroups.Parse(GroupsFile);

        Assert.Equal([1, 3], file.Groups.Select(g => g.Order));
        Assert.Equal([2, 4], file.Users.Select(u => u.Order));
        var rdu = file.Groups[0];
        Assert.Equal(("Remote Desktop Users (built-in)", "S-1-5-32-555", "Update"), (rdu.GroupName, rdu.GroupSid, rdu.Action));
        Assert.Equal(new PreferenceGroupMember("CONTOSO\\Helpdesk", Member, "Add"), Assert.Single(rdu.Members));
        var app = file.Groups[1];
        Assert.Equal(("AppAdmins", (string?)null, "Create", "App admins", true, "Servers", true, true),
            (app.GroupName, app.GroupSid, app.Action, app.Description, app.DeleteAllUsers, app.Collection, app.HasTargeting, app.RemoveWhenNotApplied));
        Assert.Equal([new PreferenceGroupMember("%COMPUTERNAME%\\svc-app", null, "Add"), new PreferenceGroupMember(null, OtherMember, "Remove")], app.Members);
        var admin = file.Users[0];
        Assert.Equal(("Administrator", "LocalRoot", true, true, false, "j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"),
            (admin.BuiltIn, admin.NewName, admin.CannotChangePassword, admin.PasswordNeverExpires, admin.AccountDisabled, admin.EncryptedPassword));
        var kiosk = file.Users[1];
        Assert.Equal(("kiosk", (string?)null, "Delete", "2027-01-31", true, true), (kiosk.UserName, kiosk.BuiltIn, kiosk.Action, kiosk.Expires, kiosk.AccountDisabled, kiosk.Disabled));
    }

    [Theory]
    [InlineData("Administrators", "S-1-5-32-544", "Administrators (built-in)")]
    [InlineData("remote desktop users (built-in)", "S-1-5-32-555", "Remote Desktop Users (built-in)")]
    [InlineData("BUILTIN\\Remote Desktop Users", "S-1-5-32-555", "Remote Desktop Users (built-in)")]
    [InlineData("s-1-5-32-580", "S-1-5-32-580", "Remote Management Users (built-in)")]
    [InlineData("S-1-5-32-999", "S-1-5-32-999", "S-1-5-32-999")]
    [InlineData("AppAdmins", null, "AppAdmins")]
    public void Groups_are_keyed_by_the_sid_of_built_in_groups_and_by_name_otherwise(string input, string? sid, string name) =>
        Assert.Equal(new LocalGroupKey(sid, name), PreferenceGroups.GroupKey(input));

    [Fact]
    public void Users_are_keyed_by_built_in_account_or_name_and_domain_names_are_refused()
    {
        Assert.Equal(new LocalUserKey("RID_ADMIN", "Administrator (built-in)"), PreferenceGroups.UserKey(null, "Administrator"));
        Assert.Equal(new LocalUserKey("RID_GUEST", "Guest (built-in)"), PreferenceGroups.UserKey("Guest (built-in)", null));
        Assert.Equal(new LocalUserKey(null, "Administrator"), PreferenceGroups.UserKey("Administrator", null));
        Assert.Throws<ArgumentException>(() => PreferenceGroups.UserKey("CONTOSO\\x", null));
        Assert.Throws<ArgumentException>(() => PreferenceGroups.UserKey(null, "Root"));
        Assert.Throws<ArgumentException>(() => PreferenceGroups.GroupKey("CONTOSO\\Helpdesk"));
    }

    [Fact]
    public void Setting_a_group_changes_its_first_item_in_place_and_its_member_entries_one_by_one()
    {
        var file = PreferenceGroups.Parse(GroupsFile);
        var app = new LocalGroupKey(null, "appadmins");

        var removed = file.Set(app, new LocalGroupChange("Update", NewName: "AppOwners", Add: [new PreferenceGroupMember(null, OtherMember, "Add")],
            Drop: [new PreferenceGroupMember("%computername%\\svc-app", null, "Drop")]), new DateTime(2026, 11, 29, 12, 0, 0, DateTimeKind.Utc));

        Assert.Equal(0, removed);
        var changed = Assert.Single(file.Matching(app));
        Assert.Equal(("Update", "AppOwners", "App admins", true, "Servers", true, "{0D5013C6-FEE5-444C-A669-C9A6AA58FC42}", "2026-11-29 12:00:00"),
            (changed.Action, changed.NewName, changed.Description, changed.DeleteAllUsers, changed.Collection, changed.HasTargeting, changed.Uid, changed.Changed));
        Assert.Equal(new PreferenceGroupMember(null, OtherMember, "Add"), Assert.Single(changed.Members));
        Assert.Equal([1, 3], file.Groups.Select(g => g.Order));
        Assert.Equal(PreferenceGroups.Parse(GroupsFile).MatchingXml(Rdu), file.MatchingXml(Rdu));
    }

    [Fact]
    public void A_new_group_goes_to_the_end_with_GPMC_attributes_and_a_second_item_of_it_is_removed()
    {
        var file = PreferenceGroups.Parse(GroupsFile);
        file.Set(PreferenceGroups.GroupKey("Administrators"), new LocalGroupChange("Update", Add: [new PreferenceGroupMember("CONTOSO\\Admins", Member, "Add")]), DateTime.UtcNow);
        var text = file.Format();
        Assert.Contains("<Properties action=\"U\" newName=\"\" description=\"\" deleteAllUsers=\"0\" deleteAllGroups=\"0\" removeAccounts=\"0\" groupSid=\"S-1-5-32-544\" groupName=\"Administrators (built-in)\">", text);
        Assert.Contains("<Member name=\"CONTOSO\\Admins\" action=\"ADD\" sid=\"" + Member + "\" />", text);
        var twice = PreferenceGroups.Parse(text.Replace("groupSid=\"S-1-5-32-544\"", "groupSid=\"S-1-5-32-555\""));
        Assert.Equal(2, twice.Matching(Rdu).Count);

        var removed = twice.Set(Rdu, new LocalGroupChange("Update", Remove: [new PreferenceGroupMember("CONTOSO\\Helpdesk", Member, "Remove")]), DateTime.UtcNow);

        Assert.Equal(1, removed);
        Assert.Equal(new PreferenceGroupMember("CONTOSO\\Helpdesk", Member, "Remove"), Assert.Single(Assert.Single(twice.Matching(Rdu)).Members));
        Assert.Equal(System.Text.Json.JsonSerializer.Serialize(twice.Groups), System.Text.Json.JsonSerializer.Serialize(PreferenceGroups.Parse(twice.Format()).Groups));
    }

    [Fact]
    public void Setting_a_user_keeps_what_is_not_given_and_clears_a_stored_password_only_when_asked()
    {
        var file = PreferenceGroups.Parse(GroupsFile);
        var admin = PreferenceGroups.UserKey(null, "Administrator");

        file.Set(admin, new LocalUserChange("Update", AccountDisabled: true, Expires: "2027-12-31"), DateTime.UtcNow);
        var kept = Assert.Single(file.Matching(admin));
        Assert.Equal(("LocalRoot", true, true, "2027-12-31", "j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"), (kept.NewName, kept.AccountDisabled, kept.CannotChangePassword, kept.Expires, kept.EncryptedPassword));

        file.Set(admin, new LocalUserChange("Update", Expires: string.Empty, ClearStoredPassword: true), DateTime.UtcNow);
        var cleared = Assert.Single(file.Matching(admin));
        Assert.Equal(((string?)null, (string?)null, true), (cleared.Expires, cleared.EncryptedPassword, cleared.AccountDisabled));

        file.Set(new LocalUserKey(null, "operator"), new LocalUserChange("Create", FullName: "Operator", NewName: "ignored"), DateTime.UtcNow);
        Assert.Contains("<Properties action=\"C\" newName=\"\" fullName=\"Operator\" description=\"\" changeLogon=\"0\" noChange=\"0\" neverExpires=\"0\" acctDisabled=\"0\" userName=\"operator\" />", file.Format());
        Assert.Empty(file.Matching(new LocalUserKey(null, "Administrator")));
    }

    [Fact]
    public void Services_xml_is_read_and_a_service_changed_in_place_keeps_its_account_and_recovery()
    {
        var file = PreferenceServices.Parse(ServicesFile);
        Assert.Equal(("Spooler", "Disabled", "Stop", (int?)30), (file.Items[0].ServiceName, file.Items[0].StartupType, file.Items[0].ServiceAction, file.Items[0].Timeout));
        var app = file.Items[1];
        Assert.Equal(("AUTODELAYED", "RESTART_IF_REQUIRED", "CONTOSO\\svc-app", "abc", "REBOOT", true),
            (app.StartupType, app.ServiceAction, app.AccountName, app.EncryptedPassword, app.ThirdFailure, app.HasTargeting));

        file.Set("appsvc", "Manual", null, null, disabled: false, DateTime.UtcNow);

        var changed = Assert.Single(file.Matching("AppSvc"));
        Assert.Equal(("Manual", "RESTART_IF_REQUIRED", (int?)60, "CONTOSO\\svc-app", "RESTART", true), (changed.StartupType, changed.ServiceAction, changed.Timeout, changed.AccountName, changed.FirstFailure, changed.HasTargeting));
        file.Set("Wecsvc", null, "Start", null, disabled: false, DateTime.UtcNow);
        Assert.Contains("<Properties startupType=\"NOCHANGE\" serviceName=\"Wecsvc\" serviceAction=\"START\" timeout=\"30\" />", file.Format());
        Assert.Throws<ArgumentException>(() => file.Set("x", "AutoDelayed", null, null, false, DateTime.UtcNow));
        Assert.Throws<ArgumentException>(() => file.Set("x", null, null, 256, false, DateTime.UtcNow));
        Assert.Throws<ArgumentException>(() => PreferenceServices.ServiceName("C:\\x"));
    }

    [Fact]
    public async Task A_local_group_preference_is_written_saved_recorded_and_rolled_back_to_no_file()
    {
        var change = await _tools.SetGpoPreferenceLocalGroup("Test GPO", "Remote Desktop Users", addMembers: [Member, "%COMPUTERNAME%\\svc"], cancellationToken: Ct);

        var item = Assert.Single(Groups.Matching(Rdu));
        Assert.Equal(new string?[] { Member, null }, item.Members.Select(m => m.Sid));
        Assert.Equal("%COMPUTERNAME%\\svc", item.Members[1].Name);
        Assert.Equal(System.Text.Encoding.UTF8, _files.Encodings[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, GroupsPath)]);
        Assert.Equal((FakeGroupPolicy.GpoId, true, EditEngine.PreferenceGroupsExtension), _files.Saves.Single());
        Assert.True(_files.SavedMachine.Single());
        var record = _store.Get(change.ChangeId!)!;
        Assert.Equal((ChangeOperations.GpoPreference, "LocalGroup", "S-1-5-32-555"), (record.Operation, record.Details["kind"]!.GetValue<string>(), record.Details["groupSid"]!.GetValue<string>()));

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, Ct);

        Assert.Null(File(GroupsPath));
        Assert.False(_files.Saves.Last().Add);
    }

    [Fact]
    public async Task Users_and_groups_share_the_file_and_a_rollback_restores_only_its_own_items()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, GroupsPath)] = GroupsFile;
        var original = PreferenceGroups.Parse(GroupsFile);
        var admin = PreferenceGroups.UserKey(null, "Administrator");

        var user = await _tools.SetGpoPreferenceLocalUser("Test GPO", builtIn: PreferenceBuiltInAccount.Administrator, accountDisabled: true, cancellationToken: Ct);
        var group = await _tools.SetGpoPreferenceLocalGroup("Test GPO", "S-1-5-32-555", removeMembers: [OtherMember], cancellationToken: Ct);
        Assert.True(Assert.Single(Groups.Matching(admin)).AccountDisabled);

        await _engine.RollbackAsync(user.ChangeId!, dryRun: false, force: false, Ct);

        Assert.Equal(original.MatchingXml(admin), Groups.MatchingXml(admin));
        Assert.Equal(2, Assert.Single(Groups.Matching(Rdu)).Members.Count);
        Assert.NotNull(group.ChangeId);
    }

    [Fact]
    public async Task A_rollback_stops_when_the_group_changed_afterwards()
    {
        var change = await _tools.SetGpoPreferenceLocalGroup("Test GPO", "Administrators", addMembers: [Member], cancellationToken: Ct);
        var edited = Groups;
        edited.Set(PreferenceGroups.GroupKey("Administrators"), new LocalGroupChange("Update", Add: [new PreferenceGroupMember(null, OtherMember, "Add")]), DateTime.UtcNow);
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, GroupsPath)] = edited.Format();

        var refused = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, Ct));
        Assert.Contains("local group Administrators (built-in) (S-1-5-32-544) changed after this change", refused.Message);
    }

    [Fact]
    public async Task User_side_groups_go_to_the_user_file()
    {
        await _tools.SetGpoPreferenceLocalGroup("Test GPO", "Administrators", GpoPreferenceContext.User, addMembers: [Member], cancellationToken: Ct);

        Assert.Single(PreferenceGroups.Parse(File(EditEngine.PreferenceGroupsPath(machine: false))).Groups);
        Assert.Null(File(GroupsPath));
        Assert.False(_files.SavedMachine.Single());
        var read = await _read.GetGpoPreferenceLocalUsersAndGroups("Test GPO", GpoPreferenceContext.User, cancellationToken: Ct);
        Assert.Equal(("User", "Administrators (built-in)"), (read.Context, Assert.Single(read.Groups).GroupName));
    }

    [Fact]
    public async Task A_service_preference_is_written_saved_read_and_rolled_back()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, EditEngine.PreferenceServicesPath)] = ServicesFile;
        var original = PreferenceServices.Parse(ServicesFile).MatchingXml("Spooler");

        var change = await _tools.SetGpoPreferenceService("Test GPO", "spooler", PreferenceServiceStartup.Manual, PreferenceServiceAction.Start, cancellationToken: Ct);

        Assert.Equal(("Manual", "Start"), (Services.Matching("Spooler")[0].StartupType, Services.Matching("Spooler")[0].ServiceAction));
        Assert.Equal((FakeGroupPolicy.GpoId, true, EditEngine.PreferenceServicesExtension), _files.Saves.Single());
        var read = await _read.GetGpoPreferenceServices("Test GPO", "SPOOLER", cancellationToken: Ct);
        Assert.Equal("Manual", Assert.Single(read.Items).StartupType);
        Assert.Equal("Service", _store.Get(change.ChangeId!)!.Details["kind"]!.GetValue<string>());

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, Ct);

        Assert.Equal(original, Services.MatchingXml("Spooler"));
        Assert.Equal("AUTODELAYED", Services.Matching("AppSvc")[0].StartupType);
    }

    [Fact]
    public async Task A_dry_run_or_an_unchanged_item_writes_nothing_and_arguments_are_checked()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, EditEngine.PreferenceServicesPath)] = ServicesFile;

        var dry = await _tools.SetGpoPreferenceService("Test GPO", "Wecsvc", PreferenceServiceStartup.Disabled, dryRun: true, cancellationToken: Ct);
        var same = await _tools.SetGpoPreferenceService("Test GPO", "Spooler", PreferenceServiceStartup.Disabled, PreferenceServiceAction.Stop, cancellationToken: Ct);

        Assert.True(dry.DryRun);
        Assert.Contains("startup Disabled, action NoChange, wait 30 s", dry.After!.Values.OfType<string>().Single());
        Assert.Null(same.ChangeId);
        Assert.Equal(ServicesFile, File(EditEngine.PreferenceServicesPath));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceService("Test GPO", "Spooler", cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceService("Test GPO", "Missing", remove: true, cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceLocalGroup("Test GPO", "Administrators", action: PreferenceAction.Delete, addMembers: [Member], cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceLocalGroup("Test GPO", "Administrators", action: PreferenceAction.Create, newName: "x", cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceLocalUser("Test GPO", "kiosk", PreferenceBuiltInAccount.Guest, cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoPreferenceLocalUser("Test GPO", "kiosk", accountExpires: "31.01.2027", cancellationToken: Ct));
        Assert.Empty(_files.Saves);
        Assert.Empty(_store.List());
    }

    [Fact]
    public void Records_written_before_the_kinds_existed_are_registry_records()
    {
        var spec = PreferenceSpec.FromDetails(new JsonObject { ["machine"] = false, ["hive"] = "HKEY_CURRENT_USER", ["key"] = "Software\\X", ["valueName"] = "V" });

        Assert.Equal(("Registry", EditEngine.PreferenceRegistryPath(machine: false), "HKEY_CURRENT_USER\\Software\\X\\V"), (spec.Kind, spec.Path, spec.Label));
        Assert.Equal("Service", PreferenceSpec.FromDetails(new ServiceSpec("Spooler").Details()).Kind);
    }
}
