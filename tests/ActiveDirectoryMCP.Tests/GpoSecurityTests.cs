using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Tests;

/// <summary>GPO files in memory: what was written, deleted and saved (IGroupPolicyObject.Save).</summary>
internal sealed class FakeGpoFiles : IGpoFiles
{
    public Dictionary<string, string> Files { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<(Guid Gpo, bool Add, Guid Extension)> Saves { get; } = [];

    public List<bool> SavedMachine { get; } = [];

    public bool FailSave { get; set; }

    public static string Key(Guid gpo, string path) => $"{gpo}|{path}";

    public Task<string?> ReadTextAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken) =>
        Task.FromResult(Files.TryGetValue(Key(gpo, relativePath), out var text) ? text : null);

    public Dictionary<string, System.Text.Encoding> Encodings { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Task WriteTextAsync(string server, string domain, Guid gpo, string relativePath, string text, System.Text.Encoding encoding, CancellationToken cancellationToken)
    {
        Encodings[Key(gpo, relativePath)] = encoding;
        EditScope.Wrote("write " + relativePath);
        Files[Key(gpo, relativePath)] = text;
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken)
    {
        EditScope.Wrote("delete " + relativePath);
        Files.Remove(Key(gpo, relativePath));
        return Task.CompletedTask;
    }

    public Task SaveAsync(string server, string domainDistinguishedName, Guid gpo, bool machine, bool add, Guid extension, Guid snapin, CancellationToken cancellationToken)
    {
        EditScope.Wrote("save");
        if (FailSave)
        {
            throw new AdCommandException(AdErrorKind.Timeout, "IGroupPolicyObject.Save", "Saving did not finish; the outcome of this change is uncertain.");
        }

        Saves.Add((gpo, add, extension));
        SavedMachine.Add(machine);
        return Task.CompletedTask;
    }
}

public sealed class GpoSecurityTests : IDisposable
{
    private const string Administrators = "S-1-5-32-544";
    private const string LocalService = "S-1-5-19";
    private const string RemoteDesktopUsers = "S-1-5-32-555";
    private const string Path = EditEngine.SecurityTemplatePath;
    private readonly string _folder = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "admcp-gpo-security-" + Guid.NewGuid().ToString("N"));
    private readonly FakeGroupPolicy _gp = new();
    private readonly FakeGpoFiles _files = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly GpoSecurityEditTools _tools;

    public GpoSecurityTests()
    {
        var executor = new FakeExecutor { Handler = _gp.Handle };
        var time = new ManualTime();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors(), null, _files);
        _tools = new GpoSecurityEditTools(context, _engine);
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string? Template => _files.Files.GetValueOrDefault(FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path));

    private SecurityTemplate Parsed => SecurityTemplate.Parse(Template);

    private const string GpmcTemplate =
        "﻿[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\nNewAdministratorName = \"Admin2\"\r\n"
        + "[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1\r\nMACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\LegalNoticeText=7,line one,line two\r\n"
        + "[Privilege Rights]\r\nSeTimeZonePrivilege = *S-1-5-19,*S-1-5-32-544\r\n[Group Membership]\r\n*S-1-5-32-555__Memberof =\r\n*S-1-5-32-555__Members = *S-1-5-32-544\r\n"
        + "[File Security]\r\n\"%SystemRoot%\\x\",2,\"D:PAR(A;OICI;FA;;;BA)\"\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n";

    [Fact]
    public void A_GPMC_template_is_parsed_and_written_back_with_every_line_kept()
    {
        var template = SecurityTemplate.Parse(GpmcTemplate);

        Assert.Equal("14", template.Get(SecurityTemplate.SystemAccess, "minimumpasswordlength"));
        Assert.Equal("*S-1-5-19,*S-1-5-32-544", template.Get(SecurityTemplate.PrivilegeRights, "SeTimeZonePrivilege"));
        Assert.Equal(string.Empty, template.Get(SecurityTemplate.GroupMembership, "*S-1-5-32-555__Memberof"));
        Assert.Contains(template.Entries, e => e.Section == "File Security" && e.Value is null && e.Key.StartsWith("\"%SystemRoot%", StringComparison.Ordinal));

        var text = template.Format();
        Assert.StartsWith("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n", text);
        Assert.Contains("MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1\r\n", text);
        Assert.Contains("SeTimeZonePrivilege = *S-1-5-19,*S-1-5-32-544\r\n", text);
        Assert.Contains("\"%SystemRoot%\\x\",2,\"D:PAR(A;OICI;FA;;;BA)\"\r\n", text);
        Assert.Equal(template.Entries, SecurityTemplate.Parse(text).Entries);
    }

    [Fact]
    public void Setting_and_removing_lines_keeps_the_others_and_drops_an_emptied_section()
    {
        var template = SecurityTemplate.Parse(GpmcTemplate);
        template.Set(SecurityTemplate.SystemAccess, "MinimumPasswordLength", "16");
        template.Set(SecurityTemplate.KerberosPolicy, "MaxClockSkew", "5");
        template.Set(SecurityTemplate.PrivilegeRights, "SeTimeZonePrivilege", null);

        Assert.Equal("16", template.Get(SecurityTemplate.SystemAccess, "MinimumPasswordLength"));
        Assert.Equal(["MinimumPasswordLength", "NewAdministratorName"], template.Keys(SecurityTemplate.SystemAccess));
        Assert.DoesNotContain("[Privilege Rights]", template.Format());
        Assert.Contains("[Kerberos Policy]\r\nMaxClockSkew = 5\r\n", template.Format());
        Assert.Throws<ArgumentException>(() => template.Set(SecurityTemplate.SystemAccess, "Bad=Key", "1"));
        Assert.Throws<ArgumentException>(() => template.Set(SecurityTemplate.SystemAccess, "X", "1\r\n[Privilege Rights]"));
    }

    [Theory]
    [InlineData(1, "Logon", "1,\"Logon\"")]
    [InlineData(4, 537395200L, "4,537395200")]
    public void Registry_values_are_written_as_the_template_writes_them(int type, object value, string expected)
    {
        Assert.Equal(expected, SecurityTemplate.FormatRegistryValue(type, value));
        Assert.Equal(value, SecurityTemplate.ParseRegistryValue(expected).Value);
    }

    [Fact]
    public void Registry_value_types_round_trip_and_unsafe_text_is_refused()
    {
        Assert.Equal("7,a,b", SecurityTemplate.FormatRegistryValue(7, new[] { "a", "b" }));
        Assert.Equal(new[] { "a", "b" }, SecurityTemplate.ParseRegistryValue("7,a,b").Value);
        Assert.Equal((7, (object?)Array.Empty<string>()), SecurityTemplate.ParseRegistryValue("7,"));
        Assert.Throws<ArgumentException>(() => SecurityTemplate.FormatRegistryValue(1, "say \"hi\""));
        Assert.Throws<ArgumentException>(() => SecurityTemplate.FormatRegistryValue(7, new[] { "a,b" }));
        Assert.Throws<ArgumentException>(() => SecurityTemplate.FormatRegistryValue(4, 4294967296L));
        Assert.Equal("\"Admin2\"", SecurityTemplate.FormatPolicyValue("Admin2"));
        Assert.Equal("Admin2", SecurityTemplate.ParsePolicyValue("\"Admin2\""));
        Assert.Equal(14L, SecurityTemplate.ParsePolicyValue("14"));
    }

    [Theory]
    [InlineData("HKLM\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash", "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash")]
    [InlineData("hkey_local_machine\\Software\\X\\Y\\", "MACHINE\\Software\\X\\Y")]
    public void Security_option_keys_are_written_under_MACHINE(string input, string expected) => Assert.Equal(expected, GpoSecurityEditTools.MachineKey(input));

    [Fact]
    public void Security_option_keys_outside_HKLM_are_refused()
    {
        Assert.Throws<ArgumentException>(() => GpoSecurityEditTools.MachineKey("HKCU\\Software\\X\\Y"));
        Assert.Throws<ArgumentException>(() => GpoSecurityEditTools.MachineKey("MACHINE\\OnlyOnePart"));
    }

    [Fact]
    public void The_read_tool_describes_rights_groups_options_and_policies()
    {
        var result = GpoSecurityTools.Describe(SecurityTemplate.Parse(GpmcTemplate), "Test GPO", FakeGroupPolicy.GpoId, "x", exists: true, "dc1");

        Assert.True(result.Configured);
        var right = Assert.Single(result.UserRights);
        Assert.Equal(("SeTimeZonePrivilege", 2), (right.Right, right.Principals.Count));
        Assert.Equal(LocalService, right.Principals[0].Sid);
        var group = Assert.Single(result.RestrictedGroups);
        Assert.Equal(RemoteDesktopUsers, group.Group.Sid);
        Assert.Equal([Administrators], group.Members!.Select(m => m.Sid));
        Assert.Empty(group.MemberOf!);
        Assert.Contains(result.SecurityOptions, o => o.Type == "DWord" && Equals(o.Value, 1L) && o.Key.EndsWith("NoLMHash", StringComparison.Ordinal));
        Assert.Contains(result.SecurityOptions, o => o.Type == "MultiString" && ((string[])o.Value!).Length == 2);
        Assert.Contains(result.Policies, p => p.Name == "NewAdministratorName" && Equals(p.Value, "Admin2"));
        Assert.Single(result.OtherEntries);
    }

    [Fact]
    public async Task Adding_to_a_user_right_writes_the_template_saves_the_extension_and_rolls_back()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path)] = GpmcTemplate;

        var change = await _tools.SetGpoUserRight("Test GPO", "SeTimeZonePrivilege", add: [RemoteDesktopUsers, Administrators], cancellationToken: Ct);

        Assert.Equal("*S-1-5-19,*S-1-5-32-544,*S-1-5-32-555", Parsed.Get(SecurityTemplate.PrivilegeRights, "SeTimeZonePrivilege"));
        Assert.Equal((FakeGroupPolicy.GpoId, true, EditEngine.SecurityExtension), _files.Saves.Single());
        Assert.Contains(_gp.Commands, c => c.Name == AdCmdlets.BackupGPO);
        var record = _store.Get(change.ChangeId!)!;
        Assert.Equal((ChangeOperations.GpoSecurity, true), (record.Operation, record.Reversible));
        Assert.Equal("*S-1-5-19,*S-1-5-32-544", TypedValue.Decode(record.Before["Privilege Rights|SeTimeZonePrivilege"]));

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        Assert.Equal("*S-1-5-19,*S-1-5-32-544", Parsed.Get(SecurityTemplate.PrivilegeRights, "SeTimeZonePrivilege"));
        Assert.Equal("14", Parsed.Get(SecurityTemplate.SystemAccess, "MinimumPasswordLength"));
    }

    [Fact]
    public async Task The_last_setting_removed_deletes_the_template_and_takes_the_extension_out()
    {
        var created = await _tools.SetGpoSecurityPolicy("Test GPO", GpoSecurityPolicySection.SystemAccess, "LockoutBadCount", System.Text.Json.JsonDocument.Parse("5").RootElement, cancellationToken: Ct);
        Assert.Equal("5", Parsed.Get(SecurityTemplate.SystemAccess, "LockoutBadCount"));

        await _engine.RollbackAsync(created.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        Assert.Null(Template);
        Assert.Equal([true, false], _files.Saves.Select(s => s.Add));
    }

    [Fact]
    public async Task A_dry_run_or_a_setting_that_is_already_so_writes_nothing()
    {
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path)] = GpmcTemplate;

        var dry = await _tools.SetGpoUserRight("Test GPO", "SeDenyNetworkLogonRight", set: [RemoteDesktopUsers], dryRun: true, cancellationToken: Ct);
        var same = await _tools.SetGpoUserRight("Test GPO", "SeTimeZonePrivilege", add: [Administrators], cancellationToken: Ct);

        Assert.True(dry.DryRun);
        Assert.Equal("*S-1-5-32-555", dry.After!["Privilege Rights|SeDenyNetworkLogonRight"]);
        Assert.Null(same.ChangeId);
        Assert.Contains("Nothing to change", same.Note);
        Assert.Equal(GpmcTemplate, Template);
        Assert.Empty(_files.Saves);
        Assert.Empty(_store.List());
    }

    [Fact]
    public async Task A_rollback_stops_when_the_line_changed_afterwards()
    {
        var change = await _tools.SetGpoSecurityOption("Test GPO", "HKLM\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel", SecurityOptionType.DWord,
            System.Text.Json.JsonDocument.Parse("5").RootElement, cancellationToken: Ct);
        Assert.Equal("4,5", Parsed.Get(SecurityTemplate.RegistryValues, "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel"));

        var edited = Parsed;
        edited.Set(SecurityTemplate.RegistryValues, "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel", "4,3");
        _files.Files[FakeGpoFiles.Key(FakeGroupPolicy.GpoId, Path)] = edited.Format();

        var refused = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));
        Assert.Contains("LmCompatibilityLevel is now", refused.Message);
    }

    [Fact]
    public async Task Restricted_group_lists_are_set_one_by_one_and_not_configured_removes_both()
    {
        // A new restricted group needs both lists: GPMC reads the group only with both lines.
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoRestrictedGroup("Test GPO", RemoteDesktopUsers, memberOf: [Administrators], cancellationToken: Ct));
        Assert.Null(Template);

        await _tools.SetGpoRestrictedGroup("Test GPO", RemoteDesktopUsers, members: [LocalService], memberOf: [Administrators], cancellationToken: Ct);
        Assert.Equal("*S-1-5-32-544", Parsed.Get(SecurityTemplate.GroupMembership, "*S-1-5-32-555__Memberof"));
        Assert.Equal("*S-1-5-19", Parsed.Get(SecurityTemplate.GroupMembership, "*S-1-5-32-555__Members"));

        // For a group already there, a list left out stays.
        await _tools.SetGpoRestrictedGroup("Test GPO", RemoteDesktopUsers, members: [], cancellationToken: Ct);
        Assert.Equal(string.Empty, Parsed.Get(SecurityTemplate.GroupMembership, "*S-1-5-32-555__Members"));
        Assert.Equal("*S-1-5-32-544", Parsed.Get(SecurityTemplate.GroupMembership, "*S-1-5-32-555__Memberof"));

        await _tools.SetGpoRestrictedGroup("Test GPO", RemoteDesktopUsers, notConfigured: true, cancellationToken: Ct);
        Assert.Null(Template);
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoRestrictedGroup("Test GPO", RemoteDesktopUsers, notConfigured: true, cancellationToken: Ct));
    }

    [Fact]
    public async Task User_right_arguments_are_checked()
    {
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoUserRight("Test GPO", "TimeZone", add: [Administrators], cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoUserRight("Test GPO", "SeTimeZonePrivilege", add: [Administrators], set: [], cancellationToken: Ct));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoUserRight("Test GPO", "SeTimeZonePrivilege", cancellationToken: Ct));
        Assert.Empty(_files.Saves);
    }

    [Fact]
    public async Task A_save_that_fails_after_the_file_was_written_leaves_an_Incomplete_record()
    {
        _files.FailSave = true;

        await Assert.ThrowsAsync<McpException>(() => _tools.SetGpoUserRight("Test GPO", "SeTimeZonePrivilege", set: [Administrators], cancellationToken: Ct));

        var record = Assert.Single(_store.List());
        Assert.Equal((ChangeOperations.Incomplete, false), (record.Operation, record.Reversible));
        Assert.Contains("write " + Path, record.Details["writes"]!.ToJsonString().Replace("\\\\", "\\", StringComparison.Ordinal));
    }
}
