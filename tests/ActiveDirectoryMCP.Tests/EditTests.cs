using System.Collections;
using System.Text.Json;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Audit;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

/// <summary>A tiny in-memory directory behind the fake executor: objects by GUID with attribute values.</summary>
internal sealed class FakeDirectory
{
    public Dictionary<Guid, AdRecord> Objects { get; } = [];

    public List<AdCommand> Writes { get; } = [];

    public Guid Add(string dn, params (string Key, object? Value)[] attributes)
    {
        var guid = Guid.NewGuid();
        var record = TestContextFactory.Record(attributes);
        record["DistinguishedName"] = dn;
        record["Name"] = DirectoryNames.SplitRdns(dn)[0].Split('=', 2)[1];
        record["ObjectGUID"] = guid;
        Objects[guid] = record;
        return guid;
    }

    public IReadOnlyList<AdRecord> Handle(AdCommand command)
    {
        if (!command.IsReadOnly)
        {
            Writes.Add(command);
        }

        var id = command.GetParameter("Identity") as string;
        var target = id is not null && Guid.TryParse(id, out var g) && Objects.TryGetValue(g, out var found) ? found : null;
        switch (command.Name)
        {
            case AdCmdlets.GetADObject when target is not null:
                var row = new AdRecord { ["DistinguishedName"] = target["DistinguishedName"], ["Name"] = target["Name"], ["ObjectGUID"] = target["ObjectGUID"] };
                foreach (var name in command.GetParameter("Properties") as string[] ?? [])
                {
                    if (target.TryGetValue(name, out var value))
                    {
                        row[name] = value;
                    }
                }

                return [row];
            case AdCmdlets.GetADObject when id is not null && !Guid.TryParse(id, out _):
                return [new AdRecord { ["DistinguishedName"] = id }];
            case AdCmdlets.GetADObject:
                return [];
            case AdCmdlets.SetADObject when target is not null:
                Apply(target, command.GetParameter("Remove") as Hashtable, (list, v) => list.RemoveAll(x => Equals(x, v)));
                Apply(target, command.GetParameter("Add") as Hashtable, (list, v) => list.Add(v));
                if (command.GetParameter("Replace") is Hashtable replace)
                {
                    foreach (DictionaryEntry e in replace)
                    {
                        target[(string)e.Key] = e.Value is object[] items ? items.ToList() : e.Value;
                    }
                }

                foreach (var name in command.GetParameter("Clear") as string[] ?? [])
                {
                    target.Remove(name);
                }

                return [];
            case AdCmdlets.EnableADAccount when target is not null:
                target["userAccountControl"] = target.GetInt64("userAccountControl")!.Value & ~2L;
                return [];
            case AdCmdlets.DisableADAccount when target is not null:
                target["userAccountControl"] = target.GetInt64("userAccountControl")!.Value | 2L;
                return [];
            default:
                return [];
        }
    }

    private static void Apply(AdRecord target, Hashtable? table, Action<List<object?>, object?> change)
    {
        foreach (DictionaryEntry e in table ?? new Hashtable())
        {
            var key = (string)e.Key;
            var list = target.TryGetValue(key, out var current) ? current switch
            {
                null => [],
                string one => [one],
                IList items => items.Cast<object?>().ToList(),
                var one => [one],
            } : [];
            foreach (var v in e.Value is object?[] many ? many : [e.Value])
            {
                change(list, v);
            }

            target[key] = list;
        }
    }
}

public sealed class EditTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeDirectory _directory = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly ManualTime _time = new();

    public EditTests()
    {
        var executor = new FakeExecutor { Handler = _directory.Handle };
        var options = new ActiveDirectoryMcpOptions();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(_time), options);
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

    [Fact]
    public void TypedValue_round_trips_types()
    {
        var date = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        var guid = Guid.NewGuid();
        object?[] values = ["text", 42L, true, 1.5, date, guid, new byte[] { 1, 2, 3 }];
        foreach (var value in values)
        {
            var decoded = TypedValue.Decode(JsonNode.Parse(TypedValue.Encode(value)!.ToJsonString()));
            Assert.Equal(value, decoded);
        }

        var list = TypedValue.Decode(TypedValue.Encode(new List<object?> { "a", "b" }));
        Assert.Equal(new object?[] { "a", "b" }, list);
        Assert.Equal(42L, TypedValue.Decode(TypedValue.Encode(42)));
        Assert.Equal(TypedValue.Canonical(null), TypedValue.Canonical(new JsonArray()));
        Assert.Null(TypedValue.Encode(new List<object?>()));
    }

    [Fact]
    public void TypedValue_reads_tool_input()
    {
        var input = JsonDocument.Parse("""{"s":"x","n":7,"b":false,"bin":{"base64":"AQI="},"a":["p","q"]}""").RootElement;
        Assert.Equal("x", TypedValue.FromInput(input.GetProperty("s")));
        Assert.Equal(7L, TypedValue.FromInput(input.GetProperty("n")));
        Assert.Equal(false, TypedValue.FromInput(input.GetProperty("b")));
        Assert.Equal(new byte[] { 1, 2 }, TypedValue.FromInput(input.GetProperty("bin")));
        Assert.Equal(new object?[] { "p", "q" }, TypedValue.FromInput(input.GetProperty("a")));
        Assert.Throws<ArgumentException>(() => TypedValue.FromInput(JsonDocument.Parse("""{"x":1}""").RootElement));
    }

    [Fact]
    public void ChangeStore_saves_lists_and_rejects_bad_ids()
    {
        var first = NewRecord(_time.Now);
        var second = NewRecord(_time.Now.AddMinutes(1));
        _store.Save(first);
        _store.Save(second);

        Assert.Equal(first.ChangeId, _store.Get(first.ChangeId)!.ChangeId);
        Assert.Equal([second.ChangeId, first.ChangeId], _store.List().Select(r => r.ChangeId));
        Assert.Null(_store.Get("..\\..\\windows\\win"));
        Assert.Null(_store.Get("20261129-120000-zzzzzz"));

        _store.MarkRolledBack(first.ChangeId, second.ChangeId);
        Assert.Equal(second.ChangeId, _store.Get(first.ChangeId)!.RolledBackBy);
    }

    [Fact]
    public void Generated_passwords_are_long_mixed_and_random()
    {
        var a = EditEngine.GeneratePassword();
        var b = EditEngine.GeneratePassword();
        Assert.Equal(24, a.Length);
        Assert.NotEqual(a, b);
        Assert.Contains(a, char.IsUpper);
        Assert.Contains(a, char.IsLower);
        Assert.Contains(a, char.IsDigit);
        Assert.Contains(a, c => !char.IsLetterOrDigit(c));
    }

    [Fact]
    public async Task Dry_run_writes_nothing_and_records_nothing()
    {
        var guid = _directory.Add("CN=alice,OU=Test,DC=corp,DC=example", ("description", "old"));
        var ops = new AttributeOps();
        ops.Replace["description"] = "new";

        var result = await _engine.SetAttributesAsync(Target, guid, ops, dryRun: true, CancellationToken.None);

        Assert.True(result.DryRun);
        Assert.Null(result.ChangeId);
        Assert.Equal("old", result.Before["description"]);
        Assert.Equal("new", result.After!["description"]);
        Assert.Empty(_directory.Writes);
        Assert.Empty(_store.List());
    }

    [Fact]
    public async Task Attribute_change_is_recorded_and_rolled_back()
    {
        var guid = _directory.Add("CN=alice,OU=Test,DC=corp,DC=example", ("description", "old"), ("otherTelephone", new List<object?> { "1", "2" }));
        var ops = new AttributeOps();
        ops.Replace["description"] = "new";
        ops.Add["otherTelephone"] = "3";
        ops.Replace["info"] = "added";

        var change = await _engine.SetAttributesAsync(Target, guid, ops, dryRun: false, CancellationToken.None);

        Assert.NotNull(change.ChangeId);
        Assert.Equal("new", _directory.Objects[guid]["description"]);
        var record = _store.Get(change.ChangeId!)!;
        Assert.Equal("old", TypedValue.Decode(record.Before["description"]));
        Assert.Null(record.Before["info"]);

        var rollback = await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        var obj = _directory.Objects[guid];
        Assert.Equal("old", obj["description"]);
        Assert.Equal(new object?[] { "1", "2" }, ((IEnumerable)obj["otherTelephone"]!).Cast<object?>());
        Assert.False(obj.ContainsKey("info"));
        Assert.Equal(rollback.ChangeId, _store.Get(change.ChangeId!)!.RolledBackBy);
        Assert.Equal(change.ChangeId, _store.Get(rollback.ChangeId!)!.RollbackOf);
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));
    }

    [Fact]
    public async Task Rollback_refuses_when_the_object_changed_since()
    {
        var guid = _directory.Add("CN=bob,OU=Test,DC=corp,DC=example", ("description", "old"));
        var ops = new AttributeOps();
        ops.Replace["description"] = "new";
        var change = await _engine.SetAttributesAsync(Target, guid, ops, dryRun: false, CancellationToken.None);
        _directory.Objects[guid]["description"] = "changed by someone else";
        var writes = _directory.Writes.Count;

        var error = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));

        Assert.Contains("description", error.Message);
        Assert.Equal(writes, _directory.Writes.Count);
        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: true, CancellationToken.None);
        Assert.Equal("old", _directory.Objects[guid]["description"]);
    }

    [Fact]
    public async Task Enabling_an_enabled_account_rolls_back_to_enabled()
    {
        var guid = _directory.Add("CN=carol,OU=Test,DC=corp,DC=example", ("userAccountControl", 512));
        var change = await _engine.AccountStateAsync(Target, guid, AccountAction.Enable, null, null, dryRun: false, CancellationToken.None);

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        Assert.Equal(512L, _directory.Objects[guid].GetInt64("userAccountControl"));
        Assert.DoesNotContain(_directory.Writes, w => w.Name == AdCmdlets.DisableADAccount);
    }

    [Fact]
    public async Task Disable_rolls_back_to_enabled()
    {
        var guid = _directory.Add("CN=dave,OU=Test,DC=corp,DC=example", ("userAccountControl", 512));
        var change = await _engine.AccountStateAsync(Target, guid, AccountAction.Disable, null, null, dryRun: false, CancellationToken.None);
        Assert.Equal(514L, _directory.Objects[guid].GetInt64("userAccountControl"));

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        Assert.Equal(512L, _directory.Objects[guid].GetInt64("userAccountControl"));
    }

    [Fact]
    public async Task Membership_skips_no_ops_and_rolls_back_the_actual_change()
    {
        const string existing = "CN=erin,OU=Test,DC=corp,DC=example";
        const string newcomer = "CN=frank,OU=Test,DC=corp,DC=example";
        var group = _directory.Add("CN=Team,OU=Test,DC=corp,DC=example", ("member", new List<object?> { existing }));
        MemberRef Ref(string dn) => new(dn, dn, dn, null, Guid.NewGuid());

        var change = await _engine.MembershipAsync(Target, group, [Ref(existing), Ref(newcomer)], [], dryRun: false, CancellationToken.None);

        Assert.Contains("already a member", change.Note);
        var added = (Hashtable)_directory.Writes.Single().GetParameter("Add")!;
        Assert.Equal(new object[] { newcomer }, (object[])added["member"]!);

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);

        var members = ((IEnumerable)_directory.Objects[group]["member"]!).Cast<object?>().ToList();
        Assert.Equal([existing], members);
    }

    [Fact]
    public async Task Irreversible_changes_are_refused()
    {
        var guid = _directory.Add("CN=gina,OU=Test,DC=corp,DC=example", ("pwdLastSet", 1L));
        var change = await _engine.PasswordResetAsync(Target, guid, "S3cret!pass", generated: false, changeAtLogon: false, unlock: false, dryRun: false, CancellationToken.None);

        Assert.False(change.Reversible);
        Assert.Null(change.GeneratedPassword);
        Assert.DoesNotContain("S3cret", File.ReadAllText(Path.Combine(_folder, change.ChangeId + ".json")));
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));
    }

    [Fact]
    public void Audit_masks_password_arguments()
    {
        var args = new Dictionary<string, JsonElement>
        {
            ["identity"] = JsonSerializer.SerializeToElement("alice"),
            ["newPassword"] = JsonSerializer.SerializeToElement("S3cret!"),
            ["generatePassword"] = JsonSerializer.SerializeToElement(true),
        };

        var masked = AuditLog.MaskSecrets(args);

        Assert.Equal("alice", masked["identity"].GetString());
        Assert.Equal("***", masked["newPassword"].GetString());
        Assert.True(masked["generatePassword"].GetBoolean());

        // Secret attributes inside attribute maps, at any depth.
        var nested = AuditLog.MaskSecrets(new Dictionary<string, JsonElement>
        {
            ["replace"] = JsonDocument.Parse("""{"description":"x","unicodePwd":{"base64":"AAAA"},"ms-Mcs-AdmPwd":"p","pwdLastSet":0}""").RootElement.Clone(),
            ["otherAttributes"] = JsonDocument.Parse("""[{"msLAPS-Password":"q"}]""").RootElement.Clone(),
        });
        Assert.Equal("""{"description":"x","unicodePwd":"***","ms-Mcs-AdmPwd":"***","pwdLastSet":0}""", nested["replace"].GetRawText());
        Assert.Equal("""[{"msLAPS-Password":"***"}]""", nested["otherAttributes"].GetRawText());
    }

    [Theory]
    [InlineData("Smith, John", "Smith\\, John")]
    [InlineData("#tag", "\\#tag")]
    [InlineData("a=b+c", "a\\=b\\+c")]
    [InlineData("plain", "plain")]
    public void Rdn_values_are_escaped(string value, string expected) => Assert.Equal(expected, EditTools.EscapeRdn(value));

    private static ChangeRecord NewRecord(DateTimeOffset at) => new()
    {
        ChangeId = ChangeStore.NewId(at),
        Timestamp = at,
        User = "CORP\\admin",
        Tool = "test",
        Operation = ChangeOperations.SetAttributes,
        Domain = "corp.example",
        Server = "dc1.corp.example",
        TargetGuid = Guid.NewGuid(),
        TargetDn = "CN=x,DC=corp,DC=example",
        Before = [],
        After = [],
        Details = [],
        Reversible = true,
    };
}
