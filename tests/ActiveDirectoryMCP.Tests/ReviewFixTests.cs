using System.Collections;
using System.Security.AccessControl;
using System.Security.Principal;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Dns;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

/// <summary>Behaviour fixed after the code and security review (PLAN §2 #27, §11 Phase 9).</summary>
public sealed class ReviewFixTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-review-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeDirectory _directory = new();
    private readonly FakeExecutor _executor;
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;

    public ReviewFixTests()
    {
        _executor = new FakeExecutor { Handler = _directory.Handle };
        var time = new ManualTime();
        var context = new AdContext(_executor, new FakeDomains(), new IdentityResolver(_executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors());
    }

    private static EditTarget Target => new(FakeDomains.Target, FakeDomains.Target.Server, "test");

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    [Fact]
    public async Task An_edit_that_fails_after_writing_is_recorded_as_incomplete()
    {
        var group = _directory.Add("CN=Team,OU=Test,DC=corp,DC=example", ("member", new List<object?>()));
        var inner = _executor.Handler;
        _executor.Handler = c => c.Name == AdCmdlets.SetADObject
            ? throw new AdCommandException(AdErrorKind.Timeout, c.Name, "Set-ADObject did not finish within 300 seconds and did not stop; the PowerShell session was replaced. The outcome of this write is uncertain.")
            : inner(c);
        var member = new MemberRef("frank", "CN=frank,OU=Test,DC=corp,DC=example", "CN=frank,OU=Test,DC=corp,DC=example", null, Guid.NewGuid());

        var error = await Assert.ThrowsAsync<AdCommandException>(() => _engine.MembershipAsync(Target, group, [member], [], dryRun: false, CancellationToken.None));

        Assert.Equal(AdErrorKind.Timeout, error.Kind);
        Assert.Contains("recorded as change", error.Message);
        var record = Assert.Single(_store.List());
        Assert.Equal(ChangeOperations.Incomplete, record.Operation);
        Assert.False(record.Reversible);
        Assert.Contains("Set-ADObject", record.Details["writes"]![0]!.GetValue<string>());
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(record.ChangeId, false, false, CancellationToken.None));
    }

    [Fact]
    public async Task A_failure_before_any_write_leaves_no_record()
    {
        _executor.Handler = c => throw new AdCommandException(AdErrorKind.NotFound, c.Name, "Cannot find an object with identity.");
        await Assert.ThrowsAsync<AdCommandException>(() => _engine.SetAttributesAsync(Target, Guid.NewGuid(), Ops(("description", "x")), false, CancellationToken.None));
        Assert.Empty(_store.List());
    }

    [Fact]
    public async Task Membership_rollback_finds_a_member_that_was_moved_since()
    {
        var frank = _directory.Add("CN=frank,OU=Test,DC=corp,DC=example");
        var group = _directory.Add("CN=Team,OU=Test,DC=corp,DC=example", ("member", new List<object?>()));
        var change = await _engine.MembershipAsync(Target, group, [new MemberRef("frank", "CN=frank,OU=Test,DC=corp,DC=example", "CN=frank,OU=Test,DC=corp,DC=example", null, frank)], [], false, CancellationToken.None);

        // frank moves to another OU: the group's member value follows (AD keeps the reference), the recorded DN does not.
        const string moved = "CN=frank,OU=Leavers,DC=corp,DC=example";
        _directory.Objects[frank]["DistinguishedName"] = moved;
        _directory.Objects[group]["member"] = new List<object?> { moved };

        await _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None);
        Assert.Empty(((IEnumerable)_directory.Objects[group]["member"]!).Cast<object?>());
    }

    [Fact]
    public async Task Secret_attributes_are_not_recorded_and_one_way_attributes_are_irreversible()
    {
        var user = _directory.Add("CN=gina,OU=Test,DC=corp,DC=example", ("ms-Mcs-AdmPwd", "OldLapsPassword1"), ("pwdLastSet", 133000000000000000L));
        var secret = await _engine.SetAttributesAsync(Target, user, Ops(("ms-Mcs-AdmPwd", "NewLapsPassword2")), false, CancellationToken.None);
        var file = File.ReadAllText(Path.Combine(_folder, secret.ChangeId + ".json"));
        Assert.DoesNotContain("OldLapsPassword1", file);
        Assert.DoesNotContain("NewLapsPassword2", file);
        Assert.False(secret.Reversible);
        Assert.Contains("not recorded", secret.Note);

        var oneWay = await _engine.SetAttributesAsync(Target, user, Ops(("pwdLastSet", 0L)), false, CancellationToken.None);
        Assert.False(oneWay.Reversible);
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(oneWay.ChangeId!, false, false, CancellationToken.None));
    }

    [Fact]
    public async Task Acl_rollback_ignores_inherited_entries_that_changed_since()
    {
        const string admins = "S-1-5-32-544";
        var sds = new FakeSecurityDescriptors();
        var context = new AdContext(_executor, new FakeDomains(), new IdentityResolver(_executor), new CursorStore(new ManualTime()), new ActiveDirectoryMcpOptions());
        var engine = new EditEngine(context, _store, new ManualTime(), sds);
        var ou = _directory.Add("OU=Staff,DC=corp,DC=example");
        sds.Store[ou] = Sd($"O:{admins}G:{admins}D:(A;;GA;;;{admins})(A;ID;RP;;;S-1-5-11)");
        var helpdesk = new AceChange(new SecurityIdentifier("S-1-5-21-1-2-3-1105"), "helpdesk", AccessControlType.Allow, (int)DsRights.ReadProperty, AceInheritance.None, null, null, null, null);
        var change = await engine.SetAclAsync(Target, ou, new AclEdit([helpdesk], [], [], null, false, null, [], [], []), false, CancellationToken.None);

        // A parent's inheritable entry changes: the object's inherited entries differ, its explicit ones do not.
        var now = new RawSecurityDescriptor(sds.Store[ou], 0).GetSddlForm(AccessControlSections.All).Replace("(A;ID;RP;;;AU)", "(A;ID;RPWP;;;AU)", StringComparison.Ordinal);
        sds.Store[ou] = Sd(now);

        await engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None);
        Assert.DoesNotContain("S-1-5-21-1-2-3-1105", new RawSecurityDescriptor(sds.Store[ou], 0).GetSddlForm(AccessControlSections.All));
    }

    [Fact]
    public void Batch_planner_and_partition_lookup()
    {
        Assert.Equal("CN=Configuration,DC=corp,DC=example", EditEngine.NamingContextOf("CN=10.0.0.0/8,CN=Subnets,CN=Sites,CN=Configuration,DC=corp,DC=example"));
        Assert.Equal("DC=DomainDnsZones,DC=corp,DC=example", EditEngine.NamingContextOf("DC=web,DC=corp.example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example"));
        Assert.Null(EditEngine.NamingContextOf("CN=alice,OU=Test,DC=corp,DC=example"));
    }

    [Fact]
    public void Small_parsers_reject_ambiguous_input()
    {
        Assert.Null(DnsRecordValue.StrictIPv4("010.001.002.003"));
        Assert.Null(DnsRecordValue.StrictIPv4("10.1.5"));
        Assert.Null(DnsRecordValue.StrictIPv4("256.1.1.1"));
        Assert.Equal("10.1.0.5", DnsRecordValue.StrictIPv4("10.1.0.5")!.ToString());
        Assert.Throws<ArgumentException>(() => DnsRecordValue.Create("A", "010.1.2.3", null, null, null, null, null, null));
        Assert.Throws<ArgumentException>(() => DnsEditTools.NetworkId("192.168.1/24"));
        Assert.Throws<ArgumentException>(() => DnsEditTools.NetworkId("10.1.2.5/24"));
        Assert.Equal("10.1.2.0/24", DnsEditTools.NetworkId("10.1.2.0/24"));

        Assert.Equal("6100000000aabb", EditEngine.NormalizeSerial("0x61 00 00 00 00 aa:bb"));
        Assert.Throws<ArgumentException>(() => EditEngine.NormalizeSerial("61zz"));
        Assert.Equal(0x1u, CaNames.ParseFlag(CaNames.EditFlags, "EDITF_ENABLEREQUESTEXTENSIONS"));
        Assert.Equal(0x1u, CaNames.ParseFlag(CaNames.AuditFilter, "AUDIT_FILTER_STARTSTOP"));

        Assert.Equal(2, CaEditTools.Coerce("CRLPeriodUnits", 1, "2"));
        Assert.Throws<ArgumentException>(() => CaEditTools.Coerce("CRLPeriodUnits", 1, "Weeks"));
        Assert.Equal(new[] { "x" }, CaEditTools.Coerce("CRLPublicationURLs", new List<object?> { "a", "b" }, "x"));
        Assert.Throws<ArgumentException>(() => CaEditTools.Coerce("CRLPeriod", "Weeks", 2));
        Assert.Equal("new", CaEditTools.Coerce("AuditFilterText", null, "new"));

        Assert.Empty(DirectoryNames.ParseGpLink("[LDAP://cn={------------------------------------},cn=policies;0][LDAP://cn={11111111-2222-3333-4444-555555555555},cn=x;99999999999]"));
        Assert.Single(DirectoryNames.ParseGpLink("[LDAP://cn={11111111-2222-3333-4444-555555555555},cn=x;2]"));
    }

    [Fact]
    public void Template_rights_skip_entries_that_do_not_apply_to_templates()
    {
        // Inherit-only for msPKI-Enterprise-Oid children: no right on the template itself.
        var sddl = "O:S-1-5-32-544G:S-1-5-32-544D:(A;;GA;;;S-1-5-32-544)(OA;CIIOID;WP;;37cfd85c-6719-4ad8-8f9e-8678ba627563;S-1-5-21-1-2-3-1200)(OA;ID;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;S-1-5-11)";
        var rights = TemplateRights.From(AclParser.Parse(sddl), _ => null);
        Assert.DoesNotContain(rights, r => r.TrusteeSid == "S-1-5-21-1-2-3-1200");
        Assert.Contains(rights, r => r.TrusteeSid == "S-1-5-11" && r.Rights.Contains("Enroll"));
    }

    [Fact]
    public void Audit_and_cursor_limits()
    {
        var store = new CursorStore(new ManualTime());
        for (var i = 0; i < CursorStore.MaxEntries + 20; i++)
        {
            Assert.NotNull(store.First(Enumerable.Range(0, 3).ToList(), 1, false).NextCursor);
        }

        var first = store.First(Enumerable.Range(0, 3).ToList(), 1, false).NextCursor!;
        Assert.Single(store.Next<int>(first).Items);
    }

    [Fact]
    public async Task Domains_outside_the_forest_and_its_trusts_are_refused_before_anything_is_contacted()
    {
        var commands = new List<AdCommand>();
        var executor = new FakeExecutor
        {
            Handler = c =>
            {
                commands.Add(c);
                return c.Name switch
                {
                    AdCmdlets.GetADDomainController => [new AdRecord { ["HostName"] = $"dc1.{c.GetParameter("DomainName") ?? "corp.example"}" }],
                    AdCmdlets.GetADDomain => [new AdRecord
                    {
                        ["DNSRoot"] = ((string)c.GetParameter("Server")!).Contains("child", StringComparison.Ordinal) ? "child.corp.example" : "corp.example",
                        ["DistinguishedName"] = "DC=corp,DC=example", ["NetBIOSName"] = ((string)c.GetParameter("Server")!).Contains("child", StringComparison.Ordinal) ? "CHILD" : "CORP",
                        ["DomainSID"] = "S-1-5-21-1-2-3", ["Forest"] = "corp.example",
                    }],
                    AdCmdlets.GetADObject => [new AdRecord { ["dnsRoot"] = "corp.example", ["nETBIOSName"] = "CORP" }, new AdRecord { ["dnsRoot"] = "child.corp.example", ["nETBIOSName"] = "CHILD" }],
                    AdCmdlets.GetADTrust => [new AdRecord { ["Target"] = "partner.test", ["flatName"] = "PARTNER", ["ForestTransitive"] = true }],
                    _ => [],
                };
            },
        };
        var resolver = new DomainResolver(executor, new ActiveDirectoryMcpOptions());

        var home = await resolver.ResolveAsync(null, CancellationToken.None);
        Assert.Equal("corp.example", home.DnsName);
        Assert.Same(home, await resolver.ResolveAsync("corp.example.", CancellationToken.None));
        Assert.Same(home, await resolver.ResolveAsync("CORP", CancellationToken.None));
        Assert.Equal("child.corp.example", (await resolver.ResolveAsync("CHILD", CancellationToken.None)).DnsName);
        await resolver.ResolveAsync("sub.partner.test", CancellationToken.None);

        var before = commands.Count;
        var error = await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveAsync("attacker.example", CancellationToken.None));
        Assert.Contains("partner.test", error.Message);
        Assert.Equal(before, commands.Count);
    }

    [Fact]
    public async Task A_trustee_of_another_domain_that_does_not_resolve_is_refused()
    {
        var context = new AdContext(_executor, new FakeDomains(), new IdentityResolver(_executor), new CursorStore(new ManualTime()), new ActiveDirectoryMcpOptions());
        var error = await Assert.ThrowsAsync<ArgumentException>(() => SecurityEditTools.ResolveTrusteeAsync(context, FakeDomains.Target, "NOSUCHDOMAIN42\\svc-backup", CancellationToken.None));
        Assert.Contains("not the domain of the object", error.Message);
    }
    private static AttributeOps Ops(params (string Name, object Value)[] replace)
    {
        var ops = new AttributeOps();
        foreach (var (name, value) in replace)
        {
            ops.Replace[name] = value;
        }

        return ops;
    }

    private static byte[] Sd(string sddl)
    {
        var sd = new RawSecurityDescriptor(sddl);
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }
}
