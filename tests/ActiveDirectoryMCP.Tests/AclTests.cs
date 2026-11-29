using System.Security.AccessControl;
using System.Security.Principal;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

public sealed class AclTests : IDisposable
{
    private const string Admins = "S-1-5-32-544";
    private const string AuthenticatedUsers = "S-1-5-11";
    private const string Helpdesk = "S-1-5-21-1-2-3-1105";
    private static readonly Guid UserClass = Guid.Parse("bf967aba-0de6-11d0-a285-00aa003049e2");
    private static readonly Guid ResetPassword = Guid.Parse("00299570-246d-11d0-a768-00aa006e0529");
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-acl-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakeDirectory _directory = new();
    private readonly FakeSecurityDescriptors _sd = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;

    public AclTests()
    {
        var time = new ManualTime();
        var executor = new FakeExecutor { Handler = _directory.Handle };
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, _sd);
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    private static EditTarget Target => new(FakeDomains.Target, FakeDomains.Target.Server, "test");

    private static byte[] Sd(string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        var bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static byte[] BaseSd() => Sd($"O:{Admins}G:{Admins}D:(A;;GA;;;{Admins})(A;;RP;;;{AuthenticatedUsers})");

    private static AclEdit Edit(
        AceChange[]? add = null, AceChange[]? remove = null, (SecurityIdentifier, string)? owner = null, AuditChange[]? addAudit = null, AuditChange[]? removeAudit = null) =>
        new(add ?? [], remove ?? [], [], null, false, owner, addAudit ?? [], removeAudit ?? [], []);

    private static AuditChange WriteAudit() =>
        new(new SecurityIdentifier("S-1-1-0"), "Everyone", AuditFlags.Success, (int)DsRights.WriteProperty, AceInheritance.None, null, null, null, null);

    private Guid Ou(byte[] securityDescriptor)
    {
        var guid = _directory.Add("OU=Staff,DC=corp,DC=example");
        _sd.Store[guid] = securityDescriptor;
        return guid;
    }

    private static AceChange ResetPasswordForHelpdesk() =>
        new(new SecurityIdentifier(Helpdesk), "helpdesk", AccessControlType.Allow, (int)DsRights.ExtendedRight, AceInheritance.Descendents, ResetPassword, "Reset Password", UserClass, "user");

    [Fact]
    public void Object_aces_are_added_removed_and_purged()
    {
        var sd = AclEditor.Load(BaseSd());
        var original = AclEditor.DaclSddl(sd);
        var ace = ResetPasswordForHelpdesk();

        AclEditor.Add(sd, ace);
        var added = AclEditor.DaclSddl(sd);
        Assert.Contains("OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;bf967aba-0de6-11d0-a285-00aa003049e2;" + Helpdesk, added);

        Assert.True(AclEditor.Remove(sd, ace));
        Assert.Equal(original, AclEditor.DaclSddl(sd));
        Assert.False(AclEditor.Remove(sd, ace));

        AclEditor.Add(sd, ace);
        AclEditor.Add(sd, ace with { Mask = (int)DsRights.ReadProperty, ObjectType = null, Inheritance = AceInheritance.None, InheritedObjectType = null });
        Assert.Equal(2, AclEditor.Purge(sd, new SecurityIdentifier(Helpdesk)));
        Assert.Equal(original, AclEditor.DaclSddl(sd));
    }

    [Fact]
    public void Protection_keeps_or_drops_inherited_entries()
    {
        var sd = AclEditor.Load(Sd($"O:{Admins}G:{Admins}D:(A;;GA;;;{Admins})(A;ID;RP;;;{AuthenticatedUsers})"));
        Assert.Equal((2, 1, false), AclEditor.Summary(sd));

        AclEditor.SetProtection(sd, isProtected: true, keepInheritedCopies: true);
        Assert.Equal((2, 2, true), AclEditor.Summary(sd));

        var dropped = AclEditor.Load(Sd($"O:{Admins}G:{Admins}D:(A;;GA;;;{Admins})(A;ID;RP;;;{AuthenticatedUsers})"));
        AclEditor.SetProtection(dropped, isProtected: true, keepInheritedCopies: false);
        Assert.Equal((1, 1, true), AclEditor.Summary(dropped));
    }

    [Fact]
    public void Rights_and_inheritance_names_map_to_masks_and_flags()
    {
        Assert.Equal(0x20094, AclEditor.ParseRights(["GenericRead"]));
        Assert.Equal(0x30, AclEditor.ParseRights(["readproperty", "WriteProperty"]));
        Assert.Throws<ArgumentException>(() => AclEditor.ParseRights(["FullControl"]));
        Assert.Throws<ArgumentException>(() => AclEditor.ParseRights([]));
        Assert.Equal((InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly), AclEditor.Flags(AceInheritance.Descendents));
        Assert.Equal((InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly | PropagationFlags.NoPropagateInherit), AclEditor.Flags(AceInheritance.Children));
    }

    [Fact]
    public void Non_canonical_dacl_is_refused()
    {
        // Allow before deny is not canonical.
        var bytes = Sd($"O:{Admins}G:{Admins}D:(A;;RP;;;{AuthenticatedUsers})(D;;WP;;;{AuthenticatedUsers})");
        Assert.Throws<ArgumentException>(() => AclEditor.Load(bytes));
    }

    [Fact]
    public async Task Acl_change_is_recorded_and_rolled_back()
    {
        var guid = Ou(BaseSd());
        var before = _sd.Sddl(guid);

        var dry = await _engine.SetAclAsync(Target, guid, Edit(add: [ResetPasswordForHelpdesk()]), true, CancellationToken.None);
        Assert.Null(dry.ChangeId);
        Assert.Empty(_sd.Writes);

        var change = await _engine.SetAclAsync(Target, guid, Edit(add: [ResetPasswordForHelpdesk()]), false, CancellationToken.None);
        Assert.Contains(Helpdesk, _sd.Sddl(guid));
        Assert.Contains("added Allow helpdesk: ExtendedRight on Reset Password", change.Note);
        Assert.Equal([SdParts.Dacl], _sd.Writes);

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);
        Assert.Equal(before, _sd.Sddl(guid));
        Assert.Equal(SdParts.Dacl, _sd.Writes[^1]);
    }

    [Fact]
    public async Task Acl_rollback_refuses_after_an_outside_change()
    {
        var guid = Ou(BaseSd());
        var change = await _engine.SetAclAsync(Target, guid, Edit(add: [ResetPasswordForHelpdesk()]), false, CancellationToken.None);
        _sd.Store[guid] = Sd($"O:{Admins}G:{Admins}D:(A;;GA;;;{Admins})");

        var error = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(change.ChangeId!, false, false, CancellationToken.None));
        Assert.Contains("explicit entries", error.Message);
    }

    [Fact]
    public async Task Removing_an_entry_that_does_not_exist_fails_without_writing()
    {
        var guid = Ou(BaseSd());
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.SetAclAsync(Target, guid, Edit(remove: [ResetPasswordForHelpdesk()]), false, CancellationToken.None));
        Assert.Empty(_sd.Writes);
    }

    [Fact]
    public async Task Owner_change_writes_only_the_owner_and_rolls_back()
    {
        var guid = Ou(BaseSd());
        var change = await _engine.SetAclAsync(Target, guid, Edit(owner: (new SecurityIdentifier(Helpdesk), "helpdesk")), false, CancellationToken.None);

        Assert.Equal([SdParts.Owner], _sd.Writes);
        Assert.Equal(Helpdesk, new RawSecurityDescriptor(_sd.Store[guid], 0).Owner?.Value);
        Assert.Contains("owner set to helpdesk", change.Note);

        await _engine.RollbackAsync(change.ChangeId!, dryRun: false, force: false, CancellationToken.None);
        Assert.Equal(Admins, new RawSecurityDescriptor(_sd.Store[guid], 0).Owner?.Value);
        Assert.Equal(SdParts.Owner, _sd.Writes[^1]);
    }

    [Fact]
    public async Task Audit_entries_are_added_removed_and_rolled_back_in_the_sacl_only()
    {
        var guid = Ou(Sd($"O:{Admins}G:{Admins}D:(A;;GA;;;{Admins})S:(AU;FA;GA;;;S-1-1-0)"));
        var dacl = AclEditor.DaclSddl(AclEditor.Load(_sd.Store[guid]));

        var added = await _engine.SetAclAsync(Target, guid, Edit(addAudit: [WriteAudit()]), false, CancellationToken.None);
        Assert.Equal([SdParts.Sacl], _sd.Writes);
        Assert.Contains("(AU;SA;WP;;;WD)", _sd.Sddl(guid));
        Assert.Equal(dacl, AclEditor.DaclSddl(AclEditor.Load(_sd.Store[guid])));

        var removed = await _engine.SetAclAsync(Target, guid, Edit(removeAudit: [WriteAudit()]), false, CancellationToken.None);
        Assert.DoesNotContain("(AU;SA;WP;;;WD)", _sd.Sddl(guid));
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.SetAclAsync(Target, guid, Edit(removeAudit: [WriteAudit()]), false, CancellationToken.None));

        await _engine.RollbackAsync(removed.ChangeId!, dryRun: false, force: false, CancellationToken.None);
        Assert.Contains("(AU;SA;WP;;;WD)", _sd.Sddl(guid));
        Assert.Equal(SdParts.Sacl, _sd.Writes[^1]);
        Assert.Contains("(AU;FA;GA;;;WD)", _sd.Sddl(guid));
    }

    [Fact]
    public void Sacl_entries_parse_with_their_audit_kind()
    {
        var (isProtected, aces) = AclParser.ParseAudit($"O:{Admins}G:{Admins}D:(A;;GA;;;{Admins})S:P(AU;SAFA;WP;;;S-1-1-0)(OU;CIIDSA;CR;{ResetPassword};{UserClass};S-1-1-0)");

        Assert.True(isProtected);
        Assert.Equal(["SuccessAndFailure", "Success"], aces.Select(a => a.Audit));
        Assert.Equal(ResetPassword, aces[1].ObjectType);
        Assert.True(aces[1].IsInherited);
    }
    [Fact]
    public async Task Schema_names_resolve_to_guids()
    {
        var executor = new FakeExecutor
        {
            Handler = c => c.Name switch
            {
                AdCmdlets.GetADRootDSE => [new AdRecord { ["schemaNamingContext"] = "CN=Schema,CN=Configuration,DC=corp,DC=example", ["configurationNamingContext"] = "CN=Configuration,DC=corp,DC=example" }],
                AdCmdlets.GetADObject when ((string)c.GetParameter("LDAPFilter")!).Contains("lDAPDisplayName=user", StringComparison.Ordinal) =>
                    [new AdRecord { ["lDAPDisplayName"] = "user", ["schemaIDGUID"] = Convert.ToBase64String(UserClass.ToByteArray()) }],
                AdCmdlets.GetADObject when ((string)c.GetParameter("LDAPFilter")!).Contains("Reset Password", StringComparison.Ordinal) =>
                    [new AdRecord { ["rightsGuid"] = ResetPassword.ToString(), ["displayName"] = "Reset Password" }],
                _ => [],
            },
        };
        var map = new SchemaGuidMap(executor);

        Assert.Equal((UserClass, "user"), await map.ResolveNameAsync(FakeDomains.Target, "user", CancellationToken.None));
        Assert.Equal((ResetPassword, "Reset Password"), await map.ResolveNameAsync(FakeDomains.Target, "Reset Password", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => map.ResolveNameAsync(FakeDomains.Target, "nothing", CancellationToken.None));
    }

    [Fact]
    public void Status_helpers_convert_file_times_and_partner_names()
    {
        Assert.Null(StatusTools.FileTime(0));
        Assert.Null(StatusTools.FileTime(long.MaxValue));
        Assert.Equal(new DateTimeOffset(2026, 11, 29, 0, 0, 0, TimeSpan.Zero), StatusTools.FileTime(new DateTime(2026, 11, 29, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc()));
        Assert.Equal("DC2", StatusTools.ServerName("CN=NTDS Settings,CN=DC2,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=corp,DC=example"));
    }
}

public sealed class IdentityResolverPartitionTests
{
    [Fact]
    public async Task Distinguished_names_are_searched_at_their_own_base()
    {
        var executor = new FakeExecutor
        {
            Handler = c => c.GetParameter("SearchBase") is "CN=10.0.0.0/24,CN=Subnets,CN=Sites,CN=Configuration,DC=corp,DC=example" && c.GetParameter("SearchScope") is "Base"
                ? [new AdRecord { ["DistinguishedName"] = "CN=10.0.0.0/24,CN=Subnets,CN=Sites,CN=Configuration,DC=corp,DC=example", ["ObjectGUID"] = Guid.Empty }]
                : [],
        };

        var resolved = await new IdentityResolver(executor).ResolveAsync("CN=10.0.0.0/24,CN=Subnets,CN=Sites,CN=Configuration,DC=corp,DC=example", ActiveDirectoryMCP.Core.Ldap.ObjectKind.Any, FakeDomains.Target, CancellationToken.None);

        Assert.StartsWith("CN=10.0.0.0/24", resolved.DistinguishedName);
    }

    [Fact]
    public async Task Guids_missing_in_the_domain_partition_are_looked_up_in_the_configuration_partition()
    {
        var id = Guid.NewGuid();
        var executor = new FakeExecutor
        {
            Handler = c => c.Name switch
            {
                AdCmdlets.GetADRootDSE => [new AdRecord { ["configurationNamingContext"] = "CN=Configuration,DC=corp,DC=example" }],
                AdCmdlets.GetADObject when c.GetParameter("SearchBase") is "CN=Configuration,DC=corp,DC=example" =>
                    [new AdRecord { ["DistinguishedName"] = "CN=Site1,CN=Sites,CN=Configuration,DC=corp,DC=example", ["ObjectGUID"] = id }],
                _ => [],
            },
        };

        var resolved = await new IdentityResolver(executor).ResolveAsync(id.ToString(), ActiveDirectoryMCP.Core.Ldap.ObjectKind.Any, FakeDomains.Target, CancellationToken.None);

        Assert.Equal(id, resolved.ObjectGuid);
    }
}