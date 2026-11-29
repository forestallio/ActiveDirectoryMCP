using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

public sealed class LdapFilterTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("a*b", @"a\2ab")]
    [InlineData("(x)", @"\28x\29")]
    [InlineData(@"back\slash", @"back\5cslash")]
    [InlineData("nul\0", @"nul\00")]
    public void Escape_EscapesRfc4515SpecialCharacters(string input, string expected) => Assert.Equal(expected, LdapFilter.Escape(input));

    [Fact]
    public void EscapeKeepWildcard_KeepsStarButEscapesTheRest() => Assert.Equal(@"svc-\28x\29*", LdapFilter.EscapeKeepWildcard("svc-(x)*"));

    [Fact]
    public void And_SkipsEmptyPartsAndDefaultsToAllObjects()
    {
        Assert.Equal("(objectClass=*)", LdapFilter.And(null, " "));
        Assert.Equal("(a=1)", LdapFilter.And("(a=1)", null));
        Assert.Equal("(&(a=1)(b=2))", LdapFilter.And("(a=1)", "(b=2)"));
    }

    [Fact]
    public void NormalizeRaw_AddsParenthesesAndRejectsEmpty()
    {
        Assert.Equal("(cn=x)", LdapFilter.NormalizeRaw("cn=x"));
        Assert.Throws<ArgumentException>(() => LdapFilter.NormalizeRaw("  "));
    }

    [Fact]
    public void AllowlistRejectsUnknownCmdlets() => Assert.Throws<ArgumentException>(() => AdCommand.Create("Remove-ADUser"));
}

public sealed class IdentityFilterTests
{
    [Fact]
    public void Guid_BecomesEscapedObjectGuidBytes()
    {
        var guid = Guid.Parse("01020304-0506-0708-090a-0b0c0d0e0f10");
        Assert.Equal(@"(objectGUID=\04\03\02\01\06\05\08\07\09\0a\0b\0c\0d\0e\0f\10)", IdentityFilter.ForIdentity(guid.ToString()));
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-500", "(objectSid=S-1-5-21-1-2-3-500)")]
    [InlineData("CN=John (Ops),OU=Users,DC=corp,DC=example", @"(distinguishedName=CN=John \28Ops\29,OU=Users,DC=corp,DC=example)")]
    [InlineData("DC=corp", "(distinguishedName=DC=corp)")]
    [InlineData("john@corp.example", "(userPrincipalName=john@corp.example)")]
    [InlineData("john", "(|(sAMAccountName=john)(sAMAccountName=john$)(name=john))")]
    [InlineData("pc01$", "(|(sAMAccountName=pc01$)(name=pc01))")]
    [InlineData("a*b", @"(|(sAMAccountName=a\2ab)(sAMAccountName=a\2ab$)(name=a\2ab))")]
    public void Identity_IsClassifiedAndEscaped(string identity, string expected) => Assert.Equal(expected, IdentityFilter.ForIdentity(identity));

    [Fact]
    public void Kind_IsAndedWithIdentity() =>
        Assert.Equal("(&(objectClass=group)(|(sAMAccountName=admins)(sAMAccountName=admins$)(name=admins)))", IdentityFilter.Build("admins", ObjectKind.Group));
}

public sealed class CursorStoreTests
{
    [Fact]
    public void Pages_ThroughAllItemsAndThenForgetsTheCursor()
    {
        var store = new CursorStore(new ManualTime());
        var items = Enumerable.Range(1, 5).ToList();
        var first = store.First<int>(items, 2, truncated: false);
        Assert.Equal([1, 2], first.Items);
        Assert.NotNull(first.NextCursor);
        var second = store.Next<int>(first.NextCursor!);
        Assert.Equal([3, 4], second.Items);
        var third = store.Next<int>(second.NextCursor!);
        Assert.Equal([5], third.Items);
        Assert.Null(third.NextCursor);
        Assert.Throws<ArgumentException>(() => store.Next<int>(second.NextCursor!));
    }

    [Fact]
    public void ExpiredCursor_IsRejected()
    {
        var time = new ManualTime();
        var store = new CursorStore(time);
        var first = store.First<int>(Enumerable.Range(1, 10).ToList(), 3, truncated: false);
        time.Now += CursorStore.Lifetime + TimeSpan.FromSeconds(1);
        Assert.Throws<ArgumentException>(() => store.Next<int>(first.NextCursor!));
    }

    [Fact]
    public void SmallResult_HasNoCursor() => Assert.Null(new CursorStore(new ManualTime()).First<int>([1, 2], 50, truncated: false).NextCursor);
}

public sealed class AclParserTests
{
    [Fact]
    public void Parse_ReturnsOwnerAndAcesWithObjectTypes()
    {
        // Domain-relative aliases (DA, DU) only translate on a domain-joined machine; use full SIDs here.
        const string sddl = "O:BAG:S-1-5-21-1-2-3-513D:P(A;;0xf01ff;;;S-1-5-21-1-2-3-512)(OA;CIIO;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;bf967aba-0de6-11d0-a285-00aa003049e2;S-1-5-21-1-2-3-1105)";
        var sd = AclParser.Parse(sddl);
        Assert.Equal("S-1-5-32-544", sd.OwnerSid);
        Assert.True(sd.DaclProtected);
        Assert.Equal(2, sd.Aces.Count);
        Assert.Equal(["GenericAll"], sd.Aces[0].Rights);
        var objectAce = sd.Aces[1];
        Assert.Equal(["WriteProperty"], objectAce.Rights);
        Assert.Equal(Guid.Parse("bf9679c0-0de6-11d0-a285-00aa003049e2"), objectAce.ObjectType);
        Assert.Equal(Guid.Parse("bf967aba-0de6-11d0-a285-00aa003049e2"), objectAce.InheritedObjectType);
        Assert.Equal("AccessAllowed", objectAce.AccessType);
    }
}

public sealed class DirectoryNamesTests
{
    [Fact]
    public void SplitRdns_HonorsEscapedCommas() =>
        Assert.Equal([@"CN=Smith\, John", "OU=Users", "DC=corp", "DC=example"], DirectoryNames.SplitRdns(@"CN=Smith\, John,OU=Users,DC=corp,DC=example"));

    [Fact]
    public void ParseGpLink_ReadsEnabledAndEnforced()
    {
        var links = DirectoryNames.ParseGpLink(
            "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=example;0]"
            + "[LDAP://CN={6AC1786C-016F-11D2-945F-00C04fB984F9},CN=Policies,CN=System,DC=corp,DC=example;3]");
        Assert.Equal(2, links.Count);
        Assert.True(links[0].Enabled);
        Assert.False(links[0].Enforced);
        Assert.False(links[1].Enabled);
        Assert.True(links[1].Enforced);
    }
}
