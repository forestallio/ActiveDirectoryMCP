using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;
using static ActiveDirectoryMCP.Tests.TestContextFactory;

namespace ActiveDirectoryMCP.Tests;

public sealed class IdentityResolverTests
{
    [Fact]
    public async Task NoMatch_IsNotFound()
    {
        var executor = new FakeExecutor();
        var ex = await Assert.ThrowsAsync<AdCommandException>(() =>
            new IdentityResolver(executor).ResolveAsync("ghost", ObjectKind.User, FakeDomains.Target, TestContext.Current.CancellationToken));
        Assert.Equal(AdErrorKind.NotFound, ex.Kind);
        Assert.Contains("No user matches 'ghost'", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SeveralMatches_ListCandidates()
    {
        var executor = new FakeExecutor
        {
            Handler = _ => [Record(("DistinguishedName", "CN=a,DC=corp,DC=example")), Record(("DistinguishedName", "CN=b,DC=corp,DC=example"))],
        };
        var ex = await Assert.ThrowsAsync<AdCommandException>(() =>
            new IdentityResolver(executor).ResolveAsync("x", ObjectKind.Any, FakeDomains.Target, TestContext.Current.CancellationToken));
        Assert.Equal(AdErrorKind.InvalidArgument, ex.Kind);
        Assert.Contains("CN=a,DC=corp,DC=example; CN=b,DC=corp,DC=example", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OneMatch_IsResolvedOnThePinnedServer()
    {
        var guid = Guid.NewGuid();
        var executor = new FakeExecutor { Handler = _ => [Record(("DistinguishedName", "CN=x,DC=corp,DC=example"), ("ObjectGUID", guid), ("ObjectClass", "user"))] };
        var resolved = await new IdentityResolver(executor).ResolveAsync("x", ObjectKind.User, FakeDomains.Target, TestContext.Current.CancellationToken);
        Assert.Equal(guid, resolved.ObjectGuid);
        Assert.Equal("dc1.corp.example", executor.Commands.Single().GetParameter("Server"));
    }
}

public sealed class SearchToolTests
{
    [Fact]
    public async Task Search_CombinesFiltersEscapesNameAndPages()
    {
        var (context, executor) = Create(maxResults: 10, pageSize: 3);
        executor.Handler = _ => Enumerable.Range(1, 7).Select(i => Record(("Name", $"u{i}"))).ToList();
        var tools = new SearchTools(context);

        var first = await tools.SearchObjects(type: ObjectType.User, name: "svc-(a)*", enabled: true, cancellationToken: TestContext.Current.CancellationToken);

        var command = executor.Commands.Single();
        Assert.Equal(AdCmdlets.GetADObject, command.Name);
        Assert.Equal(
            @"(&(&(objectCategory=person)(objectClass=user))(|(name=svc-\28a\29*)(sAMAccountName=svc-\28a\29*)(displayName=svc-\28a\29*))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            command.GetParameter("LDAPFilter"));
        Assert.Equal(11, command.GetParameter("ResultSetSize"));
        Assert.Equal(3, first.Returned);
        Assert.Equal(7, first.Total);
        Assert.False(first.Truncated);

        var second = await tools.SearchObjects(cursor: first.NextCursor, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("u4", second.Items[0].GetString("Name"));
        Assert.Single(executor.Commands);
    }

    [Fact]
    public async Task Search_ReportsTruncationAboveMaxResults()
    {
        var (context, executor) = Create(maxResults: 5);
        executor.Handler = _ => Enumerable.Range(1, 6).Select(i => Record(("Name", $"u{i}"))).ToList();
        var result = await new SearchTools(context).SearchObjects(cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(result.Truncated);
        Assert.Equal(5, result.Total);
        Assert.Contains("More than 5 results exist", result.Note, StringComparison.Ordinal);
    }
}

public sealed class GroupToolTests
{
    private static readonly Guid GroupGuid = Guid.NewGuid();

    [Fact]
    public async Task SizeLimit_ExplainsTheSearchAlternative()
    {
        var (context, executor) = Create();
        executor.Handler = command => command.Name switch
        {
            AdCmdlets.GetADObject => [Record(("DistinguishedName", "CN=Big (All),OU=Groups,DC=corp,DC=example"), ("ObjectGUID", GroupGuid), ("objectSid", "S-1-5-21-1-2-3-1234"))],
            _ => throw new AdCommandException(AdErrorKind.SizeLimit, command.Name, "The size limit for this request was exceeded."),
        };

        var ex = await Assert.ThrowsAsync<McpException>(() => new GroupTools(context).GetGroupMembers("big", cancellationToken: TestContext.Current.CancellationToken));

        Assert.Contains(@"(memberOf=CN=Big \28All\29,OU=Groups,DC=corp,DC=example)", ex.Message, StringComparison.Ordinal);
        Assert.Contains(@"(memberOf:1.2.840.113556.1.4.1941:=CN=Big \28All\29,OU=Groups,DC=corp,DC=example)", ex.Message, StringComparison.Ordinal);
        Assert.Contains("(primaryGroupID=1234)", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MemberOf_MarksDirectNestedAndPrimaryGroups()
    {
        var (context, executor) = Create();
        const string userDn = "CN=u1,OU=Users,DC=corp,DC=example";
        executor.Handler = command =>
        {
            var filter = command.GetParameter("LDAPFilter") as string;
            return (command.Name, filter) switch
            {
                (AdCmdlets.GetADObject, not null) => [Record(("DistinguishedName", userDn), ("ObjectGUID", Guid.NewGuid()))],
                (AdCmdlets.GetADObject, null) => [Record(("DistinguishedName", userDn), ("memberOf", new List<object?> { "CN=Direct,DC=corp,DC=example" }), ("primaryGroupID", 513))],
                (AdCmdlets.GetADGroup, "(objectSid=S-1-5-21-1-2-3-513)") => [Record(("DistinguishedName", "CN=Domain Users,DC=corp,DC=example"), ("Name", "Domain Users"))],
                (AdCmdlets.GetADGroup, _) when filter!.Contains("CN=u1", StringComparison.Ordinal) =>
                    [Record(("DistinguishedName", "CN=Direct,DC=corp,DC=example"), ("Name", "Direct")), Record(("DistinguishedName", "CN=Nested,DC=corp,DC=example"), ("Name", "Nested"))],
                _ => [],
            };
        };

        var result = await new GroupTools(context).GetMemberOf("u1", cancellationToken: TestContext.Current.CancellationToken);

        var byName = result.Items.ToDictionary(r => r.GetString("Name")!);
        Assert.True(byName["Direct"].GetBoolean("Direct"));
        Assert.False(byName["Nested"].GetBoolean("Direct"));
        Assert.True(byName["Domain Users"].GetBoolean("ViaPrimaryGroup"));
        Assert.Contains(executor.Commands, c => (c.GetParameter("LDAPFilter") as string)?.StartsWith("(member:1.2.840.113556.1.4.1941:=CN=u1", StringComparison.Ordinal) == true);
    }
}
