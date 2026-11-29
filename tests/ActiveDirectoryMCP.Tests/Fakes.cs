using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

internal sealed class FakeExecutor : IAdCommandExecutor
{
    public List<AdCommand> Commands { get; } = [];

    public Func<AdCommand, IReadOnlyList<AdRecord>> Handler { get; set; } = _ => [];

    public Task<IReadOnlyList<AdRecord>> InvokeAsync(AdCommand command, CancellationToken cancellationToken)
    {
        Commands.Add(command);
        return Task.FromResult(Handler(command));
    }
}

internal sealed class FakeDomains : IDomainResolver
{
    public static readonly DomainTarget Target = new("corp.example", "dc1.corp.example", "DC=corp,DC=example", "CORP", "S-1-5-21-1-2-3", "corp.example");

    public IReadOnlyCollection<DomainTarget> Resolved => [Target];

    public Task<DomainTarget> ResolveAsync(string? domain, CancellationToken cancellationToken) => Task.FromResult(Target);

    public Task<string> GetGlobalCatalogAsync(string? domain, CancellationToken cancellationToken) => Task.FromResult("gc1.corp.example:3268");
}

internal sealed class ManualTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

internal static class TestContextFactory
{
    public static (AdContext Context, FakeExecutor Executor) Create(int maxResults = 1000, int pageSize = 50)
    {
        var executor = new FakeExecutor();
        var options = new ActiveDirectoryMcpOptions { Limits = new LimitOptions { MaxResults = maxResults, DefaultPageSize = pageSize } };
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(new ManualTime()), options);
        return (context, executor);
    }

    public static AdRecord Record(params (string Key, object? Value)[] values)
    {
        var record = new AdRecord();
        foreach (var (key, value) in values)
        {
            record[key] = value;
        }

        return record;
    }
}
