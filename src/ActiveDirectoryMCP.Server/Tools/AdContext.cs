using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Server.Tools;

/// <summary>Services shared by all tools.</summary>
public sealed class AdContext
{
    private readonly CursorStore _cursors;
    private readonly ActiveDirectoryMcpOptions _options;

    public AdContext(IAdCommandExecutor executor, IDomainResolver domains, IdentityResolver identities, CursorStore cursors, ActiveDirectoryMcpOptions options)
    {
        Executor = executor;
        Domains = domains;
        Identities = identities;
        _cursors = cursors;
        _options = options;
    }

    public IAdCommandExecutor Executor { get; }

    public IDomainResolver Domains { get; }

    public IdentityResolver Identities { get; }

    public int MaxResults => Math.Max(1, _options.Limits.MaxResults);

    public Task<IReadOnlyList<AdRecord>> RunAsync(AdCommand command, CancellationToken cancellationToken) => Executor.InvokeAsync(command, cancellationToken);

    /// <summary>Caps rows at MaxResults (fetch MaxResults + 1 to detect more) and returns the first page.</summary>
    public ListResult<T> Paginate<T>(IReadOnlyList<T> rows, int? pageSize, string server, string? note = null)
    {
        var truncated = rows.Count > MaxResults;
        var items = truncated ? rows.Take(MaxResults).ToList() : rows;
        if (truncated)
        {
            note = Join(note, $"More than {MaxResults} results exist; only the first {MaxResults} were fetched. Narrow the query to see the rest.");
        }

        var size = Math.Clamp(pageSize ?? _options.Limits.DefaultPageSize, 1, MaxResults);
        var context = new Dictionary<string, string?> { ["server"] = server, ["note"] = note };
        return ListResult<T>.From(_cursors.First(items, size, truncated, context));
    }

    public ListResult<T> Continue<T>(string cursor) => ListResult<T>.From(_cursors.Next<T>(cursor));

    private static string? Join(string? a, string? b) => string.IsNullOrEmpty(a) ? b : string.IsNullOrEmpty(b) ? a : a + " " + b;
}

/// <summary>A page of results. Pass <see cref="NextCursor"/> back as <c>cursor</c> to get the next page.</summary>
public sealed record ListResult<T>(IReadOnlyList<T> Items, int Offset, int Returned, int Total, bool Truncated, string? NextCursor, string Server, string? Note)
{
    public static ListResult<T> From(Page<T> page) => new(
        page.Items,
        page.Offset,
        page.Items.Count,
        page.Total,
        page.Truncated,
        page.NextCursor,
        page.Context.GetValueOrDefault("server") ?? string.Empty,
        page.Context.GetValueOrDefault("note"));
}

/// <summary>One object.</summary>
public sealed record ObjectResult(AdRecord Object, string Domain, string Server);

internal static class ToolRunner
{
    /// <summary>Turns AD and argument errors into MCP tool errors (isError: true) with a readable message.</summary>
    public static async Task<T> RunAsync<T>(Func<Task<T>> body)
    {
        try
        {
            return await body().ConfigureAwait(false);
        }
        catch (AdCommandException ex)
        {
            throw new McpException(ex.Message, ex);
        }
        catch (ArgumentException ex)
        {
            throw new McpException(ex.Message, ex);
        }
    }
}

internal static class AttributeSelection
{
    /// <summary>Returns the properties to request and whether large values must be trimmed (only when all attributes are requested).</summary>
    public static (string[] Properties, bool Trim) Resolve(string[]? requested, IReadOnlyList<string> defaults, bool allByDefault = false)
    {
        var list = requested?.Where(a => !string.IsNullOrWhiteSpace(a)).Select(a => a.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() ?? [];
        if (list.Length == 0)
        {
            return allByDefault ? (["*"], true) : (defaults.ToArray(), false);
        }

        return list.Contains("*") ? (["*"], true) : (list, false);
    }

    public static (string[] Properties, bool Trim) Extend(string[]? extra, IReadOnlyList<string> defaults)
    {
        var list = extra?.Where(a => !string.IsNullOrWhiteSpace(a)).Select(a => a.Trim()).ToArray() ?? [];
        return list.Contains("*") ? (["*"], true) : (defaults.Concat(list).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), false);
    }
}
