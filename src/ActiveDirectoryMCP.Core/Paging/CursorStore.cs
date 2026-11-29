using System.Collections.Concurrent;
using System.Globalization;

namespace ActiveDirectoryMCP.Core.Paging;

/// <summary>One page of a list result.</summary>
public sealed record Page<T>(IReadOnlyList<T> Items, int Offset, int Total, bool Truncated, string? NextCursor, IReadOnlyDictionary<string, string?> Context);

/// <summary>Short-lived server-side cache that lets a tool return a large result page by page.</summary>
public sealed class CursorStore
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    public const int MaxEntries = 100;

    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;

    public CursorStore(TimeProvider time) => _time = time;

    /// <summary>Returns the first page and, if more items exist, a cursor for the next one.</summary>
    public Page<T> First<T>(IReadOnlyList<T> items, int pageSize, bool truncated, IReadOnlyDictionary<string, string?>? context = null)
    {
        Sweep();
        context ??= new Dictionary<string, string?>();
        pageSize = Math.Max(1, pageSize);
        if (items.Count <= pageSize)
        {
            return new Page<T>(items, 0, items.Count, truncated, null, context);
        }

        // At most MaxEntries result sets are kept (a client that pages through many queries does not grow memory without bound): the oldest goes first.
        while (_entries.Count >= MaxEntries && _entries.OrderBy(e => e.Value.Expires).Select(e => e.Key).FirstOrDefault() is { } oldest)
        {
            _entries.TryRemove(oldest, out _);
        }

        var id = Guid.NewGuid().ToString("N");
        _entries[id] = new Entry(items, pageSize, truncated, context, _time.GetUtcNow() + Lifetime);
        return new Page<T>(items.Take(pageSize).ToList(), 0, items.Count, truncated, $"{id}:{pageSize}", context);
    }

    /// <summary>Returns the page a cursor points to.</summary>
    public Page<T> Next<T>(string cursor)
    {
        Sweep();
        var parts = cursor.Split(':');
        if (parts.Length != 2
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var offset)
            || !_entries.TryGetValue(parts[0], out var entry)
            || entry.Items is not IReadOnlyList<T> items)
        {
            throw new ArgumentException("The cursor is unknown or has expired. Run the query again without a cursor.");
        }

        var page = items.Skip(offset).Take(entry.PageSize).ToList();
        var next = offset + entry.PageSize;
        var nextCursor = next < items.Count ? $"{parts[0]}:{next}" : null;
        if (nextCursor is null)
        {
            _entries.TryRemove(parts[0], out _);
        }

        return new Page<T>(page, offset, items.Count, entry.Truncated, nextCursor, entry.Context);
    }

    private void Sweep()
    {
        var now = _time.GetUtcNow();
        foreach (var kv in _entries)
        {
            if (kv.Value.Expires < now)
            {
                _entries.TryRemove(kv.Key, out _);
            }
        }
    }

    private sealed record Entry(object Items, int PageSize, bool Truncated, IReadOnlyDictionary<string, string?> Context, DateTimeOffset Expires);
}
