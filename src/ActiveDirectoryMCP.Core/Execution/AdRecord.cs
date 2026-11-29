using System.Collections;
using System.Globalization;

namespace ActiveDirectoryMCP.Core.Execution;

/// <summary>One object returned by a cmdlet, as plain JSON-friendly values (string, number, bool, DateTimeOffset, Guid, list, nested record).</summary>
public sealed class AdRecord : Dictionary<string, object?>
{
    public AdRecord()
        : base(StringComparer.OrdinalIgnoreCase)
    {
    }

    public string? GetString(string key) => TryGetValue(key, out var value) ? AsString(value) : null;

    public IReadOnlyList<string> GetStrings(string key)
    {
        if (!TryGetValue(key, out var value) || value is null)
        {
            return [];
        }

        if (value is string s)
        {
            return [s];
        }

        if (value is IEnumerable e)
        {
            return e.Cast<object?>().Select(AsString).Where(x => x is not null).Select(x => x!).ToList();
        }

        return [AsString(value)!];
    }

    public Guid? GetGuid(string key)
    {
        if (!TryGetValue(key, out var value))
        {
            return null;
        }

        return value switch
        {
            Guid g => g,
            string s when Guid.TryParse(s, out var g) => g,
            _ => null,
        };
    }

    public long? GetInt64(string key)
    {
        if (!TryGetValue(key, out var value) || value is null)
        {
            return null;
        }

        return value switch
        {
            long l => l,
            int i => i,
            string s when long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l) => l,
            IConvertible c => c.ToInt64(CultureInfo.InvariantCulture),
            _ => null,
        };
    }

    public bool? GetBoolean(string key) =>
        TryGetValue(key, out var value) ? value switch { bool b => b, string s when bool.TryParse(s, out var b) => b, _ => null } : null;

    private static string? AsString(object? value) => value switch
    {
        null => null,
        string s => s,
        IEnumerable e => e.Cast<object?>().Select(AsString).FirstOrDefault(),
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        _ => value.ToString(),
    };
}
