using System.Collections;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ActiveDirectoryMCP.Core.Changes;

/// <summary>
/// Stores attribute values with their .NET type (<c>{"t":"s|i|n|b|d|g|x","v":...}</c>, arrays for multiple values) so a rollback
/// can write exactly the previous value back.
/// </summary>
public static class TypedValue
{
    public static JsonNode? Encode(object? value) => value switch
    {
        null => null,
        string s => Tag("s", JsonValue.Create(s)),
        bool b => Tag("b", JsonValue.Create(b)),
        byte or sbyte or short or ushort or int or uint or long => Tag("i", JsonValue.Create(Convert.ToInt64(value, CultureInfo.InvariantCulture))),
        ulong u => Tag("i", JsonValue.Create(unchecked((long)u))),
        float or double or decimal => Tag("n", JsonValue.Create(Convert.ToDouble(value, CultureInfo.InvariantCulture))),
        DateTimeOffset dto => Tag("d", JsonValue.Create(dto.UtcDateTime.ToString("O", CultureInfo.InvariantCulture))),
        DateTime dt => Tag("d", JsonValue.Create(ToUtc(dt).ToString("O", CultureInfo.InvariantCulture))),
        Guid g => Tag("g", JsonValue.Create(g.ToString())),
        byte[] bytes => Tag("x", JsonValue.Create(Convert.ToBase64String(bytes))),
        IEnumerable sequence => EncodeList(sequence),
        _ => Tag("s", JsonValue.Create(Convert.ToString(value, CultureInfo.InvariantCulture))),
    };

    /// <summary>Back to the .NET value: string, long, double, bool, DateTime (UTC), Guid, byte[] or object[].</summary>
    public static object? Decode(JsonNode? node) => node switch
    {
        null => null,
        JsonArray array => array.Select(Decode).ToArray(),
        JsonObject obj => obj["t"]?.GetValue<string>() switch
        {
            "s" => obj["v"]?.GetValue<string>(),
            "b" => obj["v"]?.GetValue<bool>(),
            "i" => obj["v"]?.GetValue<long>(),
            "n" => obj["v"]?.GetValue<double>(),
            "d" => DateTime.Parse(obj["v"]!.GetValue<string>(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            "g" => Guid.Parse(obj["v"]!.GetValue<string>()),
            "x" => Convert.FromBase64String(obj["v"]!.GetValue<string>()),
            _ => null,
        },
        _ => null,
    };

    /// <summary>Plain value for display (dates as DateTimeOffset, binary as base64).</summary>
    public static object? ToDisplay(JsonNode? node) => Decode(node) switch
    {
        DateTime dt => new DateTimeOffset(dt, TimeSpan.Zero),
        byte[] b => Convert.ToBase64String(b),
        object[] items => items.Select(i => i switch { DateTime dt => (object?)new DateTimeOffset(dt, TimeSpan.Zero), byte[] b => Convert.ToBase64String(b), _ => i }).ToList(),
        var other => other,
    };

    /// <summary>Stable text for comparing two encoded values (null and empty list are equal).</summary>
    public static string Canonical(JsonNode? node) => node is null || node is JsonArray { Count: 0 } ? "null" : node.ToJsonString();

    /// <summary>Converts a tool input value (string, number, boolean, {"base64": "..."} or an array of those) to a .NET value for AD.</summary>
    public static object? FromInput(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number => element.TryGetInt64(out var l) ? (object)l : element.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        JsonValueKind.Object when element.TryGetProperty("base64", out var b64) && b64.ValueKind == JsonValueKind.String => Convert.FromBase64String(b64.GetString()!),
        JsonValueKind.Array => element.EnumerateArray().Select(FromInput).ToArray(),
        _ => throw new ArgumentException($"Unsupported attribute value: {element.GetRawText()}. Use a string, number, boolean, {{\"base64\": \"...\"}} or an array of these."),
    };

    private static JsonNode? EncodeList(IEnumerable sequence)
    {
        var items = sequence.Cast<object?>().Select(Encode).ToArray();
        return items.Length == 0 ? null : new JsonArray(items);
    }

    private static JsonObject Tag(string type, JsonNode? value) => new() { ["t"] = type, ["v"] = value };

    private static DateTime ToUtc(DateTime dt) => dt.Kind switch
    {
        DateTimeKind.Utc => dt,
        DateTimeKind.Local => dt.ToUniversalTime(),
        _ => DateTime.SpecifyKind(dt, DateTimeKind.Utc),
    };
}
