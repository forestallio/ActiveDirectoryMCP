using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Changes;

namespace ActiveDirectoryMCP.Core.Audit;

public sealed record AuditEntry(
    DateTimeOffset Timestamp,
    string User,
    string Tool,
    JsonElement? Arguments,
    bool IsError,
    string? Error,
    long DurationMs,
    string? ChangeId = null);

/// <summary>Appends one JSON line per tool call to <c>audit-YYYYMMDD.jsonl</c>. Failures to write never fail the tool call.</summary>
public sealed class AuditLog
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    private readonly AuditOptions _options;
    private readonly object _gate = new();

    public AuditLog(AuditOptions options) => _options = options;

    public string Folder => Environment.ExpandEnvironmentVariables(_options.Path);

    /// <summary>
    /// Copy of tool arguments with secret values replaced at any depth (a password argument, or a secret attribute inside an attribute map such as
    /// replace.unicodePwd), so secrets given to edit tools never reach the log file.
    /// </summary>
    public static Dictionary<string, JsonElement> MaskSecrets(IEnumerable<KeyValuePair<string, JsonElement>> arguments) =>
        arguments.ToDictionary(kv => kv.Key, kv => SecretAttributes.IsSecret(kv.Key) && HoldsValue(kv.Value.ValueKind) ? Masked : MaskNested(kv.Value), StringComparer.Ordinal);

    /// <summary>Flags such as generatePassword=true are not secrets; texts, objects (binary values) and lists are.</summary>
    private static bool HoldsValue(JsonValueKind kind) => kind is JsonValueKind.String or JsonValueKind.Object or JsonValueKind.Array;

    private static readonly JsonElement Masked = JsonSerializer.SerializeToElement(SecretAttributes.Masked);

    private static JsonElement MaskNested(JsonElement value)
    {
        if (value.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array))
        {
            return value;
        }

        var node = JsonNode.Parse(value.GetRawText());
        Mask(node);
        return JsonSerializer.SerializeToElement(node);
    }

    private static void Mask(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var key in obj.Select(kv => kv.Key).ToList())
                {
                    if (SecretAttributes.IsSecret(key) && obj[key] is { } v && HoldsValue(v.GetValueKind()))
                    {
                        obj[key] = SecretAttributes.Masked;
                    }
                    else
                    {
                        Mask(obj[key]);
                    }
                }

                break;
            case JsonArray array:
                foreach (var item in array)
                {
                    Mask(item);
                }

                break;
        }
    }

    /// <returns>An error message when the entry could not be written.</returns>
    public string? Write(AuditEntry entry)
    {
        if (!_options.Enabled)
        {
            return null;
        }

        try
        {
            System.IO.Directory.CreateDirectory(Folder);
            var file = Path.Combine(Folder, $"audit-{entry.Timestamp.UtcDateTime:yyyyMMdd}.jsonl");
            var line = JsonSerializer.Serialize(entry, JsonOptions) + "\n";
            var bytes = System.Text.Encoding.UTF8.GetBytes(line);
            lock (_gate)
            {
                // FileShare.ReadWrite: a second server process (another MCP client) appends to the same daily file.
                for (var attempt = 1; ; attempt++)
                {
                    try
                    {
                        using var stream = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                        stream.Write(bytes);
                        break;
                    }
                    catch (IOException) when (attempt < 5)
                    {
                        Thread.Sleep(20 * attempt);
                    }
                }
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ex.Message;
        }
    }
}
