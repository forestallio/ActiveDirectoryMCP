using System.Text.Json;
using System.Text.Json.Serialization;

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

    /// <summary>Copy of tool arguments with password values replaced, so passwords given to edit tools never reach the log file.</summary>
    public static Dictionary<string, JsonElement> MaskSecrets(IEnumerable<KeyValuePair<string, JsonElement>> arguments)
    {
        var masked = JsonSerializer.SerializeToElement("***");
        return arguments.ToDictionary(
            kv => kv.Key,
            kv => kv.Key.Contains("password", StringComparison.OrdinalIgnoreCase) && kv.Value.ValueKind == JsonValueKind.String ? masked : kv.Value,
            StringComparer.Ordinal);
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
            lock (_gate)
            {
                File.AppendAllText(file, line);
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ex.Message;
        }
    }
}
