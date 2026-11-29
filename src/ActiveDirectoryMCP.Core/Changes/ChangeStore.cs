using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace ActiveDirectoryMCP.Core.Changes;

public static class ChangeOperations
{
    public const string Create = "Create";
    public const string SetAttributes = "SetAttributes";
    public const string AccountState = "AccountState";
    public const string PasswordReset = "PasswordReset";
    public const string GroupMembership = "GroupMembership";
    public const string Move = "Move";
    public const string Rename = "Rename";
    public const string Delete = "Delete";
    public const string Restore = "Restore";
    public const string GpoCreate = "GpoCreate";
    public const string GpoDelete = "GpoDelete";
    public const string GpoUndelete = "GpoUndelete";
    public const string GpoPermission = "GpoPermission";
    public const string GpoRegistry = "GpoRegistry";
    public const string GpoRestore = "GpoRestore";
    public const string GpoImport = "GpoImport";
    public const string GpoCopy = "GpoCopy";
    public const string GpoSecurity = "GpoSecurity";
    public const string GpoPreference = "GpoPreference";
    public const string GpoAudit = "GpoAudit";
    public const string AclChange = "AclChange";
    public const string DnsRecord = "DnsRecord";
    public const string DnsZoneCreate = "DnsZoneCreate";
    public const string DnsZoneDelete = "DnsZoneDelete";
    public const string DnsZoneRestore = "DnsZoneRestore";
    public const string CertTemplateCreate = "CertTemplateCreate";
    public const string CertTemplateDelete = "CertTemplateDelete";
    public const string CertTemplateRestore = "CertTemplateRestore";
    public const string CaRevoke = "CaRevoke";
    public const string CaReleaseHold = "CaReleaseHold";
    public const string CaApprove = "CaApprove";
    public const string CaDeny = "CaDeny";
    public const string CaPublishCrl = "CaPublishCrl";
    public const string CaSetting = "CaSetting";
    public const string CaRestart = "CaRestart";

    /// <summary>An edit that failed after it had sent writes; not reversible, the writes are listed in Details.</summary>
    public const string Incomplete = "Incomplete";
}

/// <summary>One change made by the server: what was done to which object (by GUID), the typed values before and after, and how to undo it.</summary>
public sealed class ChangeRecord
{
    public required string ChangeId { get; init; }

    public required DateTimeOffset Timestamp { get; init; }

    public required string User { get; init; }

    public required string Tool { get; init; }

    public required string Operation { get; init; }

    public required string Domain { get; init; }

    public required string Server { get; init; }

    public required Guid TargetGuid { get; init; }

    /// <summary>Distinguished name after the change (before it, for a delete).</summary>
    public required string TargetDn { get; init; }

    public string? ObjectClass { get; init; }

    public JsonObject Before { get; init; } = [];

    public JsonObject After { get; init; } = [];

    public JsonObject Details { get; init; } = [];

    public bool Reversible { get; init; }

    public string? IrreversibleReason { get; init; }

    public string? RollbackOf { get; init; }

    public string? RolledBackBy { get; set; }

    /// <summary>Identifier of the server process that made the change, so the changes of one session can be rolled back together.</summary>
    public string? Session { get; init; }
}

/// <summary>One JSON file per change under <see cref="ChangeLogOptions.Path"/>. Survives process restarts, so a change can be rolled back later.</summary>
public sealed partial class ChangeStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly object _gate = new();

    public ChangeStore(ChangeLogOptions options) => Folder = Environment.ExpandEnvironmentVariables(options.Path);

    public string Folder { get; }

    public static string NewId(DateTimeOffset now) => $"{now.UtcDateTime:yyyyMMdd-HHmmss}-{RandomNumberGenerator.GetHexString(6, lowercase: true)}";

    public void Save(ChangeRecord record)
    {
        lock (_gate)
        {
            System.IO.Directory.CreateDirectory(Folder);
            var path = PathFor(record.ChangeId);
            var temp = path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(record, Json));
            File.Move(temp, path, overwrite: true);
        }
    }

    public ChangeRecord? Get(string changeId)
    {
        if (!IdPattern().IsMatch(changeId ?? string.Empty))
        {
            return null;
        }

        var path = PathFor(changeId!);
        lock (_gate)
        {
            return File.Exists(path) ? JsonSerializer.Deserialize<ChangeRecord>(File.ReadAllText(path), Json) : null;
        }
    }

    /// <summary>All recorded changes, newest first.</summary>
    public IReadOnlyList<ChangeRecord> List()
    {
        if (!System.IO.Directory.Exists(Folder))
        {
            return [];
        }

        lock (_gate)
        {
            return System.IO.Directory.EnumerateFiles(Folder, "*.json")
                .Select(f => JsonSerializer.Deserialize<ChangeRecord>(File.ReadAllText(f), Json))
                .Where(r => r is not null)
                .Select(r => r!)
                .OrderByDescending(r => r.Timestamp)
                .ThenByDescending(r => r.ChangeId, StringComparer.Ordinal)
                .ToList();
        }
    }

    public void MarkRolledBack(string changeId, string rollbackId)
    {
        var record = Get(changeId) ?? throw new ArgumentException($"Change '{changeId}' was not found.");
        record.RolledBackBy = rollbackId;
        Save(record);
    }

    private string PathFor(string changeId) => Path.Combine(Folder, changeId + ".json");

    [GeneratedRegex("^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}$", RegexOptions.CultureInvariant)]
    private static partial Regex IdPattern();
}
