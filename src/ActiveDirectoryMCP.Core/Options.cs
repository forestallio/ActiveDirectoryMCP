namespace ActiveDirectoryMCP.Core;

/// <summary>Whether edit tools are registered.</summary>
public enum ServerMode
{
    ReadOnly,
    ReadWrite,
}

/// <summary>Configuration section <c>ActiveDirectoryMCP</c>.</summary>
public sealed class ActiveDirectoryMcpOptions
{
    public const string SectionName = "ActiveDirectoryMCP";

    public ServerMode Mode { get; set; } = ServerMode.ReadOnly;

    /// <summary>Optional domain profiles. Empty means the domain of the machine. Not a restriction: any reachable domain can be queried.</summary>
    public List<DomainProfile> Domains { get; set; } = [];

    public LimitOptions Limits { get; set; } = new();

    public AuditOptions Audit { get; set; } = new();

    public ChangeLogOptions Changes { get; set; } = new();
}

public sealed class ChangeLogOptions
{
    /// <summary>Folder for one JSON file per change (used by ad_rollback_change). Environment variables are expanded.</summary>
    public string Path { get; set; } = "%LOCALAPPDATA%\\ActiveDirectoryMCP\\changes";
}

public sealed class DomainProfile
{
    /// <summary>DNS name of the domain, for example <c>corp.example</c>.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Domain controller to pin. When empty, one is discovered (ADWS) and pinned for the process lifetime.</summary>
    public string? Server { get; set; }

    public bool Default { get; set; }
}

public sealed class LimitOptions
{
    /// <summary>Maximum number of objects fetched for one query. More are reported as truncated.</summary>
    public int MaxResults { get; set; } = 1000;

    /// <summary>Items returned per call; the rest is available through a cursor.</summary>
    public int DefaultPageSize { get; set; } = 50;

    public int CommandTimeoutSeconds { get; set; } = 60;
}

public sealed class AuditOptions
{
    public bool Enabled { get; set; } = true;

    /// <summary>Folder for <c>audit-YYYYMMDD.jsonl</c>. Environment variables are expanded.</summary>
    public string Path { get; set; } = "%LOCALAPPDATA%\\ActiveDirectoryMCP\\audit";
}
