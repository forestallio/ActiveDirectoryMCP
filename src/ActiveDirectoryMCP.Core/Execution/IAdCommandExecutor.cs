namespace ActiveDirectoryMCP.Core.Execution;

/// <summary>Runs allowlisted AD cmdlets. Production: one PowerShell runspace, serialized. Tests: a fake.</summary>
public interface IAdCommandExecutor
{
    /// <summary>Runs the command. Any PowerShell error is raised as <see cref="AdCommandException"/>.</summary>
    Task<IReadOnlyList<AdRecord>> InvokeAsync(AdCommand command, CancellationToken cancellationToken);

    /// <summary>
    /// Runs <paramref name="source"/>, keeps the output objects whose converted record matches <paramref name="select"/>, and runs
    /// <paramref name="target"/> once for each of them with the object itself bound to <paramref name="objectParameter"/>. For cmdlets
    /// that identify an item only by its object (Remove-DnsServerResourceRecord -InputObject). Returns how many objects were acted on and what the target
    /// commands returned.
    /// </summary>
    Task<ForEachResult> InvokeForEachAsync(AdCommand source, Func<AdRecord, bool> select, AdCommand target, string objectParameter, CancellationToken cancellationToken);
}

/// <summary>Result of <see cref="IAdCommandExecutor.InvokeForEachAsync"/>: how many source objects matched, and the target commands' output.</summary>
public sealed record ForEachResult(int Matched, IReadOnlyList<AdRecord> Output);

public enum AdErrorKind
{
    NotFound,
    AccessDenied,
    SizeLimit,
    Transient,
    Timeout,
    ModuleMissing,
    InvalidArgument,
    Other,
}

/// <summary>An error from Active Directory or the executor. The message is safe to show to the user and keeps AD's own text.</summary>
public sealed class AdCommandException : Exception
{
    public AdCommandException(AdErrorKind kind, string command, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Kind = kind;
        Command = command;
    }

    public AdErrorKind Kind { get; }

    public string Command { get; }
}
