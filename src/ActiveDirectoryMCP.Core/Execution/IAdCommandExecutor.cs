namespace ActiveDirectoryMCP.Core.Execution;

/// <summary>Runs allowlisted AD cmdlets. Production: one PowerShell runspace, serialized. Tests: a fake.</summary>
public interface IAdCommandExecutor
{
    /// <summary>Runs the command. Any PowerShell error is raised as <see cref="AdCommandException"/>.</summary>
    Task<IReadOnlyList<AdRecord>> InvokeAsync(AdCommand command, CancellationToken cancellationToken);
}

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
