namespace ActiveDirectoryMCP.Core.Changes;

/// <summary>
/// The edit that is running in the current async flow. The executors note every write they send, so an edit that fails after it has started writing
/// can be recorded as incomplete (PLAN §2 #27 C) instead of leaving a change behind that no record describes.
/// </summary>
public sealed class EditScope
{
    private static readonly AsyncLocal<EditScope?> CurrentScope = new();
    private readonly List<string> _writes = [];

    public static EditScope? Current => CurrentScope.Value;

    /// <summary>True once the edit saved a change record; a failure after that needs no incomplete record.</summary>
    public bool Recorded { get; set; }

    public IReadOnlyList<string> Writes
    {
        get
        {
            lock (_writes)
            {
                return [.. _writes];
            }
        }
    }

    public static EditScope Begin()
    {
        var scope = new EditScope();
        CurrentScope.Value = scope;
        return scope;
    }

    public static void End(EditScope scope)
    {
        if (ReferenceEquals(CurrentScope.Value, scope))
        {
            CurrentScope.Value = null;
        }
    }

    /// <summary>Notes a write command (a description without secret values) in the current edit, if any.</summary>
    public static void Wrote(string description)
    {
        if (CurrentScope.Value is { } scope)
        {
            lock (scope._writes)
            {
                scope._writes.Add(description);
            }
        }
    }
}
