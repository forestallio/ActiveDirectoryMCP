using System.Globalization;
using System.Text;

namespace ActiveDirectoryMCP.Core.Execution;

/// <summary>One allowlisted cmdlet with bound parameter values. Never turned into script text.</summary>
public sealed class AdCommand
{
    private readonly List<AdParameter> _parameters = [];

    private AdCommand(string name) => Name = name;

    public string Name { get; }

    public IReadOnlyList<AdParameter> Parameters => _parameters;

    /// <summary>Read-only commands may be retried once on a transient ADWS error.</summary>
    public bool IsReadOnly { get; private set; } = true;

    /// <summary>When set, large binary and multi-valued attribute values are summarized instead of returned in full.</summary>
    public bool TrimLargeValues { get; private set; }

    /// <summary>When set, binary values stay byte[] and dates stay DateTime, so they can be written back unchanged (rollback snapshots).</summary>
    public bool PreserveTypes { get; private set; }

    public AdCommand Typed()
    {
        PreserveTypes = true;
        return this;
    }

    public static AdCommand Create(string name)
    {
        if (!AdCmdlets.IsAllowed(name))
        {
            throw new ArgumentException($"Cmdlet '{name}' is not on the allowlist.", nameof(name));
        }

        return new AdCommand(name);
    }

    /// <summary>Adds a named parameter. A null value is skipped, so optional tool inputs can be passed straight through.</summary>
    public AdCommand With(string name, object? value)
    {
        if (value is not null)
        {
            _parameters.Add(new AdParameter(name, value, IsSwitch: false));
        }

        return this;
    }

    public AdCommand Switch(string name, bool present = true)
    {
        if (present)
        {
            _parameters.Add(new AdParameter(name, null, IsSwitch: true));
        }

        return this;
    }

    public AdCommand Trimmed(bool trim = true)
    {
        TrimLargeValues = trim;
        return this;
    }

    public AdCommand Writes()
    {
        IsReadOnly = false;
        return this;
    }

    /// <summary>A copy with the same cmdlet, parameters and flags, to add further parameters to.</summary>
    public AdCommand Clone()
    {
        var copy = new AdCommand(Name) { IsReadOnly = IsReadOnly, TrimLargeValues = TrimLargeValues, PreserveTypes = PreserveTypes };
        copy._parameters.AddRange(_parameters);
        return copy;
    }

    public object? GetParameter(string name) =>
        _parameters.FirstOrDefault(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Value;

    public bool HasSwitch(string name) =>
        _parameters.Any(p => p.IsSwitch && string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));

    public override string ToString()
    {
        var sb = new StringBuilder(Name);
        foreach (var p in _parameters)
        {
            sb.Append(" -").Append(p.Name);
            if (!p.IsSwitch)
            {
                sb.Append(' ').Append(p.Value is IEnumerable<string> list ? string.Join(",", list) : Convert.ToString(p.Value, CultureInfo.InvariantCulture));
            }
        }

        return sb.ToString();
    }
}

public readonly record struct AdParameter(string Name, object? Value, bool IsSwitch);
