using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Gpo;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// One kind of Group Policy Preferences item the engine changes (PLAN §2 #30): which file, which client-side extension and snap-in the GPO's extension
/// list names, and which items of the file one change covers. A change record keeps the kind and the key in its details (records written before the
/// kinds existed are registry records).
/// </summary>
internal abstract class PreferenceSpec
{
    protected PreferenceSpec(bool machine) => Machine = machine;

    public bool Machine { get; }

    public abstract string Kind { get; }

    public abstract string Path { get; }

    public abstract Guid Extension { get; }

    public abstract Guid Snapin { get; }

    /// <summary>What the items are for, in results and messages.</summary>
    public abstract string Label { get; }

    public abstract PreferenceFile Parse(string? text);

    public abstract IReadOnlyList<string> MatchingXml(PreferenceFile file);

    public abstract void Restore(PreferenceFile file, IReadOnlyList<string> itemsXml);

    /// <summary>The covered items as one readable line, or null when there are none.</summary>
    public abstract string? Summary(PreferenceFile file);

    /// <summary>The key fields for the change record.</summary>
    protected abstract void Describe(JsonObject details);

    public JsonObject Details()
    {
        var details = new JsonObject { ["kind"] = Kind, ["machine"] = Machine };
        Describe(details);
        return details;
    }

    public static PreferenceSpec FromDetails(JsonObject d)
    {
        var machine = d["machine"]?.GetValue<bool>() ?? true;
        return (d["kind"]?.GetValue<string>() ?? RegistrySpec.Name) switch
        {
            RegistrySpec.Name => new RegistrySpec(machine, d["hive"]!.GetValue<string>(), d["key"]!.GetValue<string>(), d["valueName"]!.GetValue<string>()),
            LocalGroupSpec.Name => new LocalGroupSpec(machine, new LocalGroupKey(d["groupSid"]?.GetValue<string>(), d["groupName"]!.GetValue<string>())),
            LocalUserSpec.Name => new LocalUserSpec(machine, new LocalUserKey(d["builtIn"]?.GetValue<string>(), d["userName"]!.GetValue<string>())),
            ServiceSpec.Name => new ServiceSpec(d["serviceName"]!.GetValue<string>()),
            var other => throw new InvalidOperationException($"Unknown preference kind '{other}' in the change record."),
        };
    }
}

internal sealed class RegistrySpec(bool machine, string hive, string key, string valueName) : PreferenceSpec(machine)
{
    public const string Name = "Registry";

    public override string Kind => Name;

    public override string Path => EditEngine.PreferenceRegistryPath(Machine);

    public override Guid Extension => EditEngine.PreferenceRegistryExtension;

    public override Guid Snapin => EditEngine.PreferenceRegistrySnapin;

    public override string Label => $"{hive}\\{key}\\{valueName}";

    public override PreferenceFile Parse(string? text) => PreferenceRegistry.Parse(text);

    public override IReadOnlyList<string> MatchingXml(PreferenceFile file) => ((PreferenceRegistry)file).MatchingXml(hive, key, valueName);

    public override void Restore(PreferenceFile file, IReadOnlyList<string> itemsXml) => ((PreferenceRegistry)file).RestoreMatching(hive, key, valueName, itemsXml);

    public override string? Summary(PreferenceFile file) => ((PreferenceRegistry)file).Matching(hive, key, valueName) is { Count: > 0 } items
        ? string.Join("; ", items.Select(i => $"{i.Action} {i.Type} {Show(i.Value)}" + PreferenceFile.Notes(i.Disabled, i.HasTargeting, i.Collection)))
        : null;

    protected override void Describe(JsonObject details)
    {
        details["hive"] = hive;
        details["key"] = key;
        details["valueName"] = valueName;
    }

    private static string Show(object? value) => value switch
    {
        null => "''",
        string s => "'" + s + "'",
        string[] items => "[" + string.Join(", ", items.Select(x => "'" + x + "'")) + "]",
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty,
    };
}

internal sealed class LocalGroupSpec(bool machine, LocalGroupKey group) : PreferenceSpec(machine)
{
    public const string Name = "LocalGroup";

    public override string Kind => Name;

    public override string Path => EditEngine.PreferenceGroupsPath(Machine);

    public override Guid Extension => EditEngine.PreferenceGroupsExtension;

    public override Guid Snapin => EditEngine.PreferenceGroupsSnapin;

    public override string Label => "local group " + group;

    public override PreferenceFile Parse(string? text) => PreferenceGroups.Parse(text);

    public override IReadOnlyList<string> MatchingXml(PreferenceFile file) => ((PreferenceGroups)file).MatchingXml(group);

    public override void Restore(PreferenceFile file, IReadOnlyList<string> itemsXml) => ((PreferenceGroups)file).RestoreMatching(group, itemsXml);

    public override string? Summary(PreferenceFile file) => ((PreferenceGroups)file).Matching(group) is { Count: > 0 } items ? PreferenceGroups.Summary(items) : null;

    protected override void Describe(JsonObject details)
    {
        details["groupSid"] = group.Sid;
        details["groupName"] = group.Name;
    }
}

internal sealed class LocalUserSpec(bool machine, LocalUserKey user) : PreferenceSpec(machine)
{
    public const string Name = "LocalUser";

    public override string Kind => Name;

    public override string Path => EditEngine.PreferenceGroupsPath(Machine);

    public override Guid Extension => EditEngine.PreferenceGroupsExtension;

    public override Guid Snapin => EditEngine.PreferenceGroupsSnapin;

    public override string Label => "local user " + user;

    public override PreferenceFile Parse(string? text) => PreferenceGroups.Parse(text);

    public override IReadOnlyList<string> MatchingXml(PreferenceFile file) => ((PreferenceGroups)file).MatchingXml(user);

    public override void Restore(PreferenceFile file, IReadOnlyList<string> itemsXml) => ((PreferenceGroups)file).RestoreMatching(user, itemsXml);

    public override string? Summary(PreferenceFile file) => ((PreferenceGroups)file).Matching(user) is { Count: > 0 } items ? PreferenceGroups.Summary(items) : null;

    protected override void Describe(JsonObject details)
    {
        details["builtIn"] = user.BuiltIn;
        details["userName"] = user.Name;
    }
}

internal sealed class ServiceSpec(string serviceName) : PreferenceSpec(machine: true)
{
    public const string Name = "Service";

    public override string Kind => Name;

    public override string Path => EditEngine.PreferenceServicesPath;

    public override Guid Extension => EditEngine.PreferenceServicesExtension;

    public override Guid Snapin => EditEngine.PreferenceServicesSnapin;

    public override string Label => "service " + serviceName;

    public override PreferenceFile Parse(string? text) => PreferenceServices.Parse(text);

    public override IReadOnlyList<string> MatchingXml(PreferenceFile file) => ((PreferenceServices)file).MatchingXml(serviceName);

    public override void Restore(PreferenceFile file, IReadOnlyList<string> itemsXml) => ((PreferenceServices)file).RestoreMatching(serviceName, itemsXml);

    public override string? Summary(PreferenceFile file) => ((PreferenceServices)file).Matching(serviceName) is { Count: > 0 } items ? PreferenceServices.Summary(items) : null;

    protected override void Describe(JsonObject details) => details["serviceName"] = serviceName;
}
