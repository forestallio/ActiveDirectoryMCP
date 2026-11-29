using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<PreferenceAction>))]
public enum PreferenceAction
{
    Create,
    Replace,
    Update,
    Delete,
}

[JsonConverter(typeof(JsonStringEnumConverter<PreferenceValueType>))]
public enum PreferenceValueType
{
    String,
    ExpandString,
    DWord,
    QWord,
    Binary,
    MultiString,
}

/// <summary>Group Policy Preferences registry items (Registry.xml; PLAN §2 #30). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class GpoPreferenceEditTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private const string DryRunText = "true: only validate and show the current and intended state; nothing is written and nothing is recorded.";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;
    private readonly TimeProvider _time;

    public GpoPreferenceEditTools(AdContext ad, EditEngine engine, TimeProvider time)
    {
        _ad = ad;
        _engine = engine;
        _time = time;
    }

    [McpServerTool(Name = "ad_set_gpo_preference_registry_value", Title = "Set a registry preference in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Sets one Group Policy Preferences registry item of a GPO (Preferences > Windows Settings > Registry): the action (Create, Replace, Update or Delete), type "
        + "and value of one registry value, or removes that value's items with remove=true. The value's first item is changed in place (its item-level targeting and "
        + "options stay) and further items of the same value are removed; the GPO's other preference items are not touched. Preferences are not enforced like "
        + "policies: users may change the value until the next refresh, and a value stays on the computers after the GPO stops applying unless the item says to "
        + "remove it. Registry.xml is written directly because Set-GPPrefRegistryValue cuts the last character of string values. A backup of the GPO is taken first. "
        + "The change is recorded (changeId in the result) and can be undone with ad_rollback_change.")]
    public Task<EditResult> SetGpoPreferenceRegistryValue(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Registry key, for example HKLM\\Software\\Contoso or HKCU\\Software\\Contoso (HKLM, HKCU, HKCR, HKU, HKCC).")] string key,
        [Description("Value name.")] string valueName,
        [Description("Computer or User Configuration.")] GpoPreferenceContext context = GpoPreferenceContext.Computer,
        [Description("Create (only if missing), Replace (delete and recreate), Update (create or change), Delete (delete the value on the computers).")] PreferenceAction action = PreferenceAction.Update,
        [Description("Value type; not needed for Delete.")] PreferenceValueType? type = null,
        [Description("Value: a string, a number (DWord, QWord), a hexadecimal string such as 0A1B (Binary) or an array of strings (MultiString). Not needed for Delete.")] JsonElement? value = null,
        [Description("true: write the item disabled (it is kept in the GPO but not applied).")] bool disabled = false,
        [Description("true: remove every item of this value from the GPO instead.")] bool remove = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var (hive, sub) = PreferenceRegistry.SplitKey(key);
        var name = (valueName ?? string.Empty).Trim();
        if (name.Length == 0)
        {
            throw new ArgumentException("valueName is empty.");
        }

        object? coerced = null;
        if (!remove && action != PreferenceAction.Delete)
        {
            if (type is null || value is null)
            {
                throw new ArgumentException("type and value are required for Create, Replace and Update (or remove=true).");
            }

            coerced = Coerce(type.Value, TypedValue.FromInput(value.Value));
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
        var label = $"{hive}\\{sub}\\{name}";
        var what = remove ? $"remove the {context} preference items of {label}" : $"set the {context} preference {label}: {action} {type?.ToString() ?? string.Empty}".TrimEnd();
        return await _engine.SetGpoPreferenceRegistryAsync(new EditTarget(target, target.Server, "ad_set_gpo_preference_registry_value"), id,
            context == GpoPreferenceContext.Computer, hive, sub, name, what, preferences =>
            {
                if (remove)
                {
                    var removed = preferences.Remove(hive, sub, name);
                    return removed == 0 ? throw new ArgumentException($"The GPO has no {context} preference item for {label}.") : null;
                }

                var others = preferences.Set(hive, sub, name, action.ToString(), type?.ToString() ?? "String", coerced, disabled, _time.GetUtcNow().UtcDateTime);
                return others > 0 ? $"{others} further item(s) of the same value were removed." : null;
            }, dryRun, cancellationToken).ConfigureAwait(false);
    });

    internal static object Coerce(PreferenceValueType type, object? input) => type switch
    {
        PreferenceValueType.String or PreferenceValueType.ExpandString => input as string ?? Convert.ToString(input, System.Globalization.CultureInfo.InvariantCulture)
            ?? throw new ArgumentException("value is empty."),
        PreferenceValueType.DWord or PreferenceValueType.QWord => input switch
        {
            long l => l,
            int i => (long)i,
            string s when long.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) => n,
            _ => throw new ArgumentException($"A {type} value is a whole number."),
        },
        PreferenceValueType.Binary => input switch
        {
            string s => s.Replace(" ", string.Empty, StringComparison.Ordinal),
            object?[] items when items.All(i => i is long n && n is >= 0 and <= 255) => items.Select(i => (byte)(long)i!).ToArray(),
            _ => throw new ArgumentException("A Binary value is a hexadecimal string such as 0A1B or an array of bytes."),
        },
        _ => input switch
        {
            string one => new[] { one },
            object?[] items when items.All(i => i is string) => items.Cast<string>().ToArray(),
            _ => throw new ArgumentException("A MultiString value is an array of strings."),
        },
    };
}
