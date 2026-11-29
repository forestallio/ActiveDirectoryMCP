using System.Globalization;
using System.Xml.Linq;

namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>One registry preference item of a GPO, as Registry.xml describes it.</summary>
public sealed record PreferenceRegistryItem(
    int Order,
    string Hive,
    string Key,
    string ValueName,
    string Type,
    object? Value,
    string Action,
    bool Disabled,
    string? Collection,
    bool HasTargeting,
    bool RemoveWhenNotApplied,
    bool RunInUserContext,
    string? Uid,
    string? Changed);

/// <summary>
/// A GPO's Group Policy Preferences registry items, Machine\ or User\Preferences\Registry\Registry.xml (MS-GPPREF), read and written here because
/// Set-GPPrefRegistryValue writes string values one character short (PLAN §2 #30, §13). A value is changed in place in its first item, which keeps its
/// uid, item-level targeting and options; further items of the same value are removed; every other item and collection stays as it is.
/// </summary>
public sealed class PreferenceRegistry : PreferenceFile
{
    public const string RootClsid = "{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}";
    public const string ItemClsid = "{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}";

    private static readonly string[] Hives = ["HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER", "HKEY_CLASSES_ROOT", "HKEY_USERS", "HKEY_CURRENT_CONFIG"];
    private static readonly Dictionary<string, string> Short = new(StringComparer.OrdinalIgnoreCase)
    {
        ["HKLM"] = "HKEY_LOCAL_MACHINE", ["HKCU"] = "HKEY_CURRENT_USER", ["HKCR"] = "HKEY_CLASSES_ROOT", ["HKU"] = "HKEY_USERS", ["HKCC"] = "HKEY_CURRENT_CONFIG",
    };

    private static readonly Dictionary<string, string> Types = new(StringComparer.OrdinalIgnoreCase)
    {
        ["String"] = "REG_SZ", ["ExpandString"] = "REG_EXPAND_SZ", ["DWord"] = "REG_DWORD", ["QWord"] = "REG_QWORD", ["Binary"] = "REG_BINARY", ["MultiString"] = "REG_MULTI_SZ",
    };

    private PreferenceRegistry(XDocument document)
        : base(document, "Registry")
    {
    }

    public static PreferenceRegistry Parse(string? text) => new(Load(text, "Registry.xml", "RegistrySettings", RootClsid));

    /// <summary>Every registry item in file order, also those inside collections.</summary>
    public IReadOnlyList<PreferenceRegistryItem> Items => Ordered(_ => true).Select(x => Describe(x.Item, x.Order)).ToList();

    /// <summary>The items of one value (hive, key and value name compared case-insensitively).</summary>
    public IReadOnlyList<PreferenceRegistryItem> Matching(string hive, string key, string valueName) =>
        Ordered(e => Matches(e, hive, key, valueName)).Select(x => Describe(x.Item, x.Order)).ToList();

    /// <summary>The items of one value as compact XML, for change records and their consistency check.</summary>
    public IReadOnlyList<string> MatchingXml(string hive, string key, string valueName) => MatchingXml(e => Matches(e, hive, key, valueName));

    /// <summary>
    /// Makes one item the value's only item: the first existing item is updated (its uid, targeting and options stay), or a new item is added at the end.
    /// Returns how many further items of the value were removed.
    /// </summary>
    public int Set(string hive, string key, string valueName, string action, string type, object? value, bool disabled, DateTime changedUtc)
    {
        var a = ActionOf(action);
        var registryType = a.Letter == 'D' ? "REG_SZ" : Types.TryGetValue(type, out var t) ? t : throw new ArgumentException(
            $"Unsupported type '{type}'. Use String, ExpandString, DWord, QWord, Binary or MultiString.");
        var matches = Elements().Where(e => Matches(e, hive, key, valueName)).ToList();
        var item = Prepare(matches, "Registry", ItemClsid, "status");
        var properties = Stamp(item, valueName, a.Image, changedUtc, disabled, "0");
        item.SetAttributeValue("status", valueName);
        properties.SetAttributeValue("action", a.Letter.ToString());
        properties.SetAttributeValue("displayDecimal", properties.Attribute("displayDecimal")?.Value ?? "0");
        properties.SetAttributeValue("default", "0");
        properties.SetAttributeValue("hive", hive);
        properties.SetAttributeValue("key", key);
        properties.SetAttributeValue("name", valueName);
        properties.SetAttributeValue("type", registryType);
        properties.Elements("Values").Remove();
        if (a.Letter == 'D')
        {
            properties.SetAttributeValue("value", string.Empty);
        }
        else if (registryType == "REG_MULTI_SZ")
        {
            var items = value as IEnumerable<string> ?? throw new ArgumentException("A MultiString value is an array of strings.");
            properties.SetAttributeValue("value", string.Join(" ", items));
            properties.Add(new XElement("Values", items.Select(s => new XElement("Value", Plain(s)))));
        }
        else
        {
            properties.SetAttributeValue("value", Encode(registryType, value));
        }

        return Put(matches, item);
    }

    /// <summary>Removes every item of the value; returns how many there were.</summary>
    public int Remove(string hive, string key, string valueName) => Remove(e => Matches(e, hive, key, valueName));

    /// <summary>Puts items (compact XML from <see cref="MatchingXml(string, string, string)"/>) in place of the value's current items: where the first of them is, else at the end.</summary>
    public void RestoreMatching(string hive, string key, string valueName, IEnumerable<string> itemsXml) => RestoreMatching(e => Matches(e, hive, key, valueName), itemsXml);

    /// <summary>HKLM\Software\X (or HKEY_LOCAL_MACHINE\Software\X) -> ("HKEY_LOCAL_MACHINE", "Software\X").</summary>
    public static (string Hive, string Key) SplitKey(string path)
    {
        var p = (path ?? string.Empty).Trim().TrimEnd('\\');
        var slash = p.IndexOf('\\');
        var first = slash < 0 ? p : p[..slash];
        var hive = Short.TryGetValue(first, out var full) ? full : Hives.FirstOrDefault(h => string.Equals(h, first, StringComparison.OrdinalIgnoreCase));
        if (hive is null || slash < 0 || slash == p.Length - 1)
        {
            throw new ArgumentException($"'{path}' is not a registry key such as HKLM\\Software\\Contoso (hives: HKLM, HKCU, HKCR, HKU, HKCC).");
        }

        return (hive, p[(slash + 1)..]);
    }

    /// <summary>The value attribute of Properties for a type, as Set-GPPrefRegistryValue writes it for the types it gets right.</summary>
    public static string Encode(string registryType, object? value) => registryType switch
    {
        "REG_SZ" or "REG_EXPAND_SZ" => Plain(value as string ?? throw new ArgumentException("A String or ExpandString value is a string.")),
        "REG_DWORD" => value switch
        {
            int i => unchecked((uint)i).ToString("X8", CultureInfo.InvariantCulture),
            long l when l is >= 0 and <= uint.MaxValue => ((uint)l).ToString("X8", CultureInfo.InvariantCulture),
            _ => throw new ArgumentException("A DWord value is a whole number from 0 to 4294967295."),
        },
        "REG_QWORD" => value switch
        {
            int i when i >= 0 => ((ulong)i).ToString("X16", CultureInfo.InvariantCulture),
            long l when l >= 0 => ((ulong)l).ToString("X16", CultureInfo.InvariantCulture),
            _ => throw new ArgumentException("A QWord value is a whole number from 0."),
        },
        "REG_BINARY" => value switch
        {
            byte[] b => Convert.ToHexString(b),
            string s when s.Length % 2 == 0 && s.All(Uri.IsHexDigit) => s.ToUpperInvariant(),
            _ => throw new ArgumentException("A Binary value is a hexadecimal string with two digits per byte, for example 0A1B."),
        },
        _ => throw new ArgumentException($"Unsupported registry type {registryType}."),
    };

    public static object? Decode(string registryType, XElement properties)
    {
        var raw = properties.Attribute("value")?.Value ?? string.Empty;
        return registryType switch
        {
            "REG_DWORD" => uint.TryParse(raw, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var d) ? (long)d : raw,
            "REG_QWORD" => ulong.TryParse(raw, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var q) ? q <= long.MaxValue ? (long)q : q.ToString(CultureInfo.InvariantCulture) : raw,
            "REG_MULTI_SZ" => properties.Element("Values")?.Elements("Value").Select(v => v.Value).ToArray() ?? raw.Split(' ', StringSplitOptions.RemoveEmptyEntries),
            _ => raw,
        };
    }

    public static string TypeName(string registryType) => Types.FirstOrDefault(t => t.Value == registryType).Key ?? registryType;

    private static string Plain(string value) =>
        value.IndexOf('\0') >= 0 ? throw new ArgumentException("A registry value cannot contain a NUL character.") : value;

    private static bool Matches(XElement item, string hive, string key, string valueName)
    {
        var p = item.Element("Properties")!;
        return string.Equals(p.Attribute("hive")?.Value, hive, StringComparison.OrdinalIgnoreCase)
            && string.Equals((p.Attribute("key")?.Value ?? string.Empty).TrimEnd('\\'), key.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
            && string.Equals(p.Attribute("name")?.Value ?? string.Empty, valueName, StringComparison.OrdinalIgnoreCase)
            && p.Attribute("default")?.Value != "1";
    }

    private static PreferenceRegistryItem Describe(XElement item, int order)
    {
        var p = item.Element("Properties")!;
        var registryType = p.Attribute("type")?.Value ?? "REG_SZ";
        return new PreferenceRegistryItem(
            order,
            p.Attribute("hive")?.Value ?? string.Empty,
            p.Attribute("key")?.Value ?? string.Empty,
            p.Attribute("name")?.Value ?? string.Empty,
            TypeName(registryType),
            Decode(registryType, p),
            ActionName(p.Attribute("action")?.Value),
            Flag(item, "disabled"),
            CollectionOf(item),
            HasTargeting(item),
            Flag(item, "removePolicy"),
            Flag(item, "userContext"),
            item.Attribute("uid")?.Value,
            item.Attribute("changed")?.Value);
    }
}
