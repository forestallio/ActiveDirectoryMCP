using System.Globalization;
using System.Text;

namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>
/// A GPO's security template, Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf (MS-GPSB): sections of "key = value" lines. The file order and every
/// line this code does not change are kept as they are; lines without '=' (file, registry key and service security) are kept verbatim (PLAN §2 #30).
/// </summary>
public sealed class SecurityTemplate
{
    public const string SystemAccess = "System Access";
    public const string KerberosPolicy = "Kerberos Policy";
    public const string EventAudit = "Event Audit";
    public const string RegistryValues = "Registry Values";
    public const string PrivilegeRights = "Privilege Rights";
    public const string GroupMembership = "Group Membership";
    public const string MembersSuffix = "__Members";
    public const string MemberOfSuffix = "__Memberof";

    private static readonly string[] HeaderSections = ["Unicode", "Version"];
    private readonly List<Section> _sections = [];

    /// <summary>Settings outside the [Unicode] and [Version] headers, in file order. Value is null for a verbatim line without '='.</summary>
    public IReadOnlyList<(string Section, string Key, string? Value)> Entries =>
        _sections.Where(s => !IsHeader(s.Name)).SelectMany(s => s.Lines.Select(l => (s.Name, l.Key, l.Value))).ToList();

    public bool HasSettings => _sections.Any(s => !IsHeader(s.Name) && s.Lines.Count > 0);

    public static SecurityTemplate Parse(string? text)
    {
        var template = new SecurityTemplate();
        Section? current = null;
        foreach (var raw in (text ?? string.Empty).Split('\n'))
        {
            var line = raw.Trim().TrimStart('﻿');
            if (line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                current = template.SectionOf(line[1..^1].Trim(), create: true);
                continue;
            }

            current ??= template.SectionOf("Unknown", create: true);
            var equals = line.IndexOf('=');
            current!.Lines.Add(equals < 0 ? (line, null) : (line[..equals].Trim(), line[(equals + 1)..].Trim()));
        }

        return template;
    }

    /// <summary>The value of a key, null when the key is not in the template.</summary>
    public string? Get(string section, string key) =>
        SectionOf(section, create: false)?.Lines.FirstOrDefault(l => l.Value is not null && string.Equals(l.Key, key, StringComparison.OrdinalIgnoreCase)).Value;

    /// <summary>Keys of a section (only lines with '=').</summary>
    public IReadOnlyList<string> Keys(string section) =>
        SectionOf(section, create: false)?.Lines.Where(l => l.Value is not null).Select(l => l.Key).ToList() ?? [];

    /// <summary>Sets a key (in place when it exists, else at the end of its section); null removes it, and an emptied section goes too.</summary>
    public void Set(string section, string key, string? value)
    {
        ValidateKey(key);
        if (value is not null)
        {
            ValidateValue(value);
        }

        var target = SectionOf(section, create: value is not null);
        if (target is null)
        {
            return;
        }

        var index = target.Lines.FindIndex(l => l.Value is not null && string.Equals(l.Key, key, StringComparison.OrdinalIgnoreCase));
        if (value is null)
        {
            if (index >= 0)
            {
                target.Lines.RemoveAt(index);
            }

            if (target.Lines.Count == 0 && !IsHeader(target.Name))
            {
                _sections.Remove(target);
            }

            return;
        }

        if (index >= 0)
        {
            target.Lines[index] = (target.Lines[index].Key, value);
        }
        else
        {
            target.Lines.Add((key, value));
        }
    }

    /// <summary>The file text: [Unicode] and [Version] first (as GPMC writes them), then the other sections in their order.</summary>
    public string Format()
    {
        var text = new StringBuilder();
        var unicode = SectionOf("Unicode", create: false);
        var version = SectionOf("Version", create: false);
        text.Append("[Unicode]\r\n");
        foreach (var (key, value) in unicode?.Lines is { Count: > 0 } u ? u : [("Unicode", (string?)"yes")])
        {
            text.Append(Line(key, value, compact: true));
        }

        text.Append("[Version]\r\n");
        foreach (var (key, value) in version?.Lines is { Count: > 0 } v ? v : [("signature", (string?)"\"$CHICAGO$\""), ("Revision", "1")])
        {
            text.Append(Line(key, value, compact: true));
        }

        foreach (var section in _sections.Where(s => !IsHeader(s.Name) && s.Lines.Count > 0))
        {
            // GPMC writes registry values as "key=type,data" and the other sections as "key = value".
            var compact = string.Equals(section.Name, RegistryValues, StringComparison.OrdinalIgnoreCase);
            text.Append('[').Append(section.Name).Append("]\r\n");
            foreach (var (key, value) in section.Lines)
            {
                text.Append(Line(key, value, compact));
            }
        }

        return text.ToString();
    }

    /// <summary>Comma-separated list (user rights, group members), without empty items.</summary>
    public static IReadOnlyList<string> SplitList(string? value) =>
        (value ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    public static string JoinList(IEnumerable<string> items) => string.Join(",", items);

    /// <summary>"*S-1-5-32-544" for a SID; the template writes accounts it could not resolve as names.</summary>
    public static string SidToken(string sid) => "*" + sid;

    public static string? SidOf(string token) => token.StartsWith("*S-", StringComparison.OrdinalIgnoreCase) ? token[1..] : null;

    /// <summary>A [Registry Values] entry: "type,data" with type 1 (REG_SZ), 2 (REG_EXPAND_SZ), 3 (REG_BINARY), 4 (REG_DWORD) or 7 (REG_MULTI_SZ).</summary>
    public static string FormatRegistryValue(int type, object value) => type switch
    {
        1 or 2 => $"{type},\"{PlainText(value as string ?? throw new ArgumentException("A String or ExpandString value is a string."), quoted: true)}\"",
        4 => "4," + (value switch
        {
            int i => unchecked((uint)i).ToString(CultureInfo.InvariantCulture),
            long l when l is >= 0 and <= uint.MaxValue => l.ToString(CultureInfo.InvariantCulture),
            _ => throw new ArgumentException("A DWord value is a whole number from 0 to 4294967295."),
        }),
        7 => "7," + JoinList((value as IEnumerable<string> ?? throw new ArgumentException("A MultiString value is an array of strings.")).Select(s => PlainText(s, quoted: false))),
        _ => throw new ArgumentException($"Registry value type {type} is not supported; use String (1), ExpandString (2), DWord (4) or MultiString (7)."),
    };

    /// <summary>Type number and value of a [Registry Values] entry; strings without their quotes, DWords as numbers, MultiStrings as arrays.</summary>
    public static (int Type, object? Value) ParseRegistryValue(string raw)
    {
        var comma = raw.IndexOf(',');
        if (comma < 0 || !int.TryParse(raw[..comma].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var type))
        {
            return (0, raw);
        }

        var data = raw[(comma + 1)..].Trim();
        return type switch
        {
            1 or 2 => (type, data.Length >= 2 && data.StartsWith('"') && data.EndsWith('"') ? data[1..^1] : data),
            4 => (type, long.TryParse(data, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : data),
            7 => (type, SplitList(data).ToArray()),
            _ => (type, data),
        };
    }

    public static string TypeName(int type) => type switch
    {
        1 => "String",
        2 => "ExpandString",
        3 => "Binary",
        4 => "DWord",
        7 => "MultiString",
        _ => type.ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>A value of [System Access], [Kerberos Policy] or [Event Audit]: a whole number, or a string in quotes.</summary>
    public static string FormatPolicyValue(object value) => value switch
    {
        bool b => b ? "1" : "0",
        int i => i.ToString(CultureInfo.InvariantCulture),
        long l => l.ToString(CultureInfo.InvariantCulture),
        string s => "\"" + PlainText(s, quoted: true) + "\"",
        _ => throw new ArgumentException("A policy value is a whole number, true/false or a string."),
    };

    public static object ParsePolicyValue(string raw) =>
        raw.Length >= 2 && raw.StartsWith('"') && raw.EndsWith('"') ? raw[1..^1]
        : long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) ? n
        : raw;

    private static string PlainText(string value, bool quoted)
    {
        if (value.IndexOfAny(['\r', '\n', '\0']) >= 0 || (quoted && value.Contains('"')) || (!quoted && value.Contains(',')))
        {
            throw new ArgumentException(quoted
                ? "The value cannot contain line breaks or double quotes."
                : "A MultiString item cannot contain line breaks or commas (the template separates items with commas).");
        }

        return value;
    }

    private static void ValidateKey(string key)
    {
        if (string.IsNullOrWhiteSpace(key) || key.IndexOfAny(['=', '\r', '\n', '[', ']', '\0']) >= 0)
        {
            throw new ArgumentException($"'{key}' is not a valid security template key.");
        }
    }

    private static void ValidateValue(string value)
    {
        if (value.IndexOfAny(['\r', '\n', '\0']) >= 0)
        {
            throw new ArgumentException("A security template value cannot contain line breaks.");
        }
    }

    private static string Line(string key, string? value, bool compact) => value is null ? key + "\r\n" : compact ? $"{key}={value}\r\n" : $"{key} = {value}\r\n";

    private static bool IsHeader(string name) => HeaderSections.Contains(name, StringComparer.OrdinalIgnoreCase);

    private Section? SectionOf(string name, bool create)
    {
        var section = _sections.FirstOrDefault(s => string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase));
        if (section is null && create)
        {
            section = new Section(name);
            _sections.Add(section);
        }

        return section;
    }

    private sealed class Section(string name)
    {
        public string Name { get; } = name;

        public List<(string Key, string? Value)> Lines { get; } = [];
    }
}
