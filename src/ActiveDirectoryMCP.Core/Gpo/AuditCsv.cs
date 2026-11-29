namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>A subcategory row of audit.csv.</summary>
public sealed record AuditCsvRow(Guid Guid, string Subcategory, string Inclusion, string Exclusion, string SettingValue, string Line);

/// <summary>
/// A GPO's Advanced Audit Policy, Machine\Microsoft\Windows NT\Audit\audit.csv (MS-GPAC), as GPMC writes it: a header line, then one line per configured
/// subcategory (",System,Audit Logon,{0cce9215-…},Success and Failure,,3"), CRLF, no byte order mark (lab GPOs, 2026-11-29). Subcategory rows are found by
/// their GUID; every other line (audit options, global object access auditing) is kept as it is (PLAN §2 #30, B2).
/// </summary>
public sealed class AuditCsv
{
    public const string Header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value";

    private readonly List<string> _lines;

    private AuditCsv(List<string> lines) => _lines = lines;

    public static AuditCsv Parse(string? text)
    {
        var lines = (text ?? string.Empty).TrimStart('﻿').Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Trim().Length > 0).ToList();
        if (lines.Count > 0 && lines[0].StartsWith("Machine Name,", StringComparison.OrdinalIgnoreCase))
        {
            lines.RemoveAt(0);
        }

        return new AuditCsv(lines);
    }

    public bool HasSettings => _lines.Count > 0;

    /// <summary>The subcategory rows, in file order.</summary>
    public IReadOnlyList<AuditCsvRow> Rows => _lines.Select(ParseRow).OfType<AuditCsvRow>().ToList();

    /// <summary>Lines that are not subcategory rows (audit options, global object access auditing).</summary>
    public IReadOnlyList<string> OtherLines => _lines.Where(l => ParseRow(l) is null).ToList();

    /// <summary>The subcategory's line, null when the GPO does not configure it.</summary>
    public string? Line(Guid subcategory) => Rows.FirstOrDefault(r => r.Guid == subcategory)?.Line;

    /// <summary>Sets the subcategory's line (in place when it exists, else at the end); null removes it. Further lines of the same GUID go.</summary>
    public void SetLine(Guid subcategory, string? line)
    {
        var indexes = _lines.Select((l, i) => (l, i)).Where(x => ParseRow(x.l)?.Guid == subcategory).Select(x => x.i).ToList();
        if (line is not null && (line.IndexOfAny(['\r', '\n']) >= 0 || ParseRow(line)?.Guid != subcategory))
        {
            throw new ArgumentException("Not a subcategory line of audit.csv for this GUID.");
        }

        if (indexes.Count > 0 && line is not null)
        {
            _lines[indexes[0]] = line;
            indexes.RemoveAt(0);
        }
        else if (line is not null)
        {
            _lines.Add(line);
        }

        foreach (var i in indexes.OrderByDescending(i => i))
        {
            _lines.RemoveAt(i);
        }
    }

    /// <summary>The line GPMC writes for a subcategory and setting.</summary>
    public static string LineFor(AuditSubcategory subcategory, AuditSetting setting) =>
        $",System,{subcategory.GpoName},{{{subcategory.Guid}}},{AuditSubcategories.Inclusion(setting)},,{AuditSubcategories.Value(setting)}";

    public string Format() => string.Join("\r\n", new[] { Header }.Concat(_lines)) + "\r\n";

    /// <summary>The setting a row stands for (Setting Value 0-3); null for a value this code does not know.</summary>
    public static AuditSetting? SettingOf(AuditCsvRow row) =>
        int.TryParse(row.SettingValue, out var v) && v is >= 0 and <= 3 ? (AuditSetting)v : null;

    private static AuditCsvRow? ParseRow(string line)
    {
        var fields = line.Split(',');
        return fields.Length >= 7 && Guid.TryParse(fields[3].Trim().Trim('{', '}'), out var guid)
            ? new AuditCsvRow(guid, fields[2].Trim(), fields[4].Trim(), fields[5].Trim(), fields[6].Trim(), line)
            : null;
    }
}
