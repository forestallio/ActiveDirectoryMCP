using System.Text;
using System.Text.RegularExpressions;

namespace ActiveDirectoryMCP.Server.Tools;

internal static partial class DirectoryNames
{
    /// <summary>Splits a distinguished name into RDNs, honoring backslash escapes.</summary>
    public static IReadOnlyList<string> SplitRdns(string dn)
    {
        var parts = new List<string>();
        var current = new StringBuilder();
        for (var i = 0; i < dn.Length; i++)
        {
            var c = dn[i];
            if (c == '\\' && i + 1 < dn.Length)
            {
                current.Append(c).Append(dn[++i]);
            }
            else if (c == ',')
            {
                parts.Add(current.ToString().Trim());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }

        if (current.Length > 0)
        {
            parts.Add(current.ToString().Trim());
        }

        return parts;
    }

    /// <summary>Path from the root downwards, used to list a subtree in tree order.</summary>
    public static string SortKey(string dn) => string.Join("/", SplitRdns(dn).Reverse()).ToUpperInvariant();

    public static string ParentDn(string dn)
    {
        var rdns = SplitRdns(dn);
        return rdns.Count <= 1 ? string.Empty : string.Join(",", rdns.Skip(1));
    }

    /// <summary>Parses gPLink: <c>[LDAP://cn={GUID},cn=policies,...;options]</c>. Option bit 1 = link disabled, bit 2 = enforced.</summary>
    public static IReadOnlyList<GpoLink> ParseGpLink(string? gpLink)
    {
        if (string.IsNullOrWhiteSpace(gpLink))
        {
            return [];
        }

        return GpLinkPattern().Matches(gpLink)
            .Select(m => (Guid: Guid.Parse(m.Groups["guid"].Value), Options: int.Parse(m.Groups["opt"].Value, System.Globalization.CultureInfo.InvariantCulture)))
            .Select(x => new GpoLink(x.Guid, (x.Options & 1) == 0, (x.Options & 2) != 0))
            .ToList();
    }

    [GeneratedRegex(@"\[LDAP://cn=\{(?<guid>[0-9a-f-]{36})\}[^;\]]*;(?<opt>\d+)\]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GpLinkPattern();
}

internal readonly record struct GpoLink(Guid Guid, bool Enabled, bool Enforced);
