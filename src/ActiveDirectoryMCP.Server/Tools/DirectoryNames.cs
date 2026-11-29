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

        // A malformed entry (written by hand or by another tool) is skipped, so one bad gPLink does not break the listing of a whole domain.
        var links = new List<GpoLink>();
        foreach (Match m in GpLinkPattern().Matches(gpLink))
        {
            if (Guid.TryParse(m.Groups["guid"].Value, out var guid)
                && int.TryParse(m.Groups["opt"].Value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var options))
            {
                links.Add(new GpoLink(guid, (options & 1) == 0, (options & 2) != 0));
            }
        }

        return links;
    }

    [GeneratedRegex(@"\[LDAP://cn=\{(?<guid>[0-9a-f-]{36})\}[^;\]]*;(?<opt>[0-9]+)\]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GpLinkPattern();
}

internal readonly record struct GpoLink(Guid Guid, bool Enabled, bool Enforced);
