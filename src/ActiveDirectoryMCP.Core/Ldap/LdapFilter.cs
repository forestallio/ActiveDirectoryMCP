using System.Text;

namespace ActiveDirectoryMCP.Core.Ldap;

/// <summary>Builds LDAP filter fragments. Every value embedded by the server is escaped per RFC 4515.</summary>
public static class LdapFilter
{
    public const string MatchingRuleInChain = "1.2.840.113556.1.4.1941";
    public const string BitAnd = "1.2.840.113556.1.4.803";

    /// <summary>Escapes <c>* ( ) \ NUL</c> (RFC 4515 section 3).</summary>
    public static string Escape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var sb = new StringBuilder(value.Length + 8);
        foreach (var c in value)
        {
            switch (c)
            {
                case '*': sb.Append(@"\2a"); break;
                case '(': sb.Append(@"\28"); break;
                case ')': sb.Append(@"\29"); break;
                case '\\': sb.Append(@"\5c"); break;
                case '\0': sb.Append(@"\00"); break;
                default: sb.Append(c); break;
            }
        }

        return sb.ToString();
    }

    /// <summary>Escapes everything except <c>*</c>, which stays a wildcard.</summary>
    public static string EscapeKeepWildcard(string value) => string.Join("*", value.Split('*').Select(Escape));

    public static string EscapeBytes(ReadOnlySpan<byte> bytes)
    {
        var sb = new StringBuilder(bytes.Length * 3);
        foreach (var b in bytes)
        {
            sb.Append('\\').Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
        }

        return sb.ToString();
    }

    public static string Equal(string attribute, string value) => $"({attribute}={Escape(value)})";

    public static string And(params string?[] parts)
    {
        var p = parts.Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
        return p.Count switch
        {
            0 => "(objectClass=*)",
            1 => p[0]!,
            _ => "(&" + string.Concat(p) + ")",
        };
    }

    public static string Or(params string?[] parts)
    {
        var p = parts.Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
        return p.Count switch
        {
            0 => throw new ArgumentException("At least one filter is required."),
            1 => p[0]!,
            _ => "(|" + string.Concat(p) + ")",
        };
    }

    /// <summary>Wraps a caller-supplied raw filter in parentheses when they are missing. The filter itself is passed to AD unchanged.</summary>
    public static string NormalizeRaw(string filter)
    {
        var f = filter.Trim();
        if (f.Length == 0)
        {
            throw new ArgumentException("The LDAP filter is empty.");
        }

        if (f.Length > 8192)
        {
            throw new ArgumentException("The LDAP filter is longer than 8192 characters.");
        }

        return f.StartsWith('(') ? f : "(" + f + ")";
    }
}
