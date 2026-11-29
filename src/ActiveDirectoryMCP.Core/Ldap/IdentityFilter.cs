using System.Text.RegularExpressions;

namespace ActiveDirectoryMCP.Core.Ldap;

public enum ObjectKind
{
    Any,
    User,
    Computer,
    Group,
    OrganizationalUnit,
}

/// <summary>Turns a user-supplied identity (sAMAccountName, UPN, DN, SID or GUID) into an escaped LDAP filter.</summary>
public static partial class IdentityFilter
{
    public static string Build(string identity, ObjectKind kind) => LdapFilter.And(KindFilter(kind), ForIdentity(identity));

    public static string? KindFilter(ObjectKind kind) => kind switch
    {
        ObjectKind.User => "(&(objectCategory=person)(objectClass=user))",
        ObjectKind.Computer => "(objectClass=computer)",
        ObjectKind.Group => "(objectClass=group)",
        ObjectKind.OrganizationalUnit => "(objectClass=organizationalUnit)",
        _ => null,
    };

    public static string ForIdentity(string identity)
    {
        if (string.IsNullOrWhiteSpace(identity))
        {
            throw new ArgumentException("The identity is empty.");
        }

        var id = identity.Trim();
        if (Guid.TryParse(id, out var guid))
        {
            return $"(objectGUID={LdapFilter.EscapeBytes(guid.ToByteArray())})";
        }

        if (SidPattern().IsMatch(id))
        {
            return LdapFilter.Equal("objectSid", id.ToUpperInvariant());
        }

        if (DnPattern().IsMatch(id))
        {
            return LdapFilter.Equal("distinguishedName", id);
        }

        if (id.Contains('@', StringComparison.Ordinal))
        {
            return LdapFilter.Equal("userPrincipalName", id);
        }

        var e = LdapFilter.Escape(id);
        return id.EndsWith('$')
            ? $"(|(sAMAccountName={e})(name={LdapFilter.Escape(id.TrimEnd('$'))}))"
            : $"(|(sAMAccountName={e})(sAMAccountName={e}$)(name={e}))";
    }

    public static bool IsDistinguishedName(string identity) => DnPattern().IsMatch(identity.Trim());

    public static bool IsGuid(string identity) => Guid.TryParse(identity.Trim(), out _);

    [GeneratedRegex(@"^S-1-\d+(-\d+)+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SidPattern();

    [GeneratedRegex(@"^(CN|OU|DC|O|L)=.+,(.+=.+)$|^DC=[^,]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DnPattern();
}
