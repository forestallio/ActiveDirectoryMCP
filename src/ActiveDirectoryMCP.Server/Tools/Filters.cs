using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Ldap;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<ObjectType>))]
public enum ObjectType
{
    Any,
    User,
    Computer,
    Group,
    OrganizationalUnit,
    Contact,
}

[JsonConverter(typeof(JsonStringEnumConverter<SearchScope>))]
public enum SearchScope
{
    Subtree,
    OneLevel,
    Base,
}

internal static class Filters
{
    public static string? Type(ObjectType type) => type switch
    {
        ObjectType.User => IdentityFilter.KindFilter(ObjectKind.User),
        ObjectType.Computer => IdentityFilter.KindFilter(ObjectKind.Computer),
        ObjectType.Group => IdentityFilter.KindFilter(ObjectKind.Group),
        ObjectType.OrganizationalUnit => IdentityFilter.KindFilter(ObjectKind.OrganizationalUnit),
        ObjectType.Contact => "(objectClass=contact)",
        _ => null,
    };

    /// <summary>Deleted objects keep objectClass but may lose objectCategory.</summary>
    public static string? DeletedType(ObjectType type) => type switch
    {
        ObjectType.User => "(&(objectClass=user)(!(objectClass=computer)))",
        _ => Type(type),
    };

    public static string? Name(string? name, params string[] attributes)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        var value = LdapFilter.EscapeKeepWildcard(name.Trim());
        return LdapFilter.Or(attributes.Select(a => $"({a}={value})").ToArray());
    }

    public static string? Enabled(bool? enabled) => enabled switch
    {
        true => $"(!(userAccountControl:{LdapFilter.BitAnd}:=2))",
        false => $"(userAccountControl:{LdapFilter.BitAnd}:=2)",
        null => null,
    };

    public static string? Raw(string? ldapFilter) => string.IsNullOrWhiteSpace(ldapFilter) ? null : LdapFilter.NormalizeRaw(ldapFilter);
}
