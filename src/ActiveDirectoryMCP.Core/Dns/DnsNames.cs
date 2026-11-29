using ActiveDirectoryMCP.Core.Execution;

namespace ActiveDirectoryMCP.Core.Dns;

/// <summary>Zone and record names as the DnsServer cmdlets take them.</summary>
public static class DnsNames
{
    /// <summary>Zone name without the trailing dot.</summary>
    public static string Zone(string zone)
    {
        var z = (zone ?? string.Empty).Trim().TrimEnd('.');
        return z.Length == 0 ? throw new ArgumentException("zone is empty.") : z;
    }

    /// <summary>
    /// Record name relative to the zone: "@" for the zone itself; a name ending with the zone ("host.corp.example" or "host.corp.example.") is made relative.
    /// </summary>
    public static string Relative(string name, string zone)
    {
        var z = Zone(zone);
        var n = (name ?? string.Empty).Trim();
        if (n.Length == 0 || n == "@")
        {
            return "@";
        }

        var bare = n.TrimEnd('.');
        if (string.Equals(bare, z, StringComparison.OrdinalIgnoreCase))
        {
            return "@";
        }

        if (bare.EndsWith("." + z, StringComparison.OrdinalIgnoreCase))
        {
            return bare[..^(z.Length + 1)];
        }

        return n.EndsWith('.')
            ? throw new ArgumentException($"'{name}' is not in the zone {z}.")
            : bare;
    }

    /// <summary>
    /// True for a record of the node itself. Get-DnsServerResourceRecord -Name also returns the records of leaf child nodes, with HostName relative to the
    /// queried node ("y" for y.x.h when x.h is queried); the node's own records carry the queried name (lab spike 2026-11-29).
    /// </summary>
    public static bool IsNode(AdRecord row, string name) => string.Equals(row.GetString("HostName"), name, StringComparison.OrdinalIgnoreCase);

    public static string Fqdn(string name, string zone) => name == "@" ? Zone(zone) : $"{name}.{Zone(zone)}";
}
