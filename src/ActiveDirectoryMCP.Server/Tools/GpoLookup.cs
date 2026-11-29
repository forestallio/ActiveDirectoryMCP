using System.Collections;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;

namespace ActiveDirectoryMCP.Server.Tools;

/// <summary>One link of a GPO: the OU or domain it is linked to and the link settings (Get-GPInheritance).</summary>
public sealed record GpoLinkInfo(string Target, Guid TargetGuid, int Order, bool Enabled, bool Enforced);

/// <summary>GPO lookups shared by the read tools and the edit engine. All commands go to the given (pinned) domain controller.</summary>
internal static class GpoLookup
{
    /// <summary>Distinguished name of the GPO's groupPolicyContainer object.</summary>
    public static string GpcDn(DomainTarget domain, Guid id) =>
        $"CN={{{id.ToString().ToUpperInvariant()}}},CN=Policies,CN=System,{domain.DistinguishedName}";

    public static AdCommand Command(string cmdlet, DomainTarget domain, string server) =>
        AdCommand.Create(cmdlet).With("Domain", domain.DnsName).With("Server", server);

    /// <summary>Get-GPO by GUID or display name.</summary>
    public static async Task<AdRecord> GetAsync(AdContext ad, DomainTarget domain, string server, string gpo, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(gpo))
        {
            throw new ArgumentException("gpo is empty: give the GPO display name or GUID.");
        }

        var command = Command(AdCmdlets.GetGPO, domain, server);
        command = Guid.TryParse(gpo.Trim().Trim('{', '}'), out var id) ? command.With("Guid", id) : command.With("Name", gpo.Trim());
        return (await ad.RunAsync(command, cancellationToken).ConfigureAwait(false)).Single();
    }

    public static async Task<AdRecord?> TryGetAsync(AdContext ad, DomainTarget domain, string server, string gpo, CancellationToken cancellationToken)
    {
        try
        {
            return await GetAsync(ad, domain, server, gpo, cancellationToken).ConfigureAwait(false);
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.NotFound)
        {
            return null;
        }
    }

    public static Guid IdOf(AdRecord gpo) => gpo.GetGuid("Id") ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetGPO, "The GPO returned no Id.");

    /// <summary>Where the GPO is linked in the domain (OUs and the domain itself), with link order, enabled and enforced.</summary>
    public static async Task<IReadOnlyList<GpoLinkInfo>> LinksAsync(AdContext ad, DomainTarget domain, string server, Guid id, CancellationToken cancellationToken)
    {
        var soms = await ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject)
                .With("LDAPFilter", "(gPLink=*" + LdapFilter.Escape(id.ToString()) + "*)")
                .With("Server", server),
            cancellationToken).ConfigureAwait(false);
        var links = new List<GpoLinkInfo>();
        foreach (var som in soms)
        {
            var dn = som.GetString("DistinguishedName") ?? string.Empty;
            var link = (await SomLinksAsync(ad, domain, server, dn, cancellationToken).ConfigureAwait(false)).FirstOrDefault(l => l.Guid == id);
            if (link.Guid == id)
            {
                links.Add(new GpoLinkInfo(dn, som.GetGuid("ObjectGUID") ?? Guid.Empty, link.Order, link.Enabled, link.Enforced));
            }
        }

        return links;
    }

    /// <summary>The GPOs linked directly to one OU or domain (Get-GPInheritance GpoLinks).</summary>
    public static async Task<IReadOnlyList<(Guid Guid, string Name, int Order, bool Enabled, bool Enforced)>> SomLinksAsync(
        AdContext ad, DomainTarget domain, string server, string targetDn, CancellationToken cancellationToken)
    {
        var som = await InheritanceAsync(ad, domain, server, targetDn, cancellationToken).ConfigureAwait(false);
        return Links(som, "GpoLinks");
    }

    public static async Task<AdRecord> InheritanceAsync(AdContext ad, DomainTarget domain, string server, string targetDn, CancellationToken cancellationToken) =>
        (await ad.RunAsync(Command(AdCmdlets.GetGPInheritance, domain, server).With("Target", targetDn), cancellationToken).ConfigureAwait(false)).Single();

    public static IReadOnlyList<(Guid Guid, string Name, int Order, bool Enabled, bool Enforced)> Links(AdRecord som, string property) =>
        (som.TryGetValue(property, out var value) && value is IEnumerable items and not string ? items.OfType<AdRecord>() : [])
            .Select(l => (
                l.GetGuid("GpoId") ?? Guid.Empty,
                l.GetString("DisplayName") ?? string.Empty,
                (int)(l.GetInt64("Order") ?? 0),
                l.GetBoolean("Enabled") ?? false,
                l.GetBoolean("Enforced") ?? false))
            .ToList();

    /// <summary>Get-GPPermission -All: trustee, trustee type, SID, permission level, denied, inherited.</summary>
    public static async Task<IReadOnlyList<AdRecord>> PermissionsAsync(AdContext ad, DomainTarget domain, string server, Guid id, CancellationToken cancellationToken)
    {
        var rows = await ad.RunAsync(Command(AdCmdlets.GetGPPermission, domain, server).With("Guid", id).Switch("All"), cancellationToken).ConfigureAwait(false);
        return rows.Select(Permission).ToList();
    }

    public static AdRecord Permission(AdRecord row)
    {
        var trustee = row.TryGetValue("Trustee", out var t) ? t as AdRecord : null;
        return new AdRecord
        {
            ["trustee"] = trustee?.GetString("Name"),
            ["trusteeDomain"] = trustee?.GetString("Domain"),
            ["trusteeType"] = trustee?.GetString("SidType"),
            ["sid"] = trustee?.GetString("Sid"),
            ["permission"] = row.GetString("Permission"),
            ["denied"] = row.GetBoolean("Denied"),
            ["inherited"] = row.GetBoolean("Inherited"),
        };
    }

    public static int? Version(AdRecord gpo, string side) =>
        gpo.TryGetValue(side, out var value) && value is AdRecord config ? (int?)config.GetInt64("DSVersion") : null;
}
