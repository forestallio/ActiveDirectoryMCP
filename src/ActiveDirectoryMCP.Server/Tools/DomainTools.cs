using System.ComponentModel;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

public sealed record DomainInfoResult(AdRecord Domain, AdRecord Forest, IReadOnlyList<AdRecord> DomainControllers, IReadOnlyList<AdRecord> Trusts, bool? RecycleBinEnabled, string Server);

public sealed record PasswordPolicyResult(AdRecord DefaultPolicy, IReadOnlyList<AdRecord> FineGrainedPolicies, string? ResultantFor, AdRecord? ResultantPolicy, string? Note, string Server);

public sealed record GpoLinkView(string? Name, Guid Guid, bool Enabled, bool Enforced);

public sealed record OuNode(
    string Name,
    string DistinguishedName,
    int Depth,
    string? Description,
    bool BlocksInheritance,
    bool? ProtectedFromAccidentalDeletion,
    IReadOnlyList<GpoLinkView> LinkedGpos,
    int ChildOuCount,
    int? ObjectCount,
    bool ObjectCountIsLowerBound);

public sealed record OuTreeResult(IReadOnlyList<OuNode> Nodes, bool Truncated, string? Note, string Server);

[McpServerToolType]
public sealed class DomainTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;

    public DomainTools(AdContext ad) => _ad = ad;

    [McpServerTool(Name = "ad_get_domain_info", Title = "Domain and forest information", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the domain (functional level, FSMO roles, SID), its forest (domains, global catalogs, sites, UPN suffixes), the domain controllers, the trusts "
        + "and whether the AD Recycle Bin is enabled.")]
    public Task<DomainInfoResult> GetDomainInfo(
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var s = target.Server;
        var dom = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADDomain).With("Server", s), cancellationToken).ConfigureAwait(false)).Single();
        var forest = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADForest).With("Server", s), cancellationToken).ConfigureAwait(false)).Single();
        var dcs = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADDomainController).With("Filter", "*").With("Server", s), cancellationToken).ConfigureAwait(false);
        var trusts = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADTrust).With("Filter", "*").With("Server", s), cancellationToken).ConfigureAwait(false);
        bool? recycleBin = null;
        try
        {
            var feature = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADOptionalFeature).With("Identity", "Recycle Bin Feature").With("Server", s), cancellationToken).ConfigureAwait(false);
            recycleBin = feature.Count == 1 && feature[0].GetStrings("EnabledScopes").Count > 0;
        }
        catch (AdCommandException)
        {
        }

        return new DomainInfoResult(dom, forest, dcs, trusts, recycleBin, s);
    });

    [McpServerTool(Name = "ad_get_password_policy", Title = "Password policies", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the default domain password policy, the fine-grained password policies (PSOs) and, when a user is given, the policy that applies to that user.")]
    public Task<PasswordPolicyResult> GetPasswordPolicy(
        [Description("Optional user (sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID) to get the resultant policy for.")] string? user = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var s = target.Server;
        var defaultPolicy = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADDefaultDomainPasswordPolicy).With("Identity", target.DnsName).With("Server", s), cancellationToken).ConfigureAwait(false)).Single();
        var fgpp = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADFineGrainedPasswordPolicy).With("Filter", "*").With("Server", s), cancellationToken).ConfigureAwait(false);
        AdRecord? resultant = null;
        string? resultantFor = null;
        string? note = null;
        if (!string.IsNullOrWhiteSpace(user))
        {
            var resolved = await _ad.Identities.ResolveAsync(user, ObjectKind.User, target, cancellationToken).ConfigureAwait(false);
            resultantFor = resolved.DistinguishedName;
            var rows = await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADUserResultantPasswordPolicy).With("Identity", resolved.ObjectGuid.ToString()).With("Server", s), cancellationToken).ConfigureAwait(false);
            resultant = rows.FirstOrDefault();
            if (resultant is null)
            {
                note = "No fine-grained password policy applies to this user; the default domain policy applies.";
            }
        }

        return new PasswordPolicyResult(defaultPolicy, fgpp, resultantFor, resultant, note, s);
    });

    [McpServerTool(Name = "ad_get_ou_tree", Title = "Organizational unit tree", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the organizational units below a root (default: the domain root) in tree order with depth, linked GPOs (enabled/enforced), blocked inheritance and, "
        + "optionally, the number of objects directly in each OU.")]
    public Task<OuTreeResult> GetOuTree(
        [Description("Distinguished name or name of the OU to start from. Default: the domain root.")] string? root = null,
        [Description("How many levels below the root to return (1-20, default 3).")] int depth = 3,
        [Description("Count the objects directly in each OU (one extra query per OU, at most 200 OUs).")] bool includeObjectCounts = false,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        depth = Math.Clamp(depth, 1, 20);
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var s = target.Server;
        var rootDn = string.IsNullOrWhiteSpace(root) || string.Equals(root, target.DistinguishedName, StringComparison.OrdinalIgnoreCase)
            ? target.DistinguishedName
            : (await _ad.Identities.ResolveAsync(root, ObjectKind.OrganizationalUnit, target, cancellationToken).ConfigureAwait(false)).DistinguishedName;
        var gpoNames = await GpoNamesAsync(target, cancellationToken).ConfigureAwait(false);
        var properties = new[] { "gPLink", "gPOptions", "description" };
        var rootRow = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADObject).With("Identity", rootDn).With("Properties", properties).With("Server", s), cancellationToken).ConfigureAwait(false)).Single();
        var ous = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADOrganizationalUnit)
                .With("LDAPFilter", "(objectClass=organizationalUnit)")
                .With("SearchBase", rootDn)
                .With("SearchScope", "Subtree")
                .With("Properties", properties.Append("ProtectedFromAccidentalDeletion").ToArray())
                .With("ResultSetSize", _ad.MaxResults + 1)
                .With("Server", s),
            cancellationToken).ConfigureAwait(false);
        var truncated = ous.Count > _ad.MaxResults;
        var rootLevel = DirectoryNames.SplitRdns(rootDn).Count;
        var all = ous.Take(_ad.MaxResults).Where(o => !string.Equals(o.GetString("DistinguishedName"), rootDn, StringComparison.OrdinalIgnoreCase)).Prepend(rootRow).ToList();
        var childCounts = all
            .GroupBy(o => DirectoryNames.ParentDn(o.GetString("DistinguishedName") ?? string.Empty), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        var nodes = new List<OuNode>();
        foreach (var o in all.OrderBy(o => DirectoryNames.SortKey(o.GetString("DistinguishedName") ?? string.Empty), StringComparer.Ordinal))
        {
            var dn = o.GetString("DistinguishedName") ?? string.Empty;
            var level = DirectoryNames.SplitRdns(dn).Count - rootLevel;
            if (level > depth)
            {
                continue;
            }

            int? count = null;
            var lowerBound = false;
            if (includeObjectCounts && nodes.Count < 200)
            {
                var direct = await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", "(!(objectClass=organizationalUnit))").With("SearchBase", dn).With("SearchScope", "OneLevel").With("ResultSetSize", _ad.MaxResults + 1).With("Server", s),
                    cancellationToken).ConfigureAwait(false);
                lowerBound = direct.Count > _ad.MaxResults;
                count = Math.Min(direct.Count, _ad.MaxResults);
            }

            var links = DirectoryNames.ParseGpLink(o.GetString("gPLink")).Select(l => new GpoLinkView(gpoNames.GetValueOrDefault(l.Guid), l.Guid, l.Enabled, l.Enforced)).ToList();
            nodes.Add(new OuNode(
                o.GetString("Name") ?? dn,
                dn,
                level,
                o.GetString("description"),
                o.GetInt64("gPOptions") == 1,
                o.GetBoolean("ProtectedFromAccidentalDeletion"),
                links,
                childCounts.GetValueOrDefault(dn),
                count,
                lowerBound));
        }

        var note = truncated ? $"More than {_ad.MaxResults} OUs exist below the root; only the first {_ad.MaxResults} were read." : null;
        return new OuTreeResult(nodes, truncated, note, s);
    });

    internal async Task<IReadOnlyDictionary<Guid, string>> GpoNamesAsync(DomainTarget target, CancellationToken cancellationToken)
    {
        var rows = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject)
                .With("SearchBase", "CN=Policies,CN=System," + target.DistinguishedName)
                .With("SearchScope", "OneLevel")
                .With("LDAPFilter", "(objectClass=groupPolicyContainer)")
                .With("Properties", new[] { "displayName" })
                .With("Server", target.Server),
            cancellationToken).ConfigureAwait(false);
        var map = new Dictionary<Guid, string>();
        foreach (var row in rows)
        {
            if (Guid.TryParse(row.GetString("Name")?.Trim('{', '}'), out var guid) && row.GetString("displayName") is { } name)
            {
                map[guid] = name;
            }
        }

        return map;
    }
}
