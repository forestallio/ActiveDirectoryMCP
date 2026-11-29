using System.ComponentModel;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[McpServerToolType]
public sealed class GroupTools
{
    private static readonly string[] GroupListProperties = ["Description", "groupType"];
    private readonly AdContext _ad;

    public GroupTools(AdContext ad) => _ad = ad;

    [McpServerTool(Name = "ad_get_group_members", Title = "Get group members", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the members of a group with Get-ADGroupMember, including members through primaryGroupID. With recursive=true only leaf members (no groups) are returned and "
        + "well-known foreign principals such as Authenticated Users are skipped. Active Directory Web Services refuses groups with more than 5000 members; the error then explains "
        + "how to get them with ad_search_objects. Results come page by page: pass nextCursor back as cursor.")]
    public Task<ListResult<AdRecord>> GetGroupMembers(
        [Description("Group: sAMAccountName, distinguished name, SID or objectGUID.")] string identity,
        [Description("Include members of nested groups (leaf members only).")] bool recursive = false,
        [Description("DNS name of the domain. Default: the configured default domain or the computer's domain.")] string? domain = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return _ad.Continue<AdRecord>(cursor);
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var group = await _ad.Identities.ResolveAsync(identity, ObjectKind.Group, target, cancellationToken).ConfigureAwait(false);
        try
        {
            var rows = await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.GetADGroupMember).With("Identity", group.ObjectGuid.ToString()).Switch("Recursive", recursive).With("Server", target.Server),
                cancellationToken).ConfigureAwait(false);
            return _ad.Paginate(rows, pageSize, target.Server, recursive ? "Recursive: leaf members only." : null);
        }
        catch (AdCommandException ex) when (ex.Kind == AdErrorKind.SizeLimit)
        {
            throw new McpException(SizeLimitMessage(group.DistinguishedName, group.Sid), ex);
        }
    });

    [McpServerTool(Name = "ad_get_member_of", Title = "Get group memberships", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the groups an object belongs to, directly or through nesting (LDAP matching rule in chain), including its primary group. Each group is marked direct or nested. "
        + "Groups in other domains of the forest are included only with forest=true (Global Catalog).")]
    public Task<ListResult<AdRecord>> GetMemberOf(
        [Description("User, computer, group or other object: sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID.")] string identity,
        [Description("Include groups reached through nesting.")] bool recursive = true,
        [Description("Search the whole forest through the Global Catalog.")] bool forest = false,
        [Description("DNS name of the domain. Default: the configured default domain or the computer's domain.")] string? domain = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return _ad.Continue<AdRecord>(cursor);
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var server = forest ? await _ad.Domains.GetGlobalCatalogAsync(domain, cancellationToken).ConfigureAwait(false) : target.Server;
        var member = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var details = (await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("Identity", member.ObjectGuid.ToString()).With("Properties", new[] { "memberOf", "primaryGroupID" }).With("Server", target.Server),
            cancellationToken).ConfigureAwait(false)).Single();
        var direct = new HashSet<string>(details.GetStrings("memberOf"), StringComparer.OrdinalIgnoreCase);

        string? primaryDn = null;
        var groups = new Dictionary<string, AdRecord>(StringComparer.OrdinalIgnoreCase);
        if (details.GetInt64("primaryGroupID") is { } rid)
        {
            foreach (var row in await QueryGroupsAsync(LdapFilter.Equal("objectSid", target.SidForRid(rid)), target.Server, cancellationToken).ConfigureAwait(false))
            {
                primaryDn = row.GetString("DistinguishedName");
                Add(groups, row, isDirect: true, viaPrimary: true);
            }
        }

        var memberFilter = recursive
            ? $"(member:{LdapFilter.MatchingRuleInChain}:={LdapFilter.Escape(member.DistinguishedName)})"
            : $"(member={LdapFilter.Escape(member.DistinguishedName)})";
        foreach (var row in await QueryGroupsAsync(memberFilter, server, cancellationToken).ConfigureAwait(false))
        {
            Add(groups, row, direct.Contains(row.GetString("DistinguishedName") ?? string.Empty), viaPrimary: false);
        }

        if (recursive && primaryDn is not null)
        {
            var nested = $"(member:{LdapFilter.MatchingRuleInChain}:={LdapFilter.Escape(primaryDn)})";
            foreach (var row in await QueryGroupsAsync(nested, server, cancellationToken).ConfigureAwait(false))
            {
                Add(groups, row, isDirect: false, viaPrimary: true);
            }
        }

        var ordered = groups.Values.OrderByDescending(g => g.GetBoolean("Direct")).ThenBy(g => g.GetString("Name"), StringComparer.OrdinalIgnoreCase).ToList();
        return _ad.Paginate<AdRecord>(ordered, pageSize, server, $"Object: {member.DistinguishedName}");
    });

    internal static string SizeLimitMessage(string groupDn, string? groupSid)
    {
        var dn = LdapFilter.Escape(groupDn);
        var rid = groupSid?.Split('-').LastOrDefault() ?? "<RID>";
        return $"Get-ADGroupMember cannot return the members of {groupDn}: Active Directory Web Services allows at most 5000 members per request "
            + "(members through primaryGroupID count too). Use ad_search_objects instead: "
            + $"ldapFilter '(memberOf={dn})' for direct members, '(memberOf:{LdapFilter.MatchingRuleInChain}:={dn})' for nested members (groups included), "
            + $"and '(primaryGroupID={rid})' for accounts whose primary group this is.";
    }

    private async Task<IReadOnlyList<AdRecord>> QueryGroupsAsync(string filter, string server, CancellationToken cancellationToken) =>
        await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADGroup).With("LDAPFilter", filter).With("Properties", GroupListProperties).With("ResultSetSize", _ad.MaxResults + 1).With("Server", server),
            cancellationToken).ConfigureAwait(false);

    private static void Add(Dictionary<string, AdRecord> groups, AdRecord row, bool isDirect, bool viaPrimary)
    {
        var dn = row.GetString("DistinguishedName") ?? string.Empty;
        if (groups.TryGetValue(dn, out var existing))
        {
            existing["Direct"] = existing.GetBoolean("Direct") == true || isDirect;
            existing["ViaPrimaryGroup"] = existing.GetBoolean("ViaPrimaryGroup") == true || viaPrimary;
            return;
        }

        row["Direct"] = isDirect;
        row["ViaPrimaryGroup"] = viaPrimary;
        groups[dn] = row;
    }
}
