using System.ComponentModel;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

/// <summary>A principal in a user right or restricted group: as written in the template (*SID or a name), with SID and account name where known.</summary>
public sealed record GpoPrincipal(string Value, string? Sid, string? Name);

public sealed record GpoUserRight(string Right, IReadOnlyList<GpoPrincipal> Principals);

/// <summary>A restricted group; Members or MemberOf is null when the GPO does not configure that list.</summary>
public sealed record GpoRestrictedGroup(GpoPrincipal Group, IReadOnlyList<GpoPrincipal>? Members, IReadOnlyList<GpoPrincipal>? MemberOf);

public sealed record GpoSecurityOption(string Key, string Type, object? Value, string Raw);

public sealed record GpoSecurityPolicy(string Section, string Name, object Value, string Raw);

public sealed record GpoTemplateEntry(string Section, string Key, string? Value);

public sealed record GpoSecuritySettingsResult(
    string Gpo,
    Guid GpoId,
    string Path,
    bool Configured,
    IReadOnlyList<GpoUserRight> UserRights,
    IReadOnlyList<GpoRestrictedGroup> RestrictedGroups,
    IReadOnlyList<GpoSecurityOption> SecurityOptions,
    IReadOnlyList<GpoSecurityPolicy> Policies,
    IReadOnlyList<GpoTemplateEntry> OtherEntries,
    string Server);

[McpServerToolType]
public sealed class GpoSecurityTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;
    private readonly IGpoFiles _files;

    public GpoSecurityTools(AdContext ad, IGpoFiles files)
    {
        _ad = ad;
        _files = files;
    }

    [McpServerTool(Name = "ad_get_gpo_security_settings", Title = "GPO security settings", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the security settings a GPO configures (Computer Configuration > Windows Settings > Security Settings), read from its GptTmpl.inf on the domain "
        + "controller: user rights assignments with their principals (SID and name), restricted groups (members and member of), security options (registry values with "
        + "type and value), account, Kerberos and audit policies ([System Access], [Kerberos Policy], [Event Audit]), and every other entry as written. "
        + "These are the names and values ad_set_gpo_user_right, ad_set_gpo_restricted_group, ad_set_gpo_security_option and ad_set_gpo_security_policy take. "
        + "Display names of security options are in ad_get_gpo_report.")]
    public Task<GpoSecuritySettingsResult> GetGpoSecuritySettings(
        [Description("GPO display name or GUID.")] string gpo,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var row = await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(row);
        var text = await _files.ReadTextAsync(target.Server, target.DnsName, id, EditEngine.SecurityTemplatePath, cancellationToken).ConfigureAwait(false);
        var template = SecurityTemplate.Parse(text);
        return Describe(template, row.GetString("DisplayName") ?? gpo, id, GpoFiles.PathOf(target.Server, target.DnsName, id, EditEngine.SecurityTemplatePath), text is not null, target.Server);
    });

    internal static GpoSecuritySettingsResult Describe(SecurityTemplate template, string gpo, Guid id, string path, bool exists, string server)
    {
        var rights = new List<GpoUserRight>();
        var groups = new Dictionary<string, (List<GpoPrincipal>? Members, List<GpoPrincipal>? MemberOf)>(StringComparer.OrdinalIgnoreCase);
        var options = new List<GpoSecurityOption>();
        var policies = new List<GpoSecurityPolicy>();
        var other = new List<GpoTemplateEntry>();
        foreach (var (section, key, value) in template.Entries)
        {
            if (value is null)
            {
                other.Add(new GpoTemplateEntry(section, key, null));
            }
            else if (Is(section, SecurityTemplate.PrivilegeRights))
            {
                rights.Add(new GpoUserRight(key, Principals(value)));
            }
            else if (Is(section, SecurityTemplate.GroupMembership) && GroupKey(key) is { } entry)
            {
                var current = groups.TryGetValue(entry.Group, out var g) ? g : (null, null);
                groups[entry.Group] = entry.MemberOf ? (current.Members, Principals(value).ToList()) : (Principals(value).ToList(), current.MemberOf);
            }
            else if (Is(section, SecurityTemplate.RegistryValues))
            {
                var (type, parsed) = SecurityTemplate.ParseRegistryValue(value);
                options.Add(new GpoSecurityOption(key, SecurityTemplate.TypeName(type), parsed, value));
            }
            else if (Is(section, SecurityTemplate.SystemAccess) || Is(section, SecurityTemplate.KerberosPolicy) || Is(section, SecurityTemplate.EventAudit))
            {
                policies.Add(new GpoSecurityPolicy(section, key, SecurityTemplate.ParsePolicyValue(value), value));
            }
            else
            {
                other.Add(new GpoTemplateEntry(section, key, value));
            }
        }

        var restricted = groups.Select(g => new GpoRestrictedGroup(Principal(g.Key), g.Value.Members, g.Value.MemberOf)).ToList();
        return new GpoSecuritySettingsResult(gpo, id, path, exists && template.HasSettings, rights, restricted, options, policies, other, server);
    }

    /// <summary>"*S-1-5-32-555__Members" -> ("*S-1-5-32-555", false); null when the key is not a restricted group line.</summary>
    internal static (string Group, bool MemberOf)? GroupKey(string key)
    {
        if (key.EndsWith(SecurityTemplate.MemberOfSuffix, StringComparison.OrdinalIgnoreCase))
        {
            return (key[..^SecurityTemplate.MemberOfSuffix.Length], true);
        }

        return key.EndsWith(SecurityTemplate.MembersSuffix, StringComparison.OrdinalIgnoreCase) ? (key[..^SecurityTemplate.MembersSuffix.Length], false) : null;
    }

    private static IReadOnlyList<GpoPrincipal> Principals(string value) => SecurityTemplate.SplitList(value).Select(Principal).ToList();

    private static GpoPrincipal Principal(string token) =>
        SecurityTemplate.SidOf(token) is { } sid ? new GpoPrincipal(token, sid, AclParser.TryTranslate(sid)) : new GpoPrincipal(token, null, token);

    private static bool Is(string section, string name) => string.Equals(section, name, StringComparison.OrdinalIgnoreCase);
}
