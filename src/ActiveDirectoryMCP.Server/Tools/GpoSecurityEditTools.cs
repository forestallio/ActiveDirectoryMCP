using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<SecurityOptionType>))]
public enum SecurityOptionType
{
    String,
    ExpandString,
    DWord,
    MultiString,
}

[JsonConverter(typeof(JsonStringEnumConverter<GpoSecurityPolicySection>))]
public enum GpoSecurityPolicySection
{
    SystemAccess,
    KerberosPolicy,
    EventAudit,
}

/// <summary>Security settings of a GPO, one by one (GptTmpl.inf; PLAN §2 #30). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed partial class GpoSecurityEditTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private const string DryRunText = "true: only validate and show the current and intended state; nothing is written and nothing is recorded.";
    private const string GpoText = "GPO display name or GUID.";
    private const string PrincipalText = "User, group or computer: a SID, a well-known name such as 'Administrators' or 'Remote Desktop Users', DOMAIN\\name, or a name of the domain.";
    private const string Recorded = " A backup of the GPO is taken first. The change is recorded (changeId in the result) and can be undone with ad_rollback_change. "
        + "Computers apply it at their next Group Policy refresh; a setting that cuts this machine off from the domain controllers also stops the rollback from working here.";

    private readonly AdContext _ad;
    private readonly EditEngine _engine;

    public GpoSecurityEditTools(AdContext ad, EditEngine engine)
    {
        _ad = ad;
        _engine = engine;
    }

    [McpServerTool(Name = "ad_set_gpo_user_right", Title = "Change a user right in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes one user rights assignment in a GPO (Security Settings > Local Policies > User Rights Assignment), for example SeDenyNetworkLogonRight, "
        + "SeDenyRemoteInteractiveLogonRight or SeServiceLogonRight: add or remove principals, set the whole list, or make the right not configured. A right that "
        + "the GPO defines replaces that right's whole assignment on the computers it applies to, so a right defined for the first time must list everyone who should "
        + "keep it (ad_get_gpo_security_settings shows the current list). Principals are stored as SIDs." + Recorded)]
    public Task<EditResult> SetGpoUserRight(
        [Description(GpoText)] string gpo,
        [Description("Name of the right, for example SeDenyNetworkLogonRight or SeBackupPrivilege.")] string right,
        [Description("Principals to add. " + PrincipalText)] string[]? add = null,
        [Description("Principals to remove: as above, or exactly as ad_get_gpo_security_settings shows them.")] string[]? remove = null,
        [Description("The whole new list; an empty list defines the right with no one. Not together with add or remove.")] string[]? set = null,
        [Description("true: take the right out of the GPO (not configured).")] bool notConfigured = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(gpo, domain, "ad_set_gpo_user_right", async (t, id) =>
    {
        if (!RightName().IsMatch(right ?? string.Empty))
        {
            throw new ArgumentException($"'{right}' is not a user right name (Se...Privilege or Se...Right).");
        }

        var changing = (add?.Length ?? 0) + (remove?.Length ?? 0) > 0;
        if ((notConfigured ? 1 : 0) + (set is not null ? 1 : 0) + (changing ? 1 : 0) != 1)
        {
            throw new ArgumentException("Give exactly one of: add and/or remove, set, or notConfigured=true.");
        }

        var toSet = set is null ? null : await TokensAsync(t.Domain, set, cancellationToken).ConfigureAwait(false);
        var toAdd = await TokensAsync(t.Domain, add ?? [], cancellationToken).ConfigureAwait(false);
        var toRemove = await RemovalTokensAsync(t.Domain, remove ?? [], cancellationToken).ConfigureAwait(false);
        var what = notConfigured ? $"make {right} not configured" : set is not null ? $"set {right} to {Describe(toSet!)}"
            : $"change {right}" + (toAdd.Count > 0 ? $" (add {Describe(toAdd)})" : string.Empty) + (toRemove.Count > 0 ? $" (remove {string.Join(", ", remove!)})" : string.Empty);
        return await _engine.SetGpoSecurityAsync(t, id, what, template =>
        {
            if (notConfigured)
            {
                return [new GpoSecurityChange(SecurityTemplate.PrivilegeRights, right!, null)];
            }

            var list = toSet ?? SecurityTemplate.SplitList(template.Get(SecurityTemplate.PrivilegeRights, right!)).ToList();
            list = list.Concat(toAdd.Where(a => !list.Contains(a, StringComparer.OrdinalIgnoreCase))).Where(x => !toRemove.Contains(x, StringComparer.OrdinalIgnoreCase)).ToList();
            return [new GpoSecurityChange(SecurityTemplate.PrivilegeRights, right!, SecurityTemplate.JoinList(list))];
        }, dryRun, cancellationToken).ConfigureAwait(false);
    }, cancellationToken);

    [McpServerTool(Name = "ad_set_gpo_restricted_group", Title = "Change a restricted group in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes one restricted group in a GPO (Security Settings > Restricted Groups), usually a local group of the computers such as Administrators or Remote "
        + "Desktop Users: 'members' is who the group contains (members not on the list are removed from the group on the computers; an empty list removes every "
        + "member), 'memberOf' the groups it is added to (only added, never removed). The GPO always holds both lists, as GPMC writes them: a group that is not in "
        + "the GPO yet needs both (an empty list is allowed); for a group already there, a list that is left out stays as it is. notConfigured=true takes the group "
        + "out of the GPO." + Recorded)]
    public Task<EditResult> SetGpoRestrictedGroup(
        [Description(GpoText)] string gpo,
        [Description("The restricted group. " + PrincipalText)] string group,
        [Description("The whole Members list. " + PrincipalText + " [] means the group has no members.")] string[]? members = null,
        [Description("The whole Member Of list: groups the group is made a member of. [] adds it to none.")] string[]? memberOf = null,
        [Description("true: take the group out of the GPO (not configured).")] bool notConfigured = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(gpo, domain, "ad_set_gpo_restricted_group", async (t, id) =>
    {
        if (notConfigured == (members is not null || memberOf is not null))
        {
            throw new ArgumentException("Give members and/or memberOf, or notConfigured=true.");
        }

        var token = (await TokensAsync(t.Domain, [group], cancellationToken).ConfigureAwait(false))[0];
        var memberTokens = members is null ? null : await TokensAsync(t.Domain, members, cancellationToken).ConfigureAwait(false);
        var memberOfTokens = memberOf is null ? null : await TokensAsync(t.Domain, memberOf, cancellationToken).ConfigureAwait(false);
        var what = notConfigured ? $"make the restricted group {group} not configured"
            : $"set the restricted group {group}" + (memberTokens is null ? string.Empty : $" members to {Describe(memberTokens)}")
                + (memberOfTokens is null ? string.Empty : $" member of {Describe(memberOfTokens)}");
        return await _engine.SetGpoSecurityAsync(t, id, what, template =>
        {
            // The group may be written as *SID (GPMC) or by name: change the lines that are there, under the SID form for new ones.
            var groupKeys = template.Keys(SecurityTemplate.GroupMembership)
                .Select(k => (Key: k, Entry: GpoSecurityTools.GroupKey(k)))
                .Where(k => k.Entry is { } e && (string.Equals(e.Group, token, StringComparison.OrdinalIgnoreCase) || string.Equals(e.Group, group, StringComparison.OrdinalIgnoreCase)))
                .ToList();
            // GPMC reads a restricted group only with both lines (a group with one line empties the whole security report, lab 2026-11-29).
            if (!notConfigured && groupKeys.Count == 0 && (memberTokens is null || memberOfTokens is null))
            {
                throw new ArgumentException($"{group} is not a restricted group of this GPO yet: give both members and memberOf. An empty list is allowed; "
                    + "an empty members list removes every member of the group on the computers the GPO applies to.");
            }

            var changes = new List<GpoSecurityChange>();
            void Line(bool isMemberOf, List<string>? tokens)
            {
                var existing = groupKeys.Where(k => k.Entry!.Value.MemberOf == isMemberOf).Select(k => k.Key).ToList();
                if (notConfigured)
                {
                    changes.AddRange(existing.Select(k => new GpoSecurityChange(SecurityTemplate.GroupMembership, k, null)));
                    return;
                }

                if (tokens is not null)
                {
                    var key = existing.FirstOrDefault() ?? token + (isMemberOf ? SecurityTemplate.MemberOfSuffix : SecurityTemplate.MembersSuffix);
                    changes.Add(new GpoSecurityChange(SecurityTemplate.GroupMembership, key, SecurityTemplate.JoinList(tokens)));
                }
            }

            Line(false, memberTokens);
            Line(true, memberOfTokens);
            return changes.Count > 0 ? changes : throw new ArgumentException($"{group} is not a restricted group of this GPO.");
        }, dryRun, cancellationToken).ConfigureAwait(false);
    }, cancellationToken);

    [McpServerTool(Name = "ad_set_gpo_security_option", Title = "Change a security option in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes one security option of a GPO (Security Settings > Local Policies > Security Options): a registry value under HKLM that the security engine "
        + "sets, for example MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel (DWord 5) or "
        + "MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature (DWord 1). notConfigured=true takes it out of the GPO. "
        + "Registry values that are not security options are better set with ad_set_gpo_registry_value." + Recorded)]
    public Task<EditResult> SetGpoSecurityOption(
        [Description(GpoText)] string gpo,
        [Description("Registry value path, starting with MACHINE\\ (HKLM\\ is accepted), for example MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\CachedLogonsCount.")] string key,
        [Description("Value type, required unless notConfigured.")] SecurityOptionType? type = null,
        [Description("Value: a string, a number (DWord) or an array of strings (MultiString).")] JsonElement? value = null,
        [Description("true: take the option out of the GPO (not configured).")] bool notConfigured = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(gpo, domain, "ad_set_gpo_security_option", (t, id) =>
    {
        var path = MachineKey(key);
        string? raw = null;
        if (!notConfigured)
        {
            if (type is null || value is null)
            {
                throw new ArgumentException("type and value are required (or notConfigured=true).");
            }

            var input = TypedValue.FromInput(value.Value);
            raw = type switch
            {
                SecurityOptionType.String => SecurityTemplate.FormatRegistryValue(1, input as string ?? Convert.ToString(input, System.Globalization.CultureInfo.InvariantCulture)!),
                SecurityOptionType.ExpandString => SecurityTemplate.FormatRegistryValue(2, input as string ?? throw new ArgumentException("An ExpandString value is a string.")),
                SecurityOptionType.DWord => SecurityTemplate.FormatRegistryValue(4, input ?? throw new ArgumentException("A DWord value is a number.")),
                _ => SecurityTemplate.FormatRegistryValue(7, input switch
                {
                    string one => new[] { one },
                    object?[] items when items.All(i => i is string) => items.Cast<string>().ToArray(),
                    _ => throw new ArgumentException("A MultiString value is an array of strings."),
                }),
            };
        }

        var what = notConfigured ? $"make the security option {path} not configured" : $"set the security option {path} to {raw}";
        return _engine.SetGpoSecurityAsync(t, id, what, _ => [new GpoSecurityChange(SecurityTemplate.RegistryValues, path, raw)], dryRun, cancellationToken);
    }, cancellationToken);

    [McpServerTool(Name = "ad_set_gpo_security_policy", Title = "Change an account, Kerberos or audit policy in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes one value of a GPO's [System Access] (password and lockout policy, for example MinimumPasswordLength, LockoutBadCount, PasswordComplexity; "
        + "also NewAdministratorName, EnableGuestAccount, LSAAnonymousNameLookup), [Kerberos Policy] (MaxTicketAge, MaxRenewAge, MaxServiceAge, MaxClockSkew, "
        + "TicketValidateClient) or [Event Audit] (legacy audit policy, for example AuditLogonEvents: 0 none, 1 success, 2 failure, 3 both). Domain password, "
        + "lockout and Kerberos policies take effect only from a GPO linked to the domain; elsewhere they apply to the computers' local accounts. "
        + "notConfigured=true takes the value out of the GPO." + Recorded)]
    public Task<EditResult> SetGpoSecurityPolicy(
        [Description(GpoText)] string gpo,
        [Description("Section of the value.")] GpoSecurityPolicySection section,
        [Description("Name of the value, for example MinimumPasswordLength.")] string name,
        [Description("A whole number, true/false, or a string (for names such as NewAdministratorName).")] JsonElement? value = null,
        [Description("true: take the value out of the GPO (not configured).")] bool notConfigured = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(gpo, domain, "ad_set_gpo_security_policy", (t, id) =>
    {
        if (!PolicyName().IsMatch(name ?? string.Empty))
        {
            throw new ArgumentException($"'{name}' is not a policy value name.");
        }

        if (notConfigured == (value is not null))
        {
            throw new ArgumentException("Give value, or notConfigured=true.");
        }

        var sectionName = section switch
        {
            GpoSecurityPolicySection.SystemAccess => SecurityTemplate.SystemAccess,
            GpoSecurityPolicySection.KerberosPolicy => SecurityTemplate.KerberosPolicy,
            _ => SecurityTemplate.EventAudit,
        };
        var raw = notConfigured ? null : SecurityTemplate.FormatPolicyValue(TypedValue.FromInput(value!.Value) ?? throw new ArgumentException("value is empty."));
        var what = notConfigured ? $"make [{sectionName}] {name} not configured" : $"set [{sectionName}] {name} to {raw}";
        return _engine.SetGpoSecurityAsync(t, id, what, _ => [new GpoSecurityChange(sectionName, name!, raw)], dryRun, cancellationToken);
    }, cancellationToken);

    /// <summary>MACHINE\... as the template writes registry values; HKLM\ and HKEY_LOCAL_MACHINE\ are accepted.</summary>
    internal static string MachineKey(string key)
    {
        var k = (key ?? string.Empty).Trim().TrimEnd('\\');
        foreach (var prefix in new[] { "MACHINE\\", "HKLM\\", "HKEY_LOCAL_MACHINE\\" })
        {
            if (k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && k.Length > prefix.Length && k.IndexOf('\\', prefix.Length) > 0)
            {
                return "MACHINE\\" + k[prefix.Length..];
            }
        }

        throw new ArgumentException($"'{key}' is not a registry value path under MACHINE\\ (HKLM\\), for example MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash.");
    }

    private async Task<List<string>> TokensAsync(DomainTarget domain, IEnumerable<string> principals, CancellationToken cancellationToken)
    {
        var tokens = new List<string>();
        foreach (var principal in principals)
        {
            var (sid, _) = await SecurityEditTools.ResolveTrusteeAsync(_ad, domain, principal, cancellationToken).ConfigureAwait(false);
            tokens.Add(SecurityTemplate.SidToken(sid.Value));
        }

        return tokens;
    }

    /// <summary>For removal: the SID form when the principal resolves, and always the text as given (the template may hold an unresolved name).</summary>
    private async Task<List<string>> RemovalTokensAsync(DomainTarget domain, IEnumerable<string> principals, CancellationToken cancellationToken)
    {
        var tokens = new List<string>();
        foreach (var principal in principals)
        {
            tokens.Add(principal.Trim());
            try
            {
                tokens.AddRange(await TokensAsync(domain, [principal], cancellationToken).ConfigureAwait(false));
            }
            catch (Exception ex) when (ex is ArgumentException or AdCommandException)
            {
            }
        }

        return tokens;
    }

    private static string Describe(IReadOnlyList<string> tokens) => tokens.Count == 0 ? "no one" : string.Join(", ", tokens);

    private Task<EditResult> Run(string gpo, string? domain, string tool, Func<EditTarget, Guid, Task<EditResult>> action, CancellationToken cancellationToken) =>
        ToolRunner.RunAsync(async () =>
        {
            var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
            var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
            return await action(new EditTarget(target, target.Server, tool), id).ConfigureAwait(false);
        });

    [GeneratedRegex("^Se[A-Za-z]+(Privilege|Right)$")]
    private static partial Regex RightName();

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9]*$")]
    private static partial Regex PolicyName();
}
