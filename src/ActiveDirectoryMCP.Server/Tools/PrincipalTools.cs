using System.ComponentModel;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[McpServerToolType]
public sealed class PrincipalTools
{
    private static readonly string[] UserProperties =
    [
        "DisplayName", "Description", "EmailAddress", "Title", "Department", "Company", "Manager", "MemberOf", "PrimaryGroup",
        "LastLogonDate", "LastBadPasswordAttempt", "BadLogonCount", "LockedOut", "PasswordLastSet", "PasswordExpired", "PasswordNeverExpires",
        "PasswordNotRequired", "CannotChangePassword", "AccountExpirationDate", "AccountNotDelegated", "TrustedForDelegation",
        "TrustedToAuthForDelegation", "ServicePrincipalNames", "AdminCount", "UserAccountControl", "CanonicalName", "whenCreated", "whenChanged",
    ];

    private static readonly string[] ComputerProperties =
    [
        "DNSHostName", "OperatingSystem", "OperatingSystemVersion", "Description", "ManagedBy", "Location", "LastLogonDate", "PasswordLastSet",
        "MemberOf", "PrimaryGroup", "ServicePrincipalNames", "TrustedForDelegation", "TrustedToAuthForDelegation", "UserAccountControl",
        "CanonicalName", "whenCreated", "whenChanged",
    ];

    private static readonly string[] GroupProperties = ["Description", "ManagedBy", "MemberOf", "mail", "info", "AdminCount", "CanonicalName", "whenCreated", "whenChanged"];

    private const string IdentityText = "sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID.";
    private const string AttributesText = "Extra attributes to return besides the default set. Use [\"*\"] for all attributes.";
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;

    public PrincipalTools(AdContext ad) => _ad = ad;

    [McpServerTool(Name = "ad_get_user", Title = "Get a user", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Gets one user account (Get-ADUser) with account state (Enabled, LockedOut, password and logon dates, delegation flags), group memberships and profile attributes.")]
    public Task<ObjectResult> GetUser(
        [Description(IdentityText)] string identity,
        [Description(AttributesText)] string[]? attributes = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) =>
        GetTypedAsync(AdCmdlets.GetADUser, ObjectKind.User, identity, attributes, UserProperties, domain, cancellationToken);

    [McpServerTool(Name = "ad_get_computer", Title = "Get a computer", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Gets one computer account (Get-ADComputer) with operating system, DNS host name, logon and password dates, delegation flags and group memberships.")]
    public Task<ObjectResult> GetComputer(
        [Description("sAMAccountName (with or without the trailing $), name, distinguished name, SID or objectGUID.")] string identity,
        [Description(AttributesText)] string[]? attributes = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) =>
        GetTypedAsync(AdCmdlets.GetADComputer, ObjectKind.Computer, identity, attributes, ComputerProperties, domain, cancellationToken);

    [McpServerTool(Name = "ad_get_group", Title = "Get a group", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Gets one group (Get-ADGroup) with scope, category, manager and the groups it belongs to. Use ad_get_group_members for its members.")]
    public Task<ObjectResult> GetGroup(
        [Description(IdentityText)] string identity,
        [Description(AttributesText)] string[]? attributes = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) =>
        GetTypedAsync(AdCmdlets.GetADGroup, ObjectKind.Group, identity, attributes, GroupProperties, domain, cancellationToken);

    private Task<ObjectResult> GetTypedAsync(string cmdlet, ObjectKind kind, string identity, string[]? attributes, string[] defaults, string? domain, CancellationToken cancellationToken) =>
        ToolRunner.RunAsync(async () =>
        {
            var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
            var resolved = await _ad.Identities.ResolveAsync(identity, kind, target, cancellationToken).ConfigureAwait(false);
            var (properties, trim) = AttributeSelection.Extend(attributes, defaults);
            var rows = await _ad.RunAsync(
                AdCommand.Create(cmdlet).With("Identity", resolved.ObjectGuid.ToString()).With("Properties", properties).With("Server", target.Server).Trimmed(trim),
                cancellationToken).ConfigureAwait(false);
            return new ObjectResult(rows.Single(), target.DnsName, target.Server);
        });
}
