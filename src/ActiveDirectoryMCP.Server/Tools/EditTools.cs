using System.Collections;
using System.ComponentModel;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<GroupScopeOption>))]
public enum GroupScopeOption
{
    Global,
    DomainLocal,
    Universal,
}

[JsonConverter(typeof(JsonStringEnumConverter<GroupCategoryOption>))]
public enum GroupCategoryOption
{
    Security,
    Distribution,
}

[JsonConverter(typeof(JsonStringEnumConverter<AccountStateAction>))]
public enum AccountStateAction
{
    Enable,
    Disable,
    Unlock,
    SetExpiration,
    ClearExpiration,
}

/// <summary>Edit tools. Registered only when Mode is ReadWrite. Every applied change is recorded and can be undone with ad_rollback_change.</summary>
[McpServerToolType]
public sealed class EditTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private const string DryRunText = "true: only validate and show the current and intended state; nothing is written and nothing is recorded.";
    private const string IdentityText = "sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID.";
    private const string Recorded = " The change is recorded with its before and after values (changeId in the result) and can be undone with ad_rollback_change.";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;

    public EditTools(AdContext ad, EditEngine engine)
    {
        _ad = ad;
        _engine = engine;
    }

    [McpServerTool(Name = "ad_create_user", Title = "Create a user", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates a user account (New-ADUser). Without a password the account is created disabled; with generatePassword=true a random password is set and returned in the result." + Recorded)]
    public Task<EditResult> CreateUser(
        [Description("Common name (CN) of the new user.")] string name,
        [Description("Distinguished name of the OU or container. Default: the domain's users container.")] string? path = null,
        [Description("sAMAccountName (at most 20 characters). Default: name.")] string? samAccountName = null,
        [Description("userPrincipalName. Default: <samAccountName>@<domain>.")] string? userPrincipalName = null,
        [Description("Given name.")] string? givenName = null,
        [Description("Surname.")] string? surname = null,
        [Description("Display name.")] string? displayName = null,
        [Description("Description.")] string? description = null,
        [Description("Initial password. Leave empty and set generatePassword=true for a random one.")] string? password = null,
        [Description("Generate a random password and return it in the result.")] bool generatePassword = false,
        [Description("Enable the account. Default: enabled when a password is set, otherwise disabled.")] bool? enabled = null,
        [Description("Require a password change at next logon.")] bool changePasswordAtLogon = false,
        [Description("Other attributes: LDAP display name -> value or array of values (string, number, boolean or {\"base64\": \"...\"}).")] Dictionary<string, JsonElement>? otherAttributes = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var sam = string.IsNullOrWhiteSpace(samAccountName) ? name : samAccountName.Trim();
        if (sam.Length > 20)
        {
            throw new ArgumentException($"sAMAccountName '{sam}' is longer than 20 characters; give a shorter samAccountName.");
        }

        var newPassword = !string.IsNullOrEmpty(password) ? password : generatePassword ? EditEngine.GeneratePassword() : null;
        var isEnabled = enabled ?? newPassword is not null;
        if (isEnabled && newPassword is null)
        {
            throw new ArgumentException("An enabled account needs a password: give password or set generatePassword=true.");
        }

        var container = path ?? await WellKnownContainerAsync(target, "UsersContainer", cancellationToken).ConfigureAwait(false);
        await CheckNewObjectAsync(target, container, sam, cancellationToken).ConfigureAwait(false);
        var upn = string.IsNullOrWhiteSpace(userPrincipalName) ? $"{sam}@{target.DnsName}" : userPrincipalName;
        var command = AdCommand.Create(AdCmdlets.NewADUser)
            .With("Name", name).With("SamAccountName", sam).With("UserPrincipalName", upn).With("Path", container)
            .With("GivenName", givenName).With("Surname", surname).With("DisplayName", displayName).With("Description", description)
            .With("Enabled", isEnabled)
            .With("AccountPassword", newPassword is null ? null : EditEngine.Secure(newPassword))
            .With("OtherAttributes", OtherAttributes(otherAttributes));
        if (changePasswordAtLogon)
        {
            command.With("ChangePasswordAtLogon", true);
        }

        var plannedDn = $"CN={EscapeRdn(name)},{container}";
        var planned = new AdRecord { ["distinguishedName"] = plannedDn, ["sAMAccountName"] = sam, ["userPrincipalName"] = upn, ["enabled"] = isEnabled, ["changePasswordAtLogon"] = changePasswordAtLogon };
        var generated = string.IsNullOrEmpty(password) && generatePassword ? newPassword : null;
        return await _engine.CreateAsync(Target(target, "ad_create_user"), command, "user", plannedDn, planned, false, dryRun, generated, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_create_group", Title = "Create a group", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates a group (New-ADGroup)." + Recorded)]
    public Task<EditResult> CreateGroup(
        [Description("Common name (CN) of the new group.")] string name,
        [Description("Group scope.")] GroupScopeOption scope = GroupScopeOption.Global,
        [Description("Group category.")] GroupCategoryOption category = GroupCategoryOption.Security,
        [Description("Distinguished name of the OU or container. Default: the domain's users container.")] string? path = null,
        [Description("sAMAccountName. Default: name.")] string? samAccountName = null,
        [Description("Description.")] string? description = null,
        [Description("Other attributes: LDAP display name -> value or array of values.")] Dictionary<string, JsonElement>? otherAttributes = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var sam = string.IsNullOrWhiteSpace(samAccountName) ? name : samAccountName.Trim();
        var container = path ?? await WellKnownContainerAsync(target, "UsersContainer", cancellationToken).ConfigureAwait(false);
        await CheckNewObjectAsync(target, container, sam, cancellationToken).ConfigureAwait(false);
        var command = AdCommand.Create(AdCmdlets.NewADGroup)
            .With("Name", name).With("SamAccountName", sam).With("GroupScope", scope.ToString()).With("GroupCategory", category.ToString())
            .With("Path", container).With("Description", description).With("OtherAttributes", OtherAttributes(otherAttributes));
        var plannedDn = $"CN={EscapeRdn(name)},{container}";
        var planned = new AdRecord { ["distinguishedName"] = plannedDn, ["sAMAccountName"] = sam, ["groupScope"] = scope.ToString(), ["groupCategory"] = category.ToString() };
        return await _engine.CreateAsync(Target(target, "ad_create_group"), command, "group", plannedDn, planned, false, dryRun, null, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_create_ou", Title = "Create an organizational unit", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates an organizational unit (New-ADOrganizationalUnit)." + Recorded)]
    public Task<EditResult> CreateOu(
        [Description("Name of the new OU.")] string name,
        [Description("Distinguished name of the parent OU or domain. Default: the domain root.")] string? path = null,
        [Description("Description.")] string? description = null,
        [Description("Protect the OU from accidental deletion (the Active Directory default).")] bool protectedFromAccidentalDeletion = true,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var parent = path ?? target.DistinguishedName;
        await _engine.EnsureExistsAsync(target.Server, parent, cancellationToken).ConfigureAwait(false);
        var command = AdCommand.Create(AdCmdlets.NewADOrganizationalUnit)
            .With("Name", name).With("Path", parent).With("Description", description).With("ProtectedFromAccidentalDeletion", protectedFromAccidentalDeletion);
        var plannedDn = $"OU={EscapeRdn(name)},{parent}";
        var planned = new AdRecord { ["distinguishedName"] = plannedDn, ["protectedFromAccidentalDeletion"] = protectedFromAccidentalDeletion };
        return await _engine.CreateAsync(Target(target, "ad_create_ou"), command, "organizationalUnit", plannedDn, planned, protectedFromAccidentalDeletion, dryRun, null, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_attributes", Title = "Change attributes", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes attributes of any object (Set-ADObject): replace, add or remove values, or clear attributes. Values are strings, numbers, booleans, {\"base64\": \"...\"} "
        + "or arrays of these; DN-valued attributes such as manager take a distinguished name. Operations run in the order remove, add, replace, clear." + Recorded)]
    public Task<EditResult> SetAttributes(
        [Description(IdentityText)] string identity,
        [Description("Attributes to replace: LDAP display name -> new value or array of values.")] Dictionary<string, JsonElement>? replace = null,
        [Description("Values to add to multi-valued attributes: name -> value or array.")] Dictionary<string, JsonElement>? add = null,
        [Description("Values to remove from multi-valued attributes: name -> value or array.")] Dictionary<string, JsonElement>? remove = null,
        [Description("Attributes to clear (remove all values).")] string[]? clear = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var ops = new AttributeOps();
        Fill(ops.Replace, replace, ops.Clear);
        Fill(ops.Add, add, null);
        Fill(ops.Remove, remove, null);
        foreach (var name in clear ?? [])
        {
            if (!string.IsNullOrWhiteSpace(name) && !ops.Clear.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                ops.Clear.Add(name.Trim());
            }
        }

        return await _engine.SetAttributesAsync(Target(target, "ad_set_attributes"), resolved.ObjectGuid, ops, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_account_state", Title = "Enable, disable, unlock or set expiration", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Enables, disables or unlocks a user or computer account, or sets or clears its expiration date. An unlock cannot be undone; the other actions can." + Recorded)]
    public Task<EditResult> SetAccountState(
        [Description(IdentityText)] string identity,
        [Description("Action to perform.")] AccountStateAction action,
        [Description("Expiration date and time (ISO 8601) for SetExpiration.")] string? expiration = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        DateTime? when = null;
        if (action == AccountStateAction.SetExpiration)
        {
            if (!DateTimeOffset.TryParse(expiration, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed))
            {
                throw new ArgumentException("SetExpiration needs expiration as an ISO 8601 date, for example 2027-01-31T00:00:00Z.");
            }

            when = parsed.LocalDateTime;
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var engineAction = Enum.Parse<AccountAction>(action.ToString());
        return await _engine.AccountStateAsync(Target(target, "ad_set_account_state"), resolved.ObjectGuid, engineAction, when, null, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_reset_password", Title = "Reset a password", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Resets the password of a user or computer account (Set-ADAccountPassword -Reset). Without newPassword a random password is generated and returned in the result. "
        + "Optionally requires a change at next logon and unlocks the account. A password reset is recorded but cannot be undone.")]
    public Task<EditResult> ResetPassword(
        [Description(IdentityText)] string identity,
        [Description("New password. Default: a random password, returned in the result.")] string? newPassword = null,
        [Description("Require a password change at next logon (users only).")] bool changePasswordAtLogon = false,
        [Description("Also unlock the account.")] bool unlock = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var generated = string.IsNullOrEmpty(newPassword);
        var password = generated ? EditEngine.GeneratePassword() : newPassword!;
        return await _engine.PasswordResetAsync(Target(target, "ad_reset_password"), resolved.ObjectGuid, password, generated, changePasswordAtLogon, unlock, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_group_membership", Title = "Add or remove group members", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Adds members to and removes members from a group (writes the group's member attribute). Members already in the requested state are skipped and reported. "
        + "Members of another forest (through a trust) are added by SID, which creates a foreign security principal." + Recorded)]
    public Task<EditResult> SetGroupMembership(
        [Description("Group: sAMAccountName, distinguished name, SID or objectGUID.")] string group,
        [Description("Members to add (" + IdentityText + ")")] string[]? add = null,
        [Description("Members to remove (" + IdentityText + ")")] string[]? remove = null,
        [Description("DNS name of the domain the members are in. Default: the group's domain.")] string? memberDomain = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if ((add?.Length ?? 0) + (remove?.Length ?? 0) == 0)
        {
            throw new ArgumentException("Give members to add or remove.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolvedGroup = await _ad.Identities.ResolveAsync(group, ObjectKind.Group, target, cancellationToken).ConfigureAwait(false);
        var memberTarget = string.IsNullOrWhiteSpace(memberDomain) ? target : await _ad.Domains.ResolveAsync(memberDomain, cancellationToken).ConfigureAwait(false);
        var toAdd = await ResolveMembersAsync(add, target, memberTarget, cancellationToken).ConfigureAwait(false);
        var toRemove = await ResolveMembersAsync(remove, target, memberTarget, cancellationToken).ConfigureAwait(false);
        return await _engine.MembershipAsync(Target(target, "ad_set_group_membership"), resolvedGroup.ObjectGuid, toAdd, toRemove, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_move_object", Title = "Move an object", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Moves an object to another OU or container in the same domain (Move-ADObject). Objects protected from accidental deletion cannot be moved until the protection is removed." + Recorded)]
    public Task<EditResult> MoveObject(
        [Description(IdentityText)] string identity,
        [Description("Distinguished name of the destination OU or container.")] string targetPath,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        return await _engine.MoveAsync(Target(target, "ad_move_object"), resolved.ObjectGuid, targetPath, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_rename_object", Title = "Rename an object", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Renames an object (Rename-ADObject changes its name/CN; sAMAccountName and userPrincipalName are separate attributes, change them with ad_set_attributes)." + Recorded)]
    public Task<EditResult> RenameObject(
        [Description(IdentityText)] string identity,
        [Description("New name (CN or OU name).")] string newName,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        return await _engine.RenameAsync(Target(target, "ad_rename_object"), resolved.ObjectGuid, newName, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_delete_object", Title = "Delete an object", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Deletes an object (Remove-ADObject). Containers with children need recursive=true. An object protected from accidental deletion is deleted only with removeProtection=true. "
        + "With the AD Recycle Bin enabled the deletion can be undone with ad_rollback_change (which also restores the protection) or ad_restore_object; without it the deletion is permanent.")]
    public Task<EditResult> DeleteObject(
        [Description(IdentityText)] string identity,
        [Description("Also delete every object below it.")] bool recursive = false,
        [Description("Remove the object's protection from accidental deletion first.")] bool removeProtection = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        return await _engine.DeleteAsync(Target(target, "ad_delete_object"), resolved.ObjectGuid, recursive, removeProtection, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_restore_object", Title = "Restore a deleted object", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Restores a deleted object from the AD Recycle Bin (Restore-ADObject), to its last known parent or to targetPath. Find deleted objects with ad_list_deleted_objects." + Recorded)]
    public Task<EditResult> RestoreObject(
        [Description("objectGUID of the deleted object, or its last known name or sAMAccountName.")] string identity,
        [Description("New name for the restored object.")] string? newName = null,
        [Description("Distinguished name of the OU or container to restore into. Default: the last known parent.")] string? targetPath = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var guid = Guid.TryParse(identity.Trim('{', '}', ' '), out var g) ? g : await FindDeletedAsync(target, identity, cancellationToken).ConfigureAwait(false);
        return await _engine.RestoreAsync(Target(target, "ad_restore_object"), [guid], newName, targetPath, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_create_object", Title = "Create an object of any class", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates an object of any class (New-ADObject), for example a contact, a subnet (path CN=Subnets,CN=Sites,CN=Configuration,...) or a printQueue. "
        + "Mandatory attributes of the class go in attributes. For users, groups, OUs, computers, gMSAs and password policies use the specific tools." + Recorded)]
    public Task<EditResult> CreateObject(
        [Description("LDAP display name of the object class, for example contact or subnet.")] string type,
        [Description("Name (RDN value) of the new object.")] string name,
        [Description("Distinguished name of the parent container or OU.")] string path,
        [Description("Attributes: LDAP display name -> value or array of values (string, number, boolean or {\"base64\": \"...\"}).")] Dictionary<string, JsonElement>? attributes = null,
        [Description("Protect the object from accidental deletion.")] bool protectedFromAccidentalDeletion = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (string.IsNullOrWhiteSpace(type) || string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("type, name and path are required.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        await _engine.EnsureExistsAsync(target.Server, path, cancellationToken).ConfigureAwait(false);
        var command = AdCommand.Create(AdCmdlets.NewADObject)
            .With("Type", type.Trim()).With("Name", name).With("Path", path).With("OtherAttributes", OtherAttributes(attributes))
            .With("ProtectedFromAccidentalDeletion", protectedFromAccidentalDeletion);
        var rdn = string.Equals(type.Trim(), "organizationalUnit", StringComparison.OrdinalIgnoreCase) ? "OU" : "CN";
        var plannedDn = $"{rdn}={EscapeRdn(name)},{path}";
        var planned = new AdRecord { ["distinguishedName"] = plannedDn, ["objectClass"] = type.Trim(), ["attributes"] = attributes?.Keys.ToList() };
        return await _engine.CreateAsync(Target(target, "ad_create_object"), command, type.Trim(), plannedDn, planned, protectedFromAccidentalDeletion, dryRun, null, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_create_computer", Title = "Create a computer account", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates (pre-stages) a computer account (New-ADComputer), for example before a machine joins the domain." + Recorded)]
    public Task<EditResult> CreateComputer(
        [Description("Computer name (CN), usually at most 15 characters.")] string name,
        [Description("Distinguished name of the OU or container. Default: the domain's computers container.")] string? path = null,
        [Description("sAMAccountName. Default: name followed by $.")] string? samAccountName = null,
        [Description("Description.")] string? description = null,
        [Description("DNS host name, for example pc01.corp.example.")] string? dnsHostName = null,
        [Description("Account enabled.")] bool enabled = true,
        [Description("User or group that manages the computer (" + IdentityText + ")")] string? managedBy = null,
        [Description("Other attributes: LDAP display name -> value or array of values.")] Dictionary<string, JsonElement>? otherAttributes = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var sam = (string.IsNullOrWhiteSpace(samAccountName) ? name : samAccountName.Trim()).TrimEnd('$') + "$";
        var container = path ?? await WellKnownContainerAsync(target, "ComputersContainer", cancellationToken).ConfigureAwait(false);
        await CheckNewObjectAsync(target, container, sam, cancellationToken).ConfigureAwait(false);
        var manager = string.IsNullOrWhiteSpace(managedBy) ? null : (await _ad.Identities.ResolveAsync(managedBy, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false)).DistinguishedName;
        var command = AdCommand.Create(AdCmdlets.NewADComputer)
            .With("Name", name).With("SamAccountName", sam).With("Path", container).With("Description", description).With("DNSHostName", dnsHostName)
            .With("Enabled", enabled).With("ManagedBy", manager).With("OtherAttributes", OtherAttributes(otherAttributes));
        var plannedDn = $"CN={EscapeRdn(name)},{container}";
        var planned = new AdRecord { ["distinguishedName"] = plannedDn, ["sAMAccountName"] = sam, ["enabled"] = enabled, ["dNSHostName"] = dnsHostName };
        return await _engine.CreateAsync(Target(target, "ad_create_computer"), command, "computer", plannedDn, planned, false, dryRun, null, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_create_service_account", Title = "Create a group managed service account", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates a group managed service account (gMSA, New-ADServiceAccount). The forest needs a KDS root key. Hosts that may use the account are given in "
        + "principalsAllowedToRetrieveManagedPassword (computers or groups of computers); install it on them with Install-ADServiceAccount." + Recorded)]
    public Task<EditResult> CreateServiceAccount(
        [Description("Account name (at most 15 characters; the sAMAccountName is name$).")] string name,
        [Description("DNS host name of the account, for example svc-web.corp.example.")] string dnsHostName,
        [Description("Computers or groups that may retrieve the password (" + IdentityText + ")")] string[]? principalsAllowedToRetrieveManagedPassword = null,
        [Description("Service principal names, for example HTTP/web.corp.example.")] string[]? servicePrincipalNames = null,
        [Description("Distinguished name of the OU or container. Default: the Managed Service Accounts container.")] string? path = null,
        [Description("Description.")] string? description = null,
        [Description("Password change interval in days (can only be set at creation). Default: 30.")] int? managedPasswordIntervalInDays = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var sam = name.Trim().TrimEnd('$') + "$";
        var container = path ?? "CN=Managed Service Accounts," + target.DistinguishedName;
        await CheckNewObjectAsync(target, container, sam, cancellationToken).ConfigureAwait(false);
        var principals = new List<string>();
        foreach (var principal in principalsAllowedToRetrieveManagedPassword ?? [])
        {
            principals.Add((await _ad.Identities.ResolveAsync(principal, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false)).DistinguishedName);
        }

        var command = AdCommand.Create(AdCmdlets.NewADServiceAccount)
            .With("Name", name.Trim().TrimEnd('$')).With("DNSHostName", dnsHostName).With("Path", container).With("Description", description)
            .With("PrincipalsAllowedToRetrieveManagedPassword", principals.Count == 0 ? null : principals.ToArray())
            .With("ServicePrincipalNames", servicePrincipalNames is { Length: > 0 } ? servicePrincipalNames : null)
            .With("ManagedPasswordIntervalInDays", managedPasswordIntervalInDays);
        var plannedDn = $"CN={EscapeRdn(name.Trim().TrimEnd('$'))},{container}";
        var planned = new AdRecord { ["distinguishedName"] = plannedDn, ["sAMAccountName"] = sam, ["dNSHostName"] = dnsHostName, ["principalsAllowedToRetrieveManagedPassword"] = principals };
        return await _engine.CreateAsync(Target(target, "ad_create_service_account"), command, "msDS-GroupManagedServiceAccount", plannedDn, planned, false, dryRun, null, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_create_password_policy", Title = "Create a fine-grained password policy", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates a fine-grained password policy (New-ADFineGrainedPasswordPolicy) and applies it to the given groups or users. Settings not given take the cmdlet's "
        + "defaults. A lower precedence number wins when several policies apply. Change it later with ad_set_attributes (msDS-* attributes, msDS-PSOAppliesTo)." + Recorded)]
    public Task<EditResult> CreatePasswordPolicy(
        [Description("Name of the policy.")] string name,
        [Description("Precedence (1 or more; lower wins).")] int precedence,
        [Description("Groups or users the policy applies to (" + IdentityText + ")")] string[]? appliesTo = null,
        [Description("Minimum password length.")] int? minPasswordLength = null,
        [Description("Number of remembered passwords.")] int? passwordHistoryCount = null,
        [Description("Passwords must meet complexity requirements.")] bool? complexityEnabled = null,
        [Description("Store passwords with reversible encryption.")] bool? reversibleEncryptionEnabled = null,
        [Description("Minimum password age in days.")] double? minPasswordAgeDays = null,
        [Description("Maximum password age in days.")] double? maxPasswordAgeDays = null,
        [Description("Failed logons before lockout (0 = never lock out).")] int? lockoutThreshold = null,
        [Description("Lockout duration in minutes.")] double? lockoutDurationMinutes = null,
        [Description("Window in minutes after which the failed logon count resets.")] double? lockoutObservationWindowMinutes = null,
        [Description("Description.")] string? description = null,
        [Description("Protect the policy from accidental deletion.")] bool protectedFromAccidentalDeletion = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (string.IsNullOrWhiteSpace(name) || precedence < 1)
        {
            throw new ArgumentException("name and a precedence of 1 or more are required.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var subjects = new List<string>();
        foreach (var subject in appliesTo ?? [])
        {
            subjects.Add((await _ad.Identities.ResolveAsync(subject, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false)).DistinguishedName);
        }

        var command = AdCommand.Create(AdCmdlets.NewADFineGrainedPasswordPolicy)
            .With("Name", name.Trim()).With("Precedence", precedence).With("Description", description)
            .With("MinPasswordLength", minPasswordLength).With("PasswordHistoryCount", passwordHistoryCount).With("ComplexityEnabled", complexityEnabled)
            .With("ReversibleEncryptionEnabled", reversibleEncryptionEnabled)
            .With("MinPasswordAge", minPasswordAgeDays is { } minAge ? TimeSpan.FromDays(minAge) : null)
            .With("MaxPasswordAge", maxPasswordAgeDays is { } maxAge ? TimeSpan.FromDays(maxAge) : null)
            .With("LockoutThreshold", lockoutThreshold)
            .With("LockoutDuration", lockoutDurationMinutes is { } duration ? TimeSpan.FromMinutes(duration) : null)
            .With("LockoutObservationWindow", lockoutObservationWindowMinutes is { } window ? TimeSpan.FromMinutes(window) : null)
            .With("ProtectedFromAccidentalDeletion", protectedFromAccidentalDeletion)
            .With("OtherAttributes", subjects.Count == 0 ? null : new Hashtable { ["msDS-PSOAppliesTo"] = subjects.ToArray() });
        var plannedDn = $"CN={EscapeRdn(name.Trim())},CN=Password Settings Container,CN=System,{target.DistinguishedName}";
        var planned = new AdRecord { ["distinguishedName"] = plannedDn, ["precedence"] = precedence, ["appliesTo"] = subjects };
        return await _engine.CreateAsync(Target(target, "ad_create_password_policy"), command, "msDS-PasswordSettings", plannedDn, planned, protectedFromAccidentalDeletion, dryRun, null, cancellationToken).ConfigureAwait(false);
    });

    internal static string EscapeRdn(string value)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is ',' or '+' or '"' or '\\' or '<' or '>' or ';' or '=' || (i == 0 && c is '#' or ' ') || (i == value.Length - 1 && c == ' '))
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    private static EditTarget Target(DomainTarget domain, string tool) => new(domain, domain.Server, tool);

    private static void Fill(Dictionary<string, object> target, Dictionary<string, JsonElement>? source, List<string>? clearWhenEmpty)
    {
        foreach (var (name, element) in source ?? [])
        {
            var value = TypedValue.FromInput(element);
            if (value is null || value is object[] { Length: 0 })
            {
                if (clearWhenEmpty is null)
                {
                    throw new ArgumentException($"No value given for '{name}'.");
                }

                clearWhenEmpty.Add(name);
                continue;
            }

            target[name] = value;
        }
    }

    private static Hashtable? OtherAttributes(Dictionary<string, JsonElement>? source)
    {
        if (source is null || source.Count == 0)
        {
            return null;
        }

        var table = new Hashtable(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, element) in source)
        {
            table[name] = TypedValue.FromInput(element) ?? throw new ArgumentException($"No value given for '{name}'.");
        }

        return table;
    }

    private async Task<string> WellKnownContainerAsync(DomainTarget target, string property, CancellationToken cancellationToken)
    {
        var domain = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADDomain).With("Server", target.Server), cancellationToken).ConfigureAwait(false)).Single();
        return domain.GetString(property) ?? throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADDomain, $"The domain has no {property}.");
    }

    private async Task CheckNewObjectAsync(DomainTarget target, string container, string sam, CancellationToken cancellationToken)
    {
        await _engine.EnsureExistsAsync(target.Server, container, cancellationToken).ConfigureAwait(false);
        var existing = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("LDAPFilter", LdapFilter.Equal("sAMAccountName", sam)).With("Server", target.Server),
            cancellationToken).ConfigureAwait(false);
        if (existing.Count > 0)
        {
            throw new ArgumentException($"An object with sAMAccountName '{sam}' already exists: {existing[0].GetString("DistinguishedName")}.");
        }
    }

    private async Task<IReadOnlyList<MemberRef>> ResolveMembersAsync(string[]? identities, DomainTarget groupDomain, DomainTarget memberDomain, CancellationToken cancellationToken)
    {
        var result = new List<MemberRef>();
        var foreign = !string.Equals(groupDomain.Forest, memberDomain.Forest, StringComparison.OrdinalIgnoreCase);
        foreach (var identity in identities ?? [])
        {
            var member = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, memberDomain, cancellationToken).ConfigureAwait(false);
            if (foreign)
            {
                var sid = member.Sid ?? throw new ArgumentException($"{member.DistinguishedName} has no SID and cannot be added from another forest.");
                result.Add(new MemberRef(identity, $"<SID={sid}>", $"CN={sid},CN=ForeignSecurityPrincipals,{groupDomain.DistinguishedName}", sid, member.ObjectGuid));
            }
            else
            {
                result.Add(new MemberRef(identity, member.DistinguishedName, member.DistinguishedName, member.Sid, member.ObjectGuid));
            }
        }

        return result;
    }

    private async Task<Guid> FindDeletedAsync(DomainTarget target, string name, CancellationToken cancellationToken)
    {
        var filter = LdapFilter.And("(isDeleted=TRUE)", LdapFilter.Or(LdapFilter.Equal("msDS-LastKnownRDN", name), LdapFilter.Equal("sAMAccountName", name)));
        var rows = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetADObject)
                .Switch("IncludeDeletedObjects")
                .With("SearchBase", "CN=Deleted Objects," + target.DistinguishedName)
                .With("LDAPFilter", filter)
                .With("Properties", new[] { "msDS-LastKnownRDN", "lastKnownParent", "whenChanged" })
                .With("Server", target.Server),
            cancellationToken).ConfigureAwait(false);
        return rows.Count switch
        {
            0 => throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.GetADObject, $"No deleted object named '{name}' was found in {target.DnsName}."),
            1 => rows[0].GetGuid("ObjectGUID") ?? Guid.Empty,
            _ => throw new ArgumentException($"'{name}' matches {rows.Count} deleted objects: "
                + string.Join("; ", rows.Take(5).Select(r => $"{r.GetGuid("ObjectGUID")} (deleted {r.GetString("whenChanged")}, from {r.GetString("lastKnownParent")})"))
                + ". Pass the objectGUID."),
        };
    }
}
