using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<PreferenceAction>))]
public enum PreferenceAction
{
    Create,
    Replace,
    Update,
    Delete,
}

[JsonConverter(typeof(JsonStringEnumConverter<PreferenceValueType>))]
public enum PreferenceValueType
{
    String,
    ExpandString,
    DWord,
    QWord,
    Binary,
    MultiString,
}

[JsonConverter(typeof(JsonStringEnumConverter<PreferenceBuiltInAccount>))]
public enum PreferenceBuiltInAccount
{
    Administrator,
    Guest,
}

[JsonConverter(typeof(JsonStringEnumConverter<PreferenceServiceStartup>))]
public enum PreferenceServiceStartup
{
    NoChange,
    Automatic,
    Manual,
    Disabled,
}

[JsonConverter(typeof(JsonStringEnumConverter<PreferenceServiceAction>))]
public enum PreferenceServiceAction
{
    NoChange,
    Start,
    Stop,
    Restart,
}

/// <summary>Group Policy Preferences registry, local users and groups, and services items (PLAN §2 #30). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class GpoPreferenceEditTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private const string DryRunText = "true: only validate and show the current and intended state; nothing is written and nothing is recorded.";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;
    private readonly TimeProvider _time;

    public GpoPreferenceEditTools(AdContext ad, EditEngine engine, TimeProvider time)
    {
        _ad = ad;
        _engine = engine;
        _time = time;
    }

    [McpServerTool(Name = "ad_set_gpo_preference_registry_value", Title = "Set a registry preference in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Sets one Group Policy Preferences registry item of a GPO (Preferences > Windows Settings > Registry): the action (Create, Replace, Update or Delete), type "
        + "and value of one registry value, or removes that value's items with remove=true. The value's first item is changed in place (its item-level targeting and "
        + "options stay) and further items of the same value are removed; the GPO's other preference items are not touched. Preferences are not enforced like "
        + "policies: users may change the value until the next refresh, and a value stays on the computers after the GPO stops applying unless the item says to "
        + "remove it. Registry.xml is written directly because Set-GPPrefRegistryValue cuts the last character of string values. A backup of the GPO is taken first. "
        + "The change is recorded (changeId in the result) and can be undone with ad_rollback_change.")]
    public Task<EditResult> SetGpoPreferenceRegistryValue(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Registry key, for example HKLM\\Software\\Contoso or HKCU\\Software\\Contoso (HKLM, HKCU, HKCR, HKU, HKCC).")] string key,
        [Description("Value name.")] string valueName,
        [Description("Computer or User Configuration.")] GpoPreferenceContext context = GpoPreferenceContext.Computer,
        [Description("Create (only if missing), Replace (delete and recreate), Update (create or change), Delete (delete the value on the computers).")] PreferenceAction action = PreferenceAction.Update,
        [Description("Value type; not needed for Delete.")] PreferenceValueType? type = null,
        [Description("Value: a string, a number (DWord, QWord), a hexadecimal string such as 0A1B (Binary) or an array of strings (MultiString). Not needed for Delete.")] JsonElement? value = null,
        [Description("true: write the item disabled (it is kept in the GPO but not applied).")] bool disabled = false,
        [Description("true: remove every item of this value from the GPO instead.")] bool remove = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var (hive, sub) = PreferenceRegistry.SplitKey(key);
        var name = (valueName ?? string.Empty).Trim();
        if (name.Length == 0)
        {
            throw new ArgumentException("valueName is empty.");
        }

        object? coerced = null;
        if (!remove && action != PreferenceAction.Delete)
        {
            if (type is null || value is null)
            {
                throw new ArgumentException("type and value are required for Create, Replace and Update (or remove=true).");
            }

            coerced = Coerce(type.Value, TypedValue.FromInput(value.Value));
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
        var label = $"{hive}\\{sub}\\{name}";
        var what = remove ? $"remove the {context} preference items of {label}" : $"set the {context} preference {label}: {action} {type?.ToString() ?? string.Empty}".TrimEnd();
        return await _engine.SetGpoPreferenceRegistryAsync(new EditTarget(target, target.Server, "ad_set_gpo_preference_registry_value"), id,
            context == GpoPreferenceContext.Computer, hive, sub, name, what, preferences =>
            {
                if (remove)
                {
                    var removed = preferences.Remove(hive, sub, name);
                    return removed == 0 ? throw new ArgumentException($"The GPO has no {context} preference item for {label}.") : null;
                }

                var others = preferences.Set(hive, sub, name, action.ToString(), type?.ToString() ?? "String", coerced, disabled, _time.GetUtcNow().UtcDateTime);
                return others > 0 ? $"{others} further item(s) of the same value were removed." : null;
            }, dryRun, cancellationToken).ConfigureAwait(false);
    });

    private const string ItemText = "The first item for it is changed in place (its item-level targeting and options stay) and further items for it are removed; the "
        + "GPO's other preference items are not touched. Preferences are not enforced like policies, and what an item did stays on the computers after the GPO stops "
        + "applying unless the item says to remove it. The file is written directly (there is no cmdlet). A backup of the GPO is taken first. The change is recorded "
        + "(changeId in the result) and can be undone with ad_rollback_change.";

    private const string AccountsText = "Accounts: a SID, a well-known name, DOMAIN\\name, a name of the domain, or a name with a variable such as "
        + "%COMPUTERNAME%\\Helpdesk (kept as text and resolved on the computer).";

    [McpServerTool(Name = "ad_set_gpo_preference_local_group", Title = "Set a local group preference in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Sets one Group Policy Preferences local group item of a GPO (Preferences > Control Panel Settings > Local Users and Groups): the action (Create, "
        + "Replace, Update or Delete) on a local group of the computers, its new name and description, whether all member users or groups are deleted first, and "
        + "the members the item adds or removes; or removes the group's items with remove=true. Built-in groups (Administrators, Remote Desktop Users...) are "
        + "written by SID as GPMC does. Member entries are changed one by one: addMembers and removeMembers set an account's entry, dropMembers takes entries out, "
        + "and the item's other entries stay. " + ItemText)]
    public Task<EditResult> SetGpoPreferenceLocalGroup(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("The local group: a built-in group's name or SID (for example Administrators, Remote Desktop Users, S-1-5-32-544), or the name of another local group.")] string group,
        [Description("Computer or User Configuration.")] GpoPreferenceContext context = GpoPreferenceContext.Computer,
        [Description("Create (only if missing), Replace (delete and recreate), Update (create or change), Delete (delete the group on the computers).")] PreferenceAction action = PreferenceAction.Update,
        [Description("Accounts the item adds to the group. " + AccountsText)] string[]? addMembers = null,
        [Description("Accounts the item removes from the group.")] string[]? removeMembers = null,
        [Description("Accounts whose entries are taken out of the item (it then neither adds nor removes them).")] string[]? dropMembers = null,
        [Description("New name of the group (Update only); empty clears it.")] string? newName = null,
        [Description("Description of the group; empty clears it.")] string? description = null,
        [Description("true: remove all member users before the members are applied.")] bool? deleteAllUsers = null,
        [Description("true: remove all member groups before the members are applied.")] bool? deleteAllGroups = null,
        [Description("true: write the item disabled (it is kept in the GPO but not applied).")] bool disabled = false,
        [Description("true: remove every item of this group from the GPO instead.")] bool remove = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var key = PreferenceGroups.GroupKey(group);
        if (action != PreferenceAction.Update && !string.IsNullOrEmpty(newName))
        {
            throw new ArgumentException("newName is only for the Update action.");
        }

        if (action == PreferenceAction.Delete && (addMembers?.Length > 0 || removeMembers?.Length > 0))
        {
            throw new ArgumentException("Members do not apply to the Delete action.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
        var change = remove ? null : new LocalGroupChange(action.ToString(), newName, description, deleteAllUsers, deleteAllGroups,
            await MembersAsync(target, addMembers, "Add", cancellationToken).ConfigureAwait(false),
            await MembersAsync(target, removeMembers, "Remove", cancellationToken).ConfigureAwait(false),
            await MembersAsync(target, dropMembers, "Drop", cancellationToken).ConfigureAwait(false),
            disabled);
        var what = remove ? $"remove the {context} preference items of local group {key}" : $"set the {context} preference for local group {key}: {action}";
        return await _engine.SetGpoPreferenceLocalGroupAsync(new EditTarget(target, target.Server, "ad_set_gpo_preference_local_group"), id,
            context == GpoPreferenceContext.Computer, key, what, file =>
            {
                if (change is null)
                {
                    return file.Remove(key) == 0 ? throw new ArgumentException($"The GPO has no {context} preference item for local group {key}.") : null;
                }

                var others = file.Set(key, change, _time.GetUtcNow().UtcDateTime);
                return others > 0 ? $"{others} further item(s) of the same group were removed." : null;
            }, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_gpo_preference_local_user", Title = "Set a local user preference in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Sets one Group Policy Preferences local user item of a GPO (Preferences > Control Panel Settings > Local Users and Groups): the action (Create, Replace, "
        + "Update or Delete) on a local account of the computers, or on the built-in Administrator or Guest account, with its new name, full name, description, "
        + "account and password options and account expiry; or removes the user's items with remove=true. Passwords are not set: GPMC stopped storing them with "
        + "MS14-025, so Create and Replace make an account without a password, which the computer accepts only where its password policy allows an empty password "
        + "(otherwise the item fails on the computer with 0x800708C5), and Replace deletes the account first. clearStoredPassword removes a cpassword an old item "
        + "still holds. " + ItemText)]
    public Task<EditResult> SetGpoPreferenceLocalUser(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Local user name (not for the built-in accounts: use builtIn).")] string? userName = null,
        [Description("Administrator or Guest: the built-in account, found by its RID whatever its name is.")] PreferenceBuiltInAccount? builtIn = null,
        [Description("Computer or User Configuration.")] GpoPreferenceContext context = GpoPreferenceContext.Computer,
        [Description("Create (only if missing), Replace (delete and recreate), Update (create or change), Delete (delete the account on the computers).")] PreferenceAction action = PreferenceAction.Update,
        [Description("New name of the account (Update only); empty clears it.")] string? newName = null,
        [Description("Full name; empty clears it.")] string? fullName = null,
        [Description("Description; empty clears it.")] string? description = null,
        [Description("true: the account is disabled.")] bool? accountDisabled = null,
        [Description("true: the password never expires.")] bool? passwordNeverExpires = null,
        [Description("true: the user cannot change the password.")] bool? cannotChangePassword = null,
        [Description("true: the user must change the password at next logon.")] bool? mustChangePassword = null,
        [Description("The account expires at the end of this day (yyyy-MM-dd, computer's local time); empty: it never expires.")] string? accountExpires = null,
        [Description("true: remove a stored cpassword from the item.")] bool clearStoredPassword = false,
        [Description("true: write the item disabled (it is kept in the GPO but not applied).")] bool disabled = false,
        [Description("true: remove every item of this user from the GPO instead.")] bool remove = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (builtIn is not null && !string.IsNullOrWhiteSpace(userName))
        {
            throw new ArgumentException("Give userName or builtIn, not both.");
        }

        var key = PreferenceGroups.UserKey(userName, builtIn?.ToString());
        if (action != PreferenceAction.Update && !string.IsNullOrEmpty(newName))
        {
            throw new ArgumentException("newName is only for the Update action.");
        }

        var expires = accountExpires?.Trim();
        if (!string.IsNullOrEmpty(expires) && !DateOnly.TryParseExact(expires, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out _))
        {
            throw new ArgumentException($"accountExpires '{accountExpires}' is not a date in the form yyyy-MM-dd.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
        var change = new LocalUserChange(action.ToString(), newName, fullName, description, accountDisabled, passwordNeverExpires, cannotChangePassword, mustChangePassword,
            expires, clearStoredPassword, disabled);
        var what = remove ? $"remove the {context} preference items of local user {key}" : $"set the {context} preference for local user {key}: {action}";
        return await _engine.SetGpoPreferenceLocalUserAsync(new EditTarget(target, target.Server, "ad_set_gpo_preference_local_user"), id,
            context == GpoPreferenceContext.Computer, key, what, file =>
            {
                if (remove)
                {
                    return file.Remove(key) == 0 ? throw new ArgumentException($"The GPO has no {context} preference item for local user {key}.") : null;
                }

                var others = file.Set(key, change, _time.GetUtcNow().UtcDateTime);
                return others > 0 ? $"{others} further item(s) of the same user were removed." : null;
            }, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_gpo_preference_service", Title = "Set a service preference in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Sets one Group Policy Preferences service item of a GPO (Computer Configuration > Preferences > Control Panel Settings > Services): the startup type "
        + "(NoChange, Automatic, Manual, Disabled), the service action (NoChange, Start, Stop, Restart) and how many seconds to wait when the service is busy; or "
        + "removes the service's items with remove=true. An existing item's log-on account and recovery settings stay as they are. What is not given stays as the "
        + "item has it (a new item: NoChange, NoChange, 30 seconds). " + ItemText)]
    public Task<EditResult> SetGpoPreferenceService(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("The service's short name, for example Spooler (not its display name).")] string serviceName,
        [Description("Startup type.")] PreferenceServiceStartup? startupType = null,
        [Description("Service action at each refresh.")] PreferenceServiceAction? serviceAction = null,
        [Description("Seconds to wait when the service is locked or busy (0-255; GPMC's default is 30).")] int? timeoutSeconds = null,
        [Description("true: write the item disabled (it is kept in the GPO but not applied).")] bool disabled = false,
        [Description("true: remove every item of this service from the GPO instead.")] bool remove = false,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var name = PreferenceServices.ServiceName(serviceName);
        if (!remove && startupType is null && serviceAction is null && timeoutSeconds is null && !disabled)
        {
            throw new ArgumentException("Give startupType, serviceAction or timeoutSeconds (or remove=true).");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
        var what = remove ? $"remove the preference items of service {name}"
            : $"set the preference for service {name}:" + (startupType is null ? string.Empty : $" startup {startupType}") + (serviceAction is null ? string.Empty : $" action {serviceAction}");
        return await _engine.SetGpoPreferenceServiceAsync(new EditTarget(target, target.Server, "ad_set_gpo_preference_service"), id, name, what, file =>
        {
            if (remove)
            {
                return file.Remove(name) == 0 ? throw new ArgumentException($"The GPO has no preference item for service {name}.") : null;
            }

            var others = file.Set(name, startupType?.ToString(), serviceAction?.ToString(), timeoutSeconds, disabled, _time.GetUtcNow().UtcDateTime);
            return others > 0 ? $"{others} further item(s) of the same service were removed." : null;
        }, dryRun, cancellationToken).ConfigureAwait(false);
    });

    /// <summary>
    /// Member entries for accounts: a name with a variable (%...%) is kept as text; anything else is resolved to a SID, and its name is DOMAIN\name as given,
    /// the account name the SID translates to, or the text.
    /// </summary>
    private async Task<IReadOnlyList<PreferenceGroupMember>> MembersAsync(DomainTarget target, string[]? accounts, string action, CancellationToken cancellationToken)
    {
        var members = new List<PreferenceGroupMember>();
        foreach (var account in accounts ?? [])
        {
            var text = (account ?? string.Empty).Trim();
            if (text.Length == 0)
            {
                throw new ArgumentException("A member account is empty.");
            }

            if (text.Contains('%'))
            {
                members.Add(new PreferenceGroupMember(text, null, action));
                continue;
            }

            var (sid, _) = await SecurityEditTools.ResolveTrusteeAsync(_ad, target, text, cancellationToken).ConfigureAwait(false);
            var name = text.Contains('\\') ? text : text.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) ? AclParser.TryTranslate(sid.Value) : AclParser.TryTranslate(sid.Value) ?? text;
            members.Add(new PreferenceGroupMember(name, sid.Value, action));
        }

        return members;
    }

    internal static object Coerce(PreferenceValueType type, object? input) => type switch
    {
        PreferenceValueType.String or PreferenceValueType.ExpandString => input as string ?? Convert.ToString(input, System.Globalization.CultureInfo.InvariantCulture)
            ?? throw new ArgumentException("value is empty."),
        PreferenceValueType.DWord or PreferenceValueType.QWord => input switch
        {
            long l => l,
            int i => (long)i,
            string s when long.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) => n,
            _ => throw new ArgumentException($"A {type} value is a whole number."),
        },
        PreferenceValueType.Binary => input switch
        {
            string s => s.Replace(" ", string.Empty, StringComparison.Ordinal),
            object?[] items when items.All(i => i is long n && n is >= 0 and <= 255) => items.Select(i => (byte)(long)i!).ToArray(),
            _ => throw new ArgumentException("A Binary value is a hexadecimal string such as 0A1B or an array of bytes."),
        },
        _ => input switch
        {
            string one => new[] { one },
            object?[] items when items.All(i => i is string) => items.Cast<string>().ToArray(),
            _ => throw new ArgumentException("A MultiString value is an array of strings."),
        },
    };
}
