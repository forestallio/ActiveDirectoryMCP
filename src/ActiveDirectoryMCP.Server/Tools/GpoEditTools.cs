using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<GpoPermissionLevel>))]
public enum GpoPermissionLevel
{
    None,
    GpoRead,
    GpoApply,
    GpoEdit,
    GpoEditDeleteModifySecurity,
}

[JsonConverter(typeof(JsonStringEnumConverter<GpoTrusteeType>))]
public enum GpoTrusteeType
{
    User,
    Group,
    Computer,
}

[JsonConverter(typeof(JsonStringEnumConverter<RegistryValueType>))]
public enum RegistryValueType
{
    String,
    ExpandString,
    DWord,
    QWord,
    MultiString,
    Binary,
}

/// <summary>GPO edit tools (GroupPolicy module). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class GpoEditTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private const string DryRunText = "true: only validate and show the current and intended state; nothing is written and nothing is recorded.";
    private const string GpoText = "GPO display name or GUID.";
    private const string TargetText = "Distinguished name of the OU or of the domain, for example OU=Workstations,DC=corp,DC=example.";
    private const string Recorded = " The change is recorded (changeId in the result) and can be undone with ad_rollback_change.";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;

    public GpoEditTools(AdContext ad, EditEngine engine)
    {
        _ad = ad;
        _engine = engine;
    }

    [McpServerTool(Name = "ad_create_gpo", Title = "Create a GPO", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates a Group Policy Object (New-GPO), optionally from a starter GPO. The new GPO is not linked; link it with ad_set_gpo_link." + Recorded)]
    public Task<EditResult> CreateGpo(
        [Description("Display name of the new GPO.")] string name,
        [Description("Comment (description) of the GPO.")] string? comment = null,
        [Description("Name of a starter GPO to copy the settings from.")] string? starterGpo = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("name is empty.");
        }

        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        return await _engine.CreateGpoAsync(Target(target, "ad_create_gpo"), name.Trim(), comment, starterGpo, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_delete_gpo", Title = "Delete a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Deletes a GPO and its links in the domain (Remove-GPO). A backup is taken first and the links are recorded, so with the AD Recycle Bin enabled "
        + "ad_rollback_change brings the GPO back with the same GUID, settings, permissions and links.")]
    public Task<EditResult> DeleteGpo(
        [Description(GpoText)] string gpo,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(gpo, domain, "ad_delete_gpo", (t, id) => _engine.DeleteGpoAsync(t, id, dryRun, cancellationToken), cancellationToken);

    [McpServerTool(Name = "ad_set_gpo", Title = "Rename a GPO or change its status", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Renames a GPO (Rename-GPO) and/or sets its status: all settings enabled, user settings disabled, computer settings disabled, or all settings disabled." + Recorded)]
    public Task<EditResult> SetGpo(
        [Description(GpoText)] string gpo,
        [Description("New display name.")] string? newName = null,
        [Description("New status.")] GpoStatusOption? status = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Run(gpo, domain, "ad_set_gpo", (t, id) => _engine.SetGpoAsync(t, id, newName?.Trim(), status, dryRun, cancellationToken), cancellationToken);

    [McpServerTool(Name = "ad_set_gpo_link", Title = "Link or unlink a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Links a GPO to an OU or the domain (New-GPLink), changes a link (Set-GPLink: enabled, enforced, link order; order 1 has the highest precedence), "
        + "or removes a link (Remove-GPLink). Site links are not supported." + Recorded)]
    public Task<EditResult> SetGpoLink(
        [Description(GpoText)] string gpo,
        [Description(TargetText)] string target,
        [Description("Link: add a link; Update: change an existing link; Unlink: remove the link.")] GpoLinkAction action = GpoLinkAction.Link,
        [Description("Link enabled. Default for a new link: true.")] bool? enabled = null,
        [Description("Link enforced (no override by lower links or blocked inheritance). Default for a new link: false.")] bool? enforced = null,
        [Description("Link order on the target (1 = highest precedence). Default for a new link: last.")] int? order = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) =>
        Run(gpo, domain, "ad_set_gpo_link", (t, id) => _engine.SetGpoLinkAsync(t, id, target, action, enabled, enforced, order, dryRun, cancellationToken), cancellationToken);

    [McpServerTool(Name = "ad_set_gpo_inheritance", Title = "Block or unblock GPO inheritance", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Blocks or unblocks Group Policy inheritance on an OU or the domain (Set-GPInheritance). Enforced links still apply when inheritance is blocked." + Recorded)]
    public Task<EditResult> SetGpoInheritance(
        [Description(TargetText)] string target,
        [Description("true: block inheritance; false: inherit again.")] bool blocked,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var domainTarget = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        return await _engine.SetGpoInheritanceAsync(Target(domainTarget, "ad_set_gpo_inheritance"), target, blocked, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_gpo_permission", Title = "Set a GPO permission", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Sets the permission level of one user, group or computer on a GPO (Set-GPPermission -Replace): GpoRead, GpoApply (read and apply: security filtering), "
        + "GpoEdit, GpoEditDeleteModifySecurity, or None to remove the trustee. For security filtering, give the target group GpoApply and lower Authenticated Users "
        + "to GpoRead (computers still need read access). A backup is taken first." + Recorded)]
    public Task<EditResult> SetGpoPermission(
        [Description(GpoText)] string gpo,
        [Description("Name of the user, group or computer as Set-GPPermission accepts it, for example 'Authenticated Users', 'HR-Laptops' or 'PC01'.")] string trustee,
        [Description("Kind of trustee.")] GpoTrusteeType trusteeType,
        [Description("Permission level to set.")] GpoPermissionLevel permission,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) =>
        Run(gpo, domain, "ad_set_gpo_permission", (t, id) => _engine.SetGpoPermissionAsync(t, id, trustee.Trim(), trusteeType.ToString(), permission.ToString(), dryRun, cancellationToken), cancellationToken);

    [McpServerTool(Name = "ad_set_gpo_registry_value", Title = "Change a registry-based GPO setting", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes one registry-based policy setting (Administrative Templates) in a GPO: Set writes a value (Set-GPRegistryValue), Disable makes the policy delete the "
        + "value on clients, Remove takes the value out of the GPO (not configured). HKLM keys are Computer Configuration, HKCU keys User Configuration. Security settings "
        + "have their own tools (ad_set_gpo_user_right, ad_set_gpo_restricted_group, ad_set_gpo_security_option, ad_set_gpo_security_policy); Advanced Audit Policy, "
        + "scripts and preferences cannot be set one by one, ad_import_gpo_settings brings them from a backup of another GPO. A backup is taken first." + Recorded)]
    public Task<EditResult> SetGpoRegistryValue(
        [Description(GpoText)] string gpo,
        [Description("Registry key, for example HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU.")] string key,
        [Description("Value name.")] string valueName,
        [Description("Set, Disable or Remove.")] GpoRegistryAction action = GpoRegistryAction.Set,
        [Description("Value type, required for Set.")] RegistryValueType? type = null,
        [Description("Value for Set: string, number, array of strings (MultiString) or {\"base64\": \"...\"} (Binary).")] JsonElement? value = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default)
        => Run(gpo, domain, "ad_set_gpo_registry_value",
            (t, id) => _engine.SetGpoRegistryValueAsync(t, id, key, valueName.Trim(), action, type?.ToString(), value is { } v ? TypedValue.FromInput(v) : null, dryRun, cancellationToken),
            cancellationToken);

    [McpServerTool(Name = "ad_backup_gpo", Title = "Back up a GPO", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Backs up a GPO (Backup-GPO) to the server's backup folder (next to the change log) and returns the backup ID for ad_restore_gpo. "
        + "It does not change Active Directory.")]
    public Task<GpoBackupResult> BackupGpo(
        [Description(GpoText)] string gpo,
        [Description("Comment stored with the backup.")] string? comment = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
        return await _engine.BackupGpoAsync(Target(target, "ad_backup_gpo"), id, comment, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_restore_gpo", Title = "Restore a GPO from a backup", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Restores an existing GPO's settings and permissions from a backup of that same GPO (Restore-GPO); links are not changed. Backup IDs come from ad_backup_gpo, "
        + "ad_list_gpo_backups or the backupId in the change records of GPO edits. For a backup of another GPO use ad_import_gpo_settings. The current state is backed "
        + "up first, so ad_rollback_change can undo the restore." + Recorded)]
    public Task<EditResult> RestoreGpo(
        [Description(GpoText)] string gpo,
        [Description("Backup ID (GUID).")] string backupId,
        [Description("Folder that holds the backup. Default: the server's backup folder.")] string? path = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default)
    {
        if (!Guid.TryParse(backupId?.Trim().Trim('{', '}'), out var backup))
        {
            return ToolRunner.RunAsync<EditResult>(() => throw new ArgumentException($"backupId '{backupId}' is not a GUID."));
        }

        return Run(gpo, domain, "ad_restore_gpo", (t, id) => _engine.RestoreGpoAsync(t, id, backup, path, dryRun, cancellationToken), cancellationToken);
    }

    [McpServerTool(Name = "ad_import_gpo_settings", Title = "Import settings into a GPO from a backup", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Replaces all settings of an existing GPO with the settings of a GPO backup (Import-GPO): every kind of setting, including security settings, audit policy, "
        + "preferences and scripts, and also the GPO status and comment. The GPO keeps its name, GUID, links and permissions. The backup can come from another GPO, domain "
        + "or forest: a staging copy (ad_copy_gpo, changed and then backed up with ad_backup_gpo), a template GPO or a Microsoft security baseline; ad_list_gpo_backups "
        + "lists the backups in a folder. The GPO is backed up first, so ad_rollback_change can bring back its previous settings." + Recorded)]
    public Task<EditResult> ImportGpoSettings(
        [Description(GpoText + " Its settings are replaced.")] string gpo,
        [Description("Backup ID (GUID). Give this or backupGpoName.")] string? backupId = null,
        [Description("Display name of the backed-up GPO: the newest backup of that GPO in the folder is used. Give this or backupId.")] string? backupGpoName = null,
        [Description("Folder that holds the backup. Default: the server's backup folder.")] string? path = null,
        [Description("Path of a migration table (.migtable) that maps security principals and UNC paths, for a backup from another domain or forest.")] string? migrationTable = null,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default)
    {
        Guid? backup = null;
        if (!string.IsNullOrWhiteSpace(backupId))
        {
            if (!Guid.TryParse(backupId.Trim().Trim('{', '}'), out var parsed))
            {
                return ToolRunner.RunAsync<EditResult>(() => throw new ArgumentException($"backupId '{backupId}' is not a GUID."));
            }

            backup = parsed;
        }

        if (backup is null == string.IsNullOrWhiteSpace(backupGpoName))
        {
            return ToolRunner.RunAsync<EditResult>(() => throw new ArgumentException("Give either backupId or backupGpoName."));
        }

        return Run(gpo, domain, "ad_import_gpo_settings",
            (t, id) => _engine.ImportGpoSettingsAsync(t, id, path, backup, backupGpoName, Blank(migrationTable), dryRun, cancellationToken), cancellationToken);
    }

    [McpServerTool(Name = "ad_copy_gpo", Title = "Copy a GPO", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Creates a new GPO with all settings of an existing GPO (Copy-GPO), in the same domain or in another domain of the forest or of a trust: for example a "
        + "staging copy to change and test before its settings go into the original with ad_backup_gpo and ad_import_gpo_settings. Permissions are copied only with "
        + "copyAcl; links are not copied, so the copy applies nowhere until ad_set_gpo_link links it." + Recorded)]
    public Task<EditResult> CopyGpo(
        [Description(GpoText + " The GPO to copy.")] string source,
        [Description("Display name of the new GPO.")] string name,
        [Description("true: copy the permissions of the source; false (default): the new GPO gets the default permissions.")] bool copyAcl = false,
        [Description("Domain of the new GPO (DNS or NetBIOS name, same rules as domain). Default: the domain of the source.")] string? targetDomain = null,
        [Description("Path of a migration table (.migtable) that maps security principals and UNC paths, for a copy to another domain.")] string? migrationTable = null,
        [Description(DomainText + " This is the domain of the source GPO.")] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("name is empty.");
        }

        var from = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var sourceId = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, from, from.Server, source, cancellationToken).ConfigureAwait(false));
        var to = string.IsNullOrWhiteSpace(targetDomain) ? from : await _ad.Domains.ResolveAsync(targetDomain, cancellationToken).ConfigureAwait(false);
        return await _engine.CopyGpoAsync(Target(from, "ad_copy_gpo"), sourceId, Target(to, "ad_copy_gpo"), name.Trim(), copyAcl, Blank(migrationTable), dryRun, cancellationToken)
            .ConfigureAwait(false);
    });

    private static string? Blank(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();

    private Task<EditResult> Run(string gpo, string? domain, string tool, Func<EditTarget, Guid, Task<EditResult>> action, CancellationToken cancellationToken) =>
        ToolRunner.RunAsync(async () =>
        {
            var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
            var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
            return await action(Target(target, tool), id).ConfigureAwait(false);
        });

    private static EditTarget Target(DomainTarget domain, string tool) => new(domain, domain.Server, tool);
}
