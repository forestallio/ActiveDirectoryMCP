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
        + "value on clients, Remove takes the value out of the GPO (not configured). HKLM keys are Computer Configuration, HKCU keys User Configuration. Security settings, "
        + "audit policy, scripts and preferences are not supported. A backup is taken first." + Recorded)]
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
    [Description("Restores an existing GPO's settings and permissions from a backup (Restore-GPO); links are not changed. Backup IDs come from ad_backup_gpo or from the "
        + "backupId in the change records of GPO edits. The current state is backed up first, so ad_rollback_change can undo the restore." + Recorded)]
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

    private Task<EditResult> Run(string gpo, string? domain, string tool, Func<EditTarget, Guid, Task<EditResult>> action, CancellationToken cancellationToken) =>
        ToolRunner.RunAsync(async () =>
        {
            var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
            var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
            return await action(Target(target, tool), id).ConfigureAwait(false);
        });

    private static EditTarget Target(DomainTarget domain, string tool) => new(domain, domain.Server, tool);
}
