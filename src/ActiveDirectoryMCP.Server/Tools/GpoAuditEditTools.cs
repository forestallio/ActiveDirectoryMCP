using System.ComponentModel;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<GpoAuditChoice>))]
public enum GpoAuditChoice
{
    NotConfigured,
    NoAuditing,
    Success,
    Failure,
    SuccessAndFailure,
}

/// <summary>Advanced Audit Policy of a GPO (audit.csv; PLAN §2 #30, B2). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class GpoAuditEditTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private const string DryRunText = "true: only validate and show the current and intended state; nothing is written and nothing is recorded.";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;

    public GpoAuditEditTools(AdContext ad, EditEngine engine)
    {
        _ad = ad;
        _engine = engine;
    }

    [McpServerTool(Name = "ad_set_gpo_audit_policy", Title = "Change an advanced audit policy subcategory in a GPO", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Sets one Advanced Audit Policy subcategory of a GPO (Security Settings > Advanced Audit Policy Configuration > Audit Policies), for example Logon, "
        + "Process Creation or Directory Service Changes: NoAuditing, Success, Failure, SuccessAndFailure, or NotConfigured to take it out of the GPO. Computers apply "
        + "subcategories instead of the legacy audit policy ([Event Audit], ad_set_gpo_security_policy) unless the security option 'Audit: Force audit policy "
        + "subcategory settings to override audit policy category settings' (MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\SCENoApplyLegacyAuditPolicy) is "
        + "disabled. ad_get_gpo_audit_policy with includeNotConfigured=true lists the subcategories. A backup of the GPO is taken first. The change is recorded "
        + "(changeId in the result) and can be undone with ad_rollback_change.")]
    public Task<EditResult> SetGpoAuditPolicy(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Subcategory: its name as Windows shows it ('Logon', 'Process Creation'), as GPMC shows it ('Audit Logon') or its GUID.")] string subcategory,
        [Description("The setting, or NotConfigured.")] GpoAuditChoice setting,
        [Description(DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var sub = AuditSubcategories.Find(subcategory);
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false));
        AuditSetting? value = setting switch
        {
            GpoAuditChoice.NotConfigured => null,
            GpoAuditChoice.NoAuditing => AuditSetting.NoAuditing,
            GpoAuditChoice.Success => AuditSetting.Success,
            GpoAuditChoice.Failure => AuditSetting.Failure,
            _ => AuditSetting.SuccessAndFailure,
        };
        return await _engine.SetGpoAuditAsync(new EditTarget(target, target.Server, "ad_set_gpo_audit_policy"), id, sub, value, dryRun, cancellationToken).ConfigureAwait(false);
    });
}
