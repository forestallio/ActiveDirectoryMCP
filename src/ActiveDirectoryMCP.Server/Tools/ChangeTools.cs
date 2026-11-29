using System.ComponentModel;
using System.Text.Json;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[McpServerToolType]
public sealed class ChangeTools
{
    private readonly AdContext _ad;
    private readonly EditEngine _engine;

    public ChangeTools(AdContext ad, EditEngine engine)
    {
        _ad = ad;
        _engine = engine;
    }

    [McpServerTool(Name = "ad_rollback_change", Title = "Roll back a change", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Undoes a change made by this server, using the recorded before values: attributes are written back, created objects deleted, deleted objects restored, moves, "
        + "renames, membership and account-state changes reversed. If the object changed since (its current state differs from the recorded after state), nothing is done and the "
        + "differences are returned, unless force=true. Password resets and unlocks cannot be rolled back. The rollback is itself recorded and can be rolled back.")]
    public Task<EditResult> RollbackChange(
        [Description("changeId from an edit result or from ad_list_changes.")] string changeId,
        [Description("true: only check and show what would be done.")] bool dryRun = false,
        [Description("Roll back even if the object changed since the change, or if it was already rolled back.")] bool force = false,
        CancellationToken cancellationToken = default) =>
        ToolRunner.RunAsync(() => _engine.RollbackAsync(changeId, dryRun, force, cancellationToken));

    [McpServerTool(Name = "ad_rollback_changes", Title = "Roll back several changes", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Rolls back several recorded changes, newest first, each as ad_rollback_change would: a list of changeIds, every change since a time, or every change of a "
        + "server session (session=current: this server process). Changes already rolled back, and change + rollback pairs that are both selected, are skipped; "
        + "changes that cannot be rolled back are reported. Stops at the first failure. Use dryRun=true first to see the plan.")]
    public Task<BatchRollbackResult> RollbackChanges(
        [Description("changeIds to roll back (order does not matter; they run newest first).")] string[]? changeIds = null,
        [Description("Roll back every change at or after this time (ISO 8601, for example 2026-11-29T10:00:00Z).")] string? since = null,
        [Description("'current' for this server process, or a session value from ad_list_changes.")] string? session = null,
        [Description("true: only check each change and show the plan.")] bool dryRun = false,
        [Description("Roll back changes even if the object changed after them.")] bool force = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        IReadOnlyList<ChangeRecord> selected;
        if (changeIds is { Length: > 0 })
        {
            selected = changeIds.Select(id => _engine.Store.Get(id.Trim()) ?? throw new ArgumentException($"Change '{id}' was not found in {_engine.Store.Folder}.")).ToList();
        }
        else if (!string.IsNullOrWhiteSpace(since) || !string.IsNullOrWhiteSpace(session))
        {
            DateTimeOffset? from = null;
            if (!string.IsNullOrWhiteSpace(since))
            {
                from = DateTimeOffset.TryParse(since, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var parsed)
                    ? parsed
                    : throw new ArgumentException($"since '{since}' is not an ISO 8601 date and time.");
            }

            var sessionId = SessionId(session);
            selected = _engine.Store.List()
                .Where(r => from is null || r.Timestamp >= from)
                .Where(r => sessionId is null || string.Equals(r.Session, sessionId, StringComparison.OrdinalIgnoreCase))
                .ToList();
        }
        else
        {
            throw new ArgumentException("Select the changes: give changeIds, since or session.");
        }

        return await _engine.RollbackManyAsync(selected, dryRun, force, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_list_changes", Title = "List recorded changes", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Lists the changes made through this server on this machine, newest first, with operation, target, whether they can be rolled back and whether they were. "
        + "Full before/after values: resource admcp://changes/{changeId}. Results come page by page.")]
    public Task<ListResult<AdRecord>> ListChanges(
        [Description("Only changes whose target distinguished name contains this text, or whose target objectGUID is this value.")] string? target = null,
        [Description("Only changes of one server session: 'current' for this server process, or a session value from an earlier listing.")] string? session = null,
        [Description("Items per page (default 50).")] int? pageSize = null,
        [Description("nextCursor from a previous call. When set, the other parameters are ignored.")] string? cursor = null) => ToolRunner.RunAsync(() =>
    {
        if (!string.IsNullOrWhiteSpace(cursor))
        {
            return Task.FromResult(_ad.Continue<AdRecord>(cursor));
        }

        var sessionId = SessionId(session);
        var rows = _engine.Store.List()
            .Where(r => sessionId is null || string.Equals(r.Session, sessionId, StringComparison.OrdinalIgnoreCase))
            .Where(r => string.IsNullOrWhiteSpace(target)
                || r.TargetDn.Contains(target, StringComparison.OrdinalIgnoreCase)
                || (Guid.TryParse(target, out var g) && r.TargetGuid == g))
            .Select(r => new AdRecord
            {
                ["changeId"] = r.ChangeId,
                ["timestamp"] = r.Timestamp,
                ["user"] = r.User,
                ["tool"] = r.Tool,
                ["operation"] = r.Operation,
                ["target"] = r.TargetDn,
                ["targetGuid"] = r.TargetGuid,
                ["domain"] = r.Domain,
                ["reversible"] = r.Reversible,
                ["rolledBackBy"] = r.RolledBackBy,
                ["rollbackOf"] = r.RollbackOf,
                ["session"] = r.Session,
            })
            .ToList();
        return Task.FromResult(_ad.Paginate<AdRecord>(rows, pageSize, string.Empty, $"Change log: {_engine.Store.Folder}. This server session: {_engine.Session}."));
    });

    private string? SessionId(string? session) =>
        string.IsNullOrWhiteSpace(session) ? null : string.Equals(session.Trim(), "current", StringComparison.OrdinalIgnoreCase) ? _engine.Session : session.Trim();
}

[McpServerResourceType]
public sealed class ChangeResources
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly ChangeStore _store;

    public ChangeResources(ChangeStore store) => _store = store;

    [McpServerResource(UriTemplate = "admcp://changes/{changeId}", Name = "change", Title = "Recorded change", MimeType = "application/json")]
    [Description("One recorded change with its typed before and after values and rollback details.")]
    public string GetChange(string changeId) =>
        JsonSerializer.Serialize(_store.Get(changeId) ?? throw new McpException($"Change '{changeId}' was not found."), Json);
}
