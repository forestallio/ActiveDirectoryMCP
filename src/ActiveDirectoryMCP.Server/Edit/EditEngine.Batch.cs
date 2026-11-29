using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>One selected change in a batch rollback. Status: RolledBack, WouldRollBack, Blocked (dry run), Skipped, Failed, NotAttempted.</summary>
public sealed record BatchRollbackItem(string ChangeId, DateTimeOffset Timestamp, string Tool, string Operation, string Target, string Status, string? RollbackChangeId, string? Note);

public sealed record BatchRollbackResult(bool DryRun, int Selected, int RolledBack, int Skipped, bool Stopped, IReadOnlyList<BatchRollbackItem> Items, string? Note);

public sealed partial class EditEngine
{
    /// <summary>Rolls back the selected changes newest first, through <see cref="RollbackAsync"/>; stops at the first failure.</summary>
    public async Task<BatchRollbackResult> RollbackManyAsync(IReadOnlyList<ChangeRecord> selected, bool dryRun, bool force, CancellationToken ct)
    {
        var plan = PlanRollback(selected, _store.Get);
        var items = new List<BatchRollbackItem>();
        var stopped = false;
        foreach (var (record, skip) in plan)
        {
            BatchRollbackItem Item(string status, string? rollbackId, string? note) =>
                new(record.ChangeId, record.Timestamp, record.Tool, record.Operation, record.TargetDn, status, rollbackId, note);

            if (stopped)
            {
                items.Add(Item("NotAttempted", null, "stopped after an earlier failure"));
                continue;
            }

            if (skip is not null)
            {
                items.Add(Item("Skipped", null, skip));
                continue;
            }

            // An earlier item of this batch can have changed this one's state (a rollback of its rollback): look again before running it.
            if (_store.Get(record.ChangeId) is { } fresh && IsRolledBack(fresh, _store.Get))
            {
                items.Add(Item("Skipped", null, $"already rolled back by {fresh.RolledBackBy}"));
                continue;
            }

            try
            {
                var result = await RollbackAsync(record.ChangeId, dryRun, force, ct).ConfigureAwait(false);
                items.Add(Item(dryRun ? "WouldRollBack" : "RolledBack", result.ChangeId, result.Note));
            }
            catch (Exception ex) when (ex is ArgumentException or AdCommandException)
            {
                if (dryRun)
                {
                    items.Add(Item("Blocked", null, ex.Message));
                    continue;
                }

                items.Add(Item("Failed", null, ex.Message));
                stopped = true;
            }
        }

        var rolledBack = items.Count(i => i.Status is "RolledBack" or "WouldRollBack");
        var note = dryRun
            ? "Dry run: each change is checked against the current state; changes that depend on earlier rollbacks in this list may show as blocked until those run."
            : stopped ? "Stopped at the first failure; the changes after it were not attempted. Fix the cause and run again with the same selection." : null;
        return new BatchRollbackResult(dryRun, plan.Count, rolledBack, items.Count(i => i.Status == "Skipped"), stopped, items, note);
    }
}
