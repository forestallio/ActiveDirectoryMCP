using System.Globalization;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Core.Security;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>An enterprise CA: configuration string (host\name), host, name and the objectGUID of its Enrollment Services object.</summary>
public sealed record CaTarget(string Config, string Host, string Name, Guid ObjectGuid);

/// <summary>
/// AD CS, CA side (PLAN §2 #26, §7.8) through <see cref="ICaAdministration"/>. Rollback follows the "honest" model the user chose: only a hold can be
/// released (and a release undone); other revocations, approvals, denials, CRL publications and restarts are recorded as irreversible; CA settings
/// and permissions roll back to their previous value.
/// </summary>
public sealed partial class EditEngine
{
    internal static readonly string[] RequestColumns =
    [
        "RequestID", "Request.Disposition", "Request.DispositionMessage", "Request.StatusCode", "Request.SubmittedWhen", "Request.ResolvedWhen",
        "Request.RequesterName", "Request.CallerName", "Request.RevokedWhen", "Request.RevokedEffectiveWhen", "Request.RevokedReason", "CertificateTemplate",
        "SerialNumber", "CommonName", "DistinguishedName", "NotBefore", "NotAfter", "CertificateHash",
    ];

    private const string RestartNote = " It takes effect when Certificate Services restarts (ad_restart_ca_service).";

    public Task<EditResult> RevokeCertificateAsync(EditTarget t, CaTarget ca, AdRecord row, string reason, DateTimeOffset? effective, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var id = RequestId(row);
            var serial = row.GetString("SerialNumber") ?? throw new ArgumentException($"Request {id} has no certificate.");
            var status = CaNames.Disposition(row.GetInt64("Request.Disposition"));
            var onHold = row.GetInt64("Request.Disposition") == 21 && row.GetInt64("Request.RevokedReason") == CaNames.CertificateHold;
            string operation;
            int code;
            string? irreversible = null;
            if (string.Equals(reason, "ReleaseHold", StringComparison.OrdinalIgnoreCase))
            {
                if (!onHold)
                {
                    throw new ArgumentException($"Request {id} is not on hold ({status}{(row.GetInt64("Request.RevokedReason") is { } r ? ", reason " + CaNames.Reason(r) : string.Empty)}); only a certificate on hold can be released.");
                }

                operation = ChangeOperations.CaReleaseHold;
                code = CaNames.ReleaseHold;
            }
            else
            {
                code = CaNames.ReasonCodes.TryGetValue(reason, out var c) ? c : throw new ArgumentException($"Unknown revocation reason '{reason}'.");
                if (row.GetInt64("Request.Disposition") != 20 && !onHold)
                {
                    throw new ArgumentException($"Request {id} is {status}; only an issued certificate, or one on hold, can be revoked.");
                }

                if (onHold && code == CaNames.CertificateHold)
                {
                    throw new ArgumentException($"The certificate of request {id} is already on hold.");
                }

                operation = ChangeOperations.CaRevoke;
                irreversible = code == CaNames.CertificateHold ? null : $"A revocation for {reason} is final: the CA releases only certificates on hold (CertificateHold).";
            }

            var label = RequestLabel(ca, id, serial);
            var before = RequestSnapshot(row);
            var what = operation == ChangeOperations.CaReleaseHold ? $"release the certificate of request {id} from hold" : $"revoke the certificate of request {id} ({reason})";
            if (dryRun)
            {
                return new EditResult(null, true, operation, label, ca.ObjectGuid, Display(before), null, irreversible is null,
                    $"Would {what} on {ca.Name}." + (irreversible is null ? string.Empty : " " + irreversible), t.Server, null);
            }

            await _ca.RevokeAsync(ca.Config, serial, code, effective, ct).ConfigureAwait(false);
            var after = RequestSnapshot(await CaRequestAsync(ca, id, null, ct).ConfigureAwait(false));
            var details = CaDetails(ca);
            details["requestId"] = id;
            details["serialNumber"] = serial;
            details["reason"] = reason;
            var record = Save(t, operation, ca.ObjectGuid, label, "certificate", before, after, details, irreversible is null, irreversible);
            return new EditResult(record.ChangeId, false, operation, label, ca.ObjectGuid, Display(before), Display(after), irreversible is null,
                $"Done: {what}. Clients see it after the next CRL (ad_publish_crl publishes one now)." + (irreversible is null ? string.Empty : " " + irreversible), t.Server, null);
        }, ct);

    /// <summary>Approves (resubmits) or denies a pending request. Both are irreversible.</summary>
    public Task<EditResult> ResolveCertificateRequestAsync(EditTarget t, CaTarget ca, AdRecord row, bool approve, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var id = RequestId(row);
            if (row.GetInt64("Request.Disposition") != 9)
            {
                throw new ArgumentException($"Request {id} is {CaNames.Disposition(row.GetInt64("Request.Disposition"))}, not pending.");
            }

            var operation = approve ? ChangeOperations.CaApprove : ChangeOperations.CaDeny;
            var reason = approve
                ? "An issued certificate cannot be taken back; revoke it with ad_revoke_certificate if needed."
                : "A denied request cannot be resubmitted; the requester has to enroll again.";
            var label = RequestLabel(ca, id, null);
            var before = RequestSnapshot(row);
            if (dryRun)
            {
                return new EditResult(null, true, operation, label, ca.ObjectGuid, Display(before), null, false,
                    $"Would {(approve ? "approve" : "deny")} request {id} ({row.GetString("Request.RequesterName")}, {row.GetString("CertificateTemplate")}) on {ca.Name}. {reason}", t.Server, null);
            }

            string outcome;
            if (approve)
            {
                var disposition = await _ca.ResubmitAsync(ca.Config, id, ct).ConfigureAwait(false);
                outcome = disposition switch
                {
                    3 => "issued",
                    4 => "issued out of band",
                    5 => "still pending (the policy module kept it under submission)",
                    2 => "denied by the policy module",
                    6 => "revoked",
                    _ => $"failed (disposition {disposition})",
                };
            }
            else
            {
                await _ca.DenyAsync(ca.Config, id, ct).ConfigureAwait(false);
                outcome = "denied";
            }

            var current = await CaRequestAsync(ca, id, null, ct).ConfigureAwait(false);
            var after = RequestSnapshot(current);
            var details = CaDetails(ca);
            details["requestId"] = id;
            var record = Save(t, operation, ca.ObjectGuid, label, "certificateRequest", before, after, details, false, reason);
            var serial = current.GetString("SerialNumber");
            return new EditResult(record.ChangeId, false, operation, label, ca.ObjectGuid, Display(before), Display(after), false,
                $"Request {id}: {outcome}{(serial is null ? string.Empty : $", serial number {serial}")}. {reason}", t.Server, null);
        }, ct);

    public Task<EditResult> PublishCrlAsync(EditTarget t, CaTarget ca, bool delta, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            const string reason = "A published CRL stays published until the next one replaces it.";
            var kind = delta ? "delta" : "base";
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.CaPublishCrl, ca.Config, ca.ObjectGuid, new AdRecord(), null, false,
                    $"Would publish a {kind} CRL on {ca.Name}, with the next update from the CA's CRL period.", t.Server, null);
            }

            await _ca.PublishCrlAsync(ca.Config, delta, ct).ConfigureAwait(false);
            var after = new JsonObject { ["published"] = TypedValue.Encode(kind) };
            var details = CaDetails(ca);
            details["delta"] = delta;
            var record = Save(t, ChangeOperations.CaPublishCrl, ca.ObjectGuid, ca.Config, "crl", [], after, details, false, reason);
            return new EditResult(record.ChangeId, false, ChangeOperations.CaPublishCrl, ca.Config, ca.ObjectGuid, new AdRecord(), Display(after), false,
                $"Published a {kind} CRL on {ca.Name}. {reason}", t.Server, null);
        }, ct);

    /// <summary>
    /// Writes one value of the CA's configuration (null deletes it); the previous value is recorded for the rollback. <paramref name="compute"/> gets the
    /// current value and returns the new one; it runs under the edit gate, so two flag changes at once cannot lose one another.
    /// </summary>
    public Task<EditResult> SetCaSettingAsync(EditTarget t, CaTarget ca, string node, string entry, Func<object?, object?> compute, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            var label = $"{ca.Config}: {(node.Length == 0 ? string.Empty : node + "\\")}{entry}";
            var current = await _ca.GetConfigEntryAsync(ca.Config, node, entry, ct).ConfigureAwait(false);
            var value = compute(current);
            var before = new JsonObject { ["value"] = TypedValue.Encode(current) };
            var intended = new JsonObject { ["value"] = TypedValue.Encode(value) };
            if (string.Equals(TypedValue.Canonical(before["value"]), TypedValue.Canonical(intended["value"]), StringComparison.Ordinal))
            {
                throw new ArgumentException($"{label} already has that value; nothing to change.");
            }

            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.CaSetting, label, ca.ObjectGuid, CaValueDisplay(entry, current), CaValueDisplay(entry, value), true,
                    $"Would {(value is null ? "delete" : "set")} {label}." + RestartNote, t.Server, null);
            }

            await _ca.SetConfigEntryAsync(ca.Config, node, entry, value, ct).ConfigureAwait(false);
            var written = await _ca.GetConfigEntryAsync(ca.Config, node, entry, ct).ConfigureAwait(false);
            var after = new JsonObject { ["value"] = TypedValue.Encode(written) };
            var details = CaDetails(ca);
            details["node"] = node;
            details["entry"] = entry;
            var record = Save(t, ChangeOperations.CaSetting, ca.ObjectGuid, label, "caSetting", before, after, details, true, null);
            return new EditResult(record.ChangeId, false, ChangeOperations.CaSetting, label, ca.ObjectGuid, CaValueDisplay(entry, current), CaValueDisplay(entry, written), true,
                $"{(value is null ? "Deleted" : "Set")} {label}." + RestartNote, t.Server, null);
        }, ct);

    /// <summary>Stops and starts Certificate Services on the CA host (CIM Win32_Service over WinRM).</summary>
    public Task<EditResult> RestartCaServiceAsync(EditTarget t, CaTarget ca, bool dryRun, CancellationToken ct) =>
        Serialized(t, async ct =>
        {
            const string reason = "A restart has nothing to undo.";
            var state = await CaServiceStateAsync(ca.Host, ct).ConfigureAwait(false);
            var before = new JsonObject { ["state"] = TypedValue.Encode(state) };
            if (dryRun)
            {
                return new EditResult(null, true, ChangeOperations.CaRestart, ca.Config, ca.ObjectGuid, Display(before), null, false,
                    $"Would {(state == "Running" ? "stop and start" : "start")} Certificate Services (CertSvc) on {ca.Host}; the CA issues no certificates meanwhile.", t.Server, null);
            }

            Exception? failure = null;
            if (state != "Stopped")
            {
                await CaServiceMethodAsync(ca.Host, "StopService", ct).ConfigureAwait(false);
                try
                {
                    await WaitForCaServiceAsync(ca.Host, "Stopped", ct).ConfigureAwait(false);
                }
                catch (AdCommandException ex)
                {
                    failure = ex;
                }
            }

            // Once a stop was sent, a start is always attempted, so a failed wait does not leave the CA down.
            string final;
            try
            {
                await CaServiceMethodAsync(ca.Host, "StartService", ct).ConfigureAwait(false);
                final = await WaitForCaServiceAsync(ca.Host, "Running", ct).ConfigureAwait(false);
                await WaitForCaAnswerAsync(ca, ct).ConfigureAwait(false);
            }
            catch (AdCommandException ex)
            {
                failure ??= ex;
                final = await TryCaServiceStateAsync(ca.Host).ConfigureAwait(false);
            }

            var after = new JsonObject { ["state"] = TypedValue.Encode(final) };
            var record = Save(t, ChangeOperations.CaRestart, ca.ObjectGuid, ca.Config, "service", before, after, CaDetails(ca), false, reason);
            if (failure is not null)
            {
                throw new AdCommandException(failure is AdCommandException a ? a.Kind : AdErrorKind.Other, AdCmdlets.InvokeCimMethod,
                    $"{failure.Message} Certificate Services on {ca.Host} is now {final}; the restart was recorded as change {record.ChangeId}.", failure);
            }

            return new EditResult(record.ChangeId, false, ChangeOperations.CaRestart, ca.Config, ca.ObjectGuid, Display(before), Display(after), false,
                $"Restarted Certificate Services on {ca.Host} ({final}).", t.Server, null);
        }, ct);

    private async Task<string> TryCaServiceStateAsync(string host)
    {
        try
        {
            return await CaServiceStateAsync(host, CancellationToken.None).ConfigureAwait(false);
        }
        catch (AdCommandException)
        {
            return "Unknown";
        }
    }

    /// <summary>State of CertSvc on the CA host (Running, Stopped, ...).</summary>
    internal async Task<string> CaServiceStateAsync(string host, CancellationToken ct)
    {
        var rows = await _ad.RunAsync(CertSvcQuery(host), ct).ConfigureAwait(false);
        return rows.Count == 1 ? rows[0].GetString("State") ?? "Unknown"
            : throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.GetCimInstance, $"Certificate Services (CertSvc) was not found on {host}.");
    }

    internal async Task<AdRecord> CaRequestAsync(CaTarget ca, int? requestId, string? serialNumber, CancellationToken ct)
    {
        var restriction = requestId is { } id
            ? new CaRestriction("RequestID", CaSeek.Equal, id)
            : new CaRestriction("SerialNumber", CaSeek.Equal, NormalizeSerial(serialNumber ?? throw new ArgumentException("Give requestId or serialNumber.")));
        var rows = await _ca.QueryAsync(ca.Config, RequestColumns, [restriction], 2, ct).ConfigureAwait(false);
        return rows.Rows.FirstOrDefault() ?? throw new AdCommandException(AdErrorKind.NotFound, "certadm:ICertView2",
            $"No request {(requestId is { } r ? r.ToString(CultureInfo.InvariantCulture) : "with serial number " + serialNumber)} in the database of {ca.Name}.");
    }

    /// <summary>Lower-case hex as the CA stores it; spaces, colons and dashes are dropped, and a 0x prefix. Anything else is refused.</summary>
    internal static string NormalizeSerial(string serial)
    {
        var s = new string((serial ?? string.Empty).Where(c => !char.IsWhiteSpace(c) && c is not (':' or '-')).ToArray());
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            s = s[2..];
        }

        return s.Length > 0 && s.All(char.IsAsciiHexDigit) ? s.ToLowerInvariant() : throw new ArgumentException($"'{serial}' is not a serial number (hex).");
    }

    private async Task<IReadOnlyList<string>> CheckCaAsync(ChangeRecord record, CancellationToken ct)
    {
        var problems = new List<string>();
        var ca = CaFromRecord(record);
        switch (record.Operation)
        {
            case ChangeOperations.CaRevoke:
            case ChangeOperations.CaReleaseHold:
                var row = await CaRequestAsync(ca, record.Details["requestId"]!.GetValue<int>(), null, ct).ConfigureAwait(false);
                var disposition = row.GetInt64("Request.Disposition");
                var onHold = disposition == 21 && row.GetInt64("Request.RevokedReason") == CaNames.CertificateHold;
                if (record.Operation == ChangeOperations.CaRevoke && !onHold)
                {
                    problems.Add($"the certificate is no longer on hold ({CaNames.Disposition(disposition)}, reason {CaNames.Reason(row.GetInt64("Request.RevokedReason")) ?? "none"})");
                }
                else if (record.Operation == ChangeOperations.CaReleaseHold && disposition != 20)
                {
                    problems.Add($"the certificate is now {CaNames.Disposition(disposition)}");
                }

                break;
            case ChangeOperations.CaSetting:
                var now = await _ca.GetConfigEntryAsync(ca.Config, record.Details["node"]!.GetValue<string>(), record.Details["entry"]!.GetValue<string>(), ct).ConfigureAwait(false);
                var expected = TypedValue.Canonical(record.After["value"]);
                var actual = TypedValue.Canonical(TypedValue.Encode(now));
                if (!string.Equals(expected, actual, StringComparison.Ordinal))
                {
                    problems.Add($"the value is now {actual}, the change left {expected}");
                }

                break;
        }

        return problems;
    }

    private Task<EditResult> RollbackCaAsync(EditTarget t, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var ca = CaFromRecord(record);
        return record.Operation switch
        {
            ChangeOperations.CaSetting => SetCaSettingAsync(t, ca, record.Details["node"]!.GetValue<string>(), record.Details["entry"]!.GetValue<string>(),
                _ => TypedValue.Decode(record.Before["value"]), dryRun, ct),
            _ => RollbackRevocationAsync(t, ca, record, dryRun, ct),
        };
    }

    private async Task<EditResult> RollbackRevocationAsync(EditTarget t, CaTarget ca, ChangeRecord record, bool dryRun, CancellationToken ct)
    {
        var row = await CaRequestAsync(ca, record.Details["requestId"]!.GetValue<int>(), null, ct).ConfigureAwait(false);
        // Putting a released certificate back on hold keeps the hold's original effective date.
        DateTimeOffset? effective = TypedValue.Decode(record.Before["revokedEffective"]) is DateTime d ? new DateTimeOffset(DateTime.SpecifyKind(d, DateTimeKind.Utc)) : null;
        return record.Operation == ChangeOperations.CaRevoke
            ? await RevokeCertificateAsync(t, ca, row, "ReleaseHold", null, dryRun, ct).ConfigureAwait(false)
            : await RevokeCertificateAsync(t, ca, row, "CertificateHold", effective, dryRun, ct).ConfigureAwait(false);
    }

    private static CaTarget CaFromRecord(ChangeRecord record) => new(
        record.Details["config"]!.GetValue<string>(),
        record.Details["host"]!.GetValue<string>(),
        record.Details["caName"]!.GetValue<string>(),
        record.TargetGuid);

    private static JsonObject CaDetails(CaTarget ca) => new() { ["config"] = ca.Config, ["host"] = ca.Host, ["caName"] = ca.Name };

    private static int RequestId(AdRecord row) => (int)(row.GetInt64("RequestID") ?? throw new ArgumentException("The row has no RequestID."));

    private static string RequestLabel(CaTarget ca, int id, string? serial) => $"{ca.Config}: request {id}{(serial is null ? string.Empty : $" (serial {serial})")}";

    private static JsonObject RequestSnapshot(AdRecord row) => new()
    {
        ["status"] = TypedValue.Encode(CaNames.Disposition(row.GetInt64("Request.Disposition"))),
        ["disposition"] = TypedValue.Encode(row.GetInt64("Request.Disposition")),
        ["revocationReason"] = TypedValue.Encode(CaNames.Reason(row.GetInt64("Request.RevokedReason"))),
        ["revokedWhen"] = TypedValue.Encode(row.GetValueOrDefault("Request.RevokedWhen")),
        ["revokedEffective"] = TypedValue.Encode(row.GetValueOrDefault("Request.RevokedEffectiveWhen")),
        ["serialNumber"] = TypedValue.Encode(row.GetString("SerialNumber")),
    };

    /// <summary>A CA value for results; the Security value as permissions instead of bytes.</summary>
    private static AdRecord CaValueDisplay(string entry, object? value) =>
        string.Equals(entry, "Security", StringComparison.OrdinalIgnoreCase) && value is byte[] sd
            ? new AdRecord { ["permissions"] = CaNames.Permissions(sd, AclParser.TryTranslate) }
            : new AdRecord
            {
                ["value"] = value is byte[] bytes ? Convert.ToBase64String(bytes) : value,
                ["flags"] = CaNames.FlagsOf(entry) is { } map && value is int or long ? TemplateFlags.Decode(Convert.ToInt64(value, CultureInfo.InvariantCulture), map).Select(f => (object?)f).ToList() : null,
            };

    internal static AdCommand CertSvcQuery(string host) =>
        AdCommand.Create(AdCmdlets.GetCimInstance).With("ComputerName", host).With("ClassName", "Win32_Service").With("Filter", "Name='CertSvc'");

    private async Task CaServiceMethodAsync(string host, string method, CancellationToken ct)
    {
        var result = await _ad.Executor.InvokeForEachAsync(
            CertSvcQuery(host),
            _ => true,
            AdCommand.Create(AdCmdlets.InvokeCimMethod).With("MethodName", method).Writes(),
            "InputObject",
            ct).ConfigureAwait(false);
        if (result.Matched != 1)
        {
            throw new AdCommandException(AdErrorKind.NotFound, AdCmdlets.InvokeCimMethod, $"Certificate Services (CertSvc) was not found on {host}.");
        }

        // Win32_Service methods report failure in ReturnValue, not as an error (2 = access denied, 10 = already running, ...).
        var code = result.Output.Select(o => o.GetInt64("ReturnValue")).FirstOrDefault(v => v is not null) ?? 0;
        if (code is not 0 and not 10)
        {
            throw new AdCommandException(code == 2 ? AdErrorKind.AccessDenied : AdErrorKind.Other, AdCmdlets.InvokeCimMethod,
                $"Win32_Service.{method} on {host} returned {code}{(code == 2 ? " (access denied)" : string.Empty)}.");
        }
    }

    /// <summary>The service reports Running before the CA accepts DCOM calls; wait until it answers (lab: a few seconds).</summary>
    private async Task WaitForCaAnswerAsync(CaTarget ca, CancellationToken ct)
    {
        for (var i = 0; ; i++)
        {
            try
            {
                await _ca.GetMyRolesAsync(ca.Config, ct).ConfigureAwait(false);
                return;
            }
            catch (AdCommandException ex) when (ex.Kind == AdErrorKind.Transient && i < 30)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), _time, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task<string> WaitForCaServiceAsync(string host, string wanted, CancellationToken ct)
    {
        var state = string.Empty;
        for (var i = 0; i < 45; i++)
        {
            state = await CaServiceStateAsync(host, ct).ConfigureAwait(false);
            if (state == wanted)
            {
                return state;
            }

            await Task.Delay(TimeSpan.FromSeconds(2), _time, ct).ConfigureAwait(false);
        }

        throw new AdCommandException(AdErrorKind.Timeout, AdCmdlets.GetCimInstance, $"Certificate Services on {host} is {state}, not {wanted}, after 90 seconds.");
    }
}
