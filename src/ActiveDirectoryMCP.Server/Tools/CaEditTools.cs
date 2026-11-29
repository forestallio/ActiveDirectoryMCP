using System.ComponentModel;
using System.Globalization;
using System.Security.AccessControl;
using System.Text.Json;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<RevocationReason>))]
public enum RevocationReason
{
    Unspecified,
    KeyCompromise,
    CaCompromise,
    AffiliationChanged,
    Superseded,
    CessationOfOperation,
    CertificateHold,
    ReleaseHold,
}

[JsonConverter(typeof(JsonStringEnumConverter<CaRight>))]
public enum CaRight
{
    ManageCA,
    ManageCertificates,
    Auditor,
    Operator,
    Read,
    Enroll,
}

[JsonConverter(typeof(JsonStringEnumConverter<CaAccessType>))]
public enum CaAccessType
{
    Allow,
    Deny,
}

/// <summary>CA-side edit tools (step B, PLAN §7.8). Registered only when Mode is ReadWrite.</summary>
[McpServerToolType]
public sealed class CaEditTools
{
    private const string DryRunText = "true: only validate and show the current state and what would change; nothing is written and nothing is recorded.";
    private const string RequestIdText = "Request ID in the CA database (ad_list_ca_requests).";
    private readonly AdContext _ad;
    private readonly EditEngine _engine;
    private readonly ICaAdministration _ca;

    public CaEditTools(AdContext ad, EditEngine engine, ICaAdministration ca)
    {
        _ad = ad;
        _engine = engine;
        _ca = ca;
    }

    [McpServerTool(Name = "ad_revoke_certificate", Title = "Revoke a certificate or release it from hold", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Revokes a certificate issued by an enterprise CA, with a CRL reason, or releases a certificate on hold (ReleaseHold). Only CertificateHold can be undone: "
        + "ad_rollback_change releases the hold (and rolling back a release puts it on hold again). Every other reason is final; the change is recorded as irreversible. "
        + "Clients see the revocation after the next CRL (ad_publish_crl).")]
    public Task<EditResult> RevokeCertificate(
        [Description(CaTools.CaText)] string? ca = null,
        [Description(RequestIdText + " Give this or serialNumber.")] int? requestId = null,
        [Description("Serial number (hex). Give this or requestId.")] string? serialNumber = null,
        [Description("CRL reason, or ReleaseHold to take a certificate off hold.")] RevocationReason reason = RevocationReason.Unspecified,
        [Description("When the revocation takes effect (ISO 8601). Default: now.")] string? effectiveDate = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (requestId is null == string.IsNullOrWhiteSpace(serialNumber))
        {
            throw new ArgumentException("Give either requestId or serialNumber.");
        }

        DateTimeOffset? effective = string.IsNullOrWhiteSpace(effectiveDate) ? null
            : DateTimeOffset.TryParse(effectiveDate, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d
            : throw new ArgumentException($"effectiveDate '{effectiveDate}' is not a date.");
        var (t, c) = await TargetAsync(ca, domain, "ad_revoke_certificate", cancellationToken).ConfigureAwait(false);
        var row = await _engine.CaRequestAsync(c, requestId, serialNumber, cancellationToken).ConfigureAwait(false);
        return await _engine.RevokeCertificateAsync(t, c, row, reason.ToString(), effective, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_approve_certificate_request", Title = "Approve a pending certificate request", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Approves (resubmits) a request that waits for CA manager approval, so the CA issues the certificate. Recorded as irreversible: an issued certificate "
        + "cannot be taken back, only revoked with ad_revoke_certificate.")]
    public Task<EditResult> ApproveCertificateRequest(
        [Description(RequestIdText)] int requestId,
        [Description(CaTools.CaText)] string? ca = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Resolve(requestId, ca, domain, approve: true, dryRun, cancellationToken);

    [McpServerTool(Name = "ad_deny_certificate_request", Title = "Deny a pending certificate request", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Denies a request that waits for CA manager approval. Recorded as irreversible: a denied request cannot be resubmitted.")]
    public Task<EditResult> DenyCertificateRequest(
        [Description(RequestIdText)] int requestId,
        [Description(CaTools.CaText)] string? ca = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => Resolve(requestId, ca, domain, approve: false, dryRun, cancellationToken);

    [McpServerTool(Name = "ad_publish_crl", Title = "Publish a CRL", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Publishes a new base CRL (or a delta CRL) of an enterprise CA to its CRL distribution points; the next update comes from the CA's CRL period. "
        + "Recorded as irreversible: a published CRL stays until the next one replaces it.")]
    public Task<EditResult> PublishCrl(
        [Description(CaTools.CaText)] string? ca = null,
        [Description("true: a delta CRL (the CA must have delta CRLs enabled).")] bool delta = false,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var (t, c) = await TargetAsync(ca, domain, "ad_publish_crl", cancellationToken).ConfigureAwait(false);
        return await _engine.PublishCrlAsync(t, c, delta, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_ca_setting", Title = "Change a CA setting", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Changes one value of an enterprise CA's configuration (what certutil -setreg changes): add or remove named flags of EditFlags, InterfaceFlags, AuditFilter "
        + "or CRLFlags (for example addFlags ['AttributeSubjectAltName2'] on EditFlags, or ['EnforceEncryptICertRequest'] on InterfaceFlags), write a value (number, "
        + "text or list of texts, for example CRLPeriodUnits 2 or CRLPeriod 'Weeks'), or delete a value. EditFlags and RequestDisposition are read from the active policy "
        + "module. The previous value is recorded and ad_rollback_change writes it back. Changes take effect when Certificate Services restarts (ad_restart_ca_service).")]
    public Task<EditResult> SetCaSetting(
        [Description("Name of the value, for example EditFlags, InterfaceFlags, AuditFilter, CRLFlags, RequestDisposition, CRLPeriodUnits, CRLPeriod, ValidityPeriodUnits, CRLPublicationURLs.")]
        string setting,
        [Description(CaTools.CaText)] string? ca = null,
        [Description("New value: a number, a text or a list of texts.")] JsonElement? value = null,
        [Description("Flags to set: names (see ad_get_ca_status) or numbers (0x hex).")] string[]? addFlags = null,
        [Description("Flags to clear: names or numbers.")] string[]? removeFlags = null,
        [Description("true: delete the value (the CA then uses its default).")] bool delete = false,
        [Description("Configuration key below the CA's key, for values outside the CA key and the policy module, for example 'ExitModules\\CertificateAuthority_MicrosoftDefault.Exit'.")]
        string? node = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var entry = (setting ?? string.Empty).Trim();
        if (entry.Length == 0 || entry.Contains('\\'))
        {
            throw new ArgumentException("setting must be a value name; give the key with node.");
        }

        var flagsGiven = addFlags is { Length: > 0 } || removeFlags is { Length: > 0 };
        var modes = (value is { ValueKind: not JsonValueKind.Null and not JsonValueKind.Undefined } ? 1 : 0) + (flagsGiven ? 1 : 0) + (delete ? 1 : 0);
        if (modes != 1)
        {
            throw new ArgumentException("Give exactly one of value, addFlags/removeFlags, or delete=true.");
        }

        var (t, c) = await TargetAsync(ca, domain, "ad_set_ca_setting", cancellationToken).ConfigureAwait(false);
        var key = node?.Trim() ?? string.Empty;
        var policySetting = string.IsNullOrWhiteSpace(node) && CaNames.IsPolicySetting(entry);
        if (policySetting)
        {
            var policy = await _ca.GetConfigEntryAsync(c.Config, "PolicyModules", "Active", cancellationToken).ConfigureAwait(false) as string
                ?? throw new ArgumentException("The CA has no active policy module.");
            key = "PolicyModules\\" + policy;
        }

        var map = CaNames.FlagsOf(entry);
        var given = flagsGiven || delete ? null : ValueOf(value!.Value);

        // The new value is computed from the current one under the edit gate (no lost update between two changes of the same flags).
        object? Compute(object? current)
        {
            if (delete)
            {
                return null;
            }

            if (!flagsGiven)
            {
                return Coerce(entry, current, given!);
            }

            if (current is null && policySetting)
            {
                throw new ArgumentException($"{entry} was not found under {key}; the policy module keeps it there, so nothing was changed.");
            }

            if (current is not null and not int and not long)
            {
                throw new ArgumentException($"{entry} is not a number, so it has no flags.");
            }

            var bits = unchecked((uint)Convert.ToInt64(current ?? 0, CultureInfo.InvariantCulture));
            foreach (var f in addFlags ?? [])
            {
                bits |= CaNames.ParseFlag(map, f);
            }

            foreach (var f in removeFlags ?? [])
            {
                bits &= ~CaNames.ParseFlag(map, f);
            }

            return unchecked((int)bits);
        }

        return await _engine.SetCaSettingAsync(t, c, key, entry, Compute, dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_set_ca_permission", Title = "Change a CA permission", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Grants (or with remove=true takes away) CA permissions of a user or group on an enterprise CA: ManageCA (CA administrator), ManageCertificates "
        + "(certificate manager / officer), Auditor, Operator, Read, Enroll; allow or deny. Writes the CA's Security value; the previous permissions are recorded and "
        + "ad_rollback_change writes them back. Takes effect when Certificate Services restarts (ad_restart_ca_service).")]
    public Task<EditResult> SetCaPermission(
        [Description("User or group: sAMAccountName, DOMAIN\\name, a well-known name such as 'Authenticated Users', or a SID.")] string trustee,
        [Description("Rights to grant or remove.")] CaRight[] rights,
        [Description(CaTools.CaText)] string? ca = null,
        [Description("Allow or Deny entry.")] CaAccessType accessType = CaAccessType.Allow,
        [Description("true: remove these rights from the trustee's entries of this access type instead of adding them.")] bool remove = false,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        if (rights is not { Length: > 0 })
        {
            throw new ArgumentException("Give at least one right.");
        }

        var (t, c) = await TargetAsync(ca, domain, "ad_set_ca_permission", cancellationToken).ConfigureAwait(false);
        var (sid, _) = await SecurityEditTools.ResolveTrusteeAsync(_ad, t.Domain, trustee, cancellationToken).ConfigureAwait(false);
        var mask = rights.Aggregate(0, (m, r) => m | (int)CaNames.Rights.First(x => x.Name == r.ToString()).Bit);
        var type = accessType == CaAccessType.Allow ? AccessControlType.Allow : AccessControlType.Deny;
        return await _engine.SetCaSettingAsync(t, c, string.Empty, "Security",
            current => ChangePermission(current as byte[] ?? throw new ArgumentException($"The CA {c.Name} has no Security value to change."), sid, mask, type, remove),
            dryRun, cancellationToken).ConfigureAwait(false);
    });

    [McpServerTool(Name = "ad_restart_ca_service", Title = "Restart Certificate Services", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Stops and starts Certificate Services (CertSvc) on the CA host over WinRM (CIM Win32_Service), so changed CA settings and permissions take effect. "
        + "The CA issues no certificates while it restarts. Recorded as irreversible (there is nothing to undo).")]
    public Task<EditResult> RestartCaService(
        [Description(CaTools.CaText)] string? ca = null,
        [Description(PkiTools.DomainText)] string? domain = null,
        [Description(DryRunText)] bool dryRun = false,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var (t, c) = await TargetAsync(ca, domain, "ad_restart_ca_service", cancellationToken).ConfigureAwait(false);
        return await _engine.RestartCaServiceAsync(t, c, dryRun, cancellationToken).ConfigureAwait(false);
    });

    /// <summary>The CA security descriptor with the rights added to or removed from the trustee's allow or deny entry.</summary>
    internal static byte[] ChangePermission(byte[] current, System.Security.Principal.SecurityIdentifier sid, int mask, AccessControlType type, bool remove)
    {
        CommonSecurityDescriptor sd;
        try
        {
            sd = new CommonSecurityDescriptor(false, false, new RawSecurityDescriptor(current, 0));
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            throw new ArgumentException($"The CA's security descriptor cannot be edited: {ex.Message}");
        }

        sd.DiscretionaryAcl ??= new DiscretionaryAcl(false, false, 0);
        if (remove)
        {
            sd.DiscretionaryAcl.RemoveAccess(type, sid, mask, InheritanceFlags.None, PropagationFlags.None);
        }
        else
        {
            sd.DiscretionaryAcl.AddAccess(type, sid, mask, InheritanceFlags.None, PropagationFlags.None);
        }

        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    /// <summary>
    /// The given value in the type of the current one, so a number stays a number (REG_DWORD) and a list stays a list (REG_MULTI_SZ). An absent value
    /// takes the type of the input.
    /// </summary>
    internal static object Coerce(string entry, object? current, object value) => (current, value) switch
    {
        (null, _) => value,
        (int or long, int) => value,
        (int or long, string s) when int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) => n,
        (int or long, _) => throw new ArgumentException($"{entry} is a number; give a number."),
        (string, string) => value,
        (string, _) => throw new ArgumentException($"{entry} is a text; give a text."),
        (byte[], _) => throw new ArgumentException($"{entry} is a binary value and cannot be set here."),
        (IEnumerable<object?>, string s) => new[] { s },
        (IEnumerable<object?>, string[]) => value,
        (IEnumerable<object?>, _) => throw new ArgumentException($"{entry} is a list of texts; give a text or a list of texts."),
        _ => value,
    };

    internal static object ValueOf(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Number when value.TryGetInt32(out var i) => i,
        JsonValueKind.Number when value.TryGetUInt32(out var u) => unchecked((int)u),
        JsonValueKind.String => value.GetString()!,
        JsonValueKind.Array when value.EnumerateArray().All(e => e.ValueKind == JsonValueKind.String) => value.EnumerateArray().Select(e => e.GetString()!).ToArray(),
        _ => throw new ArgumentException("value must be a 32-bit number, a text or a list of texts."),
    };

    private Task<EditResult> Resolve(int requestId, string? ca, string? domain, bool approve, bool dryRun, CancellationToken ct) =>
        ToolRunner.RunAsync(async () =>
        {
            var (t, c) = await TargetAsync(ca, domain, approve ? "ad_approve_certificate_request" : "ad_deny_certificate_request", ct).ConfigureAwait(false);
            var row = await _engine.CaRequestAsync(c, requestId, null, ct).ConfigureAwait(false);
            return await _engine.ResolveCertificateRequestAsync(t, c, row, approve, dryRun, ct).ConfigureAwait(false);
        });

    private async Task<(EditTarget Target, CaTarget Ca)> TargetAsync(string? ca, string? domain, string tool, CancellationToken ct)
    {
        var target = await _ad.Domains.ResolveAsync(domain, ct).ConfigureAwait(false);
        var c = await CaTools.ResolveCaAsync(_ad, target, ca, ct).ConfigureAwait(false);
        return (new EditTarget(target, target.Server, tool), c);
    }
}
