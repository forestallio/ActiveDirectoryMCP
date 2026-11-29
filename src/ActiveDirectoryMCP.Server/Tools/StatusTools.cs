using System.ComponentModel;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

public sealed record ReplicationStatusResult(string Domain, IReadOnlyList<AdRecord> Partners, IReadOnlyList<AdRecord> Failures, string Server, string? Note);

public sealed record LastLogonResult(string Target, IReadOnlyList<AdRecord> DomainControllers, DateTimeOffset? LastLogon, string? LastLogonDc, DateTimeOffset? LastLogonTimestamp, string? Note);

public sealed record LapsPasswordResult(string Computer, IReadOnlyList<AdRecord> Passwords, string Server, string? Note);

/// <summary>Replication state, per-DC logon data and LAPS passwords: data only, no interpretation.</summary>
[McpServerToolType]
public sealed class StatusTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;

    public StatusTools(AdContext ad) => _ad = ad;

    [McpServerTool(Name = "ad_get_replication_status", Title = "Replication status of the domain controllers", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the inbound replication partners of every domain controller in a domain (Get-ADReplicationPartnerMetadata: last attempt, last success, last result "
        + "with its message, consecutive failures) and the recorded replication failures (Get-ADReplicationFailure: failure count, first failure time, last error). "
        + "Only the domain partition unless allPartitions is true. Every domain controller must be reachable on AD Web Services.")]
    public Task<ReplicationStatusResult> GetReplicationStatus(
        [Description("Include every partition (configuration, schema, DNS zones), not only the domain partition.")] bool allPartitions = false,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var partnerCommand = AdCommand.Create(AdCmdlets.GetADReplicationPartnerMetadata)
            .With("Target", target.DnsName).With("Scope", "Domain").With("EnumerationServer", target.Server);
        if (allPartitions)
        {
            partnerCommand.With("Partition", "*");
        }

        var partners = (await _ad.RunAsync(partnerCommand, cancellationToken).ConfigureAwait(false))
            .Select(p => new AdRecord
            {
                ["server"] = p.GetString("Server"),
                ["partner"] = ServerName(p.GetString("Partner")),
                ["partition"] = p.GetString("Partition"),
                ["partnerType"] = p.GetString("PartnerType"),
                ["lastReplicationAttempt"] = p.TryGetValue("LastReplicationAttempt", out var a) ? a : null,
                ["lastReplicationSuccess"] = p.TryGetValue("LastReplicationSuccess", out var s) ? s : null,
                ["lastReplicationResult"] = p.GetInt64("LastReplicationResult"),
                ["lastReplicationResultMessage"] = Message(p.GetInt64("LastReplicationResult")),
                ["consecutiveReplicationFailures"] = p.GetInt64("ConsecutiveReplicationFailures"),
                ["intersiteTransport"] = p.GetString("IntersiteTransportType"),
            })
            .OrderBy(p => p.GetString("server"), StringComparer.OrdinalIgnoreCase).ThenBy(p => p.GetString("partition"), StringComparer.OrdinalIgnoreCase)
            .ToList();
        var failures = (await _ad.RunAsync(
                AdCommand.Create(AdCmdlets.GetADReplicationFailure).With("Target", target.DnsName).With("Scope", "Domain"),
                cancellationToken).ConfigureAwait(false))
            .Select(f => new AdRecord
            {
                ["server"] = f.GetString("Server"),
                ["partner"] = ServerName(f.GetString("Partner")),
                ["failureType"] = f.GetString("FailureType"),
                ["failureCount"] = f.GetInt64("FailureCount"),
                ["firstFailureTime"] = f.TryGetValue("FirstFailureTime", out var t) ? t : null,
                ["lastError"] = f.GetInt64("LastError"),
                ["lastErrorMessage"] = Message(f.GetInt64("LastError")),
            })
            .ToList();
        return new ReplicationStatusResult(target.DnsName, partners, failures, target.Server,
            "lastReplicationResult 0 is success. failureCount is the number of consecutive failures of the failure record (Get-ADReplicationFailure).");
    });

    [McpServerTool(Name = "ad_get_last_logon", Title = "Last logon on every domain controller", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Reads lastLogon, badPwdCount, badPasswordTime and logonCount of a user or computer from every domain controller of its domain (these attributes are not "
        + "replicated), and returns the most recent logon with the DC that recorded it, plus the replicated lastLogonTimestamp (updated only every 9-14 days).")]
    public Task<LastLogonResult> GetLastLogon(
        [Description("sAMAccountName, userPrincipalName, distinguished name, SID or objectGUID.")] string identity,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var resolved = await _ad.Identities.ResolveAsync(identity, ObjectKind.Any, target, cancellationToken).ConfigureAwait(false);
        var dcs = (await _ad.RunAsync(AdCommand.Create(AdCmdlets.GetADDomainController).With("Filter", "*").With("Server", target.Server), cancellationToken).ConfigureAwait(false))
            .Select(d => d.GetString("HostName"))
            .OfType<string>()
            .OrderBy(h => h, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var rows = new List<AdRecord>();
        DateTimeOffset? timestamp = null;
        foreach (var dc in dcs)
        {
            try
            {
                var row = (await _ad.RunAsync(
                    AdCommand.Create(AdCmdlets.GetADObject).With("Identity", resolved.ObjectGuid.ToString()).With("Server", dc)
                        .With("Properties", new[] { "lastLogon", "lastLogonTimestamp", "badPwdCount", "badPasswordTime", "logonCount" }),
                    cancellationToken).ConfigureAwait(false)).Single();
                timestamp ??= FileTime(row.GetInt64("lastLogonTimestamp"));
                rows.Add(new AdRecord
                {
                    ["server"] = dc,
                    ["lastLogon"] = FileTime(row.GetInt64("lastLogon")),
                    ["badPwdCount"] = row.GetInt64("badPwdCount"),
                    ["badPasswordTime"] = FileTime(row.GetInt64("badPasswordTime")),
                    ["logonCount"] = row.GetInt64("logonCount"),
                    ["error"] = null,
                });
            }
            catch (AdCommandException ex)
            {
                rows.Add(new AdRecord { ["server"] = dc, ["lastLogon"] = null, ["badPwdCount"] = null, ["badPasswordTime"] = null, ["logonCount"] = null, ["error"] = ex.Message });
            }
        }

        var latest = rows.Where(r => r["lastLogon"] is DateTimeOffset).OrderByDescending(r => (DateTimeOffset)r["lastLogon"]!).FirstOrDefault();
        var unreachable = rows.Count(r => r["error"] is not null);
        return new LastLogonResult(
            resolved.DistinguishedName,
            rows,
            latest?["lastLogon"] as DateTimeOffset?,
            latest?.GetString("server"),
            timestamp,
            (latest is null ? "No domain controller has recorded a logon. " : string.Empty)
                + (unreachable > 0 ? $"{unreachable} of {rows.Count} domain controllers could not be read; the most recent logon may be on one of them." : null));
    });

    [McpServerTool(Name = "ad_get_laps_password", Title = "LAPS password of a computer", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the local administrator password that Windows LAPS (or legacy Microsoft LAPS) stored in Active Directory for a computer (Get-LapsADPassword "
        + "-AsPlainText): account, password, last update, expiration, where it came from (Source) and whether it was decrypted. Encrypted passwords are decrypted when the "
        + "caller is an authorized decryptor. The password is returned in clear text and goes to your MCP client's model provider like any other result.")]
    public Task<LapsPasswordResult> GetLapsPassword(
        [Description("Computer: name, sAMAccountName (with $), distinguished name, SID or objectGUID.")] string identity,
        [Description("Also return the password history (Windows LAPS encrypted passwords only).")] bool includeHistory = false,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var computer = await _ad.Identities.ResolveAsync(identity, ObjectKind.Computer, target, cancellationToken).ConfigureAwait(false);
        var rows = await _ad.RunAsync(
            AdCommand.Create(AdCmdlets.GetLapsADPassword).With("Identity", new[] { computer.DistinguishedName }).With("DomainController", target.Server)
                .Switch("AsPlainText").Switch("IncludeHistory", includeHistory),
            cancellationToken).ConfigureAwait(false);
        var passwords = rows.Select(r => new AdRecord
        {
            ["account"] = r.GetString("Account"),
            ["password"] = r.GetString("Password"),
            ["passwordUpdateTime"] = r.TryGetValue("PasswordUpdateTime", out var u) ? u : null,
            ["expirationTimestamp"] = r.TryGetValue("ExpirationTimestamp", out var e) ? e : null,
            ["source"] = r.GetString("Source"),
            ["decryptionStatus"] = r.GetString("DecryptionStatus"),
            ["authorizedDecryptor"] = r.GetString("AuthorizedDecryptor"),
        }).ToList();
        var stored = passwords.Any(p => !string.IsNullOrEmpty(p.GetString("password")));
        return new LapsPasswordResult(computer.DistinguishedName, passwords, target.Server,
            stored ? null : "No LAPS password is stored in Active Directory for this computer, or it could not be decrypted (see source and decryptionStatus).");
    });

    internal static string? ServerName(string? ntdsSettingsDn)
    {
        var rdns = string.IsNullOrEmpty(ntdsSettingsDn) ? [] : DirectoryNames.SplitRdns(ntdsSettingsDn);
        return rdns.Count > 1 && rdns[0].StartsWith("CN=NTDS Settings", StringComparison.OrdinalIgnoreCase) ? rdns[1][3..] : ntdsSettingsDn;
    }

    private static string? Message(long? code) => code is null or 0 ? null : new System.ComponentModel.Win32Exception((int)code.Value).Message;

    internal static DateTimeOffset? FileTime(long? value) =>
        value is null or <= 0 or long.MaxValue ? null : new DateTimeOffset(DateTime.FromFileTimeUtc(value.Value), TimeSpan.Zero);
}
