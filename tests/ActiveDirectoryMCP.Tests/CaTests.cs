using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Tests;

/// <summary>An in-memory CA: database rows, configuration values and the revocation rules of a real CA (only a hold can be released).</summary>
internal sealed class FakeCa : ICaAdministration
{
    public List<AdRecord> Rows { get; } = [];

    public Dictionary<string, object> Config { get; } = new(StringComparer.OrdinalIgnoreCase);

    public int CrlsPublished { get; private set; }

    public int Roles { get; set; } = 0x20F;

    public AdRecord AddRow(int id, int disposition, string? template = "WebServer", string? requester = "CORP\\alice", string? rawCertificate = null)
    {
        var row = new AdRecord
        {
            ["RequestID"] = id,
            ["Request.Disposition"] = disposition,
            ["Request.RequesterName"] = requester,
            ["CertificateTemplate"] = template,
            ["SerialNumber"] = disposition is 20 or 21 ? $"6600000000{id:x4}" : null,
            ["CommonName"] = $"host{id}.corp.example",
            ["NotAfter"] = new DateTimeOffset(2027, 1, id % 28 + 1, 0, 0, 0, TimeSpan.Zero),
            ["Request.SubmittedWhen"] = new DateTimeOffset(2026, 11, id % 28 + 1, 0, 0, 0, TimeSpan.Zero),
            ["RawCertificate"] = rawCertificate,
        };
        Rows.Add(row);
        return row;
    }

    public Task<CaViewResult> QueryAsync(string config, IReadOnlyList<string> columns, IReadOnlyList<CaRestriction> restrictions, int maxRows, CancellationToken ct)
    {
        var matches = Rows.Where(r => restrictions.All(x => Matches(r, x))).OrderByDescending(r => r.GetInt64("RequestID")).ToList();
        var rows = matches.Take(maxRows).Select(r =>
        {
            var copy = new AdRecord();
            foreach (var c in columns)
            {
                copy[c] = r.GetValueOrDefault(c);
            }

            return copy;
        }).ToList();
        return Task.FromResult(new CaViewResult(rows, matches.Count > maxRows));
    }

    public Task<object?> GetConfigEntryAsync(string config, string node, string entry, CancellationToken ct) =>
        Task.FromResult(Config.TryGetValue(Key(node, entry), out var v) ? v : null);

    public Task SetConfigEntryAsync(string config, string node, string entry, object? value, CancellationToken ct)
    {
        if (value is null)
        {
            Config.Remove(Key(node, entry));
        }
        else
        {
            Config[Key(node, entry)] = value is long l ? (int)l : value;
        }

        return Task.CompletedTask;
    }

    public Task<object?> GetCaPropertyAsync(string config, int propertyId, int index, int propertyType, CancellationToken ct) => Task.FromResult<object?>(0);

    public Task<int> GetMyRolesAsync(string config, CancellationToken ct) => Task.FromResult(Roles);

    public Task RevokeAsync(string config, string serialNumber, int reason, DateTimeOffset? effective, CancellationToken ct)
    {
        var row = Rows.Single(r => r.GetString("SerialNumber") == serialNumber);
        var onHold = row.GetInt64("Request.Disposition") == 21 && row.GetInt64("Request.RevokedReason") == 6;
        if (reason == -1)
        {
            if (!onHold)
            {
                throw new AdCommandException(AdErrorKind.InvalidArgument, "certadm:RevokeCertificate", "The data is invalid.");
            }

            row["Request.Disposition"] = 20;
            row["Request.RevokedReason"] = -1;
        }
        else
        {
            row["Request.Disposition"] = 21;
            row["Request.RevokedReason"] = reason;
            row["Request.RevokedWhen"] = effective ?? DateTimeOffset.UtcNow;
        }

        return Task.CompletedTask;
    }

    public Task<int> ResubmitAsync(string config, int requestId, CancellationToken ct)
    {
        var row = Rows.Single(r => r.GetInt64("RequestID") == requestId);
        row["Request.Disposition"] = 20;
        row["SerialNumber"] = $"6600000000{requestId:x4}";
        return Task.FromResult(3);
    }

    public Task DenyAsync(string config, int requestId, CancellationToken ct)
    {
        Rows.Single(r => r.GetInt64("RequestID") == requestId)["Request.Disposition"] = 31;
        return Task.CompletedTask;
    }

    public Task PublishCrlAsync(string config, bool delta, CancellationToken ct)
    {
        CrlsPublished++;
        return Task.CompletedTask;
    }

    private static string Key(string node, string entry) => node.Length == 0 ? entry : node + "\\" + entry;

    private static bool Matches(AdRecord row, CaRestriction r)
    {
        var value = row.GetValueOrDefault(r.Column);
        if (value is null)
        {
            return false;
        }

        var cmp = (value, r.Value) switch
        {
            (DateTimeOffset a, DateTimeOffset b) => a.CompareTo(b),
            (string a, string b) => string.Compare(a, b, StringComparison.OrdinalIgnoreCase),
            _ => Convert.ToInt64(value).CompareTo(Convert.ToInt64(r.Value)),
        };
        return r.Seek switch
        {
            CaSeek.Equal => cmp == 0,
            CaSeek.Less => cmp < 0,
            CaSeek.LessOrEqual => cmp <= 0,
            CaSeek.GreaterOrEqual => cmp >= 0,
            _ => cmp > 0,
        };
    }
}

public sealed class CaTests : IDisposable
{
    private const string Policy = "PolicyModules\\CertificateAuthority_MicrosoftDefault.Policy";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-ca-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakePki _pki = new();
    private readonly FakeCa _ca = new();
    private readonly ChangeStore _store;
    private readonly EditEngine _engine;
    private readonly CaEditTools _tools;
    private readonly CaTools _read;
    private string _service = "Running";

    public CaTests()
    {
        var executor = new FakeExecutor { Handler = Handle };
        var time = new ManualTime();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors(), _ca);
        _tools = new CaEditTools(context, _engine, _ca);
        _read = new CaTools(context, _ca);
        _pki.Directory.Add(PkiPaths.Oids(FakePki.Config), ("msPKI-Cert-Template-OID", "1.3.6.1.4.1.311.21.8.1.2"));
        _pki.Directory.Add($"CN=Lab CA,{PkiPaths.EnrollmentServices(FakePki.Config)}", ("objectClass", "pKIEnrollmentService"), ("cn", "Lab CA"), ("dNSHostName", "ca1.corp.example"));
        _pki.Directory.Add($"CN=1.ABC,{PkiPaths.Oids(FakePki.Config)}", ("objectClass", "msPKI-Enterprise-Oid"), ("displayName", "LabWeb"), ("msPKI-Cert-Template-OID", "1.3.6.1.4.1.311.21.8.1.2.7.8"));
        _pki.AddTemplate("LabWeb", ("displayName", "Lab Web"), ("msPKI-Template-Schema-Version", 2), ("msPKI-Cert-Template-OID", "1.3.6.1.4.1.311.21.8.1.2.7.8"));
        _ca.Config["PolicyModules\\Active"] = "CertificateAuthority_MicrosoftDefault.Policy";
        _ca.Config[Policy + "\\EditFlags"] = 1114446;
        _ca.Config["InterfaceFlags"] = 1601;
        _ca.Config["CRLPeriodUnits"] = 1;
        _ca.Config["CRLPeriod"] = "Weeks";
        _ca.Config["Security"] = Sd("D:(A;;0x3;;;BA)(A;;0x200;;;AU)");
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    [Fact]
    public void Flag_names_numbers_and_ca_values_decode()
    {
        Assert.Equal(0x40000u, CaNames.ParseFlag(CaNames.EditFlags, "AttributeSubjectAltName2"));
        Assert.Equal(0x40000u, CaNames.ParseFlag(CaNames.EditFlags, "EDITF_ATTRIBUTESUBJECTALTNAME2"));
        Assert.Equal(0x200u, CaNames.ParseFlag(CaNames.InterfaceFlags, "IF_ENFORCEENCRYPTICERTREQUEST"));
        Assert.Equal(0x40000u, CaNames.ParseFlag(null, "0x40000"));
        Assert.Equal(262144u, CaNames.ParseFlag(CaNames.EditFlags, "262144"));
        Assert.Throws<ArgumentException>(() => CaNames.ParseFlag(CaNames.EditFlags, "NoSuchFlag"));
        Assert.Equal(["RequestExtensionList", "DisableExtensionList", "AddOldKeyUsage", "BasicConstraintsCritical", "EnableAkiKeyId", "EnableDefaultSmime", "EnableChaseClientDc"],
            TemplateFlags.Decode(1114446, CaNames.EditFlags));
        Assert.Equal(["LockICertRequest", "NoRemoteICertAdminBackup", "EnforceEncryptICertRequest", "EnforceEncryptICertAdmin"], TemplateFlags.Decode(1601, CaNames.InterfaceFlags));
        Assert.Equal(["ManageCA", "ManageCertificates", "Auditor", "Operator", "Enroll"], TemplateFlags.Decode(0x20F, CaNames.Rights));
        Assert.Equal("Issued", CaNames.Disposition(20));
        Assert.Equal("Denied", CaNames.Disposition(31));
        Assert.Equal("CertificateHold", CaNames.Reason(6));
        Assert.Equal("Released from hold", CaNames.Reason(-1));
        Assert.StartsWith("Pending", CaNames.RequestDisposition(0x100));
        Assert.EndsWith("pending first", CaNames.RequestDisposition(0x101));
        var rows = CaNames.Permissions(Sd("D:(A;;0x3;;;BA)(D;;0x200;;;AU)"), _ => null);
        Assert.Equal(2, rows.Count);
        Assert.Equal(["ManageCA", "ManageCertificates"], ((AdRecord)rows[0]!).GetStrings("rights"));
        Assert.Equal("Deny", ((AdRecord)rows[1]!).GetString("accessType"));
        Assert.Equal("0a1b", EditEngine.NormalizeSerial(" 0A:1B "));
    }

    [Fact]
    public async Task A_hold_rolls_back_to_released_and_back_to_hold()
    {
        _ca.AddRow(5, 20);
        var dry = await _tools.RevokeCertificate(requestId: 5, reason: RevocationReason.CertificateHold, dryRun: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(dry.DryRun && dry.Reversible);
        Assert.Equal(20, _ca.Rows[0].GetInt64("Request.Disposition"));

        var hold = await _tools.RevokeCertificate(serialNumber: "66 00 00 00 00 00 05", reason: RevocationReason.CertificateHold, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(21, _ca.Rows[0].GetInt64("Request.Disposition"));
        Assert.True(hold.Reversible);
        await Assert.ThrowsAsync<McpException>(() => _tools.RevokeCertificate(requestId: 5, reason: RevocationReason.CertificateHold, cancellationToken: TestContext.Current.CancellationToken));

        var release = await _engine.RollbackAsync(hold.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeOperations.CaReleaseHold, release.Operation);
        Assert.Equal(20, _ca.Rows[0].GetInt64("Request.Disposition"));
        var again = await _engine.RollbackAsync(release.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeOperations.CaRevoke, again.Operation);
        Assert.Equal(6, _ca.Rows[0].GetInt64("Request.RevokedReason"));
    }

    [Fact]
    public async Task Other_revocations_are_final_and_recorded_as_irreversible()
    {
        _ca.AddRow(6, 20);
        await Assert.ThrowsAsync<McpException>(() => _tools.RevokeCertificate(requestId: 6, reason: RevocationReason.ReleaseHold, cancellationToken: TestContext.Current.CancellationToken));
        var revoke = await _tools.RevokeCertificate(requestId: 6, reason: RevocationReason.Superseded, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(revoke.Reversible);
        Assert.Contains("final", revoke.Note);
        var record = _store.Get(revoke.ChangeId!)!;
        Assert.False(record.Reversible);
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(revoke.ChangeId!, dryRun: false, force: true, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<McpException>(() => _tools.RevokeCertificate(requestId: 6, reason: RevocationReason.KeyCompromise, cancellationToken: TestContext.Current.CancellationToken));

        _ca.AddRow(7, 9);
        await Assert.ThrowsAsync<McpException>(() => _tools.RevokeCertificate(requestId: 7, reason: RevocationReason.Unspecified, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Pending_requests_are_approved_or_denied_irreversibly()
    {
        _ca.AddRow(8, 9);
        _ca.AddRow(9, 9);
        var approved = await _tools.ApproveCertificateRequest(8, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(20, _ca.Rows[0].GetInt64("Request.Disposition"));
        Assert.Contains("issued", approved.Note);
        Assert.False(_store.Get(approved.ChangeId!)!.Reversible);
        await Assert.ThrowsAsync<McpException>(() => _tools.ApproveCertificateRequest(8, cancellationToken: TestContext.Current.CancellationToken));

        var denied = await _tools.DenyCertificateRequest(9, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(31, _ca.Rows[1].GetInt64("Request.Disposition"));
        await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(denied.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken));

        var crl = await _tools.PublishCrl(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(1, _ca.CrlsPublished);
        Assert.False(crl.Reversible);
    }

    [Fact]
    public async Task Settings_change_flags_values_and_deletes_and_roll_back()
    {
        var flags = await _tools.SetCaSetting("EditFlags", addFlags: ["AttributeSubjectAltName2"], cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(1114446 | 0x40000, _ca.Config[Policy + "\\EditFlags"]);
        Assert.Contains("ad_restart_ca_service", flags.Note);
        Assert.Contains("AttributeSubjectAltName2", flags.After!.GetStrings("flags"));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetCaSetting("EditFlags", addFlags: ["AttributeSubjectAltName2"], cancellationToken: TestContext.Current.CancellationToken));
        await _engine.RollbackAsync(flags.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(1114446, _ca.Config[Policy + "\\EditFlags"]);

        using var doc = JsonDocument.Parse("2");
        var period = await _tools.SetCaSetting("CRLPeriodUnits", value: doc.RootElement, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(2, _ca.Config["CRLPeriodUnits"]);
        var deleted = await _tools.SetCaSetting("CRLPeriod", delete: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(_ca.Config.ContainsKey("CRLPeriod"));
        var added = await _tools.SetCaSetting("AuditFilter", addFlags: ["StartStop", "ChangeConfiguration"], cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(0x41, _ca.Config["AuditFilter"]);

        // Batch rollback restores every value, including deleting the value that did not exist.
        var batch = await _engine.RollbackManyAsync(_store.List().Where(r => r.RolledBackBy is null && r.RollbackOf is null).ToList(), dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.False(batch.Stopped);
        Assert.Equal(1, _ca.Config["CRLPeriodUnits"]);
        Assert.Equal("Weeks", _ca.Config["CRLPeriod"]);
        Assert.False(_ca.Config.ContainsKey("AuditFilter"));
        Assert.NotNull(period.ChangeId);
        Assert.NotNull(deleted.ChangeId);
        Assert.NotNull(added.ChangeId);

        await Assert.ThrowsAsync<McpException>(() => _tools.SetCaSetting("EditFlags", value: doc.RootElement, delete: true, cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<McpException>(() => _tools.SetCaSetting("CRLPeriod", addFlags: ["StartStop"], cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Permissions_are_granted_removed_and_rolled_back_exactly()
    {
        var original = (byte[])_ca.Config["Security"];
        var grant = await _tools.SetCaPermission("S-1-5-21-1-2-3-1105", [CaRight.ManageCertificates, CaRight.Read], cancellationToken: TestContext.Current.CancellationToken);
        var sd = new RawSecurityDescriptor((byte[])_ca.Config["Security"], 0);
        Assert.Contains(sd.DiscretionaryAcl!.OfType<CommonAce>(), a => a.SecurityIdentifier.Value == "S-1-5-21-1-2-3-1105" && a.AccessMask == 0x102);
        Assert.Contains(((IEnumerable<object?>)grant.After!["permissions"]!).OfType<AdRecord>(), p => p.GetString("trusteeSid") == "S-1-5-21-1-2-3-1105");
        await Assert.ThrowsAsync<McpException>(() => _tools.SetCaPermission("S-1-5-21-1-2-3-1105", [CaRight.Read], cancellationToken: TestContext.Current.CancellationToken));

        var remove = await _tools.SetCaPermission("Authenticated Users", [CaRight.Enroll], remove: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.DoesNotContain(new RawSecurityDescriptor((byte[])_ca.Config["Security"], 0).DiscretionaryAcl!.OfType<CommonAce>(), a => a.SecurityIdentifier.Value == "S-1-5-11");

        await _engine.RollbackAsync(remove.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        await _engine.RollbackAsync(grant.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(original, (byte[])_ca.Config["Security"]);
    }

    [Fact]
    public async Task Restart_stops_and_starts_the_service_and_is_recorded()
    {
        var dry = await _tools.RestartCaService(dryRun: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(dry.DryRun);
        var restart = await _tools.RestartCaService(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("Running", _service);
        Assert.False(restart.Reversible);
        Assert.Equal("Running", restart.After!.GetString("state"));
        Assert.Equal(["StopService", "StartService"], _cimCalls);
    }

    [Fact]
    public async Task Status_and_requests_are_read_and_decoded()
    {
        var status = await _read.GetCaStatus(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("ca1.corp.example\\Lab CA", status.Ca.GetString("configString"));
        Assert.Contains("EnableChaseClientDc", ((AdRecord)status.Settings["editFlags"]!).GetStrings("flags"));
        Assert.Equal("1 Weeks", status.Settings.GetString("crlPeriod"));
        Assert.Equal(2, status.Permissions.Count);
        Assert.Contains("ManageCA", status.CallerRoles);
        Assert.Equal("Running", status.ServiceState);

        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=web1.corp.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("web1.corp.example");
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));
        _ca.AddRow(10, 20, template: "1.3.6.1.4.1.311.21.8.1.2.7.8", rawCertificate: Convert.ToBase64String(cert.RawData));
        _ca.AddRow(11, 9, template: "WebServer", requester: "CORP\\bob");
        _ca.AddRow(12, 21);

        var all = await _read.ListCaRequests(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal([12L, 11L, 10L], all.Items.Select(i => i.GetInt64("requestId")!.Value));
        var pending = await _read.ListCaRequests(status: CaRequestStatus.Pending, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("CORP\\bob", pending.Items.Single().GetString("requester"));
        var byTemplate = await _read.ListCaRequests(template: "Lab Web", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("LabWeb", byTemplate.Items.Single().GetString("template"));

        var one = await _read.GetCaRequest(requestId: 10, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Contains("web1.corp.example", one.Certificate!.GetString("subjectAlternativeNames"));
        Assert.Equal("Server Authentication", ((AdRecord)((IEnumerable<object?>)one.Certificate["extendedKeyUsages"]!).First()!).GetString("name"));
        await Assert.ThrowsAsync<McpException>(() => _read.GetCaRequest(cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<McpException>(() => _read.GetCaRequest(requestId: 99, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_empty_node_still_writes_policy_settings_to_the_policy_module()
    {
        await _tools.SetCaSetting("EditFlags", node: " ", addFlags: ["AttributeSubjectAltName2"], cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(1114446 | 0x40000, _ca.Config[Policy + "\\EditFlags"]);
        Assert.False(_ca.Config.ContainsKey("EditFlags"));
    }

    [Fact]
    public async Task A_failed_service_method_is_an_error_not_a_long_wait()
    {
        _cimFailure = 2;
        var error = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => _tools.RestartCaService(cancellationToken: TestContext.Current.CancellationToken));
        Assert.Contains("access denied", error.Message);
        Assert.Equal("Running", _service);
        Assert.Equal(ChangeOperations.Incomplete, Assert.Single(_store.List()).Operation);
    }

    private int _cimFailure;
    private readonly List<string> _cimCalls = [];

    private IReadOnlyList<AdRecord> Handle(AdCommand command)
    {
        switch (command.Name)
        {
            case AdCmdlets.GetCimInstance:
                return [new AdRecord { ["Name"] = "CertSvc", ["State"] = _service }];
            case AdCmdlets.InvokeCimMethod:
                var method = (string)command.GetParameter("MethodName")!;
                _cimCalls.Add(method);
                if (_cimFailure != 0)
                {
                    return [new AdRecord { ["ReturnValue"] = _cimFailure }];
                }

                _service = method == "StopService" ? "Stopped" : "Running";
                return [new AdRecord { ["ReturnValue"] = 0 }];
            default:
                return _pki.Handle(command);
        }
    }

    private static byte[] Sd(string sddl)
    {
        var sd = new RawSecurityDescriptor("O:BAG:BA" + sddl);
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }
}
