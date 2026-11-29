using System.Collections;
using System.Security.AccessControl;
using System.Text.RegularExpressions;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Core.Pki;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using ActiveDirectoryMCP.Server.Tools;
using ModelContextProtocol;

namespace ActiveDirectoryMCP.Tests;

/// <summary>The configuration partition's PKI objects on top of <see cref="FakeDirectory"/>: searches, creates, deletes and Recycle Bin restores.</summary>
internal sealed partial class FakePki
{
    public const string Config = "CN=Configuration,DC=corp,DC=example";

    public FakeDirectory Directory { get; } = new();

    public Dictionary<Guid, AdRecord> Deleted { get; } = [];

    public List<AdCommand> Commands { get; } = [];

    public IReadOnlyList<AdRecord> Handle(AdCommand command)
    {
        Commands.Add(command);
        string? P(string name) => command.GetParameter(name) as string;
        var identity = P("Identity");
        switch (command.Name)
        {
            case AdCmdlets.GetADObject when command.HasSwitch("IncludeDeletedObjects"):
                var filter = P("LDAPFilter")!;
                return Deleted.Where(d => filter.Contains(LdapFilter.EscapeBytes(d.Key.ToByteArray()), StringComparison.Ordinal))
                    .Select(d => new AdRecord { ["ObjectGUID"] = d.Key, ["isRecycled"] = false }).ToList();
            case AdCmdlets.GetADObject when P("SearchBase") is { } searchBase:
                return Directory.Objects.Values.Where(o => Parent((string)o["DistinguishedName"]!) == searchBase && Matches(o, P("LDAPFilter") ?? "(objectClass=*)"))
                    .Select(o => Copy(o)).ToList();
            case AdCmdlets.GetADObject when identity is not null && !Guid.TryParse(identity, out _):
                var byDn = Directory.Objects.Values.SingleOrDefault(o => string.Equals((string)o["DistinguishedName"]!, identity, StringComparison.OrdinalIgnoreCase))
                    ?? throw new AdCommandException(AdErrorKind.NotFound, command.Name, "Directory object not found: " + identity);
                return [Copy(byDn)];
            case AdCmdlets.GetADObject when identity is not null && !Directory.Objects.ContainsKey(Guid.Parse(identity)):
                throw new AdCommandException(AdErrorKind.NotFound, command.Name, "Cannot find an object with identity: " + identity);
            case AdCmdlets.NewADObject:
                var table = command.GetParameter("OtherAttributes") as Hashtable ?? [];
                var attributes = table.Cast<DictionaryEntry>().Select(e => (Key: (string)e.Key, Value: e.Value is object[] many ? (object?)many.ToList() : e.Value)).ToList();
                attributes.Add(("objectClass", P("Type")));
                attributes.Add(("cn", P("Name")));
                if (P("DisplayName") is { } display)
                {
                    attributes.Add(("displayName", display));
                }

                Directory.Add($"CN={P("Name")},{P("Path")}", [.. attributes]);
                return [];
            case AdCmdlets.RemoveADObject:
                var removed = Directory.Objects.Single(o => o.Key.ToString() == identity || string.Equals((string)o.Value["DistinguishedName"]!, identity, StringComparison.OrdinalIgnoreCase));
                Directory.Objects.Remove(removed.Key);
                Deleted[removed.Key] = removed.Value;
                return [];
            case AdCmdlets.RestoreADObject:
                var guid = Guid.Parse(identity!);
                Directory.Objects[guid] = Deleted[guid];
                Deleted.Remove(guid);
                return [];
            case AdCmdlets.GetADRootDSE:
                return [new AdRecord { ["schemaNamingContext"] = "CN=Schema," + Config, ["configurationNamingContext"] = Config }];
            case AdCmdlets.GetADOptionalFeature:
                return [new AdRecord { ["EnabledScopes"] = new List<object?> { "CN=Partitions" } }];
            default:
                return Directory.Handle(command);
        }
    }

    public Guid AddTemplate(string cn, params (string Key, object? Value)[] attributes) =>
        Directory.Add($"CN={cn},{PkiPaths.Templates(Config)}", [("objectClass", "pKICertificateTemplate"), ("cn", cn), .. attributes]);

    private static string Parent(string dn) => dn[(dn.IndexOf(',', StringComparison.Ordinal) + 1)..];

    /// <summary>objectClass terms must all match; any other (attribute=value) term matching is enough.</summary>
    private static bool Matches(AdRecord o, string filter)
    {
        var terms = Term().Matches(filter).Select(m => (Attribute: m.Groups[1].Value, Value: m.Groups[2].Value)).ToList();
        var classes = terms.Where(t => t.Attribute.Equals("objectClass", StringComparison.OrdinalIgnoreCase)).ToList();
        var others = terms.Except(classes).ToList();
        return classes.All(c => c.Value == "*" || string.Equals(o.GetString("objectClass"), c.Value, StringComparison.OrdinalIgnoreCase))
            && (others.Count == 0 || others.Any(t => o.GetStrings(t.Attribute).Any(v => string.Equals(v, t.Value, StringComparison.OrdinalIgnoreCase))));
    }

    private static AdRecord Copy(AdRecord source)
    {
        var copy = new AdRecord();
        foreach (var (key, value) in source)
        {
            copy[key] = value;
        }

        return copy;
    }

    [GeneratedRegex(@"\(([A-Za-z0-9-]+)=([^()]*)\)")]
    private static partial Regex Term();
}

public sealed class PkiTests : IDisposable
{
    private const string Sddl = "O:S-1-5-21-1-2-3-519G:S-1-5-21-1-2-3-519D:(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;AU)(OA;;CR;a05b8cc2-17bc-4802-a710-e7c15ab866a2;;S-1-5-21-1-2-3-513)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-21-1-2-3-512)(A;;LCRPLORC;;;AU)(OA;;WP;bf967950-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1-2-3-515)";
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "admcp-pki-tests-" + Guid.NewGuid().ToString("N"));
    private readonly FakePki _pki = new();
    private readonly EditEngine _engine;
    private readonly ChangeStore _store;
    private readonly PkiEditTools _tools;
    private readonly PkiTools _read;
    private readonly Guid _ca;
    private readonly Guid _webServer;

    public PkiTests()
    {
        var executor = new FakeExecutor { Handler = _pki.Handle };
        var time = new ManualTime();
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(time), new ActiveDirectoryMcpOptions());
        _store = new ChangeStore(new ChangeLogOptions { Path = _folder });
        _engine = new EditEngine(context, _store, time, new FakeSecurityDescriptors());
        _tools = new PkiEditTools(context, _engine);
        _read = new PkiTools(context, new SchemaGuidMap(executor));
        _pki.Directory.Add(PkiPaths.Oids(FakePki.Config), ("msPKI-Cert-Template-OID", "1.3.6.1.4.1.311.21.8.1.2"));
        _ca = _pki.Directory.Add($"CN=Lab CA,{PkiPaths.EnrollmentServices(FakePki.Config)}",
            ("objectClass", "pKIEnrollmentService"), ("cn", "Lab CA"), ("dNSHostName", "ca1.corp.example"), ("certificateTemplates", new List<object?> { "WebServer" }));
        var sd = new RawSecurityDescriptor(Sddl);
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        _webServer = _pki.AddTemplate("WebServer",
            ("displayName", "Web Server"), ("flags", 66113), ("revision", 4), ("msPKI-Template-Schema-Version", 1), ("msPKI-Template-Minor-Revision", 1),
            ("msPKI-Cert-Template-OID", "1.3.6.1.4.1.311.21.8.1.2.1.16"), ("msPKI-Certificate-Name-Flag", 1), ("msPKI-Enrollment-Flag", 0), ("msPKI-Private-Key-Flag", 0),
            ("msPKI-RA-Signature", 0), ("msPKI-Minimal-Key-Size", 2048), ("pKIExtendedKeyUsage", new List<object?> { "1.3.6.1.5.5.7.3.1" }),
            ("pKIExpirationPeriod", TemplatePeriod.Encode(730)), ("pKIOverlapPeriod", TemplatePeriod.Encode(42)), ("pKIKeyUsage", new byte[] { 0xA0, 0x00 }),
            ("pKIDefaultCSPs", new List<object?> { "1,Microsoft RSA SChannel Cryptographic Provider" }), ("nTSecurityDescriptor", bytes));
    }

    public void Dispose()
    {
        if (System.IO.Directory.Exists(_folder))
        {
            System.IO.Directory.Delete(_folder, recursive: true);
        }
    }

    [Fact]
    public void Periods_flags_and_key_usages_decode()
    {
        Assert.Equal(730, TemplatePeriod.Days(TemplatePeriod.Encode(730)));
        Assert.Equal("2 years", TemplatePeriod.Text(730));
        Assert.Equal("6 weeks", TemplatePeriod.Text(42));
        Assert.Equal("1 day", TemplatePeriod.Text(1));
        Assert.Null(TemplatePeriod.Days(new byte[] { 1, 2 }));
        Assert.Throws<ArgumentException>(() => TemplatePeriod.Encode(0));

        Assert.Equal(["EnrolleeSuppliesSubject", "EnrolleeSuppliesSubjectAltName"], TemplateFlags.Decode(0x10001, TemplateFlags.Name));
        Assert.Equal(["PendAllRequests", "0x200000"], TemplateFlags.Decode(0x200002, TemplateFlags.Enrollment));
        Assert.Equal(["SubjectRequireDirectoryPath"], TemplateFlags.Decode(unchecked((int)0x80000000), TemplateFlags.Name));
        Assert.Equal(3, TemplateFlags.With(1, 0x2, true));
        Assert.Equal(1, TemplateFlags.With(3, 0x2, false));
        Assert.Equal(3, TemplateFlags.With(3, 0x2, null));

        Assert.Equal("1.3.6.1.5.5.7.3.2", KeyUsages.ToOid("client authentication"));
        Assert.Equal("1.2.3.4", KeyUsages.ToOid(" 1.2.3.4 "));
        Assert.Equal("1.9.9", KeyUsages.ToOid("Lab Policy", new Dictionary<string, string> { ["1.9.9"] = "Lab Policy" }));
        Assert.Throws<ArgumentException>(() => KeyUsages.ToOid("No Such Usage"));
        Assert.Throws<ArgumentException>(() => KeyUsages.ToOid("1..2"));
        Assert.Equal(["DigitalSignature", "KeyEncipherment"], PkiTools.KeyUsageNames([0xA0, 0x00]).ToList());
    }

    [Fact]
    public void Template_rights_list_enroll_autoenroll_control_and_writes()
    {
        var rights = TemplateRights.From(AclParser.Parse(Sddl), _ => null, g => g == Guid.Parse("bf967950-0de6-11d0-a285-00aa003049e2") ? "description" : null);
        Assert.Equal(["Enroll"], rights.Single(r => r.TrusteeSid == "S-1-5-11").Rights);
        Assert.Equal(["AutoEnroll"], rights.Single(r => r.TrusteeSid == "S-1-5-21-1-2-3-513").Rights);
        Assert.Contains(rights, r => r.Rights.Contains("FullControl"));
        Assert.Contains(rights, r => r.Rights.Contains("WriteProperty(description)"));
        Assert.Equal(4, rights.Count);
    }

    [Fact]
    public void Copy_attributes_make_a_version_2_template()
    {
        var source = new AdRecord
        {
            ["flags"] = 66113,
            ["msPKI-Template-Schema-Version"] = 1,
            ["pKIExtendedKeyUsage"] = new List<object?> { "1.3.6.1.5.5.7.3.1" },
            ["pKIExpirationPeriod"] = TemplatePeriod.Encode(730),
            ["msPKI-Certificate-Name-Flag"] = 1,
        };
        var copy = EditEngine.CopyAttributes(source);
        Assert.Equal(2, copy["msPKI-Template-Schema-Version"]);
        Assert.Equal(100, copy["revision"]);
        Assert.Equal(0, copy["msPKI-Template-Minor-Revision"]);
        Assert.Equal(new object[] { "1.3.6.1.5.5.7.3.1" }, (object[])copy["msPKI-Certificate-Application-Policy"]);
        Assert.Equal((66113 & ~0x10000) | 0x20000, copy["flags"]);
        Assert.IsType<byte[]>(copy["pKIExpirationPeriod"]);

        var (oid, name) = EditEngine.NewTemplateOid("1.3.6.1.4.1.311.21.8.1.2");
        Assert.Matches(@"^1\.3\.6\.1\.4\.1\.311\.21\.8\.1\.2\.\d{8}\.\d{8}$", oid);
        Assert.Matches(@"^\d{8}\.[0-9A-F]{32}$", name);
        Assert.Equal(oid.Split('.')[^1], name.Split('.')[0]);
    }

    [Fact]
    public void Template_changes_set_only_what_differs_and_raise_the_minor_revision()
    {
        var row = new AdRecord
        {
            ["msPKI-Template-Schema-Version"] = 2,
            ["msPKI-Template-Minor-Revision"] = 3,
            ["msPKI-Certificate-Name-Flag"] = 0,
            ["msPKI-Enrollment-Flag"] = 0x20,
            ["pKIExtendedKeyUsage"] = new List<object?> { "1.3.6.1.5.5.7.3.1" },
            ["msPKI-Certificate-Application-Policy"] = new List<object?> { "1.3.6.1.5.5.7.3.1" },
            ["pKIExpirationPeriod"] = TemplatePeriod.Encode(365),
        };
        var ops = PkiEditTools.TemplateChanges(row, new PkiEditTools.TemplateSettings(null, 365, null, true, null, null, ["Client Authentication"], null, null, true, null, null, null), null);
        Assert.Equal(1, ops.Replace["msPKI-Certificate-Name-Flag"]);
        Assert.Equal(new[] { "1.3.6.1.5.5.7.3.2" }, ops.Replace["pKIExtendedKeyUsage"]);
        Assert.Equal(new[] { "1.3.6.1.5.5.7.3.2" }, ops.Replace["msPKI-Certificate-Application-Policy"]);
        Assert.Equal(4, ops.Replace["msPKI-Template-Minor-Revision"]);
        Assert.False(ops.Replace.ContainsKey("pKIExpirationPeriod"));
        Assert.False(ops.Replace.ContainsKey("msPKI-Enrollment-Flag"));

        var clear = PkiEditTools.TemplateChanges(row, new PkiEditTools.TemplateSettings(null, null, null, null, null, null, [], null, null, null, null, null, null), null);
        Assert.Equal(["pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy"], clear.Clear);
        Assert.Throws<ArgumentException>(() => PkiEditTools.TemplateChanges(row, new PkiEditTools.TemplateSettings(null, 365, null, false, null, null, null, null, null, true, null, null, null), null));
    }

    [Fact]
    public async Task List_and_get_templates_decode_settings_rights_and_publication()
    {
        var list = await _read.ListCertificateTemplates(resolveNames: false, cancellationToken: TestContext.Current.CancellationToken);
        var web = list.Items.Single();
        Assert.Equal("WebServer", web.GetString("name"));
        Assert.Equal(["Lab CA"], web.GetStrings("publishedOn"));
        Assert.Equal("2 years", web.GetString("validity"));
        Assert.Equal("6 weeks", web.GetString("renewal"));
        Assert.Equal(true, web.GetBoolean("enrolleeSuppliesSubject"));
        Assert.Equal("Server Authentication", ((AdRecord)((IList)web["extendedKeyUsages"]!)[0]!).GetString("name"));
        Assert.Equal(4, ((IList)web["rights"]!).Count);
        Assert.Empty((await _read.ListCertificateTemplates(publishedOnly: true, nameContains: "nothing", resolveNames: false, cancellationToken: TestContext.Current.CancellationToken)).Items);

        var one = await _read.GetCertificateTemplate("Web Server", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("WebServer", one.Template.GetString("name"));
        Assert.Equal(["DigitalSignature", "KeyEncipherment"], one.Template.GetStrings("keyUsage"));
        Assert.Equal("A000", one.Attributes.GetString("pKIKeyUsage"));
        await Assert.ThrowsAsync<McpException>(() => _read.GetCertificateTemplate("NoSuchTemplate", cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Publish_and_unpublish_roll_back()
    {
        _pki.AddTemplate("LabUser", ("displayName", "Lab User"), ("msPKI-Template-Schema-Version", 2));
        var published = await _tools.PublishCertificateTemplate("Lab User", "ca1.corp.example\\Lab CA", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(["WebServer", "LabUser"], _pki.Directory.Objects[_ca].GetStrings("certificateTemplates"));
        await Assert.ThrowsAsync<McpException>(() => _tools.PublishCertificateTemplate("LabUser", "Lab CA", cancellationToken: TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<McpException>(() => _tools.PublishCertificateTemplate("LabUser", "Other CA", cancellationToken: TestContext.Current.CancellationToken));

        await _engine.RollbackAsync(published.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["WebServer"], _pki.Directory.Objects[_ca].GetStrings("certificateTemplates"));

        var unpublished = await _tools.PublishCertificateTemplate("WebServer", "Lab CA", unpublish: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Empty(_pki.Directory.Objects[_ca].GetStrings("certificateTemplates"));
        await _engine.RollbackAsync(unpublished.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(["WebServer"], _pki.Directory.Objects[_ca].GetStrings("certificateTemplates"));
    }

    [Fact]
    public async Task Template_settings_change_and_roll_back()
    {
        var set = await _tools.SetCertificateTemplate("WebServer", validityDays: 365, requireManagerApproval: true, cancellationToken: TestContext.Current.CancellationToken);
        var template = _pki.Directory.Objects[_webServer];
        Assert.Equal(365, TemplatePeriod.Days(template["pKIExpirationPeriod"]));
        Assert.Equal(2, template.GetInt64("msPKI-Enrollment-Flag"));
        Assert.Equal(2, template.GetInt64("msPKI-Template-Minor-Revision"));
        Assert.Contains("schema version 1", set.Note);

        await _engine.RollbackAsync(set.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(730, TemplatePeriod.Days(template["pKIExpirationPeriod"]));
        Assert.Equal(0, template.GetInt64("msPKI-Enrollment-Flag"));
        // The rollback raises the minor revision again (2 -> 3), so CAs and clients reload the restored settings.
        Assert.Equal(3, template.GetInt64("msPKI-Template-Minor-Revision"));
    }

    [Fact]
    public async Task Copy_rolls_back_with_its_oid_object_and_comes_back_from_the_recycle_bin()
    {
        var dry = await _tools.CopyCertificateTemplate("WebServer", "LabWeb", "Lab Web", dryRun: true, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(dry.DryRun);
        Assert.Equal(1, _pki.Directory.Objects.Values.Count(o => o.GetString("objectClass") == "pKICertificateTemplate"));

        var copy = await _tools.CopyCertificateTemplate("WebServer", "LabWeb", "Lab Web", cancellationToken: TestContext.Current.CancellationToken);
        var template = _pki.Directory.Objects[copy.TargetGuid!.Value];
        Assert.Equal("Lab Web", template.GetString("displayName"));
        Assert.Equal(2, template.GetInt64("msPKI-Template-Schema-Version"));
        Assert.Equal(["1.3.6.1.5.5.7.3.1"], template.GetStrings("msPKI-Certificate-Application-Policy"));
        var oid = template.GetString("msPKI-Cert-Template-OID")!;
        Assert.StartsWith("1.3.6.1.4.1.311.21.8.1.2.", oid, StringComparison.Ordinal);
        var oidObject = _pki.Directory.Objects.Values.Single(o => o.GetString("objectClass") == "msPKI-Enterprise-Oid");
        Assert.Equal(oid, oidObject.GetString("msPKI-Cert-Template-OID"));
        Assert.Equal("LabWeb", oidObject.GetString("displayName"));
        await Assert.ThrowsAsync<McpException>(() => _tools.CopyCertificateTemplate("WebServer", "LabWeb", cancellationToken: TestContext.Current.CancellationToken));

        // Published copies are not deleted by a rollback unless forced.
        var published = await _tools.PublishCertificateTemplate("LabWeb", "Lab CA", cancellationToken: TestContext.Current.CancellationToken);
        var blocked = await Assert.ThrowsAsync<ArgumentException>(() => _engine.RollbackAsync(copy.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken));
        Assert.Contains("published on the CA Lab CA", blocked.Message);
        await _engine.RollbackAsync(published.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);

        var deleted = await _engine.RollbackAsync(copy.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeOperations.CertTemplateDelete, deleted.Operation);
        Assert.Equal(2, _pki.Deleted.Count);
        Assert.DoesNotContain(_pki.Directory.Objects.Values, o => o.GetString("cn") == "LabWeb");

        var restored = await _engine.RollbackAsync(deleted.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeOperations.CertTemplateRestore, restored.Operation);
        Assert.Empty(_pki.Deleted);
        Assert.Equal(oid, _pki.Directory.Objects[copy.TargetGuid.Value].GetString("msPKI-Cert-Template-OID"));
        var again = await _engine.RollbackAsync(restored.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Equal(ChangeOperations.CertTemplateDelete, again.Operation);
    }

    [Fact]
    public async Task Batch_rollback_undoes_a_copy_whose_rollback_was_rolled_back()
    {
        var copy = await _tools.CopyCertificateTemplate("WebServer", "LabWeb", cancellationToken: TestContext.Current.CancellationToken);
        var deleted = await _engine.RollbackAsync(copy.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        await _engine.RollbackAsync(deleted.ChangeId!, dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.Contains(_pki.Directory.Objects.Values, o => o.GetString("cn") == "LabWeb");

        var result = await _engine.RollbackManyAsync(_store.List(), dryRun: false, force: false, TestContext.Current.CancellationToken);
        Assert.False(result.Stopped);
        Assert.Equal(1, result.RolledBack);
        Assert.DoesNotContain(_pki.Directory.Objects.Values, o => o.GetString("cn") == "LabWeb" || o.GetString("objectClass") == "msPKI-Enterprise-Oid");
    }
}
