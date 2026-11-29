// Phase 0 spike 2: ActiveDirectory and GroupPolicy modules inside a Microsoft.PowerShell.SDK 7.6 runspace on .NET 10.
// Commands are built only with AddCommand/AddParameter. Prints a JSON report to stdout (this is not an MCP server).
// Usage: Spike2.PsAd [--domains other.example,third.example]
using System.Collections;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.PowerShell;

var extraDomains = ArgValue(args, "--domains")?.Split(',', StringSplitOptions.RemoveEmptyEntries) ?? [];

if (args.Contains("--group-test"))
{
    // Membership retrieval options for one or more groups (e.g. a group larger than the ADWS 5000-member limit).
    Environment.SetEnvironmentVariable("ADPS_LoadDefaultDrive", "0");
    var gIss = InitialSessionState.CreateDefault();
    gIss.ExecutionPolicy = ExecutionPolicy.Bypass;
    gIss.ImportPSModule("ActiveDirectory");
    using var gRs = RunspaceFactory.CreateRunspace(gIss);
    gRs.Open();
    var gDc = Run(gRs, "Get-ADDomainController", ("Discover", null), ("Service", "ADWS")).Output.Select(o => FirstValue(Prop(o, "HostName"))).FirstOrDefault();
    var groups = (ArgValue(args, "--group-test") ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries);
    var rows = groups.Select(g =>
    {
        var grp = Run(gRs, "Get-ADGroup", ("Identity", g), ("Properties", new[] { "member" }), ("Server", gDc));
        var groupDn = grp.Output.Select(o => Prop(o, "DistinguishedName")?.ToString()).FirstOrDefault();
        var memberAttr = grp.Output.Select(o => (Prop(o, "member") as IEnumerable)?.Cast<object>().Count()).FirstOrDefault();
        var direct = Run(gRs, "Get-ADGroupMember", ("Identity", g), ("Server", gDc));
        var recursive = Run(gRs, "Get-ADGroupMember", ("Identity", g), ("Recursive", null), ("Server", gDc));
        var chain = Run(gRs, "Get-ADObject", ("LDAPFilter", $"(memberOf:1.2.840.113556.1.4.1941:={groupDn})"), ("Server", gDc));
        return new
        {
            Group = g,
            MemberAttribute = new { Count = memberAttr, grp.Ms, grp.Errors },
            GetADGroupMember = new { Count = direct.Output.Count, direct.Ms, direct.Errors },
            GetADGroupMemberRecursive = new { Count = recursive.Output.Count, recursive.Ms, recursive.Errors },
            MatchingRuleInChain = new { Count = chain.Output.Count, chain.Ms, chain.Errors },
        };
    }).ToList();
    Console.Out.WriteLine(JsonSerializer.Serialize(new { Dc = gDc, Groups = rows }, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}

if (args.Contains("--serial-burst"))
{
    // One runspace, N sequential calls. Several processes run this at the same time to separate
    // in-process shared state from server-side (ADWS) limits.
    var n = int.Parse(ArgValue(args, "--serial-burst") ?? "100", System.Globalization.CultureInfo.InvariantCulture);
    Environment.SetEnvironmentVariable("ADPS_LoadDefaultDrive", "0");
    var bIss = InitialSessionState.CreateDefault();
    bIss.ExecutionPolicy = ExecutionPolicy.Bypass;
    bIss.ImportPSModule("ActiveDirectory");
    using var bRs = RunspaceFactory.CreateRunspace(bIss);
    bRs.Open();
    var bTimer = Stopwatch.StartNew();
    var outcomes = new List<string>();
    for (var i = 0; i < n; i++)
    {
        var r = i % 2 == 0
            ? Run(bRs, "Get-ADDomain")
            : Run(bRs, "Get-ADUser", ("LDAPFilter", "(objectClass=user)"), ("ResultSetSize", 20));
        outcomes.Add(r.Errors.Count == 0 ? "ok" : string.Join(" | ", r.Errors));
    }

    Console.Out.WriteLine(JsonSerializer.Serialize(new
    {
        Environment.ProcessId,
        Calls = n,
        TotalMs = bTimer.ElapsedMilliseconds,
        Ok = outcomes.Count(o => o == "ok"),
        Failures = outcomes.Where(o => o != "ok").GroupBy(o => o).Select(g => $"{g.Count()}x {g.Key}").ToList(),
    }));
    return 0;
}

if (args.Contains("--pool-test"))
{
    // 40 Get-ADDomain + Get-ADUser calls per scenario; counts ADWS failures under parallel runspaces.
    var scenarios = new List<object>();
    foreach (var (name, max, noDrive) in new[] { ("pool4", 4, false), ("pool4-noDrive", 4, true), ("serial1", 1, true) })
    {
        if (noDrive) { Environment.SetEnvironmentVariable("ADPS_LoadDefaultDrive", "0"); }
        var pIss = InitialSessionState.CreateDefault();
        pIss.ExecutionPolicy = ExecutionPolicy.Bypass;
        pIss.ImportPSModule("ActiveDirectory");
        using var pool = RunspaceFactory.CreateRunspacePool(pIss);
        pool.SetMinRunspaces(1);
        pool.SetMaxRunspaces(max);
        var openTimer = Stopwatch.StartNew();
        pool.Open();
        var openMs = openTimer.ElapsedMilliseconds;
        var timer = Stopwatch.StartNew();
        var calls = Enumerable.Range(0, 40).Select(i => Task.Run(() =>
        {
            try
            {
                using var ps = PowerShell.Create();
                ps.RunspacePool = pool;
                if (i % 2 == 0) { ps.AddCommand("Get-ADDomain"); }
                else { ps.AddCommand("Get-ADUser").AddParameter("LDAPFilter", "(objectClass=user)").AddParameter("ResultSetSize", 20); }
                var r = ps.Invoke();
                return ps.HadErrors ? string.Join(" | ", ps.Streams.Error.Select(e => e.ToString())) : "ok";
            }
            catch (Exception ex)
            {
                return $"{ex.GetType().Name}: {ex.Message}";
            }
        })).ToArray();
        var outcomes = Task.WhenAll(calls).GetAwaiter().GetResult();
        scenarios.Add(new
        {
            Scenario = name,
            MaxRunspaces = max,
            LoadDefaultDrive = !noDrive,
            OpenMs = openMs,
            TotalMs = timer.ElapsedMilliseconds,
            Ok = outcomes.Count(o => o == "ok"),
            Failures = outcomes.Where(o => o != "ok").GroupBy(o => o).Select(g => $"{g.Count()}x {g.Key}").ToList(),
        });
    }

    Console.Out.WriteLine(JsonSerializer.Serialize(scenarios, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}
var report = new Dictionary<string, object?>
{
    ["process"] = new
    {
        Environment.MachineName,
        User = $"{Environment.UserDomainName}\\{Environment.UserName}",
        Runtime = Environment.Version.ToString(),
        Environment.ProcessPath,
        AppContext.BaseDirectory,
    },
};

var sw = Stopwatch.StartNew();
var iss = InitialSessionState.CreateDefault2();
iss.ExecutionPolicy = ExecutionPolicy.Bypass;
using var rs = RunspaceFactory.CreateRunspace(iss);
rs.Open();
report["runspaceOpenMs"] = sw.ElapsedMilliseconds;

report["psVersion"] = typeof(PowerShell).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
report["psModulePath"] = Environment.GetEnvironmentVariable("PSModulePath")?.Split(';');

var avail = Run(rs, "Get-Module", ("ListAvailable", null), ("Name", new[] { "ActiveDirectory", "GroupPolicy" }));
report["modulesAvailable"] = avail.Output.Select(m => new
{
    Name = Prop(m, "Name"),
    Version = Prop(m, "Version"),
    ModuleBase = Prop(m, "ModuleBase"),
    Editions = Prop(m, "CompatiblePSEditions"),
}).ToList();

// --- ActiveDirectory -----------------------------------------------------------------------------
var adImport = Run(rs, "Import-Module", ("Name", "ActiveDirectory"), ("PassThru", null));
report["adImport"] = ModuleSummary(adImport);

string? dc = null;
string? domainDn = null;
string? domainSid = null;
var ad = new Dictionary<string, object?>();
report["ad"] = ad;
if (adImport.Errors.Count == 0)
{
    var dcRes = Run(rs, "Get-ADDomainController", ("Discover", null), ("Service", "ADWS"));
    dc = dcRes.Output.Select(o => FirstValue(Prop(o, "HostName"))).FirstOrDefault();
    ad["discoverDc"] = new { dc, dcRes.Ms, dcRes.Errors };

    var dom = Run(rs, "Get-ADDomain", ("Server", dc));
    domainDn = dom.Output.Select(o => Prop(o, "DistinguishedName")?.ToString()).FirstOrDefault();
    domainSid = dom.Output.Select(o => Prop(o, "DomainSID")?.ToString()).FirstOrDefault();
    ad["getDomain"] = new { DNSRoot = dom.Output.Select(o => Prop(o, "DNSRoot")?.ToString()).FirstOrDefault(), Mode = dom.Output.Select(o => Prop(o, "DomainMode")?.ToString()).FirstOrDefault(), dom.Ms, dom.Errors };

    var users = Run(rs, "Get-ADUser", ("LDAPFilter", "(objectClass=user)"), ("ResultSetSize", 50), ("Server", dc));
    ad["getUser50"] = new { Count = users.Output.Count, users.Ms, users.Errors };

    var da = Run(rs, "Get-ADGroupMember", ("Identity", domainSid + "-512"), ("Recursive", null), ("Server", dc));
    ad["domainAdminsRecursive"] = new { Count = da.Output.Count, da.Ms, da.Errors };

    var acl = Run(rs, "Get-ADObject", ("Identity", domainDn), ("Properties", new[] { "nTSecurityDescriptor" }), ("Server", dc));
    var sd = acl.Output.Select(o => Prop(o, "nTSecurityDescriptor")).FirstOrDefault() as DirectoryObjectSecurity;
    ad["domainRootAcl"] = new
    {
        Type = sd?.GetType().FullName,
        Owner = sd?.GetOwner(typeof(SecurityIdentifier))?.Value,
        AceCount = sd?.GetAccessRules(true, true, typeof(SecurityIdentifier)).Count,
        ObjectAceCount = sd?.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<ObjectAccessRule>().Count(r => r.ObjectFlags != ObjectAceFlags.None),
        SddlLength = sd?.GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access).Length,
        acl.Ms,
        acl.Errors,
    };

    // Groups that contain foreign security principals (well-known SIDs and other forests).
    var fsp = Run(rs, "Get-ADObject", ("SearchBase", "CN=ForeignSecurityPrincipals," + domainDn), ("LDAPFilter", "(objectClass=foreignSecurityPrincipal)"), ("Properties", new[] { "memberOf" }), ("Server", dc));
    var fspGroups = fsp.Output.SelectMany(o => (Prop(o, "memberOf") as IEnumerable)?.Cast<object>().Select(x => x.ToString()!) ?? []).Distinct().Take(6).ToList();
    ad["fspCount"] = fsp.Output.Count;
    ad["fspGroupMembers"] = fspGroups.Select(g =>
    {
        var direct = Run(rs, "Get-ADGroupMember", ("Identity", g), ("Server", dc));
        var recursive = Run(rs, "Get-ADGroupMember", ("Identity", g), ("Recursive", null), ("Server", dc));
        return new { Group = g.Split(',')[0], Direct = direct.Output.Count, DirectErrors = direct.Errors, Recursive = recursive.Output.Count, RecursiveErrors = recursive.Errors, recursive.Ms };
    }).ToList();

    var forest = Run(rs, "Get-ADForest", ("Server", dc));
    var rootDomain = forest.Output.Select(o => Prop(o, "RootDomain")?.ToString()).FirstOrDefault();
    var gc = Run(rs, "Get-ADObject", ("Server", rootDomain + ":3268"), ("SearchBase", ""), ("LDAPFilter", "(objectClass=domainDNS)"));
    ad["globalCatalogDomains"] = new { Count = gc.Output.Count, gc.Ms, gc.Errors };

    ad["otherDomains"] = extraDomains.Select(d =>
    {
        var odc = Run(rs, "Get-ADDomainController", ("Discover", null), ("DomainName", d), ("Service", "ADWS"));
        var host = odc.Output.Select(o => FirstValue(Prop(o, "HostName"))).FirstOrDefault();
        var od = Run(rs, "Get-ADDomain", ("Server", host));
        return new { Domain = d, Dc = host, Mode = od.Output.Select(o => Prop(o, "DomainMode")?.ToString()).FirstOrDefault(), Errors = odc.Errors.Concat(od.Errors).ToList(), Ms = odc.Ms + od.Ms };
    }).ToList();
}

// --- GroupPolicy: session kind x import mode -------------------------------------------------------
report["psHomeModulesExists"] = Directory.Exists(Path.Combine(AppContext.BaseDirectory, "Modules"));
report["groupPolicy"] = new[] { "CreateDefault2", "CreateDefault" }.SelectMany(kind => new[] { false, true }.Select(skipEdition =>
{
    var gpIss = kind == "CreateDefault" ? InitialSessionState.CreateDefault() : InitialSessionState.CreateDefault2();
    gpIss.ExecutionPolicy = ExecutionPolicy.Bypass;
    using var gpRs = RunspaceFactory.CreateRunspace(gpIss);
    gpRs.Open();
    var imp = skipEdition
        ? Run(gpRs, "Import-Module", ("Name", "GroupPolicy"), ("SkipEditionCheck", null), ("PassThru", null))
        : Run(gpRs, "Import-Module", ("Name", "GroupPolicy"), ("PassThru", null));
    return new { Session = kind, SkipEditionCheck = skipEdition, Import = ModuleSummary(imp), GetGpo = GpoProbe(gpRs, dc) };
})).ToList();

// --- Language modes ------------------------------------------------------------------------------
report["languageModes"] = new[] { PSLanguageMode.NoLanguage, PSLanguageMode.ConstrainedLanguage }.Select(mode =>
{
    var lmIss = InitialSessionState.CreateDefault();
    lmIss.ExecutionPolicy = ExecutionPolicy.Bypass;
    lmIss.LanguageMode = mode;
    var t = Stopwatch.StartNew();
    using var lmRs = RunspaceFactory.CreateRunspace(lmIss);
    lmRs.Open();
    var imp = Run(lmRs, "Import-Module", ("Name", "ActiveDirectory"));
    var d = Run(lmRs, "Get-ADDomain", ("Server", dc));
    var gp = Run(lmRs, "Import-Module", ("Name", "GroupPolicy"), ("SkipEditionCheck", null));
    var gpo = Run(lmRs, "Get-GPO", ("All", null), ("Server", dc));
    return new
    {
        Mode = mode.ToString(),
        AdImportErrors = imp.Errors,
        GetADDomainOk = d.Output.Count == 1,
        GetADDomainErrors = d.Errors,
        GpImportErrors = gp.Errors,
        GpoCount = gpo.Output.Count,
        GpoErrors = gpo.Errors,
        TotalMs = t.ElapsedMilliseconds,
    };
}).ToList();

// --- Runspace pool -------------------------------------------------------------------------------
var poolIss = InitialSessionState.CreateDefault2();
poolIss.ExecutionPolicy = ExecutionPolicy.Bypass;
poolIss.ImportPSModule("ActiveDirectory");
var poolTimer = Stopwatch.StartNew();
using (var pool = RunspaceFactory.CreateRunspacePool(poolIss))
{
    pool.SetMinRunspaces(1);
    pool.SetMaxRunspaces(4);
    pool.Open();
    var openMs = poolTimer.ElapsedMilliseconds;
    var parallel = Stopwatch.StartNew();
    var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
    {
        try
        {
            using var ps = PowerShell.Create();
            ps.RunspacePool = pool;
            ps.AddCommand("Get-ADDomain").AddParameter("Server", dc);
            var r = ps.Invoke();
            return r.Count == 1 && !ps.HadErrors ? "ok" : string.Join(" | ", ps.Streams.Error.Select(e => e.ToString()));
        }
        catch (Exception ex)
        {
            return $"{ex.GetType().Name}: {ex.Message}";
        }
    })).ToArray();
    var results = Task.WhenAll(tasks).GetAwaiter().GetResult();
    report["runspacePool"] = new { Min = 1, Max = 4, OpenMs = openMs, Calls = 8, Succeeded = results.Count(x => x == "ok"), Failures = results.Where(x => x != "ok").ToList(), ParallelMs = parallel.ElapsedMilliseconds };
}

Console.Out.WriteLine(JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
return 0;

static object GpoProbe(Runspace runspace, string? dc)
{
    var gpos = Run(runspace, "Get-GPO", ("All", null), ("Server", dc));
    var first = gpos.Output.Select(o => Prop(o, "Id")?.ToString()).FirstOrDefault();
    var xml = first is null ? null : Run(runspace, "Get-GPOReport", ("Guid", first), ("ReportType", "Xml"), ("Server", dc));
    return new
    {
        Count = gpos.Output.Count,
        gpos.Ms,
        gpos.Errors,
        ReportXmlLength = xml?.Output.Select(o => o.BaseObject?.ToString()?.Length).FirstOrDefault(),
        ReportErrors = xml?.Errors,
    };
}

static object ModuleSummary(RunResult r) => new
{
    r.Ms,
    r.Errors,
    r.Warnings,
    Modules = r.Output.Select(m => new
    {
        Name = Prop(m, "Name")?.ToString(),
        Version = Prop(m, "Version")?.ToString(),
        ModuleType = Prop(m, "ModuleType")?.ToString(),
        Path = Prop(m, "Path")?.ToString(),
    }).ToList(),
};

static RunResult Run(Runspace runspace, string command, params (string Name, object? Value)[] parameters)
{
    using var ps = PowerShell.Create();
    ps.Runspace = runspace;
    ps.AddCommand(command);
    foreach (var (name, value) in parameters)
    {
        if (value is null) { ps.AddParameter(name); } else { ps.AddParameter(name, value); }
    }

    var timer = Stopwatch.StartNew();
    var output = new List<PSObject>();
    var errors = new List<string>();
    try
    {
        output.AddRange(ps.Invoke());
    }
    catch (Exception ex)
    {
        errors.Add($"{ex.GetType().Name}: {ex.Message}");
    }

    errors.AddRange(ps.Streams.Error.Select(e => $"{e.Exception?.GetType().Name}: {e}"));
    var warnings = ps.Streams.Warning.Select(w => w.Message).ToList();
    return new RunResult(output, errors, warnings, timer.ElapsedMilliseconds);
}

static object? Prop(PSObject o, string name) => o.Properties[name]?.Value is { } v ? (v is PSObject p ? p.BaseObject : v) : null;

static string? FirstValue(object? value) => value switch
{
    null => null,
    string s => s,
    IEnumerable e => e.Cast<object>().FirstOrDefault()?.ToString(),
    _ => value.ToString(),
};

static string? ArgValue(string[] a, string name)
{
    var i = Array.IndexOf(a, name);
    return i >= 0 && i + 1 < a.Length ? a[i + 1] : null;
}

internal sealed record RunResult(List<PSObject> Output, List<string> Errors, List<string> Warnings, long Ms);
