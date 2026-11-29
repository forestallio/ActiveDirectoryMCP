using System.Collections.Concurrent;
using ActiveDirectoryMCP.Core.Execution;

namespace ActiveDirectoryMCP.Core.Directory;

/// <summary>A domain with the domain controller pinned for this process.</summary>
public sealed record DomainTarget(string DnsName, string Server, string DistinguishedName, string NetBiosName, string DomainSid, string Forest)
{
    public string SidForRid(long rid) => $"{DomainSid}-{rid}";
}

public interface IDomainResolver
{
    /// <summary>Resolves a DNS domain name (null = default profile or the machine's domain) and pins one ADWS domain controller.</summary>
    Task<DomainTarget> ResolveAsync(string? domain, CancellationToken cancellationToken);

    /// <summary>Global Catalog endpoint (<c>host:3268</c>) for the forest of the given domain.</summary>
    Task<string> GetGlobalCatalogAsync(string? domain, CancellationToken cancellationToken);

    IReadOnlyCollection<DomainTarget> Resolved { get; }
}

public sealed class DomainResolver : IDomainResolver
{
    private readonly IAdCommandExecutor _executor;
    private readonly ActiveDirectoryMcpOptions _options;
    private readonly ConcurrentDictionary<string, DomainTarget> _byName = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _globalCatalogs = new(StringComparer.OrdinalIgnoreCase);

    public DomainResolver(IAdCommandExecutor executor, ActiveDirectoryMcpOptions options)
    {
        _executor = executor;
        _options = options;
    }

    public IReadOnlyCollection<DomainTarget> Resolved => _byName.Values.Distinct().ToList();

    /// <summary>
    /// Resolves a domain the tools may use (PLAN §2 #27 A): the default domain, a configured profile, a domain of the default domain's forest, or a
    /// trusted domain (and, through a forest trust, the domains of that forest). Any other name is refused before anything is contacted, so a tool
    /// argument cannot make the server authenticate to a host of its choosing. The first resolution of a domain pins its DC; aliases (NetBIOS name,
    /// trailing dot) reuse it.
    /// </summary>
    public async Task<DomainTarget> ResolveAsync(string? domain, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return await DefaultAsync(cancellationToken).ConfigureAwait(false);
        }

        var name = Normalize(domain);
        if (_byName.TryGetValue(name, out var cached))
        {
            return cached;
        }

        var profile = _options.Domains.FirstOrDefault(d => string.Equals(Normalize(d.Name), name, StringComparison.OrdinalIgnoreCase));
        var dnsName = profile?.Name;
        if (profile is null)
        {
            var known = await KnownDomainsAsync(cancellationToken).ConfigureAwait(false);
            dnsName = known.DnsNameOf(name) ?? throw new ArgumentException(
                $"'{domain}' is not a domain this server uses: give a domain of the forest or of a trust ({string.Join(", ", known.Names)}), "
                + "or add it to Domains in the configuration.");
            if (_byName.TryGetValue(dnsName, out cached))
            {
                _byName.TryAdd(name, cached);
                return cached;
            }
        }

        var target = await ResolveCoreAsync(dnsName, profile?.Server, cancellationToken).ConfigureAwait(false);
        Remember(target, name);
        return _byName[name];
    }

    /// <summary>A domain name as compared: trimmed, without a trailing dot.</summary>
    public static string Normalize(string name) => name.Trim().TrimEnd('.');

    private async Task<DomainTarget> DefaultAsync(CancellationToken cancellationToken)
    {
        if (_byName.TryGetValue(string.Empty, out var cached))
        {
            return cached;
        }

        var profile = _options.Domains.FirstOrDefault(d => d.Default) ?? _options.Domains.FirstOrDefault();
        var target = await ResolveCoreAsync(profile?.Name, profile?.Server, cancellationToken).ConfigureAwait(false);
        Remember(target, string.Empty);
        return _byName[string.Empty];
    }

    private async Task<DomainTarget> ResolveCoreAsync(string? dnsName, string? pinned, CancellationToken cancellationToken)
    {
        var server = string.IsNullOrWhiteSpace(pinned) ? await DiscoverAsync(dnsName, "ADWS", cancellationToken).ConfigureAwait(false) : pinned;
        var rows = await _executor.InvokeAsync(AdCommand.Create(AdCmdlets.GetADDomain).With("Server", server), cancellationToken).ConfigureAwait(false);
        var d = rows.Count == 1 ? rows[0] : throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADDomain, $"Get-ADDomain returned {rows.Count} objects for server {server}.");
        return new DomainTarget(
            d.GetString("DNSRoot") ?? dnsName ?? server,
            server,
            d.GetString("DistinguishedName") ?? string.Empty,
            d.GetString("NetBIOSName") ?? string.Empty,
            d.GetString("DomainSID") ?? string.Empty,
            d.GetString("Forest") ?? string.Empty);
    }

    /// <summary>Caches the target under the requested name, its DNS name and its NetBIOS name; an earlier pin of the same domain wins.</summary>
    private void Remember(DomainTarget target, string requested)
    {
        var pinned = _byName.GetOrAdd(target.DnsName, target);
        _byName.TryAdd(requested, pinned);
        if (pinned.NetBiosName.Length > 0)
        {
            _byName.TryAdd(pinned.NetBiosName, pinned);
        }
    }

    private KnownDomains? _known;

    /// <summary>The domains of the default domain's forest (crossRef objects, with NetBIOS names) and its trusts; read once per process.</summary>
    private async Task<KnownDomains> KnownDomainsAsync(CancellationToken cancellationToken)
    {
        if (_known is { } known)
        {
            return known;
        }

        var home = await DefaultAsync(cancellationToken).ConfigureAwait(false);
        var exact = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var forestSuffixes = new List<string>();
        foreach (var p in _options.Domains)
        {
            exact[Normalize(p.Name)] = p.Name;
        }

        var partitions = "CN=Partitions,CN=Configuration," + string.Join(",", home.Forest.Split('.', StringSplitOptions.RemoveEmptyEntries).Select(l => "DC=" + l));
        var crossRefs = await _executor.InvokeAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", partitions).With("SearchScope", "OneLevel")
                .With("LDAPFilter", "(&(objectClass=crossRef)(nETBIOSName=*))").With("Properties", new[] { "dnsRoot", "nETBIOSName" }).With("Server", home.Server),
            cancellationToken).ConfigureAwait(false);
        foreach (var x in crossRefs)
        {
            if (x.GetString("dnsRoot") is { } root)
            {
                exact[Normalize(root)] = root;
                if (x.GetString("nETBIOSName") is { Length: > 0 } nb)
                {
                    exact[nb] = root;
                }
            }
        }

        IReadOnlyList<AdRecord> trusts = [];
        try
        {
            trusts = await _executor.InvokeAsync(
                AdCommand.Create(AdCmdlets.GetADTrust).With("Filter", "*").With("Properties", new[] { "flatName" }).With("Server", home.Server), cancellationToken).ConfigureAwait(false);
        }
        catch (AdCommandException ex) when (ex.Kind is AdErrorKind.AccessDenied or AdErrorKind.NotFound)
        {
        }

        foreach (var trust in trusts)
        {
            if (trust.GetString("Target") is not { Length: > 0 } target)
            {
                continue;
            }

            exact[Normalize(target)] = target;
            if (trust.GetString("flatName") is { Length: > 0 } flat)
            {
                exact[flat] = target;
            }

            if (trust.GetBoolean("ForestTransitive") == true)
            {
                forestSuffixes.Add("." + Normalize(target));
            }
        }

        _known = new KnownDomains(exact, forestSuffixes);
        return _known;
    }

    private sealed record KnownDomains(Dictionary<string, string> Exact, List<string> ForestSuffixes)
    {
        public IEnumerable<string> Names => Exact.Values.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase);

        public string? DnsNameOf(string name) =>
            Exact.TryGetValue(name, out var dns) ? dns
            : ForestSuffixes.Any(s => name.EndsWith(s, StringComparison.OrdinalIgnoreCase)) ? name
            : null;
    }

    public async Task<string> GetGlobalCatalogAsync(string? domain, CancellationToken cancellationToken)
    {
        var target = await ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        if (_globalCatalogs.TryGetValue(target.Forest, out var gc))
        {
            return gc;
        }

        var host = await DiscoverAsync(target.Forest, "GlobalCatalog", cancellationToken).ConfigureAwait(false);
        gc = host + ":3268";
        _globalCatalogs[target.Forest] = gc;
        return gc;
    }

    private async Task<string> DiscoverAsync(string? domainName, string service, CancellationToken cancellationToken)
    {
        var command = AdCommand.Create(AdCmdlets.GetADDomainController).Switch("Discover").With("Service", service).With("DomainName", domainName);
        var rows = await _executor.InvokeAsync(command, cancellationToken).ConfigureAwait(false);
        var host = rows.Select(r => r.GetString("HostName")).FirstOrDefault(h => !string.IsNullOrWhiteSpace(h));
        return host ?? throw new AdCommandException(AdErrorKind.Transient, command.Name, $"No domain controller offering {service} was found for {domainName ?? "the computer's domain"}.");
    }
}
