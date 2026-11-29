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

    public async Task<DomainTarget> ResolveAsync(string? domain, CancellationToken cancellationToken)
    {
        var name = string.IsNullOrWhiteSpace(domain)
            ? (_options.Domains.FirstOrDefault(d => d.Default) ?? _options.Domains.FirstOrDefault())?.Name
            : domain.Trim();
        var key = name ?? string.Empty;
        if (_byName.TryGetValue(key, out var cached))
        {
            return cached;
        }

        var profile = name is null ? null : _options.Domains.FirstOrDefault(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase));
        var server = string.IsNullOrWhiteSpace(profile?.Server) ? await DiscoverAsync(name, "ADWS", cancellationToken).ConfigureAwait(false) : profile!.Server!;
        var rows = await _executor.InvokeAsync(AdCommand.Create(AdCmdlets.GetADDomain).With("Server", server), cancellationToken).ConfigureAwait(false);
        var d = rows.Count == 1 ? rows[0] : throw new AdCommandException(AdErrorKind.Other, AdCmdlets.GetADDomain, $"Get-ADDomain returned {rows.Count} objects for server {server}.");
        var target = new DomainTarget(
            d.GetString("DNSRoot") ?? name ?? server,
            server,
            d.GetString("DistinguishedName") ?? string.Empty,
            d.GetString("NetBIOSName") ?? string.Empty,
            d.GetString("DomainSID") ?? string.Empty,
            d.GetString("Forest") ?? string.Empty);
        _byName[key] = target;
        _byName[target.DnsName] = target;
        return target;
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
