using System.Collections.Concurrent;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;

namespace ActiveDirectoryMCP.Core.Directory;

/// <summary>
/// Resolves schemaIDGUID / rightsGuid values to attribute, class, property-set or extended-right names. Only the GUIDs that are
/// asked for are looked up (targeted LDAP queries), and results are cached per forest.
/// </summary>
public sealed class SchemaGuidMap
{
    private const int ChunkSize = 40;
    private readonly IAdCommandExecutor _executor;
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Guid, string?>> _byForest = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (string Schema, string Config)> _namingContexts = new(StringComparer.OrdinalIgnoreCase);

    public SchemaGuidMap(IAdCommandExecutor executor) => _executor = executor;

    public async Task<IReadOnlyDictionary<Guid, string>> ResolveAsync(DomainTarget domain, IEnumerable<Guid> guids, CancellationToken cancellationToken)
    {
        var cache = _byForest.GetOrAdd(domain.Forest, _ => new ConcurrentDictionary<Guid, string?>());
        var missing = guids.Distinct().Where(g => !cache.ContainsKey(g)).ToList();
        if (missing.Count > 0)
        {
            var (schemaNc, configNc) = await NamingContextsAsync(domain, cancellationToken).ConfigureAwait(false);
            foreach (var chunk in missing.Chunk(ChunkSize))
            {
                var schemaFilter = LdapFilter.Or(chunk.Select(g => $"(schemaIDGUID={LdapFilter.EscapeBytes(g.ToByteArray())})").ToArray());
                foreach (var row in await QueryAsync(domain, schemaNc, schemaFilter, ["lDAPDisplayName", "schemaIDGUID"], cancellationToken).ConfigureAwait(false))
                {
                    if (TryGuidFromBase64(row.GetString("schemaIDGUID"), out var g))
                    {
                        cache[g] = row.GetString("lDAPDisplayName");
                    }
                }

                var rightsFilter = LdapFilter.And("(objectClass=controlAccessRight)", LdapFilter.Or(chunk.Select(g => LdapFilter.Equal("rightsGuid", g.ToString())).ToArray()));
                foreach (var row in await QueryAsync(domain, "CN=Extended-Rights," + configNc, rightsFilter, ["rightsGuid", "displayName"], cancellationToken).ConfigureAwait(false))
                {
                    if (Guid.TryParse(row.GetString("rightsGuid"), out var g))
                    {
                        cache.TryAdd(g, row.GetString("displayName"));
                    }
                }

                foreach (var g in chunk)
                {
                    cache.TryAdd(g, null);
                }
            }
        }

        return guids.Distinct().Where(g => cache.TryGetValue(g, out var n) && n is not null).ToDictionary(g => g, g => cache[g]!);
    }

    private async Task<(string Schema, string Config)> NamingContextsAsync(DomainTarget domain, CancellationToken cancellationToken)
    {
        if (_namingContexts.TryGetValue(domain.Forest, out var known))
        {
            return known;
        }

        var rootDse = (await _executor.InvokeAsync(AdCommand.Create(AdCmdlets.GetADRootDSE).With("Server", domain.Server), cancellationToken).ConfigureAwait(false)).Single();
        var contexts = (rootDse.GetString("schemaNamingContext") ?? string.Empty, rootDse.GetString("configurationNamingContext") ?? string.Empty);
        _namingContexts[domain.Forest] = contexts;
        return contexts;
    }

    private Task<IReadOnlyList<AdRecord>> QueryAsync(DomainTarget domain, string searchBase, string filter, string[] properties, CancellationToken cancellationToken) =>
        _executor.InvokeAsync(
            AdCommand.Create(AdCmdlets.GetADObject).With("SearchBase", searchBase).With("LDAPFilter", filter).With("Properties", properties).With("Server", domain.Server),
            cancellationToken);

    private static bool TryGuidFromBase64(string? value, out Guid guid)
    {
        guid = Guid.Empty;
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        try
        {
            var bytes = Convert.FromBase64String(value);
            if (bytes.Length != 16)
            {
                return false;
            }

            guid = new Guid(bytes);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
