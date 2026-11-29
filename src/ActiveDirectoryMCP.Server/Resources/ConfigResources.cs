using System.ComponentModel;
using System.Reflection;
using System.Text.Json;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Audit;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Resources;

[McpServerResourceType]
public sealed class ConfigResources
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly ActiveDirectoryMcpOptions _options;
    private readonly IDomainResolver _domains;
    private readonly AuditLog _audit;

    public ConfigResources(ActiveDirectoryMcpOptions options, IDomainResolver domains, AuditLog audit)
    {
        _options = options;
        _domains = domains;
        _audit = audit;
    }

    [McpServerResource(UriTemplate = "admcp://config/effective", Name = "effective_config", Title = "Effective configuration", MimeType = "application/json")]
    [Description("Mode, identity, default domain with its pinned domain controller, other resolved domains, limits, and the audit and change log folders of this ActiveDirectoryMCP process.")]
    public async Task<string> GetEffectiveConfig(CancellationToken cancellationToken)
    {
        object defaultDomain;
        try
        {
            defaultDomain = await _domains.ResolveAsync(null, cancellationToken).ConfigureAwait(false);
        }
        catch (AdCommandException ex)
        {
            defaultDomain = new { error = ex.Message };
        }

        return JsonSerializer.Serialize(
            new
            {
                version = typeof(ConfigResources).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion,
                mode = _options.Mode.ToString(),
                identity = $"{Environment.UserDomainName}\\{Environment.UserName}",
                machine = Environment.MachineName,
                defaultDomain,
                resolvedDomains = _domains.Resolved,
                configuredDomains = _options.Domains,
                limits = _options.Limits,
                audit = new { _options.Audit.Enabled, folder = _audit.Folder },
                changes = new { folder = Environment.ExpandEnvironmentVariables(_options.Changes.Path) },
            },
            Json);
    }
}
