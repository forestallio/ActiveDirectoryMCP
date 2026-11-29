using System.ComponentModel;
using System.Text.Json.Serialization;
using ActiveDirectoryMCP.Core.Gpo;
using ActiveDirectoryMCP.Server.Edit;
using ModelContextProtocol.Server;

namespace ActiveDirectoryMCP.Server.Tools;

[JsonConverter(typeof(JsonStringEnumConverter<GpoPreferenceContext>))]
public enum GpoPreferenceContext
{
    Computer,
    User,
}

public sealed record GpoPreferenceRegistryResult(string Gpo, Guid GpoId, string Context, string Path, IReadOnlyList<PreferenceRegistryItem> Items, string Server);

[McpServerToolType]
public sealed class GpoPreferenceTools
{
    private const string DomainText = "DNS or NetBIOS name of the domain: a domain of the forest, of a trust, or a configured profile. Default: the configured default domain or the computer's domain.";
    private readonly AdContext _ad;
    private readonly IGpoFiles _files;

    public GpoPreferenceTools(AdContext ad, IGpoFiles files)
    {
        _ad = ad;
        _files = files;
    }

    [McpServerTool(Name = "ad_get_gpo_preference_registry", Title = "GPO registry preferences", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the Group Policy Preferences registry items of a GPO (Computer or User Configuration > Preferences > Windows Settings > Registry), read from its "
        + "Registry.xml on the domain controller, in processing order: hive, key, value name, type, value, action (Create, Replace, Update, Delete), disabled, the "
        + "collection an item is in, whether it has item-level targeting, and its options. String values are returned in full (Get-GPPrefRegistryValue cuts their "
        + "last character).")]
    public Task<GpoPreferenceRegistryResult> GetGpoPreferenceRegistry(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Computer or User Configuration.")] GpoPreferenceContext context = GpoPreferenceContext.Computer,
        [Description("Only items under this key, for example HKLM\\Software\\Contoso.")] string? key = null,
        [Description("Only items of this value name (with key).")] string? valueName = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var row = await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(row);
        var machine = context == GpoPreferenceContext.Computer;
        var path = EditEngine.PreferenceRegistryPath(machine);
        var items = PreferenceRegistry.Parse(await _files.ReadTextAsync(target.Server, target.DnsName, id, path, cancellationToken).ConfigureAwait(false)).Items;
        if (!string.IsNullOrWhiteSpace(key))
        {
            var (hive, sub) = PreferenceRegistry.SplitKey(key);
            items = items.Where(i => string.Equals(i.Hive, hive, StringComparison.OrdinalIgnoreCase)
                && (string.Equals(i.Key, sub, StringComparison.OrdinalIgnoreCase) || i.Key.StartsWith(sub + "\\", StringComparison.OrdinalIgnoreCase))
                && (string.IsNullOrEmpty(valueName) || string.Equals(i.ValueName, valueName, StringComparison.OrdinalIgnoreCase))).ToList();
        }

        return new GpoPreferenceRegistryResult(row.GetString("DisplayName") ?? gpo, id, context.ToString(), GpoFiles.PathOf(target.Server, target.DnsName, id, path), items, target.Server);
    });
}
