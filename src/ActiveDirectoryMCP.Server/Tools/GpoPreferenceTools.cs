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

public sealed record GpoPreferenceLocalUsersAndGroupsResult(
    string Gpo, Guid GpoId, string Context, string Path, IReadOnlyList<PreferenceLocalGroupItem> Groups, IReadOnlyList<PreferenceLocalUserItem> Users, string Server);

public sealed record GpoPreferenceServicesResult(string Gpo, Guid GpoId, string Path, IReadOnlyList<PreferenceServiceItem> Items, string Server);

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

    [McpServerTool(Name = "ad_get_gpo_preference_local_users_and_groups", Title = "GPO local users and groups preferences", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the Group Policy Preferences local users and groups items of a GPO (Computer or User Configuration > Preferences > Control Panel Settings > "
        + "Local Users and Groups), read from its Groups.xml on the domain controller. Groups: name and SID (built-in groups by SID), action (Create, Replace, Update, "
        + "Delete), new name, description, whether all member users or groups are deleted first, and the members the item adds or removes. Users: name or built-in "
        + "account (Administrator, Guest), action, new name, full name, description, account and password options, account expiry, and the stored cpassword "
        + "attribute as it is in the file (MS14-025; GPMC no longer writes it). Order is the processing order across groups and users; collections, item-level "
        + "targeting and options are shown for each item.")]
    public Task<GpoPreferenceLocalUsersAndGroupsResult> GetGpoPreferenceLocalUsersAndGroups(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Computer or User Configuration.")] GpoPreferenceContext context = GpoPreferenceContext.Computer,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var row = await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(row);
        var path = EditEngine.PreferenceGroupsPath(context == GpoPreferenceContext.Computer);
        var file = PreferenceGroups.Parse(await _files.ReadTextAsync(target.Server, target.DnsName, id, path, cancellationToken).ConfigureAwait(false));
        return new GpoPreferenceLocalUsersAndGroupsResult(row.GetString("DisplayName") ?? gpo, id, context.ToString(), GpoFiles.PathOf(target.Server, target.DnsName, id, path),
            file.Groups, file.Users, target.Server);
    });

    [McpServerTool(Name = "ad_get_gpo_preference_services", Title = "GPO service preferences", ReadOnly = true, Idempotent = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Returns the Group Policy Preferences service items of a GPO (Computer Configuration > Preferences > Control Panel Settings > Services), read from its "
        + "Services.xml on the domain controller, in processing order: service name, startup type (NoChange, Automatic, Manual, Disabled, or the file's value when "
        + "GPMC does not write it), service action (NoChange, Start, Stop, Restart), the wait in seconds, the log-on account, the stored cpassword attribute as it "
        + "is in the file (MS14-025), the recovery actions, and the collection, item-level targeting and options of each item.")]
    public Task<GpoPreferenceServicesResult> GetGpoPreferenceServices(
        [Description("GPO display name or GUID.")] string gpo,
        [Description("Only the items of this service (its short name, for example Spooler).")] string? serviceName = null,
        [Description(DomainText)] string? domain = null,
        CancellationToken cancellationToken = default) => ToolRunner.RunAsync(async () =>
    {
        var target = await _ad.Domains.ResolveAsync(domain, cancellationToken).ConfigureAwait(false);
        var row = await GpoLookup.GetAsync(_ad, target, target.Server, gpo, cancellationToken).ConfigureAwait(false);
        var id = GpoLookup.IdOf(row);
        var file = PreferenceServices.Parse(await _files.ReadTextAsync(target.Server, target.DnsName, id, EditEngine.PreferenceServicesPath, cancellationToken).ConfigureAwait(false));
        var items = string.IsNullOrWhiteSpace(serviceName) ? file.Items : file.Matching(PreferenceServices.ServiceName(serviceName));
        return new GpoPreferenceServicesResult(row.GetString("DisplayName") ?? gpo, id, GpoFiles.PathOf(target.Server, target.DnsName, id, EditEngine.PreferenceServicesPath),
            items, target.Server);
    });
}
