using System.Globalization;
using System.Xml.Linq;

namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>One service preference item of a GPO, as Services.xml describes it. EncryptedPassword is the cpassword attribute as stored (MS14-025).</summary>
public sealed record PreferenceServiceItem(
    int Order,
    string ServiceName,
    string StartupType,
    string ServiceAction,
    int? Timeout,
    string? AccountName,
    string? EncryptedPassword,
    string? FirstFailure,
    string? SecondFailure,
    string? ThirdFailure,
    string? ResetFailCountDelay,
    string? RestartServiceDelay,
    string? Program,
    string? Arguments,
    bool Disabled,
    string? Collection,
    bool HasTargeting,
    bool RemoveWhenNotApplied,
    bool RunInUserContext,
    string? Uid,
    string? Changed);

/// <summary>
/// A GPO's Group Policy Preferences services, Machine\Preferences\Services\Services.xml (MS-GPPREF 2.2.1.19), read and written here (there is no cmdlet).
/// The tools set the startup type, the service action and the wait; an existing item's log-on account and recovery settings stay as they are. Items are
/// changed in place as in <see cref="PreferenceFile"/>.
/// </summary>
public sealed class PreferenceServices : PreferenceFile
{
    public const string RootClsid = "{2CFB484A-4E96-4b5d-A0B6-093D2F91E6AE}";
    public const string ItemClsid = "{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}";

    /// <summary>The startup types GPMC's editor writes (the client also knows BOOT, SYSTEM and AUTODELAYED; those are read as they are).</summary>
    public static readonly IReadOnlyDictionary<string, string> StartupTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["NoChange"] = "NOCHANGE", ["Automatic"] = "AUTOMATIC", ["Manual"] = "MANUAL", ["Disabled"] = "DISABLED",
    };

    /// <summary>The service actions GPMC's editor writes (RESTART_IF_REQUIRED is read as it is).</summary>
    public static readonly IReadOnlyDictionary<string, string> ServiceActions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["NoChange"] = "NOCHANGE", ["Start"] = "START", ["Stop"] = "STOP", ["Restart"] = "RESTART",
    };

    private PreferenceServices(XDocument document)
        : base(document, "NTService")
    {
    }

    public static PreferenceServices Parse(string? text) => new(Load(text, "Services.xml", "NTServices", RootClsid));

    public IReadOnlyList<PreferenceServiceItem> Items => Ordered(_ => true).Select(x => Describe(x.Item, x.Order)).ToList();

    public IReadOnlyList<PreferenceServiceItem> Matching(string serviceName) => Ordered(e => Matches(e, serviceName)).Select(x => Describe(x.Item, x.Order)).ToList();

    public IReadOnlyList<string> MatchingXml(string serviceName) => MatchingXml(e => Matches(e, serviceName));

    public void RestoreMatching(string serviceName, IEnumerable<string> itemsXml) => RestoreMatching(e => Matches(e, serviceName), itemsXml);

    public int Remove(string serviceName) => Remove(e => Matches(e, serviceName));

    /// <summary>
    /// Makes one item the service's only item: the first existing item is changed (its account, recovery settings, targeting and options stay), or a new
    /// item is added at the end. A null startup type, action or wait keeps the item's (a new item: NoChange, NoChange, 30 seconds). Returns how many further
    /// items of the service were removed.
    /// </summary>
    public int Set(string serviceName, string? startupType, string? serviceAction, int? timeoutSeconds, bool disabled, DateTime changedUtc)
    {
        var startup = startupType is null ? null : StartupTypes.TryGetValue(startupType, out var s) ? s
            : throw new ArgumentException($"Unknown startup type '{startupType}'. Use NoChange, Automatic, Manual or Disabled.");
        var action = serviceAction is null ? null : ServiceActions.TryGetValue(serviceAction, out var a) ? a
            : throw new ArgumentException($"Unknown service action '{serviceAction}'. Use NoChange, Start, Stop or Restart.");
        if (timeoutSeconds is < 0 or > 255)
        {
            throw new ArgumentException("timeoutSeconds is from 0 to 255 (MS-GPPREF stores it in one byte).");
        }

        var matches = Elements().Where(e => Matches(e, serviceName)).ToList();
        var item = Prepare(matches, "NTService", ItemClsid);
        var p = Stamp(item, serviceName, int.TryParse(Attribute(item, "image"), out var image) && matches.Count > 0 ? image : 2, changedUtc, disabled);
        SetAll(p,
            ("startupType", startup ?? Attribute(p, "startupType") ?? "NOCHANGE"),
            ("serviceName", serviceName),
            ("serviceAction", action ?? Attribute(p, "serviceAction") ?? "NOCHANGE"),
            ("timeout", (timeoutSeconds ?? (int.TryParse(Attribute(p, "timeout"), out var t) ? t : 30)).ToString(CultureInfo.InvariantCulture)));
        return Put(matches, item);
    }

    /// <summary>Checks a service name: not empty, no path separators.</summary>
    public static string ServiceName(string? name)
    {
        var text = (name ?? string.Empty).Trim();
        return text.Length == 0 ? throw new ArgumentException("serviceName is empty.")
            : text.IndexOfAny(['\\', '/']) >= 0 || text.Length > 256 ? throw new ArgumentException($"'{text}' is not a service name (the short name, for example Spooler).")
            : text;
    }

    /// <summary>A short readable line for a service's items, for results and records.</summary>
    public static string Summary(IReadOnlyList<PreferenceServiceItem> items) =>
        items.Count == 0 ? "no items" : string.Join("; ", items.Select(i =>
            $"startup {i.StartupType}, action {i.ServiceAction}" + (i.Timeout is { } t ? $", wait {t} s" : string.Empty)
            + (i.AccountName is null ? string.Empty : $", log on as {i.AccountName}") + (i.EncryptedPassword is null ? string.Empty : " (stored password)")
            + (i.FirstFailure is null && i.SecondFailure is null && i.ThirdFailure is null ? string.Empty : $", recovery {i.FirstFailure}/{i.SecondFailure}/{i.ThirdFailure}")
            + Notes(i.Disabled, i.HasTargeting, i.Collection)));

    private static bool Matches(XElement item, string serviceName) =>
        string.Equals(Attribute(item.Element("Properties")!, "serviceName"), serviceName, StringComparison.OrdinalIgnoreCase);

    private static string Friendly(IReadOnlyDictionary<string, string> names, string? value) =>
        names.FirstOrDefault(n => string.Equals(n.Value, value, StringComparison.OrdinalIgnoreCase)).Key ?? value ?? "NoChange";

    private static PreferenceServiceItem Describe(XElement item, int order)
    {
        var p = item.Element("Properties")!;
        var info = Info(item);
        return new PreferenceServiceItem(order, Attribute(p, "serviceName") ?? string.Empty, Friendly(StartupTypes, Attribute(p, "startupType")),
            Friendly(ServiceActions, Attribute(p, "serviceAction")), int.TryParse(Attribute(p, "timeout"), NumberStyles.None, CultureInfo.InvariantCulture, out var t) ? t : null,
            Text(p, "accountName"), Text(p, "cpassword"), Text(p, "firstFailure"), Text(p, "secondFailure"), Text(p, "thirdFailure"), Text(p, "resetFailCountDelay"),
            Text(p, "restartServiceDelay"), Text(p, "program"), Text(p, "args"),
            info.Disabled, info.Collection, info.HasTargeting, info.RemoveWhenNotApplied, info.RunInUserContext, info.Uid, info.Changed);
    }
}
