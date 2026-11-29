using System.Xml.Linq;

namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>One member entry of a local group preference: the account (name, SID or both) and whether the item adds or removes it.</summary>
public sealed record PreferenceGroupMember(string? Name, string? Sid, string Action);

/// <summary>One local group preference item of a GPO, as Groups.xml describes it.</summary>
public sealed record PreferenceLocalGroupItem(
    int Order,
    string GroupName,
    string? GroupSid,
    string Action,
    string? NewName,
    string? Description,
    bool DeleteAllUsers,
    bool DeleteAllGroups,
    IReadOnlyList<PreferenceGroupMember> Members,
    bool Disabled,
    string? Collection,
    bool HasTargeting,
    bool RemoveWhenNotApplied,
    bool RunInUserContext,
    string? Uid,
    string? Changed);

/// <summary>One local user preference item of a GPO, as Groups.xml describes it. EncryptedPassword is the cpassword attribute as stored (MS14-025).</summary>
public sealed record PreferenceLocalUserItem(
    int Order,
    string UserName,
    string? BuiltIn,
    string Action,
    string? NewName,
    string? FullName,
    string? Description,
    bool AccountDisabled,
    bool PasswordNeverExpires,
    bool CannotChangePassword,
    bool MustChangePassword,
    string? Expires,
    string? EncryptedPassword,
    bool Disabled,
    string? Collection,
    bool HasTargeting,
    bool RemoveWhenNotApplied,
    bool RunInUserContext,
    string? Uid,
    string? Changed);

/// <summary>A local group an item is for: by SID when it has one (built-in groups), else by name.</summary>
public sealed record LocalGroupKey(string? Sid, string Name)
{
    public override string ToString() => Sid is null ? Name : $"{Name} ({Sid})";
}

/// <summary>A local user an item is for: a built-in account (RID_ADMIN, RID_GUEST) or a name.</summary>
public sealed record LocalUserKey(string? BuiltIn, string Name)
{
    public override string ToString() => Name;
}

/// <summary>The changes to one local group item. Null leaves a property as the item has it (a new item: empty or off).</summary>
public sealed record LocalGroupChange(
    string Action,
    string? NewName = null,
    string? Description = null,
    bool? DeleteAllUsers = null,
    bool? DeleteAllGroups = null,
    IReadOnlyList<PreferenceGroupMember>? Add = null,
    IReadOnlyList<PreferenceGroupMember>? Remove = null,
    IReadOnlyList<PreferenceGroupMember>? Drop = null,
    bool Disabled = false);

/// <summary>The changes to one local user item. Null leaves a property as the item has it (a new item: empty or off).</summary>
public sealed record LocalUserChange(
    string Action,
    string? NewName = null,
    string? FullName = null,
    string? Description = null,
    bool? AccountDisabled = null,
    bool? PasswordNeverExpires = null,
    bool? CannotChangePassword = null,
    bool? MustChangePassword = null,
    string? Expires = null,
    bool ClearStoredPassword = false,
    bool Disabled = false);

/// <summary>
/// A GPO's Group Policy Preferences local users and groups, Machine\ or User\Preferences\Groups\Groups.xml (MS-GPPREF 2.2.1.11), read and written here
/// (there is no cmdlet). Items are changed in place as in <see cref="PreferenceFile"/>. Passwords are not written: GPMC stopped writing cpassword with
/// MS14-025, and without a password the client creates an account only where the password policy allows an empty one.
/// </summary>
public sealed class PreferenceGroups : PreferenceFile
{
    public const string RootClsid = "{3125E937-EB16-4b4c-9934-544FC6D24D26}";
    public const string GroupClsid = "{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}";
    public const string UserClsid = "{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}";
    public const string BuiltInSuffix = " (built-in)";

    /// <summary>The built-in accounts GPMC offers, as subAuthority values.</summary>
    public static readonly IReadOnlyDictionary<string, string> BuiltInUsers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["Administrator"] = "RID_ADMIN", ["Guest"] = "RID_GUEST",
    };

    private PreferenceGroups(XDocument document)
        : base(document, "Group", "User")
    {
    }

    public static PreferenceGroups Parse(string? text) => new(Load(text, "Groups.xml", "Groups", RootClsid));

    public IReadOnlyList<PreferenceLocalGroupItem> Groups => Ordered(e => e.Name.LocalName == "Group").Select(x => DescribeGroup(x.Item, x.Order)).ToList();

    public IReadOnlyList<PreferenceLocalUserItem> Users => Ordered(e => e.Name.LocalName == "User").Select(x => DescribeUser(x.Item, x.Order)).ToList();

    public IReadOnlyList<PreferenceLocalGroupItem> Matching(LocalGroupKey group) => Ordered(e => Matches(e, group)).Select(x => DescribeGroup(x.Item, x.Order)).ToList();

    public IReadOnlyList<PreferenceLocalUserItem> Matching(LocalUserKey user) => Ordered(e => Matches(e, user)).Select(x => DescribeUser(x.Item, x.Order)).ToList();

    public IReadOnlyList<string> MatchingXml(LocalGroupKey group) => MatchingXml(e => Matches(e, group));

    public IReadOnlyList<string> MatchingXml(LocalUserKey user) => MatchingXml(e => Matches(e, user));

    public void RestoreMatching(LocalGroupKey group, IEnumerable<string> itemsXml) => RestoreMatching(e => Matches(e, group), itemsXml);

    public void RestoreMatching(LocalUserKey user, IEnumerable<string> itemsXml) => RestoreMatching(e => Matches(e, user), itemsXml);

    public int Remove(LocalGroupKey group) => Remove(e => Matches(e, group));

    public int Remove(LocalUserKey user) => Remove(e => Matches(e, user));

    /// <summary>Makes one item the group's only item (the first one changed in place); returns how many further items of the group were removed.</summary>
    public int Set(LocalGroupKey group, LocalGroupChange change, DateTime changedUtc)
    {
        var a = ActionOf(change.Action);
        var matches = Elements().Where(e => Matches(e, group)).ToList();
        var item = Prepare(matches, "Group", GroupClsid);
        var p = Stamp(item, group.Name, a.Image, changedUtc, change.Disabled);
        SetAll(p,
            ("action", a.Letter.ToString()),
            ("newName", a.Letter == 'U' ? change.NewName ?? Attribute(p, "newName") ?? string.Empty : string.Empty),
            ("description", change.Description ?? Attribute(p, "description") ?? string.Empty),
            ("deleteAllUsers", Bit(change.DeleteAllUsers, p, "deleteAllUsers")),
            ("deleteAllGroups", Bit(change.DeleteAllGroups, p, "deleteAllGroups")),
            ("removeAccounts", Attribute(p, "removeAccounts") ?? "0"),
            ("groupSid", group.Sid ?? Attribute(p, "groupSid") ?? string.Empty),
            ("groupName", group.Name));
        var members = p.Element("Members");
        if (members is null)
        {
            members = new XElement("Members");
            p.Add(members);
        }

        foreach (var (entries, action) in new[] { (change.Drop, (string?)null), (change.Add, "ADD"), (change.Remove, "REMOVE") })
        {
            foreach (var entry in entries ?? [])
            {
                members.Elements("Member").Where(m => SameAccount(m, entry)).Remove();
                if (action is not null)
                {
                    members.Add(new XElement("Member", new XAttribute("name", entry.Name ?? string.Empty), new XAttribute("action", action), new XAttribute("sid", entry.Sid ?? string.Empty)));
                }
            }
        }

        return Put(matches, item);
    }

    /// <summary>Makes one item the user's only item (the first one changed in place); returns how many further items of the user were removed.</summary>
    public int Set(LocalUserKey user, LocalUserChange change, DateTime changedUtc)
    {
        var a = ActionOf(change.Action);
        var matches = Elements().Where(e => Matches(e, user)).ToList();
        var item = Prepare(matches, "User", UserClsid);
        var p = Stamp(item, user.Name, a.Image, changedUtc, change.Disabled);
        SetAll(p,
            ("action", a.Letter.ToString()),
            ("newName", a.Letter == 'U' ? change.NewName ?? Attribute(p, "newName") ?? string.Empty : string.Empty),
            ("fullName", change.FullName ?? Attribute(p, "fullName") ?? string.Empty),
            ("description", change.Description ?? Attribute(p, "description") ?? string.Empty),
            ("cpassword", change.ClearStoredPassword ? null : Attribute(p, "cpassword")),
            ("changeLogon", Bit(change.MustChangePassword, p, "changeLogon")),
            ("noChange", Bit(change.CannotChangePassword, p, "noChange")),
            ("neverExpires", Bit(change.PasswordNeverExpires, p, "neverExpires")),
            ("acctDisabled", Bit(change.AccountDisabled, p, "acctDisabled")),
            ("expires", change.Expires is null ? Attribute(p, "expires") : change.Expires.Length == 0 ? null : change.Expires),
            ("subAuthority", user.BuiltIn),
            ("userName", user.Name));
        return Put(matches, item);
    }

    /// <summary>
    /// The key for a group given as a SID or name: a built-in group (by SID, its English name, or the name with " (built-in)" or BUILTIN\) gets its SID and
    /// GPMC's "Name (built-in)"; any other SID is kept with itself as name; any other name is a local group of that name.
    /// </summary>
    public static LocalGroupKey GroupKey(string group)
    {
        var text = (group ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            throw new ArgumentException("group is empty.");
        }

        if (text.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            var sid = text.ToUpperInvariant();
            return LocalGroups.NameOf(sid) is { } known ? new LocalGroupKey(sid, known + BuiltInSuffix) : new LocalGroupKey(sid, sid);
        }

        var bare = Bare(text);
        if (bare.StartsWith(@"BUILTIN\", StringComparison.OrdinalIgnoreCase))
        {
            bare = bare[8..];
        }

        return LocalGroups.SidOf(bare) is { } builtIn ? new LocalGroupKey(builtIn, LocalGroups.NameOf(builtIn) + BuiltInSuffix)
            : text.Contains('\\') ? throw new ArgumentException($"'{text}' is not a local group: give a local group name or SID (domain groups are members, not the group).")
            : new LocalGroupKey(null, text);
    }

    /// <summary>The key for a user: a built-in account by its English name (GPMC's "Administrator (built-in)"), or a local user name.</summary>
    public static LocalUserKey UserKey(string? userName, string? builtIn)
    {
        if (!string.IsNullOrWhiteSpace(builtIn))
        {
            var name = Bare(builtIn.Trim());
            return BuiltInUsers.TryGetValue(name, out var rid) ? new LocalUserKey(rid, BuiltInUsers.First(b => b.Value == rid).Key + BuiltInSuffix)
                : throw new ArgumentException($"Unknown built-in account '{builtIn}'. Use Administrator or Guest.");
        }

        var text = (userName ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            throw new ArgumentException("userName is empty (or give builtIn).");
        }

        if (text.Contains('\\') || text.Contains('@'))
        {
            throw new ArgumentException($"'{text}' is not a local user name: give the name without a domain.");
        }

        // "Administrator (built-in)" as GPMC shows it means the built-in account; a plain "Administrator" is the local user of that name.
        return text.EndsWith(BuiltInSuffix, StringComparison.OrdinalIgnoreCase) && BuiltInUsers.ContainsKey(Bare(text))
            ? UserKey(userName: null, builtIn: Bare(text)) : new LocalUserKey(null, text);
    }

    /// <summary>A short readable line for a group's items, for results and records.</summary>
    public static string Summary(IReadOnlyList<PreferenceLocalGroupItem> items) =>
        items.Count == 0 ? "no items" : string.Join("; ", items.Select(i =>
            i.Action + (i.NewName is null ? string.Empty : $" rename to '{i.NewName}'") + (i.Description is null ? string.Empty : $" description '{i.Description}'")
            + (i.DeleteAllUsers ? " delete all member users" : string.Empty) + (i.DeleteAllGroups ? " delete all member groups" : string.Empty)
            + (i.Members.Count == 0 ? string.Empty : " members: " + string.Join(", ", i.Members.Select(m => $"{(m.Action == "Remove" ? "-" : "+")}{m.Name ?? m.Sid}")))
            + Notes(i.Disabled, i.HasTargeting, i.Collection)));

    /// <summary>A short readable line for a user's items, for results and records.</summary>
    public static string Summary(IReadOnlyList<PreferenceLocalUserItem> items) =>
        items.Count == 0 ? "no items" : string.Join("; ", items.Select(i =>
            i.Action + (i.NewName is null ? string.Empty : $" rename to '{i.NewName}'") + (i.FullName is null ? string.Empty : $" full name '{i.FullName}'")
            + (i.Description is null ? string.Empty : $" description '{i.Description}'")
            + (i.AccountDisabled ? " account disabled" : string.Empty) + (i.PasswordNeverExpires ? " password never expires" : string.Empty)
            + (i.CannotChangePassword ? " cannot change password" : string.Empty) + (i.MustChangePassword ? " must change password" : string.Empty)
            + (i.Expires is null ? string.Empty : $" expires {i.Expires}") + (i.EncryptedPassword is null ? string.Empty : " (stored password)")
            + Notes(i.Disabled, i.HasTargeting, i.Collection)));

    private static string Bare(string name) => name.EndsWith(BuiltInSuffix, StringComparison.OrdinalIgnoreCase) ? name[..^BuiltInSuffix.Length].Trim() : name;

    private static string Bit(bool? value, XElement properties, string name) => value is { } v ? (v ? "1" : "0") : Flag(properties, name) ? "1" : "0";

    private static bool Matches(XElement item, LocalGroupKey group)
    {
        if (item.Name.LocalName != "Group")
        {
            return false;
        }

        var p = item.Element("Properties")!;
        var sid = Text(p, "groupSid");
        if (sid is not null && group.Sid is not null)
        {
            return string.Equals(sid, group.Sid, StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(Bare(Attribute(p, "groupName") ?? string.Empty), Bare(group.Name), StringComparison.OrdinalIgnoreCase);
    }

    private static bool Matches(XElement item, LocalUserKey user)
    {
        if (item.Name.LocalName != "User")
        {
            return false;
        }

        var p = item.Element("Properties")!;
        var rid = Text(p, "subAuthority");
        return rid is not null || user.BuiltIn is not null
            ? string.Equals(rid, user.BuiltIn, StringComparison.OrdinalIgnoreCase)
            : string.Equals(Attribute(p, "userName"), user.Name, StringComparison.OrdinalIgnoreCase);
    }

    private static bool SameAccount(XElement member, PreferenceGroupMember entry)
    {
        var sid = Text(member, "sid");
        return sid is not null && entry.Sid is not null
            ? string.Equals(sid, entry.Sid, StringComparison.OrdinalIgnoreCase)
            : entry.Name is not null && string.Equals(Attribute(member, "name"), entry.Name, StringComparison.OrdinalIgnoreCase);
    }

    private static PreferenceLocalGroupItem DescribeGroup(XElement item, int order)
    {
        var p = item.Element("Properties")!;
        var info = Info(item);
        var members = (p.Element("Members")?.Elements("Member") ?? []).Select(m => new PreferenceGroupMember(
            Text(m, "name"), Text(m, "sid"), string.Equals(Attribute(m, "action"), "REMOVE", StringComparison.OrdinalIgnoreCase) ? "Remove" : "Add")).ToList();
        return new PreferenceLocalGroupItem(order, Attribute(p, "groupName") ?? string.Empty, Text(p, "groupSid"), ActionName(Attribute(p, "action")),
            Text(p, "newName"), Text(p, "description"), Flag(p, "deleteAllUsers"), Flag(p, "deleteAllGroups"), members,
            info.Disabled, info.Collection, info.HasTargeting, info.RemoveWhenNotApplied, info.RunInUserContext, info.Uid, info.Changed);
    }

    private static PreferenceLocalUserItem DescribeUser(XElement item, int order)
    {
        var p = item.Element("Properties")!;
        var info = Info(item);
        var rid = Text(p, "subAuthority");
        var builtIn = rid is null ? null : BuiltInUsers.FirstOrDefault(b => string.Equals(b.Value, rid, StringComparison.OrdinalIgnoreCase)).Key ?? rid;
        return new PreferenceLocalUserItem(order, Attribute(p, "userName") ?? string.Empty, builtIn, ActionName(Attribute(p, "action")), Text(p, "newName"),
            Text(p, "fullName"), Text(p, "description"), Flag(p, "acctDisabled"), Flag(p, "neverExpires"), Flag(p, "noChange"), Flag(p, "changeLogon"),
            Text(p, "expires"), Text(p, "cpassword"),
            info.Disabled, info.Collection, info.HasTargeting, info.RemoveWhenNotApplied, info.RunInUserContext, info.Uid, info.Changed);
    }
}

/// <summary>The built-in local groups (S-1-5-32-*) with their English names, as GPMC's group list shows them.</summary>
public static class LocalGroups
{
    private static readonly (string Sid, string Name)[] BuiltIn =
    [
        ("S-1-5-32-544", "Administrators"),
        ("S-1-5-32-545", "Users"),
        ("S-1-5-32-546", "Guests"),
        ("S-1-5-32-547", "Power Users"),
        ("S-1-5-32-548", "Account Operators"),
        ("S-1-5-32-549", "Server Operators"),
        ("S-1-5-32-550", "Print Operators"),
        ("S-1-5-32-551", "Backup Operators"),
        ("S-1-5-32-552", "Replicator"),
        ("S-1-5-32-555", "Remote Desktop Users"),
        ("S-1-5-32-556", "Network Configuration Operators"),
        ("S-1-5-32-558", "Performance Monitor Users"),
        ("S-1-5-32-559", "Performance Log Users"),
        ("S-1-5-32-562", "Distributed COM Users"),
        ("S-1-5-32-568", "IIS_IUSRS"),
        ("S-1-5-32-569", "Cryptographic Operators"),
        ("S-1-5-32-573", "Event Log Readers"),
        ("S-1-5-32-574", "Certificate Service DCOM Access"),
        ("S-1-5-32-578", "Hyper-V Administrators"),
        ("S-1-5-32-579", "Access Control Assistance Operators"),
        ("S-1-5-32-580", "Remote Management Users"),
    ];

    public static string? NameOf(string sid) => BuiltIn.FirstOrDefault(b => string.Equals(b.Sid, sid, StringComparison.OrdinalIgnoreCase)).Name;

    public static string? SidOf(string name) => BuiltIn.FirstOrDefault(b => string.Equals(b.Name, name, StringComparison.OrdinalIgnoreCase)).Sid;
}
