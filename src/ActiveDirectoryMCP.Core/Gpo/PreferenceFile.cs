using System.Globalization;
using System.Xml.Linq;

namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>
/// What every Group Policy Preferences file (MS-GPPREF) has in common: a root element with a clsid, items (elements with a Properties child) in file order,
/// also inside Collection elements, and the common item attributes. An item is changed in place (its uid, item-level targeting and options stay); further
/// items for the same thing are removed; every other item and collection stays as it is. Rollbacks put items back as compact XML.
/// </summary>
public abstract class PreferenceFile
{
    private readonly XDocument _document;
    private readonly HashSet<string> _itemNames;

    protected PreferenceFile(XDocument document, params string[] itemNames)
    {
        _document = document;
        _itemNames = new HashSet<string>(itemNames, StringComparer.Ordinal);
    }

    /// <summary>Parses the file text (null or blank: an empty file with this root). XDocument.Parse prohibits DTDs and resolves no external entities.</summary>
    protected static XDocument Load(string? text, string fileName, string rootName, string rootClsid)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new XDocument(new XElement(rootName, new XAttribute("clsid", rootClsid)));
        }

        var document = XDocument.Parse(text.TrimStart('﻿'));
        return document.Root?.Name.LocalName == rootName ? document : throw new ArgumentException($"{fileName} has no {rootName} root element.");
    }

    public bool HasItems => Elements().Any();

    /// <summary>The file text with an XML declaration, as GPMC writes it (the caller writes it as UTF-8 with a byte order mark).</summary>
    public string Format() => "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n" + _document.Root!.ToString().Replace("\n", "\r\n", StringComparison.Ordinal).Replace("\r\r\n", "\r\n", StringComparison.Ordinal) + "\r\n";

    /// <summary>Every item in file order, also those inside collections.</summary>
    protected IEnumerable<XElement> Elements() => _document.Root!.Descendants().Where(e => _itemNames.Contains(e.Name.LocalName) && e.Element("Properties") is not null);

    protected IReadOnlyList<(XElement Item, int Order)> Ordered(Func<XElement, bool> match) =>
        Elements().Select((e, i) => (e, i + 1)).Where(x => match(x.e)).ToList();

    /// <summary>The matching items as compact XML, for change records and their consistency check.</summary>
    protected IReadOnlyList<string> MatchingXml(Func<XElement, bool> match) => Elements().Where(match).Select(e => e.ToString(SaveOptions.DisableFormatting)).ToList();

    /// <summary>Puts items (compact XML from <see cref="MatchingXml"/>) in place of the matching items: where the first of them is, else at the end.</summary>
    protected void RestoreMatching(Func<XElement, bool> match, IEnumerable<string> itemsXml) =>
        Replace(Elements().Where(match).ToList(), itemsXml.Select(x => XElement.Parse(x)).ToList());

    /// <summary>Removes every matching item; returns how many there were.</summary>
    protected int Remove(Func<XElement, bool> match)
    {
        var matches = Elements().Where(match).ToList();
        Replace(matches, []);
        return matches.Count;
    }

    /// <summary>
    /// Makes <paramref name="item"/> the only matching item: it takes the place of the first match (same parent and position), or goes to the end of the root.
    /// Returns how many further matching items were removed.
    /// </summary>
    protected int Put(IReadOnlyList<XElement> matches, XElement item)
    {
        Replace(matches, [item]);
        return Math.Max(0, matches.Count - 1);
    }

    /// <summary>
    /// A copy of the first match to change, or a new item with GPMC's attribute order: clsid, name, the <paramref name="afterName"/> attributes, image, changed,
    /// uid (a new one).
    /// </summary>
    protected static XElement Prepare(IReadOnlyList<XElement> matches, string elementName, string clsid, params string[] afterName) =>
        matches.FirstOrDefault() is { } first ? new XElement(first) : new XElement(elementName,
            new[] { new XAttribute("clsid", clsid), new XAttribute("name", string.Empty) }
                .Concat(afterName.Select(a => new XAttribute(a, string.Empty)))
                .Concat([new XAttribute("image", "0"), new XAttribute("changed", string.Empty), new XAttribute("uid", "{" + Guid.NewGuid().ToString().ToUpperInvariant() + "}")]));

    /// <summary>
    /// Sets the common attributes GPMC writes on every item and returns its Properties element (created when missing). An enabled item gets
    /// <paramref name="enabledValue"/> as its disabled attribute (null: no attribute).
    /// </summary>
    protected static XElement Stamp(XElement item, string name, int image, DateTime changedUtc, bool disabled, string? enabledValue = null)
    {
        item.SetAttributeValue("name", name);
        item.SetAttributeValue("image", image.ToString(CultureInfo.InvariantCulture));
        item.SetAttributeValue("changed", changedUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
        item.SetAttributeValue("disabled", disabled ? "1" : enabledValue);
        if (item.Element("Properties") is { } properties)
        {
            return properties;
        }

        properties = new XElement("Properties");
        item.AddFirst(properties);
        return properties;
    }

    /// <summary>Sets attributes of a new Properties element in the given order, or changes them in place on an existing one (null removes an attribute).</summary>
    protected static void SetAll(XElement properties, params (string Name, string? Value)[] attributes)
    {
        foreach (var (name, value) in attributes)
        {
            properties.SetAttributeValue(name, value);
        }
    }

    protected static string? Attribute(XElement element, string name) => element.Attribute(name)?.Value;

    protected static bool Flag(XElement element, string name) => element.Attribute(name)?.Value is "1" or "true";

    protected static string? Text(XElement element, string name) => element.Attribute(name)?.Value is { Length: > 0 } value ? value : null;

    /// <summary>The collections an item is in (outermost first, joined with \), or null.</summary>
    protected static string? CollectionOf(XElement item)
    {
        var collections = item.Ancestors("Collection").Reverse().Select(c => c.Attribute("name")?.Value ?? "?").ToList();
        return collections.Count == 0 ? null : string.Join("\\", collections);
    }

    protected static bool HasTargeting(XElement item) => item.Element("Filters") is { HasElements: true };

    protected static PreferenceItemInfo Info(XElement item) => new(
        Flag(item, "disabled"), CollectionOf(item), HasTargeting(item), Flag(item, "removePolicy"), Flag(item, "userContext"), Attribute(item, "uid"), Attribute(item, "changed"));

    /// <summary>The readable suffix for an item's state: disabled, targeting and collection.</summary>
    public static string Notes(bool disabled, bool hasTargeting, string? collection) =>
        (disabled ? " (disabled)" : string.Empty) + (hasTargeting ? " (item-level targeting)" : string.Empty) + (collection is null ? string.Empty : $" (in {collection})");

    /// <summary>Removes the old items and puts the new ones where the first old item was (same parent and position), or at the end of the root.</summary>
    private void Replace(IReadOnlyList<XElement> old, IReadOnlyList<XElement> replacement)
    {
        if (old.Count > 0)
        {
            var anchor = old[0];
            foreach (var item in replacement)
            {
                anchor.AddBeforeSelf(item);
            }

            foreach (var item in old)
            {
                item.Remove();
            }
        }
        else
        {
            _document.Root!.Add(replacement);
        }
    }

    /// <summary>The common item attributes, as the read tools return them.</summary>
    protected sealed record PreferenceItemInfo(bool Disabled, string? Collection, bool HasTargeting, bool RemoveWhenNotApplied, bool RunInUserContext, string? Uid, string? Changed);

    /// <summary>The preference actions and the image GPMC shows for each (Create 0, Replace 1, Update 2, Delete 3).</summary>
    protected static readonly IReadOnlyDictionary<string, (char Letter, int Image)> Actions = new Dictionary<string, (char, int)>(StringComparer.OrdinalIgnoreCase)
    {
        ["Create"] = ('C', 0), ["Replace"] = ('R', 1), ["Update"] = ('U', 2), ["Delete"] = ('D', 3),
    };

    protected static (char Letter, int Image) ActionOf(string action) =>
        Actions.TryGetValue(action, out var a) ? a : throw new ArgumentException($"Unknown action '{action}'. Use Create, Replace, Update or Delete.");

    protected static string ActionName(string? letter) =>
        Actions.FirstOrDefault(a => string.Equals(a.Value.Letter.ToString(), letter ?? "U", StringComparison.OrdinalIgnoreCase)).Key ?? letter ?? "Update";
}
