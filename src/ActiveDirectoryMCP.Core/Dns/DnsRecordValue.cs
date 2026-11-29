using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using ActiveDirectoryMCP.Core.Execution;

namespace ActiveDirectoryMCP.Core.Dns;

/// <summary>
/// One DNS resource record of the types the edit tools handle, normalised so that two reads or a read and a tool input can be compared:
/// <see cref="Data"/> is a canonical text (lower-case names with a trailing dot, canonical IP text, "preference host", "priority weight port host").
/// </summary>
public sealed record DnsRecordValue(
    string Type,
    string Data,
    int TtlSeconds,
    bool Aged,
    string? IpAddress,
    string? HostName,
    int? Preference,
    int? Priority,
    int? Weight,
    int? Port,
    string? Text)
{
    public static readonly IReadOnlyList<string> EditableTypes = ["A", "AAAA", "CNAME", "PTR", "MX", "SRV", "TXT"];

    /// <summary>Builds a value from tool input. TTL 0 means the zone default.</summary>
    public static DnsRecordValue Create(string type, string? ipAddress, string? hostName, int? preference, int? priority, int? weight, int? port, string? text, int ttlSeconds = 0, bool aged = false)
    {
        var t = NormalizeType(type);
        string Need(string? value, string what) => string.IsNullOrWhiteSpace(value) ? throw new ArgumentException($"A {t} record needs {what}.") : value.Trim();
        int Number(int? value, string what, int max) => value is { } v && v >= 0 && v <= max ? v : throw new ArgumentException($"A {t} record needs {what} (0-{max}).");
        return t switch
        {
            "A" => Build(t, ip: Ip(Need(ipAddress, "ipAddress"), AddressFamily.InterNetwork)),
            "AAAA" => Build(t, ip: Ip(Need(ipAddress, "ipAddress"), AddressFamily.InterNetworkV6)),
            "CNAME" or "PTR" => Build(t, host: Fqdn(Need(hostName, "hostName"))),
            "MX" => Build(t, host: Fqdn(Need(hostName, "hostName (the mail exchanger)")), preference: Number(preference, "preference", ushort.MaxValue)),
            "SRV" => Build(t, host: Fqdn(Need(hostName, "hostName (the target)")), priority: Number(priority, "priority", ushort.MaxValue),
                weight: Number(weight, "weight", ushort.MaxValue), port: Number(port, "port", ushort.MaxValue)),
            _ => Build(t, text: Need(text, "text")),
        } with { TtlSeconds = Math.Max(0, ttlSeconds), Aged = aged };
    }

    /// <summary>Builds a value from one Get-DnsServerResourceRecord row (RecordData nested). Null for types the tools do not edit.</summary>
    public static DnsRecordValue? FromRecord(AdRecord row)
    {
        var type = row.GetString("RecordType")?.ToUpperInvariant();
        if (type is null || !EditableTypes.Contains(type))
        {
            return null;
        }

        var data = row.TryGetValue("RecordData", out var d) && d is AdRecord r ? r : new AdRecord();
        var ttl = TimeSpan.TryParse(row.GetString("TimeToLive"), CultureInfo.InvariantCulture, out var span) ? (int)span.TotalSeconds : 0;
        var aged = row.TryGetValue("Timestamp", out var ts) && ts is not null;
        int? Int(string key) => (int?)data.GetInt64(key);
        var value = type switch
        {
            "A" => Build(type, ip: data.GetString("IPv4Address")),
            "AAAA" => Build(type, ip: Canonical(data.GetString("IPv6Address"))),
            "CNAME" => Build(type, host: Fqdn(data.GetString("HostNameAlias"))),
            "PTR" => Build(type, host: Fqdn(data.GetString("PtrDomainName"))),
            "MX" => Build(type, host: Fqdn(data.GetString("MailExchange")), preference: Int("Preference")),
            "SRV" => Build(type, host: Fqdn(data.GetString("DomainName")), priority: Int("Priority"), weight: Int("Weight"), port: Int("Port")),
            _ => Build(type, text: data.GetString("DescriptiveText")),
        };
        return value with { TtlSeconds = ttl, Aged = aged };
    }

    public static string NormalizeType(string type)
    {
        var t = (type ?? string.Empty).Trim().ToUpperInvariant();
        return EditableTypes.Contains(t) ? t : throw new ArgumentException($"Record type '{type}' is not supported. Use {string.Join(", ", EditableTypes)}.");
    }

    /// <summary>Same record: same data, and the same TTL unless one side leaves the TTL to the zone default (0).</summary>
    public bool SameAs(DnsRecordValue other) =>
        Type == other.Type && string.Equals(Data, other.Data, StringComparison.Ordinal) && (TtlSeconds == 0 || other.TtlSeconds == 0 || TtlSeconds == other.TtlSeconds);

    /// <summary>Same data, whatever the TTL: identifies the record to remove or change.</summary>
    public bool SameData(DnsRecordValue other) => Type == other.Type && string.Equals(Data, other.Data, StringComparison.Ordinal);

    /// <summary>True when every given field equals this record's field (fields left null are not compared). At least one field must be given.</summary>
    public bool Matches(string? ipAddress, string? hostName, int? preference, int? priority, int? weight, int? port, string? text)
    {
        if (ipAddress is null && hostName is null && preference is null && priority is null && weight is null && port is null && text is null)
        {
            throw new ArgumentException("Give the record data to match (ipAddress, hostName, preference, priority, weight, port or text), or all=true.");
        }

        var ip = ipAddress is null ? null
            : StrictIPv4(ipAddress)?.ToString() ?? (ipAddress.Contains(':') ? Canonical(ipAddress.Trim()) : throw new ArgumentException($"'{ipAddress}' is not an IP address."));
        return (ip is null || string.Equals(IpAddress, ip, StringComparison.OrdinalIgnoreCase))
            && (hostName is null || string.Equals(HostName, Fqdn(hostName), StringComparison.Ordinal))
            && (preference is null || Preference == preference)
            && (priority is null || Priority == priority)
            && (weight is null || Weight == weight)
            && (port is null || Port == port)
            && (text is null || string.Equals(Text, text, StringComparison.Ordinal));
    }

    /// <summary>Add-DnsServerResourceRecord with the type switch and the fields of this record.</summary>
    public AdCommand AddCommand(string zone, string name, string server)
    {
        var command = AdCommand.Create(AdCmdlets.AddDnsServerResourceRecord).With("ZoneName", zone).With("Name", name).With("ComputerName", server).Writes();
        command = Type switch
        {
            "A" => command.Switch("A").With("IPv4Address", IpAddress),
            "AAAA" => command.Switch("AAAA").With("IPv6Address", IpAddress),
            "CNAME" => command.Switch("CName").With("HostNameAlias", HostName),
            "PTR" => command.Switch("Ptr").With("PtrDomainName", HostName),
            "MX" => command.Switch("MX").With("MailExchange", HostName).With("Preference", (ushort?)Preference),
            "SRV" => command.Switch("Srv").With("DomainName", HostName).With("Priority", (ushort?)Priority).With("Weight", (ushort?)Weight).With("Port", (ushort?)Port),
            _ => command.Switch("Txt").With("DescriptiveText", Text),
        };
        return command.With("TimeToLive", TtlSeconds > 0 ? TimeSpan.FromSeconds(TtlSeconds) : null).Switch("AgeRecord", Aged);
    }

    public JsonObject ToJson() => new()
    {
        ["type"] = Type,
        ["data"] = Data,
        ["ttl"] = TtlSeconds,
        ["aged"] = Aged,
        ["ipAddress"] = IpAddress,
        ["hostName"] = HostName,
        ["preference"] = Preference,
        ["priority"] = Priority,
        ["weight"] = Weight,
        ["port"] = Port,
        ["text"] = Text,
    };

    public static DnsRecordValue FromJson(JsonObject o) => new(
        o["type"]!.GetValue<string>(),
        o["data"]!.GetValue<string>(),
        o["ttl"]?.GetValue<int>() ?? 0,
        o["aged"]?.GetValue<bool>() ?? false,
        o["ipAddress"]?.GetValue<string>(),
        o["hostName"]?.GetValue<string>(),
        o["preference"]?.GetValue<int>(),
        o["priority"]?.GetValue<int>(),
        o["weight"]?.GetValue<int>(),
        o["port"]?.GetValue<int>(),
        o["text"]?.GetValue<string>());

    public AdRecord ToDisplay() => new()
    {
        ["type"] = Type,
        ["data"] = Data,
        ["ttlSeconds"] = TtlSeconds,
        ["dynamic"] = Aged,
    };

    private static DnsRecordValue Build(string type, string? ip = null, string? host = null, int? preference = null, int? priority = null, int? weight = null, int? port = null, string? text = null)
    {
        var data = type switch
        {
            "A" or "AAAA" => ip ?? string.Empty,
            "CNAME" or "PTR" => host ?? string.Empty,
            "MX" => $"{preference} {host}",
            "SRV" => $"{priority} {weight} {port} {host}",
            _ => text ?? string.Empty,
        };
        return new DnsRecordValue(type, data, 0, false, ip, host, preference, priority, weight, port, text);
    }

    private static string Ip(string value, AddressFamily family) =>
        (family == AddressFamily.InterNetwork ? StrictIPv4(value) : IPAddress.TryParse(value, out var v6) && v6.AddressFamily == family ? v6 : null)?.ToString()
            ?? throw new ArgumentException($"'{value}' is not an {(family == AddressFamily.InterNetwork ? "IPv4" : "IPv6")} address.");

    /// <summary>
    /// Four decimal parts of 0-255 without leading zeros. IPAddress.Parse also takes the inet_addr forms, where "010.001.002.003" is 8.1.2.3 (octal)
    /// and "10.1.5" is 10.1.0.5, which would write or match another address than the one meant.
    /// </summary>
    public static IPAddress? StrictIPv4(string value)
    {
        var parts = (value ?? string.Empty).Trim().Split('.');
        if (parts.Length != 4 || parts.Any(p => p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit) || (p.Length > 1 && p[0] == '0') || int.Parse(p, CultureInfo.InvariantCulture) > 255))
        {
            return null;
        }

        return IPAddress.Parse(string.Join('.', parts));
    }

    private static string? Canonical(string? ip) => ip is not null && IPAddress.TryParse(ip, out var parsed) ? parsed.ToString() : ip;

    /// <summary>Lower case with a trailing dot.</summary>
    public static string? Fqdn(string? name) =>
        string.IsNullOrWhiteSpace(name) ? name : name.Trim().TrimEnd('.').ToLowerInvariant() + ".";
}
