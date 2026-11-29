using System.Globalization;
using System.Xml.Linq;
using ActiveDirectoryMCP.Core.Changes;

namespace ActiveDirectoryMCP.Server.Tools;

/// <summary>One GPO backup in a backup folder, as its bkupInfo.xml describes it.</summary>
public sealed record GpoBackupInfo(Guid BackupId, Guid GpoId, string GpoName, string? Domain, string? DomainController, string? BackupTime, string? Comment);

/// <summary>
/// Reads the GPO backups in a folder. Backup-GPO and the GPMC write one "{backup ID}" subfolder per backup with a bkupInfo.xml manifest
/// (GPOGuid, GPODisplayName, GPODomain, GPODomainController, BackupTime, ID, Comment). Read-only: the files are not changed (PLAN §2 #29).
/// </summary>
internal static class GpoBackupCatalog
{
    public static string DefaultFolder(ChangeStore store) => Path.Combine(store.Folder, "gpo-backups");

    /// <summary>All backups in the folder, newest first.</summary>
    public static IReadOnlyList<GpoBackupInfo> List(string folder)
    {
        if (!Directory.Exists(folder))
        {
            throw new ArgumentException($"The backup folder {folder} does not exist.");
        }

        var backups = new List<(GpoBackupInfo Backup, DateTime Written)>();
        foreach (var directory in Directory.EnumerateDirectories(folder))
        {
            var manifest = Path.Combine(directory, "bkupInfo.xml");
            if (File.Exists(manifest) && TryLoad(manifest) is { } backup)
            {
                backups.Add((backup, File.GetLastWriteTimeUtc(manifest)));
            }
        }

        return Newest(backups);
    }

    /// <summary>The backup with this ID; an error when the folder does not hold it.</summary>
    public static GpoBackupInfo Get(string folder, Guid backupId)
    {
        var manifest = Path.Combine(folder, "{" + backupId.ToString().ToUpperInvariant() + "}", "bkupInfo.xml");
        if (!File.Exists(manifest))
        {
            throw new ArgumentException($"Backup {backupId} was not found in {folder} (no {manifest}).");
        }

        return TryLoad(manifest) ?? throw new ArgumentException($"{manifest} is not a GPO backup manifest (no GPOGuid or ID).");
    }

    /// <summary>The newest backup of a GPO with this display name, as Import-GPO -BackupGpoName picks it.</summary>
    public static GpoBackupInfo NewestOf(string folder, string gpoName) =>
        List(folder).FirstOrDefault(b => string.Equals(b.GpoName, gpoName, StringComparison.OrdinalIgnoreCase))
        ?? throw new ArgumentException($"No backup of a GPO named '{gpoName}' was found in {folder}.");

    /// <summary>
    /// Newest first. BackupTime has whole seconds and the server takes several backups a second (one before each GPO edit), so backups of the same second
    /// are ordered by when their manifest was written (lab 2026-11-29: three backups of one GPO in one second).
    /// </summary>
    internal static IReadOnlyList<GpoBackupInfo> Newest(IEnumerable<(GpoBackupInfo Backup, DateTime Written)> backups) =>
        backups.OrderByDescending(b => SortTime(b.Backup.BackupTime)).ThenByDescending(b => b.Written).ThenBy(b => b.Backup.GpoName, StringComparer.OrdinalIgnoreCase)
            .Select(b => b.Backup).ToList();

    internal static GpoBackupInfo? Parse(XDocument manifest)
    {
        string? Value(string name) => manifest.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value.Trim() is { Length: > 0 } v ? v : null;
        static Guid? AsGuid(string? text) => Guid.TryParse(text?.Trim('{', '}'), out var g) ? g : null;

        if (AsGuid(Value("ID")) is not { } backupId || AsGuid(Value("GPOGuid")) is not { } gpoId)
        {
            return null;
        }

        return new GpoBackupInfo(backupId, gpoId, Value("GPODisplayName") ?? gpoId.ToString(), Value("GPODomain"), Value("GPODomainController"), Value("BackupTime"), Value("Comment"));
    }

    private static GpoBackupInfo? TryLoad(string manifest)
    {
        try
        {
            // XDocument.Load prohibits DTDs and resolves no external entities; the folder may come from anywhere (PLAN §2 #27 B).
            return Parse(XDocument.Load(manifest));
        }
        catch (Exception ex) when (ex is System.Xml.XmlException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static DateTime SortTime(string? text) =>
        DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var t) ? t : DateTime.MinValue;
}
