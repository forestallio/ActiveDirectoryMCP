namespace ActiveDirectoryMCP.Core.Gpo;

/// <summary>
/// A GPO's files in SYSVOL on one domain controller, and the GPO editor's save (PLAN §2 #4, third exception; #30): the GroupPolicy module has no
/// cmdlets for security settings. Paths are relative to the GPO folder, for example Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf.
/// </summary>
public interface IGpoFiles
{
    /// <summary>The file's text from \\server\SYSVOL\domain\Policies\{GUID}, null when it does not exist.</summary>
    Task<string?> ReadTextAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken);

    /// <summary>
    /// Writes the file with the given encoding and its byte order mark (UTF-16 for security templates, UTF-8 for preference XML files, as GPMC writes them),
    /// creating its folder.
    /// </summary>
    Task WriteTextAsync(string server, string domain, Guid gpo, string relativePath, string text, System.Text.Encoding encoding, CancellationToken cancellationToken);

    Task DeleteAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken);

    /// <summary>
    /// IGroupPolicyObject.Save on the GPO opened through the server: raises the computer or user version in AD and GPT.INI and adds the client-side
    /// extension and snap-in to the GPO's extension list (add) or takes them out once no setting of that extension is left (remove).
    /// </summary>
    Task SaveAsync(string server, string domainDistinguishedName, Guid gpo, bool machine, bool add, Guid extension, Guid snapin, CancellationToken cancellationToken);
}
