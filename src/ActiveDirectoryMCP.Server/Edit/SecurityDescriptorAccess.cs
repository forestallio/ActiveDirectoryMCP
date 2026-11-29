using System.DirectoryServices;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Security;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>Reads and writes chosen parts of an object's security descriptor on one domain controller.</summary>
public interface ISecurityDescriptorAccess
{
    /// <summary>Binary security descriptor that contains the requested parts.</summary>
    Task<byte[]> ReadAsync(string server, Guid objectGuid, SdParts parts, CancellationToken cancellationToken);

    /// <summary>Writes only the given parts of <paramref name="securityDescriptor"/>; the other parts on the object stay as they are.</summary>
    Task WriteAsync(string server, Guid objectGuid, byte[] securityDescriptor, SdParts parts, CancellationToken cancellationToken);
}

/// <summary>
/// The one place that talks LDAP directly (PLAN §2 #4): System.DirectoryServices binds to the object by GUID with Kerberos
/// (signed and sealed) and uses SecurityMasks, so the LDAP SD flags control limits reads and writes to the requested parts.
/// The ActiveDirectory module writes only the DACL, and its provider fails on escaped distinguished names (lab spike 2026-11-29).
/// </summary>
public sealed class DirectorySecurityAccess : ISecurityDescriptorAccess
{
    private const AuthenticationTypes Authentication = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;
    private readonly TimeSpan _timeout;

    public DirectorySecurityAccess(ActiveDirectoryMcpOptions options) => _timeout = TimeSpan.FromSeconds(Math.Max(5, options.Limits.CommandTimeoutSeconds));

    public Task<byte[]> ReadAsync(string server, Guid objectGuid, SdParts parts, CancellationToken cancellationToken) =>
        Limited("read the security descriptor", false, () =>
        {
            using var entry = Open(server, objectGuid, parts);
            entry.RefreshCache(["nTSecurityDescriptor"]);
            return entry.ObjectSecurity.GetSecurityDescriptorBinaryForm();
        }, cancellationToken);

    public Task WriteAsync(string server, Guid objectGuid, byte[] securityDescriptor, SdParts parts, CancellationToken cancellationToken)
    {
        EditScope.Wrote($"LDAP write of the {parts} of <GUID={objectGuid}> on {server}");
        return Limited("write the security descriptor", true, () =>
        {
            using var entry = Open(server, objectGuid, parts);
            var security = new ActiveDirectorySecurity();
            security.SetSecurityDescriptorBinaryForm(securityDescriptor, Sections(parts));
            entry.ObjectSecurity = security;
            entry.CommitChanges();
            return true;
        }, cancellationToken);
    }

    /// <summary>The LDAP call on a worker thread, given up after the command timeout (PLAN §2 #27 C); a call that does not return is left behind.</summary>
    private async Task<T> Limited<T>(string what, bool write, Func<T> body, CancellationToken cancellationToken)
    {
        try
        {
            return await Task.Run(() => Run(what, body), CancellationToken.None).WaitAsync(_timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new AdCommandException(AdErrorKind.Timeout, "System.DirectoryServices",
                $"Could not {what}: no answer within {_timeout.TotalSeconds:0} seconds.{(write ? " The outcome of this write is uncertain." : string.Empty)}", ex);
        }
    }

    private static DirectoryEntry Open(string server, Guid objectGuid, SdParts parts)
    {
        var entry = new DirectoryEntry($"LDAP://{server}/<GUID={objectGuid}>", null, null, Authentication);
        entry.Options!.SecurityMasks = (SecurityMasks)(int)parts;
        return entry;
    }

    private static AccessControlSections Sections(SdParts parts) =>
        (parts.HasFlag(SdParts.Owner) ? AccessControlSections.Owner : AccessControlSections.None)
        | (parts.HasFlag(SdParts.Group) ? AccessControlSections.Group : AccessControlSections.None)
        | (parts.HasFlag(SdParts.Dacl) ? AccessControlSections.Access : AccessControlSections.None)
        | (parts.HasFlag(SdParts.Sacl) ? AccessControlSections.Audit : AccessControlSections.None);

    private static T Run<T>(string what, Func<T> body)
    {
        try
        {
            return body();
        }
        catch (COMException ex)
        {
            var code = unchecked((uint)ex.ErrorCode);
            var (kind, hint) = code switch
            {
                0x80072030 => (AdErrorKind.NotFound, string.Empty),
                0x80070005 or 0x80072098 => (AdErrorKind.AccessDenied, string.Empty),
                0x80070522 => (AdErrorKind.AccessDenied, " Reading or writing audit entries (SACL) needs the 'Manage auditing and security log' privilege (SeSecurityPrivilege) on the domain controller."),
                0x8007203A or 0x8007203B => (AdErrorKind.Transient, string.Empty),
                _ => (AdErrorKind.Other, string.Empty),
            };
            throw new AdCommandException(kind, "System.DirectoryServices", $"Could not {what}: {ex.Message.Trim()} (0x{code:X8}).{hint}", ex);
        }
    }
}
