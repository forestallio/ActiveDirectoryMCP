using System.Runtime.InteropServices;
using System.Text;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Gpo;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// GPO files over SMB on the pinned domain controller, and the save through Windows' Group Policy editor COM interface (gpedit.dll,
/// IGroupPolicyObject, apartment threaded). The interface hands out the domain's DFS path to SYSVOL, so files are written to the DC directly
/// and only the version and extension bookkeeping goes through Save (lab spike 2026-11-29). Every call is limited by the command timeout;
/// a call that does not return is left behind (PLAN §2 #27 C).
/// </summary>
public sealed class GpoFiles : IGpoFiles
{
    private const uint OpenLoadRegistry = 0x1;
    private readonly TimeSpan _timeout;

    public GpoFiles(TimeSpan timeout) => _timeout = timeout;

    public Task<string?> ReadTextAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken)
    {
        var path = PathOf(server, domain, gpo, relativePath);
        return Limited($"read {path}", false, () => File.Exists(path) ? File.ReadAllText(path) : null, cancellationToken);
    }

    public Task WriteTextAsync(string server, string domain, Guid gpo, string relativePath, string text, Encoding encoding, CancellationToken cancellationToken)
    {
        var path = PathOf(server, domain, gpo, relativePath);
        EditScope.Wrote($"write {path}");
        return Limited($"write {path}", true, () =>
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text, encoding);
            return true;
        }, cancellationToken);
    }

    public Task DeleteAsync(string server, string domain, Guid gpo, string relativePath, CancellationToken cancellationToken)
    {
        var path = PathOf(server, domain, gpo, relativePath);
        EditScope.Wrote($"delete {path}");
        return Limited($"delete {path}", true, () =>
        {
            File.Delete(path);
            return true;
        }, cancellationToken);
    }

    public async Task SaveAsync(string server, string domainDistinguishedName, Guid gpo, bool machine, bool add, Guid extension, Guid snapin, CancellationToken cancellationToken)
    {
        var ldap = $"LDAP://{server}/CN={{{gpo}}},CN=Policies,CN=System,{domainDistinguishedName}";
        EditScope.Wrote($"IGroupPolicyObject.Save of {{{gpo}}} on {server} ({(add ? "add" : "remove")} {extension})");
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                var editor = (IGroupPolicyObject)new GroupPolicyObjectClass();
                try
                {
                    // Opened with LOAD_REGISTRY, as the editor opens a GPO: Save then kept Registry.pol (the Administrative Templates settings) unchanged
                    // in the lab spike; opening without it was not tried.
                    editor.OpenDSGPO(ldap, OpenLoadRegistry);
                    editor.Save(machine, add, extension, snapin);
                }
                finally
                {
                    Marshal.ReleaseComObject(editor);
                }

                done.TrySetResult();
            }
            catch (Exception ex)
            {
                done.TrySetException(ex);
            }
        })
        { IsBackground = true, Name = "IGroupPolicyObject" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        try
        {
            await done.Task.WaitAsync(_timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new AdCommandException(AdErrorKind.Timeout, "IGroupPolicyObject.Save",
                $"Saving GPO {{{gpo}}} on {server} did not finish within {_timeout.TotalSeconds:0} seconds; the call was abandoned. The outcome of this change is uncertain.", ex);
        }
        catch (COMException ex)
        {
            throw Map("IGroupPolicyObject.Save", ex.HResult, $"Saving GPO {{{gpo}}} on {server} failed: {ex.Message}", ex);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or FileNotFoundException or DirectoryNotFoundException)
        {
            throw Map("IGroupPolicyObject.Save", ex.HResult, $"Saving GPO {{{gpo}}} on {server} failed: {ex.Message}", ex);
        }
    }

    internal static string PathOf(string server, string domain, Guid gpo, string relativePath)
    {
        if (relativePath.Contains("..", StringComparison.Ordinal) || Path.IsPathRooted(relativePath))
        {
            throw new ArgumentException($"'{relativePath}' is not a path inside a GPO folder.");
        }

        return $@"\\{server}\SYSVOL\{domain}\Policies\{{{gpo.ToString().ToUpperInvariant()}}}\{relativePath}";
    }

    private async Task<T> Limited<T>(string what, bool write, Func<T> body, CancellationToken cancellationToken)
    {
        try
        {
            return await Task.Run(body, CancellationToken.None).WaitAsync(_timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new AdCommandException(AdErrorKind.Timeout, "SYSVOL",
                $"Could not {what}: no answer within {_timeout.TotalSeconds:0} seconds.{(write ? " The outcome of this write is uncertain." : string.Empty)}", ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw Map("SYSVOL", ex.HResult, $"Could not {what}: {ex.Message}", ex);
        }
    }

    private static AdCommandException Map(string command, int hresult, string message, Exception inner) => hresult switch
    {
        unchecked((int)0x80070005) => new AdCommandException(AdErrorKind.AccessDenied, command, message, inner),
        unchecked((int)0x80070002) or unchecked((int)0x80070003) or unchecked((int)0x80072030) => new AdCommandException(AdErrorKind.NotFound, command, message, inner),
        unchecked((int)0x80070035) or unchecked((int)0x80070043) or unchecked((int)0x8007203A) => new AdCommandException(AdErrorKind.Transient, command, message, inner),
        _ => new AdCommandException(AdErrorKind.Other, command, message, inner),
    };

    /// <summary>gpedit.h IGroupPolicyObject; the methods are in vtable order (only OpenDSGPO and Save are used).</summary>
    [ComImport, Guid("EA502723-A23D-11d1-A7D3-0000F87571E3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IGroupPolicyObject
    {
        void New([MarshalAs(UnmanagedType.LPWStr)] string domain, [MarshalAs(UnmanagedType.LPWStr)] string name, uint flags);

        void OpenDSGPO([MarshalAs(UnmanagedType.LPWStr)] string path, uint flags);

        void OpenLocalMachineGPO(uint flags);

        void OpenRemoteMachineGPO([MarshalAs(UnmanagedType.LPWStr)] string computer, uint flags);

        void Save([MarshalAs(UnmanagedType.Bool)] bool machine, [MarshalAs(UnmanagedType.Bool)] bool add, [MarshalAs(UnmanagedType.LPStruct)] Guid extension, [MarshalAs(UnmanagedType.LPStruct)] Guid snapin);

        void Delete();

        void GetName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int max);

        void GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int max);

        void SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string name);

        void GetPath([MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int max);

        void GetDSPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int max);

        void GetFileSysPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int max);

        void GetRegistryKey(uint section, out IntPtr key);

        void GetOptions(out uint options);

        void SetOptions(uint options, uint mask);

        void GetGpoType(out int type);

        void GetMachineName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int max);

        void GetPropertySheetPages(out IntPtr pages, out uint count);
    }

    [ComImport, Guid("EA502722-A23D-11d1-A7D3-0000F87571E3")]
    private class GroupPolicyObjectClass
    {
    }
}
