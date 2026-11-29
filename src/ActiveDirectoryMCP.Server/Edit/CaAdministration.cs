using System.Globalization;
using System.Runtime.InteropServices;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Pki;

namespace ActiveDirectoryMCP.Server.Edit;

/// <summary>
/// Windows' certadm COM API (CertificateAuthority.View / CertificateAuthority.Admin, DCOM to the CA), late bound. PLAN §2 #4, second exception:
/// the CA's database, configuration and security are not reachable through a Microsoft PowerShell module from another machine.
/// One call at a time; COM objects are released after each call.
/// </summary>
public sealed class CaAdministration : ICaAdministration
{
    private const int CvOutBase64 = 0x1;
    private const int CvrSortDescend = 0x2;
    private const int CaCrlBase = 0x1;
    private const int CaCrlDelta = 0x2;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly TimeSpan _timeout;

    /// <param name="timeout">Limit for one DCOM call; a call that does not return in time is abandoned (PLAN §2 #27 C). Default: two minutes.</param>
    public CaAdministration(TimeSpan? timeout = null) => _timeout = timeout ?? TimeSpan.FromMinutes(2);

    public Task<CaViewResult> QueryAsync(string config, IReadOnlyList<string> columns, IReadOnlyList<CaRestriction> restrictions, int maxRows, CancellationToken ct) =>
        RunAsync("ICertView2", false, () =>
        {
            var view = Create("CertificateAuthority.View");
            var rows = new List<AdRecord>();
            var truncated = false;
            try
            {
                view.OpenConnection(config);
                if (!restrictions.Any(r => string.Equals(r.Column, "RequestID", StringComparison.OrdinalIgnoreCase)))
                {
                    // Newest first.
                    view.SetRestriction(view.GetColumnIndex(0, "RequestID"), (int)CaSeek.Greater, CvrSortDescend, 0);
                }

                foreach (var r in restrictions)
                {
                    view.SetRestriction(view.GetColumnIndex(0, r.Column), (int)r.Seek, 0, r.Value is DateTimeOffset d ? d.UtcDateTime : r.Value);
                }

                view.SetResultColumnCount(columns.Count);
                foreach (var column in columns)
                {
                    view.SetResultColumn(view.GetColumnIndex(0, column));
                }

                var enumerator = view.OpenView();
                try
                {
                    while ((int)enumerator.Next() != -1)
                    {
                        ct.ThrowIfCancellationRequested();
                        if (rows.Count >= maxRows)
                        {
                            truncated = true;
                            break;
                        }

                        var row = new AdRecord();
                        var cells = enumerator.EnumCertViewColumn();
                        try
                        {
                            while ((int)cells.Next() != -1)
                            {
                                row[(string)cells.GetName()] = Normalize((object?)cells.GetValue(CvOutBase64));
                            }
                        }
                        finally
                        {
                            Release(cells);
                        }

                        rows.Add(row);
                    }
                }
                finally
                {
                    Release(enumerator);
                }
            }
            finally
            {
                Release(view);
            }

            return new CaViewResult(rows, truncated);
        }, ct);

    public Task<object?> GetConfigEntryAsync(string config, string node, string entry, CancellationToken ct) =>
        Admin("GetConfigEntry", false, admin =>
        {
            try
            {
                return Normalize((object?)admin.GetConfigEntry(config, node, entry));
            }
            catch (Exception ex) when ((uint)ex.HResult == 0x80070002)
            {
                // The COM binder turns the HRESULT into a .NET exception (here FileNotFoundException): the value does not exist.
                return null;
            }
        }, ct);

    public Task SetConfigEntryAsync(string config, string node, string entry, object? value, CancellationToken ct) =>
        Admin<object?>($"SetConfigEntry {(node.Length == 0 ? string.Empty : node + "\\")}{entry}", true, admin =>
        {
            admin.SetConfigEntry(config, node, entry, value switch
            {
                long l => (int)l,
                IEnumerable<object?> list when value is not byte[] && value is not string => list.Select(x => Convert.ToString(x, CultureInfo.InvariantCulture) ?? string.Empty).ToArray(),
                _ => value,
            });
            return null;
        }, ct);

    public Task<object?> GetCaPropertyAsync(string config, int propertyId, int index, int propertyType, CancellationToken ct) =>
        Admin("GetCAProperty", false, admin => Normalize((object?)admin.GetCAProperty(config, propertyId, index, propertyType, 0)), ct);

    public Task<int> GetMyRolesAsync(string config, CancellationToken ct) => Admin("GetMyRoles", false, admin => (int)admin.GetMyRoles(config), ct);

    public Task RevokeAsync(string config, string serialNumber, int reason, DateTimeOffset? effective, CancellationToken ct) =>
        Admin<object?>($"RevokeCertificate {serialNumber} reason {reason}", true, admin =>
        {
            // A zero date means now.
            admin.RevokeCertificate(config, serialNumber, reason, effective is { } e ? e.UtcDateTime : DateTime.FromOADate(0));
            return null;
        }, ct);

    public Task<int> ResubmitAsync(string config, int requestId, CancellationToken ct) => Admin($"ResubmitRequest {requestId}", true, admin => (int)admin.ResubmitRequest(config, requestId), ct);

    public Task DenyAsync(string config, int requestId, CancellationToken ct) =>
        Admin<object?>($"DenyRequest {requestId}", true, admin =>
        {
            admin.DenyRequest(config, requestId);
            return null;
        }, ct);

    public Task PublishCrlAsync(string config, bool delta, CancellationToken ct) =>
        Admin<object?>($"PublishCRLs {(delta ? "delta" : "base")}", true, admin =>
        {
            // A zero date: the CRL's next update comes from the CA's CRL period (a non-zero date would become the next update).
            admin.PublishCRLs(config, DateTime.FromOADate(0), delta ? CaCrlDelta : CaCrlBase);
            return null;
        }, ct);

    internal static AdCommandException Map(string operation, Exception ex)
    {
        var hr = (uint)ex.HResult;
        var kind = hr switch
        {
            0x80070002 or 0x80070490 => AdErrorKind.NotFound,
            0x80070005 or 0x80094008 or 0x80094009 => AdErrorKind.AccessDenied,
            0x80094004 => AdErrorKind.NotFound,
            0x800706BA or 0x800706BE or 0x800706BF or 0x80070006 or 0x800706B5 or 0x800706BB or 0x80080005 or 0x80070015 => AdErrorKind.Transient,
            0x8007000D or 0x80070057 => AdErrorKind.InvalidArgument,
            0x80040154 => AdErrorKind.ModuleMissing,
            _ => AdErrorKind.Other,
        };
        var hint = kind switch
        {
            AdErrorKind.Transient => " The CA could not be reached over DCOM/RPC (TCP 135 and the dynamic RPC ports) or Certificate Services is not running.",
            AdErrorKind.AccessDenied => " The account lacks the CA role this needs (ManageCA for settings and permissions, ManageCertificates for requests and revocation).",
            AdErrorKind.ModuleMissing => " certadm.dll (Windows' Certificate Services administration API) is not registered on this machine.",
            _ => string.Empty,
        };
        return new AdCommandException(kind, "certadm:" + operation, $"certadm:{operation}: {ex.Message.Trim()} (0x{hr:X8}).{hint}", ex);
    }

    private Task<T> Admin<T>(string operation, bool write, Func<dynamic, T> body, CancellationToken ct) =>
        RunAsync<T>(operation, write, () =>
        {
            // object, not dynamic: body(admin) is then an ordinary call that returns T.
            object admin = Create("CertificateAuthority.Admin");
            try
            {
                return body(admin);
            }
            finally
            {
                Release(admin);
            }
        }, ct);

    private async Task<T> RunAsync<T>(string operation, bool write, Func<T> body, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        if (write)
        {
            EditScope.Wrote("certadm:" + operation);
        }

        try
        {
            var call = Task.Run(() =>
            {
                try
                {
                    return body();
                }
                catch (Microsoft.CSharp.RuntimeBinder.RuntimeBinderException ex)
                {
                    throw new AdCommandException(AdErrorKind.Other, "certadm:" + operation, $"certadm:{operation}: unexpected COM interface ({ex.Message}).", ex);
                }
                catch (Exception ex) when (ex is not AdCommandException and not OperationCanceledException)
                {
                    // The COM binder maps HRESULTs to .NET exceptions (COMException, FileNotFoundException, UnauthorizedAccessException, ...); map by HRESULT.
                    throw Map(operation, ex);
                }
            }, CancellationToken.None);
            try
            {
                return await call.WaitAsync(_timeout, ct).ConfigureAwait(false);
            }
            catch (TimeoutException ex)
            {
                // The DCOM call cannot be cancelled; it is left to finish on its own and the next call gets new COM objects.
                throw new AdCommandException(AdErrorKind.Timeout, "certadm:" + operation,
                    $"certadm:{operation}: the CA did not answer within {_timeout.TotalSeconds:0} seconds; the call was abandoned.{(write ? " The outcome of this change is uncertain." : string.Empty)}", ex);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private static dynamic Create(string progId)
    {
        var type = Type.GetTypeFromProgID(progId, throwOnError: false)
            ?? throw new AdCommandException(AdErrorKind.ModuleMissing, "certadm", $"{progId} is not registered: certadm.dll (Certificate Services administration) is missing on this machine.");
        return Activator.CreateInstance(type) ?? throw new AdCommandException(AdErrorKind.ModuleMissing, "certadm", $"{progId} could not be created.");
    }

    private static void Release(object? com)
    {
        if (com is not null && Marshal.IsComObject(com))
        {
            Marshal.FinalReleaseComObject(com);
        }
    }

    /// <summary>COM values as plain values: dates in UTC, string arrays as lists, empty values as null.</summary>
    private static object? Normalize(object? value) => value switch
    {
        null or DBNull => null,
        DateTime d => new DateTimeOffset(DateTime.SpecifyKind(d, DateTimeKind.Utc)),
        string[] strings => strings.Select(s => (object?)s).ToList(),
        object[] objects => objects.Select(Normalize).ToList(),
        _ => value,
    };
}
