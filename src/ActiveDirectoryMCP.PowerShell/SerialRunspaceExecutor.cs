using System.Management.Automation;
using System.Management.Automation.Runspaces;
using ActiveDirectoryMCP.Core.Changes;
using ActiveDirectoryMCP.Core.Execution;
using Microsoft.Extensions.Logging;
using Microsoft.PowerShell;
using PS = System.Management.Automation.PowerShell;

namespace ActiveDirectoryMCP.PowerShell;

/// <summary>
/// Runs AD cmdlets in one PowerShell runspace, one command at a time. The ActiveDirectory module keeps a process-wide
/// session cache that is not safe for parallel runspaces (Phase 0 spike 2), so commands are queued.
/// </summary>
public sealed class SerialRunspaceExecutor : IAdCommandExecutor, IDisposable
{
    private static readonly string[] TransientMarkers =
    [
        "invalid enumeration context",
        "Invalid Enumeration Context",
        "connection to the directory on which to process the request was unavailable",
        "Unable to contact the server",
    ];

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly ILogger<SerialRunspaceExecutor> _logger;
    private static readonly TimeSpan StopGrace = TimeSpan.FromSeconds(15);
    private readonly TimeSpan _timeout;
    private readonly TimeSpan _writeTimeout;
    private readonly HashSet<string> _loadedModules = new(StringComparer.OrdinalIgnoreCase);
    private Runspace? _runspace;

    /// <param name="timeout">Limit for read commands.</param>
    /// <param name="writeTimeout">Limit for write commands (a recursive delete or a GPO restore can take longer). Default: five times <paramref name="timeout"/>.</param>
    public SerialRunspaceExecutor(ILogger<SerialRunspaceExecutor> logger, TimeSpan timeout, TimeSpan? writeTimeout = null)
    {
        _logger = logger;
        _timeout = timeout;
        _writeTimeout = writeTimeout ?? timeout * 5;
    }

    public async Task<IReadOnlyList<AdRecord>> InvokeAsync(AdCommand command, CancellationToken cancellationToken)
    {
        if (!AdCmdlets.IsAllowed(command.Name))
        {
            throw new AdCommandException(AdErrorKind.InvalidArgument, command.Name, $"Cmdlet '{command.Name}' is not on the allowlist.");
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var runspace = EnsureRunspace();
            if (AdCmdlets.RequiredModule(command.Name) is { } module)
            {
                await EnsureModuleAsync(runspace, module, cancellationToken).ConfigureAwait(false);
            }

            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    return await RunAsync(runspace, command, cancellationToken).ConfigureAwait(false);
                }
                catch (AdCommandException ex) when (ex.Kind == AdErrorKind.Transient && attempt == 1 && command.IsReadOnly)
                {
                    _logger.LogWarning("Transient ADWS error, retrying once: {Command}: {Message}", command.Name, ex.Message);
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<ForEachResult> InvokeForEachAsync(AdCommand source, Func<AdRecord, bool> select, AdCommand target, string objectParameter, CancellationToken cancellationToken)
    {
        foreach (var name in new[] { source.Name, target.Name })
        {
            if (!AdCmdlets.IsAllowed(name))
            {
                throw new AdCommandException(AdErrorKind.InvalidArgument, name, $"Cmdlet '{name}' is not on the allowlist.");
            }
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var runspace = EnsureRunspace();
            foreach (var module in new[] { AdCmdlets.RequiredModule(source.Name), AdCmdlets.RequiredModule(target.Name) }.OfType<string>().Distinct())
            {
                await EnsureModuleAsync(runspace, module, cancellationToken).ConfigureAwait(false);
            }

            var picked = (await RunRawAsync(runspace, source, cancellationToken).ConfigureAwait(false))
                .Where(o => select(PsValueConverter.ToRecord(o, source.TrimLargeValues, source.PreserveTypes)))
                .ToList();
            var output = new List<AdRecord>();
            foreach (var item in picked)
            {
                // The object comes from the source cmdlet's output; it is bound as a parameter value, never turned into script text.
                output.AddRange((await RunRawAsync(runspace, target.Clone().With(objectParameter, item), cancellationToken).ConfigureAwait(false))
                    .Select(o => PsValueConverter.ToRecord(o, target.TrimLargeValues, target.PreserveTypes)));
            }

            return new ForEachResult(picked.Count, output);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _runspace?.Dispose();
        _gate.Dispose();
    }

    private async Task<IReadOnlyList<AdRecord>> RunAsync(Runspace runspace, AdCommand command, CancellationToken cancellationToken) =>
        (await RunRawAsync(runspace, command, cancellationToken).ConfigureAwait(false))
            .Select(o => PsValueConverter.ToRecord(o, command.TrimLargeValues, command.PreserveTypes))
            .ToList();

    private async Task<IReadOnlyList<PSObject>> RunRawAsync(Runspace runspace, AdCommand command, CancellationToken cancellationToken)
    {
        if (!command.IsReadOnly)
        {
            EditScope.Wrote(command.ToString());
        }

        var ps = PS.Create();
        var abandoned = false;
        try
        {
            ps.Runspace = runspace;
            ps.AddCommand(command.Name);
            foreach (var parameter in command.Parameters)
            {
                if (parameter.IsSwitch)
                {
                    ps.AddParameter(parameter.Name);
                }
                else
                {
                    ps.AddParameter(parameter.Name, parameter.Value);
                }
            }

            var limit = command.IsReadOnly ? _timeout : _writeTimeout;
            var uncertain = command.IsReadOnly ? string.Empty : " The outcome of this write is uncertain.";
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(limit);
            using var registration = timeout.Token.Register(() =>
            {
                try
                {
                    ps.BeginStop(null, null);
                }
                catch (InvalidOperationException)
                {
                }
            });

            var started = System.Diagnostics.Stopwatch.StartNew();
            var invoke = ps.InvokeAsync();
            PSDataCollection<PSObject> output;
            try
            {
                // Stop is only a request: a cmdlet waiting in native code (SMB, DCOM, LDAP) may ignore it. After a grace period the runspace is given up
                // and the next command gets a new one, so one stuck call cannot block the server (PLAN §2 #27 C).
                output = await invoke.WaitAsync(limit + StopGrace).ConfigureAwait(false);
            }
            catch (TimeoutException ex)
            {
                abandoned = true;
                Abandon(runspace, ps, invoke);
                throw new AdCommandException(AdErrorKind.Timeout, command.Name,
                    $"{command.Name} did not finish within {limit.TotalSeconds:0} seconds and did not stop; the PowerShell session was replaced.{uncertain}", ex);
            }
            catch (Exception ex) when (timeout.IsCancellationRequested && ex is PipelineStoppedException or OperationCanceledException or RuntimeException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                throw new AdCommandException(AdErrorKind.Timeout, command.Name, $"{command.Name} did not finish within {limit.TotalSeconds:0} seconds and was stopped.{uncertain}", ex);
            }
            catch (RuntimeException ex)
            {
                throw Classify(command.Name, ex.ErrorRecord?.Exception ?? ex, ex.Message, ex.ErrorRecord?.CategoryInfo.Category);
            }

            if (ps.Streams.Error.Count > 0)
            {
                var error = ps.Streams.Error[0];
                throw Classify(command.Name, error.Exception, error.ToString(), error.CategoryInfo.Category);
            }

            _logger.LogDebug("{Command} returned {Count} objects in {Ms} ms", command, output.Count, started.ElapsedMilliseconds);
            return output.ToList();
        }
        finally
        {
            if (!abandoned)
            {
                ps.Dispose();
            }
        }
    }

    /// <summary>Forgets a runspace whose command does not stop; it is disposed if the command ever returns.</summary>
    private void Abandon(Runspace runspace, PS ps, Task invoke)
    {
        _logger.LogWarning("A command did not stop after its timeout; the PowerShell runspace is replaced.");
        if (ReferenceEquals(_runspace, runspace))
        {
            _runspace = null;
            _loadedModules.Clear();
        }

        _ = invoke.ContinueWith(
            _ =>
            {
                try
                {
                    ps.Dispose();
                    runspace.Dispose();
                }
                catch (Exception ex) when (ex is InvalidOperationException or PSInvalidOperationException)
                {
                }
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private Runspace EnsureRunspace()
    {
        if (_runspace is { RunspaceStateInfo.State: RunspaceState.Opened })
        {
            return _runspace;
        }

        _runspace?.Dispose();
        _loadedModules.Clear();

        // The AD: drive is not used and would connect to a default DC at import.
        Environment.SetEnvironmentVariable("ADPS_LoadDefaultDrive", "0");
        var iss = InitialSessionState.CreateDefault2();
        iss.ExecutionPolicy = ExecutionPolicy.Bypass;
        iss.LanguageMode = PSLanguageMode.NoLanguage;
        var runspace = RunspaceFactory.CreateRunspace(iss);
        runspace.Open();
        // There is no interactive host: confirmation comes from the MCP client's tool approval and dryRun (PLAN §2 #15).
        runspace.SessionStateProxy.SetVariable("ConfirmPreference", ConfirmImpact.None);

        using var ps = PS.Create();
        ps.Runspace = runspace;
        ps.AddCommand("Import-Module").AddParameter("Name", "ActiveDirectory").AddParameter("PassThru");
        var module = ps.Invoke();
        if (ps.HadErrors || module.Count == 0)
        {
            runspace.Dispose();
            var reason = ps.Streams.Error.Count > 0 ? ps.Streams.Error[0].ToString() : "the module was not found";
            throw new AdCommandException(
                AdErrorKind.ModuleMissing,
                "Import-Module",
                $"The ActiveDirectory PowerShell module could not be loaded ({reason}). Install RSAT: Active Directory module for Windows PowerShell.");
        }

        _logger.LogInformation("ActiveDirectory module {Version} loaded from {Path}", module[0].Properties["Version"]?.Value, module[0].Properties["Path"]?.Value);
        _runspace = runspace;
        return runspace;
    }

    private async Task EnsureModuleAsync(Runspace runspace, string module, CancellationToken cancellationToken)
    {
        if (_loadedModules.Contains(module))
        {
            return;
        }

        using var ps = PS.Create();
        ps.Runspace = runspace;
        ps.AddCommand("Import-Module").AddParameter("Name", module);
        if (string.Equals(module, "GroupPolicy", StringComparison.OrdinalIgnoreCase))
        {
            // Native load into .NET instead of the Windows PowerShell compatibility proxy (spike 2).
            ps.AddParameter("SkipEditionCheck");
        }

        cancellationToken.ThrowIfCancellationRequested();

        // DnsServer is a CDXML module: importing it generates a script module, which PowerShell refuses to load into a NoLanguage session
        // ("different language mode than the module manifest"). Only for this import of the Windows module the session runs in FullLanguage;
        // no tool input is involved, and the generated functions are then called with AddCommand like any cmdlet (PLAN §2 #25).
        var cdxml = string.Equals(module, "DnsServer", StringComparison.OrdinalIgnoreCase);
        if (cdxml)
        {
            runspace.SessionStateProxy.LanguageMode = PSLanguageMode.FullLanguage;
        }

        try
        {
            await ps.InvokeAsync().ConfigureAwait(false);
        }
        finally
        {
            if (cdxml)
            {
                runspace.SessionStateProxy.LanguageMode = PSLanguageMode.NoLanguage;
            }
        }

        if (ps.HadErrors)
        {
            var hint = module.ToUpperInvariant() switch
            {
                "LAPS" => "The LAPS module is part of Windows (Windows 11, Windows 10 and Windows Server 2019 or later with the April 2023 update).",
                "DNSSERVER" => "Install RSAT: DNS Server Tools.",
                "CIMCMDLETS" => "CimCmdlets ships with PowerShell; the Modules folder next to the server is incomplete (publish again).",
                _ => "Install RSAT: Group Policy Management Tools.",
            };
            throw new AdCommandException(AdErrorKind.ModuleMissing, "Import-Module", $"The {module} PowerShell module could not be loaded ({ps.Streams.Error[0]}). {hint}");
        }

        _loadedModules.Add(module);
    }

    internal static AdCommandException Classify(string command, Exception? exception, string message, ErrorCategory? category = null)
    {
        // DnsServer (CIM) cmdlets: a missing zone (WIN32 9601) or name (9714) is ObjectNotFound; their texts vary ("was not found", "Failed to get ...").
        if (category == ErrorCategory.ObjectNotFound && command.Contains("DnsServer", StringComparison.OrdinalIgnoreCase))
        {
            return new AdCommandException(AdErrorKind.NotFound, command, $"{command}: {(string.IsNullOrWhiteSpace(message) ? exception?.Message : message)}", exception);
        }

        var inner = exception;
        while (inner is CmdletInvocationException or ActionPreferenceStopException && inner.InnerException is not null)
        {
            inner = inner.InnerException;
        }

        var typeName = inner?.GetType().Name ?? string.Empty;
        var text = string.IsNullOrWhiteSpace(message) ? inner?.Message ?? "Unknown error." : message;
        var kind = typeName switch
        {
            "ADIdentityNotFoundException" => AdErrorKind.NotFound,
            "UnauthorizedAccessException" => AdErrorKind.AccessDenied,
            _ when text.Contains("size limit", StringComparison.OrdinalIgnoreCase) => AdErrorKind.SizeLimit,
            _ when text.Contains("Cannot find an object with identity", StringComparison.OrdinalIgnoreCase)
                || text.Contains("Directory object not found", StringComparison.OrdinalIgnoreCase) => AdErrorKind.NotFound,
            _ when text.Contains("registry setting was not found", StringComparison.OrdinalIgnoreCase)
                || text.Contains("does not have a security principal", StringComparison.OrdinalIgnoreCase)
                || (text.Contains("GPO", StringComparison.Ordinal) && text.Contains("was not found", StringComparison.OrdinalIgnoreCase)) => AdErrorKind.NotFound,
            _ when text.Contains("Insufficient access rights", StringComparison.OrdinalIgnoreCase)
                || text.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) => AdErrorKind.AccessDenied,
            _ when TransientMarkers.Any(m => text.Contains(m, StringComparison.OrdinalIgnoreCase)) => AdErrorKind.Transient,
            _ => AdErrorKind.Other,
        };
        return new AdCommandException(kind, command, $"{command}: {text}", exception);
    }
}
