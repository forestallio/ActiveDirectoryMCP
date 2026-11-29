using ActiveDirectoryMCP.Core;
using ActiveDirectoryMCP.Core.Directory;
using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Paging;
using ActiveDirectoryMCP.Core.Security;
using ActiveDirectoryMCP.Server.Edit;
using System.Security.AccessControl;
using ActiveDirectoryMCP.Server.Tools;

namespace ActiveDirectoryMCP.Tests;

internal sealed class FakeExecutor : IAdCommandExecutor
{
    public List<AdCommand> Commands { get; } = [];

    public Func<AdCommand, IReadOnlyList<AdRecord>> Handler { get; set; } = _ => [];

    public Task<IReadOnlyList<AdRecord>> InvokeAsync(AdCommand command, CancellationToken cancellationToken)
    {
        Commands.Add(command);
        Wrote(command);
        return Task.FromResult(Handler(command));
    }

    /// <summary>Like the real executor, notes writes in the running edit (for incomplete-edit records).</summary>
    private static void Wrote(AdCommand command)
    {
        if (!command.IsReadOnly)
        {
            ActiveDirectoryMCP.Core.Changes.EditScope.Wrote(command.ToString());
        }
    }

    /// <summary>Like the real executor: the selected source records are passed to the target as the object parameter.</summary>
    public Task<ForEachResult> InvokeForEachAsync(AdCommand source, Func<AdRecord, bool> select, AdCommand target, string objectParameter, CancellationToken cancellationToken)
    {
        Commands.Add(source);
        var picked = Handler(source).Where(select).ToList();
        var output = new List<AdRecord>();
        foreach (var record in picked)
        {
            var command = target.Clone().With(objectParameter, record);
            Commands.Add(command);
            Wrote(command);
            output.AddRange(Handler(command));
        }

        return Task.FromResult(new ForEachResult(picked.Count, output));
    }
}

internal sealed class FakeDomains : IDomainResolver
{
    public static readonly DomainTarget Target = new("corp.example", "dc1.corp.example", "DC=corp,DC=example", "CORP", "S-1-5-21-1-2-3", "corp.example");

    public IReadOnlyCollection<DomainTarget> Resolved => [Target];

    public Task<DomainTarget> ResolveAsync(string? domain, CancellationToken cancellationToken) => Task.FromResult(Target);

    public Task<string> GetGlobalCatalogAsync(string? domain, CancellationToken cancellationToken) => Task.FromResult("gc1.corp.example:3268");
}

internal sealed class ManualTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    public override DateTimeOffset GetUtcNow() => Now;
}

internal static class TestContextFactory
{
    public static (AdContext Context, FakeExecutor Executor) Create(int maxResults = 1000, int pageSize = 50)
    {
        var executor = new FakeExecutor();
        var options = new ActiveDirectoryMcpOptions { Limits = new LimitOptions { MaxResults = maxResults, DefaultPageSize = pageSize } };
        var context = new AdContext(executor, new FakeDomains(), new IdentityResolver(executor), new CursorStore(new ManualTime()), options);
        return (context, executor);
    }

    public static AdRecord Record(params (string Key, object? Value)[] values)
    {
        var record = new AdRecord();
        foreach (var (key, value) in values)
        {
            record[key] = value;
        }

        return record;
    }
}

/// <summary>Security descriptors by object GUID; reads and writes only the requested parts, like the LDAP SD flags control.</summary>
internal sealed class FakeSecurityDescriptors : ISecurityDescriptorAccess
{
    private const ControlFlags DaclFlags = ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected | ControlFlags.DiscretionaryAclAutoInherited;
    private const ControlFlags SaclFlags = ControlFlags.SystemAclPresent | ControlFlags.SystemAclProtected | ControlFlags.SystemAclAutoInherited;

    public Dictionary<Guid, byte[]> Store { get; } = [];

    public List<SdParts> Writes { get; } = [];

    public Task<byte[]> ReadAsync(string server, Guid objectGuid, SdParts parts, CancellationToken cancellationToken)
    {
        var raw = new RawSecurityDescriptor(Store[objectGuid], 0);
        if (!parts.HasFlag(SdParts.Sacl))
        {
            raw.SystemAcl = null;
            raw.SetFlags(raw.ControlFlags & ~SaclFlags);
        }

        return Task.FromResult(Bytes(raw));
    }

    public Task WriteAsync(string server, Guid objectGuid, byte[] securityDescriptor, SdParts parts, CancellationToken cancellationToken)
    {
        Writes.Add(parts);
        var current = new RawSecurityDescriptor(Store[objectGuid], 0);
        var incoming = new RawSecurityDescriptor(securityDescriptor, 0);
        var flags = current.ControlFlags;
        if (parts.HasFlag(SdParts.Owner))
        {
            current.Owner = incoming.Owner;
        }

        if (parts.HasFlag(SdParts.Dacl))
        {
            current.DiscretionaryAcl = incoming.DiscretionaryAcl;
            flags = (flags & ~DaclFlags) | (incoming.ControlFlags & DaclFlags);
        }

        if (parts.HasFlag(SdParts.Sacl))
        {
            current.SystemAcl = incoming.SystemAcl;
            flags = (flags & ~SaclFlags) | (incoming.ControlFlags & SaclFlags);
        }

        current.SetFlags(flags);
        Store[objectGuid] = Bytes(current);
        return Task.CompletedTask;
    }

    public string Sddl(Guid objectGuid) => new RawSecurityDescriptor(Store[objectGuid], 0).GetSddlForm(AccessControlSections.All);

    private static byte[] Bytes(RawSecurityDescriptor raw)
    {
        var bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        return bytes;
    }
}