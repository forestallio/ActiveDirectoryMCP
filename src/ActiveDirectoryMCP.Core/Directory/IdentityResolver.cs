using ActiveDirectoryMCP.Core.Execution;
using ActiveDirectoryMCP.Core.Ldap;

namespace ActiveDirectoryMCP.Core.Directory;

public sealed record ResolvedObject(string DistinguishedName, Guid ObjectGuid, string? ObjectClass, string? Sid, string? SamAccountName, DomainTarget Domain);

/// <summary>Finds exactly one object for a user-supplied identity, or fails with a clear message.</summary>
public sealed class IdentityResolver
{
    private static readonly string[] Properties = ["objectGUID", "objectClass", "objectSid", "sAMAccountName", "distinguishedName"];
    private readonly IAdCommandExecutor _executor;

    public IdentityResolver(IAdCommandExecutor executor) => _executor = executor;

    public async Task<ResolvedObject> ResolveAsync(string identity, ObjectKind kind, DomainTarget domain, CancellationToken cancellationToken)
    {
        var filter = IdentityFilter.Build(identity, kind);
        var command = AdCommand.Create(AdCmdlets.GetADObject)
            .With("LDAPFilter", filter)
            .With("Properties", Properties)
            .With("ResultSetSize", 6)
            .With("Server", domain.Server);
        var rows = await _executor.InvokeAsync(command, cancellationToken).ConfigureAwait(false);
        if (rows.Count == 0)
        {
            throw new AdCommandException(AdErrorKind.NotFound, command.Name, $"No {Describe(kind)} matches '{identity}' in domain {domain.DnsName}.");
        }

        if (rows.Count > 1)
        {
            var candidates = string.Join("; ", rows.Take(5).Select(r => r.GetString("DistinguishedName")));
            throw new AdCommandException(
                AdErrorKind.InvalidArgument,
                command.Name,
                $"'{identity}' matches more than one object in domain {domain.DnsName}: {candidates}. Use a distinguished name, objectGUID or SID.");
        }

        var row = rows[0];
        return new ResolvedObject(
            row.GetString("DistinguishedName") ?? throw new AdCommandException(AdErrorKind.Other, command.Name, "The object has no distinguishedName."),
            row.GetGuid("ObjectGUID") ?? Guid.Empty,
            row.GetStrings("ObjectClass").LastOrDefault(),
            row.GetString("objectSid"),
            row.GetString("sAMAccountName"),
            domain);
    }

    private static string Describe(ObjectKind kind) => kind switch
    {
        ObjectKind.User => "user",
        ObjectKind.Computer => "computer",
        ObjectKind.Group => "group",
        ObjectKind.OrganizationalUnit => "organizational unit",
        _ => "object",
    };
}
