using System.Security.AccessControl;
using System.Security.Principal;

namespace ActiveDirectoryMCP.Core.Security;

/// <summary>Directory-service access mask bits (same values as System.DirectoryServices.ActiveDirectoryRights).</summary>
[Flags]
public enum DsRights
{
    None = 0,
    CreateChild = 0x1,
    DeleteChild = 0x2,
    ListChildren = 0x4,
    Self = 0x8,
    ReadProperty = 0x10,
    WriteProperty = 0x20,
    DeleteTree = 0x40,
    ListObject = 0x80,
    ExtendedRight = 0x100,
    Delete = 0x10000,
    ReadControl = 0x20000,
    WriteDacl = 0x40000,
    WriteOwner = 0x80000,
    Synchronize = 0x100000,
    AccessSystemSecurity = 0x1000000,
    GenericAll = 0xF01FF,
    GenericRead = 0x20094,
    GenericWrite = 0x20028,
    GenericExecute = 0x20004,
}

public sealed record RawAce(
    string TrusteeSid,
    string AccessType,
    int AccessMask,
    IReadOnlyList<string> Rights,
    Guid? ObjectType,
    Guid? InheritedObjectType,
    bool IsInherited,
    string InheritanceFlags,
    string PropagationFlags);

public sealed record ParsedSecurityDescriptor(string? OwnerSid, string? GroupSid, bool DaclProtected, IReadOnlyList<RawAce> Aces);

/// <summary>One SACL entry: whose access is audited, for which rights, on success and/or failure.</summary>
public sealed record RawAuditAce(
    string TrusteeSid,
    string Audit,
    int AccessMask,
    IReadOnlyList<string> Rights,
    Guid? ObjectType,
    Guid? InheritedObjectType,
    bool IsInherited,
    string InheritanceFlags,
    string PropagationFlags);

/// <summary>Parses an SDDL string into DACL entries without interpreting them.</summary>
public static class AclParser
{
    private static readonly DsRights[] AtomicRights =
    [
        DsRights.CreateChild, DsRights.DeleteChild, DsRights.ListChildren, DsRights.Self, DsRights.ReadProperty, DsRights.WriteProperty,
        DsRights.DeleteTree, DsRights.ListObject, DsRights.ExtendedRight, DsRights.Delete, DsRights.ReadControl, DsRights.WriteDacl,
        DsRights.WriteOwner, DsRights.Synchronize, DsRights.AccessSystemSecurity,
    ];

    public static ParsedSecurityDescriptor Parse(string sddl)
    {
        var sd = new RawSecurityDescriptor(sddl);
        var aces = new List<RawAce>();
        if (sd.DiscretionaryAcl is not null)
        {
            foreach (GenericAce ace in sd.DiscretionaryAcl)
            {
                if (ace is not KnownAce known)
                {
                    continue;
                }

                Guid? objectType = null;
                Guid? inheritedObjectType = null;
                var qualifier = known is QualifiedAce q ? q.AceQualifier.ToString() : ace.AceType.ToString();
                if (ace is ObjectAce oa)
                {
                    if (oa.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent))
                    {
                        objectType = oa.ObjectAceType;
                    }

                    if (oa.ObjectAceFlags.HasFlag(ObjectAceFlags.InheritedObjectAceTypePresent))
                    {
                        inheritedObjectType = oa.InheritedObjectAceType;
                    }
                }

                aces.Add(new RawAce(
                    known.SecurityIdentifier.Value,
                    qualifier,
                    known.AccessMask,
                    RightNames(known.AccessMask),
                    objectType,
                    inheritedObjectType,
                    ace.IsInherited,
                    ace.InheritanceFlags.ToString(),
                    ace.PropagationFlags.ToString()));
            }
        }

        return new ParsedSecurityDescriptor(
            sd.Owner?.Value,
            sd.Group?.Value,
            sd.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected),
            aces);
    }

    /// <summary>Parses the SACL of an SDDL string: audit entries and whether the SACL is protected from inheritance.</summary>
    public static (bool SaclProtected, IReadOnlyList<RawAuditAce> Aces) ParseAudit(string sddl)
    {
        var sd = new RawSecurityDescriptor(sddl);
        var aces = new List<RawAuditAce>();
        foreach (GenericAce ace in (IEnumerable<GenericAce>?)sd.SystemAcl?.Cast<GenericAce>() ?? [])
        {
            if (ace is not KnownAce known)
            {
                continue;
            }

            var flags = ace.AuditFlags switch
            {
                AuditFlags.Success | AuditFlags.Failure => "SuccessAndFailure",
                AuditFlags.Success => "Success",
                AuditFlags.Failure => "Failure",
                _ => "None",
            };
            var oa = ace as ObjectAce;
            aces.Add(new RawAuditAce(
                known.SecurityIdentifier.Value,
                flags,
                known.AccessMask,
                RightNames(known.AccessMask),
                oa is not null && oa.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent) ? oa.ObjectAceType : null,
                oa is not null && oa.ObjectAceFlags.HasFlag(ObjectAceFlags.InheritedObjectAceTypePresent) ? oa.InheritedObjectAceType : null,
                ace.IsInherited,
                ace.InheritanceFlags.ToString(),
                ace.PropagationFlags.ToString()));
        }

        return (sd.ControlFlags.HasFlag(ControlFlags.SystemAclProtected), aces);
    }

    /// <summary>Names of the rights in an access mask; <c>GenericAll</c> when all of its bits are set.</summary>
    public static IReadOnlyList<string> RightNames(int mask)
    {
        var rights = (DsRights)mask;
        if ((rights & DsRights.GenericAll) == DsRights.GenericAll)
        {
            var rest = rights & ~DsRights.GenericAll;
            return new[] { nameof(DsRights.GenericAll) }.Concat(AtomicRights.Where(r => rest.HasFlag(r)).Select(r => r.ToString())).ToList();
        }

        return AtomicRights.Where(r => rights.HasFlag(r)).Select(r => r.ToString()).ToList();
    }

    public static string? TryTranslate(string sid)
    {
        try
        {
            return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }
}
