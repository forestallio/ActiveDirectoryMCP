using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Serialization;

namespace ActiveDirectoryMCP.Core.Security;

/// <summary>Which objects an ACE applies to (same meaning as System.DirectoryServices.ActiveDirectorySecurityInheritance).</summary>
[JsonConverter(typeof(JsonStringEnumConverter<AceInheritance>))]
public enum AceInheritance
{
    /// <summary>This object only.</summary>
    None,

    /// <summary>This object and all objects below it.</summary>
    All,

    /// <summary>All objects below it, not the object itself.</summary>
    Descendents,

    /// <summary>The immediate children only.</summary>
    Children,

    /// <summary>This object and its immediate children.</summary>
    SelfAndChildren,
}

/// <summary>One access control entry to add or remove, with names already resolved to a SID and GUIDs.</summary>
public sealed record AceChange(
    SecurityIdentifier Sid,
    string Trustee,
    AccessControlType Type,
    int Mask,
    AceInheritance Inheritance,
    Guid? ObjectType,
    string? ObjectTypeName,
    Guid? InheritedObjectType,
    string? InheritedObjectTypeName)
{
    public string Describe() =>
        $"{Type} {Trustee}: {string.Join(", ", AclParser.RightNames(Mask))}"
        + (ObjectType is null ? string.Empty : $" on {ObjectTypeName ?? ObjectType.ToString()}")
        + $", applies to {Inheritance switch { AceInheritance.None => "this object", AceInheritance.All => "this object and all below", AceInheritance.Descendents => "all objects below", AceInheritance.Children => "immediate children", _ => "this object and immediate children" }}"
        + (InheritedObjectType is null ? string.Empty : $" of class {InheritedObjectTypeName ?? InheritedObjectType.ToString()}");
}

/// <summary>
/// Edits the DACL of a directory security descriptor with the .NET security descriptor classes, which keep the ACEs in canonical order.
/// Only the DACL and its protection change; owner, group and SACL are kept as read.
/// </summary>
public static class AclEditor
{
    public static CommonSecurityDescriptor Load(byte[] securityDescriptor)
    {
        var sd = new CommonSecurityDescriptor(isContainer: true, isDS: true, new RawSecurityDescriptor(securityDescriptor, 0));
        if (sd.DiscretionaryAcl is null)
        {
            throw new ArgumentException("The object has no DACL to edit.");
        }

        if (!sd.DiscretionaryAcl.IsCanonical)
        {
            throw new ArgumentException("The object's DACL is not in canonical order, so entries cannot be added or removed safely. Fix the order first (for example in Active Directory Users and Computers).");
        }

        return sd;
    }

    public static byte[] Binary(CommonSecurityDescriptor sd)
    {
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    /// <summary>The DACL in SDDL form (with the protection flag), used to compare states.</summary>
    public static string DaclSddl(CommonSecurityDescriptor sd) => sd.GetSddlForm(AccessControlSections.Access);

    public static (int Total, int Explicit, bool Protected) Summary(CommonSecurityDescriptor sd) =>
        (Dacl(sd).Count, Dacl(sd).Cast<GenericAce>().Count(a => !a.IsInherited), sd.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected));

    public static int ParseRights(IEnumerable<string> names)
    {
        var mask = 0;
        foreach (var name in names)
        {
            if (!Enum.TryParse<DsRights>(name?.Trim(), ignoreCase: true, out var right) || right == DsRights.None)
            {
                throw new ArgumentException($"Unknown right '{name}'. Use {string.Join(", ", Enum.GetNames<DsRights>().Where(n => n != nameof(DsRights.None)))}.");
            }

            mask |= (int)right;
        }

        return mask == 0 ? throw new ArgumentException("rights is empty.") : mask;
    }

    public static (InheritanceFlags Inheritance, PropagationFlags Propagation) Flags(AceInheritance inheritance) => inheritance switch
    {
        AceInheritance.None => (InheritanceFlags.None, PropagationFlags.None),
        AceInheritance.All => (InheritanceFlags.ContainerInherit, PropagationFlags.None),
        AceInheritance.Descendents => (InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly),
        AceInheritance.Children => (InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly | PropagationFlags.NoPropagateInherit),
        _ => (InheritanceFlags.ContainerInherit, PropagationFlags.NoPropagateInherit),
    };

    public static void Add(CommonSecurityDescriptor sd, AceChange ace)
    {
        var (inheritance, propagation) = Flags(ace.Inheritance);
        Dacl(sd).AddAccess(ace.Type, ace.Sid, ace.Mask, inheritance, propagation, ObjectFlags(ace), ace.ObjectType ?? Guid.Empty, ace.InheritedObjectType ?? Guid.Empty);
    }

    /// <summary>Removes the explicit ACE that matches exactly. Returns false when none matched.</summary>
    public static bool Remove(CommonSecurityDescriptor sd, AceChange ace)
    {
        var before = DaclSddl(sd);
        var (inheritance, propagation) = Flags(ace.Inheritance);
        Dacl(sd).RemoveAccessSpecific(ace.Type, ace.Sid, ace.Mask, inheritance, propagation, ObjectFlags(ace), ace.ObjectType ?? Guid.Empty, ace.InheritedObjectType ?? Guid.Empty);
        return !string.Equals(before, DaclSddl(sd), StringComparison.Ordinal);
    }

    /// <summary>Removes every explicit ACE of a trustee. Returns how many were removed.</summary>
    public static int Purge(CommonSecurityDescriptor sd, SecurityIdentifier sid)
    {
        var count = Dacl(sd).Cast<GenericAce>().OfType<KnownAce>().Count(a => !a.IsInherited && a.SecurityIdentifier == sid);
        Dacl(sd).Purge(sid);
        return count;
    }

    /// <summary>
    /// Protects the DACL from inheritance or lets it inherit again. Kept copies of inherited ACEs become explicit ACEs: Active Directory
    /// drops entries still marked as inherited from a protected DACL.
    /// </summary>
    public static void SetProtection(CommonSecurityDescriptor sd, bool isProtected, bool keepInheritedCopies)
    {
        if (!isProtected)
        {
            sd.SetDiscretionaryAclProtection(false, true);
            return;
        }

        var inherited = Dacl(sd).Cast<GenericAce>().Where(a => a.IsInherited).OfType<QualifiedAce>()
            .Where(a => a.AceQualifier is AceQualifier.AccessAllowed or AceQualifier.AccessDenied)
            .ToList();
        sd.SetDiscretionaryAclProtection(true, false);
        if (!keepInheritedCopies)
        {
            return;
        }

        foreach (var ace in inherited)
        {
            var type = ace.AceQualifier == AceQualifier.AccessDenied ? AccessControlType.Deny : AccessControlType.Allow;
            if (ace is ObjectAce o)
            {
                Dacl(sd).AddAccess(type, o.SecurityIdentifier, o.AccessMask, o.InheritanceFlags, o.PropagationFlags, o.ObjectAceFlags, o.ObjectAceType, o.InheritedObjectAceType);
            }
            else
            {
                Dacl(sd).AddAccess(type, ace.SecurityIdentifier, ace.AccessMask, ace.InheritanceFlags, ace.PropagationFlags);
            }
        }
    }

    private static DiscretionaryAcl Dacl(CommonSecurityDescriptor sd) => sd.DiscretionaryAcl ?? throw new ArgumentException("The object has no DACL to edit.");

    private static ObjectAceFlags ObjectFlags(AceChange ace) =>
        (ace.ObjectType is null ? ObjectAceFlags.None : ObjectAceFlags.ObjectAceTypePresent)
        | (ace.InheritedObjectType is null ? ObjectAceFlags.None : ObjectAceFlags.InheritedObjectAceTypePresent);
}
