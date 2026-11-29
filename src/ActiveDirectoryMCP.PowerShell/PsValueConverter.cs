using System.Collections;
using System.Management.Automation;
using System.Security.AccessControl;
using System.Security.Principal;
using ActiveDirectoryMCP.Core.Execution;

namespace ActiveDirectoryMCP.PowerShell;

/// <summary>Converts PowerShell output into plain, JSON-friendly <see cref="AdRecord"/> values.</summary>
public static class PsValueConverter
{
    public const int TrimmedBinaryBytes = 1024;
    public const int TrimmedValueCount = 200;

    // .NET members of the AD module's object types that are not directory attributes.
    private static readonly HashSet<string> SkippedProperties = new(StringComparer.OrdinalIgnoreCase)
    {
        "PropertyNames", "AddedProperties", "RemovedProperties", "ModifiedProperties", "PropertyCount",
    };

    public static AdRecord ToRecord(PSObject item, bool trim, bool preserveTypes = false)
    {
        var baseObject = item.BaseObject;
        if (IsScalar(baseObject))
        {
            return new AdRecord { ["Value"] = ConvertValue(baseObject, trim, depth: 0, preserveTypes) };
        }

        var record = new AdRecord();
        foreach (var property in item.Properties)
        {
            if (SkippedProperties.Contains(property.Name) || property.MemberType == PSMemberTypes.ScriptProperty)
            {
                continue;
            }

            object? value;
            try
            {
                value = property.Value;
            }
            catch (Exception ex) when (ex is GetValueException or ExtendedTypeSystemException or InvalidOperationException or NotSupportedException)
            {
                continue;
            }

            record[property.Name] = ConvertValue(value, trim, depth: 0, preserveTypes);
        }

        return record;
    }

    public static object? ConvertValue(object? value, bool trim, int depth, bool preserveTypes = false)
    {
        switch (value)
        {
            case null:
                return null;
            case PSObject ps:
                return ps.BaseObject is PSCustomObject ? ToRecord(ps, trim, preserveTypes) : ConvertValue(ps.BaseObject, trim, depth, preserveTypes);
            case string s:
                return s;
            case bool or byte or sbyte or short or ushort or int or uint or long or ulong or float or double or decimal:
                return value;
            case DateTime dt:
                return preserveTypes || dt.Kind == DateTimeKind.Unspecified ? dt : new DateTimeOffset(dt);
            case byte[] raw when preserveTypes:
                return raw;
            case DateTimeOffset or Guid:
                return value;
            case TimeSpan ts:
                return ts.ToString();
            case Enum e:
                return e.ToString();
            case System.Net.IPAddress ip:
                return ip.ToString();
            case SecurityIdentifier sid:
                return sid.Value;
            case NTAccount account:
                return account.Value;
            case ObjectSecurity security when preserveTypes:
                return security.GetSecurityDescriptorBinaryForm();
            case ObjectSecurity security:
                return security.GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access);
            case byte[] bytes:
                return trim && bytes.Length > TrimmedBinaryBytes
                    ? $"[binary value, {bytes.Length} bytes, omitted; request this attribute by name to get it]"
                    : Convert.ToBase64String(bytes);
            case IDictionary dictionary when depth < 2:
                var map = new AdRecord();
                foreach (DictionaryEntry entry in dictionary)
                {
                    map[Convert.ToString(entry.Key, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty] = ConvertValue(entry.Value, trim, depth + 1, preserveTypes);
                }

                return map;
            case IEnumerable sequence when depth < 2:
                var list = new List<object?>();
                var count = 0;
                foreach (var element in sequence)
                {
                    count++;
                    if (!trim || list.Count < TrimmedValueCount)
                    {
                        list.Add(ConvertValue(element, trim, depth + 1, preserveTypes));
                    }
                }

                if (trim && count > TrimmedValueCount)
                {
                    list.Add($"[{count - TrimmedValueCount} more values omitted; request this attribute by name to get all {count}]");
                }

                return list;
            default:
                // Objects two levels deep (for example the links in Get-GPInheritance output) still become records.
                return depth < 2 ? ToNested(value, trim, depth + 1) : value.ToString();
        }
    }

    private static bool IsScalar(object? value) =>
        value is null or string or bool or byte or short or int or long or float or double or decimal or DateTime or DateTimeOffset or Guid or Enum;

    private static object ToNested(object value, bool trim, int depth)
    {
        var record = new AdRecord();
        foreach (var property in PSObject.AsPSObject(value).Properties)
        {
            if (property.MemberType is not (PSMemberTypes.Property or PSMemberTypes.NoteProperty))
            {
                continue;
            }

            try
            {
                record[property.Name] = ConvertValue(property.Value, trim, depth);
            }
            catch (Exception ex) when (ex is GetValueException or ExtendedTypeSystemException or InvalidOperationException or NotSupportedException)
            {
            }
        }

        return record;
    }
}
