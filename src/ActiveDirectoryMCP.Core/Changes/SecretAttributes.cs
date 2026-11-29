namespace ActiveDirectoryMCP.Core.Changes;

/// <summary>
/// Attribute and argument names whose values are secrets (passwords, password hashes, LAPS passwords). Their values are returned to the caller when
/// asked for (PLAN §2: no read limits) but are not written to the audit log or to change records.
/// </summary>
public static class SecretAttributes
{
    public const string Masked = "***";

    /// <summary>password, newPassword, unicodePwd, userPassword, ms-Mcs-AdmPwd, msLAPS-*Password*, dBCSPwd, ntPwdHistory, supplementalCredentials...</summary>
    public static bool IsSecret(string name)
    {
        var n = (name ?? string.Empty).Trim();
        return n.Contains("password", StringComparison.OrdinalIgnoreCase)
            || n.EndsWith("pwd", StringComparison.OrdinalIgnoreCase)
            || n.Contains("pwdhistory", StringComparison.OrdinalIgnoreCase)
            || n.Equals("supplementalCredentials", StringComparison.OrdinalIgnoreCase)
            || n.Equals("msDS-ManagedPassword", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Attributes AD does not let a previous value be written back (pwdLastSet takes only 0 or -1, lockoutTime only 0).</summary>
    public static bool IsOneWay(string name) =>
        name.Equals("pwdLastSet", StringComparison.OrdinalIgnoreCase) || name.Equals("lockoutTime", StringComparison.OrdinalIgnoreCase);
}
