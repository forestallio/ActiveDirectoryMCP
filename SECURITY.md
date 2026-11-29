# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately. Do not open a public issue. Open a [confidential issue](https://gitlab.com/forestall/ActiveDirectoryMCP/-/issues/new?issue[confidential]=true) on GitLab instead (or tick "This issue is confidential" when you create one): only the maintainers can see it.

Include the affected commit or version, the steps to reproduce, and the impact.

## Scope

ActiveDirectoryMCP is not a security boundary. It acts with the identity of the user who starts it, and Active Directory ACLs decide what that user may read or change. Reports that depend only on that user's own permissions are out of scope, for example "the server returns attributes that the user is allowed to read".

In scope are, for example:

- a PowerShell command or LDAP filter built from tool input in a way that changes its meaning
- a change applied to an object other than the one requested
- an edit applied although `dryRun` was set
- a rollback that changes the wrong object or the wrong values
- output written to stdout that corrupts the MCP stream
