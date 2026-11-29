<img src="assets/icon.svg" width="64" height="64" alt="">

# ActiveDirectoryMCP

A local [Model Context Protocol](https://modelcontextprotocol.io) server for on-premises Active Directory. It runs on the administrator's own machine over stdio, with the administrator's own Windows identity, and lets an MCP client (Claude Code, Claude Desktop, VS Code, Cursor) search, read and edit directory objects.

> **Status:** early development. Read-only, edit and rollback tools work and are tested against a lab forest; documentation is in progress.

## Design in short

- **Data in, data out.** The server returns the data that is asked for and makes the change that is asked for. It does not rate risk, protect "Tier-0" objects or hide attributes. Authorization comes only from Active Directory ACLs on the caller's identity.
- **Read-only by default.** Edit tools are registered only when `Mode` is `ReadWrite`.
- **Reversible edits.** Every edit tool supports `dryRun`, returns before and after values, and is recorded in a local change log, so it can be undone with `ad_rollback_change`.
- **Built on Microsoft components.** The official MCP C# SDK and the ActiveDirectory PowerShell module hosted in-process (AD Web Services, TCP 9389).
- **Source only.** No binaries are published; you build it yourself.

## Tools (read-only)

| Tool | Purpose |
|---|---|
| `ad_search_objects` | Search with type, name, enabled and raw LDAP filters; domain or whole forest (Global Catalog); paged |
| `ad_get_object` | One object of any type with all or selected attributes |
| `ad_get_user`, `ad_get_computer`, `ad_get_group` | One user, computer or group with its account state and common attributes |
| `ad_get_group_members` | Direct or nested members (`Get-ADGroupMember`; groups over 5000 members return an error that explains the LDAP alternative) |
| `ad_get_member_of` | Direct, nested and primary-group memberships of an object |
| `ad_get_ou_tree` | OU hierarchy with linked GPOs, blocked inheritance and object counts |
| `ad_get_domain_info` | Domain, forest, domain controllers, trusts, Recycle Bin state |
| `ad_get_password_policy` | Default and fine-grained password policies, resultant policy of a user |
| `ad_get_object_acl` | Owner and DACL with trustee names and schema GUIDs resolved |
| `ad_get_attribute_history` | Replication metadata: when each attribute last changed and on which DC |
| `ad_list_gpos`, `ad_get_gpo_report` | Group Policy Objects with their links, and one GPO's settings report |
| `ad_list_deleted_objects` | Objects in the Deleted Objects container |

Resource: `admcp://config/effective` (mode, identity, pinned domain controllers, limits, audit and change log folders).

## Tools (edit, `ReadWrite` mode only)

Every edit tool takes `dryRun=true` to preview: it reads the current values and shows the intended result without writing anything. An applied change returns its `changeId` with the before and after values.

| Tool | Purpose |
|---|---|
| `ad_create_user`, `ad_create_group`, `ad_create_ou` | Create an object. A user without a password is created disabled; `generatePassword=true` returns a random one |
| `ad_set_attributes` | Replace, add, remove or clear values of any attribute |
| `ad_set_account_state` | Enable, disable, unlock, set or clear the expiration date |
| `ad_reset_password` | Reset a password (given or generated), optionally require a change at next logon and unlock |
| `ad_set_group_membership` | Add and remove members; members of a trusted forest are added by SID (foreign security principal) |
| `ad_move_object`, `ad_rename_object` | Move to another OU, rename |
| `ad_delete_object` | Delete; `recursive` for containers, `removeProtection` for objects protected from accidental deletion |
| `ad_restore_object` | Restore from the AD Recycle Bin by objectGUID or last known name |
| `ad_rollback_change` | Undo a recorded change (see below) |
| `ad_list_changes` | Recorded changes on this machine, newest first |

Resource: `admcp://changes/{changeId}` (one recorded change with typed before and after values).

### Rollback

`ad_rollback_change` applies the inverse of a recorded change: previous attribute values are written back, created objects are deleted, deleted objects are restored from the Recycle Bin, moves, renames, membership and account-state changes are reversed. The target is found by objectGUID, so a later move or rename does not break it. If the object changed after the recorded change, nothing is done and the differences are returned; `force=true` rolls back anyway. A rollback is itself a recorded change and can be rolled back. Password resets and unlocks cannot be rolled back, and a deletion cannot be undone when the Recycle Bin is not enabled; the tools say so in their result.

## Build

```powershell
dotnet publish src/ActiveDirectoryMCP.Server -c Release -r win-x64 --self-contained -o C:\ActiveDirectoryMCP
```

The output folder runs without a .NET installation. Configure your MCP client to start `C:\ActiveDirectoryMCP\ActiveDirectoryMCP.exe` over stdio, for example for Claude Code:

```json
{ "mcpServers": { "activedirectory": { "command": "C:\\ActiveDirectoryMCP\\ActiveDirectoryMCP.exe" } } }
```

Settings live in `appsettings.json` next to the exe, `%APPDATA%\ActiveDirectoryMCP\config.json`, or `ADMCP__*` environment variables (for example `ADMCP__Limits__MaxResults=500`).

The server starts read-only. To enable the edit tools, set `Mode` to `ReadWrite`, for example in the client configuration:

```json
{ "mcpServers": { "activedirectory": { "command": "C:\\ActiveDirectoryMCP\\ActiveDirectoryMCP.exe", "env": { "ADMCP__Mode": "ReadWrite" } } } }
```

## Logs

- Change log: `%LOCALAPPDATA%\ActiveDirectoryMCP\changes\<changeId>.json` (setting `Changes:Path`), one file per applied change; `ad_rollback_change` reads it, also after a restart. Passwords are not recorded.
- Audit log: `%LOCALAPPDATA%\ActiveDirectoryMCP\audit\audit-YYYYMMDD.jsonl` (setting `Audit:Path`), one line per tool call with its arguments (password arguments masked), error, duration and `changeId`.
- Both are plain files owned by the user who runs the server; they are a convenience, not tamper-proof evidence. Active Directory's own auditing (events 4738, 4728, 5136, ...) remains the authoritative record.

## Data handling

Tool results are sent to the LLM provider that your MCP client uses. If you ask for password, LAPS or BitLocker attributes, they are returned and sent there too, and so is a password generated by `ad_create_user` or `ad_reset_password`. That is the administrator's decision.

## Requirements

- Windows Server, or Windows Pro/Enterprise, with RSAT: Active Directory module (and Group Policy Management for the GPO tools)
- A domain account with the Active Directory permissions you want the AI to use
- To build: .NET 10 SDK

## License

[Apache-2.0](LICENSE)
