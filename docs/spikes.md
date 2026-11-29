# Phase 0 spike results (2026-11-29)

**Environment:** Builds on T3. Tests on the lab management server: Windows Server 2025, .NET not installed, RSAT ActiveDirectory 1.0.1.0 + GroupPolicy. Identity: a lab domain admin. Lab: a root + child domain in one forest, and a separate forest with a two-way forest trust.

**Packages (checked on 2026-11-29):** `ModelContextProtocol` 2.4.0, `Microsoft.Extensions.Hosting` 10.0.15, `Microsoft.PowerShell.SDK` 7.6.10 (runtime .NET 10.0.14). `Microsoft.PowerShell.SDK` 7.7.x was not used because it targets `net11.0`.

Code: `spikes/Spike1.McpHello`, `spikes/Spike2.PsAd`. Lab domain names were not written into the code; they were given on the command line.

| # | Spike | Decision |
|---|---|---|
| 1 | stdio MCP "hello" | **GO** |
| 2 | PowerShell SDK 7.6 + ActiveDirectory/GroupPolicy | **GO** (single runspace, `-SkipEditionCheck`, with a copy of Modules). `Get-ADGroupMember` does not work above 5000 members → method decision for group members (PLAN §13) |
| 3 | Self-contained publish | **GO** (folder publish) |

---

## Spike 1: stdio MCP server

- `Host.CreateApplicationBuilder` + `AddMcpServer().WithStdioServerTransport().WithToolsFromAssembly()`. Logs go to stderr with `ClearProviders()` + `AddConsole(LogToStandardErrorThreshold = Trace)`; stdout is only JSON-RPC.
- **MCP Inspector CLI 2.15.0** (T3, Node 22): `tools/list` returned the tool with its schema and its `readOnlyHint`/`idempotentHint` annotations; `tools/call` returned a result.
- **Claude Code 2.1.332** (management server, `claude -p --mcp-config ... --strict-mcp-config`): the tool was called; the server ran with the admin's domain identity, as a self-contained single-file exe, on a machine without .NET installed. ~9 s.

## Spike 2: ActiveDirectory and GroupPolicy inside PowerShell SDK 7.6

### ActiveDirectory
- `PSModulePath` includes the Windows PowerShell module path in System32; the module loads as **native Core** (Manifest), ~370–410 ms.
- `Get-ADDomainController -Discover` 13 ms, `Get-ADDomain` ~50 ms, `Get-ADUser` (50 results) 23 ms, Domain Admins `-Recursive` 29 ms.
- Child domain and the separate forest with a trust: DC discovery + `Get-ADDomain` work. Global Catalog search (`<root>:3268`) works.
- **`nTSecurityDescriptor`:** returns `ActiveDirectorySecurity`. Through `PSObject`, `Access`/`Sddl`/`Owner` come back **empty** (PowerShell type data is not applied). Read with the `DirectoryObjectSecurity` API: owner, 57 ACEs (47 of them object ACEs), SDDL. These APIs are Windows-specific (CA1416) → target framework `net10.0-windows`.
- **Foreign security principals:** In groups with cross-forest FSP membership and in the builtin `Users` / `Pre-Windows 2000 Compatible Access` groups, `Get-ADGroupMember` (direct and `-Recursive`) gave no error. `-Recursive` returns only leaf members and skips well-known SID FSPs (`Users`: direct 3 → recursive 1; `Pre-Windows 2000`: 1 → 0). This will be stated in the tool description.
- **Group with >5000 members:** below, in the "Large groups" section.

### GroupPolicy
The SDK puts the built-in module manifests (`Microsoft.PowerShell.Utility` etc.) under `runtimes\win\lib\net10.0\Modules`; PowerShell looks for them under `$PSHOME\Modules` (the application directory).

| Session | Built-in modules in `$PSHOME\Modules` | Import | Result |
|---|---|---|---|
| `CreateDefault2()` | no | normal / `-SkipEditionCheck` | ❌ `Microsoft.PowerShell.Utility` not found |
| `CreateDefault2()` | yes (copied at publish) | normal | ✅ compat proxy (Windows PowerShell 5.1), 500–900 ms |
| `CreateDefault2()` | yes | `-SkipEditionCheck` | ✅ native, 20–60 ms |
| `CreateDefault()` | does not matter | normal / `-SkipEditionCheck` | ✅ |

- With `-SkipEditionCheck` the module loads into .NET 10; `Get-GPO -All` (3 GPOs) and `Get-GPOReport -ReportType Xml` (24 KB) work.
- The compat proxy consists of script functions; it does not work in `NoLanguage` mode.

### Language modes
`NoLanguage` and `ConstrainedLanguage`: ActiveDirectory import + `Get-ADDomain` and GroupPolicy (`-SkipEditionCheck`) + `Get-GPO` work.

### Concurrency
40 calls in each scenario (`Get-ADDomain` / `Get-ADUser`), two rounds:

| Scenario | Round 1 | Round 2 |
|---|---|---|
| Pool, 4 runspaces, `AD:` drive on | 40/40, 32.8 s | 40/40, 30.6 s |
| Pool, 4 runspaces, `ADPS_LoadDefaultDrive=0` | 40/40, 0.1 s | **36/40**: 2× "invalid enumeration context", 1× "Unable to contact the server", 1× "connection ... unavailable" |
| Single runspace, serial | 40/40, 0.8 s | 40/40, 0.9 s |

In earlier full runs too, 2 of 8 parallel calls failed with the same error. The ActiveDirectory module is not reliable in parallel runspaces in the same process.

**Root cause (extra experiment):**
- 4 **separate processes** at the same time, each with 100 calls in a single runspace, 3 rounds: **1200/1200 succeeded**, ~6.4 s per process. At the same time, an in-process pool of 4 again gave 3/40 errors. The ADWS server side handles the concurrency; the problem is shared state inside the process.
- `Microsoft.ActiveDirectory.Management.dll` (reflection): the cmdlet classes derive from `PSCmdlet` (they cannot be called without the PowerShell runtime). The ADWS client is `internal`; there are process-wide static `ADSessionCache._cacheObject` and `ADSessionCache._sessionMap` (`Dictionary`), and a singleton `ADWebServiceStoreAccess._adwsStoreAccess`. Using the DLL from C# without PowerShell uses the same shared state, depends on unsupported internal APIs, and cannot be redistributed because it is an RSAT component → it does not solve the parallelism problem.
- If parallelism is needed, the verified path: **worker processes**, each running a single runspace (behind `IAdCommandExecutor`).

### Large groups
Lab seed (`tests/lab/Seed-Lab.ps1`): `admcp-g-big` with 5100 direct members, `admcp-g-big-parent` that contains it, small nested groups, a domain local group with cross-forest members.

| Group | `member` attribute (`Get-ADGroup -Properties member`) | `Get-ADGroupMember` | `-Recursive` | `(memberOf:1.2.840.113556.1.4.1941:=<DN>)` |
|---|---|---|---|---|
| 5100 direct members | ✅ 5100, 309 ms | ❌ "size limit for this request was exceeded" (2.6 s) | ❌ same | ✅ 5100, 422 ms |
| Group that contains the large group (2 members) | ✅ 2 | ✅ 2 | ❌ same | ✅ 5102 |
| Nested 3 levels (30 users) | ✅ 11 | ✅ 11 | ✅ 30 (leaves only) | ✅ 32 (intermediate groups included) |
| Domain local + foreign forest member | ✅ 2 | ✅ 2 | ✅ 31 | ✅ 34 |
| Domain Users | 1 | ❌ size limit (because 5198 accounts with `primaryGroupID=513` are counted) | — | 1 |

- When `Get-ADGroupMember` fails, no partial result is returned; our own result limit does not help in this case.
- `Get-ADGroupMember` also returns primary group (`primaryGroupID`) members; the `member` attribute and matching-rule-in-chain do not. In every domain with more than 5000 users, `Get-ADGroupMember` does not work for Domain Users.
- Matching-rule-in-chain works with paging, a limit can be applied with `ResultSetSize`, and the requested attributes come in a single query; primary group members need a separate `(primaryGroupID=<RID>)` query (270 ms / 5198 objects).

### Conclusion
- **Single runspace, serial execution** (queue); ~20 ms per call is enough.
- `CreateDefault2()` + copying the built-in modules to `$PSHOME\Modules` at publish (MSBuild target, `spikes/Spike2.PsAd/Spike2.PsAd.csproj`).
- `GroupPolicy` with `-SkipEditionCheck`; runspace `NoLanguage`; `ADPS_LoadDefaultDrive=0`.
- Transient ADWS errors are retried once.

## Spike 3: self-contained publish

| Package | Files | Size | On the management server (no .NET) |
|---|---|---|---|
| Spike 1 folder | 225 | 81 MB | ✅ |
| Spike 1 single-file | 1 exe | 74 MB | ✅ (with Claude Code) |
| Spike 2 folder (+ Modules copy) | ~560 | 129 MB | ✅ all tests |
| Spike 2 single-file, native libraries embedded | 36 (Modules/runtimes not embedded) | 123 MB | ✅ |
| Spike 2 single-file, all content embedded | 1 exe | 122 MB | ⚠️ AD works; on first start it extracts to `%TEMP%\.net\...` (~10 s), `CreateDefault2` + GroupPolicy do not work |

- The package was copied over SMB in 10 s (528 MB).
- **Recommendation:** folder publish. Single-file either does not become a true single file or extracts to `%TEMP%`; it brings no gain for a user who builds from source.

## Lab preparation (done)
In the lab domain, `tests/lab/Seed-Lab.ps1` set up the test OU, 3 test accounts (standard, helpdesk delegated to the OU, domain admin), 50 users, groups, 10 computers, 5 contacts, 5100 bulk users and 3 deleted users in ~60 s. The second run added nothing (2 s); it refused to run with a wrong `-LabDomain`.

## Still open
- Method decision for group members (PLAN §13).
