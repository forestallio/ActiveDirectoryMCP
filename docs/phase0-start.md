# Phase 0: Getting started

The full definition of Phase 0: [PLAN.md](../PLAN.md) §11. Lab-specific names, IPs and access details are not in this file; they are in local (uncommitted) notes.

## 1. Environment (done, 2026-11-29)

- **Development machine (T3):** .NET 10 SDK and git installed; builds and unit tests run here. Not a domain member, no direct route to the lab network.
- **Lab management server:** set up for ActiveDirectoryMCP; a member of the lab domain, with RSAT (AD + GPMC + DNS), Node LTS, Git and Claude Code installed. Reached from T3 through a WinRM run-as endpoint and RDP (PLAN §9).
- `scripts/Test-DevEnvironment.ps1` is a read-only prerequisite check (OS, PowerShell, domain membership, RSAT modules, ADWS access, .NET 10 SDK, git, Node, external access):

```powershell
.\scripts\Test-DevEnvironment.ps1
.\scripts\Test-DevEnvironment.ps1 -Domain child.corp.example, other-forest.example
```

`FAIL` lines are required items that are missing; `WARN` lines are optional. On T3 the AD module and domain membership are missing, as expected; the script should pass cleanly on the management server.

## 2. Git repository and repo skeleton (done, 2026-11-29)

Per PLAN.md §12.1:
- Local git, default branch `main`. It will move to GitLab later.
- `.gitignore`, `.gitattributes` (environment-specific config, `appsettings.local.json`, audit outputs, lab values), `.editorconfig`
- `LICENSE` (Apache-2.0), `NOTICE`, `README.md`, `SECURITY.md`
- `global.json`, `Directory.Build.props`, `Directory.Packages.props` (package versions are added in the spikes, after checking the current version)
- Before pushing to GitLab, check that no lab-specific information remains.

## 3. Lab preparation (done, 2026-11-29)

Per PLAN.md §9:
- [x] Test OU `OU=ActiveDirectoryMCP-Test`
- [x] Test accounts: `admcp-user` (standard), `admcp-helpdesk` (GenericAll on the test OU), `admcp-admin` (Domain Admins)
- [x] `tests/lab/Seed-Lab.ps1`: users, nested groups, a large group with 5100 members, cross-forest FSP membership, computers, contacts, deleted objects. Idempotent; `-Cleanup` deletes its own OU. No reverting to a DC snapshot.

```powershell
# On the management server, as a lab domain admin:
.\tests\lab\Seed-Lab.ps1 -LabDomain <lab-domain> -TestAccountPassword (Read-Host -AsSecureString) -ForeignMember <trusted-domain>\<sam>
.\tests\lab\Seed-Lab.ps1 -LabDomain <lab-domain> -Cleanup
```

## 4. Spikes (1–3 done, 2026-11-29: GO)

Each spike is a small, throwaway prototype (`spikes/`). Results: [docs/spikes.md](spikes.md). Still open: the >5000-member group test (with the lab seed).

| # | Spike | Success criterion |
|---|---|---|
| 1 | .NET 10 + `ModelContextProtocol` 2.x stdio "hello" tool | The tool is visible and callable in MCP Inspector and in Claude Code on the management server |
| 2 | `ActiveDirectory` and `GroupPolicy` in a `Microsoft.PowerShell.SDK` 7.6 runspace | `Get-ADUser` and `Get-GPO` work from inside the process; `NoLanguage` mode is tried; module load time is measured; `Get-ADGroupMember -Recursive` behavior with a large group and FSPs, and reading with `Get-ADObject -Properties nTSecurityDescriptor`, are verified |
| 3 | Self-contained publish | The package runs on the management server without .NET installed; single-file publish is also tried |

When Phase 0 ends, a go/no-go decision is made for each spike and PLAN.md is updated if needed.
