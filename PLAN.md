# ActiveDirectoryMCP: Architecture and Development Plan

> Status: **v0.24** (2026-12-04). Changes from v0.23: the release also ships an MCP Bundle (`.mcpb`), and a published release is registered in the official MCP Registry as `io.github.forestallio/ActiveDirectoryMCP` (§12.3). v0.23: changes from v0.22: prebuilt releases built by GitHub Actions, with SHA-256 sums, build provenance and SBOM attestations, not Authenticode signed (§2 #10, §12.3); CI on GitHub Actions. v0.22: changes from v0.21: GitHub `forestallio/ActiveDirectoryMCP` is the only repository; the GitLab project was removed (§12). v0.21: the same repository also public on GitHub, `forestallio/ActiveDirectoryMCP` (§12.2). v0.20: changes from v0.19: public GitLab repository `forestall/ActiveDirectoryMCP`, name kept, all documentation in English (§12, §13). v0.19: changes from v0.18: GPP Local Users and Groups and Services (B3a; B3b–d deferred; §2 #30, §11 Phase 14). v0.18: changes from v0.17: Advanced Audit Policy in scope (B2; §2 #30, §11 Phase 13). v0.17: changes from v0.16: GPP Registry through our own `Registry.xml` writer (§2 #30, §13, §11 Phase 12). v0.16: changes from v0.15: GPO security settings and GPP Registry in scope (B1; §2 #4 third exception, #20, #28, #30, §11 Phase 11). v0.15: changes from v0.14: the template and staging GPO path for all GPO settings (`Copy-GPO`, `Import-GPO`; §2 #29, §6.4, §7.4, §11 Phase 10). v0.14: changes from v0.13: no tool groups, no DC event log for now, GPO security settings stay out of scope; an interface for all GPO settings is an open question (§2 #28, §13). v0.13: changes from v0.12: code and security review decisions (§2 #27, §5.1, §11 Phase 9). v0.12: changes from v0.11: AD CS step B (Phase 8) decisions, tool list and implementation (§2 #4 second exception, #26, §6.4, §7.8, §11 Phase 8). v0.11: changes from v0.10: Phase 7 AD CS step A completed (§7.7, §6.4); batch and single rollback treat the target of a rolled-back rollback as in effect again (§6.4). v0.10: Phase 6 (DNS) completed; changes from v0.9: Phase 6 (DNS) completed; record rollback is delta-based (§6.4, §7.6), `NoLanguage` exception for importing the DnsServer module (§5.1), lab CA installed (§9). v0.9: DNS and AD CS brought into scope (§2 #25–26), Enterprise Root CA added to the lab (§9), §7.6–7.7, §11 Phases 6–7. Changes from v0.8: DNS and AD CS brought into scope (§2 #25–26), Enterprise Root CA added to the lab (§9), §7.6–7.7, §11 Phases 6–7. v0.8: owner and SACL editing brought into scope, security descriptor writes through `System.DirectoryServices` (§2 #4, #22, §6.4, §7.5); LAPS lab test (§9). v0.7: Phase 5 decision: ACL editing, object creation, read additions (§2 #22–24, §6.4, §7.5, §11). v0.6: Phase 4 decision: GPO management + batch rollback (§2 #20–21, §6.4, §7.4, §11). v0.5: Phase 3 completed (README installation guide, generated tool reference `docs/tools.md`, §11, §12.3). v0.4: Phase 2 implemented; edit/rollback details updated to match the implementation (§6.4, §6.6, §7.2, §11). v0.3: the MCP reduced to a data/edit layer that makes no decisions (§2 #13–19); scope is only the MCP server + rollback; distribution is source code only (§12).
> Project name: **ActiveDirectoryMCP** (2026-11-29). Short technical prefix `admcp` (environment variables `ADMCP__*`, resource URIs `admcp://`).
> License: **Apache-2.0**, open source. Repository: https://github.com/forestallio/ActiveDirectoryMCP (public since 2026-12-04; it was on GitLab from 2026-11-29 until it moved).

---

## 1. Purpose and scope

An MCP server that lets the admin interact with on-prem Active Directory through an LLM client (Claude Desktop, Claude Code, VS Code, Cursor)
in natural language, and that **runs on the admin's own machine, under the admin's own identity**.

The MCP **makes no decisions**: it fetches the requested data or makes the requested change. Analysis, risk assessment,
Tier-0 definition, detection of security findings and remediation decisions belong to the user and the user's own AI.
Only AD ACLs determine authorization.

| Area (v1) | Example |
|---|---|
| **Search / detail** | "Who are the locked-out users in the Accounting OU?", "Which groups is this user a nested member of?", "Get the ACL of the domain root" |
| **Edit** | Creating users/groups/OUs, updating attributes, enable/disable/unlock, password reset, group membership, move, delete and restore |
| **Rollback** | Rolling back a change the MCP made, by `changeId` |

### Out of scope
The product is **only the MCP server** (2026-11-29). The following are not included:
- Website, CLI modes (`--doctor` etc.), export to file, prompts
- Ready-made report tools, a security check catalog, mitigation (the user's AI builds these with the search tools)
- Policy engine: Tier-0 protection, OU write scope, attribute allow/deny lists, risk score
- Entra ID / Microsoft Graph; schema changes; ACL and GPO editing
- Hosted service, HTTP transport, multi-user web application
- Host-level data collection (sessions, local admins: connecting to machines over SMB/RPC)
- Authenticode code signing (§2 #10, §12.3)
- Telemetry: the tool sends data nowhere (the only outside communication is the client's own LLM connection)

---

## 2. Decisions

| # | Topic | Decision | Rationale |
|---|---|---|---|
| 1 | Distribution | Local **stdio** MCP. Distribution is **source code only**; the documentation is the README in the repo. No website (2026-11-29) | Everyone builds and runs it in their own environment; no hosting, OAuth or multi-tenancy |
| 2 | Usage | Single organization, internal tool | Simple identity model |
| 3 | Scope | On-prem AD only | Entra can be added later |
| 4 | AD layer | **PowerShell ActiveDirectory module** (+ GroupPolicy, LAPS), over ADWS (9389). **Single exception** (2026-11-29): security descriptor (owner, DACL, SACL) writes and SACL reads go through .NET `System.DirectoryServices.DirectoryEntry`, over LDAP (Kerberos, signed and encrypted), binding to the object with `<GUID=…>` and writing only the changed parts with SD flags (`SecurityMasks`) | Ready-made, Microsoft-supported; no LDAP signing/channel binding issues. Rationale for the exception (lab spike 2026-11-29): `Set-ADObject` writes only the DACL; AD PSDrive + `Set-Acl` writes the owner/SACL but fails on escaped DNs ("bad syntax") and wildcard characters; `DirectoryEntry` wrote all three correctly on every object. **Second exception** (AD CS step B, 2026-11-29): the CA itself (certificate database, CA settings, CA permissions) is read and changed through the Windows `certadm.dll` COM API (`CertificateAuthority.View` / `.Admin`, to the CA over DCOM/RPC); Microsoft's PowerShell module for the CA does not cover these tasks (`ADCSAdministration` covers only templates/AIA/CDP, and only on the CA itself). certutil and the CA console use the same API. **Third exception** (GPO security settings, #30, 2026-11-29): `GptTmpl.inf` is written to the pinned DC's SYSVOL over SMB, and the GPO version and CSE registration are done through the Windows `gpedit.dll` `IGroupPolicyObject` COM interface (`OpenDSGPO` + `Save`, STA thread); the GroupPolicy module has no cmdlets for these |
| 5 | Protocol layer | **C# / .NET 10 LTS + official MCP C# SDK** (`ModelContextProtocol` 2.x) | PowerShell runs on .NET; typed parameter binding |
| 6 | PowerShell hosting | `Microsoft.PowerShell.SDK` 7.6 (based on .NET 10), in-process **single runspace, serial execution**; target `net10.0-windows` | The module loads once; injection is impossible with `AddCommand/AddParameter`; parallel runspaces caused ADWS errors (spike 2) |
| 7 | Identity | The Kerberos ticket of the Windows user who starts the MCP | AD ACLs enforce authorization, AD logs show the real admin, no password is stored |
| 8 | Default mode | **Read-only**; edit tools are registered only in `ReadWrite` mode, which is turned on in config | Writing is turned on deliberately; it is an installation setting, not a decision |
| 9 | License / hosting | Open source, **Apache-2.0**. Public on GitHub, `forestallio/ActiveDirectoryMCP` (2026-12-04; on GitLab 2026-11-29 – 2026-12-04) | Permissive + explicit patent license |
| 10 | Distribution and code signing | **Prebuilt releases, not Authenticode signed** (user decision 2026-12-04; until then source only). A version tag builds a self-contained win-x64 zip on a GitHub-hosted runner, with SHA-256 sums, an SPDX SBOM and Sigstore-signed build provenance and SBOM attestations (`gh attestation verify`). Building from source stays documented | Analysis of other MCP servers' Windows releases (2026-12-04): only Microsoft's own server was Authenticode signed; GitHub, Grafana, Red Hat, Stacklok and mark3labs ship unsigned exes with checksums, Sigstore signatures or attestations. Risk: AppLocker/WDAC environments may block an unsigned exe; Authenticode signing (Azure Trusted Signing or a Forestall certificate) can be added as one release step when users ask for it |
| 11 | Multiple domains | Profiles for **multiple domains/forests** from v1 on. A separate installation for a forest without a trust (2026-11-29) | The lab has multiple domains/forests; trust scenarios can be tested. The stdio server runs with the client's identity; another identity would need a stored password |
| 12 | Test environment | Existing lab + a management server dedicated to ActiveDirectoryMCP (§9) | Domain member, RSAT and MCP client on the same machine: the same as the target usage |
| 13 | Role of the MCP (2026-11-29) | **Makes no decisions.** No policy engine, Tier-0 protection, OU scope, attribute lists or risk score | The user is already an admin; analysis and decisions are in the user's AI. The MCP is not a security boundary (§6) |
| 14 | Reading (2026-11-29) | **No restrictions**: every attribute the admin can read from AD is returned, including passwords, LAPS and BitLocker | The admin can already see this data; a deny list would be needless complexity |
| 15 | Change flow (2026-11-29) | **Single step + `dryRun`**: the tool makes the change directly, returns the before/after values and writes them to the change record. No plan/apply engine and no native confirmation dialog | Confirmation is the client's own tool approval; `dryRun` gives a preview |
| 16 | Deletion (2026-11-29) | Object deletion and restore from the Recycle Bin are **included** | Part of the edit scope; the decision is the user's |
| 17 | Scope (2026-11-29) | **MCP server only**: search/detail + edit + rollback. No reports, security checks, mitigation, website, CLI modes or export | The product is an MCP; analysis is in the user's AI |
| 18 | Rollback (2026-11-29) | `ad_rollback_change(changeId)`: rolls back a change the MCP made, using the recorded previous values (§6.4) | An extra capability the user asked for; no need to undo changes by hand |
| 19 | Language (2026-11-29) | Tool names, descriptions, parameter schemas and outputs are **entirely in English**; the README is in English too | Standard for LLMs; open source audience |
| 20 | GPO management (Phase 4, 2026-11-29) | Only **with the official cmdlets of the GroupPolicy module**: GPO create/delete/name/status, links (enabled/enforced/order), block inheritance, permissions and security filtering, **registry-based** settings (Administrative Templates), backup/restore; all with rollback. Security settings (`GptTmpl.inf`: user rights, restricted groups, security options), audit policy, scripts, GPP (including registry), software installation, WMI filters and site links are **out of scope** (security settings and GPP Registry were brought into scope on 2026-11-29 by #30; moving all settings between GPOs is #29) | There are no cmdlets for these; editing SYSVOL files by hand would be custom and error-prone code. No MCP on the market writes GPOs with rollback (research 2026-11-29) |
| 21 | Batch rollback (Phase 4, 2026-11-29) | `ad_rollback_changes`: rolls back the selected changes (by list, by time, or this server session) from newest to oldest | So that multi-step jobs (create GPO + configure + link) can be rolled back in one go |
| 22 | ACL editing (Phase 5, 2026-11-29; owner and SACL added) | `ad_set_object_acl`: add an ACE to the DACL / remove an exactly matching ACE, remove all explicit ACEs of a trustee, turn inheritance off (converting inherited ACEs to explicit copies or dropping them) / on; **change the owner**; **add an audit entry to the SACL / remove an exactly matching one / remove all explicit audit entries of a trustee**. ACEs are edited in canonical order with .NET `CommonSecurityDescriptor`; writes go through the exception in §2 #4, only the changed parts. Reading/writing the SACL requires the caller to hold `SeSecurityPrivilege` on the DC (decided by AD). `ad_get_object_acl` also returns the SACL with `includeAudit`. SACL inheritance protection and the primary group are out of scope | Delegation and audit settings are the admin's daily work; rollback is exact because it writes the changed parts back to their previous state |
| 23 | Object creation (Phase 5, 2026-11-29) | `ad_create_object` (any class, `New-ADObject`; including contacts and configuration NC objects such as subnets), `ad_create_computer` (`New-ADComputer`), `ad_create_service_account` (gMSA, `New-ADServiceAccount`; needs a KDS root key), `ad_create_password_policy` (FGPP, `New-ADFineGrainedPasswordPolicy`, including the groups/users it applies to) | Official cmdlets; rollback through the existing "create → delete" path |
| 24 | Read additions (Phase 5, 2026-11-29) | `ad_get_replication_status` (`Get-ADReplicationPartnerMetadata`, `Get-ADReplicationFailure`, domain scope), `ad_get_last_logon` (the non-replicated `lastLogon`, `badPwdCount`, `badPasswordTime` from every DC), `ad_get_laps_password` (`Get-LapsADPassword -AsPlainText`: Windows LAPS encrypted and plain text, legacy Microsoft LAPS; the LAPS module is built into Windows and PS7-compatible) | Returns data, no interpretation (§2 #13–14). Decrypting encrypted LAPS passwords was verified in the lab by making the management server a LAPS client (§9) |
| 25 | DNS (Phase 6, 2026-11-29) | AD-integrated DNS: with the **DnsServer module** (official, PS7-compatible; talks to the DNS server over CIM/WinRM, new network requirement: 5985/5986 to the DCs that are DNS servers). Reading: zones, records, cross-zone search by value (IP/name). Editing: add / delete / change A, AAAA, CNAME, PTR, MX, SRV, TXT records; create zones (including reverse zones) and **delete zones**; all with `dryRun` and rollback. Server settings (forwarders, scavenging) are out of scope. Implementation (lab spikes 2026-11-29): records are deleted with `Remove-DnsServerResourceRecord -InputObject` (`-RecordData` does not match for MX/SRV); rollback reverts the change's own delta; a deleted zone comes back from the Recycle Bin with its original name (`Restore-ADObject -NewName`) and its record nodes, and `Add-DnsServerPrimaryZone` loads the existing object (same GUID, timestamps, permissions) | User decision (2026-11-29). Writing LDAP `dnsNode` was rejected: the binary record format means custom code, and the DNS server sees the change late, by polling |
| 26 | AD CS (Phase 7, 2026-11-29) | **Step A (first): the AD side**: CAs (Enrollment Services), certificate templates (flags, EKUs, enrollment permissions resolved), NTAuth; publishing/unpublishing templates, template settings, template copies (new OID); AD Web Services + the existing rollback engine. **Step B (later): the CA side**: issued/pending certificates, revocation, approve/deny, CRL, CA flags (Microsoft `certadm` COM API). Vulnerability (ESC) detection is out of scope: data is returned, assessment is in the user's AI. Step B decisions (2026-11-29): **honest rollback**: only a Certificate Hold revocation can be rolled back (releasing the hold; the reverse is putting it on hold again), other revocation reasons, approvals, denials and CRL publishing are recorded but marked as not reversible; CA setting and CA permission changes are rolled back by writing the previous value. **Separate restart tool** (`ad_restart_ca_service`): settings and permissions take effect when CertSvc restarts. **CA permissions**: read + edit | User decision (2026-11-29) |
| 27 | Code and security review (2026-11-29) | Four independent reviews (injection/trust boundaries, edit engine and rollback, GPO+DNS, AD CS); findings were verified and fixed (§11 Phase 9). Decisions: **(A)** `domain` and `dnsServer` go only to known targets: configured profiles, the domains in the default domain's forest and trust targets (for a forest trust, the child domains of the target forest); `dnsServer` must be a DC of the resolved domain. This way a tool input cannot make the admin's identity authenticate to an arbitrary server (NTLM leak). **(B)** `ad_restore_gpo` can read a backup from any path; the user is already an admin, no restriction. **(C)** Real timeout: when the time runs out, the stuck PowerShell session or COM call is abandoned and a new one is opened; an edit left halfway is written to the change record as "result uncertain" | User decision (2026-11-29) |
| 28 | Tool groups, DC event log, GPO security settings (2026-11-29) | **No tool groups:** all tools stay registered by mode (73 tools in ReadWrite, `tools/list` ~44 thousand tokens; 30 tools in ReadOnly, ~13 thousand). Claude Code loads large tool lists deferred; Cursor's total tool limit, which has long been 40, is covered in the README's troubleshooting section. **DC event log**: none for now. **GPO security settings** (`GptTmpl.inf`) stay out of scope as in #20 (changed the same day: brought into scope by #30). A general interface that can configure all GPO settings is being researched (§13) | User decision (2026-11-29). Grouping options considered: groups fixed by configuration (like the GitHub MCP server's `GITHUB_TOOLSETS`), groups turned on at runtime |
| 29 | All GPO settings: the template and staging GPO path (2026-11-29) | AGPM's model with the official GroupPolicy cmdlets: `ad_copy_gpo` (`Copy-GPO`; staging copy, across domains too), `ad_import_gpo_settings` (`Import-GPO`; imports all settings of a backup, regardless of CSE, into the target GPO), `ad_list_gpo_backups` (the backups in a backup folder, from `bkupInfo.xml`). The AI does not write a new security or Preferences setting; it moves prepared setting sets (a staging GPO, the admin's template, Microsoft Security Baseline backups); writing settings one by one is only for registry-based settings (#20). Before an import, the target is backed up, and rollback is `Restore-GPO` from that backup (§6.4) | User decision (2026-11-29, option A). Considered: AGPM itself (MDOP support ended on 2026-04-14; settings are still edited in the GUI editor), `IGroupPolicyObject` + settings file writers (custom code per area), commercial tools. Lab spike (2026-11-29, GO): `Import-GPO` replaces all settings of the target (including Administrative Templates and Preferences), and also the GPO status and description; it keeps the name, GUID, links and permissions; `Restore-GPO` from the backup taken before restored the settings, security, links and status exactly. `Copy-GPO` does not copy links, and copies permissions only with `-CopyAcl`; copying and importing into a child domain work |
| 30 | GPO security settings and GPP Registry (B1, 2026-11-29) | **Security settings one by one** (`GptTmpl.inf`, MS-GPSB): user rights (`[Privilege Rights]`), restricted groups (`[Group Membership]`), security options (`[Registry Values]`), account policies (`[System Access]`). The file is written to the pinned DC's SYSVOL; the version increment and CSE registration go through `IGroupPolicyObject.Save` (#4 third exception). `Backup-GPO` first; the record holds the before/after values of the changed entries; rollback writes the previous entries (a delta, like registry settings). Identities are resolved to SIDs (`*S-1-…`). The two lines of a restricted group (`__Members`, `__Memberof`) are always written together; for a new group, both lists must be given explicitly. **GPP Registry** was planned with the official `Get/Set/Remove-GPPrefRegistryValue`; because the cmdlet writes string values corrupted, by user decision (2026-11-29, §13 option 1) `Registry.xml` (MS-GPPREF) is read and written with the same infrastructure as the security settings: the file is in the pinned DC's SYSVOL, and the version and CSE registration (`{B087BE9D-ED37-454F-AF9C-04291E351182}{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}`) go through `IGroupPolicyObject.Save`; the elements of the changed value are updated in place, and the other elements in the file (collections, targeting, order) are kept; rollback writes the previous state of the file and stops if the file changed after that change. **Advanced Audit Policy** (B2, user decision 2026-11-29): `Machine\Microsoft\Windows NT\Audit\audit.csv` (MS-GPAC) with the same infrastructure; subcategory lines one by one by GUID, other lines (options, global object access) are kept; rollback writes the previous state of the line. **B3a** (user decision 2026-11-29): GPP **Local Users and Groups** (`Groups.xml`: local group memberships, local users without passwords; cpassword has been blocked since MS14-025 and is not supported) and **Services** (`Services.xml`: startup type and service action), with the same infrastructure as GPP Registry and per-item rollback. B3b (scripts), B3c (Scheduled Tasks) and B3d (other GPP types) are not included for now and will be reconsidered later. The MCP makes no decisions: if a right or group setting cuts off the admin's access to the DC, rollback cannot run from the MCP either; this is stated in the README | User decision (2026-11-29). Lab spike first; if it is negative, no code is written. For the spike and the lab test, the management server may be moved temporarily to the test OU (approved by the user); the move is always reverted. Spike (2026-11-29, GO): `IGroupPolicyObject` opened on an STA thread; `GetFileSysPath` returns the domain DFS path (`\\domain\SysVol`), so the file is written directly to `\\<pinned DC>\SYSVOL`; `Save(add)` incremented the version, added the CSE pair to `gPCMachineExtensionNames`, and kept `Registry.pol` when the GPO was opened with `LOAD_REGISTRY`; after the file was deleted and `Save(remove)` was called, the CSE pair was removed; the GPMC report read all sections; the settings were applied on the client with `gpupdate`; `Restore-GPO` restored everything exactly, and the client returned the user right and the known security option to their old values (an arbitrary registry value not in the list stayed on the client). If only the `__Memberof` line is written for a restricted group (without the `__Members` line), the whole security section of the GPMC report goes empty (lab 2026-11-29; GPMC always writes the two lines together) |

### Verified technical facts (2026-11-29)
- The official C# SDK **1.0** was released in March 2026 (spec 2025-11-25), and **2.0** in July 2026 (spec 2026-07-28); the current version is **2.4.0**. Targets: net8.0, net9.0, net10.0, netstandard2.0. Sources: [v1.0 announcement](https://devblogs.microsoft.com/dotnet/release-v10-of-the-official-mcp-csharp-sdk/), [releases](https://github.com/modelcontextprotocol/csharp-sdk/releases).
- MCP spec **2026-07-28**: sessions/handshake removed; **MRTR** instead of server-initiated elicitation (an `input_required` result, and the client repeats the request with the answers); MCP Logging, Sampling and Roots are *deprecated*. Source: [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
- The `ActiveDirectory` module is **natively compatible** with PowerShell 7; the `GroupPolicy` module is **"Untested with Compatibility Layer"** → Phase 0 spike 2 verified that it runs natively with `-SkipEditionCheck`. Source: [PS7 module compatibility](https://learn.microsoft.com/powershell/windows/module-compatibility?view=windowsserver2025-ps).
- PowerShell 7.6 is built on .NET 10 (LTS). Source: [differences between 5.1 and 7.x](https://learn.microsoft.com/powershell/scripting/whats-new/differences-from-windows-powershell?view=powershell-7.6).

**How the spec changes affect us:**
- Logging goes through **stderr + a local file**, not through MCP (stdout is reserved for JSON-RPC only).
- Confirmation is the client's tool approval; MRTR/elicitation is not used.
- The Tasks extension for long queries is not used in v1; synchronous execution + timeout + cursor paging.

---

## 3. Architecture

```
┌───────────────────────── Admin's machine (PAW / jump server) ─────────────────────────┐
│                                                                                       │
│  MCP client (Claude Desktop / Claude Code / VS Code / Cursor)                         │
│        │  stdio (JSON-RPC)                                                            │
│        ▼                                                                              │
│  ActiveDirectoryMCP.exe  (.NET 10, runs in the admin's own Windows session)           │
│   ├─ MCP layer (ModelContextProtocol SDK): tools · resources                          │
│   ├─ Query layer: identity resolution, attribute selection, limits, cursor paging     │
│   ├─ Edit layer: dryRun · read before → apply → read after · rollback                 │
│   ├─ Execution layer: one PowerShell runspace, serial (ActiveDirectory, GroupPolicy)  │
│   └─ Change record + audit log (JSONL)                                                │
│        │ ADWS 9389 (Kerberos)              │ SMB: SYSVOL (read-only)                  │
└────────┼───────────────────────────────────┼──────────────────────────────────────────┘
         ▼                                   ▼
   Domain Controllers                  \\<domain>\SYSVOL
```

### Layer responsibilities
- **MCP layer:** Tool/resource definitions, input schemas, structured output. Contains no business logic.
- **Query layer:** Resolves the single `identity` parameter to an object, requests the asked-for attributes, applies result limits and paging. Does not interpret the data.
- **Edit layer:** For each edit, reads the target's previous state; with `dryRun` it returns only the difference, otherwise it applies the change, reads the new state and writes both to the change record. Rollback builds the reverse operation from this record. It makes no permission/risk decisions; AD ACLs determine authorization.
- **Execution layer:** Calls only the cmdlets in the allowlist, with `AddCommand().AddParameter()`. `AddScript`, `Invoke-Expression` and string concatenation are **forbidden**.

---

## 4. Project structure

```
/
├─ PLAN.md · CLAUDE.md · README.md · LICENSE · NOTICE · SECURITY.md
├─ global.json · Directory.Build.props · Directory.Packages.props
├─ ActiveDirectoryMCP.slnx
├─ src/
│  ├─ ActiveDirectoryMCP.Server/       # Program.cs, MCP host, DI, tool classes (Tools/Search, Tools/Edit)
│  ├─ ActiveDirectoryMCP.Core/         # models, config, query and edit layers, change record, rollback
│  └─ ActiveDirectoryMCP.PowerShell/   # serial runspace executor, cmdlet allowlist, PSObject → DTO mapping, error mapping
├─ tests/
│  ├─ ActiveDirectoryMCP.Tests/        # xUnit v3 (Microsoft.Testing.Platform); with a fake executor (no AD needed)
│  └─ lab/                # Seed-Lab.ps1 + integration tests against the lab (lab values in a gitignored config)
├─ docs/                  # phase notes, spike results
└─ scripts/               # development environment check (CI: GitHub Actions under .github/workflows, still to set up)
```

---

## 5. Technical design details

### 5.1 PowerShell execution layer
- `IAdCommandExecutor` interface → a fake implementation in tests, `SerialRunspaceExecutor` in production.
- **Single runspace, serial execution** (queue). In parallel runspaces the AD module gave ADWS "invalid enumeration context" / connection errors; in a single runspace 40/40 succeeded, ~20 ms per call (Phase 0 spike 2, `docs/spikes.md`). The root cause is the module's process-wide static session cache (`ADSessionCache`); 4 separate processes running at the same time succeeded 1200/1200. Using the DLL directly from C# does not solve this (same static state, internal API). If parallelism is needed, worker processes with a single runspace each are added behind `IAdCommandExecutor`.
- `InitialSessionState.CreateDefault2()` + `ImportPSModule("ActiveDirectory")`. The SDK puts the built-in module manifests under `runtimes\win\lib\net10.0\Modules`; during publish they are copied to `$PSHOME\Modules` (the application directory). `GroupPolicy` is loaded natively into .NET 10 with `-SkipEditionCheck` (instead of the compat proxy; 20–60 ms, `Get-GPO`/`Get-GPOReport` work).
- `ADPS_LoadDefaultDrive=0`: the AD module does not set up the `AD:` drive (it is not used; this speeds up the import and the first call).
- The runspace runs in `NoLanguage` mode; AD and GroupPolicy (`-SkipEditionCheck`) work in this mode (spike 2). Additional modules are loaded on first use (`AdCmdlets.RequiredModule`: GroupPolicy, LAPS, DnsServer). **Only exception:** DnsServer is a CDXML module; when it is imported, it generates a script module, and PowerShell refuses to load that into a `NoLanguage` session ("different language mode than the module manifest"). Only during this `Import-Module` is the session switched to `FullLanguage`, and it switches back right away; no tool input comes in between, and the generated functions are then called with `AddCommand` like the other cmdlets (lab 2026-11-29).
- Cmdlet names come from a fixed allowlist at compile time; values that come from the LLM are bound only as **parameter values**.
- Transient ADWS errors ("invalid enumeration context", "connection ... unavailable", "Unable to contact the server") are retried once; in edits, only the read steps are retried.
- `-Server <pinned DC>` on every command: an edit's before/after reads and the change itself go to **the same DC** (so that a wrong "before state" is not read because of replication delay). The DC is pinned per domain profile for the whole session.
- Multiple domains: tools take an optional `domain` parameter (the default profile if it is not given). Forest-wide search goes through the Global Catalog (`-Server <dc>:3268`); for attributes that are not in the GC, the request is sent to the relevant domain.
- Per-command timeout (`CancellationToken` → `PowerShell.Stop()`). If stopping does not finish within a short grace period, the runspace is abandoned and a new one is opened for the next command (§2 #27 C); write commands have their own timeout (`Limits:WriteTimeoutSeconds`). CA (COM) and security descriptor (LDAP) calls are limited by the same timeout too.
- Results are read through `PSObject`; there is no compile-time dependency on the AD module assembly.
- Error mapping: `ADIdentityNotFoundException`, `UnauthorizedAccessException`, ADWS connection and limit errors → a clear MCP tool error (`isError: true`). AD's own error message is returned and not lost.

### 5.2 Tool design principles
- Task-oriented, a reasonable number of tools, snake_case names with the `ad_` prefix.
- Narrowly typed inputs (enum, constrained string), structured output with an `outputSchema`.
- Annotations: `readOnlyHint`, `destructiveHint`, `idempotentHint` are set correctly.
- **Dynamic tool list:** In read-only mode, edit tools are not registered at all.
- A single `identity` parameter: sAMAccountName, UPN, DN, SID or GUID is accepted; if it is ambiguous, an error + the candidates.
- `attributes` parameter: the requested attributes are returned as they are (no restriction, §2 #14). The default is a small set; `*` can be requested explicitly.
- Output budget: at most `MaxResults` objects are read in one query (anything beyond that gives `truncated` + a note); 50 per page by default; `nextCursor` for the next page (a short-lived cache in the server process, 15 min). When `*` is requested, binary values larger than 1 KB and attributes with more than 200 values are summarized; when they are requested by name, they are returned in full.
- Schema compatibility (Phase 1): null fields are written explicitly in the structured result (`required` in the schema); the `tools/list` filter turns the `"type": [T, "null"]` structure into a single type for optional inputs and into `anyOf` for the others (for clients that expect single-type schemas; 0 Inspector "schema portability" warnings).
- A raw LDAP filter is accepted freely in `ad_search_objects` (apart from a length limit). Values embedded in filters that the server builds itself (e.g. name search) are escaped according to RFC 4515; the AD module's `-Filter` language is not built by string concatenation. This is not an authorization check but a correctness rule.
- Group members (`ad_get_group_members`): **`Get-ADGroupMember [-Recursive]`** + our own result limit (decision A, 2026-11-29). Spike 2: above 5000 members (and, because primary group members are counted, for Domain Users in a domain with 5000+ users) the cmdlet fails completely with "size limit exceeded". In that case the tool returns a clear error and points to the way to reach the same data with `ad_search_objects`: the `(memberOf:1.2.840.113556.1.4.1941:=<DN>)` and `(primaryGroupID=<RID>)` filters. `-Recursive` returns only leaf members and skips well-known SID FSPs; this is stated in the tool description. `ad_get_member_of` uses matching-rule-in-chain (it is not affected by this decision).

### 5.3 Configuration
`appsettings.json` (next to the exe) → `%APPDATA%\ActiveDirectoryMCP\config.json` → `ADMCP__*` environment variables (each later source overrides the earlier one; `ADMCP__Limits__MaxResults=500` → `ActiveDirectoryMCP:Limits:MaxResults`).
The repo contains only a sample config; environment-specific files (`appsettings.local.json`, lab domain names, IPs) are kept out with `.gitignore`.

```jsonc
{
  "ActiveDirectoryMCP": {
    "Mode": "ReadOnly",                 // ReadOnly | ReadWrite
    "Domains": [                        // optional; if empty, the machine's domain. Not a restriction: every reachable domain can be queried
      { "Name": "corp.example", "Server": null, "Default": true },          // Name = DNS name; if Server is empty, an ADWS DC is located and pinned
      { "Name": "child.corp.example", "Server": "dc01.child.corp.example" }
    ],
    "Limits": {
      "MaxResults": 1000,               // the most objects read in one query; anything beyond is "truncated"
      "DefaultPageSize": 50,
      "CommandTimeoutSeconds": 60
    },
    "Audit": { "Enabled": true, "Path": "%LOCALAPPDATA%\\ActiveDirectoryMCP\\audit" },
    "Changes": { "Path": "%LOCALAPPDATA%\\ActiveDirectoryMCP\\changes" }   // change record (rollback), §6.6
  }
}
```

### 5.4 Environment information
There is no separate CLI mode. The `admcp://config/effective` resource returns the effective mode, the domain profiles, the pinned DCs, the running identity and the status of the AD/GroupPolicy modules; environment errors (module missing, ADWS unreachable) show up as clear errors in the tool result.

---

## 6. Security approach

### 6.1 Core principle and accepted risk
ActiveDirectoryMCP is **not a security boundary**. The admin runs it with their own privileged account, knowing the risks; AD ACLs determine everything it can do. An agent with shell access in the same session (e.g. Claude Code) can bypass the MCP and reach AD or the config file directly; this risk was accepted (2026-11-29). Read restrictions, Tier-0 protection and similar decisions do not exist in the MCP (§2 #13–14).

### 6.2 Remaining mechanisms (not decisions, for safe use)
| Topic | Mechanism |
|---|---|
| LLM error / hallucination | `dryRun`, the client's tool approval, before/after values in the result, `ad_rollback_change`, ReadOnly by default |
| Context overflow / DoS | Result limits, paging with a cursor, timeouts |
| PowerShell/LDAP injection | `AddCommand/AddParameter`, cmdlet allowlist, RFC 4515 escaping in the filters the server builds |
| Prompt injection through AD data | Free-text attributes (`description`, `info`, `comment`…) are returned as data; tool descriptions state that they are not instructions. The decision still rests with the user's AI |
| Supply chain | Source-only distribution; central package management; dependency and code scanning on GitHub, still to set up (§12) |

### 6.3 Edit flow
Every edit tool:
1. Resolves the target from `identity` and reads the **before** state of the relevant attributes from the pinned DC.
2. If `dryRun=true`, it only returns the before state and the requested state, and does not touch AD.
3. Otherwise it applies the change, reads the **after** state, and generates a `changeId`.
4. Writes the target's GUID, the operation type and the before/after values to the change record; it returns the same information in the tool result.

### 6.4 Rollback
`ad_rollback_change(changeId, dryRun, force)` builds the reverse operation from the change record and applies it like a normal edit (it is recorded with its own `changeId`, linked to the original). The target is found by GUID; a move/rename in between does not break the rollback.

| Original operation | Reverse operation |
|---|---|
| Attribute change | The previous values are written back (if the attribute had no value before, it is cleared) |
| Object creation | The created object is deleted |
| Deletion | Restored from the Recycle Bin (if the Recycle Bin is disabled, it cannot be rolled back) |
| Restore | The object is deleted again |
| Move / rename | Returns to the old location / name |
| Adding / removing group membership | Removal / addition in the opposite direction |
| Enable / disable, expiration date | Returns to the previous state in the record (not the reverse action: the rollback of "enabling" an account that was already enabled does not disable the account); the expiration date is written back with the raw `accountExpires` value |
| Protected object (ProtectedFromAccidentalDeletion) | The rollback of a creation removes the protection and deletes the object; the rollback of a deletion done with `removeProtection` restores the object and puts the protection back |
| Unlock, password reset | **Cannot be rolled back** (the old lock state/password is not known); the tool says so explicitly |
| GPO creation | The GPO is deleted (through the deletion path: a backup is taken first, so this can be rolled back too) |
| GPO deletion | Before the deletion, `Backup-GPO` runs and the GPO's links (target, order, enabled, enforced) are recorded. Rollback: the gPC object and its child objects from the Recycle Bin (`Restore-ADObject`), then `Restore-GPO -BackupId` (SYSVOL, settings, permissions; **same GUID**), then the links with `New-GPLink`. If the Recycle Bin is disabled, it cannot be rolled back (lab spike 2026-11-29) |
| GPO name / status, link, block inheritance | The attributes of the gPC or of the object it is linked to (`displayName`, `flags`, `gPLink`, `gPOptions`) are written back to their previous values (recorded like an attribute change) |
| GPO permission | The trustee's previous permission level is given back; if there was none before, `Set-GPPermission -PermissionLevel None -Replace` |
| GPO registry setting | The previous state of the value: if it did not exist, `Remove-GPRegistryValue`; if it had a value, the previous value and type; if it was "disabled", `-Disable` |
| GPO restore (`ad_restore_gpo`) | `Restore-GPO` from the backup taken right before the restore |
| Importing GPO settings (`ad_import_gpo_settings`) | `Restore-GPO` from the backup of the target taken right before the import (settings, status, description, permissions). Version check as with a restore: it stops if the GPO has changed since |
| GPO copy (`ad_copy_gpo`) | The new GPO is deleted (through the deletion path, so this can be rolled back too); if it has been linked, the check stops it |
| Advanced Audit subcategory (`ad_set_gpo_audit_policy`) | The subcategory row in `audit.csv` is written back to its previous state (a row that did not exist is deleted), then `IGroupPolicyObject.Save`; when the last row goes away, the file is deleted and the CSE entry is dropped. The check compares the row's current state with the after state in the record |
| GPP Registry value (`ad_set_gpo_preference_registry_value`) | The value's previous items (exactly, with their XML) replace its current items, and the file's other values do not change; then `IGroupPolicyObject.Save`; when the last item goes away, the file is deleted and the CSE entry is dropped. The check compares the value's current items with the after items in the record |
| GPP local group, local user, service (`ad_set_gpo_preference_local_group`, `_local_user`, `_service`) | Like Registry: the previous items of the group (by its SID or by name), the user (by RID for a built-in account) or the service are put back exactly, and the file's other items do not change. The record is `GpoPreference`, with `kind` in the details (`LocalGroup`, `LocalUser`, `Service`; older records without it are `Registry`). It does not undo the result on the client (the member stays added, the service stays stopped) |
| GPO security setting (`ad_set_gpo_user_right`, `_restricted_group`, `_security_option`, `_security_policy`) | The changed lines in `GptTmpl.inf` are written back to their previous values (a line that did not exist is deleted), then `IGroupPolicyObject.Save`; when the last setting goes away, the file is deleted and the CSE entry is dropped. The check compares the current state of these lines with the after state in the record |
| ACL change (`ad_set_object_acl`) | The changed parts (owner, DACL, SACL) are written back as they were before the change; the consistency check compares the current state of these parts with the after state in the record |
| Computer, gMSA, FGPP, generic object creation | The created object is deleted (if it is protected, the protection is removed first) |
| DNS record add / delete / change | The change's own delta is rolled back: the records it added (same data and TTL) are deleted, and the ones it deleted are added back with their old TTLs; records that others added to the name stay. The consistency check looks only at these records (whether the added ones still exist, whether the deleted ones have come back) |
| DNS zone creation | The zone is deleted (through the deletion path, so this can be rolled back too); if records other than SOA/NS have been added, the check stops it |
| DNS zone deletion | Before the deletion, the zone's AD object, record nodes and settings are recorded. Rollback: the zone object from the Recycle Bin with its original name, then the record nodes, then `Add-DnsServerPrimaryZone` (which loads the existing object). It can be rolled back only for AD-integrated primary zones and while the Recycle Bin is enabled |
| Certificate template publishing, template setting | Like an attribute change: the CA object's `certificateTemplates` list or the template attributes are written back to their previous values |
| Certificate template copy | The template and the OID object are deleted together (a single record, can be rolled back if the Recycle Bin is enabled); the rollback of that brings both back from the Recycle Bin (same GUID, OID, permissions). If the template is published on a CA, the check stops it |
| Certificate revocation | Only a revocation with the Certificate Hold reason is rolled back (release from hold); the rollback of a release from hold puts the certificate on hold again. Other reasons **cannot be rolled back** (the CA does not reverse a permanent revocation) |
| Approving / denying a pending request, CRL publishing, CertSvc restart | **Cannot be rolled back**; it is recorded and the reason is stated (an issued certificate can be revoked with `ad_revoke_certificate`) |
| CA setting, CA permission | The previous value (or, if there was none, the absence of the value) is written back; CertSvc must be restarted for it to take effect |
| Batch (`ad_rollback_changes`) | The selected changes are rolled back from newest to oldest. Changes that are already rolled back and change + rollback pairs within the selection that cancel each other out are skipped, and the ones that cannot be rolled back are reported; it stops at the first error and reports the remaining ones. "Rolled back" is computed through the chain: if Y rolled back X and Z rolled back Y, X is in effect again and can be rolled back (this also applies to the single `ad_rollback_change`; found during the AD CS batch rollback in the lab) |

Before GPO setting, permission, restore and import changes, a safety backup is also taken with `Backup-GPO`; the backup ID is in the change record, and `ad_restore_gpo` can bring back the GPO's state at that moment in full. Backups are kept under `<Changes:Path>\gpo-backups`. Every change record also carries the server process's session ID (`session`); "roll back everything I did in this session" relies on it.

If the target's current state differs from the "after" state in the record (someone else changed it after the change), the rollback is not applied; it returns the difference. With `force=true` it is applied anyway. This is not an authorization decision but a data consistency check.

### 6.5 Password reset
`ad_reset_password` uses the given password; if none is given, it generates a cryptographically random one and **returns it in the result**. "Change at next logon" is optional.

### 6.6 Change record and audit
- Change record: `%LOCALAPPDATA%\ActiveDirectoryMCP\changes\<changeId>.json` (config: `Changes:Path`), one file per change: time, Windows identity, tool, operation, domain, pinned DC, target GUID and DN, **typed** before/after values (`{"t":"s|i|n|b|d|g|x","v":..}`; so that dates and binary values can be written back exactly), details for the reverse operation, `reversible`, `rollbackOf` / `rolledBackBy`. Rollback reads these records; it works even if the process restarts. Passwords are not recorded.
- Audit: `%LOCALAPPDATA%\ActiveDirectoryMCP\audit\audit-YYYYMMDD.jsonl`: time, Windows identity, tool, arguments (the value of any argument whose name contains `password` is `***`), error, duration, `changeId`.
- No hash chain: since the same user can rewrite the file, it does not provide tamper detection. The durable record is on the AD side (4738, 4728, 5136…).

### 6.7 Data privacy
To be stated clearly in the README: Tool outputs (including fields such as passwords/LAPS, if requested) go to the LLM provider that the client uses. This is the user's responsibility; the MCP does no masking.

---

## 7. Tool catalog (v1)

### 7.1 Search / details: read-only (Phase 1)
| Tool | Description | Implementation |
|---|---|---|
| `ad_search_objects` | Structured search (type, name, OU, enabled, attribute conditions) + optional raw LDAP filter, requested attributes, cursor | `Get-ADObject` |
| `ad_get_object` | Any object by identity, with the requested attributes | `Get-ADObject` |
| `ad_get_user` / `ad_get_computer` / `ad_get_group` | Type-specific details (typed fields) | `Get-ADUser` / `Get-ADComputer` / `Get-ADGroup` |
| `ad_get_group_members` | Direct or nested members, with our own limit (§5.2) | `Get-ADGroupMember [-Recursive]` |
| `ad_get_member_of` | Direct + nested group memberships | `Get-ADGroup -LDAPFilter` (matching rule in chain) |
| `ad_get_ou_tree` | OU hierarchy, object counts, GPO links | `Get-ADOrganizationalUnit` |
| `ad_get_domain_info` | Domain/forest, functional level, DCs, FSMO, sites, trusts | `Get-ADDomain`, `Get-ADForest`, `Get-ADDomainController`, `Get-ADTrust` |
| `ad_get_password_policy` | Default + FGPP + the policy that applies to a user | `Get-ADDefaultDomainPasswordPolicy`, `Get-ADFineGrainedPasswordPolicy`, `Get-ADUserResultantPasswordPolicy` |
| `ad_get_object_acl` | Owner, DACL, SDDL; GUIDs resolved to names (no interpretation or flagging) | `Get-ADObject -Properties nTSecurityDescriptor -Server <pinned DC>` → `DirectoryObjectSecurity` API (the PSObject type data is not trusted, spike 2) + schema/extended-rights mapping |
| `ad_get_attribute_history` | Which attribute changed when, and on which DC | `Get-ADReplicationAttributeMetadata` |
| `ad_list_gpos` / `ad_get_gpo_report` | GPO list, links, settings summary | `Get-GPO`, `Get-GPOReport` (or an LDAP + SYSVOL fallback) |
| `ad_list_deleted_objects` | AD Recycle Bin contents | `Get-ADObject -IncludeDeletedObjects` |

### 7.2 Edit: ReadWrite mode only (Phase 2)
All of them support `dryRun` and return the before/after values (§6.3).

| Tool | Description | Implementation |
|---|---|---|
| `ad_create_user` / `ad_create_group` / `ad_create_ou` | Object creation | `New-ADUser`, `New-ADGroup`, `New-ADOrganizationalUnit` |
| `ad_set_attributes` | Replace / add / remove / clear for any attribute | `Set-ADObject` |
| `ad_set_account_state` | Enable / disable / unlock / set or clear the expiration date | `Enable-ADAccount`, `Disable-ADAccount`, `Unlock-ADAccount`, `Set-ADAccountExpiration`, `Clear-ADAccountExpiration` |
| `ad_reset_password` | Password reset (§6.5) | `Set-ADAccountPassword -Reset`, `Set-ADUser -ChangePasswordAtLogon`, `Unlock-ADAccount` |
| `ad_set_group_membership` | Add/remove members; members already in the requested state are skipped and reported; a member from another forest is added with `<SID=...>` (FSP) | `Set-ADObject -Add/-Remove @{member=...}` (consistent with FSPs and large groups; instead of `Add-ADGroupMember`) |
| `ad_move_object` / `ad_rename_object` | Move, rename | `Move-ADObject`, `Rename-ADObject` |
| `ad_delete_object` | Delete (explicit `recursive` for containers; explicit `removeProtection` parameter for a protected object, otherwise an AD error + explanation) | `Remove-ADObject`, `Set-ADObject -ProtectedFromAccidentalDeletion` |
| `ad_restore_object` | Restore from the Recycle Bin (objectGUID or last known name; `newName`, `targetPath`) | `Restore-ADObject` |
| `ad_rollback_change` | Roll back a change made by the MCP (§6.4) | change record + the cmdlets above |
| `ad_list_changes` | Change records on this machine (before/after values, rollback status) | local change record |

### 7.4 GPO: Phase 4
Read (in every mode): `ad_get_gpo` (status, versions, WMI filter, links, permissions), `ad_get_gpo_inheritance` (the direct and inherited GPOs of an OU or the domain, effective order, blocking), `ad_get_gpo_registry_value` (the state of a registry-based setting in a GPO).

Edit (ReadWrite only; all with `dryRun`, before/after state, change record, rollback):

| Tool | Description | Implementation |
|---|---|---|
| `ad_create_gpo` | Create a GPO (description, starter GPO) | `New-GPO` |
| `ad_delete_gpo` | Delete a GPO (backup + link record first) | `Backup-GPO`, `Remove-GPO` |
| `ad_set_gpo` | Rename, status (all settings / user / computer disabled) | `Rename-GPO`, gPC `flags` |
| `ad_set_gpo_link` | Link, update a link (enabled, enforced, order), remove a link; OU and domain | `New-GPLink`, `Set-GPLink`, `Remove-GPLink` |
| `ad_set_gpo_inheritance` | Block or unblock inheritance on an OU / the domain | `Set-GPInheritance` |
| `ad_set_gpo_permission` | Trustee permission (GpoRead, GpoApply, GpoEdit, GpoEditDeleteModifySecurity, None); security filtering | `Get-GPPermission`, `Set-GPPermission` |
| `ad_set_gpo_registry_value` | Registry-based setting: write a value, "disabled", remove | `Get-GPRegistryValue`, `Set-GPRegistryValue`, `Remove-GPRegistryValue` |
| `ad_backup_gpo` / `ad_restore_gpo` | Take a backup; restore from a backup | `Backup-GPO`, `Restore-GPO` |
| `ad_copy_gpo` (Phase 10) | Copy a GPO with all its settings to a new GPO (same or another domain; permissions optional, links are not copied) | `Copy-GPO` |
| `ad_import_gpo_settings` (Phase 10) | Import all the settings of a backup (including security, audit, Preferences, scripts) into an existing GPO; the target's settings are replaced entirely; optional migration table | `Backup-GPO`, `Import-GPO` |
| `ad_rollback_changes` | Batch rollback (§6.4) | change record |

Security settings (Phase 11, §2 #30; ReadWrite only, all with `dryRun`, backup, change record, rollback): `ad_set_gpo_user_right` (add/remove/set the whole list/not configured), `ad_set_gpo_restricted_group` (members and memberOf; both for a new group), `ad_set_gpo_security_option` (`[Registry Values]`, `MACHINE\…`), `ad_set_gpo_security_policy` (`[System Access]`, `[Kerberos Policy]`, `[Event Audit]`). Implementation: `Core/Gpo/SecurityTemplate.cs` (parsing and writing, untouched lines are kept), `IGpoFiles` → `Edit/GpoFiles.cs` (SYSVOL and `IGroupPolicyObject`). Read (in every mode): `ad_get_gpo_security_settings`.

Advanced Audit Policy (Phase 13, §2 #30 B2): `ad_set_gpo_audit_policy` (subcategory name or GUID; NotConfigured, NoAuditing, Success, Failure, SuccessAndFailure), read `ad_get_gpo_audit_policy` (`includeNotConfigured`). Implementation: `Core/Gpo/AuditCsv.cs` (rows by GUID; other rows are kept), `Core/Gpo/AuditSubcategories.cs` (60 subcategories, generated from `auditpol /list /subcategory:* /v`), engine `Edit/EditEngine.GpoAudit.cs`.

GPP Registry (Phase 12, §2 #30, §13): `ad_set_gpo_preference_registry_value` (Computer/User; Create, Replace, Update, Delete; String, ExpandString, DWord, QWord, Binary, MultiString; `disabled`; `remove`), read `ad_get_gpo_preference_registry`. Implementation: `Core/Gpo/PreferenceRegistry.cs` (`Registry.xml`; the value's first item is updated in place, and its UID, targeting and options are kept), engine `Edit/EditEngine.GpoPreferences.cs`.

GPP Local Users and Groups, and Services (Phase 14, §2 #30 B3a): `ad_set_gpo_preference_local_group` (Computer/User; a built-in group by its SID, any other local group by name; Create, Replace, Update, Delete; `newName`, `description`, `deleteAllUsers`, `deleteAllGroups`; member entries one by one: `addMembers`, `removeMembers`, `dropMembers`), `ad_set_gpo_preference_local_user` (local name or `builtIn` Administrator/Guest; name, full name, description, account and password options, expiration date; no password is written, an old cpassword is removed with `clearStoredPassword`), `ad_set_gpo_preference_service` (Computer only; startup type NoChange/Automatic/Manual/Disabled, action NoChange/Start/Stop/Restart, timeout; account and recovery settings are kept); read `ad_get_gpo_preference_local_users_and_groups`, `ad_get_gpo_preference_services`. Implementation: `Core/Gpo/PreferenceFile.cs` (the common base of all GPP files; `PreferenceRegistry` was moved onto it too), `Core/Gpo/PreferenceGroups.cs` (`Groups.xml`, built-in local group table), `Core/Gpo/PreferenceServices.cs` (`Services.xml`), `Edit/PreferenceSpecs.cs` (file, CSE pair and item key per type).

Read (Phase 10, in every mode): `ad_list_gpo_backups` (the GPO backups in a backup folder: backup ID, GPO name and GUID, domain, time, comment; from `bkupInfo.xml`). The default folder is the server's own `gpo-backups` folder; external folders such as the Microsoft Security Baseline can also be given (§2 #27 B).

### 7.5 Phase 5
| Tool | Description | Implementation |
|---|---|---|
| `ad_set_object_acl` (edit) | Add/remove ACEs, clear a trustee, disable/enable inheritance, owner, SACL audit entries; `dryRun`, rollback | `CommonSecurityDescriptor`, `DirectoryEntry` + `SecurityMasks` (§2 #4 exception) |
| `ad_create_object` (edit) | An object of any class | `New-ADObject` |
| `ad_create_computer` (edit) | Prestaged computer account | `New-ADComputer` |
| `ad_create_service_account` (edit) | gMSA | `New-ADServiceAccount` |
| `ad_create_password_policy` (edit) | Fine-grained password policy | `New-ADFineGrainedPasswordPolicy` |
| `ad_get_replication_status` | Inbound replication partners of the DCs, last success/attempt, consecutive failures; recent failures | `Get-ADReplicationPartnerMetadata`, `Get-ADReplicationFailure` |
| `ad_get_last_logon` | `lastLogon`, `badPwdCount`, `badPasswordTime` from each DC; the most recent one | `Get-ADDomainController`, `Get-ADObject -Server <each DC>` |
| `ad_get_laps_password` | Windows LAPS / legacy LAPS password, account, last change, expiration, decryption status; history on request | `Get-LapsADPassword` |

### 7.6 DNS: Phase 6
| Tool | Description | Implementation |
|---|---|---|
| `ad_list_dns_zones` | Zones: type, AD integration, replication scope and partition, dynamic update, reverse zone, the zone's AD object | `Get-DnsServerZone` |
| `ad_get_dns_records` | The records of a zone; by name and/or type; data, TTL, the timestamp of a dynamic record | `Get-DnsServerResourceRecord` |
| `ad_find_dns_records` | Search across all primary/secondary zones by exact name or by text in the data (A/PTR pointing to an IP, CNAME/MX/SRV targeting a host) | `Get-DnsServerResourceRecord` for each zone |
| `ad_add_dns_record` (edit) | Add A, AAAA, CNAME, PTR, MX, SRV, TXT | `Add-DnsServerResourceRecord` |
| `ad_remove_dns_record` (edit) | Delete the records that match the given fields, or all records of that type for the name | `Remove-DnsServerResourceRecord -InputObject` |
| `ad_set_dns_record` (edit) | Make it the single record of that type for the name (change an address, retarget a CNAME, TTL) | delete + add |
| `ad_create_dns_zone` (edit) | AD-integrated primary zone; reverse zone from a name or a network ID | `Add-DnsServerPrimaryZone` |
| `ad_delete_dns_zone` (edit) | Delete a zone with its records; can be restored from the Recycle Bin | `Remove-DnsServerZone`, `Restore-ADObject` |

Record names are given relative to the zone (`@` = the zone itself) or as a full name within the zone. `Get-DnsServerResourceRecord -Name` returns the records of leaf child nodes as well as those of the node itself (`HostName` is relative to the queried node); the node's own records carry the queried name, and the engine uses only those. A missing zone or name is `ObjectNotFound` (WIN32 9601/9714); a type that the name does not have is not an error (lab spike 2026-11-29). By default the DNS server is the domain's pinned DC; another DC that is a DNS server can be selected with `dnsServer`.

### 7.7 AD CS: Phase 7 (step A: AD side)
| Tool | Description | Implementation |
|---|---|---|
| `ad_list_certificate_authorities` | Enterprise CAs (Enrollment Services): name, host, configuration string (`host\name`), CA certificate, published templates, whether it is in NTAuth; NTAuth and Certification Authorities certificates | `Get-ADObject` (Configuration NC) |
| `ad_list_certificate_templates` | Templates, decoded: schema version, OID, EKUs/application policies (with their names), validity/renewal, name/enrollment/private key flags, authorized signatures, key size, publishing CAs, Enroll/AutoEnroll/FullControl/WriteDacl/WriteOwner/WriteProperty rights | `Get-ADObject`, DACL with `AclParser` |
| `ad_get_certificate_template` | A single template: the above + key usage, critical extensions, issuance policies, RA policies, superseded templates, CSPs, raw pKI*/msPKI-* values | `Get-ADObject` |
| `ad_publish_certificate_template` (edit) | Publish / unpublish a template on a CA | The CA object's `certificateTemplates` attribute (recorded like an attribute change) |
| `ad_set_certificate_template` (edit) | Display name, validity/renewal, EnrolleeSuppliesSubject, manager approval, number of authorized signatures, EKUs, exportable key, key size, autoenrollment, raw flags; the minor revision is incremented | `Set-ADObject` (attribute change) |
| `ad_copy_certificate_template` (edit) | Like "Duplicate Template" in the console: the same settings, a new OID under the forest OID and an OID object in CN=OID, schema ≥ 2, version 100.0; not published, the new template's default permissions (no Enroll) | `New-ADObject` ×2 |

Enrollment permissions are not a separate tool: the `Certificate-Enrollment` / `Certificate-AutoEnrollment` extended rights are granted with `ad_set_object_acl`. Lab spike (2026-11-29): a new object gets the schema's default DACL; the CA sees a publishing change from its own DC within ~15 s. There is no ESC assessment; the tools return the data (§2 #26). The CA side (issued/pending certificates, revocation, CRL, CA flags) is step B.

### 7.8 AD CS: Phase 8 (step B: CA side)
| Tool | Description | Implementation |
|---|---|---|
| `ad_get_ca_status` | CA type, the caller's CA roles, CA settings decoded (`EditFlags`, `InterfaceFlags`, `AuditFilter`, `CRLFlags`, request handling, validity and CRL periods, CRL/AIA publication URLs), CA permissions (ManageCA, ManageCertificates, Auditor, Operator, Read, Enroll), CertSvc status | `ICertAdmin2` (`GetConfigEntry`, `GetCAProperty`, `GetMyRoles`), CIM |
| `ad_list_ca_requests` | Requests/certificates in the database: status (issued, pending, denied, failed, revoked), requester, template, serial number, request ID, expiring soon, submitted after a given date; paged | `ICertView2` (restrictions are applied on the CA) |
| `ad_get_ca_request` | A single request/certificate: all columns, the certificate's subject, SANs, EKUs, thumbprint, request attributes | `ICertView2` |
| `ad_revoke_certificate` (edit) | Revoke (with a reason and an effective date) or release from hold (`ReleaseHold`) | `ICertAdmin2::RevokeCertificate` |
| `ad_approve_certificate_request`, `ad_deny_certificate_request` (edit) | Approve / deny a pending request | `ResubmitRequest`, `DenyRequest` |
| `ad_publish_crl` (edit) | Publish a base or delta CRL (next update from the CA's own period) | `PublishCRLs` |
| `ad_set_ca_setting` (edit) | Change a CA setting: add/remove flags by name, write a value, delete | `SetConfigEntry` |
| `ad_set_ca_permission` (edit) | Add/remove a CA permission | `Security` configuration entry (`SetConfigEntry`) |
| `ad_restart_ca_service` (edit) | Stop and start CertSvc on the CA | CIM `Win32_Service` (WinRM) |

Lab spikes (2026-11-29): on the management server, `certadm.dll` ships with Windows (no extra RSAT was needed); hold → release from hold works, and release from hold after a permanent revocation is rejected by the CA (`ERROR_INVALID_DATA`); `SetConfigEntry` writes numbers, text and byte arrays, and an empty value deletes the entry; in `PublishCRLs` a nonzero date becomes the CRL's `NextUpdate`, so zero is always sent. Network: DCOM/RPC to the CA (135 + dynamic; the AD CS role opens the firewall rules), WinRM (5985) for restart and service status.

### 7.3 Resources
- `admcp://config/effective` (§5.4), `admcp://changes/{changeId}`

---

## 8. Security checks catalog: removed (2026-11-29)

The check catalog from v0.2 (KRB/DEL/PRIV/ACCT/DOM/ACL/GPO/PKI) and the mitigation phase were removed from the plan. Detection and remediation decisions are the job of the user's AI; the §7.1 tools provide the data it needs, and the §7.2 tools make the fixes.

---

## 9. Lab environment

**The existing lab will be used.** What we have: multiple domains/forests (including a two-way forest trust), permission to create vulnerable objects, a management server dedicated to ActiveDirectoryMCP. There was no AD CS; on 2026-11-29 a lab CA was installed on a separate VM (see below).

Workflow (updated 2026-11-29):
- **Development machine (T3; Windows Server 2019, .NET 10 SDK):** Writing code, building, unit tests. It is not a domain member and has no direct route to the lab network; nothing is run against AD here.
- **Lab management machine (the admin server dedicated to ActiveDirectoryMCP, set up on 2026-11-29):** Member of the lab domain; RSAT AD + GPMC + DNS, Node LTS, Git and Claude Code are installed. Connected to two networks: the lab network (DC traffic) and the development machine's LAN (internet and management). On the LAN side, inbound RDP/WinRM/SMB is accepted only from the development machine; IP forwarding is off; lab names are resolved from the lab DNS through NRPT. It is the same as the real target scenario: the admin works with their own identity, with the MCP client and ActiveDirectoryMCP on the same machine.
- Access from the development machine: WinRM, through a run-as endpoint defined on the machine (commands run with the lab admin identity and Kerberos, no double-hop problem). The package is copied over this session, and integration tests are triggered this way. End-to-end tests are done with Claude Code in an RDP session.
- The other lab machines (DCs, another product's collector server) are reached only through vCenter guest operations.
- Lab machines have only Windows PowerShell 5.1; there is no .NET runtime and no PowerShell 7. That is why the package is published self-contained (Phase 0 spike 3).
- The lab is shared with another product's live tests: write tests are done only in our own test OU; server, network and service settings are not touched.
- **No reverting to snapshots:** In a domain with several DCs, reverting a single DC does not undo the changes (they replicate back from the other DC), and reverting all of them at once breaks the shared lab; since the tombstone lifetime is short, an old DC snapshot cannot be used either. Cleanup is OU-based.
- Lab-specific names, IPs and credential references do not go into the repo; they are kept in local notes that are not committed.

To prepare in the lab in Phase 0:

| Preparation | Purpose |
|---|---|
| Test OU (e.g. `OU=ActiveDirectoryMCP-Test`) | Seed and edit tests are done only in this subtree |
| 3 test accounts: standard user, helpdesk delegated to the test OU, lab domain admin | See that AD ACLs are applied correctly through the MCP (that an unauthorized operation comes back with an AD error) |
| `tests/lab/Seed-Lab.ps1` | Creates test data in the test OU with users, nested groups, a large group that exceeds our limit, cross-forest (FSP) membership, deleted objects and various attributes; `-Cleanup` deletes its own OU |

Because `Seed-Lab.ps1` will be in the open-source repo, it will be protected against being run in the wrong environment: it will require the target domain name explicitly with `-LabDomain`, will work only in the test OU, and will not change domain-level settings without a separate `-IncludeDomainSettings` switch.

---

**LAPS test (2026-11-29, with user approval):** The management server is made a Windows LAPS client: the local configuration key (`HKLM\Software\Microsoft\Windows\CurrentVersion\LAPS\Config`, the root that Microsoft reserves for testing/development; no GPO or domain-wide setting), a separate local account created only for this purpose (`AdministratorAccountName`; the built-in Administrator's password is not touched), encrypted storage in AD. Permission for the computer to write its own LAPS fields is granted only on its own computer object, with `ad_set_object_acl` (SELF: read/write `ms-LAPS-Encrypted-Password-Attributes`, write `msLAPS-PasswordExpirationTime`).

**AD CS lab (2026-11-29, with user approval):** There was no AD CS in the lab forest. An **Enterprise Root CA** is installed on a new VM dedicated to ActiveDirectoryMCP (only on the isolated lab network, domain member). It has a forest-wide effect (Public Key Services in the Configuration NC, default templates, automatic certificate enrollment of the DCs and LDAPS); since the lab is shared with another project, that project's findings change too. **Installed (2026-11-29):** CA certificate RSA 2048 / SHA256, 5 years; the default templates were created, and 11 of them are published on the CA; the CA certificate is in NTAuth; `certutil -ping` responds from the management server. The DCs will get a certificate at the first autoenrollment (~10 min after installation they had not received one yet). DNS tests use `admcp-e2e-*` records in the lab domain zone and temporary test zones (including the `198.18.x.0/24` reverse zone), and remove all of them at the end.

## 10. Test strategy
- **Unit (no AD needed):** With a fake executor: parameter binding, identity resolution, limits, the `dryRun` difference, before/after reads, change record, generation of the inverse operation for each operation type and conflict (`force`) behavior, DTO mapping, error mapping, RFC 4515 escaping.
- **Integration (lab):** Each tool against the seed data in the test OU; whether each edit can be applied and rolled back with `ad_rollback_change`; delete + restore; large group and FSP behavior; whether the AD error comes back correctly with an unauthorized account.
- **Protocol:** MCP Inspector (`npx @modelcontextprotocol/inspector`), then real clients (Claude Code on the management server). `tests/lab/Invoke-SmokeTest.ps1`: calls every read-only tool against the seed data with the Inspector CLI and reports PASS/FAIL. `tests/lab/Invoke-EditTest.ps1`: starts the server in ReadWrite mode as a single process and speaks JSON-RPC over stdio; opens a work OU under the test OU, applies and rolls back each edit tool, and at the end removes everything with rollback. `tests/lab/Invoke-AdminTasksTest.ps1`: ACL editing, creating a computer/contact/subnet/gMSA/FGPP, and reading replication, last logon and LAPS; cleanup at the end with `session=current`. `tests/lab/Invoke-GpoTest.ps1`: with the same method, tries every GPO tool on an `admcp-e2e-gpo-<time>` GPO, deletion + bringing it back with the same GUID, and batch cleanup with `ad_rollback_changes session=current`; the GPO is linked only to the work OU. `tests/lab/Invoke-DnsTest.ps1`: in the domain zone, adds, changes, deletes and rolls back each record type, only under `admcp-e2e-<time>` names; opens a temporary forward zone and a `198.18.2xx.0/24` reverse zone, deletes the forward zone and brings it back from the Recycle Bin as the same object, and at the end removes all of them with `session=current`. `tests/lab/Invoke-AdcsTest.ps1`: reads the CAs, NTAuth and the templates; opens an `admcp-e2e-tmpl-<time>` copy, changes its settings and rolls them back, grants Enroll to a test group, publishes it on the CA and unpublishes it, tries the copy's rollback (deleting the template + OID) and that rollback's rollback, and at the end removes all of them with `session=current`; the CA's publication list returns to its initial state. `tests/lab/Invoke-CaTest.ps1`: opens and publishes an `admcp-e2e-pend-<time>` template copy that requires manager approval, and submits one issued and two pending requests with `certreq` (machine key, template through `-attrib`); tries approval, denial, hold and its rollback, permanent revocation, CRL, a CA setting and a CA permission (with their rollbacks) and restart; at the end (or in `finally` if a step blows up) it rolls back with `session=current` and restarts CertSvc. The issued/revoked test certificates remain in the CA database.
- **CI:** For now, locally `dotnet build` + `dotnet test --solution ActiveDirectoryMCP.slnx` (Microsoft.Testing.Platform, `global.json`). To set up: GitHub Actions (`windows-latest` runner): build + unit tests (no AD), CodeQL, dependency review / Dependabot.
- **Multiple domains:** Child domain and forest trust scenarios are tested in the lab (GC search, `domain` parameter, trust information).

---

## 11. Phases

| Phase | Content | Definition of done |
|---|---|---|
| **0 — Repo + lab setup + spikes** | Git repository and open-source skeleton (§12). Lab setup (§9). Spikes: (1) a .NET 10 + `ModelContextProtocol` 2.x stdio "hello" tool shows up in Inspector and in Claude Code; (2) `ActiveDirectory` and `GroupPolicy` load in a `Microsoft.PowerShell.SDK` 7.6 runspace, and `NoLanguage` mode, the behavior of `Get-ADGroupMember -Recursive` with large groups/FSPs, and reading `nTSecurityDescriptor` were tried; (3) a self-contained publish runs on the management server (no .NET), single-file included | Result and go/no-go for each spike in `docs/spikes.md` |
| **1 — Search/detail core** ✅ (2026-11-29) | Solution skeleton, config, stderr logging, audit log, executor, DTO mapping, §7.1 tools, `admcp://config/effective`, unit tests | All §7.1 tools work from Claude Code on the management server, tests green. **Result:** 15 tools + resource; 41 unit tests green; lab smoke test 22/22 (including a trusted forest and the GC); Claude Code answered a multi-tool question correctly |
| **2 — Edit + rollback** ✅ (2026-11-29) | Edit layer (§6.3), change record, rollback (§6.4), §7.2 tools, `admcp://changes` | Every edit tool can be applied in the lab and rolled back with `ad_rollback_change`; delete + restore works; tests green. **Result:** 13 edit/change tools + `admcp://changes/{changeId}` (ReadWrite only); 57 unit tests green; lab edit test 26/26 (including FSP membership from a trusted forest, Recycle Bin, protected OU, rollback of a rollback); smoke test 22/22; Claude Code correctly ran the dryRun → create → modify → two rollbacks flow |
| **3 — README** ✅ (2026-11-29) | Building from source and self-contained publish, client config examples (Claude Desktop, Claude Code, VS Code, Cursor), configuration and tool reference, a note that data goes to the LLM provider | Build from source and install on a clean machine by following the README steps. **Result:** README installation guide (requirements, build, four clients, configuration table, domain/forest, logs, data and prompt injection note, troubleshooting, update/uninstall); `docs/tools.md` is generated from the server's `tools/list` output with `scripts/Update-ToolReference.ps1`. The README steps were followed exactly on a management server without .NET: SDK 10.0.404 with `winget`, clone, `dotnet publish` (54 s, 132 MB), unit tests 57/57, smoke test 22/22, edit test 26/26, `claude mcp add` → connected and answered correctly, `claude mcp remove`. The Claude Desktop, VS Code and Cursor configs were written from the official docs and were not tried in the lab |
| **4 — GPO management + batch rollback** ✅ (2026-11-29) | §2 #20–21, §6.4, §7.4. Lab spike first: GroupPolicy write cmdlets, a deleted GPO coming back with the same GUID (2026-11-29: GO) | Every GPO tool can be applied in the lab and rolled back (including delete, same GUID); batch rollback undoes a multi-step GPO scenario in one call; tests green; `docs/tools.md` and README up to date. **Result:** 3 read + 9 GPO edit tools + `ad_rollback_changes` (18 read-only in total, 41 tools in ReadWrite); 75 unit tests; lab GPO test 12/12 (registry setting, link/enforce, inheritance, security filtering, name/status, backup/restore, delete → same GUID, coming back with links and settings, rolling back 22 changes in one call with `session=current`); regression: edit 26/26 and smoke 22/22; Claude Code correctly ran the create GPO → configure → link → batch rollback flow |
| **5 — ACLs, object creation, read additions** ✅ (2026-11-29) | §2 #22–24, §6.4, §7.5. Lab spike first (2026-11-29: ACL write GO, owner no; LAPS module PS7-compatible; gMSA, FGPP, subnet GO) | Every new edit tool can be applied in the lab and rolled back; read tools return lab data correctly; tests green; `docs/tools.md` and README up to date. **Result:** 5 edit + 3 read tools (21 read-only, 49 tools in ReadWrite); identity resolution now searches DNs from that DN (including the configuration/schema partitions), and for GUIDs that are not found it also searches the configuration partition; 86 unit tests; lab test 15/15 (delegation add/remove/clear/disable inheritance, with the ACL returning exactly to its previous state through batch rollback, computer, contact, subnet, gMSA, FGPP, replication, last logon, LAPS module), regression: GPO 12/12, edit 26/26, smoke 22/22; Claude Code correctly ran the delegation → verification → replication summary → rollback flow (OU DACL exactly the same as SDDL). Addition (2026-11-29): owner and SACL editing (`DirectoryEntry`, §2 #4 exception), `ad_get_object_acl includeAudit`; 89 unit tests; lab test 18/18 (owner, SACL add/remove, the security descriptor returning exactly through batch rollback of 7 changes in DACL+owner+SACL; LAPS: management server as LAPS client, `Reset-LapsPassword`, decryption `Success`, history, local logon verified with the decrypted password); Claude Code correctly ran the SACL + owner + batch rollback flow |
| **6 — DNS** ✅ (2026-11-29) | §2 #25, §7.6. Spike: matching when deleting records, zone delete + bring back (2026-11-29: GO; `-RecordData` does not match for MX/SRV → `-InputObject`; a zone must be restored under its original name) | Every DNS edit tool can be applied in the lab and rolled back (including zone delete); tests green; docs up to date. **Result:** 3 read + 5 edit tools (24 read-only, 57 tools in ReadWrite); record rollback is delta-based (the first design restored the whole set; it was changed because, in a batch rollback in the lab, it deleted changes made in between); 109 unit tests; lab DNS test 10/10 (every record type, TTL, matching delete, preserving records added in between, a record that came back stopping the rollback, forward and reverse zone, zone delete → coming back with the same GUID and records, rolling back 24 changes with `session=current`); regression: edit 26/26, GPO 12/12, admin 18/18, smoke 22/22; Claude Code correctly ran the dryRun → add → verify → rollback flow |
| **7 — AD CS (step A)** ✅ (2026-11-29) | §2 #26, §7.7. Enterprise Root CA in the lab (installed). Spike: PKI objects, copy with a new OID, publishing (2026-11-29: GO) | CA and template tools work against the lab CA; template changes can be rolled back. **Result:** 3 read + 3 edit tools (27 read-only, 63 tools in ReadWrite); fix for rolled-back rollback chains in batch/single rollback; 119 unit tests; lab AD CS test 12/12 (resolving 33 templates, copy → setting → Enroll → publish → rollback chain, `session=current`); regression: smoke 22/22, edit 26/26, GPO 12/12, admin 17/17, DNS 10/10; Claude Code correctly ran the find CA → copy → publish → verify → batch rollback flow |
| **8 — AD CS (step B)** | §2 #4, #26, §7.8: the CA side (issued/pending certificates, revocation, approve/deny, CRL, CA settings and permissions, CertSvc restart; `certadm` COM API). Spike (2026-11-29: GO) | Every CA tool works against the lab CA; the ones that can be rolled back (hold, setting, permission) are applied in the lab and rolled back, the ones that cannot are recorded as such; tests green; docs up to date. ✅ (2026-11-29) **Result:** 3 read + 7 edit tools (30 read-only, 73 tools in ReadWrite); `certadm` late-bound COM (`Edit/CaAdministration.cs`; the .NET COM binder turns HRESULTs into .NET exceptions such as `FileNotFoundException`, so mapping is by `HResult`); after the service is Running, restart waits until the CA answers DCOM; 127 unit tests; lab CA test 14/14 (issued/pending requests via certreq, approve, deny, hold → rollback, permanent revocation, base and delta CRL, EditFlags/AuditFilter/value changes and their rollbacks, granting a CA permission and rolling it back exactly, CertSvc restart, `session=current`); regression: smoke 22/22, edit 26/26, GPO 12/12, admin 18/18, DNS 10/10, AD CS 12/12; Claude Code correctly ran the CA status → find request → hold → rollback flow. Lab lesson: when the first test run blew up at an intermediate step, an `EditFlags` change and a permission change were left on the CA; they were undone with the product's rollback, and the test now always rolls back the session in `finally` and restarts the CA |
| **9 — Review and hardening** ✅ (2026-11-29) | §2 #27. Four independent reviews, verifying and fixing the findings | Verified findings were fixed or documented as known limitations; unit and lab tests green. **Result:** (A) `domain` accepts only the forest's domains (crossRefs in the configuration partition), trust targets (their child domains for a forest trust) and profiles, by DNS and NetBIOS name; `dnsServer` must be a DC of the domain. (C) Real timeout in the executor (a runspace that does not stop is abandoned and a new one is opened; write timeout `Limits:WriteTimeoutSeconds`), timeouts also on CA COM and security descriptor calls; the edit gate is reentrant, a running edit is not canceled midway, an edit that blows up after writing but before recording leaves an `Incomplete` record; rollback runs under the gate together with its check. Other fixes: secret attributes appear as `***` in the record and the audit log (including nested arguments), `pwdLastSet`/`lockoutTime` are marked as not rollbackable; membership and move source by GUID; deletes in the configuration partition are looked up in the right Deleted Objects; subtree restore records a partial failure with `notRestored`, and its rollback stops at a child object added later; version check for the rollback of GPO restore/bring-back; GPO links come back with the OU GUID; batch rollback rereads the record at each step; DNS records a half-done change, strict IPv4 and reverse zone network ID, directory partition and dynamic update on zone restore; template rollback increments the minor revision, rights resolution skips inherited ACEs and ACEs that belong to another class; CA: restart always starts the service and checks `ReturnValue`, serial number normalization, rolling back a revocation keeps the effective date, the setting value is computed under the gate; cursor limit (100), multi-process audit log writes, gPLink tolerance. 141 unit tests; lab: smoke 22/22, edit 26/26, GPO 12/12, admin 18/18, DNS 10/10, AD CS 12/12, CA 14/14, domain restriction 6/6 (rejecting an unknown name, NetBIOS, child domain, trust, rejecting a `dnsServer` that is not a DC); lab clean, CA in its initial state. Known limitations in the README ("Known limitations") |
| **10 — All GPO settings: template and staging GPO** ✅ (2026-11-29) | §2 #29, §6.4, §7.4. Spike (2026-11-29: GO) | `ad_copy_gpo`, `ad_import_gpo_settings`, `ad_list_gpo_backups` work in the lab; import and copy can be rolled back (rolling back an import returns the GPO exactly to its previous state); tests green; docs up to date. **Result:** 1 read + 2 edit tools (31 read-only, 76 tools in ReadWrite); `Server/Tools/GpoBackupCatalog.cs` (backup folder, `bkupInfo.xml`), engine `EditEngine.Gpo.cs` (`ImportGpoSettingsAsync`, `CopyGpoAsync`; new records `GpoImport`, `GpoCopy`); the description was added to the GPO snapshot (an import changes it too). 151 unit tests; lab GPO test 15/15 (staging copy, `-CopyAcl` copy and its rollback, copy to a child domain and its rollback, backup list, import from the newest backup by name and its rollback, rolling back 33 changes with `session=current`); regression: smoke 22/22, edit 26/26, admin 18/18, DNS 10/10, AD CS 12/12, CA 14/14; Claude Code correctly ran the create → setting → staging copy → modify → back up → list → import → verify → batch rollback flow. The migration table is only passed through to the cmdlet and was not tried in the lab |
| **11 — GPO security settings (B1)** ✅ (2026-11-29; GPP Registry on hold in §13) | §2 #30. Spike first: `OpenDSGPO` + `GptTmpl.inf` + `Save` in an STA; version and CSE registration, the file being on the pinned DC, existing registry settings being preserved, GPMC report, application after `gpupdate` on the management server, exact return from a backup; behavior of the GPP Registry cmdlets | Security setting tools can be applied in the lab and rolled back; the setting is applied on the client; tests green; docs up to date. **Result:** 1 read + 4 edit tools (32 read-only, 81 tools in ReadWrite). 167 unit tests; new lab test `Invoke-GpoSecurityTest.ps1` 9/9 (server pinned to the management server's GP DC; user right, security option, restricted group, account policy; read tool and GPMC report; the management server moved to the work OU and two harmless settings applied with `gpupdate`, then returning to the old values after rollback; with `session=current`, the computer moved back and the GPO and OU deleted); the other seven lab tests green in regression; Claude Code correctly ran the create GPO → deny right (dry run) → security option → restricted group → read and report → batch rollback flow. Lab lesson: the first version, which wrote a single line for a restricted group, emptied the GPMC report, and because that step of the lab test stopped midway, two settings reached the client (they left no trace on the client); the test now does its rollbacks in `finally`, and the tool writes both lines together. GPP Registry: the official cmdlet writes String/ExpandString values one character short (PS 5.1 and 7.6 SDK); done in Phase 12 with our own `Registry.xml` writer |
| **12 — GPP Registry** ✅ (2026-11-29) | §2 #30, §13 (option 1). Spike first: GPMC report with our own `Registry.xml` + `Save`, compatibility with `Get-GPPrefRegistryValue`, and the full value after `gpupdate` on the management server; the cmdlet's DWord/Binary/MultiString format and file encoding as a reference sample | GPP Registry read and edit tools can be applied in the lab and rolled back; the value is applied correctly on the client; tests green; docs up to date. **Result:** spike GO: the client received "hello world" from our own file in full (ExpandString was expanded), `Save` added the CSE and, on the user side, incremented the user version; `Get-GPPrefRegistryValue` also read our correct file one character short; cmdlet format: UTF-8 + BOM, DWord/QWord as uppercase 8/16-digit hex, Binary as uppercase hex, MultiString `value` joined with spaces + `<Values>`, actions C/R/U/D and image 0/1/2/3, the file is deleted when the last item is deleted. 1 read + 1 edit tool (33 read-only, 83 tools in ReadWrite); 181 unit tests; lab security and GPP test 10/10 (a string with spaces and a DWord arrived in full on the client, no item and no CSE left in the GPO after rollback), GPO test 15/15 twice, other lab tests green; Claude Code correctly ran the add → read → modify → roll back only that change → batch rollback flow. Side fix: GPO backups taken in the same second (`BackupTime` has one-second resolution) are sorted by the write time of `bkupInfo.xml`; once, in the lab GPO test, the "newest backup" had been picked wrongly |
| **13 — Advanced Audit Policy (B2)** ✅ (2026-11-29) | §2 #30. Spike first: the existing `audit.csv` samples in the lab (read only), CSE registration and GPMC report with our own `audit.csv` + `Save`, the subcategory being applied after `gpupdate` on the management server (checked with `auditpol`), and the client's behavior when the setting is removed | Advanced Audit Policy read and edit tools can be applied in the lab and rolled back; the setting is applied on the client; tests green; docs up to date. **Result:** two GPMC files in the lab (GPOs of another project that shares the lab, only read) gave the format: header line, `,System,Audit <name>,{lowercase guid},<setting>,,<0-3>`, CRLF, no BOM; CSE pair `{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}`. Spike GO: the GPMC report showed it in the "Advanced Audit Configuration" section; the client applied "Success and Failure", "No Auditing" (0) and "Success"; when the line was removed, it went back to "No Auditing" (which was also the initial value). 1 read + 1 edit tool (34 read-only, 85 tools in ReadWrite); 191 unit tests; lab security + GPP + audit test 11/11 (IPsec Driver applied on the client and reverted after rollback), other lab tests green; Claude Code correctly ran the flow of three subcategories, the difference between NoAuditing and NotConfigured, and batch rollback. Subcategory list: 60 on Server 2019, 59 on 2025 (no Access Rights) |
| **14 — GPP Local Users and Groups, and Services (B3a)** ✅ (2026-11-29) | §2 #30. Spike first: CSE registration with our own `Groups.xml` and `Services.xml` + `Save` (the CSE and snap-in GUIDs are verified from the client's registry), GPMC report, and application after `gpupdate` on the management server | Read and edit tools can be applied in the lab and rolled back; the setting is applied on the client; tests green; docs up to date. **Result:** CSE/snap-in pairs from the client's registry: Local Users and Groups `{17D89FEC-5C44-4972-B12D-241CAEF74509}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}`, Services `{91FBB303-0CD5-4055-BF42-E512A681B325}{CC5746A9-9B74-4BE5-AE2E-64379C86E0E4}`; format MS-GPPREF 2.2.1.11 and 2.2.1.19 (UTF-8 + BOM). Spike GO: the client added a member to a local group and removed it (ADD/REMOVE, by SID), updated a local account (disabled, full name, description, password never expires) and deleted it, and applied a service with DISABLED, MANUAL + START, and STOP; a Create without a password was not applied on the client, failing with 0x800708C5 (password policy); `DELAYED_AUTOSTART` was not applied: the client DLL recognizes `AUTODELAYED`, but the GPMC editor writes only NOCHANGE/AUTOMATIC/MANUAL/DISABLED, so that is the supported set. The GPMC report shows the file as it is (it does not validate the values); validation happens on the client. 2 read + 3 edit tools (36 read-only, 90 tools in ReadWrite); 210 unit tests; lab GPO client test 13/13 (a member of RDU, the test account and TapiSrv applied on the client, then member removal, account deletion and service start; no item and no CSE left in the GPO after rollback, the client back in its initial state through the test's `finally`); regression: smoke 22/22, edit 26/26, GPO 15/15, admin 18/18, DNS 10/10, AD CS 12/12 (the CA test was not run for this change: the CA code was not touched); Claude Code correctly ran the flow of a member for Administrators in an unlinked GPO (dry run, then apply), disabling the built-in Guest, Spooler set to Disabled + Stop, reading, and batch rollback |

---

## 12. Open source and distribution

### 12.1 Repo skeleton (Phase 0)
- `LICENSE` (Apache-2.0) + `NOTICE`, `README.md`.
- **`SECURITY.md`:** Vulnerability reports go through a private channel (GitHub private vulnerability reporting), not through a public issue.
- `.gitignore`, `.gitattributes` (environment-specific config, audit output, lab values), `.editorconfig`, `global.json` (.NET 10 SDK), `Directory.Build.props` (nullable, warnings-as-errors, deterministic build), central package management (`Directory.Packages.props`).

### 12.2 Supply chain
The repository is on GitHub, public, in the `forestallio` organization (2026-12-04, user decision: GitHub is the only repository, the GitLab project `forestall/ActiveDirectoryMCP` was removed). It was first published on GitLab on 2026-11-29; before that, the git history was cleaned of lab machine and project names, and PLAN.md, CLAUDE.md and `docs/` were translated into English. `main` refuses force pushes and deletion; private vulnerability reporting is on. Still to set up:
- `main` requires pull requests, no merge without green checks.
- Dependabot (NuGet), CodeQL, secret scanning with push protection.
- Actions pinned to commit SHAs; the workflow `GITHUB_TOKEN` permissions kept at the lowest level (done in `.github/workflows/ci.yml` and `release.yml`, 2026-12-04).

### 12.3 Releases
- **Prebuilt releases, no Authenticode signing** (2026-12-04, §2 #10; before that source only). `.github/workflows/release.yml`: pushing a `vX.Y.Z` tag that matches `<Version>` in `ActiveDirectoryMCP.Server.csproj` builds and tests on `windows-latest`, publishes self-contained win-x64, generates an SPDX 2.2 SBOM with Microsoft's sbom-tool (pinned; also inside the zip under `_manifest`), builds an MCP Bundle from the same folder (`packaging/mcpb/manifest.json`, manifest 0.3, server type `binary`, user setting `mode` → `ADMCP__Mode`; packed with `@anthropic-ai/mcpb`, pinned), and attaches `ActiveDirectoryMCP-vX.Y.Z-win-x64.zip` and `.mcpb` (~55 MB each), `ActiveDirectoryMCP-vX.Y.Z.spdx.json` and `SHA256SUMS.txt` to a **draft** release; the zip and the bundle get build provenance and SBOM attestations (`actions/attest`, Sigstore). A maintainer reviews and publishes the draft.
- **MCP Registry** (2026-12-04): publishing the release runs `.github/workflows/mcp-registry.yml`: it puts the release version, the `.mcpb` URL and its SHA-256 into `server.json` (name `io.github.forestallio/ActiveDirectoryMCP`, package type `mcpb`, the registry accepts MCPB only from GitHub/GitLab releases and checks the URL contains "mcp"), signs in with GitHub OIDC (org namespace needs an org Owner; OIDC from the org's repository proves it) and runs `mcp-publisher publish` (pinned, Sigstore-verified). The registry is still in preview. Directory listings (awesome-mcp-servers, mcp.so, Glama) are done by hand.
- Users can also build it themselves with the step in the README: `dotnet publish -c Release -r win-x64 --self-contained` → folder (no .NET needed on the management machine; ~130 MB). Single-file is not recommended: the contents stay exposed or are extracted to `%TEMP%` at run time (spike 3).
- CI (`.github/workflows/ci.yml`) builds and runs the unit tests on every push to `main` and every pull request; its output is not published.
- There is no website; the documentation is the README (§2 #1). The tool reference, `docs/tools.md`, is generated with `scripts/Update-ToolReference.ps1`, not by hand.
- The README clones from `https://github.com/forestallio/ActiveDirectoryMCP.git` (2026-12-04). Logo (user's design, 2026-11-29): `assets/logo.svg` (vector, redrawn from the supplied image) and `assets/logo.png` (512 px, transparent); GitHub social preview: `assets/social-preview.svg` (1280×640, logo + name + tagline inside the 40 px safe border) rendered to `assets/social-preview.png`, uploaded by hand in the repository settings (there is no API for it).

---

## 13. Open questions
There are no open questions right now.

### Answered questions
- How to write GPP Registry → **1**: read and write `Registry.xml` (MS-GPPREF) ourselves with the B1 infrastructure (§2 #30). Rationale: in the lab spike, the official `Set-GPPrefRegistryValue` wrote String and ExpandString values one character short ("hello world" → "hello worl"; the same in Windows PowerShell 5.1 and in the server's PowerShell 7.6 SDK runspace), and `Get-GPPrefRegistryValue` drops one more character; DWord, QWord, Binary, MultiString are correct. Others considered: using the cmdlet only for non-string types, postponing (2026-11-29)
- Interface for all GPO settings → **A**: the template and staging GPO path with the official `Copy-GPO` / `Import-GPO` (§2 #29). Others considered: AGPM itself (MDOP support ended on 2026-04-14; settings are still edited in the GUI editor), the documented `IGroupPolicyObject` COM interface (gpedit.dll; version and CSE list) + custom code for the setting file formats with open specifications (MS-GPSB, MS-GPAC, MS-GPPREF, MS-GPSCR), commercial third-party tools (2026-11-29)
- Group member method → **A**: `Get-ADGroupMember` stays; above 5000, a clear error + information on an alternative filter with `ad_search_objects` (§5.2). Others considered: B (`member` + matching-rule-in-chain + `primaryGroupID`), C (A, then B on error) (2026-11-29)
- Forest without a trust → separate installation: a separate MCP client + ActiveDirectoryMCP on a separate management machine where an admin session can be opened in that forest. No code change, documented in the README (Phase 3). Trusted forests work with a single installation (verified in the lab) (2026-11-29)
- Copyright holder → forestall.io (NOTICE, `Directory.Build.props`) (2026-11-29)
- Project name → ActiveDirectoryMCP, kept as it is (user decision, 2026-11-29); public repository `forestallio/ActiveDirectoryMCP` on GitHub (2026-12-04; GitLab removed, §12.2)
- Language → tool descriptions and output entirely in English; README, PLAN.md, CLAUDE.md and `docs/` in English (§2 #19; documents translated 2026-11-29)
- Open source → Apache-2.0 (§2 #9)
- Lab → the existing lab; it has multiple domains/forests; it had no AD CS, and an Enterprise Root CA was installed on a separate VM on 2026-11-29 (§9)
- Development machine → T3; .NET 10 SDK (10.0.403) installed. The lab management machine is separate, a server dedicated to ActiveDirectoryMCP (§9)
- Code signing → none; prebuilt releases with attestations since 2026-12-04 (§2 #10, §12.3)
- Password reset delivery → the password is returned in the tool result (§6.5)
- Website → none; the documentation is the README (§2 #1)
- The MCP's role, read restrictions, edit flow, deletion, scope, rollback → §2 #13–18 (2026-11-29)
