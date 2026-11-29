<img src="assets/icon.svg" width="64" height="64" alt="">

# ActiveDirectoryMCP

A local [Model Context Protocol](https://modelcontextprotocol.io) server for on-premises Active Directory. It runs on the administrator's own machine over stdio, with the administrator's own Windows identity, and lets an MCP client (Claude Code, Claude Desktop, VS Code, Cursor) search, read and edit directory objects.

> **Status:** early development. Nothing is usable yet.

## Design in short

- **Data in, data out.** The server returns the data that is asked for and makes the change that is asked for. It does not rate risk, protect "Tier-0" objects or hide attributes. Authorization comes only from Active Directory ACLs on the caller's identity.
- **Read-only by default.** Edit tools are registered only when `Mode` is `ReadWrite`.
- **Reversible edits.** Every edit tool supports `dryRun`, returns before and after values, and is recorded in a local change log, so it can be undone with `ad_rollback_change`.
- **Built on Microsoft components.** The official MCP C# SDK and the ActiveDirectory PowerShell module hosted in-process (AD Web Services, TCP 9389).
- **Source only.** No binaries are published; you build it yourself.

## Data handling

Tool results are sent to the LLM provider that your MCP client uses. If you ask for password, LAPS or BitLocker attributes, they are returned and sent there too. That is the administrator's decision.

## Requirements

- Windows Server, or Windows Pro/Enterprise, with RSAT: Active Directory module (and Group Policy Management for the GPO tools)
- A domain account with the Active Directory permissions you want the AI to use
- To build: .NET 10 SDK

## License

[Apache-2.0](LICENSE)
