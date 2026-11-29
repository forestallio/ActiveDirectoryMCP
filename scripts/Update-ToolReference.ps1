<#
.SYNOPSIS
    Regenerates docs/tools.md from the server's own tools/list and resources/list output.

.DESCRIPTION
    Starts the server twice (ReadOnly and ReadWrite) over stdio and writes every tool with its annotations,
    description and parameters, and every resource, to a Markdown file. Listing tools does not contact Active
    Directory, so this runs on any Windows machine that can run the build output.
    Run after changing a tool, its description or its parameters.

.EXAMPLE
    dotnet build ActiveDirectoryMCP.slnx
    .\scripts\Update-ToolReference.ps1
#>
[CmdletBinding()]
param(
    [string]$ServerExe = (Join-Path $PSScriptRoot '..\src\ActiveDirectoryMCP.Server\bin\Debug\net10.0-windows\ActiveDirectoryMCP.exe'),
    [string]$OutFile = (Join-Path $PSScriptRoot '..\docs\tools.md')
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'McpStdioClient.ps1')
if (-not (Test-Path $ServerExe)) { throw "Server not found: $ServerExe. Build first: dotnet build ActiveDirectoryMCP.slnx" }

function Get-Listing([hashtable]$Environment) {
    $server = Start-McpServer -Exe $ServerExe -Environment ($Environment + @{ ADMCP__Audit__Enabled = 'false' }) -ClientName 'admcp-tool-reference'
    try {
        return [pscustomobject]@{
            Version   = $server.ServerInfo.version
            Tools     = @((Send-McpRequest $server 'tools/list').tools)
            Resources = @((Send-McpRequest $server 'resources/list').resources)
            Templates = @((Send-McpRequest $server 'resources/templates/list').resourceTemplates)
        }
    }
    finally { Stop-McpServer $server }
}

function Format-Cell([string]$Text) { return ($Text -replace '\|', '\|' -replace "`r?`n", ' ') }

function Format-Type($Schema) {
    if ($Schema.enum) { return (@($Schema.enum | ForEach-Object { "``$_``" }) -join ' \| ') }
    if ($Schema.anyOf) {
        $branch = @($Schema.anyOf | Where-Object { $_.type -ne 'null' })[0]
        if ($branch.type -eq 'array' -and $Schema.items) { return "$(Format-Type $Schema.items)[]" }
        if ($branch.type -eq 'object' -and $Schema.properties) { return 'object' }
        $Schema = $branch
    }
    switch ($Schema.type) {
        'array' { return "$(Format-Type $Schema.items)[]" }
        $null { return 'any' }
        default { return $Schema.type }
    }
}

function Format-Default($Schema) {
    $p = $Schema.PSObject.Properties['default']
    if ($null -eq $p -or $null -eq $p.Value) { return '' }
    if ($p.Value -is [bool]) { return "``$("$($p.Value)".ToLowerInvariant())``" }
    return "``$($p.Value)``"
}

function Format-Hints($Annotations) {
    $hints = @()
    if ($Annotations.readOnlyHint) { $hints += 'read-only' } else { $hints += 'writes' }
    if ($Annotations.destructiveHint) { $hints += 'destructive' }
    if ($Annotations.idempotentHint) { $hints += 'idempotent' }
    return $hints -join ', '
}

function Write-Tool($Tool, $Lines) {
    $Lines.Add("### ``$($Tool.name)``")
    $Lines.Add('')
    $Lines.Add("**$($Tool.title)** ($(Format-Hints $Tool.annotations))")
    $Lines.Add('')
    $Lines.Add($Tool.description)
    $Lines.Add('')
    $properties = @($Tool.inputSchema.properties.PSObject.Properties)
    if ($properties.Count -gt 0) {
        $required = @($Tool.inputSchema.required)
        $Lines.Add('| Parameter | Type | Required | Default | Description |')
        $Lines.Add('|---|---|---|---|---|')
        foreach ($p in $properties) {
            $isRequired = if ($required -contains $p.Name) { 'yes' } else { '' }
            $Lines.Add("| ``$($p.Name)`` | $(Format-Type $p.Value) | $isRequired | $(Format-Default $p.Value) | $(Format-Cell $p.Value.description) |")
        }
        $Lines.Add('')
        # Structured parameters (objects or arrays of objects with declared fields) get their own field table.
        $shared = @{}
        foreach ($p in $properties) {
            $element = if ($p.Value.items) { $p.Value.items } else { $p.Value }
            if ($element.anyOf -and -not $element.properties) { $element = @($element.anyOf | Where-Object { $_.type -ne 'null' })[0] }
            if (-not $element.properties) { continue }
            $key = ($element.properties | ConvertTo-Json -Depth 10 -Compress)
            if ($shared.ContainsKey($key)) { $shared[$key] += $p.Name; continue }
            $shared[$key] = @($p.Name)
        }
        foreach ($key in $shared.Keys) {
            $names = $shared[$key]
            $element = ($properties | Where-Object Name -eq $names[0]).Value
            if ($element.items) { $element = $element.items }
            if ($element.anyOf -and -not $element.properties) { $element = @($element.anyOf | Where-Object { $_.type -ne 'null' })[0] }
            $innerRequired = @($element.required)
            $label = ($names | ForEach-Object { '`' + $_ + '`' }) -join ' / '
            $Lines.Add("Fields of each $label entry:")
            $Lines.Add('')
            $Lines.Add('| Field | Type | Required | Default | Description |')
            $Lines.Add('|---|---|---|---|---|')
            foreach ($f in @($element.properties.PSObject.Properties)) {
                $req = if ($innerRequired -contains $f.Name) { 'yes' } else { '' }
                $Lines.Add("| ``$($f.Name)`` | $(Format-Type $f.Value) | $req | $(Format-Default $f.Value) | $(Format-Cell $f.Value.description) |")
            }
            $Lines.Add('')
        }
    }
    if ($Tool.outputSchema) {
        $fields = @($Tool.outputSchema.properties.PSObject.Properties | ForEach-Object { "``$($_.Name)``" })
        $Lines.Add("Result fields: $($fields -join ', ').")
        $Lines.Add('')
    }
}

$readOnly = Get-Listing @{}
$readWrite = Get-Listing @{ ADMCP__Mode = 'ReadWrite' }
$roNames = @($readOnly.Tools | ForEach-Object name)
$editTools = @($readWrite.Tools | Where-Object { $roNames -notcontains $_.name })

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('# Tool reference')
$lines.Add('')
$lines.Add("<!-- Generated by scripts/Update-ToolReference.ps1 from the server's tools/list and resources/list output. Do not edit by hand. -->")
$lines.Add('')
$lines.Add("ActiveDirectoryMCP $($readWrite.Version): $($readOnly.Tools.Count) read-only tools, always available, and $($editTools.Count) more in ``ReadWrite`` mode.")
$lines.Add('Every tool takes an optional `domain` (DNS name) where it reads or writes a domain; without it the configured default domain or the computer''s domain is used.')
$lines.Add('List results are paged: pass `nextCursor` back as `cursor`.')
$lines.Add('')
$lines.Add('## Read-only tools')
$lines.Add('')
foreach ($t in $readOnly.Tools) { Write-Tool $t $lines }
$lines.Add('## Edit tools (ReadWrite mode only)')
$lines.Add('')
$lines.Add('Every tool that writes takes `dryRun=true` to preview. An applied change returns a `changeId` and can be undone with `ad_rollback_change`.')
$lines.Add('')
foreach ($t in $editTools) { Write-Tool $t $lines }
$lines.Add('## Resources')
$lines.Add('')
$lines.Add('| URI | Mode | Description |')
$lines.Add('|---|---|---|')
foreach ($r in $readOnly.Resources) { $lines.Add("| ``$($r.uri)`` | all | $(Format-Cell $r.description) |") }
foreach ($r in $readOnly.Templates) { $lines.Add("| ``$($r.uriTemplate)`` | all | $(Format-Cell $r.description) |") }
$roUris = @($readOnly.Resources | ForEach-Object uri) + @($readOnly.Templates | ForEach-Object uriTemplate)
foreach ($r in $readWrite.Resources) { if ($roUris -notcontains $r.uri) { $lines.Add("| ``$($r.uri)`` | ReadWrite | $(Format-Cell $r.description) |") } }
foreach ($r in $readWrite.Templates) { if ($roUris -notcontains $r.uriTemplate) { $lines.Add("| ``$($r.uriTemplate)`` | ReadWrite | $(Format-Cell $r.description) |") } }

$path = [IO.Path]::GetFullPath($OutFile)
New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
[IO.File]::WriteAllText($path, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding $false))
Write-Output "Wrote $path ($($readWrite.Tools.Count) tools)."
