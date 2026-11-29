<#
.SYNOPSIS
    Minimal MCP stdio client for scripts and lab tests (Windows PowerShell 5.1 and PowerShell 7).

.DESCRIPTION
    Dot-source this file. Start-McpServer starts the server process with redirected stdio and performs the
    initialize handshake; Send-McpRequest sends one JSON-RPC request and returns its result; Stop-McpServer closes
    stdin and waits for the process to exit. Messages are newline-delimited JSON (MCP stdio transport).
#>

function Start-McpServer {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [hashtable]$Environment = @{},
        [int]$TimeoutSeconds = 120,
        [string]$ClientName = 'admcp-script'
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding $false
    foreach ($k in $Environment.Keys) { $psi.EnvironmentVariables[$k] = $Environment[$k] }
    $p = [System.Diagnostics.Process]::Start($psi)
    $server = [pscustomobject]@{
        Process = $p
        # Own writer: no byte order mark, whatever the console code page is.
        Writer  = New-Object System.IO.StreamWriter($p.StandardInput.BaseStream, (New-Object System.Text.UTF8Encoding $false))
        Stderr  = $p.StandardError.ReadToEndAsync()
        Pending = $null
        NextId  = 1
        Timeout = $TimeoutSeconds
    }
    $server.Writer.AutoFlush = $true
    $init = Send-McpRequest $server 'initialize' @{ protocolVersion = '2025-06-18'; capabilities = @{}; clientInfo = @{ name = $ClientName; version = '1.0' } }
    if (-not $init.serverInfo) { throw 'initialize returned no serverInfo' }
    $server | Add-Member -NotePropertyName ServerInfo -NotePropertyValue $init.serverInfo
    $server.Writer.WriteLine((@{ jsonrpc = '2.0'; method = 'notifications/initialized' } | ConvertTo-Json -Compress))
    return $server
}

function Send-McpRequest {
    param(
        [Parameter(Mandatory)]$Server,
        [Parameter(Mandatory)][string]$Method,
        $Params = @{}
    )

    $id = $Server.NextId
    $Server.NextId++
    $Server.Writer.WriteLine((@{ jsonrpc = '2.0'; id = $id; method = $Method; params = $Params } | ConvertTo-Json -Depth 30 -Compress))
    $deadline = (Get-Date).AddSeconds($Server.Timeout)
    while ($true) {
        # A read left over from a timed-out request is reused: only one ReadLineAsync may be pending.
        if (-not $Server.Pending) { $Server.Pending = $Server.Process.StandardOutput.ReadLineAsync() }
        $left = [int][Math]::Max(1, ($deadline - (Get-Date)).TotalMilliseconds)
        if (-not $Server.Pending.Wait($left)) { throw "Timeout waiting for $Method" }
        $line = $Server.Pending.Result
        $Server.Pending = $null
        if ($null -eq $line) { throw "Server exited during ${Method}: $($Server.Stderr.Result)" }
        $message = $line | ConvertFrom-Json
        if ($message.id -eq $id) {
            if ($message.error) { throw "JSON-RPC error for ${Method}: $($message.error.message)" }
            return $message.result
        }
    }
}

function Stop-McpServer {
    param([Parameter(Mandatory)]$Server)
    try { $Server.Writer.Close() } catch { }
    if (-not $Server.Process.WaitForExit(10000)) { $Server.Process.Kill() }
}
