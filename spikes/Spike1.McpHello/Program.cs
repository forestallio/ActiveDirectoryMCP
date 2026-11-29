// Phase 0 spike 1: minimal stdio MCP server on .NET 10 with the official MCP C# SDK.
using System.ComponentModel;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;

var builder = Host.CreateApplicationBuilder(args);

// stdout carries MCP JSON-RPC only: every log line goes to stderr.
builder.Logging.ClearProviders();
builder.Logging.AddConsole(options => options.LogToStandardErrorThreshold = LogLevel.Trace);

builder.Services
    .AddMcpServer()
    .WithStdioServerTransport()
    .WithToolsFromAssembly();

await builder.Build().RunAsync();

[McpServerToolType]
public static class HelloTools
{
    [McpServerTool(Name = "hello", ReadOnly = true, Idempotent = true)]
    [Description("Returns a greeting with the machine, Windows identity and runtime the server process runs as.")]
    public static string Hello([Description("Name to greet.")] string name) =>
        $"Hello {name} from {Environment.MachineName} as {Environment.UserDomainName}\\{Environment.UserName} " +
        $"(.NET {Environment.Version}, pid {Environment.ProcessId}).";
}
