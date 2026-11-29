using System.Text.Json;
using ActiveDirectoryMCP.Server;

namespace ActiveDirectoryMCP.Tests;

public sealed class SchemaPortabilityTests
{
    [Fact]
    public void OptionalInputsLoseNullAndRequiredOrOutputValuesUseAnyOf()
    {
        var input = JsonDocument.Parse("""
            {"type":"object","required":["identity"],"properties":{
              "identity":{"type":"string"},
              "name":{"type":["string","null"],"description":"x"},
              "must":{"type":["integer","null"]}}}
            """).RootElement;
        var rewritten = SchemaPortability.Rewrite(input, isInput: true);
        Assert.Equal("string", rewritten.GetProperty("properties").GetProperty("name").GetProperty("type").GetString());
        Assert.Equal("x", rewritten.GetProperty("properties").GetProperty("name").GetProperty("description").GetString());

        var output = JsonDocument.Parse("""
            {"type":"object","required":["nextCursor"],"properties":{
              "nextCursor":{"type":["string","null"]},
              "items":{"type":"array","items":{"type":"object","properties":{"owner":{"type":["string","null"]}}}}}}
            """).RootElement;
        var outRewritten = SchemaPortability.Rewrite(output, isInput: false);
        var cursor = outRewritten.GetProperty("properties").GetProperty("nextCursor");
        Assert.False(cursor.TryGetProperty("type", out _));
        Assert.Equal(2, cursor.GetProperty("anyOf").GetArrayLength());
        Assert.True(outRewritten.GetProperty("properties").GetProperty("items").GetProperty("items").GetProperty("properties").GetProperty("owner").TryGetProperty("anyOf", out _));
    }
}
