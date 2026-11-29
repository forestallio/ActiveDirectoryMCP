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

    [Fact]
    public void NullableEnumsKeepNullOnlyInTheNullBranch()
    {
        var schema = JsonDocument.Parse("""
            {"type":"object","required":["kind"],"properties":{
              "status":{"type":["string","null"],"enum":["On","Off",null],"default":null},
              "kind":{"type":["string","null"],"enum":["A",null]}}}
            """).RootElement;

        var rewritten = SchemaPortability.Rewrite(schema, isInput: true).GetProperty("properties");

        var status = rewritten.GetProperty("status");
        Assert.Equal("string", status.GetProperty("type").GetString());
        Assert.Equal(["On", "Off"], status.GetProperty("enum").EnumerateArray().Select(e => e.GetString()));
        var kind = rewritten.GetProperty("kind");
        Assert.False(kind.TryGetProperty("enum", out _));
        Assert.Equal(["A"], kind.GetProperty("anyOf")[0].GetProperty("enum").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal("null", kind.GetProperty("anyOf")[1].GetProperty("type").GetString());
    }
}
