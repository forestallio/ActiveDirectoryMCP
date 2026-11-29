using System.Text.Json;
using System.Text.Json.Nodes;

namespace ActiveDirectoryMCP.Server;

/// <summary>
/// Rewrites <c>"type": [T, "null"]</c> in tool schemas, which some clients (single-type dialects such as the OpenAPI subset used for
/// Gemini function declarations) reject. Optional input properties lose the null branch (absent already means the default);
/// everything else becomes <c>anyOf: [{type: T}, {type: null}]</c>.
/// </summary>
internal static class SchemaPortability
{
    public static JsonElement Rewrite(JsonElement schema, bool isInput)
    {
        var node = JsonNode.Parse(schema.GetRawText());
        if (node is null)
        {
            return schema;
        }

        Visit(node, isInput, isOptionalProperty: false);
        return JsonSerializer.SerializeToElement(node);
    }

    private static void Visit(JsonNode node, bool isInput, bool isOptionalProperty)
    {
        switch (node)
        {
            case JsonObject obj:
                RewriteNullableType(obj, dropNull: isInput && isOptionalProperty);
                var required = obj["required"] is JsonArray r ? r.Select(x => x?.GetValue<string>()).ToHashSet(StringComparer.Ordinal) : [];
                if (obj["properties"] is JsonObject properties)
                {
                    foreach (var (name, child) in properties.ToList())
                    {
                        if (child is not null)
                        {
                            Visit(child, isInput, isOptionalProperty: !required.Contains(name));
                        }
                    }
                }

                foreach (var key in new[] { "items", "additionalProperties" })
                {
                    if (obj[key] is JsonObject nested)
                    {
                        Visit(nested, isInput, isOptionalProperty: false);
                    }
                }

                foreach (var key in new[] { "anyOf", "oneOf", "allOf" })
                {
                    if (obj[key] is JsonArray branches)
                    {
                        foreach (var branch in branches.OfType<JsonObject>())
                        {
                            Visit(branch, isInput, isOptionalProperty: false);
                        }
                    }
                }

                break;
            case JsonArray array:
                foreach (var item in array.OfType<JsonNode>())
                {
                    Visit(item, isInput, isOptionalProperty: false);
                }

                break;
        }
    }

    private static void RewriteNullableType(JsonObject obj, bool dropNull)
    {
        if (obj["type"] is not JsonArray types)
        {
            return;
        }

        var names = types.Select(t => t?.GetValue<string>()).Where(t => t is not null).ToList();
        var nonNull = names.Where(t => t != "null").ToList();
        if (!names.Contains("null") || nonNull.Count != 1)
        {
            return;
        }

        if (dropNull)
        {
            obj["type"] = nonNull[0];
            return;
        }

        obj.Remove("type");
        obj["anyOf"] = new JsonArray(new JsonObject { ["type"] = nonNull[0] }, new JsonObject { ["type"] = "null" });
    }
}
