using System;
using System.IO;
using Newtonsoft.Json.Linq;

namespace Qualor.VisualStudio.Core.Settings;

/// <summary>
/// Reads optional workspace settings from <c>.qualor-vs.json</c> without throwing on missing or malformed input.
/// </summary>
public static class WorkspaceSettingsReader
{
    public const string FileName = ".qualor-vs.json";

    public static WorkspaceSettings Read(string workspaceRoot)
    {
        if (string.IsNullOrWhiteSpace(workspaceRoot))
        {
            return new WorkspaceSettings();
        }

        try
        {
            var path = Path.Combine(workspaceRoot, FileName);
            if (!File.Exists(path))
            {
                return new WorkspaceSettings();
            }

            return Parse(File.ReadAllText(path));
        }
        catch (Exception)
        {
            return new WorkspaceSettings();
        }
    }

    public static WorkspaceSettings Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new WorkspaceSettings();
        }

        try
        {
            var token = JToken.Parse(json!);
            if (token is not JObject obj)
            {
                return new WorkspaceSettings();
            }

            return new WorkspaceSettings
            {
                ServerUrl = ReadOptionalString(obj, "serverUrl"),
                ProjectKey = ReadOptionalString(obj, "projectKey"),
            };
        }
        catch (Exception)
        {
            return new WorkspaceSettings();
        }
    }

    private static string? ReadOptionalString(JObject obj, string propertyName)
    {
        if (!obj.TryGetValue(propertyName, StringComparison.OrdinalIgnoreCase, out var token) ||
            token.Type != JTokenType.String)
        {
            return null;
        }

        var value = token.Value<string>();
        return string.IsNullOrWhiteSpace(value) ? null : value!.Trim();
    }
}
