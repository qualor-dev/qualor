using System;
using System.IO;
using System.Text;
using Newtonsoft.Json;
using Qualor.VisualStudio.Core.Settings;

namespace Qualor.VisualStudio.Core.Runtime;

/// <summary>
/// Describes the downloadable Qualor Visual Studio runtime archive bundled in <c>runtime-manifest.json</c>.
/// </summary>
public sealed class RuntimeManifest
{
    [JsonProperty("version")]
    public string Version { get; set; } = string.Empty;

    [JsonProperty("url")]
    public string Url { get; set; } = string.Empty;

    [JsonProperty("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [JsonProperty("sizeBytes")]
    public long SizeBytes { get; set; }

    public static RuntimeManifest Load(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Manifest path cannot be empty.", nameof(path));
        }

        if (!File.Exists(path))
        {
            throw new FileNotFoundException("Runtime manifest file was not found.", path);
        }

        var json = File.ReadAllText(path, Encoding.UTF8);
        return Parse(json);
    }

    public static RuntimeManifest Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new InvalidDataException("Runtime manifest is empty.");
        }

        RuntimeManifest? manifest;
        try
        {
            manifest = JsonConvert.DeserializeObject<RuntimeManifest>(json);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Runtime manifest is not valid JSON.", ex);
        }

        if (manifest is null)
        {
            throw new InvalidDataException("Runtime manifest could not be parsed.");
        }

        ValidateAndNormalize(manifest);
        return manifest;
    }

    internal static void ValidateAndNormalize(RuntimeManifest manifest)
    {
        if (string.IsNullOrWhiteSpace(manifest.Version))
        {
            throw new InvalidDataException("Runtime manifest is missing 'version'.");
        }

        var trimmedVersion = manifest.Version.Trim();
        if (!IsSafeVersionSegment(trimmedVersion))
        {
            throw new InvalidDataException("Runtime manifest 'version' contains invalid path characters.");
        }

        if (!IsAllowedDownloadUrl(manifest.Url))
        {
            throw new InvalidDataException("Runtime manifest 'url' must be an https:// (or loopback http://) URL.");
        }

        var normalizedSha = NormalizeSha256(manifest.Sha256);
        if (normalizedSha is null)
        {
            throw new InvalidDataException("Runtime manifest 'sha256' must be a 64-character hex digest.");
        }

        if (manifest.SizeBytes <= 0)
        {
            throw new InvalidDataException("Runtime manifest 'sizeBytes' must be positive.");
        }

        manifest.Version = trimmedVersion;
        manifest.Url = manifest.Url.Trim();
        manifest.Sha256 = normalizedSha;
    }

    private static bool IsSafeVersionSegment(string version)
    {
        if (string.IsNullOrEmpty(version) ||
            version == "." ||
            version == ".." ||
            version.IndexOf("..", StringComparison.Ordinal) >= 0 ||
            version.IndexOf('/') >= 0 ||
            version.IndexOf('\\') >= 0 ||
            version.IndexOf(':') >= 0 ||
            version.IndexOf('\0') >= 0 ||
            version.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
        {
            return false;
        }

        for (var i = 0; i < version.Length; i++)
        {
            var c = version[i];
            if (c < 0x20 || c == '<' || c == '>' || c == '"' || c == '|' || c == '*' || c == '?')
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsAllowedDownloadUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        if (!Uri.TryCreate(url!.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        if (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            return !string.IsNullOrEmpty(uri.Host);
        }

        return uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
               (uri.Host.Equals("127.0.0.1", StringComparison.Ordinal) ||
                uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                uri.Host.Equals("[::1]", StringComparison.Ordinal) ||
                uri.Host.Equals("::1", StringComparison.Ordinal));
    }

    internal static string? NormalizeSha256(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw!.Trim();
        if (trimmed.Length != 64)
        {
            return null;
        }

        for (var i = 0; i < trimmed.Length; i++)
        {
            var c = trimmed[i];
            var isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex)
            {
                return null;
            }
        }

        return trimmed.ToLowerInvariant();
    }
}
