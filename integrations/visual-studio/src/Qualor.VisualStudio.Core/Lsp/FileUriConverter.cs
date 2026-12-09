using System;
using System.Collections.Generic;
using System.Text;

namespace Qualor.VisualStudio.Core.Lsp;

/// <summary>
/// OS-independent lexical helpers for Windows drive and UNC paths so path validation and root
/// resolution behave identically on Windows hosts and Linux containers.
/// </summary>
internal static class WindowsPath
{
    private static readonly char[] InvalidFileNameSegmentChars = { '\0', '<', '>', '"', '|', '*', '?' };

    public static bool IsAsciiLetter(char c) =>
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');

    public static bool IsDevicePath(string raw)
    {
        var slashNormalized = raw.Replace('/', '\\');
        return slashNormalized.StartsWith(@"\\.\", StringComparison.Ordinal);
    }

    public static string StripLongPrefix(string slashNormalized)
    {
        if (slashNormalized.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + slashNormalized.Substring(8);
        }

        if (slashNormalized.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return slashNormalized.Substring(4);
        }

        return slashNormalized;
    }

    public static string Combine(string baseDir, params string[] segments)
    {
        var sep = IsPosixRooted(baseDir) ? '/' : '\\';
        var result = TrimTrailingSeparatorsExceptRoot(baseDir, sep);
        foreach (var segment in segments)
        {
            if (string.IsNullOrEmpty(segment))
            {
                continue;
            }

            var cleanSegment = segment.Trim(sep, sep == '\\' ? '/' : '\\');
            if (cleanSegment.Length == 0)
            {
                continue;
            }

            result = result.Length > 0 && result[result.Length - 1] == sep
                ? result + cleanSegment
                : result + sep + cleanSegment;
        }

        return result;
    }

    public static string NormalizeDirectory(string path)
    {
        var trimmed = path.Trim();
        if (IsPosixRooted(trimmed))
        {
            var posix = trimmed.Replace('\\', '/');
            var stripped = posix.TrimEnd('/');
            return stripped.Length == 0 ? "/" : stripped;
        }

        var win = trimmed.Replace('/', '\\');
        return TrimTrailingSeparatorsExceptRoot(win, '\\');
    }

    public static string? GetParentDirectory(string normalizedPath)
    {
        if (string.IsNullOrEmpty(normalizedPath))
        {
            return null;
        }

        if (IsPosixRooted(normalizedPath))
        {
            if (normalizedPath == "/")
            {
                return null;
            }

            var last = normalizedPath.LastIndexOf('/');
            if (last < 0)
            {
                return null;
            }

            return last == 0 ? "/" : normalizedPath.Substring(0, last);
        }

        if (normalizedPath.Length == 3 &&
            IsAsciiLetter(normalizedPath[0]) &&
            normalizedPath[1] == ':' &&
            normalizedPath[2] == '\\')
        {
            return null;
        }

        if (normalizedPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var afterPrefix = normalizedPath.Substring(2);
            var shareSep = afterPrefix.IndexOf('\\');
            if (shareSep < 0)
            {
                return null;
            }

            var subSep = afterPrefix.IndexOf('\\', shareSep + 1);
            if (subSep < 0)
            {
                return null;
            }
        }

        var sep = normalizedPath.LastIndexOf('\\');
        if (sep < 0)
        {
            return null;
        }

        if (sep == 2 && IsAsciiLetter(normalizedPath[0]) && normalizedPath[1] == ':')
        {
            return normalizedPath.Substring(0, 3);
        }

        return sep == 0 ? null : normalizedPath.Substring(0, sep);
    }

    public static bool TryNormalizeAbsoluteWindowsPath(string raw, out string normalized)
    {
        var trimmed = raw.Trim().Replace('/', '\\');
        var value = StripLongPrefix(trimmed);
        if (IsDevicePath(value) || value.IndexOfAny(InvalidFileNameSegmentChars) >= 0)
        {
            normalized = string.Empty;
            return false;
        }

        string root;
        string remainder;
        if (value.Length >= 3 && IsAsciiLetter(value[0]) && value[1] == ':' && value[2] == '\\')
        {
            root = value.Substring(0, 3);
            remainder = value.Substring(3);
        }
        else if (value.StartsWith(@"\\", StringComparison.Ordinal) &&
                 value.Length > 3 &&
                 value[2] != '\\' &&
                 value[2] != '.')
        {
            var afterPrefix = value.Substring(2);
            var serverEnd = afterPrefix.IndexOf('\\');
            if (serverEnd <= 0 || serverEnd + 1 >= afterPrefix.Length)
            {
                normalized = string.Empty;
                return false;
            }

            var shareEnd = afterPrefix.IndexOf('\\', serverEnd + 1);
            var shareLen = shareEnd >= 0 ? shareEnd - (serverEnd + 1) : afterPrefix.Length - (serverEnd + 1);
            if (shareLen <= 0)
            {
                normalized = string.Empty;
                return false;
            }

            var server = afterPrefix.Substring(0, serverEnd);
            var share = afterPrefix.Substring(serverEnd + 1, shareLen);
            root = @"\\" + server + @"\" + share;
            remainder = shareEnd >= 0 ? afterPrefix.Substring(shareEnd + 1) : string.Empty;
        }
        else
        {
            normalized = string.Empty;
            return false;
        }

        var stack = new List<string>();
        foreach (var part in remainder.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".")
            {
                continue;
            }

            if (part == "..")
            {
                if (stack.Count > 0)
                {
                    stack.RemoveAt(stack.Count - 1);
                }

                continue;
            }

            stack.Add(part);
        }

        if (stack.Count == 0)
        {
            normalized = root;
            return true;
        }

        var joined = string.Join("\\", stack);
        normalized = root.EndsWith("\\", StringComparison.Ordinal) ? root + joined : root + "\\" + joined;
        return true;
    }

    private static bool IsPosixRooted(string path) =>
        path.Length > 0 && path[0] == '/' && !(path.Length > 1 && path[1] == '/');

    private static string TrimTrailingSeparatorsExceptRoot(string path, char sep)
    {
        if (sep == '\\' &&
            path.Length == 3 &&
            IsAsciiLetter(path[0]) &&
            path[1] == ':' &&
            path[2] == '\\')
        {
            return path;
        }

        var trimmed = path.TrimEnd(sep);
        if (sep == '\\' && trimmed.Length == 2 && IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return trimmed + "\\";
        }

        return trimmed.Length == 0 ? sep.ToString() : trimmed;
    }
}

/// <summary>
/// Converts between Windows filesystem paths and canonical <c>file:</c> URIs matching <c>vscode-uri</c>
/// and Node's <c>fileURLToPath</c>.
/// </summary>
public static class FileUriConverter
{
    public static string FromPath(string windowsPath)
    {
        if (string.IsNullOrWhiteSpace(windowsPath))
        {
            throw new ArgumentException("Windows path cannot be empty.", nameof(windowsPath));
        }

        var path = WindowsPath.StripLongPrefix(windowsPath.Replace('/', '\\'));

        if (WindowsPath.IsDevicePath(path))
        {
            throw new ArgumentException("Device paths cannot be converted to file URIs.", nameof(windowsPath));
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var rest = path.Substring(2);
            var slash = rest.IndexOf('\\');
            if (slash <= 0)
            {
                throw new ArgumentException("UNC path must include server and share.", nameof(windowsPath));
            }

            var host = rest.Substring(0, slash).ToLowerInvariant();
            var uncRemainder = rest.Substring(slash);
            var encodedUnc = EncodePathSegments(uncRemainder);
            if (encodedUnc.Length == 0 || encodedUnc == "/")
            {
                throw new ArgumentException("UNC path must include a share name.", nameof(windowsPath));
            }

            return $"file://{host}{encodedUnc}";
        }

        if (path.Length >= 2 && WindowsPath.IsAsciiLetter(path[0]) && path[1] == ':')
        {
            if (path.Length > 2 && path[2] != '\\')
            {
                throw new ArgumentException("Drive-relative paths cannot be converted to file URIs.", nameof(windowsPath));
            }

            var drive = char.ToLowerInvariant(path[0]);
            var remainder = path.Length > 2 ? path.Substring(2) : "\\";
            var encoded = EncodePathSegments(remainder);
            return $"file:///{drive}:{encoded}";
        }

        throw new ArgumentException("Path must be a rooted Windows drive or UNC path.", nameof(windowsPath));
    }

    public static string? ToPath(string? fileUri)
    {
        if (string.IsNullOrWhiteSpace(fileUri) || !fileUri!.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string host;
        string rawPath;
        if (fileUri.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
        {
            var rest = fileUri.Substring(7);
            var sep = rest.IndexOf('/');
            if (sep < 0)
            {
                return null;
            }

            host = rest.Substring(0, sep);
            rawPath = rest.Substring(sep);
        }
        else if (fileUri.StartsWith("file:/", StringComparison.OrdinalIgnoreCase))
        {
            host = string.Empty;
            rawPath = fileUri.Substring(5);
        }
        else
        {
            return null;
        }

        rawPath = StripQueryAndFragment(rawPath);
        if (!TryUnescape(host, out var decodedHost) || !TryUnescape(rawPath, out var decodedPath))
        {
            return null;
        }

        var winPath = decodedPath.Replace('/', '\\');
        if (string.IsNullOrEmpty(decodedHost) || decodedHost.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            if (winPath.Length >= 3 && winPath[0] == '\\' && WindowsPath.IsAsciiLetter(winPath[1]) && winPath[2] == ':')
            {
                if (winPath.Length == 3)
                {
                    return winPath.Substring(1) + "\\";
                }

                if (winPath[3] == '\\')
                {
                    return winPath.Substring(1);
                }
            }

            return null;
        }

        if (winPath.Length <= 1)
        {
            return null;
        }

        return $"\\\\{decodedHost}{winPath}";
    }

    private static string EncodePathSegments(string backslashPath)
    {
        var trailingSlash = backslashPath.EndsWith("\\", StringComparison.Ordinal);
        var parts = backslashPath.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return "/";
        }

        var sb = new StringBuilder();
        foreach (var part in parts)
        {
            sb.Append('/').Append(Uri.EscapeDataString(part));
        }

        if (trailingSlash)
        {
            sb.Append('/');
        }

        return sb.ToString();
    }

    private static string StripQueryAndFragment(string rawPath)
    {
        var query = rawPath.IndexOf('?');
        var fragment = rawPath.IndexOf('#');
        var cut = -1;
        if (query >= 0 && fragment >= 0)
        {
            cut = Math.Min(query, fragment);
        }
        else if (query >= 0)
        {
            cut = query;
        }
        else if (fragment >= 0)
        {
            cut = fragment;
        }

        return cut >= 0 ? rawPath.Substring(0, cut) : rawPath;
    }

    private static bool TryUnescape(string value, out string decoded)
    {
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] != '%')
            {
                continue;
            }

            if (i + 2 >= value.Length || !IsHex(value[i + 1]) || !IsHex(value[i + 2]))
            {
                decoded = string.Empty;
                return false;
            }
        }

        decoded = Uri.UnescapeDataString(value);
        return true;
    }

    private static bool IsHex(char c) =>
        (c >= '0' && c <= '9') ||
        (c >= 'a' && c <= 'f') ||
        (c >= 'A' && c <= 'F');
}
