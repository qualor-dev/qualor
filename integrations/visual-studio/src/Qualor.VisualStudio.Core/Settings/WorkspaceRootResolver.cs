using System;
using System.IO;
using Qualor.VisualStudio.Core.Lsp;

namespace Qualor.VisualStudio.Core.Settings;

/// <summary>
/// Resolves the repository root for a Visual Studio solution directory by walking upward for
/// <c>qualor.yml</c> or <c>.git</c>, stopping below the user's home directory and filesystem root.
/// </summary>
public static class WorkspaceRootResolver
{
    private const string ConfigFileName = "qualor.yml";
    private const string GitMarkerName = ".git";

    public static string ResolveForSolution(string solutionDirectory)
    {
        return ResolveForSolution(
            solutionDirectory,
            path => File.Exists(path) || Directory.Exists(path),
            GetHomeDirectory());
    }

    public static string ResolveForSolution(string solutionDirectory, Func<string, bool> pathExists)
    {
        return ResolveForSolution(solutionDirectory, pathExists, GetHomeDirectory());
    }

    public static string ResolveForSolution(
        string solutionDirectory,
        Func<string, bool> pathExists,
        string? homeDirectory)
    {
        if (string.IsNullOrWhiteSpace(solutionDirectory))
        {
            throw new ArgumentException("Solution directory cannot be empty.", nameof(solutionDirectory));
        }

        if (pathExists is null)
        {
            throw new ArgumentNullException(nameof(pathExists));
        }

        var normalizedStart = WindowsPath.NormalizeDirectory(solutionDirectory);
        var normalizedHome = string.IsNullOrWhiteSpace(homeDirectory)
            ? null
            : WindowsPath.NormalizeDirectory(homeDirectory!);

        var current = normalizedStart;
        while (current is not null)
        {
            var parent = WindowsPath.GetParentDirectory(current);
            if (parent is null || IsSamePath(current, normalizedHome))
            {
                return normalizedStart;
            }

            if (pathExists(WindowsPath.Combine(current, ConfigFileName)) ||
                pathExists(WindowsPath.Combine(current, GitMarkerName)))
            {
                return current;
            }

            current = WindowsPath.NormalizeDirectory(parent);
        }

        return normalizedStart;
    }

    /// <summary>
    /// Returns a non-empty workspace folder display name, falling back to the workspace root
    /// (such as <c>C:\</c> for a drive root) or <c>"workspace"</c> when unavailable.
    /// </summary>
    public static string GetFolderName(string? workspaceRoot)
    {
        if (string.IsNullOrWhiteSpace(workspaceRoot))
        {
            return "workspace";
        }

        var raw = workspaceRoot!.Trim();
        var trimmed = raw.TrimEnd('\\', '/');
        if (trimmed.Length == 0)
        {
            return raw;
        }

        if (trimmed.Length == 2 && WindowsPath.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return trimmed + "\\";
        }

        var lastSep = trimmed.LastIndexOfAny(new[] { '\\', '/' });
        var name = lastSep >= 0 ? trimmed.Substring(lastSep + 1) : trimmed;
        return !string.IsNullOrEmpty(name) ? name : raw;
    }

    /// <summary>
    /// Resolves a <c>file://</c> URI to a canonical local path strictly beneath <paramref name="workspaceRoot"/>,
    /// rejecting UNC paths, device paths, non-<c>file</c> URIs, and paths outside the workspace.
    /// </summary>
    public static string? TryResolveWorkspaceFileUri(string? workspaceRoot, string? fileUri)
    {
        if (string.IsNullOrWhiteSpace(fileUri) ||
            !TryNormalizeContainmentRoot(workspaceRoot, out var normalizedRoot, out var isWindowsRoot))
        {
            return null;
        }

        if (!TryExtractSafeFilePathFromUri(fileUri!, isWindowsRoot, out var candidatePath))
        {
            return null;
        }

        return IsStrictlyBeneathRoot(candidatePath, normalizedRoot, isWindowsRoot)
            ? candidatePath
            : null;
    }

    /// <summary>
    /// Resolves a workspace folder <c>file://</c> URI to a canonical local path equal to or
    /// beneath <paramref name="workspaceRoot"/>, rejecting UNC paths and external folders.
    /// </summary>
    public static string? TryResolveWorkspaceFolderUri(string? workspaceRoot, string? folderUri)
    {
        if (string.IsNullOrWhiteSpace(folderUri) ||
            !TryNormalizeContainmentRoot(workspaceRoot, out var normalizedRoot, out var isWindowsRoot))
        {
            return null;
        }

        if (!TryExtractSafeFilePathFromUri(folderUri!, isWindowsRoot, out var candidatePath))
        {
            return null;
        }

        var comparison = isWindowsRoot ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (string.Equals(candidatePath, normalizedRoot, comparison) ||
            IsStrictlyBeneathRoot(candidatePath, normalizedRoot, isWindowsRoot))
        {
            return candidatePath;
        }

        return null;
    }

    /// <summary>
    /// Resolves an issue's local path from <paramref name="fileUri"/> (or falls back to
    /// <paramref name="relativePath"/> when <paramref name="fileUri"/> is absent), strictly
    /// enforcing non-UNC containment beneath <paramref name="workspaceRoot"/>.
    /// </summary>
    public static string? TryResolveIssueFilePath(
        string? workspaceRoot,
        string? fileUri,
        string? relativePath)
    {
        if (!string.IsNullOrWhiteSpace(fileUri))
        {
            return TryResolveWorkspaceFileUri(workspaceRoot, fileUri);
        }

        if (string.IsNullOrWhiteSpace(relativePath) ||
            !TryNormalizeContainmentRoot(workspaceRoot, out var normalizedRoot, out var isWindowsRoot))
        {
            return null;
        }

        var rawRel = relativePath!.Trim();
        if (rawRel.StartsWith(@"\\", StringComparison.Ordinal) ||
            rawRel.StartsWith("//", StringComparison.Ordinal) ||
            WindowsPath.IsDevicePath(rawRel))
        {
            return null;
        }

        var slashRel = rawRel.Replace('/', '\\');
        if (slashRel.Length >= 2 && WindowsPath.IsAsciiLetter(slashRel[0]) && slashRel[1] == ':')
        {
            return null;
        }

        var cleanRel = slashRel.TrimStart('\\');
        if (string.IsNullOrWhiteSpace(cleanRel))
        {
            return null;
        }

        var combined = isWindowsRoot
            ? WindowsPath.Combine(normalizedRoot, cleanRel)
            : Path.Combine(normalizedRoot, cleanRel.Replace('\\', '/'));

        if (!TryNormalizeContainedCandidate(combined, isWindowsRoot, out var candidatePath))
        {
            return null;
        }

        return IsStrictlyBeneathRoot(candidatePath, normalizedRoot, isWindowsRoot)
            ? candidatePath
            : null;
    }

    private static bool TryExtractSafeFilePathFromUri(
        string rawUri,
        bool isWindowsRoot,
        out string normalizedPath)
    {
        normalizedPath = string.Empty;
        var trimmed = rawUri.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals("file", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.Host) &&
            !uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (uri.IsUnc &&
            !uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string? rawPath;
        if (isWindowsRoot)
        {
            rawPath = FileUriConverter.ToPath(trimmed);
        }
        else
        {
            rawPath = uri.LocalPath;
            if (string.IsNullOrWhiteSpace(rawPath) || !rawPath.StartsWith("/", StringComparison.Ordinal))
            {
                rawPath = FileUriConverter.ToPath(trimmed);
            }
        }

        return !string.IsNullOrWhiteSpace(rawPath) &&
               TryNormalizeContainedCandidate(rawPath!, isWindowsRoot, out normalizedPath);
    }

    private static bool TryNormalizeContainmentRoot(
        string? rawRoot,
        out string normalizedRoot,
        out bool isWindowsRoot)
    {
        normalizedRoot = string.Empty;
        isWindowsRoot = true;
        if (string.IsNullOrWhiteSpace(rawRoot))
        {
            return false;
        }

        var trimmed = rawRoot!.Trim();
        if (Path.DirectorySeparatorChar == '/' &&
            trimmed.StartsWith("/", StringComparison.Ordinal) &&
            !trimmed.StartsWith("//", StringComparison.Ordinal))
        {
            isWindowsRoot = false;
            return TryNormalizeContainedCandidate(trimmed, isWindowsRoot: false, out normalizedRoot);
        }

        return TryNormalizeContainedCandidate(trimmed, isWindowsRoot: true, out normalizedRoot);
    }

    private static bool TryNormalizeContainedCandidate(
        string rawPath,
        bool isWindowsRoot,
        out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        var trimmed = rawPath.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
            trimmed.StartsWith("//", StringComparison.Ordinal) ||
            WindowsPath.IsDevicePath(trimmed))
        {
            return false;
        }

        if (isWindowsRoot)
        {
            var slashNormalized = WindowsPath.StripLongPrefix(trimmed.Replace('/', '\\'));
            if (slashNormalized.StartsWith(@"\\", StringComparison.Ordinal) ||
                WindowsPath.IsDevicePath(slashNormalized) ||
                !WindowsPath.TryNormalizeAbsoluteWindowsPath(slashNormalized, out var winNormalized) ||
                winNormalized.StartsWith(@"\\", StringComparison.Ordinal) ||
                (winNormalized.Length > 3 && winNormalized.IndexOf(':', 3) >= 0))
            {
                return false;
            }

            if (Path.DirectorySeparatorChar == '\\')
            {
                try
                {
                    var canonical = Path.GetFullPath(winNormalized);
                    if (canonical.StartsWith(@"\\", StringComparison.Ordinal))
                    {
                        return false;
                    }

                    normalizedPath = canonical;
                    return true;
                }
                catch
                {
                    return false;
                }
            }

            normalizedPath = winNormalized;
            return true;
        }

        if (Path.DirectorySeparatorChar != '/' ||
            !trimmed.StartsWith("/", StringComparison.Ordinal) ||
            trimmed.StartsWith("//", StringComparison.Ordinal) ||
            trimmed.IndexOf('\0') >= 0)
        {
            return false;
        }

        try
        {
            var posixCanonical = Path.GetFullPath(trimmed);
            if (posixCanonical.Length > 1)
            {
                posixCanonical = posixCanonical.TrimEnd('/');
            }

            normalizedPath = posixCanonical;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsStrictlyBeneathRoot(string candidatePath, string normalizedRoot, bool isWindowsRoot)
    {
        var comparison = isWindowsRoot ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string prefix;
        if (isWindowsRoot)
        {
            prefix = normalizedRoot.Length == 3 && normalizedRoot[1] == ':' && normalizedRoot[2] == '\\'
                ? normalizedRoot
                : normalizedRoot.TrimEnd('\\') + '\\';
        }
        else
        {
            prefix = normalizedRoot == "/"
                ? "/"
                : normalizedRoot.TrimEnd('/') + '/';
        }

        return candidatePath.Length > prefix.Length &&
               candidatePath.StartsWith(prefix, comparison);
    }

    private static string? GetHomeDirectory()
    {
        try
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return string.IsNullOrWhiteSpace(home) ? null : home;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static bool IsSamePath(string a, string? b)
    {
        return b is not null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }
}
