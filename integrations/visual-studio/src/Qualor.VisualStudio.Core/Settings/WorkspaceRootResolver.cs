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
