using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace Qualor.VisualStudio.Core.Lsp;

public enum CliKind
{
    Stub,
    CliPath,
    BundledJs,
    Bundled,
}

public enum ServerCommandFailureReason
{
    None,
    NoCli,
    NoRuntime,
    NotAbsolute,
    InsideWorkspace,
}

public sealed class ServerCommandInput
{
    public string ExtensionDirectory { get; set; } = string.Empty;
    public string? RuntimeDirectory { get; set; }
    public string? RuntimePath { get; set; }
    public string? NodePath { get; set; }
    public string? CliPath { get; set; }
    public string? EnginesPath { get; set; }
    public string? RulesPath { get; set; }
    public string StorageDirectory { get; set; } = string.Empty;
    public string LogFile { get; set; } = string.Empty;
    public IReadOnlyList<string> WorkspaceFolders { get; set; } = Array.Empty<string>();
    public IReadOnlyDictionary<string, string?> BaseEnvironment { get; set; } = new Dictionary<string, string?>();
    public Func<string, bool>? PathExists { get; set; }
    public string? TestStub { get; set; }
}

public sealed class ServerCommandResult
{
    public bool Ok { get; private set; }
    public ServerCommandFailureReason FailureReason { get; private set; }
    public string? ErrorMessage { get; private set; }
    public string? Command { get; private set; }
    public IReadOnlyList<string> Args { get; private set; } = Array.Empty<string>();
    public IReadOnlyDictionary<string, string> Environment { get; private set; } = new Dictionary<string, string>();
    public CliKind CliKind { get; private set; }

    public static ServerCommandResult Success(
        string command,
        IReadOnlyList<string> args,
        IReadOnlyDictionary<string, string> environment,
        CliKind cliKind) => new()
    {
        Ok = true,
        FailureReason = ServerCommandFailureReason.None,
        Command = command,
        Args = args,
        Environment = environment,
        CliKind = cliKind,
    };

    public static ServerCommandResult Failure(ServerCommandFailureReason reason, string message) => new()
    {
        Ok = false,
        FailureReason = reason,
        ErrorMessage = message,
    };
}

/// <summary>
/// Builds and validates the <c>qualor lsp --stdio</c> launch command and sanitized environment.
/// </summary>
public static class ServerCommandBuilder
{
    public const string EmptyEnginesFolderName = "no-engines";
    public const string EmptyRulesFolderName = "no-rules";

    private static readonly Regex MajorMinorRegex = new(@"^(\d+)\.(\d+)\.", RegexOptions.Compiled);

    public static ServerCommandResult Build(ServerCommandInput input)
    {
        if (input is null)
        {
            throw new ArgumentNullException(nameof(input));
        }

        var exists = input.PathExists ?? (p => File.Exists(p) || Directory.Exists(p));
        var normalizedFolders = NormalizeWorkspaceFolders(input.WorkspaceFolders);

        var validationFailure =
            ValidateOptionalPath(input.CliPath, "cliPath", "a CLI", normalizedFolders) ??
            ValidateOptionalPath(input.RuntimePath, "runtimePath", "a runtime", normalizedFolders) ??
            ValidateOptionalPath(input.NodePath, "nodePath", "Node.js", normalizedFolders) ??
            ValidateOptionalPath(input.EnginesPath, "enginesPath", "engines", normalizedFolders);

        if (validationFailure is not null)
        {
            return validationFailure;
        }

        var bundledJs = WindowsPath.Combine(input.ExtensionDirectory, "cli", "qualor.mjs");
        var bundledExe = WindowsPath.Combine(input.ExtensionDirectory, "bin", "qualor.exe");

        CliKind cliKind;
        if (!string.IsNullOrWhiteSpace(input.TestStub))
        {
            cliKind = CliKind.Stub;
        }
        else if (!string.IsNullOrWhiteSpace(input.CliPath))
        {
            cliKind = CliKind.CliPath;
        }
        else if (exists(bundledJs))
        {
            cliKind = CliKind.BundledJs;
        }
        else if (exists(bundledExe))
        {
            cliKind = CliKind.Bundled;
        }
        else
        {
            return ServerCommandResult.Failure(
                ServerCommandFailureReason.NoCli,
                "This Qualor extension has no CLI. Reinstall it, or set cliPath to a Qualor CLI.");
        }

        var effectiveRuntimeDir = !string.IsNullOrWhiteSpace(input.RuntimePath)
            ? input.RuntimePath!.Trim()
            : (!string.IsNullOrWhiteSpace(input.RuntimeDirectory) ? input.RuntimeDirectory!.Trim() : null);

        var nodePath = !string.IsNullOrWhiteSpace(input.NodePath)
            ? input.NodePath!.Trim()
            : (effectiveRuntimeDir is not null ? WindowsPath.Combine(effectiveRuntimeDir, "node.exe") : null);

        if ((cliKind == CliKind.BundledJs || cliKind == CliKind.Stub) && string.IsNullOrWhiteSpace(nodePath))
        {
            return ServerCommandResult.Failure(
                ServerCommandFailureReason.NoRuntime,
                "Qualor runtime (node.exe) is not available yet. Download the runtime or set Node Path / CLI Path in Tools -> Options -> Qualor.");
        }

        var enginesDir = ResolveSupportDir(
            explicitOverride: input.EnginesPath,
            runtimeDir: effectiveRuntimeDir,
            extensionDir: input.ExtensionDirectory,
            storageDir: input.StorageDirectory,
            subFolder: "engines",
            emptyFallbackName: EmptyEnginesFolderName,
            cliKind: cliKind,
            exists: exists);

        var rulesDir = ResolveSupportDir(
            explicitOverride: input.RulesPath,
            runtimeDir: effectiveRuntimeDir,
            extensionDir: input.ExtensionDirectory,
            storageDir: input.StorageDirectory,
            subFolder: "rules",
            emptyFallbackName: EmptyRulesFolderName,
            cliKind: cliKind,
            exists: exists);

        var lspArgs = new List<string>
        {
            "lsp",
            "--stdio",
            "--engines-dir",
            enginesDir,
            "--rules-dir",
            rulesDir,
        };

        if (!string.IsNullOrWhiteSpace(nodePath))
        {
            lspArgs.Add("--node");
            lspArgs.Add(nodePath!);
        }

        if (!string.IsNullOrWhiteSpace(input.LogFile))
        {
            lspArgs.Add("--log-file");
            lspArgs.Add(input.LogFile);
        }

        var env = BuildEnvironment(input.BaseEnvironment);
        if (cliKind == CliKind.Stub || cliKind == CliKind.BundledJs)
        {
            var script = cliKind == CliKind.Stub ? input.TestStub!.Trim() : bundledJs;
            var args = new List<string>(lspArgs.Count + 1) { script };
            args.AddRange(lspArgs);
            return ServerCommandResult.Success(nodePath!, args, env, cliKind);
        }

        var command = cliKind == CliKind.CliPath ? input.CliPath!.Trim() : bundledExe;
        return ServerCommandResult.Success(command, lspArgs, env, cliKind);
    }

    public static Dictionary<string, string> BuildEnvironment(IReadOnlyDictionary<string, string?> baseEnvironment)
    {
        var outEnv = new Dictionary<string, string>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (baseEnvironment is not null)
        {
            foreach (var pair in baseEnvironment)
            {
                if (pair.Value is null || pair.Key.StartsWith("QUALOR_", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (string.Equals(pair.Key, "ELECTRON_RUN_AS_NODE", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (seen.Add(pair.Key))
                {
                    outEnv[pair.Key] = pair.Value;
                }
            }
        }

        outEnv["QUALOR_TELEMETRY"] = "false";
        outEnv["ELECTRON_RUN_AS_NODE"] = "1";
        return outEnv;
    }

    public static string? CheckCliVersion(string? cliVersion, string extensionVersion)
    {
        var want = ExtractMajorMinor(extensionVersion);
        if (want is not null && !string.IsNullOrWhiteSpace(cliVersion))
        {
            var got = ExtractMajorMinor(cliVersion!);
            if (got is not null && string.Equals(want, got, StringComparison.Ordinal))
            {
                return null;
            }
        }

        var reported = string.IsNullOrWhiteSpace(cliVersion) ? "(no version)" : cliVersion!;
        return $"Qualor's analysis stopped: qualor.cliPath runs Qualor {reported}, and this extension ({extensionVersion}) needs {want ?? extensionVersion}.x.";
    }

    private static string? ExtractMajorMinor(string version)
    {
        if (string.IsNullOrWhiteSpace(version))
        {
            return null;
        }

        var match = MajorMinorRegex.Match(version.Trim());
        return match.Success ? $"{match.Groups[1].Value}.{match.Groups[2].Value}" : null;
    }

    private static string ResolveSupportDir(
        string? explicitOverride,
        string? runtimeDir,
        string extensionDir,
        string storageDir,
        string subFolder,
        string emptyFallbackName,
        CliKind cliKind,
        Func<string, bool> exists)
    {
        if (!string.IsNullOrWhiteSpace(explicitOverride))
        {
            return explicitOverride!.Trim();
        }

        if (runtimeDir is not null)
        {
            return WindowsPath.Combine(runtimeDir, subFolder);
        }

        var own = WindowsPath.Combine(extensionDir, subFolder);
        if (cliKind != CliKind.CliPath || exists(own))
        {
            return own;
        }

        return WindowsPath.Combine(storageDir, emptyFallbackName);
    }

    private static List<string> NormalizeWorkspaceFolders(IReadOnlyList<string> folders)
    {
        var normalized = new List<string>(folders.Count);
        foreach (var folder in folders)
        {
            if (string.IsNullOrWhiteSpace(folder))
            {
                continue;
            }

            if (WindowsPath.TryNormalizeAbsoluteWindowsPath(folder, out var norm))
            {
                normalized.Add(norm);
            }
        }

        return normalized;
    }

    private static ServerCommandResult? ValidateOptionalPath(
        string? raw,
        string settingName,
        string what,
        IReadOnlyList<string> workspaceFolders)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw!.Trim();
        if (WindowsPath.IsDevicePath(trimmed))
        {
            return ServerCommandResult.Failure(
                ServerCommandFailureReason.NotAbsolute,
                $"{settingName} must be a plain absolute path.");
        }

        if (!WindowsPath.TryNormalizeAbsoluteWindowsPath(trimmed, out var candidate))
        {
            return ServerCommandResult.Failure(
                ServerCommandFailureReason.NotAbsolute,
                $"{settingName} must be an absolute path.");
        }

        foreach (var folder in workspaceFolders)
        {
            if (IsInside(candidate, folder))
            {
                return ServerCommandResult.Failure(
                    ServerCommandFailureReason.InsideWorkspace,
                    $"{settingName} is inside the workspace; Qualor runs only {what} from outside it.");
            }
        }

        return null;
    }

    private static bool IsInside(string candidate, string folder)
    {
        if (string.Equals(candidate, folder, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var prefix = folder.EndsWith("\\", StringComparison.Ordinal) ? folder : folder + "\\";
        return candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}
