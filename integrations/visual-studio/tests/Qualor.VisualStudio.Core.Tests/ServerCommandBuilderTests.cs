using System;
using System.Collections.Generic;
using Qualor.VisualStudio.Core.Lsp;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class ServerCommandBuilderTests
{
    private static ServerCommandInput DefaultInput(Func<string, bool>? pathExists = null) => new()
    {
        ExtensionDirectory = @"C:\ext",
        RuntimeDirectory = @"C:\Users\dev\AppData\Local\Qualor\VisualStudio\runtime\0.19.0",
        StorageDirectory = @"C:\storage",
        LogFile = @"C:\logs\lsp.log",
        WorkspaceFolders = new[] { @"E:\Repo" },
        BaseEnvironment = new Dictionary<string, string?>
        {
            ["PATH"] = @"C:\Windows\System32",
            ["TEMP"] = @"C:\Temp",
        },
        PathExists = pathExists ?? (p => p.Equals(@"C:\ext\cli\qualor.mjs", StringComparison.OrdinalIgnoreCase)),
    };

    [Fact]
    public void Build_UsesBundledJsWithRuntimeNodeEnginesAndRules()
    {
        var result = ServerCommandBuilder.Build(DefaultInput());

        Assert.True(result.Ok);
        Assert.Equal(CliKind.BundledJs, result.CliKind);
        Assert.Equal(@"C:\Users\dev\AppData\Local\Qualor\VisualStudio\runtime\0.19.0\node.exe", result.Command);
        Assert.Equal(
            new[]
            {
                @"C:\ext\cli\qualor.mjs",
                "lsp",
                "--stdio",
                "--engines-dir",
                @"C:\Users\dev\AppData\Local\Qualor\VisualStudio\runtime\0.19.0\engines",
                "--rules-dir",
                @"C:\Users\dev\AppData\Local\Qualor\VisualStudio\runtime\0.19.0\rules",
                "--node",
                @"C:\Users\dev\AppData\Local\Qualor\VisualStudio\runtime\0.19.0\node.exe",
                "--log-file",
                @"C:\logs\lsp.log",
            },
            result.Args);
        Assert.Equal("false", result.Environment["QUALOR_TELEMETRY"]);
        Assert.Equal("1", result.Environment["ELECTRON_RUN_AS_NODE"]);
        Assert.Equal(@"C:\Windows\System32", result.Environment["PATH"]);
    }

    [Fact]
    public void Build_StripsAllQualorEnvVarsCaseInsensitively_AndForcesTelemetryFalse()
    {
        var input = DefaultInput();
        input.BaseEnvironment = new Dictionary<string, string?>
        {
            ["PATH"] = @"C:\bin",
            ["QUALOR_TOKEN"] = "qlr_pat_secret",
            ["qualor_url"] = "https://evil.example.com",
            ["Qualor_Telemetry"] = "true",
            ["QUALOR_LOG_LEVEL"] = "debug",
            ["EMPTY_NULL"] = null,
        };

        var result = ServerCommandBuilder.Build(input);

        Assert.True(result.Ok);
        Assert.False(result.Environment.ContainsKey("QUALOR_TOKEN"));
        Assert.False(result.Environment.ContainsKey("qualor_url"));
        Assert.False(result.Environment.ContainsKey("Qualor_Telemetry"));
        Assert.False(result.Environment.ContainsKey("QUALOR_LOG_LEVEL"));
        Assert.False(result.Environment.ContainsKey("EMPTY_NULL"));
        Assert.Equal(
            new[] { "QUALOR_TELEMETRY" },
            System.Linq.Enumerable.Where(
                result.Environment.Keys,
                k => k.StartsWith("QUALOR_", StringComparison.OrdinalIgnoreCase)));
        Assert.Equal("false", result.Environment["QUALOR_TELEMETRY"]);
        Assert.Equal("1", result.Environment["ELECTRON_RUN_AS_NODE"]);
    }

    [Fact]
    public void Build_SupportsOfflineRuntimePathAndNodePathAndEnginesPathOverrides()
    {
        var input = DefaultInput();
        input.RuntimePath = @"D:\offline\qualor-runtime";
        input.NodePath = @"D:\tools\node22\node.exe";
        input.EnginesPath = @"D:\tools\custom-engines";

        var result = ServerCommandBuilder.Build(input);

        Assert.True(result.Ok);
        Assert.Equal(CliKind.BundledJs, result.CliKind);
        Assert.Equal(@"D:\tools\node22\node.exe", result.Command);
        Assert.Equal(
            new[]
            {
                @"C:\ext\cli\qualor.mjs",
                "lsp",
                "--stdio",
                "--engines-dir",
                @"D:\tools\custom-engines",
                "--rules-dir",
                @"D:\offline\qualor-runtime\rules",
                "--node",
                @"D:\tools\node22\node.exe",
                "--log-file",
                @"C:\logs\lsp.log",
            },
            result.Args);
    }

    [Fact]
    public void Build_SupportsCliPathOverride_WithFallbackEmptyDirectories()
    {
        var input = DefaultInput(_ => false);
        input.RuntimeDirectory = null;
        input.CliPath = @"D:\bin\qualor.exe";

        var result = ServerCommandBuilder.Build(input);

        Assert.True(result.Ok);
        Assert.Equal(CliKind.CliPath, result.CliKind);
        Assert.Equal(@"D:\bin\qualor.exe", result.Command);
        Assert.Equal(
            new[]
            {
                "lsp",
                "--stdio",
                "--engines-dir",
                @"C:\storage\no-engines",
                "--rules-dir",
                @"C:\storage\no-rules",
                "--log-file",
                @"C:\logs\lsp.log",
            },
            result.Args);
        Assert.Equal("false", result.Environment["QUALOR_TELEMETRY"]);
        Assert.Equal("1", result.Environment["ELECTRON_RUN_AS_NODE"]);
    }

    [Fact]
    public void Build_FailsWhenNoCliAndNoRuntimeAvailable()
    {
        var input = DefaultInput(_ => false);
        input.RuntimeDirectory = null;

        var result = ServerCommandBuilder.Build(input);

        Assert.False(result.Ok);
        Assert.Equal(ServerCommandFailureReason.NoCli, result.FailureReason);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
    }

    [Fact]
    public void Build_FailsWhenBundledJsHasNoNodePath()
    {
        var input = DefaultInput();
        input.RuntimeDirectory = null;

        var result = ServerCommandBuilder.Build(input);

        Assert.False(result.Ok);
        Assert.Equal(ServerCommandFailureReason.NoRuntime, result.FailureReason);
    }

    [Theory]
    [InlineData("cli", "qualor.exe")]
    [InlineData("cli", @"C:relative\qualor.exe")]
    [InlineData("cli", @"\root-rel\qualor.exe")]
    [InlineData("cli", "/posix/qualor")]
    [InlineData("engines", "engines")]
    [InlineData("node", @".\node.exe")]
    [InlineData("runtime", @"..\runtime")]
    [InlineData("cli", @"\\.\C:\qualor.exe")]
    [InlineData("engines", @"\\.\C:\engines")]
    [InlineData("node", @"//./C:/node.exe")]
    [InlineData("runtime", @"\\.\pipe\qualor")]
    public void Build_RefusesRelativeAndDevicePaths_ForAllConfigurablePaths(string target, string badPath)
    {
        var input = DefaultInput();
        switch (target)
        {
            case "cli":
                input.CliPath = badPath;
                break;
            case "engines":
                input.EnginesPath = badPath;
                break;
            case "node":
                input.NodePath = badPath;
                break;
            case "runtime":
                input.RuntimePath = badPath;
                break;
        }

        var result = ServerCommandBuilder.Build(input);

        Assert.False(result.Ok);
        Assert.Equal(ServerCommandFailureReason.NotAbsolute, result.FailureReason);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
    }

    [Theory]
    [InlineData("cli", @"e:\repo\bin\qualor.exe")]
    [InlineData("cli", @"E:\Repo")]
    [InlineData("engines", @"E:\Repo\tools")]
    [InlineData("engines", @"e:/repo/tools/")]
    [InlineData("engines", @"E:\other\..\repo\x")]
    [InlineData("engines", @"\\?\E:\Repo\bin")]
    [InlineData("engines", @"\\?\e:/repo/bin")]
    [InlineData("engines", @"//?/E:/Repo/bin")]
    [InlineData("node", @"E:\REPO\node.exe")]
    [InlineData("runtime", @"\\?\e:\repo\runtime\")]
    public void Build_RefusesPathsInsideWorkspace_CaseInsensitivelyWithNormalization(string target, string insidePath)
    {
        var input = DefaultInput();
        input.WorkspaceFolders = new[] { @"E:\Repo\" };
        switch (target)
        {
            case "cli":
                input.CliPath = insidePath;
                break;
            case "engines":
                input.EnginesPath = insidePath;
                break;
            case "node":
                input.NodePath = insidePath;
                break;
            case "runtime":
                input.RuntimePath = insidePath;
                break;
        }

        var result = ServerCommandBuilder.Build(input);

        Assert.False(result.Ok);
        Assert.Equal(ServerCommandFailureReason.InsideWorkspace, result.FailureReason);
    }

    [Fact]
    public void Build_RefusesUncLongPrefixInsideUncWorkspace_AndAllowsSiblingFolders()
    {
        var uncInput = DefaultInput();
        uncInput.WorkspaceFolders = new[] { @"\\?\UNC\srv\share\workspace" };
        uncInput.EnginesPath = @"\\SRV\share\workspace\engines";
        var uncResult = ServerCommandBuilder.Build(uncInput);
        Assert.False(uncResult.Ok);
        Assert.Equal(ServerCommandFailureReason.InsideWorkspace, uncResult.FailureReason);

        var siblingInput = DefaultInput();
        siblingInput.WorkspaceFolders = new[] { @"E:\Repo" };
        siblingInput.EnginesPath = @"E:\Repo2\engines";
        siblingInput.NodePath = @"\\?\D:\Tools\node.exe";
        var siblingResult = ServerCommandBuilder.Build(siblingInput);
        Assert.True(siblingResult.Ok);
    }

    [Theory]
    [InlineData("0.19.0", "0.19.0")]
    [InlineData("0.19.4", "0.19.0")]
    [InlineData("0.19.0-rc.1", "0.19.2")]
    public void CheckCliVersion_AllowsSameMajorMinor(string cliVersion, string extensionVersion)
    {
        Assert.Null(ServerCommandBuilder.CheckCliVersion(cliVersion, extensionVersion));
    }

    [Theory]
    [InlineData("0.18.9", "0.19.0")]
    [InlineData("1.19.0", "0.19.0")]
    [InlineData("dev", "0.19.0")]
    [InlineData("", "0.19.0")]
    [InlineData(null, "0.19.0")]
    public void CheckCliVersion_RefusesMismatchedOrMissingVersion(string? cliVersion, string extensionVersion)
    {
        var error = ServerCommandBuilder.CheckCliVersion(cliVersion, extensionVersion);

        Assert.NotNull(error);
        Assert.Contains(extensionVersion, error);
        Assert.Contains(string.IsNullOrWhiteSpace(cliVersion) ? "(no version)" : cliVersion!, error);
    }
}
