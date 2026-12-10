using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Settings;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class SettingsAndRootTests : IDisposable
{
    private readonly List<string> _tempDirs = new();

    public void Dispose()
    {
        foreach (var dir in _tempDirs)
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    private string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "qualor-vs-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        _tempDirs.Add(dir);
        return dir;
    }

    [Fact]
    public void QualorUserSettings_DefaultsMatchContract()
    {
        var settings = new QualorUserSettings();
        Assert.False(settings.SecurityRulesWhileTyping);
        Assert.True(settings.LocalAnalysis.Qualor);
        Assert.True(settings.LocalAnalysis.Quality);
        Assert.True(settings.LocalAnalysis.Sonarjs);
        Assert.True(settings.LocalAnalysis.Gitleaks);
        Assert.True(settings.LocalAnalysis.Ruff);
        Assert.True(settings.LocalAnalysis.Pmd);
        Assert.True(settings.LocalAnalysis.Staticcheck);
        Assert.True(settings.LocalAnalysis.Govet);
    }

    [Fact]
    public void WorkspaceRootResolver_FindsNearestGitOrQualorYml_AndFallsBackToSolutionDir()
    {
        var slnDir = @"D:\work\repo\src\App";
        var markers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        Assert.Equal(slnDir, WorkspaceRootResolver.ResolveForSolution(slnDir, markers.Contains, @"C:\Users\dev"));

        markers.Add(@"D:\work\repo\.git");
        Assert.Equal(@"D:\work\repo", WorkspaceRootResolver.ResolveForSolution(slnDir, markers.Contains, @"C:\Users\dev"));

        markers.Add(@"D:\work\repo\src\qualor.yml");
        Assert.Equal(@"D:\work\repo\src", WorkspaceRootResolver.ResolveForSolution(slnDir, markers.Contains, @"C:\Users\dev"));

        Assert.Equal(@"D:\work\repo", WorkspaceRootResolver.ResolveForSolution(@"D:\work\repo\", markers.Contains, @"C:\Users\dev"));
    }

    [Fact]
    public void WorkspaceRootResolver_NeverResolvesFilesystemRootOrHomeDirectory()
    {
        var home = @"C:\Users\dev";
        var appDir = @"C:\Users\dev\projects\app";
        var markers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Users\dev\.git",
            @"C:\Users\dev\qualor.yml",
            @"C:\.git",
        };

        Assert.Equal(appDir, WorkspaceRootResolver.ResolveForSolution(appDir, markers.Contains, home));
        Assert.Equal(@"D:\isolated\app", WorkspaceRootResolver.ResolveForSolution(@"D:\isolated\app", markers.Contains, home));
    }

    [Fact]
    public void WorkspaceRootResolver_TryResolveIssueFilePath_EnforcesContainmentAndRejectsUncAndTraversal()
    {
        const string root = @"C:\work\repo";

        // Valid file:// URI strictly beneath workspace root (including relative .. collapsing inside root).
        Assert.Equal(
            @"c:\work\repo\src\App.cs",
            WorkspaceRootResolver.TryResolveIssueFilePath(root, "file:///c:/work/repo/src/App.cs", null),
            StringComparer.OrdinalIgnoreCase);
        Assert.Equal(
            @"c:\work\repo\Program.cs",
            WorkspaceRootResolver.TryResolveIssueFilePath(root, "file:///c:/work/repo/src/../Program.cs", null),
            StringComparer.OrdinalIgnoreCase);
        Assert.Equal(
            @"c:\work\repo\Program.cs",
            WorkspaceRootResolver.TryResolveIssueFilePath(root, "file://localhost/c:/work/repo/Program.cs", null),
            StringComparer.OrdinalIgnoreCase);

        // UNC, extended UNC, sibling prefix, traversal outside root, outside drive, and workspace root itself must be rejected.
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, "file://attacker/share/App.cs", "src/App.cs"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, "file:///?/UNC/attacker/share/App.cs", "src/App.cs"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, "file:///c:/work/repo2/App.cs", "src/App.cs"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, "file:///c:/Windows/System32/drivers/etc/hosts", "src/App.cs"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, "file:///c:/work/repo/sub/../../outside/App.cs", "src/App.cs"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, "file:///c:/work/repo", null));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(@"\\server\share\repo", "file://server/share/repo/App.cs", null));

        // Relative path fallback when URI is absent (including drive root C:\).
        Assert.Equal(
            @"C:\work\repo\src\App.cs",
            WorkspaceRootResolver.TryResolveIssueFilePath(root, null, "src/App.cs"),
            StringComparer.OrdinalIgnoreCase);
        Assert.Equal(
            @"C:\src\App.cs",
            WorkspaceRootResolver.TryResolveIssueFilePath(@"C:\", null, "src/App.cs"),
            StringComparer.OrdinalIgnoreCase);
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, null, @"..\outside\App.cs"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, null, @"C:\Windows\win.ini"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, null, @"\\attacker\share\App.cs"));
        Assert.Null(WorkspaceRootResolver.TryResolveIssueFilePath(root, null, "//attacker/share/App.cs"));

        // Drive-root folder name helper never returns empty string.
        Assert.Equal("repo", WorkspaceRootResolver.GetFolderName(@"C:\work\repo"));
        Assert.Equal("repo", WorkspaceRootResolver.GetFolderName(@"C:\work\repo\"));
        Assert.Equal(@"C:\", WorkspaceRootResolver.GetFolderName(@"C:\"));

        // Workspace folder URI resolver accepts equal/sub-folder URIs and rejects UNC or external folders.
        Assert.Equal(
            @"c:\work\repo",
            WorkspaceRootResolver.TryResolveWorkspaceFolderUri(root, "file:///c:/work/repo"),
            StringComparer.OrdinalIgnoreCase);
        Assert.Null(WorkspaceRootResolver.TryResolveWorkspaceFolderUri(root, "file://attacker/share"));
        Assert.Null(WorkspaceRootResolver.TryResolveWorkspaceFolderUri(root, "file:///c:/other"));
    }

    [Fact]
    public void WorkspaceSettingsReader_ReadsValidJson_AndNeverThrowsOnMissingOrMalformed()
    {
        var dir = CreateTempDir();
        var missing = WorkspaceSettingsReader.Read(dir);
        Assert.Null(missing.ServerUrl);
        Assert.Null(missing.ProjectKey);

        File.WriteAllText(Path.Combine(dir, ".qualor-vs.json"), "{ invalid json");
        var malformed = WorkspaceSettingsReader.Read(dir);
        Assert.Null(malformed.ServerUrl);
        Assert.Null(malformed.ProjectKey);

        File.WriteAllText(Path.Combine(dir, ".qualor-vs.json"), "[]");
        var nonObject = WorkspaceSettingsReader.Read(dir);
        Assert.Null(nonObject.ServerUrl);

        File.WriteAllText(
            Path.Combine(dir, ".qualor-vs.json"),
            "{\"serverUrl\":\"https://team.qualor.example/\",\"projectKey\":\"my-proj\"}");
        var valid = WorkspaceSettingsReader.Read(dir);
        Assert.Equal("https://team.qualor.example/", valid.ServerUrl);
        Assert.Equal("my-proj", valid.ProjectKey);

        File.WriteAllText(
            Path.Combine(dir, ".qualor-vs.json"),
            "{\"serverUrl\":123,\"projectKey\":\"  \"}");
        var wrongTypes = WorkspaceSettingsReader.Read(dir);
        Assert.Null(wrongTypes.ServerUrl);
        Assert.Null(wrongTypes.ProjectKey);
    }

    [Theory]
    [InlineData(" https://Q.Example.com/ ", "https://q.example.com")]
    [InlineData("https://q.example.com:443/qualor//", "https://q.example.com/qualor")]
    [InlineData("http://127.0.0.1:9000", "http://127.0.0.1:9000")]
    [InlineData("http://localhost:9000/", "http://localhost:9000")]
    [InlineData("http://[::1]:9000/", "http://[::1]:9000")]
    public void ServerUrlNormalizer_NormalizesValidUrls(string raw, string expected)
    {
        Assert.Equal(expected, ServerUrlNormalizer.Normalize(raw));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("q.example.com")]
    [InlineData("ftp://q.example.com")]
    [InlineData("http://q.example.com")]
    [InlineData("http://10.0.0.5:9000")]
    [InlineData("https://u:p@q.example.com")]
    [InlineData("https://q.example.com/?a=1")]
    [InlineData("https://q.example.com/#x")]
    [InlineData("javascript:alert(1)")]
    public void ServerUrlNormalizer_RejectsInvalidOrNonHttpsNonLoopbackUrls(string? raw)
    {
        Assert.Null(ServerUrlNormalizer.Normalize(raw));
    }

    [Fact]
    public void ServerUrlNormalizer_OriginExtractsSchemeHostPort()
    {
        Assert.Equal("https://q.example.com:8443", ServerUrlNormalizer.Origin("https://q.example.com:8443/qualor"));
        Assert.Equal("http://127.0.0.1:9000", ServerUrlNormalizer.Origin("http://127.0.0.1:9000/sub"));
    }

    [Fact]
    public void ServerConfirmations_TracksNormalizedOriginsCaseInsensitively()
    {
        var confirmations = new ServerConfirmations();
        Assert.True(confirmations.Add("https://Q.Example.com:8443/qualor/"));
        Assert.False(confirmations.Add("https://q.example.com:8443/other"));
        Assert.False(confirmations.Add("http://insecure.example.com"));

        Assert.True(confirmations.IsConfirmed("https://q.example.com:8443"));
        Assert.True(confirmations.IsConfirmed("https://Q.EXAMPLE.COM:8443/path"));
        Assert.Single(confirmations.Origins);
    }

    [Fact]
    public async Task ServerConfirmations_IsThreadSafeUnderConcurrentReadsAndWrites()
    {
        var confirmations = new ServerConfirmations();
        var tasks = new List<Task>();
        for (var i = 0; i < 8; i++)
        {
            var workerId = i;
            tasks.Add(Task.Run(() =>
            {
                for (var j = 0; j < 100; j++)
                {
                    var url = $"https://server-{workerId}-{j % 10}.qualor.example/path";
                    confirmations.Add(url);
                    _ = confirmations.IsConfirmed(url);
                    _ = confirmations.Origins;
                    if (j % 7 == 0)
                    {
                        confirmations.Remove(url);
                    }
                }
            }));
        }

        await Task.WhenAll(tasks);
        Assert.True(confirmations.Origins.Count >= 0);
    }

    [Fact]
    public void EffectiveServerResolver_AppliesDecision2B_TrustModel()
    {
        const string userA = "https://a.example.com";
        const string wsB = "https://b.example.com/qualor";
        const string wsBOrigin = "https://b.example.com";

        var none = EffectiveServerResolver.Resolve(null, null, Array.Empty<string>());
        Assert.False(none.IsReady);
        Assert.False(none.NeedsConfirmation);
        Assert.Null(none.Url);
        Assert.Null(none.Problem);

        var userOnly = EffectiveServerResolver.Resolve(" https://A.Example.com/ ", null, Array.Empty<string>());
        Assert.True(userOnly.IsReady);
        Assert.False(userOnly.NeedsConfirmation);
        Assert.Equal(userA, userOnly.Url);
        Assert.Equal(userA, userOnly.Origin);
        Assert.Equal(EffectiveServerSource.User, userOnly.Source);

        var sameAsUser = EffectiveServerResolver.Resolve(userA, "https://A.example.com/", Array.Empty<string>());
        Assert.True(sameAsUser.IsReady);
        Assert.False(sameAsUser.NeedsConfirmation);
        Assert.Equal(userA, sameAsUser.Url);

        var unconfirmedWs = EffectiveServerResolver.Resolve(userA, wsB, Array.Empty<string>());
        Assert.False(unconfirmedWs.IsReady);
        Assert.True(unconfirmedWs.NeedsConfirmation);
        Assert.Equal(wsBOrigin, unconfirmedWs.Origin);
        Assert.Equal(wsB, unconfirmedWs.Url);
        Assert.Equal(EffectiveServerSource.Workspace, unconfirmedWs.Source);

        var confirmedWs = EffectiveServerResolver.Resolve(userA, wsB, new[] { "https://B.Example.com" });
        Assert.True(confirmedWs.IsReady);
        Assert.False(confirmedWs.NeedsConfirmation);
        Assert.Equal(wsBOrigin, confirmedWs.Origin);
        Assert.Equal(wsB, confirmedWs.Url);
        Assert.Equal(EffectiveServerSource.Workspace, confirmedWs.Source);

        var invalidWs = EffectiveServerResolver.Resolve(userA, "http://remote.example.com", new[] { "http://remote.example.com" });
        Assert.False(invalidWs.IsReady);
        Assert.False(invalidWs.NeedsConfirmation);
        Assert.Null(invalidWs.Url);
        Assert.NotNull(invalidWs.Problem);
    }
}
