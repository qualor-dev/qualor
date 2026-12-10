using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Runtime;
using Qualor.VisualStudio.Core.State;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class StateAndAiFixTests
{
    private static QualorBinding SampleBinding(
        string state = "connected",
        string? serverUrl = "https://review.qualor.dev",
        string? serverVersion = "0.19.0",
        bool includeProject = true,
        bool includeBranch = true,
        string branchSource = "branch",
        string? lastAnalysisAt = null,
        bool aiAvailable = false,
        GateStatus? gate = null,
        string? message = null) => new()
    {
        FolderUri = "file:///c:/repo",
        State = state,
        ServerUrl = serverUrl,
        ServerVersion = serverVersion,
        Project = includeProject ? new ProjectRef { Id = "p1", Key = "app", Name = "My App" } : null,
        Branch = includeBranch ? new BranchRef { Id = "b1", Name = "main", Source = branchSource } : null,
        LastAnalysisAt = lastAnalysisAt,
        AiAvailable = aiAvailable,
        Gate = gate,
        Message = message,
    };

    [Fact]
    public void StatusBarModel_CoversAllGatesAndBindingStatesIncludingDownloadingRuntime()
    {
        var model = new StatusBarModel();

        var downloading = model.Update(new StatusBarInput
        {
            Gate = QualorClientGate.DownloadingRuntime,
            RuntimeProgress = new RuntimeDownloadProgress(45, 100, RuntimeDownloadStage.Downloading),
        });
        Assert.Equal(StatusBarIcon.Downloading, downloading.Icon);
        Assert.Contains("downloading runtime", downloading.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("45%", downloading.Text);
        Assert.Equal("qualor.showOutput", downloading.Command);

        var verifying = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.DownloadingRuntime,
            RuntimeProgress = new RuntimeDownloadProgress(100, 100, RuntimeDownloadStage.Verifying),
        });
        Assert.Contains("verifying", verifying.Text, StringComparison.OrdinalIgnoreCase);

        var downloadFailed = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.RuntimeDownloadFailed,
            RuntimeError = "Checksum mismatch",
        });
        Assert.Equal(StatusBarIcon.Error, downloadFailed.Icon);
        Assert.Equal("Checksum mismatch", downloadFailed.Tooltip);
        Assert.Equal("qualor.retryRuntime", downloadFailed.Command);

        var unavailable = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.Unavailable,
            StopReason = "No CLI here.",
        });
        Assert.Equal(StatusBarIcon.CircleSlash, unavailable.Icon);
        Assert.Equal("No CLI here.", unavailable.Tooltip);
        Assert.Equal("qualor.showOutput", unavailable.Command);

        var starting = StatusBarModel.Compute(new StatusBarInput { Gate = QualorClientGate.Starting });
        Assert.Equal(StatusBarIcon.Loading, starting.Icon);
        Assert.Equal("qualor.showOutput", starting.Command);

        var stopped = StatusBarModel.Compute(new StatusBarInput { Gate = QualorClientGate.Stopped });
        Assert.Equal(StatusBarIcon.Error, stopped.Icon);
        Assert.Contains("Click to restart", stopped.Tooltip);
        Assert.Equal("qualor.refresh", stopped.Command);

        var untrusted = StatusBarModel.Compute(new StatusBarInput { Gate = QualorClientGate.Untrusted });
        Assert.Equal(StatusBarIcon.Shield, untrusted.Icon);
        Assert.Equal("Qualor: local only", untrusted.Text);

        var unconfirmed = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.Unconfirmed,
            ServerHost = "team.qualor.dev",
        });
        Assert.Equal(StatusBarIcon.Warning, unconfirmed.Icon);
        Assert.Equal("Qualor: confirm server", unconfirmed.Text);
        Assert.Contains("team.qualor.dev", unconfirmed.Tooltip);
        Assert.Equal("qualor.signIn", unconfirmed.Command);

        var noFolder = StatusBarModel.Compute(new StatusBarInput { Gate = QualorClientGate.NoFolder });
        Assert.Equal("Qualor: local only", noFolder.Text);
        Assert.Null(noFolder.Command);

        var local = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.None,
            Binding = SampleBinding(state: "local", serverUrl: null),
        });
        Assert.Equal("Qualor: local only", local.Text);
        Assert.Equal("qualor.signIn", local.Command);

        var signedOut = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.None,
            Binding = SampleBinding(state: "signedOut"),
            ServerHost = "review.qualor.dev",
        });
        Assert.Equal(StatusBarIcon.Account, signedOut.Icon);
        Assert.Equal("Qualor: sign in", signedOut.Text);
        Assert.Contains("review.qualor.dev", signedOut.Tooltip);

        var connected = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.None,
            Binding = SampleBinding(branchSource: "mainFallback", message: "Using main."),
            ServerHost = "review.qualor.dev",
        });
        Assert.Equal(StatusBarIcon.Check, connected.Icon);
        Assert.Equal("Qualor: app \u00B7 main (showing main)", connected.Text);
        Assert.Contains("review.qualor.dev \u00B7 My App \u00B7 main", connected.Tooltip);
        Assert.Contains("Using main.", connected.Tooltip);
        Assert.Equal("qualor.selectProject", connected.Command);

        var limited = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.None,
            Binding = SampleBinding(state: "limited"),
        });
        Assert.Equal(StatusBarIcon.Warning, limited.Icon);
        Assert.Equal("Qualor: limited", limited.Text);

        var noProjectErr = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.None,
            Binding = SampleBinding(state: "error", message: "No project on https://review.qualor.dev is bound to this folder"),
        });
        Assert.Equal("qualor.selectProject", noProjectErr.Command);

        var reachErr = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.None,
            Binding = SampleBinding(state: "error", message: "Timed out."),
        });
        Assert.Equal("Timed out.", reachErr.Tooltip);
        Assert.Equal("qualor.showOutput", reachErr.Command);
    }

    [Fact]
    public void ConnectionViewModel_FormatsConnectedStateWelcomeStatesAndLinks()
    {
        var vm = new ConnectionViewModel();
        var binding = SampleBinding(
            branchSource: "mainFallback",
            lastAnalysisAt: "2026-12-10T10:00:00Z",
            gate: new GateStatus { Status = "failed", Failed = new List<string> { "0 critical issues" } },
            message: "Showing main branch");

        vm.Update(
            QualorClientGate.None,
            binding,
            serverHost: "review.qualor.dev",
            formatDate: iso => $"<{iso}>");

        Assert.Equal(ConnectionWelcomeKind.None, vm.Welcome);
        Assert.True(vm.IsBound);
        Assert.Equal("review.qualor.dev \u00B7 0.19.0", vm.ServerDisplay);
        Assert.Equal("My App (app)", vm.ProjectDisplay);
        Assert.Equal("main \u00B7 showing main", vm.BranchDisplay);
        Assert.True(vm.IsMainFallback);
        Assert.Equal("<2026-12-10T10:00:00Z>", vm.LastAnalysisDisplay);
        Assert.Equal("Failed", vm.GateStatusLabel);
        Assert.Single(vm.FailedConditions);

        var branchLink = vm.GetOpenInQualorTarget(issues: false);
        Assert.True(branchLink.HasUrl);
        Assert.Equal("https://review.qualor.dev/projects/p1?branch=b1", branchLink.Url);

        var issuesLink = vm.GetOpenInQualorTarget(issues: true);
        Assert.Equal("https://review.qualor.dev/projects/p1/issues?branch=b1", issuesLink.Url);

        vm.Update(
            QualorClientGate.DownloadingRuntime,
            null,
            runtimeProgress: new RuntimeDownloadProgress(50, 200, RuntimeDownloadStage.Downloading));
        Assert.Equal(ConnectionWelcomeKind.DownloadingRuntime, vm.Welcome);
        Assert.True(vm.ShowRuntimeBanner);
        Assert.Equal(25d, vm.RuntimeDownloadPercent);
        Assert.False(vm.IsBound);

        vm.Update(QualorClientGate.RuntimeDownloadFailed, null, runtimeError: "SHA-256 mismatch");
        Assert.Equal(ConnectionWelcomeKind.RuntimeDownloadFailed, vm.Welcome);
        Assert.True(vm.CanRetryRuntimeDownload);
        Assert.Contains("SHA-256 mismatch", vm.RuntimeBannerText);
    }

    [Fact]
    public async Task IssuesViewModel_SupportsFileAndSeverityGroupingAndNewCodeOnlyToggle()
    {
        var requests = new List<BranchIssuesParams>();
        var vm = new IssuesViewModel((p, _) =>
        {
            requests.Add(p);
            if (p.Group is null)
            {
                return Task.FromResult(new BranchIssuesResult
                {
                    Ok = true,
                    Kind = "groups",
                    BranchId = "b1",
                    Total = p.NewCodeOnly ? 1 : 3,
                    Groups = p.GroupBy == "file"
                        ? new List<BranchIssueGroup> { new() { Key = "src/App.cs", Count = p.NewCodeOnly ? 1 : 2 } }
                        : new List<BranchIssueGroup> { new() { Key = "high", Count = p.NewCodeOnly ? 1 : 3 } },
                    Rest = p.NewCodeOnly ? 0 : 1,
                });
            }

            return Task.FromResult(new BranchIssuesResult
            {
                Ok = true,
                Kind = "issues",
                BranchId = "b1",
                Issues = new List<BranchIssue>
                {
                    new()
                    {
                        Id = "i1",
                        RuleKey = "qualor:cwe-89",
                        Engine = "qualor",
                        Severity = "high",
                        Message = "SQL  injection\nhere",
                        Path = "src/App.cs",
                        StartLine = 14,
                        StartColumn = 5,
                        EndLine = 14,
                        EndColumn = 20,
                        Uri = "file:///c:/repo/src/App.cs",
                    },
                },
                Truncated = false,
            });
        });

        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", SampleBinding(aiAvailable: true));

        Assert.Equal(IssuesWelcomeKind.None, vm.Welcome);
        Assert.Equal(2, vm.Groups.Count); // 1 file group + 1 rest link
        Assert.Equal("App.cs", vm.Groups[0].Label);
        Assert.Equal("src \u00B7 2", vm.Groups[0].Description);
        Assert.Equal("1 more issue in other files", vm.Groups[1].Label);
        Assert.Equal("3 open issues on main", vm.Badge?.Tooltip);

        var fileChildren = await vm.ExpandGroupAsync("src/App.cs");
        Assert.Single(fileChildren);
        Assert.Equal("SQL injection here", fileChildren[0].Label);
        Assert.Equal("L14 \u00B7 qualor:cwe-89", fileChildren[0].Description);
        Assert.True(fileChildren[0].AiAvailable);

        await vm.SetGroupByAsync(IssuesGroupBy.Severity);
        Assert.Equal("High", vm.Groups[0].Label);
        Assert.Equal("3", vm.Groups[0].Description);
        var sevChildren = await vm.ExpandGroupAsync("high");
        Assert.Equal("src/App.cs:14", sevChildren[0].Description);

        await vm.SetNewCodeOnlyAsync(true);
        Assert.True(vm.NewCodeOnly);
        Assert.Equal("1 open issue in new code on main", vm.Badge?.Tooltip);
        Assert.Contains(requests, r => r.GroupBy == "severity" && r.NewCodeOnly);
    }

    [Fact]
    public void LocalChecksViewModel_IsHiddenUntilSkippedOrBlocked_UnlessShowAllEnabled()
    {
        var vm = new LocalChecksViewModel();
        var healthy = new List<EngineStatus>
        {
            new() { Engine = "qualor", State = "ran", LastFile = "Program.cs", DurationMs = 15 },
            new() { Engine = "ruff", State = "idle" },
            new() { Engine = "pmd", State = "off" },
        };

        vm.Update(QualorClientGate.None, healthy);
        Assert.False(vm.ShowAll);
        Assert.False(vm.IsVisible);
        Assert.Empty(vm.Rows);

        vm.SetShowAll(true);
        Assert.True(vm.IsVisible);
        Assert.Equal(3, vm.Rows.Count);
        Assert.Equal("Qualor security rules", vm.Rows[0].Label);
        Assert.Equal("Program.cs \u00B7 15 ms", vm.Rows[0].Description);
        Assert.Equal("not used yet", vm.Rows[1].Description);
        Assert.Equal("off in settings", vm.Rows[2].Description);

        vm.SetShowAll(false);
        Assert.False(vm.IsVisible);

        var withProblems = new List<EngineStatus>(healthy)
        {
            new() { Engine = "gitleaks", State = "skipped", Reason = "Needs a trusted workspace." },
            new() { Engine = "sonarjs", State = "blocked", Reason = "Windows blocked it." },
        };
        vm.Update(QualorClientGate.None, withProblems);
        Assert.True(vm.IsVisible);
        Assert.Equal(2, vm.Rows.Count);
        Assert.Equal("Gitleaks (secrets)", vm.Rows[0].Label);
        Assert.Equal("skipped", vm.Rows[0].State);
        Assert.Equal("sonarjs (JavaScript, TypeScript)", vm.Rows[1].Label);
        Assert.Equal("blocked", vm.Rows[1].State);
    }

    [Fact]
    public void DiagnosticStore_And_BindingStore_TrackThreadSafeStateAndEvents()
    {
        var diagStore = new DiagnosticStore();
        var changed = new List<string?>();
        diagStore.DiagnosticsChanged += (_, e) => changed.Add(e.DocumentUri);

        diagStore.SetDiagnostics("file:///c:/repo/Program.cs", new[]
        {
            new LspDiagnostic
            {
                Range = new LspRange(new LspPosition(4, 0), new LspPosition(6, 5)),
                Code = "qualor:cwe-89",
                Message = "SQLi",
            },
        });

        Assert.Equal(1, diagStore.TotalCount);
        Assert.Single(diagStore.GetDiagnostics("file:///C:/repo/Program.cs"));
        Assert.Single(diagStore.GetDiagnosticsAtLine("file:///c:/repo/Program.cs", 5));
        Assert.Empty(diagStore.GetDiagnosticsAtLine("file:///c:/repo/Program.cs", 7));
        diagStore.Clear("file:///c:/repo/Program.cs");
        Assert.Equal(0, diagStore.TotalCount);
        Assert.Equal(2, changed.Count);

        var bindingStore = new BindingStore();
        bindingStore.SetBinding(SampleBinding());
        bindingStore.SetEngines(new EnginesParams
        {
            FolderUri = "file:///C:/repo/",
            Engines = new List<EngineStatus> { new() { Engine = "qualor", State = "idle" } },
        });

        Assert.NotNull(bindingStore.GetBinding("file:///c:/repo"));
        Assert.Single(bindingStore.GetEngines("file:///c:/repo")!);
        bindingStore.Prune(Array.Empty<string>());
        Assert.Null(bindingStore.GetBinding("file:///c:/repo"));
        Assert.Null(bindingStore.GetEngines("file:///c:/repo"));
    }

    [Fact]
    public void AiFixPatcher_AppliesExactCrlfAndLfMatches_AndRefusesDriftedOrOutOfRangeLines()
    {
        var lfLines = new[]
        {
            "void Run(string sql) {",
            "    var cmd = sql;",
            "    Exec(cmd);",
            "}",
        };
        var crlfLines = new[]
        {
            "void Run(string sql) {\r",
            "    var cmd = sql;\r",
            "    Exec(cmd);\r",
            "}",
        };
        var fix = new AiFix
        {
            StartLine = 2,
            EndLine = 3,
            Original = new List<string> { "    var cmd = sql;", "    Exec(cmd);" },
            Replacement = new List<string> { "    ExecParam(sql);" },
        };

        var lfResult = AiFixPatcher.TryBuildReplacement(lfLines, fix);
        Assert.True(lfResult.Ok);
        Assert.Equal(1, lfResult.ZeroBasedStartLine);
        Assert.Equal(2, lfResult.OriginalLineCount);
        Assert.Equal("    ExecParam(sql);", lfResult.GetReplacementText("\n"));
        Assert.Equal("void Run(string sql) {\n    ExecParam(sql);\n}", lfResult.ApplyToText("void Run(string sql) {\n    var cmd = sql;\n    Exec(cmd);\n}"));

        var crlfResult = AiFixPatcher.TryBuildReplacement(crlfLines, fix);
        Assert.True(crlfResult.Ok);
        Assert.Equal(
            "void Run(string sql) {\r\n    ExecParam(sql);\r\n}\r\n",
            crlfResult.ApplyToText("void Run(string sql) {\r\n    var cmd = sql;\r\n    Exec(cmd);\r\n}\r\n"));

        // Drifted line content: must refuse.
        var driftedContent = new[]
        {
            "void Run(string sql) {",
            "    var cmd = sql.Trim();",
            "    Exec(cmd);",
            "}",
        };
        Assert.False(AiFixPatcher.TryBuildReplacement(driftedContent, fix).Ok);

        // Shifted lines (line inserted above): StartLine..EndLine drifted, must refuse.
        var shiftedLines = new[]
        {
            "// inserted line",
            "void Run(string sql) {",
            "    var cmd = sql;",
            "    Exec(cmd);",
            "}",
        };
        Assert.False(AiFixPatcher.TryBuildReplacement(shiftedLines, fix).Ok);

        // Out-of-range lines: must refuse.
        var outOfRangeFix = new AiFix
        {
            StartLine = 4,
            EndLine = 5,
            Original = new List<string> { "}", "extra" },
            Replacement = new List<string> { "}" },
        };
        Assert.False(AiFixPatcher.TryBuildReplacement(lfLines, outOfRangeFix).Ok);

        var zeroStartFix = new AiFix
        {
            StartLine = 0,
            EndLine = 1,
            Original = new List<string> { "a", "b" },
            Replacement = new List<string> { "c" },
        };
        Assert.False(AiFixPatcher.TryBuildReplacement(lfLines, zeroStartFix).Ok);

        var emptyOriginalFix = new AiFix
        {
            StartLine = 1,
            EndLine = 1,
            Original = new List<string>(),
            Replacement = new List<string> { "x" },
        };
        Assert.False(AiFixPatcher.TryBuildReplacement(lfLines, emptyOriginalFix).Ok);

        var mismatchedSpanFix = new AiFix
        {
            StartLine = 1,
            EndLine = 3,
            Original = new List<string> { "void Run(string sql) {" },
            Replacement = new List<string> { "void Run() {" },
        };
        Assert.False(AiFixPatcher.TryBuildReplacement(lfLines, mismatchedSpanFix).Ok);

        var deleteLinesFix = new AiFix
        {
            StartLine = 2,
            EndLine = 2,
            Original = new List<string> { "    var cmd = sql;" },
            Replacement = new List<string>(),
        };
        var deleteResult = AiFixPatcher.TryBuildReplacement(lfLines, deleteLinesFix);
        Assert.True(deleteResult.Ok);
        Assert.Equal(
            "void Run(string sql) {\n    Exec(cmd);\n}",
            deleteResult.ApplyToText("void Run(string sql) {\n    var cmd = sql;\n    Exec(cmd);\n}"));
    }

    [Fact]
    public async Task IssuesViewModel_HandlesEmptyTruncatedWelcomeAndDiagnosticData()
    {
        var vm = new IssuesViewModel((p, _) =>
        {
            if (p.Group is null)
            {
                return Task.FromResult(new BranchIssuesResult
                {
                    Ok = true,
                    Kind = "groups",
                    BranchId = "b1",
                    Total = p.NewCodeOnly ? 0 : 10,
                    Groups = p.NewCodeOnly
                        ? new List<BranchIssueGroup>()
                        : new List<BranchIssueGroup> { new() { Key = "high", Count = 10 } },
                    Rest = 0,
                });
            }

            return Task.FromResult(new BranchIssuesResult
            {
                Ok = true,
                Kind = "issues",
                BranchId = "b1",
                Issues = new List<BranchIssue>
                {
                    new()
                    {
                        Id = "i-trivy",
                        RuleKey = "CVE-2026-0001",
                        Engine = "trivy",
                        Severity = "high",
                        Message = "Vuln",
                        Path = "package.json",
                    },
                },
                Truncated = true,
            });
        });

        await vm.UpdateContextAsync(QualorClientGate.Starting, null, null);
        Assert.Equal(IssuesWelcomeKind.Starting, vm.Welcome);

        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", SampleBinding(state: "signedOut"));
        Assert.Equal(IssuesWelcomeKind.SignIn, vm.Welcome);

        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", SampleBinding(includeBranch: false));
        Assert.Equal(IssuesWelcomeKind.NoBranch, vm.Welcome);

        await vm.SetGroupByAsync(IssuesGroupBy.Severity);
        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", SampleBinding(aiAvailable: true));
        var rows = await vm.ExpandGroupAsync("high");
        Assert.Single(rows);
        Assert.Equal("issue.trivy.ai", rows[0].ContextValue);
        Assert.True(vm.Groups[0].IsTruncated);
        Assert.Equal("Showing the first 1 of 10", vm.Groups[0].TruncatedNotice);

        var data = IssuesViewModel.BuildDiagnosticData(rows[0].Issue, "file:///c:/repo");
        Assert.NotNull(data);
        Assert.Equal("server", data!.Origin);
        Assert.Equal("i-trivy", data.IssueId);
        Assert.Equal("https://review.qualor.dev/projects/p1/issues/i-trivy", IssuesViewModel.BuildIssueUrl("https://review.qualor.dev/", "p1", "i-trivy"));

        await vm.SetNewCodeOnlyAsync(true);
        Assert.Single(vm.Groups);
        Assert.True(vm.Groups[0].IsEmptyNotice);
        Assert.Equal("No open issues in new code on this branch.", vm.Groups[0].Label);
        Assert.Null(vm.Badge);
    }

    [Fact]
    public void ConnectionViewModel_And_LocalChecksViewModel_CoverRemainingWelcomeAndGateBranches()
    {
        var conn = new ConnectionViewModel();
        conn.Update(QualorClientGate.Untrusted, null);
        Assert.Equal(ConnectionWelcomeKind.Trust, conn.Welcome);

        conn.Update(QualorClientGate.Unconfirmed, null, serverHost: "team.qualor.dev");
        Assert.Equal(ConnectionWelcomeKind.Confirm, conn.Welcome);

        conn.Update(
            QualorClientGate.None,
            SampleBinding(state: "error", includeProject: false, includeBranch: false, message: "No route"),
            serverHost: "review.qualor.dev");
        Assert.Equal(2, conn.Rows.Count);
        Assert.Equal("Show Output", conn.Rows[1].Label);
        Assert.Equal("Sign in to a Qualor server first.", conn.GetOpenInQualorTarget().InfoMessage);

        conn.Update(QualorClientGate.None, SampleBinding(includeBranch: false, gate: new GateStatus { Status = "passed" }));
        Assert.Equal("Passed", conn.GateStatusLabel);
        Assert.Equal("No analysis of this branch yet.", conn.GetOpenInQualorTarget().InfoMessage);

        var local = new LocalChecksViewModel();
        local.Update(QualorClientGate.Stopped, null);
        Assert.True(local.IsVisible);
        Assert.Single(local.Rows);
        Assert.Equal("Qualor's analysis is not running.", local.Rows[0].Label);

        local.Update(QualorClientGate.Starting, null);
        Assert.False(local.IsVisible);
        local.SetShowAll(true);
        Assert.True(local.IsVisible);
        Assert.Equal("Qualor is starting\u2026", local.Rows[0].Label);

        local.Update(QualorClientGate.None, null);
        Assert.Equal("Local checks start with the first file you open.", local.Rows[0].Label);
    }

    [Fact]
    public async Task IssuesViewModel_ConcurrentExpandGroupAsync_DeduplicatesAndIsThreadSafe()
    {
        var fetchCalls = 0;
        var releaseFetch = new TaskCompletionSource<BranchIssuesResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var vm = new IssuesViewModel(async (p, _) =>
        {
            if (p.Group is null)
            {
                return new BranchIssuesResult
                {
                    Ok = true,
                    Kind = "groups",
                    BranchId = "b1",
                    Total = 1,
                    Groups = new List<BranchIssueGroup> { new() { Key = "src/App.cs", Count = 1 } },
                    Rest = 0,
                };
            }

            Interlocked.Increment(ref fetchCalls);
            return await releaseFetch.Task.ConfigureAwait(false);
        });

        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", SampleBinding());

        var callers = new List<Task<IReadOnlyList<IssueRowItem>>>();
        for (var i = 0; i < 16; i++)
        {
            callers.Add(Task.Run(() => vm.ExpandGroupAsync("src/App.cs")));
        }

        // Wait briefly for concurrent callers to coalesce on the single in-flight fetch.
        var deadline = DateTime.UtcNow.AddSeconds(2);
        while (Volatile.Read(ref fetchCalls) == 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }

        releaseFetch.SetResult(new BranchIssuesResult
        {
            Ok = true,
            Kind = "issues",
            BranchId = "b1",
            Issues = new List<BranchIssue>
            {
                new() { Id = "i1", RuleKey = "r1", Engine = "qualor", Severity = "high", Message = "Msg", Path = "src/App.cs" },
            },
            Truncated = false,
        });

        var results = await Task.WhenAll(callers);
        Assert.Equal(1, fetchCalls);
        foreach (var rows in results)
        {
            Assert.Single(rows);
            Assert.Equal("i1", rows[0].Issue.Id);
        }

        Assert.True(vm.Groups[0].IsLoaded);
        Assert.Single(vm.Groups[0].Children);
    }

    [Fact]
    public async Task IssuesViewModel_NotConnected_RetriesImmediatelyWhenNewerBindingArrivesMidRequest()
    {
        var initialBinding = SampleBinding();
        var newerBinding = SampleBinding(); // Different reference, same scope key!
        var firstRequestStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstRequest = new TaskCompletionSource<BranchIssuesResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var rootCalls = 0;

        var vm = new IssuesViewModel(async (p, _) =>
        {
            var call = Interlocked.Increment(ref rootCalls);
            if (call == 1)
            {
                firstRequestStarted.TrySetResult(true);
                return await releaseFirstRequest.Task.ConfigureAwait(false);
            }

            return new BranchIssuesResult
            {
                Ok = true,
                Kind = "groups",
                BranchId = "b1",
                Total = 2,
                Groups = new List<BranchIssueGroup> { new() { Key = "src/Fixed.cs", Count = 2 } },
                Rest = 0,
            };
        });

        var firstSync = vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", initialBinding);
        await firstRequestStarted.Task;

        // Simulate a newer binding arriving with the same scope key while call 1 is in flight.
        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", newerBinding);

        // Now resolve call 1 with NOT_CONNECTED; it must immediately retry for newerBinding without needing another UpdateContextAsync.
        releaseFirstRequest.SetResult(new BranchIssuesResult
        {
            Ok = false,
            Status = 0,
            Code = "NOT_CONNECTED",
            Title = "Not connected",
        });

        await firstSync;

        Assert.Equal(2, rootCalls);
        Assert.Null(vm.ErrorMessage);
        Assert.Single(vm.Groups);
        Assert.Equal("Fixed.cs", vm.Groups[0].Label);
    }

    [Fact]
    public async Task IssuesViewModel_BranchIdMismatch_ResetsIsLoadingAndNotifiesListeners()
    {
        var vm = new IssuesViewModel((_, _) => Task.FromResult(new BranchIssuesResult
        {
            Ok = true,
            Kind = "groups",
            BranchId = "stale-branch",
            Total = 1,
            Groups = new List<BranchIssueGroup> { new() { Key = "src/A.cs", Count = 1 } },
            Rest = 0,
        }));

        var changedAfterLoadStart = 0;
        var sawLoading = false;
        vm.Changed += (_, _) =>
        {
            if (vm.IsLoading)
            {
                sawLoading = true;
            }
            else if (sawLoading)
            {
                changedAfterLoadStart++;
            }
        };

        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", SampleBinding());

        Assert.True(sawLoading);
        Assert.False(vm.IsLoading);
        Assert.True(changedAfterLoadStart >= 1);
        Assert.Empty(vm.Groups);
    }

    [Fact]
    public async Task IssuesViewModel_RefreshWithSameScopeKey_ClearsStalePendingGroupsAndRecovers()
    {
        var groupFetchCount = 0;
        var rootFetchCount = 0;
        var staleGroupGate = new TaskCompletionSource<BranchIssuesResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var staleGroupStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var refreshRootsGate = new TaskCompletionSource<BranchIssuesResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var refreshRootsStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var freshGroupGate = new TaskCompletionSource<BranchIssuesResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var freshGroupStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var vm = new IssuesViewModel(async (p, _) =>
        {
            if (p.Group is null)
            {
                var call = Interlocked.Increment(ref rootFetchCount);
                if (call == 1)
                {
                    return new BranchIssuesResult
                    {
                        Ok = true,
                        Kind = "groups",
                        BranchId = "b1",
                        Total = 1,
                        Groups = new List<BranchIssueGroup> { new() { Key = "src/App.cs", Count = 1 } },
                        Rest = 0,
                    };
                }

                refreshRootsStarted.TrySetResult(true);
                return await refreshRootsGate.Task.ConfigureAwait(false);
            }

            var groupCall = Interlocked.Increment(ref groupFetchCount);
            if (groupCall == 1)
            {
                staleGroupStarted.TrySetResult(true);
                return await staleGroupGate.Task.ConfigureAwait(false);
            }

            freshGroupStarted.TrySetResult(true);
            return await freshGroupGate.Task.ConfigureAwait(false);
        });

        await vm.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", SampleBinding());

        // Start expanding src/App.cs on the initial scope and hold it in flight.
        var staleExpandTask = vm.ExpandGroupAsync("src/App.cs");
        await staleGroupStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // Trigger force refresh with the EXACT SAME scope key while the group fetch is still pending.
        var refreshTask = vm.RefreshAsync();
        await refreshRootsStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // While roots refresh is still running, expanding src/App.cs again must start a fresh fetch (not join staleExpandTask!).
        var freshExpandTask = vm.ExpandGroupAsync("src/App.cs");
        var startedWinner = await Task.WhenAny(freshGroupStarted.Task, Task.Delay(TimeSpan.FromSeconds(2)));
        Assert.Same(freshGroupStarted.Task, startedWinner);
        Assert.Equal(2, groupFetchCount);

        // Complete the old-scope fetch first; its finally must NOT remove freshExpandTask's pending entry.
        staleGroupGate.SetResult(new BranchIssuesResult
        {
            Ok = true,
            Kind = "issues",
            BranchId = "b1",
            Issues = new List<BranchIssue>
            {
                new() { Id = "stale", RuleKey = "r1", Engine = "qualor", Severity = "low", Message = "Stale", Path = "src/App.cs" },
            },
        });
        var staleRows = await staleExpandTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Empty(staleRows);

        // Verify a third caller still deduplicates onto the active fresh fetch rather than launching a 3rd fetch.
        var joinedFreshTask = vm.ExpandGroupAsync("src/App.cs");

        freshGroupGate.SetResult(new BranchIssuesResult
        {
            Ok = true,
            Kind = "issues",
            BranchId = "b1",
            Issues = new List<BranchIssue>
            {
                new() { Id = "fresh", RuleKey = "r1", Engine = "qualor", Severity = "high", Message = "Fresh", Path = "src/App.cs" },
            },
        });
        refreshRootsGate.SetResult(new BranchIssuesResult
        {
            Ok = true,
            Kind = "groups",
            BranchId = "b1",
            Total = 1,
            Groups = new List<BranchIssueGroup> { new() { Key = "src/App.cs", Count = 1 } },
            Rest = 0,
        });

        var freshRows = await freshExpandTask.WaitAsync(TimeSpan.FromSeconds(5));
        var joinedRows = await joinedFreshTask.WaitAsync(TimeSpan.FromSeconds(5));
        await refreshTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(2, groupFetchCount);
        Assert.Single(freshRows);
        Assert.Equal("fresh", freshRows[0].Issue.Id);
        Assert.Single(joinedRows);
        Assert.Equal("fresh", joinedRows[0].Issue.Id);
    }

    [Fact]
    public void RuntimeReadyAndCheckingStages_DoNotRenderAsDownloading100Percent()
    {
        var readyProgress = new RuntimeDownloadProgress(150_000_000, 150_000_000, RuntimeDownloadStage.Ready);
        var checkingProgress = new RuntimeDownloadProgress(0, 150_000_000, RuntimeDownloadStage.Checking);

        var conn = new ConnectionViewModel();
        conn.Update(QualorClientGate.DownloadingRuntime, binding: null, runtimeProgress: checkingProgress);
        Assert.Equal("Checking Qualor runtime\u2026", conn.RuntimeBannerText);

        conn.Update(QualorClientGate.DownloadingRuntime, binding: null, runtimeProgress: readyProgress);
        Assert.DoesNotContain("Downloading", conn.RuntimeBannerText ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        var status = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.DownloadingRuntime,
            RuntimeProgress = readyProgress,
        });
        Assert.DoesNotContain("downloading", status.Text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(StatusBarIcon.Loading, status.Icon);
    }

    [Fact]
    public void ConnectionViewModel_HidesSignInButtonWhenBound_AndShowsItWhenSignedOutOrLocal()
    {
        var conn = new ConnectionViewModel();
        Assert.True(conn.ShowSignInButton);

        conn.Update(QualorClientGate.None, SampleBinding(state: "local", serverUrl: null));
        Assert.True(conn.ShowSignInButton);
        Assert.True(conn.CanSignIn);

        conn.Update(QualorClientGate.None, SampleBinding(state: "signedOut"));
        Assert.True(conn.ShowSignInButton);
        Assert.True(conn.CanSignIn);

        conn.Update(QualorClientGate.None, SampleBinding(state: "connected"));
        Assert.False(conn.ShowSignInButton);

        conn.Update(QualorClientGate.None, SampleBinding(state: "limited"));
        Assert.False(conn.ShowSignInButton);

        conn.Update(QualorClientGate.None, SampleBinding(state: "error", message: "Cannot reach server."));
        Assert.True(conn.ShowSignInButton);
        Assert.True(conn.CanSignIn);

        conn.Update(QualorClientGate.DownloadingRuntime, null);
        Assert.True(conn.ShowSignInButton);
        Assert.False(conn.CanSignIn);
    }

    [Fact]
    public void IssueNavigationHelper_ComputesClampedEditorSelectionRanges()
    {
        var lines = new[]
        {
            "const a = 1;",
            "    const query = \"SELECT \" + userId;",
            "    run(query);",
            "   ",
        };

        int GetLen(int line) => lines[line].Length;
        string GetText(int line) => lines[line];

        // Exact single-line span: 1-based inclusive columns -> 0-based start, 0-based exclusive end.
        var exact = IssueNavigationHelper.ComputeSelection(
            new BranchIssue { StartLine = 2, StartColumn = 11, EndLine = 2, EndColumn = 15 },
            lines.Length,
            GetLen,
            GetText);
        Assert.NotNull(exact);
        Assert.Equal(new EditorSelectionRange(1, 10, 1, 15), exact!.Value);
        Assert.True(exact.Value.IsNonEmpty);

        // Multi-line span clamped safely past end of file / end of line.
        var multi = IssueNavigationHelper.ComputeSelection(
            new BranchIssue { StartLine = 2, StartColumn = 5, EndLine = 99, EndColumn = 500 },
            lines.Length,
            GetLen,
            GetText);
        Assert.NotNull(multi);
        Assert.Equal(new EditorSelectionRange(1, 4, 3, 3), multi!.Value);

        // Missing EndLine / EndColumn highlights code on the line (skipping leading whitespace when StartColumn absent).
        var lineOnly = IssueNavigationHelper.ComputeSelection(
            new BranchIssue { StartLine = 2, StartColumn = null, EndLine = null, EndColumn = null },
            lines.Length,
            GetLen,
            GetText);
        Assert.NotNull(lineOnly);
        Assert.Equal(new EditorSelectionRange(1, 4, 1, lines[1].Length), lineOnly!.Value);

        // Zero-width / collapsed columns expand to remaining non-empty line text so selection is visible.
        var collapsed = IssueNavigationHelper.ComputeSelection(
            new BranchIssue { StartLine = 1, StartColumn = 7, EndLine = 1, EndColumn = 6 },
            lines.Length,
            GetLen,
            GetText);
        Assert.NotNull(collapsed);
        Assert.Equal(new EditorSelectionRange(0, 6, 0, lines[0].Length), collapsed!.Value);

        // Whitespace-only line still produces a non-empty span over the line.
        var blankLine = IssueNavigationHelper.ComputeSelection(
            new BranchIssue { StartLine = 4 },
            lines.Length,
            GetLen,
            GetText);
        Assert.NotNull(blankLine);
        Assert.Equal(new EditorSelectionRange(3, 0, 3, 3), blankLine!.Value);

        // Missing or invalid StartLine / empty document returns null.
        Assert.Null(IssueNavigationHelper.ComputeSelection(new BranchIssue { StartLine = null }, lines.Length, GetLen, GetText));
        Assert.Null(IssueNavigationHelper.ComputeSelection(new BranchIssue { StartLine = 0 }, lines.Length, GetLen, GetText));
        Assert.Null(IssueNavigationHelper.ComputeSelection(new BranchIssue { StartLine = 1 }, 0, GetLen, GetText));
    }

    [Fact]
    public void ProjectPickerMemory_RemembersLocalOnlyAndDismissedCandidateSets()
    {
        var candidates = new[]
        {
            new ProjectRef { Id = "p-2", Key = "b", Name = "Beta" },
            new ProjectRef { Id = "p-1", Key = "a", Name = "Alpha" },
        };

        // Nothing stored -> prompt user.
        var fresh = ProjectPickerMemory.ResolveStored(null, null, candidates);
        Assert.Equal(StoredProjectResolutionKind.PromptUser, fresh.Kind);
        Assert.Null(fresh.ProjectId);

        // Remembered project id in candidates -> return without prompting.
        var remembered = ProjectPickerMemory.ResolveStored("p-2", null, candidates);
        Assert.Equal(StoredProjectResolutionKind.RememberedProject, remembered.Kind);
        Assert.Equal("p-2", remembered.ProjectId);

        // Remembered project id no longer in candidates -> prompt again.
        var stale = ProjectPickerMemory.ResolveStored("p-deleted", null, candidates);
        Assert.Equal(StoredProjectResolutionKind.PromptUser, stale.Kind);

        // Explicit local-only choice -> skip prompt even when new candidates appear later.
        var localOnly = ProjectPickerMemory.ResolveStored(ProjectPickerMemory.LocalOnlySentinel, null, candidates);
        Assert.Equal(StoredProjectResolutionKind.SkipPromptLocalOnly, localOnly.Kind);
        Assert.Null(localOnly.ProjectId);

        // Dismissed for the exact candidate set (independent of candidate order) -> skip prompt.
        var sig = ProjectPickerMemory.SerializeCandidateSignature(candidates);
        var reordered = new[]
        {
            new ProjectRef { Id = "p-1", Key = "a", Name = "Alpha" },
            new ProjectRef { Id = "p-2", Key = "b", Name = "Beta" },
        };
        Assert.Equal(sig, ProjectPickerMemory.SerializeCandidateSignature(reordered));
        var dismissedSame = ProjectPickerMemory.ResolveStored(null, sig, reordered);
        Assert.Equal(StoredProjectResolutionKind.SkipPromptLocalOnly, dismissedSame.Kind);

        // New candidate added after Cancel -> prompt again.
        var expanded = new[]
        {
            new ProjectRef { Id = "p-1", Key = "a", Name = "Alpha" },
            new ProjectRef { Id = "p-2", Key = "b", Name = "Beta" },
            new ProjectRef { Id = "p-3", Key = "c", Name = "Gamma" },
        };
        var dismissedExpanded = ProjectPickerMemory.ResolveStored(null, sig, expanded);
        Assert.Equal(StoredProjectResolutionKind.PromptUser, dismissedExpanded.Kind);

        // Empty candidates -> skip prompt.
        var empty = ProjectPickerMemory.ResolveStored(null, null, Array.Empty<ProjectRef>());
        Assert.Equal(StoredProjectResolutionKind.SkipPromptLocalOnly, empty.Kind);

        // Choice helpers carry the intended kind and project id.
        var selected = SelectProjectChoice.Selected("p-1");
        Assert.Equal(SelectProjectChoiceKind.Selected, selected.Kind);
        Assert.Equal("p-1", selected.ProjectId);
        Assert.Equal(SelectProjectChoiceKind.LocalOnly, SelectProjectChoice.LocalOnly().Kind);
        Assert.Equal(SelectProjectChoiceKind.Cancelled, SelectProjectChoice.Cancelled().Kind);
    }

    [Fact]
    public async Task UnboundProjectBinding_RendersCalmLocalOnlyStateAcrossConnectionIssuesAndStatusBar()
    {
        var unbound = SampleBinding(
            state: "error",
            message: "No project on https://review.qualor.dev is bound to this folder");
        unbound.Project = null;
        unbound.Branch = null;

        var conn = new ConnectionViewModel();
        conn.Update(QualorClientGate.None, unbound);
        Assert.False(conn.IsBound);
        Assert.True(conn.IsUnboundProject);
        Assert.False(conn.ShowSignInButton);
        Assert.True(conn.CanSelectProject);
        Assert.Equal("None (local checks only)", conn.ProjectDisplay);
        Assert.Null(conn.Message);
        Assert.DoesNotContain(conn.Rows, r => r.Command == "qualor.showOutput");
        Assert.Contains(conn.Rows, r => r.Id == "connection.project" && r.Command == "qualor.selectProject");

        var issues = new IssuesViewModel((_, _) => Task.FromResult(new BranchIssuesResult { Ok = true }));
        await issues.UpdateContextAsync(QualorClientGate.None, "file:///c:/repo", unbound);
        Assert.Equal(IssuesWelcomeKind.NoProject, issues.Welcome);

        var status = StatusBarModel.Compute(new StatusBarInput
        {
            Gate = QualorClientGate.None,
            Binding = unbound,
        });
        Assert.Equal("Qualor: local only", status.Text);
        Assert.Equal("qualor.selectProject", status.Command);
        Assert.Equal(StatusBarIcon.CircleOutline, status.Icon);
    }

    [Fact]
    public async Task IssuesViewModel_ShowsLocalDiagnosticsWhenUnbound_AndPrependsLocalOnlyWhenConnected()
    {
        var store = new DiagnosticStore();
        var folderUri = "file:///c:/repo";
        var docUri = "file:///c:/repo/src/App.cs";

        var serverCalls = 0;
        var vm = new IssuesViewModel(
            (req, _) =>
            {
                serverCalls++;
                if (req.Group is null)
                {
                    return Task.FromResult(new BranchIssuesResult
                    {
                        Ok = true,
                        Kind = "groups",
                        BranchId = "b1",
                        Total = 1,
                        Rest = 0,
                        Groups = new List<BranchIssueGroup>
                        {
                            new() { Key = "src/Server.cs", Count = 1 },
                        },
                    });
                }

                return Task.FromResult(new BranchIssuesResult
                {
                    Ok = true,
                    Kind = "issues",
                    BranchId = "b1",
                    Issues = new List<BranchIssue>
                    {
                        new()
                        {
                            Id = "srv-1",
                            RuleKey = "qualor:csharp/sql-injection",
                            Engine = "qualor",
                            Severity = "high",
                            Message = "SQL injection",
                            Path = "src/Server.cs",
                            StartLine = 10,
                        },
                    },
                });
            },
            store);

        // 1. Unbound project with NO local diagnostics -> NoProject welcome, no groups.
        var unbound = SampleBinding(
            state: "error",
            message: "No project on https://review.qualor.dev is bound to this folder");
        unbound.Project = null;
        unbound.Branch = null;
        await vm.UpdateContextAsync(QualorClientGate.None, folderUri, unbound);
        Assert.Equal(IssuesWelcomeKind.NoProject, vm.Welcome);
        Assert.Empty(vm.Groups);
        Assert.Null(vm.Badge);

        // 2. Local diagnostics arrive while unbound -> welcome clears, grouped by file with IsLocal=true.
        store.SetDiagnostics(docUri, new[]
        {
            new LspDiagnostic
            {
                Range = new LspRange(new LspPosition(12, 4), new LspPosition(12, 14)),
                Severity = 2,
                Code = "qualor:csharp/new-guid-empty",
                Source = "Qualor",
                Message = "new Guid() is empty",
                Data = JObject.FromObject(new QualorDiagnosticData
                {
                    RuleKey = "qualor:csharp/new-guid-empty",
                    Engine = "quality",
                    Origin = "local",
                    FolderUri = folderUri,
                }),
            },
            new LspDiagnostic
            {
                Range = new LspRange(new LspPosition(14, 4), new LspPosition(14, 30)),
                Severity = 3,
                Code = "qualor:csharp/weak-hash",
                Source = "Qualor",
                Message = "Weak hash MD5",
                Data = JObject.FromObject(new QualorDiagnosticData
                {
                    RuleKey = "qualor:csharp/weak-hash",
                    Engine = "qualor",
                    Origin = "local",
                    FolderUri = folderUri,
                }),
            },
        });

        Assert.Equal(IssuesWelcomeKind.None, vm.Welcome);
        Assert.Equal(2, vm.TotalCount);
        Assert.Equal(2, vm.Badge?.Count);
        Assert.Single(vm.Groups);
        Assert.Equal("App.cs", vm.Groups[0].Label);
        Assert.True(vm.Groups[0].IsLoaded);
        Assert.Equal(2, vm.Groups[0].Children.Count);
        Assert.All(vm.Groups[0].Children, r =>
        {
            Assert.True(r.IsLocal);
            Assert.Equal("issue.local", r.ContextValue);
            Assert.Equal(docUri, r.Issue.Uri);
        });
        Assert.Equal(13, vm.Groups[0].Children[0].Issue.StartLine);
        Assert.Equal(5, vm.Groups[0].Children[0].Issue.StartColumn);
        Assert.Equal(14, vm.Groups[0].Children[0].Issue.EndColumn);

        // 3. Group by severity while unbound -> Medium and Low groups, no server calls.
        await vm.SetGroupByAsync(IssuesGroupBy.Severity);
        Assert.Equal(0, serverCalls);
        Assert.Equal(2, vm.Groups.Count);
        Assert.Equal("Medium", vm.Groups[0].Label);
        Assert.Equal("Low", vm.Groups[1].Label);

        // 4. Connected mode: add a 'both' diagnostic alongside 'local' -> only 'local' appears in Local (open files),
        //    prepended above the server group without duplicating 'both'.
        store.SetDiagnostics(docUri, new[]
        {
            new LspDiagnostic
            {
                Range = new LspRange(new LspPosition(12, 4), new LspPosition(12, 14)),
                Severity = 2,
                Code = "qualor:csharp/new-guid-empty",
                Source = "Qualor",
                Message = "new Guid() is empty",
                Data = JObject.FromObject(new QualorDiagnosticData
                {
                    RuleKey = "qualor:csharp/new-guid-empty",
                    Engine = "quality",
                    Origin = "local",
                    FolderUri = folderUri,
                }),
            },
            new LspDiagnostic
            {
                Range = new LspRange(new LspPosition(9, 0), new LspPosition(9, 10)),
                Severity = 1,
                Code = "qualor:csharp/sql-injection",
                Source = "Qualor",
                Message = "Already on server",
                Data = JObject.FromObject(new QualorDiagnosticData
                {
                    RuleKey = "qualor:csharp/sql-injection",
                    Engine = "qualor",
                    Origin = "both",
                    IssueId = "srv-1",
                    FolderUri = folderUri,
                }),
            },
        });

        await vm.SetGroupByAsync(IssuesGroupBy.File);
        await vm.UpdateContextAsync(QualorClientGate.None, folderUri, SampleBinding(state: "connected"));
        Assert.Equal(2, vm.Groups.Count);
        Assert.Equal(IssuesViewModel.LocalGroupKey, vm.Groups[0].Key);
        Assert.Equal("Local (open files)", vm.Groups[0].Label);
        Assert.Single(vm.Groups[0].Children);
        Assert.Equal("qualor:csharp/new-guid-empty", vm.Groups[0].Children[0].Issue.RuleKey);
        Assert.Equal("src/Server.cs", vm.Groups[1].Key);
        Assert.Equal(2, vm.TotalCount);
        Assert.Equal(2, vm.Badge?.Count);

        // Expanding the already-loaded local group returns its rows without calling the server.
        var callsBeforeExpand = serverCalls;
        var expandedLocal = await vm.ExpandGroupAsync(IssuesViewModel.LocalGroupKey);
        Assert.Single(expandedLocal);
        Assert.Equal(callsBeforeExpand, serverCalls);

        // 5. Clearing diagnostics removes the Local (open files) group live without re-fetching server.
        store.Clear(docUri);
        Assert.Single(vm.Groups);
        Assert.Equal("src/Server.cs", vm.Groups[0].Key);
        Assert.Equal(1, vm.TotalCount);
        Assert.Equal(callsBeforeExpand, serverCalls);
    }
}
