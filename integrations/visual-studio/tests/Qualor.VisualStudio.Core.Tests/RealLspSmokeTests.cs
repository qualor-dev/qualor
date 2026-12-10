using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class RealLspSmokeTests : IDisposable
{
    private readonly List<string> _tempDirs = new();

    public void Dispose()
    {
        foreach (var dir in _tempDirs)
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    Directory.Delete(dir, recursive: true);
                }
            }
            catch
            {
                // Best-effort temp cleanup.
            }
        }
    }

    private string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        _tempDirs.Add(dir);
        return dir;
    }

    [Fact]
    public async Task QualorLsp_RealProcess_HandshakeConfigurationEnginesPullAndCleanShutdown()
    {
        var qualorMjs = FindRepoQualorMjs();
        var nodeExe = FindNodeOnPath();
        Assert.True(File.Exists(qualorMjs), $"Missing built CLI bundle at {qualorMjs}");
        Assert.False(string.IsNullOrWhiteSpace(nodeExe), "node executable not found on PATH");

        var workspaceDir = CreateTempDir("qualor-vs-smoke-ws-");
        var supportDir = CreateTempDir("qualor-vs-smoke-sup-");
        var emptyEnginesDir = Path.Combine(supportDir, ServerCommandBuilder.EmptyEnginesFolderName);
        var emptyRulesDir = Path.Combine(supportDir, ServerCommandBuilder.EmptyRulesFolderName);
        Directory.CreateDirectory(emptyEnginesDir);
        Directory.CreateDirectory(emptyRulesDir);
        var logFile = Path.Combine(supportDir, "lsp.log");

        var sampleCsPath = Path.Combine(workspaceDir, "Program.cs");
        const string sampleCode = "using System;\nnamespace Smoke { public static class Program { public static void Main() { Console.WriteLine(\"ok\"); } } }\n";
        File.WriteAllText(sampleCsPath, sampleCode);

        var folderUri = ToFileUri(workspaceDir);
        var fileUri = ToFileUri(sampleCsPath);

        var configCalls = 0;
        var configRequested = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondConfigRequested = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var enginesArrived = new TaskCompletionSource<EnginesParams>(TaskCreationOptions.RunContinuationsAsynchronously);
        var bindingArrived = new TaskCompletionSource<QualorBinding>(TaskCreationOptions.RunContinuationsAsynchronously);
        var refreshArrived = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var logs = new List<string>();
        var logger = new RedactingLogger(logs.Add);

        var env = ServerCommandBuilder.BuildEnvironment(GetCurrentEnvironment());
        // Verify QUALOR_* stripping and explicit telemetry=false even if ambient vars existed.
        Assert.Equal("false", env["QUALOR_TELEMETRY"]);

        var options = new QualorLspClientOptions
        {
            Command = nodeExe!,
            Arguments = new[]
            {
                qualorMjs,
                "lsp",
                "--stdio",
                "--engines-dir",
                emptyEnginesDir,
                "--rules-dir",
                emptyRulesDir,
                "--log-file",
                logFile,
            },
            Environment = env,
            WorkingDirectory = Path.GetDirectoryName(qualorMjs),
            WorkspaceFolders = new[]
            {
                new WorkspaceFolder { Uri = folderUri, Name = Path.GetFileName(workspaceDir) },
            },
            ClientName = "Visual Studio",
            ClientVersion = "0.19.0",
            UriScheme = "vs",
            Logger = logger,
            SettingsProvider = scopeUri =>
            {
                if (Interlocked.Increment(ref configCalls) == 1)
                {
                    configRequested.TrySetResult(scopeUri);
                }
                else
                {
                    secondConfigRequested.TrySetResult(scopeUri);
                }

                return new QualorLspSettings();
            },
        };

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var client = new QualorLspClient(options);
        var diagnosticStore = new DiagnosticStore();
        using var coordinator = new DiagnosticPullCoordinator(client, diagnosticStore, logger);

        client.EnginesReceived += (_, p) => enginesArrived.TrySetResult(p);
        client.BindingReceived += (_, b) => bindingArrived.TrySetResult(b);
        client.DiagnosticsRefreshRequested += (_, _) => refreshArrived.TrySetResult(true);

        var initResult = await client.StartAsync(cts.Token);
        Assert.NotNull(initResult);
        Assert.Equal("qualor", initResult.ServerInfo?.Name);
        Assert.False(string.IsNullOrWhiteSpace(initResult.ServerInfo?.Version));

        var childPid = client.ProcessId;
        Assert.NotNull(childPid);

        // Wait for workspace/configuration, qualor/engines, qualor/binding, and workspace/diagnostic/refresh handshake.
        var configScope = await WaitWithTimeout(configRequested.Task, cts.Token, "workspace/configuration");
        Assert.Equal(folderUri, configScope);

        var engines = await WaitWithTimeout(enginesArrived.Task, cts.Token, "qualor/engines");
        Assert.Equal(folderUri, engines.FolderUri);
        Assert.Equal(8, engines.Engines.Count);

        var binding = await WaitWithTimeout(bindingArrived.Task, cts.Token, "qualor/binding");
        Assert.Equal("local", binding.State);

        Assert.True(await WaitWithTimeout(refreshArrived.Task, cts.Token, "workspace/diagnostic/refresh"));

        // Open sample .cs file and perform real textDocument/diagnostic pull via DiagnosticPullCoordinator.
        await client.DidOpenAsync(fileUri, "csharp", 1, sampleCode, cts.Token);
        await coordinator.NotifyOpenedAsync(fileUri, cts.Token);

        Assert.NotNull(coordinator.GetPreviousResultId(fileUri));
        Assert.Empty(diagnosticStore.GetDiagnostics(fileUri));

        // Verify incremental change + save + configuration change + codeAction round-trips cleanly against real qualor lsp.
        const string updatedCode = sampleCode + "// edited\n";
        await client.DidChangeAsync(fileUri, 2, updatedCode, cts.Token);
        await coordinator.NotifyChangedAsync(fileUri, cts.Token);
        await client.DidSaveAsync(fileUri, cts.Token);
        await coordinator.NotifySavedAsync(fileUri, cts.Token);

        await client.ChangeConfigurationAsync(cts.Token);
        Assert.Equal(folderUri, await WaitWithTimeout(secondConfigRequested.Task, cts.Token, "second workspace/configuration"));

        var actions = await client.CodeActionsAsync(
            fileUri,
            new LspRange(new LspPosition(0, 0), new LspPosition(0, 5)),
            Array.Empty<LspDiagnostic>(),
            cts.Token);
        Assert.Empty(actions);

        await client.DidCloseAsync(fileUri, cts.Token);
        coordinator.NotifyClosed(fileUri);

        var exitCode = await client.ShutdownAsync(cts.Token);
        Assert.Equal(0, exitCode);
        Assert.False(client.IsRunning);

        // Ensure the child process has genuinely exited (zero lingering node process).
        if (childPid.HasValue)
        {
            Assert.True(HasProcessExited(childPid.Value), $"Child node process {childPid.Value} still running after shutdown.");
        }
    }

    [Fact]
    public void QualorLspClient_SanitizeEnvironment_And_FromServerCommand_EnforceSecurityBoundaries()
    {
        var input = new Dictionary<string, string>
        {
            ["PATH"] = "/usr/bin",
            ["QUALOR_TOKEN"] = "qlr_pat_secret",
            ["qualor_server"] = "https://evil.example.com",
            ["QUALOR_TELEMETRY"] = "true",
            ["ELECTRON_RUN_AS_NODE"] = "0",
        };

        var sanitized = QualorLspClient.SanitizeEnvironment(input);
        Assert.False(sanitized.ContainsKey("QUALOR_TOKEN"));
        Assert.False(sanitized.ContainsKey("qualor_server"));
        Assert.Equal("false", sanitized["QUALOR_TELEMETRY"]);
        Assert.Equal("1", sanitized["ELECTRON_RUN_AS_NODE"]);
        Assert.Equal("/usr/bin", sanitized["PATH"]);

        var cmd = ServerCommandResult.Success(
            @"C:\runtime\node.exe",
            new[] { @"C:\ext\cli\qualor.mjs", "lsp", "--stdio" },
            sanitized,
            CliKind.BundledJs);
        var opts = QualorLspClientOptions.FromServerCommand(cmd, clientVersion: "0.19.0");
        Assert.Equal(@"C:\runtime\node.exe", opts.Command);
        Assert.Equal("Visual Studio", opts.ClientName);
        Assert.Equal("vs", opts.UriScheme);
        Assert.Equal("0.19.0", opts.ClientVersion);

        var failedCmd = ServerCommandResult.Failure(ServerCommandFailureReason.NoRuntime, "missing runtime");
        Assert.Throws<InvalidOperationException>(() => QualorLspClientOptions.FromServerCommand(failedCmd));
    }

    [Fact]
    public async Task QualorLspClient_HandlesCustomRequestsNotificationsLogRedactionAndWireServerCancelledRetry()
    {
        var nodeExe = FindNodeOnPath();
        Assert.False(string.IsNullOrWhiteSpace(nodeExe), "node executable not found on PATH");

        var dir = CreateTempDir("qualor-vs-wire-");
        var stubPath = Path.Combine(dir, "wire-stub.mjs");
        File.WriteAllText(stubPath, @"
let pending = Buffer.alloc(0);
let pullCount = 0;
let sawToken = false;
let sawRefresh = false;

function send(obj) {
  const body = JSON.stringify(obj);
  process.stdout.write('Content-Length: ' + Buffer.byteLength(body, 'utf8') + '\r\n\r\n' + body);
}

process.stdin.on('data', chunk => {
  pending = Buffer.concat([pending, chunk]);
  for (;;) {
    const idx = pending.indexOf('\r\n\r\n');
    if (idx < 0) break;
    const hdr = pending.slice(0, idx).toString('ascii');
    const m = /Content-Length:\s*(\d+)/i.exec(hdr);
    if (!m) break;
    const len = Number(m[1]);
    if (pending.length < idx + 4 + len) break;
    const msg = JSON.parse(pending.slice(idx + 4, idx + 4 + len).toString('utf8'));
    pending = pending.slice(idx + 4 + len);

    if (msg.method === 'initialize') {
      send({ jsonrpc: '2.0', id: msg.id, result: { capabilities: { diagnosticProvider: { identifier: 'qualor' } }, serverInfo: { name: 'qualor', version: '0.19.0' } } });
    } else if (msg.method === 'initialized') {
      send({ jsonrpc: '2.0', method: 'window/logMessage', params: { type: 3, message: 'token qlr_pat_supersecret123' } });
      send({ jsonrpc: '2.0', method: 'window/showMessage', params: { type: 2, message: 'blocked with Authorization: Bearer showsecret456 and qlr_oat_showsecret789' } });
      send({ jsonrpc: '2.0', method: 'qualor/tokenExpired', params: { serverUrl: 'https://q.example.com' } });
      send({ jsonrpc: '2.0', id: 901, method: 'qualor/selectProject', params: { folderUri: 'file:///w', candidates: [{ id: 'p1', key: 'app', name: 'App' }] } });
    } else if (msg.method === 'qualor/setToken') {
      sawToken = msg.params?.accessToken === 'qlr_pat_abc';
    } else if (msg.method === 'qualor/refresh') {
      sawRefresh = true;
    } else if (msg.method === 'qualor/ruleDescription') {
      send({ jsonrpc: '2.0', id: msg.id, result: { title: 'SQLi', markdown: '**Fix**', helpUri: null } });
    } else if (msg.method === 'qualor/transition') {
      send({ jsonrpc: '2.0', id: msg.id, result: { ok: true } });
    } else if (msg.method === 'qualor/ai') {
      if (msg.params?.feature === 'explain') {
        send({ jsonrpc: '2.0', id: msg.id, result: { ok: true, markdown: 'Because SQLi' } });
      } else {
        send({ jsonrpc: '2.0', id: msg.id, result: { ok: true, explanation: 'Use param', fix: { startLine: 1, endLine: 1, original: ['a'], replacement: ['b'] } } });
      }
    } else if (msg.method === 'qualor/branchIssues') {
      send({ jsonrpc: '2.0', id: msg.id, result: { ok: true, kind: 'groups', branchId: 'b1', total: 0, groups: [], rest: 0 } });
    } else if (msg.method === 'textDocument/diagnostic') {
      pullCount++;
      if (pullCount === 1) {
        send({ jsonrpc: '2.0', id: msg.id, error: { code: -32802, message: 'busy', data: { retriggerRequest: true } } });
      } else {
        send({ jsonrpc: '2.0', id: msg.id, result: { kind: 'full', resultId: 'ok:' + sawToken + ':' + sawRefresh, items: [] } });
      }
    } else if (msg.method === 'shutdown') {
      send({ jsonrpc: '2.0', id: msg.id, result: null });
    } else if (msg.method === 'exit') {
      process.exit(0);
    }
  }
});
");

        var logs = new List<string>();
        var logEventMessages = new List<string>();
        var showEventMessages = new List<string>();
        var logMessageReceived = new TaskCompletionSource<LspLogMessageEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        var showMessageReceived = new TaskCompletionSource<LspLogMessageEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        var expiredTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var selectCandidates = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);

        using var client = new QualorLspClient(new QualorLspClientOptions
        {
            Command = nodeExe!,
            Arguments = new[] { stubPath },
            Logger = new RedactingLogger(line =>
            {
                lock (logs)
                {
                    logs.Add(line);
                }
            }),
            SelectProjectHandler = (p, _) =>
            {
                selectCandidates.TrySetResult(p.Candidates.Count);
                return Task.FromResult(new SelectProjectResult { ProjectId = p.Candidates[0].Id });
            },
        });
        client.LogMessageReceived += (_, e) =>
        {
            lock (logEventMessages)
            {
                logEventMessages.Add(e.Message);
            }

            logMessageReceived.TrySetResult(e);
        };
        client.ShowMessageReceived += (_, e) =>
        {
            lock (showEventMessages)
            {
                showEventMessages.Add(e.Message);
            }

            showMessageReceived.TrySetResult(e);
        };
        client.TokenExpiredReceived += (_, p) => expiredTcs.TrySetResult(p.ServerUrl);

        var store = new DiagnosticStore();
        using var coordinator = new DiagnosticPullCoordinator(
            client,
            store,
            delayAsync: (_, _) => Task.CompletedTask);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await client.StartAsync(cts.Token);

        Assert.Equal("https://q.example.com", await WaitWithTimeout(expiredTcs.Task, cts.Token, "qualor/tokenExpired"));
        Assert.Equal(1, await WaitWithTimeout(selectCandidates.Task, cts.Token, "qualor/selectProject"));

        await client.SetTokenAsync(new SetTokenParams { ServerUrl = "https://q.example.com", AccessToken = "qlr_pat_abc", Kind = "pat" }, cts.Token);
        await client.RefreshAsync(cts.Token);

        var desc = await client.GetRuleDescriptionAsync(new RuleDescriptionParams { FolderUri = "file:///w", RuleKey = "qualor:cwe-89" }, cts.Token);
        Assert.Equal("SQLi", desc.Title);

        var tr = await client.TransitionIssueAsync(new TransitionParams { FolderUri = "file:///w", IssueId = "11111111-1111-1111-1111-111111111111", Status = "false_positive", Comment = "safe" }, cts.Token);
        Assert.True(tr.Ok);

        var exp = await client.RequestAiExplainAsync(new AiParams { FolderUri = "file:///w", IssueId = "11111111-1111-1111-1111-111111111111", Feature = "explain" }, cts.Token);
        Assert.Equal("Because SQLi", exp.Markdown);

        var fix = await client.RequestAiFixAsync(new AiParams { FolderUri = "file:///w", IssueId = "11111111-1111-1111-1111-111111111111", Feature = "fix" }, cts.Token);
        Assert.Equal("Use param", fix.Explanation);
        Assert.NotNull(fix.Fix);

        var branches = await client.GetBranchIssuesAsync(new BranchIssuesParams { FolderUri = "file:///w", GroupBy = "file", NewCodeOnly = false, Group = null }, cts.Token);
        Assert.True(branches.Ok);

        // Exercises real StreamJsonRpc -32802 DiagnosticServerCancellationData wire deserialization + retry!
        await coordinator.NotifyOpenedAsync("file:///w/Program.cs", cts.Token);
        Assert.Equal("ok:true:true", coordinator.GetPreviousResultId("file:///w/Program.cs"));

        var logArgs = await WaitWithTimeout(logMessageReceived.Task, cts.Token, "window/logMessage");
        Assert.Equal(3, logArgs.MessageType);
        Assert.Contains("qlr_pat_***", logArgs.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("supersecret123", logArgs.Message, StringComparison.Ordinal);

        var showArgs = await WaitWithTimeout(showMessageReceived.Task, cts.Token, "window/showMessage");
        Assert.Equal(2, showArgs.MessageType);
        Assert.Contains("Bearer ***", showArgs.Message, StringComparison.Ordinal);
        Assert.Contains("qlr_oat_***", showArgs.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("showsecret456", showArgs.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("showsecret789", showArgs.Message, StringComparison.Ordinal);

        lock (logs)
        {
            Assert.Contains(logs, l => l.Contains("qlr_pat_***", StringComparison.Ordinal));
            Assert.DoesNotContain(logs, l => l.Contains("supersecret123", StringComparison.Ordinal));
            Assert.Contains(logs, l => l.Contains("Bearer ***", StringComparison.Ordinal));
            Assert.DoesNotContain(logs, l => l.Contains("showsecret456", StringComparison.Ordinal));
            Assert.DoesNotContain(logs, l => l.Contains("showsecret789", StringComparison.Ordinal));
        }

        Assert.Equal(0, await client.ShutdownAsync(cts.Token));
    }

    [Fact]
    public async Task QualorLspClient_KillsUnresponsiveChildProcessTreeOnShutdownTimeout()
    {
        var nodeExe = FindNodeOnPath();
        Assert.False(string.IsNullOrWhiteSpace(nodeExe), "node executable not found on PATH");

        // Spawn a tiny Node script that answers initialize, ignores shutdown, and stays alive until killed.
        const string stubScript = @"
const buf = [];
let pending = Buffer.alloc(0);
process.stdin.on('data', chunk => {
  pending = Buffer.concat([pending, chunk]);
  for (;;) {
    const idx = pending.indexOf('\r\n\r\n');
    if (idx < 0) break;
    const hdr = pending.slice(0, idx).toString('ascii');
    const m = /Content-Length:\s*(\d+)/i.exec(hdr);
    if (!m) break;
    const len = Number(m[1]);
    if (pending.length < idx + 4 + len) break;
    const msg = JSON.parse(pending.slice(idx + 4, idx + 4 + len).toString('utf8'));
    pending = pending.slice(idx + 4 + len);
    if (msg.method === 'initialize') {
      const body = JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { capabilities: {}, serverInfo: { name: 'stub', version: '0.19.0' } } });
      process.stdout.write('Content-Length: ' + Buffer.byteLength(body, 'utf8') + '\r\n\r\n' + body);
    }
  }
});
setInterval(() => {}, 10000);
";
        using var client = new QualorLspClient(new QualorLspClientOptions
        {
            Command = nodeExe!,
            Arguments = new[] { "-e", stubScript },
            ShutdownGracePeriod = TimeSpan.FromMilliseconds(250),
        });

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var init = await client.StartAsync(cts.Token);
        Assert.Equal("stub", init.ServerInfo?.Name);
        var pid = client.ProcessId;
        Assert.NotNull(pid);

        await client.ShutdownAsync(cts.Token);
        Assert.False(client.IsRunning);
        Assert.True(HasProcessExited(pid!.Value), $"Stub child process {pid} was not killed on shutdown timeout.");
    }

    [Fact]
    public async Task QualorLspClient_ShutdownAsync_WithAlreadyOrMidFlightCancelledToken_StillKillsChildProcess()
    {
        var nodeExe = FindNodeOnPath();
        Assert.False(string.IsNullOrWhiteSpace(nodeExe), "node executable not found on PATH");

        var dir = CreateTempDir("qualor-vs-cancel-shutdown-");
        var stubPath = Path.Combine(dir, "hang-shutdown.mjs");
        File.WriteAllText(stubPath, @"
let pending = Buffer.alloc(0);
process.stdin.on('data', chunk => {
  pending = Buffer.concat([pending, chunk]);
  for (;;) {
    const idx = pending.indexOf('\r\n\r\n');
    if (idx < 0) break;
    const hdr = pending.slice(0, idx).toString('ascii');
    const m = /Content-Length:\s*(\d+)/i.exec(hdr);
    if (!m) break;
    const len = Number(m[1]);
    if (pending.length < idx + 4 + len) break;
    const msg = JSON.parse(pending.slice(idx + 4, idx + 4 + len).toString('utf8'));
    pending = pending.slice(idx + 4 + len);
    if (msg.method === 'initialize') {
      const body = JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { capabilities: {}, serverInfo: { name: 'stub', version: '0.19.0' } } });
      process.stdout.write('Content-Length: ' + Buffer.byteLength(body, 'utf8') + '\r\n\r\n' + body);
    }
  }
});
setInterval(() => {}, 10000);
");

        // Case 1: Already-cancelled token passed to ShutdownAsync.
        using (var client1 = new QualorLspClient(new QualorLspClientOptions
        {
            Command = nodeExe!,
            Arguments = new[] { stubPath },
            ShutdownGracePeriod = TimeSpan.FromSeconds(10),
        }))
        {
            using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await client1.StartAsync(startCts.Token);
            var pid1 = client1.ProcessId!.Value;

            using var cancelledCts = new CancellationTokenSource();
            cancelledCts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client1.ShutdownAsync(cancelledCts.Token));
            Assert.False(client1.IsRunning);
            Assert.True(HasProcessExited(pid1), $"Process {pid1} leaked when ShutdownAsync received an already-cancelled token.");
        }

        // Case 2: Mid-flight cancelled token while ShutdownAsync is waiting for shutdown response.
        using (var client2 = new QualorLspClient(new QualorLspClientOptions
        {
            Command = nodeExe!,
            Arguments = new[] { stubPath },
            ShutdownGracePeriod = TimeSpan.FromSeconds(10),
        }))
        {
            using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await client2.StartAsync(startCts.Token);
            var pid2 = client2.ProcessId!.Value;

            using var midFlightCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client2.ShutdownAsync(midFlightCts.Token));
            Assert.False(client2.IsRunning);
            Assert.True(HasProcessExited(pid2), $"Process {pid2} leaked when ShutdownAsync was cancelled mid-flight.");
        }
    }

    [Fact]
    public async Task QualorLspClient_DisposeRacingWithStartAsyncAndShutdownAsync_DoesNotThrowObjectDisposedOrLeakProcess()
    {
        var nodeExe = FindNodeOnPath();
        Assert.False(string.IsNullOrWhiteSpace(nodeExe), "node executable not found on PATH");

        var dir = CreateTempDir("qualor-vs-dispose-race-");
        var startedMarker = Path.Combine(dir, "started.txt");
        var stubPath = Path.Combine(dir, "hang-init.cjs");
        File.WriteAllText(stubPath, @"
const fs = require('node:fs');
fs.writeFileSync(" + Newtonsoft.Json.JsonConvert.SerializeObject(startedMarker) + @", String(process.pid));
setInterval(() => {}, 10000);
");

        // Case 1: Dispose() called while StartAsync() is in flight waiting on initialize.
        var client1 = new QualorLspClient(new QualorLspClientOptions
        {
            Command = nodeExe!,
            Arguments = new[] { stubPath },
            ShutdownGracePeriod = TimeSpan.FromSeconds(5),
        });

        var startTask = client1.StartAsync(CancellationToken.None);
        var waitDeadline = DateTime.UtcNow.AddSeconds(10);
        while (!File.Exists(startedMarker) && DateTime.UtcNow < waitDeadline)
        {
            await Task.Delay(20);
        }

        Assert.True(File.Exists(startedMarker), "Stub process did not start within timeout.");
        var pid1 = int.Parse(File.ReadAllText(startedMarker));

        client1.Dispose();

        // StartAsync must fail promptly (OperationCanceled/ObjectDisposed), never hang or throw SemaphoreSlim ObjectDisposedException.
        var startWinner = await Task.WhenAny(startTask, Task.Delay(TimeSpan.FromSeconds(5)));
        Assert.Same(startTask, startWinner);
        var startEx = await Record.ExceptionAsync(() => startTask);
        Assert.NotNull(startEx);
        Assert.True(
            startEx is OperationCanceledException || startEx is ObjectDisposedException,
            $"Unexpected exception from cancelled StartAsync: {startEx}");
        if (startEx is ObjectDisposedException ode)
        {
            Assert.DoesNotContain("SemaphoreSlim", ode.ObjectName ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }

        var exitDeadline = DateTime.UtcNow.AddSeconds(5);
        while (!HasProcessExited(pid1) && DateTime.UtcNow < exitDeadline)
        {
            await Task.Delay(20);
        }

        Assert.True(HasProcessExited(pid1), $"Process {pid1} leaked when Dispose() raced with StartAsync().");

        // Case 2: Dispose() called concurrently while ShutdownAsync() is running on an unresponsive server.
        var hangShutdownStub = Path.Combine(dir, "hang-shutdown-race.mjs");
        File.WriteAllText(hangShutdownStub, @"
let pending = Buffer.alloc(0);
process.stdin.on('data', chunk => {
  pending = Buffer.concat([pending, chunk]);
  for (;;) {
    const idx = pending.indexOf('\r\n\r\n');
    if (idx < 0) break;
    const hdr = pending.slice(0, idx).toString('ascii');
    const m = /Content-Length:\s*(\d+)/i.exec(hdr);
    if (!m) break;
    const len = Number(m[1]);
    if (pending.length < idx + 4 + len) break;
    const msg = JSON.parse(pending.slice(idx + 4, idx + 4 + len).toString('utf8'));
    pending = pending.slice(idx + 4 + len);
    if (msg.method === 'initialize') {
      const body = JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { capabilities: {}, serverInfo: { name: 'stub', version: '0.19.0' } } });
      process.stdout.write('Content-Length: ' + Buffer.byteLength(body, 'utf8') + '\r\n\r\n' + body);
    }
  }
});
setInterval(() => {}, 10000);
");

        var client2 = new QualorLspClient(new QualorLspClientOptions
        {
            Command = nodeExe!,
            Arguments = new[] { hangShutdownStub },
            ShutdownGracePeriod = TimeSpan.FromMilliseconds(400),
        });
        await client2.StartAsync(CancellationToken.None);
        var pid2 = client2.ProcessId!.Value;

        var shutdownTask = client2.ShutdownAsync(CancellationToken.None);
        await Task.Delay(50);
        var disposeTask = Task.Run(() => client2.Dispose());

        var raceAll = Task.WhenAll(shutdownTask, disposeTask);
        var raceWinner = await Task.WhenAny(raceAll, Task.Delay(TimeSpan.FromSeconds(5)));
        Assert.Same(raceAll, raceWinner);
        await raceAll;
        Assert.False(client2.IsRunning);
        Assert.True(HasProcessExited(pid2), $"Process {pid2} leaked when Dispose() raced with ShutdownAsync().");
    }

    private static async Task<T> WaitWithTimeout<T>(Task<T> task, CancellationToken ct, string description)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reg = ct.Register(() => tcs.TrySetResult(true));
        var completed = await Task.WhenAny(task, tcs.Task);
        if (completed != task)
        {
            throw new TimeoutException($"Timed out waiting for {description}.");
        }

        return await task;
    }

    private static string FindRepoQualorMjs()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            var candidate = Path.Combine(dir, "cli", "dist-node", "qualor.mjs");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = Path.GetDirectoryName(dir) ?? string.Empty;
        }

        throw new FileNotFoundException("Could not locate cli/dist-node/qualor.mjs from test base directory.");
    }

    private static string? FindNodeOnPath()
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        var names = Environment.OSVersion.Platform == PlatformID.Win32NT
            ? new[] { "node.exe", "node" }
            : new[] { "node" };

        foreach (var dir in pathEnv.Split(Path.PathSeparator))
        {
            if (string.IsNullOrWhiteSpace(dir))
            {
                continue;
            }

            foreach (var name in names)
            {
                var candidate = Path.Combine(dir.Trim(), name);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    private static string ToFileUri(string fullPath)
    {
        if (fullPath.StartsWith("/", StringComparison.Ordinal))
        {
            return new Uri(fullPath).AbsoluteUri;
        }

        return FileUriConverter.FromPath(fullPath);
    }

    private static Dictionary<string, string?> GetCurrentEnvironment()
    {
        var dict = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string k)
            {
                dict[k] = entry.Value as string;
            }
        }

        return dict;
    }

    private static bool HasProcessExited(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.HasExited;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }
}
