using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Protocol;
using StreamJsonRpc;
using StreamJsonRpc.Protocol;

namespace Qualor.VisualStudio.Core.Lsp;

/// <summary>
/// Transport abstraction for LSP 3.17 pull diagnostics (<c>textDocument/diagnostic</c> and <c>workspace/diagnostic/refresh</c>).
/// </summary>
public interface IQualorLspTransport
{
    event EventHandler? DiagnosticsRefreshRequested;

    Task<DocumentDiagnosticReport> PullDiagnosticsAsync(
        string documentUri,
        string? previousResultId,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Represents an LSP JSON-RPC <c>ServerCancelled</c> (<c>-32802</c>) error returned by a pull diagnostics request.
/// </summary>
public sealed class LspServerCancelledException : Exception
{
    public const int ServerCancelledErrorCode = -32802;

    public LspServerCancelledException(bool retriggerRequest, string message = "Server cancelled diagnostic request.")
        : this(ServerCancelledErrorCode, retriggerRequest, message, null)
    {
    }

    public LspServerCancelledException(
        int errorCode,
        bool retriggerRequest,
        string message,
        Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
        RetriggerRequest = retriggerRequest;
    }

    public int ErrorCode { get; }
    public bool RetriggerRequest { get; }
}

public sealed class WorkspaceFolder
{
    [JsonProperty("uri")]
    public string Uri { get; set; } = string.Empty;

    [JsonProperty("name")]
    public string Name { get; set; } = string.Empty;
}

public sealed class ServerInfo
{
    [JsonProperty("name")]
    public string Name { get; set; } = string.Empty;

    [JsonProperty("version", NullValueHandling = NullValueHandling.Ignore)]
    public string? Version { get; set; }
}

public sealed class InitializeResult
{
    [JsonProperty("capabilities")]
    public JObject Capabilities { get; set; } = new();

    [JsonProperty("serverInfo", NullValueHandling = NullValueHandling.Ignore)]
    public ServerInfo? ServerInfo { get; set; }
}

public sealed class ConfigurationItem
{
    [JsonProperty("scopeUri", NullValueHandling = NullValueHandling.Ignore)]
    public string? ScopeUri { get; set; }

    [JsonProperty("section", NullValueHandling = NullValueHandling.Ignore)]
    public string? Section { get; set; }
}

public sealed class ConfigurationParams
{
    [JsonProperty("items")]
    public List<ConfigurationItem> Items { get; set; } = new();
}

public sealed class LspLogMessageEventArgs : EventArgs
{
    public LspLogMessageEventArgs(int messageType, string message)
    {
        MessageType = messageType;
        Message = message;
    }

    public int MessageType { get; }
    public string Message { get; }
}

public sealed class QualorLspClientOptions
{
    public string Command { get; set; } = string.Empty;
    public IReadOnlyList<string> Arguments { get; set; } = Array.Empty<string>();
    public IReadOnlyDictionary<string, string>? Environment { get; set; }
    public string? WorkingDirectory { get; set; }
    public IReadOnlyList<WorkspaceFolder> WorkspaceFolders { get; set; } = Array.Empty<WorkspaceFolder>();
    public string ClientName { get; set; } = "Visual Studio";
    public string ClientVersion { get; set; } = string.Empty;
    public string UriScheme { get; set; } = "vs";
    public int? ProcessId { get; set; }
    public Func<string?, QualorLspSettings>? SettingsProvider { get; set; }
    public Func<SelectProjectParams, CancellationToken, Task<SelectProjectResult>>? SelectProjectHandler { get; set; }
    public RedactingLogger? Logger { get; set; }
    public TimeSpan ShutdownGracePeriod { get; set; } = TimeSpan.FromSeconds(5);

    public static QualorLspClientOptions FromServerCommand(
        ServerCommandResult command,
        IReadOnlyList<WorkspaceFolder>? workspaceFolders = null,
        string? clientVersion = null)
    {
        if (command is null)
        {
            throw new ArgumentNullException(nameof(command));
        }

        if (!command.Ok || string.IsNullOrWhiteSpace(command.Command))
        {
            throw new InvalidOperationException(command.ErrorMessage ?? "Qualor server command is not valid.");
        }

        return new QualorLspClientOptions
        {
            Command = command.Command!,
            Arguments = command.Args,
            Environment = command.Environment,
            WorkspaceFolders = workspaceFolders ?? Array.Empty<WorkspaceFolder>(),
            ClientVersion = clientVersion ?? string.Empty,
        };
    }
}

/// <summary>
/// Manages the child <c>qualor lsp --stdio</c> process over UTF-8 <see cref="StreamJsonRpc"/>.
/// </summary>
public sealed class QualorLspClient : IQualorLspTransport, IDisposable
{
    private const int ServerCancelledCode = -32802;
    private const int LspInfoLevel = 3;
    private const int LspWarnLevel = 2;
    private const int LspErrorLevel = 1;

    private readonly QualorLspClientOptions _options;
    // Never disposed so concurrent callers racing with Dispose() never observe ObjectDisposedException.
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly CancellationTokenSource _disposeCts = new();

    private Process? _process;
    private JsonRpc? _rpc;
    private TaskCompletionSource<int?>? _exitTcs;
    private bool _shutdownSent;
    private int _disposed;

    public QualorLspClient(QualorLspClientOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        if (string.IsNullOrWhiteSpace(options.Command))
        {
            throw new ArgumentException("LSP command executable cannot be empty.", nameof(options));
        }
    }

    public event EventHandler? DiagnosticsRefreshRequested;
    public event EventHandler<QualorBinding>? BindingReceived;
    public event EventHandler<EnginesParams>? EnginesReceived;
    public event EventHandler<TokenExpiredParams>? TokenExpiredReceived;
    public event EventHandler<LspLogMessageEventArgs>? LogMessageReceived;
    public event EventHandler<LspLogMessageEventArgs>? ShowMessageReceived;
    public event EventHandler<int?>? Exited;

    public InitializeResult? InitializeResult { get; private set; }
    public int? ProcessId { get; private set; }
    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public bool IsRunning
    {
        get
        {
            var proc = _process;
            if (proc is null || IsDisposed)
            {
                return false;
            }

            try
            {
                return !proc.HasExited;
            }
            catch
            {
                return false;
            }
        }
    }

    public async Task<InitializeResult> StartAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();

        using var effectiveCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        try
        {
            await _lifecycleLock.WaitAsync(effectiveCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (IsDisposed && !cancellationToken.IsCancellationRequested)
        {
            throw new ObjectDisposedException(nameof(QualorLspClient));
        }

        try
        {
            ThrowIfDisposed();
            if (_rpc is not null)
            {
                throw new InvalidOperationException("QualorLspClient has already been started.");
            }

            var process = CreateProcess();
            var exitTcs = new TaskCompletionSource<int?>(TaskCreationOptions.RunContinuationsAsynchronously);
            process.Exited += (_, _) =>
            {
                int? code = null;
                try
                {
                    code = process.ExitCode;
                }
                catch
                {
                    // Process handle might already be torn down.
                }

                exitTcs.TrySetResult(code);
                Exited?.Invoke(this, code);
            };
            process.ErrorDataReceived += (_, args) =>
            {
                if (!string.IsNullOrEmpty(args.Data))
                {
                    _options.Logger?.Warn($"[qualor lsp stderr] {args.Data}");
                }
            };

            try
            {
                if (!process.Start())
                {
                    throw new InvalidOperationException($"Failed to start '{_options.Command}'.");
                }

                ProcessId = process.Id;
                process.BeginErrorReadLine();

                var formatter = new JsonMessageFormatter(new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                if (QualorJson.Settings.ContractResolver is { } resolver)
                {
                    formatter.JsonSerializer.ContractResolver = resolver;
                }
                formatter.JsonSerializer.DateParseHandling = QualorJson.Settings.DateParseHandling;

                var handler = new HeaderDelimitedMessageHandler(
                    process.StandardInput.BaseStream,
                    process.StandardOutput.BaseStream,
                    formatter);

                var rpc = new LspJsonRpc(handler);
                rpc.AddLocalRpcTarget(new RpcCallbacks(this));
                rpc.StartListening();

                _process = process;
                _exitTcs = exitTcs;
                _rpc = rpc;

                ThrowIfDisposed();

                var initParams = BuildInitializeParams(_options, Process.GetCurrentProcess().Id);
                var initTask = rpc.InvokeWithParameterObjectAsync<InitializeResult>("initialize", initParams, effectiveCts.Token);
                InitializeResult result;
                try
                {
                    result = await WaitWithCancellationAsync(initTask, effectiveCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (IsDisposed && !cancellationToken.IsCancellationRequested)
                {
                    throw new ObjectDisposedException(nameof(QualorLspClient));
                }

                ThrowIfDisposed();
                InitializeResult = result;
                await rpc.NotifyWithParameterObjectAsync("initialized", new JObject()).ConfigureAwait(false);
                return result;
            }
            catch
            {
                await CleanupFailedStartAsync(process).ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public Task DidOpenAsync(
        string uri,
        string languageId,
        int version,
        string text,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var rpc = RequireRunningRpc();
        var payload = new
        {
            textDocument = new
            {
                uri,
                languageId,
                version,
                text,
            },
        };
        return rpc.NotifyWithParameterObjectAsync("textDocument/didOpen", payload);
    }

    public Task DidChangeAsync(
        string uri,
        int version,
        string text,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var rpc = RequireRunningRpc();
        var payload = new
        {
            textDocument = new { uri, version },
            contentChanges = new[] { new { text } },
        };
        return rpc.NotifyWithParameterObjectAsync("textDocument/didChange", payload);
    }

    public Task DidSaveAsync(string uri, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var rpc = RequireRunningRpc();
        var payload = new
        {
            textDocument = new LspTextDocumentIdentifier(uri),
        };
        return rpc.NotifyWithParameterObjectAsync("textDocument/didSave", payload);
    }

    public Task DidCloseAsync(string uri, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var rpc = RequireRunningRpc();
        var payload = new
        {
            textDocument = new LspTextDocumentIdentifier(uri),
        };
        return rpc.NotifyWithParameterObjectAsync("textDocument/didClose", payload);
    }

    public Task ChangeWorkspaceFoldersAsync(
        IReadOnlyList<WorkspaceFolder> added,
        IReadOnlyList<WorkspaceFolder> removed,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var rpc = RequireRunningRpc();
        var payload = new WorkspaceFoldersChangePayload
        {
            Event = new WorkspaceFoldersEventPayload
            {
                Added = added ?? Array.Empty<WorkspaceFolder>(),
                Removed = removed ?? Array.Empty<WorkspaceFolder>(),
            },
        };
        return rpc.NotifyWithParameterObjectAsync("workspace/didChangeWorkspaceFolders", payload);
    }

    public Task ChangeConfigurationAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var rpc = RequireRunningRpc();
        var payload = new ConfigurationChangePayload { Settings = null };
        return rpc.NotifyWithParameterObjectAsync("workspace/didChangeConfiguration", payload);
    }

    public async Task<DocumentDiagnosticReport> PullDiagnosticsAsync(
        string documentUri,
        string? previousResultId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            throw new ArgumentException("Document URI cannot be empty.", nameof(documentUri));
        }

        var rpc = RequireRunningRpc();
        var parameters = new DocumentDiagnosticParams
        {
            TextDocument = new LspTextDocumentIdentifier(documentUri),
            Identifier = "qualor",
            PreviousResultId = previousResultId,
        };

        try
        {
            var pullTask = rpc.InvokeWithParameterObjectAsync<DocumentDiagnosticReport>(
                "textDocument/diagnostic",
                parameters,
                cancellationToken);
            return await WaitWithCancellationAsync(pullTask, cancellationToken).ConfigureAwait(false);
        }
        catch (RemoteInvocationException ex) when (ex.ErrorCode == ServerCancelledCode)
        {
            var data = ExtractCancellationData(ex);
            throw new LspServerCancelledException(
                ex.ErrorCode,
                data?.RetriggerRequest ?? false,
                ex.Message,
                ex);
        }
    }

    public async Task<IReadOnlyList<LspCodeAction>> CodeActionsAsync(
        string documentUri,
        LspRange range,
        IReadOnlyList<LspDiagnostic> diagnostics,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            throw new ArgumentException("Document URI cannot be empty.", nameof(documentUri));
        }

        var rpc = RequireRunningRpc();
        var payload = new
        {
            textDocument = new LspTextDocumentIdentifier(documentUri),
            range = range ?? new LspRange(),
            context = new
            {
                diagnostics = diagnostics ?? Array.Empty<LspDiagnostic>(),
                only = new[] { "quickfix" },
            },
        };

        var result = await rpc
            .InvokeWithParameterObjectAsync<List<LspCodeAction>?>(
                "textDocument/codeAction",
                payload,
                cancellationToken)
            .ConfigureAwait(false);

        return (IReadOnlyList<LspCodeAction>?)result ?? Array.Empty<LspCodeAction>();
    }

    public Task SetTokenAsync(SetTokenParams parameters, CancellationToken cancellationToken = default)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        cancellationToken.ThrowIfCancellationRequested();
        return RequireRunningRpc().NotifyWithParameterObjectAsync(QualorMethods.SetToken, parameters);
    }

    public Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return RequireRunningRpc().NotifyWithParameterObjectAsync(QualorMethods.Refresh, new JObject());
    }

    public Task<RuleDescriptionResult> GetRuleDescriptionAsync(
        RuleDescriptionParams parameters,
        CancellationToken cancellationToken = default)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        return RequireRunningRpc().InvokeWithParameterObjectAsync<RuleDescriptionResult>(
            QualorMethods.RuleDescription,
            parameters,
            cancellationToken);
    }

    public Task<TransitionResult> TransitionIssueAsync(
        TransitionParams parameters,
        CancellationToken cancellationToken = default)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        return RequireRunningRpc().InvokeWithParameterObjectAsync<TransitionResult>(
            QualorMethods.Transition,
            parameters,
            cancellationToken);
    }

    public Task<AiExplainResult> RequestAiExplainAsync(
        AiParams parameters,
        CancellationToken cancellationToken = default)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        var payload = new AiParams
        {
            FolderUri = parameters.FolderUri,
            IssueId = parameters.IssueId,
            Feature = string.IsNullOrWhiteSpace(parameters.Feature) ? "explain" : parameters.Feature,
        };
        return RequireRunningRpc().InvokeWithParameterObjectAsync<AiExplainResult>(
            QualorMethods.Ai,
            payload,
            cancellationToken);
    }

    public Task<AiFixResult> RequestAiFixAsync(
        AiParams parameters,
        CancellationToken cancellationToken = default)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        var payload = new AiParams
        {
            FolderUri = parameters.FolderUri,
            IssueId = parameters.IssueId,
            Feature = string.IsNullOrWhiteSpace(parameters.Feature) ? "fix" : parameters.Feature,
        };
        return RequireRunningRpc().InvokeWithParameterObjectAsync<AiFixResult>(
            QualorMethods.Ai,
            payload,
            cancellationToken);
    }

    public Task<BranchIssuesResult> GetBranchIssuesAsync(
        BranchIssuesParams parameters,
        CancellationToken cancellationToken = default)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        return RequireRunningRpc().InvokeWithParameterObjectAsync<BranchIssuesResult>(
            QualorMethods.BranchIssues,
            parameters,
            cancellationToken);
    }

    public async Task<int?> ShutdownAsync(CancellationToken cancellationToken = default)
    {
        // Always acquire _lifecycleLock even when cancellationToken is already cancelled so process cleanup still runs.
        await _lifecycleLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_process is null)
            {
                return null;
            }

            var rpc = _rpc;
            var process = _process;
            var exitTcs = _exitTcs;

            try
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (rpc is not null && !_shutdownSent && IsProcessAlive(process))
                {
                    _shutdownSent = true;
                    try
                    {
                        using var shutdownTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
                        shutdownTimeout.CancelAfter(_options.ShutdownGracePeriod);
                        var shutdownTask = rpc.InvokeWithCancellationAsync("shutdown", Array.Empty<object>(), shutdownTimeout.Token);
                        var graceDelay = Task.Delay(_options.ShutdownGracePeriod, shutdownTimeout.Token);
                        var completed = await Task.WhenAny(shutdownTask, graceDelay).ConfigureAwait(false);
                        if (completed == shutdownTask)
                        {
                            await shutdownTask.ConfigureAwait(false);
                            if (!cancellationToken.IsCancellationRequested && !IsDisposed)
                            {
                                try
                                {
                                    await rpc.NotifyAsync("exit", Array.Empty<object>()).ConfigureAwait(false);
                                }
                                catch (Exception ex)
                                {
                                    _options.Logger?.Warn($"qualor lsp exit notification failed: {ex.Message}");
                                }
                            }
                        }
                        else
                        {
                            ObserveLateException(shutdownTask);
                            cancellationToken.ThrowIfCancellationRequested();
                            _options.Logger?.Warn("qualor lsp did not respond to shutdown within grace period.");
                        }
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        _options.Logger?.Warn($"qualor lsp shutdown request failed: {ex.Message}");
                    }
                }

                var grace = IsDisposed ? TimeSpan.FromMilliseconds(200) : _options.ShutdownGracePeriod;
                return await WaitForExitOrKillTreeAsync(process, exitTcs, grace).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await WaitForExitOrKillTreeAsync(process, exitTcs, TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
                throw;
            }
            finally
            {
                CleanupHandles();
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _disposeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Ignored.
        }

        _lifecycleLock.Wait();
        try
        {
            var process = _process;
            if (process is not null)
            {
                try
                {
                    if (!_shutdownSent && _rpc is not null && IsProcessAlive(process))
                    {
                        _shutdownSent = true;
                        try
                        {
                            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                            var shutdownTask = _rpc.InvokeWithCancellationAsync("shutdown", Array.Empty<object>(), cts.Token);
                            if (shutdownTask.Wait(TimeSpan.FromMilliseconds(500)))
                            {
                                _rpc.NotifyAsync("exit", Array.Empty<object>()).Wait(TimeSpan.FromMilliseconds(500));
                            }
                            else
                            {
                                ObserveLateException(shutdownTask);
                            }
                        }
                        catch
                        {
                            // Fall through to process-tree kill if graceful shutdown does not complete.
                        }
                    }

                    WaitForExitOrKillTreeAsync(process, _exitTcs, TimeSpan.FromMilliseconds(500))
                        .GetAwaiter()
                        .GetResult();
                }
                catch
                {
                    TryKillProcessTree(process);
                }
            }

            CleanupHandles();
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public static Dictionary<string, string> SanitizeEnvironment(IReadOnlyDictionary<string, string>? overrides)
    {
        var baseMap = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        if (overrides is not null)
        {
            foreach (var pair in overrides)
            {
                baseMap[pair.Key] = pair.Value;
            }
        }
        else
        {
            foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
            {
                if (entry.Key is string key)
                {
                    baseMap[key] = entry.Value as string;
                }
            }
        }

        return ServerCommandBuilder.BuildEnvironment(baseMap);
    }

    public static string FormatArguments(IReadOnlyList<string> args)
    {
        if (args is null || args.Count == 0)
        {
            return string.Empty;
        }

        var parts = new string[args.Count];
        for (var i = 0; i < args.Count; i++)
        {
            parts[i] = QuoteArgument(args[i]);
        }

        return string.Join(" ", parts);
    }

    internal static object BuildInitializeParams(QualorLspClientOptions options, int fallbackProcessId)
    {
        var folders = options.WorkspaceFolders ?? Array.Empty<WorkspaceFolder>();
        return new
        {
            processId = options.ProcessId ?? fallbackProcessId,
            rootUri = folders.Count > 0 ? folders[0].Uri : null,
            workspaceFolders = folders.Count > 0 ? folders : null,
            initializationOptions = new InitializationOptions
            {
                ClientName = string.IsNullOrEmpty(options.ClientName) ? "Visual Studio" : options.ClientName,
                ClientVersion = options.ClientVersion ?? string.Empty,
                UriScheme = string.IsNullOrEmpty(options.UriScheme) ? "vs" : options.UriScheme,
            },
            capabilities = new
            {
                textDocument = new
                {
                    synchronization = new
                    {
                        dynamicRegistration = false,
                        didSave = true,
                    },
                    diagnostic = new
                    {
                        dynamicRegistration = false,
                    },
                    codeAction = new
                    {
                        dynamicRegistration = false,
                    },
                },
                workspace = new
                {
                    workspaceFolders = true,
                    configuration = true,
                    diagnostics = new
                    {
                        refreshSupport = true,
                    },
                },
            },
        };
    }

    private Process CreateProcess()
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = _options.Command,
            Arguments = FormatArguments(_options.Arguments),
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };

        if (!string.IsNullOrWhiteSpace(_options.WorkingDirectory))
        {
            startInfo.WorkingDirectory = _options.WorkingDirectory!;
        }

        var sanitized = SanitizeEnvironment(_options.Environment);
        startInfo.Environment.Clear();
        foreach (var pair in sanitized)
        {
            startInfo.Environment[pair.Key] = pair.Value;
        }

        return new Process
        {
            StartInfo = startInfo,
            EnableRaisingEvents = true,
        };
    }

    private JsonRpc RequireRunningRpc()
    {
        ThrowIfDisposed();
        if (_rpc is null)
        {
            throw new InvalidOperationException("QualorLspClient has not been started.");
        }

        return _rpc;
    }

    private void ThrowIfDisposed()
    {
        if (IsDisposed)
        {
            throw new ObjectDisposedException(nameof(QualorLspClient));
        }
    }

    private async Task CleanupFailedStartAsync(Process process)
    {
        var exitTcs = _exitTcs;
        try
        {
            await WaitForExitOrKillTreeAsync(process, exitTcs, TimeSpan.FromMilliseconds(200)).ConfigureAwait(false);
        }
        catch
        {
            TryKillProcessTree(process);
        }

        CleanupHandles();
        if (_process is null)
        {
            try
            {
                process.Dispose();
            }
            catch
            {
                // Best-effort cleanup.
            }
        }

        _exitTcs = null;
    }

    private void CleanupHandles()
    {
        var rpc = _rpc;
        _rpc = null;
        if (rpc is not null)
        {
            try
            {
                rpc.Dispose();
            }
            catch
            {
                // Best-effort cleanup.
            }
        }

        var process = _process;
        _process = null;
        _exitTcs = null;
        if (process is not null)
        {
            try
            {
                process.CancelErrorRead();
            }
            catch
            {
                // Best-effort cleanup.
            }

            try
            {
                process.Dispose();
            }
            catch
            {
                // Best-effort cleanup.
            }
        }
    }

    private static async Task<int?> WaitForExitOrKillTreeAsync(
        Process process,
        TaskCompletionSource<int?>? exitTcs,
        TimeSpan gracePeriod)
    {
        try
        {
            if (process.StandardInput is { } stdin)
            {
                stdin.Close();
            }
        }
        catch
        {
            // Pipe may already be closed.
        }

        if (exitTcs is not null && IsProcessAlive(process))
        {
            var waitTask = exitTcs.Task;
            var delayTask = Task.Delay(gracePeriod);
            await Task.WhenAny(waitTask, delayTask).ConfigureAwait(false);
        }

        if (IsProcessAlive(process))
        {
            TryKillProcessTree(process);
            if (exitTcs is not null)
            {
                await Task.WhenAny(exitTcs.Task, Task.Delay(TimeSpan.FromSeconds(2))).ConfigureAwait(false);
            }
        }

        try
        {
            return process.HasExited ? process.ExitCode : null;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsProcessAlive(Process process)
    {
        try
        {
            return !process.HasExited;
        }
        catch
        {
            return false;
        }
    }

    private static void TryKillProcessTree(Process process)
    {
        if (!IsProcessAlive(process))
        {
            return;
        }

        int pid;
        try
        {
            pid = process.Id;
        }
        catch
        {
            return;
        }

        try
        {
            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
                RunKiller("taskkill.exe", $"/PID {pid} /T /F");
            }
            else
            {
                KillUnixChildren(pid);
            }
        }
        catch
        {
            // Fall through to Process.Kill.
        }

        try
        {
            if (!process.HasExited)
            {
                process.Kill();
            }
        }
        catch
        {
            // Process may have exited concurrently.
        }
    }

    private static void KillUnixChildren(int parentPid)
    {
        // Terminate direct descendants by exact PPID, never by image name.
        RunKiller("pkill", $"-KILL -P {parentPid}");
    }

    private static void RunKiller(string fileName, string arguments)
    {
        using var killer = Process.Start(new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        });

        killer?.WaitForExit(2000);
    }

    private static async Task<T> WaitWithCancellationAsync<T>(Task<T> task, CancellationToken cancellationToken)
    {
        if (cancellationToken.CanBeCanceled)
        {
            var cancelTask = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            var completed = await Task.WhenAny(task, cancelTask).ConfigureAwait(false);
            if (completed != task)
            {
                ObserveLateException(task);
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        return await task.ConfigureAwait(false);
    }

    private static void ObserveLateException(Task task)
    {
        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static DiagnosticServerCancellationData? ExtractCancellationData(RemoteInvocationException ex)
    {
        if (ex.DeserializedErrorData is DiagnosticServerCancellationData typed)
        {
            return typed;
        }

        if (ex.ErrorData is DiagnosticServerCancellationData rawTyped)
        {
            return rawTyped;
        }

        if (ex.ErrorData is JToken token)
        {
            return token.ToObject<DiagnosticServerCancellationData>(JsonSerializer.Create(QualorJson.Settings));
        }

        return null;
    }

    private static string QuoteArgument(string arg)
    {
        if (arg.Length == 0)
        {
            return "\"\"";
        }

        var needsQuotes = false;
        for (var i = 0; i < arg.Length; i++)
        {
            var c = arg[i];
            if (char.IsWhiteSpace(c) || c == '"')
            {
                needsQuotes = true;
                break;
            }
        }

        if (!needsQuotes)
        {
            return arg;
        }

        var sb = new StringBuilder(arg.Length + 4);
        sb.Append('"');
        var backslashes = 0;
        for (var i = 0; i < arg.Length; i++)
        {
            var c = arg[i];
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            }
            else
            {
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }

                sb.Append(c);
            }
        }

        if (backslashes > 0)
        {
            sb.Append('\\', backslashes * 2);
        }

        sb.Append('"');
        return sb.ToString();
    }

    private object?[] HandleConfiguration(ConfigurationParams? request)
    {
        var items = request?.Items ?? new List<ConfigurationItem>();
        var result = new object?[items.Count];
        var provider = _options.SettingsProvider ?? (_ => new QualorLspSettings());

        for (var i = 0; i < items.Count; i++)
        {
            var item = items[i];
            result[i] = string.Equals(item.Section, "qualor", StringComparison.Ordinal)
                ? provider(item.ScopeUri)
                : null;
        }

        return result;
    }

    private Task<SelectProjectResult> HandleSelectProjectAsync(
        SelectProjectParams? request,
        CancellationToken cancellationToken)
    {
        var handler = _options.SelectProjectHandler;
        if (handler is null || request is null)
        {
            return Task.FromResult(new SelectProjectResult { ProjectId = null });
        }

        return handler(request, cancellationToken);
    }

    private void HandleBinding(QualorBinding? binding)
    {
        if (binding is not null)
        {
            BindingReceived?.Invoke(this, binding);
        }
    }

    private void HandleEngines(EnginesParams? engines)
    {
        if (engines is not null)
        {
            EnginesReceived?.Invoke(this, engines);
        }
    }

    private void HandleTokenExpired(TokenExpiredParams? parameters)
    {
        if (parameters is not null)
        {
            TokenExpiredReceived?.Invoke(this, parameters);
        }
    }

    private void HandleDiagnosticRefresh()
    {
        DiagnosticsRefreshRequested?.Invoke(this, EventArgs.Empty);
    }

    private void HandleLogMessage(JObject? payload, bool isShowMessage)
    {
        if (payload is null)
        {
            return;
        }

        var type = payload.Value<int?>("type") ?? LspInfoLevel;
        var masked = RedactingLogger.Mask(payload.Value<string>("message"));

        if (_options.Logger is { } logger)
        {
            if (type <= LspErrorLevel)
            {
                logger.Error(masked);
            }
            else if (type == LspWarnLevel)
            {
                logger.Warn(masked);
            }
            else
            {
                logger.Info(masked);
            }
        }

        var args = new LspLogMessageEventArgs(type, masked);
        if (isShowMessage)
        {
            ShowMessageReceived?.Invoke(this, args);
        }
        else
        {
            LogMessageReceived?.Invoke(this, args);
        }
    }

    private sealed class LspJsonRpc : JsonRpc
    {
        public LspJsonRpc(IJsonRpcMessageHandler messageHandler)
            : base(messageHandler)
        {
        }

        protected override Type? GetErrorDetailsDataType(JsonRpcError error)
        {
            if (error.Error?.Code == (JsonRpcErrorCode)ServerCancelledCode)
            {
                return typeof(DiagnosticServerCancellationData);
            }

            return base.GetErrorDetailsDataType(error);
        }
    }

    private sealed class WorkspaceFoldersChangePayload
    {
        [JsonProperty("event")]
        public WorkspaceFoldersEventPayload Event { get; set; } = new();
    }

    private sealed class WorkspaceFoldersEventPayload
    {
        [JsonProperty("added")]
        public IReadOnlyList<WorkspaceFolder> Added { get; set; } = Array.Empty<WorkspaceFolder>();

        [JsonProperty("removed")]
        public IReadOnlyList<WorkspaceFolder> Removed { get; set; } = Array.Empty<WorkspaceFolder>();
    }

    private sealed class ConfigurationChangePayload
    {
        [JsonProperty("settings", NullValueHandling = NullValueHandling.Include)]
        public object? Settings { get; set; }
    }

    private sealed class RpcCallbacks
    {
        private readonly QualorLspClient _owner;

        public RpcCallbacks(QualorLspClient owner)
        {
            _owner = owner;
        }

        [JsonRpcMethod("workspace/configuration", UseSingleObjectParameterDeserialization = true)]
        public object?[] WorkspaceConfiguration(ConfigurationParams? request) =>
            _owner.HandleConfiguration(request);

        [JsonRpcMethod(QualorMethods.SelectProject, UseSingleObjectParameterDeserialization = true)]
        public Task<SelectProjectResult> SelectProjectAsync(
            SelectProjectParams? request,
            CancellationToken cancellationToken) =>
            _owner.HandleSelectProjectAsync(request, cancellationToken);

        [JsonRpcMethod(QualorMethods.Binding, UseSingleObjectParameterDeserialization = true)]
        public void Binding(QualorBinding? binding) =>
            _owner.HandleBinding(binding);

        [JsonRpcMethod(QualorMethods.Engines, UseSingleObjectParameterDeserialization = true)]
        public void Engines(EnginesParams? engines) =>
            _owner.HandleEngines(engines);

        [JsonRpcMethod(QualorMethods.TokenExpired, UseSingleObjectParameterDeserialization = true)]
        public void TokenExpired(TokenExpiredParams? parameters) =>
            _owner.HandleTokenExpired(parameters);

        [JsonRpcMethod("workspace/diagnostic/refresh", UseSingleObjectParameterDeserialization = true)]
        public object? DiagnosticRefresh(JToken? _ = null)
        {
            _owner.HandleDiagnosticRefresh();
            return null;
        }

        [JsonRpcMethod("window/logMessage", UseSingleObjectParameterDeserialization = true)]
        public void LogMessage(JObject? payload) =>
            _owner.HandleLogMessage(payload, isShowMessage: false);

        [JsonRpcMethod("window/showMessage", UseSingleObjectParameterDeserialization = true)]
        public void ShowMessage(JObject? payload) =>
            _owner.HandleLogMessage(payload, isShowMessage: true);

        [JsonRpcMethod("client/registerCapability", UseSingleObjectParameterDeserialization = true)]
        public object? RegisterCapability(JToken? _ = null) => null;

        [JsonRpcMethod("client/unregisterCapability", UseSingleObjectParameterDeserialization = true)]
        public object? UnregisterCapability(JToken? _ = null) => null;
    }
}
