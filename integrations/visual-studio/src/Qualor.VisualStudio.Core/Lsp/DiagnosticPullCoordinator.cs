using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;
using StreamJsonRpc;

namespace Qualor.VisualStudio.Core.Lsp;

/// <summary>
/// Coordinates LSP 3.17 pull diagnostics (<c>textDocument/diagnostic</c> and <c>workspace/diagnostic/refresh</c>):
/// tracks open URIs and <c>previousResultId</c>, cancels superseded pulls, preserves diagnostics on
/// <c>unchanged</c> reports, and retries <c>ServerCancelled</c> (<c>-32802</c>) with bounded backoff.
/// </summary>
public sealed class DiagnosticPullCoordinator : IDisposable
{
    private const int RequestCancelledCode = -32800;
    private const int ServerCancelledCode = -32802;
    private static readonly TimeSpan InitialBackoff = TimeSpan.FromMilliseconds(50);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromMilliseconds(1000);

    private readonly IQualorLspTransport _transport;
    private readonly DiagnosticStore _store;
    private readonly RedactingLogger? _logger;
    private readonly Func<TimeSpan, CancellationToken, Task> _delayAsync;
    private readonly int _maxServerCancelledRetries;

    private readonly object _gate = new();
    private readonly Dictionary<string, DocumentState> _documents = new(StringComparer.Ordinal);
    private long _commitSequence;
    private bool _disposed;

    public DiagnosticPullCoordinator(
        IQualorLspTransport transport,
        DiagnosticStore store,
        RedactingLogger? logger = null,
        Func<TimeSpan, CancellationToken, Task>? delayAsync = null,
        int maxServerCancelledRetries = 5)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _logger = logger;
        _delayAsync = delayAsync ?? ((span, ct) => Task.Delay(span, ct));
        if (maxServerCancelledRetries < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxServerCancelledRetries));
        }

        _maxServerCancelledRetries = maxServerCancelledRetries;
        _transport.DiagnosticsRefreshRequested += OnDiagnosticsRefreshRequested;
    }

    public Task NotifyOpenedAsync(string documentUri, CancellationToken cancellationToken = default) =>
        TriggerPullAsync(documentUri, resetResultId: true, cancellationToken);

    public Task NotifyChangedAsync(string documentUri, CancellationToken cancellationToken = default) =>
        TriggerPullAsync(documentUri, resetResultId: false, cancellationToken);

    public Task NotifySavedAsync(string documentUri, CancellationToken cancellationToken = default) =>
        TriggerPullAsync(documentUri, resetResultId: false, cancellationToken);

    public void NotifyClosed(string documentUri)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            return;
        }

        var key = NormalizeUriKey(documentUri);
        CancellationTokenSource? ctsToCancel = null;
        string displayUri;
        long commitVersion;

        lock (_gate)
        {
            if (!_documents.TryGetValue(key, out var state))
            {
                displayUri = documentUri;
                commitVersion = ++_commitSequence;
            }
            else
            {
                displayUri = state.DisplayUri;
                state.IsOpen = false;
                state.Generation++;
                state.PreviousResultId = null;
                ctsToCancel = state.ActiveCts;
                state.ActiveCts = null;
                _documents.Remove(key);
                commitVersion = ++_commitSequence;
            }
        }

        CancelCtsOnly(ctsToCancel);
        _store.ApplyVersioned(displayUri, commitVersion, diagnostics: null);
    }

    public Task NotifyClosedAsync(string documentUri)
    {
        NotifyClosed(documentUri);
        return Task.CompletedTask;
    }

    public Task RefreshAllAsync(CancellationToken cancellationToken = default)
    {
        List<string> openUris;
        lock (_gate)
        {
            if (_disposed || _documents.Count == 0)
            {
                return Task.CompletedTask;
            }

            openUris = new List<string>(_documents.Count);
            foreach (var state in _documents.Values)
            {
                if (state.IsOpen)
                {
                    openUris.Add(state.DisplayUri);
                }
            }
        }

        if (openUris.Count == 0)
        {
            return Task.CompletedTask;
        }

        var tasks = new List<Task>(openUris.Count);
        foreach (var uri in openUris)
        {
            tasks.Add(TriggerPullAsync(uri, resetResultId: false, cancellationToken));
        }

        return Task.WhenAll(tasks);
    }

    public string? GetPreviousResultId(string documentUri)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            return null;
        }

        var key = NormalizeUriKey(documentUri);
        lock (_gate)
        {
            return _documents.TryGetValue(key, out var state) ? state.PreviousResultId : null;
        }
    }

    public bool IsOpen(string documentUri)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            return false;
        }

        var key = NormalizeUriKey(documentUri);
        lock (_gate)
        {
            return _documents.TryGetValue(key, out var state) && state.IsOpen;
        }
    }

    public void Dispose()
    {
        List<CancellationTokenSource?> activeCts;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            activeCts = new List<CancellationTokenSource?>(_documents.Count);
            foreach (var state in _documents.Values)
            {
                state.IsOpen = false;
                state.Generation++;
                activeCts.Add(state.ActiveCts);
                state.ActiveCts = null;
            }

            _documents.Clear();
        }

        _transport.DiagnosticsRefreshRequested -= OnDiagnosticsRefreshRequested;
        foreach (var cts in activeCts)
        {
            CancelCtsOnly(cts);
        }
    }

    private async Task TriggerPullAsync(
        string documentUri,
        bool resetResultId,
        CancellationToken externalCancellationToken)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            throw new ArgumentException("Document URI cannot be empty.", nameof(documentUri));
        }

        externalCancellationToken.ThrowIfCancellationRequested();

        var key = NormalizeUriKey(documentUri);
        DocumentState state;
        long generation;
        string? previousResultId;
        CancellationTokenSource? previousCts;
        CancellationTokenSource pullCts;

        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            if (!_documents.TryGetValue(key, out state!))
            {
                state = new DocumentState(documentUri);
                _documents[key] = state;
            }

            state.IsOpen = true;
            state.Generation++;
            if (resetResultId)
            {
                state.PreviousResultId = null;
            }

            generation = state.Generation;
            previousResultId = state.PreviousResultId;
            previousCts = state.ActiveCts;
            pullCts = CancellationTokenSource.CreateLinkedTokenSource(externalCancellationToken);
            state.ActiveCts = pullCts;
        }

        CancelCtsOnly(previousCts);

        try
        {
            await ExecutePullLoopAsync(key, state, generation, previousResultId, pullCts.Token, externalCancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(state.ActiveCts, pullCts))
                {
                    state.ActiveCts = null;
                }
            }

            pullCts.Dispose();
        }
    }

    private async Task ExecutePullLoopAsync(
        string key,
        DocumentState state,
        long generation,
        string? previousResultId,
        CancellationToken pullToken,
        CancellationToken externalCancellationToken)
    {
        var retryCount = 0;

        while (true)
        {
            if (!IsCurrentGeneration(key, state, generation) || pullToken.IsCancellationRequested)
            {
                return;
            }

            DocumentDiagnosticReport report;
            try
            {
                report = await _transport
                    .PullDiagnosticsAsync(state.DisplayUri, previousResultId, pullToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!externalCancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex) when (IsRequestCancelled(ex))
            {
                return;
            }
            catch (Exception ex) when (TryExtractServerCancelled(ex, out var retrigger))
            {
                if (!retrigger || retryCount >= _maxServerCancelledRetries)
                {
                    return;
                }

                if (!IsCurrentGeneration(key, state, generation) || pullToken.IsCancellationRequested)
                {
                    return;
                }

                var delay = ComputeBackoff(retryCount);
                retryCount++;
                try
                {
                    await _delayAsync(delay, pullToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!externalCancellationToken.IsCancellationRequested)
                {
                    return;
                }

                continue;
            }
            catch (Exception ex)
            {
                _logger?.Warn($"Pulling diagnostics for {state.DisplayUri} failed: {ex.Message}");
                return;
            }

            CommitReport(key, state, generation, report);
            return;
        }
    }

    private void CommitReport(
        string key,
        DocumentState state,
        long generation,
        DocumentDiagnosticReport? report)
    {
        if (report is null)
        {
            return;
        }

        var isUnchanged = string.Equals(report.Kind, "unchanged", StringComparison.OrdinalIgnoreCase);
        long? commitVersion = null;
        IReadOnlyList<LspDiagnostic>? itemsToWrite = null;

        lock (_gate)
        {
            if (_disposed ||
                !state.IsOpen ||
                state.Generation != generation ||
                !_documents.TryGetValue(key, out var active) ||
                !ReferenceEquals(active, state))
            {
                return;
            }

            if (isUnchanged)
            {
                if (!string.IsNullOrEmpty(report.ResultId))
                {
                    state.PreviousResultId = report.ResultId;
                }

                return;
            }

            state.PreviousResultId = report.ResultId;
            commitVersion = ++_commitSequence;
            itemsToWrite = (IReadOnlyList<LspDiagnostic>?)report.Items ?? Array.Empty<LspDiagnostic>();
        }

        if (commitVersion.HasValue && itemsToWrite is not null)
        {
            _store.ApplyVersioned(state.DisplayUri, commitVersion.Value, itemsToWrite);
        }
    }

    private bool IsCurrentGeneration(string key, DocumentState state, long generation)
    {
        lock (_gate)
        {
            return !_disposed &&
                   state.IsOpen &&
                   state.Generation == generation &&
                   _documents.TryGetValue(key, out var current) &&
                   ReferenceEquals(current, state);
        }
    }

    private async void OnDiagnosticsRefreshRequested(object? sender, EventArgs e)
    {
        try
        {
            await RefreshAllAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger?.Warn($"Handling workspace/diagnostic/refresh failed: {ex.Message}");
        }
    }

    private static TimeSpan ComputeBackoff(int retryIndex)
    {
        var multiplier = 1 << Math.Min(retryIndex, 10);
        var candidateMs = InitialBackoff.TotalMilliseconds * multiplier;
        var boundedMs = Math.Min(candidateMs, MaxBackoff.TotalMilliseconds);
        return TimeSpan.FromMilliseconds(boundedMs);
    }

    private static bool IsRequestCancelled(Exception ex) =>
        ex is RemoteInvocationException remote && remote.ErrorCode == RequestCancelledCode;

    private static bool TryExtractServerCancelled(Exception ex, out bool retriggerRequest)
    {
        if (ex is LspServerCancelledException lspCancelled && lspCancelled.ErrorCode == ServerCancelledCode)
        {
            retriggerRequest = lspCancelled.RetriggerRequest;
            return true;
        }

        if (ex is RemoteInvocationException remote && remote.ErrorCode == ServerCancelledCode)
        {
            var data =
                remote.DeserializedErrorData as DiagnosticServerCancellationData ??
                remote.ErrorData as DiagnosticServerCancellationData ??
                (remote.ErrorData as JToken)?.ToObject<DiagnosticServerCancellationData>(
                    JsonSerializer.Create(QualorJson.Settings));
            retriggerRequest = data?.RetriggerRequest ?? false;
            return true;
        }

        retriggerRequest = false;
        return false;
    }

    private static void CancelCtsOnly(CancellationTokenSource? cts)
    {
        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed by completing task.
        }
    }

    private static string NormalizeUriKey(string uri) =>
        DiagnosticStore.NormalizeDocumentUri(uri).Key;

    private sealed class DocumentState
    {
        public DocumentState(string displayUri)
        {
            DisplayUri = displayUri;
        }

        public string DisplayUri { get; }
        public bool IsOpen { get; set; }
        public long Generation { get; set; }
        public string? PreviousResultId { get; set; }
        public CancellationTokenSource? ActiveCts { get; set; }
    }
}
