using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class DiagnosticPullCoordinatorTests
{
    private static LspDiagnostic MakeDiagnostic(string ruleKey, string message, int line = 0) => new()
    {
        Range = new LspRange(new LspPosition(line, 0), new LspPosition(line, 10)),
        Severity = 1,
        Code = ruleKey,
        Source = "Qualor",
        Message = message,
        Data = Newtonsoft.Json.Linq.JObject.FromObject(new QualorDiagnosticData
        {
            RuleKey = ruleKey,
            Engine = "qualor",
            Origin = "local",
            FolderUri = "file:///c:/repo",
        }, Newtonsoft.Json.JsonSerializer.Create(QualorJson.Settings)),
    };

    private static DocumentDiagnosticReport FullReport(string? resultId, params LspDiagnostic[] items) => new()
    {
        Kind = "full",
        ResultId = resultId,
        Items = new List<LspDiagnostic>(items),
    };

    private static DocumentDiagnosticReport UnchangedReport(string? resultId) => new()
    {
        Kind = "unchanged",
        ResultId = resultId,
    };

    [Fact]
    public async Task OpenChangeSave_PullsDiagnostics_UpdatesStoreAndPreviousResultId()
    {
        const string uri = "file:///c:/repo/Program.cs";
        var store = new DiagnosticStore();
        var transport = new FakeTransport();
        var changedEvents = new List<string?>();
        store.DiagnosticsChanged += (_, e) => changedEvents.Add(e.DocumentUri);

        transport.EnqueueResponse(uri, FullReport("1:aaa", MakeDiagnostic("qualor:cwe-89", "SQL injection", 4)));
        transport.EnqueueResponse(uri, FullReport("2:bbb", MakeDiagnostic("qualor:cwe-79", "XSS", 9)));
        transport.EnqueueResponse(uri, FullReport("3:ccc"));

        using var coordinator = new DiagnosticPullCoordinator(transport, store);

        await coordinator.NotifyOpenedAsync(uri);
        Assert.Null(transport.RecordedCalls[0].PreviousResultId);
        Assert.Equal("1:aaa", coordinator.GetPreviousResultId(uri));
        var openDiags = store.GetDiagnostics(uri);
        Assert.Single(openDiags);
        Assert.Equal("qualor:cwe-89", openDiags[0].Code);

        await coordinator.NotifyChangedAsync(uri);
        Assert.Equal("1:aaa", transport.RecordedCalls[1].PreviousResultId);
        Assert.Equal("2:bbb", coordinator.GetPreviousResultId(uri));
        var changeDiags = store.GetDiagnostics(uri);
        Assert.Single(changeDiags);
        Assert.Equal("qualor:cwe-79", changeDiags[0].Code);

        await coordinator.NotifySavedAsync(uri);
        Assert.Equal("2:bbb", transport.RecordedCalls[2].PreviousResultId);
        Assert.Equal("3:ccc", coordinator.GetPreviousResultId(uri));
        Assert.Empty(store.GetDiagnostics(uri));
        Assert.Equal(3, changedEvents.Count);
    }

    [Fact]
    public async Task UnchangedReport_PreservesExistingDiagnostics_AndUpdatesResultId()
    {
        const string uri = "file:///c:/repo/App.cs";
        var store = new DiagnosticStore();
        var transport = new FakeTransport();

        transport.EnqueueResponse(uri, FullReport("1:abc", MakeDiagnostic("qualor:cwe-89", "SQLi", 2)));
        transport.EnqueueResponse(uri, UnchangedReport("2:abc"));

        using var coordinator = new DiagnosticPullCoordinator(transport, store);

        await coordinator.NotifyOpenedAsync(uri);
        var before = store.GetDiagnostics(uri);
        Assert.Single(before);

        var eventCountAfterOpen = 0;
        store.DiagnosticsChanged += (_, _) => eventCountAfterOpen++;

        await coordinator.NotifySavedAsync(uri);
        Assert.Equal("1:abc", transport.RecordedCalls[1].PreviousResultId);
        Assert.Equal("2:abc", coordinator.GetPreviousResultId(uri));
        var after = store.GetDiagnostics(uri);
        Assert.Single(after);
        Assert.Equal("SQLi", after[0].Message);
        Assert.Equal(0, eventCountAfterOpen);
    }

    [Fact]
    public async Task RapidEdits_CancelSupersededPull_AndIgnoreOutOfOrderLateResponse()
    {
        const string uri = "file:///c:/repo/Fast.cs";
        var store = new DiagnosticStore();
        var pull1Started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releasePull1 = new TaskCompletionSource<DocumentDiagnosticReport>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releasePull2 = new TaskCompletionSource<DocumentDiagnosticReport>(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancellationStates = new List<CancellationToken>();

        var callIndex = 0;
        var transport = new DelegateTransport((reqUri, prevId, ct) =>
        {
            var index = Interlocked.Increment(ref callIndex);
            cancellationStates.Add(ct);
            if (index == 1)
            {
                pull1Started.TrySetResult(true);
                return releasePull1.Task;
            }

            return releasePull2.Task;
        });

        using var coordinator = new DiagnosticPullCoordinator(transport, store);

        var task1 = coordinator.NotifyOpenedAsync(uri);
        await pull1Started.Task;

        // Rapid edit supersedes pull 1 while pull 1 is still in flight.
        var task2 = coordinator.NotifyChangedAsync(uri);
        Assert.True(cancellationStates[0].IsCancellationRequested);
        Assert.False(cancellationStates[1].IsCancellationRequested);

        // Complete pull 2 first with newer diagnostics.
        releasePull2.SetResult(FullReport("2:newer", MakeDiagnostic("qualor:new", "Newer finding", 10)));
        await task2;

        // Now resolve pull 1 out-of-order (simulating a server that ignored $/cancelRequest).
        releasePull1.SetResult(FullReport("1:stale", MakeDiagnostic("qualor:stale", "Stale finding", 1)));
        await task1;

        var current = store.GetDiagnostics(uri);
        Assert.Single(current);
        Assert.Equal("qualor:new", current[0].Code);
        Assert.Equal("2:newer", coordinator.GetPreviousResultId(uri));
    }

    [Fact]
    public async Task ServerCancelled_WithRetriggerTrue_RetriesWithBoundedBackoffAndSucceeds()
    {
        const string uri = "file:///c:/repo/Retry.cs";
        var store = new DiagnosticStore();
        var delays = new List<TimeSpan>();
        var attempts = 0;

        var transport = new DelegateTransport((reqUri, prevId, ct) =>
        {
            attempts++;
            if (attempts <= 2)
            {
                throw new LspServerCancelledException(-32802, retriggerRequest: true, "superseded");
            }

            return Task.FromResult(FullReport("3:ok", MakeDiagnostic("qualor:cwe-22", "Path traversal", 7)));
        });

        using var coordinator = new DiagnosticPullCoordinator(
            transport,
            store,
            delayAsync: (span, ct) =>
            {
                delays.Add(span);
                return Task.CompletedTask;
            },
            maxServerCancelledRetries: 5);

        await coordinator.NotifyOpenedAsync(uri);

        Assert.Equal(3, attempts);
        Assert.Equal(2, delays.Count);
        Assert.True(delays[1] >= delays[0]);
        Assert.Equal("3:ok", coordinator.GetPreviousResultId(uri));
        var diags = store.GetDiagnostics(uri);
        Assert.Single(diags);
        Assert.Equal("qualor:cwe-22", diags[0].Code);
    }

    [Fact]
    public async Task ServerCancelled_WithRetriggerFalse_StopsWithoutRetrying()
    {
        const string uri = "file:///c:/repo/NoRetry.cs";
        var store = new DiagnosticStore();
        var delays = new List<TimeSpan>();
        var attempts = 0;

        var transport = new DelegateTransport((_, _, _) =>
        {
            attempts++;
            if (attempts == 1)
            {
                return Task.FromResult(FullReport("1:initial", MakeDiagnostic("qualor:keep", "Existing", 1)));
            }

            throw new LspServerCancelledException(-32802, retriggerRequest: false, "server busy");
        });

        using var coordinator = new DiagnosticPullCoordinator(
            transport,
            store,
            delayAsync: (span, _) =>
            {
                delays.Add(span);
                return Task.CompletedTask;
            });

        await coordinator.NotifyOpenedAsync(uri);
        await coordinator.NotifyChangedAsync(uri);

        Assert.Equal(2, attempts);
        Assert.Empty(delays);
        Assert.Single(store.GetDiagnostics(uri));
        Assert.Equal("qualor:keep", store.GetDiagnostics(uri)[0].Code);
    }

    [Fact]
    public async Task ServerCancelled_RespectsMaxRetriesBound()
    {
        const string uri = "file:///c:/repo/Exhaust.cs";
        var store = new DiagnosticStore();
        var delays = new List<TimeSpan>();
        var attempts = 0;

        var transport = new DelegateTransport((_, _, _) =>
        {
            attempts++;
            throw new LspServerCancelledException(-32802, retriggerRequest: true, "always cancelled");
        });

        using var coordinator = new DiagnosticPullCoordinator(
            transport,
            store,
            delayAsync: (span, _) =>
            {
                delays.Add(span);
                return Task.CompletedTask;
            },
            maxServerCancelledRetries: 3);

        await coordinator.NotifyOpenedAsync(uri);

        Assert.Equal(4, attempts); // 1 initial + 3 retries
        Assert.Equal(3, delays.Count);
        Assert.Empty(store.GetDiagnostics(uri));
    }

    [Fact]
    public async Task WorkspaceDiagnosticRefresh_RePullsOnlyOpenDocs_AndCloseClearsDiagnostics()
    {
        const string uriOpen1 = "file:///c:/repo/A.cs";
        const string uriOpen2 = "file:///c:/repo/B.cs";
        const string uriClosed = "file:///c:/repo/C.cs";

        var store = new DiagnosticStore();
        var transport = new FakeTransport();

        transport.EnqueueResponse(uriOpen1, FullReport("a1", MakeDiagnostic("r1", "m1")));
        transport.EnqueueResponse(uriOpen2, FullReport("b1", MakeDiagnostic("r2", "m2")));
        transport.EnqueueResponse(uriClosed, FullReport("c1", MakeDiagnostic("r3", "m3")));

        using var coordinator = new DiagnosticPullCoordinator(transport, store);

        await coordinator.NotifyOpenedAsync(uriOpen1);
        await coordinator.NotifyOpenedAsync(uriOpen2);
        await coordinator.NotifyOpenedAsync(uriClosed);
        Assert.Equal(3, store.TotalCount);

        coordinator.NotifyClosed(uriClosed);
        Assert.False(coordinator.IsOpen(uriClosed));
        Assert.Empty(store.GetDiagnostics(uriClosed));
        Assert.Equal(2, store.TotalCount);

        transport.EnqueueResponse(uriOpen1, FullReport("a2", MakeDiagnostic("r1-new", "m1-new")));
        transport.EnqueueResponse(uriOpen2, UnchangedReport("b2"));

        var open1Refreshed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        store.DiagnosticsChanged += (_, e) =>
        {
            if (e.DocumentUri == uriOpen1)
            {
                open1Refreshed.TrySetResult(true);
            }
        };

        transport.RaiseDiagnosticsRefreshRequested();
        var completed = await Task.WhenAny(open1Refreshed.Task, Task.Delay(TimeSpan.FromSeconds(2)));
        Assert.Same(open1Refreshed.Task, completed);

        // Wait briefly for the second open doc pull (UnchangedReport doesn't raise DiagnosticsChanged).
        var deadline = DateTime.UtcNow.AddSeconds(2);
        while (DateTime.UtcNow < deadline && coordinator.GetPreviousResultId(uriOpen2) != "b2")
        {
            await Task.Delay(10);
        }

        // Closed doc must never have been pulled after initial open.
        Assert.DoesNotContain(transport.RecordedCalls, c => c.Uri == uriClosed && c.PreviousResultId is not null);
        Assert.Equal("r1-new", store.GetDiagnostics(uriOpen1)[0].Code);
        Assert.Equal("r2", store.GetDiagnostics(uriOpen2)[0].Code);
        Assert.Equal("b2", coordinator.GetPreviousResultId(uriOpen2));
    }

    [Fact]
    public async Task ExternalCancellation_StopsRetryLoopWithoutUpdatingStore()
    {
        const string uri = "file:///c:/repo/CancelBackoff.cs";
        var store = new DiagnosticStore();
        var waitingInDelay = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var transport = new DelegateTransport((_, _, _) =>
            throw new LspServerCancelledException(-32802, retriggerRequest: true, "busy"));

        using var coordinator = new DiagnosticPullCoordinator(
            transport,
            store,
            delayAsync: async (span, ct) =>
            {
                waitingInDelay.TrySetResult(true);
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
            },
            maxServerCancelledRetries: 5);

        using var cts = new CancellationTokenSource();
        var pullTask = coordinator.NotifyOpenedAsync(uri, cts.Token);
        await waitingInDelay.Task;
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pullTask);
        Assert.Empty(store.GetDiagnostics(uri));
    }

    [Fact]
    public async Task CloseDuringInFlightPull_PreventsStaleWriteAndClearsDiagnostics()
    {
        const string uri = "file:///c:/repo/Closing.cs";
        var store = new DiagnosticStore();
        var pullStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releasePull = new TaskCompletionSource<DocumentDiagnosticReport>(TaskCreationOptions.RunContinuationsAsynchronously);

        var transport = new DelegateTransport((_, _, _) =>
        {
            pullStarted.TrySetResult(true);
            return releasePull.Task;
        });

        using var coordinator = new DiagnosticPullCoordinator(transport, store);

        var pullTask = coordinator.NotifyOpenedAsync(uri);
        await pullStarted.Task;

        coordinator.NotifyClosed(uri);
        releasePull.SetResult(FullReport("1:late", MakeDiagnostic("r-late", "should not appear")));
        await pullTask;

        Assert.Empty(store.GetDiagnostics(uri));
        Assert.False(coordinator.IsOpen(uri));
    }

    private sealed class FakeTransport : IQualorLspTransport
    {
        private readonly ConcurrentDictionary<string, ConcurrentQueue<DocumentDiagnosticReport>> _responses =
            new(StringComparer.OrdinalIgnoreCase);

        public event EventHandler? DiagnosticsRefreshRequested;

        public List<(string Uri, string? PreviousResultId)> RecordedCalls { get; } = new();

        public void EnqueueResponse(string uri, DocumentDiagnosticReport report)
        {
            var queue = _responses.GetOrAdd(uri, _ => new ConcurrentQueue<DocumentDiagnosticReport>());
            queue.Enqueue(report);
        }

        public void RaiseDiagnosticsRefreshRequested() =>
            DiagnosticsRefreshRequested?.Invoke(this, EventArgs.Empty);

        public Task<DocumentDiagnosticReport> PullDiagnosticsAsync(
            string documentUri,
            string? previousResultId,
            CancellationToken cancellationToken = default)
        {
            lock (RecordedCalls)
            {
                RecordedCalls.Add((documentUri, previousResultId));
            }

            cancellationToken.ThrowIfCancellationRequested();

            if (_responses.TryGetValue(documentUri, out var queue) && queue.TryDequeue(out var report))
            {
                return Task.FromResult(report);
            }

            return Task.FromResult(new DocumentDiagnosticReport { Kind = "full", Items = new List<LspDiagnostic>() });
        }
    }

    private sealed class DelegateTransport : IQualorLspTransport
    {
        private readonly Func<string, string?, CancellationToken, Task<DocumentDiagnosticReport>> _handler;

        public DelegateTransport(Func<string, string?, CancellationToken, Task<DocumentDiagnosticReport>> handler)
        {
            _handler = handler;
        }

        public event EventHandler? DiagnosticsRefreshRequested
        {
            add { }
            remove { }
        }

        public Task<DocumentDiagnosticReport> PullDiagnosticsAsync(
            string documentUri,
            string? previousResultId,
            CancellationToken cancellationToken = default) =>
            _handler(documentUri, previousResultId, cancellationToken);
    }
}
