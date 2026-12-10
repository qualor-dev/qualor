using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.Threading;
using Qualor.VisualStudio.Core.Lsp;

namespace Qualor.VisualStudio.Services;

/// <summary>
/// Writes Qualor diagnostic logs to the Visual Studio Output Window ("Qualor" pane),
/// always redacting tokens and Bearer credentials through <see cref="RedactingLogger"/>.
/// </summary>
public sealed class OutputWindowLogger
{
    public static readonly Guid QualorOutputPaneGuid = new("D3D9B5A4-4E8B-471A-9E7C-2B6E8C1472A1");
    private const int MaxPendingLines = 500;

    private readonly IServiceProvider _serviceProvider;
    private readonly JoinableTaskFactory _taskFactory;
    private readonly object _gate = new();
    private readonly Queue<string> _pendingLines = new();
    private IVsOutputWindowPane? _pane;
    private bool _flushScheduled;

    public OutputWindowLogger(IServiceProvider serviceProvider, JoinableTaskFactory? taskFactory = null)
    {
        _serviceProvider = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        _taskFactory = taskFactory ?? ThreadHelper.JoinableTaskFactory;
        RedactingLogger = new RedactingLogger(EnqueueLine);
    }

    public RedactingLogger RedactingLogger { get; }

    public void Info(string message) => RedactingLogger.Info(message);

    public void Warn(string message) => RedactingLogger.Warn(message);

    public void Error(string message) => RedactingLogger.Error(message);

    public void Error(string message, Exception exception) => RedactingLogger.Error(message, exception);

    public async Task ShowAsync(CancellationToken cancellationToken = default)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        var pane = EnsurePaneOnUiThread();
        pane?.Activate();

        if (_serviceProvider.GetService(typeof(SVsUIShell)) is IVsUIShell uiShell)
        {
            var outputToolWindowGuid = VSConstants.StandardToolWindows.Output;
            if (ErrorHandler.Succeeded(uiShell.FindToolWindow(
                    (uint)__VSFINDTOOLWIN.FTW_fForceCreate,
                    ref outputToolWindowGuid,
                    out var frame)) &&
                frame is not null)
            {
                ErrorHandler.ThrowOnFailure(frame.Show());
            }
        }
    }

    private void EnqueueLine(string redactedLine)
    {
        var shouldSchedule = false;
        lock (_gate)
        {
            if (_pendingLines.Count >= MaxPendingLines)
            {
                _pendingLines.Dequeue();
            }

            _pendingLines.Enqueue(redactedLine);
            if (!_flushScheduled)
            {
                _flushScheduled = true;
                shouldSchedule = true;
            }
        }

        if (shouldSchedule)
        {
            _taskFactory.RunAsync(FlushAsync).FileAndForget("qualor/output/flush");
        }
    }

    private async Task FlushAsync()
    {
        try
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
            var pane = EnsurePaneOnUiThread();
            if (pane is null)
            {
                lock (_gate)
                {
                    _flushScheduled = false;
                }

                return;
            }

            while (true)
            {
                string batch;
                lock (_gate)
                {
                    if (_pendingLines.Count == 0)
                    {
                        _flushScheduled = false;
                        return;
                    }

                    var sb = new StringBuilder();
                    while (_pendingLines.Count > 0)
                    {
                        sb.AppendLine(_pendingLines.Dequeue());
                    }

                    batch = sb.ToString();
                }

                pane.OutputStringThreadSafe(batch);
            }
        }
        catch
        {
            lock (_gate)
            {
                _flushScheduled = false;
            }
        }
    }

    private IVsOutputWindowPane? EnsurePaneOnUiThread()
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        if (_pane is not null)
        {
            return _pane;
        }

        if (_serviceProvider.GetService(typeof(SVsOutputWindow)) is not IVsOutputWindow outputWindow)
        {
            return null;
        }

        var guid = QualorOutputPaneGuid;
        if (ErrorHandler.Failed(outputWindow.GetPane(ref guid, out var existing)) || existing is null)
        {
            outputWindow.CreatePane(ref guid, "Qualor", fInitVisible: 1, fClearWithSolution: 0);
            outputWindow.GetPane(ref guid, out existing);
        }

        _pane = existing;
        return _pane;
    }
}
