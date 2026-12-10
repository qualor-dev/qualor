using System;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.Threading;
using Qualor.VisualStudio.Core.State;

namespace Qualor.VisualStudio.Services;

/// <summary>
/// Pushes <see cref="StatusBarModel"/> updates to Visual Studio's native <see cref="IVsStatusbar"/>.
/// </summary>
public sealed class StatusBarController : IDisposable
{
    private readonly IServiceProvider _serviceProvider;
    private readonly StatusBarModel _model;
    private readonly JoinableTaskFactory _taskFactory;
    private bool _disposed;

    public StatusBarController(
        IServiceProvider serviceProvider,
        StatusBarModel model,
        JoinableTaskFactory? taskFactory = null)
    {
        _serviceProvider = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        _model = model ?? throw new ArgumentNullException(nameof(model));
        _taskFactory = taskFactory ?? ThreadHelper.JoinableTaskFactory;
        _model.Changed += OnModelChanged;
        ApplySnapshot(_model.Current);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _model.Changed -= OnModelChanged;
    }

    private void OnModelChanged(object? sender, EventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        ApplySnapshot(_model.Current);
    }

    private void ApplySnapshot(StatusBarSnapshot snapshot)
    {
        _taskFactory.RunAsync(async () =>
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
            if (_disposed)
            {
                return;
            }

            if (_serviceProvider.GetService(typeof(SVsStatusbar)) is not IVsStatusbar statusbar)
            {
                return;
            }

            if (ErrorHandler.Succeeded(statusbar.IsFrozen(out var frozen)) && frozen == 0)
            {
                statusbar.SetText(snapshot.Text);
            }
        }).FileAndForget("qualor/statusBar/update");
    }
}
