using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.ComponentModelHost;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.Threading;
using Microsoft.VisualStudio.Workspace.VSIntegration.Contracts;
using Qualor.VisualStudio.Core.Settings;

namespace Qualor.VisualStudio.Services;

public sealed class WorkspaceChangedEventArgs : EventArgs
{
    public WorkspaceChangedEventArgs(string? workspaceRoot)
    {
        WorkspaceRoot = workspaceRoot;
    }

    public string? WorkspaceRoot { get; }
}

/// <summary>
/// Tracks Solution mode (<see cref="IVsSolution"/>) and Open Folder mode (<see cref="IVsFolderWorkspaceService"/>),
/// resolving the repository root via <see cref="WorkspaceRootResolver"/>.
/// </summary>
public sealed class WorkspaceMonitor : IVsSolutionEvents, IDisposable
{
    private readonly IServiceProvider _serviceProvider;
    private readonly OutputWindowLogger _logger;
    private readonly JoinableTaskFactory _taskFactory;
    private readonly object _gate = new();

    private IVsSolution? _solution;
    private uint _solutionEventsCookie = VSConstants.VSCOOKIE_NIL;
    private IVsFolderWorkspaceService? _folderWorkspaceService;
    private bool _started;
    private bool _disposed;
    private string? _currentWorkspaceRoot;

    public WorkspaceMonitor(
        IServiceProvider serviceProvider,
        OutputWindowLogger logger,
        JoinableTaskFactory? taskFactory = null)
    {
        _serviceProvider = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _taskFactory = taskFactory ?? ThreadHelper.JoinableTaskFactory;
    }

    public event EventHandler<WorkspaceChangedEventArgs>? WorkspaceChanged;

    public string? CurrentWorkspaceRoot
    {
        get
        {
            lock (_gate)
            {
                return _currentWorkspaceRoot;
            }
        }
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        if (_disposed || _started)
        {
            return;
        }

        _started = true;

        _solution = _serviceProvider.GetService(typeof(SVsSolution)) as IVsSolution;
        if (_solution is not null)
        {
            _solution.AdviseSolutionEvents(this, out _solutionEventsCookie);
        }

        try
        {
            if (_serviceProvider.GetService(typeof(SComponentModel)) is IComponentModel componentModel)
            {
                _folderWorkspaceService = componentModel.GetService<IVsFolderWorkspaceService>();
                if (_folderWorkspaceService is not null)
                {
                    _folderWorkspaceService.OnActiveWorkspaceChanged += OnActiveFolderWorkspaceChangedAsync;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not attach folder workspace listener: {ex.Message}");
        }

        RefreshOnUiThread();
    }

    public void RefreshOnUiThread()
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        if (_disposed)
        {
            return;
        }

        var next = ResolveCurrentWorkspaceRootOnUiThread();
        UpdateWorkspaceRoot(next);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        var solution = _solution;
        var cookie = _solutionEventsCookie;
        _solution = null;
        _solutionEventsCookie = VSConstants.VSCOOKIE_NIL;

        var folderService = _folderWorkspaceService;
        _folderWorkspaceService = null;

        if (folderService is not null)
        {
            try
            {
                folderService.OnActiveWorkspaceChanged -= OnActiveFolderWorkspaceChangedAsync;
            }
            catch
            {
                // Best-effort cleanup.
            }
        }

        if (solution is not null && cookie != VSConstants.VSCOOKIE_NIL)
        {
            _taskFactory.RunAsync(async () =>
            {
                await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
                try
                {
                    solution.UnadviseSolutionEvents(cookie);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }).FileAndForget("qualor/workspaceMonitor/dispose");
        }
    }

    private string? ResolveCurrentWorkspaceRootOnUiThread()
    {
        ThreadHelper.ThrowIfNotOnUIThread();

        if (_solution is not null &&
            ErrorHandler.Succeeded(_solution.GetSolutionInfo(out var slnDir, out var slnFile, out _)) &&
            !string.IsNullOrWhiteSpace(slnFile) &&
            !string.IsNullOrWhiteSpace(slnDir))
        {
            return NormalizeResolvedPath(WorkspaceRootResolver.ResolveForSolution(slnDir));
        }

        var folderLocation = _folderWorkspaceService?.CurrentWorkspace?.Location;
        if (!string.IsNullOrWhiteSpace(folderLocation))
        {
            return NormalizeResolvedPath(folderLocation!);
        }

        return null;
    }

    private async Task OnActiveFolderWorkspaceChangedAsync(object? sender, EventArgs args)
    {
        if (_disposed)
        {
            return;
        }

        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
        RefreshOnUiThread();
    }

    private void UpdateWorkspaceRoot(string? nextRoot)
    {
        var changed = false;
        lock (_gate)
        {
            if (!string.Equals(_currentWorkspaceRoot, nextRoot, StringComparison.OrdinalIgnoreCase))
            {
                _currentWorkspaceRoot = nextRoot;
                changed = true;
            }
        }

        if (changed)
        {
            WorkspaceChanged?.Invoke(this, new WorkspaceChangedEventArgs(nextRoot));
        }
    }

    private static string NormalizeResolvedPath(string path)
    {
        try
        {
            var full = Path.GetFullPath(path.Trim());
            if (full.Length > 3)
            {
                full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }

            return full;
        }
        catch
        {
            return path.Trim();
        }
    }

    int IVsSolutionEvents.OnAfterOpenProject(IVsHierarchy pHierarchy, int fAdded) => VSConstants.S_OK;
    int IVsSolutionEvents.OnQueryCloseProject(IVsHierarchy pHierarchy, int fRemoving, ref int pfCancel) => VSConstants.S_OK;
    int IVsSolutionEvents.OnBeforeCloseProject(IVsHierarchy pHierarchy, int fRemoved) => VSConstants.S_OK;
    int IVsSolutionEvents.OnAfterLoadProject(IVsHierarchy pStubHierarchy, IVsHierarchy pRealHierarchy) => VSConstants.S_OK;
    int IVsSolutionEvents.OnQueryUnloadProject(IVsHierarchy pRealHierarchy, ref int pfCancel) => VSConstants.S_OK;
    int IVsSolutionEvents.OnBeforeUnloadProject(IVsHierarchy pRealHierarchy, IVsHierarchy pStubHierarchy) => VSConstants.S_OK;

    int IVsSolutionEvents.OnAfterOpenSolution(object pUnkReserved, int fNewSolution)
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        RefreshOnUiThread();
        return VSConstants.S_OK;
    }

    int IVsSolutionEvents.OnQueryCloseSolution(object pUnkReserved, ref int pfCancel) => VSConstants.S_OK;
    int IVsSolutionEvents.OnBeforeCloseSolution(object pUnkReserved) => VSConstants.S_OK;

    int IVsSolutionEvents.OnAfterCloseSolution(object pUnkReserved)
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        RefreshOnUiThread();
        return VSConstants.S_OK;
    }
}
