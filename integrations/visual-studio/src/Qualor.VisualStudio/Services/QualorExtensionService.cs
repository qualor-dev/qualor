using System;
using System.Collections.Generic;
using System.ComponentModel.Composition;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.Shell.TableManager;
using Microsoft.VisualStudio.Settings;
using Microsoft.VisualStudio.Threading;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Auth;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Runtime;
using Qualor.VisualStudio.Core.Settings;
using Qualor.VisualStudio.Core.State;
using Qualor.VisualStudio.Editor;
using Qualor.VisualStudio.UI;
using VsShellSettingsManager = Microsoft.VisualStudio.Shell.Settings.ShellSettingsManager;

namespace Qualor.VisualStudio.Services;

[Export(typeof(IQualorExtensionService))]
[PartCreationPolicy(CreationPolicy.Shared)]
public sealed class QualorExtensionService : IQualorExtensionService, IDisposable
{
    private const string SettingsCollection = "Qualor";
    private const string ConfirmedOriginsSetting = "ConfirmedOrigins";
    private const string SelectedProjectSettingPrefix = "SelectedProject.";
    private const string DismissedProjectSettingPrefix = "DismissedProject.";
    private const string NotOnServerMessage = "This finding is not on the server yet. Mark it after the next analysis.";

    private readonly IServiceProvider _serviceProvider;
    private readonly JoinableTaskCollection _taskCollection;
    private readonly JoinableTaskFactory _taskFactory;
    private readonly OutputWindowLogger _logger;
    private readonly WindowsCredentialStore _secretStore;
    private readonly WorkspaceMonitor _workspaceMonitor;
    private readonly StatusBarController _statusBarController;
    private readonly QualorErrorListSource _errorListSource;
    private readonly RuntimeManager _runtimeManager;
    private readonly CrashTracker _crashTracker;
    private readonly TokenRefresher _tokenRefresher;
    private readonly TokenPusher _tokenPusher;
    private readonly ServerConfirmations _confirmations = new();

    private readonly SemaphoreSlim _initGate = new(1, 1);
    private readonly SemaphoreSlim _lspGate = new(1, 1);
    private readonly SemaphoreSlim _projectPickGate = new(1, 1);
    private readonly SemaphoreSlim _issuesUpdateGate = new(1, 1);
    private readonly SemaphoreSlim _docSyncGate = new(1, 1);
    private readonly object _stateGate = new();
    private readonly object _docsGate = new();
    private readonly object _clientGate = new();
    private readonly object _uiViewModelsGate = new();
    private readonly object _refreshHttpGate = new();
    private HttpClient? _refreshHttpClient;
    private string? _refreshHttpCaFile;

    private readonly Dictionary<string, OpenDocumentEntry> _openDocuments = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IReadOnlyList<ProjectRef>> _lastProjectCandidates = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _promptedOriginsForWorkspace = new(StringComparer.OrdinalIgnoreCase);

    private IQualorUiActions _uiActions;
    private QualorUserSettings _userSettings = new();
    private QualorClientGate _currentGate = QualorClientGate.Starting;
    private RuntimeDownloadProgress? _lastRuntimeProgress;
    private string? _lastRuntimeError;
    private string? _stopReason;

    private string? _activeWorkspaceRoot;
    private string? _activeWorkspaceFolderUri;
    private ServerCommandResult? _lastLaunchCommand;
    private QualorLspClient? _client;
    private DiagnosticPullCoordinator? _pullCoordinator;
    private Action? _detachClientEvents;
    private long _clientGeneration;
    private volatile bool _intentionalStop;
    private bool _initialized;
    private bool _packageAttached;
    private Action<string?>? _persistUserServerUrl;
    private Action<Type>? _showOptionPage;
    private volatile bool _disposed;

    [ImportingConstructor]
    public QualorExtensionService(
        [Import] SVsServiceProvider serviceProvider,
        [Import] ITableManagerProvider tableManagerProvider)
    {
        _serviceProvider = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        if (tableManagerProvider is null)
        {
            throw new ArgumentNullException(nameof(tableManagerProvider));
        }

        ExtensionVersion = ResolveExtensionVersion();
        _taskCollection = ThreadHelper.JoinableTaskContext.CreateCollection();
        _taskFactory = ThreadHelper.JoinableTaskContext.CreateFactory(_taskCollection);
        _logger = new OutputWindowLogger(serviceProvider, _taskFactory);
        _uiActions = new DefaultQualorUiActions(_logger);
        _secretStore = new WindowsCredentialStore();
        SessionStore = new SessionStore(_secretStore);
        DiagnosticStore = new DiagnosticStore();
        BindingStore = new BindingStore();
        ConnectionViewModel = new ConnectionViewModel();
        LocalChecksViewModel = new LocalChecksViewModel();
        StatusBarModel = new StatusBarModel();
        IssuesViewModel = new IssuesViewModel(FetchBranchIssuesAsync, DiagnosticStore);

        _statusBarController = new StatusBarController(serviceProvider, StatusBarModel, _taskFactory);
        _workspaceMonitor = new WorkspaceMonitor(serviceProvider, _logger, _taskFactory);
        _errorListSource = new QualorErrorListSource(tableManagerProvider, DiagnosticStore, () => ActiveWorkspaceRoot);
        _runtimeManager = new RuntimeManager(logger: _logger.RedactingLogger);
        _crashTracker = new CrashTracker();
        _tokenRefresher = new TokenRefresher(
            SessionStore,
            RefreshSessionAsync,
            OnSignedOutFromRefresher,
            logger: _logger.RedactingLogger);
        _tokenPusher = new TokenPusher(
            SessionStore,
            _tokenRefresher,
            GetActiveServersForTokenPush,
            SendTokenNotification,
            logger: _logger.RedactingLogger);

        _workspaceMonitor.WorkspaceChanged += OnWorkspaceChanged;
        BindingStore.BindingChanged += OnBindingChanged;
        BindingStore.EnginesChanged += OnEnginesChanged;
    }

    public string ExtensionVersion { get; }
    internal JoinableTaskFactory TaskFactory => _taskFactory;
    public DiagnosticStore DiagnosticStore { get; }
    public BindingStore BindingStore { get; }
    public ConnectionViewModel ConnectionViewModel { get; }
    public IssuesViewModel IssuesViewModel { get; }
    public LocalChecksViewModel LocalChecksViewModel { get; }
    public StatusBarModel StatusBarModel { get; }
    public SessionStore SessionStore { get; }

    public string? ActiveWorkspaceRoot
    {
        get
        {
            lock (_stateGate)
            {
                return _activeWorkspaceRoot;
            }
        }
    }

    public string? ActiveWorkspaceFolderUri
    {
        get
        {
            lock (_stateGate)
            {
                return _activeWorkspaceFolderUri;
            }
        }
    }

    public QualorUserSettings CurrentUserSettings
    {
        get
        {
            lock (_stateGate)
            {
                return CloneSettings(_userSettings);
            }
        }
    }

    public QualorClientGate CurrentGate
    {
        get
        {
            lock (_stateGate)
            {
                return _currentGate;
            }
        }
    }

    public IQualorUiActions UiActions
    {
        get
        {
            lock (_stateGate)
            {
                return _uiActions;
            }
        }
    }

    public void SetUiActions(IQualorUiActions uiActions)
    {
        if (uiActions is null)
        {
            throw new ArgumentNullException(nameof(uiActions));
        }

        lock (_stateGate)
        {
            _uiActions = uiActions;
        }
    }

    internal void AttachPackage(
        QualorUserSettings initialSettings,
        Action<string?> persistUserServerUrl,
        Action<Type> showOptionPage)
    {
        lock (_stateGate)
        {
            _packageAttached = true;
            _userSettings = CloneSettings(initialSettings);
            _persistUserServerUrl = persistUserServerUrl;
            _showOptionPage = showOptionPage;
        }
    }

    public async Task EnsureInitializedAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed || _initialized)
        {
            return;
        }

        // Load QualorPackage outside _initGate so package initialization cannot deadlock against _initGate.
        bool packageAttached;
        lock (_stateGate)
        {
            packageAttached = _packageAttached;
        }

        if (!packageAttached)
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
            EnsurePackageLoadedOnUiThread();
        }

        var becameInitialized = false;
        await _initGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed || _initialized)
            {
                return;
            }

            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
            EnsurePackageLoadedOnUiThread();
            LoadConfirmedOriginsOnUiThread();

            await _workspaceMonitor.InitializeAsync(cancellationToken).ConfigureAwait(false);
            SetWorkspaceRoot(_workspaceMonitor.CurrentWorkspaceRoot);
            _initialized = true;
            becameInitialized = true;
        }
        finally
        {
            _initGate.Release();
        }

        if (becameInitialized)
        {
            await ApplyWorkspaceStateAsync(isInitialStart: true, cancellationToken).ConfigureAwait(false);
        }
    }

    public void UpdateUserSettings(QualorUserSettings settings)
    {
        if (settings is null)
        {
            throw new ArgumentNullException(nameof(settings));
        }

        var cloned = CloneSettings(settings);
        QualorUserSettings previous;
        lock (_stateGate)
        {
            previous = _userSettings;
            _userSettings = cloned;
        }

        if (!_initialized || _disposed)
        {
            return;
        }

        var launchAffectingChanged =
            !string.Equals(previous.RuntimePath, cloned.RuntimePath, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(previous.NodePath, cloned.NodePath, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(previous.CliPath, cloned.CliPath, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(previous.EnginesPath, cloned.EnginesPath, StringComparison.OrdinalIgnoreCase);

        _taskFactory.RunAsync(async () =>
        {
            try
            {
                if (launchAffectingChanged)
                {
                    _crashTracker.Reset();
                    await StartOrRestartLspAsync(forceRestart: true, CancellationToken.None).ConfigureAwait(false);
                }
                else
                {
                    await NotifyConfigurationAndTokensChangedAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _logger.Error("Applying updated Qualor settings failed", ex);
            }
        }).FileAndForget("qualor/settings/update");
    }

    public void OnDocumentOpened(string filePath, string languageId, string text)
    {
        if (_disposed || string.IsNullOrWhiteSpace(filePath))
        {
            return;
        }

        var uri = TryPathToUri(filePath);
        if (uri is null)
        {
            return;
        }

        OpenDocumentEntry entry;
        lock (_docsGate)
        {
            if (!_openDocuments.TryGetValue(filePath, out entry!))
            {
                entry = new OpenDocumentEntry(filePath, uri, languageId, text ?? string.Empty);
                _openDocuments[filePath] = entry;
            }
            else
            {
                entry.LanguageId = languageId;
                entry.Text = text ?? string.Empty;
            }
        }

        if (!IsInsideActiveWorkspace(filePath))
        {
            return;
        }

        _taskFactory.RunAsync(async () =>
        {
            try
            {
                await EnsureDocumentOpenedOnClientAsync(entry, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.Warn($"Syncing opened document failed: {ex.Message}");
            }
        }).FileAndForget("qualor/document/opened");
    }

    public void OnDocumentChanged(string filePath, string text)
    {
        if (_disposed || string.IsNullOrWhiteSpace(filePath))
        {
            return;
        }

        OpenDocumentEntry? entry;
        lock (_docsGate)
        {
            if (!_openDocuments.TryGetValue(filePath, out entry))
            {
                return;
            }

            entry.Text = text ?? string.Empty;
            entry.Version++;
        }

        if (!IsInsideActiveWorkspace(filePath))
        {
            return;
        }

        _taskFactory.RunAsync(async () =>
        {
            try
            {
                await SyncDocumentChangeAsync(entry, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.Warn($"Syncing changed document failed: {ex.Message}");
            }
        }).FileAndForget("qualor/document/changed");
    }

    public void OnDocumentSaved(string filePath)
    {
        if (_disposed || string.IsNullOrWhiteSpace(filePath))
        {
            return;
        }

        if (string.Equals(Path.GetFileName(filePath), WorkspaceSettingsReader.FileName, StringComparison.OrdinalIgnoreCase) &&
            IsInsideActiveWorkspace(filePath))
        {
            _taskFactory.RunAsync(async () =>
            {
                try
                {
                    await EvaluateWorkspaceConfirmationAsync(promptUser: true, CancellationToken.None).ConfigureAwait(false);
                    await NotifyConfigurationAndTokensChangedAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.Warn($"Reloading workspace settings failed: {ex.Message}");
                }
            }).FileAndForget("qualor/workspaceSettings/reload");
        }

        OpenDocumentEntry? entry;
        lock (_docsGate)
        {
            _openDocuments.TryGetValue(filePath, out entry);
        }

        if (entry is null || !IsInsideActiveWorkspace(filePath))
        {
            return;
        }

        _taskFactory.RunAsync(async () =>
        {
            try
            {
                await SyncDocumentSavedAsync(entry, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.Warn($"Syncing saved document failed: {ex.Message}");
            }
        }).FileAndForget("qualor/document/saved");
    }

    public void OnDocumentClosed(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return;
        }

        OpenDocumentEntry? removed;
        QualorLspClient? sentClient;
        lock (_docsGate)
        {
            if (!_openDocuments.TryGetValue(filePath, out removed))
            {
                removed = null;
                sentClient = null;
            }
            else
            {
                sentClient = removed.SentClient;
                _openDocuments.Remove(filePath);
            }
        }

        var uri = removed?.Uri ?? TryPathToUri(filePath);
        if (uri is null)
        {
            return;
        }

        var (_, pull) = GetActiveClient();
        if (pull is not null)
        {
            pull.NotifyClosed(uri);
        }
        else
        {
            DiagnosticStore.Clear(uri);
        }

        if (sentClient is null)
        {
            return;
        }

        _taskFactory.RunAsync(async () =>
        {
            try
            {
                await _docSyncGate.WaitAsync().ConfigureAwait(false);
                try
                {
                    var (client, _) = GetActiveClient();
                    if (_disposed || client is null || !ReferenceEquals(client, sentClient) || !client.IsRunning)
                    {
                        return;
                    }

                    lock (_docsGate)
                    {
                        if (_openDocuments.ContainsKey(filePath))
                        {
                            return;
                        }
                    }

                    await client.DidCloseAsync(uri).ConfigureAwait(false);
                }
                finally
                {
                    _docSyncGate.Release();
                }
            }
            catch (Exception ex)
            {
                _logger.Warn($"Closing document in LSP failed: {ex.Message}");
            }
        }).FileAndForget("qualor/document/closed");
    }

    public async Task<IReadOnlyList<LspCodeAction>> GetCodeActionsAsync(
        string filePath,
        LspRange range,
        IReadOnlyList<LspDiagnostic> diagnostics,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || diagnostics is null || diagnostics.Count == 0)
        {
            return Array.Empty<LspCodeAction>();
        }

        var uri = TryPathToUri(filePath);
        if (uri is null)
        {
            return Array.Empty<LspCodeAction>();
        }

        var (client, _) = GetActiveClient();
        if (client is not null && client.IsRunning)
        {
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(2));
                var lspActions = await client.CodeActionsAsync(uri, range, diagnostics, timeoutCts.Token)
                    .ConfigureAwait(false);
                if (lspActions.Count > 0)
                {
                    return lspActions;
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Fall back to deterministic client-side action descriptors below.
            }
            catch (Exception ex)
            {
                _logger.Warn($"Fetching code actions from Qualor LSP failed: {ex.Message}");
            }
        }

        return BuildFallbackCodeActions(uri, diagnostics);
    }

    public async Task InvokeCodeActionAsync(LspCodeAction action, CancellationToken cancellationToken = default)
    {
        if (action?.Command is null)
        {
            return;
        }

        var cmd = action.Command;
        var data = ParseCommandArgument<QualorDiagnosticData>(cmd.Arguments, 0);
        if (data is null)
        {
            return;
        }

        var ui = UiActions;
        switch (cmd.Command)
        {
            case "qualor.showRule":
                await ui.ShowRuleDescriptionAsync(data.FolderUri, data.RuleKey, cancellationToken).ConfigureAwait(false);
                break;

            case "qualor.markFalsePositive":
                if (string.IsNullOrWhiteSpace(data.IssueId))
                {
                    await ui.ShowInfoAsync(NotOnServerMessage).ConfigureAwait(false);
                    return;
                }

                await ui.MarkIssueAsync(data.FolderUri, data.IssueId!, "false_positive", cancellationToken)
                    .ConfigureAwait(false);
                break;

            case "qualor.markWontFix":
                if (string.IsNullOrWhiteSpace(data.IssueId))
                {
                    await ui.ShowInfoAsync(NotOnServerMessage).ConfigureAwait(false);
                    return;
                }

                await ui.MarkIssueAsync(data.FolderUri, data.IssueId!, "wont_fix", cancellationToken)
                    .ConfigureAwait(false);
                break;

            case "qualor.explain":
                if (string.IsNullOrWhiteSpace(data.IssueId))
                {
                    await ui.ShowInfoAsync(NotOnServerMessage).ConfigureAwait(false);
                    return;
                }

                await ui.ExplainIssueAsync(data.FolderUri, data.IssueId!, cancellationToken).ConfigureAwait(false);
                break;

            case "qualor.suggestFix":
                if (string.IsNullOrWhiteSpace(data.IssueId))
                {
                    await ui.ShowInfoAsync(NotOnServerMessage).ConfigureAwait(false);
                    return;
                }

                var at = ParseCommandArgument<CodeActionAt>(cmd.Arguments, 1) ?? new CodeActionAt();
                await ui.SuggestFixAsync(data.FolderUri, data.IssueId!, at, cancellationToken).ConfigureAwait(false);
                break;
        }
    }

    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);

        var gate = CurrentGate;
        if (gate == QualorClientGate.RuntimeDownloadFailed)
        {
            await RetryRuntimeAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        var (client, pull) = GetActiveClient();
        if (client is null || !client.IsRunning)
        {
            _crashTracker.Reset();
            await StartOrRestartLspAsync(forceRestart: true, cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            await client.RefreshAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Refreshing Qualor LSP failed: {ex.Message}");
        }

        try
        {
            await _tokenPusher.PushAllAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Refreshing Qualor tokens failed: {ex.Message}");
        }

        if (pull is not null)
        {
            await pull.RefreshAllAsync(cancellationToken).ConfigureAwait(false);
        }

        await IssuesViewModel.RefreshAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task SelectProjectAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);

        var folderUri = ActiveWorkspaceFolderUri;
        if (string.IsNullOrWhiteSpace(folderUri))
        {
            await UiActions.ShowInfoAsync("Open a solution or folder first to select a Qualor project.")
                .ConfigureAwait(false);
            return;
        }

        IReadOnlyList<ProjectRef>? candidates = null;
        lock (_stateGate)
        {
            _lastProjectCandidates.TryGetValue(folderUri!, out candidates);
        }

        if (candidates is null || candidates.Count == 0)
        {
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            await UiActions.ShowInfoAsync(
                "This folder's project comes from qualor.projectKey, qualor.yml, or the git remote.")
                .ConfigureAwait(false);
            return;
        }

        await _projectPickGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        SelectProjectChoice choice;
        try
        {
            choice = await UiActions.SelectProjectAsync(
                new SelectProjectParams
                {
                    FolderUri = folderUri!,
                    Candidates = new List<ProjectRef>(candidates),
                },
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _projectPickGate.Release();
        }

        if (choice.Kind == SelectProjectChoiceKind.Selected && !string.IsNullOrWhiteSpace(choice.ProjectId))
        {
            await SaveRememberedProjectIdAsync(folderUri!, choice.ProjectId!, cancellationToken).ConfigureAwait(false);
            await ClearDismissedProjectAsync(folderUri!, cancellationToken).ConfigureAwait(false);
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
        }
        else if (choice.Kind == SelectProjectChoiceKind.LocalOnly)
        {
            await SaveRememberedProjectIdAsync(folderUri!, ProjectPickerMemory.LocalOnlySentinel, cancellationToken)
                .ConfigureAwait(false);
            await ClearDismissedProjectAsync(folderUri!, cancellationToken).ConfigureAwait(false);
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task SignInAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);

        var effective = ResolveEffectiveServerForActiveWorkspace();
        if (effective.Problem is not null)
        {
            await UiActions.ShowErrorAsync(effective.Problem).ConfigureAwait(false);
            return;
        }

        if (effective.NeedsConfirmation && effective.Url is not null && effective.Origin is not null)
        {
            var confirmed = await UiActions
                .ConfirmWorkspaceServerAsync(effective.Url, effective.Origin, cancellationToken)
                .ConfigureAwait(false);
            if (!confirmed)
            {
                return;
            }

            await ConfirmWorkspaceOriginAsync(effective.Origin, cancellationToken).ConfigureAwait(false);
            effective = ResolveEffectiveServerForActiveWorkspace();
        }

        var promptResult = await UiActions.PromptSignInAsync(effective.Url, cancellationToken).ConfigureAwait(false);
        if (promptResult is null)
        {
            return;
        }

        var normalizedServer = ServerUrlNormalizer.Normalize(promptResult.ServerUrl);
        if (normalizedServer is null)
        {
            await UiActions.ShowErrorAsync(EffectiveServerResolver.InvalidServerUrlMessage).ConfigureAwait(false);
            return;
        }

        await PersistUserServerUrlIfAppropriateAsync(normalizedServer, cancellationToken).ConfigureAwait(false);

        var oauth = CreateOAuthClient();
        try
        {
            StoredSession session;
            if (promptResult.Method == SignInMethod.PersonalAccessToken)
            {
                session = await oauth
                    .SignInWithPatAsync(normalizedServer, promptResult.PersonalAccessToken ?? string.Empty, cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                session = await oauth
                    .SignInAsync(normalizedServer, LaunchExternalBrowser, cancellationToken)
                    .ConfigureAwait(false);
            }

            await _tokenPusher.PushAllAsync(cancellationToken).ConfigureAwait(false);
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            await UiActions.ShowInfoAsync($"Signed in to {ExtractHost(session.ServerUrl) ?? session.ServerUrl}.")
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // User cancelled sign-in.
        }
        catch (OAuthSignInException ex)
        {
            _logger.Warn($"Qualor sign-in failed: {ex.Message}");
            await UiActions.ShowErrorAsync(RedactingLogger.Mask(ex.Message)).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.Error("Qualor sign-in failed", ex);
            await UiActions.ShowErrorAsync($"Qualor sign-in failed: {RedactingLogger.Mask(ex.Message)}").ConfigureAwait(false);
        }
    }

    public async Task SignOutAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);

        var effective = ResolveEffectiveServerForActiveWorkspace();
        var targetUrl = effective.IsReady ? effective.Url : null;
        if (targetUrl is null)
        {
            var signedIn = await SessionStore.ListServersAsync(cancellationToken).ConfigureAwait(false);
            targetUrl = signedIn.FirstOrDefault();
        }

        if (targetUrl is null)
        {
            await UiActions.ShowInfoAsync("You are not signed in to a Qualor server.").ConfigureAwait(false);
            return;
        }

        var existing = await SessionStore.GetAsync(targetUrl, cancellationToken).ConfigureAwait(false);
        var oauth = CreateOAuthClient();
        var removed = await oauth.SignOutAsync(targetUrl, cancellationToken).ConfigureAwait(false);
        await _tokenPusher.PushAllAsync(cancellationToken).ConfigureAwait(false);
        await RefreshAsync(cancellationToken).ConfigureAwait(false);

        if (removed)
        {
            var host = ExtractHost(targetUrl) ?? targetUrl;
            var msg = string.Equals(existing?.Kind, SessionKind.Pat, StringComparison.Ordinal)
                ? "Signed out. Your personal access token stays valid until you revoke it in Qualor."
                : $"Signed out of {host}.";
            await UiActions.ShowInfoAsync(msg).ConfigureAwait(false);
        }
    }

    public Task OpenInQualorAsync(CancellationToken cancellationToken = default) =>
        OpenInQualorAsync(issues: false, cancellationToken);

    public async Task OpenInQualorAsync(bool issues, CancellationToken cancellationToken = default)
    {
        var target = ConnectionViewModel.GetOpenInQualorTarget(issues);
        if (!target.HasUrl || target.Url is null)
        {
            await UiActions.ShowInfoAsync(target.InfoMessage ?? "Sign in to a Qualor server first.")
                .ConfigureAwait(false);
            return;
        }

        LaunchExternalBrowser(target.Url);
    }

    public Task ShowOutputAsync(CancellationToken cancellationToken = default) =>
        _logger.ShowAsync(cancellationToken);

    public async Task RetryRuntimeAsync(CancellationToken cancellationToken = default)
    {
        await EnsureInitializedAsync(cancellationToken).ConfigureAwait(false);
        _crashTracker.Reset();
        await StartOrRestartLspAsync(forceRestart: true, cancellationToken).ConfigureAwait(false);
    }

    public Task<RuleDescriptionResult> GetRuleDescriptionAsync(
        RuleDescriptionParams parameters,
        CancellationToken cancellationToken = default) =>
        RequireRunningClient().GetRuleDescriptionAsync(parameters, cancellationToken);

    public async Task<TransitionResult> TransitionIssueAsync(
        TransitionParams parameters,
        CancellationToken cancellationToken = default)
    {
        var result = await RequireRunningClient().TransitionIssueAsync(parameters, cancellationToken).ConfigureAwait(false);
        if (result.Ok)
        {
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
        }

        return result;
    }

    public Task<AiExplainResult> RequestAiExplainAsync(
        AiParams parameters,
        CancellationToken cancellationToken = default) =>
        RequireRunningClient().RequestAiExplainAsync(parameters, cancellationToken);

    public Task<AiFixResult> RequestAiFixAsync(
        AiParams parameters,
        CancellationToken cancellationToken = default) =>
        RequireRunningClient().RequestAiFixAsync(parameters, cancellationToken);

    public void SetShowAllLocalChecks(bool showAll)
    {
        _taskFactory.RunAsync(async () =>
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
            lock (_uiViewModelsGate)
            {
                LocalChecksViewModel.SetShowAll(showAll);
            }
        }).FileAndForget("qualor/localChecks/showAll");
    }

    public async Task OpenSettingsAsync(CancellationToken cancellationToken = default)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        EnsurePackageLoadedOnUiThread();
        Action<Type>? showOptionPage;
        lock (_stateGate)
        {
            showOptionPage = _showOptionPage;
        }

        if (showOptionPage is not null)
        {
            showOptionPage(typeof(QualorOptionsPage));
            return;
        }

        if (_serviceProvider.GetService(typeof(SVsUIShell)) is IVsUIShell uiShell)
        {
            var cmdGroup = Microsoft.VisualStudio.VSConstants.GUID_VSStandardCommandSet97;
            object optionsGuid = typeof(QualorOptionsPage).GUID.ToString("B");
            uiShell.PostExecCommand(
                ref cmdGroup,
                (uint)Microsoft.VisualStudio.VSConstants.VSStd97CmdID.ToolsOptions,
                0,
                ref optionsGuid);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _intentionalStop = true;
        Interlocked.Increment(ref _clientGeneration);
        Interlocked.Exchange(ref _detachClientEvents, null)?.Invoke();

        _workspaceMonitor.WorkspaceChanged -= OnWorkspaceChanged;
        BindingStore.BindingChanged -= OnBindingChanged;
        BindingStore.EnginesChanged -= OnEnginesChanged;

        _workspaceMonitor.Dispose();
        _statusBarController.Dispose();
        _errorListSource.Dispose();
        IssuesViewModel.Dispose();
        _tokenPusher.Dispose();

        var (client, pull) = ClearActiveClient();
        pull?.Dispose();
        client?.Dispose();

        HttpClient? refreshHttp;
        lock (_refreshHttpGate)
        {
            refreshHttp = _refreshHttpClient;
            _refreshHttpClient = null;
            _refreshHttpCaFile = null;
        }

        refreshHttp?.Dispose();

        lock (_docsGate)
        {
            _openDocuments.Clear();
        }

        lock (_stateGate)
        {
            _lastProjectCandidates.Clear();
            _promptedOriginsForWorkspace.Clear();
        }
    }

    private void OnWorkspaceChanged(object? sender, WorkspaceChangedEventArgs e)
    {
        if (_disposed || !_initialized)
        {
            return;
        }

        SetWorkspaceRoot(e.WorkspaceRoot);
        _taskFactory.RunAsync(async () =>
        {
            try
            {
                await ApplyWorkspaceStateAsync(isInitialStart: false, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.Error("Updating workspace state failed", ex);
            }
        }).FileAndForget("qualor/workspace/changed");
    }

    private void OnBindingChanged(object? sender, string folderUri) =>
        _taskFactory.RunAsync(UpdateUiModelsAsync).FileAndForget("qualor/binding/changed");

    private void OnEnginesChanged(object? sender, string folderUri) =>
        _taskFactory.RunAsync(UpdateUiModelsAsync).FileAndForget("qualor/engines/changed");

    private void SetWorkspaceRoot(string? workspaceRoot)
    {
        var folderUri = string.IsNullOrWhiteSpace(workspaceRoot) ? null : TryPathToUri(workspaceRoot!);
        lock (_stateGate)
        {
            _activeWorkspaceRoot = workspaceRoot;
            _activeWorkspaceFolderUri = folderUri;
            _promptedOriginsForWorkspace.Clear();
        }
    }

    private async Task ApplyWorkspaceStateAsync(bool isInitialStart, CancellationToken cancellationToken)
    {
        DiagnosticStore.ClearAll();
        BindingStore.Reset();
        IssuesViewModel.Reset();

        var workspaceRoot = ActiveWorkspaceRoot;
        if (string.IsNullOrWhiteSpace(workspaceRoot))
        {
            await StopLspAsync(cancellationToken).ConfigureAwait(false);
            SetGate(QualorClientGate.NoFolder, stopReason: null, runtimeProgress: null, runtimeError: null);
            await UpdateUiModelsAsync().ConfigureAwait(false);
            return;
        }

        await EvaluateWorkspaceConfirmationAsync(promptUser: true, cancellationToken).ConfigureAwait(false);
        await StartOrRestartLspAsync(forceRestart: !isInitialStart, cancellationToken).ConfigureAwait(false);
    }

    private async Task EvaluateWorkspaceConfirmationAsync(bool promptUser, CancellationToken cancellationToken)
    {
        var effective = ResolveEffectiveServerForActiveWorkspace();
        if (!effective.NeedsConfirmation || string.IsNullOrWhiteSpace(effective.Url) || string.IsNullOrWhiteSpace(effective.Origin))
        {
            return;
        }

        if (!promptUser)
        {
            return;
        }

        var shouldPrompt = false;
        lock (_stateGate)
        {
            if (_promptedOriginsForWorkspace.Add(effective.Origin!))
            {
                shouldPrompt = true;
            }
        }

        if (!shouldPrompt)
        {
            return;
        }

        var confirmed = await UiActions
            .ConfirmWorkspaceServerAsync(effective.Url!, effective.Origin!, cancellationToken)
            .ConfigureAwait(false);
        if (confirmed)
        {
            await ConfirmWorkspaceOriginAsync(effective.Origin!, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task StartOrRestartLspAsync(bool forceRestart, CancellationToken cancellationToken)
    {
        await _lspGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }

            var workspaceRoot = ActiveWorkspaceRoot;
            var folderUri = ActiveWorkspaceFolderUri;
            if (string.IsNullOrWhiteSpace(workspaceRoot) || string.IsNullOrWhiteSpace(folderUri))
            {
                await StopLspCoreAsync().ConfigureAwait(false);
                SetGate(QualorClientGate.NoFolder, null, null, null);
                await UpdateUiModelsAsync().ConfigureAwait(false);
                return;
            }

            var settings = CurrentUserSettings;
            var extensionDir = GetExtensionDirectory();
            var storageDir = GetStorageDirectory();
            var logFile = Path.Combine(storageDir, "logs", "lsp.log");
            EnsureSupportDirectories(storageDir);

            RuntimePaths? runtimePaths = null;
            var needManagedRuntime = string.IsNullOrWhiteSpace(settings.CliPath) &&
                                     File.Exists(Path.Combine(extensionDir, "cli", "qualor.mjs"));
            var hasOfflineRuntime = !string.IsNullOrWhiteSpace(settings.RuntimePath) ||
                                    (!string.IsNullOrWhiteSpace(settings.NodePath) && !string.IsNullOrWhiteSpace(settings.EnginesPath));

            if (needManagedRuntime || hasOfflineRuntime)
            {
                var manifestPath = Path.Combine(extensionDir, "runtime-manifest.json");
                RuntimeManifest? manifest = null;
                if (File.Exists(manifestPath))
                {
                    try
                    {
                        manifest = RuntimeManifest.Load(manifestPath);
                    }
                    catch (Exception ex)
                    {
                        _logger.Error("Invalid Qualor runtime-manifest.json", ex);
                        SetGate(QualorClientGate.RuntimeDownloadFailed, null, null, ex.Message);
                        await UpdateUiModelsAsync().ConfigureAwait(false);
                        return;
                    }
                }

                if (manifest is not null || hasOfflineRuntime)
                {
                    SetGate(QualorClientGate.DownloadingRuntime, null, new RuntimeDownloadProgress(0, manifest?.SizeBytes, RuntimeDownloadStage.Checking), null);
                    await UpdateUiModelsAsync().ConfigureAwait(false);

                    // Report synchronously and disarm in finally: System.Progress<T> queues callbacks onto the
                    // ThreadPool when SynchronizationContext.Current is null (after ConfigureAwait(false)),
                    // allowing a late Ready(100%) callback to fire after EnsureRuntimeAsync returns and clobber
                    // _currentGate back to DownloadingRuntime.
                    var runtimePhaseActive = 1;
                    var progress = new InlineProgress<RuntimeDownloadProgress>(p =>
                    {
                        if (Volatile.Read(ref runtimePhaseActive) == 0 || p.Stage == RuntimeDownloadStage.Ready)
                        {
                            return;
                        }

                        SetGate(QualorClientGate.DownloadingRuntime, null, p, null);
                        _taskFactory.RunAsync(UpdateUiModelsAsync).FileAndForget("qualor/runtime/progress");
                    });

                    RuntimeResolveResult runtimeResult;
                    try
                    {
                        runtimeResult = await _runtimeManager.EnsureRuntimeAsync(
                            new RuntimeResolveOptions
                            {
                                CacheRoot = GetRuntimeCacheRoot(),
                                Manifest = manifest,
                                OfflineRuntimePath = settings.RuntimePath,
                                NodePathOverride = settings.NodePath,
                                EnginesPathOverride = settings.EnginesPath,
                                CaFile = settings.CaFile,
                            },
                            progress,
                            cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        Volatile.Write(ref runtimePhaseActive, 0);
                    }

                    if (!runtimeResult.Ok || runtimeResult.Paths is null)
                    {
                        var err = runtimeResult.ErrorMessage ?? "Failed to prepare Qualor runtime.";
                        _logger.Error(err);
                        await StopLspCoreAsync().ConfigureAwait(false);
                        SetGate(QualorClientGate.RuntimeDownloadFailed, null, null, err);
                        await UpdateUiModelsAsync().ConfigureAwait(false);
                        return;
                    }

                    runtimePaths = runtimeResult.Paths;
                }
            }

            var command = ServerCommandBuilder.Build(new ServerCommandInput
            {
                ExtensionDirectory = extensionDir,
                RuntimeDirectory = runtimePaths?.RuntimeDirectory,
                RuntimePath = settings.RuntimePath,
                NodePath = settings.NodePath ?? runtimePaths?.NodePath,
                CliPath = settings.CliPath,
                EnginesPath = settings.EnginesPath ?? runtimePaths?.EnginesDir,
                RulesPath = runtimePaths?.RulesDir,
                StorageDirectory = storageDir,
                LogFile = logFile,
                WorkspaceFolders = new[] { workspaceRoot! },
                BaseEnvironment = CaptureEnvironment(),
            });

            if (!command.Ok)
            {
                _logger.Warn(command.ErrorMessage ?? "Qualor cannot start.");
                await StopLspCoreAsync().ConfigureAwait(false);
                SetGate(QualorClientGate.Unavailable, command.ErrorMessage, null, null);
                await UpdateUiModelsAsync().ConfigureAwait(false);
                return;
            }

            var (existingClient, _) = GetActiveClient();
            if (!forceRestart && existingClient is not null && existingClient.IsRunning && IsSameLaunchCommand(_lastLaunchCommand, command))
            {
                await existingClient.ChangeWorkspaceFoldersAsync(
                    added: new[] { new WorkspaceFolder { Uri = folderUri!, Name = WorkspaceRootResolver.GetFolderName(workspaceRoot!) } },
                    removed: Array.Empty<WorkspaceFolder>(),
                    cancellationToken).ConfigureAwait(false);
                await NotifyConfigurationAndTokensChangedAsync(cancellationToken).ConfigureAwait(false);
                SetGate(ComputeReadyGate(), null, null, null);
                await UpdateUiModelsAsync().ConfigureAwait(false);
                _taskFactory.RunAsync(() => ReplayOpenDocumentsAsync(CancellationToken.None)).FileAndForget("qualor/lsp/replayOpenDocs");
                return;
            }

            await StopLspCoreAsync().ConfigureAwait(false);

            SetGate(QualorClientGate.Starting, null, null, null);
            await UpdateUiModelsAsync().ConfigureAwait(false);

            var workspaceFolder = new WorkspaceFolder
            {
                Uri = folderUri!,
                Name = WorkspaceRootResolver.GetFolderName(workspaceRoot!),
            };

            var clientOptions = QualorLspClientOptions.FromServerCommand(
                command,
                new[] { workspaceFolder },
                ExtensionVersion);
            clientOptions.WorkingDirectory = Path.GetDirectoryName(command.Command);
            clientOptions.Logger = _logger.RedactingLogger;
            clientOptions.SettingsProvider = BuildLspSettingsForScope;
            clientOptions.SelectProjectHandler = HandleSelectProjectAsync;

            var client = new QualorLspClient(clientOptions);
            var generation = Interlocked.Increment(ref _clientGeneration);
            _intentionalStop = false;

            var startSync = new object();
            var startState = 0; // 0 = Starting, 1 = Started, 2 = Aborted
            var exitedDuringStart = false;
            int? earlyExitCode = null;

            void OnBindingReceived(object? sender, QualorBinding b) => BindingStore.SetBinding(b);
            void OnEnginesReceived(object? sender, EnginesParams e) => BindingStore.SetEngines(e);
            void OnTokenExpiredReceived(object? sender, TokenExpiredParams t)
            {
                if (_disposed || _intentionalStop || generation != Interlocked.Read(ref _clientGeneration))
                {
                    return;
                }

                _taskFactory.RunAsync(async () =>
                {
                    try
                    {
                        await _tokenPusher.OnTokenExpiredAsync(t.ServerUrl).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        _logger.Warn($"Refreshing expired token failed: {ex.Message}");
                    }
                }).FileAndForget("qualor/auth/tokenExpired");
            }

            void OnShowMessageReceived(object? sender, LspLogMessageEventArgs e) =>
                HandleClientShowMessage(generation, e);

            void OnExited(object? sender, int? exitCode)
            {
                lock (startSync)
                {
                    if (startState == 2)
                    {
                        return;
                    }

                    if (startState == 0)
                    {
                        exitedDuringStart = true;
                        earlyExitCode = exitCode;
                        return;
                    }
                }

                HandleClientExited(generation, exitCode);
            }

            void DetachEvents()
            {
                client.BindingReceived -= OnBindingReceived;
                client.EnginesReceived -= OnEnginesReceived;
                client.TokenExpiredReceived -= OnTokenExpiredReceived;
                client.ShowMessageReceived -= OnShowMessageReceived;
                client.Exited -= OnExited;
            }

            client.BindingReceived += OnBindingReceived;
            client.EnginesReceived += OnEnginesReceived;
            client.TokenExpiredReceived += OnTokenExpiredReceived;
            client.ShowMessageReceived += OnShowMessageReceived;
            client.Exited += OnExited;
            Interlocked.Exchange(ref _detachClientEvents, DetachEvents);

            try
            {
                var initResult = await client.StartAsync(cancellationToken).ConfigureAwait(false);
                if (command.CliKind == CliKind.CliPath)
                {
                    var versionProblem = ServerCommandBuilder.CheckCliVersion(initResult.ServerInfo?.Version, ExtensionVersion);
                    if (versionProblem is not null)
                    {
                        _logger.Error(versionProblem);
                        lock (startSync)
                        {
                            startState = 2;
                        }

                        _intentionalStop = true;
                        DetachMatchingEvents(DetachEvents);
                        await client.ShutdownAsync(CancellationToken.None).ConfigureAwait(false);
                        client.Dispose();
                        SetGate(QualorClientGate.Stopped, versionProblem, null, null);
                        await UpdateUiModelsAsync().ConfigureAwait(false);
                        return;
                    }
                }

                bool crashedImmediately;
                int? immediateExitCode;
                lock (startSync)
                {
                    startState = 1;
                    crashedImmediately = exitedDuringStart;
                    immediateExitCode = earlyExitCode;
                }

                if (crashedImmediately)
                {
                    DetachMatchingEvents(DetachEvents);
                    client.Dispose();
                    HandleClientExited(generation, immediateExitCode);
                    return;
                }

                var pullCoordinator = new DiagnosticPullCoordinator(client, DiagnosticStore, _logger.RedactingLogger);
                _lastLaunchCommand = command;
                SetActiveClient(client, pullCoordinator);

                _tokenPusher.Forget();
                await _tokenPusher.PushAllAsync(cancellationToken).ConfigureAwait(false);

                SetGate(ComputeReadyGate(), null, null, null);
                await UpdateUiModelsAsync().ConfigureAwait(false);
                _taskFactory.RunAsync(() => ReplayOpenDocumentsAsync(CancellationToken.None)).FileAndForget("qualor/lsp/replayOpenDocs");
            }
            catch (OperationCanceledException)
            {
                lock (startSync)
                {
                    startState = 2;
                }

                _intentionalStop = true;
                DetachMatchingEvents(DetachEvents);
                client.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                lock (startSync)
                {
                    startState = 2;
                }

                var msg = CrashTracker.ClassifyLaunchError(ex, command.Command ?? "qualor", File.Exists(command.Command));
                _logger.Error(msg, ex);
                _intentionalStop = true;
                DetachMatchingEvents(DetachEvents);
                client.Dispose();
                SetGate(QualorClientGate.Stopped, msg, null, null);
                await UpdateUiModelsAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _lspGate.Release();
        }
    }

    private async Task StopLspAsync(CancellationToken cancellationToken)
    {
        await _lspGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopLspCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            _lspGate.Release();
        }
    }

    private async Task StopLspCoreAsync()
    {
        _intentionalStop = true;
        Interlocked.Increment(ref _clientGeneration);
        Interlocked.Exchange(ref _detachClientEvents, null)?.Invoke();

        var (client, pull) = ClearActiveClient();
        pull?.Dispose();

        if (client is not null)
        {
            try
            {
                await client.ShutdownAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.Warn($"Stopping Qualor LSP failed: {ex.Message}");
            }
            finally
            {
                client.Dispose();
            }
        }

        lock (_docsGate)
        {
            foreach (var doc in _openDocuments.Values)
            {
                doc.SentClient = null;
                doc.LastSentVersion = 0;
            }
        }

        _tokenPusher.Forget();
    }

    private void HandleClientShowMessage(long generation, LspLogMessageEventArgs e)
    {
        if (_disposed ||
            _intentionalStop ||
            generation != Interlocked.Read(ref _clientGeneration) ||
            e is null ||
            e.MessageType > 3)
        {
            return;
        }

        var masked = RedactingLogger.Mask(e.Message);
        if (string.IsNullOrWhiteSpace(masked))
        {
            return;
        }

        // Background LSP window/showMessage notices must never freeze Visual Studio with a modal
        // MessageBox: log them to the Qualor Output pane (blocked/skipped engines also open the
        // Local Checks section automatically).
        if (e.MessageType <= 1)
        {
            _logger.Error(masked);
        }
        else if (e.MessageType == 2)
        {
            _logger.Warn(masked);
        }
        else
        {
            _logger.Info(masked);
        }
    }

    private void DetachMatchingEvents(Action detach)
    {
        Interlocked.CompareExchange(ref _detachClientEvents, null, detach);
        detach();
    }

    private (QualorLspClient? Client, DiagnosticPullCoordinator? Pull) GetActiveClient()
    {
        lock (_clientGate)
        {
            return (_client, _pullCoordinator);
        }
    }

    private void SetActiveClient(QualorLspClient client, DiagnosticPullCoordinator pullCoordinator)
    {
        lock (_clientGate)
        {
            _client = client;
            _pullCoordinator = pullCoordinator;
        }
    }

    private (QualorLspClient? Client, DiagnosticPullCoordinator? Pull) ClearActiveClient()
    {
        lock (_clientGate)
        {
            var prev = (_client, _pullCoordinator);
            _client = null;
            _pullCoordinator = null;
            return prev;
        }
    }

    private void HandleClientExited(long generation, int? exitCode)
    {
        if (_disposed || _intentionalStop || generation != Interlocked.Read(ref _clientGeneration))
        {
            return;
        }

        _logger.Warn($"Qualor language server exited unexpectedly (code {exitCode?.ToString() ?? "unknown"}).");
        if (_crashTracker.RecordCrash())
        {
            _taskFactory.RunAsync(async () =>
            {
                try
                {
                    await StartOrRestartLspAsync(forceRestart: true, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.Error("Restarting Qualor language server failed", ex);
                }
            }).FileAndForget("qualor/lsp/restart");
            return;
        }

        _logger.Error(CrashTracker.StoppedAfterCrashesMessage);
        SetGate(QualorClientGate.Stopped, CrashTracker.StoppedAfterCrashesMessage, null, null);
        _taskFactory.RunAsync(UpdateUiModelsAsync).FileAndForget("qualor/lsp/stopped");
    }

    private async Task EnsureDocumentOpenedOnClientAsync(OpenDocumentEntry entry, CancellationToken cancellationToken)
    {
        DiagnosticPullCoordinator? pullToNotify = null;

        await _docSyncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (client, pull) = GetActiveClient();
            if (_disposed || client is null || !client.IsRunning || pull is null)
            {
                return;
            }

            string text;
            string languageId;
            int version;
            lock (_docsGate)
            {
                if (!_openDocuments.TryGetValue(entry.FilePath, out var current) ||
                    !ReferenceEquals(current, entry) ||
                    ReferenceEquals(entry.SentClient, client))
                {
                    return;
                }

                entry.SentClient = client;
                entry.LastSentVersion = entry.Version;
                text = entry.Text;
                languageId = entry.LanguageId;
                version = entry.Version;
            }

            pullToNotify = pull;
            await client.DidOpenAsync(entry.Uri, languageId, version, text, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _docSyncGate.Release();
        }

        if (pullToNotify is not null)
        {
            await pullToNotify.NotifyOpenedAsync(entry.Uri, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task SyncDocumentChangeAsync(OpenDocumentEntry entry, CancellationToken cancellationToken)
    {
        DiagnosticPullCoordinator? pullToNotify = null;
        var openedInsteadOfChanged = false;

        await _docSyncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (client, pull) = GetActiveClient();
            if (_disposed || client is null || !client.IsRunning || pull is null)
            {
                return;
            }

            string text;
            string languageId;
            int version;
            lock (_docsGate)
            {
                if (!_openDocuments.TryGetValue(entry.FilePath, out var current) ||
                    !ReferenceEquals(current, entry))
                {
                    return;
                }

                if (!ReferenceEquals(entry.SentClient, client))
                {
                    entry.SentClient = client;
                    entry.LastSentVersion = entry.Version;
                    text = entry.Text;
                    languageId = entry.LanguageId;
                    version = entry.Version;
                    openedInsteadOfChanged = true;
                }
                else if (entry.Version > entry.LastSentVersion)
                {
                    entry.LastSentVersion = entry.Version;
                    text = entry.Text;
                    languageId = entry.LanguageId;
                    version = entry.Version;
                }
                else
                {
                    return;
                }
            }

            pullToNotify = pull;
            if (openedInsteadOfChanged)
            {
                await client.DidOpenAsync(entry.Uri, languageId, version, text, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await client.DidChangeAsync(entry.Uri, version, text, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _docSyncGate.Release();
        }

        if (pullToNotify is not null)
        {
            if (openedInsteadOfChanged)
            {
                await pullToNotify.NotifyOpenedAsync(entry.Uri, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await pullToNotify.NotifyChangedAsync(entry.Uri, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task SyncDocumentSavedAsync(OpenDocumentEntry entry, CancellationToken cancellationToken)
    {
        DiagnosticPullCoordinator? pullToNotify = null;
        var openedNow = false;

        await _docSyncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (client, pull) = GetActiveClient();
            if (_disposed || client is null || !client.IsRunning || pull is null)
            {
                return;
            }

            string openText = string.Empty;
            string openLanguageId = string.Empty;
            int openVersion = 0;
            lock (_docsGate)
            {
                if (!_openDocuments.TryGetValue(entry.FilePath, out var current) ||
                    !ReferenceEquals(current, entry))
                {
                    return;
                }

                if (!ReferenceEquals(entry.SentClient, client))
                {
                    entry.SentClient = client;
                    entry.LastSentVersion = entry.Version;
                    openText = entry.Text;
                    openLanguageId = entry.LanguageId;
                    openVersion = entry.Version;
                    openedNow = true;
                }
            }

            pullToNotify = pull;
            if (openedNow)
            {
                await client.DidOpenAsync(entry.Uri, openLanguageId, openVersion, openText, cancellationToken)
                    .ConfigureAwait(false);
            }

            await client.DidSaveAsync(entry.Uri, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _docSyncGate.Release();
        }

        if (pullToNotify is not null)
        {
            await pullToNotify.NotifySavedAsync(entry.Uri, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task ReplayOpenDocumentsAsync(CancellationToken cancellationToken)
    {
        List<OpenDocumentEntry> docs;
        lock (_docsGate)
        {
            docs = new List<OpenDocumentEntry>(_openDocuments.Values);
        }

        foreach (var doc in docs)
        {
            if (IsInsideActiveWorkspace(doc.FilePath))
            {
                await EnsureDocumentOpenedOnClientAsync(doc, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task NotifyConfigurationAndTokensChangedAsync(CancellationToken cancellationToken)
    {
        SetGate(ComputeReadyGate(), null, null, null);
        var (client, _) = GetActiveClient();
        if (client is not null && client.IsRunning)
        {
            try
            {
                await client.ChangeConfigurationAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.Warn($"Updating Qualor configuration failed: {ex.Message}");
            }
        }

        await _tokenPusher.PushAllAsync(cancellationToken).ConfigureAwait(false);
        await UpdateUiModelsAsync().ConfigureAwait(false);
    }

    private QualorLspSettings BuildLspSettingsForScope(string? scopeUri)
    {
        QualorUserSettings user;
        string? activeRoot;
        IReadOnlyCollection<string> confirmedOrigins;
        lock (_stateGate)
        {
            user = CloneSettings(_userSettings);
            activeRoot = _activeWorkspaceRoot;
            confirmedOrigins = _confirmations.Origins;
        }

        var wsRoot = !string.IsNullOrWhiteSpace(scopeUri)
            ? (FileUriConverter.ToPath(scopeUri) ?? activeRoot)
            : activeRoot;
        var ws = string.IsNullOrWhiteSpace(wsRoot)
            ? new WorkspaceSettings()
            : WorkspaceSettingsReader.Read(wsRoot!);

        var effective = EffectiveServerResolver.Resolve(user.ServerUrl, ws.ServerUrl, confirmedOrigins);
        return new QualorLspSettings
        {
            ServerUrl = effective.IsReady ? effective.Url : null,
            ProjectKey = ws.ProjectKey,
            CaFile = user.CaFile,
            LocalAnalysis = CloneLocalAnalysis(user.LocalAnalysis),
            SecurityRulesWhileTyping = user.SecurityRulesWhileTyping,
        };
    }

    private EffectiveServer ResolveEffectiveServerForActiveWorkspace()
    {
        string? userServerUrl;
        string? wsRoot;
        IReadOnlyCollection<string> confirmedOrigins;
        lock (_stateGate)
        {
            userServerUrl = _userSettings.ServerUrl;
            wsRoot = _activeWorkspaceRoot;
            confirmedOrigins = _confirmations.Origins;
        }

        return ResolveEffectiveServer(userServerUrl, wsRoot, confirmedOrigins);
    }

    private static EffectiveServer ResolveEffectiveServer(
        string? userServerUrl,
        string? wsRoot,
        IReadOnlyCollection<string> confirmedOrigins)
    {
        var ws = string.IsNullOrWhiteSpace(wsRoot)
            ? new WorkspaceSettings()
            : WorkspaceSettingsReader.Read(wsRoot!);
        return EffectiveServerResolver.Resolve(userServerUrl, ws.ServerUrl, confirmedOrigins);
    }

    private QualorClientGate ComputeReadyGate()
    {
        var effective = ResolveEffectiveServerForActiveWorkspace();
        return effective.NeedsConfirmation ? QualorClientGate.Unconfirmed : QualorClientGate.None;
    }

    private IReadOnlyCollection<string> GetActiveServersForTokenPush()
    {
        var wsRoot = ActiveWorkspaceRoot;
        if (string.IsNullOrWhiteSpace(wsRoot))
        {
            return Array.Empty<string>();
        }

        var effective = ResolveEffectiveServerForActiveWorkspace();
        if (!effective.IsReady || string.IsNullOrWhiteSpace(effective.Url))
        {
            return Array.Empty<string>();
        }

        return new[] { effective.Url! };
    }

    private void SendTokenNotification(SetTokenParams parameters)
    {
        var (client, _) = GetActiveClient();
        if (client is null || !client.IsRunning)
        {
            return;
        }

        _taskFactory.RunAsync(async () =>
        {
            try
            {
                await client.SetTokenAsync(parameters).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.Warn($"Sending token update to Qualor LSP failed: {ex.Message}");
            }
        }).FileAndForget("qualor/auth/setToken");
    }

    private Task<TokenRefreshResult> RefreshSessionAsync(StoredSession session, CancellationToken cancellationToken)
    {
        var caFile = CurrentUserSettings.CaFile;
        return RefreshSessionWithCaAsync(session, caFile, cancellationToken);
    }

    private HttpClient GetRefreshHttpClient(string? caFile)
    {
        HttpClient? retired = null;
        HttpClient active;
        lock (_refreshHttpGate)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(QualorExtensionService));
            }

            if (_refreshHttpClient is not null && string.Equals(_refreshHttpCaFile, caFile, StringComparison.Ordinal))
            {
                return _refreshHttpClient;
            }

            retired = _refreshHttpClient;
            active = new HttpClient(CustomCaHttpHandler.Create(caFile, allowAutoRedirect: false), disposeHandler: true);
            _refreshHttpClient = active;
            _refreshHttpCaFile = caFile;
        }

        retired?.Dispose();
        return active;
    }

    private Task<TokenRefreshResult> RefreshSessionWithCaAsync(
        StoredSession session,
        string? caFile,
        CancellationToken cancellationToken)
    {
        var http = GetRefreshHttpClient(caFile);
        return OAuthClient.RefreshTokensAsync(session, http, cancellationToken: cancellationToken);
    }

    private void OnSignedOutFromRefresher(string serverUrl, string message)
    {
        _logger.Warn(message);
        _taskFactory.RunAsync(() => UiActions.ShowErrorAsync(message)).FileAndForget("qualor/auth/signedOutNotice");
    }

    private OAuthClient CreateOAuthClient()
    {
        return new OAuthClient(
            _secretStore,
            httpClient: null,
            sessionStore: SessionStore,
            clock: null,
            caFile: CurrentUserSettings.CaFile,
            logger: _logger.RedactingLogger);
    }

    private async Task<SelectProjectResult> HandleSelectProjectAsync(
        SelectProjectParams request,
        CancellationToken cancellationToken)
    {
        lock (_stateGate)
        {
            _lastProjectCandidates[request.FolderUri] = request.Candidates.ToArray();
        }

        var remembered = await GetRememberedProjectIdAsync(request.FolderUri, cancellationToken).ConfigureAwait(false);
        var dismissed = await GetDismissedProjectSignatureAsync(request.FolderUri, cancellationToken).ConfigureAwait(false);
        var resolved = ProjectPickerMemory.ResolveStored(remembered, dismissed, request.Candidates);
        if (resolved.Kind == StoredProjectResolutionKind.RememberedProject)
        {
            return new SelectProjectResult { ProjectId = resolved.ProjectId };
        }

        if (resolved.Kind == StoredProjectResolutionKind.SkipPromptLocalOnly)
        {
            return new SelectProjectResult { ProjectId = null };
        }

        await _projectPickGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var choice = await UiActions.SelectProjectAsync(request, cancellationToken).ConfigureAwait(false);
            if (choice.Kind == SelectProjectChoiceKind.Selected &&
                !string.IsNullOrWhiteSpace(choice.ProjectId) &&
                request.Candidates.Any(c => string.Equals(c.Id, choice.ProjectId, StringComparison.Ordinal)))
            {
                await SaveRememberedProjectIdAsync(request.FolderUri, choice.ProjectId!, cancellationToken)
                    .ConfigureAwait(false);
                await ClearDismissedProjectAsync(request.FolderUri, cancellationToken).ConfigureAwait(false);
                return new SelectProjectResult { ProjectId = choice.ProjectId };
            }

            if (choice.Kind == SelectProjectChoiceKind.LocalOnly)
            {
                await SaveRememberedProjectIdAsync(
                    request.FolderUri,
                    ProjectPickerMemory.LocalOnlySentinel,
                    cancellationToken).ConfigureAwait(false);
                await ClearDismissedProjectAsync(request.FolderUri, cancellationToken).ConfigureAwait(false);
                return new SelectProjectResult { ProjectId = null };
            }

            await SaveDismissedProjectSignatureAsync(
                request.FolderUri,
                ProjectPickerMemory.SerializeCandidateSignature(request.Candidates),
                cancellationToken).ConfigureAwait(false);
            return new SelectProjectResult { ProjectId = null };
        }
        finally
        {
            _projectPickGate.Release();
        }
    }

    private async Task<BranchIssuesResult> FetchBranchIssuesAsync(
        BranchIssuesParams parameters,
        CancellationToken cancellationToken)
    {
        var (client, _) = GetActiveClient();
        if (client is null || !client.IsRunning)
        {
            return new BranchIssuesResult
            {
                Ok = false,
                Code = "NOT_CONNECTED",
                Title = "Qualor is not running.",
            };
        }

        return await client.GetBranchIssuesAsync(parameters, cancellationToken).ConfigureAwait(false);
    }

    private void SetGate(
        QualorClientGate gate,
        string? stopReason,
        RuntimeDownloadProgress? runtimeProgress,
        string? runtimeError)
    {
        lock (_stateGate)
        {
            _currentGate = gate;
            _stopReason = stopReason;
            _lastRuntimeProgress = runtimeProgress;
            _lastRuntimeError = runtimeError;
        }
    }

    private async Task UpdateUiModelsAsync()
    {
        if (_disposed)
        {
            return;
        }

        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
        if (_disposed)
        {
            return;
        }

        QualorClientGate gate;
        string? stopReason;
        RuntimeDownloadProgress? runtimeProgress;
        string? runtimeError;
        string? folderUri;
        string? wsRoot;
        string? userServerUrl;
        IReadOnlyCollection<string> confirmedOrigins;

        lock (_stateGate)
        {
            gate = _currentGate;
            stopReason = _stopReason;
            runtimeProgress = _lastRuntimeProgress;
            runtimeError = _lastRuntimeError;
            folderUri = _activeWorkspaceFolderUri;
            wsRoot = _activeWorkspaceRoot;
            userServerUrl = _userSettings.ServerUrl;
            confirmedOrigins = _confirmations.Origins;
        }

        var binding = string.IsNullOrWhiteSpace(folderUri) ? null : BindingStore.GetBinding(folderUri!);
        var engines = string.IsNullOrWhiteSpace(folderUri) ? null : BindingStore.GetEngines(folderUri!);
        var effective = ResolveEffectiveServer(userServerUrl, wsRoot, confirmedOrigins);
        var serverHost = ExtractHost(binding?.ServerUrl ?? effective.Url);

        lock (_uiViewModelsGate)
        {
            StatusBarModel.Update(new StatusBarInput
            {
                Gate = gate,
                Binding = binding,
                StopReason = stopReason,
                ServerHost = serverHost,
                RuntimeProgress = runtimeProgress,
                RuntimeError = runtimeError,
            });

            ConnectionViewModel.Update(
                gate,
                binding,
                serverHost,
                runtimeProgress,
                runtimeError,
                stopReason);

            LocalChecksViewModel.Update(gate, engines);
        }

        await _issuesUpdateGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }

            QualorClientGate latestGate;
            string? latestFolderUri;
            lock (_stateGate)
            {
                latestGate = _currentGate;
                latestFolderUri = _activeWorkspaceFolderUri;
            }

            var latestBinding = string.IsNullOrWhiteSpace(latestFolderUri)
                ? null
                : BindingStore.GetBinding(latestFolderUri!);
            await IssuesViewModel.UpdateContextAsync(latestGate, latestFolderUri, latestBinding).ConfigureAwait(false);
        }
        finally
        {
            _issuesUpdateGate.Release();
        }
    }

    private void EnsurePackageLoadedOnUiThread()
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        lock (_stateGate)
        {
            if (_packageAttached)
            {
                return;
            }
        }

        if (_serviceProvider.GetService(typeof(SVsShell)) is IVsShell shell)
        {
            var packageGuid = QualorPackage.PackageGuid;
            if (Microsoft.VisualStudio.ErrorHandler.Succeeded(shell.LoadPackage(ref packageGuid, out var pkgObj)) &&
                pkgObj is QualorPackage pkg)
            {
                var settings = pkg.GetCurrentUserSettings();
                lock (_stateGate)
                {
                    _packageAttached = true;
                    _userSettings = CloneSettings(settings);
                    _persistUserServerUrl = pkg.SaveServerUrlOnUiThread;
                    _showOptionPage = pkg.ShowOptionPage;
                }
            }
        }
    }

    private void LoadConfirmedOriginsOnUiThread()
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        try
        {
            var manager = new VsShellSettingsManager(_serviceProvider);
            var store = manager.GetReadOnlySettingsStore(SettingsScope.UserSettings);
            if (!store.CollectionExists(SettingsCollection) ||
                !store.PropertyExists(SettingsCollection, ConfirmedOriginsSetting))
            {
                return;
            }

            var raw = store.GetString(SettingsCollection, ConfirmedOriginsSetting, string.Empty);
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            var list = JsonConvert.DeserializeObject<List<string>>(raw);
            if (list is null)
            {
                return;
            }

            lock (_stateGate)
            {
                foreach (var origin in list)
                {
                    _confirmations.Add(origin);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not load confirmed server origins: {ex.Message}");
        }
    }

    private async Task ConfirmWorkspaceOriginAsync(string origin, CancellationToken cancellationToken)
    {
        IReadOnlyCollection<string> originsSnapshot;
        lock (_stateGate)
        {
            if (!_confirmations.Add(origin))
            {
                return;
            }

            originsSnapshot = _confirmations.Origins;
        }

        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        try
        {
            var manager = new VsShellSettingsManager(_serviceProvider);
            var store = manager.GetWritableSettingsStore(SettingsScope.UserSettings);
            if (!store.CollectionExists(SettingsCollection))
            {
                store.CreateCollection(SettingsCollection);
            }

            var json = JsonConvert.SerializeObject(originsSnapshot);
            store.SetString(SettingsCollection, ConfirmedOriginsSetting, json);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not persist confirmed server origin: {ex.Message}");
        }

        await NotifyConfigurationAndTokensChangedAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<string?> GetRememberedProjectIdAsync(string folderUri, CancellationToken cancellationToken)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        try
        {
            var manager = new VsShellSettingsManager(_serviceProvider);
            var store = manager.GetReadOnlySettingsStore(SettingsScope.UserSettings);
            var propName = SelectedProjectSettingPrefix + HashFolderKey(folderUri);
            if (!store.CollectionExists(SettingsCollection) || !store.PropertyExists(SettingsCollection, propName))
            {
                return null;
            }

            var val = store.GetString(SettingsCollection, propName, string.Empty);
            return string.IsNullOrWhiteSpace(val) ? null : val;
        }
        catch
        {
            return null;
        }
    }

    private async Task SaveRememberedProjectIdAsync(
        string folderUri,
        string projectId,
        CancellationToken cancellationToken)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        try
        {
            var manager = new VsShellSettingsManager(_serviceProvider);
            var store = manager.GetWritableSettingsStore(SettingsScope.UserSettings);
            if (!store.CollectionExists(SettingsCollection))
            {
                store.CreateCollection(SettingsCollection);
            }

            var propName = SelectedProjectSettingPrefix + HashFolderKey(folderUri);
            store.SetString(SettingsCollection, propName, projectId);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not persist selected Qualor project: {ex.Message}");
        }
    }

    private async Task<string?> GetDismissedProjectSignatureAsync(string folderUri, CancellationToken cancellationToken)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        try
        {
            var manager = new VsShellSettingsManager(_serviceProvider);
            var store = manager.GetReadOnlySettingsStore(SettingsScope.UserSettings);
            var propName = DismissedProjectSettingPrefix + HashFolderKey(folderUri);
            if (!store.CollectionExists(SettingsCollection) || !store.PropertyExists(SettingsCollection, propName))
            {
                return null;
            }

            var val = store.GetString(SettingsCollection, propName, string.Empty);
            return string.IsNullOrWhiteSpace(val) ? null : val;
        }
        catch
        {
            return null;
        }
    }

    private async Task SaveDismissedProjectSignatureAsync(
        string folderUri,
        string signature,
        CancellationToken cancellationToken)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        try
        {
            var manager = new VsShellSettingsManager(_serviceProvider);
            var store = manager.GetWritableSettingsStore(SettingsScope.UserSettings);
            if (!store.CollectionExists(SettingsCollection))
            {
                store.CreateCollection(SettingsCollection);
            }

            var propName = DismissedProjectSettingPrefix + HashFolderKey(folderUri);
            store.SetString(SettingsCollection, propName, signature);
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not persist dismissed Qualor project prompt: {ex.Message}");
        }
    }

    private async Task ClearDismissedProjectAsync(string folderUri, CancellationToken cancellationToken)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
        try
        {
            var manager = new VsShellSettingsManager(_serviceProvider);
            var store = manager.GetWritableSettingsStore(SettingsScope.UserSettings);
            var propName = DismissedProjectSettingPrefix + HashFolderKey(folderUri);
            if (store.CollectionExists(SettingsCollection) && store.PropertyExists(SettingsCollection, propName))
            {
                store.DeleteProperty(SettingsCollection, propName);
            }
        }
        catch (Exception ex)
        {
            _logger.Warn($"Could not clear dismissed Qualor project prompt: {ex.Message}");
        }
    }

    private async Task PersistUserServerUrlIfAppropriateAsync(string normalizedServerUrl, CancellationToken cancellationToken)
    {
        var wsRoot = ActiveWorkspaceRoot;
        var ws = string.IsNullOrWhiteSpace(wsRoot)
            ? new WorkspaceSettings()
            : WorkspaceSettingsReader.Read(wsRoot!);

        if (!string.IsNullOrWhiteSpace(ws.ServerUrl))
        {
            return;
        }

        Action<string?>? persist;
        lock (_stateGate)
        {
            _userSettings.ServerUrl = normalizedServerUrl;
            persist = _persistUserServerUrl;
        }

        if (persist is not null)
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
            persist(normalizedServerUrl);
        }
    }

    private IReadOnlyList<LspCodeAction> BuildFallbackCodeActions(string uri, IReadOnlyList<LspDiagnostic> diagnostics)
    {
        var folderUri = ActiveWorkspaceFolderUri;
        var binding = string.IsNullOrWhiteSpace(folderUri) ? null : BindingStore.GetBinding(folderUri!);
        var aiAvailable = binding?.AiAvailable == true;

        var showRules = new List<LspCodeAction>();
        var serverActions = new List<LspCodeAction>();
        var jsonSerializer = JsonSerializer.Create(QualorJson.Settings);

        foreach (var diagnostic in diagnostics)
        {
            var data = diagnostic.GetQualorData();
            if (data is null)
            {
                continue;
            }

            var dataToken = JToken.FromObject(data, jsonSerializer);
            var showTitle = $"Show the description of {data.RuleKey}";
            showRules.Add(new LspCodeAction
            {
                Title = showTitle,
                Kind = "quickfix",
                Diagnostics = new List<LspDiagnostic> { diagnostic },
                Command = new LspCommand
                {
                    Title = showTitle,
                    Command = "qualor.showRule",
                    Arguments = new List<JToken> { dataToken },
                },
            });

            if (string.IsNullOrWhiteSpace(data.IssueId))
            {
                continue;
            }

            if (!string.Equals(data.Engine, "trivy", StringComparison.Ordinal))
            {
                serverActions.Add(CreateSimpleAction("Qualor: Mark as false positive", "qualor.markFalsePositive", dataToken));
                serverActions.Add(CreateSimpleAction("Qualor: Mark as won't fix", "qualor.markWontFix", dataToken));
            }

            if (aiAvailable)
            {
                serverActions.Add(CreateSimpleAction("Qualor: Explain with AI", "qualor.explain", dataToken));
                var at = new CodeActionAt
                {
                    Uri = uri,
                    Line = diagnostic.Range?.Start?.Line ?? 0,
                };
                serverActions.Add(new LspCodeAction
                {
                    Title = "Qualor: Suggest a fix with AI",
                    Kind = "quickfix",
                    Command = new LspCommand
                    {
                        Title = "Qualor: Suggest a fix with AI",
                        Command = "qualor.suggestFix",
                        Arguments = new List<JToken> { dataToken, JToken.FromObject(at, jsonSerializer) },
                    },
                });
            }
        }

        showRules.AddRange(serverActions);
        return showRules;
    }

    private static LspCodeAction CreateSimpleAction(string title, string command, JToken dataToken) => new()
    {
        Title = title,
        Kind = "quickfix",
        Command = new LspCommand
        {
            Title = title,
            Command = command,
            Arguments = new List<JToken> { dataToken },
        },
    };

    private static T? ParseCommandArgument<T>(List<JToken>? args, int index) where T : class
    {
        if (args is null || index < 0 || index >= args.Count)
        {
            return null;
        }

        try
        {
            return args[index].ToObject<T>(JsonSerializer.Create(QualorJson.Settings));
        }
        catch
        {
            return null;
        }
    }

    private QualorLspClient RequireRunningClient()
    {
        var (client, _) = GetActiveClient();
        if (client is null || !client.IsRunning)
        {
            throw new InvalidOperationException("Qualor's analysis is not running.");
        }

        return client;
    }

    private bool IsInsideActiveWorkspace(string filePath)
    {
        var root = ActiveWorkspaceRoot;
        if (string.IsNullOrWhiteSpace(root))
        {
            return false;
        }

        try
        {
            var fullRoot = Path.GetFullPath(root!);
            if (!(fullRoot.Length == 3 && fullRoot[1] == ':' && fullRoot[2] == '\\'))
            {
                fullRoot = fullRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }

            var fullFile = Path.GetFullPath(filePath);
            if (string.Equals(fullFile, fullRoot, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var prefix = fullRoot.Length == 3 && fullRoot[1] == ':' && fullRoot[2] == '\\'
                ? fullRoot
                : fullRoot + Path.DirectorySeparatorChar;
            return fullFile.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static string? TryPathToUri(string filePath)
    {
        try
        {
            return FileUriConverter.FromPath(filePath);
        }
        catch
        {
            return null;
        }
    }

    private static void LaunchExternalBrowser(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return;
        }

        var isHttps = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
        var isLoopbackHttp = uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
                             (uri.Host.Equals("127.0.0.1", StringComparison.Ordinal) ||
                              uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                              uri.Host.Equals("[::1]", StringComparison.Ordinal));
        if (!isHttps && !isLoopbackHttp)
        {
            return;
        }

        Process.Start(new ProcessStartInfo
        {
            FileName = uri.AbsoluteUri,
            UseShellExecute = true,
        });
    }

    private static string HashFolderKey(string folderUri)
    {
        var normalized = folderUri.Trim().ToLowerInvariant();
        using var sha = SHA256.Create();
        var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(normalized));
        var sb = new StringBuilder(16);
        for (var i = 0; i < 8; i++)
        {
            sb.Append(bytes[i].ToString("x2"));
        }

        return sb.ToString();
    }

    private static bool IsSameLaunchCommand(ServerCommandResult? current, ServerCommandResult next)
    {
        if (current is null || !current.Ok || !next.Ok)
        {
            return false;
        }

        if (!string.Equals(current.Command, next.Command, StringComparison.OrdinalIgnoreCase) ||
            current.CliKind != next.CliKind ||
            current.Args.Count != next.Args.Count)
        {
            return false;
        }

        for (var i = 0; i < current.Args.Count; i++)
        {
            if (!string.Equals(current.Args[i], next.Args[i], StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static string GetExtensionDirectory() =>
        Path.GetDirectoryName(typeof(QualorExtensionService).Assembly.Location) ?? AppDomain.CurrentDomain.BaseDirectory;

    private static string GetRuntimeCacheRoot() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Qualor",
            "VisualStudio",
            "runtime");

    private static string GetStorageDirectory() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Qualor",
            "VisualStudio",
            "storage");

    private static void EnsureSupportDirectories(string storageDir)
    {
        Directory.CreateDirectory(storageDir);
        Directory.CreateDirectory(Path.Combine(storageDir, "logs"));
        Directory.CreateDirectory(Path.Combine(storageDir, ServerCommandBuilder.EmptyEnginesFolderName));
        Directory.CreateDirectory(Path.Combine(storageDir, ServerCommandBuilder.EmptyRulesFolderName));
    }

    private static Dictionary<string, string?> CaptureEnvironment()
    {
        var dict = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key)
            {
                dict[key] = entry.Value as string;
            }
        }

        return dict;
    }

    private static string ResolveExtensionVersion()
    {
        var infoAttr = typeof(QualorExtensionService).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoAttr))
        {
            var plusIndex = infoAttr!.IndexOf('+');
            return plusIndex >= 0 ? infoAttr.Substring(0, plusIndex) : infoAttr;
        }

        var v = typeof(QualorExtensionService).Assembly.GetName().Version;
        return v is null ? "0.20.1" : v.ToString(3);
    }

    private static string? ExtractHost(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return null;
        }

        if (Uri.TryCreate(url!.Trim(), UriKind.Absolute, out var uri))
        {
            return uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        }

        return null;
    }

    private static QualorUserSettings CloneSettings(QualorUserSettings s) => new()
    {
        ServerUrl = s.ServerUrl,
        CaFile = s.CaFile,
        RuntimePath = s.RuntimePath,
        NodePath = s.NodePath,
        CliPath = s.CliPath,
        EnginesPath = s.EnginesPath,
        SecurityRulesWhileTyping = s.SecurityRulesWhileTyping,
        LocalAnalysis = CloneLocalAnalysis(s.LocalAnalysis),
    };

    private static LocalAnalysisSettings CloneLocalAnalysis(LocalAnalysisSettings? src) => new()
    {
        Qualor = src?.Qualor ?? true,
        Quality = src?.Quality ?? true,
        Sonarjs = src?.Sonarjs ?? true,
        Gitleaks = src?.Gitleaks ?? true,
        Ruff = src?.Ruff ?? true,
        Pmd = src?.Pmd ?? true,
        Staticcheck = src?.Staticcheck ?? true,
        Govet = src?.Govet ?? true,
    };

    private sealed class OpenDocumentEntry
    {
        public OpenDocumentEntry(string filePath, string uri, string languageId, string text)
        {
            FilePath = filePath;
            Uri = uri;
            LanguageId = languageId;
            Text = text;
        }

        public string FilePath { get; }
        public string Uri { get; }
        public string LanguageId { get; set; }
        public string Text { get; set; }
        public int Version { get; set; } = 1;
        public QualorLspClient? SentClient { get; set; }
        public int LastSentVersion { get; set; }
    }

    private sealed class InlineProgress<T> : IProgress<T>
    {
        private readonly Action<T> _handler;

        public InlineProgress(Action<T> handler) => _handler = handler;

        public void Report(T value) => _handler(value);
    }
}
