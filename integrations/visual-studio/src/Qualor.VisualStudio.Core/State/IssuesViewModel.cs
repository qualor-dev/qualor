using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.State;

public enum IssuesGroupBy
{
    File,
    Severity,
}

public enum IssuesWelcomeKind
{
    None = 0,
    SignIn,
    NoProject,
    NoBranch,
    Starting,
    Unavailable,
}

public sealed class IssuesBadgeInfo
{
    public IssuesBadgeInfo(int count, string tooltip)
    {
        Count = count;
        Tooltip = tooltip;
    }

    public int Count { get; }
    public string Tooltip { get; }
}

public sealed class IssueRowItem
{
    public string Id { get; set; } = string.Empty;
    public BranchIssue Issue { get; set; } = new();
    public string Label { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Tooltip { get; set; } = string.Empty;
    public string Icon { get; set; } = string.Empty;
    public string ContextValue { get; set; } = "issue";
    public string? FolderUri { get; set; }
    public string? ServerUrl { get; set; }
    public string? ProjectId { get; set; }
    public bool IsTrivy { get; set; }
    public bool IsLocal { get; set; }
    public bool AiAvailable { get; set; }
}

public sealed class IssueGroupItem
{
    public string Id { get; set; } = string.Empty;
    public string Key { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string Icon { get; set; } = string.Empty;
    public int Count { get; set; }
    public bool IsLoaded { get; set; }
    public bool IsLoading { get; set; }
    public bool IsLocal { get; set; }
    public bool IsRestLink { get; set; }
    public bool IsEmptyNotice { get; set; }
    public bool IsTruncated { get; set; }
    public string? TruncatedNotice { get; set; }
    public string? ErrorMessage { get; set; }
    public IReadOnlyList<IssueRowItem> Children { get; set; } = Array.Empty<IssueRowItem>();
}

/// <summary>
/// ViewModel for the Issues section of the Qualor Tool Window, supporting File/Severity grouping and New Code Only toggle.
/// </summary>
public sealed class IssuesViewModel : INotifyPropertyChanged, IDisposable
{
    public const string LocalGroupKey = "__local__";
    private const string Sep = " \u00B7 ";
    private const int MaxLabelLength = 200;
    private const string NotConnectedCode = "NOT_CONNECTED";
    private static readonly Regex WhitespacePattern = new(@"\s+", RegexOptions.Compiled);

    private readonly Func<BranchIssuesParams, CancellationToken, Task<BranchIssuesResult>>? _fetchIssues;
    private readonly DiagnosticStore? _diagnosticStore;
    private readonly object _gate = new();
    private readonly Dictionary<string, IReadOnlyList<IssueRowItem>> _loadedGroups = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PendingGroupFetch> _pendingGroups = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _groupCounts = new(StringComparer.Ordinal);

    private QualorClientGate _lastGate = QualorClientGate.Starting;
    private string? _lastFolderUri;
    private QualorBinding? _lastBinding;
    private IssueScope? _scope;
    private QualorBinding? _retryAfterBinding;
    private IReadOnlyList<IssueGroupItem> _serverGroups = Array.Empty<IssueGroupItem>();
    private int _serverTotal;
    private bool _disposed;

    public IssuesViewModel(
        Func<BranchIssuesParams, CancellationToken, Task<BranchIssuesResult>>? fetchIssues = null,
        DiagnosticStore? diagnosticStore = null)
    {
        _fetchIssues = fetchIssues;
        _diagnosticStore = diagnosticStore;
        if (_diagnosticStore is not null)
        {
            _diagnosticStore.DiagnosticsChanged += OnDiagnosticsChanged;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_diagnosticStore is not null)
        {
            _diagnosticStore.DiagnosticsChanged -= OnDiagnosticsChanged;
        }
    }

    private void OnDiagnosticsChanged(object? sender, DiagnosticsChangedEventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        lock (_gate)
        {
            RebuildComposedLocked();
        }

        NotifyChanged();
    }

    public event EventHandler? Changed;
    public event PropertyChangedEventHandler? PropertyChanged;

    public IssuesGroupBy GroupBy { get; private set; } = IssuesGroupBy.File;
    public bool NewCodeOnly { get; private set; }
    public IssuesWelcomeKind Welcome { get; private set; } = IssuesWelcomeKind.Starting;
    public IReadOnlyList<IssueGroupItem> Groups { get; private set; } = Array.Empty<IssueGroupItem>();
    public IssuesBadgeInfo? Badge { get; private set; }
    public bool IsLoading { get; private set; }
    public string? ErrorMessage { get; private set; }
    public int TotalCount { get; private set; }

    public Task SetGroupByAsync(IssuesGroupBy groupBy, CancellationToken cancellationToken = default)
    {
        bool rebuildLocalOnly;
        lock (_gate)
        {
            if (GroupBy == groupBy)
            {
                return Task.CompletedTask;
            }

            GroupBy = groupBy;
            rebuildLocalOnly = _scope is null;
            if (rebuildLocalOnly)
            {
                RebuildComposedLocked();
            }
        }

        if (rebuildLocalOnly)
        {
            NotifyChanged();
            return Task.CompletedTask;
        }

        return SyncAsync(force: false, cancellationToken);
    }

    public Task SetNewCodeOnlyAsync(bool newCodeOnly, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (NewCodeOnly == newCodeOnly)
            {
                return Task.CompletedTask;
            }

            NewCodeOnly = newCodeOnly;
        }

        return SyncAsync(force: false, cancellationToken);
    }

    public Task UpdateContextAsync(
        QualorClientGate gate,
        string? folderUri,
        QualorBinding? binding,
        CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            _lastGate = gate;
            _lastFolderUri = folderUri;
            _lastBinding = binding;
        }

        return SyncAsync(force: false, cancellationToken);
    }

    public Task RefreshAsync(CancellationToken cancellationToken = default) =>
        SyncAsync(force: true, cancellationToken);

    public async Task<IReadOnlyList<IssueRowItem>> ExpandGroupAsync(
        string groupKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(groupKey))
        {
            return Array.Empty<IssueRowItem>();
        }

        cancellationToken.ThrowIfCancellationRequested();

        Task<IReadOnlyList<IssueRowItem>> task;
        var startedNew = false;

        lock (_gate)
        {
            foreach (var existing in Groups)
            {
                if (existing.IsLoaded && string.Equals(existing.Key, groupKey, StringComparison.Ordinal))
                {
                    return existing.Children;
                }
            }

            if (_loadedGroups.TryGetValue(groupKey, out var cached))
            {
                return cached;
            }

            var scope = _scope;
            if (scope is null || _fetchIssues is null)
            {
                return Array.Empty<IssueRowItem>();
            }

            if (_pendingGroups.TryGetValue(groupKey, out var pending))
            {
                task = pending.Task!;
            }
            else
            {
                startedNew = true;
                SetGroupLoadingStateLocked(groupKey, isLoading: true);
                var entry = new PendingGroupFetch();
                task = FetchAndStoreGroupAsync(scope, GroupBy, NewCodeOnly, groupKey, entry);
                entry.Task = task;
                if (!task.IsCompleted)
                {
                    _pendingGroups[groupKey] = entry;
                }
            }
        }

        if (startedNew)
        {
            NotifyChanged();
        }

        if (cancellationToken.CanBeCanceled)
        {
            var cancelTask = Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            var completed = await Task.WhenAny(task, cancelTask).ConfigureAwait(false);
            if (completed != task)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        return await task.ConfigureAwait(false);
    }

    public void Reset()
    {
        lock (_gate)
        {
            GroupBy = IssuesGroupBy.File;
            NewCodeOnly = false;
            _scope = null;
            _retryAfterBinding = null;
            _loadedGroups.Clear();
            _pendingGroups.Clear();
            _groupCounts.Clear();
            _serverGroups = Array.Empty<IssueGroupItem>();
            _serverTotal = 0;
            IsLoading = false;
            ErrorMessage = null;
            RebuildComposedLocked();
        }

        NotifyChanged();
    }

    public static IssuesWelcomeKind ComputeWelcome(QualorClientGate gate, QualorBinding? binding)
    {
        if (gate == QualorClientGate.Starting || gate == QualorClientGate.DownloadingRuntime)
        {
            return IssuesWelcomeKind.Starting;
        }

        if (gate == QualorClientGate.Stopped ||
            gate == QualorClientGate.Unavailable ||
            gate == QualorClientGate.RuntimeDownloadFailed)
        {
            return IssuesWelcomeKind.Unavailable;
        }

        if (gate != QualorClientGate.None)
        {
            return IssuesWelcomeKind.None;
        }

        if (binding is not null &&
            string.Equals(binding.State, "error", StringComparison.Ordinal) &&
            binding.Project is null &&
            StatusBarModel.IsNoProjectMessage(binding.Message))
        {
            return IssuesWelcomeKind.NoProject;
        }

        if (binding is null ||
            string.Equals(binding.State, "local", StringComparison.Ordinal) ||
            string.Equals(binding.State, "signedOut", StringComparison.Ordinal) ||
            (string.Equals(binding.State, "error", StringComparison.Ordinal) && binding.Project is null))
        {
            return IssuesWelcomeKind.SignIn;
        }

        if (binding.Project is not null && binding.Branch is null)
        {
            return IssuesWelcomeKind.NoBranch;
        }

        return IssuesWelcomeKind.None;
    }

    public static string? BuildIssueUrl(string? serverUrl, string? projectId, string issueId)
    {
        if (string.IsNullOrWhiteSpace(serverUrl) ||
            string.IsNullOrWhiteSpace(projectId) ||
            string.IsNullOrWhiteSpace(issueId))
        {
            return null;
        }

        var baseUrl = serverUrl!.TrimEnd('/');
        return $"{baseUrl}/projects/{Uri.EscapeDataString(projectId!)}/issues/{Uri.EscapeDataString(issueId)}";
    }

    public static QualorDiagnosticData? BuildDiagnosticData(BranchIssue issue, string? folderUri)
    {
        if (issue is null || string.IsNullOrWhiteSpace(folderUri))
        {
            return null;
        }

        return new QualorDiagnosticData
        {
            RuleKey = issue.RuleKey,
            Engine = issue.Engine,
            Origin = "server",
            IssueId = issue.Id,
            FolderUri = folderUri!,
        };
    }

    private async Task<IReadOnlyList<IssueRowItem>> FetchAndStoreGroupAsync(
        IssueScope scope,
        IssuesGroupBy groupBy,
        bool newCodeOnly,
        string groupKey,
        PendingGroupFetch selfEntry)
    {
        try
        {
            BranchIssuesResult result;
            try
            {
                var req = new BranchIssuesParams
                {
                    FolderUri = scope.FolderUri,
                    GroupBy = groupBy == IssuesGroupBy.Severity ? "severity" : "file",
                    NewCodeOnly = newCodeOnly,
                    Group = groupKey,
                };
                result = await _fetchIssues!(req, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                var notifyError = false;
                lock (_gate)
                {
                    if (ReferenceEquals(_scope, scope))
                    {
                        SetGroupErrorStateLocked(groupKey, ex.Message);
                        notifyError = true;
                    }
                }

                if (notifyError)
                {
                    NotifyChanged();
                }

                return Array.Empty<IssueRowItem>();
            }

            IReadOnlyList<IssueRowItem> resultRows = Array.Empty<IssueRowItem>();
            var notify = false;

            lock (_gate)
            {
                if (!ReferenceEquals(_scope, scope))
                {
                    return Array.Empty<IssueRowItem>();
                }

                if (!result.Ok)
                {
                    SetGroupErrorStateLocked(groupKey, result.Title ?? "Failed to load issues.");
                    notify = true;
                }
                else if (!string.Equals(result.Kind, "issues", StringComparison.Ordinal) ||
                         !string.Equals(result.BranchId, scope.BranchId, StringComparison.Ordinal))
                {
                    SetGroupLoadingStateLocked(groupKey, isLoading: false);
                    notify = true;
                }
                else
                {
                    var issues = result.Issues ?? new List<BranchIssue>();
                    var rows = new List<IssueRowItem>(issues.Count);
                    foreach (var issue in issues)
                    {
                        rows.Add(CreateIssueRow(issue, groupBy, scope));
                    }

                    _loadedGroups[groupKey] = rows;
                    var groupTotal = _groupCounts.TryGetValue(groupKey, out var count) ? count : issues.Count;
                    var isTruncated = result.Truncated == true;
                    var truncatedNotice = isTruncated ? $"Showing the first {issues.Count} of {groupTotal}" : null;
                    UpdateGroupChildrenLocked(groupKey, rows, isTruncated, truncatedNotice);
                    resultRows = rows;
                    notify = true;
                }
            }

            if (notify)
            {
                NotifyChanged();
            }

            return resultRows;
        }
        finally
        {
            lock (_gate)
            {
                if (_pendingGroups.TryGetValue(groupKey, out var current) && ReferenceEquals(current, selfEntry))
                {
                    _pendingGroups.Remove(groupKey);
                }
            }
        }
    }

    private sealed class PendingGroupFetch
    {
        public Task<IReadOnlyList<IssueRowItem>>? Task { get; set; }
    }

    private async Task SyncAsync(bool force, CancellationToken cancellationToken)
    {
        IssueScope? nextScope;
        BranchIssuesParams? rootParams = null;

        lock (_gate)
        {
            var previousWelcome = Welcome;
            var baseWelcome = ComputeWelcome(_lastGate, _lastBinding);
            nextScope = BuildScopeLocked(_lastGate, _lastFolderUri, _lastBinding, baseWelcome);

            var sameScope = _scope is not null && nextScope is not null && string.Equals(_scope.Key, nextScope.Key, StringComparison.Ordinal);
            var bothNull = _scope is null && nextScope is null;
            var shouldRetry = _retryAfterBinding is not null && !ReferenceEquals(_lastBinding, _retryAfterBinding);

            if (!force && (sameScope || bothNull) && !shouldRetry)
            {
                RebuildComposedLocked();
                if (previousWelcome != Welcome || bothNull)
                {
                    // Notify outside lock below.
                    goto NotifyOnly;
                }

                return;
            }

            _retryAfterBinding = null;
            _scope = nextScope;
            _pendingGroups.Clear();
            ErrorMessage = null;

            if (nextScope is null)
            {
                _loadedGroups.Clear();
                _groupCounts.Clear();
                _serverGroups = Array.Empty<IssueGroupItem>();
                _serverTotal = 0;
                IsLoading = false;
                RebuildComposedLocked();
                goto NotifyOnly;
            }

            if (!sameScope)
            {
                _loadedGroups.Clear();
                _groupCounts.Clear();
                _serverGroups = Array.Empty<IssueGroupItem>();
                _serverTotal = 0;
            }

            if (_fetchIssues is null)
            {
                RebuildComposedLocked();
                goto NotifyOnly;
            }

            IsLoading = true;
            RebuildComposedLocked();
            rootParams = new BranchIssuesParams
            {
                FolderUri = nextScope.FolderUri,
                GroupBy = GroupBy == IssuesGroupBy.Severity ? "severity" : "file",
                NewCodeOnly = NewCodeOnly,
                Group = null,
            };
        }

        NotifyChanged();
        await LoadRootsAsync(nextScope!, rootParams!, cancellationToken).ConfigureAwait(false);
        return;

    NotifyOnly:
        NotifyChanged();
    }

    private async Task LoadRootsAsync(IssueScope scope, BranchIssuesParams requestParams, CancellationToken cancellationToken)
    {
        BranchIssuesResult result;
        try
        {
            result = await _fetchIssues!(requestParams, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            var notifyCancel = false;
            lock (_gate)
            {
                if (ReferenceEquals(_scope, scope))
                {
                    IsLoading = false;
                    notifyCancel = true;
                }
            }

            if (notifyCancel)
            {
                NotifyChanged();
            }

            throw;
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                if (!ReferenceEquals(_scope, scope))
                {
                    return;
                }

                IsLoading = false;
                ErrorMessage = ex.Message;
                _serverGroups = Array.Empty<IssueGroupItem>();
                _serverTotal = 0;
                RebuildComposedLocked();
            }

            NotifyChanged();
            return;
        }

        var retryNotConnected = false;

        lock (_gate)
        {
            if (!ReferenceEquals(_scope, scope))
            {
                return;
            }

            if (result.Ok &&
                string.Equals(result.Kind, "groups", StringComparison.Ordinal) &&
                !string.Equals(result.BranchId, scope.BranchId, StringComparison.Ordinal))
            {
                IsLoading = false;
                goto NotifyOut;
            }

            IsLoading = false;
            _loadedGroups.Clear();
            _pendingGroups.Clear();
            _groupCounts.Clear();
            Badge = null;

            if (!result.Ok)
            {
                _serverTotal = 0;
                _serverGroups = Array.Empty<IssueGroupItem>();
                ErrorMessage = result.Title ?? "Failed to load issues.";
                RebuildComposedLocked();

                if (string.Equals(result.Code, NotConnectedCode, StringComparison.Ordinal))
                {
                    _retryAfterBinding = scope.Binding;
                    retryNotConnected = true;
                }

                goto NotifyOut;
            }

            if (!string.Equals(result.Kind, "groups", StringComparison.Ordinal))
            {
                _serverTotal = 0;
                _serverGroups = Array.Empty<IssueGroupItem>();
                ErrorMessage = "Qualor answered with something unexpected.";
                RebuildComposedLocked();
                goto NotifyOut;
            }

            var total = result.Total ?? 0;
            var rest = result.Rest ?? 0;
            var groups = result.Groups ?? new List<BranchIssueGroup>();
            _serverTotal = total;

            foreach (var group in groups)
            {
                _groupCounts[group.Key] = group.Count;
            }

            _serverGroups = BuildGroupItems(groups, total, rest, GroupBy, NewCodeOnly);
            RebuildComposedLocked();
        }

    NotifyOut:
        NotifyChanged();

        if (retryNotConnected)
        {
            await SyncAsync(force: false, cancellationToken).ConfigureAwait(false);
        }
    }

    private IssueScope? BuildScopeLocked(
        QualorClientGate gate,
        string? folderUri,
        QualorBinding? binding,
        IssuesWelcomeKind welcome)
    {
        if (welcome != IssuesWelcomeKind.None ||
            gate != QualorClientGate.None ||
            string.IsNullOrWhiteSpace(folderUri) ||
            binding is null ||
            (!string.Equals(binding.State, "connected", StringComparison.Ordinal) &&
             !string.Equals(binding.State, "limited", StringComparison.Ordinal)) ||
            binding.Project is null ||
            binding.Branch is null)
        {
            return null;
        }

        var groupStr = GroupBy == IssuesGroupBy.Severity ? "severity" : "file";
        var key = $"{folderUri}|{binding.Branch.Id}|{binding.LastAnalysisAt ?? string.Empty}|{groupStr}|{NewCodeOnly}";
        return new IssueScope(
            key,
            folderUri!,
            binding.Branch.Id,
            binding.Branch.Name,
            binding.AiAvailable,
            binding.ServerUrl,
            binding.Project.Id,
            binding);
    }

    private void SetGroupLoadingStateLocked(string groupKey, bool isLoading) =>
        ReplaceGroupLocked(groupKey, copy =>
        {
            copy.IsLoading = isLoading;
            copy.ErrorMessage = null;
        });

    private void SetGroupErrorStateLocked(string groupKey, string errorMessage) =>
        ReplaceGroupLocked(groupKey, copy =>
        {
            copy.IsLoading = false;
            copy.ErrorMessage = errorMessage;
        });

    private void UpdateGroupChildrenLocked(
        string groupKey,
        IReadOnlyList<IssueRowItem> children,
        bool isTruncated,
        string? truncatedNotice) =>
        ReplaceGroupLocked(groupKey, copy =>
        {
            copy.IsLoading = false;
            copy.IsLoaded = true;
            copy.IsTruncated = isTruncated;
            copy.TruncatedNotice = truncatedNotice;
            copy.ErrorMessage = null;
            copy.Children = children;
        });

    private void ReplaceGroupLocked(string groupKey, Action<IssueGroupItem> update)
    {
        var updated = new IssueGroupItem[_serverGroups.Count];
        for (var i = 0; i < _serverGroups.Count; i++)
        {
            var group = _serverGroups[i];
            if (string.Equals(group.Key, groupKey, StringComparison.Ordinal))
            {
                var clone = new IssueGroupItem
                {
                    Id = group.Id,
                    Key = group.Key,
                    Label = group.Label,
                    Description = group.Description,
                    Icon = group.Icon,
                    Count = group.Count,
                    IsLoaded = group.IsLoaded,
                    IsLoading = group.IsLoading,
                    IsLocal = group.IsLocal,
                    IsRestLink = group.IsRestLink,
                    IsEmptyNotice = group.IsEmptyNotice,
                    IsTruncated = group.IsTruncated,
                    TruncatedNotice = group.TruncatedNotice,
                    ErrorMessage = group.ErrorMessage,
                    Children = group.Children,
                };
                update(clone);
                updated[i] = clone;
            }
            else
            {
                updated[i] = group;
            }
        }

        _serverGroups = updated;
        RebuildComposedLocked();
    }

    private void RebuildComposedLocked()
    {
        var baseWelcome = ComputeWelcome(_lastGate, _lastBinding);
        var canShowLocal = _lastGate == QualorClientGate.None ||
                           _lastGate == QualorClientGate.Untrusted ||
                           _lastGate == QualorClientGate.Unconfirmed ||
                           _lastGate == QualorClientGate.NoFolder;

        var localIssues = canShowLocal
            ? CollectLocalOnlyIssuesLocked()
            : Array.Empty<BranchIssue>();

        if (_scope is null)
        {
            if (localIssues.Count == 0)
            {
                Welcome = baseWelcome;
                Groups = Array.Empty<IssueGroupItem>();
                TotalCount = 0;
                Badge = null;
                return;
            }

            Welcome = IssuesWelcomeKind.None;
            Groups = BuildLocalOnlyGroups(localIssues, GroupBy, _lastFolderUri);
            TotalCount = localIssues.Count;
            Badge = BuildLocalBadge(localIssues.Count);
            return;
        }

        Welcome = baseWelcome;
        if (localIssues.Count == 0)
        {
            Groups = _serverGroups;
            TotalCount = _serverTotal;
            Badge = !string.IsNullOrEmpty(ErrorMessage) || IsLoading
                ? null
                : BuildBadge(_serverTotal, _scope.BranchName, NewCodeOnly);
            return;
        }

        var localGroup = BuildConnectedLocalGroup(localIssues, _scope.FolderUri);
        var composed = new List<IssueGroupItem>(_serverGroups.Count + 1) { localGroup };
        foreach (var g in _serverGroups)
        {
            if (g.IsEmptyNotice)
            {
                continue;
            }

            composed.Add(g);
        }

        Groups = composed;
        TotalCount = _serverTotal + localIssues.Count;
        Badge = BuildConnectedBadge(_serverTotal, localIssues.Count, _scope.BranchName, NewCodeOnly);
    }

    private IReadOnlyList<BranchIssue> CollectLocalOnlyIssuesLocked()
    {
        if (_diagnosticStore is null)
        {
            return Array.Empty<BranchIssue>();
        }

        var all = _diagnosticStore.GetAllDiagnostics();
        if (all.Count == 0)
        {
            return Array.Empty<BranchIssue>();
        }

        var folderUri = _lastFolderUri;
        var folderPath = !string.IsNullOrWhiteSpace(folderUri) ? FileUriConverter.ToPath(folderUri!) : null;
        var items = new List<BranchIssue>();

        foreach (var pair in all)
        {
            var docUri = pair.Key;
            var diagnostics = pair.Value;
            if (diagnostics.Count == 0)
            {
                continue;
            }

            var docPath = FileUriConverter.ToPath(docUri);
            var relPath = ComputeRelativePath(folderPath, docPath, docUri);

            for (var i = 0; i < diagnostics.Count; i++)
            {
                var diag = diagnostics[i];
                var data = diag.GetQualorData();
                var origin = data?.Origin;

                // Show only findings that do not already exist on the server ("local" or unset).
                if (!string.IsNullOrWhiteSpace(origin) &&
                    !string.Equals(origin, "local", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!MatchesFolder(folderUri, folderPath, data?.FolderUri, docPath))
                {
                    continue;
                }

                var ruleKey = !string.IsNullOrWhiteSpace(data?.RuleKey)
                    ? data!.RuleKey
                    : (!string.IsNullOrWhiteSpace(diag.Code) ? diag.Code! : "qualor");
                var engine = !string.IsNullOrWhiteSpace(data?.Engine) ? data!.Engine : "qualor";
                var severity = MapLspSeverity(diag.Severity);

                var startLine = Math.Max(1, diag.Range.Start.Line + 1);
                var startColumn = Math.Max(1, diag.Range.Start.Character + 1);
                var endLine = Math.Max(startLine, diag.Range.End.Line + 1);
                var endColumn = endLine == startLine
                    ? Math.Max(startColumn, diag.Range.End.Character)
                    : Math.Max(1, diag.Range.End.Character);

                items.Add(new BranchIssue
                {
                    Id = $"local:{relPath}:{startLine}:{startColumn}:{ruleKey}:{i}",
                    RuleKey = ruleKey,
                    Engine = engine,
                    Severity = severity,
                    Message = diag.Message ?? string.Empty,
                    Path = relPath,
                    StartLine = startLine,
                    StartColumn = startColumn,
                    EndLine = endLine,
                    EndColumn = endColumn,
                    Uri = docUri,
                });
            }
        }

        items.Sort(CompareLocalIssues);
        return items;
    }

    private static IReadOnlyList<IssueGroupItem> BuildLocalOnlyGroups(
        IReadOnlyList<BranchIssue> issues,
        IssuesGroupBy groupBy,
        string? folderUri)
    {
        if (groupBy == IssuesGroupBy.Severity)
        {
            var bySev = new Dictionary<string, List<IssueRowItem>>(StringComparer.Ordinal);
            foreach (var issue in issues)
            {
                var key = string.IsNullOrWhiteSpace(issue.Severity) ? "info" : issue.Severity.ToLowerInvariant();
                if (!bySev.TryGetValue(key, out var list))
                {
                    list = new List<IssueRowItem>();
                    bySev[key] = list;
                }

                list.Add(CreateLocalIssueRow(issue, IssuesGroupBy.Severity, folderUri, includePath: true));
            }

            return bySev
                .OrderBy(kv => SeverityRank(kv.Key))
                .Select(kv => new IssueGroupItem
                {
                    Id = $"issues.local.group.{kv.Key}",
                    Key = kv.Key,
                    Label = FormatSeverityLabel(kv.Key),
                    Description = kv.Value.Count.ToString(),
                    Icon = SeverityIcon(kv.Key),
                    Count = kv.Value.Count,
                    IsLoaded = true,
                    IsLocal = true,
                    Children = kv.Value,
                })
                .ToArray();
        }

        var byFile = new Dictionary<string, List<IssueRowItem>>(StringComparer.OrdinalIgnoreCase);
        foreach (var issue in issues)
        {
            var key = issue.Path;
            if (!byFile.TryGetValue(key, out var list))
            {
                list = new List<IssueRowItem>();
                byFile[key] = list;
            }

            list.Add(CreateLocalIssueRow(issue, IssuesGroupBy.File, folderUri, includePath: false));
        }

        return byFile
            .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv =>
            {
                var slash = kv.Key.LastIndexOf('/');
                var dir = slash < 0 ? string.Empty : kv.Key.Substring(0, slash);
                var fileName = slash < 0 ? kv.Key : kv.Key.Substring(slash + 1);
                return new IssueGroupItem
                {
                    Id = $"issues.local.group.{kv.Key}",
                    Key = kv.Key,
                    Label = fileName,
                    Description = string.IsNullOrEmpty(dir) ? kv.Value.Count.ToString() : $"{dir}{Sep}{kv.Value.Count}",
                    Icon = "file",
                    Count = kv.Value.Count,
                    IsLoaded = true,
                    IsLocal = true,
                    Children = kv.Value,
                };
            })
            .ToArray();
    }

    private static IssueGroupItem BuildConnectedLocalGroup(
        IReadOnlyList<BranchIssue> issues,
        string? folderUri)
    {
        var rows = new List<IssueRowItem>(issues.Count);
        foreach (var issue in issues)
        {
            rows.Add(CreateLocalIssueRow(issue, IssuesGroupBy.File, folderUri, includePath: true));
        }

        return new IssueGroupItem
        {
            Id = $"issues.group.{LocalGroupKey}",
            Key = LocalGroupKey,
            Label = "Local (open files)",
            Description = rows.Count.ToString(),
            Icon = "edit",
            Count = rows.Count,
            IsLoaded = true,
            IsLocal = true,
            Children = rows,
        };
    }

    private static IssueRowItem CreateLocalIssueRow(
        BranchIssue issue,
        IssuesGroupBy groupBy,
        string? folderUri,
        bool includePath)
    {
        var collapsed = WhitespacePattern.Replace(issue.Message ?? string.Empty, " ").Trim();
        var label = collapsed.Length > MaxLabelLength
            ? collapsed.Substring(0, MaxLabelLength - 1) + "\u2026"
            : collapsed;

        var lineStr = issue.StartLine?.ToString();
        string description;
        if (includePath)
        {
            var loc = string.IsNullOrEmpty(lineStr) ? issue.Path : $"{issue.Path}:{lineStr}";
            description = groupBy == IssuesGroupBy.Severity
                ? $"{loc}{Sep}local"
                : $"{loc}{Sep}{issue.RuleKey}{Sep}local";
        }
        else
        {
            var loc = string.IsNullOrEmpty(lineStr) ? issue.RuleKey : $"L{lineStr}{Sep}{issue.RuleKey}";
            description = $"{loc}{Sep}local";
        }

        return new IssueRowItem
        {
            Id = $"issues.issue.{issue.Id}",
            Issue = issue,
            Label = label,
            Description = description,
            Tooltip = $"{collapsed}\n{issue.RuleKey}\n{issue.Engine} (local)",
            Icon = SeverityIcon(issue.Severity),
            ContextValue = "issue.local",
            FolderUri = folderUri,
            IsLocal = true,
            IsTrivy = false,
            AiAvailable = false,
        };
    }

    private static IssuesBadgeInfo? BuildLocalBadge(int localCount)
    {
        if (localCount <= 0)
        {
            return null;
        }

        var noun = localCount == 1 ? "issue" : "issues";
        return new IssuesBadgeInfo(localCount, $"{localCount} local {noun} in open files");
    }

    private static IssuesBadgeInfo? BuildConnectedBadge(int serverTotal, int localCount, string branchName, bool newCodeOnly)
    {
        var total = serverTotal + localCount;
        if (total <= 0)
        {
            return null;
        }

        if (serverTotal <= 0)
        {
            return BuildLocalBadge(localCount);
        }

        var noun = serverTotal == 1 ? "issue" : "issues";
        var where = newCodeOnly ? $"in new code on {branchName}" : $"on {branchName}";
        return new IssuesBadgeInfo(total, $"{serverTotal} open {noun} {where} (+{localCount} local)");
    }

    private static string MapLspSeverity(int? severity) => severity switch
    {
        1 => "high",
        2 => "medium",
        3 => "low",
        4 => "info",
        _ => "medium",
    };

    private static int SeverityRank(string? severity) => (severity ?? string.Empty).ToLowerInvariant() switch
    {
        "blocker" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    };

    private static int CompareLocalIssues(BranchIssue a, BranchIssue b)
    {
        var sev = SeverityRank(a.Severity).CompareTo(SeverityRank(b.Severity));
        if (sev != 0)
        {
            return sev;
        }

        var p = StringComparer.OrdinalIgnoreCase.Compare(a.Path, b.Path);
        if (p != 0)
        {
            return p;
        }

        var line = (a.StartLine ?? 0).CompareTo(b.StartLine ?? 0);
        if (line != 0)
        {
            return line;
        }

        return StringComparer.Ordinal.Compare(a.RuleKey, b.RuleKey);
    }

    private static bool MatchesFolder(string? activeFolderUri, string? activeFolderPath, string? diagFolderUri, string? docPath)
    {
        if (string.IsNullOrWhiteSpace(activeFolderUri))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(diagFolderUri))
        {
            var normActive = NormalizeUriForCompare(activeFolderUri!);
            var normDiag = NormalizeUriForCompare(diagFolderUri!);
            return string.Equals(normActive, normDiag, StringComparison.OrdinalIgnoreCase);
        }

        if (!string.IsNullOrWhiteSpace(activeFolderPath) && !string.IsNullOrWhiteSpace(docPath))
        {
            var root = activeFolderPath!.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            return docPath!.StartsWith(root, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private static string NormalizeUriForCompare(string uri)
    {
        var path = FileUriConverter.ToPath(uri);
        if (!string.IsNullOrWhiteSpace(path))
        {
            return path!.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }

        return uri.TrimEnd('/');
    }

    private static string ComputeRelativePath(string? folderPath, string? docPath, string fallbackUri)
    {
        if (!string.IsNullOrWhiteSpace(folderPath) && !string.IsNullOrWhiteSpace(docPath))
        {
            var root = folderPath!.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (docPath!.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                return docPath.Substring(root.Length).Replace('\\', '/');
            }
        }

        if (!string.IsNullOrWhiteSpace(docPath))
        {
            return docPath!.Replace('\\', '/');
        }

        return fallbackUri;
    }

    private static IReadOnlyList<IssueGroupItem> BuildGroupItems(
        IReadOnlyList<BranchIssueGroup> groups,
        int total,
        int rest,
        IssuesGroupBy groupBy,
        bool newCodeOnly)
    {
        if (total == 0)
        {
            var where = newCodeOnly ? "in new code on this branch" : "on this branch";
            return new[]
            {
                new IssueGroupItem
                {
                    Id = "issues.empty",
                    Label = $"No open issues {where}.",
                    Icon = "pass",
                    IsEmptyNotice = true,
                },
            };
        }

        var items = new List<IssueGroupItem>(groups.Count + (rest > 0 ? 1 : 0));
        foreach (var group in groups)
        {
            if (groupBy == IssuesGroupBy.File)
            {
                var slash = group.Key.LastIndexOf('/');
                var dir = slash < 0 ? string.Empty : group.Key.Substring(0, slash);
                var fileName = slash < 0 ? group.Key : group.Key.Substring(slash + 1);
                items.Add(new IssueGroupItem
                {
                    Id = $"issues.group.{group.Key}",
                    Key = group.Key,
                    Label = fileName,
                    Description = string.IsNullOrEmpty(dir) ? group.Count.ToString() : $"{dir}{Sep}{group.Count}",
                    Icon = "file",
                    Count = group.Count,
                });
            }
            else
            {
                items.Add(new IssueGroupItem
                {
                    Id = $"issues.group.{group.Key}",
                    Key = group.Key,
                    Label = FormatSeverityLabel(group.Key),
                    Description = group.Count.ToString(),
                    Icon = SeverityIcon(group.Key),
                    Count = group.Count,
                });
            }
        }

        if (rest > 0)
        {
            var noun = rest == 1 ? "issue" : "issues";
            items.Add(new IssueGroupItem
            {
                Id = "issues.rest",
                Label = $"{rest} more {noun} in other files",
                Icon = "link-external",
                IsRestLink = true,
            });
        }

        return items;
    }

    private static IssueRowItem CreateIssueRow(BranchIssue issue, IssuesGroupBy groupBy, IssueScope scope)
    {
        var collapsed = WhitespacePattern.Replace(issue.Message ?? string.Empty, " ").Trim();
        var label = collapsed.Length > MaxLabelLength
            ? collapsed.Substring(0, MaxLabelLength - 1) + "\u2026"
            : collapsed;

        var lineStr = issue.StartLine?.ToString();
        string description;
        if (groupBy == IssuesGroupBy.File)
        {
            description = string.IsNullOrEmpty(lineStr)
                ? issue.RuleKey
                : $"L{lineStr}{Sep}{issue.RuleKey}";
        }
        else
        {
            description = string.IsNullOrEmpty(lineStr)
                ? issue.Path
                : $"{issue.Path}:{lineStr}";
        }

        var isTrivy = string.Equals(issue.Engine, "trivy", StringComparison.Ordinal);
        var baseCtx = isTrivy ? "issue.trivy" : "issue";
        return new IssueRowItem
        {
            Id = $"issues.issue.{issue.Id}",
            Issue = issue,
            Label = label,
            Description = description,
            Tooltip = $"{collapsed}\n{issue.RuleKey}\n{issue.Engine}",
            Icon = SeverityIcon(issue.Severity),
            ContextValue = scope.AiAvailable ? $"{baseCtx}.ai" : baseCtx,
            FolderUri = scope.FolderUri,
            ServerUrl = scope.ServerUrl,
            ProjectId = scope.ProjectId,
            IsTrivy = isTrivy,
            AiAvailable = scope.AiAvailable,
        };
    }

    private static IssuesBadgeInfo? BuildBadge(int total, string branchName, bool newCodeOnly)
    {
        if (total <= 0)
        {
            return null;
        }

        var noun = total == 1 ? "issue" : "issues";
        var where = newCodeOnly ? $"in new code on {branchName}" : $"on {branchName}";
        return new IssuesBadgeInfo(total, $"{total} open {noun} {where}");
    }

    private static string FormatSeverityLabel(string key) => key switch
    {
        "blocker" => "Blocker",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        "info" => "Info",
        _ => key,
    };

    private static string SeverityIcon(string severity) => severity switch
    {
        "blocker" or "high" => "error",
        "medium" => "warning",
        _ => "info",
    };

    private void NotifyChanged()
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private sealed class IssueScope
    {
        public IssueScope(
            string key,
            string folderUri,
            string branchId,
            string branchName,
            bool aiAvailable,
            string? serverUrl,
            string? projectId,
            QualorBinding binding)
        {
            Key = key;
            FolderUri = folderUri;
            BranchId = branchId;
            BranchName = branchName;
            AiAvailable = aiAvailable;
            ServerUrl = serverUrl;
            ProjectId = projectId;
            Binding = binding;
        }

        public string Key { get; }
        public string FolderUri { get; }
        public string BranchId { get; }
        public string BranchName { get; }
        public bool AiAvailable { get; }
        public string? ServerUrl { get; }
        public string? ProjectId { get; }
        public QualorBinding Binding { get; }
    }
}
