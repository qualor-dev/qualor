using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.TextManager.Interop;
using Microsoft.VisualStudio.Threading;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Settings;
using Qualor.VisualStudio.Core.State;
using Qualor.VisualStudio.Services;
using Task = System.Threading.Tasks.Task;

namespace Qualor.VisualStudio.UI;

public partial class QualorToolWindowControl : UserControl
{
    private readonly HashSet<string> _expandedGroupKeys = new(StringComparer.Ordinal);
    private readonly HashSet<string> _collapsedLocalKeys = new(StringComparer.Ordinal);
    private IServiceProvider? _serviceProvider;
    private IQualorExtensionService? _extensionService;
    private bool _subscribed;
    private IssueRowItem? _contextIssueRow;
    private int _connectionRefreshQueued;
    private int _issuesRefreshQueued;
    private int _localChecksRefreshQueued;

    public QualorToolWindowControl()
    {
        InitializeComponent();
        SetupTreeTemplates();
        Loaded += OnControlLoaded;
        Unloaded += OnControlUnloaded;
    }

    internal void Attach(IServiceProvider serviceProvider, IQualorExtensionService? extensionService)
    {
        _serviceProvider = serviceProvider;
        if (ReferenceEquals(_extensionService, extensionService))
        {
            RefreshAllSections();
            return;
        }

        Unsubscribe();
        _extensionService = extensionService;
        if (IsLoaded)
        {
            Subscribe();
        }

        RefreshAllSections();
    }

    private void OnControlLoaded(object sender, RoutedEventArgs e)
    {
        Subscribe();
        RefreshAllSections();
    }

    private void OnControlUnloaded(object sender, RoutedEventArgs e)
    {
        Unsubscribe();
    }

    private void Subscribe()
    {
        if (_subscribed || _extensionService is null)
        {
            return;
        }

        _extensionService.ConnectionViewModel.Changed += OnConnectionChanged;
        _extensionService.IssuesViewModel.Changed += OnIssuesChanged;
        _extensionService.LocalChecksViewModel.Changed += OnLocalChecksChanged;
        _subscribed = true;
    }

    private void Unsubscribe()
    {
        if (!_subscribed || _extensionService is null)
        {
            return;
        }

        _extensionService.ConnectionViewModel.Changed -= OnConnectionChanged;
        _extensionService.IssuesViewModel.Changed -= OnIssuesChanged;
        _extensionService.LocalChecksViewModel.Changed -= OnLocalChecksChanged;
        _subscribed = false;
    }

    private void OnConnectionChanged(object? sender, EventArgs e)
    {
        if (Interlocked.Exchange(ref _connectionRefreshQueued, 1) != 0)
        {
            return;
        }

        PostDeferredUiRefresh(() =>
        {
            Volatile.Write(ref _connectionRefreshQueued, 0);
            RefreshConnectionSection();
        }, () => Volatile.Write(ref _connectionRefreshQueued, 0));
    }

    private void OnIssuesChanged(object? sender, EventArgs e)
    {
        if (Interlocked.Exchange(ref _issuesRefreshQueued, 1) != 0)
        {
            return;
        }

        PostDeferredUiRefresh(() =>
        {
            Volatile.Write(ref _issuesRefreshQueued, 0);
            RefreshIssuesSection();
        }, () => Volatile.Write(ref _issuesRefreshQueued, 0));
    }

    private void OnLocalChecksChanged(object? sender, EventArgs e)
    {
        if (Interlocked.Exchange(ref _localChecksRefreshQueued, 1) != 0)
        {
            return;
        }

        PostDeferredUiRefresh(() =>
        {
            Volatile.Write(ref _localChecksRefreshQueued, 0);
            RefreshLocalChecksSection();
        }, () => Volatile.Write(ref _localChecksRefreshQueued, 0));
    }

    private void PostDeferredUiRefresh(Action action, Action onSkipped)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
        {
            onSkipped();
            return;
        }

        // Always yield off the current call stack before switching back to the UI thread so
        // ItemsSource updates never re-enter WPF's ItemContainerGenerator.StartAt when
        // TreeViewItem.Expanded fires synchronously during content generation.
        var jtf = (_extensionService as QualorExtensionService)?.TaskFactory
            ?? ThreadHelper.JoinableTaskFactory;
        jtf.RunAsync(async () =>
        {
            try
            {
                await TaskScheduler.Default;
                await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
                if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
                {
                    onSkipped();
                    return;
                }

                action();
            }
            catch
            {
                onSkipped();
            }
        }).FileAndForget("qualor/toolWindow/uiRefresh");
    }

    private void RefreshAllSections()
    {
        if (!Dispatcher.CheckAccess())
        {
            PostDeferredUiRefresh(RefreshAllSections, static () => { });
            return;
        }

        RefreshConnectionSection();
        RefreshIssuesSection();
        RefreshLocalChecksSection();
    }

    private void RefreshConnectionSection()
    {
        var vm = _extensionService?.ConnectionViewModel;
        if (vm is null)
        {
            return;
        }

        SignInQuickButton.Visibility = vm.ShowSignInButton ? Visibility.Visible : Visibility.Collapsed;
        SignInQuickButton.IsEnabled = vm.CanSignIn;
        RefreshQuickButton.IsEnabled = vm.CanRefresh;
        OpenInQualorQuickButton.IsEnabled = vm.CanOpenInQualor;

        RuntimeBanner.Visibility = vm.ShowRuntimeBanner ? Visibility.Visible : Visibility.Collapsed;
        RuntimeBannerText.Text = vm.RuntimeBannerText ?? string.Empty;
        if (vm.Welcome == ConnectionWelcomeKind.DownloadingRuntime)
        {
            RuntimeProgressBar.Visibility = Visibility.Visible;
            if (vm.RuntimeDownloadPercent.HasValue)
            {
                RuntimeProgressBar.IsIndeterminate = false;
                RuntimeProgressBar.Value = vm.RuntimeDownloadPercent.Value;
            }
            else
            {
                RuntimeProgressBar.IsIndeterminate = true;
            }
        }
        else
        {
            RuntimeProgressBar.Visibility = Visibility.Collapsed;
        }

        RetryRuntimeButton.Visibility = vm.CanRetryRuntimeDownload ? Visibility.Visible : Visibility.Collapsed;

        var showWelcome = vm.Welcome != ConnectionWelcomeKind.None &&
                          vm.Welcome != ConnectionWelcomeKind.DownloadingRuntime &&
                          vm.Welcome != ConnectionWelcomeKind.RuntimeDownloadFailed;
        ConnectionWelcomePanel.Visibility = showWelcome ? Visibility.Visible : Visibility.Collapsed;
        if (showWelcome)
        {
            ConnectionWelcomeText.Text = FormatConnectionWelcome(vm);
            UpdateWelcomeActionButton(vm.Welcome);
        }

        var showDetails = !showWelcome && (vm.IsBound || vm.Rows.Count > 0);
        ConnectionDetailsPanel.Visibility = showDetails ? Visibility.Visible : Visibility.Collapsed;

        if (showDetails)
        {
            SetRow(ServerRow, ServerValueText, vm.ServerDisplay);
            SetRow(ProjectRow, ProjectValueText, vm.ProjectDisplay);
            SelectProjectInlineButton.Content = vm.IsUnboundProject ? "Select" : "Change";
            SelectProjectInlineButton.Visibility = vm.CanSelectProject ? Visibility.Visible : Visibility.Collapsed;
            SetRow(BranchRow, BranchValueText, vm.BranchDisplay);
            SetRow(LastAnalysisRow, LastAnalysisValueText, vm.LastAnalysisDisplay);

            if (!string.IsNullOrWhiteSpace(vm.GateStatusLabel))
            {
                GateRow.Visibility = Visibility.Visible;
                GateValueText.Text = vm.GateStatusLabel;
                ApplyGateColors(vm.GateStatus);
            }
            else
            {
                GateRow.Visibility = Visibility.Collapsed;
            }

            if (vm.FailedConditions.Count > 0)
            {
                FailedConditionsList.ItemsSource = vm.FailedConditions;
                FailedConditionsList.Visibility = Visibility.Visible;
            }
            else
            {
                FailedConditionsList.ItemsSource = null;
                FailedConditionsList.Visibility = Visibility.Collapsed;
            }

            if (!string.IsNullOrWhiteSpace(vm.Message))
            {
                ConnectionMessageText.Text = vm.Message;
                ConnectionMessageText.Visibility = Visibility.Visible;
            }
            else
            {
                ConnectionMessageText.Visibility = Visibility.Collapsed;
            }

            var hasShowOutputRow = false;
            foreach (var row in vm.Rows)
            {
                if (string.Equals(row.Command, "qualor.showOutput", StringComparison.Ordinal))
                {
                    hasShowOutputRow = true;
                    break;
                }
            }

            ConnectionShowOutputButton.Visibility = hasShowOutputRow ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private void RefreshIssuesSection()
    {
        var vm = _extensionService?.IssuesViewModel;
        if (vm is null)
        {
            return;
        }

        GroupByFileToggle.IsChecked = vm.GroupBy == IssuesGroupBy.File;
        GroupBySeverityToggle.IsChecked = vm.GroupBy == IssuesGroupBy.Severity;
        NewCodeOnlyToggle.IsChecked = vm.NewCodeOnly;
        NewCodeOnlyToggle.Content = vm.NewCodeOnly ? "New Code Only" : "All Code";

        if (vm.Badge is not null)
        {
            IssuesCountBadge.Visibility = Visibility.Visible;
            IssuesCountText.Text = vm.Badge.Count.ToString();
            IssuesCountBadge.ToolTip = vm.Badge.Tooltip;
        }
        else
        {
            IssuesCountBadge.Visibility = Visibility.Collapsed;
        }

        string? statusMessage = vm.Welcome switch
        {
            IssuesWelcomeKind.SignIn => "Sign in to see the open issues of this branch.",
            IssuesWelcomeKind.NoProject => "No Qualor project selected for this folder. Local checks still run in the editor and Error List.",
            IssuesWelcomeKind.NoBranch => "No analysis of this branch yet.",
            IssuesWelcomeKind.Starting => "Qualor is starting\u2026",
            IssuesWelcomeKind.Unavailable => "Qualor's analysis is not running.",
            _ => null,
        };

        if (statusMessage is null)
        {
            if (vm.IsLoading && vm.Groups.Count == 0)
            {
                statusMessage = "Loading open branch issues\u2026";
            }
            else if (!string.IsNullOrWhiteSpace(vm.ErrorMessage))
            {
                statusMessage = vm.ErrorMessage;
            }
        }

        if (!string.IsNullOrWhiteSpace(statusMessage))
        {
            IssuesStatusText.Text = statusMessage;
            IssuesStatusText.Visibility = Visibility.Visible;
        }
        else
        {
            IssuesStatusText.Visibility = Visibility.Collapsed;
        }

        if (vm.Welcome != IssuesWelcomeKind.None)
        {
            _expandedGroupKeys.Clear();
            _collapsedLocalKeys.Clear();
            IssuesTree.ItemsSource = null;
            return;
        }

        var nodes = new ObservableCollection<IssueTreeNode>();
        foreach (var group in vm.Groups)
        {
            nodes.Add(BuildGroupNode(group));
        }

        IssuesTree.ItemsSource = nodes;
    }

    private IssueGroupNode BuildGroupNode(IssueGroupItem group)
    {
        var isExpanded = !string.IsNullOrEmpty(group.Key) &&
            (group.IsLocal
                ? !_collapsedLocalKeys.Contains(group.Key)
                : _expandedGroupKeys.Contains(group.Key));
        var node = new IssueGroupNode(group)
        {
            IsExpanded = isExpanded,
        };

        if (group.IsRestLink || group.IsEmptyNotice)
        {
            return node;
        }

        if (!string.IsNullOrWhiteSpace(group.ErrorMessage))
        {
            node.Children.Add(new IssueMessageNode(group.ErrorMessage!));
            return node;
        }

        if (group.IsLoading)
        {
            node.Children.Add(new IssueMessageNode("Loading\u2026"));
            return node;
        }

        if (!group.IsLoaded)
        {
            // Placeholder node enables the WPF TreeView expander arrow for lazy fetch on expand.
            node.Children.Add(new IssueMessageNode("Loading\u2026"));
            return node;
        }

        foreach (var issueRow in group.Children)
        {
            node.Children.Add(new IssueLeafNode(issueRow));
        }

        if (group.IsTruncated && !string.IsNullOrWhiteSpace(group.TruncatedNotice))
        {
            node.Children.Add(new IssueMessageNode(group.TruncatedNotice!));
        }

        return node;
    }

    private void RefreshLocalChecksSection()
    {
        var vm = _extensionService?.LocalChecksViewModel;
        if (vm is null)
        {
            return;
        }

        LocalChecksSection.Visibility = vm.IsVisible ? Visibility.Visible : Visibility.Collapsed;
        ToggleLocalChecksModeButton.Content = vm.ShowAll ? "Problems Only" : "Show All";

        var items = new List<LocalCheckItemView>(vm.Rows.Count);
        foreach (var row in vm.Rows)
        {
            items.Add(new LocalCheckItemView(row));
        }

        LocalChecksList.ItemsSource = items;
    }

    private void SetupTreeTemplates()
    {
        var groupTemplate = new HierarchicalDataTemplate(typeof(IssueGroupNode))
        {
            ItemsSource = new System.Windows.Data.Binding(nameof(IssueGroupNode.Children)),
        };
        var groupPanel = new FrameworkElementFactory(typeof(DockPanel));
        groupPanel.SetValue(DockPanel.LastChildFillProperty, true);

        var groupLabel = new FrameworkElementFactory(typeof(TextBlock));
        groupLabel.SetValue(DockPanel.DockProperty, Dock.Left);
        groupLabel.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(IssueGroupNode.Label)));
        groupLabel.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
        groupLabel.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
        groupLabel.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.ToolWindowTextKey);

        var groupDesc = new FrameworkElementFactory(typeof(TextBlock));
        groupDesc.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(IssueGroupNode.FormattedDescription)));
        groupDesc.SetValue(FrameworkElement.MarginProperty, new Thickness(6, 0, 0, 0));
        groupDesc.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
        groupDesc.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.GrayTextKey);

        groupPanel.AppendChild(groupLabel);
        groupPanel.AppendChild(groupDesc);
        groupTemplate.VisualTree = groupPanel;

        var leafTemplate = new DataTemplate(typeof(IssueLeafNode));
        var leafPanel = new FrameworkElementFactory(typeof(DockPanel));
        leafPanel.SetValue(DockPanel.LastChildFillProperty, true);
        leafPanel.SetBinding(FrameworkElement.ToolTipProperty, new System.Windows.Data.Binding(nameof(IssueLeafNode.Tooltip)));

        var sevBadge = new FrameworkElementFactory(typeof(Border));
        sevBadge.SetValue(DockPanel.DockProperty, Dock.Left);
        sevBadge.SetValue(Border.PaddingProperty, new Thickness(4, 0, 4, 0));
        sevBadge.SetValue(Border.MarginProperty, new Thickness(0, 1, 6, 1));
        sevBadge.SetValue(Border.CornerRadiusProperty, new CornerRadius(2));
        sevBadge.SetValue(Border.BorderThicknessProperty, new Thickness(1));
        sevBadge.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        sevBadge.SetResourceReference(Border.BorderBrushProperty, VsBrushes.PanelBorderKey);
        sevBadge.SetResourceReference(Border.BackgroundProperty, VsBrushes.WindowKey);

        var sevText = new FrameworkElementFactory(typeof(TextBlock));
        sevText.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(IssueLeafNode.SeverityLabel)));
        sevText.SetValue(TextBlock.FontSizeProperty, 10d);
        sevText.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
        sevText.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.ToolWindowTextKey);
        sevBadge.AppendChild(sevText);

        var leafDesc = new FrameworkElementFactory(typeof(TextBlock));
        leafDesc.SetValue(DockPanel.DockProperty, Dock.Right);
        leafDesc.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(IssueLeafNode.FormattedDescription)));
        leafDesc.SetValue(FrameworkElement.MarginProperty, new Thickness(6, 0, 2, 0));
        leafDesc.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        leafDesc.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.GrayTextKey);

        var leafLabel = new FrameworkElementFactory(typeof(TextBlock));
        leafLabel.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(IssueLeafNode.Label)));
        leafLabel.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
        leafLabel.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        leafLabel.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.ToolWindowTextKey);

        leafPanel.AppendChild(sevBadge);
        leafPanel.AppendChild(leafDesc);
        leafPanel.AppendChild(leafLabel);
        leafTemplate.VisualTree = leafPanel;

        var msgTemplate = new DataTemplate(typeof(IssueMessageNode));
        var msgText = new FrameworkElementFactory(typeof(TextBlock));
        msgText.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding(nameof(IssueMessageNode.Text)));
        msgText.SetValue(TextBlock.FontStyleProperty, FontStyles.Italic);
        msgText.SetValue(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis);
        msgText.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.GrayTextKey);
        msgTemplate.VisualTree = msgText;

        IssuesTree.Resources.Add(new DataTemplateKey(typeof(IssueGroupNode)), groupTemplate);
        IssuesTree.Resources.Add(new DataTemplateKey(typeof(IssueLeafNode)), leafTemplate);
        IssuesTree.Resources.Add(new DataTemplateKey(typeof(IssueMessageNode)), msgTemplate);
    }

    private void OnIssueTreeItemExpanded(object sender, RoutedEventArgs e)
    {
        if (e.OriginalSource is not TreeViewItem item || item.DataContext is not IssueGroupNode groupNode)
        {
            return;
        }

        var key = groupNode.Group.Key;
        if (string.IsNullOrEmpty(key) || groupNode.Group.IsRestLink || groupNode.Group.IsEmptyNotice)
        {
            return;
        }

        _expandedGroupKeys.Add(key);
        if (groupNode.Group.IsLocal)
        {
            _collapsedLocalKeys.Remove(key);
        }
        if (groupNode.Group.IsLoaded ||
            groupNode.Group.IsLoading ||
            !string.IsNullOrWhiteSpace(groupNode.Group.ErrorMessage) ||
            _extensionService is null)
        {
            return;
        }

        RunBackground(() => _extensionService.IssuesViewModel.ExpandGroupAsync(key), "qualor/issues/expand");
    }

    private void OnIssueTreeItemCollapsed(object sender, RoutedEventArgs e)
    {
        if (e.OriginalSource is not TreeViewItem item || item.DataContext is not IssueGroupNode groupNode)
        {
            return;
        }

        var key = groupNode.Group.Key;
        if (!string.IsNullOrEmpty(key))
        {
            _expandedGroupKeys.Remove(key);
            if (groupNode.Group.IsLocal)
            {
                _collapsedLocalKeys.Add(key);
            }
        }
    }

    private void OnIssuesTreePreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount != 2)
        {
            return;
        }

        var item = FindAncestorTreeViewItem(e.OriginalSource as DependencyObject);
        if (item is null)
        {
            return;
        }

        if (item.DataContext is IssueGroupNode groupNode && groupNode.Group.IsRestLink)
        {
            item.IsSelected = true;
            e.Handled = true;
            if (_extensionService is not null)
            {
                RunBackground(() => _extensionService.OpenInQualorAsync(issues: true), "qualor/issues/restLink");
            }

            return;
        }

        if (item.DataContext is IssueLeafNode leaf)
        {
            item.IsSelected = true;
            e.Handled = true;
            RunBackground(() => OpenIssueInEditorOrBrowserAsync(leaf.Row), "qualor/issues/open");
        }
    }

    private void OnIssuesContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        var row = FindContextIssueRow(e.OriginalSource as DependencyObject)
            ?? (IssuesTree.SelectedItem as IssueLeafNode)?.Row;
        if (row is null)
        {
            e.Handled = true;
            return;
        }

        _contextIssueRow = row;
        var isLocal = row.IsLocal;
        var canTriage = !isLocal && !row.IsTrivy;
        var canExplain = !isLocal && row.AiAvailable;
        var canFix = !isLocal && row.AiAvailable && TryResolveIssueFilePath(row) is not null && row.Issue.StartLine.HasValue;

        MenuOpenInQualor.Visibility = isLocal ? Visibility.Collapsed : Visibility.Visible;

        MenuTriageSeparator.Visibility = canTriage ? Visibility.Visible : Visibility.Collapsed;
        MenuMarkFalsePositive.Visibility = canTriage ? Visibility.Visible : Visibility.Collapsed;
        MenuMarkWontFix.Visibility = canTriage ? Visibility.Visible : Visibility.Collapsed;

        MenuAiSeparator.Visibility = canExplain ? Visibility.Visible : Visibility.Collapsed;
        MenuExplainAi.Visibility = canExplain ? Visibility.Visible : Visibility.Collapsed;
        MenuSuggestFixAi.Visibility = canFix ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnContextOpenFileClick(object sender, RoutedEventArgs e)
    {
        if (_contextIssueRow is { } row)
        {
            RunBackground(() => OpenIssueInEditorOrBrowserAsync(row), "qualor/issue/openFile");
        }
    }

    private void OnContextOpenInQualorClick(object sender, RoutedEventArgs e)
    {
        if (_contextIssueRow is { } row)
        {
            var url = IssuesViewModel.BuildIssueUrl(row.ServerUrl, row.ProjectId, row.Issue.Id);
            MarkdownFlowRenderer.OpenSafeExternalUri(url);
        }
    }

    private void OnContextShowRuleClick(object sender, RoutedEventArgs e)
    {
        if (_contextIssueRow is { } row && _extensionService is not null && !string.IsNullOrWhiteSpace(row.FolderUri))
        {
            RunBackground(
                () => _extensionService.UiActions.ShowRuleDescriptionAsync(row.FolderUri!, row.Issue.RuleKey),
                "qualor/issue/showRule");
        }
    }

    private void OnContextMarkFalsePositiveClick(object sender, RoutedEventArgs e)
    {
        if (_contextIssueRow is { } row && _extensionService is not null && !string.IsNullOrWhiteSpace(row.FolderUri))
        {
            RunBackground(
                () => _extensionService.UiActions.MarkIssueAsync(row.FolderUri!, row.Issue.Id, "false_positive"),
                "qualor/issue/falsePositive");
        }
    }

    private void OnContextMarkWontFixClick(object sender, RoutedEventArgs e)
    {
        if (_contextIssueRow is { } row && _extensionService is not null && !string.IsNullOrWhiteSpace(row.FolderUri))
        {
            RunBackground(
                () => _extensionService.UiActions.MarkIssueAsync(row.FolderUri!, row.Issue.Id, "wont_fix"),
                "qualor/issue/wontFix");
        }
    }

    private void OnContextExplainAiClick(object sender, RoutedEventArgs e)
    {
        if (_contextIssueRow is { } row && _extensionService is not null && !string.IsNullOrWhiteSpace(row.FolderUri))
        {
            RunBackground(
                () => _extensionService.UiActions.ExplainIssueAsync(row.FolderUri!, row.Issue.Id),
                "qualor/issue/explain");
        }
    }

    private void OnContextSuggestFixAiClick(object sender, RoutedEventArgs e)
    {
        if (_contextIssueRow is not { } row || _extensionService is null || string.IsNullOrWhiteSpace(row.FolderUri))
        {
            return;
        }

        var filePath = TryResolveIssueFilePath(row);
        if (filePath is null)
        {
            return;
        }

        var uri = FileUriConverter.FromPath(filePath);
        if (string.IsNullOrWhiteSpace(uri))
        {
            return;
        }

        var at = new CodeActionAt
        {
            Uri = uri,
            Line = Math.Max(0, (row.Issue.StartLine ?? 1) - 1),
        };
        RunBackground(
            () => _extensionService.UiActions.SuggestFixAsync(row.FolderUri!, row.Issue.Id, at),
            "qualor/issue/suggestFix");
    }

    private async Task OpenIssueInEditorOrBrowserAsync(IssueRowItem row)
    {
        var filePath = TryResolveIssueFilePath(row);
        if (!string.IsNullOrWhiteSpace(filePath) && File.Exists(filePath))
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
            if (_serviceProvider is not null)
            {
                try
                {
                    VsShellUtilities.OpenDocument(
                        _serviceProvider,
                        filePath!,
                        Guid.Empty,
                        out _,
                        out _,
                        out var frame,
                        out var textView);

                    frame?.Show();
                    textView ??= frame is not null ? VsShellUtilities.GetTextView(frame) : null;
                    if (textView is not null && row.Issue.StartLine is > 0)
                    {
                        ApplyIssueSelection(textView, row.Issue);
                    }

                    return;
                }
                catch
                {
                    // Fall back to opening issue on the server if local file navigation fails.
                }
            }
        }

        if (row.IsLocal)
        {
            return;
        }

        var issueUrl = IssuesViewModel.BuildIssueUrl(row.ServerUrl, row.ProjectId, row.Issue.Id);
        MarkdownFlowRenderer.OpenSafeExternalUri(issueUrl);
    }

    private static void ApplyIssueSelection(IVsTextView textView, BranchIssue issue)
    {
        ThreadHelper.ThrowIfNotOnUIThread();

        EditorSelectionRange? selection = null;
        if (Microsoft.VisualStudio.ErrorHandler.Succeeded(textView.GetBuffer(out var textLines)) &&
            textLines is not null &&
            Microsoft.VisualStudio.ErrorHandler.Succeeded(textLines.GetLineCount(out var lineCount)) &&
            lineCount > 0)
        {
            selection = IssueNavigationHelper.ComputeSelection(
                issue,
                lineCount,
                line =>
                {
                    ThreadHelper.ThrowIfNotOnUIThread();
                    return Microsoft.VisualStudio.ErrorHandler.Succeeded(textLines.GetLengthOfLine(line, out var len))
                        ? len
                        : 0;
                },
                line =>
                {
                    ThreadHelper.ThrowIfNotOnUIThread();
                    if (!Microsoft.VisualStudio.ErrorHandler.Succeeded(textLines.GetLengthOfLine(line, out var len)) ||
                        len <= 0)
                    {
                        return string.Empty;
                    }

                    return Microsoft.VisualStudio.ErrorHandler.Succeeded(textLines.GetLineText(line, 0, line, len, out var text))
                        ? text
                        : string.Empty;
                });
        }

        if (selection is { } sel)
        {
            var span = new TextSpan
            {
                iStartLine = sel.StartLine,
                iStartIndex = sel.StartColumn,
                iEndLine = sel.EndLine,
                iEndIndex = sel.EndColumn,
            };
            textView.EnsureSpanVisible(span);
            textView.SetSelection(sel.StartLine, sel.StartColumn, sel.EndLine, sel.EndColumn);
            textView.CenterLines(sel.StartLine, Math.Max(1, Math.Min(sel.EndLine - sel.StartLine + 1, 5)));
            textView.SendExplicitFocus();
            return;
        }

        var fallbackLine = Math.Max(0, (issue.StartLine ?? 1) - 1);
        var fallbackCol = Math.Max(0, (issue.StartColumn ?? 1) - 1);
        textView.SetCaretPos(fallbackLine, fallbackCol);
        textView.CenterLines(fallbackLine, 1);
        textView.SendExplicitFocus();
    }

    private string? TryResolveIssueFilePath(IssueRowItem row) =>
        WorkspaceRootResolver.TryResolveIssueFilePath(
            _extensionService?.ActiveWorkspaceRoot,
            row.Issue.Uri,
            row.Issue.Path);

    private void OnSignInClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.SignInAsync(), "qualor/ui/signIn");
        }
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.RefreshAsync(), "qualor/ui/refresh");
        }
    }

    private void OnOpenInQualorClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.OpenInQualorAsync(), "qualor/ui/openInQualor");
        }
    }

    private void OnRetryRuntimeClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.RetryRuntimeAsync(), "qualor/ui/retryRuntime");
        }
    }

    private void OnSelectProjectClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.SelectProjectAsync(), "qualor/ui/selectProject");
        }
    }

    private void OnShowOutputClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.ShowOutputAsync(), "qualor/ui/showOutput");
        }
    }

    private void OnConnectionWelcomeActionClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is null)
        {
            return;
        }

        switch (_extensionService.ConnectionViewModel.Welcome)
        {
            case ConnectionWelcomeKind.SignIn:
            case ConnectionWelcomeKind.Confirm:
                RunBackground(() => _extensionService.SignInAsync(), "qualor/ui/welcomeSignIn");
                break;
            case ConnectionWelcomeKind.Unavailable:
                RunBackground(() => _extensionService.ShowOutputAsync(), "qualor/ui/welcomeOutput");
                break;
        }
    }

    private void OnGroupByFileClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.IssuesViewModel.SetGroupByAsync(IssuesGroupBy.File), "qualor/ui/groupFile");
        }
    }

    private void OnGroupBySeverityClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.IssuesViewModel.SetGroupByAsync(IssuesGroupBy.Severity), "qualor/ui/groupSeverity");
        }
    }

    private void OnNewCodeOnlyClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            var next = NewCodeOnlyToggle.IsChecked == true;
            RunBackground(() => _extensionService.IssuesViewModel.SetNewCodeOnlyAsync(next), "qualor/ui/newCodeOnly");
        }
    }

    private void OnToggleLocalChecksModeClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            _extensionService.SetShowAllLocalChecks(!_extensionService.LocalChecksViewModel.ShowAll);
        }
    }

    private void OnOpenSettingsClick(object sender, RoutedEventArgs e)
    {
        if (_extensionService is not null)
        {
            RunBackground(() => _extensionService.OpenSettingsAsync(), "qualor/ui/openSettings");
        }
    }

    private void OnLocalCheckRowClick(object sender, MouseButtonEventArgs e)
    {
        if (_extensionService is null || sender is not FrameworkElement { DataContext: LocalCheckItemView item })
        {
            return;
        }

        if (string.Equals(item.Command, "qualor.engine.open", StringComparison.Ordinal))
        {
            RunBackground(() => _extensionService.OpenSettingsAsync(), "qualor/ui/localCheckOptions");
        }
        else if (string.Equals(item.Command, "qualor.showOutput", StringComparison.Ordinal))
        {
            RunBackground(() => _extensionService.ShowOutputAsync(), "qualor/ui/localCheckOutput");
        }
    }

    private void RunBackground(Func<Task> action, string telemetryName)
    {
        var jtf = (_extensionService as QualorExtensionService)?.TaskFactory
            ?? ThreadHelper.JoinableTaskFactory;
        jtf.RunAsync(async () =>
        {
            try
            {
                await TaskScheduler.Default;
                await action().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Ignored.
            }
            catch (Exception ex)
            {
                if (_extensionService is not null)
                {
                    await _extensionService.UiActions.ShowErrorAsync(ex.Message).ConfigureAwait(false);
                }
            }
        }).FileAndForget(telemetryName);
    }

    private void UpdateWelcomeActionButton(ConnectionWelcomeKind welcome)
    {
        switch (welcome)
        {
            case ConnectionWelcomeKind.SignIn:
                ConnectionWelcomeActionButton.Content = "Sign in";
                ConnectionWelcomeActionButton.Visibility = Visibility.Visible;
                break;
            case ConnectionWelcomeKind.Confirm:
                ConnectionWelcomeActionButton.Content = "Confirm the Server";
                ConnectionWelcomeActionButton.Visibility = Visibility.Visible;
                break;
            case ConnectionWelcomeKind.Unavailable:
                ConnectionWelcomeActionButton.Content = "Show Output";
                ConnectionWelcomeActionButton.Visibility = Visibility.Visible;
                break;
            default:
                ConnectionWelcomeActionButton.Visibility = Visibility.Collapsed;
                break;
        }
    }

    private void ApplyGateColors(string? status)
    {
        switch (status)
        {
            case "passed":
                GateBadge.Background = new SolidColorBrush(Color.FromRgb(30, 126, 52));
                GateValueText.Foreground = Brushes.White;
                break;
            case "failed":
                GateBadge.Background = new SolidColorBrush(Color.FromRgb(198, 40, 40));
                GateValueText.Foreground = Brushes.White;
                break;
            case "error":
                GateBadge.Background = new SolidColorBrush(Color.FromRgb(178, 106, 0));
                GateValueText.Foreground = Brushes.White;
                break;
            default:
                GateBadge.SetResourceReference(Border.BackgroundProperty, VsBrushes.WindowKey);
                GateValueText.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.ToolWindowTextKey);
                break;
        }
    }

    private static void SetRow(FrameworkElement row, TextBlock target, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            row.Visibility = Visibility.Collapsed;
            target.Text = string.Empty;
        }
        else
        {
            row.Visibility = Visibility.Visible;
            target.Text = value!;
        }
    }

    private static string FormatConnectionWelcome(ConnectionViewModel vm) => vm.Welcome switch
    {
        ConnectionWelcomeKind.SignIn =>
            "Connect to your Qualor server to see its issues and quality gate here. Local checks run without a server.",
        ConnectionWelcomeKind.Trust =>
            "Trust this workspace to connect to the server it names.",
        ConnectionWelcomeKind.Confirm =>
            "This workspace names a Qualor server. Confirm it before Qualor connects.",
        ConnectionWelcomeKind.NoFolder =>
            "Open a solution or folder to use Qualor.",
        ConnectionWelcomeKind.Starting =>
            "Qualor is starting\u2026",
        ConnectionWelcomeKind.Unavailable =>
            string.IsNullOrWhiteSpace(vm.RuntimeBannerText) ? "Qualor's analysis is not running." : vm.RuntimeBannerText!,
        _ => string.Empty,
    };

    private static TreeViewItem? FindAncestorTreeViewItem(DependencyObject? source)
    {
        var current = source;
        while (current is not null)
        {
            if (current is TreeViewItem item)
            {
                return item;
            }

            current = current is Visual || current is System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }

        return null;
    }

    private static IssueRowItem? FindContextIssueRow(DependencyObject? source)
    {
        var item = FindAncestorTreeViewItem(source);
        if (item?.DataContext is IssueLeafNode leaf)
        {
            item.IsSelected = true;
            return leaf.Row;
        }

        return null;
    }

    private abstract class IssueTreeNode
    {
    }

    private sealed class IssueGroupNode : IssueTreeNode
    {
        public IssueGroupNode(IssueGroupItem group)
        {
            Group = group;
        }

        public IssueGroupItem Group { get; }
        public string Label => Group.Label;
        public string FormattedDescription => string.IsNullOrWhiteSpace(Group.Description) ? string.Empty : $"({Group.Description})";
        public bool IsExpanded { get; set; }
        public ObservableCollection<IssueTreeNode> Children { get; } = new();
    }

    private sealed class IssueLeafNode : IssueTreeNode
    {
        public IssueLeafNode(IssueRowItem row)
        {
            Row = row;
        }

        public IssueRowItem Row { get; }
        public string Label => Row.Label;
        public string FormattedDescription => Row.Description;
        public string Tooltip => Row.Tooltip;
        public string SeverityLabel => string.IsNullOrWhiteSpace(Row.Issue.Severity)
            ? "INFO"
            : Row.Issue.Severity.ToUpperInvariant();
    }

    private sealed class IssueMessageNode : IssueTreeNode
    {
        public IssueMessageNode(string text)
        {
            Text = text;
        }

        public string Text { get; }
    }

    private sealed class LocalCheckItemView
    {
        public LocalCheckItemView(LocalCheckRow row)
        {
            Label = row.Label;
            Description = row.Description ?? string.Empty;
            Tooltip = row.Tooltip;
            Command = row.Command;
            StateBadge = row.State.ToUpperInvariant();
        }

        public string Label { get; }
        public string Description { get; }
        public string? Tooltip { get; }
        public string? Command { get; }
        public string StateBadge { get; }
    }
}
