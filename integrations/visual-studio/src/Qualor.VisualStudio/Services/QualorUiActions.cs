using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;
using Qualor.VisualStudio.Core.UI;
using Qualor.VisualStudio.UI;
using Qualor.VisualStudio.UI.Dialogs;
using Task = System.Threading.Tasks.Task;

namespace Qualor.VisualStudio.Services;

/// <summary>
/// Production WPF and Visual Studio shell implementation of <see cref="IQualorUiActions"/>.
/// </summary>
internal sealed class QualorUiActions : IQualorUiActions
{
    private const string NotOnServerMessage =
        "This finding is not on the server yet. Mark it after the next analysis.";

    private readonly AsyncPackage _package;
    private readonly IQualorExtensionService _extensionService;
    private readonly AiFixReviewController _aiFixController;

    public QualorUiActions(AsyncPackage package, IQualorExtensionService extensionService)
    {
        _package = package ?? throw new ArgumentNullException(nameof(package));
        _extensionService = extensionService ?? throw new ArgumentNullException(nameof(extensionService));
        _aiFixController = new AiFixReviewController(package, extensionService);
    }

    public async Task ShowRuleDescriptionAsync(
        string folderUri,
        string ruleKey,
        CancellationToken cancellationToken = default)
    {
        RuleDescriptionResult rule;
        try
        {
            rule = await _extensionService.GetRuleDescriptionAsync(
                new RuleDescriptionParams
                {
                    FolderUri = folderUri,
                    RuleKey = ruleKey,
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            await ShowErrorAsync(ex.Message).ConfigureAwait(false);
            return;
        }

        var safeHelpUri = MarkdownDocumentModel.NormalizeSafeLinkUri(rule.HelpUri);
        if (rule.Markdown is not null)
        {
            var title = string.IsNullOrWhiteSpace(rule.Title) ? ruleKey : rule.Title;
            await ShowMarkdownDetailAsync(title, rule.Markdown, safeHelpUri, cancellationToken)
                .ConfigureAwait(false);
        }
        else if (safeHelpUri is not null)
        {
            MarkdownFlowRenderer.OpenSafeExternalUri(safeHelpUri);
        }
        else
        {
            await ShowInfoAsync($"No description for {ruleKey}.").ConfigureAwait(false);
        }
    }

    public async Task MarkIssueAsync(
        string folderUri,
        string issueId,
        string status,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(issueId))
        {
            await ShowInfoAsync(NotOnServerMessage).ConfigureAwait(false);
            return;
        }

        var isFalsePositive = string.Equals(status, "false_positive", StringComparison.Ordinal);
        var title = isFalsePositive ? "Mark as False Positive" : "Mark as Won't Fix";
        var prompt = isFalsePositive ? "Why is this a false positive?" : "Why will this not be fixed?";
        var done = isFalsePositive ? "Marked as false positive." : "Marked as won't fix.";

        await _package.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        var dialog = new TriageCommentDialog(title, prompt, title);
        SetOwner(dialog);
        if (dialog.ShowModal() != true)
        {
            return;
        }

        TransitionResult result;
        try
        {
            result = await _extensionService.TransitionIssueAsync(
                new TransitionParams
                {
                    FolderUri = folderUri,
                    IssueId = issueId,
                    Status = status,
                    Comment = dialog.CommentText,
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            await ShowErrorAsync(ex.Message).ConfigureAwait(false);
            return;
        }

        if (result.Ok)
        {
            await ShowInfoAsync(done).ConfigureAwait(false);
        }
        else
        {
            await ShowErrorAsync(result.Title ?? "Failed to update issue status.").ConfigureAwait(false);
        }
    }

    public async Task ExplainIssueAsync(
        string folderUri,
        string issueId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(issueId))
        {
            await ShowInfoAsync(NotOnServerMessage).ConfigureAwait(false);
            return;
        }

        AiExplainResult result;
        try
        {
            result = await _extensionService.RequestAiExplainAsync(
                new AiParams
                {
                    FolderUri = folderUri,
                    IssueId = issueId,
                    Feature = "explain",
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            await ShowErrorAsync(ex.Message).ConfigureAwait(false);
            return;
        }

        if (result.Ok)
        {
            await ShowMarkdownDetailAsync(
                "Qualor: AI Explanation",
                result.Markdown ?? string.Empty,
                helpUri: null,
                cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await ShowErrorAsync(result.Title ?? "The AI explanation request failed.").ConfigureAwait(false);
        }
    }

    public Task SuggestFixAsync(
        string folderUri,
        string issueId,
        CodeActionAt at,
        CancellationToken cancellationToken = default) =>
        _aiFixController.ReviewAndApplyFixAsync(folderUri, issueId, at, cancellationToken);

    public async Task<bool> ConfirmWorkspaceServerAsync(
        string serverUrl,
        string origin,
        CancellationToken cancellationToken = default)
    {
        await _package.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        var dialog = new ConfirmServerDialog(serverUrl, origin);
        SetOwner(dialog);
        return dialog.ShowModal() == true;
    }

    public async Task<SelectProjectChoice> SelectProjectAsync(
        SelectProjectParams parameters,
        CancellationToken cancellationToken = default)
    {
        await _package.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        var dialog = new SelectProjectDialog(parameters);
        SetOwner(dialog);
        return dialog.ShowModal() == true ? dialog.Choice : SelectProjectChoice.Cancelled();
    }

    public async Task<SignInPromptResult?> PromptSignInAsync(
        string? currentServerUrl,
        CancellationToken cancellationToken = default)
    {
        await _package.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        var dialog = new SignInDialog(currentServerUrl);
        SetOwner(dialog);
        return dialog.ShowModal() == true ? dialog.Result : null;
    }

    public async Task ShowErrorAsync(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        await _package.JoinableTaskFactory.SwitchToMainThreadAsync();
        VsShellUtilities.ShowMessageBox(
            _package,
            RedactingLogger.Mask(message),
            "Qualor",
            OLEMSGICON.OLEMSGICON_CRITICAL,
            OLEMSGBUTTON.OLEMSGBUTTON_OK,
            OLEMSGDEFBUTTON.OLEMSGDEFBUTTON_FIRST);
    }

    public async Task ShowWarningAsync(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        await _package.JoinableTaskFactory.SwitchToMainThreadAsync();
        VsShellUtilities.ShowMessageBox(
            _package,
            RedactingLogger.Mask(message),
            "Qualor",
            OLEMSGICON.OLEMSGICON_WARNING,
            OLEMSGBUTTON.OLEMSGBUTTON_OK,
            OLEMSGDEFBUTTON.OLEMSGDEFBUTTON_FIRST);
    }

    public async Task ShowInfoAsync(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        await _package.JoinableTaskFactory.SwitchToMainThreadAsync();
        VsShellUtilities.ShowMessageBox(
            _package,
            RedactingLogger.Mask(message),
            "Qualor",
            OLEMSGICON.OLEMSGICON_INFO,
            OLEMSGBUTTON.OLEMSGBUTTON_OK,
            OLEMSGDEFBUTTON.OLEMSGDEFBUTTON_FIRST);
    }

    public async Task ShowMarkdownDetailAsync(
        string title,
        string markdown,
        string? helpUri,
        CancellationToken cancellationToken)
    {
        await _package.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        var window = _package.FindToolWindow(typeof(MarkdownDetailWindow), id: 0, create: true) as MarkdownDetailWindow;
        if (window is null)
        {
            return;
        }

        window.ShowContent(title, markdown, helpUri);
        if (window.Frame is IVsWindowFrame frame)
        {
            ErrorHandler.ThrowOnFailure(frame.Show());
        }
    }

    private static void SetOwner(Window dialog)
    {
        if (Application.Current?.MainWindow is Window owner && !ReferenceEquals(owner, dialog))
        {
            dialog.Owner = owner;
        }
    }
}
