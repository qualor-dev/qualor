using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Auth;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Settings;
using Qualor.VisualStudio.Core.State;

namespace Qualor.VisualStudio.Services;

/// <summary>
/// MEF singleton orchestrating the Qualor LSP lifecycle, workspace tracking, credentials,
/// pull diagnostics, code actions, and shared UI ViewModels inside Visual Studio.
/// </summary>
public interface IQualorExtensionService
{
    DiagnosticStore DiagnosticStore { get; }
    BindingStore BindingStore { get; }
    ConnectionViewModel ConnectionViewModel { get; }
    IssuesViewModel IssuesViewModel { get; }
    LocalChecksViewModel LocalChecksViewModel { get; }
    StatusBarModel StatusBarModel { get; }
    SessionStore SessionStore { get; }
    string? ActiveWorkspaceRoot { get; }
    string? ActiveWorkspaceFolderUri { get; }
    QualorUserSettings CurrentUserSettings { get; }
    QualorClientGate CurrentGate { get; }
    IQualorUiActions UiActions { get; }

    Task EnsureInitializedAsync(CancellationToken cancellationToken = default);
    void OnDocumentOpened(string filePath, string languageId, string text);
    void OnDocumentChanged(string filePath, string text);
    void OnDocumentSaved(string filePath);
    void OnDocumentClosed(string filePath);
    Task<IReadOnlyList<LspCodeAction>> GetCodeActionsAsync(
        string filePath,
        LspRange range,
        IReadOnlyList<LspDiagnostic> diagnostics,
        CancellationToken cancellationToken = default);
    Task InvokeCodeActionAsync(LspCodeAction action, CancellationToken cancellationToken = default);
    Task RefreshAsync(CancellationToken cancellationToken = default);
    Task SelectProjectAsync(CancellationToken cancellationToken = default);
    Task SignInAsync(CancellationToken cancellationToken = default);
    Task SignOutAsync(CancellationToken cancellationToken = default);
    Task OpenInQualorAsync(CancellationToken cancellationToken = default);
    Task OpenInQualorAsync(bool issues, CancellationToken cancellationToken = default);
    Task ShowOutputAsync(CancellationToken cancellationToken = default);
    void SetUiActions(IQualorUiActions uiActions);
    void UpdateUserSettings(QualorUserSettings settings);
    Task RetryRuntimeAsync(CancellationToken cancellationToken = default);
    Task<RuleDescriptionResult> GetRuleDescriptionAsync(
        RuleDescriptionParams parameters,
        CancellationToken cancellationToken = default);
    Task<TransitionResult> TransitionIssueAsync(
        TransitionParams parameters,
        CancellationToken cancellationToken = default);
    Task<AiExplainResult> RequestAiExplainAsync(
        AiParams parameters,
        CancellationToken cancellationToken = default);
    Task<AiFixResult> RequestAiFixAsync(
        AiParams parameters,
        CancellationToken cancellationToken = default);
    void SetShowAllLocalChecks(bool showAll);
    Task OpenSettingsAsync(CancellationToken cancellationToken = default);
}
