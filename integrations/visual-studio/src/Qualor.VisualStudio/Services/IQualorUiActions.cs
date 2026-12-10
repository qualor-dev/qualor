using System;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;

namespace Qualor.VisualStudio.Services;

public enum SignInMethod
{
    Browser,
    PersonalAccessToken,
}

public sealed class SignInPromptResult
{
    public SignInPromptResult()
    {
    }

    public SignInPromptResult(
        string serverUrl,
        SignInMethod method = SignInMethod.Browser,
        string? personalAccessToken = null)
    {
        ServerUrl = serverUrl ?? string.Empty;
        Method = method;
        PersonalAccessToken = personalAccessToken;
    }

    public string ServerUrl { get; set; } = string.Empty;
    public SignInMethod Method { get; set; } = SignInMethod.Browser;
    public string? PersonalAccessToken { get; set; }
}

/// <summary>
/// UI interaction seam implemented by Task 5 WPF windows/dialogs; Task 4 supplies a safe
/// non-blocking fallback that fails closed on trust/confirmation prompts.
/// </summary>
public interface IQualorUiActions
{
    Task ShowRuleDescriptionAsync(string folderUri, string ruleKey, CancellationToken cancellationToken = default);
    Task MarkIssueAsync(string folderUri, string issueId, string status, CancellationToken cancellationToken = default);
    Task ExplainIssueAsync(string folderUri, string issueId, CancellationToken cancellationToken = default);
    Task SuggestFixAsync(string folderUri, string issueId, CodeActionAt at, CancellationToken cancellationToken = default);
    Task<bool> ConfirmWorkspaceServerAsync(string serverUrl, string origin, CancellationToken cancellationToken = default);
    Task<SelectProjectChoice> SelectProjectAsync(SelectProjectParams parameters, CancellationToken cancellationToken = default);
    Task<SignInPromptResult?> PromptSignInAsync(string? currentServerUrl, CancellationToken cancellationToken = default);
    Task ShowErrorAsync(string message);
    Task ShowWarningAsync(string message);
    Task ShowInfoAsync(string message);
}

internal sealed class DefaultQualorUiActions : IQualorUiActions
{
    private readonly OutputWindowLogger _logger;

    public DefaultQualorUiActions(OutputWindowLogger logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public Task ShowRuleDescriptionAsync(string folderUri, string ruleKey, CancellationToken cancellationToken = default)
    {
        _logger.Info($"Rule description requested for {ruleKey} in {folderUri}.");
        return Task.CompletedTask;
    }

    public Task MarkIssueAsync(string folderUri, string issueId, string status, CancellationToken cancellationToken = default)
    {
        _logger.Info($"Issue transition '{status}' requested for {issueId} in {folderUri}.");
        return Task.CompletedTask;
    }

    public Task ExplainIssueAsync(string folderUri, string issueId, CancellationToken cancellationToken = default)
    {
        _logger.Info($"AI explanation requested for issue {issueId} in {folderUri}.");
        return Task.CompletedTask;
    }

    public Task SuggestFixAsync(string folderUri, string issueId, CodeActionAt at, CancellationToken cancellationToken = default)
    {
        _logger.Info($"AI fix suggestion requested for issue {issueId} at line {at.Line + 1} in {folderUri}.");
        return Task.CompletedTask;
    }

    public Task<bool> ConfirmWorkspaceServerAsync(string serverUrl, string origin, CancellationToken cancellationToken = default)
    {
        // Fail closed until interactive confirmation UI is registered.
        _logger.Warn($"Workspace server '{origin}' requires confirmation before sending credentials.");
        return Task.FromResult(false);
    }

    public Task<SelectProjectChoice> SelectProjectAsync(SelectProjectParams parameters, CancellationToken cancellationToken = default)
    {
        return Task.FromResult(SelectProjectChoice.Cancelled());
    }

    public Task<SignInPromptResult?> PromptSignInAsync(string? currentServerUrl, CancellationToken cancellationToken = default)
    {
        _logger.Info("Sign-in prompt requested before interactive UI actions were registered.");
        return Task.FromResult<SignInPromptResult?>(null);
    }

    public Task ShowErrorAsync(string message)
    {
        if (!string.IsNullOrWhiteSpace(message))
        {
            _logger.Error(message);
        }

        return Task.CompletedTask;
    }

    public Task ShowWarningAsync(string message)
    {
        if (!string.IsNullOrWhiteSpace(message))
        {
            _logger.Warn(message);
        }

        return Task.CompletedTask;
    }

    public Task ShowInfoAsync(string message)
    {
        if (!string.IsNullOrWhiteSpace(message))
        {
            _logger.Info(message);
        }

        return Task.CompletedTask;
    }
}
