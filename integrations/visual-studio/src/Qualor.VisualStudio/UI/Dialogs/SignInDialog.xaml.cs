using System;
using System.Windows;
using System.Windows.Input;
using Microsoft.VisualStudio.PlatformUI;
using Qualor.VisualStudio.Core.Auth;
using Qualor.VisualStudio.Core.Settings;
using Qualor.VisualStudio.Services;

namespace Qualor.VisualStudio.UI.Dialogs;

public partial class SignInDialog : DialogWindow
{
    public SignInDialog(string? currentServerUrl)
    {
        InitializeComponent();
        ServerUrlBox.Text = string.IsNullOrWhiteSpace(currentServerUrl)
            ? string.Empty
            : currentServerUrl!.Trim();

        Loaded += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(ServerUrlBox.Text))
            {
                ServerUrlBox.Focus();
            }
            else
            {
                BrowserSignInButton.Focus();
            }
        };
    }

    public SignInPromptResult? Result { get; private set; }

    private void OnBrowserSignInClick(object sender, RoutedEventArgs e)
    {
        var normalized = ValidateServerUrl();
        if (normalized is null)
        {
            return;
        }

        Result = new SignInPromptResult(normalized, SignInMethod.Browser);
        DialogResult = true;
        Close();
    }

    private void OnPatSignInClick(object sender, RoutedEventArgs e)
    {
        SubmitPat();
    }

    private void OnPatBoxKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            SubmitPat();
        }
    }

    private void SubmitPat()
    {
        var normalized = ValidateServerUrl();
        if (normalized is null)
        {
            return;
        }

        var token = (PatBox.Password ?? string.Empty).Trim();
        var problem = OAuthClient.PatFormatProblem(token);
        if (problem is not null)
        {
            ShowValidation(problem);
            PatBox.Focus();
            return;
        }

        Result = new SignInPromptResult(normalized, SignInMethod.PersonalAccessToken, token);
        DialogResult = true;
        Close();
    }

    private string? ValidateServerUrl()
    {
        var normalized = ServerUrlNormalizer.Normalize(ServerUrlBox.Text);
        if (normalized is null)
        {
            ShowValidation(EffectiveServerResolver.InvalidServerUrlMessage);
            ServerUrlBox.Focus();
            return null;
        }

        ClearValidation();
        return normalized;
    }

    private void ShowValidation(string message)
    {
        ValidationText.Text = message;
        ValidationText.Visibility = Visibility.Visible;
    }

    private void ClearValidation()
    {
        ValidationText.Text = string.Empty;
        ValidationText.Visibility = Visibility.Collapsed;
    }
}
