using System;
using System.Windows;
using Microsoft.VisualStudio.PlatformUI;

namespace Qualor.VisualStudio.UI.Dialogs;

public partial class ConfirmServerDialog : DialogWindow
{
    private const string AntiExfiltrationDetail =
        "The address comes from the workspace's settings, which the repository can change. Your Qualor sign-in is sent only to servers you confirm.";

    public ConfirmServerDialog(string serverUrl, string origin)
    {
        InitializeComponent();

        var host = ExtractHost(origin, serverUrl);
        HeadlineText.Text = $"This workspace connects Qualor to {host}.";
        OriginText.Text = string.IsNullOrWhiteSpace(origin) ? serverUrl : origin;
        WarningDetailText.Text = AntiExfiltrationDetail;
        ConfirmButton.Content = $"Use {host}";
    }

    private void OnConfirmClick(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }

    private static string ExtractHost(string origin, string serverUrl)
    {
        var candidate = !string.IsNullOrWhiteSpace(origin) ? origin : serverUrl;
        if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri))
        {
            return uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        }

        return candidate;
    }
}
