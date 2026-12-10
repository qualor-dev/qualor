using System.Windows;
using System.Windows.Controls;
using Microsoft.VisualStudio.PlatformUI;

namespace Qualor.VisualStudio.UI.Dialogs;

public partial class TriageCommentDialog : DialogWindow
{
    public const int CommentMaxLength = 2000;

    public TriageCommentDialog(string title, string prompt, string confirmLabel)
    {
        InitializeComponent();
        Title = title;
        PromptText.Text = prompt;
        ConfirmButton.Content = confirmLabel;

        UpdateValidation();
        Loaded += (_, _) => CommentBox.Focus();
    }

    public string CommentText { get; private set; } = string.Empty;

    public static string? GetCommentProblem(string? raw)
    {
        var trimmed = (raw ?? string.Empty).Trim();
        if (trimmed.Length == 0)
        {
            return "A comment is required.";
        }

        if (trimmed.IndexOf('\0') >= 0)
        {
            return "A comment cannot contain a NUL character.";
        }

        if (trimmed.Length > CommentMaxLength)
        {
            return "At most 2,000 characters.";
        }

        return null;
    }

    private void OnCommentTextChanged(object sender, TextChangedEventArgs e)
    {
        UpdateValidation();
    }

    private void OnConfirmClick(object sender, RoutedEventArgs e)
    {
        var problem = GetCommentProblem(CommentBox.Text);
        if (problem is not null)
        {
            UpdateValidation();
            CommentBox.Focus();
            return;
        }

        CommentText = CommentBox.Text.Trim();
        DialogResult = true;
        Close();
    }

    private void UpdateValidation()
    {
        var problem = GetCommentProblem(CommentBox.Text);
        var hasTyped = !string.IsNullOrEmpty(CommentBox.Text);
        ConfirmButton.IsEnabled = problem is null;
        ValidationText.Text = hasTyped ? (problem ?? string.Empty) : "A comment is required.";
        ValidationText.Visibility = problem is null ? Visibility.Collapsed : Visibility.Visible;
    }
}
