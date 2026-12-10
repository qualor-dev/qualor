using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.VisualStudio.PlatformUI;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;

namespace Qualor.VisualStudio.UI.Dialogs;

public partial class SelectProjectDialog : DialogWindow
{
    private readonly IReadOnlyList<ProjectRef> _candidates;

    public SelectProjectDialog(SelectProjectParams parameters)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        InitializeComponent();
        _candidates = parameters.Candidates ?? new List<ProjectRef>();

        var folderName = ExtractFolderName(parameters.FolderUri);
        PromptText.Text = string.IsNullOrWhiteSpace(folderName)
            ? "Select the Qualor project for this folder:"
            : $"Select the Qualor project for {folderName}:";

        ApplyFilter(string.Empty);
        Loaded += (_, _) => FilterBox.Focus();
    }

    public SelectProjectChoice Choice { get; private set; } = SelectProjectChoice.Cancelled();

    public string? SelectedProjectId => Choice.Kind == SelectProjectChoiceKind.Selected ? Choice.ProjectId : null;

    private void OnFilterTextChanged(object sender, TextChangedEventArgs e)
    {
        ApplyFilter(FilterBox.Text);
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        SelectButton.IsEnabled = ProjectsList.SelectedItem is ProjectRef;
    }

    private void OnProjectsDoubleClick(object sender, MouseButtonEventArgs e)
    {
        ConfirmSelection();
    }

    private void OnSelectClick(object sender, RoutedEventArgs e)
    {
        ConfirmSelection();
    }

    private void OnNoProjectClick(object sender, RoutedEventArgs e)
    {
        Choice = SelectProjectChoice.LocalOnly();
        DialogResult = true;
        Close();
    }

    private void ApplyFilter(string? query)
    {
        var needle = (query ?? string.Empty).Trim();
        var filtered = string.IsNullOrEmpty(needle)
            ? _candidates
            : _candidates.Where(c =>
                c.Name.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0 ||
                c.Key.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0).ToList();

        ProjectsList.ItemsSource = filtered;
        if (filtered.Count > 0)
        {
            ProjectsList.SelectedIndex = 0;
        }

        SelectButton.IsEnabled = ProjectsList.SelectedItem is ProjectRef;
    }

    private void ConfirmSelection()
    {
        if (ProjectsList.SelectedItem is not ProjectRef project)
        {
            return;
        }

        Choice = SelectProjectChoice.Selected(project.Id);
        DialogResult = true;
        Close();
    }

    private static string? ExtractFolderName(string? folderUri)
    {
        if (string.IsNullOrWhiteSpace(folderUri))
        {
            return null;
        }

        var path = FileUriConverter.ToPath(folderUri!) ?? folderUri!;
        var trimmed = path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var name = Path.GetFileName(trimmed);
        return string.IsNullOrWhiteSpace(name) ? trimmed : name;
    }
}
