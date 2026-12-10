using System;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using Microsoft.VisualStudio.Shell;
using Qualor.VisualStudio.Core.UI;

namespace Qualor.VisualStudio.UI;

/// <summary>
/// Dockable Visual Studio tool window displaying Qualor rule descriptions and AI explanations
/// via <see cref="MarkdownFlowRenderer"/> inside a native <see cref="FlowDocumentScrollViewer"/>.
/// </summary>
[Guid(WindowGuidString)]
public sealed class MarkdownDetailWindow : ToolWindowPane
{
    public const string WindowGuidString = "5B8E2F41-9A3C-4D7E-8F10-2C6A1D3B9E44";

    private readonly TextBlock _headerTitle;
    private readonly Button _openExternalButton;
    private readonly FlowDocumentScrollViewer _viewer;
    private string? _safeHelpUri;

    public MarkdownDetailWindow()
        : base(null)
    {
        Caption = "Qualor Details";

        var root = new Grid();
        root.SetResourceReference(Panel.BackgroundProperty, VsBrushes.ToolWindowBackgroundKey);
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var headerBorder = new Border
        {
            BorderThickness = new Thickness(0, 0, 0, 1),
            Padding = new Thickness(12, 8, 12, 8),
        };
        headerBorder.SetResourceReference(Border.BorderBrushProperty, VsBrushes.PanelSeparatorKey);
        headerBorder.SetResourceReference(Border.BackgroundProperty, VsBrushes.WindowKey);

        var headerGrid = new Grid();
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _headerTitle = new TextBlock
        {
            FontWeight = FontWeights.SemiBold,
            FontSize = 13,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        _headerTitle.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.ToolWindowTextKey);
        Grid.SetColumn(_headerTitle, 0);

        _openExternalButton = new Button
        {
            Content = "Open the rule's page",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            Cursor = System.Windows.Input.Cursors.Hand,
            BorderThickness = new Thickness(1),
            Visibility = Visibility.Collapsed,
        };
        _openExternalButton.SetResourceReference(Control.BackgroundProperty, VsBrushes.ButtonFaceKey);
        _openExternalButton.SetResourceReference(Control.ForegroundProperty, VsBrushes.ButtonTextKey);
        _openExternalButton.SetResourceReference(Control.BorderBrushProperty, VsBrushes.PanelBorderKey);
        _openExternalButton.Click += (_, _) => MarkdownFlowRenderer.OpenSafeExternalUri(_safeHelpUri);
        Grid.SetColumn(_openExternalButton, 1);

        headerGrid.Children.Add(_headerTitle);
        headerGrid.Children.Add(_openExternalButton);
        headerBorder.Child = headerGrid;
        Grid.SetRow(headerBorder, 0);

        _viewer = new FlowDocumentScrollViewer
        {
            IsToolBarVisible = false,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
        };
        _viewer.SetResourceReference(Control.BackgroundProperty, VsBrushes.ToolWindowBackgroundKey);
        _viewer.SetResourceReference(Control.ForegroundProperty, VsBrushes.ToolWindowTextKey);
        Grid.SetRow(_viewer, 1);

        root.Children.Add(headerBorder);
        root.Children.Add(_viewer);

        Content = root;
        ApplyContent("Qualor Details", string.Empty, null);
    }

    public void ShowContent(string title, string markdown, string? helpUri = null)
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        ApplyContent(title, markdown, helpUri);
    }

    private void ApplyContent(string title, string markdown, string? helpUri)
    {
        var effectiveTitle = string.IsNullOrWhiteSpace(title) ? "Qualor Details" : title.Trim();
        Caption = effectiveTitle;
        _headerTitle.Text = effectiveTitle;

        _safeHelpUri = MarkdownDocumentModel.NormalizeSafeLinkUri(helpUri);
        _openExternalButton.Visibility = _safeHelpUri is null ? Visibility.Collapsed : Visibility.Visible;

        var document = MarkdownDocumentModel.Parse(markdown);
        _viewer.Document = MarkdownFlowRenderer.Render(document);
    }
}
