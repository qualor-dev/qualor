using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Navigation;
using Microsoft.VisualStudio.Shell;
using Qualor.VisualStudio.Core.UI;

namespace Qualor.VisualStudio.UI;

/// <summary>
/// Renders <see cref="MarkdownDocument"/> (pure sanitized IR) into a Visual Studio-themed WPF
/// <see cref="FlowDocument"/> using <see cref="VsBrushes"/>.
/// </summary>
public static class MarkdownFlowRenderer
{
    private static readonly FontFamily BodyFont = new("Segoe UI");
    private static readonly FontFamily MonoFont = new("Consolas");

    public static FlowDocument Render(MarkdownDocument document)
    {
        if (document is null)
        {
            throw new ArgumentNullException(nameof(document));
        }

        var flowDoc = new FlowDocument
        {
            FontFamily = BodyFont,
            FontSize = 13,
            PagePadding = new Thickness(16),
            TextAlignment = TextAlignment.Left,
        };
        flowDoc.SetResourceReference(FlowDocument.ForegroundProperty, VsBrushes.ToolWindowTextKey);
        flowDoc.Background = Brushes.Transparent;

        foreach (var block in document.Blocks)
        {
            var rendered = RenderBlock(block, depth: 0);
            if (rendered is not null)
            {
                flowDoc.Blocks.Add(rendered);
            }
        }

        return flowDoc;
    }

    internal static void OpenSafeExternalUri(string? rawUri)
    {
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            return;
        }

        var candidate = rawUri!.Trim();
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out var uri))
        {
            return;
        }

        if ((!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
             !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch
        {
            // Ignore shell launch errors if no browser handler is registered.
        }
    }

    private static Block? RenderBlock(MarkdownBlock block, int depth)
    {
        if (depth >= MarkdownDocumentModel.MaxNestingDepth)
        {
            return RenderFlattenedBlockIterative(block);
        }

        switch (block)
        {
            case MarkdownHeadingBlock heading:
                return RenderHeading(heading, depth);

            case MarkdownParagraphBlock paragraph:
                return RenderParagraph(paragraph, depth);

            case MarkdownCodeBlock code:
                return RenderCodeBlock(code);

            case MarkdownQuoteBlock quote:
                return RenderQuoteBlock(quote, depth);

            case MarkdownListBlock list:
                return RenderListBlock(list, depth);

            case MarkdownThematicBreakBlock:
                return RenderThematicBreak();

            case MarkdownTableBlock table:
                return RenderTableBlock(table, depth);

            default:
                return null;
        }
    }

    private static Block? RenderFlattenedBlockIterative(MarkdownBlock rootBlock)
    {
        var section = new Section
        {
            Margin = new Thickness(0),
            Padding = new Thickness(0),
        };
        var stack = new Stack<MarkdownBlock>();
        stack.Push(rootBlock);

        while (stack.Count > 0)
        {
            switch (stack.Pop())
            {
                case MarkdownHeadingBlock heading:
                    section.Blocks.Add(RenderFlatParagraph(heading.Inlines));
                    break;

                case MarkdownParagraphBlock paragraph:
                    section.Blocks.Add(RenderFlatParagraph(paragraph.Inlines));
                    break;

                case MarkdownCodeBlock code:
                    section.Blocks.Add(RenderCodeBlock(code));
                    break;

                case MarkdownThematicBreakBlock:
                    section.Blocks.Add(RenderThematicBreak());
                    break;

                case MarkdownQuoteBlock quote:
                    for (var i = quote.Blocks.Count - 1; i >= 0; i--)
                    {
                        stack.Push(quote.Blocks[i]);
                    }

                    break;

                case MarkdownListBlock list:
                    for (var i = list.Items.Count - 1; i >= 0; i--)
                    {
                        var itemBlocks = list.Items[i].Blocks;
                        for (var j = itemBlocks.Count - 1; j >= 0; j--)
                        {
                            stack.Push(itemBlocks[j]);
                        }
                    }

                    break;

                case MarkdownTableBlock table:
                    for (var r = table.BodyRows.Count - 1; r >= 0; r--)
                    {
                        foreach (var cell in table.BodyRows[r].Cells)
                        {
                            section.Blocks.Add(RenderFlatParagraph(cell.Inlines));
                        }
                    }

                    for (var r = table.HeaderRows.Count - 1; r >= 0; r--)
                    {
                        foreach (var cell in table.HeaderRows[r].Cells)
                        {
                            section.Blocks.Add(RenderFlatParagraph(cell.Inlines));
                        }
                    }

                    break;
            }
        }

        return section.Blocks.Count > 0 ? section : null;
    }

    private static Paragraph RenderFlatParagraph(IReadOnlyList<MarkdownInline> inlines)
    {
        var p = new Paragraph { Margin = new Thickness(0, 0, 0, 8) };
        AppendInlinesFlattenedIterative(p.Inlines, inlines);
        return p;
    }

    private static Paragraph RenderHeading(MarkdownHeadingBlock heading, int depth)
    {
        var fontSize = heading.Level switch
        {
            1 => 20d,
            2 => 17d,
            3 => 15d,
            4 => 14d,
            _ => 13d,
        };

        var p = new Paragraph
        {
            FontSize = fontSize,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 10, 0, 6),
        };

        if (heading.Level <= 2)
        {
            p.Padding = new Thickness(0, 0, 0, 4);
            p.BorderThickness = new Thickness(0, 0, 0, 1);
            p.SetResourceReference(Block.BorderBrushProperty, VsBrushes.PanelSeparatorKey);
        }

        AppendInlines(p.Inlines, heading.Inlines, depth);
        return p;
    }

    private static Paragraph RenderParagraph(MarkdownParagraphBlock paragraph, int depth)
    {
        var p = new Paragraph
        {
            Margin = new Thickness(0, 0, 0, 8),
        };
        AppendInlines(p.Inlines, paragraph.Inlines, depth);
        return p;
    }

    private static Block RenderCodeBlock(MarkdownCodeBlock code)
    {
        var p = new Paragraph(new Run(code.Code))
        {
            FontFamily = MonoFont,
            FontSize = 12,
            Margin = new Thickness(0, 2, 0, 10),
            Padding = new Thickness(10, 8, 10, 8),
            BorderThickness = new Thickness(1),
        };
        p.SetResourceReference(TextElement.BackgroundProperty, VsBrushes.WindowKey);
        p.SetResourceReference(Block.BorderBrushProperty, VsBrushes.PanelBorderKey);
        return p;
    }

    private static Section RenderQuoteBlock(MarkdownQuoteBlock quote, int depth)
    {
        var section = new Section
        {
            Margin = new Thickness(4, 2, 0, 8),
            Padding = new Thickness(10, 2, 0, 2),
            BorderThickness = new Thickness(3, 0, 0, 0),
        };
        section.SetResourceReference(Block.BorderBrushProperty, VsBrushes.AccentBorderKey);
        section.SetResourceReference(TextElement.ForegroundProperty, VsBrushes.GrayTextKey);

        foreach (var child in quote.Blocks)
        {
            var rendered = RenderBlock(child, depth + 1);
            if (rendered is not null)
            {
                section.Blocks.Add(rendered);
            }
        }

        return section;
    }

    private static List RenderListBlock(MarkdownListBlock list, int depth)
    {
        var wpfList = new List
        {
            MarkerStyle = list.Ordered ? TextMarkerStyle.Decimal : TextMarkerStyle.Disc,
            StartIndex = list.StartNumber > 0 ? list.StartNumber : 1,
            Margin = new Thickness(0, 0, 0, 8),
            Padding = new Thickness(20, 0, 0, 0),
        };

        foreach (var item in list.Items)
        {
            var wpfItem = new ListItem();
            foreach (var child in item.Blocks)
            {
                var rendered = RenderBlock(child, depth + 1);
                if (rendered is not null)
                {
                    if (rendered is Paragraph p)
                    {
                        p.Margin = new Thickness(0, 0, 0, 4);
                    }

                    wpfItem.Blocks.Add(rendered);
                }
            }

            wpfList.ListItems.Add(wpfItem);
        }

        return wpfList;
    }

    private static BlockUIContainer RenderThematicBreak()
    {
        var separator = new Border
        {
            Height = 1,
            Margin = new Thickness(0, 6, 0, 10),
        };
        separator.SetResourceReference(Border.BackgroundProperty, VsBrushes.PanelSeparatorKey);
        return new BlockUIContainer(separator);
    }

    private static Table RenderTableBlock(MarkdownTableBlock table, int depth)
    {
        var wpfTable = new Table
        {
            CellSpacing = 0,
            Margin = new Thickness(0, 2, 0, 10),
            BorderThickness = new Thickness(1),
        };
        wpfTable.SetResourceReference(Table.BorderBrushProperty, VsBrushes.PanelBorderKey);

        var colCount = 0;
        foreach (var row in table.HeaderRows)
        {
            colCount = Math.Max(colCount, row.Cells.Count);
        }

        foreach (var row in table.BodyRows)
        {
            colCount = Math.Max(colCount, row.Cells.Count);
        }

        for (var i = 0; i < colCount; i++)
        {
            wpfTable.Columns.Add(new TableColumn());
        }

        if (table.HeaderRows.Count > 0)
        {
            var headerGroup = new TableRowGroup { FontWeight = FontWeights.SemiBold };
            foreach (var row in table.HeaderRows)
            {
                headerGroup.Rows.Add(RenderTableRow(row, isHeader: true, depth + 1));
            }

            wpfTable.RowGroups.Add(headerGroup);
        }

        if (table.BodyRows.Count > 0)
        {
            var bodyGroup = new TableRowGroup();
            foreach (var row in table.BodyRows)
            {
                bodyGroup.Rows.Add(RenderTableRow(row, isHeader: false, depth + 1));
            }

            wpfTable.RowGroups.Add(bodyGroup);
        }

        return wpfTable;
    }

    private static TableRow RenderTableRow(MarkdownTableRow row, bool isHeader, int depth)
    {
        var wpfRow = new TableRow();
        if (isHeader)
        {
            wpfRow.SetResourceReference(TextElement.BackgroundProperty, VsBrushes.WindowKey);
        }

        foreach (var cell in row.Cells)
        {
            var p = new Paragraph { Margin = new Thickness(0) };
            AppendInlines(p.Inlines, cell.Inlines, depth);
            var wpfCell = new TableCell(p)
            {
                Padding = new Thickness(8, 5, 8, 5),
                BorderThickness = new Thickness(0.5),
            };
            wpfCell.SetResourceReference(TableCell.BorderBrushProperty, VsBrushes.PanelBorderKey);
            wpfRow.Cells.Add(wpfCell);
        }

        return wpfRow;
    }

    private static void AppendInlines(InlineCollection target, IReadOnlyList<MarkdownInline> inlines, int depth)
    {
        if (depth >= MarkdownDocumentModel.MaxNestingDepth)
        {
            AppendInlinesFlattenedIterative(target, inlines);
            return;
        }

        foreach (var inline in inlines)
        {
            var rendered = RenderInline(inline, depth);
            if (rendered is not null)
            {
                target.Add(rendered);
            }
        }
    }

    private static void AppendInlinesFlattenedIterative(InlineCollection target, IReadOnlyList<MarkdownInline> inlines)
    {
        var stack = new Stack<MarkdownInline>();
        for (var i = inlines.Count - 1; i >= 0; i--)
        {
            stack.Push(inlines[i]);
        }

        while (stack.Count > 0)
        {
            switch (stack.Pop())
            {
                case MarkdownTextInline text:
                    target.Add(new Run(text.Text));
                    break;

                case MarkdownCodeInline code:
                    target.Add(new Run(code.Code));
                    break;

                case MarkdownLineBreakInline lineBreak:
                    target.Add(lineBreak.IsHard ? new LineBreak() : new Run(" "));
                    break;

                case MarkdownEmphasisInline emphasis:
                    for (var i = emphasis.Inlines.Count - 1; i >= 0; i--)
                    {
                        stack.Push(emphasis.Inlines[i]);
                    }

                    break;

                case MarkdownLinkInline link:
                    for (var i = link.Inlines.Count - 1; i >= 0; i--)
                    {
                        stack.Push(link.Inlines[i]);
                    }

                    break;
            }
        }
    }

    private static Inline? RenderInline(MarkdownInline inline, int depth)
    {
        if (depth >= MarkdownDocumentModel.MaxNestingDepth)
        {
            var span = new Span();
            AppendInlinesFlattenedIterative(span.Inlines, new[] { inline });
            return span;
        }

        switch (inline)
        {
            case MarkdownTextInline text:
                return new Run(text.Text);

            case MarkdownCodeInline code:
            {
                var span = new Span(new Run(code.Code))
                {
                    FontFamily = MonoFont,
                    FontSize = 12,
                };
                span.SetResourceReference(TextElement.BackgroundProperty, VsBrushes.WindowKey);
                return span;
            }

            case MarkdownEmphasisInline emphasis:
            {
                Span span = emphasis.Kind switch
                {
                    MarkdownEmphasisKind.Bold => new Bold(),
                    MarkdownEmphasisKind.Italic => new Italic(),
                    MarkdownEmphasisKind.Strikethrough => new Span { TextDecorations = TextDecorations.Strikethrough },
                    _ => new Span(),
                };
                AppendInlines(span.Inlines, emphasis.Inlines, depth + 1);
                return span;
            }

            case MarkdownLinkInline link:
            {
                var safeUri = MarkdownDocumentModel.NormalizeSafeLinkUri(link.Uri);
                if (safeUri is null)
                {
                    var fallback = new Span();
                    AppendInlines(fallback.Inlines, link.Inlines, depth + 1);
                    return fallback;
                }

                var hyperlink = new Hyperlink
                {
                    NavigateUri = new Uri(safeUri, UriKind.Absolute),
                    ToolTip = safeUri,
                };
                hyperlink.SetResourceReference(TextElement.ForegroundProperty, VsBrushes.ControlLinkTextKey);
                hyperlink.RequestNavigate += OnHyperlinkRequestNavigate;
                AppendInlines(hyperlink.Inlines, link.Inlines, depth + 1);
                return hyperlink;
            }

            case MarkdownLineBreakInline lineBreak:
                return lineBreak.IsHard ? new LineBreak() : new Run(" ");

            default:
                return null;
        }
    }

    private static void OnHyperlinkRequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        e.Handled = true;
        var raw = e.Uri?.AbsoluteUri;
        if (string.IsNullOrWhiteSpace(raw) ||
            !Uri.TryCreate(raw, UriKind.Absolute, out var uri) ||
            (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
             !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch
        {
            // Ignore browser launch failures.
        }
    }
}
