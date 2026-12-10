using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using Markdig;
using Markdig.Extensions.EmphasisExtras;
using Markdig.Extensions.Tables;
using Markdig.Helpers;
using Markdig.Syntax;
using Markdig.Syntax.Inlines;
using MdBlock = Markdig.Syntax.Block;
using MdDocument = Markdig.Syntax.MarkdownDocument;

namespace Qualor.VisualStudio.Core.UI;

public sealed class MarkdownDocument
{
    public MarkdownDocument(IReadOnlyList<MarkdownBlock> blocks)
    {
        Blocks = blocks ?? Array.Empty<MarkdownBlock>();
    }

    public IReadOnlyList<MarkdownBlock> Blocks { get; }
}

public abstract class MarkdownBlock
{
}

public sealed class MarkdownHeadingBlock : MarkdownBlock
{
    public MarkdownHeadingBlock(int level, IReadOnlyList<MarkdownInline> inlines)
    {
        Level = level;
        Inlines = inlines ?? Array.Empty<MarkdownInline>();
    }

    public int Level { get; }
    public IReadOnlyList<MarkdownInline> Inlines { get; }
}

public sealed class MarkdownParagraphBlock : MarkdownBlock
{
    public MarkdownParagraphBlock(IReadOnlyList<MarkdownInline> inlines)
    {
        Inlines = inlines ?? Array.Empty<MarkdownInline>();
    }

    public IReadOnlyList<MarkdownInline> Inlines { get; }
}

public sealed class MarkdownCodeBlock : MarkdownBlock
{
    public MarkdownCodeBlock(string code, string? language)
    {
        Code = code ?? string.Empty;
        Language = language;
    }

    public string Code { get; }
    public string? Language { get; }
}

public sealed class MarkdownQuoteBlock : MarkdownBlock
{
    public MarkdownQuoteBlock(IReadOnlyList<MarkdownBlock> blocks)
    {
        Blocks = blocks ?? Array.Empty<MarkdownBlock>();
    }

    public IReadOnlyList<MarkdownBlock> Blocks { get; }
}

public sealed class MarkdownListBlock : MarkdownBlock
{
    public MarkdownListBlock(bool ordered, int startNumber, IReadOnlyList<MarkdownListItem> items)
    {
        Ordered = ordered;
        StartNumber = startNumber;
        Items = items ?? Array.Empty<MarkdownListItem>();
    }

    public bool Ordered { get; }
    public int StartNumber { get; }
    public IReadOnlyList<MarkdownListItem> Items { get; }
}

public sealed class MarkdownListItem
{
    public MarkdownListItem(IReadOnlyList<MarkdownBlock> blocks)
    {
        Blocks = blocks ?? Array.Empty<MarkdownBlock>();
    }

    public IReadOnlyList<MarkdownBlock> Blocks { get; }
}

public sealed class MarkdownThematicBreakBlock : MarkdownBlock
{
}

public sealed class MarkdownTableBlock : MarkdownBlock
{
    public MarkdownTableBlock(
        IReadOnlyList<MarkdownTableRow> headerRows,
        IReadOnlyList<MarkdownTableRow> bodyRows)
    {
        HeaderRows = headerRows ?? Array.Empty<MarkdownTableRow>();
        BodyRows = bodyRows ?? Array.Empty<MarkdownTableRow>();
    }

    public IReadOnlyList<MarkdownTableRow> HeaderRows { get; }
    public IReadOnlyList<MarkdownTableRow> BodyRows { get; }
}

public sealed class MarkdownTableRow
{
    public MarkdownTableRow(IReadOnlyList<MarkdownTableCell> cells)
    {
        Cells = cells ?? Array.Empty<MarkdownTableCell>();
    }

    public IReadOnlyList<MarkdownTableCell> Cells { get; }
}

public sealed class MarkdownTableCell
{
    public MarkdownTableCell(IReadOnlyList<MarkdownInline> inlines)
    {
        Inlines = inlines ?? Array.Empty<MarkdownInline>();
    }

    public IReadOnlyList<MarkdownInline> Inlines { get; }
}

public enum MarkdownEmphasisKind
{
    Italic,
    Bold,
    Strikethrough,
}

public abstract class MarkdownInline
{
}

public sealed class MarkdownTextInline : MarkdownInline
{
    public MarkdownTextInline(string text)
    {
        Text = text ?? string.Empty;
    }

    public string Text { get; }
}

public sealed class MarkdownCodeInline : MarkdownInline
{
    public MarkdownCodeInline(string code)
    {
        Code = code ?? string.Empty;
    }

    public string Code { get; }
}

public sealed class MarkdownEmphasisInline : MarkdownInline
{
    public MarkdownEmphasisInline(MarkdownEmphasisKind kind, IReadOnlyList<MarkdownInline> inlines)
    {
        Kind = kind;
        Inlines = inlines ?? Array.Empty<MarkdownInline>();
    }

    public MarkdownEmphasisKind Kind { get; }
    public IReadOnlyList<MarkdownInline> Inlines { get; }
}

public sealed class MarkdownLinkInline : MarkdownInline
{
    public MarkdownLinkInline(string uri, IReadOnlyList<MarkdownInline> inlines)
    {
        Uri = uri ?? string.Empty;
        Inlines = inlines ?? Array.Empty<MarkdownInline>();
    }

    public string Uri { get; }
    public IReadOnlyList<MarkdownInline> Inlines { get; }
}

public sealed class MarkdownLineBreakInline : MarkdownInline
{
    public MarkdownLineBreakInline(bool isHard)
    {
        IsHard = isHard;
    }

    public bool IsHard { get; }
}

/// <summary>
/// Parses untrusted CommonMark into a pure-C# AST/IR free of raw HTML nodes,
/// keeping raw HTML as literal text and allowing clickable links only for <c>https://</c> and <c>http://</c>.
/// </summary>
public static class MarkdownDocumentModel
{
    private const int MaxInputChars = 512 * 1024;
    public const int MaxNestingDepth = 32;

    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder()
        .UsePipeTables()
        .UseEmphasisExtras(EmphasisExtraOptions.Strikethrough)
        .Build();

    public static MarkdownDocument Parse(string? markdown)
    {
        if (string.IsNullOrWhiteSpace(markdown))
        {
            return new MarkdownDocument(Array.Empty<MarkdownBlock>());
        }

        if (markdown!.Length > MaxInputChars)
        {
            var truncated = markdown.Substring(0, MaxInputChars) + "\u2026";
            return new MarkdownDocument(new MarkdownBlock[]
            {
                new MarkdownParagraphBlock(new MarkdownInline[] { new MarkdownTextInline(truncated) }),
            });
        }

        MdDocument parsed;
        try
        {
            parsed = Markdig.Markdown.Parse(markdown, Pipeline);
        }
        catch (ArgumentException)
        {
            return new MarkdownDocument(new MarkdownBlock[]
            {
                new MarkdownParagraphBlock(new MarkdownInline[] { new MarkdownTextInline(markdown) }),
            });
        }

        return new MarkdownDocument(ConvertBlocks(parsed, depth: 0));
    }

    public static string? NormalizeSafeLinkUri(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return null;
        }

        var trimmed = rawUrl!.Trim();
        for (var i = 0; i < trimmed.Length; i++)
        {
            if (char.IsControl(trimmed[i]))
            {
                return null;
            }
        }

        if (!trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
            !trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return null;
        }

        if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
            !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            return null;
        }

        return uri.AbsoluteUri;
    }

    private static IReadOnlyList<MarkdownBlock> ConvertBlocks(IEnumerable<MdBlock> sourceBlocks, int depth)
    {
        var result = new List<MarkdownBlock>();
        if (depth >= MaxNestingDepth)
        {
            FlattenBlocksIterative(sourceBlocks, result);
            return result;
        }

        foreach (var block in sourceBlocks)
        {
            ConvertBlockInto(block, result, depth);
        }

        return result;
    }

    private static void ConvertBlockInto(MdBlock block, List<MarkdownBlock> target, int depth)
    {
        if (depth >= MaxNestingDepth)
        {
            FlattenBlocksIterative(new[] { block }, target);
            return;
        }

        switch (block)
        {
            case BlankLineBlock:
            case LinkReferenceDefinitionGroup:
            case LinkReferenceDefinition:
                return;

            case HeadingBlock heading:
            {
                var level = Math.Min(6, Math.Max(1, heading.Level));
                target.Add(new MarkdownHeadingBlock(level, ConvertContainerInline(heading.Inline, insideLink: false, depth)));
                return;
            }

            case ParagraphBlock paragraph:
            {
                var inlines = ConvertContainerInline(paragraph.Inline, insideLink: false, depth);
                if (inlines.Count > 0)
                {
                    target.Add(new MarkdownParagraphBlock(inlines));
                }

                return;
            }

            case FencedCodeBlock fenced:
            {
                var language = string.IsNullOrWhiteSpace(fenced.Info) ? null : fenced.Info!.Trim();
                target.Add(new MarkdownCodeBlock(ExtractLinesText(fenced.Lines), language));
                return;
            }

            case CodeBlock code:
            {
                target.Add(new MarkdownCodeBlock(ExtractLinesText(code.Lines), language: null));
                return;
            }

            case QuoteBlock quote:
            {
                target.Add(new MarkdownQuoteBlock(ConvertBlocks(quote, depth + 1)));
                return;
            }

            case ListBlock list:
            {
                var items = new List<MarkdownListItem>(list.Count);
                foreach (var child in list)
                {
                    if (child is ListItemBlock listItem)
                    {
                        items.Add(new MarkdownListItem(ConvertBlocks(listItem, depth + 1)));
                    }
                }

                var startNumber = 1;
                if (list.IsOrdered &&
                    !string.IsNullOrWhiteSpace(list.OrderedStart) &&
                    int.TryParse(list.OrderedStart, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedStart) &&
                    parsedStart > 0)
                {
                    startNumber = parsedStart;
                }

                target.Add(new MarkdownListBlock(list.IsOrdered, startNumber, items));
                return;
            }

            case ThematicBreakBlock:
            {
                target.Add(new MarkdownThematicBreakBlock());
                return;
            }

            case Table table:
            {
                var headerRows = new List<MarkdownTableRow>();
                var bodyRows = new List<MarkdownTableRow>();
                foreach (var rowObj in table)
                {
                    if (rowObj is not TableRow row)
                    {
                        continue;
                    }

                    var cells = new List<MarkdownTableCell>(row.Count);
                    foreach (var cellObj in row)
                    {
                        if (cellObj is TableCell cell)
                        {
                            cells.Add(new MarkdownTableCell(FlattenContainerBlocksToInlines(cell, depth + 1)));
                        }
                    }

                    var convertedRow = new MarkdownTableRow(cells);
                    if (row.IsHeader)
                    {
                        headerRows.Add(convertedRow);
                    }
                    else
                    {
                        bodyRows.Add(convertedRow);
                    }
                }

                target.Add(new MarkdownTableBlock(headerRows, bodyRows));
                return;
            }

            case HtmlBlock html:
            {
                var raw = ExtractLinesText(html.Lines);
                if (!string.IsNullOrEmpty(raw))
                {
                    target.Add(new MarkdownParagraphBlock(new MarkdownInline[] { new MarkdownTextInline(raw) }));
                }

                return;
            }

            case ContainerBlock container:
            {
                foreach (var child in container)
                {
                    ConvertBlockInto(child, target, depth + 1);
                }

                return;
            }

            case LeafBlock leaf:
            {
                if (leaf.Inline is not null)
                {
                    var inlines = ConvertContainerInline(leaf.Inline, insideLink: false, depth);
                    if (inlines.Count > 0)
                    {
                        target.Add(new MarkdownParagraphBlock(inlines));
                    }
                }
                else
                {
                    var text = ExtractLinesText(leaf.Lines);
                    if (!string.IsNullOrEmpty(text))
                    {
                        target.Add(new MarkdownParagraphBlock(new MarkdownInline[] { new MarkdownTextInline(text) }));
                    }
                }

                return;
            }
        }
    }

    private static void FlattenBlocksIterative(IEnumerable<MdBlock> sourceBlocks, List<MarkdownBlock> target)
    {
        var stack = new Stack<MdBlock>();
        PushBlocksReversed(stack, sourceBlocks);

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            switch (current)
            {
                case BlankLineBlock:
                case LinkReferenceDefinitionGroup:
                case LinkReferenceDefinition:
                    break;

                case FencedCodeBlock fenced:
                {
                    var language = string.IsNullOrWhiteSpace(fenced.Info) ? null : fenced.Info!.Trim();
                    target.Add(new MarkdownCodeBlock(ExtractLinesText(fenced.Lines), language));
                    break;
                }

                case CodeBlock code:
                    target.Add(new MarkdownCodeBlock(ExtractLinesText(code.Lines), language: null));
                    break;

                case HtmlBlock html:
                {
                    var raw = ExtractLinesText(html.Lines);
                    if (!string.IsNullOrEmpty(raw))
                    {
                        target.Add(new MarkdownParagraphBlock(new MarkdownInline[] { new MarkdownTextInline(raw) }));
                    }

                    break;
                }

                case ThematicBreakBlock:
                    target.Add(new MarkdownThematicBreakBlock());
                    break;

                case ContainerBlock container:
                    PushBlocksReversed(stack, container);
                    break;

                case LeafBlock leaf:
                {
                    if (leaf.Inline is not null)
                    {
                        var flatInlines = new List<MarkdownInline>();
                        FlattenInlinesIterative(leaf.Inline, insideLink: false, flatInlines);
                        if (flatInlines.Count > 0)
                        {
                            target.Add(new MarkdownParagraphBlock(flatInlines));
                        }
                    }
                    else
                    {
                        var text = ExtractLinesText(leaf.Lines);
                        if (!string.IsNullOrEmpty(text))
                        {
                            target.Add(new MarkdownParagraphBlock(new MarkdownInline[] { new MarkdownTextInline(text) }));
                        }
                    }

                    break;
                }
            }
        }
    }

    private static void PushBlocksReversed(Stack<MdBlock> stack, IEnumerable<MdBlock> blocks)
    {
        var temp = new List<MdBlock>();
        foreach (var b in blocks)
        {
            temp.Add(b);
        }

        for (var i = temp.Count - 1; i >= 0; i--)
        {
            stack.Push(temp[i]);
        }
    }

    private static IReadOnlyList<MarkdownInline> FlattenContainerBlocksToInlines(ContainerBlock container, int depth)
    {
        var blocks = ConvertBlocks(container, depth);
        var inlines = new List<MarkdownInline>();
        for (var i = 0; i < blocks.Count; i++)
        {
            if (i > 0)
            {
                inlines.Add(new MarkdownTextInline(" "));
            }

            switch (blocks[i])
            {
                case MarkdownParagraphBlock p:
                    inlines.AddRange(p.Inlines);
                    break;
                case MarkdownHeadingBlock h:
                    inlines.AddRange(h.Inlines);
                    break;
                case MarkdownCodeBlock c:
                    inlines.Add(new MarkdownCodeInline(c.Code));
                    break;
            }
        }

        return inlines;
    }

    private static IReadOnlyList<MarkdownInline> ConvertContainerInline(ContainerInline? container, bool insideLink, int depth)
    {
        if (container is null)
        {
            return Array.Empty<MarkdownInline>();
        }

        var result = new List<MarkdownInline>();
        if (depth >= MaxNestingDepth)
        {
            FlattenInlinesIterative(container, insideLink, result);
            return result;
        }

        for (var current = container.FirstChild; current is not null; current = current.NextSibling)
        {
            ConvertInlineInto(current, insideLink, result, depth);
        }

        return result;
    }

    private static void ConvertInlineInto(Inline inline, bool insideLink, List<MarkdownInline> target, int depth)
    {
        if (depth >= MaxNestingDepth)
        {
            FlattenSingleInlineIterative(inline, insideLink, target);
            return;
        }

        switch (inline)
        {
            case LiteralInline literal:
            {
                var text = literal.Content.ToString();
                if (!string.IsNullOrEmpty(text))
                {
                    target.Add(new MarkdownTextInline(text));
                }

                return;
            }

            case CodeInline code:
            {
                target.Add(new MarkdownCodeInline(code.Content ?? string.Empty));
                return;
            }

            case EmphasisInline emphasis:
            {
                var kind = emphasis.DelimiterChar == '~'
                    ? MarkdownEmphasisKind.Strikethrough
                    : (emphasis.DelimiterCount >= 2 ? MarkdownEmphasisKind.Bold : MarkdownEmphasisKind.Italic);
                var children = ConvertContainerInline(emphasis, insideLink, depth + 1);
                target.Add(new MarkdownEmphasisInline(kind, children));
                return;
            }

            case LinkInline link:
            {
                var children = ConvertContainerInline(link, insideLink: true, depth + 1);
                if (link.IsImage)
                {
                    if (children.Count > 0)
                    {
                        target.AddRange(children);
                    }
                    else if (!string.IsNullOrWhiteSpace(link.Title))
                    {
                        target.Add(new MarkdownTextInline(link.Title!));
                    }

                    return;
                }

                var safeUri = insideLink ? null : NormalizeSafeLinkUri(link.Url);
                if (safeUri is not null)
                {
                    var label = children.Count > 0
                        ? children
                        : new MarkdownInline[] { new MarkdownTextInline(safeUri) };
                    target.Add(new MarkdownLinkInline(safeUri, label));
                }
                else
                {
                    // Downgrade dangerous, relative, or nested links to non-clickable plain inlines.
                    target.AddRange(children);
                }

                return;
            }

            case AutolinkInline autolink:
            {
                var urlText = autolink.Url ?? string.Empty;
                var safeUri = insideLink ? null : NormalizeSafeLinkUri(urlText);
                if (safeUri is not null)
                {
                    target.Add(new MarkdownLinkInline(safeUri, new MarkdownInline[] { new MarkdownTextInline(urlText) }));
                }
                else if (!string.IsNullOrEmpty(urlText))
                {
                    target.Add(new MarkdownTextInline(urlText));
                }

                return;
            }

            case HtmlInline htmlInline:
            {
                if (!string.IsNullOrEmpty(htmlInline.Tag))
                {
                    target.Add(new MarkdownTextInline(htmlInline.Tag));
                }

                return;
            }

            case HtmlEntityInline entityInline:
            {
                var decoded = entityInline.Transcoded.ToString();
                if (!string.IsNullOrEmpty(decoded))
                {
                    target.Add(new MarkdownTextInline(decoded));
                }

                return;
            }

            case LineBreakInline lineBreak:
            {
                target.Add(new MarkdownLineBreakInline(lineBreak.IsHard));
                return;
            }

            case ContainerInline container:
            {
                target.AddRange(ConvertContainerInline(container, insideLink, depth + 1));
                return;
            }
        }
    }

    private static void FlattenInlinesIterative(ContainerInline root, bool insideLink, List<MarkdownInline> target)
    {
        var stack = new Stack<Inline>();
        PushChildrenReversed(stack, root);
        DrainInlineStack(stack, insideLink, target);
    }

    private static void FlattenSingleInlineIterative(Inline root, bool insideLink, List<MarkdownInline> target)
    {
        var stack = new Stack<Inline>();
        stack.Push(root);
        DrainInlineStack(stack, insideLink, target);
    }

    private static void DrainInlineStack(Stack<Inline> stack, bool insideLink, List<MarkdownInline> target)
    {
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            switch (current)
            {
                case LiteralInline literal:
                {
                    var text = literal.Content.ToString();
                    if (!string.IsNullOrEmpty(text))
                    {
                        target.Add(new MarkdownTextInline(text));
                    }

                    break;
                }

                case CodeInline code:
                    target.Add(new MarkdownCodeInline(code.Content ?? string.Empty));
                    break;

                case HtmlInline htmlInline:
                    if (!string.IsNullOrEmpty(htmlInline.Tag))
                    {
                        target.Add(new MarkdownTextInline(htmlInline.Tag));
                    }

                    break;

                case HtmlEntityInline entityInline:
                {
                    var decoded = entityInline.Transcoded.ToString();
                    if (!string.IsNullOrEmpty(decoded))
                    {
                        target.Add(new MarkdownTextInline(decoded));
                    }

                    break;
                }

                case LineBreakInline lineBreak:
                    target.Add(new MarkdownLineBreakInline(lineBreak.IsHard));
                    break;

                case AutolinkInline autolink:
                {
                    var urlText = autolink.Url ?? string.Empty;
                    var safeUri = insideLink ? null : NormalizeSafeLinkUri(urlText);
                    if (safeUri is not null)
                    {
                        target.Add(new MarkdownLinkInline(safeUri, new MarkdownInline[] { new MarkdownTextInline(urlText) }));
                    }
                    else if (!string.IsNullOrEmpty(urlText))
                    {
                        target.Add(new MarkdownTextInline(urlText));
                    }

                    break;
                }

                case LinkInline link:
                {
                    var flatChildren = new List<MarkdownInline>();
                    var childStack = new Stack<Inline>();
                    PushChildrenReversed(childStack, link);
                    DrainInlineStack(childStack, insideLink: true, flatChildren);

                    if (link.IsImage)
                    {
                        if (flatChildren.Count > 0)
                        {
                            target.AddRange(flatChildren);
                        }
                        else if (!string.IsNullOrWhiteSpace(link.Title))
                        {
                            target.Add(new MarkdownTextInline(link.Title!));
                        }

                        break;
                    }

                    var safeUri = insideLink ? null : NormalizeSafeLinkUri(link.Url);
                    if (safeUri is not null)
                    {
                        var label = flatChildren.Count > 0
                            ? (IReadOnlyList<MarkdownInline>)flatChildren
                            : new MarkdownInline[] { new MarkdownTextInline(safeUri) };
                        target.Add(new MarkdownLinkInline(safeUri, label));
                    }
                    else
                    {
                        target.AddRange(flatChildren);
                    }

                    break;
                }

                case ContainerInline container:
                    PushChildrenReversed(stack, container);
                    break;
            }
        }
    }

    private static void PushChildrenReversed(Stack<Inline> stack, ContainerInline container)
    {
        for (var child = container.LastChild; child is not null; child = child.PreviousSibling)
        {
            stack.Push(child);
        }
    }

    private static string ExtractLinesText(StringLineGroup lines)
    {
        if (lines.Count == 0 || lines.Lines is null)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        for (var i = 0; i < lines.Count; i++)
        {
            if (i > 0)
            {
                sb.Append('\n');
            }

            sb.Append(lines.Lines[i].Slice.ToString());
        }

        return sb.ToString();
    }
}
