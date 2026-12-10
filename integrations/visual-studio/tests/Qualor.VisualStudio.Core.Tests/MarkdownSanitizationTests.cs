using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Qualor.VisualStudio.Core.UI;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class MarkdownSanitizationTests
{
    [Fact]
    public void Parse_NullOrWhitespace_ReturnsEmptyDocument()
    {
        Assert.Empty(MarkdownDocumentModel.Parse(null).Blocks);
        Assert.Empty(MarkdownDocumentModel.Parse(string.Empty).Blocks);
        Assert.Empty(MarkdownDocumentModel.Parse("   \r\n  ").Blocks);
    }

    [Fact]
    public void Parse_RendersStandardMarkdownBlocksAndInlines()
    {
        var markdown = string.Join("\n", new[]
        {
            "# Heading One",
            "",
            "## Heading Two",
            "",
            "Paragraph with **bold**, *italic*, ~~strike~~, and `inline <code/>`.",
            "",
            "- First item",
            "- Second item",
            "",
            "3. Third ordered",
            "4. Fourth ordered",
            "",
            "> Quoted line",
            "",
            "---",
            "",
            "```csharp",
            "var x = \"<script>alert(1)</script>\";",
            "```",
            "",
            "| Col A | Col B |",
            "|---|---|",
            "| val1 | val2 |",
        });

        var doc = MarkdownDocumentModel.Parse(markdown);

        var headings = doc.Blocks.OfType<MarkdownHeadingBlock>().ToList();
        Assert.Equal(2, headings.Count);
        Assert.Equal(1, headings[0].Level);
        Assert.Equal("Heading One", FlattenInlines(headings[0].Inlines));
        Assert.Equal(2, headings[1].Level);
        Assert.Equal("Heading Two", FlattenInlines(headings[1].Inlines));

        var paragraph = doc.Blocks.OfType<MarkdownParagraphBlock>().First();
        Assert.Contains(paragraph.Inlines.OfType<MarkdownEmphasisInline>(), e => e.Kind == MarkdownEmphasisKind.Bold && FlattenInlines(e.Inlines) == "bold");
        Assert.Contains(paragraph.Inlines.OfType<MarkdownEmphasisInline>(), e => e.Kind == MarkdownEmphasisKind.Italic && FlattenInlines(e.Inlines) == "italic");
        Assert.Contains(paragraph.Inlines.OfType<MarkdownEmphasisInline>(), e => e.Kind == MarkdownEmphasisKind.Strikethrough && FlattenInlines(e.Inlines) == "strike");
        Assert.Contains(paragraph.Inlines.OfType<MarkdownCodeInline>(), c => c.Code == "inline <code/>");

        var lists = doc.Blocks.OfType<MarkdownListBlock>().ToList();
        Assert.Equal(2, lists.Count);
        Assert.False(lists[0].Ordered);
        Assert.Equal(2, lists[0].Items.Count);
        Assert.Equal("First item", FlattenBlocks(lists[0].Items[0].Blocks));
        Assert.Equal("Second item", FlattenBlocks(lists[0].Items[1].Blocks));

        Assert.True(lists[1].Ordered);
        Assert.Equal(3, lists[1].StartNumber);
        Assert.Equal(2, lists[1].Items.Count);
        Assert.Equal("Third ordered", FlattenBlocks(lists[1].Items[0].Blocks));

        var quote = Assert.Single(doc.Blocks.OfType<MarkdownQuoteBlock>());
        Assert.Equal("Quoted line", FlattenBlocks(quote.Blocks));

        Assert.Single(doc.Blocks.OfType<MarkdownThematicBreakBlock>());

        var code = Assert.Single(doc.Blocks.OfType<MarkdownCodeBlock>());
        Assert.Equal("csharp", code.Language);
        Assert.Equal("var x = \"<script>alert(1)</script>\";", code.Code);

        var table = Assert.Single(doc.Blocks.OfType<MarkdownTableBlock>());
        Assert.Single(table.HeaderRows);
        Assert.Single(table.BodyRows);
        Assert.Equal("Col A", FlattenInlines(table.HeaderRows[0].Cells[0].Inlines));
        Assert.Equal("val2", FlattenInlines(table.BodyRows[0].Cells[1].Inlines));
    }

    [Fact]
    public void Parse_PermitsHttpsAndHttpLinks_IncludingAngleBracketedAndAutolinks()
    {
        var md = string.Join("\n\n", new[]
        {
            "See [Qualor docs](https://qualor.dev/docs/rules?id=1&v=2) and [local](http://127.0.0.1:9000/issues).",
            "LSP style: [rule](<https://qualor.dev/rules/cwe-89>).",
            "Autolink: <https://example.com/path>.",
        });

        var doc = MarkdownDocumentModel.Parse(md);
        var links = CollectLinks(doc);

        Assert.Equal(4, links.Count);
        Assert.Equal("https://qualor.dev/docs/rules?id=1&v=2", links[0].Uri);
        Assert.Equal("Qualor docs", FlattenInlines(links[0].Inlines));

        Assert.Equal("http://127.0.0.1:9000/issues", links[1].Uri);
        Assert.Equal("local", FlattenInlines(links[1].Inlines));

        Assert.Equal("https://qualor.dev/rules/cwe-89", links[2].Uri);
        Assert.Equal("rule", FlattenInlines(links[2].Inlines));

        Assert.Equal("https://example.com/path", links[3].Uri);
    }

    [Theory]
    [InlineData("<script>alert(1)</script>")]
    [InlineData("<img src=x onerror=alert(1)>")]
    [InlineData("Before <img src=x onerror=\"alert(1)\"> after")]
    [InlineData("<div onclick=\"x()\" style=\"color:red\">hello</div>")]
    [InlineData("<a href=\"https://evil.example\">not a link</a>")]
    [InlineData("<a href=\"javascript:alert(1)\">click me</a>")]
    [InlineData("<svg onload=alert(1)>")]
    public void Parse_PreservesRawHtmlStrictlyAsLiteralText(string hostileHtml)
    {
        var doc = MarkdownDocumentModel.Parse(hostileHtml);

        Assert.Empty(CollectLinks(doc));
        Assert.NotEmpty(doc.Blocks);

        var renderedText = FlattenBlocks(doc.Blocks);
        Assert.Contains(hostileHtml, renderedText, StringComparison.Ordinal);
        Assert.All(doc.Blocks, b => Assert.False(b is MarkdownCodeBlock));
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("JaVaScRiPt:alert(1)")]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("data:text/html,<script>alert(1)</script>")]
    [InlineData("vbscript:msgbox(1)")]
    [InlineData("../local")]
    [InlineData("./sibling.txt")]
    [InlineData("/relative/path")]
    [InlineData("//evil.example/payload")]
    [InlineData("command:workbench.action.reloadWindow")]
    [InlineData("mailto:user@example.com")]
    [InlineData("ftp://example.com/file")]
    [InlineData("http://")]
    [InlineData("https://")]
    [InlineData("https:missing-slashes")]
    public void Parse_DowngradesDangerousAndRelativeLinkSchemesToPlainText(string href)
    {
        var md = $"Click [safe label]({href}) now.";
        var doc = MarkdownDocumentModel.Parse(md);

        Assert.Empty(CollectLinks(doc));
        var text = FlattenBlocks(doc.Blocks);
        Assert.Equal("Click safe label now.", text);
    }

    [Fact]
    public void Parse_DowngradesDangerousAutolinkSchemesAndImagesToPlainText()
    {
        var md = string.Join("\n\n", new[]
        {
            "Auto: <javascript:alert(1)> and <file:///etc/passwd>.",
            "Image: ![alt tracker](https://evil.example/px.png) and ![evil](javascript:alert(1)).",
            "Bold link label: [**click** `here`](javascript:alert(1)).",
        });

        var doc = MarkdownDocumentModel.Parse(md);

        Assert.Empty(CollectLinks(doc));
        var text = FlattenBlocks(doc.Blocks);
        Assert.Contains("alt tracker", text, StringComparison.Ordinal);
        Assert.Contains("evil", text, StringComparison.Ordinal);
        Assert.Contains("click here", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Parse_HandlesLargeEscapedInputWithoutThrowingOrHanging()
    {
        var repeated = new StringBuilder(65_536);
        for (var i = 0; i < 10_000; i++)
        {
            repeated.Append("\\[");
        }

        var doc = MarkdownDocumentModel.Parse(repeated.ToString());
        Assert.NotEmpty(doc.Blocks);
        Assert.Empty(CollectLinks(doc));
    }

    private static IReadOnlyList<MarkdownLinkInline> CollectLinks(MarkdownDocument doc)
    {
        var links = new List<MarkdownLinkInline>();
        CollectLinksFromBlocks(doc.Blocks, links);
        return links;
    }

    private static void CollectLinksFromBlocks(IEnumerable<MarkdownBlock> blocks, List<MarkdownLinkInline> links)
    {
        foreach (var block in blocks)
        {
            switch (block)
            {
                case MarkdownHeadingBlock h:
                    CollectLinksFromInlines(h.Inlines, links);
                    break;
                case MarkdownParagraphBlock p:
                    CollectLinksFromInlines(p.Inlines, links);
                    break;
                case MarkdownQuoteBlock q:
                    CollectLinksFromBlocks(q.Blocks, links);
                    break;
                case MarkdownListBlock l:
                    foreach (var item in l.Items)
                    {
                        CollectLinksFromBlocks(item.Blocks, links);
                    }
                    break;
                case MarkdownTableBlock t:
                    foreach (var row in t.HeaderRows.Concat(t.BodyRows))
                    {
                        foreach (var cell in row.Cells)
                        {
                            CollectLinksFromInlines(cell.Inlines, links);
                        }
                    }
                    break;
            }
        }
    }

    private static void CollectLinksFromInlines(IEnumerable<MarkdownInline> inlines, List<MarkdownLinkInline> links)
    {
        foreach (var inline in inlines)
        {
            switch (inline)
            {
                case MarkdownLinkInline link:
                    links.Add(link);
                    CollectLinksFromInlines(link.Inlines, links);
                    break;
                case MarkdownEmphasisInline em:
                    CollectLinksFromInlines(em.Inlines, links);
                    break;
            }
        }
    }

    private static string FlattenBlocks(IEnumerable<MarkdownBlock> blocks)
    {
        var sb = new StringBuilder();
        foreach (var block in blocks)
        {
            if (sb.Length > 0)
            {
                sb.Append('\n');
            }

            switch (block)
            {
                case MarkdownHeadingBlock h:
                    sb.Append(FlattenInlines(h.Inlines));
                    break;
                case MarkdownParagraphBlock p:
                    sb.Append(FlattenInlines(p.Inlines));
                    break;
                case MarkdownCodeBlock c:
                    sb.Append(c.Code);
                    break;
                case MarkdownQuoteBlock q:
                    sb.Append(FlattenBlocks(q.Blocks));
                    break;
                case MarkdownListBlock l:
                    sb.Append(string.Join("\n", l.Items.Select(i => FlattenBlocks(i.Blocks))));
                    break;
            }
        }

        return sb.ToString();
    }

    private static string FlattenInlines(IEnumerable<MarkdownInline> inlines)
    {
        var sb = new StringBuilder();
        foreach (var inline in inlines)
        {
            switch (inline)
            {
                case MarkdownTextInline t:
                    sb.Append(t.Text);
                    break;
                case MarkdownCodeInline c:
                    sb.Append(c.Code);
                    break;
                case MarkdownEmphasisInline e:
                    sb.Append(FlattenInlines(e.Inlines));
                    break;
                case MarkdownLinkInline l:
                    sb.Append(FlattenInlines(l.Inlines));
                    break;
                case MarkdownLineBreakInline b:
                    sb.Append(b.IsHard ? '\n' : ' ');
                    break;
            }
        }

        return sb.ToString();
    }
}
