using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.State;

public sealed class AiFixPatchResult
{
    private AiFixPatchResult(
        bool ok,
        string? errorMessage,
        int zeroBasedStartLine,
        int originalLineCount,
        IReadOnlyList<string> replacementLines)
    {
        Ok = ok;
        ErrorMessage = errorMessage;
        ZeroBasedStartLine = zeroBasedStartLine;
        OriginalLineCount = originalLineCount;
        ReplacementLines = replacementLines;
    }

    public bool Ok { get; }
    public string? ErrorMessage { get; }
    public int ZeroBasedStartLine { get; }
    public int OriginalLineCount { get; }
    public IReadOnlyList<string> ReplacementLines { get; }

    public string GetReplacementText(string eol = "\n")
    {
        if (!Ok)
        {
            throw new InvalidOperationException(ErrorMessage ?? "AI fix patch is invalid.");
        }

        return string.Join(eol, ReplacementLines);
    }

    public IReadOnlyList<string> ApplyToLines(IReadOnlyList<string> documentLines)
    {
        if (!Ok)
        {
            throw new InvalidOperationException(ErrorMessage ?? "AI fix patch is invalid.");
        }

        if (documentLines is null)
        {
            throw new ArgumentNullException(nameof(documentLines));
        }

        var result = new List<string>(documentLines.Count - OriginalLineCount + ReplacementLines.Count);
        for (var i = 0; i < ZeroBasedStartLine; i++)
        {
            result.Add(AiFixPatcher.StripTrailingCr(documentLines[i]));
        }

        for (var i = 0; i < ReplacementLines.Count; i++)
        {
            result.Add(ReplacementLines[i]);
        }

        for (var i = ZeroBasedStartLine + OriginalLineCount; i < documentLines.Count; i++)
        {
            result.Add(AiFixPatcher.StripTrailingCr(documentLines[i]));
        }

        return result;
    }

    public string ApplyToText(string documentText)
    {
        if (!Ok)
        {
            throw new InvalidOperationException(ErrorMessage ?? "AI fix patch is invalid.");
        }

        if (documentText is null)
        {
            throw new ArgumentNullException(nameof(documentText));
        }

        var eol = AiFixPatcher.DetectEol(documentText);
        var lines = AiFixPatcher.SplitLines(documentText);
        var updated = ApplyToLines(lines);
        return string.Join(eol, updated);
    }

    internal static AiFixPatchResult Success(
        int zeroBasedStartLine,
        int originalLineCount,
        IReadOnlyList<string> replacementLines) =>
        new(true, null, zeroBasedStartLine, originalLineCount, replacementLines);

    internal static AiFixPatchResult Failure(string errorMessage) =>
        new(false, errorMessage, -1, 0, Array.Empty<string>());
}

/// <summary>
/// Validates AI fix line ranges and original content against the live document buffer
/// before producing a replacement edit (matching VS Code's drift/bounds safety guarantees).
/// </summary>
public static class AiFixPatcher
{
    private const string DriftErrorMessage =
        "The lines this fix replaces are no longer in the file, so it cannot be applied.";
    private const string OutOfRangeMessage =
        "The AI fix line range is out of bounds for the current file.";

    private static readonly Regex LineSplitRegex = new(@"\r?\n", RegexOptions.Compiled);

    public static AiFixPatchResult TryBuildReplacement(string documentText, AiFix fix)
    {
        if (documentText is null)
        {
            throw new ArgumentNullException(nameof(documentText));
        }

        return TryBuildReplacement(SplitLines(documentText), fix);
    }

    public static AiFixPatchResult TryBuildReplacement(IReadOnlyList<string> documentLines, AiFix fix)
    {
        if (documentLines is null)
        {
            throw new ArgumentNullException(nameof(documentLines));
        }

        if (fix is null)
        {
            throw new ArgumentNullException(nameof(fix));
        }

        if (fix.Original is null || fix.Original.Count == 0)
        {
            return AiFixPatchResult.Failure("The AI fix did not specify original lines to replace.");
        }

        if (fix.StartLine < 1 || fix.EndLine < fix.StartLine)
        {
            return AiFixPatchResult.Failure(OutOfRangeMessage);
        }

        var expectedCount = fix.EndLine - fix.StartLine + 1;
        if (expectedCount != fix.Original.Count)
        {
            return AiFixPatchResult.Failure(OutOfRangeMessage);
        }

        var startIndex = fix.StartLine - 1;
        if (startIndex + fix.Original.Count > documentLines.Count)
        {
            return AiFixPatchResult.Failure(OutOfRangeMessage);
        }

        for (var i = 0; i < fix.Original.Count; i++)
        {
            var actualLine = StripTrailingCr(documentLines[startIndex + i] ?? string.Empty);
            var expectedLine = StripTrailingCr(fix.Original[i] ?? string.Empty);
            if (!string.Equals(actualLine, expectedLine, StringComparison.Ordinal))
            {
                return AiFixPatchResult.Failure(DriftErrorMessage);
            }
        }

        var replacement = new string[fix.Replacement?.Count ?? 0];
        if (fix.Replacement is not null)
        {
            for (var i = 0; i < fix.Replacement.Count; i++)
            {
                replacement[i] = StripTrailingCr(fix.Replacement[i] ?? string.Empty);
            }
        }

        return AiFixPatchResult.Success(startIndex, fix.Original.Count, replacement);
    }

    public static string DetectEol(string documentText)
    {
        if (string.IsNullOrEmpty(documentText))
        {
            return "\n";
        }

        return documentText.IndexOf("\r\n", StringComparison.Ordinal) >= 0 ? "\r\n" : "\n";
    }

    public static IReadOnlyList<string> SplitLines(string documentText)
    {
        if (documentText is null)
        {
            throw new ArgumentNullException(nameof(documentText));
        }

        return LineSplitRegex.Split(documentText);
    }

    internal static string StripTrailingCr(string line) =>
        line.EndsWith("\r", StringComparison.Ordinal) ? line.Substring(0, line.Length - 1) : line;
}
