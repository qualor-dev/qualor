using System;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.State;

/// <summary>
/// Zero-based, buffer-clamped editor selection coordinates for <c>IVsTextView.SetSelection</c>.
/// </summary>
public readonly struct EditorSelectionRange : IEquatable<EditorSelectionRange>
{
    public EditorSelectionRange(int startLine, int startColumn, int endLine, int endColumn)
    {
        StartLine = startLine;
        StartColumn = startColumn;
        EndLine = endLine;
        EndColumn = endColumn;
    }

    public int StartLine { get; }
    public int StartColumn { get; }
    public int EndLine { get; }
    public int EndColumn { get; }

    public bool IsNonEmpty => EndLine > StartLine || EndColumn > StartColumn;

    public bool Equals(EditorSelectionRange other) =>
        StartLine == other.StartLine &&
        StartColumn == other.StartColumn &&
        EndLine == other.EndLine &&
        EndColumn == other.EndColumn;

    public override bool Equals(object? obj) =>
        obj is EditorSelectionRange other && Equals(other);

    public override int GetHashCode()
    {
        unchecked
        {
            var hash = StartLine;
            hash = (hash * 397) ^ StartColumn;
            hash = (hash * 397) ^ EndLine;
            hash = (hash * 397) ^ EndColumn;
            return hash;
        }
    }

    public static bool operator ==(EditorSelectionRange left, EditorSelectionRange right) => left.Equals(right);

    public static bool operator !=(EditorSelectionRange left, EditorSelectionRange right) => !left.Equals(right);

    public override string ToString() => $"({StartLine}:{StartColumn})-({EndLine}:{EndColumn})";
}

/// <summary>
/// Translates Qualor's 1-based inclusive server issue coordinates into clamped 0-based Visual Studio editor selections.
/// </summary>
public static class IssueNavigationHelper
{
    public static EditorSelectionRange? ComputeSelection(
        BranchIssue? issue,
        int lineCount,
        Func<int, int> getLineLength,
        Func<int, string?>? getLineText = null)
    {
        if (issue is null || issue.StartLine is not > 0 || lineCount <= 0 || getLineLength is null)
        {
            return null;
        }

        var startLine = Clamp(issue.StartLine.Value - 1, 0, lineCount - 1);
        var endLine = issue.EndLine is > 0
            ? Clamp(issue.EndLine.Value - 1, startLine, lineCount - 1)
            : startLine;

        var startLineLen = Math.Max(0, getLineLength(startLine));
        var endLineLen = endLine == startLine ? startLineLen : Math.Max(0, getLineLength(endLine));

        var startCol = issue.StartColumn is > 0
            ? Clamp(issue.StartColumn.Value - 1, 0, startLineLen)
            : FirstNonWhitespaceColumn(getLineText?.Invoke(startLine), startLineLen);

        // Qualor's server endColumn is 1-based inclusive, so the 0-based exclusive editor column is the same number.
        var endCol = issue.EndColumn is > 0
            ? Clamp(issue.EndColumn.Value, 0, endLineLen)
            : endLineLen;

        if (startLine == endLine && endCol <= startCol && startLineLen > 0)
        {
            if (startCol < startLineLen)
            {
                endCol = startLineLen;
            }
            else
            {
                startCol = FirstNonWhitespaceColumn(getLineText?.Invoke(startLine), startLineLen);
                endCol = startLineLen;
                if (endCol <= startCol)
                {
                    startCol = 0;
                    endCol = startLineLen;
                }
            }
        }

        return new EditorSelectionRange(startLine, startCol, endLine, endCol);
    }

    private static int FirstNonWhitespaceColumn(string? text, int lineLength)
    {
        if (string.IsNullOrEmpty(text) || lineLength <= 0)
        {
            return 0;
        }

        var limit = Math.Min(text!.Length, lineLength);
        for (var i = 0; i < limit; i++)
        {
            if (!char.IsWhiteSpace(text[i]))
            {
                return i;
            }
        }

        return limit;
    }

    private static int Clamp(int value, int min, int max) =>
        value < min ? min : (value > max ? max : value);
}
