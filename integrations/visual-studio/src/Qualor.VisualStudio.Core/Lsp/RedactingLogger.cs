using System;
using System.Text.RegularExpressions;

namespace Qualor.VisualStudio.Core.Lsp;

/// <summary>
/// Masks Qualor tokens and Bearer credentials before emitting lines to the Output Window or log sinks.
/// </summary>
public sealed class RedactingLogger
{
    private static readonly Regex TokenPattern = new(
        @"qlr_(pat|prj|org|oat|ort|oac|at|rt)_[0-9A-Za-z]+",
        RegexOptions.Compiled);

    private static readonly Regex BearerPattern = new(
        @"\bBearer\s+[^\s""'\\]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly Action<string> _sink;

    public RedactingLogger(Action<string> sink)
    {
        _sink = sink ?? throw new ArgumentNullException(nameof(sink));
    }

    public static string Mask(string? line)
    {
        if (string.IsNullOrEmpty(line))
        {
            return string.Empty;
        }

        var maskedTokens = TokenPattern.Replace(line, "qlr_$1_***");
        return BearerPattern.Replace(maskedTokens, "Bearer ***");
    }

    public void Info(string message) => Write("INFO", message);

    public void Warn(string message) => Write("WARN", message);

    public void Error(string message) => Write("ERROR", message);

    public void Error(string message, Exception exception)
    {
        if (exception is null)
        {
            Write("ERROR", message);
            return;
        }

        Write("ERROR", $"{message}: {exception}");
    }

    private void Write(string level, string message)
    {
        _sink($"[{level}] {Mask(message)}");
    }
}
