using System;
using System.Collections.Generic;
using System.ComponentModel;

namespace Qualor.VisualStudio.Core.Lsp;

/// <summary>
/// Tracks recent LSP crashes (up to 4 restarts; stops on the 5th crash) and classifies launch failures
/// such as Windows Smart App Control blocks.
/// </summary>
public sealed class CrashTracker
{
    public const int MaxCrashes = 5;
    public const string StoppedAfterCrashesMessage = "Qualor's analysis stopped after it crashed 5 times.";

    private const int Win32AccessDenied = 5;
    private const int Win32InvalidImageHash = 577;
    private const int Win32SystemIntegrityPolicyViolation = 4551;

    private const int HrAccessDenied = unchecked((int)0x80070005);
    private const int HrInvalidImageHash = unchecked((int)0x80070241);
    private const int HrSystemIntegrityPolicyViolation = unchecked((int)0x800711C7);

    private readonly object _gate = new();
    private readonly List<DateTimeOffset> _crashes = new();
    private readonly Func<DateTimeOffset> _clock;
    private readonly TimeSpan _window;

    public CrashTracker(Func<DateTimeOffset>? clock = null, TimeSpan? window = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _window = window ?? TimeSpan.FromMinutes(3);
    }

    /// <summary>
    /// Records a process crash. Returns <c>true</c> if restart is allowed, or <c>false</c> when
    /// <see cref="MaxCrashes"/> crashes have occurred within the window.
    /// </summary>
    public bool RecordCrash()
    {
        lock (_gate)
        {
            var now = _clock();
            for (var i = _crashes.Count - 1; i >= 0; i--)
            {
                if (now - _crashes[i] >= _window)
                {
                    _crashes.RemoveAt(i);
                }
            }

            _crashes.Add(now);
            return _crashes.Count < MaxCrashes;
        }
    }

    public void Reset()
    {
        lock (_gate)
        {
            _crashes.Clear();
        }
    }

    public static string ClassifyLaunchError(Exception ex, string command, bool fileExists)
    {
        if (ex is null)
        {
            throw new ArgumentNullException(nameof(ex));
        }

        var fileName = ExtractFileName(command);
        if (fileExists && IsBlockedLaunchException(ex))
        {
            return $"Windows blocked {fileName} (Smart App Control or an application control policy), so Qualor does not run in this editor.";
        }

        if (!fileExists)
        {
            return $"Qualor could not start {fileName}: executable not found ({RedactingLogger.Mask(command)}).";
        }

        return $"Qualor failed to start {fileName}: {RedactingLogger.Mask(ex.Message)}";
    }

    private static bool IsBlockedLaunchException(Exception root)
    {
        var stack = new Stack<Exception>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is Win32Exception w32 &&
                (w32.NativeErrorCode == Win32AccessDenied ||
                 w32.NativeErrorCode == Win32InvalidImageHash ||
                 w32.NativeErrorCode == Win32SystemIntegrityPolicyViolation))
            {
                return true;
            }

            if (current.HResult == HrAccessDenied ||
                current.HResult == HrInvalidImageHash ||
                current.HResult == HrSystemIntegrityPolicyViolation)
            {
                return true;
            }

            if (current.Message.IndexOf("0x80070005", StringComparison.OrdinalIgnoreCase) >= 0 ||
                current.Message.IndexOf("0x800711C7", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }

            if (current is AggregateException agg)
            {
                foreach (var inner in agg.InnerExceptions)
                {
                    stack.Push(inner);
                }
            }
            else if (current.InnerException is not null)
            {
                stack.Push(current.InnerException);
            }
        }

        return false;
    }

    private static string ExtractFileName(string command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return "qualor";
        }

        var normalized = command.Trim().Replace('/', '\\');
        var sep = normalized.LastIndexOf('\\');
        return sep >= 0 && sep + 1 < normalized.Length ? normalized.Substring(sep + 1) : normalized;
    }
}
