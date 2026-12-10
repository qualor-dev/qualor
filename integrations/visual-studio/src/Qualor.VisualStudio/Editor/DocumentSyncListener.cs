using System;
using System.Collections.Generic;
using System.ComponentModel.Composition;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Text;
using Microsoft.VisualStudio.Text.Editor;
using Microsoft.VisualStudio.Utilities;
using Qualor.VisualStudio.Services;

namespace Qualor.VisualStudio.Editor;

/// <summary>
/// Watches editable Visual Studio text views and relays debounced <c>didOpen</c>, <c>didChange</c>,
/// <c>didSave</c>, and <c>didClose</c> lifecycle events to <see cref="IQualorExtensionService"/>.
/// Uses <c>[ContentType("text")]</c> so Roslyn C#/VB IntelliSense is never intercepted.
/// </summary>
[Export(typeof(IWpfTextViewCreationListener))]
[ContentType("text")]
[TextViewRole(PredefinedTextViewRoles.Document)]
public sealed class DocumentSyncListener : IWpfTextViewCreationListener
{
    private static readonly TimeSpan ChangeDebounceDelay = TimeSpan.FromMilliseconds(250);

    private readonly ITextDocumentFactoryService _textDocumentFactory;
    private readonly IQualorExtensionService _extensionService;
    private readonly object _gate = new();
    private readonly Dictionary<ITextBuffer, TrackedBuffer> _buffers = new();

    [ImportingConstructor]
    public DocumentSyncListener(
        ITextDocumentFactoryService textDocumentFactory,
        IQualorExtensionService extensionService)
    {
        _textDocumentFactory = textDocumentFactory ?? throw new ArgumentNullException(nameof(textDocumentFactory));
        _extensionService = extensionService ?? throw new ArgumentNullException(nameof(extensionService));
    }

    public void TextViewCreated(IWpfTextView textView)
    {
        if (textView is null)
        {
            return;
        }

        if (!TryResolveDocumentBuffer(textView, out var buffer, out var document) ||
            buffer is null ||
            document is null ||
            !IsTrackableFilePath(document.FilePath))
        {
            return;
        }

        var isFirstView = false;
        TrackedBuffer tracked;
        lock (_gate)
        {
            if (_buffers.TryGetValue(buffer, out tracked!))
            {
                tracked.RefCount++;
            }
            else
            {
                tracked = new TrackedBuffer(this, buffer, document, document.FilePath);
                _buffers[buffer] = tracked;
                isFirstView = true;
            }
        }

        textView.Closed += OnTextViewClosed;

        if (isFirstView)
        {
            tracked.Attach();
            if (_extensionService is QualorExtensionService concrete)
            {
                concrete.TaskFactory.RunAsync(() => concrete.EnsureInitializedAsync(CancellationToken.None))
                    .FileAndForget("qualor/editor/init");
            }
            else
            {
                _ = _extensionService.EnsureInitializedAsync();
            }

            var languageId = MapLanguageId(tracked.CurrentPath, buffer.ContentType?.TypeName);
            var text = buffer.CurrentSnapshot.GetText();
            _extensionService.OnDocumentOpened(tracked.CurrentPath, languageId, text);
        }
    }

    private void OnTextViewClosed(object? sender, EventArgs e)
    {
        if (sender is not IWpfTextView textView)
        {
            return;
        }

        textView.Closed -= OnTextViewClosed;

        var buffer = ResolveTrackedBuffer(textView);
        if (buffer is null)
        {
            return;
        }

        TrackedBuffer? toDetach = null;
        lock (_gate)
        {
            if (_buffers.TryGetValue(buffer, out var tracked))
            {
                tracked.RefCount--;
                if (tracked.RefCount <= 0)
                {
                    _buffers.Remove(buffer);
                    toDetach = tracked;
                }
            }
        }

        if (toDetach is not null)
        {
            toDetach.Detach();
            _extensionService.OnDocumentClosed(toDetach.CurrentPath);
        }
    }

    private bool TryResolveDocumentBuffer(IWpfTextView textView, out ITextBuffer? buffer, out ITextDocument? document)
    {
        var docBuffer = textView.TextDataModel?.DocumentBuffer;
        if (docBuffer is not null &&
            _textDocumentFactory.TryGetTextDocument(docBuffer, out document) &&
            document is not null)
        {
            buffer = docBuffer;
            return true;
        }

        var viewBuffer = textView.TextBuffer;
        if (viewBuffer is not null &&
            !ReferenceEquals(viewBuffer, docBuffer) &&
            _textDocumentFactory.TryGetTextDocument(viewBuffer, out document) &&
            document is not null)
        {
            buffer = viewBuffer;
            return true;
        }

        buffer = null;
        document = null;
        return false;
    }

    private ITextBuffer? ResolveTrackedBuffer(IWpfTextView textView)
    {
        var docBuffer = textView.TextDataModel?.DocumentBuffer;
        var viewBuffer = textView.TextBuffer;
        lock (_gate)
        {
            if (docBuffer is not null && _buffers.ContainsKey(docBuffer))
            {
                return docBuffer;
            }

            if (viewBuffer is not null && _buffers.ContainsKey(viewBuffer))
            {
                return viewBuffer;
            }
        }

        return docBuffer ?? viewBuffer;
    }

    private static bool IsTrackableFilePath(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        try
        {
            return Path.IsPathRooted(filePath);
        }
        catch
        {
            return false;
        }
    }

    internal static string MapLanguageId(string filePath, string? contentType)
    {
        var ext = Path.GetExtension(filePath)?.ToLowerInvariant();
        switch (ext)
        {
            case ".cs":
                return "csharp";
            case ".vb":
                return "vb";
            case ".ts":
            case ".mts":
            case ".cts":
                return "typescript";
            case ".tsx":
                return "typescriptreact";
            case ".js":
            case ".mjs":
            case ".cjs":
                return "javascript";
            case ".jsx":
                return "javascriptreact";
            case ".py":
            case ".pyw":
                return "python";
            case ".java":
                return "java";
            case ".go":
                return "go";
            case ".rb":
                return "ruby";
            case ".php":
                return "php";
            case ".c":
                return "c";
            case ".cpp":
            case ".cc":
            case ".cxx":
            case ".hpp":
            case ".hh":
            case ".hxx":
            case ".h":
                return "cpp";
            case ".json":
                return "json";
            case ".yml":
            case ".yaml":
                return "yaml";
            case ".xml":
            case ".csproj":
            case ".props":
            case ".targets":
            case ".config":
                return "xml";
            case ".tf":
            case ".tfvars":
                return "terraform";
            case ".sh":
            case ".bash":
                return "shellscript";
            case ".ps1":
            case ".psm1":
                return "powershell";
            case ".sql":
                return "sql";
            case ".dockerfile":
                return "dockerfile";
            default:
                if (string.Equals(Path.GetFileName(filePath), "Dockerfile", StringComparison.OrdinalIgnoreCase))
                {
                    return "dockerfile";
                }

                return string.IsNullOrWhiteSpace(contentType)
                    ? "plaintext"
                    : contentType!.Trim().ToLowerInvariant();
        }
    }

    private sealed class TrackedBuffer
    {
        private readonly DocumentSyncListener _owner;
        private readonly ITextBuffer _buffer;
        private readonly ITextDocument _document;
        private readonly object _timerGate = new();
        private CancellationTokenSource? _debounceCts;

        public TrackedBuffer(
            DocumentSyncListener owner,
            ITextBuffer buffer,
            ITextDocument document,
            string initialPath)
        {
            _owner = owner;
            _buffer = buffer;
            _document = document;
            CurrentPath = initialPath;
        }

        public int RefCount { get; set; } = 1;
        public string CurrentPath { get; private set; }

        public void Attach()
        {
            _buffer.Changed += OnBufferChanged;
            _document.FileActionOccurred += OnFileActionOccurred;
        }

        public void Detach()
        {
            _buffer.Changed -= OnBufferChanged;
            _document.FileActionOccurred -= OnFileActionOccurred;
            CancelPendingDebounce();
        }

        private void OnBufferChanged(object? sender, TextContentChangedEventArgs e)
        {
            var text = e.After.GetText();
            var path = CurrentPath;

            CancellationTokenSource cts;
            lock (_timerGate)
            {
                CancelLocked();
                cts = new CancellationTokenSource();
                _debounceCts = cts;
            }

            var token = cts.Token;
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(ChangeDebounceDelay, token).ConfigureAwait(false);
                    if (!token.IsCancellationRequested)
                    {
                        _owner._extensionService.OnDocumentChanged(path, text);
                    }
                }
                catch (OperationCanceledException)
                {
                    // Superseded by newer edit, save, or close.
                }
            }, token);
        }

        private void OnFileActionOccurred(object? sender, TextDocumentFileActionEventArgs e)
        {
            if (e.FileActionType.HasFlag(FileActionTypes.DocumentRenamed))
            {
                CancelPendingDebounce();
                var oldPath = CurrentPath;
                var newPath = string.IsNullOrWhiteSpace(e.FilePath) ? _document.FilePath : e.FilePath;
                if (!string.IsNullOrWhiteSpace(newPath) &&
                    !string.Equals(oldPath, newPath, StringComparison.OrdinalIgnoreCase))
                {
                    CurrentPath = newPath;
                    _owner._extensionService.OnDocumentClosed(oldPath);
                    if (IsTrackableFilePath(newPath))
                    {
                        var lang = MapLanguageId(newPath, _buffer.ContentType?.TypeName);
                        var text = _buffer.CurrentSnapshot.GetText();
                        _owner._extensionService.OnDocumentOpened(newPath, lang, text);
                    }
                }
            }

            if (e.FileActionType.HasFlag(FileActionTypes.ContentSavedToDisk))
            {
                CancelPendingDebounce();
                var path = CurrentPath;
                var text = _buffer.CurrentSnapshot.GetText();
                _owner._extensionService.OnDocumentChanged(path, text);
                _owner._extensionService.OnDocumentSaved(path);
            }
        }

        private void CancelPendingDebounce()
        {
            lock (_timerGate)
            {
                CancelLocked();
            }
        }

        private void CancelLocked()
        {
            if (_debounceCts is null)
            {
                return;
            }

            try
            {
                _debounceCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Ignore.
            }

            _debounceCts.Dispose();
            _debounceCts = null;
        }
    }
}
