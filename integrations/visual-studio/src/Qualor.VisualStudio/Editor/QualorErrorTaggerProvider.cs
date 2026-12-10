using System;
using System.Collections.Generic;
using System.ComponentModel.Composition;
using System.Windows.Media;
using Microsoft.VisualStudio.Text;
using Microsoft.VisualStudio.Text.Adornments;
using Microsoft.VisualStudio.Text.Classification;
using Microsoft.VisualStudio.Text.Tagging;
using Microsoft.VisualStudio.Utilities;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;
using Qualor.VisualStudio.Services;

namespace Qualor.VisualStudio.Editor;

internal static class QualorErrorTypeNames
{
    public const string Information = "qualor information";
}

internal static class QualorErrorTypeDefinitions
{
    [Export(typeof(ErrorTypeDefinition))]
    [Name(QualorErrorTypeNames.Information)]
    [Order(After = PredefinedErrorTypeNames.Warning, Before = PredefinedErrorTypeNames.HintedSuggestion)]
    internal static ErrorTypeDefinition InformationErrorTypeDefinition = null!;
}

[Export(typeof(EditorFormatDefinition))]
[Name(QualorErrorTypeNames.Information)]
[UserVisible(true)]
internal sealed class QualorInformationFormatDefinition : EditorFormatDefinition
{
    public QualorInformationFormatDefinition()
    {
        DisplayName = "Qualor Information";
        ForegroundColor = Color.FromRgb(0x37, 0x94, 0xFF);
        BackgroundCustomizable = false;
    }
}

/// <summary>
/// Provides editor squiggles (<see cref="IErrorTag"/>) for Qualor findings stored in <see cref="DiagnosticStore"/>.
/// </summary>
[Export(typeof(ITaggerProvider))]
[ContentType("text")]
[TagType(typeof(IErrorTag))]
public sealed class QualorErrorTaggerProvider : ITaggerProvider
{
    private readonly ITextDocumentFactoryService _textDocumentFactory;
    private readonly IQualorExtensionService _extensionService;

    [ImportingConstructor]
    public QualorErrorTaggerProvider(
        ITextDocumentFactoryService textDocumentFactory,
        IQualorExtensionService extensionService)
    {
        _textDocumentFactory = textDocumentFactory ?? throw new ArgumentNullException(nameof(textDocumentFactory));
        _extensionService = extensionService ?? throw new ArgumentNullException(nameof(extensionService));
    }

    public ITagger<T>? CreateTagger<T>(ITextBuffer buffer) where T : ITag
    {
        if (buffer is null || !typeof(T).IsAssignableFrom(typeof(ErrorTag)))
        {
            return null;
        }

        if (!_textDocumentFactory.TryGetTextDocument(buffer, out var document) ||
            document is null ||
            string.IsNullOrWhiteSpace(document.FilePath))
        {
            return null;
        }

        return new QualorErrorTagger(buffer, document, _extensionService.DiagnosticStore) as ITagger<T>;
    }

    private sealed class QualorErrorTagger : ITagger<ErrorTag>, IDisposable
    {
        private readonly ITextBuffer _buffer;
        private readonly ITextDocument _document;
        private readonly DiagnosticStore _store;
        private bool _disposed;

        public QualorErrorTagger(ITextBuffer buffer, ITextDocument document, DiagnosticStore store)
        {
            _buffer = buffer;
            _document = document;
            _store = store;
            _store.DiagnosticsChanged += OnDiagnosticsChanged;
            _document.FileActionOccurred += OnFileActionOccurred;
        }

        public event EventHandler<SnapshotSpanEventArgs>? TagsChanged;

        public IEnumerable<ITagSpan<ErrorTag>> GetTags(NormalizedSnapshotSpanCollection spans)
        {
            if (_disposed || spans is null || spans.Count == 0)
            {
                yield break;
            }

            var uri = TryGetFileUri(_document.FilePath);
            if (uri is null)
            {
                yield break;
            }

            var diagnostics = _store.GetDiagnostics(uri);
            if (diagnostics.Count == 0)
            {
                yield break;
            }

            var snapshot = spans[0].Snapshot;
            if (snapshot.Length == 0 || snapshot.LineCount == 0)
            {
                yield break;
            }

            foreach (var diagnostic in diagnostics)
            {
                if (!TryMapRange(snapshot, diagnostic.Range, out var diagSpan))
                {
                    continue;
                }

                if (!spans.IntersectsWith(new NormalizedSnapshotSpanCollection(diagSpan)))
                {
                    continue;
                }

                var errorType = MapErrorType(diagnostic.Severity);
                var tooltip = FormatTooltip(diagnostic);
                yield return new TagSpan<ErrorTag>(diagSpan, new ErrorTag(errorType, tooltip));
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _store.DiagnosticsChanged -= OnDiagnosticsChanged;
            _document.FileActionOccurred -= OnFileActionOccurred;
        }

        private void OnFileActionOccurred(object? sender, TextDocumentFileActionEventArgs e)
        {
            if (e.FileActionType.HasFlag(FileActionTypes.DocumentRenamed))
            {
                RaiseAllTagsChanged();
            }
        }

        private void OnDiagnosticsChanged(object? sender, DiagnosticsChangedEventArgs e)
        {
            if (_disposed)
            {
                return;
            }

            if (e.DocumentUri is not null)
            {
                var ownUri = TryGetFileUri(_document.FilePath);
                if (ownUri is null || !string.Equals(ownUri, e.DocumentUri, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            RaiseAllTagsChanged();
        }

        private void RaiseAllTagsChanged()
        {
            var snapshot = _buffer.CurrentSnapshot;
            TagsChanged?.Invoke(this, new SnapshotSpanEventArgs(new SnapshotSpan(snapshot, 0, snapshot.Length)));
        }

        private static string? TryGetFileUri(string? filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
            {
                return null;
            }

            try
            {
                return FileUriConverter.FromPath(filePath!);
            }
            catch
            {
                return null;
            }
        }

        internal static bool TryMapRange(ITextSnapshot snapshot, LspRange? range, out SnapshotSpan span)
        {
            span = default;
            if (range is null || snapshot.LineCount == 0)
            {
                return false;
            }

            var startLineIndex = Math.Max(0, Math.Min(range.Start.Line, snapshot.LineCount - 1));
            var endLineIndex = Math.Max(startLineIndex, Math.Min(range.End.Line, snapshot.LineCount - 1));

            var startLine = snapshot.GetLineFromLineNumber(startLineIndex);
            var endLine = snapshot.GetLineFromLineNumber(endLineIndex);

            var startOffset = startLine.Start.Position + Math.Max(0, Math.Min(range.Start.Character, startLine.Length));
            var endOffset = endLine.Start.Position + Math.Max(0, Math.Min(range.End.Character, endLine.Length));

            if (endOffset <= startOffset)
            {
                if (startLine.Length > 0)
                {
                    if (startOffset < startLine.End.Position)
                    {
                        endOffset = startLine.End.Position;
                    }
                    else
                    {
                        startOffset = startLine.Start.Position;
                        endOffset = startLine.End.Position;
                    }
                }
                else
                {
                    endOffset = Math.Min(snapshot.Length, startOffset + 1);
                }
            }

            if (endOffset <= startOffset)
            {
                return false;
            }

            span = new SnapshotSpan(snapshot, Span.FromBounds(startOffset, endOffset));
            return true;
        }

        internal static string MapErrorType(int? severity) => severity switch
        {
            1 => PredefinedErrorTypeNames.SyntaxError,
            2 => PredefinedErrorTypeNames.Warning,
            // PredefinedErrorTypeNames.HintedSuggestion only draws three faint dots on the first two
            // characters; use a dedicated blue squiggle ErrorTypeDefinition (works on VS 2022 & VS 2026)
            // so low/info/hotspot findings underline the full span like VS Code.
            3 => QualorErrorTypeNames.Information,
            4 => QualorErrorTypeNames.Information,
            _ => PredefinedErrorTypeNames.Warning,
        };

        internal static string FormatTooltip(LspDiagnostic diagnostic)
        {
            var data = diagnostic.GetQualorData();
            var ruleKey = !string.IsNullOrWhiteSpace(data?.RuleKey)
                ? data!.RuleKey
                : (!string.IsNullOrWhiteSpace(diagnostic.Code) ? diagnostic.Code! : "qualor");
            var origin = string.IsNullOrWhiteSpace(data?.Origin) ? null : data!.Origin;
            return origin is not null
                ? $"[{ruleKey}] {diagnostic.Message} ({origin})"
                : $"[{ruleKey}] {diagnostic.Message}";
        }
    }
}
