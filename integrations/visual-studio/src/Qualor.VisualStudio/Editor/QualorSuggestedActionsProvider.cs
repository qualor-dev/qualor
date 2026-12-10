using System;
using System.Collections.Generic;
using System.ComponentModel.Composition;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.Imaging.Interop;
using Microsoft.VisualStudio.Language.Intellisense;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Text;
using Microsoft.VisualStudio.Text.Editor;
using Microsoft.VisualStudio.Threading;
using Microsoft.VisualStudio.Utilities;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;
using Qualor.VisualStudio.Services;

namespace Qualor.VisualStudio.Editor;

/// <summary>
/// Exposes Qualor Light Bulb quick actions (<c>Ctrl+.</c>) on lines with Qualor diagnostics,
/// routing execution through <see cref="IQualorExtensionService"/> and <see cref="IQualorUiActions"/>.
/// </summary>
[Export(typeof(ISuggestedActionsSourceProvider))]
[Name("Qualor Suggested Actions")]
[ContentType("text")]
public sealed class QualorSuggestedActionsProvider : ISuggestedActionsSourceProvider
{
    private readonly ITextDocumentFactoryService _textDocumentFactory;
    private readonly IQualorExtensionService _extensionService;

    [ImportingConstructor]
    public QualorSuggestedActionsProvider(
        ITextDocumentFactoryService textDocumentFactory,
        IQualorExtensionService extensionService)
    {
        _textDocumentFactory = textDocumentFactory ?? throw new ArgumentNullException(nameof(textDocumentFactory));
        _extensionService = extensionService ?? throw new ArgumentNullException(nameof(extensionService));
    }

    public ISuggestedActionsSource? CreateSuggestedActionsSource(ITextView textView, ITextBuffer textBuffer)
    {
        if (textView is null || textBuffer is null)
        {
            return null;
        }

        if (!_textDocumentFactory.TryGetTextDocument(textBuffer, out var document) ||
            document is null ||
            string.IsNullOrWhiteSpace(document.FilePath))
        {
            return null;
        }

        return new QualorSuggestedActionsSource(document, _extensionService);
    }

    private sealed class QualorSuggestedActionsSource : ISuggestedActionsSource
    {
        private readonly ITextDocument _document;
        private readonly IQualorExtensionService _extensionService;
        private bool _disposed;

        public QualorSuggestedActionsSource(ITextDocument document, IQualorExtensionService extensionService)
        {
            _document = document;
            _extensionService = extensionService;
            _extensionService.DiagnosticStore.DiagnosticsChanged += OnDiagnosticsChanged;
        }

        public event EventHandler<EventArgs>? SuggestedActionsChanged;

        public Task<bool> HasSuggestedActionsAsync(
            ISuggestedActionCategorySet requestedActionCategories,
            SnapshotSpan range,
            CancellationToken cancellationToken)
        {
            if (_disposed || cancellationToken.IsCancellationRequested)
            {
                return Task.FromResult(false);
            }

            var diagnostics = GetDiagnosticsInSpan(range);
            return Task.FromResult(diagnostics.Count > 0);
        }

        public IEnumerable<SuggestedActionSet> GetSuggestedActions(
            ISuggestedActionCategorySet requestedActionCategories,
            SnapshotSpan range,
            CancellationToken cancellationToken)
        {
            if (_disposed || cancellationToken.IsCancellationRequested)
            {
                return Enumerable.Empty<SuggestedActionSet>();
            }

            var matching = GetDiagnosticsInSpan(range);
            if (matching.Count == 0)
            {
                return Enumerable.Empty<SuggestedActionSet>();
            }

            var lspRange = ToLspRange(range);
            var jtf = (_extensionService as QualorExtensionService)?.TaskFactory
                ?? ThreadHelper.JoinableTaskFactory;
            var codeActions = jtf.Run(
                () => _extensionService.GetCodeActionsAsync(_document.FilePath, lspRange, matching, cancellationToken));

            if (codeActions.Count == 0)
            {
                return Enumerable.Empty<SuggestedActionSet>();
            }

            var suggestedActions = new List<ISuggestedAction>(codeActions.Count);
            foreach (var action in codeActions)
            {
                if (string.IsNullOrWhiteSpace(action.Title) || action.Command is null)
                {
                    continue;
                }

                suggestedActions.Add(new QualorSuggestedAction(_extensionService, action));
            }

            if (suggestedActions.Count == 0)
            {
                return Enumerable.Empty<SuggestedActionSet>();
            }

            return new[]
            {
                new SuggestedActionSet(
                    PredefinedSuggestedActionCategoryNames.CodeFix,
                    suggestedActions,
                    "Qualor",
                    SuggestedActionSetPriority.Medium,
                    range),
            };
        }

        public bool TryGetTelemetryId(out Guid telemetryId)
        {
            telemetryId = Guid.Empty;
            return false;
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _extensionService.DiagnosticStore.DiagnosticsChanged -= OnDiagnosticsChanged;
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

            SuggestedActionsChanged?.Invoke(this, EventArgs.Empty);
        }

        private IReadOnlyList<LspDiagnostic> GetDiagnosticsInSpan(SnapshotSpan range)
        {
            var uri = TryGetFileUri(_document.FilePath);
            if (uri is null)
            {
                return Array.Empty<LspDiagnostic>();
            }

            var all = _extensionService.DiagnosticStore.GetDiagnostics(uri);
            if (all.Count == 0)
            {
                return Array.Empty<LspDiagnostic>();
            }

            var startLine = range.Start.GetContainingLine().LineNumber;
            var endLine = range.End.GetContainingLine().LineNumber;
            if (endLine < startLine)
            {
                endLine = startLine;
            }

            var matches = new List<LspDiagnostic>();
            foreach (var diag in all)
            {
                var diagStart = diag.Range?.Start?.Line ?? 0;
                var diagEnd = diag.Range?.End?.Line ?? diagStart;
                if (diagEnd >= startLine && diagStart <= endLine)
                {
                    matches.Add(diag);
                }
            }

            return matches;
        }

        private static LspRange ToLspRange(SnapshotSpan span)
        {
            var startLine = span.Start.GetContainingLine();
            var endLine = span.End.GetContainingLine();
            return new LspRange(
                new LspPosition(startLine.LineNumber, span.Start.Position - startLine.Start.Position),
                new LspPosition(endLine.LineNumber, span.End.Position - endLine.Start.Position));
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
    }

    private sealed class QualorSuggestedAction : ISuggestedAction
    {
        private readonly IQualorExtensionService _extensionService;
        private readonly LspCodeAction _action;

        public QualorSuggestedAction(IQualorExtensionService extensionService, LspCodeAction action)
        {
            _extensionService = extensionService;
            _action = action;
        }

        public bool HasActionSets => false;

        public string DisplayText => _action.Title;

        public ImageMoniker IconMoniker => default;

        public string? IconAutomationText => null;

        public string? InputGestureText => null;

        public bool HasPreview => false;

        public Task<IEnumerable<SuggestedActionSet>?> GetActionSetsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IEnumerable<SuggestedActionSet>?>(null);

        public Task<object?> GetPreviewAsync(CancellationToken cancellationToken) =>
            Task.FromResult<object?>(null);

        public bool TryGetTelemetryId(out Guid telemetryId)
        {
            telemetryId = Guid.Empty;
            return false;
        }

        public void Invoke(CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return;
            }

            var jtf = (_extensionService as QualorExtensionService)?.TaskFactory
                ?? ThreadHelper.JoinableTaskContext.CreateFactory(ThreadHelper.JoinableTaskContext.CreateCollection());
            jtf.RunAsync(
                () => _extensionService.InvokeCodeActionAsync(_action, CancellationToken.None))
                .FileAndForget("qualor/suggestedActions/invoke");
        }

        public void Dispose()
        {
        }
    }
}
