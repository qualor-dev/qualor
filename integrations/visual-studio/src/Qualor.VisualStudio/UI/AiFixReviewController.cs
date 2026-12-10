using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.ComponentModelHost;
using Microsoft.VisualStudio.Editor;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.Text;
using Microsoft.VisualStudio.TextManager.Interop;
using Microsoft.VisualStudio.Threading;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Settings;
using Qualor.VisualStudio.Core.State;
using Qualor.VisualStudio.Services;

namespace Qualor.VisualStudio.UI;

/// <summary>
/// Orchestrates AI fix requests, opens Visual Studio's native side-by-side comparison window
/// (<see cref="IVsDifferenceService"/>), presents Apply/Discard review controls, re-verifies
/// live buffer lines via <see cref="AiFixPatcher"/>, and applies an undoable unsaved <see cref="ITextEdit"/>.
/// </summary>
internal sealed class AiFixReviewController
{
    private const string NotOnServerMessage =
        "This finding is not on the server yet. Mark it after the next analysis.";
    private const string FixChangedMessage =
        "The file changed while the fix was shown; ask for the fix again.";
    private const string FixRefusedMessage =
        "Visual Studio could not change this file (it may be read-only); the fix was not applied.";

    private readonly IServiceProvider _serviceProvider;
    private readonly IQualorExtensionService _extensionService;

    public AiFixReviewController(
        IServiceProvider serviceProvider,
        IQualorExtensionService extensionService)
    {
        _serviceProvider = serviceProvider ?? throw new ArgumentNullException(nameof(serviceProvider));
        _extensionService = extensionService ?? throw new ArgumentNullException(nameof(extensionService));
    }

    public async Task ReviewAndApplyFixAsync(
        string folderUri,
        string issueId,
        CodeActionAt at,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(issueId))
        {
            await _extensionService.UiActions.ShowInfoAsync(NotOnServerMessage).ConfigureAwait(false);
            return;
        }

        var activeRoot = _extensionService.ActiveWorkspaceRoot;
        var filePath = WorkspaceRootResolver.TryResolveWorkspaceFileUri(activeRoot, at?.Uri);
        if (filePath is not null && !string.IsNullOrWhiteSpace(folderUri))
        {
            var folderPath = WorkspaceRootResolver.TryResolveWorkspaceFolderUri(activeRoot, folderUri);
            if (folderPath is null ||
                WorkspaceRootResolver.TryResolveWorkspaceFileUri(folderPath, at?.Uri) is null)
            {
                filePath = null;
            }
        }

        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            await _extensionService.UiActions
                .ShowErrorAsync("The file for this issue could not be opened on disk.")
                .ConfigureAwait(false);
            return;
        }

        AiFixResult result;
        try
        {
            result = await _extensionService.RequestAiFixAsync(
                new AiParams
                {
                    FolderUri = folderUri,
                    IssueId = issueId,
                    Feature = "fix",
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            await _extensionService.UiActions.ShowErrorAsync(ex.Message).ConfigureAwait(false);
            return;
        }

        if (!result.Ok)
        {
            await _extensionService.UiActions
                .ShowErrorAsync(result.Title ?? "The AI fix request failed.")
                .ConfigureAwait(false);
            return;
        }

        if (result.Fix is null)
        {
            var reason = string.IsNullOrWhiteSpace(result.Explanation)
                ? "The AI assistant suggests no change for this issue."
                : $"The AI assistant suggests no change: {result.Explanation}";
            await _extensionService.UiActions.ShowInfoAsync(reason).ConfigureAwait(false);
            return;
        }

        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        var textBuffer = OpenAndGetTextBufferOnUiThread(filePath!);
        if (textBuffer is null)
        {
            await _extensionService.UiActions
                .ShowErrorAsync("Could not access the Visual Studio editor buffer for this file.")
                .ConfigureAwait(false);
            return;
        }

        var initialText = textBuffer.CurrentSnapshot.GetText();
        var initialPatch = AiFixPatcher.TryBuildReplacement(initialText, result.Fix);
        if (!initialPatch.Ok)
        {
            await _extensionService.UiActions
                .ShowErrorAsync(initialPatch.ErrorMessage ?? "The lines this fix replaces are no longer in the file.")
                .ConfigureAwait(false);
            return;
        }

        var patchedText = initialPatch.ApplyToText(initialText);
        var fileName = Path.GetFileName(filePath!) ?? "file";
        var tempDir = Path.Combine(Path.GetTempPath(), "qualor-ai-fix", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        var leftTempPath = Path.Combine(tempDir, $"before-{fileName}");
        var rightTempPath = Path.Combine(tempDir, $"after-{fileName}");

        IVsWindowFrame? diffFrame = null;
        IVsWindowFrame2? frameEvents = null;
        uint notifyCookie = 0;

        try
        {
            File.WriteAllText(leftTempPath, initialText);
            File.WriteAllText(rightTempPath, patchedText);

            if (_serviceProvider.GetService(typeof(SVsDifferenceService)) is not IVsDifferenceService diffService)
            {
                await _extensionService.UiActions
                    .ShowErrorAsync("Visual Studio's difference service is unavailable.")
                    .ConfigureAwait(false);
                return;
            }

            const uint diffOptions = (uint)(
                __VSDIFFSERVICEOPTIONS.VSDIFFOPT_LeftFileIsTemporary |
                __VSDIFFSERVICEOPTIONS.VSDIFFOPT_RightFileIsTemporary);

            diffFrame = diffService.OpenComparisonWindow2(
                leftTempPath,
                rightTempPath,
                $"{fileName}: AI fix",
                result.Explanation ?? "Review proposed AI fix",
                $"{fileName} (Current)",
                $"{fileName} (AI Fix)",
                string.Empty,
                string.Empty,
                diffOptions);

            var jtf = (_extensionService as QualorExtensionService)?.TaskFactory
                ?? ThreadHelper.JoinableTaskFactory;
            var reviewBar = new AiFixReviewWindow(fileName, result.Explanation, jtf);
            if (Application.Current?.MainWindow is Window mainWindow)
            {
                reviewBar.Owner = mainWindow;
            }

            if (diffFrame is IVsWindowFrame2 frame2)
            {
                frameEvents = frame2;
                var listener = new DiffFrameCloseListener(() => reviewBar.RequestDismiss());
                if (ErrorHandler.Succeeded(frame2.Advise(listener, out var cookie)))
                {
                    notifyCookie = cookie;
                }
            }

            var applyRequested = await reviewBar.WaitForDecisionAsync(cancellationToken).ConfigureAwait(true);
            if (!applyRequested)
            {
                return;
            }

            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
            await ApplyFixToBufferOnUiThreadAsync(filePath!, result.Fix).ConfigureAwait(true);
        }
        finally
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(CancellationToken.None);

            if (frameEvents is not null && notifyCookie != 0)
            {
                try
                {
                    frameEvents.Unadvise(notifyCookie);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }

            if (diffFrame is not null)
            {
                try
                {
                    diffFrame.CloseFrame((uint)__FRAMECLOSE.FRAMECLOSE_NoSave);
                }
                catch
                {
                    // Frame may already be closed by the user.
                }
            }

            TryDeleteDirectory(tempDir);
        }
    }

    private ITextBuffer? OpenAndGetTextBufferOnUiThread(string filePath)
    {
        ThreadHelper.ThrowIfNotOnUIThread();

        try
        {
            VsShellUtilities.OpenDocument(
                _serviceProvider,
                filePath,
                Guid.Empty,
                out _,
                out _,
                out var windowFrame,
                out var vsTextView);

            windowFrame?.Show();
            vsTextView ??= windowFrame is not null ? VsShellUtilities.GetTextView(windowFrame) : null;
            if (vsTextView is null)
            {
                return null;
            }

            if (_serviceProvider.GetService(typeof(SComponentModel)) is not IComponentModel componentModel)
            {
                return null;
            }

            var adapters = componentModel.GetService<IVsEditorAdaptersFactoryService>();
            var wpfView = adapters?.GetWpfTextView(vsTextView);
            return wpfView?.TextDataModel?.DocumentBuffer;
        }
        catch
        {
            return null;
        }
    }

    private async Task ApplyFixToBufferOnUiThreadAsync(string filePath, AiFix fix)
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();

        var textBuffer = OpenAndGetTextBufferOnUiThread(filePath);
        if (textBuffer is null)
        {
            await _extensionService.UiActions
                .ShowErrorAsync("Could not access the Visual Studio editor buffer for this file.")
                .ConfigureAwait(false);
            return;
        }

        var snapshot = textBuffer.CurrentSnapshot;
        var liveText = snapshot.GetText();
        var patch = AiFixPatcher.TryBuildReplacement(liveText, fix);
        if (!patch.Ok)
        {
            await _extensionService.UiActions.ShowErrorAsync(FixChangedMessage).ConfigureAwait(false);
            return;
        }

        if (!TryComputeSpanAndText(snapshot, liveText, patch, out var startOffset, out var length, out var newText))
        {
            await _extensionService.UiActions.ShowErrorAsync(FixChangedMessage).ConfigureAwait(false);
            return;
        }

        using var edit = textBuffer.CreateEdit();
        if (!edit.Replace(startOffset, length, newText))
        {
            edit.Cancel();
            await _extensionService.UiActions.ShowErrorAsync(FixRefusedMessage).ConfigureAwait(false);
            return;
        }

        edit.Apply();
        if (edit.Canceled)
        {
            await _extensionService.UiActions.ShowErrorAsync(FixRefusedMessage).ConfigureAwait(false);
        }
    }

    private static bool TryComputeSpanAndText(
        ITextSnapshot snapshot,
        string liveText,
        AiFixPatchResult patch,
        out int startOffset,
        out int length,
        out string newText)
    {
        startOffset = 0;
        length = 0;
        newText = string.Empty;

        var startLineIndex = patch.ZeroBasedStartLine;
        var lastLineIndex = patch.ZeroBasedStartLine + patch.OriginalLineCount - 1;
        if (startLineIndex < 0 || lastLineIndex < startLineIndex || lastLineIndex >= snapshot.LineCount)
        {
            return false;
        }

        var firstLine = snapshot.GetLineFromLineNumber(startLineIndex);
        var lastLine = snapshot.GetLineFromLineNumber(lastLineIndex);

        if (patch.ReplacementLines.Count > 0)
        {
            var eol = AiFixPatcher.DetectEol(liveText);
            startOffset = firstLine.Start.Position;
            length = lastLine.End.Position - startOffset;
            newText = patch.GetReplacementText(eol);
            return true;
        }

        if (lastLineIndex + 1 < snapshot.LineCount)
        {
            startOffset = firstLine.Start.Position;
            length = lastLine.EndIncludingLineBreak.Position - startOffset;
            newText = string.Empty;
            return true;
        }

        if (startLineIndex > 0)
        {
            var prevLine = snapshot.GetLineFromLineNumber(startLineIndex - 1);
            startOffset = prevLine.End.Position;
            length = lastLine.End.Position - startOffset;
            newText = string.Empty;
            return true;
        }

        startOffset = 0;
        length = lastLine.End.Position;
        newText = string.Empty;
        return true;
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // Ignore transient file locks during diff teardown.
        }
    }

    private sealed class DiffFrameCloseListener : IVsWindowFrameNotify, IVsWindowFrameNotify3
    {
        private readonly Action _onClosed;

        public DiffFrameCloseListener(Action onClosed)
        {
            _onClosed = onClosed;
        }

        public int OnShow(int fShow)
        {
            if (fShow == (int)__FRAMESHOW.FRAMESHOW_WinClosed)
            {
                _onClosed();
            }

            return VSConstants.S_OK;
        }

        public int OnMove() => VSConstants.S_OK;
        public int OnSize() => VSConstants.S_OK;
        public int OnDockableChange(int fDockable) => VSConstants.S_OK;
        public int OnMove(int x, int y, int w, int h) => VSConstants.S_OK;
        public int OnSize(int x, int y, int w, int h) => VSConstants.S_OK;
        public int OnDockableChange(int fDockable, int x, int y, int w, int h) => VSConstants.S_OK;

        public int OnClose(ref uint pgrfSaveOptions)
        {
            _onClosed();
            return VSConstants.S_OK;
        }
    }

    private sealed class AiFixReviewWindow : Window
    {
        private readonly JoinableTaskFactory _taskFactory;
        private readonly TaskCompletionSource<bool> _tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _decided;

        public AiFixReviewWindow(
            string fileName,
            string? explanation,
            JoinableTaskFactory taskFactory)
        {
            _taskFactory = taskFactory;
            Title = $"Qualor: AI fix for {fileName}";
            Width = 460;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            ShowInTaskbar = false;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;

            SetResourceReference(BackgroundProperty, VsBrushes.WindowKey);
            SetResourceReference(ForegroundProperty, VsBrushes.WindowTextKey);

            var root = new Grid { Margin = new Thickness(16) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var header = new TextBlock
            {
                Text = $"Review AI fix for {fileName}",
                FontWeight = FontWeights.SemiBold,
                FontSize = 14,
                Margin = new Thickness(0, 0, 0, 8),
            };
            header.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.WindowTextKey);
            Grid.SetRow(header, 0);

            var explanationBlock = new TextBlock
            {
                Text = string.IsNullOrWhiteSpace(explanation)
                    ? "Inspect the side-by-side comparison in Visual Studio, then apply or discard the fix."
                    : explanation!.Trim(),
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 14),
            };
            explanationBlock.SetResourceReference(TextBlock.ForegroundProperty, VsBrushes.WindowTextKey);
            Grid.SetRow(explanationBlock, 1);

            var buttons = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
            };

            var applyButton = new Button
            {
                Content = "Apply fix",
                Padding = new Thickness(14, 5, 14, 5),
                Margin = new Thickness(0, 0, 8, 0),
                IsDefault = true,
            };
            applyButton.SetResourceReference(BackgroundProperty, VsBrushes.ButtonFaceKey);
            applyButton.SetResourceReference(ForegroundProperty, VsBrushes.ButtonTextKey);
            applyButton.SetResourceReference(BorderBrushProperty, VsBrushes.PanelBorderKey);
            applyButton.Click += (_, _) => Finish(apply: true);

            var discardButton = new Button
            {
                Content = "Discard",
                Padding = new Thickness(14, 5, 14, 5),
                IsCancel = true,
            };
            discardButton.SetResourceReference(BackgroundProperty, VsBrushes.ButtonFaceKey);
            discardButton.SetResourceReference(ForegroundProperty, VsBrushes.ButtonTextKey);
            discardButton.SetResourceReference(BorderBrushProperty, VsBrushes.PanelBorderKey);
            discardButton.Click += (_, _) => Finish(apply: false);

            buttons.Children.Add(applyButton);
            buttons.Children.Add(discardButton);
            Grid.SetRow(buttons, 2);

            root.Children.Add(header);
            root.Children.Add(explanationBlock);
            root.Children.Add(buttons);
            Content = root;

            Closed += (_, _) =>
            {
                if (!_decided)
                {
                    _decided = true;
                    _tcs.TrySetResult(false);
                }
            };
        }

        public async Task<bool> WaitForDecisionAsync(CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested || _decided)
            {
                return false;
            }

            Show();
            if (cancellationToken.IsCancellationRequested || _decided)
            {
                Finish(apply: false);
                return false;
            }

            using var reg = cancellationToken.Register(RequestDismiss);
            return await _tcs.Task.ConfigureAwait(true);
        }

        public void RequestDismiss()
        {
            if (Dispatcher.CheckAccess())
            {
                Finish(apply: false);
                return;
            }

            _taskFactory.RunAsync(async () =>
            {
                await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
                Finish(apply: false);
            }).FileAndForget("qualor/aiFix/dismiss");
        }

        private void Finish(bool apply)
        {
            if (_decided)
            {
                return;
            }

            _decided = true;
            _tcs.TrySetResult(apply);
            Close();
        }
    }
}
