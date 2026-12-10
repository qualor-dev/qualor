using System;
using System.ComponentModel.Design;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.Threading;
using Qualor.VisualStudio.Services;
using Qualor.VisualStudio.UI;
using Task = System.Threading.Tasks.Task;

namespace Qualor.VisualStudio.Commands;

/// <summary>
/// Registers and dispatches Visual Studio menu commands declared in <c>QualorCommands.vsct</c>.
/// </summary>
internal sealed class QualorCommandHandlers
{
    public static readonly Guid CommandSetGuid = new("A4B7C2D1-6E38-4F9A-B102-3C5D7E8F9A01");

    public const int CmdIdSignIn = 0x0100;
    public const int CmdIdSignOut = 0x0101;
    public const int CmdIdSelectProject = 0x0102;
    public const int CmdIdRefresh = 0x0103;
    public const int CmdIdShowQualorWindow = 0x0104;
    public const int CmdIdShowLocalChecks = 0x0105;
    public const int CmdIdShowOutput = 0x0106;
    public const int CmdIdOpenInQualor = 0x0107;
    public const int CmdIdOptions = 0x0108;
    public const int CmdIdViewOtherWindowsQualor = 0x0109;

    private readonly QualorPackage _package;
    private readonly IQualorExtensionService _extensionService;
    private readonly JoinableTaskFactory _taskFactory;

    private QualorCommandHandlers(
        QualorPackage package,
        IQualorExtensionService extensionService)
    {
        _package = package ?? throw new ArgumentNullException(nameof(package));
        _extensionService = extensionService ?? throw new ArgumentNullException(nameof(extensionService));
        _taskFactory = (extensionService as QualorExtensionService)?.TaskFactory
            ?? package.JoinableTaskFactory;
    }

    public static async Task<QualorCommandHandlers?> InitializeAsync(
        QualorPackage package,
        IQualorExtensionService extensionService,
        CancellationToken cancellationToken)
    {
        if (package is null)
        {
            throw new ArgumentNullException(nameof(package));
        }

        if (extensionService is null)
        {
            throw new ArgumentNullException(nameof(extensionService));
        }

        var commandService = await package.GetServiceAsync(typeof(IMenuCommandService))
            .ConfigureAwait(true) as OleMenuCommandService;
        await package.JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        if (commandService is null)
        {
            return null;
        }

        var instance = new QualorCommandHandlers(package, extensionService);
        instance.Register(commandService);
        return instance;
    }

    private void Register(OleMenuCommandService commandService)
    {
        ThreadHelper.ThrowIfNotOnUIThread();

        AddCommand(commandService, CmdIdSignIn, () => _extensionService.SignInAsync(), cmd =>
        {
            cmd.Enabled = _extensionService.ConnectionViewModel.CanSignIn;
        });

        AddCommand(commandService, CmdIdSignOut, () => _extensionService.SignOutAsync());
        AddCommand(commandService, CmdIdSelectProject, () => _extensionService.SelectProjectAsync());
        AddCommand(commandService, CmdIdRefresh, () => _extensionService.RefreshAsync());
        AddCommand(commandService, CmdIdShowQualorWindow, ShowQualorWindowAsync);
        AddCommand(commandService, CmdIdViewOtherWindowsQualor, ShowQualorWindowAsync);

        AddCommand(commandService, CmdIdShowLocalChecks, ToggleLocalChecksAsync, cmd =>
        {
            cmd.Checked = _extensionService.LocalChecksViewModel.ShowAll;
        });

        AddCommand(commandService, CmdIdShowOutput, () => _extensionService.ShowOutputAsync());
        AddCommand(commandService, CmdIdOpenInQualor, () => _extensionService.OpenInQualorAsync());
        AddCommand(commandService, CmdIdOptions, () => _extensionService.OpenSettingsAsync());
    }

    private void AddCommand(
        OleMenuCommandService commandService,
        int commandId,
        Func<Task> executeAsync,
        Action<OleMenuCommand>? beforeQueryStatus = null)
    {
        var id = new CommandID(CommandSetGuid, commandId);
        var command = new OleMenuCommand(
            (_, _) =>
            {
                _taskFactory.RunAsync(async () =>
                {
                    try
                    {
                        await executeAsync().ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // User cancelled action.
                    }
                    catch (Exception ex)
                    {
                        await _extensionService.UiActions.ShowErrorAsync(ex.Message).ConfigureAwait(false);
                    }
                }).FileAndForget($"qualor/command/0x{commandId:X}");
            },
            id);

        if (beforeQueryStatus is not null)
        {
            command.BeforeQueryStatus += (sender, _) =>
            {
                if (sender is OleMenuCommand oleCmd)
                {
                    beforeQueryStatus(oleCmd);
                }
            };
        }

        commandService.AddCommand(command);
    }

    private async Task ShowQualorWindowAsync()
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
        var window = _package.FindToolWindow(typeof(QualorToolWindow), id: 0, create: true);
        if (window?.Frame is IVsWindowFrame frame)
        {
            ErrorHandler.ThrowOnFailure(frame.Show());
        }
    }

    private async Task ToggleLocalChecksAsync()
    {
        await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
        var nextShowAll = !_extensionService.LocalChecksViewModel.ShowAll;
        _extensionService.SetShowAllLocalChecks(nextShowAll);
        if (nextShowAll)
        {
            await ShowQualorWindowAsync().ConfigureAwait(true);
        }
    }
}
