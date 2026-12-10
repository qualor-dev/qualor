using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.ComponentModelHost;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Qualor.VisualStudio.Commands;
using Qualor.VisualStudio.Core.Settings;
using Qualor.VisualStudio.Services;
using Qualor.VisualStudio.UI;
using Task = System.Threading.Tasks.Task;

namespace Qualor.VisualStudio;

/// <summary>
/// Visual Studio async package host for Qualor. Autoloads when a solution or folder opens
/// and wires Options storage, menu commands, tool windows, and UI actions to <see cref="IQualorExtensionService"/>.
/// </summary>
[PackageRegistration(UseManagedResourcesOnly = true, AllowsBackgroundLoading = true)]
[Guid(PackageGuidString)]
[ProvideBindingPath]
[ProvideMenuResource("Menus.ctmenu", 1)]
[ProvideToolWindow(typeof(QualorToolWindow))]
[ProvideToolWindow(typeof(MarkdownDetailWindow), Transient = true)]
[ProvideAutoLoad(UIContextGuids80.SolutionExists, PackageAutoLoadFlags.BackgroundLoad)]
[ProvideAutoLoad(VSConstants.UICONTEXT.FolderOpened_string, PackageAutoLoadFlags.BackgroundLoad)]
[ProvideOptionPage(typeof(QualorOptionsPage), "Qualor", "General", 0, 0, true)]
public sealed class QualorPackage : AsyncPackage
{
    public const string PackageGuidString = "8C3F19B2-4F57-46D0-9E2E-1A7B5C3D4E9F";
    public static readonly Guid PackageGuid = new(PackageGuidString);

    private QualorOptionsPage? _optionsPage;
    private QualorExtensionService? _extensionService;
    private QualorCommandHandlers? _commandHandlers;

    internal QualorUserSettings GetCurrentUserSettings()
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        _optionsPage ??= GetDialogPage(typeof(QualorOptionsPage)) as QualorOptionsPage;
        return _optionsPage?.ToUserSettings() ?? new QualorUserSettings();
    }

    internal void SaveServerUrlOnUiThread(string? serverUrl)
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        _optionsPage ??= GetDialogPage(typeof(QualorOptionsPage)) as QualorOptionsPage;
        _optionsPage?.ApplyServerUrl(serverUrl);
    }

    protected override async Task InitializeAsync(CancellationToken cancellationToken, IProgress<ServiceProgressData> progress)
    {
        await base.InitializeAsync(cancellationToken, progress);
        await JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);

        _optionsPage = GetDialogPage(typeof(QualorOptionsPage)) as QualorOptionsPage;
        var initialSettings = _optionsPage?.ToUserSettings() ?? new QualorUserSettings();

        if (await GetServiceAsync(typeof(SComponentModel)) is IComponentModel componentModel)
        {
            var service = componentModel.GetService<IQualorExtensionService>();
            if (service is not null)
            {
                service.SetUiActions(new QualorUiActions(this, service));
                _commandHandlers ??= await QualorCommandHandlers
                    .InitializeAsync(this, service, cancellationToken)
                    .ConfigureAwait(true);
            }

            if (service is QualorExtensionService concrete)
            {
                _extensionService = concrete;
                concrete.AttachPackage(initialSettings, SaveServerUrlOnUiThread, ShowOptionPage);

                if (_optionsPage is not null)
                {
                    _optionsPage.SettingsApplied += OnOptionsApplied;
                }

                concrete.TaskFactory
                    .RunAsync(() => concrete.EnsureInitializedAsync(CancellationToken.None))
                    .FileAndForget("qualor/package/init");
            }
            else
            {
                if (_optionsPage is not null)
                {
                    _optionsPage.SettingsApplied += OnOptionsApplied;
                }

                if (service is not null)
                {
                    await service.EnsureInitializedAsync(cancellationToken);
                }
            }
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && _optionsPage is not null)
        {
            _optionsPage.SettingsApplied -= OnOptionsApplied;
            _optionsPage = null;
        }

        base.Dispose(disposing);
    }

    private void OnOptionsApplied(object? sender, QualorUserSettings settings)
    {
        _extensionService?.UpdateUserSettings(settings);
    }
}
