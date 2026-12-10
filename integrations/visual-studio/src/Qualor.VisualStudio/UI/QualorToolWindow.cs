using System;
using System.Runtime.InteropServices;
using Microsoft.VisualStudio.ComponentModelHost;
using Microsoft.VisualStudio.Shell;
using Qualor.VisualStudio.Services;

namespace Qualor.VisualStudio.UI;

/// <summary>
/// Dockable Visual Studio tool window hosting Connection status, Branch Issues, and Local Checks.
/// </summary>
[Guid(WindowGuidString)]
public sealed class QualorToolWindow : ToolWindowPane
{
    public const string WindowGuidString = "4F6E2A19-7B8C-4E12-A345-9D1C8E7F6A20";

    private readonly QualorToolWindowControl _control;

    public QualorToolWindow()
        : base(null)
    {
        Caption = "Qualor";
        _control = new QualorToolWindowControl();
        Content = _control;
    }

    protected override void Initialize()
    {
        base.Initialize();

        IQualorExtensionService? service = null;
        if (GetService(typeof(SComponentModel)) is IComponentModel componentModel)
        {
            service = componentModel.GetService<IQualorExtensionService>();
        }

        _control.Attach(this, service);
    }
}
