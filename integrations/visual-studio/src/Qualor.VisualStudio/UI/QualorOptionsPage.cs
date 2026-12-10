using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.VisualStudio.ComponentModelHost;
using Microsoft.VisualStudio.Shell;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Settings;
using Qualor.VisualStudio.Services;

namespace Qualor.VisualStudio.UI;

/// <summary>
/// Visual Studio <c>Tools -&gt; Options -&gt; Qualor -&gt; General</c> configuration page.
/// </summary>
[ComVisible(true)]
[Guid("27E5D48A-1F92-4889-AE32-F2D6C3E189B0")]
public sealed class QualorOptionsPage : DialogPage
{
    public event EventHandler<QualorUserSettings>? SettingsApplied;

    [Category("Server")]
    [DisplayName("Server URL")]
    [Description("Address of your Qualor server (https:// or loopback http://). Leave empty for local-only checks.")]
    public string ServerUrl { get; set; } = string.Empty;

    [Category("Server")]
    [DisplayName("CA Certificate File")]
    [Description("Optional path to a PEM CA root certificate bundle for a self-hosted Qualor server.")]
    public string CaFile { get; set; } = string.Empty;

    [Category("Runtime & Overrides")]
    [DisplayName("Runtime Path")]
    [Description("Optional offline directory containing node.exe, engines/, and rules/ (skips automatic runtime download).")]
    public string RuntimePath { get; set; } = string.Empty;

    [Category("Runtime & Overrides")]
    [DisplayName("Node Path")]
    [Description("Optional absolute path to node.exe outside the open workspace.")]
    public string NodePath { get; set; } = string.Empty;

    [Category("Runtime & Overrides")]
    [DisplayName("CLI Path")]
    [Description("Optional absolute path to a Qualor CLI executable outside the open workspace (must match extension major.minor version).")]
    public string CliPath { get; set; } = string.Empty;

    [Category("Runtime & Overrides")]
    [DisplayName("Engines Path")]
    [Description("Optional absolute path to a Qualor engines directory outside the open workspace.")]
    public string EnginesPath { get; set; } = string.Empty;

    [Category("Local Analysis")]
    [DisplayName("Security Rules While Typing")]
    [Description("Run Qualor security rules on every edit instead of only on open and save.")]
    [DefaultValue(false)]
    public bool SecurityRulesWhileTyping { get; set; }

    [Category("Local Analysis")]
    [DisplayName("Qualor Security Rules")]
    [Description("Enable Qualor security rules (OpenGrep) locally.")]
    [DefaultValue(true)]
    public bool Qualor { get; set; } = true;

    [Category("Local Analysis")]
    [DisplayName("Qualor Code Quality Rules")]
    [Description("Enable Qualor code quality rules (ast-grep) locally.")]
    [DefaultValue(true)]
    public bool Quality { get; set; } = true;

    [Category("Local Analysis")]
    [DisplayName("SonarJS (JavaScript / TypeScript)")]
    [Description("Enable SonarJS rules locally for JavaScript and TypeScript files.")]
    [DefaultValue(true)]
    public bool Sonarjs { get; set; } = true;

    [Category("Local Analysis")]
    [DisplayName("Gitleaks (Secrets)")]
    [Description("Enable Gitleaks secret detection locally.")]
    [DefaultValue(true)]
    public bool Gitleaks { get; set; } = true;

    [Category("Local Analysis")]
    [DisplayName("Ruff (Python)")]
    [Description("Enable Ruff analysis locally for Python files.")]
    [DefaultValue(true)]
    public bool Ruff { get; set; } = true;

    [Category("Local Analysis")]
    [DisplayName("PMD (Java, on save)")]
    [Description("Enable PMD analysis for Java files on open and save.")]
    [DefaultValue(true)]
    public bool Pmd { get; set; } = true;

    [Category("Local Analysis")]
    [DisplayName("staticcheck (Go, on save)")]
    [Description("Enable staticcheck analysis for Go files on open and save.")]
    [DefaultValue(true)]
    public bool Staticcheck { get; set; } = true;

    [Category("Local Analysis")]
    [DisplayName("go vet (Go, on save)")]
    [Description("Enable go vet analysis for Go files on open and save.")]
    [DefaultValue(true)]
    public bool Govet { get; set; } = true;

    public QualorUserSettings ToUserSettings() => new()
    {
        ServerUrl = NormalizeOptional(ServerUrl),
        CaFile = NormalizeOptional(CaFile),
        RuntimePath = NormalizeOptional(RuntimePath),
        NodePath = NormalizeOptional(NodePath),
        CliPath = NormalizeOptional(CliPath),
        EnginesPath = NormalizeOptional(EnginesPath),
        SecurityRulesWhileTyping = SecurityRulesWhileTyping,
        LocalAnalysis = new LocalAnalysisSettings
        {
            Qualor = Qualor,
            Quality = Quality,
            Sonarjs = Sonarjs,
            Gitleaks = Gitleaks,
            Ruff = Ruff,
            Pmd = Pmd,
            Staticcheck = Staticcheck,
            Govet = Govet,
        },
    };

    public void ApplyServerUrl(string? serverUrl)
    {
        ThreadHelper.ThrowIfNotOnUIThread();
        ServerUrl = serverUrl ?? string.Empty;
        SaveSettingsToStorage();
        NotifyApplied();
    }

    protected override void OnApply(PageApplyEventArgs e)
    {
        base.OnApply(e);
        if (e.ApplyBehavior == ApplyKind.Apply)
        {
            NotifyApplied();
        }
    }

    private void NotifyApplied()
    {
        var snapshot = ToUserSettings();
        if (SettingsApplied is { } handler)
        {
            handler(this, snapshot);
            return;
        }

        try
        {
            if (GetService(typeof(SComponentModel)) is IComponentModel componentModel)
            {
                componentModel.GetService<IQualorExtensionService>()?.UpdateUserSettings(snapshot);
            }
        }
        catch
        {
            // Ignore if component model is unavailable outside VS host.
        }
    }

    private static string? NormalizeOptional(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value!.Trim();
}
