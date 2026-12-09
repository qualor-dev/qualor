using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.Settings;

public sealed class QualorUserSettings
{
    public string? ServerUrl { get; set; }
    public string? CaFile { get; set; }
    public string? RuntimePath { get; set; }
    public string? NodePath { get; set; }
    public string? CliPath { get; set; }
    public string? EnginesPath { get; set; }
    public bool SecurityRulesWhileTyping { get; set; }
    public LocalAnalysisSettings LocalAnalysis { get; set; } = new();
}

public sealed class WorkspaceSettings
{
    public string? ServerUrl { get; set; }
    public string? ProjectKey { get; set; }
}

public enum EffectiveServerSource
{
    None,
    User,
    Workspace,
}

public sealed class EffectiveServer
{
    private EffectiveServer()
    {
    }

    public bool IsReady { get; private set; }
    public bool NeedsConfirmation { get; private set; }
    public EffectiveServerSource Source { get; private set; }
    public string? Url { get; private set; }
    public string? Origin { get; private set; }
    public string? Problem { get; private set; }

    public static EffectiveServer None() => new()
    {
        IsReady = false,
        NeedsConfirmation = false,
        Source = EffectiveServerSource.None,
    };

    public static EffectiveServer Invalid(string problem) => new()
    {
        IsReady = false,
        NeedsConfirmation = false,
        Source = EffectiveServerSource.None,
        Problem = problem,
    };

    public static EffectiveServer Ready(string url, string origin, EffectiveServerSource source) => new()
    {
        IsReady = true,
        NeedsConfirmation = false,
        Source = source,
        Url = url,
        Origin = origin,
    };

    public static EffectiveServer ConfirmationRequired(string origin, string url) => new()
    {
        IsReady = false,
        NeedsConfirmation = true,
        Source = EffectiveServerSource.Workspace,
        Origin = origin,
        Url = url,
    };
}
