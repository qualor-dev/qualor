using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.State;

public sealed class LocalCheckRow
{
    public string Id { get; set; } = string.Empty;
    public string? Engine { get; set; }
    public string State { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string? Tooltip { get; set; }
    public string Icon { get; set; } = string.Empty;
    public string? Color { get; set; }
    public string? Command { get; set; }
    public string? CommandArgumentState { get; set; }
}

/// <summary>
/// ViewModel for the Local Checks section: hidden while all engines are healthy/idle,
/// automatically visible when any engine is skipped/blocked or <see cref="ShowAll"/> is enabled.
/// </summary>
public sealed class LocalChecksViewModel : INotifyPropertyChanged
{
    private const string Sep = " \u00B7 ";

    private static readonly IReadOnlyDictionary<string, string> EngineLabels =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["qualor"] = "Qualor security rules",
            ["quality"] = "Qualor code quality rules",
            ["sonarjs"] = "sonarjs (JavaScript, TypeScript)",
            ["gitleaks"] = "Gitleaks (secrets)",
            ["ruff"] = "Ruff (Python)",
            ["pmd"] = "PMD (Java, on save)",
            ["staticcheck"] = "staticcheck (Go, on save)",
            ["govet"] = "go vet (Go, on save)",
        };

    private QualorClientGate _gate = QualorClientGate.Starting;
    private IReadOnlyList<EngineStatus>? _engines;

    public event EventHandler? Changed;
    public event PropertyChangedEventHandler? PropertyChanged;

    public bool ShowAll { get; private set; }
    public bool IsVisible { get; private set; }
    public IReadOnlyList<LocalCheckRow> Rows { get; private set; } = Array.Empty<LocalCheckRow>();

    public static string GetEngineLabel(string engineId) =>
        EngineLabels.TryGetValue(engineId, out var label) ? label : engineId;

    public void SetShowAll(bool showAll)
    {
        if (ShowAll == showAll)
        {
            return;
        }

        ShowAll = showAll;
        Recompute();
    }

    public void Update(QualorClientGate gate, IReadOnlyList<EngineStatus>? engines)
    {
        _gate = gate;
        _engines = engines;
        Recompute();
    }

    public static (IReadOnlyList<LocalCheckRow> Rows, bool IsVisible) Compute(
        QualorClientGate gate,
        IReadOnlyList<EngineStatus>? engines,
        bool showAll)
    {
        if (showAll)
        {
            return (BuildAllRows(gate, engines), true);
        }

        if (gate == QualorClientGate.Stopped ||
            gate == QualorClientGate.Unavailable ||
            gate == QualorClientGate.RuntimeDownloadFailed)
        {
            return (BuildAllRows(gate, engines: null), true);
        }

        if (gate == QualorClientGate.Starting ||
            gate == QualorClientGate.DownloadingRuntime ||
            engines is null)
        {
            return (Array.Empty<LocalCheckRow>(), false);
        }

        var problemRows = new List<LocalCheckRow>();
        foreach (var status in engines)
        {
            if (string.Equals(status.State, "skipped", StringComparison.Ordinal) ||
                string.Equals(status.State, "blocked", StringComparison.Ordinal))
            {
                problemRows.Add(BuildEngineRow(status));
            }
        }

        return (problemRows, problemRows.Count > 0);
    }

    private void Recompute()
    {
        var (rows, isVisible) = Compute(_gate, _engines, ShowAll);
        Rows = rows;
        IsVisible = isVisible;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private static IReadOnlyList<LocalCheckRow> BuildAllRows(
        QualorClientGate gate,
        IReadOnlyList<EngineStatus>? engines)
    {
        if (gate == QualorClientGate.Starting || gate == QualorClientGate.DownloadingRuntime)
        {
            return new[]
            {
                new LocalCheckRow
                {
                    Id = "engines.starting",
                    State = "starting",
                    Label = "Qualor is starting\u2026",
                    Icon = "loading~spin",
                },
            };
        }

        if (gate == QualorClientGate.Stopped ||
            gate == QualorClientGate.Unavailable ||
            gate == QualorClientGate.RuntimeDownloadFailed)
        {
            return new[]
            {
                new LocalCheckRow
                {
                    Id = "engines.stopped",
                    State = "stopped",
                    Label = "Qualor's analysis is not running.",
                    Icon = "circle-slash",
                    Command = "qualor.showOutput",
                },
            };
        }

        if (engines is null)
        {
            return new[]
            {
                new LocalCheckRow
                {
                    Id = "engines.empty",
                    State = "empty",
                    Label = "Local checks start with the first file you open.",
                    Icon = "info",
                },
            };
        }

        var rows = new List<LocalCheckRow>(engines.Count);
        foreach (var status in engines)
        {
            rows.Add(BuildEngineRow(status));
        }

        return rows;
    }

    private static LocalCheckRow BuildEngineRow(EngineStatus status)
    {
        var label = GetEngineLabel(status.Engine);
        var id = $"engine.{status.Engine}";

        switch (status.State)
        {
            case "ran":
                var parts = new List<string>(2);
                if (status.LastFile is not null)
                {
                    parts.Add(status.LastFile);
                }

                if (status.DurationMs.HasValue)
                {
                    parts.Add($"{status.DurationMs.Value.ToString("0.##", CultureInfo.InvariantCulture)} ms");
                }

                return new LocalCheckRow
                {
                    Id = id,
                    Engine = status.Engine,
                    State = status.State,
                    Label = label,
                    Description = string.Join(Sep, parts),
                    Icon = "pass",
                    Color = "passed",
                };

            case "idle":
                return new LocalCheckRow
                {
                    Id = id,
                    Engine = status.Engine,
                    State = status.State,
                    Label = label,
                    Description = "not used yet",
                    Tooltip = "No file of its languages has been opened yet.",
                    Icon = "circle-outline",
                };

            case "off":
                return new LocalCheckRow
                {
                    Id = id,
                    Engine = status.Engine,
                    State = status.State,
                    Label = label,
                    Description = "off in settings",
                    Icon = "circle-slash",
                    Command = "qualor.engine.open",
                    CommandArgumentState = "off",
                };

            case "skipped":
                return new LocalCheckRow
                {
                    Id = id,
                    Engine = status.Engine,
                    State = status.State,
                    Label = label,
                    Description = status.Reason ?? string.Empty,
                    Tooltip = status.Reason,
                    Icon = "warning",
                    Color = "warning",
                    Command = "qualor.engine.open",
                    CommandArgumentState = "skipped",
                };

            case "blocked":
            default:
                return new LocalCheckRow
                {
                    Id = id,
                    Engine = status.Engine,
                    State = status.State,
                    Label = label,
                    Description = status.Reason ?? string.Empty,
                    Tooltip = status.Reason,
                    Icon = "error",
                    Color = "failed",
                    Command = "qualor.engine.open",
                    CommandArgumentState = "blocked",
                };
        }
    }
}
