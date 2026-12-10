using System;
using System.Collections.Generic;
using System.ComponentModel;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Runtime;

namespace Qualor.VisualStudio.Core.State;

public enum ConnectionWelcomeKind
{
    None = 0,
    DownloadingRuntime,
    RuntimeDownloadFailed,
    SignIn,
    Trust,
    Confirm,
    NoFolder,
    Starting,
    Unavailable,
}

public sealed class ConnectionRow
{
    public string Id { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string? Tooltip { get; set; }
    public string Icon { get; set; } = string.Empty;
    public string? Color { get; set; }
    public string? Command { get; set; }
    public IReadOnlyList<ConnectionRow> Children { get; set; } = Array.Empty<ConnectionRow>();
}

public sealed class OpenTargetResult
{
    private OpenTargetResult(string? url, string? infoMessage)
    {
        Url = url;
        InfoMessage = infoMessage;
    }

    public string? Url { get; }
    public string? InfoMessage { get; }
    public bool HasUrl => Url is not null;

    public static OpenTargetResult FromUrl(string url) => new(url, null);
    public static OpenTargetResult FromInfo(string message) => new(null, message);
}

/// <summary>
/// ViewModel for the Connection section of the Qualor Tool Window.
/// </summary>
public sealed class ConnectionViewModel : INotifyPropertyChanged
{
    private const string Sep = " \u00B7 ";
    private const string SignInFirstMessage = "Sign in to a Qualor server first.";
    private const string NoAnalysisMessage = "No analysis of this branch yet.";

    private QualorClientGate _gate = QualorClientGate.Starting;
    private QualorBinding? _binding;

    public event EventHandler? Changed;
    public event PropertyChangedEventHandler? PropertyChanged;

    public ConnectionWelcomeKind Welcome { get; private set; } = ConnectionWelcomeKind.Starting;
    public bool IsBound { get; private set; }
    public bool IsUnboundProject { get; private set; }
    public IReadOnlyList<ConnectionRow> Rows { get; private set; } = Array.Empty<ConnectionRow>();
    public string? ServerDisplay { get; private set; }
    public string? ServerUrl { get; private set; }
    public string? ProjectDisplay { get; private set; }
    public string? BranchDisplay { get; private set; }
    public bool IsMainFallback { get; private set; }
    public string? LastAnalysisDisplay { get; private set; }
    public string? GateStatus { get; private set; }
    public string? GateStatusLabel { get; private set; }
    public IReadOnlyList<string> FailedConditions { get; private set; } = Array.Empty<string>();
    public string? Message { get; private set; }
    public bool ShowRuntimeBanner { get; private set; }
    public string? RuntimeBannerText { get; private set; }
    public double? RuntimeDownloadPercent { get; private set; }
    public bool CanRetryRuntimeDownload { get; private set; }
    public bool ShowSignInButton { get; private set; } = true;
    public bool CanSignIn { get; private set; }
    public bool CanRefresh { get; private set; }
    public bool CanOpenInQualor { get; private set; }
    public bool CanSelectProject { get; private set; }

    public void Update(
        QualorClientGate gate,
        QualorBinding? binding,
        string? serverHost = null,
        RuntimeDownloadProgress? runtimeProgress = null,
        string? runtimeError = null,
        string? stopReason = null,
        Func<string, string>? formatDate = null)
    {
        _gate = gate;
        _binding = binding;

        var host = !string.IsNullOrWhiteSpace(serverHost)
            ? serverHost!.Trim()
            : (StatusBarModel.ExtractHost(binding?.ServerUrl) ?? string.Empty);

        Welcome = ComputeWelcome(gate, binding);
        IsBound = gate == QualorClientGate.None &&
                  binding is not null &&
                  (string.Equals(binding.State, "connected", StringComparison.Ordinal) ||
                   string.Equals(binding.State, "limited", StringComparison.Ordinal));
        IsUnboundProject = gate == QualorClientGate.None &&
                           binding is not null &&
                           string.Equals(binding.State, "error", StringComparison.Ordinal) &&
                           binding.Project is null &&
                           StatusBarModel.IsNoProjectMessage(binding.Message);

        UpdateRuntimeBanner(gate, runtimeProgress, runtimeError, stopReason);

        if (gate != QualorClientGate.None || binding is null)
        {
            Rows = Array.Empty<ConnectionRow>();
            ServerDisplay = null;
            ServerUrl = binding?.ServerUrl;
            ProjectDisplay = null;
            BranchDisplay = null;
            IsMainFallback = false;
            LastAnalysisDisplay = null;
            GateStatus = null;
            GateStatusLabel = null;
            FailedConditions = Array.Empty<string>();
            Message = null;
        }
        else
        {
            var formatter = formatDate ?? (iso => StatusBarModel.FormatAnalysisTimestamp(iso) ?? iso);
            Rows = BuildRows(binding, host, formatter);
            ServerUrl = binding.ServerUrl;

            var serverParts = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(host))
            {
                serverParts.Add(host);
            }

            if (!string.IsNullOrWhiteSpace(binding.ServerVersion))
            {
                serverParts.Add(binding.ServerVersion!);
            }

            ServerDisplay = serverParts.Count > 0 ? string.Join(Sep, serverParts) : null;
            ProjectDisplay = IsUnboundProject
                ? "None (local checks only)"
                : (binding.Project is not null
                    ? $"{binding.Project.Name} ({binding.Project.Key})"
                    : null);
            BranchDisplay = binding.Branch is not null ? FormatBranchLabel(binding.Branch) : null;
            IsMainFallback = string.Equals(binding.Branch?.Source, "mainFallback", StringComparison.Ordinal);
            LastAnalysisDisplay = binding.LastAnalysisAt is not null ? formatter(binding.LastAnalysisAt) : null;
            GateStatus = binding.Gate?.Status;
            GateStatusLabel = FormatGateLabel(binding.Gate?.Status);
            FailedConditions = binding.Gate is not null &&
                               string.Equals(binding.Gate.Status, "failed", StringComparison.Ordinal)
                ? binding.Gate.Failed.ToArray()
                : Array.Empty<string>();
            Message = IsUnboundProject || string.IsNullOrWhiteSpace(binding.Message) ? null : binding.Message;
        }

        CanRetryRuntimeDownload = gate == QualorClientGate.RuntimeDownloadFailed;
        ShowSignInButton = !IsBound && !IsUnboundProject;
        CanSignIn = gate != QualorClientGate.NoFolder &&
                    gate != QualorClientGate.DownloadingRuntime &&
                    gate != QualorClientGate.RuntimeDownloadFailed;
        CanRefresh = gate == QualorClientGate.None || gate == QualorClientGate.Stopped;
        CanOpenInQualor = IsBound &&
                          !string.IsNullOrWhiteSpace(binding?.ServerUrl) &&
                          binding?.Project is not null &&
                          binding.Branch is not null;
        CanSelectProject = IsBound ||
                           (gate == QualorClientGate.None &&
                            string.Equals(binding?.State, "error", StringComparison.Ordinal));

        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public OpenTargetResult GetOpenInQualorTarget(bool issues = false) =>
        ComputeOpenInQualorTarget(_gate, _binding, issues);

    public static OpenTargetResult ComputeOpenInQualorTarget(
        QualorClientGate gate,
        QualorBinding? binding,
        bool issues = false)
    {
        var bound = gate == QualorClientGate.None &&
                    binding is not null &&
                    (string.Equals(binding.State, "connected", StringComparison.Ordinal) ||
                     string.Equals(binding.State, "limited", StringComparison.Ordinal));

        if (!bound || binding is null)
        {
            return OpenTargetResult.FromInfo(SignInFirstMessage);
        }

        if (string.IsNullOrWhiteSpace(binding.ServerUrl) || binding.Project is null || binding.Branch is null)
        {
            return OpenTargetResult.FromInfo(NoAnalysisMessage);
        }

        var baseUrl = binding.ServerUrl!.TrimEnd('/');
        var projectId = Uri.EscapeDataString(binding.Project.Id);
        var branchId = Uri.EscapeDataString(binding.Branch.Id);
        var url = issues
            ? $"{baseUrl}/projects/{projectId}/issues?branch={branchId}"
            : $"{baseUrl}/projects/{projectId}?branch={branchId}";

        return OpenTargetResult.FromUrl(url);
    }

    private void UpdateRuntimeBanner(
        QualorClientGate gate,
        RuntimeDownloadProgress? progress,
        string? runtimeError,
        string? stopReason)
    {
        if (gate == QualorClientGate.DownloadingRuntime)
        {
            ShowRuntimeBanner = true;
            if (progress?.TotalBytes is > 0)
            {
                var pct = Math.Min(100d, Math.Max(0d, progress.BytesReceived * 100d / progress.TotalBytes.Value));
                RuntimeDownloadPercent = progress.Stage == RuntimeDownloadStage.Checking ? (double?)null : pct;
                RuntimeBannerText = progress.Stage switch
                {
                    RuntimeDownloadStage.Checking => "Checking Qualor runtime\u2026",
                    RuntimeDownloadStage.Verifying => "Verifying Qualor runtime checksum\u2026",
                    RuntimeDownloadStage.Extracting => "Extracting Qualor runtime\u2026",
                    RuntimeDownloadStage.Ready => "Starting Qualor\u2026",
                    _ => $"Downloading Qualor runtime ({pct:0}%) \u2026",
                };
            }
            else
            {
                RuntimeDownloadPercent = null;
                RuntimeBannerText = progress?.Stage switch
                {
                    RuntimeDownloadStage.Checking => "Checking Qualor runtime\u2026",
                    RuntimeDownloadStage.Verifying => "Verifying Qualor runtime checksum\u2026",
                    RuntimeDownloadStage.Extracting => "Extracting Qualor runtime\u2026",
                    RuntimeDownloadStage.Ready => "Starting Qualor\u2026",
                    _ => "Downloading Qualor runtime\u2026",
                };
            }

            return;
        }

        if (gate == QualorClientGate.RuntimeDownloadFailed)
        {
            ShowRuntimeBanner = true;
            RuntimeDownloadPercent = null;
            RuntimeBannerText = string.IsNullOrWhiteSpace(runtimeError)
                ? "Qualor runtime download failed. Click Retry to try again."
                : runtimeError;
            return;
        }

        ShowRuntimeBanner = false;
        RuntimeDownloadPercent = null;
        RuntimeBannerText = !string.IsNullOrWhiteSpace(stopReason) &&
                            (gate == QualorClientGate.Stopped || gate == QualorClientGate.Unavailable)
            ? stopReason
            : null;
    }

    private static ConnectionWelcomeKind ComputeWelcome(QualorClientGate gate, QualorBinding? binding)
    {
        switch (gate)
        {
            case QualorClientGate.DownloadingRuntime:
                return ConnectionWelcomeKind.DownloadingRuntime;
            case QualorClientGate.RuntimeDownloadFailed:
                return ConnectionWelcomeKind.RuntimeDownloadFailed;
            case QualorClientGate.Untrusted:
                return ConnectionWelcomeKind.Trust;
            case QualorClientGate.Unconfirmed:
                return ConnectionWelcomeKind.Confirm;
            case QualorClientGate.NoFolder:
                return ConnectionWelcomeKind.NoFolder;
            case QualorClientGate.Starting:
                return ConnectionWelcomeKind.Starting;
            case QualorClientGate.Unavailable:
            case QualorClientGate.Stopped:
                return ConnectionWelcomeKind.Unavailable;
            default:
                break;
        }

        if (binding is not null &&
            (string.Equals(binding.State, "local", StringComparison.Ordinal) ||
             string.Equals(binding.State, "signedOut", StringComparison.Ordinal)))
        {
            return ConnectionWelcomeKind.SignIn;
        }

        return ConnectionWelcomeKind.None;
    }

    private static IReadOnlyList<ConnectionRow> BuildRows(
        QualorBinding binding,
        string host,
        Func<string, string> formatDate)
    {
        var rows = new List<ConnectionRow>();
        var isConnectedOrLimited =
            string.Equals(binding.State, "connected", StringComparison.Ordinal) ||
            string.Equals(binding.State, "limited", StringComparison.Ordinal);

        if (isConnectedOrLimited)
        {
            var serverParts = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(host))
            {
                serverParts.Add(host);
            }

            if (!string.IsNullOrWhiteSpace(binding.ServerVersion))
            {
                serverParts.Add(binding.ServerVersion!);
            }

            rows.Add(new ConnectionRow
            {
                Id = "connection.server",
                Label = "Server",
                Description = string.Join(Sep, serverParts),
                Icon = "server",
            });

            if (binding.Project is not null)
            {
                rows.Add(new ConnectionRow
                {
                    Id = "connection.project",
                    Label = "Project",
                    Description = $"{binding.Project.Name} ({binding.Project.Key})",
                    Icon = "repo",
                    Command = "qualor.selectProject",
                });
            }

            if (binding.Branch is not null)
            {
                rows.Add(new ConnectionRow
                {
                    Id = "connection.branch",
                    Label = "Branch",
                    Description = FormatBranchLabel(binding.Branch),
                    Icon = "git-branch",
                });
            }

            if (binding.LastAnalysisAt is not null)
            {
                rows.Add(new ConnectionRow
                {
                    Id = "connection.analysis",
                    Label = "Last analysis",
                    Description = formatDate(binding.LastAnalysisAt),
                    Icon = "history",
                });
            }

            if (binding.Gate is not null)
            {
                rows.Add(BuildGateRow(binding.Gate));
            }
        }

        var message = binding.Message ?? string.Empty;
        var isError = string.Equals(binding.State, "error", StringComparison.Ordinal);
        var isUnboundProject = isError && binding.Project is null && StatusBarModel.IsNoProjectMessage(message);

        if (isUnboundProject)
        {
            var serverParts = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(host))
            {
                serverParts.Add(host);
            }

            if (!string.IsNullOrWhiteSpace(binding.ServerVersion))
            {
                serverParts.Add(binding.ServerVersion!);
            }

            if (serverParts.Count > 0)
            {
                rows.Add(new ConnectionRow
                {
                    Id = "connection.server",
                    Label = "Server",
                    Description = string.Join(Sep, serverParts),
                    Icon = "server",
                });
            }

            rows.Add(new ConnectionRow
            {
                Id = "connection.project",
                Label = "Project",
                Description = "None (local checks only)",
                Icon = "repo",
                Command = "qualor.selectProject",
            });

            return rows;
        }

        if (!string.IsNullOrEmpty(message) && (rows.Count > 0 || isError))
        {
            rows.Add(new ConnectionRow
            {
                Id = "connection.message",
                Label = message,
                Icon = isError ? "warning" : "info",
            });
        }

        if (isError && binding.Project is null)
        {
            rows.Add(new ConnectionRow
            {
                Id = "connection.output",
                Label = "Show Output",
                Icon = "output",
                Command = "qualor.showOutput",
            });
        }

        return rows;
    }

    private static ConnectionRow BuildGateRow(GateStatus gate)
    {
        switch (gate.Status)
        {
            case "failed":
                var children = new List<ConnectionRow>(gate.Failed.Count);
                for (var i = 0; i < gate.Failed.Count; i++)
                {
                    children.Add(new ConnectionRow
                    {
                        Id = $"connection.gate.{i}",
                        Label = gate.Failed[i],
                        Icon = "close",
                        Color = "failed",
                    });
                }

                return new ConnectionRow
                {
                    Id = "connection.gate",
                    Label = "Quality gate",
                    Description = "Failed",
                    Icon = "error",
                    Color = "failed",
                    Children = children,
                };

            case "passed":
                return new ConnectionRow
                {
                    Id = "connection.gate",
                    Label = "Quality gate",
                    Description = "Passed",
                    Icon = "pass",
                    Color = "passed",
                };

            case "error":
                return new ConnectionRow
                {
                    Id = "connection.gate",
                    Label = "Quality gate",
                    Description = "Error",
                    Tooltip = "The quality gate could not be evaluated.",
                    Icon = "warning",
                    Color = "warning",
                };

            default:
                return new ConnectionRow
                {
                    Id = "connection.gate",
                    Label = "Quality gate",
                    Description = "No quality gate",
                    Icon = "circle-outline",
                };
        }
    }

    private static string FormatBranchLabel(BranchRef branch) => branch.Source switch
    {
        "mergeRequest" => $"{branch.Name}{Sep}merge request",
        "mainFallback" => $"{branch.Name}{Sep}showing main",
        _ => branch.Name,
    };

    private static string? FormatGateLabel(string? status) => status switch
    {
        "failed" => "Failed",
        "passed" => "Passed",
        "error" => "Error",
        "none" => "No quality gate",
        _ => null,
    };
}
