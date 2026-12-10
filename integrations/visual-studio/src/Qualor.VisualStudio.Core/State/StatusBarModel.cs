using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Runtime;

namespace Qualor.VisualStudio.Core.State;

public enum QualorClientGate
{
    None = 0,
    DownloadingRuntime,
    RuntimeDownloadFailed,
    Unavailable,
    Starting,
    Stopped,
    Untrusted,
    Unconfirmed,
    NoFolder,
}

public enum StatusBarIcon
{
    Loading,
    Downloading,
    Check,
    Warning,
    Error,
    CircleOutline,
    CircleSlash,
    Account,
    Shield,
}

public sealed class StatusBarInput
{
    public QualorClientGate Gate { get; set; }
    public QualorBinding? Binding { get; set; }
    public string? StopReason { get; set; }
    public string? ServerHost { get; set; }
    public RuntimeDownloadProgress? RuntimeProgress { get; set; }
    public string? RuntimeError { get; set; }
}

public sealed class StatusBarSnapshot
{
    public StatusBarSnapshot(string text, string tooltip, string? command, StatusBarIcon icon)
    {
        Text = text;
        Tooltip = tooltip;
        Command = command;
        Icon = icon;
    }

    public string Text { get; }
    public string Tooltip { get; }
    public string? Command { get; }
    public StatusBarIcon Icon { get; }
}

/// <summary>
/// Computes and tracks the Visual Studio status bar state for Qualor.
/// </summary>
public sealed class StatusBarModel : INotifyPropertyChanged
{
    private const string LimitedMessage = "Connected mode is limited until the server is upgraded.";
    private const string UnreachableMessage = "Qualor could not reach the server.";
    private static readonly Regex NoProjectPattern = new(@"^No project on .+ is bound to this folder$", RegexOptions.Compiled);

    private StatusBarSnapshot _current = Compute(new StatusBarInput { Gate = QualorClientGate.Starting });

    public event EventHandler? Changed;
    public event PropertyChangedEventHandler? PropertyChanged;

    public StatusBarSnapshot Current => _current;

    public static bool IsNoProjectMessage(string? message) =>
        !string.IsNullOrWhiteSpace(message) && NoProjectPattern.IsMatch(message!);

    public StatusBarSnapshot Update(StatusBarInput input)
    {
        if (input is null)
        {
            throw new ArgumentNullException(nameof(input));
        }

        _current = Compute(input);
        OnPropertyChanged(nameof(Current));
        Changed?.Invoke(this, EventArgs.Empty);
        return _current;
    }

    public static StatusBarSnapshot Compute(StatusBarInput input)
    {
        if (input is null)
        {
            throw new ArgumentNullException(nameof(input));
        }

        var host = !string.IsNullOrWhiteSpace(input.ServerHost)
            ? input.ServerHost!.Trim()
            : (ExtractHost(input.Binding?.ServerUrl) ?? string.Empty);

        switch (input.Gate)
        {
            case QualorClientGate.DownloadingRuntime:
                return ComputeDownloadingRuntime(input.RuntimeProgress);

            case QualorClientGate.RuntimeDownloadFailed:
                return new StatusBarSnapshot(
                    text: "Qualor: runtime setup failed",
                    tooltip: string.IsNullOrWhiteSpace(input.RuntimeError)
                        ? "Failed to download Qualor runtime. Click to retry."
                        : input.RuntimeError!,
                    command: "qualor.retryRuntime",
                    icon: StatusBarIcon.Error);

            case QualorClientGate.Unavailable:
                return new StatusBarSnapshot(
                    text: "Qualor",
                    tooltip: input.StopReason ?? "Qualor's analysis is not available.",
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.CircleSlash);

            case QualorClientGate.Starting:
                return new StatusBarSnapshot(
                    text: "Qualor",
                    tooltip: "Starting Qualor\u2026",
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.Loading);

            case QualorClientGate.Stopped:
                return new StatusBarSnapshot(
                    text: "Qualor",
                    tooltip: $"{input.StopReason ?? "Qualor's analysis stopped."} Click to restart it.",
                    command: "qualor.refresh",
                    icon: StatusBarIcon.Error);

            case QualorClientGate.Untrusted:
                return new StatusBarSnapshot(
                    text: "Qualor: local only",
                    tooltip: "Qualor connects to your server after you trust this workspace.",
                    command: null,
                    icon: StatusBarIcon.Shield);

            case QualorClientGate.Unconfirmed:
                return new StatusBarSnapshot(
                    text: "Qualor: confirm server",
                    tooltip: $"This workspace names the Qualor server {host}. Click to use it.",
                    command: "qualor.signIn",
                    icon: StatusBarIcon.Warning);

            case QualorClientGate.NoFolder:
                return new StatusBarSnapshot(
                    text: "Qualor: local only",
                    tooltip: "Qualor checks these files locally. Open a solution or folder to connect a Qualor server.",
                    command: null,
                    icon: StatusBarIcon.CircleOutline);

            case QualorClientGate.None:
                break;
        }

        var binding = input.Binding;
        if (binding is null)
        {
            return new StatusBarSnapshot(
                text: "Qualor",
                tooltip: "Starting Qualor\u2026",
                command: "qualor.showOutput",
                icon: StatusBarIcon.Loading);
        }

        switch (binding.State)
        {
            case "local":
                return new StatusBarSnapshot(
                    text: "Qualor: local only",
                    tooltip: "No Qualor server is set. Click to connect one.",
                    command: "qualor.signIn",
                    icon: StatusBarIcon.CircleOutline);

            case "signedOut":
                return new StatusBarSnapshot(
                    text: "Qualor: sign in",
                    tooltip: $"Sign in to {host} to see its issues.",
                    command: "qualor.signIn",
                    icon: StatusBarIcon.Account);

            case "connected":
                return ComputeConnected(binding, host);

            case "limited":
                return new StatusBarSnapshot(
                    text: "Qualor: limited",
                    tooltip: string.IsNullOrWhiteSpace(binding.Message) ? LimitedMessage : binding.Message!,
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.Warning);

            case "error":
            default:
                var message = string.IsNullOrWhiteSpace(binding.Message) ? UnreachableMessage : binding.Message!;
                if (binding.Project is null && IsNoProjectMessage(message))
                {
                    var trimmed = message.TrimEnd('.');
                    return new StatusBarSnapshot(
                        text: "Qualor: local only",
                        tooltip: $"{trimmed}. Local checks still run. Click to select a project.",
                        command: "qualor.selectProject",
                        icon: StatusBarIcon.CircleOutline);
                }

                var command = IsNoProjectMessage(message) ? "qualor.selectProject" : "qualor.showOutput";
                return new StatusBarSnapshot(
                    text: "Qualor",
                    tooltip: message,
                    command: command,
                    icon: StatusBarIcon.Error);
        }
    }

    internal static string? ExtractHost(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return null;
        }

        if (Uri.TryCreate(url!.Trim(), UriKind.Absolute, out var uri))
        {
            return uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        }

        return null;
    }

    internal static string? FormatAnalysisTimestamp(string? iso)
    {
        if (string.IsNullOrWhiteSpace(iso))
        {
            return null;
        }

        if (DateTimeOffset.TryParse(
                iso,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out var parsed))
        {
            return parsed.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
        }

        return null;
    }

    private static StatusBarSnapshot ComputeDownloadingRuntime(RuntimeDownloadProgress? progress)
    {
        if (progress is null)
        {
            return new StatusBarSnapshot(
                text: "Qualor: downloading runtime\u2026",
                tooltip: "Downloading Qualor runtime\u2026",
                command: "qualor.showOutput",
                icon: StatusBarIcon.Downloading);
        }

        switch (progress.Stage)
        {
            case RuntimeDownloadStage.Checking:
                return new StatusBarSnapshot(
                    text: "Qualor: checking runtime\u2026",
                    tooltip: "Checking Qualor runtime cache\u2026",
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.Downloading);

            case RuntimeDownloadStage.Verifying:
                return new StatusBarSnapshot(
                    text: "Qualor: verifying runtime\u2026",
                    tooltip: "Verifying Qualor runtime SHA-256 checksum\u2026",
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.Downloading);

            case RuntimeDownloadStage.Extracting:
                return new StatusBarSnapshot(
                    text: "Qualor: extracting runtime\u2026",
                    tooltip: "Extracting Qualor runtime\u2026",
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.Downloading);

            case RuntimeDownloadStage.Ready:
                return new StatusBarSnapshot(
                    text: "Qualor",
                    tooltip: "Starting Qualor\u2026",
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.Loading);

            case RuntimeDownloadStage.Downloading:
            default:
                if (progress.TotalBytes is > 0)
                {
                    var pct = Math.Min(100, Math.Max(0, (int)(progress.BytesReceived * 100 / progress.TotalBytes.Value)));
                    return new StatusBarSnapshot(
                        text: $"Qualor: downloading runtime ({pct}%)",
                        tooltip: $"Downloading Qualor runtime ({pct}%)\u2026",
                        command: "qualor.showOutput",
                        icon: StatusBarIcon.Downloading);
                }

                return new StatusBarSnapshot(
                    text: "Qualor: downloading runtime\u2026",
                    tooltip: "Downloading Qualor runtime\u2026",
                    command: "qualor.showOutput",
                    icon: StatusBarIcon.Downloading);
        }
    }

    private static StatusBarSnapshot ComputeConnected(QualorBinding binding, string host)
    {
        var labelParts = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(binding.Project?.Key))
        {
            labelParts.Add(binding.Project!.Key);
        }

        if (!string.IsNullOrWhiteSpace(binding.Branch?.Name))
        {
            labelParts.Add(binding.Branch!.Name);
        }

        var label = string.Join(" \u00B7 ", labelParts);
        var fallback = string.Equals(binding.Branch?.Source, "mainFallback", StringComparison.Ordinal)
            ? " (showing main)"
            : string.Empty;
        var text = string.IsNullOrEmpty(label) ? $"Qualor{fallback}" : $"Qualor: {label}{fallback}";

        var summaryParts = new List<string>(3);
        if (!string.IsNullOrWhiteSpace(host))
        {
            summaryParts.Add(host);
        }

        if (!string.IsNullOrWhiteSpace(binding.Project?.Name))
        {
            summaryParts.Add(binding.Project!.Name);
        }

        if (!string.IsNullOrWhiteSpace(binding.Branch?.Name))
        {
            summaryParts.Add(binding.Branch!.Name);
        }

        var tooltipLines = new List<string>();
        if (summaryParts.Count > 0)
        {
            tooltipLines.Add(string.Join(" \u00B7 ", summaryParts));
        }

        var analysed = FormatAnalysisTimestamp(binding.LastAnalysisAt);
        if (analysed is not null)
        {
            tooltipLines.Add($"Last analysis: {analysed}");
        }

        if (!string.IsNullOrWhiteSpace(binding.Message))
        {
            tooltipLines.Add(binding.Message!);
        }

        return new StatusBarSnapshot(
            text: text,
            tooltip: string.Join("\n", tooltipLines),
            command: "qualor.selectProject",
            icon: StatusBarIcon.Check);
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
