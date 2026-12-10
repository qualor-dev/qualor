using System;
using System.Collections.Generic;
using System.Linq;
using Newtonsoft.Json;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.State;

public enum SelectProjectChoiceKind
{
    Cancelled = 0,
    Selected,
    LocalOnly,
}

public sealed class SelectProjectChoice
{
    private SelectProjectChoice(SelectProjectChoiceKind kind, string? projectId)
    {
        Kind = kind;
        ProjectId = projectId;
    }

    public SelectProjectChoiceKind Kind { get; }
    public string? ProjectId { get; }

    public static SelectProjectChoice Selected(string projectId)
    {
        if (string.IsNullOrWhiteSpace(projectId))
        {
            throw new ArgumentException("Project ID must be non-empty.", nameof(projectId));
        }

        return new SelectProjectChoice(SelectProjectChoiceKind.Selected, projectId);
    }

    public static SelectProjectChoice LocalOnly() => new(SelectProjectChoiceKind.LocalOnly, null);

    public static SelectProjectChoice Cancelled() => new(SelectProjectChoiceKind.Cancelled, null);
}

public enum StoredProjectResolutionKind
{
    PromptUser = 0,
    RememberedProject,
    SkipPromptLocalOnly,
}

public readonly struct StoredProjectResolution
{
    public StoredProjectResolution(StoredProjectResolutionKind kind, string? projectId = null)
    {
        Kind = kind;
        ProjectId = projectId;
    }

    public StoredProjectResolutionKind Kind { get; }
    public string? ProjectId { get; }
}

/// <summary>
/// Resolves per-folder project binding preferences (remembered project, explicit local-only,
/// or dismissed candidate set) so unbound workspaces do not re-prompt on every open or refresh.
/// </summary>
public static class ProjectPickerMemory
{
    public const string LocalOnlySentinel = "__local_only__";

    public static string SerializeCandidateSignature(IEnumerable<ProjectRef>? candidates)
    {
        if (candidates is null)
        {
            return "[]";
        }

        var ids = candidates
            .Where(c => c is not null && !string.IsNullOrWhiteSpace(c.Id))
            .Select(c => c.Id)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToArray();

        return JsonConvert.SerializeObject(ids);
    }

    public static StoredProjectResolution ResolveStored(
        string? savedValue,
        string? dismissedSignature,
        IReadOnlyList<ProjectRef>? candidates)
    {
        if (string.Equals(savedValue, LocalOnlySentinel, StringComparison.Ordinal))
        {
            return new StoredProjectResolution(StoredProjectResolutionKind.SkipPromptLocalOnly);
        }

        if (candidates is null || candidates.Count == 0)
        {
            return new StoredProjectResolution(StoredProjectResolutionKind.SkipPromptLocalOnly);
        }

        if (!string.IsNullOrWhiteSpace(savedValue) &&
            candidates.Any(c => string.Equals(c.Id, savedValue, StringComparison.Ordinal)))
        {
            return new StoredProjectResolution(StoredProjectResolutionKind.RememberedProject, savedValue);
        }

        if (!string.IsNullOrWhiteSpace(dismissedSignature))
        {
            var currentSignature = SerializeCandidateSignature(candidates);
            if (string.Equals(dismissedSignature, currentSignature, StringComparison.Ordinal))
            {
                return new StoredProjectResolution(StoredProjectResolutionKind.SkipPromptLocalOnly);
            }
        }

        return new StoredProjectResolution(StoredProjectResolutionKind.PromptUser);
    }
}
