using System.Collections.Generic;
using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;

namespace Qualor.VisualStudio.Core.Protocol;

/// <summary>
/// Shared JSON serializer configuration matching <c>integrations/vscode/src/protocol.ts</c>.
/// </summary>
public static class QualorJson
{
    public static JsonSerializerSettings Settings { get; } = new()
    {
        ContractResolver = new CamelCasePropertyNamesContractResolver(),
        DateParseHandling = DateParseHandling.None,
    };
}

/// <summary>
/// Custom JSON-RPC method names exposed by <c>qualor lsp --stdio</c> (contract C8).
/// </summary>
public static class QualorMethods
{
    public const string SetToken = "qualor/setToken";
    public const string Refresh = "qualor/refresh";
    public const string RuleDescription = "qualor/ruleDescription";
    public const string Transition = "qualor/transition";
    public const string Ai = "qualor/ai";
    public const string BranchIssues = "qualor/branchIssues";
    public const string TokenExpired = "qualor/tokenExpired";
    public const string Binding = "qualor/binding";
    public const string SelectProject = "qualor/selectProject";
    public const string Engines = "qualor/engines";
}

public sealed class InitializationOptions
{
    [JsonProperty("clientName")]
    public string ClientName { get; set; } = string.Empty;

    [JsonProperty("clientVersion")]
    public string ClientVersion { get; set; } = string.Empty;

    [JsonProperty("uriScheme")]
    public string UriScheme { get; set; } = string.Empty;
}

public sealed class LocalAnalysisSettings
{
    [JsonProperty("qualor")]
    public bool Qualor { get; set; } = true;

    [JsonProperty("quality")]
    public bool Quality { get; set; } = true;

    [JsonProperty("sonarjs")]
    public bool Sonarjs { get; set; } = true;

    [JsonProperty("gitleaks")]
    public bool Gitleaks { get; set; } = true;

    [JsonProperty("ruff")]
    public bool Ruff { get; set; } = true;

    [JsonProperty("pmd")]
    public bool Pmd { get; set; } = true;

    [JsonProperty("staticcheck")]
    public bool Staticcheck { get; set; } = true;

    [JsonProperty("govet")]
    public bool Govet { get; set; } = true;
}

public sealed class QualorLspSettings
{
    [JsonProperty("serverUrl", NullValueHandling = NullValueHandling.Include)]
    public string? ServerUrl { get; set; }

    [JsonProperty("projectKey", NullValueHandling = NullValueHandling.Include)]
    public string? ProjectKey { get; set; }

    [JsonProperty("caFile", NullValueHandling = NullValueHandling.Include)]
    public string? CaFile { get; set; }

    [JsonProperty("localAnalysis")]
    public LocalAnalysisSettings LocalAnalysis { get; set; } = new();

    [JsonProperty("securityRulesWhileTyping")]
    public bool SecurityRulesWhileTyping { get; set; }
}

public sealed class QualorDiagnosticData
{
    [JsonProperty("ruleKey")]
    public string RuleKey { get; set; } = string.Empty;

    [JsonProperty("engine")]
    public string Engine { get; set; } = string.Empty;

    [JsonProperty("origin")]
    public string Origin { get; set; } = string.Empty;

    [JsonProperty("issueId", NullValueHandling = NullValueHandling.Ignore)]
    public string? IssueId { get; set; }

    [JsonProperty("stale", NullValueHandling = NullValueHandling.Ignore)]
    public bool? Stale { get; set; }

    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;
}

public sealed class CodeActionAt
{
    [JsonProperty("uri")]
    public string Uri { get; set; } = string.Empty;

    [JsonProperty("line")]
    public int Line { get; set; }
}

public sealed class SetTokenParams
{
    [JsonProperty("serverUrl")]
    public string ServerUrl { get; set; } = string.Empty;

    [JsonProperty("accessToken", NullValueHandling = NullValueHandling.Include)]
    public string? AccessToken { get; set; }

    [JsonProperty("kind")]
    public string Kind { get; set; } = string.Empty;
}

public sealed class RuleDescriptionParams
{
    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;

    [JsonProperty("ruleKey")]
    public string RuleKey { get; set; } = string.Empty;
}

public sealed class RuleDescriptionResult
{
    [JsonProperty("title")]
    public string Title { get; set; } = string.Empty;

    [JsonProperty("markdown", NullValueHandling = NullValueHandling.Include)]
    public string? Markdown { get; set; }

    [JsonProperty("helpUri", NullValueHandling = NullValueHandling.Include)]
    public string? HelpUri { get; set; }
}

public sealed class TransitionParams
{
    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;

    [JsonProperty("issueId")]
    public string IssueId { get; set; } = string.Empty;

    [JsonProperty("status")]
    public string Status { get; set; } = string.Empty;

    [JsonProperty("comment")]
    public string Comment { get; set; } = string.Empty;
}

public sealed class TransitionResult
{
    [JsonProperty("ok")]
    public bool Ok { get; set; }

    [JsonProperty("status", NullValueHandling = NullValueHandling.Ignore)]
    public int? Status { get; set; }

    [JsonProperty("code", NullValueHandling = NullValueHandling.Include)]
    public string? Code { get; set; }

    [JsonProperty("title", NullValueHandling = NullValueHandling.Ignore)]
    public string? Title { get; set; }

    public bool ShouldSerializeCode() => !Ok;
}

public sealed class AiParams
{
    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;

    [JsonProperty("issueId")]
    public string IssueId { get; set; } = string.Empty;

    [JsonProperty("feature")]
    public string Feature { get; set; } = string.Empty;
}

public sealed class AiFix
{
    [JsonProperty("startLine")]
    public int StartLine { get; set; }

    [JsonProperty("endLine")]
    public int EndLine { get; set; }

    [JsonProperty("original")]
    public List<string> Original { get; set; } = new();

    [JsonProperty("replacement")]
    public List<string> Replacement { get; set; } = new();
}

public sealed class AiExplainResult
{
    [JsonProperty("ok")]
    public bool Ok { get; set; }

    [JsonProperty("markdown", NullValueHandling = NullValueHandling.Ignore)]
    public string? Markdown { get; set; }

    [JsonProperty("status", NullValueHandling = NullValueHandling.Ignore)]
    public int? Status { get; set; }

    [JsonProperty("code", NullValueHandling = NullValueHandling.Include)]
    public string? Code { get; set; }

    [JsonProperty("title", NullValueHandling = NullValueHandling.Ignore)]
    public string? Title { get; set; }

    public bool ShouldSerializeCode() => !Ok;
}

public sealed class AiFixResult
{
    [JsonProperty("ok")]
    public bool Ok { get; set; }

    [JsonProperty("explanation", NullValueHandling = NullValueHandling.Ignore)]
    public string? Explanation { get; set; }

    [JsonProperty("fix", NullValueHandling = NullValueHandling.Include)]
    public AiFix? Fix { get; set; }

    [JsonProperty("status", NullValueHandling = NullValueHandling.Ignore)]
    public int? Status { get; set; }

    [JsonProperty("code", NullValueHandling = NullValueHandling.Include)]
    public string? Code { get; set; }

    [JsonProperty("title", NullValueHandling = NullValueHandling.Ignore)]
    public string? Title { get; set; }

    public bool ShouldSerializeFix() => Ok;

    public bool ShouldSerializeCode() => !Ok;
}

public sealed class TokenExpiredParams
{
    [JsonProperty("serverUrl")]
    public string ServerUrl { get; set; } = string.Empty;
}

public sealed class ProjectRef
{
    [JsonProperty("id")]
    public string Id { get; set; } = string.Empty;

    [JsonProperty("key")]
    public string Key { get; set; } = string.Empty;

    [JsonProperty("name")]
    public string Name { get; set; } = string.Empty;
}

public sealed class BranchRef
{
    [JsonProperty("id")]
    public string Id { get; set; } = string.Empty;

    [JsonProperty("name")]
    public string Name { get; set; } = string.Empty;

    [JsonProperty("source")]
    public string Source { get; set; } = string.Empty;
}

public sealed class GateStatus
{
    [JsonProperty("status")]
    public string Status { get; set; } = string.Empty;

    [JsonProperty("failed")]
    public List<string> Failed { get; set; } = new();
}

public sealed class QualorBinding
{
    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;

    [JsonProperty("state")]
    public string State { get; set; } = string.Empty;

    [JsonProperty("serverUrl", NullValueHandling = NullValueHandling.Include)]
    public string? ServerUrl { get; set; }

    [JsonProperty("serverVersion", NullValueHandling = NullValueHandling.Include)]
    public string? ServerVersion { get; set; }

    [JsonProperty("project", NullValueHandling = NullValueHandling.Include)]
    public ProjectRef? Project { get; set; }

    [JsonProperty("branch", NullValueHandling = NullValueHandling.Include)]
    public BranchRef? Branch { get; set; }

    [JsonProperty("lastAnalysisAt", NullValueHandling = NullValueHandling.Include)]
    public string? LastAnalysisAt { get; set; }

    [JsonProperty("aiAvailable")]
    public bool AiAvailable { get; set; }

    [JsonProperty("gate", NullValueHandling = NullValueHandling.Include)]
    public GateStatus? Gate { get; set; }

    [JsonProperty("message", NullValueHandling = NullValueHandling.Include)]
    public string? Message { get; set; }
}

public sealed class SelectProjectParams
{
    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;

    [JsonProperty("candidates")]
    public List<ProjectRef> Candidates { get; set; } = new();
}

public sealed class SelectProjectResult
{
    [JsonProperty("projectId", NullValueHandling = NullValueHandling.Include)]
    public string? ProjectId { get; set; }
}

public sealed class BranchIssuesParams
{
    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;

    [JsonProperty("groupBy")]
    public string GroupBy { get; set; } = string.Empty;

    [JsonProperty("newCodeOnly")]
    public bool NewCodeOnly { get; set; }

    [JsonProperty("group", NullValueHandling = NullValueHandling.Include)]
    public string? Group { get; set; }
}

public sealed class BranchIssue
{
    [JsonProperty("id")]
    public string Id { get; set; } = string.Empty;

    [JsonProperty("ruleKey")]
    public string RuleKey { get; set; } = string.Empty;

    [JsonProperty("engine")]
    public string Engine { get; set; } = string.Empty;

    [JsonProperty("severity")]
    public string Severity { get; set; } = string.Empty;

    [JsonProperty("message")]
    public string Message { get; set; } = string.Empty;

    [JsonProperty("path")]
    public string Path { get; set; } = string.Empty;

    [JsonProperty("startLine", NullValueHandling = NullValueHandling.Include)]
    public int? StartLine { get; set; }

    [JsonProperty("startColumn", NullValueHandling = NullValueHandling.Include)]
    public int? StartColumn { get; set; }

    [JsonProperty("endLine", NullValueHandling = NullValueHandling.Include)]
    public int? EndLine { get; set; }

    [JsonProperty("endColumn", NullValueHandling = NullValueHandling.Include)]
    public int? EndColumn { get; set; }

    [JsonProperty("uri", NullValueHandling = NullValueHandling.Include)]
    public string? Uri { get; set; }
}

public sealed class BranchIssueGroup
{
    [JsonProperty("key")]
    public string Key { get; set; } = string.Empty;

    [JsonProperty("count")]
    public int Count { get; set; }
}

public sealed class BranchIssuesResult
{
    [JsonProperty("ok")]
    public bool Ok { get; set; }

    [JsonProperty("kind", NullValueHandling = NullValueHandling.Ignore)]
    public string? Kind { get; set; }

    [JsonProperty("branchId", NullValueHandling = NullValueHandling.Ignore)]
    public string? BranchId { get; set; }

    [JsonProperty("total", NullValueHandling = NullValueHandling.Ignore)]
    public int? Total { get; set; }

    [JsonProperty("groups", NullValueHandling = NullValueHandling.Ignore)]
    public List<BranchIssueGroup>? Groups { get; set; }

    [JsonProperty("rest", NullValueHandling = NullValueHandling.Ignore)]
    public int? Rest { get; set; }

    [JsonProperty("issues", NullValueHandling = NullValueHandling.Ignore)]
    public List<BranchIssue>? Issues { get; set; }

    [JsonProperty("truncated", NullValueHandling = NullValueHandling.Ignore)]
    public bool? Truncated { get; set; }

    [JsonProperty("status", NullValueHandling = NullValueHandling.Ignore)]
    public int? Status { get; set; }

    [JsonProperty("code", NullValueHandling = NullValueHandling.Include)]
    public string? Code { get; set; }

    [JsonProperty("title", NullValueHandling = NullValueHandling.Ignore)]
    public string? Title { get; set; }

    public bool ShouldSerializeCode() => !Ok;
}

public sealed class EngineStatus
{
    [JsonProperty("engine")]
    public string Engine { get; set; } = string.Empty;

    [JsonProperty("state")]
    public string State { get; set; } = string.Empty;

    [JsonProperty("reason", NullValueHandling = NullValueHandling.Include)]
    public string? Reason { get; set; }

    [JsonProperty("lastFile", NullValueHandling = NullValueHandling.Include)]
    public string? LastFile { get; set; }

    [JsonProperty("durationMs", NullValueHandling = NullValueHandling.Include)]
    public double? DurationMs { get; set; }

    [JsonProperty("at", NullValueHandling = NullValueHandling.Include)]
    public string? At { get; set; }
}

public sealed class EnginesParams
{
    [JsonProperty("folderUri")]
    public string FolderUri { get; set; } = string.Empty;

    [JsonProperty("engines")]
    public List<EngineStatus> Engines { get; set; } = new();
}
