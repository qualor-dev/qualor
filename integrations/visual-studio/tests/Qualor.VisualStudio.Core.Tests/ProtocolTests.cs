using System;
using System.Collections.Generic;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class ProtocolTests
{
    [Fact]
    public void QualorMethods_MatchExactC8Names()
    {
        Assert.Equal("qualor/setToken", QualorMethods.SetToken);
        Assert.Equal("qualor/refresh", QualorMethods.Refresh);
        Assert.Equal("qualor/ruleDescription", QualorMethods.RuleDescription);
        Assert.Equal("qualor/transition", QualorMethods.Transition);
        Assert.Equal("qualor/ai", QualorMethods.Ai);
        Assert.Equal("qualor/branchIssues", QualorMethods.BranchIssues);
        Assert.Equal("qualor/tokenExpired", QualorMethods.TokenExpired);
        Assert.Equal("qualor/binding", QualorMethods.Binding);
        Assert.Equal("qualor/selectProject", QualorMethods.SelectProject);
        Assert.Equal("qualor/engines", QualorMethods.Engines);
    }

    [Fact]
    public void InitializationOptions_And_Settings_SerializeCamelCase_WithExplicitNulls()
    {
        var init = new InitializationOptions
        {
            ClientName = "qualor-vs",
            ClientVersion = "0.19.0",
            UriScheme = "vs",
        };
        var initJson = JObject.Parse(JsonConvert.SerializeObject(init, QualorJson.Settings));
        Assert.Equal("qualor-vs", initJson["clientName"]?.Value<string>());
        Assert.Equal("0.19.0", initJson["clientVersion"]?.Value<string>());
        Assert.Equal("vs", initJson["uriScheme"]?.Value<string>());

        var settings = new QualorLspSettings();
        var settingsJson = JObject.Parse(JsonConvert.SerializeObject(settings, QualorJson.Settings));
        Assert.True(settingsJson.ContainsKey("serverUrl"));
        Assert.Equal(JTokenType.Null, settingsJson["serverUrl"]?.Type);
        Assert.Equal(JTokenType.Null, settingsJson["projectKey"]?.Type);
        Assert.Equal(JTokenType.Null, settingsJson["caFile"]?.Type);
        Assert.False(settingsJson["securityRulesWhileTyping"]?.Value<bool>());

        var local = Assert.IsType<JObject>(settingsJson["localAnalysis"]);
        foreach (var engine in new[] { "qualor", "quality", "sonarjs", "gitleaks", "ruff", "pmd", "staticcheck", "govet" })
        {
            Assert.True(local[engine]?.Value<bool>(), $"Expected {engine} default true");
        }
    }

    [Fact]
    public void QualorDiagnosticData_OmitsOptionalIssueIdAndStaleWhenNull()
    {
        var localOnly = new QualorDiagnosticData
        {
            RuleKey = "qualor:cwe-89",
            Engine = "qualor",
            Origin = "local",
            FolderUri = "file:///c:/repo",
        };

        var json = JObject.Parse(JsonConvert.SerializeObject(localOnly, QualorJson.Settings));
        Assert.Equal("qualor:cwe-89", json["ruleKey"]?.Value<string>());
        Assert.Equal("qualor", json["engine"]?.Value<string>());
        Assert.Equal("local", json["origin"]?.Value<string>());
        Assert.Equal("file:///c:/repo", json["folderUri"]?.Value<string>());
        Assert.False(json.ContainsKey("issueId"));
        Assert.False(json.ContainsKey("stale"));

        var merged = new QualorDiagnosticData
        {
            RuleKey = "qualor:cwe-89",
            Engine = "qualor",
            Origin = "both",
            IssueId = "11111111-1111-1111-1111-111111111111",
            Stale = true,
            FolderUri = "file:///c:/repo",
        };
        var roundTrip = JsonConvert.DeserializeObject<QualorDiagnosticData>(
            JsonConvert.SerializeObject(merged, QualorJson.Settings),
            QualorJson.Settings);
        Assert.NotNull(roundTrip);
        Assert.Equal(merged.IssueId, roundTrip!.IssueId);
        Assert.True(roundTrip.Stale);
    }

    [Fact]
    public void CustomRequestAndNotificationDtos_RoundTripCorrectly()
    {
        var clearToken = new SetTokenParams
        {
            ServerUrl = "https://q.example.com",
            AccessToken = null,
            Kind = "oauth",
        };
        var clearJson = JObject.Parse(JsonConvert.SerializeObject(clearToken, QualorJson.Settings));
        Assert.True(clearJson.ContainsKey("accessToken"));
        Assert.Equal(JTokenType.Null, clearJson["accessToken"]?.Type);

        var okTransition = JsonConvert.DeserializeObject<TransitionResult>("{\"ok\":true}", QualorJson.Settings);
        Assert.NotNull(okTransition);
        Assert.True(okTransition!.Ok);
        Assert.False(JObject.Parse(JsonConvert.SerializeObject(okTransition, QualorJson.Settings)).ContainsKey("status"));

        var failedTransition = JsonConvert.DeserializeObject<TransitionResult>(
            "{\"ok\":false,\"status\":403,\"code\":null,\"title\":\"Forbidden\"}",
            QualorJson.Settings);
        Assert.NotNull(failedTransition);
        Assert.False(failedTransition!.Ok);
        Assert.Equal(403, failedTransition.Status);
        Assert.Null(failedTransition.Code);
        Assert.Equal("Forbidden", failedTransition.Title);

        var fixResult = JsonConvert.DeserializeObject<AiFixResult>(
            "{\"ok\":true,\"explanation\":\"Use param\",\"fix\":{\"startLine\":10,\"endLine\":11,\"original\":[\"a\",\"b\"],\"replacement\":[\"c\"]}}",
            QualorJson.Settings);
        Assert.NotNull(fixResult);
        Assert.True(fixResult!.Ok);
        Assert.Equal("Use param", fixResult.Explanation);
        Assert.NotNull(fixResult.Fix);
        Assert.Equal(10, fixResult.Fix!.StartLine);
        Assert.Equal(new[] { "a", "b" }, fixResult.Fix.Original);
        Assert.Equal(new[] { "c" }, fixResult.Fix.Replacement);

        var explainResult = JsonConvert.DeserializeObject<AiExplainResult>(
            "{\"ok\":true,\"markdown\":\"**Why**\"}",
            QualorJson.Settings);
        Assert.True(explainResult!.Ok);
        Assert.Equal("**Why**", explainResult.Markdown);

        var desc = new RuleDescriptionResult
        {
            Title = "SQL Injection",
            Markdown = "## Details",
            HelpUri = "https://qualor.dev/rules/cwe-89",
        };
        var descRoundTrip = JsonConvert.DeserializeObject<RuleDescriptionResult>(
            JsonConvert.SerializeObject(desc, QualorJson.Settings),
            QualorJson.Settings);
        Assert.Equal("SQL Injection", descRoundTrip!.Title);
        Assert.Equal("## Details", descRoundTrip.Markdown);

        var bindingJson = """
            {
              "folderUri": "file:///c:/repo",
              "state": "connected",
              "serverUrl": "https://q.example.com",
              "serverVersion": "0.19.0",
              "project": { "id": "p1", "key": "app", "name": "App" },
              "branch": { "id": "b1", "name": "main", "source": "mainFallback" },
              "lastAnalysisAt": "2026-12-10T10:00:00Z",
              "aiAvailable": true,
              "gate": { "status": "failed", "failed": ["0 new critical issues"] },
              "message": null
            }
            """;
        var binding = JsonConvert.DeserializeObject<QualorBinding>(bindingJson, QualorJson.Settings);
        Assert.NotNull(binding);
        Assert.Equal("connected", binding!.State);
        Assert.Equal("app", binding.Project!.Key);
        Assert.Equal("mainFallback", binding.Branch!.Source);
        Assert.Equal("2026-12-10T10:00:00Z", binding.LastAnalysisAt);
        Assert.True(binding.AiAvailable);
        Assert.Equal("failed", binding.Gate!.Status);
        Assert.Equal(new[] { "0 new critical issues" }, binding.Gate.Failed);

        var selectProj = new SelectProjectResult { ProjectId = null };
        Assert.True(JObject.Parse(JsonConvert.SerializeObject(selectProj, QualorJson.Settings)).ContainsKey("projectId"));

        var branchParams = new BranchIssuesParams
        {
            FolderUri = "file:///c:/repo",
            GroupBy = "severity",
            NewCodeOnly = true,
            Group = null,
        };
        Assert.Equal(JTokenType.Null, JObject.Parse(JsonConvert.SerializeObject(branchParams, QualorJson.Settings))["group"]?.Type);

        var groupsResult = JsonConvert.DeserializeObject<BranchIssuesResult>(
            "{\"ok\":true,\"kind\":\"groups\",\"branchId\":\"b1\",\"total\":5,\"groups\":[{\"key\":\"high\",\"count\":3}],\"rest\":2}",
            QualorJson.Settings);
        Assert.True(groupsResult!.Ok);
        Assert.Equal("groups", groupsResult.Kind);
        Assert.Equal(5, groupsResult.Total);
        Assert.Single(groupsResult.Groups!);
        Assert.Equal(2, groupsResult.Rest);

        var issuesResult = JsonConvert.DeserializeObject<BranchIssuesResult>(
            "{\"ok\":true,\"kind\":\"issues\",\"branchId\":\"b1\",\"issues\":[{\"id\":\"i1\",\"ruleKey\":\"r1\",\"engine\":\"qualor\",\"severity\":\"high\",\"message\":\"msg\",\"path\":\"a.cs\",\"startLine\":1,\"startColumn\":2,\"endLine\":1,\"endColumn\":5,\"uri\":\"file:///c:/repo/a.cs\"}],\"truncated\":false}",
            QualorJson.Settings);
        Assert.Equal("issues", issuesResult!.Kind);
        Assert.Single(issuesResult.Issues!);
        Assert.False(issuesResult.Truncated);

        var engines = JsonConvert.DeserializeObject<EnginesParams>(
            "{\"folderUri\":\"file:///c:/repo\",\"engines\":[{\"engine\":\"qualor\",\"state\":\"ran\",\"reason\":null,\"lastFile\":\"a.cs\",\"durationMs\":42,\"at\":\"2026-12-10T10:00:00Z\"}]}",
            QualorJson.Settings);
        Assert.Single(engines!.Engines);
        Assert.Equal(42, engines.Engines[0].DurationMs);
        Assert.Equal("2026-12-10T10:00:00Z", engines.Engines[0].At);

        var expired = JsonConvert.DeserializeObject<TokenExpiredParams>("{\"serverUrl\":\"https://q.example.com\"}", QualorJson.Settings);
        Assert.Equal("https://q.example.com", expired!.ServerUrl);
    }

    [Fact]
    public void LspPullDiagnosticAndCodeActionModels_RoundTripCorrectly()
    {
        var req = new DocumentDiagnosticParams
        {
            TextDocument = new LspTextDocumentIdentifier("file:///c:/repo/Program.cs"),
            Identifier = "qualor",
            PreviousResultId = "1:abcd1234",
        };
        var reqJson = JObject.Parse(JsonConvert.SerializeObject(req, QualorJson.Settings));
        Assert.Equal("file:///c:/repo/Program.cs", reqJson["textDocument"]?["uri"]?.Value<string>());
        Assert.Equal("1:abcd1234", reqJson["previousResultId"]?.Value<string>());

        var fullReportJson = """
            {
              "kind": "full",
              "resultId": "2:deadbeef",
              "items": [
                {
                  "range": { "start": { "line": 3, "character": 4 }, "end": { "line": 3, "character": 12 } },
                  "severity": 1,
                  "code": "qualor:cwe-89",
                  "codeDescription": { "href": "https://qualor.dev/rules/cwe-89" },
                  "source": "Qualor",
                  "message": "SQL injection",
                  "data": { "ruleKey": "qualor:cwe-89", "engine": "qualor", "origin": "local", "folderUri": "file:///c:/repo" }
                }
              ]
            }
            """;
        var fullReport = JsonConvert.DeserializeObject<DocumentDiagnosticReport>(fullReportJson, QualorJson.Settings);
        Assert.NotNull(fullReport);
        Assert.Equal("full", fullReport!.Kind);
        Assert.Equal("2:deadbeef", fullReport.ResultId);
        var diag = Assert.Single(fullReport.Items!);
        Assert.Equal(1, diag.Severity);
        Assert.Equal("qualor:cwe-89", diag.Code);
        Assert.Equal("https://qualor.dev/rules/cwe-89", diag.CodeDescription!.Href);
        var data = diag.GetQualorData();
        Assert.NotNull(data);
        Assert.Equal("local", data!.Origin);

        var unchangedReport = JsonConvert.DeserializeObject<DocumentDiagnosticReport>(
            "{\"kind\":\"unchanged\",\"resultId\":\"2:deadbeef\"}",
            QualorJson.Settings);
        Assert.Equal("unchanged", unchangedReport!.Kind);
        Assert.Null(unchangedReport.Items);

        var cancelData = JsonConvert.DeserializeObject<DiagnosticServerCancellationData>(
            "{\"retriggerRequest\":true}",
            QualorJson.Settings);
        Assert.True(cancelData!.RetriggerRequest);

        var codeActionJson = """
            {
              "title": "Qualor: Suggest a fix with AI",
              "kind": "quickfix",
              "command": {
                "title": "Qualor: Suggest a fix with AI",
                "command": "qualor.suggestFix",
                "arguments": [
                  { "ruleKey": "qualor:cwe-89", "engine": "qualor", "origin": "server", "issueId": "id-1", "folderUri": "file:///c:/repo" },
                  { "uri": "file:///c:/repo/Program.cs", "line": 3 }
                ]
              }
            }
            """;
        var action = JsonConvert.DeserializeObject<LspCodeAction>(codeActionJson, QualorJson.Settings);
        Assert.NotNull(action);
        Assert.Equal("qualor.suggestFix", action!.Command!.Command);
        Assert.Equal(2, action.Command.Arguments!.Count);
        var at = action.Command.Arguments[1].ToObject<CodeActionAt>();
        Assert.Equal(3, at!.Line);
    }

    [Theory]
    [InlineData(@"C:\Users\My File\a#b?c%d.cs", "file:///c:/Users/My%20File/a%23b%3Fc%25d.cs")]
    [InlineData(@"C:\", "file:///c:/")]
    [InlineData(@"D:\Repo\Program.cs", "file:///d:/Repo/Program.cs")]
    [InlineData(@"\\server\share\my path\file.cs", "file://server/share/my%20path/file.cs")]
    [InlineData(@"\\?\UNC\server\share\file.cs", "file://server/share/file.cs")]
    [InlineData(@"\\?\E:\Repo\sub\a b.cs", "file:///e:/Repo/sub/a%20b.cs")]
    public void FileUriConverter_FromPath_ProducesCanonicalFileUri(string windowsPath, string expectedUri)
    {
        Assert.Equal(expectedUri, FileUriConverter.FromPath(windowsPath));
    }

    [Theory]
    [InlineData("file:///c:/Users/My%20File/a%23b%3Fc%25d.cs", @"c:\Users\My File\a#b?c%d.cs")]
    [InlineData("file:///c%3A/x/a.cs", @"c:\x\a.cs")]
    [InlineData("file://localhost/C:/x/a.cs", @"C:\x\a.cs")]
    [InlineData("file:///c:/", @"c:\")]
    [InlineData("file://server/share/my%20path/file.cs", @"\\server\share\my path\file.cs")]
    public void FileUriConverter_ToPath_DecodesFileUri(string uri, string expectedPath)
    {
        Assert.Equal(expectedPath, FileUriConverter.ToPath(uri));
    }

    [Theory]
    [InlineData("untitled:Untitled-1")]
    [InlineData("https://example.com/a.cs")]
    [InlineData("vscode-notebook-cell:/x/n.ipynb#1")]
    [InlineData("")]
    [InlineData("file:///c:/bad%ZZ")]
    public void FileUriConverter_ToPath_ReturnsNullForNonFileOrMalformedUris(string uri)
    {
        Assert.Null(FileUriConverter.ToPath(uri));
    }

    [Theory]
    [InlineData("")]
    [InlineData(@"relative\file.cs")]
    [InlineData("C:relative.cs")]
    public void FileUriConverter_FromPath_RejectsRelativePaths(string badPath)
    {
        Assert.Throws<ArgumentException>(() => FileUriConverter.FromPath(badPath));
    }
}
