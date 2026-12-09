using System.Collections.Generic;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Qualor.VisualStudio.Core.Protocol;

public sealed class LspPosition
{
    public LspPosition()
    {
    }

    public LspPosition(int line, int character)
    {
        Line = line;
        Character = character;
    }

    [JsonProperty("line")]
    public int Line { get; set; }

    [JsonProperty("character")]
    public int Character { get; set; }
}

public sealed class LspRange
{
    public LspRange()
    {
    }

    public LspRange(LspPosition start, LspPosition end)
    {
        Start = start;
        End = end;
    }

    [JsonProperty("start")]
    public LspPosition Start { get; set; } = new();

    [JsonProperty("end")]
    public LspPosition End { get; set; } = new();
}

public sealed class LspLocation
{
    [JsonProperty("uri")]
    public string Uri { get; set; } = string.Empty;

    [JsonProperty("range")]
    public LspRange Range { get; set; } = new();
}

public sealed class LspCodeDescription
{
    [JsonProperty("href")]
    public string Href { get; set; } = string.Empty;
}

public sealed class LspDiagnosticRelatedInformation
{
    [JsonProperty("location")]
    public LspLocation Location { get; set; } = new();

    [JsonProperty("message")]
    public string Message { get; set; } = string.Empty;
}

public sealed class LspDiagnostic
{
    [JsonProperty("range")]
    public LspRange Range { get; set; } = new();

    [JsonProperty("severity", NullValueHandling = NullValueHandling.Ignore)]
    public int? Severity { get; set; }

    [JsonProperty("code", NullValueHandling = NullValueHandling.Ignore)]
    public string? Code { get; set; }

    [JsonProperty("codeDescription", NullValueHandling = NullValueHandling.Ignore)]
    public LspCodeDescription? CodeDescription { get; set; }

    [JsonProperty("source", NullValueHandling = NullValueHandling.Ignore)]
    public string? Source { get; set; }

    [JsonProperty("message")]
    public string Message { get; set; } = string.Empty;

    [JsonProperty("tags", NullValueHandling = NullValueHandling.Ignore)]
    public List<int>? Tags { get; set; }

    [JsonProperty("relatedInformation", NullValueHandling = NullValueHandling.Ignore)]
    public List<LspDiagnosticRelatedInformation>? RelatedInformation { get; set; }

    [JsonProperty("data", NullValueHandling = NullValueHandling.Ignore)]
    public JToken? Data { get; set; }

    public QualorDiagnosticData? GetQualorData()
    {
        if (Data is not JObject obj)
        {
            return null;
        }

        return obj.ToObject<QualorDiagnosticData>(JsonSerializer.Create(QualorJson.Settings));
    }
}

public sealed class LspCommand
{
    [JsonProperty("title")]
    public string Title { get; set; } = string.Empty;

    [JsonProperty("command")]
    public string Command { get; set; } = string.Empty;

    [JsonProperty("arguments", NullValueHandling = NullValueHandling.Ignore)]
    public List<JToken>? Arguments { get; set; }
}

public sealed class LspCodeAction
{
    [JsonProperty("title")]
    public string Title { get; set; } = string.Empty;

    [JsonProperty("kind", NullValueHandling = NullValueHandling.Ignore)]
    public string? Kind { get; set; }

    [JsonProperty("diagnostics", NullValueHandling = NullValueHandling.Ignore)]
    public List<LspDiagnostic>? Diagnostics { get; set; }

    [JsonProperty("isPreferred", NullValueHandling = NullValueHandling.Ignore)]
    public bool? IsPreferred { get; set; }

    [JsonProperty("command", NullValueHandling = NullValueHandling.Ignore)]
    public LspCommand? Command { get; set; }

    [JsonProperty("data", NullValueHandling = NullValueHandling.Ignore)]
    public JToken? Data { get; set; }
}

public sealed class LspTextDocumentIdentifier
{
    public LspTextDocumentIdentifier()
    {
    }

    public LspTextDocumentIdentifier(string uri)
    {
        Uri = uri;
    }

    [JsonProperty("uri")]
    public string Uri { get; set; } = string.Empty;
}

public sealed class DocumentDiagnosticParams
{
    [JsonProperty("textDocument")]
    public LspTextDocumentIdentifier TextDocument { get; set; } = new();

    [JsonProperty("identifier", NullValueHandling = NullValueHandling.Ignore)]
    public string? Identifier { get; set; }

    [JsonProperty("previousResultId", NullValueHandling = NullValueHandling.Ignore)]
    public string? PreviousResultId { get; set; }
}

public sealed class DocumentDiagnosticReport
{
    [JsonProperty("kind")]
    public string Kind { get; set; } = string.Empty;

    [JsonProperty("resultId", NullValueHandling = NullValueHandling.Ignore)]
    public string? ResultId { get; set; }

    [JsonProperty("items", NullValueHandling = NullValueHandling.Ignore)]
    public List<LspDiagnostic>? Items { get; set; }
}

public sealed class DiagnosticServerCancellationData
{
    [JsonProperty("retriggerRequest")]
    public bool RetriggerRequest { get; set; }
}
