using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using Microsoft.VisualStudio.Shell.Interop;
using Microsoft.VisualStudio.Shell.TableControl;
using Microsoft.VisualStudio.Shell.TableManager;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.State;

namespace Qualor.VisualStudio.Editor;

/// <summary>
/// Exposes Qualor diagnostics from <see cref="DiagnosticStore"/> inside Visual Studio's native Error List
/// via <see cref="StandardTables.ErrorsTable"/>.
/// </summary>
public sealed class QualorErrorListSource : ITableDataSource, IDisposable
{
    private static readonly string[] Columns =
    {
        StandardTableKeyNames.DocumentName,
        StandardTableKeyNames.Line,
        StandardTableKeyNames.Column,
        StandardTableKeyNames.Text,
        StandardTableKeyNames.ErrorCode,
        StandardTableKeyNames.ErrorSeverity,
        StandardTableKeyNames.BuildTool,
        StandardTableKeyNames.ErrorSource,
        StandardTableKeyNames.ErrorCategory,
        StandardTableKeyNames.ProjectName,
        StandardTableKeyNames.HelpLink,
    };

    private const string SourceIdentifier = "Qualor.VisualStudio.ErrorListSource";

    private readonly DiagnosticStore _diagnosticStore;
    private readonly Func<string?> _activeWorkspaceRootProvider;
    private readonly ITableManager _tableManager;
    private readonly object _gate = new();
    private readonly List<SinkRegistration> _sinks = new();
    private QualorErrorSnapshot _currentSnapshot;
    private int _snapshotVersion;
    private bool _disposed;

    public QualorErrorListSource(
        ITableManagerProvider tableManagerProvider,
        DiagnosticStore diagnosticStore,
        Func<string?> activeWorkspaceRootProvider)
    {
        if (tableManagerProvider is null)
        {
            throw new ArgumentNullException(nameof(tableManagerProvider));
        }

        _diagnosticStore = diagnosticStore ?? throw new ArgumentNullException(nameof(diagnosticStore));
        _activeWorkspaceRootProvider = activeWorkspaceRootProvider ?? (() => null);

        _currentSnapshot = new QualorErrorSnapshot(0, Array.Empty<ErrorEntry>());
        _tableManager = tableManagerProvider.GetTableManager(StandardTables.ErrorsTable);
        _tableManager.AddSource(this, Columns);
        _diagnosticStore.DiagnosticsChanged += OnDiagnosticsChanged;
        RebuildAndPublish();
    }

    public string SourceTypeIdentifier => StandardTableDataSources.ErrorTableDataSource;

    public string Identifier => SourceIdentifier;

    public string DisplayName => "Qualor";

    public IDisposable Subscribe(ITableDataSink sink)
    {
        if (sink is null)
        {
            throw new ArgumentNullException(nameof(sink));
        }

        var registration = new SinkRegistration(this, sink);
        lock (_gate)
        {
            if (_disposed)
            {
                return registration;
            }

            sink.AddSnapshot(_currentSnapshot, removeAllSnapshots: true);
            _sinks.Add(registration);
        }

        return registration;
    }

    public void Dispose()
    {
        _diagnosticStore.DiagnosticsChanged -= OnDiagnosticsChanged;

        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            var toClear = _sinks.ToArray();
            _sinks.Clear();

            foreach (var reg in toClear)
            {
                try
                {
                    reg.Sink.RemoveAllSnapshots();
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }

        try
        {
            _tableManager.RemoveSource(this);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private void OnDiagnosticsChanged(object? sender, DiagnosticsChangedEventArgs e)
    {
        if (!_disposed)
        {
            RebuildAndPublish();
        }
    }

    private void RebuildAndPublish()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            var entries = BuildEntries(_diagnosticStore.GetAllDiagnostics(), _activeWorkspaceRootProvider());
            var previousSnapshot = _currentSnapshot;
            var version = Interlocked.Increment(ref _snapshotVersion);
            var nextSnapshot = new QualorErrorSnapshot(version, entries);
            _currentSnapshot = nextSnapshot;

            foreach (var reg in _sinks.ToArray())
            {
                try
                {
                    reg.Sink.ReplaceSnapshot(previousSnapshot, nextSnapshot);
                }
                catch
                {
                    // Continue updating remaining sinks if one fails during teardown.
                }
            }
        }
    }

    private void Unsubscribe(SinkRegistration registration)
    {
        lock (_gate)
        {
            _sinks.Remove(registration);
        }
    }

    private static ErrorEntry[] BuildEntries(
        IReadOnlyDictionary<string, IReadOnlyList<LspDiagnostic>> allDiagnostics,
        string? workspaceRoot)
    {
        var total = 0;
        foreach (var pair in allDiagnostics)
        {
            total += pair.Value.Count;
        }

        if (total == 0)
        {
            return Array.Empty<ErrorEntry>();
        }

        var projectName = DeriveProjectName(workspaceRoot);
        var entries = new List<ErrorEntry>(total);

        foreach (var pair in allDiagnostics)
        {
            var filePath = FileUriConverter.ToPath(pair.Key) ?? pair.Key;
            foreach (var diag in pair.Value)
            {
                var data = diag.GetQualorData();
                var ruleKey = !string.IsNullOrWhiteSpace(data?.RuleKey)
                    ? data!.RuleKey
                    : (!string.IsNullOrWhiteSpace(diag.Code) ? diag.Code! : "qualor");
                var helpLink = NormalizeHelpLink(diag.CodeDescription?.Href);
                var line = Math.Max(0, diag.Range?.Start?.Line ?? 0);
                var column = Math.Max(0, diag.Range?.Start?.Character ?? 0);
                var category = string.IsNullOrWhiteSpace(data?.Origin)
                    ? "Qualor"
                    : $"Qualor ({data!.Origin})";

                entries.Add(new ErrorEntry(
                    filePath: filePath,
                    line: line,
                    column: column,
                    message: diag.Message ?? string.Empty,
                    ruleKey: ruleKey,
                    severity: MapSeverity(diag.Severity),
                    category: category,
                    projectName: projectName,
                    helpLink: helpLink));
            }
        }

        entries.Sort((a, b) =>
        {
            var fileCmp = StringComparer.OrdinalIgnoreCase.Compare(a.FilePath, b.FilePath);
            if (fileCmp != 0)
            {
                return fileCmp;
            }

            var lineCmp = a.Line.CompareTo(b.Line);
            if (lineCmp != 0)
            {
                return lineCmp;
            }

            var colCmp = a.Column.CompareTo(b.Column);
            if (colCmp != 0)
            {
                return colCmp;
            }

            return StringComparer.Ordinal.Compare(a.RuleKey, b.RuleKey);
        });

        return entries.ToArray();
    }

    private static string DeriveProjectName(string? workspaceRoot)
    {
        if (string.IsNullOrWhiteSpace(workspaceRoot))
        {
            return "Qualor";
        }

        var name = Path.GetFileName(workspaceRoot!.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        return string.IsNullOrWhiteSpace(name) ? "Qualor" : name;
    }

    private static __VSERRORCATEGORY MapSeverity(int? severity) => severity switch
    {
        1 => __VSERRORCATEGORY.EC_ERROR,
        2 => __VSERRORCATEGORY.EC_WARNING,
        3 or 4 => __VSERRORCATEGORY.EC_MESSAGE,
        _ => __VSERRORCATEGORY.EC_WARNING,
    };

    private static string? NormalizeHelpLink(string? rawHref)
    {
        if (string.IsNullOrWhiteSpace(rawHref))
        {
            return null;
        }

        if (Uri.TryCreate(rawHref!.Trim(), UriKind.Absolute, out var uri) &&
            (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
             uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)))
        {
            return uri.AbsoluteUri;
        }

        return null;
    }

    private sealed class SinkRegistration : IDisposable
    {
        private readonly QualorErrorListSource _owner;

        public SinkRegistration(QualorErrorListSource owner, ITableDataSink sink)
        {
            _owner = owner;
            Sink = sink;
        }

        public ITableDataSink Sink { get; }

        public void Dispose()
        {
            _owner.Unsubscribe(this);
        }
    }

    private sealed class ErrorEntry
    {
        public ErrorEntry(
            string filePath,
            int line,
            int column,
            string message,
            string ruleKey,
            __VSERRORCATEGORY severity,
            string category,
            string projectName,
            string? helpLink)
        {
            FilePath = filePath;
            Line = line;
            Column = column;
            Message = message;
            RuleKey = ruleKey;
            Severity = severity;
            Category = category;
            ProjectName = projectName;
            HelpLink = helpLink;
            IdentityKey = $"{filePath}|{ruleKey}|{line}|{column}|{message}";
        }

        public string FilePath { get; }
        public int Line { get; }
        public int Column { get; }
        public string Message { get; }
        public string RuleKey { get; }
        public __VSERRORCATEGORY Severity { get; }
        public string Category { get; }
        public string ProjectName { get; }
        public string? HelpLink { get; }
        public string IdentityKey { get; }
    }

    private sealed class QualorErrorSnapshot : TableEntriesSnapshotBase
    {
        private readonly ErrorEntry[] _entries;
        private readonly Dictionary<string, int> _indexByKey;

        public QualorErrorSnapshot(int versionNumber, ErrorEntry[] entries)
        {
            VersionNumber = versionNumber;
            _entries = entries;
            _indexByKey = new Dictionary<string, int>(entries.Length, StringComparer.Ordinal);
            for (var i = 0; i < entries.Length; i++)
            {
                if (!_indexByKey.ContainsKey(entries[i].IdentityKey))
                {
                    _indexByKey[entries[i].IdentityKey] = i;
                }
            }
        }

        public override int Count => _entries.Length;

        public override int VersionNumber { get; }

        public override int IndexOf(int currentIndex, ITableEntriesSnapshot newSnapshot)
        {
            if (currentIndex < 0 || currentIndex >= _entries.Length)
            {
                return -1;
            }

            if (newSnapshot is QualorErrorSnapshot target &&
                target._indexByKey.TryGetValue(_entries[currentIndex].IdentityKey, out var nextIndex))
            {
                return nextIndex;
            }

            return -1;
        }

        public override bool TryGetValue(int index, string keyName, out object? content)
        {
            if (index < 0 || index >= _entries.Length)
            {
                content = null;
                return false;
            }

            var entry = _entries[index];
            switch (keyName)
            {
                case StandardTableKeyNames.DocumentName:
                    content = entry.FilePath;
                    return true;
                case StandardTableKeyNames.Line:
                    content = entry.Line;
                    return true;
                case StandardTableKeyNames.Column:
                    content = entry.Column;
                    return true;
                case StandardTableKeyNames.Text:
                    content = entry.Message;
                    return true;
                case StandardTableKeyNames.ErrorCode:
                    content = entry.RuleKey;
                    return true;
                case StandardTableKeyNames.ErrorSeverity:
                    content = entry.Severity;
                    return true;
                case StandardTableKeyNames.BuildTool:
                    content = "Qualor";
                    return true;
                case StandardTableKeyNames.ErrorSource:
                    content = ErrorSource.Other;
                    return true;
                case StandardTableKeyNames.ErrorCategory:
                    content = entry.Category;
                    return true;
                case StandardTableKeyNames.ProjectName:
                    content = entry.ProjectName;
                    return true;
                case StandardTableKeyNames.HelpLink:
                    content = entry.HelpLink;
                    return entry.HelpLink is not null;
                default:
                    content = null;
                    return false;
            }
        }
    }
}
