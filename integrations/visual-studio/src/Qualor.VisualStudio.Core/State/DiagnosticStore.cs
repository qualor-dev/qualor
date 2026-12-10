using System;
using System.Collections.Generic;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.State;

public sealed class DiagnosticsChangedEventArgs : EventArgs
{
    public DiagnosticsChangedEventArgs(string? documentUri)
    {
        DocumentUri = documentUri;
    }

    /// <summary>
    /// The affected document URI, or <see langword="null"/> when all diagnostics were cleared.
    /// </summary>
    public string? DocumentUri { get; }
}

/// <summary>
/// Thread-safe store of active Qualor LSP diagnostics keyed by normalized document URI.
/// </summary>
public sealed class DiagnosticStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private long _directSequence;

    public event EventHandler<DiagnosticsChangedEventArgs>? DiagnosticsChanged;

    public int TotalCount
    {
        get
        {
            lock (_gate)
            {
                var total = 0;
                foreach (var entry in _entries.Values)
                {
                    total += entry.Items.Length;
                }

                return total;
            }
        }
    }

    public void SetDiagnostics(string documentUri, IReadOnlyList<LspDiagnostic> diagnostics)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            throw new ArgumentException("Document URI cannot be empty.", nameof(documentUri));
        }

        if (diagnostics is null)
        {
            throw new ArgumentNullException(nameof(diagnostics));
        }

        ApplyVersioned(documentUri, version: null, diagnostics);
    }

    public IReadOnlyList<LspDiagnostic> GetDiagnostics(string documentUri)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            return Array.Empty<LspDiagnostic>();
        }

        var (key, _) = NormalizeDocumentUri(documentUri);
        lock (_gate)
        {
            return _entries.TryGetValue(key, out var entry)
                ? entry.Items
                : Array.Empty<LspDiagnostic>();
        }
    }

    public IReadOnlyList<LspDiagnostic> GetDiagnosticsAtLine(string documentUri, int zeroBasedLine)
    {
        if (zeroBasedLine < 0)
        {
            return Array.Empty<LspDiagnostic>();
        }

        var items = GetDiagnostics(documentUri);
        if (items.Count == 0)
        {
            return Array.Empty<LspDiagnostic>();
        }

        var matches = new List<LspDiagnostic>();
        foreach (var diagnostic in items)
        {
            var start = diagnostic.Range.Start.Line;
            var end = diagnostic.Range.End.Line;
            if (zeroBasedLine >= start && zeroBasedLine <= end)
            {
                matches.Add(diagnostic);
            }
        }

        return matches;
    }

    public IReadOnlyDictionary<string, IReadOnlyList<LspDiagnostic>> GetAllDiagnostics()
    {
        lock (_gate)
        {
            var snapshot = new Dictionary<string, IReadOnlyList<LspDiagnostic>>(_entries.Count, StringComparer.Ordinal);
            foreach (var pair in _entries)
            {
                if (!pair.Value.IsTombstone)
                {
                    snapshot[pair.Value.DisplayUri] = pair.Value.Items;
                }
            }

            return snapshot;
        }
    }

    public void Clear(string documentUri)
    {
        if (string.IsNullOrWhiteSpace(documentUri))
        {
            return;
        }

        ApplyVersioned(documentUri, version: null, diagnostics: null);
    }

    public void ClearAll()
    {
        bool hadEntries;
        lock (_gate)
        {
            hadEntries = false;
            foreach (var entry in _entries.Values)
            {
                if (!entry.IsTombstone)
                {
                    hadEntries = true;
                    break;
                }
            }

            _entries.Clear();
            _directSequence++;
        }

        if (hadEntries)
        {
            DiagnosticsChanged?.Invoke(this, new DiagnosticsChangedEventArgs(null));
        }
    }

    internal void ApplyVersioned(string documentUri, long? version, IReadOnlyList<LspDiagnostic>? diagnostics)
    {
        var (key, displayUri) = NormalizeDocumentUri(documentUri);
        var notify = false;

        lock (_gate)
        {
            var effectiveVersion = version ?? ++_directSequence;
            if (_entries.TryGetValue(key, out var existing))
            {
                if (effectiveVersion < existing.Version)
                {
                    return;
                }
            }
            else if (diagnostics is null)
            {
                if (version.HasValue)
                {
                    _entries[key] = new Entry(displayUri, effectiveVersion, Array.Empty<LspDiagnostic>(), isTombstone: true);
                }

                return;
            }

            if (diagnostics is null)
            {
                var hadLiveEntry = existing is not null && !existing.IsTombstone;
                if (version.HasValue)
                {
                    _entries[key] = new Entry(
                        existing?.DisplayUri ?? displayUri,
                        effectiveVersion,
                        Array.Empty<LspDiagnostic>(),
                        isTombstone: true);
                }
                else
                {
                    _entries.Remove(key);
                }

                notify = hadLiveEntry;
            }
            else
            {
                var copy = CopyDiagnostics(diagnostics);
                var hadLiveEntry = existing is not null && !existing.IsTombstone;
                _entries[key] = new Entry(displayUri, effectiveVersion, copy, isTombstone: false);
                notify = copy.Length > 0 || hadLiveEntry;
            }

            if (effectiveVersion > _directSequence)
            {
                _directSequence = effectiveVersion;
            }
        }

        if (notify)
        {
            DiagnosticsChanged?.Invoke(this, new DiagnosticsChangedEventArgs(displayUri));
        }
    }

    private static LspDiagnostic[] CopyDiagnostics(IReadOnlyList<LspDiagnostic> diagnostics)
    {
        if (diagnostics.Count == 0)
        {
            return Array.Empty<LspDiagnostic>();
        }

        var copy = new LspDiagnostic[diagnostics.Count];
        for (var i = 0; i < diagnostics.Count; i++)
        {
            copy[i] = diagnostics[i];
        }

        return copy;
    }

    internal static (string Key, string DisplayUri) NormalizeDocumentUri(string uri)
    {
        var trimmed = uri.Trim();
        var winPath = FileUriConverter.ToPath(trimmed);
        if (winPath is not null)
        {
            var canonical = FileUriConverter.FromPath(winPath);
            return (canonical.ToLowerInvariant(), canonical);
        }

        return (trimmed, trimmed);
    }

    private sealed class Entry
    {
        public Entry(string displayUri, long version, LspDiagnostic[] items, bool isTombstone)
        {
            DisplayUri = displayUri;
            Version = version;
            Items = items;
            IsTombstone = isTombstone;
        }

        public string DisplayUri { get; }
        public long Version { get; }
        public LspDiagnostic[] Items { get; }
        public bool IsTombstone { get; }
    }
}
