using System;
using System.Collections.Generic;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.State;

/// <summary>
/// Thread-safe store of the latest <see cref="QualorBinding"/> and <see cref="EngineStatus"/> entries per folder URI.
/// </summary>
public sealed class BindingStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, QualorBinding> _bindings = new(StringComparer.Ordinal);
    private readonly Dictionary<string, EngineStatus[]> _engines = new(StringComparer.Ordinal);

    public event EventHandler<string>? BindingChanged;
    public event EventHandler<string>? EnginesChanged;

    public void SetBinding(QualorBinding binding)
    {
        if (binding is null)
        {
            throw new ArgumentNullException(nameof(binding));
        }

        var key = NormalizeFolderKey(binding.FolderUri);
        lock (_gate)
        {
            _bindings[key] = binding;
        }

        BindingChanged?.Invoke(this, binding.FolderUri);
    }

    public QualorBinding? GetBinding(string folderUri)
    {
        if (string.IsNullOrWhiteSpace(folderUri))
        {
            return null;
        }

        var key = NormalizeFolderKey(folderUri);
        lock (_gate)
        {
            return _bindings.TryGetValue(key, out var binding) ? binding : null;
        }
    }

    public IReadOnlyList<QualorBinding> GetAllBindings()
    {
        lock (_gate)
        {
            var result = new QualorBinding[_bindings.Count];
            _bindings.Values.CopyTo(result, 0);
            return result;
        }
    }

    public void SetEngines(EnginesParams engines)
    {
        if (engines is null)
        {
            throw new ArgumentNullException(nameof(engines));
        }

        SetEngines(engines.FolderUri, engines.Engines);
    }

    public void SetEngines(string folderUri, IReadOnlyList<EngineStatus> engines)
    {
        if (string.IsNullOrWhiteSpace(folderUri))
        {
            throw new ArgumentException("Folder URI cannot be empty.", nameof(folderUri));
        }

        if (engines is null)
        {
            throw new ArgumentNullException(nameof(engines));
        }

        var key = NormalizeFolderKey(folderUri);
        var copy = engines.Count == 0 ? Array.Empty<EngineStatus>() : CopyEngines(engines);

        lock (_gate)
        {
            _engines[key] = copy;
        }

        EnginesChanged?.Invoke(this, folderUri);
    }

    public IReadOnlyList<EngineStatus>? GetEngines(string folderUri)
    {
        if (string.IsNullOrWhiteSpace(folderUri))
        {
            return null;
        }

        var key = NormalizeFolderKey(folderUri);
        lock (_gate)
        {
            return _engines.TryGetValue(key, out var engines) ? engines : null;
        }
    }

    public void Prune(IEnumerable<string> activeFolderUris)
    {
        if (activeFolderUris is null)
        {
            throw new ArgumentNullException(nameof(activeFolderUris));
        }

        var keep = new HashSet<string>(StringComparer.Ordinal);
        foreach (var uri in activeFolderUris)
        {
            if (!string.IsNullOrWhiteSpace(uri))
            {
                keep.Add(NormalizeFolderKey(uri));
            }
        }

        var removedBindings = new List<string>();
        var removedEngines = new List<string>();

        lock (_gate)
        {
            foreach (var key in new List<string>(_bindings.Keys))
            {
                if (!keep.Contains(key))
                {
                    removedBindings.Add(_bindings[key].FolderUri);
                    _bindings.Remove(key);
                }
            }

            foreach (var key in new List<string>(_engines.Keys))
            {
                if (!keep.Contains(key))
                {
                    removedEngines.Add(key);
                    _engines.Remove(key);
                }
            }
        }

        foreach (var folderUri in removedBindings)
        {
            BindingChanged?.Invoke(this, folderUri);
        }

        foreach (var folderUri in removedEngines)
        {
            EnginesChanged?.Invoke(this, folderUri);
        }
    }

    public void Reset()
    {
        var hadBindings = false;
        var hadEngines = false;
        lock (_gate)
        {
            hadBindings = _bindings.Count > 0;
            hadEngines = _engines.Count > 0;
            _bindings.Clear();
            _engines.Clear();
        }

        if (hadBindings)
        {
            BindingChanged?.Invoke(this, string.Empty);
        }

        if (hadEngines)
        {
            EnginesChanged?.Invoke(this, string.Empty);
        }
    }

    internal static string NormalizeFolderKey(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri))
        {
            return string.Empty;
        }

        var trimmed = uri.Trim();
        var winPath = FileUriConverter.ToPath(trimmed);
        if (winPath is not null)
        {
            var canonical = FileUriConverter.FromPath(winPath).TrimEnd('/');
            return canonical.ToLowerInvariant();
        }

        if (!trimmed.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed;
        }

        var body = trimmed.Substring(5);
        string host;
        string path;
        if (body.StartsWith("//", StringComparison.Ordinal))
        {
            var afterSlashes = body.Substring(2);
            var slash = afterSlashes.IndexOf('/');
            host = (slash < 0 ? afterSlashes : afterSlashes.Substring(0, slash)).ToLowerInvariant();
            path = slash < 0 ? "/" : afterSlashes.Substring(slash);
        }
        else
        {
            host = string.Empty;
            path = body.Length == 0 ? "/" : body;
        }

        try
        {
            path = Uri.UnescapeDataString(path);
        }
        catch (UriFormatException)
        {
            // Keep raw path when percent-encoding is malformed.
        }

        if (path.Length > 1)
        {
            path = path.TrimEnd('/');
            if (path.Length == 0)
            {
                path = "/";
            }
        }

        return $"file://{host}{path}";
    }

    private static EngineStatus[] CopyEngines(IReadOnlyList<EngineStatus> engines)
    {
        var copy = new EngineStatus[engines.Count];
        for (var i = 0; i < engines.Count; i++)
        {
            copy[i] = engines[i];
        }

        return copy;
    }
}
