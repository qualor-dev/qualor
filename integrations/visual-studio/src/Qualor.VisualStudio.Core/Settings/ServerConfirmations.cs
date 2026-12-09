using System;
using System.Collections.Generic;
using System.Linq;

namespace Qualor.VisualStudio.Core.Settings;

/// <summary>
/// Tracks workspace-supplied Qualor server origins explicitly confirmed by the user (case-insensitive).
/// </summary>
public sealed class ServerConfirmations
{
    private readonly HashSet<string> _origins = new(StringComparer.OrdinalIgnoreCase);

    public ServerConfirmations(IEnumerable<string>? initialOrigins = null)
    {
        if (initialOrigins is null)
        {
            return;
        }

        foreach (var raw in initialOrigins)
        {
            Add(raw);
        }
    }

    public IReadOnlyCollection<string> Origins => _origins.ToArray();

    public bool IsConfirmed(string? serverUrl)
    {
        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return false;
        }

        var origin = ServerUrlNormalizer.Origin(normalized);
        return _origins.Contains(origin);
    }

    public bool Add(string? serverUrl)
    {
        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return false;
        }

        var origin = ServerUrlNormalizer.Origin(normalized);
        return _origins.Add(origin);
    }

    public bool Remove(string? serverUrl)
    {
        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return false;
        }

        var origin = ServerUrlNormalizer.Origin(normalized);
        return _origins.Remove(origin);
    }
}
