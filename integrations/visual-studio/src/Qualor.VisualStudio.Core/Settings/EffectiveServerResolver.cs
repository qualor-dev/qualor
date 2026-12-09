using System;
using System.Collections.Generic;

namespace Qualor.VisualStudio.Core.Settings;

/// <summary>
/// Validates and normalizes Qualor server URLs: HTTPS anywhere, or plain HTTP to loopback only.
/// </summary>
public static class ServerUrlNormalizer
{
    public static string? Normalize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var text = raw!.Trim();
        if (text.IndexOf('?') >= 0 || text.IndexOf('#') >= 0)
        {
            return null;
        }

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri))
        {
            return null;
        }

        var isHttps = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
        var isLoopbackHttp =
            uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
            IsLoopbackHost(uri.Host);

        if (!isHttps && !isLoopbackHttp)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || HasAuthorityAtSign(text) || string.IsNullOrEmpty(uri.Host))
        {
            return null;
        }

        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            return null;
        }

        var origin = uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped);
        var path = uri.AbsolutePath.TrimEnd('/');
        return origin + path;
    }

    public static string Origin(string normalizedUrl)
    {
        var normalized = Normalize(normalizedUrl);
        if (normalized is null)
        {
            throw new ArgumentException("Server URL must be a valid https:// or loopback http:// URL.", nameof(normalizedUrl));
        }

        var uri = new Uri(normalized, UriKind.Absolute);
        return uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped);
    }

    private static bool IsLoopbackHost(string host)
    {
        return host.Equals("127.0.0.1", StringComparison.Ordinal) ||
               host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
               host.Equals("[::1]", StringComparison.Ordinal) ||
               host.Equals("::1", StringComparison.Ordinal);
    }

    private static bool HasAuthorityAtSign(string text)
    {
        var schemeSep = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep < 0)
        {
            return false;
        }

        var afterScheme = schemeSep + 3;
        var pathSep = text.IndexOf('/', afterScheme);
        var authority = pathSep >= 0 ? text.Substring(afterScheme, pathSep - afterScheme) : text.Substring(afterScheme);
        return authority.IndexOf('@') >= 0;
    }
}

/// <summary>
/// Resolves the effective Qualor server URL under Decision 2B: user-global URL is immediately ready,
/// while workspace-supplied <c>.qualor-vs.json</c> URLs require prior origin confirmation unless matching
/// the user's own configured server origin.
/// </summary>
public static class EffectiveServerResolver
{
    public const string InvalidServerUrlMessage = "qualor.serverUrl is not an http(s) address.";

    public static EffectiveServer Resolve(
        string? userServerUrl,
        string? workspaceServerUrl,
        IReadOnlyCollection<string> confirmedOrigins)
    {
        var hasUser = !string.IsNullOrWhiteSpace(userServerUrl);
        var hasWorkspace = !string.IsNullOrWhiteSpace(workspaceServerUrl);

        if (!hasWorkspace)
        {
            if (!hasUser)
            {
                return EffectiveServer.None();
            }

            var normalizedUser = ServerUrlNormalizer.Normalize(userServerUrl);
            if (normalizedUser is null)
            {
                return EffectiveServer.Invalid(InvalidServerUrlMessage);
            }

            return EffectiveServer.Ready(
                normalizedUser,
                ServerUrlNormalizer.Origin(normalizedUser),
                EffectiveServerSource.User);
        }

        var normalizedWorkspace = ServerUrlNormalizer.Normalize(workspaceServerUrl);
        if (normalizedWorkspace is null)
        {
            return EffectiveServer.Invalid(InvalidServerUrlMessage);
        }

        var workspaceOrigin = ServerUrlNormalizer.Origin(normalizedWorkspace);
        if (hasUser)
        {
            var normalizedUser = ServerUrlNormalizer.Normalize(userServerUrl);
            if (normalizedUser is not null &&
                string.Equals(
                    ServerUrlNormalizer.Origin(normalizedUser),
                    workspaceOrigin,
                    StringComparison.OrdinalIgnoreCase))
            {
                return EffectiveServer.Ready(normalizedWorkspace, workspaceOrigin, EffectiveServerSource.User);
            }
        }

        if (IsOriginConfirmed(workspaceOrigin, confirmedOrigins))
        {
            return EffectiveServer.Ready(normalizedWorkspace, workspaceOrigin, EffectiveServerSource.Workspace);
        }

        return EffectiveServer.ConfirmationRequired(workspaceOrigin, normalizedWorkspace);
    }

    private static bool IsOriginConfirmed(string targetOrigin, IReadOnlyCollection<string>? confirmedOrigins)
    {
        if (confirmedOrigins is null || confirmedOrigins.Count == 0)
        {
            return false;
        }

        foreach (var entry in confirmedOrigins)
        {
            var normalized = ServerUrlNormalizer.Normalize(entry);
            var candidateOrigin = normalized is not null ? ServerUrlNormalizer.Origin(normalized) : entry;
            if (string.Equals(candidateOrigin, targetOrigin, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
