using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Settings;

namespace Qualor.VisualStudio.Core.Auth;

/// <summary>
/// Keeps per-server OAuth access tokens fresh with single-flight deduplication, proactive
/// pre-expiry refresh, compare-and-set updates, and automatic sign-out on revoked grants.
/// </summary>
public sealed class TokenRefresher
{
    public static readonly TimeSpan DefaultRefreshMargin = TimeSpan.FromMinutes(5);

    private readonly SessionStore _sessions;
    private readonly Func<StoredSession, CancellationToken, Task<TokenRefreshResult>> _refreshAsync;
    private readonly Action<string, string>? _onSignedOut;
    private readonly Func<DateTimeOffset> _clock;
    private readonly RedactingLogger? _logger;
    private readonly object _gate = new();
    private readonly Dictionary<string, Task<StoredSession?>> _inFlight = new(StringComparer.Ordinal);

    public TokenRefresher(
        SessionStore sessions,
        Func<StoredSession, CancellationToken, Task<TokenRefreshResult>> refreshAsync,
        Action<string, string>? onSignedOut = null,
        Func<DateTimeOffset>? clock = null,
        RedactingLogger? logger = null)
    {
        _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
        _refreshAsync = refreshAsync ?? throw new ArgumentNullException(nameof(refreshAsync));
        _onSignedOut = onSignedOut;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _logger = logger;
    }

    public Task<StoredSession?> GetCurrentAsync(
        string serverUrl,
        string? rejectedAccessToken = null,
        TimeSpan? margin = null,
        CancellationToken cancellationToken = default)
    {
        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return Task.FromResult<StoredSession?>(null);
        }

        return JoinAsync(normalized, rejectedAccessToken, margin, mayRerun: true, cancellationToken);
    }

    private async Task<StoredSession?> JoinAsync(
        string normalizedServerUrl,
        string? rejectedAccessToken,
        TimeSpan? margin,
        bool mayRerun,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        Task<StoredSession?> running;
        var startedHere = false;
        lock (_gate)
        {
            if (!_inFlight.TryGetValue(normalizedServerUrl, out running!))
            {
                // Decouple the shared single-flight refresh from Caller 1's CancellationToken so
                // cancelling one waiter never aborts concurrent callers sharing the flight.
                running = RunAndRemoveAsync(normalizedServerUrl, rejectedAccessToken, margin, CancellationToken.None);
                if (!running.IsCompleted)
                {
                    _inFlight[normalizedServerUrl] = running;
                }

                startedHere = true;
            }
        }

        var result = await WaitWithCancellationAsync(running, cancellationToken).ConfigureAwait(false);
        if (!startedHere &&
            mayRerun &&
            rejectedAccessToken is not null &&
            result is not null &&
            string.Equals(result.AccessToken, rejectedAccessToken, StringComparison.Ordinal))
        {
            return await JoinAsync(normalizedServerUrl, rejectedAccessToken, margin, mayRerun: false, cancellationToken)
                .ConfigureAwait(false);
        }

        return result;
    }

    private static async Task<StoredSession?> WaitWithCancellationAsync(
        Task<StoredSession?> task,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.CanBeCanceled && !task.IsCompleted)
        {
            var cancelledTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (cancellationToken.Register(() => cancelledTcs.TrySetResult(true)))
            {
                var completed = await Task.WhenAny(task, cancelledTcs.Task).ConfigureAwait(false);
                if (completed != task)
                {
                    ObserveLateException(task);
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }
        }

        return await task.ConfigureAwait(false);
    }

    private static void ObserveLateException(Task task)
    {
        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private async Task<StoredSession?> RunAndRemoveAsync(
        string normalizedServerUrl,
        string? rejectedAccessToken,
        TimeSpan? margin,
        CancellationToken cancellationToken)
    {
        try
        {
            return await ResolveAsync(normalizedServerUrl, rejectedAccessToken, margin, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                _inFlight.Remove(normalizedServerUrl);
            }
        }
    }

    private async Task<StoredSession?> ResolveAsync(
        string normalizedServerUrl,
        string? rejectedAccessToken,
        TimeSpan? margin,
        CancellationToken cancellationToken)
    {
        var session = await _sessions.GetAsync(normalizedServerUrl, cancellationToken).ConfigureAwait(false);
        if (session is null)
        {
            return null;
        }

        var host = new Uri(normalizedServerUrl, UriKind.Absolute).Authority;
        if (session.Kind == SessionKind.Pat)
        {
            if (rejectedAccessToken is not null &&
                string.Equals(rejectedAccessToken, session.AccessToken, StringComparison.Ordinal))
            {
                await SignOutAsync(
                    normalizedServerUrl,
                    $"The server refused your personal access token for {host}. Sign in again.",
                    cancellationToken).ConfigureAwait(false);
                return null;
            }

            return session;
        }

        if (!IsDueForRefresh(session, rejectedAccessToken, margin))
        {
            return session;
        }

        TokenRefreshResult result;
        try
        {
            result = await _refreshAsync(session, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger?.Warn($"Could not refresh the session for {host}: {RedactingLogger.Mask(ex.Message)}");
            return session;
        }

        return await SettleAsync(normalizedServerUrl, host, session, result, cancellationToken).ConfigureAwait(false);
    }

    private bool IsDueForRefresh(StoredSession session, string? rejectedAccessToken, TimeSpan? margin)
    {
        if (rejectedAccessToken is not null &&
            !string.Equals(rejectedAccessToken, session.AccessToken, StringComparison.Ordinal))
        {
            return false;
        }

        if (rejectedAccessToken is null)
        {
            if (session.ExpiresAt is null)
            {
                return false;
            }

            var remaining = session.ExpiresAt.Value - _clock();
            if (remaining > (margin ?? DefaultRefreshMargin))
            {
                return false;
            }
        }

        return !string.IsNullOrEmpty(session.RefreshToken);
    }

    private async Task<StoredSession?> SettleAsync(
        string normalizedServerUrl,
        string host,
        StoredSession original,
        TokenRefreshResult result,
        CancellationToken cancellationToken)
    {
        if (result.Ok && result.AccessToken is not null && result.RefreshToken is not null && result.ExpiresAt is not null)
        {
            var next = original.CloneWithTokens(result.AccessToken, result.RefreshToken, result.ExpiresAt.Value);
            var latest = await _sessions.GetAsync(normalizedServerUrl, cancellationToken).ConfigureAwait(false);
            if (latest is not null && string.Equals(latest.RefreshToken, original.RefreshToken, StringComparison.Ordinal))
            {
                await _sessions.SaveAsync(next, cancellationToken).ConfigureAwait(false);
                return next;
            }

            return latest;
        }

        if (result.Error == TokenRefreshError.InvalidGrant || result.Error == TokenRefreshError.InvalidClient)
        {
            var latest = await _sessions.GetAsync(normalizedServerUrl, cancellationToken).ConfigureAwait(false);
            if (latest is not null && !string.Equals(latest.RefreshToken, original.RefreshToken, StringComparison.Ordinal))
            {
                return latest;
            }

            await SignOutAsync(
                normalizedServerUrl,
                $"Your Qualor session for {host} ended. Sign in again.",
                cancellationToken).ConfigureAwait(false);
            return null;
        }

        _logger?.Warn($"Could not refresh the session for {host}: {RedactingLogger.Mask(result.ErrorMessage)}");
        return original;
    }

    private async Task SignOutAsync(string normalizedServerUrl, string message, CancellationToken cancellationToken)
    {
        await _sessions.DeleteAsync(normalizedServerUrl, cancellationToken).ConfigureAwait(false);
        _onSignedOut?.Invoke(normalizedServerUrl, message);
    }
}
