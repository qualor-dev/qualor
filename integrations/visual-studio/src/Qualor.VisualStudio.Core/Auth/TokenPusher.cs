using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Protocol;

namespace Qualor.VisualStudio.Core.Auth;

/// <summary>
/// Pushes <c>qualor/setToken</c> notifications to the active language server for confirmed server origins,
/// deduplicating unchanged tokens, clearing removed/signed-out servers, and scheduling proactive refreshes.
/// </summary>
public sealed class TokenPusher : IDisposable
{
    public static readonly TimeSpan JitterWindow = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan RetryAfterFailure = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan RetryFloor = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MaxTimerDelay = TimeSpan.FromMilliseconds(int.MaxValue);

    private readonly SessionStore _sessions;
    private readonly TokenRefresher _refresher;
    private readonly Func<IReadOnlyCollection<string>> _activeServersProvider;
    private readonly Action<SetTokenParams> _sendToken;
    private readonly Func<Action, TimeSpan, IDisposable> _scheduleTimer;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<double> _random;
    private readonly RedactingLogger? _logger;

    private readonly object _gate = new();
    private readonly Dictionary<string, SentToken> _lastSent = new(StringComparer.Ordinal);
    private readonly Dictionary<string, IDisposable> _timers = new(StringComparer.Ordinal);
    private readonly HashSet<string> _failedOnce = new(StringComparer.Ordinal);
    private bool _disposed;

    public TokenPusher(
        SessionStore sessions,
        TokenRefresher refresher,
        Func<IReadOnlyCollection<string>> activeServersProvider,
        Action<SetTokenParams> sendToken,
        Func<Action, TimeSpan, IDisposable>? scheduleTimer = null,
        Func<DateTimeOffset>? clock = null,
        Func<double>? random = null,
        RedactingLogger? logger = null)
    {
        _sessions = sessions ?? throw new ArgumentNullException(nameof(sessions));
        _refresher = refresher ?? throw new ArgumentNullException(nameof(refresher));
        _activeServersProvider = activeServersProvider ?? throw new ArgumentNullException(nameof(activeServersProvider));
        _sendToken = sendToken ?? throw new ArgumentNullException(nameof(sendToken));
        _scheduleTimer = scheduleTimer ?? DefaultTimerScheduler;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _random = random ?? CreateDefaultRandom();
        _logger = logger;
    }

    public async Task PushAllAsync(CancellationToken cancellationToken = default)
    {
        var active = SnapshotActiveServers();
        foreach (var serverUrl in active)
        {
            if (IsDisposed())
            {
                return;
            }

            await RefreshAndSendAsync(serverUrl, rejectedAccessToken: null, cancellationToken).ConfigureAwait(false);
        }

        if (IsDisposed())
        {
            return;
        }

        List<(string ServerUrl, SentToken Sent)> removed;
        lock (_gate)
        {
            removed = new List<(string, SentToken)>();
            foreach (var pair in _lastSent)
            {
                if (!active.Contains(pair.Key))
                {
                    removed.Add((pair.Key, pair.Value));
                }
            }
        }

        foreach (var (serverUrl, sent) in removed)
        {
            ClearTimer(serverUrl);
            SendIfChanged(serverUrl, accessToken: null, sent.Kind);
        }
    }

    public async Task OnTokenExpiredAsync(string serverUrl, CancellationToken cancellationToken = default)
    {
        if (IsDisposed() || !SnapshotActiveServers().Contains(serverUrl))
        {
            return;
        }

        string? rejected = null;
        lock (_gate)
        {
            if (_lastSent.TryGetValue(serverUrl, out var sent))
            {
                rejected = sent.Token;
            }
        }

        await RefreshAndSendAsync(serverUrl, rejected, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Clears cached push state and timers when the language server restarts so all tokens are sent anew.
    /// </summary>
    public void Forget()
    {
        List<IDisposable> timersToDispose;
        lock (_gate)
        {
            _lastSent.Clear();
            _failedOnce.Clear();
            timersToDispose = new List<IDisposable>(_timers.Values);
            _timers.Clear();
        }

        foreach (var timer in timersToDispose)
        {
            timer.Dispose();
        }
    }

    public void Dispose()
    {
        List<IDisposable> timersToDispose;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _failedOnce.Clear();
            timersToDispose = new List<IDisposable>(_timers.Values);
            _timers.Clear();
        }

        foreach (var timer in timersToDispose)
        {
            timer.Dispose();
        }
    }

    private async Task RefreshAndSendAsync(
        string serverUrl,
        string? rejectedAccessToken,
        CancellationToken cancellationToken)
    {
        var session = await _refresher.GetCurrentAsync(
            serverUrl,
            rejectedAccessToken,
            margin: null,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (IsDisposed() || !SnapshotActiveServers().Contains(serverUrl))
        {
            return;
        }

        if (session is null)
        {
            ClearTimer(serverUrl);
            SentToken? last;
            lock (_gate)
            {
                _lastSent.TryGetValue(serverUrl, out last);
            }

            if (last is not null)
            {
                SendIfChanged(serverUrl, accessToken: null, last.Kind);
            }

            return;
        }

        SendIfChanged(serverUrl, session.AccessToken, session.Kind);
        if (session.Kind == SessionKind.OAuth)
        {
            Schedule(serverUrl, session.ExpiresAt, session.AccessToken);
        }
        else
        {
            ClearTimer(serverUrl);
        }
    }

    private void SendIfChanged(string serverUrl, string? accessToken, string kind)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            if (_lastSent.TryGetValue(serverUrl, out var last) &&
                string.Equals(last.Token, accessToken, StringComparison.Ordinal) &&
                string.Equals(last.Kind, kind, StringComparison.Ordinal))
            {
                return;
            }

            _lastSent[serverUrl] = new SentToken(accessToken, kind);
        }

        _sendToken(new SetTokenParams
        {
            ServerUrl = serverUrl,
            AccessToken = accessToken,
            Kind = kind,
        });
    }

    private void Schedule(string serverUrl, DateTimeOffset? expiresAt, string armedForToken)
    {
        lock (_gate)
        {
            _failedOnce.Remove(serverUrl);
        }

        if (expiresAt is null)
        {
            ClearTimer(serverUrl);
            return;
        }

        var jitter = TimeSpan.FromMilliseconds(_random() * JitterWindow.TotalMilliseconds);
        var delay = expiresAt.Value - _clock() - TokenRefresher.DefaultRefreshMargin - jitter;
        if (delay < TimeSpan.Zero)
        {
            delay = TimeSpan.Zero;
        }
        else if (delay > MaxTimerDelay)
        {
            delay = MaxTimerDelay;
        }

        Arm(serverUrl, delay, armedForToken);
    }

    private void Arm(string serverUrl, TimeSpan delay, string armedForToken)
    {
        ClearTimer(serverUrl);
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _timers[serverUrl] = _scheduleTimer(() => _ = OnTimerAsync(serverUrl, armedForToken), delay);
        }
    }

    private void Retry(string serverUrl, string armedForToken)
    {
        TimeSpan delay;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            delay = _failedOnce.Contains(serverUrl) ? RetryFloor : RetryAfterFailure;
            _failedOnce.Add(serverUrl);
        }

        Arm(serverUrl, delay, armedForToken);
    }

    private async Task OnTimerAsync(string serverUrl, string armedForToken)
    {
        if (IsDisposed())
        {
            return;
        }

        if (!SnapshotActiveServers().Contains(serverUrl))
        {
            ClearTimer(serverUrl);
            return;
        }

        try
        {
            var widenedMargin = TokenRefresher.DefaultRefreshMargin + JitterWindow;
            var session = await _refresher.GetCurrentAsync(
                serverUrl,
                rejectedAccessToken: null,
                margin: widenedMargin,
                cancellationToken: CancellationToken.None).ConfigureAwait(false);

            if (IsDisposed() || !SnapshotActiveServers().Contains(serverUrl))
            {
                return;
            }

            if (session is null)
            {
                ClearTimer(serverUrl);
                SentToken? last;
                lock (_gate)
                {
                    _lastSent.TryGetValue(serverUrl, out last);
                }

                if (last is not null)
                {
                    SendIfChanged(serverUrl, accessToken: null, last.Kind);
                }

                return;
            }

            SendIfChanged(serverUrl, session.AccessToken, session.Kind);
            if (session.Kind != SessionKind.OAuth)
            {
                ClearTimer(serverUrl);
            }
            else if (string.Equals(session.AccessToken, armedForToken, StringComparison.Ordinal))
            {
                Retry(serverUrl, armedForToken);
            }
            else
            {
                Schedule(serverUrl, session.ExpiresAt, session.AccessToken);
            }
        }
        catch (Exception ex)
        {
            if (IsDisposed())
            {
                return;
            }

            var host = Uri.TryCreate(serverUrl, UriKind.Absolute, out var u) ? u.Authority : serverUrl;
            _logger?.Warn($"Scheduled refresh for {host} failed: {RedactingLogger.Mask(ex.Message)}");
            Retry(serverUrl, armedForToken);
        }
    }

    private HashSet<string> SnapshotActiveServers()
    {
        var active = _activeServersProvider();
        return active is null
            ? new HashSet<string>(StringComparer.Ordinal)
            : new HashSet<string>(active, StringComparer.Ordinal);
    }

    private void ClearTimer(string serverUrl)
    {
        IDisposable? timer = null;
        lock (_gate)
        {
            if (_timers.TryGetValue(serverUrl, out timer))
            {
                _timers.Remove(serverUrl);
            }
        }

        timer?.Dispose();
    }

    private bool IsDisposed()
    {
        lock (_gate)
        {
            return _disposed;
        }
    }

    private static IDisposable DefaultTimerScheduler(Action callback, TimeSpan delay)
    {
        Timer? timer = null;
        timer = new Timer(_ => callback(), null, delay, Timeout.InfiniteTimeSpan);
        return timer;
    }

    private static Func<double> CreateDefaultRandom()
    {
        return () =>
        {
            var bytes = new byte[8];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(bytes);
            var value = BitConverter.ToUInt64(bytes, 0) >> 11;
            return value / (double)(1UL << 53);
        };
    }

    private sealed class SentToken
    {
        public SentToken(string? token, string kind)
        {
            Token = token;
            Kind = kind;
        }

        public string? Token { get; }
        public string Kind { get; }
    }
}
