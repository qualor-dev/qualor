using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Qualor.VisualStudio.Core.Auth;

public sealed class LoopbackCallbackResult
{
    private LoopbackCallbackResult()
    {
    }

    public bool Ok { get; private set; }
    public string? Code { get; private set; }
    public string? ErrorMessage { get; private set; }

    public static LoopbackCallbackResult Success(string code) => new()
    {
        Ok = true,
        Code = code ?? throw new ArgumentNullException(nameof(code)),
    };

    public static LoopbackCallbackResult Failure(string errorMessage) => new()
    {
        Ok = false,
        ErrorMessage = errorMessage ?? throw new ArgumentNullException(nameof(errorMessage)),
    };
}

/// <summary>
/// RFC 8252 loopback HTTP listener bound to <c>http://127.0.0.1:&lt;freePort&gt;/callback</c>
/// for receiving the browser OAuth authorization response.
/// </summary>
public sealed class LoopbackOAuthListener : IDisposable
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromMinutes(5);
    private const int MaxDescriptionLength = 300;

    private const string SuccessHtml =
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Qualor</title></head>" +
        "<body><h1>Signed in to Qualor</h1><p>You can close this tab.</p></body></html>";

    private const string BadStateHtml =
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Qualor</title></head>" +
        "<body><h1>Invalid sign-in state</h1><p>Please return to Visual Studio and try again.</p></body></html>";

    private const string ErrorHtml =
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Qualor</title></head>" +
        "<body><h1>Sign-in was not completed</h1><p>You can close this tab.</p></body></html>";

    private readonly HttpListener _listener;
    private int _disposed;

    public LoopbackOAuthListener()
    {
        (_listener, Port) = StartOnFreeLoopbackPort();
        RedirectUri = $"http://127.0.0.1:{Port}/callback";
    }

    public int Port { get; }
    public string RedirectUri { get; }

    public async Task<LoopbackCallbackResult> WaitForCallbackAsync(
        string expectedState,
        string? expectedIssuer = null,
        bool requireIssuer = false,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(expectedState))
        {
            throw new ArgumentException("Expected state cannot be empty.", nameof(expectedState));
        }

        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(LoopbackOAuthListener));
        }

        var effectiveTimeout = timeout ?? DefaultTimeout;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);

        using var reg = timeoutCts.Token.Register(StopListener);
        try
        {
            while (!timeoutCts.Token.IsCancellationRequested)
            {
                HttpListenerContext context;
                try
                {
                    context = await _listener.GetContextAsync().ConfigureAwait(false);
                }
                catch (Exception) when (timeoutCts.Token.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
                {
                    break;
                }

                var outcome = await HandleContextAsync(context, expectedState, expectedIssuer, requireIssuer)
                    .ConfigureAwait(false);
                if (outcome is not null)
                {
                    return outcome;
                }
            }

            if (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException("The sign-in was cancelled.", cancellationToken);
            }

            return LoopbackCallbackResult.Failure("The sign-in timed out. Try again.");
        }
        finally
        {
            StopListener();
        }
    }

    private static async Task<LoopbackCallbackResult?> HandleContextAsync(
        HttpListenerContext context,
        string expectedState,
        string? expectedIssuer,
        bool requireIssuer)
    {
        var path = context.Request.Url?.AbsolutePath ?? "/";
        if (!string.Equals(path, "/callback", StringComparison.Ordinal))
        {
            await WriteHtmlAsync(context.Response, 404, ErrorHtml).ConfigureAwait(false);
            return null;
        }

        if (!string.Equals(context.Request.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase))
        {
            await WriteHtmlAsync(context.Response, 405, ErrorHtml).ConfigureAwait(false);
            return null;
        }

        var query = ParseQuery(context.Request.Url?.Query);
        query.TryGetValue("state", out var state);
        if (string.IsNullOrEmpty(state) || !string.Equals(state, expectedState, StringComparison.Ordinal))
        {
            await WriteHtmlAsync(context.Response, 400, BadStateHtml).ConfigureAwait(false);
            return null;
        }

        if (expectedIssuer is not null)
        {
            var hasIss = query.TryGetValue("iss", out var iss) && !string.IsNullOrEmpty(iss);
            if (requireIssuer && !hasIss)
            {
                await WriteHtmlAsync(context.Response, 400, ErrorHtml).ConfigureAwait(false);
                return LoopbackCallbackResult.Failure("The answer came from another server.");
            }

            if (hasIss && !string.Equals(iss, expectedIssuer, StringComparison.Ordinal))
            {
                await WriteHtmlAsync(context.Response, 400, ErrorHtml).ConfigureAwait(false);
                return LoopbackCallbackResult.Failure("The answer came from another server.");
            }
        }

        if (query.TryGetValue("error", out var error) && !string.IsNullOrEmpty(error))
        {
            await WriteHtmlAsync(context.Response, 200, ErrorHtml).ConfigureAwait(false);
            query.TryGetValue("error_description", out var description);
            var cleanDesc = CleanControlChars(description);
            var msg = string.IsNullOrEmpty(cleanDesc)
                ? $"The server refused the sign-in ({CleanControlChars(error)})."
                : cleanDesc;
            return LoopbackCallbackResult.Failure(msg);
        }

        if (query.TryGetValue("code", out var code) && !string.IsNullOrEmpty(code))
        {
            await WriteHtmlAsync(context.Response, 200, SuccessHtml).ConfigureAwait(false);
            return LoopbackCallbackResult.Success(code!);
        }

        await WriteHtmlAsync(context.Response, 400, ErrorHtml).ConfigureAwait(false);
        return LoopbackCallbackResult.Failure("The server answered without a code.");
    }

    private static (HttpListener Listener, int Port) StartOnFreeLoopbackPort()
    {
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var port = ReserveFreePort();
            var listener = new HttpListener();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            try
            {
                listener.Start();
                return (listener, port);
            }
            catch (HttpListenerException)
            {
                listener.Close();
            }
        }

        throw new InvalidOperationException("Unable to bind an ephemeral loopback port for OAuth callback.");
    }

    private static int ReserveFreePort()
    {
        var tcp = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            tcp.Start();
            return ((IPEndPoint)tcp.LocalEndpoint).Port;
        }
        finally
        {
            tcp.Stop();
        }
    }

    private static Dictionary<string, string> ParseQuery(string? rawQuery)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(rawQuery))
        {
            return result;
        }

        var trimmed = rawQuery![0] == '?' ? rawQuery.Substring(1) : rawQuery;
        foreach (var pair in trimmed.Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq < 0)
            {
                var k = SafeUnescape(pair);
                if (!string.IsNullOrEmpty(k))
                {
                    result[k] = string.Empty;
                }
            }
            else
            {
                var k = SafeUnescape(pair.Substring(0, eq));
                var v = SafeUnescape(pair.Substring(eq + 1));
                if (!string.IsNullOrEmpty(k))
                {
                    result[k] = v;
                }
            }
        }

        return result;
    }

    private static string SafeUnescape(string value)
    {
        try
        {
            return Uri.UnescapeDataString(value.Replace('+', ' '));
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string CleanControlChars(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(input!.Length, MaxDescriptionLength));
        for (var i = 0; i < input.Length && sb.Length < MaxDescriptionLength; i++)
        {
            var ch = input[i];
            if (ch >= 0x20 && ch != 0x7F && !(ch >= 0x80 && ch <= 0x9F))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString();
    }

    private static async Task WriteHtmlAsync(HttpListenerResponse response, int statusCode, string html)
    {
        var bytes = Encoding.UTF8.GetBytes(html);
        try
        {
            response.StatusCode = statusCode;
            response.ContentType = "text/html; charset=utf-8";
            response.Headers["Cache-Control"] = "no-store";
            response.ContentLength64 = bytes.Length;
            await response.OutputStream.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
        }
        catch (HttpListenerException)
        {
            // Ignore client disconnect during response write.
        }
        catch (IOException)
        {
            // Ignore aborted socket stream during response write.
        }
        catch (ObjectDisposedException)
        {
            // Ignore disposed response stream.
        }
        finally
        {
            try
            {
                response.Close();
            }
            catch
            {
                // Ignore client disconnect on close.
            }
        }
    }

    private void StopListener()
    {
        try
        {
            if (_listener.IsListening)
            {
                _listener.Stop();
            }

            _listener.Close();
        }
        catch
        {
            // Ignore shutdown errors.
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            StopListener();
        }
    }
}
