using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Lsp;
using Qualor.VisualStudio.Core.Settings;

namespace Qualor.VisualStudio.Core.Auth;

public enum TokenRefreshError
{
    None,
    InvalidGrant,
    InvalidClient,
    Other,
}

public sealed class TokenRefreshResult
{
    private TokenRefreshResult()
    {
    }

    public bool Ok { get; private set; }
    public string? AccessToken { get; private set; }
    public string? RefreshToken { get; private set; }
    public DateTimeOffset? ExpiresAt { get; private set; }
    public IReadOnlyList<string> Scopes { get; private set; } = Array.Empty<string>();
    public TokenRefreshError Error { get; private set; }
    public string? ErrorMessage { get; private set; }

    public static TokenRefreshResult Success(
        string accessToken,
        string refreshToken,
        DateTimeOffset expiresAt,
        IReadOnlyList<string> scopes) => new()
    {
        Ok = true,
        AccessToken = accessToken ?? throw new ArgumentNullException(nameof(accessToken)),
        RefreshToken = refreshToken ?? throw new ArgumentNullException(nameof(refreshToken)),
        ExpiresAt = expiresAt,
        Scopes = scopes ?? Array.Empty<string>(),
        Error = TokenRefreshError.None,
    };

    public static TokenRefreshResult Failure(TokenRefreshError error, string message) => new()
    {
        Ok = false,
        Error = error,
        ErrorMessage = message ?? throw new ArgumentNullException(nameof(message)),
    };
}

public sealed class PatValidationResult
{
    private PatValidationResult()
    {
    }

    public bool Ok { get; private set; }
    public SessionAccount? Account { get; private set; }
    public string? ServerVersion { get; private set; }
    public string? ErrorMessage { get; private set; }

    public static PatValidationResult Success(SessionAccount account, string serverVersion) => new()
    {
        Ok = true,
        Account = account ?? throw new ArgumentNullException(nameof(account)),
        ServerVersion = serverVersion ?? throw new ArgumentNullException(nameof(serverVersion)),
    };

    public static PatValidationResult Failure(string errorMessage) => new()
    {
        Ok = false,
        ErrorMessage = errorMessage ?? throw new ArgumentNullException(nameof(errorMessage)),
    };
}

public sealed class OAuthSignInException : Exception
{
    public OAuthSignInException(string message, bool requiresPatFallback = false)
        : base(message)
    {
        RequiresPatFallback = requiresPatFallback;
    }

    public bool RequiresPatFallback { get; }
}

/// <summary>
/// Orchestrates OAuth 2.0 + PKCE browser sign-in, token exchange, refresh, revocation,
/// and Personal Access Token validation against a Qualor server.
/// </summary>
public sealed class OAuthClient
{
    public const string MinimumServerVersion = "0.16.0";

    private static readonly Regex AccessTokenRegex = new("^qlr_oat_[0-9A-Za-z]{32}$", RegexOptions.Compiled);
    private static readonly Regex RefreshTokenRegex = new("^qlr_ort_[0-9A-Za-z]{32}$", RegexOptions.Compiled);
    private static readonly Regex PatRegex = new("^qlr_pat_[0-9A-Za-z]{32}$", RegexOptions.Compiled);
    private static readonly Regex VersionRegex = new(@"^(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled);

    private readonly ISecretStore _secretStore;
    private readonly HttpClient? _httpClient;
    private readonly SessionStore? _sessionStore;
    private readonly Func<DateTimeOffset> _clock;
    private readonly string? _caFile;
    private readonly RedactingLogger? _logger;

    public OAuthClient(
        ISecretStore secretStore,
        HttpClient? httpClient = null,
        SessionStore? sessionStore = null,
        Func<DateTimeOffset>? clock = null,
        string? caFile = null,
        RedactingLogger? logger = null)
    {
        _secretStore = secretStore ?? throw new ArgumentNullException(nameof(secretStore));
        _httpClient = httpClient;
        _sessionStore = sessionStore;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _caFile = caFile;
        _logger = logger;
    }

    public Task<StoredSession> SignInAsync(
        string serverUrl,
        Action<string> openBrowser,
        CancellationToken cancellationToken = default)
    {
        return SignInAsync(serverUrl, openBrowser, timeout: null, preferDcr: false, cancellationToken);
    }

    public async Task<StoredSession> SignInAsync(
        string serverUrl,
        Action<string> openBrowser,
        TimeSpan? timeout,
        bool preferDcr = false,
        CancellationToken cancellationToken = default)
    {
        if (openBrowser is null)
        {
            throw new ArgumentNullException(nameof(openBrowser));
        }

        var normalizedServer = ServerUrlNormalizer.Normalize(serverUrl)
            ?? throw new ArgumentException("Server URL must be a valid https:// or loopback http:// URL.", nameof(serverUrl));

        using var ownedHttp = _httpClient is null
            ? new HttpClient(CustomCaHttpHandler.Create(_caFile, allowAutoRedirect: false), disposeHandler: true)
            : null;
        var http = _httpClient ?? ownedHttp!;

        var discovery = await MetadataClient.DiscoverAsync(normalizedServer, http, cancellationToken)
            .ConfigureAwait(false);
        if (!discovery.Ok || discovery.Metadata is null)
        {
            throw new OAuthSignInException(
                discovery.ErrorMessage ?? "OAuth sign-in is unavailable on this server.",
                requiresPatFallback: true);
        }

        var metadata = discovery.Metadata;
        var installIdStore = new InstallIdStore(_secretStore);
        var installId = await installIdStore.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        var storedDcr = await ClientChoice.ReadStoredDcrAsync(_secretStore, normalizedServer, cancellationToken)
            .ConfigureAwait(false);

        using var listener = new LoopbackOAuthListener();
        var redirectUri = listener.RedirectUri;

        var choice = ClientChoice.Choose(
            metadata,
            redirectUri,
            installId,
            storedDcr,
            preferDcr,
            ClientChoice.DefaultAppName);

        if (choice.Kind == ClientChoiceKind.Token)
        {
            throw new OAuthSignInException(
                choice.Reason ?? "This server requires a personal access token.",
                requiresPatFallback: true);
        }

        string clientId;
        if (choice.Kind == ClientChoiceKind.Register)
        {
            var reg = await ClientChoice.RegisterClientAsync(metadata, redirectUri, http, cancellationToken)
                .ConfigureAwait(false);
            if (!reg.Ok || reg.Client is null)
            {
                throw new OAuthSignInException(
                    reg.ErrorMessage ?? "Dynamic client registration failed.",
                    requiresPatFallback: true);
            }

            await ClientChoice.WriteStoredDcrAsync(_secretStore, normalizedServer, reg.Client, cancellationToken)
                .ConfigureAwait(false);
            clientId = reg.Client.ClientId;
        }
        else
        {
            clientId = choice.ClientId!;
        }

        var verifier = PkceHelper.CreateVerifier();
        var challenge = PkceHelper.CreateChallenge(verifier);
        var state = PkceHelper.CreateState();
        var authorizeUrl = BuildAuthorizeUrl(metadata, clientId, redirectUri, state, challenge);

        var waitTask = listener.WaitForCallbackAsync(
            expectedState: state,
            expectedIssuer: metadata.Issuer,
            requireIssuer: metadata.AuthorizationResponseIssSupported,
            timeout: timeout,
            cancellationToken: cancellationToken);

        openBrowser(authorizeUrl);

        var callback = await waitTask.ConfigureAwait(false);
        if (!callback.Ok || string.IsNullOrEmpty(callback.Code))
        {
            throw new OAuthSignInException(
                callback.ErrorMessage ?? "The sign-in did not complete.",
                requiresPatFallback: false);
        }

        var tokenResult = await ExchangeCodeAsync(
            metadata,
            clientId,
            callback.Code!,
            verifier,
            redirectUri,
            http,
            _clock,
            cancellationToken).ConfigureAwait(false);

        if (!tokenResult.Ok || tokenResult.AccessToken is null)
        {
            throw new OAuthSignInException(
                tokenResult.ErrorMessage ?? "The server refused the authorization code.",
                requiresPatFallback: false);
        }

        var account = await FetchAccountAsync(normalizedServer, tokenResult.AccessToken, http, cancellationToken)
            .ConfigureAwait(false);
        if (account is null)
        {
            throw new OAuthSignInException("The server did not accept the new sign-in.", requiresPatFallback: false);
        }

        var session = new StoredSession
        {
            ServerUrl = normalizedServer,
            Kind = SessionKind.OAuth,
            AccessToken = tokenResult.AccessToken,
            RefreshToken = tokenResult.RefreshToken,
            ExpiresAt = tokenResult.ExpiresAt,
            ClientId = clientId,
            Issuer = metadata.Issuer,
            TokenEndpoint = metadata.TokenEndpoint,
            RevocationEndpoint = metadata.RevocationEndpoint,
            Account = account,
            CreatedAt = _clock(),
        };

        if (_sessionStore is not null)
        {
            await _sessionStore.SaveAsync(session, cancellationToken).ConfigureAwait(false);
        }

        _logger?.Info($"Signed in to {new Uri(normalizedServer, UriKind.Absolute).Authority}.");
        return session;
    }

    public async Task<StoredSession> SignInWithPatAsync(
        string serverUrl,
        string personalAccessToken,
        CancellationToken cancellationToken = default)
    {
        var normalizedServer = ServerUrlNormalizer.Normalize(serverUrl)
            ?? throw new ArgumentException("Server URL must be a valid https:// or loopback http:// URL.", nameof(serverUrl));

        var trimmed = (personalAccessToken ?? string.Empty).Trim();
        var formatProblem = PatFormatProblem(trimmed);
        if (formatProblem is not null)
        {
            throw new OAuthSignInException(formatProblem);
        }

        using var ownedHttp = _httpClient is null
            ? new HttpClient(CustomCaHttpHandler.Create(_caFile, allowAutoRedirect: false), disposeHandler: true)
            : null;
        var http = _httpClient ?? ownedHttp!;

        var check = await ValidatePersonalAccessTokenAsync(normalizedServer, trimmed, http, cancellationToken)
            .ConfigureAwait(false);
        if (!check.Ok || check.Account is null)
        {
            throw new OAuthSignInException(check.ErrorMessage ?? "The server refused this token.");
        }

        var session = new StoredSession
        {
            ServerUrl = normalizedServer,
            Kind = SessionKind.Pat,
            AccessToken = trimmed,
            Account = check.Account,
            CreatedAt = _clock(),
        };

        if (_sessionStore is not null)
        {
            await _sessionStore.SaveAsync(session, cancellationToken).ConfigureAwait(false);
        }

        return session;
    }

    public async Task<bool> SignOutAsync(string serverUrl, CancellationToken cancellationToken = default)
    {
        if (_sessionStore is null)
        {
            return false;
        }

        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return false;
        }

        var session = await _sessionStore.GetAsync(normalized, cancellationToken).ConfigureAwait(false);
        if (session is null)
        {
            return false;
        }

        if (session.Kind == SessionKind.OAuth &&
            !string.IsNullOrEmpty(session.RefreshToken) &&
            !string.IsNullOrEmpty(session.RevocationEndpoint) &&
            !string.IsNullOrEmpty(session.ClientId))
        {
            using var ownedHttp = _httpClient is null
                ? new HttpClient(CustomCaHttpHandler.Create(_caFile, allowAutoRedirect: false), disposeHandler: true)
                : null;
            var http = _httpClient ?? ownedHttp!;
            await RevokeRefreshTokenAsync(session, http, cancellationToken).ConfigureAwait(false);
        }

        await _sessionStore.DeleteAsync(normalized, cancellationToken).ConfigureAwait(false);
        return true;
    }

    public static string BuildAuthorizeUrl(
        AuthServerMetadata metadata,
        string clientId,
        string redirectUri,
        string state,
        string codeChallenge)
    {
        if (metadata is null)
        {
            throw new ArgumentNullException(nameof(metadata));
        }

        var pairs = new[]
        {
            new KeyValuePair<string, string>("response_type", "code"),
            new KeyValuePair<string, string>("client_id", clientId),
            new KeyValuePair<string, string>("redirect_uri", redirectUri),
            new KeyValuePair<string, string>("scope", "api:read api:write"),
            new KeyValuePair<string, string>("state", state),
            new KeyValuePair<string, string>("code_challenge", codeChallenge),
            new KeyValuePair<string, string>("code_challenge_method", "S256"),
            new KeyValuePair<string, string>("resource", MetadataClient.ApiResource(metadata.Issuer)),
        };

        var sb = new StringBuilder();
        for (var i = 0; i < pairs.Length; i++)
        {
            if (i > 0)
            {
                sb.Append('&');
            }

            sb.Append(Uri.EscapeDataString(pairs[i].Key));
            sb.Append('=');
            sb.Append(Uri.EscapeDataString(pairs[i].Value));
        }

        var separator = metadata.AuthorizationEndpoint.IndexOf('?') >= 0 ? "&" : "?";
        return $"{metadata.AuthorizationEndpoint}{separator}{sb}";
    }

    public static async Task<TokenRefreshResult> ExchangeCodeAsync(
        AuthServerMetadata metadata,
        string clientId,
        string code,
        string verifier,
        string redirectUri,
        HttpClient http,
        Func<DateTimeOffset>? clock = null,
        CancellationToken cancellationToken = default)
    {
        if (metadata is null)
        {
            throw new ArgumentNullException(nameof(metadata));
        }

        if (http is null)
        {
            throw new ArgumentNullException(nameof(http));
        }

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["code_verifier"] = verifier,
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["resource"] = MetadataClient.ApiResource(metadata.Issuer),
        };

        return await PostTokenEndpointAsync(metadata.TokenEndpoint, form, http, clock ?? (() => DateTimeOffset.UtcNow), cancellationToken)
            .ConfigureAwait(false);
    }

    public static async Task<TokenRefreshResult> RefreshTokensAsync(
        StoredSession session,
        HttpClient http,
        Func<DateTimeOffset>? clock = null,
        CancellationToken cancellationToken = default)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        if (http is null)
        {
            throw new ArgumentNullException(nameof(http));
        }

        if (string.IsNullOrEmpty(session.TokenEndpoint) ||
            string.IsNullOrEmpty(session.Issuer) ||
            string.IsNullOrEmpty(session.ClientId) ||
            string.IsNullOrEmpty(session.RefreshToken))
        {
            return TokenRefreshResult.Failure(TokenRefreshError.InvalidGrant, "The sign-in session is incomplete.");
        }

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = session.RefreshToken!,
            ["client_id"] = session.ClientId!,
            ["resource"] = MetadataClient.ApiResource(session.Issuer!),
        };

        return await PostTokenEndpointAsync(session.TokenEndpoint!, form, http, clock ?? (() => DateTimeOffset.UtcNow), cancellationToken)
            .ConfigureAwait(false);
    }

    public static async Task<bool> RevokeRefreshTokenAsync(
        StoredSession session,
        HttpClient http,
        CancellationToken cancellationToken = default)
    {
        if (session is null ||
            http is null ||
            string.IsNullOrEmpty(session.RevocationEndpoint) ||
            string.IsNullOrEmpty(session.ClientId) ||
            string.IsNullOrEmpty(session.RefreshToken))
        {
            return false;
        }

        try
        {
            var form = new Dictionary<string, string>
            {
                ["token"] = session.RefreshToken!,
                ["token_type_hint"] = "refresh_token",
                ["client_id"] = session.ClientId!,
            };
            using var request = CreateFormPost(session.RevocationEndpoint!, form);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
            return (int)response.StatusCode == 200;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    public static string? PatFormatProblem(string? token)
    {
        if (token is null)
        {
            return "This is not a Qualor personal access token.";
        }

        if (PatRegex.IsMatch(token))
        {
            return null;
        }

        if (token.StartsWith("qlr_prj_", StringComparison.Ordinal))
        {
            return "This is a project analysis token. Create a personal access token in Qualor: your account, Tokens.";
        }

        return "This is not a Qualor personal access token.";
    }

    public static async Task<PatValidationResult> ValidatePersonalAccessTokenAsync(
        string serverUrl,
        string token,
        HttpClient http,
        CancellationToken cancellationToken = default)
    {
        if (http is null)
        {
            throw new ArgumentNullException(nameof(http));
        }

        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return PatValidationResult.Failure("Server URL is invalid.");
        }

        var host = new Uri(normalized, UriKind.Absolute).Authority;
        var noServer = $"No Qualor server answered at {host}.";

        using (var verReq = new HttpRequestMessage(HttpMethod.Get, $"{normalized}/api/v0/system/version"))
        {
            verReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            verReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var verResp = await http.SendAsync(verReq, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);

            var status = (int)verResp.StatusCode;
            if (status == 401)
            {
                return PatValidationResult.Failure("The server refused this token.");
            }

            if (status != 200)
            {
                return PatValidationResult.Failure(noServer);
            }

            var body = await MetadataClient.ReadBoundedBodyAsync(verResp, cancellationToken).ConfigureAwait(false);
            var version = ExtractStringField(body, "version");
            if (version is null || !TryParseMajorMinorPatch(version, out var vMajor, out var vMinor, out var vPatch))
            {
                return PatValidationResult.Failure(noServer);
            }

            if (!IsAtLeastVersion(vMajor, vMinor, vPatch, 0, 16, 0))
            {
                return PatValidationResult.Failure(
                    $"Connected mode needs Qualor server 0.16 or later. This server runs {version}.");
            }

            var account = await FetchAccountAsync(normalized, token, http, cancellationToken).ConfigureAwait(false);
            if (account is null)
            {
                return PatValidationResult.Failure("The server refused this token.");
            }

            return PatValidationResult.Success(account, version);
        }
    }

    private static async Task<TokenRefreshResult> PostTokenEndpointAsync(
        string tokenEndpoint,
        Dictionary<string, string> form,
        HttpClient http,
        Func<DateTimeOffset> clock,
        CancellationToken cancellationToken)
    {
        using var request = CreateFormPost(tokenEndpoint, form);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        var status = (int)response.StatusCode;
        var body = await MetadataClient.ReadBoundedBodyAsync(response, cancellationToken).ConfigureAwait(false);
        return ParseTokenResponse(status, body, clock);
    }

    internal static TokenRefreshResult ParseTokenResponse(int status, string? body, Func<DateTimeOffset> clock)
    {
        JObject? obj = null;
        if (!string.IsNullOrWhiteSpace(body))
        {
            try
            {
                obj = JToken.Parse(body!) as JObject;
            }
            catch
            {
                obj = null;
            }
        }

        if (status != 200)
        {
            var errCode = obj?["error"]?.Type == JTokenType.String ? obj["error"]!.Value<string>() : null;
            if (string.Equals(errCode, "invalid_grant", StringComparison.Ordinal))
            {
                return TokenRefreshResult.Failure(TokenRefreshError.InvalidGrant, "The sign-in is no longer valid.");
            }

            if (string.Equals(errCode, "invalid_client", StringComparison.Ordinal))
            {
                return TokenRefreshResult.Failure(TokenRefreshError.InvalidClient, "The server does not know this editor.");
            }

            return TokenRefreshResult.Failure(
                TokenRefreshError.Other,
                $"The server refused the token request (HTTP {status}).");
        }

        if (obj is null)
        {
            return TokenRefreshResult.Failure(TokenRefreshError.Other, "The server answered with tokens Qualor cannot use.");
        }

        var accessToken = obj["access_token"]?.Type == JTokenType.String ? obj["access_token"]!.Value<string>() : null;
        var refreshToken = obj["refresh_token"]?.Type == JTokenType.String ? obj["refresh_token"]!.Value<string>() : null;
        var scopeRaw = obj["scope"]?.Type == JTokenType.String ? obj["scope"]!.Value<string>() : null;
        var expiresToken = obj["expires_in"];

        double expiresIn = 0;
        var validExpires = expiresToken is not null &&
                           (expiresToken.Type == JTokenType.Integer || expiresToken.Type == JTokenType.Float) &&
                           double.TryParse(expiresToken.ToString(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out expiresIn) &&
                           !double.IsNaN(expiresIn) &&
                           !double.IsInfinity(expiresIn) &&
                           expiresIn > 0;

        if (accessToken is null || !AccessTokenRegex.IsMatch(accessToken) ||
            refreshToken is null || !RefreshTokenRegex.IsMatch(refreshToken) ||
            !validExpires ||
            scopeRaw is null)
        {
            return TokenRefreshResult.Failure(TokenRefreshError.Other, "The server answered with tokens Qualor cannot use.");
        }

        var scopes = scopeRaw.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        var hasRead = false;
        foreach (var s in scopes)
        {
            if (string.Equals(s, "api:read", StringComparison.Ordinal))
            {
                hasRead = true;
                break;
            }
        }

        if (!hasRead)
        {
            return TokenRefreshResult.Failure(TokenRefreshError.Other, "The server did not grant read access.");
        }

        var expiresAt = clock().AddSeconds(expiresIn);
        return TokenRefreshResult.Success(accessToken, refreshToken, expiresAt, scopes);
    }

    private static async Task<SessionAccount?> FetchAccountAsync(
        string normalizedServerUrl,
        string accessToken,
        HttpClient http,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{normalizedServerUrl}/api/v0/auth/me");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if ((int)response.StatusCode != 200)
        {
            return null;
        }

        var body = await MetadataClient.ReadBoundedBodyAsync(response, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(body))
        {
            return null;
        }

        try
        {
            var root = JObject.Parse(body!);
            if (root["user"] is not JObject user)
            {
                return null;
            }

            var id = user["id"]?.Type == JTokenType.String ? user["id"]!.Value<string>() : null;
            var username = user["username"]?.Type == JTokenType.String ? user["username"]!.Value<string>() : null;
            var displayName = user["displayName"]?.Type == JTokenType.String ? user["displayName"]!.Value<string>() : null;
            if (string.IsNullOrEmpty(id) || string.IsNullOrEmpty(username))
            {
                return null;
            }

            var label = !string.IsNullOrEmpty(displayName) ? displayName! : username!;
            return new SessionAccount(id!, label);
        }
        catch
        {
            return null;
        }
    }

    private static HttpRequestMessage CreateFormPost(string url, Dictionary<string, string> form)
    {
        var sb = new StringBuilder();
        var first = true;
        foreach (var pair in form)
        {
            if (!first)
            {
                sb.Append('&');
            }

            first = false;
            sb.Append(Uri.EscapeDataString(pair.Key));
            sb.Append('=');
            sb.Append(Uri.EscapeDataString(pair.Value));
        }

        var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(sb.ToString(), Encoding.UTF8, "application/x-www-form-urlencoded"),
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return request;
    }

    private static string? ExtractStringField(string? json, string key)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            var obj = JObject.Parse(json!);
            var token = obj[key];
            return token?.Type == JTokenType.String ? token.Value<string>() : null;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryParseMajorMinorPatch(string version, out int major, out int minor, out int patch)
    {
        major = minor = patch = 0;
        var match = VersionRegex.Match(version);
        if (!match.Success)
        {
            return false;
        }

        return int.TryParse(match.Groups[1].Value, out major) &&
               int.TryParse(match.Groups[2].Value, out minor) &&
               int.TryParse(match.Groups[3].Value, out patch);
    }

    private static bool IsAtLeastVersion(int major, int minor, int patch, int minMajor, int minMinor, int minPatch)
    {
        if (major != minMajor)
        {
            return major > minMajor;
        }

        if (minor != minMinor)
        {
            return minor > minMinor;
        }

        return patch >= minPatch;
    }
}
