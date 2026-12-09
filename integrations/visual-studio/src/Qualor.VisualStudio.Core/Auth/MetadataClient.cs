using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Settings;

namespace Qualor.VisualStudio.Core.Auth;

public sealed class AuthServerMetadata
{
    public string Issuer { get; set; } = string.Empty;
    public string AuthorizationEndpoint { get; set; } = string.Empty;
    public string TokenEndpoint { get; set; } = string.Empty;
    public string RevocationEndpoint { get; set; } = string.Empty;
    public string? RegistrationEndpoint { get; set; }
    public bool CimdSupported { get; set; }
    public bool AuthorizationResponseIssSupported { get; set; }
}

public enum MetadataFailureReason
{
    None,
    OAuthOff,
    NoApiScopes,
    IssuerMismatch,
    ForeignEndpoint,
    Invalid,
    Unreachable,
}

public sealed class MetadataDiscoveryResult
{
    private MetadataDiscoveryResult()
    {
    }

    public bool Ok { get; private set; }
    public AuthServerMetadata? Metadata { get; private set; }
    public MetadataFailureReason FailureReason { get; private set; }
    public string? ErrorMessage { get; private set; }

    public static MetadataDiscoveryResult Success(AuthServerMetadata metadata) => new()
    {
        Ok = true,
        Metadata = metadata ?? throw new ArgumentNullException(nameof(metadata)),
        FailureReason = MetadataFailureReason.None,
    };

    public static MetadataDiscoveryResult Failure(MetadataFailureReason reason, string message) => new()
    {
        Ok = false,
        FailureReason = reason,
        ErrorMessage = message ?? throw new ArgumentNullException(nameof(message)),
    };
}

/// <summary>
/// Discovers and validates RFC 8414 OAuth authorization server metadata for a Qualor server.
/// </summary>
public static class MetadataClient
{
    public static readonly IReadOnlyList<string> ApiScopes = new[] { "api:read", "api:write" };
    private const int MaxResponseBytes = 1024 * 1024;

    public static string MetadataUrl(string serverUrl)
    {
        var normalized = ServerUrlNormalizer.Normalize(serverUrl)
            ?? throw new ArgumentException("Server URL must be a valid https:// or loopback http:// URL.", nameof(serverUrl));
        var uri = new Uri(normalized, UriKind.Absolute);
        var origin = uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped);
        var path = uri.AbsolutePath.TrimEnd('/');
        return $"{origin}/.well-known/oauth-authorization-server{path}";
    }

    /// <summary>
    /// Returns the REST API <c>resource</c> URI matching <c>server/src/oauth/urls.ts</c> (<c>&lt;issuer&gt;/api</c>).
    /// </summary>
    public static string ApiResource(string issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer))
        {
            throw new ArgumentException("Issuer cannot be empty.", nameof(issuer));
        }

        return issuer.Trim().TrimEnd('/') + "/api";
    }

    public static async Task<MetadataDiscoveryResult> DiscoverAsync(
        string serverUrl,
        HttpClient http,
        CancellationToken cancellationToken = default)
    {
        if (http is null)
        {
            throw new ArgumentNullException(nameof(http));
        }

        var normalizedServer = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalizedServer is null)
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Invalid,
                "The server address is not a valid https:// or loopback http:// URL.");
        }

        var host = new Uri(normalizedServer, UriKind.Absolute).Authority;
        var metadataUrl = MetadataUrl(normalizedServer);

        HttpResponseMessage response;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, metadataUrl);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (HttpRequestException)
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Unreachable,
                $"Cannot reach {host}.");
        }
        catch (TaskCanceledException)
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Unreachable,
                $"{host} did not answer in time.");
        }

        using (response)
        {
            var statusCode = (int)response.StatusCode;
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return MetadataDiscoveryResult.Failure(
                    MetadataFailureReason.OAuthOff,
                    $"{host} does not offer browser sign-in.");
            }

            if (statusCode >= 300 && statusCode < 400)
            {
                return MetadataDiscoveryResult.Failure(
                    MetadataFailureReason.Invalid,
                    $"{host} answered with a redirect, which is not followed.");
            }

            if (statusCode != 200)
            {
                return MetadataDiscoveryResult.Failure(
                    MetadataFailureReason.Invalid,
                    $"{host} answered HTTP {statusCode} for its sign-in metadata.");
            }

            string? body;
            try
            {
                body = await ReadBoundedBodyAsync(response, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                return MetadataDiscoveryResult.Failure(
                    MetadataFailureReason.Unreachable,
                    $"Cannot reach {host}.");
            }

            if (body is null)
            {
                return MetadataDiscoveryResult.Failure(
                    MetadataFailureReason.Invalid,
                    $"{host} sent sign-in metadata larger than 1 MiB.");
            }

            return ParseAndValidate(normalizedServer, host, body);
        }
    }

    internal static MetadataDiscoveryResult ParseAndValidate(string normalizedServerUrl, string host, string body)
    {
        JToken parsed;
        try
        {
            parsed = JToken.Parse(body);
        }
        catch
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Invalid,
                $"{host} sent sign-in details that cannot be read.");
        }

        if (parsed is not JObject obj)
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Invalid,
                $"{host} sent sign-in details that cannot be read.");
        }

        var issuerToken = obj["issuer"];
        if (issuerToken is null || issuerToken.Type != JTokenType.String)
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Invalid,
                $"{host} sent sign-in details without an issuer.");
        }

        var rawIssuer = issuerToken.Value<string>() ?? string.Empty;
        var normalizedIssuer = ServerUrlNormalizer.Normalize(rawIssuer);
        if (normalizedIssuer is null || !string.Equals(normalizedIssuer, normalizedServerUrl, StringComparison.Ordinal))
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.IssuerMismatch,
                $"{host} names {AuthorityOf(rawIssuer)} as its sign-in issuer.");
        }

        var scopesToken = obj["scopes_supported"] as JArray;
        if (!HasAllApiScopes(scopesToken))
        {
            return MetadataDiscoveryResult.Failure(
                MetadataFailureReason.NoApiScopes,
                $"{host} does not offer sign-in for this extension yet.");
        }

        var expectedOrigin = ServerUrlNormalizer.Origin(normalizedIssuer);

        var authEndpoint = ValidateEndpoint(obj, "authorization_endpoint", required: true, host, expectedOrigin, out var authErr);
        if (authErr is not null)
        {
            return authErr;
        }

        var tokenEndpoint = ValidateEndpoint(obj, "token_endpoint", required: true, host, expectedOrigin, out var tokenErr);
        if (tokenErr is not null)
        {
            return tokenErr;
        }

        var revocationEndpoint = ValidateEndpoint(obj, "revocation_endpoint", required: true, host, expectedOrigin, out var revErr);
        if (revErr is not null)
        {
            return revErr;
        }

        var registrationEndpoint = ValidateEndpoint(obj, "registration_endpoint", required: false, host, expectedOrigin, out var regErr);
        if (regErr is not null)
        {
            return regErr;
        }

        var cimdToken = obj["client_id_metadata_document_supported"];
        var cimdSupported = cimdToken is not null && cimdToken.Type == JTokenType.Boolean && cimdToken.Value<bool>();

        var issParamToken = obj["authorization_response_iss_parameter_supported"];
        var issParamSupported = issParamToken is not null && issParamToken.Type == JTokenType.Boolean && issParamToken.Value<bool>();

        return MetadataDiscoveryResult.Success(new AuthServerMetadata
        {
            Issuer = normalizedIssuer,
            AuthorizationEndpoint = authEndpoint!,
            TokenEndpoint = tokenEndpoint!,
            RevocationEndpoint = revocationEndpoint!,
            RegistrationEndpoint = registrationEndpoint,
            CimdSupported = cimdSupported,
            AuthorizationResponseIssSupported = issParamSupported,
        });
    }

    internal static async Task<string?> ReadBoundedBodyAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is long contentLength && contentLength > MaxResponseBytes)
        {
            return null;
        }

        using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
        using var ms = new System.IO.MemoryStream();
        var buffer = new byte[8192];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > MaxResponseBytes)
            {
                return null;
            }

            ms.Write(buffer, 0, read);
        }

        return System.Text.Encoding.UTF8.GetString(ms.ToArray());
    }

    private static bool HasAllApiScopes(JArray? scopes)
    {
        if (scopes is null)
        {
            return false;
        }

        var present = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in scopes)
        {
            if (item.Type == JTokenType.String)
            {
                var val = item.Value<string>();
                if (val is not null)
                {
                    present.Add(val);
                }
            }
        }

        foreach (var required in ApiScopes)
        {
            if (!present.Contains(required))
            {
                return false;
            }
        }

        return true;
    }

    private static string? ValidateEndpoint(
        JObject obj,
        string key,
        bool required,
        string host,
        string expectedOrigin,
        out MetadataDiscoveryResult? error)
    {
        error = null;
        var token = obj[key];
        if (token is null || token.Type == JTokenType.Null)
        {
            if (required)
            {
                error = MetadataDiscoveryResult.Failure(
                    MetadataFailureReason.Invalid,
                    $"{host} sent sign-in details without a {key}.");
            }

            return null;
        }

        if (token.Type != JTokenType.String)
        {
            error = MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Invalid,
                $"{host} sent sign-in details with an invalid {key}.");
            return null;
        }

        var raw = token.Value<string>() ?? string.Empty;
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri) ||
            string.IsNullOrEmpty(uri.Host) ||
            (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
             !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)))
        {
            error = MetadataDiscoveryResult.Failure(
                MetadataFailureReason.Invalid,
                $"{host} sent sign-in details with an invalid {key}.");
            return null;
        }

        var origin = uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped);
        if (!string.Equals(origin, expectedOrigin, StringComparison.OrdinalIgnoreCase))
        {
            error = MetadataDiscoveryResult.Failure(
                MetadataFailureReason.ForeignEndpoint,
                $"{host} points sign-in at {uri.Authority}.");
            return null;
        }

        return raw;
    }

    private static string AuthorityOf(string rawUrl)
    {
        return Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Authority)
            ? uri.Authority
            : "an invalid address";
    }
}
