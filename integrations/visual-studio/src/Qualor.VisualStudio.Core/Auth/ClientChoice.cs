using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Settings;

namespace Qualor.VisualStudio.Core.Auth;

public sealed class StoredDcrClient
{
    public StoredDcrClient()
    {
    }

    public StoredDcrClient(string clientId, string redirectUri)
    {
        ClientId = clientId ?? throw new ArgumentNullException(nameof(clientId));
        RedirectUri = redirectUri ?? throw new ArgumentNullException(nameof(redirectUri));
    }

    [JsonProperty("clientId")]
    public string ClientId { get; set; } = string.Empty;

    [JsonProperty("redirectUri")]
    public string RedirectUri { get; set; } = string.Empty;
}

public enum ClientChoiceKind
{
    Cimd,
    Dcr,
    Register,
    Token,
}

public sealed class ClientChoiceResult
{
    private ClientChoiceResult()
    {
    }

    public ClientChoiceKind Kind { get; private set; }
    public string? ClientId { get; private set; }
    public string? Reason { get; private set; }

    public static ClientChoiceResult Cimd(string clientId) => new()
    {
        Kind = ClientChoiceKind.Cimd,
        ClientId = clientId ?? throw new ArgumentNullException(nameof(clientId)),
    };

    public static ClientChoiceResult Dcr(string clientId) => new()
    {
        Kind = ClientChoiceKind.Dcr,
        ClientId = clientId ?? throw new ArgumentNullException(nameof(clientId)),
    };

    public static ClientChoiceResult Register() => new()
    {
        Kind = ClientChoiceKind.Register,
    };

    public static ClientChoiceResult Token(string reason) => new()
    {
        Kind = ClientChoiceKind.Token,
        Reason = reason ?? throw new ArgumentNullException(nameof(reason)),
    };
}

public sealed class DcrRegistrationResult
{
    private DcrRegistrationResult()
    {
    }

    public bool Ok { get; private set; }
    public StoredDcrClient? Client { get; private set; }
    public string? ErrorMessage { get; private set; }

    public static DcrRegistrationResult Success(StoredDcrClient client) => new()
    {
        Ok = true,
        Client = client ?? throw new ArgumentNullException(nameof(client)),
    };

    public static DcrRegistrationResult Failure(string errorMessage) => new()
    {
        Ok = false,
        ErrorMessage = errorMessage ?? throw new ArgumentNullException(nameof(errorMessage)),
    };
}

/// <summary>
/// Chooses the OAuth client strategy (CIMD -> DCR -> Personal Access Token fallback)
/// and manages Dynamic Client Registration (DCR) persistence.
/// </summary>
public static class ClientChoice
{
    public const string DefaultAppName = "Qualor for Visual Studio";
    public const string ClientUri = "https://qualor.dev/docs/visual-studio";
    public const string DcrKeyPrefix = "qualor.dcr.";

    public static ClientChoiceResult Choose(
        AuthServerMetadata metadata,
        string redirectUri,
        string installId,
        StoredDcrClient? storedDcr,
        bool preferDcr,
        string appName = DefaultAppName)
    {
        if (metadata is null)
        {
            throw new ArgumentNullException(nameof(metadata));
        }

        if (storedDcr is not null && RedirectUriMatches(storedDcr.RedirectUri, redirectUri))
        {
            return ClientChoiceResult.Dcr(storedDcr.ClientId);
        }

        if (preferDcr && metadata.RegistrationEndpoint is not null)
        {
            return ClientChoiceResult.Register();
        }

        if (metadata.CimdSupported && InstallIdStore.IsCimdSupportedRedirectUri(redirectUri))
        {
            return ClientChoiceResult.Cimd(InstallIdStore.CimdClientId(installId));
        }

        if (metadata.RegistrationEndpoint is not null)
        {
            return ClientChoiceResult.Register();
        }

        return ClientChoiceResult.Token($"{appName} cannot use browser sign-in with this server.");
    }

    public static string DcrSecretKey(string serverUrl) =>
        $"{DcrKeyPrefix}{ServerUrlNormalizer.Origin(serverUrl)}";

    public static async Task<StoredDcrClient?> ReadStoredDcrAsync(
        ISecretStore secretStore,
        string serverUrl,
        CancellationToken cancellationToken = default)
    {
        if (secretStore is null)
        {
            throw new ArgumentNullException(nameof(secretStore));
        }

        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return null;
        }

        var raw = await secretStore.GetAsync(DcrSecretKey(normalized), cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        try
        {
            var token = JToken.Parse(raw!);
            if (token is not JObject obj)
            {
                return null;
            }

            var clientIdToken = obj["clientId"];
            var redirectUriToken = obj["redirectUri"];
            if (clientIdToken?.Type != JTokenType.String || redirectUriToken?.Type != JTokenType.String)
            {
                return null;
            }

            var clientId = clientIdToken.Value<string>();
            var redirectUri = redirectUriToken.Value<string>();
            if (string.IsNullOrEmpty(clientId) || string.IsNullOrEmpty(redirectUri))
            {
                return null;
            }

            return new StoredDcrClient(clientId!, redirectUri!);
        }
        catch
        {
            return null;
        }
    }

    public static Task WriteStoredDcrAsync(
        ISecretStore secretStore,
        string serverUrl,
        StoredDcrClient client,
        CancellationToken cancellationToken = default)
    {
        if (secretStore is null)
        {
            throw new ArgumentNullException(nameof(secretStore));
        }

        if (client is null)
        {
            throw new ArgumentNullException(nameof(client));
        }

        var payload = new StoredDcrClient(client.ClientId, client.RedirectUri);
        var json = JsonConvert.SerializeObject(payload, QualorJson.Settings);
        return secretStore.SetAsync(DcrSecretKey(serverUrl), json, cancellationToken);
    }

    public static string NormalizeRedirectUriForRegistration(string redirectUri)
    {
        if (InstallIdStore.IsCimdSupportedRedirectUri(redirectUri))
        {
            // Register without ephemeral port so one DCR client works across sign-ins (RFC 8252 §7.3).
            return InstallIdStore.CimdLoopbackRedirectUri;
        }

        return redirectUri;
    }

    public static async Task<DcrRegistrationResult> RegisterClientAsync(
        AuthServerMetadata metadata,
        string redirectUri,
        HttpClient http,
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

        const string notAllowed = "This server does not allow editors to register.";
        if (string.IsNullOrEmpty(metadata.RegistrationEndpoint))
        {
            return DcrRegistrationResult.Failure(notAllowed);
        }

        var registeredRedirect = NormalizeRedirectUriForRegistration(redirectUri);
        var body = new Dictionary<string, object>
        {
            ["client_name"] = DefaultAppName,
            ["client_uri"] = ClientUri,
            ["redirect_uris"] = new[] { registeredRedirect },
            ["grant_types"] = new[] { "authorization_code", "refresh_token" },
            ["response_types"] = new[] { "code" },
            ["token_endpoint_auth_method"] = "none",
            ["scope"] = "api:read api:write",
        };

        var jsonBody = JsonConvert.SerializeObject(body);
        using var request = new HttpRequestMessage(HttpMethod.Post, metadata.RegistrationEndpoint!)
        {
            Content = new StringContent(jsonBody, Encoding.UTF8, "application/json"),
        };

        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        var status = (int)response.StatusCode;

        if (status == 403)
        {
            return DcrRegistrationResult.Failure(notAllowed);
        }

        if (status == 429)
        {
            return DcrRegistrationResult.Failure("The server limits registrations. Try again in an hour.");
        }

        if (status == 400)
        {
            return DcrRegistrationResult.Failure("The server did not accept this editor's redirect address.");
        }

        if (status == 201)
        {
            var raw = await MetadataClient.ReadBoundedBodyAsync(response, cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(raw))
            {
                try
                {
                    var obj = JObject.Parse(raw!);
                    var idToken = obj["client_id"];
                    if (idToken?.Type == JTokenType.String)
                    {
                        var clientId = idToken.Value<string>();
                        if (!string.IsNullOrEmpty(clientId))
                        {
                            return DcrRegistrationResult.Success(new StoredDcrClient(clientId!, registeredRedirect));
                        }
                    }
                }
                catch
                {
                    // Fall through to missing client id message.
                }
            }

            return DcrRegistrationResult.Failure("The server answered the registration without a client id.");
        }

        return DcrRegistrationResult.Failure($"The server could not register the editor (HTTP {status}).");
    }

    internal static bool RedirectUriMatches(string registered, string presented)
    {
        if (string.Equals(registered, presented, StringComparison.Ordinal))
        {
            return true;
        }

        if (!Uri.TryCreate(registered, UriKind.Absolute, out var regUri) ||
            !Uri.TryCreate(presented, UriKind.Absolute, out var presUri))
        {
            return false;
        }

        return IsLoopbackHttp(regUri) &&
               IsLoopbackHttp(presUri) &&
               string.Equals(regUri.Host, presUri.Host, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(regUri.AbsolutePath, presUri.AbsolutePath, StringComparison.Ordinal) &&
               string.Equals(regUri.Query, presUri.Query, StringComparison.Ordinal);
    }

    private static bool IsLoopbackHttp(Uri uri) =>
        uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
        (uri.Host.Equals("127.0.0.1", StringComparison.Ordinal) ||
         uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
         uri.Host.Equals("[::1]", StringComparison.Ordinal));
}
