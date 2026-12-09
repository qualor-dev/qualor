using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Settings;

namespace Qualor.VisualStudio.Core.Auth;

public static class SessionKind
{
    public const string OAuth = "oauth";
    public const string Pat = "pat";
}

public sealed class SessionAccount
{
    public SessionAccount()
    {
    }

    public SessionAccount(string id, string label)
    {
        Id = id;
        Label = label;
    }

    [JsonProperty("id")]
    public string Id { get; set; } = string.Empty;

    [JsonProperty("label")]
    public string Label { get; set; } = string.Empty;
}

public sealed class StoredSession
{
    [JsonProperty("serverUrl")]
    public string ServerUrl { get; set; } = string.Empty;

    [JsonProperty("kind")]
    public string Kind { get; set; } = string.Empty;

    [JsonProperty("accessToken")]
    public string AccessToken { get; set; } = string.Empty;

    [JsonProperty("refreshToken")]
    public string? RefreshToken { get; set; }

    [JsonProperty("expiresAt")]
    public DateTimeOffset? ExpiresAt { get; set; }

    [JsonProperty("clientId")]
    public string? ClientId { get; set; }

    [JsonProperty("issuer")]
    public string? Issuer { get; set; }

    [JsonProperty("tokenEndpoint")]
    public string? TokenEndpoint { get; set; }

    [JsonProperty("revocationEndpoint")]
    public string? RevocationEndpoint { get; set; }

    [JsonProperty("account")]
    public SessionAccount Account { get; set; } = new();

    [JsonProperty("createdAt")]
    public DateTimeOffset CreatedAt { get; set; }

    internal StoredSession CloneWithTokens(string accessToken, string refreshToken, DateTimeOffset expiresAt) => new()
    {
        ServerUrl = ServerUrl,
        Kind = Kind,
        AccessToken = accessToken,
        RefreshToken = refreshToken,
        ExpiresAt = expiresAt,
        ClientId = ClientId,
        Issuer = Issuer,
        TokenEndpoint = TokenEndpoint,
        RevocationEndpoint = RevocationEndpoint,
        Account = new SessionAccount(Account.Id, Account.Label),
        CreatedAt = CreatedAt,
    };
}

/// <summary>
/// Persists per-server sessions in <see cref="ISecretStore"/> alongside a server index.
/// </summary>
public sealed class SessionStore
{
    public const string SessionIndexKey = "qualor.sessions";
    public const string SessionKeyPrefix = "qualor.session.";

    private readonly ISecretStore _secretStore;
    private readonly Func<DateTimeOffset> _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public SessionStore(ISecretStore secretStore, Func<DateTimeOffset>? clock = null)
    {
        _secretStore = secretStore ?? throw new ArgumentNullException(nameof(secretStore));
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public static string SessionKey(string serverUrl) => $"{SessionKeyPrefix}{serverUrl}";

    public async Task<StoredSession?> GetAsync(string serverUrl, CancellationToken cancellationToken = default)
    {
        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return null;
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await ReadNowAsync(normalized, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(StoredSession session, CancellationToken cancellationToken = default)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        var normalized = ServerUrlNormalizer.Normalize(session.ServerUrl)
            ?? throw new ArgumentException("Session ServerUrl must be a valid https:// or loopback http:// URL.", nameof(session));

        var toStore = new StoredSession
        {
            ServerUrl = normalized,
            Kind = session.Kind,
            AccessToken = session.AccessToken,
            RefreshToken = session.RefreshToken,
            ExpiresAt = session.ExpiresAt,
            ClientId = session.ClientId,
            Issuer = session.Issuer,
            TokenEndpoint = session.TokenEndpoint,
            RevocationEndpoint = session.RevocationEndpoint,
            Account = session.Account ?? new SessionAccount(),
            CreatedAt = session.CreatedAt == default ? _clock() : session.CreatedAt,
        };

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var json = JsonConvert.SerializeObject(toStore, QualorJson.Settings);
            await _secretStore.SetAsync(SessionKey(normalized), json, cancellationToken).ConfigureAwait(false);

            var index = await ReadIndexAsync(cancellationToken).ConfigureAwait(false);
            if (!index.Contains(normalized))
            {
                index.Add(normalized);
                await WriteIndexAsync(index, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task DeleteAsync(string serverUrl, CancellationToken cancellationToken = default)
    {
        var normalized = ServerUrlNormalizer.Normalize(serverUrl);
        if (normalized is null)
        {
            return;
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _secretStore.DeleteAsync(SessionKey(normalized), cancellationToken).ConfigureAwait(false);
            await DropFromIndexAsync(new HashSet<string>(StringComparer.Ordinal) { normalized }, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<string>> ListServersAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var index = await ReadIndexAsync(cancellationToken).ConfigureAwait(false);
            var active = new List<string>();
            var missing = new HashSet<string>(StringComparer.Ordinal);

            foreach (var serverUrl in index)
            {
                var session = await ReadNowAsync(serverUrl, cancellationToken).ConfigureAwait(false);
                if (session is not null)
                {
                    active.Add(serverUrl);
                }
                else
                {
                    missing.Add(serverUrl);
                }
            }

            if (missing.Count > 0)
            {
                await DropFromIndexAsync(missing, cancellationToken).ConfigureAwait(false);
            }

            return active;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<StoredSession?> ReadNowAsync(string normalizedServerUrl, CancellationToken cancellationToken)
    {
        var key = SessionKey(normalizedServerUrl);
        var raw = await _secretStore.GetAsync(key, cancellationToken).ConfigureAwait(false);
        if (raw is null)
        {
            return null;
        }

        var parsed = TryParseSession(raw, normalizedServerUrl);
        if (parsed is null)
        {
            await _secretStore.DeleteAsync(key, cancellationToken).ConfigureAwait(false);
            return null;
        }

        return parsed;
    }

    private static StoredSession? TryParseSession(string raw, string expectedServerUrl)
    {
        try
        {
            var token = JToken.Parse(raw);
            if (token is not JObject obj)
            {
                return null;
            }

            if (!IsStringToken(obj["serverUrl"], out var serverUrl) || serverUrl != expectedServerUrl)
            {
                return null;
            }

            if (!IsStringToken(obj["kind"], out var kind) || (kind != SessionKind.OAuth && kind != SessionKind.Pat))
            {
                return null;
            }

            if (!IsStringToken(obj["accessToken"], out var accessToken) || string.IsNullOrEmpty(accessToken))
            {
                return null;
            }

            if (!IsNullableStringToken(obj["refreshToken"]) ||
                !IsNullableStringToken(obj["clientId"]) ||
                !IsNullableStringToken(obj["issuer"]) ||
                !IsNullableStringToken(obj["tokenEndpoint"]) ||
                !IsNullableStringToken(obj["revocationEndpoint"]))
            {
                return null;
            }

            var expiresToken = obj["expiresAt"];
            if (expiresToken is not null && expiresToken.Type != JTokenType.Null &&
                expiresToken.Type != JTokenType.String && expiresToken.Type != JTokenType.Date)
            {
                return null;
            }

            if (obj["account"] is not JObject acctObj ||
                !IsStringToken(acctObj["id"], out _) ||
                !IsStringToken(acctObj["label"], out _))
            {
                return null;
            }

            var session = JsonConvert.DeserializeObject<StoredSession>(raw, QualorJson.Settings);
            if (session is null || session.CreatedAt == default)
            {
                return null;
            }

            return session;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsStringToken(JToken? token, out string value)
    {
        if (token is not null && token.Type == JTokenType.String)
        {
            value = token.Value<string>() ?? string.Empty;
            return true;
        }

        value = string.Empty;
        return false;
    }

    private static bool IsNullableStringToken(JToken? token)
    {
        return token is null || token.Type == JTokenType.Null || token.Type == JTokenType.String;
    }

    private async Task<List<string>> ReadIndexAsync(CancellationToken cancellationToken)
    {
        var raw = await _secretStore.GetAsync(SessionIndexKey, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new List<string>();
        }

        try
        {
            var token = JToken.Parse(raw!);
            if (token is not JArray arr)
            {
                return new List<string>();
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            var list = new List<string>();
            foreach (var item in arr)
            {
                if (item.Type == JTokenType.String)
                {
                    var val = item.Value<string>();
                    if (!string.IsNullOrEmpty(val) && seen.Add(val!))
                    {
                        list.Add(val!);
                    }
                }
            }

            return list;
        }
        catch
        {
            return new List<string>();
        }
    }

    private Task WriteIndexAsync(List<string> servers, CancellationToken cancellationToken)
    {
        var json = JsonConvert.SerializeObject(servers, QualorJson.Settings);
        return _secretStore.SetAsync(SessionIndexKey, json, cancellationToken);
    }

    private async Task DropFromIndexAsync(HashSet<string> toRemove, CancellationToken cancellationToken)
    {
        var index = await ReadIndexAsync(cancellationToken).ConfigureAwait(false);
        var kept = new List<string>(index.Count);
        foreach (var server in index)
        {
            if (!toRemove.Contains(server))
            {
                kept.Add(server);
            }
        }

        if (kept.Count != index.Count)
        {
            await WriteIndexAsync(kept, cancellationToken).ConfigureAwait(false);
        }
    }
}
