using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Qualor.VisualStudio.Core.Auth;

/// <summary>
/// Generates and persists the 24-character per-install identifier used for Visual Studio's
/// CIMD client metadata URL (<c>https://qualor.dev/clients/vs/&lt;id&gt;.json</c>).
/// </summary>
public sealed class InstallIdStore
{
    public const string SecretKey = "qualor.installId";
    public const string CimdBaseUrl = "https://qualor.dev/clients/vs/";
    public const string CimdLoopbackRedirectUri = "http://127.0.0.1/callback";

    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    private const int IdLength = 24;
    // 252 = 7 * 36: reject bytes >= 252 for zero modulo bias.
    private const int UnbiasedByteLimit = 252;

    private static readonly Regex ValidIdPattern = new("^[a-z0-9]{24}$", RegexOptions.Compiled);

    private readonly ISecretStore _secretStore;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public InstallIdStore(ISecretStore secretStore)
    {
        _secretStore = secretStore ?? throw new ArgumentNullException(nameof(secretStore));
    }

    public async Task<string> GetOrCreateAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var existing = await _secretStore.GetAsync(SecretKey, cancellationToken).ConfigureAwait(false);
            if (IsValidId(existing))
            {
                return existing!;
            }

            var created = CreateInstallId();
            await _secretStore.SetAsync(SecretKey, created, cancellationToken).ConfigureAwait(false);
            var stored = await _secretStore.GetAsync(SecretKey, cancellationToken).ConfigureAwait(false);
            return IsValidId(stored) ? stored! : created;
        }
        finally
        {
            _gate.Release();
        }
    }

    public static string CreateInstallId()
    {
        var sb = new StringBuilder(IdLength);
        var buffer = new byte[IdLength * 2];
        using var rng = RandomNumberGenerator.Create();
        while (sb.Length < IdLength)
        {
            rng.GetBytes(buffer);
            for (var i = 0; i < buffer.Length && sb.Length < IdLength; i++)
            {
                var b = buffer[i];
                if (b >= UnbiasedByteLimit)
                {
                    continue;
                }

                sb.Append(Alphabet[b % Alphabet.Length]);
            }
        }

        return sb.ToString();
    }

    public static bool IsValidId(string? id) =>
        !string.IsNullOrEmpty(id) && ValidIdPattern.IsMatch(id);

    public static string CimdClientId(string installId)
    {
        if (!IsValidId(installId))
        {
            throw new ArgumentException("Install id must be 24 lowercase alphanumeric characters.", nameof(installId));
        }

        return $"{CimdBaseUrl}{installId}.json";
    }

    public static bool IsCimdSupportedRedirectUri(string? redirectUri)
    {
        if (string.IsNullOrWhiteSpace(redirectUri))
        {
            return false;
        }

        if (!Uri.TryCreate(redirectUri!.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        return uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
               uri.Host.Equals("127.0.0.1", StringComparison.Ordinal) &&
               string.Equals(uri.AbsolutePath, "/callback", StringComparison.Ordinal) &&
               string.IsNullOrEmpty(uri.Query) &&
               string.IsNullOrEmpty(uri.Fragment) &&
               string.IsNullOrEmpty(uri.UserInfo);
    }
}
