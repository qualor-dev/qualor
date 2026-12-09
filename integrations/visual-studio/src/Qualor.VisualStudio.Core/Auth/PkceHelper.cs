using System;
using System.Security.Cryptography;
using System.Text;

namespace Qualor.VisualStudio.Core.Auth;

/// <summary>
/// Generates RFC 7636 PKCE verifiers/challenges (<c>S256</c>) and OAuth <c>state</c> tokens.
/// </summary>
public static class PkceHelper
{
    public static string CreateVerifier()
    {
        var bytes = new byte[32];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(bytes);
        return Base64UrlEncode(bytes);
    }

    public static string CreateChallenge(string verifier)
    {
        if (string.IsNullOrEmpty(verifier))
        {
            throw new ArgumentException("Code verifier cannot be empty.", nameof(verifier));
        }

        var asciiBytes = Encoding.ASCII.GetBytes(verifier);
        using var sha = SHA256.Create();
        var digest = sha.ComputeHash(asciiBytes);
        return Base64UrlEncode(digest);
    }

    public static string CreateState()
    {
        var bytes = new byte[32];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(bytes);
        return Base64UrlEncode(bytes);
    }

    private static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }
}
