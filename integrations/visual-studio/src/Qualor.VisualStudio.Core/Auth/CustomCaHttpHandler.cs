using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Qualor.VisualStudio.Core.Auth;

/// <summary>
/// Creates <see cref="HttpMessageHandler"/> instances supporting custom PEM CA root certificates
/// (<c>qualor.caFile</c>) via <see cref="X509Chain"/> validation without ever disabling TLS checks.
/// </summary>
public static class CustomCaHttpHandler
{
    private const int MaxCaFileBytes = 1024 * 1024;
    private const string BeginMarker = "-----BEGIN CERTIFICATE-----";
    private const string EndMarker = "-----END CERTIFICATE-----";

    public static HttpMessageHandler Create(string? caFilePath) =>
        Create(caFilePath, allowAutoRedirect: true);

    public static HttpMessageHandler Create(string? caFilePath, bool allowAutoRedirect)
    {
        if (string.IsNullOrWhiteSpace(caFilePath))
        {
            return new HttpClientHandler
            {
                AllowAutoRedirect = allowAutoRedirect,
            };
        }

        var certs = LoadPemCertificates(caFilePath!.Trim());
        return new CustomCaClientHandler(certs, allowAutoRedirect);
    }

    internal static List<X509Certificate2> LoadPemCertificates(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new FileNotFoundException("Custom CA file was not found.", path);
        }

        if (info.Length > MaxCaFileBytes)
        {
            throw new InvalidDataException("Custom CA file exceeds maximum size of 1 MiB.");
        }

        var pem = File.ReadAllText(path, Encoding.UTF8);
        var certs = new List<X509Certificate2>();
        try
        {
            var searchIndex = 0;
            while (searchIndex < pem.Length)
            {
                var begin = pem.IndexOf(BeginMarker, searchIndex, StringComparison.Ordinal);
                if (begin < 0)
                {
                    break;
                }

                var contentStart = begin + BeginMarker.Length;
                var end = pem.IndexOf(EndMarker, contentStart, StringComparison.Ordinal);
                if (end < 0)
                {
                    throw new FormatException("Custom CA file contains an unclosed PEM certificate block.");
                }

                var base64Payload = StripWhitespace(pem.Substring(contentStart, end - contentStart));
                if (base64Payload.Length == 0)
                {
                    throw new FormatException("Custom CA file contains an empty PEM certificate block.");
                }

                var raw = Convert.FromBase64String(base64Payload);
                certs.Add(new X509Certificate2(raw));
                searchIndex = end + EndMarker.Length;
            }

            if (certs.Count == 0)
            {
                throw new FormatException("Custom CA file does not contain any PEM certificates.");
            }

            return certs;
        }
        catch
        {
            foreach (var cert in certs)
            {
                cert.Dispose();
            }

            throw;
        }
    }

    private static string StripWhitespace(string value)
    {
        var sb = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (!char.IsWhiteSpace(ch))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString();
    }

    private sealed class CustomCaClientHandler : HttpClientHandler
    {
        private const string ServerAuthEkuOid = "1.3.6.1.5.5.7.3.1";

        private readonly List<X509Certificate2> _extraRoots;
        private readonly HashSet<string> _trustedSha256Digests;

        public CustomCaClientHandler(List<X509Certificate2> extraRoots, bool allowAutoRedirect)
        {
            _extraRoots = extraRoots;
            _trustedSha256Digests = new HashSet<string>(StringComparer.Ordinal);
            foreach (var cert in extraRoots)
            {
                _trustedSha256Digests.Add(ComputeSha256Hex(cert.RawData));
            }

            AllowAutoRedirect = allowAutoRedirect;
            ServerCertificateCustomValidationCallback = ValidateServerCertificate;
        }

        private bool ValidateServerCertificate(
            HttpRequestMessage request,
            X509Certificate2 certificate,
            X509Chain chain,
            SslPolicyErrors sslPolicyErrors)
        {
            if (sslPolicyErrors == SslPolicyErrors.None)
            {
                return true;
            }

            // Never accept missing certificates or hostname mismatches.
            if ((sslPolicyErrors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0)
            {
                return false;
            }

            if (certificate is null)
            {
                return false;
            }

            using var customChain = new X509Chain();
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            customChain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthEkuOid));

            if (chain is not null)
            {
                for (var i = 1; i < chain.ChainElements.Count; i++)
                {
                    customChain.ChainPolicy.ExtraStore.Add(chain.ChainElements[i].Certificate);
                }
            }

            foreach (var root in _extraRoots)
            {
                customChain.ChainPolicy.ExtraStore.Add(root);
            }

            if (!customChain.Build(certificate) || customChain.ChainElements.Count == 0)
            {
                return false;
            }

            foreach (X509ChainElement element in customChain.ChainElements)
            {
                if (IsTrustedRoot(element.Certificate))
                {
                    return true;
                }
            }

            return false;
        }

        private bool IsTrustedRoot(X509Certificate2 candidate)
        {
            var candidateRaw = candidate.RawData;
            if (!_trustedSha256Digests.Contains(ComputeSha256Hex(candidateRaw)))
            {
                return false;
            }

            foreach (var root in _extraRoots)
            {
                if (ByteArraysEqual(candidateRaw, root.RawData))
                {
                    return true;
                }
            }

            return false;
        }

        private static string ComputeSha256Hex(byte[] rawData)
        {
            using var sha = SHA256.Create();
            var digest = sha.ComputeHash(rawData);
            return BitConverter.ToString(digest);
        }

        private static bool ByteArraysEqual(byte[] left, byte[] right)
        {
            if (left.Length != right.Length)
            {
                return false;
            }

            for (var i = 0; i < left.Length; i++)
            {
                if (left[i] != right[i])
                {
                    return false;
                }
            }

            return true;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                foreach (var cert in _extraRoots)
                {
                    cert.Dispose();
                }

                _extraRoots.Clear();
            }

            base.Dispose(disposing);
        }
    }
}
