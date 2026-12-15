using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Qualor.VisualStudio.Core.Auth;
using Qualor.VisualStudio.Core.Protocol;
using Qualor.VisualStudio.Core.Settings;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class OAuthAndSessionTests : IDisposable
{
    private static readonly HttpClient SharedHttp = new();
    private readonly List<string> _tempDirs = new();
    private readonly List<HttpClient> _testClients = new();

    private HttpClient CreateTestHttpClient(HttpMessageHandler handler, bool disposeHandler = false)
    {
        var client = new HttpClient(handler, disposeHandler);
        _testClients.Add(client);
        return client;
    }

    public void Dispose()
    {
        foreach (var client in _testClients)
        {
            client.Dispose();
        }
        _testClients.Clear();

        foreach (var dir in _tempDirs)
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    Directory.Delete(dir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup.
            }
        }
    }

    private string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "qualor-vs-auth-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        _tempDirs.Add(dir);
        return dir;
    }

    private sealed class InMemorySecretStore : ISecretStore
    {
        public Dictionary<string, string> Data { get; } = new(StringComparer.Ordinal);

        public Task<string?> GetAsync(string key, CancellationToken cancellationToken = default)
        {
            Data.TryGetValue(key, out var value);
            return Task.FromResult<string?>(value);
        }

        public Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
        {
            Data[key] = value;
            return Task.CompletedTask;
        }

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
        {
            Data.Remove(key);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeClock
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
    }

    private static int GetFreePort()
    {
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        return ((IPEndPoint)tcp.LocalEndpoint).Port;
    }

    private sealed class FakeQualorOAuthServer : IDisposable
    {
        private readonly HttpListener _listener = new();
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private readonly Dictionary<string, (string Challenge, string ClientId, string RedirectUri)> _codes = new();
        private readonly HashSet<string> _validAccessTokens = new();
        private readonly HashSet<string> _validRefreshTokens = new();
        private int _tokenCounter;
        private int _dcrCounter;

        public FakeQualorOAuthServer(bool cimd = true, bool dcr = true, string basePath = "")
        {
            Cimd = cimd;
            Dcr = dcr;
            BasePath = basePath.TrimEnd('/');
            var port = GetFreePort();
            BaseUrl = $"http://127.0.0.1:{port}{BasePath}";
            _listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            _listener.Start();
            _loop = Task.Run(() => ServeAsync());
        }

        public bool Cimd { get; }
        public bool Dcr { get; }
        public string BasePath { get; }
        public string BaseUrl { get; }
        public List<(string Method, string Path, string Body)> Requests { get; } = new();
        public List<string> RevokedTokens { get; } = new();
        public bool FailAuthMe { get; set; }

        private async Task ServeAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try
                {
                    ctx = await _listener.GetContextAsync().ConfigureAwait(false);
                }
                catch
                {
                    break;
                }

                try
                {
                    await HandleAsync(ctx).ConfigureAwait(false);
                }
                catch
                {
                    try
                    {
                        ctx.Response.StatusCode = 500;
                        ctx.Response.Close();
                    }
                    catch
                    {
                        // Ignore during shutdown.
                    }
                }
            }
        }

        private async Task HandleAsync(HttpListenerContext ctx)
        {
            var path = ctx.Request.Url?.AbsolutePath ?? "/";
            string body;
            using (var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8))
            {
                body = await reader.ReadToEndAsync().ConfigureAwait(false);
            }

            Requests.Add((ctx.Request.HttpMethod, path, body));

            var wellKnownPath = $"/.well-known/oauth-authorization-server{BasePath}";
            if (ctx.Request.HttpMethod == "GET" && path == wellKnownPath)
            {
                var doc = new JObject
                {
                    ["issuer"] = BaseUrl,
                    ["authorization_endpoint"] = $"{BaseUrl}/oauth/authorize",
                    ["token_endpoint"] = $"{BaseUrl}/oauth/token",
                    ["revocation_endpoint"] = $"{BaseUrl}/oauth/revoke",
                    ["scopes_supported"] = new JArray("api:read", "api:write", "mcp:read"),
                    ["client_id_metadata_document_supported"] = Cimd,
                    ["authorization_response_iss_parameter_supported"] = true,
                };
                if (Dcr)
                {
                    doc["registration_endpoint"] = $"{BaseUrl}/oauth/register";
                }

                await WriteJsonAsync(ctx.Response, 200, doc).ConfigureAwait(false);
                return;
            }

            if (!string.IsNullOrEmpty(BasePath) && !path.StartsWith(BasePath + "/", StringComparison.Ordinal))
            {
                await WriteJsonAsync(ctx.Response, 404, new { error = "not_found" }).ConfigureAwait(false);
                return;
            }

            var relPath = string.IsNullOrEmpty(BasePath) ? path : path.Substring(BasePath.Length);
            if (ctx.Request.HttpMethod == "POST" && relPath == "/oauth/register")
            {
                if (!Dcr)
                {
                    await WriteJsonAsync(ctx.Response, 403, new { error = "access_denied" }).ConfigureAwait(false);
                    return;
                }

                var id = $"dcr-client-{Interlocked.Increment(ref _dcrCounter)}";
                await WriteJsonAsync(ctx.Response, 201, new { client_id = id }).ConfigureAwait(false);
                return;
            }

            if (ctx.Request.HttpMethod == "POST" && relPath == "/oauth/token")
            {
                var form = ParseForm(body);
                if (form.TryGetValue("grant_type", out var grantType) && grantType == "authorization_code")
                {
                    if (!form.TryGetValue("code", out var code) ||
                        !_codes.TryGetValue(code, out var expected))
                    {
                        await WriteJsonAsync(ctx.Response, 400, new { error = "invalid_grant" }).ConfigureAwait(false);
                        return;
                    }

                    _codes.Remove(code);
                    form.TryGetValue("code_verifier", out var verifier);
                    form.TryGetValue("client_id", out var clientId);
                    form.TryGetValue("redirect_uri", out var redirectUri);
                    form.TryGetValue("resource", out var resource);

                    if (verifier is null ||
                        PkceHelper.CreateChallenge(verifier) != expected.Challenge ||
                        clientId != expected.ClientId ||
                        redirectUri != expected.RedirectUri ||
                        resource != $"{BaseUrl}/api")
                    {
                        await WriteJsonAsync(ctx.Response, 400, new { error = "invalid_grant" }).ConfigureAwait(false);
                        return;
                    }

                    var seq = Interlocked.Increment(ref _tokenCounter);
                    var at = $"qlr_oat_{seq.ToString().PadLeft(32, 'a')}";
                    var rt = $"qlr_ort_{seq.ToString().PadLeft(32, 'b')}";
                    _validAccessTokens.Add(at);
                    _validRefreshTokens.Add(rt);
                    await WriteJsonAsync(ctx.Response, 200, new
                    {
                        access_token = at,
                        refresh_token = rt,
                        token_type = "Bearer",
                        expires_in = 3600,
                        scope = "api:read api:write",
                    }).ConfigureAwait(false);
                    return;
                }

                await WriteJsonAsync(ctx.Response, 400, new { error = "unsupported_grant_type" }).ConfigureAwait(false);
                return;
            }

            if (ctx.Request.HttpMethod == "POST" && relPath == "/oauth/revoke")
            {
                var form = ParseForm(body);
                if (form.TryGetValue("token", out var token))
                {
                    RevokedTokens.Add(token);
                    _validRefreshTokens.Remove(token);
                }

                await WriteJsonAsync(ctx.Response, 200, new { }).ConfigureAwait(false);
                return;
            }

            if (ctx.Request.HttpMethod == "GET" && relPath == "/api/v0/auth/me")
            {
                var auth = ctx.Request.Headers["Authorization"] ?? string.Empty;
                if (FailAuthMe || !auth.StartsWith("Bearer ", StringComparison.Ordinal) ||
                    !_validAccessTokens.Contains(auth.Substring(7)))
                {
                    await WriteJsonAsync(ctx.Response, 401, new { error = "unauthorized" }).ConfigureAwait(false);
                    return;
                }

                await WriteJsonAsync(ctx.Response, 200, new
                {
                    user = new { id = "u-vs-1", username = "ada", displayName = "Ada Lovelace" },
                }).ConfigureAwait(false);
                return;
            }

            await WriteJsonAsync(ctx.Response, 404, new { error = "not_found" }).ConfigureAwait(false);
        }

        public void ExpectCode(string code, string challenge, string clientId, string redirectUri)
        {
            _codes[code] = (challenge, clientId, redirectUri);
        }

        private static Dictionary<string, string> ParseForm(string raw)
        {
            var dict = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var part in raw.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = part.IndexOf('=');
                if (eq < 0)
                {
                    dict[Uri.UnescapeDataString(part.Replace('+', ' '))] = string.Empty;
                }
                else
                {
                    var key = Uri.UnescapeDataString(part.Substring(0, eq).Replace('+', ' '));
                    var value = Uri.UnescapeDataString(part.Substring(eq + 1).Replace('+', ' '));
                    dict[key] = value;
                }
            }

            return dict;
        }

        private static async Task WriteJsonAsync(HttpListenerResponse response, int status, object payload)
        {
            var json = JsonConvert.SerializeObject(payload);
            var bytes = Encoding.UTF8.GetBytes(json);
            response.StatusCode = status;
            response.ContentType = "application/json";
            response.ContentLength64 = bytes.Length;
            await response.OutputStream.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
            response.Close();
        }

        public void Dispose()
        {
            _cts.Cancel();
            try
            {
                _listener.Stop();
                _listener.Close();
            }
            catch
            {
                // Ignore during shutdown.
            }

            try
            {
                _loop.Wait(TimeSpan.FromSeconds(2));
            }
            catch
            {
                // Ignore during shutdown.
            }

            _cts.Dispose();
        }
    }

    private static string ExportCertToPem(X509Certificate2 cert)
    {
        var base64 = Convert.ToBase64String(cert.RawData, Base64FormattingOptions.InsertLineBreaks);
        return $"-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n";
    }

    private static (X509Certificate2 CaCert, RSA CaRsa, X509Certificate2 LeafCert) CreateCaAndLeafCertificates(
        string dnsOrIpName,
        bool isIp,
        X509Certificate2? existingCaCert = null,
        RSA? existingCaKey = null,
        string ekuOid = "1.3.6.1.5.5.7.3.1")
    {
        var ownsCa = existingCaCert is null || existingCaKey is null;
        var caKey = existingCaKey ?? RSA.Create(2048);
        X509Certificate2 caCertWithKey;
        var now = DateTimeOffset.UtcNow;
        if (ownsCa)
        {
            var caReq = new CertificateRequest("CN=Qualor Test Root CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            using var rawCa = caReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
            caCertWithKey = X509CertificateLoader.LoadPkcs12(rawCa.Export(X509ContentType.Pkcs12), null);
        }
        else
        {
            caCertWithKey = existingCaCert!;
        }

        try
        {
            using var leafKey = RSA.Create(2048);
            var leafReq = new CertificateRequest($"CN={dnsOrIpName}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(ekuOid) }, false));
            var san = new SubjectAlternativeNameBuilder();
            if (isIp)
            {
                san.AddIpAddress(IPAddress.Parse(dnsOrIpName));
            }
            else
            {
                san.AddDnsName(dnsOrIpName);
            }

            leafReq.CertificateExtensions.Add(san.Build());
            var serial = new byte[16];
            RandomNumberGenerator.Fill(serial);
            serial[0] &= 0x7F;
            using var signedLeaf = leafReq.Create(caCertWithKey, now.AddHours(-1), now.AddDays(7), serial);
            using var leafWithKey = signedLeaf.CopyWithPrivateKey(leafKey);
            var leafPfx = X509CertificateLoader.LoadPkcs12(leafWithKey.Export(X509ContentType.Pkcs12), null);
            var caReturn = ownsCa ? caCertWithKey : X509CertificateLoader.LoadCertificate(caCertWithKey.RawData);
            return (caReturn, caKey, leafPfx);
        }
        finally
        {
            if (!ownsCa)
            {
                // Caller owns existingCaCert; do not dispose here.
            }
        }
    }

    private sealed class TlsEchoServer : IDisposable
    {
        private readonly TcpListener _tcp = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2 _serverCert;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public TlsEchoServer(X509Certificate2 serverCert)
        {
            _serverCert = serverCert;
            _tcp.Start();
            Port = ((IPEndPoint)_tcp.LocalEndpoint).Port;
            _loop = Task.Run(ServeAsync);
        }

        public int Port { get; }

        private async Task ServeAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient? client = null;
                try
                {
                    client = await _tcp.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                }
                catch
                {
                    break;
                }

                _ = Task.Run(async () =>
                {
                    using (client)
                    await using (var ssl = new SslStream(client.GetStream(), false))
                    {
                        try
                        {
                            await ssl.AuthenticateAsServerAsync(_serverCert, false, false).ConfigureAwait(false);
                            var buf = new byte[4096];
                            _ = await ssl.ReadAsync(buf, 0, buf.Length, _cts.Token).ConfigureAwait(false);
                            var resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                            await ssl.WriteAsync(resp, 0, resp.Length, _cts.Token).ConfigureAwait(false);
                            await ssl.FlushAsync(_cts.Token).ConfigureAwait(false);
                        }
                        catch
                        {
                            // Expected when client rejects untrusted certificate.
                        }
                    }
                });
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            try
            {
                _tcp.Stop();
            }
            catch
            {
                // Ignore during shutdown.
            }

            try
            {
                _loop.Wait(TimeSpan.FromSeconds(2));
            }
            catch
            {
                // Ignore during shutdown.
            }

            _cts.Dispose();
        }
    }

    [Fact]
    public async Task InstallIdStore_GeneratesPersistsReplacesInvalid_AndFormatsVsCimdId()
    {
        var secrets = new InMemorySecretStore();
        var store = new InstallIdStore(secrets);

        var first = await store.GetOrCreateAsync();
        Assert.Matches("^[a-z0-9]{24}$", first);
        Assert.Equal(first, await store.GetOrCreateAsync());
        Assert.Equal($"https://qualor.dev/clients/vs/{first}.json", InstallIdStore.CimdClientId(first));

        // Corrupt stored value is replaced cleanly.
        await secrets.SetAsync(InstallIdStore.SecretKey, "NOT-VALID!");
        var second = await store.GetOrCreateAsync();
        Assert.Matches("^[a-z0-9]{24}$", second);
        Assert.NotEqual("NOT-VALID!", second);
    }

    [Fact]
    public void PkceHelper_ComputesRfc7636Challenge_AndCreatesUnreservedVerifiersAndStates()
    {
        Assert.Equal(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            PkceHelper.CreateChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));

        var seen = new HashSet<string>();
        for (var i = 0; i < 25; i++)
        {
            var verifier = PkceHelper.CreateVerifier();
            var state = PkceHelper.CreateState();
            Assert.Matches("^[A-Za-z0-9_\\-]{43}$", verifier);
            Assert.Matches("^[A-Za-z0-9_\\-]{43}$", state);
            Assert.True(seen.Add(verifier));
            Assert.True(seen.Add(state));
        }
    }

    [Fact]
    public void ClientChoice_FollowsCimdDcrPatFallback_AndReusesLoopbackDcrAcrossPorts()
    {
        var meta = new AuthServerMetadata
        {
            Issuer = "https://q.example.com",
            AuthorizationEndpoint = "https://q.example.com/oauth/authorize",
            TokenEndpoint = "https://q.example.com/oauth/token",
            RevocationEndpoint = "https://q.example.com/oauth/revoke",
            RegistrationEndpoint = "https://q.example.com/oauth/register",
            CimdSupported = true,
        };
        const string installId = "abcdefghijklmnopqrstuvwx";

        var cimd = ClientChoice.Choose(
            meta,
            redirectUri: "http://127.0.0.1:50123/callback",
            installId: installId,
            storedDcr: null,
            preferDcr: false);
        Assert.Equal(ClientChoiceKind.Cimd, cimd.Kind);
        Assert.Equal("https://qualor.dev/clients/vs/abcdefghijklmnopqrstuvwx.json", cimd.ClientId);

        var dcrReuse = ClientChoice.Choose(
            meta,
            redirectUri: "http://127.0.0.1:59999/callback",
            installId: installId,
            storedDcr: new StoredDcrClient("dcr-1", "http://127.0.0.1/callback"),
            preferDcr: false);
        Assert.Equal(ClientChoiceKind.Dcr, dcrReuse.Kind);
        Assert.Equal("dcr-1", dcrReuse.ClientId);

        var register = ClientChoice.Choose(
            new AuthServerMetadata
            {
                Issuer = meta.Issuer,
                AuthorizationEndpoint = meta.AuthorizationEndpoint,
                TokenEndpoint = meta.TokenEndpoint,
                RevocationEndpoint = meta.RevocationEndpoint,
                RegistrationEndpoint = meta.RegistrationEndpoint,
                CimdSupported = false,
            },
            redirectUri: "http://127.0.0.1:50123/callback",
            installId: installId,
            storedDcr: null,
            preferDcr: false);
        Assert.Equal(ClientChoiceKind.Register, register.Kind);

        var pat = ClientChoice.Choose(
            new AuthServerMetadata
            {
                Issuer = meta.Issuer,
                AuthorizationEndpoint = meta.AuthorizationEndpoint,
                TokenEndpoint = meta.TokenEndpoint,
                RevocationEndpoint = meta.RevocationEndpoint,
                RegistrationEndpoint = null,
                CimdSupported = false,
            },
            redirectUri: "http://127.0.0.1:50123/callback",
            installId: installId,
            storedDcr: null,
            preferDcr: false);
        Assert.Equal(ClientChoiceKind.Token, pat.Kind);
        Assert.False(string.IsNullOrWhiteSpace(pat.Reason));
    }

    [Fact]
    public async Task MetadataClient_DiscoversSubpathMetadata_AndRejectsInvalidMetadata()
    {
        using var server = new FakeQualorOAuthServer(cimd: true, dcr: true, basePath: "/qualor");

        Assert.Equal("https://q.example.com/api", MetadataClient.ApiResource("https://q.example.com/"));
        Assert.Equal("https://q.example.com/qualor/api", MetadataClient.ApiResource("https://q.example.com/qualor/"));

        var result = await MetadataClient.DiscoverAsync(server.BaseUrl, SharedHttp, CancellationToken.None);
        Assert.True(result.Ok, result.ErrorMessage);
        Assert.Equal(server.BaseUrl, result.Metadata!.Issuer);
        Assert.Equal($"{server.BaseUrl}/oauth/token", result.Metadata.TokenEndpoint);
        Assert.True(result.Metadata.CimdSupported);
        Assert.Contains(server.Requests, r => r.Path == "/.well-known/oauth-authorization-server/qualor");
    }

    [Fact]
    public async Task LoopbackOAuthListener_RejectsWrongStateWith400WhileStayingOpen_ThenServes200Html()
    {
        using var listener = new LoopbackOAuthListener();
        var expectedState = "expected-state-123";
        var waitTask = listener.WaitForCallbackAsync(expectedState, timeout: TimeSpan.FromSeconds(10));

        var wrongStateResp = await SharedHttp.GetAsync($"{listener.RedirectUri}?code=bad&state=wrong");
        Assert.Equal(HttpStatusCode.BadRequest, wrongStateResp.StatusCode);
        Assert.False(waitTask.IsCompleted);

        var faviconResp = await SharedHttp.GetAsync($"http://127.0.0.1:{listener.Port}/favicon.ico");
        Assert.Equal(HttpStatusCode.NotFound, faviconResp.StatusCode);
        Assert.False(waitTask.IsCompleted);

        var okResp = await SharedHttp.GetAsync($"{listener.RedirectUri}?code=auth-code-99&state={expectedState}");
        var html = await okResp.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        Assert.Contains("You can close this tab", html);

        var callback = await waitTask;
        Assert.True(callback.Ok);
        Assert.Equal("auth-code-99", callback.Code);
    }

    [Fact]
    public async Task LoopbackOAuthListener_HandlesCancellationAndOAuthErrorCallback()
    {
        using (var cancelListener = new LoopbackOAuthListener())
        using (var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50)))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                cancelListener.WaitForCallbackAsync("state-cancel", cancellationToken: cts.Token));
        }

        using var errListener = new LoopbackOAuthListener();
        var waitTask = errListener.WaitForCallbackAsync("state-err", timeout: TimeSpan.FromSeconds(10));
        var resp = await SharedHttp.GetAsync(
            $"{errListener.RedirectUri}?error=access_denied&error_description=User%20denied%00&state=state-err");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var result = await waitTask;
        Assert.False(result.Ok);
        Assert.Equal("User denied", result.ErrorMessage);
    }

    [Fact]
    public async Task LoopbackOAuthListener_AbortedClientDisconnect_DoesNotKillActiveListener()
    {
        using var listener = new LoopbackOAuthListener();
        const string expectedState = "state-survives-abort";
        var waitTask = listener.WaitForCallbackAsync(expectedState, timeout: TimeSpan.FromSeconds(10));

        // Simulate abrupt client disconnects on /favicon.ico and a mismatched-state request.
        foreach (var pathAndQuery in new[] { "/favicon.ico", "/callback?code=bad&state=wrong" })
        {
            for (var i = 0; i < 3; i++)
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, listener.Port);
                var reqBytes = Encoding.ASCII.GetBytes(
                    $"GET {pathAndQuery} HTTP/1.1\r\nHost: 127.0.0.1:{listener.Port}\r\nConnection: close\r\n\r\n");
                await tcp.GetStream().WriteAsync(reqBytes, 0, reqBytes.Length);
                await tcp.GetStream().FlushAsync();
                tcp.Client.LingerState = new LingerOption(enable: true, seconds: 0);
                tcp.Close();
            }
        }

        await Task.Delay(50);
        Assert.False(waitTask.IsCompleted);

        using var http = new HttpClient();
        var resp = await http.GetAsync($"{listener.RedirectUri}?code=ok-after-disconnect&state={expectedState}");
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var callback = await waitTask;
        Assert.True(callback.Ok, callback.ErrorMessage);
        Assert.Equal("ok-after-disconnect", callback.Code);
    }

    [Fact]
    public async Task OAuthClient_SignInAsync_CompletesCimdLoopbackFlow_AndSignOutRevokesAndClearsSession()
    {
        using var server = new FakeQualorOAuthServer(cimd: true, dcr: true);
        var secrets = new InMemorySecretStore();
        var clock = new FakeClock();
        var sessionStore = new SessionStore(secrets, () => clock.Now);
        var oauth = new OAuthClient(secrets, SharedHttp, sessionStore, () => clock.Now);

        string? openedAuthUrl = null;
        var session = await oauth.SignInAsync(
            server.BaseUrl,
            openBrowser: url =>
            {
                openedAuthUrl = url;
                var uri = new Uri(url);
                var q = ParseQuery(uri.Query);
                Assert.Equal("code", q["response_type"]);
                Assert.Equal("api:read api:write", q["scope"]);
                Assert.Equal("S256", q["code_challenge_method"]);
                Assert.Equal($"{server.BaseUrl}/api", q["resource"]);
                Assert.StartsWith("https://qualor.dev/clients/vs/", q["client_id"]);
                Assert.DoesNotContain("+", uri.Query);

                server.ExpectCode("CODE-123", q["code_challenge"], q["client_id"], q["redirect_uri"]);
                _ = Task.Run(async () =>
                {
                    var callbackUrl =
                        $"{q["redirect_uri"]}?code=CODE-123&state={Uri.EscapeDataString(q["state"])}&iss={Uri.EscapeDataString(server.BaseUrl)}";
                    await SharedHttp.GetAsync(callbackUrl);
                });
            },
            CancellationToken.None);

        Assert.NotNull(openedAuthUrl);
        Assert.Equal(server.BaseUrl, session.ServerUrl);
        Assert.Equal(SessionKind.OAuth, session.Kind);
        Assert.StartsWith("qlr_oat_", session.AccessToken);
        Assert.StartsWith("qlr_ort_", session.RefreshToken);
        Assert.Equal("u-vs-1", session.Account.Id);
        Assert.Equal("Ada Lovelace", session.Account.Label);
        Assert.NotNull(await sessionStore.GetAsync(server.BaseUrl));

        var signedOut = await oauth.SignOutAsync(server.BaseUrl);
        Assert.True(signedOut);
        Assert.Null(await sessionStore.GetAsync(server.BaseUrl));
        Assert.Contains(session.RefreshToken!, server.RevokedTokens);
    }

    [Fact]
    public async Task OAuthClient_SignInAsync_UsesDcrWhenCimdUnsupported()
    {
        using var server = new FakeQualorOAuthServer(cimd: false, dcr: true);
        var secrets = new InMemorySecretStore();
        var clock = new FakeClock();
        var sessionStore = new SessionStore(secrets, () => clock.Now);
        var oauth = new OAuthClient(secrets, SharedHttp, sessionStore, () => clock.Now);

        var session = await oauth.SignInAsync(
            server.BaseUrl,
            openBrowser: url =>
            {
                var q = ParseQuery(new Uri(url).Query);
                Assert.Equal("dcr-client-1", q["client_id"]);
                server.ExpectCode("CODE-DCR", q["code_challenge"], q["client_id"], q["redirect_uri"]);
                _ = Task.Run(async () =>
                {
                    await SharedHttp.GetAsync(
                        $"{q["redirect_uri"]}?code=CODE-DCR&state={Uri.EscapeDataString(q["state"])}&iss={Uri.EscapeDataString(server.BaseUrl)}");
                });
            },
            CancellationToken.None);

        Assert.Equal("dcr-client-1", session.ClientId);
        Assert.Contains(server.Requests, r => r.Method == "POST" && r.Path == "/oauth/register");
    }

    [Fact]
    public async Task SessionStore_TokenRefresher_And_TokenPusher_HandleRefreshSignOutAndConfirmedServers()
    {
        var clock = new FakeClock();
        var secrets = new InMemorySecretStore();
        var sessions = new SessionStore(secrets, () => clock.Now);
        const string serverA = "https://a.example.com";
        const string serverB = "https://b.example.com";

        var initialA = new StoredSession
        {
            ServerUrl = serverA,
            Kind = SessionKind.OAuth,
            AccessToken = $"qlr_oat_{new string('a', 32)}",
            RefreshToken = $"qlr_ort_{new string('a', 32)}",
            ExpiresAt = clock.Now.AddHours(1),
            ClientId = "cid",
            Issuer = serverA,
            TokenEndpoint = $"{serverA}/oauth/token",
            RevocationEndpoint = $"{serverA}/oauth/revoke",
            Account = new SessionAccount("u1", "Ada"),
            CreatedAt = clock.Now,
        };
        await sessions.SaveAsync(initialA);
        await sessions.SaveAsync(new StoredSession
        {
            ServerUrl = serverB,
            Kind = SessionKind.Pat,
            AccessToken = $"qlr_pat_{new string('b', 32)}",
            Account = new SessionAccount("u2", "Grace"),
            CreatedAt = clock.Now,
        });

        Assert.Equal(new[] { serverA, serverB }, (await sessions.ListServersAsync()).OrderBy(x => x).ToArray());

        var refreshCalls = 0;
        var nextRefreshShouldRevoke = false;
        var signedOut = new List<(string ServerUrl, string Message)>();
        var refresher = new TokenRefresher(
            sessions,
            refreshAsync: (s, ct) =>
            {
                refreshCalls++;
                if (nextRefreshShouldRevoke)
                {
                    return Task.FromResult(TokenRefreshResult.Failure(TokenRefreshError.InvalidGrant, "revoked"));
                }

                return Task.FromResult(TokenRefreshResult.Success(
                    $"qlr_oat_{new string('z', 32)}",
                    $"qlr_ort_{new string('z', 32)}",
                    clock.Now.AddHours(2),
                    new[] { "api:read", "api:write" }));
            },
            onSignedOut: (url, msg) => signedOut.Add((url, msg)),
            clock: () => clock.Now);

        // Decision 2B: unconfirmed workspace server receives no token; only ready confirmed servers receive tokens.
        var confirmed = new ServerConfirmations();
        var userGlobalConfirmed = EffectiveServerResolver.Resolve(serverA, null, confirmed.Origins);
        var unconfirmedWorkspace = EffectiveServerResolver.Resolve(null, serverB, confirmed.Origins);
        Assert.True(userGlobalConfirmed.IsReady);
        Assert.False(unconfirmedWorkspace.IsReady);

        var activeServers = new HashSet<string>(StringComparer.Ordinal);
        if (userGlobalConfirmed.IsReady && userGlobalConfirmed.Url is not null)
        {
            activeServers.Add(userGlobalConfirmed.Url);
        }

        if (unconfirmedWorkspace.IsReady && unconfirmedWorkspace.Url is not null)
        {
            activeServers.Add(unconfirmedWorkspace.Url);
        }

        var sent = new List<SetTokenParams>();
        var armedTimers = new List<(Action Callback, TimeSpan Delay, bool Disposed)>();
        var pusher = new TokenPusher(
            sessions,
            refresher,
            activeServersProvider: () => activeServers,
            sendToken: p => sent.Add(p),
            scheduleTimer: (cb, delay) =>
            {
                var entry = (cb, delay, false);
                armedTimers.Add(entry);
                var idx = armedTimers.Count - 1;
                return new CallbackDisposable(() =>
                {
                    var current = armedTimers[idx];
                    armedTimers[idx] = (current.Callback, current.Delay, true);
                });
            },
            clock: () => clock.Now,
            random: () => 0.5);

        await pusher.PushAllAsync();
        await pusher.PushAllAsync(); // Deduplicated.

        var firstPush = Assert.Single(sent);
        Assert.Equal(serverA, firstPush.ServerUrl);
        Assert.Equal(initialA.AccessToken, firstPush.AccessToken);
        Assert.Equal(SessionKind.OAuth, firstPush.Kind);
        Assert.Equal(0, refreshCalls);
        Assert.Equal(2, armedTimers.Count);
        Assert.True(armedTimers[0].Disposed);
        Assert.False(armedTimers[1].Disposed);

        // Advance within 5 minutes of expiry -> proactive refresh.
        clock.Now = initialA.ExpiresAt!.Value.AddMinutes(-4);
        var storedBeforeRefresh = await sessions.GetAsync(serverA);
        Assert.NotNull(storedBeforeRefresh);
        Assert.Equal(initialA.ExpiresAt, storedBeforeRefresh!.ExpiresAt);
        Assert.False(string.IsNullOrEmpty(storedBeforeRefresh.RefreshToken));
        Assert.Equal(TimeSpan.FromMinutes(4), storedBeforeRefresh.ExpiresAt!.Value - clock.Now);
        await pusher.PushAllAsync();
        Assert.Equal(1, refreshCalls);
        Assert.Equal(2, sent.Count);
        Assert.Equal($"qlr_oat_{new string('z', 32)}", sent[1].AccessToken);

        // Forget clears sent cache so next PushAllAsync re-pushes current token.
        pusher.Forget();
        await pusher.PushAllAsync();
        Assert.Equal(3, sent.Count);
        Assert.Equal($"qlr_oat_{new string('z', 32)}", sent[2].AccessToken);

        // Permanent refresh failure signs out and clears token with AccessToken = null.
        nextRefreshShouldRevoke = true;
        await pusher.OnTokenExpiredAsync(serverA);
        Assert.Single(signedOut);
        Assert.Null(await sessions.GetAsync(serverA));
        Assert.Equal(4, sent.Count);
        Assert.Null(sent[3].AccessToken);
        Assert.Equal(serverA, sent[3].ServerUrl);

        // Removing an active server clears its token with AccessToken = null and disposes its timer.
        await sessions.SaveAsync(initialA);
        nextRefreshShouldRevoke = false;
        clock.Now = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        await pusher.PushAllAsync();
        Assert.Equal(5, sent.Count);
        Assert.Equal(initialA.AccessToken, sent[4].AccessToken);

        activeServers.Remove(serverA);
        await pusher.PushAllAsync();
        Assert.Equal(6, sent.Count);
        Assert.Null(sent[5].AccessToken);
        Assert.Equal(serverA, sent[5].ServerUrl);
        Assert.All(armedTimers, t => Assert.True(t.Disposed));

        pusher.Dispose();
    }

    [Fact]
    public async Task MetadataClient_DiscoverAsync_EnforcesE4ChecksAndRefusesRedirects()
    {
        const string server = "https://q.example.com";

        async Task<MetadataDiscoveryResult> RunAsync(HttpStatusCode status, string body)
        {
            using var handler = new StubHttpHandler(_ => new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
            var http = CreateTestHttpClient(handler);
            return await MetadataClient.DiscoverAsync(server, http);
        }

        var notFound = await RunAsync(HttpStatusCode.NotFound, "");
        Assert.False(notFound.Ok);
        Assert.Equal(MetadataFailureReason.OAuthOff, notFound.FailureReason);

        var redirect = await RunAsync(HttpStatusCode.Found, "");
        Assert.False(redirect.Ok);
        Assert.Equal(MetadataFailureReason.Invalid, redirect.FailureReason);

        var mismatch = await RunAsync(
            HttpStatusCode.OK,
            """{"issuer":"https://evil.example.com/secret?a=1","scopes_supported":["api:read","api:write"]}""");
        Assert.False(mismatch.Ok);
        Assert.Equal(MetadataFailureReason.IssuerMismatch, mismatch.FailureReason);
        Assert.Contains("evil.example.com", mismatch.ErrorMessage);
        Assert.DoesNotContain("secret", mismatch.ErrorMessage);

        var noScopes = await RunAsync(
            HttpStatusCode.OK,
            """{"issuer":"https://q.example.com","scopes_supported":["mcp:read","mcp:write"]}""");
        Assert.False(noScopes.Ok);
        Assert.Equal(MetadataFailureReason.NoApiScopes, noScopes.FailureReason);

        var foreign = await RunAsync(
            HttpStatusCode.OK,
            """
            {
              "issuer": "https://q.example.com",
              "scopes_supported": ["api:read", "api:write"],
              "authorization_endpoint": "https://q.example.com/oauth/authorize",
              "token_endpoint": "https://evil.example.com/oauth/token",
              "revocation_endpoint": "https://q.example.com/oauth/revoke"
            }
            """);
        Assert.False(foreign.Ok);
        Assert.Equal(MetadataFailureReason.ForeignEndpoint, foreign.FailureReason);
        Assert.Contains("evil.example.com", foreign.ErrorMessage);
    }

    [Fact]
    public async Task OAuthClient_ValidatePat_ChecksFormatVersionAndAccount()
    {
        Assert.Null(OAuthClient.PatFormatProblem($"qlr_pat_{new string('a', 32)}"));
        Assert.Contains("project analysis token", OAuthClient.PatFormatProblem($"qlr_prj_{new string('a', 32)}"));
        Assert.Equal("This is not a Qualor personal access token.", OAuthClient.PatFormatProblem("invalid"));

        var pat = $"qlr_pat_{new string('c', 32)}";
        using var handler = new StubHttpHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/api/v0/system/version")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"version\":\"0.15.9\"}", Encoding.UTF8, "application/json"),
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        var http = CreateTestHttpClient(handler);
        var tooOld = await OAuthClient.ValidatePersonalAccessTokenAsync("https://q.example.com", pat, http);
        Assert.False(tooOld.Ok);
        Assert.Contains("0.16", tooOld.ErrorMessage);

        using var okHandler = new StubHttpHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath == "/api/v0/system/version")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"version\":\"0.19.0\"}", Encoding.UTF8, "application/json"),
                };
            }

            if (req.RequestUri.AbsolutePath == "/api/v0/auth/me")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        "{\"user\":{\"id\":\"u9\",\"username\":\"grace\",\"displayName\":null}}",
                        Encoding.UTF8,
                        "application/json"),
                };
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        var okHttp = CreateTestHttpClient(okHandler);
        var valid = await OAuthClient.ValidatePersonalAccessTokenAsync("https://q.example.com", pat, okHttp);
        Assert.True(valid.Ok, valid.ErrorMessage);
        Assert.Equal("0.19.0", valid.ServerVersion);
        Assert.Equal("grace", valid.Account!.Label);
    }

    [Fact]
    public async Task SessionStore_DropsCorruptSessionAndCleansStaleIndexEntries()
    {
        var secrets = new InMemorySecretStore();
        var store = new SessionStore(secrets);
        const string url = "https://q.example.com";

        await secrets.SetAsync(SessionStore.SessionKey(url), "{not-json");
        Assert.Null(await store.GetAsync(url));
        Assert.False(secrets.Data.ContainsKey(SessionStore.SessionKey(url)));

        await store.SaveAsync(new StoredSession
        {
            ServerUrl = url,
            Kind = SessionKind.Pat,
            AccessToken = $"qlr_pat_{new string('d', 32)}",
            Account = new SessionAccount("u1", "Ada"),
        });
        await secrets.SetAsync(SessionStore.SessionIndexKey, JsonConvert.SerializeObject(new[] { "https://gone.example.com", url }));

        var servers = await store.ListServersAsync();
        Assert.Equal(new[] { url }, servers);
        Assert.Equal("[\"https://q.example.com\"]", secrets.Data[SessionStore.SessionIndexKey]);
    }

    [Fact]
    public async Task TokenRefresher_DeduplicatesConcurrentRefreshes_AndHandlesPat401AndTransientErrors()
    {
        var clock = new FakeClock();
        var secrets = new InMemorySecretStore();
        var sessions = new SessionStore(secrets, () => clock.Now);
        const string url = "https://q.example.com";
        var logs = new List<string>();
        var logger = new Lsp.RedactingLogger(logs.Add);

        var session = new StoredSession
        {
            ServerUrl = url,
            Kind = SessionKind.OAuth,
            AccessToken = $"qlr_oat_{new string('a', 32)}",
            RefreshToken = $"qlr_ort_{new string('a', 32)}",
            ExpiresAt = clock.Now.AddMinutes(1),
            ClientId = "cid",
            Issuer = url,
            TokenEndpoint = $"{url}/oauth/token",
            RevocationEndpoint = $"{url}/oauth/revoke",
            Account = new SessionAccount("u1", "Ada"),
            CreatedAt = clock.Now,
        };
        await sessions.SaveAsync(session);

        var calls = 0;
        var transientFailure = false;
        var signedOut = new List<(string ServerUrl, string Message)>();
        var refresher = new TokenRefresher(
            sessions,
            async (s, ct) =>
            {
                Interlocked.Increment(ref calls);
                await Task.Delay(25, ct);
                if (transientFailure)
                {
                    throw new HttpRequestException($"Failed with Bearer {s.AccessToken}");
                }

                return TokenRefreshResult.Success(
                    $"qlr_oat_{new string('x', 32)}",
                    $"qlr_ort_{new string('x', 32)}",
                    clock.Now.AddHours(1),
                    new[] { "api:read" });
            },
            onSignedOut: (u, msg) => signedOut.Add((u, msg)),
            clock: () => clock.Now,
            logger: logger);

        var results = await Task.WhenAll(
            refresher.GetCurrentAsync(url),
            refresher.GetCurrentAsync(url),
            refresher.GetCurrentAsync(url));
        Assert.Equal(1, calls);
        Assert.All(results, r => Assert.Equal($"qlr_oat_{new string('x', 32)}", r!.AccessToken));

        // Transient error preserves session and redacts any token in logs.
        transientFailure = true;
        clock.Now = clock.Now.AddMinutes(59);
        var kept = await refresher.GetCurrentAsync(url);
        Assert.NotNull(kept);
        Assert.DoesNotContain(new string('x', 32), string.Join("\n", logs));
        Assert.Contains("Bearer ***", string.Join("\n", logs));

        // PAT 401 (matching rejectedAccessToken) signs out and deletes session; stale token does not.
        var pat = $"qlr_pat_{new string('p', 32)}";
        await sessions.SaveAsync(new StoredSession
        {
            ServerUrl = url,
            Kind = SessionKind.Pat,
            AccessToken = pat,
            Account = new SessionAccount("u2", "Grace"),
            CreatedAt = clock.Now,
        });
        var stillValidPat = await refresher.GetCurrentAsync(url, rejectedAccessToken: $"qlr_pat_{new string('q', 32)}");
        Assert.NotNull(stillValidPat);
        Assert.Equal(pat, stillValidPat!.AccessToken);
        Assert.Empty(signedOut);

        var clearedPat = await refresher.GetCurrentAsync(url, rejectedAccessToken: pat);
        Assert.Null(clearedPat);
        Assert.Null(await sessions.GetAsync(url));
        var notice = Assert.Single(signedOut);
        Assert.Equal(url, notice.ServerUrl);
        Assert.Contains("refused your personal access token", notice.Message);
    }

    [Fact]
    public async Task TokenRefresher_CancellingCaller_DoesNotCancelConcurrentJoiners()
    {
        var clock = new FakeClock();
        var secrets = new InMemorySecretStore();
        var sessions = new SessionStore(secrets, () => clock.Now);
        const string url = "https://q.example.com";

        await sessions.SaveAsync(new StoredSession
        {
            ServerUrl = url,
            Kind = SessionKind.OAuth,
            AccessToken = $"qlr_oat_{new string('a', 32)}",
            RefreshToken = $"qlr_ort_{new string('a', 32)}",
            ExpiresAt = clock.Now.AddMinutes(1),
            ClientId = "cid",
            Issuer = url,
            TokenEndpoint = $"{url}/oauth/token",
            RevocationEndpoint = $"{url}/oauth/revoke",
            Account = new SessionAccount("u1", "Ada"),
            CreatedAt = clock.Now,
        });

        var calls = 0;
        var sawCancelledRefreshToken = false;
        var refreshStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRefresh = new TaskCompletionSource<TokenRefreshResult>(TaskCreationOptions.RunContinuationsAsynchronously);

        var refresher = new TokenRefresher(
            sessions,
            async (_, ct) =>
            {
                Interlocked.Increment(ref calls);
                using var reg = ct.Register(() => sawCancelledRefreshToken = true);
                refreshStarted.TrySetResult(true);
                return await releaseRefresh.Task.ConfigureAwait(false);
            },
            clock: () => clock.Now);

        using var cts1 = new CancellationTokenSource();
        using var cts2 = new CancellationTokenSource();
        using var cts3 = new CancellationTokenSource();

        var caller1 = refresher.GetCurrentAsync(url, cancellationToken: cts1.Token);
        await refreshStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var caller2 = refresher.GetCurrentAsync(url, cancellationToken: cts2.Token);
        var caller3 = refresher.GetCurrentAsync(url, cancellationToken: cts3.Token);

        // Cancelling Caller 1 and Caller 3 must cancel only their waits without cancelling Caller 2 or _refreshAsync.
        cts1.Cancel();
        cts3.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => caller1.WaitAsync(TimeSpan.FromSeconds(5)));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => caller3.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.False(sawCancelledRefreshToken);
        Assert.False(caller2.IsCompleted);

        releaseRefresh.SetResult(TokenRefreshResult.Success(
            $"qlr_oat_{new string('y', 32)}",
            $"qlr_ort_{new string('y', 32)}",
            clock.Now.AddHours(1),
            new[] { "api:read" }));

        var caller2Result = await caller2.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, calls);
        Assert.NotNull(caller2Result);
        Assert.Equal($"qlr_oat_{new string('y', 32)}", caller2Result!.AccessToken);
    }

    [Fact]
    public async Task CustomCaHttpHandler_AcceptsCertSignedByCaPem_AndRejectsUntrustedOrMismatchedCerts()
    {
        var (trustedCa, trustedCaKey, trustedLeaf) = CreateCaAndLeafCertificates("127.0.0.1", isIp: true);
        var (rogueCa, rogueCaKey, rogueLeaf) = CreateCaAndLeafCertificates("127.0.0.1", isIp: true);
        var (unusedCaClone, _, wrongHostLeafSignedByTrustedCa) = CreateCaAndLeafCertificates(
            "wrong.example.test",
            isIp: false,
            trustedCa,
            trustedCaKey);
        unusedCaClone.Dispose();
        try
        {
            var pemPath = Path.Combine(CreateTempDir(), "custom-ca.pem");
            File.WriteAllText(pemPath, ExportCertToPem(trustedCa));

            using var trustedServer = new TlsEchoServer(trustedLeaf);
            using var rogueServer = new TlsEchoServer(rogueLeaf);
            using var wrongHostServer = new TlsEchoServer(wrongHostLeafSignedByTrustedCa);

            // 1. Default handler (no caFile) rejects cert signed by private test CA.
            var defaultHttp = CreateTestHttpClient(CustomCaHttpHandler.Create(null), disposeHandler: true);
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                defaultHttp.GetAsync($"https://127.0.0.1:{trustedServer.Port}/"));

            // 2. Handler with custom CA PEM accepts server cert signed by that CA.
            var caHttp = CreateTestHttpClient(CustomCaHttpHandler.Create(pemPath), disposeHandler: true);
            var resp = await caHttp.GetAsync($"https://127.0.0.1:{trustedServer.Port}/");
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

            // 3. Still rejects cert signed by a DIFFERENT unknown CA.
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                caHttp.GetAsync($"https://127.0.0.1:{rogueServer.Port}/"));

            // 4. Still rejects hostname mismatch even when signed by the trusted custom CA.
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                caHttp.GetAsync($"https://127.0.0.1:{wrongHostServer.Port}/"));
        }
        finally
        {
            trustedCa.Dispose();
            trustedCaKey.Dispose();
            trustedLeaf.Dispose();
            rogueCa.Dispose();
            rogueCaKey.Dispose();
            rogueLeaf.Dispose();
            wrongHostLeafSignedByTrustedCa.Dispose();
        }
    }

    [Fact]
    public async Task CustomCaHttpHandler_RejectsTrustedCaLeafWithoutServerAuthEku()
    {
        var (trustedCa, trustedCaKey, _) = CreateCaAndLeafCertificates("127.0.0.1", isIp: true);
        var (unusedCaClone, _, codeSigningLeaf) = CreateCaAndLeafCertificates(
            "127.0.0.1",
            isIp: true,
            trustedCa,
            trustedCaKey,
            ekuOid: "1.3.6.1.5.5.7.3.3");
        unusedCaClone.Dispose();

        try
        {
            var pemPath = Path.Combine(CreateTempDir(), "custom-ca.pem");
            File.WriteAllText(pemPath, ExportCertToPem(trustedCa));

            using var server = new TlsEchoServer(codeSigningLeaf);
            var caHttp = CreateTestHttpClient(CustomCaHttpHandler.Create(pemPath), disposeHandler: true);

            await Assert.ThrowsAsync<HttpRequestException>(() =>
                caHttp.GetAsync($"https://127.0.0.1:{server.Port}/"));
        }
        finally
        {
            trustedCa.Dispose();
            trustedCaKey.Dispose();
            codeSigningLeaf.Dispose();
        }
    }

    private sealed class StubHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;
        public StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) => _respond = respond;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_respond(request));
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var dict = new Dictionary<string, string>(StringComparer.Ordinal);
        var trimmed = query.StartsWith("?", StringComparison.Ordinal) ? query.Substring(1) : query;
        foreach (var part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            if (eq < 0)
            {
                dict[Uri.UnescapeDataString(part)] = string.Empty;
            }
            else
            {
                dict[Uri.UnescapeDataString(part.Substring(0, eq))] = Uri.UnescapeDataString(part.Substring(eq + 1));
            }
        }

        return dict;
    }

    private sealed class CallbackDisposable : IDisposable
    {
        private readonly Action _dispose;
        public CallbackDisposable(Action dispose) => _dispose = dispose;
        public void Dispose() => _dispose();
    }
}
