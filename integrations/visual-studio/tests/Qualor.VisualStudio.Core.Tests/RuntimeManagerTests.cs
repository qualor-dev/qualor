using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Runtime;
using Xunit;

namespace Qualor.VisualStudio.Core.Tests;

public sealed class RuntimeManagerTests : IDisposable
{
    private readonly List<string> _tempDirs = new();

    public void Dispose()
    {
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
                // Best-effort cleanup in tests.
            }
        }
    }

    private string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "qualor-vs-rt-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        _tempDirs.Add(dir);
        return dir;
    }

    private static byte[] CreateRuntimeZip(params (string EntryName, string Content)[] entries)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (entryName, content) in entries)
            {
                var entry = archive.CreateEntry(entryName);
                using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
                writer.Write(content);
            }
        }

        return ms.ToArray();
    }

    private static byte[] CreateValidRuntimeZip() =>
        CreateRuntimeZip(
            ("node.exe", "fake-node-binary"),
            ("engines/gitleaks.exe", "fake-gitleaks"),
            ("rules/qualor.yml", "rules: []"),
            ("THIRD-PARTY-NOTICES.txt", "MIT"));

    private static string ComputeSha256Hex(byte[] data)
    {
        using var sha = SHA256.Create();
        var hash = sha.ComputeHash(data);
        var sb = new StringBuilder(hash.Length * 2);
        foreach (var b in hash)
        {
            sb.Append(b.ToString("x2"));
        }

        return sb.ToString();
    }

    private static int GetFreePort()
    {
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        return ((IPEndPoint)tcp.LocalEndpoint).Port;
    }

    private sealed class TestHttpServer : IDisposable
    {
        private readonly HttpListener _listener = new();
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private int _requestCount;

        public TestHttpServer(Func<HttpListenerContext, Task> handler)
        {
            var port = GetFreePort();
            BaseUrl = $"http://127.0.0.1:{port}";
            _listener.Prefixes.Add(BaseUrl + "/");
            _listener.Start();
            _loop = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    HttpListenerContext? ctx = null;
                    try
                    {
                        ctx = await _listener.GetContextAsync().ConfigureAwait(false);
                    }
                    catch
                    {
                        break;
                    }

                    Interlocked.Increment(ref _requestCount);
                    try
                    {
                        await handler(ctx).ConfigureAwait(false);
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
                            // Ignore socket error during shutdown.
                        }
                    }
                }
            });
        }

        public string BaseUrl { get; }
        public int RequestCount => Volatile.Read(ref _requestCount);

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

    [Fact]
    public void RuntimeManifest_Load_ParsesValidManifest_AndNormalizesSha256()
    {
        var dir = CreateTempDir();
        var path = Path.Combine(dir, "runtime-manifest.json");
        var sha = new string('A', 64);
        File.WriteAllText(
            path,
            $$"""
              {
                "version": "0.19.0",
                "url": "https://github.com/qualor-dev/qualor/releases/download/v0.19.0/qualor-vs-runtime-0.19.0-win32-x64.zip",
                "sha256": "{{sha}}",
                "sizeBytes": 1234567
              }
              """);

        var manifest = RuntimeManifest.Load(path);

        Assert.Equal("0.19.0", manifest.Version);
        Assert.Equal(
            "https://github.com/qualor-dev/qualor/releases/download/v0.19.0/qualor-vs-runtime-0.19.0-win32-x64.zip",
            manifest.Url);
        Assert.Equal(sha.ToLowerInvariant(), manifest.Sha256);
        Assert.Equal(1234567, manifest.SizeBytes);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"version\":\"\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\".\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\"..\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\"C:foo\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\"0.19.0\\u0000\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\"0.19.0*bad\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\"0.19.0\",\"url\":\"http://insecure.example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\"0.19.0\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"bad-hash\",\"sizeBytes\":10}")]
    [InlineData("{\"version\":\"0.19.0\",\"url\":\"https://example.com/a.zip\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"sizeBytes\":0}")]
    public void RuntimeManifest_Load_RejectsInvalidManifest(string json)
    {
        var dir = CreateTempDir();
        var path = Path.Combine(dir, "runtime-manifest.json");
        File.WriteAllText(path, json);

        Assert.Throws<InvalidDataException>(() => RuntimeManifest.Load(path));
    }

    [Fact]
    public async Task EnsureRuntimeAsync_MissingSha256Marker_NeverHitsCache_AndReinstallsCleanly()
    {
        var cacheRoot = Path.Combine(CreateTempDir(), "cache");
        var unverifiedVersionDir = Path.Combine(cacheRoot, "0.19.0");
        Directory.CreateDirectory(Path.Combine(unverifiedVersionDir, "engines"));
        Directory.CreateDirectory(Path.Combine(unverifiedVersionDir, "rules"));
        File.WriteAllText(Path.Combine(unverifiedVersionDir, "node.exe"), "unverified-tampered-node");

        var zipBytes = CreateValidRuntimeZip();
        var sha = ComputeSha256Hex(zipBytes);
        var return503 = true;

        using var server = new TestHttpServer(async ctx =>
        {
            if (return503)
            {
                ctx.Response.StatusCode = 503;
                ctx.Response.Close();
                return;
            }

            ctx.Response.StatusCode = 200;
            ctx.Response.ContentLength64 = zipBytes.Length;
            await ctx.Response.OutputStream.WriteAsync(zipBytes, 0, zipBytes.Length);
            ctx.Response.Close();
        });

        var options = new RuntimeResolveOptions
        {
            CacheRoot = cacheRoot,
            Manifest = new RuntimeManifest
            {
                Version = "0.19.0",
                Url = $"{server.BaseUrl}/runtime.zip",
                Sha256 = sha,
                SizeBytes = zipBytes.Length,
            },
        };

        var manager = new RuntimeManager();
        var failWithoutMarker = await manager.EnsureRuntimeAsync(options, null, CancellationToken.None);
        Assert.False(failWithoutMarker.Ok);
        Assert.Equal(1, server.RequestCount);

        return503 = false;
        var reinstalled = await manager.EnsureRuntimeAsync(options, null, CancellationToken.None);
        Assert.True(reinstalled.Ok, reinstalled.ErrorMessage);
        Assert.Equal(2, server.RequestCount);
        Assert.Equal("fake-node-binary", File.ReadAllText(reinstalled.Paths!.NodePath));
        Assert.Equal(sha, File.ReadAllText(Path.Combine(unverifiedVersionDir, ".qualor-runtime-sha256")).Trim());
    }

    private sealed class SyncProgress<T> : IProgress<T>
    {
        private readonly Action<T> _handler;
        public SyncProgress(Action<T> handler) => _handler = handler;
        public void Report(T value) => _handler(value);
    }

    [Fact]
    public async Task EnsureRuntimeAsync_DownloadsVerifiesSha256ExtractsAtomically_AndHitsCacheOnSecondCall()
    {
        var cacheRoot = Path.Combine(CreateTempDir(), "cache");
        var zipBytes = CreateValidRuntimeZip();
        var sha = ComputeSha256Hex(zipBytes);

        using var server = new TestHttpServer(async ctx =>
        {
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentLength64 = zipBytes.Length;
            await ctx.Response.OutputStream.WriteAsync(zipBytes, 0, zipBytes.Length);
            ctx.Response.Close();
        });

        var manifest = new RuntimeManifest
        {
            Version = "0.19.0",
            Url = $"{server.BaseUrl}/qualor-vs-runtime-0.19.0-win32-x64.zip",
            Sha256 = sha,
            SizeBytes = zipBytes.Length,
        };

        var stages = new List<RuntimeDownloadStage>();
        var progress = new SyncProgress<RuntimeDownloadProgress>(p => stages.Add(p.Stage));
        var manager = new RuntimeManager();

        var first = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = cacheRoot,
                Manifest = manifest,
            },
            progress,
            CancellationToken.None);

        Assert.True(first.Ok, first.ErrorMessage);
        Assert.NotNull(first.Paths);
        Assert.True(File.Exists(first.Paths!.NodePath));
        Assert.True(Directory.Exists(first.Paths.EnginesDir));
        Assert.True(Directory.Exists(first.Paths.RulesDir));
        Assert.Equal("fake-node-binary", File.ReadAllText(first.Paths.NodePath));
        Assert.Equal(1, server.RequestCount);
        Assert.Contains(RuntimeDownloadStage.Checking, stages);
        Assert.Contains(RuntimeDownloadStage.Downloading, stages);
        Assert.Contains(RuntimeDownloadStage.Verifying, stages);
        Assert.Contains(RuntimeDownloadStage.Extracting, stages);
        Assert.Equal(RuntimeDownloadStage.Ready, stages[stages.Count - 1]);

        // Second call hits local cache with 0 HTTP requests.
        var second = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = cacheRoot,
                Manifest = manifest,
            },
            null,
            CancellationToken.None);

        Assert.True(second.Ok, second.ErrorMessage);
        Assert.Equal(first.Paths.NodePath, second.Paths!.NodePath);
        Assert.Equal(1, server.RequestCount);
        Assert.Empty(Directory.GetDirectories(cacheRoot, ".staging-*"));
        Assert.Empty(Directory.GetFiles(cacheRoot, ".download-*"));
    }

    [Fact]
    public async Task EnsureRuntimeAsync_NodeAndEnginesOverrides_AndPreDroppedVerifiedZip_WorkWithoutHttp()
    {
        var dir = CreateTempDir();
        var customNode = Path.Combine(dir, "custom-node.exe");
        var customEngines = Path.Combine(dir, "custom-engines");
        File.WriteAllText(customNode, "node");
        Directory.CreateDirectory(customEngines);

        var manager = new RuntimeManager();
        var overrideRes = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = Path.Combine(dir, "unused"),
                NodePathOverride = customNode,
                EnginesPathOverride = customEngines,
            },
            null,
            CancellationToken.None);

        Assert.True(overrideRes.Ok, overrideRes.ErrorMessage);
        Assert.Equal(customNode, overrideRes.Paths!.NodePath);
        Assert.Equal(customEngines, overrideRes.Paths.EnginesDir);

        var cacheRoot = Path.Combine(dir, "predrop-cache");
        Directory.CreateDirectory(cacheRoot);
        var zipBytes = CreateValidRuntimeZip();
        var sha = ComputeSha256Hex(zipBytes);
        File.WriteAllBytes(Path.Combine(cacheRoot, "qualor-vs-runtime-0.19.0-win32-x64.zip"), zipBytes);

        var predropRes = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = cacheRoot,
                Manifest = new RuntimeManifest
                {
                    Version = "0.19.0",
                    Url = "https://127.0.0.1:1/unreachable.zip",
                    Sha256 = sha,
                    SizeBytes = zipBytes.Length,
                },
            },
            null,
            CancellationToken.None);

        Assert.True(predropRes.Ok, predropRes.ErrorMessage);
        Assert.True(File.Exists(predropRes.Paths!.NodePath));
    }

    [Fact]
    public async Task EnsureRuntimeAsync_RejectsTamperedSha256_LeavingEmptyCache()
    {
        var cacheRoot = Path.Combine(CreateTempDir(), "cache");
        var zipBytes = CreateValidRuntimeZip();
        var wrongSha = new string('0', 64);

        using var server = new TestHttpServer(async ctx =>
        {
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentLength64 = zipBytes.Length;
            await ctx.Response.OutputStream.WriteAsync(zipBytes, 0, zipBytes.Length);
            ctx.Response.Close();
        });

        var manifest = new RuntimeManifest
        {
            Version = "0.19.0",
            Url = $"{server.BaseUrl}/runtime.zip",
            Sha256 = wrongSha,
            SizeBytes = zipBytes.Length,
        };

        var manager = new RuntimeManager();
        var result = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = cacheRoot,
                Manifest = manifest,
            },
            null,
            CancellationToken.None);

        Assert.False(result.Ok);
        Assert.Null(result.Paths);
        Assert.Contains("SHA-256", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.False(Directory.Exists(Path.Combine(cacheRoot, "0.19.0")));
        if (Directory.Exists(cacheRoot))
        {
            Assert.Empty(Directory.GetFileSystemEntries(cacheRoot));
        }
    }

    [Theory]
    [InlineData("../../evil.exe")]
    [InlineData("..\\..\\evil.exe")]
    [InlineData("/absolute-evil.exe")]
    [InlineData("C:\\evil.exe")]
    public async Task EnsureRuntimeAsync_RejectsZipSlipEntries_LeavingEmptyCache(string maliciousEntryName)
    {
        var parentDir = CreateTempDir();
        var cacheRoot = Path.Combine(parentDir, "cache");
        var zipBytes = CreateRuntimeZip(
            ("node.exe", "ok"),
            ("engines/e.exe", "ok"),
            ("rules/r.yml", "ok"),
            (maliciousEntryName, "pwned"));
        var sha = ComputeSha256Hex(zipBytes);

        using var server = new TestHttpServer(async ctx =>
        {
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentLength64 = zipBytes.Length;
            await ctx.Response.OutputStream.WriteAsync(zipBytes, 0, zipBytes.Length);
            ctx.Response.Close();
        });

        var manifest = new RuntimeManifest
        {
            Version = "0.19.0",
            Url = $"{server.BaseUrl}/runtime.zip",
            Sha256 = sha,
            SizeBytes = zipBytes.Length,
        };

        var manager = new RuntimeManager();
        var result = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = cacheRoot,
                Manifest = manifest,
            },
            null,
            CancellationToken.None);

        Assert.False(result.Ok);
        Assert.Null(result.Paths);
        Assert.False(File.Exists(Path.Combine(parentDir, "evil.exe")));
        Assert.False(Directory.Exists(Path.Combine(cacheRoot, "0.19.0")));
        if (Directory.Exists(cacheRoot))
        {
            Assert.Empty(Directory.GetFileSystemEntries(cacheRoot));
        }
    }

    [Fact]
    public async Task EnsureRuntimeAsync_ConcurrentCallsForSameVersion_MakeSingleHttpRequest()
    {
        var cacheRoot = Path.Combine(CreateTempDir(), "cache");
        var zipBytes = CreateValidRuntimeZip();
        var sha = ComputeSha256Hex(zipBytes);
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        using var server = new TestHttpServer(async ctx =>
        {
            entered.TrySetResult(true);
            await release.Task;
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentLength64 = zipBytes.Length;
            await ctx.Response.OutputStream.WriteAsync(zipBytes, 0, zipBytes.Length);
            ctx.Response.Close();
        });

        var manifest = new RuntimeManifest
        {
            Version = "0.19.0",
            Url = $"{server.BaseUrl}/runtime.zip",
            Sha256 = sha,
            SizeBytes = zipBytes.Length,
        };

        var manager = new RuntimeManager();
        var opts = new RuntimeResolveOptions { CacheRoot = cacheRoot, Manifest = manifest };

        var task1 = manager.EnsureRuntimeAsync(opts, null, CancellationToken.None);
        await entered.Task;
        var task2 = manager.EnsureRuntimeAsync(opts, null, CancellationToken.None);
        release.TrySetResult(true);

        var results = await Task.WhenAll(task1, task2);

        Assert.True(results[0].Ok, results[0].ErrorMessage);
        Assert.True(results[1].Ok, results[1].ErrorMessage);
        Assert.Equal(results[0].Paths!.NodePath, results[1].Paths!.NodePath);
        Assert.Equal(1, server.RequestCount);
    }

    [Fact]
    public async Task EnsureRuntimeAsync_OfflineRuntimePathAndOverrides_ResolveWithZeroHttpCalls()
    {
        var offlineDir = CreateTempDir();
        var nodeFile = Path.Combine(offlineDir, "node.exe");
        var enginesDir = Path.Combine(offlineDir, "engines");
        var rulesDir = Path.Combine(offlineDir, "rules");
        File.WriteAllText(nodeFile, "offline-node");
        Directory.CreateDirectory(enginesDir);
        Directory.CreateDirectory(rulesDir);

        using var server = new TestHttpServer(ctx =>
        {
            ctx.Response.StatusCode = 500;
            ctx.Response.Close();
            return Task.CompletedTask;
        });

        var manifest = new RuntimeManifest
        {
            Version = "0.19.0",
            Url = $"{server.BaseUrl}/runtime.zip",
            Sha256 = new string('b', 64),
            SizeBytes = 100,
        };

        var manager = new RuntimeManager();
        var offlineResult = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = Path.Combine(CreateTempDir(), "unused-cache"),
                Manifest = manifest,
                OfflineRuntimePath = offlineDir,
            },
            null,
            CancellationToken.None);

        Assert.True(offlineResult.Ok, offlineResult.ErrorMessage);
        Assert.Equal(nodeFile, offlineResult.Paths!.NodePath);
        Assert.Equal(enginesDir, offlineResult.Paths.EnginesDir);
        Assert.Equal(rulesDir, offlineResult.Paths.RulesDir);
        Assert.Equal(0, server.RequestCount);

        var missingOffline = await manager.EnsureRuntimeAsync(
            new RuntimeResolveOptions
            {
                CacheRoot = Path.Combine(CreateTempDir(), "unused-cache-2"),
                Manifest = manifest,
                OfflineRuntimePath = Path.Combine(CreateTempDir(), "does-not-exist"),
            },
            null,
            CancellationToken.None);

        Assert.False(missingOffline.Ok);
        Assert.Equal(0, server.RequestCount);
    }

    [Fact]
    public async Task EnsureRuntimeAsync_AllowsRetryAfterHttpFailure()
    {
        var cacheRoot = Path.Combine(CreateTempDir(), "cache");
        var zipBytes = CreateValidRuntimeZip();
        var sha = ComputeSha256Hex(zipBytes);
        var attempt = 0;

        using var server = new TestHttpServer(async ctx =>
        {
            var n = Interlocked.Increment(ref attempt);
            if (n == 1)
            {
                ctx.Response.StatusCode = 503;
                ctx.Response.Close();
                return;
            }

            ctx.Response.StatusCode = 200;
            ctx.Response.ContentLength64 = zipBytes.Length;
            await ctx.Response.OutputStream.WriteAsync(zipBytes, 0, zipBytes.Length);
            ctx.Response.Close();
        });

        var options = new RuntimeResolveOptions
        {
            CacheRoot = cacheRoot,
            Manifest = new RuntimeManifest
            {
                Version = "0.19.0",
                Url = $"{server.BaseUrl}/runtime.zip",
                Sha256 = sha,
                SizeBytes = zipBytes.Length,
            },
        };

        var manager = new RuntimeManager();
        var failed = await manager.EnsureRuntimeAsync(options, null, CancellationToken.None);
        Assert.False(failed.Ok);

        var succeeded = await manager.EnsureRuntimeAsync(options, null, CancellationToken.None);
        Assert.True(succeeded.Ok, succeeded.ErrorMessage);
        Assert.Equal(2, server.RequestCount);
    }
}
