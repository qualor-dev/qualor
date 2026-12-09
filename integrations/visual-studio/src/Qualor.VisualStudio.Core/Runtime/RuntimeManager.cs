using System;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Auth;
using Qualor.VisualStudio.Core.Lsp;

namespace Qualor.VisualStudio.Core.Runtime;

public enum RuntimeDownloadStage
{
    Checking,
    Downloading,
    Verifying,
    Extracting,
    Ready,
}

public sealed class RuntimePaths
{
    public RuntimePaths(string nodePath, string enginesDir, string rulesDir, string? runtimeDirectory = null)
    {
        NodePath = nodePath ?? throw new ArgumentNullException(nameof(nodePath));
        EnginesDir = enginesDir ?? throw new ArgumentNullException(nameof(enginesDir));
        RulesDir = rulesDir ?? throw new ArgumentNullException(nameof(rulesDir));
        RuntimeDirectory = runtimeDirectory;
    }

    public string NodePath { get; }
    public string EnginesDir { get; }
    public string RulesDir { get; }
    public string? RuntimeDirectory { get; }
}

public sealed class RuntimeDownloadProgress
{
    public RuntimeDownloadProgress(long bytesReceived, long? totalBytes, RuntimeDownloadStage stage)
    {
        BytesReceived = bytesReceived;
        TotalBytes = totalBytes;
        Stage = stage;
    }

    public long BytesReceived { get; }
    public long? TotalBytes { get; }
    public RuntimeDownloadStage Stage { get; }
}

public sealed class RuntimeResolveOptions
{
    public string CacheRoot { get; set; } = string.Empty;
    public RuntimeManifest? Manifest { get; set; }
    public string? OfflineRuntimePath { get; set; }
    public string? NodePathOverride { get; set; }
    public string? EnginesPathOverride { get; set; }
    public string? RulesPathOverride { get; set; }
    public string? CaFile { get; set; }
}

public sealed class RuntimeResolveResult
{
    private RuntimeResolveResult()
    {
    }

    public bool Ok { get; private set; }
    public RuntimePaths? Paths { get; private set; }
    public string? ErrorMessage { get; private set; }

    public static RuntimeResolveResult Success(RuntimePaths paths) => new()
    {
        Ok = true,
        Paths = paths ?? throw new ArgumentNullException(nameof(paths)),
    };

    public static RuntimeResolveResult Failure(string errorMessage) => new()
    {
        Ok = false,
        ErrorMessage = errorMessage ?? throw new ArgumentNullException(nameof(errorMessage)),
    };
}

/// <summary>
/// Resolves or downloads the Qualor runtime (<c>node.exe</c>, <c>engines/</c>, <c>rules/</c>),
/// enforcing SHA-256 verification before extraction, zip-slip protection, atomic staging, and
/// single-flight locking across concurrent callers.
/// </summary>
public sealed class RuntimeManager
{
    private const string VerifiedMarkerFileName = ".qualor-runtime-sha256";
    private const int DownloadBufferSize = 81920;

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<string?, HttpMessageHandler> _httpHandlerFactory;
    private readonly RedactingLogger? _logger;

    public RuntimeManager(
        Func<string?, HttpMessageHandler>? httpHandlerFactory = null,
        RedactingLogger? logger = null)
    {
        _httpHandlerFactory = httpHandlerFactory ?? CustomCaHttpHandler.Create;
        _logger = logger;
    }

    public async Task<RuntimeResolveResult> EnsureRuntimeAsync(
        RuntimeResolveOptions options,
        IProgress<RuntimeDownloadProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (options is null)
        {
            throw new ArgumentNullException(nameof(options));
        }

        progress?.Report(new RuntimeDownloadProgress(0, options.Manifest?.SizeBytes, RuntimeDownloadStage.Checking));

        var overrideResolution = TryResolveConfiguredPaths(options);
        if (overrideResolution is not null)
        {
            if (overrideResolution.Ok)
            {
                progress?.Report(new RuntimeDownloadProgress(0, 0, RuntimeDownloadStage.Ready));
            }

            return overrideResolution;
        }

        if (options.Manifest is null)
        {
            return RuntimeResolveResult.Failure("Qualor runtime manifest is missing and no offline runtime path is configured.");
        }

        if (string.IsNullOrWhiteSpace(options.CacheRoot))
        {
            return RuntimeResolveResult.Failure("Qualor runtime cache directory is not configured.");
        }

        try
        {
            RuntimeManifest.ValidateAndNormalize(options.Manifest);
        }
        catch (InvalidDataException ex)
        {
            return RuntimeResolveResult.Failure(ex.Message);
        }

        var cacheRoot = Path.GetFullPath(options.CacheRoot);
        var manifest = options.Manifest;
        var lockKey = $"{cacheRoot}|{manifest.Version}";
        var gate = _locks.GetOrAdd(lockKey, _ => new SemaphoreSlim(1, 1));

        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var cacheRootWithSep = EnsureTrailingSeparator(cacheRoot);
            var versionDir = Path.GetFullPath(Path.Combine(cacheRoot, manifest.Version));
            var comparison = Path.DirectorySeparatorChar == '\\'
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;
            if (!versionDir.StartsWith(cacheRootWithSep, comparison) || versionDir.Length <= cacheRootWithSep.Length)
            {
                return RuntimeResolveResult.Failure("Qualor runtime manifest 'version' resolves outside the cache directory.");
            }

            if (TryGetCachedRuntime(versionDir, manifest.Sha256, out var cachedPaths))
            {
                progress?.Report(new RuntimeDownloadProgress(manifest.SizeBytes, manifest.SizeBytes, RuntimeDownloadStage.Ready));
                return RuntimeResolveResult.Success(cachedPaths!);
            }

            return await DownloadAndInstallAsync(cacheRoot, versionDir, manifest, options.CaFile, progress, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }

    private static RuntimeResolveResult? TryResolveConfiguredPaths(RuntimeResolveOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.OfflineRuntimePath))
        {
            var offlineDir = Path.GetFullPath(options.OfflineRuntimePath!.Trim());
            var nodePath = !string.IsNullOrWhiteSpace(options.NodePathOverride)
                ? Path.GetFullPath(options.NodePathOverride!.Trim())
                : Path.Combine(offlineDir, "node.exe");
            var enginesDir = !string.IsNullOrWhiteSpace(options.EnginesPathOverride)
                ? Path.GetFullPath(options.EnginesPathOverride!.Trim())
                : Path.Combine(offlineDir, "engines");
            var rulesDir = !string.IsNullOrWhiteSpace(options.RulesPathOverride)
                ? Path.GetFullPath(options.RulesPathOverride!.Trim())
                : Path.Combine(offlineDir, "rules");

            if (!File.Exists(nodePath))
            {
                return RuntimeResolveResult.Failure($"Configured offline runtime is missing node.exe at '{nodePath}'.");
            }

            if (!Directory.Exists(enginesDir))
            {
                return RuntimeResolveResult.Failure($"Configured offline runtime is missing engines directory at '{enginesDir}'.");
            }

            if (!Directory.Exists(rulesDir))
            {
                return RuntimeResolveResult.Failure($"Configured offline runtime is missing rules directory at '{rulesDir}'.");
            }

            return RuntimeResolveResult.Success(new RuntimePaths(nodePath, enginesDir, rulesDir, offlineDir));
        }

        if (!string.IsNullOrWhiteSpace(options.NodePathOverride) &&
            !string.IsNullOrWhiteSpace(options.EnginesPathOverride))
        {
            var nodePath = Path.GetFullPath(options.NodePathOverride!.Trim());
            var enginesDir = Path.GetFullPath(options.EnginesPathOverride!.Trim());
            if (!File.Exists(nodePath))
            {
                return RuntimeResolveResult.Failure($"Configured Node Path does not exist: '{nodePath}'.");
            }

            if (!Directory.Exists(enginesDir))
            {
                return RuntimeResolveResult.Failure($"Configured Engines Path does not exist: '{enginesDir}'.");
            }

            var rulesDir = !string.IsNullOrWhiteSpace(options.RulesPathOverride)
                ? Path.GetFullPath(options.RulesPathOverride!.Trim())
                : Path.Combine(Path.GetDirectoryName(enginesDir) ?? enginesDir, "rules");
            if (!Directory.Exists(rulesDir))
            {
                rulesDir = string.Empty;
            }

            return RuntimeResolveResult.Success(new RuntimePaths(nodePath, enginesDir, rulesDir));
        }

        return null;
    }

    private static bool TryGetCachedRuntime(string versionDir, string expectedSha256, out RuntimePaths? paths)
    {
        paths = null;
        if (!Directory.Exists(versionDir))
        {
            return false;
        }

        var markerFile = Path.Combine(versionDir, VerifiedMarkerFileName);
        if (!File.Exists(markerFile))
        {
            return false;
        }

        var markerSha = File.ReadAllText(markerFile, Encoding.UTF8).Trim();
        if (!string.Equals(markerSha, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var nodePath = Path.Combine(versionDir, "node.exe");
        var enginesDir = Path.Combine(versionDir, "engines");
        var rulesDir = Path.Combine(versionDir, "rules");
        if (!File.Exists(nodePath) || !Directory.Exists(enginesDir) || !Directory.Exists(rulesDir))
        {
            return false;
        }

        paths = new RuntimePaths(nodePath, enginesDir, rulesDir, versionDir);
        return true;
    }

    private async Task<RuntimeResolveResult> DownloadAndInstallAsync(
        string cacheRoot,
        string versionDir,
        RuntimeManifest manifest,
        string? caFile,
        IProgress<RuntimeDownloadProgress>? progress,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(cacheRoot);
        var createdCacheRoot = true;
        var token = Guid.NewGuid().ToString("N");
        var tempZipPath = Path.Combine(cacheRoot, $".download-{manifest.Version}-{token}.zip");
        var stagingDir = Path.Combine(cacheRoot, $".staging-{manifest.Version}-{token}");

        try
        {
            var preDroppedZip = Path.Combine(cacheRoot, $"qualor-vs-runtime-{manifest.Version}-win32-x64.zip");
            if (File.Exists(preDroppedZip))
            {
                progress?.Report(new RuntimeDownloadProgress(manifest.SizeBytes, manifest.SizeBytes, RuntimeDownloadStage.Verifying));
                if (!VerifyFileMatchesManifest(preDroppedZip, manifest, out var preDropError))
                {
                    return RuntimeResolveResult.Failure(preDropError!);
                }

                return ExtractToCache(preDroppedZip, stagingDir, versionDir, manifest, progress);
            }

            var downloadResult = await DownloadArchiveAsync(manifest, tempZipPath, caFile, progress, cancellationToken)
                .ConfigureAwait(false);
            if (downloadResult is not null)
            {
                return downloadResult;
            }

            progress?.Report(new RuntimeDownloadProgress(manifest.SizeBytes, manifest.SizeBytes, RuntimeDownloadStage.Verifying));
            if (!VerifyFileMatchesManifest(tempZipPath, manifest, out var verifyError))
            {
                return RuntimeResolveResult.Failure(verifyError!);
            }

            return ExtractToCache(tempZipPath, stagingDir, versionDir, manifest, progress);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger?.Error("Qualor runtime installation failed", ex);
            return RuntimeResolveResult.Failure($"Failed to install Qualor runtime: {RedactingLogger.Mask(ex.Message)}");
        }
        finally
        {
            TryDeleteFile(tempZipPath);
            TryDeleteDirectory(stagingDir);
            if (createdCacheRoot && !Directory.Exists(versionDir))
            {
                TryDeleteEmptyDirectory(cacheRoot);
            }
        }
    }

    private async Task<RuntimeResolveResult?> DownloadArchiveAsync(
        RuntimeManifest manifest,
        string tempZipPath,
        string? caFile,
        IProgress<RuntimeDownloadProgress>? progress,
        CancellationToken cancellationToken)
    {
        HttpMessageHandler? handler = null;
        try
        {
            handler = _httpHandlerFactory(caFile);
            using var http = new HttpClient(handler, disposeHandler: true);
            handler = null;
            http.Timeout = TimeSpan.FromMinutes(5);

            using var response = await http
                .GetAsync(manifest.Url, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return RuntimeResolveResult.Failure(
                    $"Failed to download Qualor runtime (HTTP {(int)response.StatusCode}).");
            }

            var totalBytes = response.Content.Headers.ContentLength ?? manifest.SizeBytes;
            progress?.Report(new RuntimeDownloadProgress(0, totalBytes, RuntimeDownloadStage.Downloading));

            using var sourceStream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var destStream = new FileStream(
                tempZipPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                DownloadBufferSize,
                useAsync: true);

            var buffer = new byte[DownloadBufferSize];
            long received = 0;
            while (true)
            {
                var read = await sourceStream
                    .ReadAsync(buffer, 0, buffer.Length, cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                received += read;
                if (manifest.SizeBytes > 0 && received > manifest.SizeBytes)
                {
                    return RuntimeResolveResult.Failure(
                        $"Downloaded Qualor runtime exceeded expected size of {manifest.SizeBytes} bytes.");
                }

                await destStream.WriteAsync(buffer, 0, read, cancellationToken).ConfigureAwait(false);
                progress?.Report(new RuntimeDownloadProgress(received, totalBytes, RuntimeDownloadStage.Downloading));
            }

            return null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            handler?.Dispose();
            _logger?.Error("Qualor runtime download failed", ex);
            return RuntimeResolveResult.Failure($"Could not download Qualor runtime: {RedactingLogger.Mask(ex.Message)}");
        }
    }

    private static bool VerifyFileMatchesManifest(string archivePath, RuntimeManifest manifest, out string? error)
    {
        var fileInfo = new FileInfo(archivePath);
        if (manifest.SizeBytes > 0 && fileInfo.Length != manifest.SizeBytes)
        {
            error = $"Qualor runtime archive size mismatch: expected {manifest.SizeBytes} bytes, got {fileInfo.Length}.";
            return false;
        }

        string actualSha;
        using (var stream = File.OpenRead(archivePath))
        using (var sha = SHA256.Create())
        {
            var hash = sha.ComputeHash(stream);
            actualSha = ToLowerHex(hash);
        }

        if (!string.Equals(actualSha, manifest.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            error = "Qualor runtime SHA-256 verification failed; the downloaded archive was discarded.";
            return false;
        }

        error = null;
        return true;
    }

    private static RuntimeResolveResult ExtractToCache(
        string archivePath,
        string stagingDir,
        string versionDir,
        RuntimeManifest manifest,
        IProgress<RuntimeDownloadProgress>? progress)
    {
        progress?.Report(new RuntimeDownloadProgress(manifest.SizeBytes, manifest.SizeBytes, RuntimeDownloadStage.Extracting));

        Directory.CreateDirectory(stagingDir);
        var stagingFullRoot = EnsureTrailingSeparator(Path.GetFullPath(stagingDir));

        using (var archive = ZipFile.OpenRead(archivePath))
        {
            // Validate every entry before creating any files in staging.
            foreach (var entry in archive.Entries)
            {
                if (!TryResolveSafeEntryPath(stagingFullRoot, entry.FullName, out _))
                {
                    return RuntimeResolveResult.Failure(
                        $"Qualor runtime archive rejected unsafe entry path '{entry.FullName}'.");
                }
            }

            foreach (var entry in archive.Entries)
            {
                TryResolveSafeEntryPath(stagingFullRoot, entry.FullName, out var targetPath);
                var isDirectory = entry.FullName.EndsWith("/", StringComparison.Ordinal) ||
                                  entry.FullName.EndsWith("\\", StringComparison.Ordinal);
                if (isDirectory)
                {
                    Directory.CreateDirectory(targetPath);
                    continue;
                }

                var parentDir = Path.GetDirectoryName(targetPath);
                if (!string.IsNullOrEmpty(parentDir))
                {
                    Directory.CreateDirectory(parentDir);
                }

                using var entryStream = entry.Open();
                using var outStream = File.Create(targetPath);
                entryStream.CopyTo(outStream);
            }
        }

        var stagedNode = Path.Combine(stagingDir, "node.exe");
        var stagedEngines = Path.Combine(stagingDir, "engines");
        var stagedRules = Path.Combine(stagingDir, "rules");
        if (!File.Exists(stagedNode) || !Directory.Exists(stagedEngines) || !Directory.Exists(stagedRules))
        {
            return RuntimeResolveResult.Failure(
                "Qualor runtime archive is incomplete (requires node.exe, engines/, and rules/).");
        }

        File.WriteAllText(Path.Combine(stagingDir, VerifiedMarkerFileName), manifest.Sha256, Encoding.UTF8);

        if (Directory.Exists(versionDir))
        {
            if (TryGetCachedRuntime(versionDir, manifest.Sha256, out var existing))
            {
                progress?.Report(new RuntimeDownloadProgress(manifest.SizeBytes, manifest.SizeBytes, RuntimeDownloadStage.Ready));
                return RuntimeResolveResult.Success(existing!);
            }

            TryDeleteDirectory(versionDir);
        }

        Directory.Move(stagingDir, versionDir);

        var paths = new RuntimePaths(
            Path.Combine(versionDir, "node.exe"),
            Path.Combine(versionDir, "engines"),
            Path.Combine(versionDir, "rules"),
            versionDir);

        progress?.Report(new RuntimeDownloadProgress(manifest.SizeBytes, manifest.SizeBytes, RuntimeDownloadStage.Ready));
        return RuntimeResolveResult.Success(paths);
    }

    internal static bool TryResolveSafeEntryPath(string stagingFullRootWithSep, string rawEntryName, out string targetPath)
    {
        targetPath = string.Empty;
        if (string.IsNullOrEmpty(rawEntryName) || rawEntryName.IndexOf('\0') >= 0)
        {
            return false;
        }

        // Normalize both Windows and POSIX separators so backslash traversal is caught on Linux too.
        var slashNormalized = rawEntryName.Replace('\\', '/');
        if (slashNormalized.StartsWith("/", StringComparison.Ordinal))
        {
            return false;
        }

        var parts = slashNormalized.Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return false;
        }

        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part == "." || part == "..")
            {
                return false;
            }

            if (i == 0 && part.IndexOf(':') >= 0)
            {
                return false;
            }
        }

        var combined = Path.Combine(stagingFullRootWithSep, Path.Combine(parts));
        var resolved = Path.GetFullPath(combined);
        var comparison = Path.DirectorySeparatorChar == '\\'
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        if (!resolved.StartsWith(stagingFullRootWithSep, comparison))
        {
            return false;
        }

        targetPath = resolved;
        return true;
    }

    private static string EnsureTrailingSeparator(string fullPath)
    {
        return fullPath.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal)
            ? fullPath
            : fullPath + Path.DirectorySeparatorChar;
    }

    private static string ToLowerHex(byte[] bytes)
    {
        var sb = new StringBuilder(bytes.Length * 2);
        foreach (var b in bytes)
        {
            sb.Append(b.ToString("x2"));
        }

        return sb.ToString();
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static void TryDeleteEmptyDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path) && Directory.GetFileSystemEntries(path).Length == 0)
            {
                Directory.Delete(path, recursive: false);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }
}
