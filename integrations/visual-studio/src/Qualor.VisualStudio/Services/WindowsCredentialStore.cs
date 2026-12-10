using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Qualor.VisualStudio.Core.Auth;
using FILETIME = System.Runtime.InteropServices.ComTypes.FILETIME;

namespace Qualor.VisualStudio.Services;

/// <summary>
/// Persists Qualor credentials and install identifiers in Windows Credential Manager via <c>advapi32.dll</c>
/// under the <c>Qualor:VisualStudio:</c> target prefix.
/// </summary>
public sealed class WindowsCredentialStore : ISecretStore
{
    public const string TargetPrefix = "Qualor:VisualStudio:";

    private const uint CredTypeGeneric = 1;
    private const uint CredPersistLocalMachine = 2;
    private const int ErrorNotFound = 1168;
    private const int MaxCredentialBlobSize = 5 * 512;

    public Task<string?> GetAsync(string key, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            throw new ArgumentException("Secret key cannot be empty.", nameof(key));
        }

        cancellationToken.ThrowIfCancellationRequested();
        var target = BuildTargetName(key);
        if (!CredRead(target, CredTypeGeneric, 0, out var credPtr))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ErrorNotFound)
            {
                return Task.FromResult<string?>(null);
            }

            throw new Win32Exception(err, "Failed to read credential from Windows Credential Manager.");
        }

        try
        {
            var cred = Marshal.PtrToStructure<NativeCredential>(credPtr);
            if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0)
            {
                return Task.FromResult<string?>(string.Empty);
            }

            var size = checked((int)cred.CredentialBlobSize);
            var bytes = new byte[size];
            try
            {
                Marshal.Copy(cred.CredentialBlob, bytes, 0, size);
                var decoded = Encoding.UTF8.GetString(bytes);
                return Task.FromResult<string?>(decoded);
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }
        finally
        {
            if (credPtr != IntPtr.Zero)
            {
                CredFree(credPtr);
            }
        }
    }

    public Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            throw new ArgumentException("Secret key cannot be empty.", nameof(key));
        }

        if (value is null)
        {
            throw new ArgumentNullException(nameof(value));
        }

        cancellationToken.ThrowIfCancellationRequested();
        var target = BuildTargetName(key);
        var bytes = Encoding.UTF8.GetBytes(value);
        var targetPtr = IntPtr.Zero;
        var blobPtr = IntPtr.Zero;

        try
        {
            if (bytes.Length > MaxCredentialBlobSize)
            {
                throw new InvalidOperationException(
                    $"Credential payload for '{key}' exceeds Windows Credential Manager limit ({MaxCredentialBlobSize} bytes).");
            }

            targetPtr = Marshal.StringToHGlobalUni(target);
            if (bytes.Length > 0)
            {
                blobPtr = Marshal.AllocHGlobal(bytes.Length);
                Marshal.Copy(bytes, 0, blobPtr, bytes.Length);
            }

            var cred = new NativeCredential
            {
                Flags = 0,
                Type = CredTypeGeneric,
                TargetName = targetPtr,
                Comment = IntPtr.Zero,
                LastWritten = default,
                CredentialBlobSize = (uint)bytes.Length,
                CredentialBlob = blobPtr,
                Persist = CredPersistLocalMachine,
                AttributeCount = 0,
                Attributes = IntPtr.Zero,
                TargetAlias = IntPtr.Zero,
                UserName = IntPtr.Zero,
            };

            if (!CredWrite(ref cred, 0))
            {
                var err = Marshal.GetLastWin32Error();
                throw new Win32Exception(err, "Failed to write credential to Windows Credential Manager.");
            }

            return Task.CompletedTask;
        }
        finally
        {
            if (blobPtr != IntPtr.Zero)
            {
                for (var i = 0; i < bytes.Length; i++)
                {
                    Marshal.WriteByte(blobPtr, i, 0);
                }

                Marshal.FreeHGlobal(blobPtr);
            }

            if (targetPtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(targetPtr);
            }

            Array.Clear(bytes, 0, bytes.Length);
        }
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            throw new ArgumentException("Secret key cannot be empty.", nameof(key));
        }

        cancellationToken.ThrowIfCancellationRequested();
        var target = BuildTargetName(key);
        if (!CredDelete(target, CredTypeGeneric, 0))
        {
            var err = Marshal.GetLastWin32Error();
            if (err != ErrorNotFound)
            {
                throw new Win32Exception(err, "Failed to delete credential from Windows Credential Manager.");
            }
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<string>> ListKeysAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!CredEnumerate(TargetPrefix + "*", 0, out var count, out var credsPtr))
        {
            var err = Marshal.GetLastWin32Error();
            if (err == ErrorNotFound)
            {
                return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());
            }

            throw new Win32Exception(err, "Failed to enumerate credentials from Windows Credential Manager.");
        }

        try
        {
            var keys = new List<string>(checked((int)count));
            var ptrSize = IntPtr.Size;
            for (var i = 0; i < count; i++)
            {
                var entryPtr = Marshal.ReadIntPtr(credsPtr, i * ptrSize);
                if (entryPtr == IntPtr.Zero)
                {
                    continue;
                }

                var cred = Marshal.PtrToStructure<NativeCredential>(entryPtr);
                if (cred.TargetName == IntPtr.Zero)
                {
                    continue;
                }

                var targetName = Marshal.PtrToStringUni(cred.TargetName);
                if (!string.IsNullOrEmpty(targetName) &&
                    targetName!.StartsWith(TargetPrefix, StringComparison.Ordinal))
                {
                    keys.Add(targetName.Substring(TargetPrefix.Length));
                }
            }

            return Task.FromResult<IReadOnlyList<string>>(keys);
        }
        finally
        {
            if (credsPtr != IntPtr.Zero)
            {
                CredFree(credsPtr);
            }
        }
    }

    private static string BuildTargetName(string key) => TargetPrefix + key.Trim();

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeCredential
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, uint type, uint reservedFlag, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWrite(ref NativeCredential userCredential, uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredDelete(string target, uint type, uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredEnumerateW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredEnumerate(string filter, uint flags, out uint count, out IntPtr credentialsPtr);

    [DllImport("advapi32.dll", EntryPoint = "CredFree", SetLastError = false)]
    private static extern void CredFree(IntPtr cred);
}
