using System.Threading;
using System.Threading.Tasks;

namespace Qualor.VisualStudio.Core.Auth;

/// <summary>
/// Abstraction over OS credential storage (Windows Credential Manager in VSIX, in-memory in tests).
/// </summary>
public interface ISecretStore
{
    Task<string?> GetAsync(string key, CancellationToken cancellationToken = default);
    Task SetAsync(string key, string value, CancellationToken cancellationToken = default);
    Task DeleteAsync(string key, CancellationToken cancellationToken = default);
}
