using Microsoft.AspNetCore.DataProtection;

namespace WebSentinel.Services;

/// <summary>
/// Interface for encrypting and decrypting test account credentials
/// using ASP.NET Core Data Protection. Passwords are never stored in plaintext.
/// </summary>
public interface ICredentialProtectionService
{
    /// <summary>
    /// Encrypts a plaintext password. Returns the encrypted payload for database storage.
    /// </summary>
    string Protect(string plainTextPassword);

    /// <summary>
    /// Decrypts a stored encrypted password. Returns null if decryption fails.
    /// Only called by authorized server-side processes — never exposed to the browser.
    /// </summary>
    string? TryUnprotect(string encryptedPassword);

    /// <summary>
    /// Returns true if the string appears to be an encrypted payload (not a vault URI or empty).
    /// </summary>
    bool IsEncrypted(string value);
}

/// <summary>
/// ASP.NET Core Data Protection implementation of credential protection.
/// Keys are stored persistently outside wwwroot and survive application restarts.
/// </summary>
public class CredentialProtectionService : ICredentialProtectionService
{
    private readonly IDataProtector _protector;
    private readonly ILogger<CredentialProtectionService> _logger;
    private readonly WebSentinelStateService _state;

    // Dedicated purpose string — changing this will invalidate all stored credentials.
    private const string ProtectionPurpose = "WebSentinel.TestAccounts.Credentials.v1";

    public CredentialProtectionService(
        IDataProtectionProvider dataProtectionProvider,
        ILogger<CredentialProtectionService> logger,
        WebSentinelStateService state)
    {
        _protector = dataProtectionProvider.CreateProtector(ProtectionPurpose);
        _logger = logger;
        _state = state;
    }

    public string Protect(string plainTextPassword)
    {
        _state.EnsureTestingMutationAllowed("Credential encryption");

        if (string.IsNullOrEmpty(plainTextPassword))
            throw new ArgumentException("Password cannot be empty.", nameof(plainTextPassword));

        return _protector.Protect(plainTextPassword);
    }

    public string? TryUnprotect(string encryptedPassword)
    {
        _state.EnsureTestingMutationAllowed("Credential decryption");

        if (string.IsNullOrEmpty(encryptedPassword) || !IsEncrypted(encryptedPassword))
            return null;

        try
        {
            return _protector.Unprotect(encryptedPassword);
        }
        catch (Exception ex)
        {
            // Log the failure without exposing credential details
            _logger.LogWarning("Credential decryption failed. The key ring may have changed or the data is corrupted. {ErrorType}", ex.GetType().Name);
            return null;
        }
    }

    public bool IsEncrypted(string value)
    {
        // Data Protection payloads are Base64url encoded and typically start with 'CfD'
        // Vault URIs start with 'vault://' — these are legacy references, not encrypted
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (value.StartsWith("vault://", StringComparison.OrdinalIgnoreCase)) return false;
        if (value.StartsWith("http", StringComparison.OrdinalIgnoreCase)) return false;
        // A valid Data Protection token is at least 32 chars of Base64url
        return value.Length >= 32;
    }
}
