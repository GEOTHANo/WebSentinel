using System.Security.Claims;
using WebSentinel.Data;

namespace WebSentinel.Services;

/// <summary>
/// Converts an ApplicationUser into a ClaimsPrincipal containing
/// standard identity claims used for authorization checks.
/// System.Security.Claims integration point.
/// </summary>
public class ClaimsService
{
    /// <summary>
    /// Builds a ClaimsPrincipal from a WebSentinel ApplicationUser.
    /// </summary>
    public ClaimsPrincipal BuildPrincipal(ApplicationUser user)
    {
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.NameIdentifier, user.Id ?? string.Empty),
            new Claim(ClaimTypes.Name,           user.UserName ?? string.Empty),
            new Claim(ClaimTypes.Email,          user.Email ?? string.Empty),
            new Claim("FullName",                user.FullName ?? string.Empty),
            new Claim("AgencyName",              user.AgencyName ?? string.Empty),
            new Claim("Department",              user.Department ?? string.Empty),
            new Claim("AccountStatus",           user.AccountStatus ?? "Inactive"),
            new Claim(ClaimTypes.Role,           user.AssignedRole ?? "User"),
        };

        var identity = new ClaimsIdentity(claims, authenticationType: "WebSentinelAuth");
        return new ClaimsPrincipal(identity);
    }

    /// <summary>
    /// Returns true when the principal holds the SuperAdmin role claim.
    /// </summary>
    public bool IsSuperAdmin(ClaimsPrincipal principal)
        => principal.IsInRole("SuperAdmin");

    /// <summary>
    /// Returns true when the account-status claim is "Active".
    /// </summary>
    public bool IsActiveAccount(ClaimsPrincipal principal)
        => principal.FindFirstValue("AccountStatus") == "Active";

    /// <summary>
    /// Retrieves a named claim value, or null if absent.
    /// </summary>
    public string? GetClaim(ClaimsPrincipal principal, string claimType)
        => principal.FindFirstValue(claimType);
}
