using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace WebSentinel.Data;

[Table("AspNetRoles")]
public class ApplicationRole
{
    [Key]
    public string Id { get; set; } = Guid.NewGuid().ToString();
    public string? Name { get; set; }
    public string? NormalizedName { get; set; }
    public string? ConcurrencyStamp { get; set; } = Guid.NewGuid().ToString();
    public string? Description { get; set; }
}

[Table("AspNetUsers")]
public class ApplicationUser
{
    [Key]
    public string Id { get; set; } = Guid.NewGuid().ToString();
    public string? UserName { get; set; }
    public string? NormalizedUserName { get; set; }
    public string? Email { get; set; }
    public string? NormalizedEmail { get; set; }
    public bool EmailConfirmed { get; set; }
    public string? PasswordHash { get; set; }
    public string? SecurityStamp { get; set; } = Guid.NewGuid().ToString();
    public string? ConcurrencyStamp { get; set; } = Guid.NewGuid().ToString();
    public string? PhoneNumber { get; set; }
    public bool PhoneNumberConfirmed { get; set; }
    public bool TwoFactorEnabled { get; set; }
    public DateTimeOffset? LockoutEnd { get; set; }
    public bool LockoutEnabled { get; set; } = true;
    public int AccessFailedCount { get; set; }
    public string FullName { get; set; } = string.Empty;
    public string? Department { get; set; }
    public string? AgencyName { get; set; }
    public string AccountStatus { get; set; } = "Active";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? LastLoginAt { get; set; }
    public string? CreatedBy { get; set; }
    public string? SecurityQuestionsJson { get; set; }
    public string? SecurityAnswerHashesJson { get; set; }

    [NotMapped]
    public string AssignedRole { get; set; } = "User";
}

[Table("TargetApplications")]
public class TargetApplication
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int ApplicationId { get; set; }
    public string ApplicationName { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string BaseURL { get; set; } = string.Empty;
    public string? AuthorizedScope { get; set; }
    public string Environment { get; set; } = "Staging";
    public string Status { get; set; } = "Active";
    public string RegisteredBy { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime? UpdatedAt { get; set; }

    [NotMapped]
    public string RegisteredByName { get; set; } = "Government IT Personnel";
    [NotMapped]
    public int OpenVulnerabilitiesCount { get; set; }
    [NotMapped]
    public int TestCasesCount { get; set; }
}

[Table("TestAccounts")]
public class TestAccount
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int TestAccountId { get; set; }
    public int ApplicationId { get; set; }
    public string AccountName { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;

    /// <summary>
    /// Legacy field — kept for backward compatibility with existing DB records.
    /// New accounts use EncryptedPassword instead.
    /// </summary>
    public string EncryptedCredentialReference { get; set; } = string.Empty;

    /// <summary>
    /// ASP.NET Core Data Protection encrypted password.
    /// Never store or display plaintext passwords.
    /// </summary>
    public string EncryptedPassword { get; set; } = string.Empty;

    /// <summary>
    /// Human-readable credential status: "Stored", "Not Configured", "Update Required"
    /// </summary>
    public string CredentialStatus { get; set; } = "Not Configured";

    public string AssignedRole { get; set; } = string.Empty;
    public string AccountStatus { get; set; } = "Active";
    public string? Description { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public string CreatedBy { get; set; } = string.Empty;

    [NotMapped]
    public string ApplicationName { get; set; } = string.Empty;

    /// <summary>
    /// Transient only — used to accept form input. Never persisted. Cleared after encryption.
    /// </summary>
    [NotMapped]
    public string PlainTextPasswordInput { get; set; } = string.Empty;
}

[Table("DetectionTechniques")]
public class DetectionTechnique
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int TechniqueId { get; set; }
    public string TechniqueName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Purpose { get; set; } = string.Empty;
    public string? OWASPRef { get; set; }
    public bool IsActive { get; set; } = true;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    [NotMapped]
    public int ActiveTestCasesCount { get; set; }
}

[Table("TestCases")]
public class TestCase
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int TestCaseId { get; set; }
    public int TechniqueId { get; set; }
    public int ApplicationId { get; set; }
    public string TestCaseName { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string TargetURL { get; set; } = string.Empty;
    public string HTTPMethod { get; set; } = "GET";
    public string? RequestHeaders { get; set; }
    public string? RequestBody { get; set; }
    public string ExpectedPermission { get; set; } = "Denied";
    public string? TestInstructions { get; set; }
    public string Status { get; set; } = "Active";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public string CreatedBy { get; set; } = string.Empty;
    public DateTime? UpdatedAt { get; set; }

    [NotMapped]
    public string TechniqueName { get; set; } = string.Empty;
    [NotMapped]
    public string ApplicationName { get; set; } = string.Empty;
}

[Table("TestRuns")]
public class TestRun
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int TestRunId { get; set; }
    public int ApplicationId { get; set; }
    public string ExecutedBy { get; set; } = string.Empty;
    public string TestRunName { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTime StartTime { get; set; } = DateTime.UtcNow;
    public DateTime? EndTime { get; set; }
    public int TotalTestCases { get; set; }
    public int PassedTests { get; set; }
    public int FailedTests { get; set; }
    public int SkippedTests { get; set; }
    public string ExecutionStatus { get; set; } = "Pending";
    public string? Notes { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    [NotMapped]
    public string ApplicationName { get; set; } = string.Empty;
    [NotMapped]
    public string ExecutedByName { get; set; } = string.Empty;
}

[Table("TestResults")]
public class TestResult
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int TestResultId { get; set; }
    public int TestRunId { get; set; }
    public int TestCaseId { get; set; }
    public int TestAccountId { get; set; }
    public string ExpectedResult { get; set; } = "Denied";
    public string ActualResult { get; set; } = "Denied";
    public int? HTTPStatusCode { get; set; }
    public string? ResponseDetails { get; set; }
    public string? RequestSnapshot { get; set; }
    public string TestOutcome { get; set; } = "Pass";
    public DateTime ExecutedAt { get; set; } = DateTime.UtcNow;
    public int? DurationMs { get; set; }
    public string? Notes { get; set; }

    [NotMapped]
    public string TestCaseName { get; set; } = string.Empty;
    [NotMapped]
    public string TestAccountName { get; set; } = string.Empty;
    [NotMapped]
    public string TargetURL { get; set; } = string.Empty;
    [NotMapped]
    public string HTTPMethod { get; set; } = "GET";
}

[Table("Vulnerabilities")]
public class Vulnerability
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int VulnerabilityId { get; set; }
    public int? TestResultId { get; set; }
    public int ApplicationId { get; set; }
    public string VulnerabilityTitle { get; set; } = string.Empty;
    public string VulnerabilityType { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string AffectedURL { get; set; } = string.Empty;
    public string Severity { get; set; } = "Medium";
    public string? CWEIdentifier { get; set; }
    public decimal? CVSSScore { get; set; }
    public string ValidationStatus { get; set; } = "Unconfirmed";
    public string VulnerabilityStatus { get; set; } = "Open";
    public string? RecommendedSolution { get; set; }
    public DateTime DiscoveredAt { get; set; } = DateTime.UtcNow;
    public string DiscoveredBy { get; set; } = string.Empty;
    public DateTime? UpdatedAt { get; set; }
    public string? UpdatedBy { get; set; }

    [NotMapped]
    public string ApplicationName { get; set; } = string.Empty;
    [NotMapped]
    public string DiscoveredByName { get; set; } = string.Empty;
}

[Table("VulnerabilityEvidence")]
public class VulnerabilityEvidence
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int EvidenceId { get; set; }
    public int VulnerabilityId { get; set; }
    public string EvidenceType { get; set; } = "HTTPRequest";
    public string? FileName { get; set; }
    public string? FilePath { get; set; }
    public string? HTTPRequest { get; set; }
    public string? HTTPResponse { get; set; }
    public string? Description { get; set; }
    public string UploadedBy { get; set; } = string.Empty;
    public DateTime UploadedAt { get; set; } = DateTime.UtcNow;
}

[Table("RemediationActions")]
public class RemediationAction
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int RemediationId { get; set; }
    public int VulnerabilityId { get; set; }
    public string RecommendedAction { get; set; } = string.Empty;
    public string? ImplementedAction { get; set; }
    public string? AssignedTo { get; set; }
    public string RemediationStatus { get; set; } = "Pending";
    public string Priority { get; set; } = "Medium";
    public string? Remarks { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public string CreatedBy { get; set; } = string.Empty;
    public DateTime? CompletedAt { get; set; }

    [NotMapped]
    public string VulnerabilityTitle { get; set; } = string.Empty;
    [NotMapped]
    public string AssignedToName { get; set; } = string.Empty;
}

[Table("RetestHistory")]
public class RetestHistory
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public int RetestId { get; set; }
    public int VulnerabilityId { get; set; }
    public int? TestRunId { get; set; }
    public string RetestedBy { get; set; } = string.Empty;
    public DateTime RetestDate { get; set; } = DateTime.UtcNow;
    public string RetestResult { get; set; } = "Resolved";
    public int? HTTPStatusCode { get; set; }
    public string? ResponseSummary { get; set; }
    public string? Remarks { get; set; }

    [NotMapped]
    public string VulnerabilityTitle { get; set; } = string.Empty;
    [NotMapped]
    public string RetestedByName { get; set; } = string.Empty;
}

[Table("AuditLogs")]
public class AuditLog
{
    [Key]
    [DatabaseGenerated(DatabaseGeneratedOption.Identity)]
    public long AuditLogId { get; set; }
    public string UserId { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Module { get; set; } = string.Empty;
    public string? EntityType { get; set; }
    public string? EntityId { get; set; }
    public string? Description { get; set; }
    public string? OldValues { get; set; }
    public string? NewValues { get; set; }
    public string? IPAddress { get; set; }
    public string? UserAgent { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    [NotMapped]
    public string UserName { get; set; } = string.Empty;
}
