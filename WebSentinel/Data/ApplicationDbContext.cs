using Microsoft.EntityFrameworkCore;

namespace WebSentinel.Data;

public class ApplicationDbContext : DbContext
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
    {
    }

    public DbSet<ApplicationUser> Users => Set<ApplicationUser>();
    public DbSet<ApplicationRole> Roles => Set<ApplicationRole>();
    public DbSet<TargetApplication> TargetApplications => Set<TargetApplication>();
    public DbSet<TestAccount> TestAccounts => Set<TestAccount>();
    public DbSet<DetectionTechnique> DetectionTechniques => Set<DetectionTechnique>();
    public DbSet<TestCase> TestCases => Set<TestCase>();
    public DbSet<TestRun> TestRuns => Set<TestRun>();
    public DbSet<TestResult> TestResults => Set<TestResult>();
    public DbSet<Vulnerability> Vulnerabilities => Set<Vulnerability>();
    public DbSet<VulnerabilityEvidence> VulnerabilityEvidence => Set<VulnerabilityEvidence>();
    public DbSet<RemediationAction> RemediationActions => Set<RemediationAction>();
    public DbSet<RetestHistory> RetestHistory => Set<RetestHistory>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // Configure precision for CVSSScore
        modelBuilder.Entity<Vulnerability>()
            .Property(v => v.CVSSScore)
            .HasPrecision(4, 1);
    }
}
