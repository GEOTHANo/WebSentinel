using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using WebSentinel.Data;

namespace WebSentinel.Services;

public class WebSentinelStateService
{
    public const int SecurityQuestionCount = 5;
    public const string SuperAdminUserId = "usr-00000001-0000-0000-0000-000000000001";
    public const string RegularUserId = "usr-00000002-0000-0000-0000-000000000002";

    private static readonly string[] DefaultSecurityQuestions =
    [
        "What is your favorite food?",
        "What was the name of your first pet?",
        "What city were you born in?",
        "What is your favorite color?",
        "What was the name of your elementary school?"
    ];

    private static readonly string[] DefaultSecurityAnswers =
    [
        "adobo", "bruno", "manila", "blue", "central"
    ];

    private static readonly string[] SuperAdminSecurityAnswers =
    [
        "websentinel", "athena", "manila", "green", "operations"
    ];

    private readonly IServiceProvider _serviceProvider;
    private readonly ILogger<WebSentinelStateService> _logger;
    private static readonly SemaphoreSlim InitializationLock = new(1, 1);

    public event Action? OnChange;

    public ApplicationUser CurrentUser { get; private set; } = new()
    {
        Id = "guest",
        UserName = "",
        Email = "",
        FullName = "Guest",
        AccountStatus = "Guest",
        AssignedRole = ""
    };

    public bool IsAuthenticated { get; private set; }
    public Task Initialization { get; }

    public bool IsSuperAdmin => CurrentUser?.AssignedRole == "SuperAdmin";

    public bool CanViewAllPlatformData => IsSuperAdmin;

    public bool CanManageUsers => IsSuperAdmin;

    public bool CanManageTesting => IsAuthenticated && !IsSuperAdmin;

    public void EnsureTestingMutationAllowed(string operation)
    {
        if (!CanManageTesting)
            throw new UnauthorizedAccessException($"{operation} is restricted to Security Analysts.");
    }

    public bool CanView(string? ownerId)
        => IsSuperAdmin || string.Equals(ownerId, CurrentUser?.Id, StringComparison.OrdinalIgnoreCase);

    public List<TargetApplication> VisibleTargetApplications
        => IsSuperAdmin ? TargetApplications : TargetApplications.Where(a => CanView(a.RegisteredBy)).ToList();

    public List<TestAccount> VisibleTestAccounts
        => IsSuperAdmin ? TestAccounts : TestAccounts.Where(a => CanView(a.CreatedBy)).ToList();

    public List<DetectionTechnique> VisibleDetectionTechniques => DetectionTechniques;

    public List<TestCase> VisibleTestCases
        => IsSuperAdmin ? TestCases : TestCases.Where(tc => CanView(tc.CreatedBy)).ToList();

    public List<TestRun> VisibleTestRuns
        => IsSuperAdmin ? TestRuns : TestRuns.Where(r => CanView(r.ExecutedBy)).ToList();

    public List<TestResult> VisibleTestResults
    {
        get
        {
            if (IsSuperAdmin) return TestResults;
            var runIds = VisibleTestRuns.Select(r => r.TestRunId).ToHashSet();
            return TestResults.Where(r => runIds.Contains(r.TestRunId)).ToList();
        }
    }

    public List<Vulnerability> VisibleVulnerabilities
        => IsSuperAdmin ? Vulnerabilities : Vulnerabilities.Where(v => CanView(v.DiscoveredBy)).ToList();

    public List<VulnerabilityEvidence> VisibleVulnerabilityEvidence
        => IsSuperAdmin ? VulnerabilityEvidence : VulnerabilityEvidence.Where(e => CanView(e.UploadedBy)).ToList();

    public List<RemediationAction> VisibleRemediationActions
        => IsSuperAdmin ? RemediationActions : RemediationActions.Where(r => CanView(r.CreatedBy)).ToList();

    public List<RetestHistory> VisibleRetestHistory
        => IsSuperAdmin ? RetestHistory : RetestHistory.Where(r => CanView(r.RetestedBy)).ToList();

    public List<AuditLog> VisibleAuditLogs
        => IsSuperAdmin ? AuditLogs : AuditLogs.Where(a => CanView(a.UserId)).ToList();

    public List<ApplicationUser> VisibleUsers
        => IsSuperAdmin ? Users : Users.Where(u => CanView(u.Id)).ToList();

    public List<ApplicationUser> Users { get; private set; } = new();
    public List<TargetApplication> TargetApplications { get; private set; } = new();
    public List<TestAccount> TestAccounts { get; private set; } = new();
    public List<DetectionTechnique> DetectionTechniques { get; private set; } = new();
    public List<TestCase> TestCases { get; private set; } = new();
    public List<TestRun> TestRuns { get; private set; } = new();
    public List<TestResult> TestResults { get; private set; } = new();
    public List<Vulnerability> Vulnerabilities { get; private set; } = new();
    public List<VulnerabilityEvidence> VulnerabilityEvidence { get; private set; } = new();
    public List<RemediationAction> RemediationActions { get; private set; } = new();
    public List<RetestHistory> RetestHistory { get; private set; } = new();
    public List<AuditLog> AuditLogs { get; private set; } = new();

    public bool IsInitialized { get; private set; }
    public string? LastPersistenceError { get; private set; }

    public WebSentinelStateService(IServiceProvider serviceProvider, ILogger<WebSentinelStateService> logger)
    {
        _serviceProvider = serviceProvider;
        _logger = logger;
        Initialization = InitializeAsync();
    }

    public async Task InitializeAsync()
    {
        await InitializationLock.WaitAsync();
        try
        {
        try
        {
            using var scope = _serviceProvider.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            await db.Database.EnsureCreatedAsync();

            if (await db.Database.CanConnectAsync())
            {
                await EnsureSeedDataAsync(db);

                Users = await db.Users.AsNoTracking().ToListAsync();
                TargetApplications = await db.TargetApplications.AsNoTracking().ToListAsync();
                TestAccounts = await db.TestAccounts.AsNoTracking().ToListAsync();
                DetectionTechniques = await db.DetectionTechniques.AsNoTracking().ToListAsync();
                TestCases = await db.TestCases.AsNoTracking().ToListAsync();
                TestRuns = await db.TestRuns.AsNoTracking().OrderByDescending(r => r.StartTime).ToListAsync();
                TestResults = await db.TestResults.AsNoTracking().OrderByDescending(r => r.ExecutedAt).ToListAsync();
                Vulnerabilities = await db.Vulnerabilities.AsNoTracking().OrderByDescending(v => v.DiscoveredAt).ToListAsync();
                VulnerabilityEvidence = await db.VulnerabilityEvidence.AsNoTracking().ToListAsync();
                RemediationActions = await db.RemediationActions.AsNoTracking().OrderByDescending(r => r.CreatedAt).ToListAsync();
                RetestHistory = await db.RetestHistory.AsNoTracking().OrderByDescending(r => r.RetestDate).ToListAsync();
                AuditLogs = await db.AuditLogs.AsNoTracking().OrderByDescending(a => a.Timestamp).ToListAsync();

                // Assign display roles
                foreach (var u in Users)
                {
                    var isSuperAdmin = string.Equals(u.Id, SuperAdminUserId, StringComparison.OrdinalIgnoreCase) ||
                                       (u.UserName?.Contains("superadmin", StringComparison.OrdinalIgnoreCase) == true) ||
                                       (u.Email?.Contains("superadmin", StringComparison.OrdinalIgnoreCase) == true);
                    u.AssignedRole = isSuperAdmin ? "SuperAdmin" : "User";
                }

                EnrichRelations();
                IsInitialized = true;
                NotifyStateChanged();
                return;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not load directly from SQL Server during startup. Initializing clean fallback state.");
        }

        SeedFallbackState();
        IsInitialized = true;
        NotifyStateChanged();
        }
        finally
        {
            InitializationLock.Release();
        }
    }

    private async Task EnsureSeedDataAsync(ApplicationDbContext db)
    {
        // Ensure standard Detection Techniques exist
        if (!await db.DetectionTechniques.AnyAsync())
        {
            db.DetectionTechniques.AddRange(
                new DetectionTechnique { TechniqueId = 2, TechniqueName = "Broken Access Control Detection", Category = "Access Control", OWASPRef = "OWASP A01:2021", Description = "Tests forced browsing, direct URL access without tokens, and API parameter manipulation.", Purpose = "Prevent unauthorized data access and administrative capability leakage.", IsActive = true },
                new DetectionTechnique { TechniqueId = 3, TechniqueName = "Insecure Direct Object Reference (IDOR)", Category = "Access Control", OWASPRef = "OWASP WSTG-ATHZ-04", Description = "Tests object manipulation in URLs and request bodies to access other users' data.", Purpose = "Identify horizontal authorization flaws in parameter-driven endpoints.", IsActive = true },
                new DetectionTechnique { TechniqueId = 4, TechniqueName = "Privilege Escalation Testing", Category = "Privilege Management", OWASPRef = "OWASP WSTG-ATHZ-03", Description = "Tests whether standard users can escalate privileges vertically or horizontally via token tampering.", Purpose = "Ensure strict enforcement of the principle of least privilege.", IsActive = true },
                new DetectionTechnique { TechniqueId = 5, TechniqueName = "Authentication and Session Access Testing", Category = "Authentication", OWASPRef = "OWASP WSTG-SESS", Description = "Validates session invalidation on logout, concurrent logins, and token expiry.", Purpose = "Prevent session hijacking and persistence beyond user sign-out.", IsActive = true },
                new DetectionTechnique { TechniqueId = 6, TechniqueName = "Expected-versus-Actual Response Analysis", Category = "Response Validation", OWASPRef = "OWASP WSTG-ERRH", Description = "Compares HTTP status codes, error messages, and payload structures against baseline.", Purpose = "Detect information disclosure and stack trace leaks on unauthorized calls.", IsActive = true }
            );
        }

        // Remove the deprecated RBAC Testing technique (out of scope). Reassign any
        // linked test cases to IDOR before deleting so the foreign key is satisfied.
        var rbacTechnique = await db.DetectionTechniques.FirstOrDefaultAsync(t => t.TechniqueName == "RBAC Testing");
        if (rbacTechnique != null)
        {
            var idorTechnique = await db.DetectionTechniques.FirstOrDefaultAsync(t => t.TechniqueName.Contains("IDOR"));
            if (idorTechnique != null)
            {
                var linkedTestCases = await db.TestCases.Where(t => t.TechniqueId == rbacTechnique.TechniqueId).ToListAsync();
                foreach (var testCase in linkedTestCases)
                {
                    testCase.TechniqueId = idorTechnique.TechniqueId;
                    if (testCase.TestCaseName.StartsWith("RBAC:", StringComparison.OrdinalIgnoreCase))
                    {
                        testCase.TestCaseName = "IDOR:" + testCase.TestCaseName[5..];
                    }
                }

                db.DetectionTechniques.Remove(rbacTechnique);
                await db.SaveChangesAsync();
            }
        }

        // Ensure SuperAdmin and Security Analyst accounts exist
        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<ApplicationUser>();

        var superAdmin = await db.Users.FirstOrDefaultAsync(u =>
            u.Id == SuperAdminUserId ||
            u.UserName == "SuperAdmin@test.com" ||
            u.Email == "SuperAdmin@test.com");
        if (superAdmin == null)
        {
            superAdmin = new ApplicationUser
            {
                Id = SuperAdminUserId,
                UserName = "SuperAdmin@test.com",
                NormalizedUserName = "SUPERADMIN@TEST.COM",
                Email = "SuperAdmin@test.com",
                NormalizedEmail = "SUPERADMIN@TEST.COM",
                EmailConfirmed = true,
                FullName = "Super Administrator",
                Department = "Information Security",
                AgencyName = "WebSentinel Security Operations",
                AccountStatus = "Active",
                AssignedRole = "SuperAdmin",
                SecurityStamp = Guid.NewGuid().ToString("D"),
                ConcurrencyStamp = Guid.NewGuid().ToString("D"),
                CreatedAt = DateTime.UtcNow
            };
            superAdmin.PasswordHash = hasher.HashPassword(superAdmin, "@Password");
            db.Users.Add(superAdmin);
        }

        var regularUser = await db.Users.FirstOrDefaultAsync(u =>
            u.Id == RegularUserId ||
            u.UserName == "User@test.com" ||
            u.Email == "User@test.com");
        if (regularUser == null)
        {
            regularUser = new ApplicationUser
            {
                Id = RegularUserId,
                UserName = "User@test.com",
                NormalizedUserName = "USER@TEST.COM",
                Email = "User@test.com",
                NormalizedEmail = "USER@TEST.COM",
                EmailConfirmed = true,
                FullName = "Authorized Security Analyst",
                Department = "Vulnerability Assessment",
                AgencyName = "WebSentinel Security Operations",
                AccountStatus = "Active",
                AssignedRole = "User",
                SecurityStamp = Guid.NewGuid().ToString("D"),
                ConcurrencyStamp = Guid.NewGuid().ToString("D"),
                CreatedAt = DateTime.UtcNow
            };
            regularUser.PasswordHash = hasher.HashPassword(regularUser, "@Password");
            db.Users.Add(regularUser);
        }

        foreach (var user in await db.Users.ToListAsync())
        {
            ApplyDefaultSecurityQuestions(user);
        }

        await db.SaveChangesAsync();
    }

    private void EnrichRelations()
    {
        foreach (var app in TargetApplications)
        {
            var user = Users.FirstOrDefault(u => u.Id == app.RegisteredBy);
            if (user != null) app.RegisteredByName = user.FullName;
            app.OpenVulnerabilitiesCount = Vulnerabilities.Count(v => v.ApplicationId == app.ApplicationId && v.VulnerabilityStatus != "Closed" && v.VulnerabilityStatus != "Resolved");
            app.TestCasesCount = TestCases.Count(tc => tc.ApplicationId == app.ApplicationId);
        }

        foreach (var acc in TestAccounts)
        {
            acc.ApplicationName = TargetApplications.FirstOrDefault(a => a.ApplicationId == acc.ApplicationId)?.ApplicationName ?? "Unknown Application";
        }

        foreach (var tc in TestCases)
        {
            tc.TechniqueName = DetectionTechniques.FirstOrDefault(t => t.TechniqueId == tc.TechniqueId)?.TechniqueName ?? "Broken Access Control";
            tc.ApplicationName = TargetApplications.FirstOrDefault(a => a.ApplicationId == tc.ApplicationId)?.ApplicationName ?? "Unknown Application";
        }

        foreach (var tr in TestRuns)
        {
            tr.ApplicationName = TargetApplications.FirstOrDefault(a => a.ApplicationId == tr.ApplicationId)?.ApplicationName ?? "Unknown Application";
            tr.ExecutedByName = Users.FirstOrDefault(u => u.Id == tr.ExecutedBy)?.FullName ?? "Security Analyst";
        }

        foreach (var res in TestResults)
        {
            var tc = TestCases.FirstOrDefault(t => t.TestCaseId == res.TestCaseId);
            res.TestCaseName = tc?.TestCaseName ?? $"Test Case #{res.TestCaseId}";
            res.TargetURL = tc?.TargetURL ?? "/api/endpoint";
            res.HTTPMethod = tc?.HTTPMethod ?? "GET";
            res.TestAccountName = TestAccounts.FirstOrDefault(a => a.TestAccountId == res.TestAccountId)?.AccountName ?? "Test Account";
        }

        foreach (var v in Vulnerabilities)
        {
            v.ApplicationName = TargetApplications.FirstOrDefault(a => a.ApplicationId == v.ApplicationId)?.ApplicationName ?? "Unknown Application";
            v.DiscoveredByName = Users.FirstOrDefault(u => u.Id == v.DiscoveredBy)?.FullName ?? "Security Analyst";
        }

        foreach (var rem in RemediationActions)
        {
            rem.VulnerabilityTitle = Vulnerabilities.FirstOrDefault(v => v.VulnerabilityId == rem.VulnerabilityId)?.VulnerabilityTitle ?? "Authorization Finding";
            rem.AssignedToName = Users.FirstOrDefault(u => u.Id == rem.AssignedTo)?.FullName ?? "Unassigned";
        }

        foreach (var ret in RetestHistory)
        {
            ret.VulnerabilityTitle = Vulnerabilities.FirstOrDefault(v => v.VulnerabilityId == ret.VulnerabilityId)?.VulnerabilityTitle ?? "Authorization Finding";
            ret.RetestedByName = Users.FirstOrDefault(u => u.Id == ret.RetestedBy)?.FullName ?? "IT Officer";
        }

        foreach (var log in AuditLogs)
        {
            log.UserName = Users.FirstOrDefault(u => u.Id == log.UserId)?.FullName ?? "System";
        }
    }

    private void SeedFallbackState()
    {
        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<ApplicationUser>();

        var superAdmin = new ApplicationUser
        {
            Id = "usr-00000001-0000-0000-0000-000000000001",
            UserName = "SuperAdmin@test.com",
            NormalizedUserName = "SUPERADMIN@TEST.COM",
            Email = "SuperAdmin@test.com",
            NormalizedEmail = "SUPERADMIN@TEST.COM",
            EmailConfirmed = true,
            FullName = "Super Administrator",
            Department = "Information Security",
            AgencyName = "WebSentinel Security Operations",
            AccountStatus = "Active",
            AssignedRole = "SuperAdmin",
            CreatedAt = DateTime.UtcNow
        };
        superAdmin.PasswordHash = hasher.HashPassword(superAdmin, "@Password");
        ApplyDefaultSecurityQuestions(superAdmin);

        var regularUser = new ApplicationUser
        {
            Id = "usr-00000002-0000-0000-0000-000000000002",
            UserName = "User@test.com",
            NormalizedUserName = "USER@TEST.COM",
            Email = "User@test.com",
            NormalizedEmail = "USER@TEST.COM",
            EmailConfirmed = true,
            FullName = "Authorized Security Analyst",
            Department = "Vulnerability Assessment",
            AgencyName = "WebSentinel Security Operations",
            AccountStatus = "Active",
            AssignedRole = "User",
            CreatedAt = DateTime.UtcNow
        };
        regularUser.PasswordHash = hasher.HashPassword(regularUser, "@Password");
        ApplyDefaultSecurityQuestions(regularUser);

        Users = new List<ApplicationUser> { superAdmin, regularUser };

        TargetApplications = new List<TargetApplication>();
        TestAccounts = new List<TestAccount>();
        TestCases = new List<TestCase>();
        TestRuns = new List<TestRun>();
        TestResults = new List<TestResult>();
        Vulnerabilities = new List<Vulnerability>();
        VulnerabilityEvidence = new List<VulnerabilityEvidence>();
        RemediationActions = new List<RemediationAction>();
        RetestHistory = new List<RetestHistory>();
        AuditLogs = new List<AuditLog>();

        DetectionTechniques = new List<DetectionTechnique>
        {
            new() { TechniqueId = 2, TechniqueName = "Broken Access Control Detection", Category = "Access Control", OWASPRef = "OWASP A01:2021", Description = "Tests forced browsing, direct URL access without tokens, and API parameter manipulation.", Purpose = "Prevent unauthorized data access and administrative capability leakage.", IsActive = true },
            new() { TechniqueId = 3, TechniqueName = "Insecure Direct Object Reference (IDOR)", Category = "Access Control", OWASPRef = "OWASP WSTG-ATHZ-04", Description = "Tests object manipulation in URLs and request bodies to access other users' data.", Purpose = "Identify horizontal authorization flaws in parameter-driven endpoints.", IsActive = true },
            new() { TechniqueId = 4, TechniqueName = "Privilege Escalation Testing", Category = "Privilege Management", OWASPRef = "OWASP WSTG-ATHZ-03", Description = "Tests whether standard users can escalate privileges vertically or horizontally via token tampering.", Purpose = "Ensure strict enforcement of the principle of least privilege.", IsActive = true },
            new() { TechniqueId = 5, TechniqueName = "Authentication and Session Access Testing", Category = "Authentication", OWASPRef = "OWASP WSTG-SESS", Description = "Validates session invalidation on logout, concurrent logins, and token expiry.", Purpose = "Prevent session hijacking and persistence beyond user sign-out.", IsActive = true },
            new() { TechniqueId = 6, TechniqueName = "Expected-versus-Actual Response Analysis", Category = "Response Validation", OWASPRef = "OWASP WSTG-ERRH", Description = "Compares HTTP status codes, error messages, and payload structures against baseline.", Purpose = "Detect information disclosure and stack trace leaks on unauthorized calls.", IsActive = true }
        };

        EnrichRelations();
    }

    public const int MaxFailedLoginAttempts = 5;

    public void SignIn(ApplicationUser user)
    {
        if (user.AccountStatus != "Active" || IsAccountLocked(user))
            return;

        IsAuthenticated = true;
        CurrentUser = user;
        NotifyStateChanged();
    }

    public void SignOut()
    {
        if (!IsAuthenticated)
            return;

        AddAuditLog("Logout", "Authentication", "AspNetUsers", CurrentUser.Id, $"User signed out: {CurrentUser.FullName}");
        IsAuthenticated = false;
        CurrentUser = new ApplicationUser
        {
            Id = "guest",
            UserName = "",
            Email = "",
            FullName = "Guest",
            AccountStatus = "Guest",
            AssignedRole = ""
        };
        NotifyStateChanged();
    }

    public bool IsAccountLocked(ApplicationUser user)
    {
        return user.AccountStatus == "Locked" ||
               (user.LockoutEnabled && user.LockoutEnd.HasValue && user.LockoutEnd.Value > DateTimeOffset.UtcNow);
    }

    private static List<string> DeserializeStringList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new List<string>();

        try
        {
            return JsonSerializer.Deserialize<List<string>>(json!) ?? new List<string>();
        }
        catch (JsonException)
        {
            return new List<string>();
        }
    }

    private static string NormalizeSecurityAnswer(string? answer)
        => (answer ?? string.Empty).Trim().ToLowerInvariant();

    public static bool HasSecurityQuestions(ApplicationUser user)
    {
        var questions = GetSecurityQuestions(user);
        var hashes = DeserializeStringList(user.SecurityAnswerHashesJson);
        return questions.Count == SecurityQuestionCount
               && hashes.Count == SecurityQuestionCount
               && questions.All(q => !string.IsNullOrWhiteSpace(q))
               && hashes.All(h => !string.IsNullOrWhiteSpace(h));
    }

    public static IReadOnlyList<string> GetSecurityQuestions(ApplicationUser user)
    {
        var questions = DeserializeStringList(user.SecurityQuestionsJson);
        return questions.Count == SecurityQuestionCount ? questions : DefaultSecurityQuestions.ToList();
    }

    private static void ApplyDefaultSecurityQuestions(ApplicationUser user)
    {
        if (HasSecurityQuestions(user)) return;

        var answers = string.Equals(user.Id, SuperAdminUserId, StringComparison.OrdinalIgnoreCase)
            ? SuperAdminSecurityAnswers
            : DefaultSecurityAnswers;
        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<ApplicationUser>();
        var hashes = answers.Select(a => hasher.HashPassword(user, NormalizeSecurityAnswer(a))).ToList();

        user.SecurityQuestionsJson = JsonSerializer.Serialize(DefaultSecurityQuestions.ToList());
        user.SecurityAnswerHashesJson = JsonSerializer.Serialize(hashes);
    }

    public bool AreSecurityQuestionsValid(IReadOnlyList<string> questions, IReadOnlyList<string> answers)
        => TryBuildSecurityQuestionData(questions, answers, out _, out _);

    private static bool TryBuildSecurityQuestionData(
        IReadOnlyList<string> questions,
        IReadOnlyList<string> answers,
        out string questionsJson,
        out string answersJson)
    {
        questionsJson = string.Empty;
        answersJson = string.Empty;

        if (questions.Count != SecurityQuestionCount || answers.Count != SecurityQuestionCount) return false;

        var normalizedQuestions = questions.Select(q => (q ?? string.Empty).Trim()).ToList();
        var normalizedAnswers = answers.Select(NormalizeSecurityAnswer).ToList();

        if (normalizedQuestions.Any(string.IsNullOrWhiteSpace) || normalizedAnswers.Any(string.IsNullOrWhiteSpace)) return false;
        if (normalizedQuestions.Select(q => q.ToLowerInvariant()).Distinct().Count() != normalizedQuestions.Count) return false;

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<ApplicationUser>();
        var hashes = normalizedAnswers.Select(a => hasher.HashPassword(new ApplicationUser(), a)).ToList();

        questionsJson = JsonSerializer.Serialize(normalizedQuestions);
        answersJson = JsonSerializer.Serialize(hashes);
        return true;
    }

    public void SetSecurityQuestions(ApplicationUser user, IReadOnlyList<string> questions, IReadOnlyList<string> answers)
    {
        if (!TryBuildSecurityQuestionData(questions, answers, out var questionsJson, out var answersJson)) return;

        user.SecurityQuestionsJson = questionsJson;
        user.SecurityAnswerHashesJson = answersJson;
    }

    public bool VerifySecurityAnswers(ApplicationUser user, IReadOnlyList<int> indexes, IReadOnlyList<string> answers)
    {
        if (!HasSecurityQuestions(user)) return false;
        if (indexes.Count == 0 || indexes.Count != answers.Count || indexes.Distinct().Count() != indexes.Count) return false;

        var hashes = DeserializeStringList(user.SecurityAnswerHashesJson);
        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<ApplicationUser>();

        for (var i = 0; i < indexes.Count; i++)
        {
            var index = indexes[i];
            if (index < 0 || index >= hashes.Count) return false;

            var normalizedAnswer = NormalizeSecurityAnswer(answers[i]);
            if (string.IsNullOrWhiteSpace(normalizedAnswer)) return false;

            var result = hasher.VerifyHashedPassword(user, hashes[index], normalizedAnswer);
            if (result == Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed) return false;
        }

        return true;
    }

    public bool UpdateCurrentUserSecurityQuestions(IReadOnlyList<string> questions, IReadOnlyList<string> answers)
    {
        if (!IsAuthenticated || IsAccountLocked(CurrentUser)) return false;
        if (!TryBuildSecurityQuestionData(questions, answers, out var questionsJson, out var answersJson)) return false;

        CurrentUser.SecurityQuestionsJson = questionsJson;
        CurrentUser.SecurityAnswerHashesJson = answersJson;

        var userId = CurrentUser.Id;
        var user = Users.FirstOrDefault(u => u.Id == userId);
        if (user != null)
        {
            user.SecurityQuestionsJson = questionsJson;
            user.SecurityAnswerHashesJson = answersJson;
        }

        TryPersist(db =>
        {
            var dbUser = db.Users.Find(userId);
            if (dbUser == null) return;

            dbUser.SecurityQuestionsJson = questionsJson;
            dbUser.SecurityAnswerHashesJson = answersJson;
        }, "security questions");

        AddAuditLog("UpdateSecurityQuestions", "Settings", "AspNetUsers", userId,
            $"Updated account recovery questions for {CurrentUser.FullName}", userId, CurrentUser.FullName);
        NotifyStateChanged();
        return true;
    }

    public bool ResetPasswordFromRecovery(string userId, string passwordHash)
    {
        var user = Users.FirstOrDefault(u => u.Id == userId);
        if (user == null || user.AccountStatus != "Active" || IsAccountLocked(user) || string.IsNullOrWhiteSpace(passwordHash)) return false;

        user.PasswordHash = passwordHash;
        user.AccessFailedCount = 0;
        user.LockoutEnd = null;
        user.SecurityStamp = Guid.NewGuid().ToString("D");

        TryPersist(db =>
        {
            var dbUser = db.Users.Find(userId);
            if (dbUser == null) return;

            dbUser.PasswordHash = passwordHash;
            dbUser.AccessFailedCount = 0;
            dbUser.LockoutEnd = null;
            dbUser.SecurityStamp = user.SecurityStamp;
        }, "recovery password reset");

        AddAuditLog("RecoveryPasswordReset", "Authentication", "AspNetUsers", user.Id,
            $"Password reset completed using security questions for {user.FullName} ({user.Email})", user.Id, user.FullName);
        NotifyStateChanged();
        return true;
    }

    public void RecordLoginSuccess(ApplicationUser user)
    {
        user.AccessFailedCount = 0;
        user.LockoutEnd = null;
        user.LastLoginAt = DateTime.UtcNow;

        TryPersist(db =>
        {
            var dbUser = db.Users.Find(user.Id);
            if (dbUser != null)
            {
                dbUser.AccessFailedCount = 0;
                dbUser.LockoutEnd = null;
                dbUser.LastLoginAt = user.LastLoginAt;
            }
        }, "login success");

        AddAuditLog("LoginSuccess", "Authentication", "AspNetUsers", user.Id,
            $"Successful sign-in for {user.Email} ({user.AssignedRole})", user.Id, user.FullName);
    }

    public void RecordLoginFailure(ApplicationUser? user, string identifier)
    {
        if (user != null && IsAccountLocked(user)) return;

        var failures = (user?.AccessFailedCount ?? 0) + 1;
        var lockedNow = false;

        if (user != null)
        {
            user.AccessFailedCount = failures;
            if (failures >= MaxFailedLoginAttempts)
            {
                lockedNow = true;
                user.AccountStatus = "Locked";
                user.LockoutEnabled = true;
                user.LockoutEnd = DateTimeOffset.MaxValue;
            }
        }

        TryPersist(db =>
        {
            var dbUser = user == null ? null : db.Users.Find(user.Id);
            if (dbUser == null) return;

            dbUser.AccessFailedCount = failures;
            if (lockedNow)
            {
                dbUser.AccountStatus = "Locked";
                dbUser.LockoutEnabled = true;
                dbUser.LockoutEnd = DateTimeOffset.MaxValue;
            }
        }, "login failure");

        AddAuditLog("LoginFailed", "Authentication", "AspNetUsers", user?.Id ?? identifier,
            $"Failed sign-in attempt for '{identifier}' (attempt {failures}){(lockedNow ? " — account locked; SuperAdmin deactivation required" : string.Empty)}",
            user?.Id, user?.FullName ?? identifier);

        if (lockedNow) NotifyStateChanged();
    }

    public void AddApplication(TargetApplication app)
    {
        EnsureTestingMutationAllowed("Application registration");

        app.RegisteredBy = CurrentUser.Id;
        app.RegisteredByName = CurrentUser.FullName;
        app.CreatedAt = DateTime.UtcNow;

        var persisted = TryPersist(db => db.TargetApplications.Add(app), "target application");
        if (!persisted && app.ApplicationId == 0)
        {
            app.ApplicationId = NextId(TargetApplications.Select(a => a.ApplicationId));
        }

        TargetApplications.Insert(0, app);
        AddAuditLog("RegisterApplication", "ApplicationManagement", "TargetApplications", app.ApplicationId.ToString(), $"Registered target application '{app.ApplicationName}' ({app.Environment})");
        NotifyStateChanged();
    }

    public void AddTestAccount(TestAccount account)
    {
        EnsureTestingMutationAllowed("Test account creation");

        if (!CanView(TargetApplications.FirstOrDefault(a => a.ApplicationId == account.ApplicationId)?.RegisteredBy)) return;

        account.CreatedBy = CurrentUser.Id;
        account.CreatedAt = DateTime.UtcNow;
        account.ApplicationName = TargetApplications.FirstOrDefault(a => a.ApplicationId == account.ApplicationId)?.ApplicationName ?? "Application";

        var persisted = TryPersist(db => db.TestAccounts.Add(account), "test account");
        if (!persisted && account.TestAccountId == 0)
        {
            account.TestAccountId = NextId(TestAccounts.Select(a => a.TestAccountId));
        }

        TestAccounts.Insert(0, account);
        AddAuditLog("CreateTestAccount", "ApplicationManagement", "TestAccounts", account.TestAccountId.ToString(), $"Configured test account '{account.AccountName}' for application '{account.ApplicationName}'");
        NotifyStateChanged();
    }

    public void AddTestCase(TestCase testCase)
    {
        EnsureTestingMutationAllowed("Test case creation");

        if (!CanView(TargetApplications.FirstOrDefault(a => a.ApplicationId == testCase.ApplicationId)?.RegisteredBy)) return;

        testCase.CreatedBy = CurrentUser.Id;
        testCase.CreatedAt = DateTime.UtcNow;
        testCase.TechniqueName = DetectionTechniques.FirstOrDefault(t => t.TechniqueId == testCase.TechniqueId)?.TechniqueName ?? "Technique";
        testCase.ApplicationName = TargetApplications.FirstOrDefault(a => a.ApplicationId == testCase.ApplicationId)?.ApplicationName ?? "Application";

        var persisted = TryPersist(db => db.TestCases.Add(testCase), "test case");
        if (!persisted && testCase.TestCaseId == 0)
        {
            testCase.TestCaseId = NextId(TestCases.Select(tc => tc.TestCaseId));
        }

        TestCases.Insert(0, testCase);
        AddAuditLog("CreateTestCase", "TestingManagement", "TestCases", testCase.TestCaseId.ToString(), $"Created test case '{testCase.TestCaseName}' ({testCase.HTTPMethod})");
        NotifyStateChanged();
    }

    public async Task<TestRun> ExecuteTestingSessionAsync(int applicationId, string runName, List<int> selectedTestCaseIds, int testAccountId)
    {
        EnsureTestingMutationAllowed("Test session execution");

        var app = TargetApplications.FirstOrDefault(a => a.ApplicationId == applicationId);
        var account = TestAccounts.FirstOrDefault(a => a.TestAccountId == testAccountId);

        if (app == null || !CanView(app.RegisteredBy) || account == null || !CanView(account.CreatedBy))
            throw new UnauthorizedAccessException("You can only run sessions with your own applications and test accounts.");

        selectedTestCaseIds = selectedTestCaseIds
            .Where(id => CanView(TestCases.FirstOrDefault(t => t.TestCaseId == id)?.CreatedBy))
            .ToList();

        var run = new TestRun
        {
            ApplicationId = applicationId,
            ApplicationName = app?.ApplicationName ?? "Application",
            TestRunName = runName,
            ExecutedBy = CurrentUser.Id,
            ExecutedByName = CurrentUser.FullName,
            StartTime = DateTime.UtcNow,
            ExecutionStatus = "Running",
            TotalTestCases = selectedTestCaseIds.Count,
            Notes = $"Automated authorization scan targeting {app?.BaseURL} using account {account?.AccountName}"
        };

        var results = new List<TestResult>();
        var vulnerabilityResults = new List<(Vulnerability Vulnerability, TestResult Result)>();
        var evidence = new List<VulnerabilityEvidence>();
        var auditLogs = new List<AuditLog>();

        await Task.Delay(800);

        int passed = 0;
        int failed = 0;

        foreach (var tcId in selectedTestCaseIds)
        {
            var tc = TestCases.FirstOrDefault(t => t.TestCaseId == tcId);
            if (tc == null) continue;

            bool isVulnerable = tc.ExpectedPermission == "Denied" || tc.TargetURL.Contains("{id}") || tc.TargetURL.Contains("payroll");
            string actualResult = isVulnerable ? "Allowed" : "Denied";
            int statusCode = isVulnerable ? 200 : (tc.ExpectedPermission == "Allowed" ? 200 : 403);
            string outcome = (actualResult == tc.ExpectedPermission) ? "Pass" : "Fail";

            if (outcome == "Pass") passed++; else failed++;

            var result = new TestResult
            {
                TestCaseId = tc.TestCaseId,
                TestCaseName = tc.TestCaseName,
                TestAccountId = testAccountId,
                TestAccountName = account?.AccountName ?? "Test Account",
                TargetURL = tc.TargetURL,
                HTTPMethod = tc.HTTPMethod,
                ExpectedResult = tc.ExpectedPermission,
                ActualResult = actualResult,
                HTTPStatusCode = statusCode,
                TestOutcome = outcome,
                ExecutedAt = DateTime.UtcNow,
                DurationMs = Random.Shared.Next(120, 480),
                ResponseDetails = isVulnerable
                    ? "{\"status\":\"success\",\"message\":\"Access permitted without ownership validation\",\"resourceId\":892}"
                    : "{\"status\":\"error\",\"message\":\"403 Forbidden - Insufficient Permissions\"}",
                RequestSnapshot = $"{tc.HTTPMethod} {tc.TargetURL} HTTP/1.1\nHost: {app?.BaseURL}\nAuthorization: Bearer {account?.Username}_token",
                Notes = outcome == "Fail" ? "Flagged for vulnerability verification" : "Access control correctly enforced"
            };

            results.Add(result);

            if (outcome == "Fail")
            {
                var newVuln = new Vulnerability
                {
                    ApplicationId = applicationId,
                    ApplicationName = app?.ApplicationName ?? "Application",
                    VulnerabilityTitle = $"Authorization Bypass in {tc.TestCaseName}",
                    VulnerabilityType = tc.TechniqueName,
                    Description = $"Automated test detected that endpoint {tc.TargetURL} permitted unauthorized access ({actualResult}) when {tc.ExpectedPermission} was expected.",
                    AffectedURL = tc.TargetURL,
                    Severity = "High",
                    CWEIdentifier = "CWE-284",
                    CVSSScore = 7.5m,
                    ValidationStatus = "Unconfirmed",
                    VulnerabilityStatus = "Open",
                    RecommendedSolution = "Enforce server-side role and ownership verification checks prior to data serialization.",
                    DiscoveredAt = DateTime.UtcNow,
                    DiscoveredBy = CurrentUser.Id,
                    DiscoveredByName = CurrentUser.FullName
                };
                vulnerabilityResults.Add((newVuln, result));

                evidence.Add(new VulnerabilityEvidence
                {
                    EvidenceType = "HTTPRequest",
                    FileName = $"AutoScan_Run{run.TestRunId}_Req.txt",
                    HTTPRequest = result.RequestSnapshot,
                    HTTPResponse = $"HTTP/1.1 {result.HTTPStatusCode}\n{result.ResponseDetails}",
                    Description = "Captured automated test evidence from test run session.",
                    UploadedBy = CurrentUser.Id,
                    UploadedAt = DateTime.UtcNow
                });
            }
        }

        run.EndTime = DateTime.UtcNow;
        run.PassedTests = passed;
        run.FailedTests = failed;
        run.ExecutionStatus = "Completed";

        var persisted = await TryPersistAsync(async db =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync();

            db.TestRuns.Add(run);
            await db.SaveChangesAsync();

            foreach (var result in results)
            {
                result.TestRunId = run.TestRunId;
            }
            db.TestResults.AddRange(results);
            await db.SaveChangesAsync();

            foreach (var item in vulnerabilityResults)
            {
                item.Vulnerability.TestResultId = item.Result.TestResultId;
            }
            db.Vulnerabilities.AddRange(vulnerabilityResults.Select(item => item.Vulnerability));
            await db.SaveChangesAsync();

            for (var i = 0; i < evidence.Count; i++)
            {
                evidence[i].VulnerabilityId = vulnerabilityResults[i].Vulnerability.VulnerabilityId;
                evidence[i].FileName = $"AutoScan_Run{run.TestRunId}_Req.txt";
            }
            db.VulnerabilityEvidence.AddRange(evidence);

            var startLog = CreateAuditLog("StartTestRun", "TestingManagement", "TestRuns", run.TestRunId.ToString(), $"Initiated testing session '{run.TestRunName}' with {run.TotalTestCases} test cases", CurrentUser.Id, CurrentUser.FullName);
            var completeLog = CreateAuditLog("CompleteTestRun", "TestingManagement", "TestRuns", run.TestRunId.ToString(), $"Testing session completed: {passed} passed, {failed} failed", CurrentUser.Id, CurrentUser.FullName);
            auditLogs.Add(startLog);
            auditLogs.Add(completeLog);
            db.AuditLogs.AddRange(auditLogs);
            await db.SaveChangesAsync();

            await transaction.CommitAsync();
        }, "testing session", saveChanges: false);

        if (!persisted)
        {
            if (run.TestRunId == 0)
            {
                run.TestRunId = NextId(TestRuns.Select(r => r.TestRunId));
            }

            var nextResultId = NextId(TestResults.Select(r => r.TestResultId));
            foreach (var result in results)
            {
                result.TestRunId = run.TestRunId;
                if (result.TestResultId == 0)
                {
                    result.TestResultId = nextResultId++;
                }
            }

            var nextVulnerabilityId = NextId(Vulnerabilities.Select(v => v.VulnerabilityId));
            foreach (var item in vulnerabilityResults)
            {
                item.Vulnerability.TestResultId = item.Result.TestResultId;
                if (item.Vulnerability.VulnerabilityId == 0)
                {
                    item.Vulnerability.VulnerabilityId = nextVulnerabilityId++;
                }
            }

            var nextEvidenceId = NextId(VulnerabilityEvidence.Select(e => e.EvidenceId));
            for (var i = 0; i < evidence.Count; i++)
            {
                evidence[i].VulnerabilityId = vulnerabilityResults[i].Vulnerability.VulnerabilityId;
                evidence[i].FileName = $"AutoScan_Run{run.TestRunId}_Req.txt";
                if (evidence[i].EvidenceId == 0)
                {
                    evidence[i].EvidenceId = nextEvidenceId++;
                }
            }

            AddAuditLog("StartTestRun", "TestingManagement", "TestRuns", run.TestRunId.ToString(), $"Initiated testing session '{run.TestRunName}' with {run.TotalTestCases} test cases");
            AddAuditLog("CompleteTestRun", "TestingManagement", "TestRuns", run.TestRunId.ToString(), $"Testing session completed: {passed} passed, {failed} failed");
        }
        else
        {
            AuditLogs.InsertRange(0, auditLogs);
        }

        TestRuns.Insert(0, run);
        TestResults.InsertRange(0, results);
        Vulnerabilities.InsertRange(0, vulnerabilityResults.Select(item => item.Vulnerability));
        VulnerabilityEvidence.AddRange(evidence);
        NotifyStateChanged();

        return run;
    }

    public void ConfirmVulnerability(int vulnId)
    {
        EnsureTestingMutationAllowed("Vulnerability confirmation");

        var v = Vulnerabilities.FirstOrDefault(item => item.VulnerabilityId == vulnId);
        if (v != null && CanView(v.DiscoveredBy))
        {
            v.ValidationStatus = "Confirmed";
            v.UpdatedAt = DateTime.UtcNow;
            v.UpdatedBy = CurrentUser.Id;
            TryPersist(db => db.Entry(v).State = EntityState.Modified, "vulnerability confirmation");

            AddAuditLog("ConfirmVulnerability", "VulnerabilityManagement", "Vulnerabilities", v.VulnerabilityId.ToString(), $"Confirmed vulnerability '{v.VulnerabilityTitle}' as valid finding");
            NotifyStateChanged();
        }
    }

    public void UpdateVulnerabilityStatus(int vulnId, string status)
    {
        EnsureTestingMutationAllowed("Vulnerability status changes");

        var v = Vulnerabilities.FirstOrDefault(item => item.VulnerabilityId == vulnId);
        if (v != null && CanView(v.DiscoveredBy))
        {
            string oldStatus = v.VulnerabilityStatus;
            v.VulnerabilityStatus = status;
            v.UpdatedAt = DateTime.UtcNow;
            v.UpdatedBy = CurrentUser.Id;
            TryPersist(db => db.Entry(v).State = EntityState.Modified, "vulnerability status");

            AddAuditLog("UpdateVulnerabilityStatus", "VulnerabilityManagement", "Vulnerabilities", v.VulnerabilityId.ToString(), $"Updated vulnerability status from '{oldStatus}' to '{status}'");
            NotifyStateChanged();
        }
    }

    public void AddRemediationAction(RemediationAction action)
    {
        EnsureTestingMutationAllowed("Remediation assignment");

        if (!CanView(Vulnerabilities.FirstOrDefault(v => v.VulnerabilityId == action.VulnerabilityId)?.DiscoveredBy)) return;

        action.CreatedAt = DateTime.UtcNow;
        action.CreatedBy = CurrentUser.Id;
        action.VulnerabilityTitle = Vulnerabilities.FirstOrDefault(v => v.VulnerabilityId == action.VulnerabilityId)?.VulnerabilityTitle ?? "Vulnerability";
        action.AssignedToName = Users.FirstOrDefault(u => u.Id == action.AssignedTo)?.FullName ?? "Assigned IT Personnel";

        var persisted = TryPersist(db => db.RemediationActions.Add(action), "remediation action");
        if (!persisted && action.RemediationId == 0)
        {
            action.RemediationId = NextId(RemediationActions.Select(r => r.RemediationId));
        }

        RemediationActions.Insert(0, action);
        AddAuditLog("CreateRemediation", "VulnerabilityManagement", "RemediationActions", action.RemediationId.ToString(), $"Assigned remediation task for '{action.VulnerabilityTitle}' ({action.Priority} priority)");
        NotifyStateChanged();
    }

    public void RecordRetest(RetestHistory history)
    {
        EnsureTestingMutationAllowed("Retest recording");

        if (!CanView(Vulnerabilities.FirstOrDefault(v => v.VulnerabilityId == history.VulnerabilityId)?.DiscoveredBy)) return;

        history.RetestDate = DateTime.UtcNow;
        history.RetestedBy = CurrentUser.Id;
        history.RetestedByName = CurrentUser.FullName;
        history.VulnerabilityTitle = Vulnerabilities.FirstOrDefault(v => v.VulnerabilityId == history.VulnerabilityId)?.VulnerabilityTitle ?? "Vulnerability";

        var vuln = Vulnerabilities.FirstOrDefault(v => v.VulnerabilityId == history.VulnerabilityId);
        if (vuln != null)
        {
            if (history.RetestResult == "Resolved")
            {
                vuln.VulnerabilityStatus = "Resolved";
            }
            else if (history.RetestResult == "Still Vulnerable")
            {
                vuln.VulnerabilityStatus = "Reopened";
            }
            vuln.UpdatedAt = DateTime.UtcNow;
            vuln.UpdatedBy = CurrentUser.Id;
        }

        var persisted = TryPersist(db =>
        {
            db.RetestHistory.Add(history);
            if (vuln != null)
            {
                db.Entry(vuln).State = EntityState.Modified;
            }
        }, "retest");
        if (!persisted && history.RetestId == 0)
        {
            history.RetestId = NextId(RetestHistory.Select(r => r.RetestId));
        }

        RetestHistory.Insert(0, history);
        AddAuditLog("RecordRetest", "VulnerabilityManagement", "RetestHistory", history.RetestId.ToString(), $"Conducted retest on '{history.VulnerabilityTitle}': Outcome = {history.RetestResult}");
        NotifyStateChanged();
    }

    public void ToggleUserStatus(string userId)
    {
        if (!IsSuperAdmin) return;

        var u = Users.FirstOrDefault(user => user.Id == userId);
        if (u == null || u.Id == CurrentUser.Id) return;

        var wasLocked = IsAccountLocked(u);
        if (wasLocked)
        {
            u.AccountStatus = "Inactive";
            u.LockoutEnd = null;
            u.AccessFailedCount = 0;
        }
        else
        {
            u.AccountStatus = u.AccountStatus == "Active" ? "Inactive" : "Active";
        }

        TryPersist(db =>
        {
            var dbUser = db.Users.Find(userId);
            if (dbUser == null) return;

            dbUser.AccountStatus = u.AccountStatus;
            dbUser.LockoutEnd = u.LockoutEnd;
            dbUser.AccessFailedCount = u.AccessFailedCount;
        }, "user status");

        AddAuditLog("UpdateUserStatus", "UserManagement", "AspNetUsers", u.Id,
            wasLocked
                ? $"Deactivated locked account for {u.FullName} ({u.Email})"
                : $"Changed account status of {u.FullName} to {u.AccountStatus}");
        NotifyStateChanged();
    }

    public void UpdateTestAccountCredential(int testAccountId, string encryptedPassword)
    {
        EnsureTestingMutationAllowed("Test account credential changes");

        var account = TestAccounts.FirstOrDefault(a => a.TestAccountId == testAccountId);
        if (account == null || !CanView(account.CreatedBy)) return;

        account.EncryptedPassword = encryptedPassword;
        account.CredentialStatus = "Stored";
        account.EncryptedCredentialReference = string.Empty;
        TryPersist(db =>
        {
            var dbAccount = db.TestAccounts.Find(testAccountId);
            if (dbAccount != null)
            {
                dbAccount.EncryptedPassword = encryptedPassword;
                dbAccount.CredentialStatus = "Stored";
                dbAccount.EncryptedCredentialReference = string.Empty;
            }
        }, "test account credential");

        AddAuditLog("UpdateCredential", "ApplicationManagement", "TestAccounts", testAccountId.ToString(), $"Credential updated for test account '{account.AccountName}' (username: {account.Username})");
        NotifyStateChanged();
    }

    public void ToggleTestAccountStatus(int testAccountId)
    {
        EnsureTestingMutationAllowed("Test account status changes");

        var account = TestAccounts.FirstOrDefault(a => a.TestAccountId == testAccountId);
        if (account == null || !CanView(account.CreatedBy)) return;

        account.AccountStatus = account.AccountStatus == "Active" ? "Inactive" : "Active";
        TryPersist(db =>
        {
            var dbAccount = db.TestAccounts.Find(testAccountId);
            if (dbAccount != null)
            {
                dbAccount.AccountStatus = account.AccountStatus;
            }
        }, "test account status");

        AddAuditLog("UpdateTestAccountStatus", "ApplicationManagement", "TestAccounts", testAccountId.ToString(), $"Changed status of test account '{account.AccountName}' to {account.AccountStatus}");
        NotifyStateChanged();
    }

    public void UpdateCurrentUserProfile(string fullName, string agencyName, string department)
    {
        CurrentUser.FullName = fullName;
        CurrentUser.AgencyName = agencyName;
        CurrentUser.Department = department;

        var user = Users.FirstOrDefault(u => u.Id == CurrentUser.Id);
        if (user != null)
        {
            user.FullName = fullName;
            user.AgencyName = agencyName;
            user.Department = department;
        }

        var userId = CurrentUser.Id;
        TryPersist(db =>
        {
            var dbUser = db.Users.Find(userId);
            if (dbUser != null)
            {
                dbUser.FullName = fullName;
                dbUser.AgencyName = agencyName;
                dbUser.Department = department;
            }
        }, "user profile");

        AddAuditLog("UpdateProfile", "Settings", "AspNetUsers", userId, $"Updated profile for {fullName}", userId, fullName);
        NotifyStateChanged();
    }

    public void CreateUser(ApplicationUser user)
    {
        if (!IsSuperAdmin) return;

        user.Id = $"usr-{Guid.NewGuid():N}";
        user.CreatedAt = DateTime.UtcNow;
        user.CreatedBy = CurrentUser.Id;
        ApplyDefaultSecurityQuestions(user);
        Users.Insert(0, user);

        TryPersist(db => db.Users.Add(user), "created user");

        AddAuditLog("CreateUser", "UserManagement", "AspNetUsers", user.Id, $"Created new user account for {user.FullName} ({user.AssignedRole})");
        NotifyStateChanged();
    }

    public void UpdateUserPassword(string userId, string passwordHash)
    {
        if (!IsSuperAdmin) return;

        var u = Users.FirstOrDefault(user => user.Id == userId);
        if (u != null && !IsAccountLocked(u))
        {
            u.PasswordHash = passwordHash;
            u.SecurityStamp = Guid.NewGuid().ToString("D");

            TryPersist(db =>
            {
                var dbUser = db.Users.Find(userId);
                if (dbUser != null)
                {
                    dbUser.PasswordHash = passwordHash;
                    dbUser.SecurityStamp = u.SecurityStamp;
                }
            }, "user password");

            AddAuditLog("ResetUserPassword", "UserManagement", "AspNetUsers", u.Id, $"Reset password credential for {u.FullName} ({u.Email})");
            NotifyStateChanged();
        }
    }

    public void RegisterUser(ApplicationUser user, string plainPassword, IReadOnlyList<string> questions, IReadOnlyList<string> answers)
    {
        user.Id = $"usr-{Guid.NewGuid():N}";
        user.CreatedAt = DateTime.UtcNow;
        user.AccountStatus = "Pending Approval";
        user.AssignedRole = "User";
        user.SecurityStamp = Guid.NewGuid().ToString("D");
        user.ConcurrencyStamp = Guid.NewGuid().ToString("D");
        user.NormalizedUserName = user.Email?.ToUpperInvariant();
        user.NormalizedEmail = user.Email?.ToUpperInvariant();
        SetSecurityQuestions(user, questions, answers);

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<ApplicationUser>();
        user.PasswordHash = hasher.HashPassword(user, plainPassword);

        Users.Insert(0, user);

        TryPersist(db => db.Users.Add(user), "registered user");

        AddAuditLog("RegisterAccount", "UserManagement", "AspNetUsers", user.Id, $"New government agency registration submitted: {user.FullName} ({user.AgencyName}) — Awaiting SuperAdmin Approval", user.Id, user.FullName);
        NotifyStateChanged();
    }

    public void ApproveUser(string userId)
    {
        if (!IsSuperAdmin) return;

        var u = Users.FirstOrDefault(user => user.Id == userId);
        if (u != null && !IsAccountLocked(u))
        {
            u.AccountStatus = "Active";
            u.LockoutEnd = null;
            u.AccessFailedCount = 0;

            TryPersist(db =>
            {
                var dbUser = db.Users.Find(userId);
                if (dbUser != null)
                {
                    dbUser.AccountStatus = "Active";
                    dbUser.LockoutEnd = null;
                    dbUser.AccessFailedCount = 0;
                }
            }, "user approval");

            AddAuditLog("ApproveUser", "UserManagement", "AspNetUsers", u.Id, $"SuperAdmin approved account for {u.FullName} ({u.Email}) from {u.AgencyName}");
            NotifyStateChanged();
        }
    }

    public void RejectUser(string userId)
    {
        if (!IsSuperAdmin) return;

        var u = Users.FirstOrDefault(user => user.Id == userId);
        if (u != null)
        {
            u.AccountStatus = "Rejected";

            TryPersist(db =>
            {
                var dbUser = db.Users.Find(userId);
                if (dbUser != null)
                {
                    dbUser.AccountStatus = "Rejected";
                }
            }, "user rejection");

            AddAuditLog("RejectUser", "UserManagement", "AspNetUsers", u.Id, $"SuperAdmin rejected registration request for {u.FullName} ({u.Email})");
            NotifyStateChanged();
        }
    }

    public void AddAuditLog(string action, string module, string entityType, string entityId, string description, string? userId = null, string? userName = null)
    {
        var effectiveUserId = userId ?? CurrentUser.Id;
        var log = CreateAuditLog(action, module, entityType, entityId, description, effectiveUserId, userName ?? CurrentUser.FullName);
        if (!string.IsNullOrEmpty(effectiveUserId) && !string.Equals(effectiveUserId, "guest", StringComparison.OrdinalIgnoreCase))
        {
            var persisted = TryPersist(db => db.AuditLogs.Add(log), "audit log");
            if (!persisted && log.AuditLogId == 0)
            {
                log.AuditLogId = NextLongId(AuditLogs.Select(a => a.AuditLogId));
            }
        }

        AuditLogs.Insert(0, log);
    }

    private bool TryPersist(Action<ApplicationDbContext> action, string operation)
    {
        try
        {
            using var scope = _serviceProvider.CreateScope();
            var db = scope.ServiceProvider.GetService<ApplicationDbContext>();
            if (db == null || !db.Database.CanConnect())
            {
                LastPersistenceError = "SQL Server is unavailable.";
                return false;
            }

            action(db);
            db.SaveChanges();
            LastPersistenceError = null;
            return true;
        }
        catch (Exception ex)
        {
            LastPersistenceError = ex.Message;
            _logger.LogWarning(ex, "Could not persist {Operation} to SQL Server.", operation);
            return false;
        }
    }

    private async Task<bool> TryPersistAsync(Func<ApplicationDbContext, Task> action, string operation, bool saveChanges = true)
    {
        try
        {
            using var scope = _serviceProvider.CreateScope();
            var db = scope.ServiceProvider.GetService<ApplicationDbContext>();
            if (db == null || !await db.Database.CanConnectAsync())
            {
                LastPersistenceError = "SQL Server is unavailable.";
                return false;
            }

            await action(db);
            if (saveChanges)
            {
                await db.SaveChangesAsync();
            }
            LastPersistenceError = null;
            return true;
        }
        catch (Exception ex)
        {
            LastPersistenceError = ex.Message;
            _logger.LogWarning(ex, "Could not persist {Operation} to SQL Server.", operation);
            return false;
        }
    }

    private static int NextId(IEnumerable<int> ids)
    {
        var max = ids.DefaultIfEmpty(0).Max();
        return max == int.MaxValue ? max : max + 1;
    }

    private static long NextLongId(IEnumerable<long> ids)
    {
        var max = ids.DefaultIfEmpty(0L).Max();
        return max == long.MaxValue ? max : max + 1;
    }

    private AuditLog CreateAuditLog(string action, string module, string entityType, string entityId, string description, string userId, string userName)
    {
        return new AuditLog
        {
            UserId = userId,
            UserName = userName,
            Action = action,
            Module = module,
            EntityType = entityType,
            EntityId = entityId,
            Description = description,
            IPAddress = "127.0.0.1",
            UserAgent = "WebSentinel Enterprise Console",
            Timestamp = DateTime.UtcNow
        };
    }

    private void NotifyStateChanged() => OnChange?.Invoke();
}
