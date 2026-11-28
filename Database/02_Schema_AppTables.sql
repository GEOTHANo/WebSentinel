-- ============================================================
-- WebSentinel Database
-- Script 02: Application Tables (Modules B–E)
-- ============================================================
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

USE [db83458];
GO

-- ============================================================
-- MODULE B: TARGET APPLICATION MANAGEMENT
-- Table: TargetApplications
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[TargetApplications]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[TargetApplications] (
        [ApplicationId]    INT             NOT NULL IDENTITY(1,1),
        [ApplicationName]  NVARCHAR(300)   NOT NULL,
        [Description]      NVARCHAR(1000)  NULL,
        [BaseURL]          NVARCHAR(500)   NOT NULL,
        [AuthorizedScope]  NVARCHAR(2000)  NULL,
        [Environment]      NVARCHAR(50)    NOT NULL DEFAULT 'Staging'
                           CONSTRAINT [CK_TargetApplications_Environment]
                           CHECK ([Environment] IN ('Development','Staging','Production','Testing')),
        [Status]           NVARCHAR(20)    NOT NULL DEFAULT 'Active'
                           CONSTRAINT [CK_TargetApplications_Status]
                           CHECK ([Status] IN ('Active','Inactive','Archived')),
        [RegisteredBy]     NVARCHAR(450)   NOT NULL,
        [CreatedAt]        DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [UpdatedAt]        DATETIME2       NULL,
        CONSTRAINT [PK_TargetApplications] PRIMARY KEY CLUSTERED ([ApplicationId] ASC),
        CONSTRAINT [FK_TargetApplications_AspNetUsers_RegisteredBy]
            FOREIGN KEY ([RegisteredBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_TargetApplications_RegisteredBy] ON [dbo].[TargetApplications] ([RegisteredBy]);
    CREATE NONCLUSTERED INDEX [IX_TargetApplications_Status]       ON [dbo].[TargetApplications] ([Status]);
    PRINT 'Created: TargetApplications';
END
ELSE PRINT 'Exists:  TargetApplications';
GO

-- ============================================================
-- MODULE B: TARGET APPLICATION MANAGEMENT
-- Table: TestAccounts
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[TestAccounts]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[TestAccounts] (
        [TestAccountId]                INT             NOT NULL IDENTITY(1,1),
        [ApplicationId]                INT             NOT NULL,
        [AccountName]                  NVARCHAR(200)   NOT NULL,
        [Username]                     NVARCHAR(200)   NOT NULL,
        [EncryptedCredentialReference] NVARCHAR(500)   NOT NULL,  -- Key vault reference or encrypted token
        [EncryptedPassword]            NVARCHAR(MAX)   NOT NULL DEFAULT N'',
        [CredentialStatus]             NVARCHAR(50)    NOT NULL DEFAULT N'Not Configured',
        [AssignedRole]                 NVARCHAR(200)   NOT NULL,  -- Role within the target app (e.g. Admin, Viewer)
        [AccountStatus]                NVARCHAR(20)    NOT NULL DEFAULT 'Active'
                                       CONSTRAINT [CK_TestAccounts_AccountStatus]
                                       CHECK ([AccountStatus] IN ('Active','Inactive','Revoked')),
        [Description]                  NVARCHAR(500)   NULL,
        [CreatedAt]                    DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [CreatedBy]                    NVARCHAR(450)   NOT NULL,
        CONSTRAINT [PK_TestAccounts] PRIMARY KEY CLUSTERED ([TestAccountId] ASC),
        CONSTRAINT [FK_TestAccounts_TargetApplications_ApplicationId]
            FOREIGN KEY ([ApplicationId]) REFERENCES [dbo].[TargetApplications] ([ApplicationId]) ON DELETE CASCADE,
        CONSTRAINT [FK_TestAccounts_AspNetUsers_CreatedBy]
            FOREIGN KEY ([CreatedBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_TestAccounts_ApplicationId] ON [dbo].[TestAccounts] ([ApplicationId]);
    PRINT 'Created: TestAccounts';
END
ELSE PRINT 'Exists:  TestAccounts';
GO

-- ============================================================
-- MODULE C: AUTHORIZATION TESTING MANAGEMENT
-- Table: DetectionTechniques
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[DetectionTechniques]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[DetectionTechniques] (
        [TechniqueId]   INT             NOT NULL IDENTITY(1,1),
        [TechniqueName] NVARCHAR(200)   NOT NULL,
        [Category]      NVARCHAR(100)   NOT NULL,
        [Description]   NVARCHAR(2000)  NOT NULL,
        [Purpose]       NVARCHAR(1000)  NOT NULL,
        [OWASPRef]      NVARCHAR(200)   NULL,
        [IsActive]      BIT             NOT NULL DEFAULT 1,
        [CreatedAt]     DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        CONSTRAINT [PK_DetectionTechniques] PRIMARY KEY CLUSTERED ([TechniqueId] ASC),
        CONSTRAINT [UQ_DetectionTechniques_TechniqueName] UNIQUE ([TechniqueName])
    );
    PRINT 'Created: DetectionTechniques';
END
ELSE PRINT 'Exists:  DetectionTechniques';
GO

-- ============================================================
-- MODULE C: AUTHORIZATION TESTING MANAGEMENT
-- Table: TestCases
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[TestCases]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[TestCases] (
        [TestCaseId]          INT             NOT NULL IDENTITY(1,1),
        [TechniqueId]         INT             NOT NULL,
        [ApplicationId]       INT             NOT NULL,
        [TestCaseName]        NVARCHAR(300)   NOT NULL,
        [Description]         NVARCHAR(2000)  NULL,
        [TargetURL]           NVARCHAR(500)   NOT NULL,
        [HTTPMethod]          NVARCHAR(10)    NOT NULL DEFAULT 'GET'
                              CONSTRAINT [CK_TestCases_HTTPMethod]
                              CHECK ([HTTPMethod] IN ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS')),
        [RequestHeaders]      NVARCHAR(MAX)   NULL,   -- JSON representation
        [RequestBody]         NVARCHAR(MAX)   NULL,   -- JSON/raw body template
        [ExpectedPermission]  NVARCHAR(50)    NOT NULL
                              CONSTRAINT [CK_TestCases_ExpectedPermission]
                              CHECK ([ExpectedPermission] IN ('Allowed','Denied','Conditional')),
        [TestInstructions]    NVARCHAR(MAX)   NULL,
        [Status]              NVARCHAR(20)    NOT NULL DEFAULT 'Active'
                              CONSTRAINT [CK_TestCases_Status]
                              CHECK ([Status] IN ('Active','Inactive','Deprecated')),
        [CreatedAt]           DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [CreatedBy]           NVARCHAR(450)   NOT NULL,
        [UpdatedAt]           DATETIME2       NULL,
        CONSTRAINT [PK_TestCases] PRIMARY KEY CLUSTERED ([TestCaseId] ASC),
        CONSTRAINT [FK_TestCases_DetectionTechniques_TechniqueId]
            FOREIGN KEY ([TechniqueId]) REFERENCES [dbo].[DetectionTechniques] ([TechniqueId]),
        CONSTRAINT [FK_TestCases_TargetApplications_ApplicationId]
            FOREIGN KEY ([ApplicationId]) REFERENCES [dbo].[TargetApplications] ([ApplicationId]) ON DELETE CASCADE,
        CONSTRAINT [FK_TestCases_AspNetUsers_CreatedBy]
            FOREIGN KEY ([CreatedBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_TestCases_TechniqueId]   ON [dbo].[TestCases] ([TechniqueId]);
    CREATE NONCLUSTERED INDEX [IX_TestCases_ApplicationId] ON [dbo].[TestCases] ([ApplicationId]);
    PRINT 'Created: TestCases';
END
ELSE PRINT 'Exists:  TestCases';
GO

-- ============================================================
-- MODULE C: AUTHORIZATION TESTING MANAGEMENT
-- Table: TestRuns
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[TestRuns]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[TestRuns] (
        [TestRunId]       INT             NOT NULL IDENTITY(1,1),
        [ApplicationId]   INT             NOT NULL,
        [ExecutedBy]      NVARCHAR(450)   NOT NULL,
        [TestRunName]     NVARCHAR(300)   NOT NULL,
        [Description]     NVARCHAR(1000)  NULL,
        [StartTime]       DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [EndTime]         DATETIME2       NULL,
        [TotalTestCases]  INT             NOT NULL DEFAULT 0,
        [PassedTests]     INT             NOT NULL DEFAULT 0,
        [FailedTests]     INT             NOT NULL DEFAULT 0,
        [SkippedTests]    INT             NOT NULL DEFAULT 0,
        [ExecutionStatus] NVARCHAR(30)    NOT NULL DEFAULT 'Pending'
                          CONSTRAINT [CK_TestRuns_ExecutionStatus]
                          CHECK ([ExecutionStatus] IN ('Pending','Running','Completed','Failed','Cancelled')),
        [Notes]           NVARCHAR(2000)  NULL,
        [CreatedAt]       DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        CONSTRAINT [PK_TestRuns] PRIMARY KEY CLUSTERED ([TestRunId] ASC),
        CONSTRAINT [FK_TestRuns_TargetApplications_ApplicationId]
            FOREIGN KEY ([ApplicationId]) REFERENCES [dbo].[TargetApplications] ([ApplicationId]),
        CONSTRAINT [FK_TestRuns_AspNetUsers_ExecutedBy]
            FOREIGN KEY ([ExecutedBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_TestRuns_ApplicationId] ON [dbo].[TestRuns] ([ApplicationId]);
    CREATE NONCLUSTERED INDEX [IX_TestRuns_ExecutedBy]   ON [dbo].[TestRuns] ([ExecutedBy]);
    PRINT 'Created: TestRuns';
END
ELSE PRINT 'Exists:  TestRuns';
GO

-- ============================================================
-- MODULE C: AUTHORIZATION TESTING MANAGEMENT
-- Table: TestResults
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[TestResults]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[TestResults] (
        [TestResultId]    INT             NOT NULL IDENTITY(1,1),
        [TestRunId]       INT             NOT NULL,
        [TestCaseId]      INT             NOT NULL,
        [TestAccountId]   INT             NOT NULL,
        [ExpectedResult]  NVARCHAR(50)    NOT NULL
                          CONSTRAINT [CK_TestResults_ExpectedResult]
                          CHECK ([ExpectedResult] IN ('Allowed','Denied','Conditional')),
        [ActualResult]    NVARCHAR(50)    NOT NULL
                          CONSTRAINT [CK_TestResults_ActualResult]
                          CHECK ([ActualResult] IN ('Allowed','Denied','Error','Timeout')),
        [HTTPStatusCode]  INT             NULL,
        [ResponseDetails] NVARCHAR(MAX)   NULL,   -- Raw HTTP response body (truncated)
        [RequestSnapshot] NVARCHAR(MAX)   NULL,   -- Full HTTP request sent
        [TestOutcome]     NVARCHAR(20)    NOT NULL
                          CONSTRAINT [CK_TestResults_TestOutcome]
                          CHECK ([TestOutcome] IN ('Pass','Fail','Skip','Error')),
        [ExecutedAt]      DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [DurationMs]      INT             NULL,   -- Execution duration in milliseconds
        [Notes]           NVARCHAR(1000)  NULL,
        CONSTRAINT [PK_TestResults] PRIMARY KEY CLUSTERED ([TestResultId] ASC),
        CONSTRAINT [FK_TestResults_TestRuns_TestRunId]
            FOREIGN KEY ([TestRunId]) REFERENCES [dbo].[TestRuns] ([TestRunId]) ON DELETE CASCADE,
        CONSTRAINT [FK_TestResults_TestCases_TestCaseId]
            FOREIGN KEY ([TestCaseId]) REFERENCES [dbo].[TestCases] ([TestCaseId]),
        CONSTRAINT [FK_TestResults_TestAccounts_TestAccountId]
            FOREIGN KEY ([TestAccountId]) REFERENCES [dbo].[TestAccounts] ([TestAccountId])
    );
    CREATE NONCLUSTERED INDEX [IX_TestResults_TestRunId]     ON [dbo].[TestResults] ([TestRunId]);
    CREATE NONCLUSTERED INDEX [IX_TestResults_TestCaseId]    ON [dbo].[TestResults] ([TestCaseId]);
    CREATE NONCLUSTERED INDEX [IX_TestResults_TestAccountId] ON [dbo].[TestResults] ([TestAccountId]);
    PRINT 'Created: TestResults';
END
ELSE PRINT 'Exists:  TestResults';
GO

-- ============================================================
-- MODULE D: VULNERABILITY MANAGEMENT
-- Table: Vulnerabilities
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[Vulnerabilities]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[Vulnerabilities] (
        [VulnerabilityId]       INT             NOT NULL IDENTITY(1,1),
        [TestResultId]          INT             NULL,   -- Nullable: may be manually recorded
        [ApplicationId]         INT             NOT NULL,
        [VulnerabilityTitle]    NVARCHAR(400)   NOT NULL,
        [VulnerabilityType]     NVARCHAR(200)   NOT NULL,
        [Description]           NVARCHAR(MAX)   NOT NULL,
        [AffectedURL]           NVARCHAR(500)   NOT NULL,
        [Severity]              NVARCHAR(20)    NOT NULL
                                CONSTRAINT [CK_Vulnerabilities_Severity]
                                CHECK ([Severity] IN ('Critical','High','Medium','Low','Informational')),
        [CWEIdentifier]         NVARCHAR(50)    NULL,   -- e.g. CWE-284
        [CVSSScore]             DECIMAL(4,1)    NULL,   -- e.g. 9.1
        [ValidationStatus]      NVARCHAR(30)    NOT NULL DEFAULT 'Unconfirmed'
                                CONSTRAINT [CK_Vulnerabilities_ValidationStatus]
                                CHECK ([ValidationStatus] IN ('Unconfirmed','Confirmed','FalsePositive','Disputed')),
        [VulnerabilityStatus]   NVARCHAR(20)    NOT NULL DEFAULT 'Open'
                                CONSTRAINT [CK_Vulnerabilities_VulnerabilityStatus]
                                CHECK ([VulnerabilityStatus] IN ('Open','In Progress','Resolved','Retesting','Closed','Reopened')),
        [RecommendedSolution]   NVARCHAR(MAX)   NULL,
        [DiscoveredAt]          DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [DiscoveredBy]          NVARCHAR(450)   NOT NULL,
        [UpdatedAt]             DATETIME2       NULL,
        [UpdatedBy]             NVARCHAR(450)   NULL,
        CONSTRAINT [PK_Vulnerabilities] PRIMARY KEY CLUSTERED ([VulnerabilityId] ASC),
        CONSTRAINT [FK_Vulnerabilities_TestResults_TestResultId]
            FOREIGN KEY ([TestResultId]) REFERENCES [dbo].[TestResults] ([TestResultId]),
        CONSTRAINT [FK_Vulnerabilities_TargetApplications_ApplicationId]
            FOREIGN KEY ([ApplicationId]) REFERENCES [dbo].[TargetApplications] ([ApplicationId]),
        CONSTRAINT [FK_Vulnerabilities_AspNetUsers_DiscoveredBy]
            FOREIGN KEY ([DiscoveredBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_Vulnerabilities_ApplicationId]   ON [dbo].[Vulnerabilities] ([ApplicationId]);
    CREATE NONCLUSTERED INDEX [IX_Vulnerabilities_Severity]        ON [dbo].[Vulnerabilities] ([Severity]);
    CREATE NONCLUSTERED INDEX [IX_Vulnerabilities_VulnerabilityStatus] ON [dbo].[Vulnerabilities] ([VulnerabilityStatus]);
    PRINT 'Created: Vulnerabilities';
END
ELSE PRINT 'Exists:  Vulnerabilities';
GO

-- ============================================================
-- MODULE D: VULNERABILITY MANAGEMENT
-- Table: VulnerabilityEvidence
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[VulnerabilityEvidence]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[VulnerabilityEvidence] (
        [EvidenceId]      INT             NOT NULL IDENTITY(1,1),
        [VulnerabilityId] INT             NOT NULL,
        [EvidenceType]    NVARCHAR(50)    NOT NULL
                          CONSTRAINT [CK_VulnerabilityEvidence_EvidenceType]
                          CHECK ([EvidenceType] IN ('Screenshot','HTTPRequest','HTTPResponse','LogFile','Video','Other')),
        [FileName]        NVARCHAR(300)   NULL,
        [FilePath]        NVARCHAR(1000)  NULL,
        [HTTPRequest]     NVARCHAR(MAX)   NULL,
        [HTTPResponse]    NVARCHAR(MAX)   NULL,
        [Description]     NVARCHAR(1000)  NULL,
        [UploadedBy]      NVARCHAR(450)   NOT NULL,
        [UploadedAt]      DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        CONSTRAINT [PK_VulnerabilityEvidence] PRIMARY KEY CLUSTERED ([EvidenceId] ASC),
        CONSTRAINT [FK_VulnerabilityEvidence_Vulnerabilities_VulnerabilityId]
            FOREIGN KEY ([VulnerabilityId]) REFERENCES [dbo].[Vulnerabilities] ([VulnerabilityId]) ON DELETE CASCADE,
        CONSTRAINT [FK_VulnerabilityEvidence_AspNetUsers_UploadedBy]
            FOREIGN KEY ([UploadedBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_VulnerabilityEvidence_VulnerabilityId] ON [dbo].[VulnerabilityEvidence] ([VulnerabilityId]);
    PRINT 'Created: VulnerabilityEvidence';
END
ELSE PRINT 'Exists:  VulnerabilityEvidence';
GO

-- ============================================================
-- MODULE D: VULNERABILITY MANAGEMENT
-- Table: RemediationActions
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[RemediationActions]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[RemediationActions] (
        [RemediationId]       INT             NOT NULL IDENTITY(1,1),
        [VulnerabilityId]     INT             NOT NULL,
        [RecommendedAction]   NVARCHAR(MAX)   NOT NULL,
        [ImplementedAction]   NVARCHAR(MAX)   NULL,
        [AssignedTo]          NVARCHAR(450)   NULL,
        [RemediationStatus]   NVARCHAR(30)    NOT NULL DEFAULT 'Pending'
                              CONSTRAINT [CK_RemediationActions_RemediationStatus]
                              CHECK ([RemediationStatus] IN ('Pending','In Progress','Completed','Deferred','Rejected')),
        [Priority]            NVARCHAR(20)    NOT NULL DEFAULT 'Medium'
                              CONSTRAINT [CK_RemediationActions_Priority]
                              CHECK ([Priority] IN ('Critical','High','Medium','Low')),
        [Remarks]             NVARCHAR(2000)  NULL,
        [CreatedAt]           DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [CreatedBy]           NVARCHAR(450)   NOT NULL,
        [CompletedAt]         DATETIME2       NULL,
        CONSTRAINT [PK_RemediationActions] PRIMARY KEY CLUSTERED ([RemediationId] ASC),
        CONSTRAINT [FK_RemediationActions_Vulnerabilities_VulnerabilityId]
            FOREIGN KEY ([VulnerabilityId]) REFERENCES [dbo].[Vulnerabilities] ([VulnerabilityId]) ON DELETE CASCADE,
        CONSTRAINT [FK_RemediationActions_AspNetUsers_AssignedTo]
            FOREIGN KEY ([AssignedTo]) REFERENCES [dbo].[AspNetUsers] ([Id]),
        CONSTRAINT [FK_RemediationActions_AspNetUsers_CreatedBy]
            FOREIGN KEY ([CreatedBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_RemediationActions_VulnerabilityId] ON [dbo].[RemediationActions] ([VulnerabilityId]);
    PRINT 'Created: RemediationActions';
END
ELSE PRINT 'Exists:  RemediationActions';
GO

-- ============================================================
-- MODULE D: VULNERABILITY MANAGEMENT
-- Table: RetestHistory
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[RetestHistory]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[RetestHistory] (
        [RetestId]        INT             NOT NULL IDENTITY(1,1),
        [VulnerabilityId] INT             NOT NULL,
        [TestRunId]       INT             NULL,   -- Nullable: manual retest may not create a formal run
        [RetestedBy]      NVARCHAR(450)   NOT NULL,
        [RetestDate]      DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [RetestResult]    NVARCHAR(30)    NOT NULL
                          CONSTRAINT [CK_RetestHistory_RetestResult]
                          CHECK ([RetestResult] IN ('Resolved','Still Vulnerable','Partially Fixed','Not Tested')),
        [HTTPStatusCode]  INT             NULL,
        [ResponseSummary] NVARCHAR(MAX)   NULL,
        [Remarks]         NVARCHAR(2000)  NULL,
        CONSTRAINT [PK_RetestHistory] PRIMARY KEY CLUSTERED ([RetestId] ASC),
        CONSTRAINT [FK_RetestHistory_Vulnerabilities_VulnerabilityId]
            FOREIGN KEY ([VulnerabilityId]) REFERENCES [dbo].[Vulnerabilities] ([VulnerabilityId]) ON DELETE CASCADE,
        CONSTRAINT [FK_RetestHistory_TestRuns_TestRunId]
            FOREIGN KEY ([TestRunId]) REFERENCES [dbo].[TestRuns] ([TestRunId]),
        CONSTRAINT [FK_RetestHistory_AspNetUsers_RetestedBy]
            FOREIGN KEY ([RetestedBy]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_RetestHistory_VulnerabilityId] ON [dbo].[RetestHistory] ([VulnerabilityId]);
    PRINT 'Created: RetestHistory';
END
ELSE PRINT 'Exists:  RetestHistory';
GO

-- ============================================================
-- MODULE E: SYSTEM MONITORING
-- Table: AuditLogs
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AuditLogs]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AuditLogs] (
        [AuditLogId]   BIGINT          NOT NULL IDENTITY(1,1),
        [UserId]       NVARCHAR(450)   NOT NULL,
        [Action]       NVARCHAR(100)   NOT NULL,
        [Module]       NVARCHAR(100)   NOT NULL,
        [EntityType]   NVARCHAR(100)   NULL,   -- e.g. 'TargetApplication', 'Vulnerability'
        [EntityId]     NVARCHAR(100)   NULL,   -- ID of the affected record
        [Description]  NVARCHAR(2000)  NULL,
        [OldValues]    NVARCHAR(MAX)   NULL,   -- JSON snapshot before change
        [NewValues]    NVARCHAR(MAX)   NULL,   -- JSON snapshot after change
        [IPAddress]    NVARCHAR(50)    NULL,
        [UserAgent]    NVARCHAR(500)   NULL,
        [Timestamp]    DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        CONSTRAINT [PK_AuditLogs] PRIMARY KEY CLUSTERED ([AuditLogId] ASC),
        CONSTRAINT [FK_AuditLogs_AspNetUsers_UserId]
            FOREIGN KEY ([UserId]) REFERENCES [dbo].[AspNetUsers] ([Id])
    );
    CREATE NONCLUSTERED INDEX [IX_AuditLogs_UserId]    ON [dbo].[AuditLogs] ([UserId]);
    CREATE NONCLUSTERED INDEX [IX_AuditLogs_Timestamp] ON [dbo].[AuditLogs] ([Timestamp] DESC);
    CREATE NONCLUSTERED INDEX [IX_AuditLogs_Module]    ON [dbo].[AuditLogs] ([Module]);
    PRINT 'Created: AuditLogs';
END
ELSE PRINT 'Exists:  AuditLogs';
GO

PRINT '=== Schema creation complete ===';
GO
