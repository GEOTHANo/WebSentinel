-- ============================================================
-- WebSentinel Database
-- Script 01: ASP.NET Core Identity Tables
-- These are created by EF Core migrations in production.
-- This script documents the structure for reference and
-- creates them manually for direct SQL Server setup.
-- ============================================================
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

USE [db83458];
GO

-- ============================================================
-- ASP.NET Core Identity: AspNetRoles
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AspNetRoles]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AspNetRoles] (
        [Id]               NVARCHAR(450)   NOT NULL,
        [Name]             NVARCHAR(256)   NULL,
        [NormalizedName]   NVARCHAR(256)   NULL,
        [ConcurrencyStamp] NVARCHAR(MAX)   NULL,
        -- Extended columns for WebSentinel
        [Description]      NVARCHAR(500)   NULL,
        CONSTRAINT [PK_AspNetRoles] PRIMARY KEY CLUSTERED ([Id] ASC)
    );
    CREATE UNIQUE NONCLUSTERED INDEX [RoleNameIndex] ON [dbo].[AspNetRoles] ([NormalizedName] ASC)
        WHERE [NormalizedName] IS NOT NULL;
    PRINT 'Created: AspNetRoles';
END
ELSE PRINT 'Exists:  AspNetRoles';
GO

-- ============================================================
-- ASP.NET Core Identity: AspNetUsers
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AspNetUsers]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AspNetUsers] (
        -- Standard Identity columns
        [Id]                   NVARCHAR(450)   NOT NULL,
        [UserName]             NVARCHAR(256)   NULL,
        [NormalizedUserName]   NVARCHAR(256)   NULL,
        [Email]                NVARCHAR(256)   NULL,
        [NormalizedEmail]      NVARCHAR(256)   NULL,
        [EmailConfirmed]       BIT             NOT NULL DEFAULT 0,
        [PasswordHash]         NVARCHAR(MAX)   NULL,
        [SecurityStamp]        NVARCHAR(MAX)   NULL,
        [ConcurrencyStamp]     NVARCHAR(MAX)   NULL,
        [PhoneNumber]          NVARCHAR(MAX)   NULL,
        [PhoneNumberConfirmed] BIT             NOT NULL DEFAULT 0,
        [TwoFactorEnabled]     BIT             NOT NULL DEFAULT 0,
        [LockoutEnd]           DATETIMEOFFSET  NULL,
        [LockoutEnabled]       BIT             NOT NULL DEFAULT 1,
        [AccessFailedCount]    INT             NOT NULL DEFAULT 0,
        -- WebSentinel extended columns
        [FullName]             NVARCHAR(200)   NOT NULL DEFAULT '',
        [Department]           NVARCHAR(200)   NULL,
        [AgencyName]           NVARCHAR(300)   NULL,
        [AccountStatus]        NVARCHAR(20)    NOT NULL DEFAULT 'Active'
                               CONSTRAINT [CK_AspNetUsers_AccountStatus]
                               CHECK ([AccountStatus] IN ('Active','Inactive','Suspended','Pending','Pending Approval','Rejected','Locked','Guest')),
        [CreatedAt]            DATETIME2       NOT NULL DEFAULT GETUTCDATE(),
        [LastLoginAt]          DATETIME2       NULL,
        [CreatedBy]            NVARCHAR(450)   NULL,
        [SecurityQuestionsJson]   NVARCHAR(MAX) NULL,
        [SecurityAnswerHashesJson] NVARCHAR(MAX) NULL,
        CONSTRAINT [PK_AspNetUsers] PRIMARY KEY CLUSTERED ([Id] ASC)
    );
    CREATE UNIQUE NONCLUSTERED INDEX [UserNameIndex]  ON [dbo].[AspNetUsers] ([NormalizedUserName] ASC)
        WHERE [NormalizedUserName] IS NOT NULL;
    CREATE NONCLUSTERED        INDEX [EmailIndex]     ON [dbo].[AspNetUsers] ([NormalizedEmail] ASC);
    PRINT 'Created: AspNetUsers';
END
ELSE PRINT 'Exists:  AspNetUsers';
GO

IF COL_LENGTH(N'[dbo].[AspNetUsers]', N'SecurityQuestionsJson') IS NULL
    ALTER TABLE [dbo].[AspNetUsers] ADD [SecurityQuestionsJson] NVARCHAR(MAX) NULL;
GO

IF COL_LENGTH(N'[dbo].[AspNetUsers]', N'SecurityAnswerHashesJson') IS NULL
    ALTER TABLE [dbo].[AspNetUsers] ADD [SecurityAnswerHashesJson] NVARCHAR(MAX) NULL;
GO

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE [name] = 'CK_AspNetUsers_AccountStatus' AND [parent_object_id] = OBJECT_ID(N'[dbo].[AspNetUsers]'))
    ALTER TABLE [dbo].[AspNetUsers] DROP CONSTRAINT [CK_AspNetUsers_AccountStatus];
GO

ALTER TABLE [dbo].[AspNetUsers] ADD CONSTRAINT [CK_AspNetUsers_AccountStatus]
    CHECK ([AccountStatus] IN ('Active','Inactive','Suspended','Pending','Pending Approval','Rejected','Locked','Guest'));
GO

-- ============================================================
-- ASP.NET Core Identity: AspNetUserRoles
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AspNetUserRoles]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AspNetUserRoles] (
        [UserId] NVARCHAR(450) NOT NULL,
        [RoleId] NVARCHAR(450) NOT NULL,
        CONSTRAINT [PK_AspNetUserRoles] PRIMARY KEY CLUSTERED ([UserId] ASC, [RoleId] ASC),
        CONSTRAINT [FK_AspNetUserRoles_AspNetUsers_UserId]
            FOREIGN KEY ([UserId]) REFERENCES [dbo].[AspNetUsers] ([Id]) ON DELETE CASCADE,
        CONSTRAINT [FK_AspNetUserRoles_AspNetRoles_RoleId]
            FOREIGN KEY ([RoleId]) REFERENCES [dbo].[AspNetRoles] ([Id]) ON DELETE CASCADE
    );
    CREATE NONCLUSTERED INDEX [IX_AspNetUserRoles_RoleId] ON [dbo].[AspNetUserRoles] ([RoleId] ASC);
    PRINT 'Created: AspNetUserRoles';
END
ELSE PRINT 'Exists:  AspNetUserRoles';
GO

-- ============================================================
-- ASP.NET Core Identity: AspNetUserClaims
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AspNetUserClaims]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AspNetUserClaims] (
        [Id]         INT             NOT NULL IDENTITY(1,1),
        [UserId]     NVARCHAR(450)   NOT NULL,
        [ClaimType]  NVARCHAR(MAX)   NULL,
        [ClaimValue] NVARCHAR(MAX)   NULL,
        CONSTRAINT [PK_AspNetUserClaims] PRIMARY KEY CLUSTERED ([Id] ASC),
        CONSTRAINT [FK_AspNetUserClaims_AspNetUsers_UserId]
            FOREIGN KEY ([UserId]) REFERENCES [dbo].[AspNetUsers] ([Id]) ON DELETE CASCADE
    );
    CREATE NONCLUSTERED INDEX [IX_AspNetUserClaims_UserId] ON [dbo].[AspNetUserClaims] ([UserId] ASC);
    PRINT 'Created: AspNetUserClaims';
END
ELSE PRINT 'Exists:  AspNetUserClaims';
GO

-- ============================================================
-- ASP.NET Core Identity: AspNetRoleClaims
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AspNetRoleClaims]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AspNetRoleClaims] (
        [Id]         INT             NOT NULL IDENTITY(1,1),
        [RoleId]     NVARCHAR(450)   NOT NULL,
        [ClaimType]  NVARCHAR(MAX)   NULL,
        [ClaimValue] NVARCHAR(MAX)   NULL,
        CONSTRAINT [PK_AspNetRoleClaims] PRIMARY KEY CLUSTERED ([Id] ASC),
        CONSTRAINT [FK_AspNetRoleClaims_AspNetRoles_RoleId]
            FOREIGN KEY ([RoleId]) REFERENCES [dbo].[AspNetRoles] ([Id]) ON DELETE CASCADE
    );
    CREATE NONCLUSTERED INDEX [IX_AspNetRoleClaims_RoleId] ON [dbo].[AspNetRoleClaims] ([RoleId] ASC);
    PRINT 'Created: AspNetRoleClaims';
END
ELSE PRINT 'Exists:  AspNetRoleClaims';
GO

-- ============================================================
-- ASP.NET Core Identity: AspNetUserLogins
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AspNetUserLogins]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AspNetUserLogins] (
        [LoginProvider]       NVARCHAR(128)   NOT NULL,
        [ProviderKey]         NVARCHAR(128)   NOT NULL,
        [ProviderDisplayName] NVARCHAR(MAX)   NULL,
        [UserId]              NVARCHAR(450)   NOT NULL,
        CONSTRAINT [PK_AspNetUserLogins] PRIMARY KEY CLUSTERED ([LoginProvider] ASC, [ProviderKey] ASC),
        CONSTRAINT [FK_AspNetUserLogins_AspNetUsers_UserId]
            FOREIGN KEY ([UserId]) REFERENCES [dbo].[AspNetUsers] ([Id]) ON DELETE CASCADE
    );
    CREATE NONCLUSTERED INDEX [IX_AspNetUserLogins_UserId] ON [dbo].[AspNetUserLogins] ([UserId] ASC);
    PRINT 'Created: AspNetUserLogins';
END
ELSE PRINT 'Exists:  AspNetUserLogins';
GO

-- ============================================================
-- ASP.NET Core Identity: AspNetUserTokens
-- ============================================================
IF NOT EXISTS (SELECT 1 FROM sys.objects WHERE object_id = OBJECT_ID(N'[dbo].[AspNetUserTokens]') AND type = 'U')
BEGIN
    CREATE TABLE [dbo].[AspNetUserTokens] (
        [UserId]        NVARCHAR(450)   NOT NULL,
        [LoginProvider] NVARCHAR(128)   NOT NULL,
        [Name]          NVARCHAR(128)   NOT NULL,
        [Value]         NVARCHAR(MAX)   NULL,
        CONSTRAINT [PK_AspNetUserTokens] PRIMARY KEY CLUSTERED ([UserId] ASC, [LoginProvider] ASC, [Name] ASC),
        CONSTRAINT [FK_AspNetUserTokens_AspNetUsers_UserId]
            FOREIGN KEY ([UserId]) REFERENCES [dbo].[AspNetUsers] ([Id]) ON DELETE CASCADE
    );
    PRINT 'Created: AspNetUserTokens';
END
ELSE PRINT 'Exists:  AspNetUserTokens';
GO
