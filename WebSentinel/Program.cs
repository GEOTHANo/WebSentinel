using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using WebSentinel.Components;
using WebSentinel.Data;
using WebSentinel.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

// ============================================================
// ASP.NET Core Data Protection — Persistent Encrypted Key Ring
// ============================================================
var keyRingPath = Path.Combine(builder.Environment.ContentRootPath, "..", "DataProtectionKeys");
var keyRingDir = new DirectoryInfo(keyRingPath);
if (!keyRingDir.Exists) keyRingDir.Create();

builder.Services.AddDataProtection()
    .SetApplicationName("WebSentinel")
    .PersistKeysToFileSystem(keyRingDir);

// ============================================================
// System.Security.Claims + Microsoft.AspNetCore.Authorization
// ============================================================
// Add authorization services and define named policies
builder.Services.AddAuthorization(options =>
{
    // SuperAdmin-only policy — enforced at service level
    options.AddPolicy("SuperAdminOnly", policy =>
        policy.RequireRole("SuperAdmin"));

    // Any authenticated (active) user
    options.AddPolicy("AuthenticatedUser", policy =>
        policy.RequireAuthenticatedUser());

    // Policy requiring the AccountStatus claim to be "Active"
    options.AddPolicy("ActiveAccount", policy =>
        policy.RequireClaim("AccountStatus", "Active"));
});

// Claims service — converts ApplicationUser → ClaimsPrincipal
builder.Services.AddScoped<ClaimsService>();

// ============================================================
// HttpClient Factory — used by NetworkAnalysisService + ZapApiService
// ============================================================
builder.Services.AddHttpClient("WebSentinelProbe", client =>
{
    client.DefaultRequestHeaders.Add("Accept", "text/html,application/json,*/*");
    client.Timeout = TimeSpan.FromSeconds(20);
});

builder.Services.AddHttpClient("ZapClient", client =>
{
    client.DefaultRequestHeaders.Add("Accept", "application/json");
    client.Timeout = TimeSpan.FromSeconds(10);
});

// ============================================================
// Network Analysis Service — HttpClient + HtmlAgilityPack
// ============================================================
builder.Services.AddScoped<NetworkAnalysisService>();

// ============================================================
// OWASP ZAP API Service
// ============================================================
builder.Services.AddScoped<ZapApiService>();

// ============================================================
// Postman Collection Export Service
// ============================================================
builder.Services.AddScoped<PostmanExportService>();

// ============================================================
// Credential Protection (existing)
// ============================================================
builder.Services.AddScoped<ICredentialProtectionService, CredentialProtectionService>();

// ============================================================
// Entity Framework Core — SQL Server
// ============================================================
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
if (!string.IsNullOrEmpty(connectionString))
{
    builder.Services.AddDbContext<ApplicationDbContext>(options =>
        options.UseSqlServer(connectionString));
}

// ============================================================
// WebSentinel State Service (singleton)
// ============================================================
builder.Services.AddScoped<WebSentinelStateService>();
builder.Services.AddScoped<MonitoringAnalyticsService>();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseHttpsRedirection();

app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "DENY";
    headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()";
    headers["Content-Security-Policy"] =
        "default-src 'self'; " +
        "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; " +
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
        "font-src 'self' https://fonts.gstatic.com; " +
        "img-src 'self' data: blob:; " +
        "connect-src 'self'; " +
        "worker-src 'self' blob:; " +
        "base-uri 'self'; object-src 'none'; frame-ancestors 'none'";
    await next();
});

// Authorization middleware (Microsoft.AspNetCore.Authorization)
app.UseAuthorization();

app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();
