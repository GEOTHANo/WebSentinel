using System.Text.Json;

namespace WebSentinel.Services;

/// <summary>
/// OWASP ZAP REST API client.
/// Communicates with a locally running ZAP daemon (http://localhost:8080 by default).
/// All calls use HttpClient (C#) to interact with ZAP's JSON API.
/// </summary>
public class ZapApiService
{
    private readonly IHttpClientFactory _factory;
    private readonly WebSentinelStateService _state;

    public string ZapBaseUrl { get; set; } = "http://localhost:8080";
    public string ApiKey     { get; set; } = "";

    public ZapApiService(IHttpClientFactory factory, WebSentinelStateService state)
    {
        _factory = factory;
        _state = state;
    }

    private HttpClient CreateClient()
    {
        var client = _factory.CreateClient("ZapClient");
        client.Timeout = TimeSpan.FromSeconds(10);
        return client;
    }

    // ─────────────────────────────────────────────────────────────
    // Connection Check
    // ─────────────────────────────────────────────────────────────

    /// <summary>
    /// Checks whether a ZAP daemon is running at the configured endpoint.
    /// </summary>
    public async Task<ZapConnectionResult> CheckConnectionAsync()
    {
        _state.EnsureTestingMutationAllowed("ZAP connection checks");

        try
        {
            var client = CreateClient();
            var url    = $"{ZapBaseUrl}/JSON/core/view/version/?apikey={ApiKey}";
            var resp   = await client.GetAsync(url);
            var body   = await resp.Content.ReadAsStringAsync();

            if (resp.IsSuccessStatusCode)
            {
                var doc     = JsonDocument.Parse(body);
                var version = doc.RootElement.TryGetProperty("version", out var v) ? v.GetString() : "Unknown";
                return new ZapConnectionResult { Connected = true, Version = version ?? "Unknown" };
            }
            return new ZapConnectionResult { Connected = false, Error = $"HTTP {(int)resp.StatusCode}: {resp.ReasonPhrase}" };
        }
        catch (Exception ex)
        {
            return new ZapConnectionResult { Connected = false, Error = ex.Message };
        }
    }

    // ─────────────────────────────────────────────────────────────
    // Spider / Crawler
    // ─────────────────────────────────────────────────────────────

    /// <summary>
    /// Starts a ZAP spider scan against the given URL.
    /// Returns the scan ID assigned by ZAP.
    /// </summary>
    public async Task<ZapActionResult> StartSpiderAsync(string targetUrl)
    {
        _state.EnsureTestingMutationAllowed("ZAP spider scans");

        try
        {
            var client = CreateClient();
            var url    = $"{ZapBaseUrl}/JSON/spider/action/scan/?apikey={ApiKey}&url={Uri.EscapeDataString(targetUrl)}&recurse=true";
            var resp   = await client.GetAsync(url);
            var body   = await resp.Content.ReadAsStringAsync();

            var doc = JsonDocument.Parse(body);
            var id  = doc.RootElement.TryGetProperty("scan", out var s) ? s.GetString() : null;
            return new ZapActionResult { Success = resp.IsSuccessStatusCode, ScanId = id, Raw = body };
        }
        catch (Exception ex)
        {
            return new ZapActionResult { Success = false, Error = ex.Message };
        }
    }

    /// <summary>
    /// Gets the spider scan progress (0–100).
    /// </summary>
    public async Task<int> GetSpiderProgressAsync(string scanId)
    {
        _state.EnsureTestingMutationAllowed("ZAP scan progress checks");

        try
        {
            var client = CreateClient();
            var url    = $"{ZapBaseUrl}/JSON/spider/view/status/?apikey={ApiKey}&scanId={scanId}";
            var body   = await (await client.GetAsync(url)).Content.ReadAsStringAsync();
            var doc    = JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("status", out var s) ? int.TryParse(s.GetString(), out var pct) ? pct : 0 : 0;
        }
        catch { return -1; }
    }

    // ─────────────────────────────────────────────────────────────
    // Active Scan
    // ─────────────────────────────────────────────────────────────

    /// <summary>
    /// Starts an active ZAP vulnerability scan against the given URL.
    /// </summary>
    public async Task<ZapActionResult> StartActiveScanAsync(string targetUrl)
    {
        _state.EnsureTestingMutationAllowed("ZAP active scans");

        try
        {
            var client = CreateClient();
            var url    = $"{ZapBaseUrl}/JSON/ascan/action/scan/?apikey={ApiKey}&url={Uri.EscapeDataString(targetUrl)}&recurse=true&inScopeOnly=false";
            var resp   = await client.GetAsync(url);
            var body   = await resp.Content.ReadAsStringAsync();

            var doc = JsonDocument.Parse(body);
            var id  = doc.RootElement.TryGetProperty("scan", out var s) ? s.GetString() : null;
            return new ZapActionResult { Success = resp.IsSuccessStatusCode, ScanId = id, Raw = body };
        }
        catch (Exception ex)
        {
            return new ZapActionResult { Success = false, Error = ex.Message };
        }
    }

    /// <summary>
    /// Gets the active scan progress (0–100).
    /// </summary>
    public async Task<int> GetActiveScanProgressAsync(string scanId)
    {
        _state.EnsureTestingMutationAllowed("ZAP scan progress checks");

        try
        {
            var client = CreateClient();
            var url    = $"{ZapBaseUrl}/JSON/ascan/view/status/?apikey={ApiKey}&scanId={scanId}";
            var body   = await (await client.GetAsync(url)).Content.ReadAsStringAsync();
            var doc    = JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("status", out var s) ? int.TryParse(s.GetString(), out var pct) ? pct : 0 : 0;
        }
        catch { return -1; }
    }

    // ─────────────────────────────────────────────────────────────
    // Alerts / Findings
    // ─────────────────────────────────────────────────────────────

    /// <summary>
    /// Retrieves all ZAP security alerts for a given base URL.
    /// </summary>
    public async Task<List<ZapAlert>> GetAlertsAsync(string baseUrl = "")
    {
        _state.EnsureTestingMutationAllowed("ZAP alert retrieval");

        try
        {
            var client  = CreateClient();
            var urlPart = string.IsNullOrEmpty(baseUrl) ? "" : $"&baseurl={Uri.EscapeDataString(baseUrl)}";
            var url     = $"{ZapBaseUrl}/JSON/alert/view/alerts/?apikey={ApiKey}{urlPart}&start=0&count=100";
            var body    = await (await client.GetAsync(url)).Content.ReadAsStringAsync();

            var doc = JsonDocument.Parse(body);
            if (!doc.RootElement.TryGetProperty("alerts", out var arr)) return [];

            return arr.EnumerateArray().Select(a => new ZapAlert
            {
                AlertId     = a.TryGetProperty("id", out var id) ? id.GetString() ?? "" : "",
                Name        = a.TryGetProperty("alert", out var n) ? n.GetString() ?? "" : "",
                Risk        = a.TryGetProperty("risk", out var r) ? r.GetString() ?? "" : "",
                Confidence  = a.TryGetProperty("confidence", out var c) ? c.GetString() ?? "" : "",
                Url         = a.TryGetProperty("url", out var u) ? u.GetString() ?? "" : "",
                Description = a.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "",
                Solution    = a.TryGetProperty("solution", out var s) ? s.GetString() ?? "" : "",
                CweId       = a.TryGetProperty("cweid", out var cwe) ? cwe.GetString() ?? "" : "",
                WascId      = a.TryGetProperty("wascid", out var wasc) ? wasc.GetString() ?? "" : ""
            }).ToList();
        }
        catch { return []; }
    }

    /// <summary>
    /// Clears all alerts from ZAP.
    /// </summary>
    public async Task<bool> ClearAlertsAsync()
    {
        _state.EnsureTestingMutationAllowed("ZAP alert clearing");

        try
        {
            var client = CreateClient();
            var url    = $"{ZapBaseUrl}/JSON/alert/action/deleteAllAlerts/?apikey={ApiKey}";
            var resp   = await client.GetAsync(url);
            return resp.IsSuccessStatusCode;
        }
        catch { return false; }
    }
}

// ─────────────────────────────────────────────────────────────
// ZAP Result Models
// ─────────────────────────────────────────────────────────────

public class ZapConnectionResult
{
    public bool    Connected { get; set; }
    public string  Version   { get; set; } = "";
    public string? Error     { get; set; }
}

public class ZapActionResult
{
    public bool    Success { get; set; }
    public string? ScanId  { get; set; }
    public string? Error   { get; set; }
    public string  Raw     { get; set; } = "";
}

public class ZapAlert
{
    public string AlertId     { get; set; } = "";
    public string Name        { get; set; } = "";
    public string Risk        { get; set; } = "";
    public string Confidence  { get; set; } = "";
    public string Url         { get; set; } = "";
    public string Description { get; set; } = "";
    public string Solution    { get; set; } = "";
    public string CweId       { get; set; } = "";
    public string WascId      { get; set; } = "";
}
