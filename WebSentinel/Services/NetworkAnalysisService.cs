using System.Diagnostics;
using HtmlAgilityPack;

namespace WebSentinel.Services;

/// <summary>
/// Network analysis service using HttpClient (C#) and HtmlAgilityPack.
/// Sends real HTTP requests to target endpoints and parses HTML responses.
/// Probe execution is restricted to Security Analysts through the state service.
/// </summary>
public class NetworkAnalysisService
{
    private readonly HttpClient _http;
    private readonly WebSentinelStateService _state;
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(15);

    public NetworkAnalysisService(IHttpClientFactory factory, WebSentinelStateService state)
    {
        _http = factory.CreateClient("WebSentinelProbe");
        _http.Timeout = DefaultTimeout;
        _http.DefaultRequestHeaders.Add("User-Agent", "WebSentinel-SecurityProbe/2.0");
        _state = state;
    }

    // ─────────────────────────────────────────────────────────────
    // HTTP Probe
    // ─────────────────────────────────────────────────────────────

    /// <summary>
    /// Sends an HTTP request to the given URL with the specified method.
    /// Returns a ProbeResult describing the response.
    /// </summary>
    public async Task<ProbeResult> ProbeAsync(string url, string method = "GET", string? body = null)
    {
        _state.EnsureTestingMutationAllowed("Network probing");

        var sw = Stopwatch.StartNew();
        var result = new ProbeResult { Url = url, Method = method.ToUpperInvariant() };

        try
        {
            var request = new HttpRequestMessage(new HttpMethod(method.ToUpperInvariant()), url);
            if (!string.IsNullOrWhiteSpace(body))
                request.Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");

            var response = await _http.SendAsync(request);
            sw.Stop();

            result.StatusCode   = (int)response.StatusCode;
            result.StatusText   = response.ReasonPhrase ?? response.StatusCode.ToString();
            result.ResponseMs   = (int)sw.ElapsedMilliseconds;
            result.IsSuccess    = response.IsSuccessStatusCode;
            result.Headers      = response.Headers.ToDictionary(h => h.Key, h => string.Join(", ", h.Value));

            var rawBody = await response.Content.ReadAsStringAsync();
            result.RawBody    = rawBody.Length > 8000 ? rawBody[..8000] + "\n... [truncated]" : rawBody;
            result.BodyLength = rawBody.Length;

            // Parse HTML links if content-type is text/html
            var ct = response.Content.Headers.ContentType?.MediaType ?? "";
            if (ct.Contains("html", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(rawBody))
                result.ParsedLinks = ExtractLinks(rawBody, url);
        }
        catch (TaskCanceledException)
        {
            result.Error = $"Request timed out after {DefaultTimeout.TotalSeconds}s.";
        }
        catch (HttpRequestException ex)
        {
            result.Error = $"HTTP error: {ex.Message}";
        }
        catch (Exception ex)
        {
            result.Error = $"Unexpected error: {ex.Message}";
        }

        return result;
    }

    // ─────────────────────────────────────────────────────────────
    // HtmlAgilityPack — Link Extraction
    // ─────────────────────────────────────────────────────────────

    /// <summary>
    /// Uses HtmlAgilityPack to extract all anchor href values from an HTML string.
    /// </summary>
    public List<string> ExtractLinks(string html, string baseUrl = "")
    {
        var doc = new HtmlDocument();
        doc.LoadHtml(html);

        var anchors = doc.DocumentNode.SelectNodes("//a[@href]");
        if (anchors == null) return [];

        var links = new List<string>();
        foreach (var node in anchors)
        {
            var href = node.GetAttributeValue("href", "").Trim();
            if (string.IsNullOrEmpty(href) || href.StartsWith('#') || href.StartsWith("javascript:"))
                continue;

            if (!href.StartsWith("http", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(baseUrl))
            {
                // Resolve relative URL
                if (Uri.TryCreate(new Uri(baseUrl), href, out var abs))
                    href = abs.ToString();
            }

            if (!links.Contains(href))
                links.Add(href);
        }
        return links;
    }

    /// <summary>
    /// Uses HtmlAgilityPack to extract form action URLs and input names from HTML.
    /// </summary>
    public List<FormInfo> ExtractForms(string html)
    {
        var doc = new HtmlDocument();
        doc.LoadHtml(html);

        var forms = doc.DocumentNode.SelectNodes("//form");
        if (forms == null) return [];

        return forms.Select(f => new FormInfo
        {
            Action = f.GetAttributeValue("action", ""),
            Method = f.GetAttributeValue("method", "GET").ToUpperInvariant(),
            Inputs = f.SelectNodes(".//input[@name]")?
                       .Select(i => i.GetAttributeValue("name", ""))
                       .Where(n => !string.IsNullOrEmpty(n))
                       .ToList() ?? []
        }).ToList();
    }
}

// ─────────────────────────────────────────────────────────────
// Result Models
// ─────────────────────────────────────────────────────────────

public class ProbeResult
{
    public string Url         { get; set; } = "";
    public string Method      { get; set; } = "GET";
    public int    StatusCode  { get; set; }
    public string StatusText  { get; set; } = "";
    public int    ResponseMs  { get; set; }
    public bool   IsSuccess   { get; set; }
    public int    BodyLength  { get; set; }
    public string RawBody     { get; set; } = "";
    public string? Error      { get; set; }
    public Dictionary<string, string> Headers { get; set; } = [];
    public List<string> ParsedLinks           { get; set; } = [];
}

public class FormInfo
{
    public string Action { get; set; } = "";
    public string Method { get; set; } = "GET";
    public List<string> Inputs { get; set; } = [];
}
