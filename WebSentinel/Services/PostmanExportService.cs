using System.Text;
using System.Text.Json;
using WebSentinel.Data;

namespace WebSentinel.Services;

/// <summary>
/// Generates a Postman Collection v2.1 JSON export from WebSentinel test cases.
/// The exported file can be imported directly into Postman for HTTP request testing.
/// </summary>
public class PostmanExportService
{
    /// <summary>
    /// Builds a Postman Collection 2.1 JSON string from a list of TestCases.
    /// </summary>
    public string GenerateCollection(
        string collectionName,
        IEnumerable<TestCase> testCases,
        IEnumerable<TargetApplication> apps)
    {
        var appMap = apps.ToDictionary(a => a.ApplicationId, a => a);

        var items = testCases.Select(tc =>
        {
            appMap.TryGetValue(tc.ApplicationId, out var app);
            var baseUrl = app?.BaseURL?.TrimEnd('/') ?? "{{baseUrl}}";
            var fullUrl = tc.TargetURL?.StartsWith("http", StringComparison.OrdinalIgnoreCase) == true
                ? tc.TargetURL
                : baseUrl + "/" + tc.TargetURL?.TrimStart('/');

            var urlParsed = ParseUrl(fullUrl ?? baseUrl);

            return new
            {
                name = tc.TestCaseName,
                request = new
                {
                    method  = tc.HTTPMethod ?? "GET",
                    header  = new[]
                    {
                        new { key = "Content-Type",  value = "application/json" },
                        new { key = "Authorization", value = "Bearer {{authToken}}" }
                    },
                    url = urlParsed,
                    description = string.Join("\n",
                        $"Test Case: {tc.TestCaseName}",
                        $"Expected Policy: {tc.ExpectedPermission}",
                        $"Instructions: {tc.TestInstructions ?? "N/A"}")
                },
                response = Array.Empty<object>()
            };
        }).ToList();

        var collection = new
        {
            info = new
            {
                name      = collectionName,
                schema    = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
                _postman_id = Guid.NewGuid().ToString()
            },
            variable = new[]
            {
                new { key = "baseUrl",   value = "https://your-target-app.com", type = "string" },
                new { key = "authToken", value = "",                             type = "string" }
            },
            item = items
        };

        return JsonSerializer.Serialize(collection, new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>
    /// Generates a CSV export of test cases compatible with Postman's data-driven testing format.
    /// </summary>
    public string GenerateCsv(IEnumerable<TestCase> testCases)
    {
        var sb = new StringBuilder();
        sb.AppendLine("TestCaseName,Method,TargetURL,ExpectedPermission,Instructions");
        foreach (var tc in testCases)
        {
            sb.AppendLine(string.Join(",",
                CsvEscape(tc.TestCaseName),
                CsvEscape(tc.HTTPMethod ?? "GET"),
                CsvEscape(tc.TargetURL),
                CsvEscape(tc.ExpectedPermission),
                CsvEscape(tc.TestInstructions)));
        }
        return sb.ToString();
    }

    // ─────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────

    private static object ParseUrl(string fullUrl)
    {
        try
        {
            var uri = new Uri(fullUrl);
            var pathSegments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);

            // Parse query string without System.Web
            var queryList = new List<object>();
            var query = uri.Query.TrimStart('?');
            if (!string.IsNullOrEmpty(query))
            {
                foreach (var pair in query.Split('&'))
                {
                    var idx = pair.IndexOf('=');
                    var key = idx >= 0 ? Uri.UnescapeDataString(pair[..idx]) : Uri.UnescapeDataString(pair);
                    var val = idx >= 0 ? Uri.UnescapeDataString(pair[(idx + 1)..]) : "";
                    queryList.Add(new { key, value = val });
                }
            }

            return new
            {
                raw      = fullUrl,
                protocol = uri.Scheme,
                host     = uri.Host.Split('.'),
                path     = pathSegments,
                query    = queryList
            };
        }
        catch
        {
            return new { raw = fullUrl };
        }
    }

    private static string CsvEscape(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "\"\"";
        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            value = "'" + value;
        }
        value = value.Replace("\"", "\"\"");
        return $"\"{value}\"";
    }
}
