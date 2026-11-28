namespace WebSentinel.Services;

using WebSentinel.Data;

public class MonitoringAnalyticsService
{
    private readonly WebSentinelStateService _state;

    public MonitoringAnalyticsService(WebSentinelStateService state)
    {
        _state = state;
    }

    public MonitoringOverview GetOverview()
    {
        if (!_state.CanViewAllPlatformData)
            throw new UnauthorizedAccessException("Platform monitoring is restricted to SuperAdmin.");

        var generatedAt = DateTime.UtcNow;
        var windowStart = generatedAt.Date.AddDays(-29);
        var windowEnd = generatedAt.Date;

        var sessions = _state.TestRuns;
        var vulnerabilities = _state.Vulnerabilities;
        var remediations = _state.RemediationActions;
        var auditLogs = _state.AuditLogs;

        var severityNames = new[] { "Critical", "High", "Medium", "Low" };
        var severityColors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Critical"] = "var(--ws-critical)",
            ["High"] = "var(--ws-high)",
            ["Medium"] = "var(--ws-medium)",
            ["Low"] = "var(--ws-low)"
        };

        var severityCounts = severityNames
            .Select(name => vulnerabilities.Count(v => string.Equals(v.Severity, name, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        var severityTotal = Math.Max(1, severityCounts.Sum());
        var severityDistribution = severityNames
            .Select((name, index) => new SeverityCount
            {
                Severity = name,
                Count = severityCounts[index],
                Percentage = Math.Round(severityCounts[index] * 100.0 / severityTotal, 1),
                Color = severityColors[name]
            })
            .ToList();

        var passed = sessions.Sum(s => s.PassedTests);
        var failed = sessions.Sum(s => s.FailedTests);
        var skipped = sessions.Sum(s => s.SkippedTests);
        var outcomeTotal = Math.Max(1, passed + failed + skipped);
        var testOutcomes = new List<TestOutcomeCount>
        {
            new() { Outcome = "Passed", Count = passed, Percentage = Math.Round(passed * 100.0 / outcomeTotal, 1), Color = "var(--ws-resolved)" },
            new() { Outcome = "Failed", Count = failed, Percentage = Math.Round(failed * 100.0 / outcomeTotal, 1), Color = "var(--ws-critical)" },
            new() { Outcome = "Skipped", Count = skipped, Percentage = Math.Round(skipped * 100.0 / outcomeTotal, 1), Color = "var(--ws-text-muted)" }
        };

        var completedRemediations = remediations.Count(r => r.RemediationStatus == "Completed");
        var remediationPercent = remediations.Count == 0
            ? 0
            : Math.Round(completedRemediations * 100.0 / remediations.Count, 1);

        var sessionDates = sessions.Where(s => s.StartTime >= windowStart && s.StartTime <= windowEnd).Select(s => s.StartTime);
        var scanAuditDates = auditLogs
            .Where(l => l.Action is "StartTestRun" or "CompleteTestRun" && l.Timestamp >= windowStart && l.Timestamp <= windowEnd)
            .Select(l => l.Timestamp);
        var activityDates = auditLogs
            .Where(l => l.Timestamp >= windowStart && l.Timestamp <= windowEnd)
            .Select(l => l.Timestamp);

        return new MonitoringOverview
        {
            TotalUsers = _state.Users.Count,
            ActiveUsers = _state.Users.Count(u => u.AccountStatus == "Active"),
            PendingUsers = _state.Users.Count(u => u.AccountStatus == "Pending Approval" || u.AccountStatus == "Pending"),
            TotalApplications = _state.TargetApplications.Count,
            ActiveApplications = _state.TargetApplications.Count(a => a.Status == "Active"),
            TotalSessions = sessions.Count,
            SessionsLast30Days = sessions.Count(s => s.StartTime >= windowStart && s.StartTime <= windowEnd),
            TotalVulnerabilities = vulnerabilities.Count,
            CriticalHighVulnerabilities = vulnerabilities.Count(v => v.Severity is "Critical" or "High"),
            OtherSeverityCount = vulnerabilities.Count(v => !severityNames.Contains(v.Severity, StringComparer.OrdinalIgnoreCase)),
            CompletedRemediations = completedRemediations,
            TotalRemediations = remediations.Count,
            RemediationCompletionPercent = remediationPercent,
            ScansLast30Days = sessions.Count(s => s.StartTime >= windowStart && s.StartTime <= windowEnd),
            AuditEventsLast30Days = auditLogs.Count(l => l.Timestamp >= windowStart && l.Timestamp <= windowEnd),
            GeneratedAt = generatedAt,
            SeverityDistribution = severityDistribution,
            TestOutcomes = testOutcomes,
            ScanActivity =
            [
                new TrendSeries
                {
                    Name = "Sessions",
                    Color = "var(--ws-accent)",
                    Points = BuildDailySeries(sessionDates, windowStart, windowEnd)
                },
                new TrendSeries
                {
                    Name = "Scan Events",
                    Color = "var(--ws-high)",
                    Points = BuildDailySeries(scanAuditDates, windowStart, windowEnd)
                }
            ],
            SystemActivity =
            [
                new TrendSeries
                {
                    Name = "Audit Events",
                    Color = "var(--ws-accent)",
                    Points = BuildDailySeries(activityDates, windowStart, windowEnd)
                }
            ],
            RecentActivities = auditLogs
                .OrderByDescending(l => l.Timestamp)
                .Take(8)
                .Select(l => new ActivityEntry
                {
                    Timestamp = l.Timestamp,
                    User = ResolveUser(l.UserId, l.UserName),
                    Action = l.Action,
                    Module = l.Module,
                    Description = l.Description ?? string.Empty
                })
                .ToList()
        };
    }

    private string ResolveUser(string? userId, string? userName)
    {
        if (!string.IsNullOrWhiteSpace(userName)) return userName;

        var user = _state.Users.FirstOrDefault(u => u.Id == userId);
        if (user != null) return user.FullName;

        return string.IsNullOrWhiteSpace(userId) ? "System" : userId;
    }

    private static List<TrendPoint> BuildDailySeries(IEnumerable<DateTime> dates, DateTime start, DateTime end)
    {
        var counts = dates
            .Where(date => date.Date >= start && date.Date <= end)
            .GroupBy(date => date.Date)
            .ToDictionary(group => group.Key, group => group.Count());

        var points = new List<TrendPoint>();
        for (var day = start; day <= end; day = day.AddDays(1))
        {
            points.Add(new TrendPoint
            {
                Date = day,
                Value = counts.GetValueOrDefault(day)
            });
        }

        return points;
    }
}
