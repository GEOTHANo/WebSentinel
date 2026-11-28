namespace WebSentinel.Data;

public sealed class MonitoringOverview
{
    public int TotalUsers { get; set; }
    public int ActiveUsers { get; set; }
    public int PendingUsers { get; set; }
    public int TotalApplications { get; set; }
    public int ActiveApplications { get; set; }
    public int TotalSessions { get; set; }
    public int SessionsLast30Days { get; set; }
    public int TotalVulnerabilities { get; set; }
    public int CriticalHighVulnerabilities { get; set; }
    public int OtherSeverityCount { get; set; }
    public int CompletedRemediations { get; set; }
    public int TotalRemediations { get; set; }
    public double RemediationCompletionPercent { get; set; }
    public int ScansLast30Days { get; set; }
    public int AuditEventsLast30Days { get; set; }
    public DateTime GeneratedAt { get; set; } = DateTime.UtcNow;
    public List<SeverityCount> SeverityDistribution { get; set; } = [];
    public List<TestOutcomeCount> TestOutcomes { get; set; } = [];
    public List<TrendSeries> ScanActivity { get; set; } = [];
    public List<TrendSeries> SystemActivity { get; set; } = [];
    public List<ActivityEntry> RecentActivities { get; set; } = [];
}

public sealed class SeverityCount
{
    public string Severity { get; set; } = string.Empty;
    public int Count { get; set; }
    public double Percentage { get; set; }
    public string Color { get; set; } = string.Empty;
}

public sealed class TestOutcomeCount
{
    public string Outcome { get; set; } = string.Empty;
    public int Count { get; set; }
    public double Percentage { get; set; }
    public string Color { get; set; } = string.Empty;
}

public sealed class TrendPoint
{
    public DateTime Date { get; set; }
    public int Value { get; set; }
}

public sealed class TrendSeries
{
    public string Name { get; set; } = string.Empty;
    public string Color { get; set; } = string.Empty;
    public List<TrendPoint> Points { get; set; } = [];
}

public sealed class ActivityEntry
{
    public DateTime Timestamp { get; set; }
    public string User { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Module { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
}

public sealed class ChartSlice
{
    public string Label { get; set; } = string.Empty;
    public int Value { get; set; }
    public double Percentage { get; set; }
    public string Color { get; set; } = string.Empty;
}
