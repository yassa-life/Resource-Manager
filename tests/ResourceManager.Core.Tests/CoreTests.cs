using ResourceManager.Core;
using Xunit;

namespace ResourceManager.Core.Tests;

public class CoreTests
{
    [Theory]
    [InlineData(0, "0.0 B")]
    [InlineData(1024, "1.0 KB")]
    [InlineData(1073741824, "1.0 GB")]
    public void ByteSizeFormatsValues(long value, string expected) => Assert.Equal(expected, ByteSize.Format(value));

    [Fact]
    public async Task ThreatAnalyzerExplainsWritableUnsignedProcess()
    {
        var process = new ProcessSnapshot(new(42, DateTimeOffset.Now), "sample", @"C:\Users\Public\sample.exe", null,
            null, 2, 1024, 1024, 1, 1, null, "x64", null, false, DateTimeOffset.Now);
        var result = await new LocalThreatAnalyzer().AnalyzeAsync(process, []);
        Assert.True(result.Score >= 40);
        Assert.Contains(result.Evidence, e => e.Title.Contains("writable", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void CatalogDisclosesChangesForEveryComponent()
    {
        Assert.All(ComponentCatalog.CreateDefault(), component =>
        {
            Assert.NotEmpty(component.Capabilities);
            Assert.NotEmpty(component.SystemChanges);
            Assert.False(string.IsNullOrWhiteSpace(component.Publisher));
        });
    }

    [Fact]
    public void PortOwnershipReturnsEveryServiceSharingTheOwningProcess()
    {
        var flow = new NetworkFlow("TCP", "127.0.0.1", 8080, "0.0.0.0", 0, "Listen", 42, "svchost", DateTimeOffset.Now);
        ServiceRecord[] services =
        [
            new("unrelated", "Unrelated", "Running", 7, "Auto"),
            new("second", "Zulu Service", "Running", 42, "Auto"),
            new("first", "Alpha Service", "Running", 42, "Manual")
        ];

        var candidates = ServicePortOwnership.FindCandidates(flow, services);

        Assert.Equal(["first", "second"], candidates.Select(service => service.Name));
    }

    [Fact]
    public void CsvExportNeutralisesSpreadsheetFormulas()
    {
        var csv = SnapshotExport.Csv(new("t", ["name"], [["=cmd|' /c calc'!A1"], ["a\"b"]]));
        Assert.Contains("\"'=cmd", csv);
        Assert.Contains("\"a\"\"b\"", csv);
    }

    private static ProcessSnapshot Proc(double cpu) => new(new(1, DateTimeOffset.UnixEpoch), "busy", null, null, null, cpu, 0, 0, 1, 1, null, null, null, null, DateTimeOffset.Now);

    [Fact]
    public void SustainedCpuAlertFiresOncePerStreak()
    {
        var rules = new AlertEvaluator(90, 3);
        var counts = Enumerable.Range(0, 5).Select(_ => rules.EvaluateProcesses([Proc(95)], DateTimeOffset.Now).Count).ToArray();
        Assert.Equal([0, 0, 1, 0, 0], counts);
        rules.EvaluateProcesses([Proc(10)], DateTimeOffset.Now); // streak resets
        Assert.Equal(0, rules.EvaluateProcesses([Proc(95)], DateTimeOffset.Now).Count);
    }

    [Fact]
    public void NewListenerAlertsButBaselineDoesNot()
    {
        NetworkFlow Listen(int port) => new("TCP", "0.0.0.0", port, "*", 0, "Listen", 9, "srv", DateTimeOffset.Now);
        var rules = new AlertEvaluator();
        Assert.Empty(rules.EvaluateListeners([Listen(80)], DateTimeOffset.Now));
        Assert.Empty(rules.EvaluateListeners([Listen(80)], DateTimeOffset.Now));
        var alert = Assert.Single(rules.EvaluateListeners([Listen(80), Listen(4444)], DateTimeOffset.Now));
        Assert.Contains("4444", alert.Detail);
    }

    [Fact]
    public void RateTrackerSumsConnectionsPerProcessAndSkipsNewOrResetConnections()
    {
        var tracker = new NetworkRateTracker();
        var t0 = DateTimeOffset.Now;
        Assert.Empty(tracker.Update([new("a", 7, "app", 1000, 0)], t0)); // no baseline yet
        var rates = tracker.Update([new("a", 7, "app", 3000, 500), new("b", 7, "app", 9999, 9999), new("c", 8, "other", 1, 1)], t0.AddSeconds(2));
        var app = Assert.Single(rates);
        Assert.Equal((1000d, 250d), (app.BytesInPerSecond, app.BytesOutPerSecond));
        Assert.Empty(tracker.Update([new("a", 7, "app", 10, 10)], t0.AddSeconds(4))); // counter went backwards
    }

    private static ProcessSnapshot Proc(int pid, int? parent, string name, int startSecond) =>
        new(new(pid, new DateTimeOffset(2026, 1, 1, 0, 0, startSecond, TimeSpan.Zero)), name, null, null, parent, 0, 0, 0, 0, 0, null, null, null, null, DateTimeOffset.Now);

    [Fact]
    public void ProcessTreeNestsChildrenAndIgnoresReusedParentPid()
    {
        var rows = ProcessTree.Flatten([Proc(1, null, "root", 0), Proc(2, 1, "child", 1), Proc(3, 2, "grandchild", 2),
            Proc(4, 3, "reused", 1), // claims parent 3, but 3 started after it, so the PID was reused
            Proc(5, 5, "self", 0)]);
        Assert.Equal(5, rows.Count);
        Assert.Equal(0, rows.Single(r => r.Process.Name == "reused").Depth);
        Assert.Equal(0, rows.Single(r => r.Process.Name == "self").Depth);
        Assert.Equal(2, rows.Single(r => r.Process.Name == "grandchild").Depth);
    }

    [Fact]
    public void PersistenceRulesFlagHiddenScriptRunningFromTemp()
    {
        var entry = new PersistenceEntry(PersistenceSource.RunKey, "x", "HKCU", @"powershell -w hidden -enc AAAA", @"C:\Users\a\AppData\Local\Temp\x.ps1");
        var item = PersistenceRules.Assess(entry, false, true);
        Assert.True(item.Severity >= RiskSeverity.High, item.Score.ToString());
    }

    [Fact]
    public void PersistenceRulesTrustSignedProgramFiles()
    {
        var entry = new PersistenceEntry(PersistenceSource.AutoService, "svc", "HKLM", @"""C:\Program Files\App\app.exe"" -k net", @"C:\Program Files\App\app.exe");
        Assert.Equal(RiskSeverity.Informational, PersistenceRules.Assess(entry, true, true).Severity);
    }

    [Fact]
    public void ExtractImageHandlesQuotesAndSpaces()
    {
        Assert.Equal(@"C:\Program Files\a b\x.exe", PersistenceRules.ExtractImage(@"""C:\Program Files\a b\x.exe"" /s"));
        Assert.Equal(@"C:\nowhere\y.exe", PersistenceRules.ExtractImage(@"C:\nowhere\y.exe -k z"));
        Assert.Null(PersistenceRules.ExtractImage("  "));
    }
}
