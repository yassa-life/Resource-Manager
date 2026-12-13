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
}
