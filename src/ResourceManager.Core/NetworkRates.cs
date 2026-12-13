namespace ResourceManager.Core;

/// <summary>Cumulative TCP payload bytes for one connection at one instant.</summary>
public readonly record struct ConnectionBytes(string Key, int Pid, string ProcessName, ulong BytesIn, ulong BytesOut);

public sealed record ProcessNetworkRate(int Pid, string ProcessName, double BytesInPerSecond, double BytesOutPerSecond)
{
    public string InText => ByteSize.Format((long)BytesInPerSecond) + "/s";
    public string OutText => ByteSize.Format((long)BytesOutPerSecond) + "/s";
    public double Total => BytesInPerSecond + BytesOutPerSecond;
}

public interface INetworkRateCollector
{
    CollectorState State { get; }
    string StatusMessage { get; }
    /// <summary>Cumulative bytes per live TCP connection; empty when unavailable (see State).</summary>
    IReadOnlyList<ConnectionBytes> Capture(CancellationToken cancellationToken = default);
}

/// <summary>Turns cumulative per-connection counters into per-process rates between two samples.</summary>
public sealed class NetworkRateTracker
{
    private Dictionary<string, (ulong In, ulong Out)> _previous = [];
    private DateTimeOffset _previousAt;

    public IReadOnlyList<ProcessNetworkRate> Update(IReadOnlyList<ConnectionBytes> samples, DateTimeOffset now)
    {
        var seconds = (now - _previousAt).TotalSeconds;
        var rates = new Dictionary<int, (string Name, double In, double Out)>();
        var current = new Dictionary<string, (ulong, ulong)>(samples.Count);
        foreach (var s in samples)
        {
            current[s.Key] = (s.BytesIn, s.BytesOut);
            // A connection first seen now (or whose counter went backwards) has no baseline; skip rather than invent a rate.
            if (seconds <= 0 || !_previous.TryGetValue(s.Key, out var old) || s.BytesIn < old.In || s.BytesOut < old.Out) continue;
            var r = rates.GetValueOrDefault(s.Pid, (Name: s.ProcessName, In: 0d, Out: 0d));
            rates[s.Pid] = (r.Name, r.In + (s.BytesIn - old.In) / seconds, r.Out + (s.BytesOut - old.Out) / seconds);
        }
        _previous = current;
        _previousAt = now;
        return rates.Select(r => new ProcessNetworkRate(r.Key, r.Value.Name, r.Value.In, r.Value.Out))
            .OrderByDescending(r => r.Total).ToArray();
    }
}
