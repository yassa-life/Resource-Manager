namespace ResourceManager.Core;

public sealed record Alert(DateTimeOffset At, string Title, string Detail)
{
    public string Text => $"{At:HH:mm:ss}  {Title} · {Detail}";
}

/// <summary>Stateful, UI-free rules: sustained high CPU, and listening ports that appear after the first capture.</summary>
public sealed class AlertEvaluator(double cpuThreshold = 90, int sustainedSamples = 3)
{
    private readonly Dictionary<ProcessIdentity, int> _hot = [];
    private HashSet<(string Proto, string Endpoint, int Pid)>? _listeners;

    public IReadOnlyList<Alert> EvaluateProcesses(IReadOnlyList<ProcessSnapshot> processes, DateTimeOffset now)
    {
        var alerts = new List<Alert>();
        var live = new HashSet<ProcessIdentity>();
        foreach (var p in processes)
        {
            live.Add(p.Identity);
            if (p.CpuPercent < cpuThreshold) { _hot.Remove(p.Identity); continue; }
            var count = _hot.GetValueOrDefault(p.Identity) + 1;
            _hot[p.Identity] = count;
            if (count == sustainedSamples) // fire once per streak
                alerts.Add(new(now, "Sustained high CPU", $"{p.Name} ({p.Pid}) at {p.CpuPercent:N0}% for {count} samples"));
        }
        foreach (var gone in _hot.Keys.Where(k => !live.Contains(k)).ToArray()) _hot.Remove(gone);
        return alerts;
    }

    public IReadOnlyList<Alert> EvaluateListeners(IReadOnlyList<NetworkFlow> flows, DateTimeOffset now)
    {
        var alerts = new List<Alert>();
        var current = flows.Where(f => f.State == "Listen" || f.Protocol == "UDP")
            .Select(f => (f.Protocol, f.LocalEndpoint, f.Pid)).ToHashSet();
        if (_listeners is not null)
            foreach (var l in current.Where(l => !_listeners.Contains(l)))
            {
                var name = flows.First(f => f.Protocol == l.Protocol && f.LocalEndpoint == l.LocalEndpoint && f.Pid == l.Pid).ProcessName;
                alerts.Add(new(now, "New listening port", $"{name} ({l.Pid}) opened {l.Protocol} {l.LocalEndpoint}"));
            }
        _listeners = current; // first capture only establishes the baseline
        return alerts;
    }
}
