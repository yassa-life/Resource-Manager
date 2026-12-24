using System.Diagnostics;

namespace ResourceManager.Infrastructure.Windows;

internal static class ProcessNames
{
    /// <summary>One system-wide read. Process.GetProcessById per PID repeats that read for every owner.</summary>
    public static Dictionary<int, string> Snapshot()
    {
        var names = new Dictionary<int, string>();
        foreach (var process in Process.GetProcesses())
            using (process)
                try { names[process.Id] = process.ProcessName; } catch (InvalidOperationException) { /* exited */ }
        return names;
    }
}
