using System.Diagnostics;
using ResourceManager.Core;

namespace ResourceManager.Infrastructure.Windows;

public sealed class WindowsProcessCollector : IProcessCollector
{
    private readonly Dictionary<ProcessIdentity, (TimeSpan Cpu, DateTimeOffset At)> _previous = [];
    private readonly Dictionary<ProcessIdentity, (string? Path, string? Architecture, int Threads, DateTimeOffset ThreadsAt, int? ParentPid, string? CommandLine)> _metadata = [];
    public CollectorState State { get; private set; } = CollectorState.Active;

    public ValueTask<IReadOnlyList<ProcessSnapshot>> CaptureAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.Now;
        var results = new List<ProcessSnapshot>();
        foreach (var process in Process.GetProcesses())
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var start = new DateTimeOffset(process.StartTime);
                var identity = new ProcessIdentity(process.Id, start);
                var totalCpu = process.TotalProcessorTime;
                var cpu = 0d;
                if (_previous.TryGetValue(identity, out var previous))
                {
                    var elapsed = (now - previous.At).TotalMilliseconds * Environment.ProcessorCount;
                    if (elapsed > 0) cpu = Math.Clamp((totalCpu - previous.Cpu).TotalMilliseconds * 100 / elapsed, 0, 100);
                }
                _previous[identity] = (totalCpu, now);

                if (!_metadata.TryGetValue(identity, out var metadata))
                {
                    string? path = null;
                    string? architecture = null;
                    var threads = 0;
                    try { path = process.MainModule?.FileName; } catch { }
                    try { architecture = Environment.Is64BitOperatingSystem && IsWow64Process(process.Handle, out var wow64) && wow64 ? "x86" : "x64"; } catch { }
                    try { threads = process.Threads.Count; } catch { }
                    var (parent, commandLine) = QueryParentAndCommandLine(process.Id);
                    metadata = (path, architecture, threads, now, parent, commandLine);
                }
                else if (now - metadata.ThreadsAt >= TimeSpan.FromSeconds(30))
                {
                    try { metadata.Threads = process.Threads.Count; } catch { }
                    metadata.ThreadsAt = now;
                }
                _metadata[identity] = metadata;

                results.Add(new ProcessSnapshot(identity, process.ProcessName, metadata.Path, metadata.CommandLine, metadata.ParentPid, cpu,
                    process.WorkingSet64, process.PrivateMemorySize64, metadata.Threads, process.HandleCount,
                    null, metadata.Architecture, null, null, now));
            }
            catch { /* The process exited or is protected between enumeration and inspection. */ }
            finally { process.Dispose(); }
        }

        var current = results.Select(x => x.Identity).ToHashSet();
        foreach (var stale in _previous.Keys.Where(k => !current.Contains(k)).ToArray()) _previous.Remove(stale);
        foreach (var stale in _metadata.Keys.Where(k => !current.Contains(k)).ToArray()) _metadata.Remove(stale);
        return ValueTask.FromResult<IReadOnlyList<ProcessSnapshot>>(results.OrderByDescending(p => p.CpuPercent).ToArray());
    }

    // Read once per process: both values are fixed for its lifetime. Works without admin for the user's own processes.
    private static (int? Parent, string? CommandLine) QueryParentAndCommandLine(int pid)
    {
        var handle = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (handle == IntPtr.Zero) return (null, null);
        try
        {
            int? parent = null;
            var basic = new IntPtr[6];
            var size = IntPtr.Size * 6;
            var buffer = System.Runtime.InteropServices.Marshal.AllocHGlobal(size);
            try
            {
                if (NtQueryInformationProcess(handle, 0, buffer, size, out _) == 0)
                {
                    System.Runtime.InteropServices.Marshal.Copy(buffer, basic, 0, 6);
                    parent = (int)basic[5];
                }
            }
            finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(buffer); }
            return (parent, QueryCommandLine(handle));
        }
        finally { CloseHandle(handle); }
    }

    private static string? QueryCommandLine(IntPtr handle)
    {
        const int ProcessCommandLineInformation = 60;
        NtQueryInformationProcess(handle, ProcessCommandLineInformation, IntPtr.Zero, 0, out var needed);
        if (needed is <= 0 or > 1 << 20) return null;
        var buffer = System.Runtime.InteropServices.Marshal.AllocHGlobal(needed);
        try
        {
            if (NtQueryInformationProcess(handle, ProcessCommandLineInformation, buffer, needed, out _) != 0) return null;
            // UNICODE_STRING: ushort Length, ushort MaximumLength, pointer Buffer (8-byte aligned on x64).
            var length = System.Runtime.InteropServices.Marshal.ReadInt16(buffer);
            var text = System.Runtime.InteropServices.Marshal.ReadIntPtr(buffer, IntPtr.Size);
            return length == 0 || text == IntPtr.Zero ? null : System.Runtime.InteropServices.Marshal.PtrToStringUni(text, length / 2);
        }
        finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(buffer); }
    }

    [System.Runtime.InteropServices.DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int infoClass, IntPtr info, int length, out int returned);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process(IntPtr process, out bool wow64Process);
}
