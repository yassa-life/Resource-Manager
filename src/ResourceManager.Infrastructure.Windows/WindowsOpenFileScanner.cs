using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;
using ResourceManager.Core;

namespace ResourceManager.Infrastructure.Windows;

/// <summary>
/// Lists files under a folder that other processes hold open, by walking the system handle table and
/// duplicating each file handle into this process. Only processes this user may open are covered.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsOpenFileScanner : IOpenFileScanner
{
    private const int SystemExtendedHandleInformation = 64;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const uint ProcessDupHandle = 0x40;
    private const uint FileTypeDisk = 1;
    // Access masks that synchronous pipes commonly carry; querying one can block forever, so those get a timeout.
    private static readonly HashSet<uint> HangProne = [0x0012019f, 0x001a019f, 0x00120189, 0x00100000];

    public string LastCoverage { get; private set; } = "not run yet";

    public ValueTask<IReadOnlyList<FolderRelationship>> ScanAsync(string folderPath, CancellationToken cancellationToken = default)
        => new(Task.Run(() => Scan(folderPath, cancellationToken), cancellationToken));

    private IReadOnlyList<FolderRelationship> Scan(string folderPath, CancellationToken token)
    {
        var root = Path.GetFullPath(folderPath).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        using var probe = File.OpenHandle(Environment.ProcessPath ?? typeof(WindowsOpenFileScanner).Assembly.Location);
        var entries = ReadHandleTable();
        if (entries.Count == 0) { LastCoverage = "Windows refused to list handles."; return []; }

        var self = Environment.ProcessId;
        var probeValue = (ulong)probe.DangerousGetHandle();
        var fileType = entries.FirstOrDefault(e => e.Pid == self && e.Value == probeValue).TypeIndex;
        if (fileType == 0) { LastCoverage = "Could not identify the file handle type."; return []; }

        var matches = new Dictionary<(int Pid, string Path), bool>();
        var sources = new Dictionary<int, SafeProcessHandle>();
        var timeouts = 0;
        var inspected = new HashSet<int>();
        var denied = new HashSet<int>();
        try
        {
            foreach (var entry in entries)
            {
                token.ThrowIfCancellationRequested();
                if (entry.TypeIndex != fileType || entry.Pid == self || entry.Pid == 0) continue;
                if (denied.Contains(entry.Pid)) continue;
                if (!sources.TryGetValue(entry.Pid, out var source))
                {
                    source = OpenProcess(ProcessDupHandle, false, entry.Pid);
                    if (source.IsInvalid) { denied.Add(entry.Pid); continue; }
                    sources[entry.Pid] = source;
                    inspected.Add(entry.Pid);
                }
                string? path;
                if (HangProne.Contains(entry.Access))
                {
                    if (timeouts >= 10) continue; // each timeout strands a blocked thread, so stop trying
                    var work = Task.Run(() => PathOf(source, entry.Value));
                    if (!work.Wait(150)) { timeouts++; continue; }
                    path = work.Result;
                }
                else path = PathOf(source, entry.Value);

                if (path is not null && path.StartsWith(root, StringComparison.OrdinalIgnoreCase) && !Directory.Exists(path))
                    matches[(entry.Pid, path)] = true;
            }
        }
        finally { foreach (var handle in sources.Values) handle.Dispose(); }

        LastCoverage = $"Checked handles of {inspected.Count} processes; {denied.Count} could not be opened (run as administrator for full coverage)"
            + (timeouts > 0 ? $"; {timeouts} unresponsive handles skipped." : ".");

        var names = new Dictionary<int, (string Name, DateTimeOffset Start)?>();
        var results = new List<FolderRelationship>();
        foreach (var (pid, path) in matches.Keys.OrderBy(k => k.Pid).ThenBy(k => k.Path, StringComparer.OrdinalIgnoreCase))
        {
            if (!names.TryGetValue(pid, out var info))
            {
                try { using var p = Process.GetProcessById(pid); info = (p.ProcessName, new DateTimeOffset(p.StartTime)); }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { info = null; }
                names[pid] = info;
            }
            if (info is { } known)
                results.Add(new(new ProcessIdentity(pid, known.Start), known.Name, path, FolderRelationshipKind.OpenFile, "High"));
        }
        return results;
    }

    private static string? PathOf(SafeProcessHandle source, ulong handleValue)
    {
        if (!DuplicateHandle(source.DangerousGetHandle(), (IntPtr)(long)handleValue, GetCurrentProcess(), out var copy, 0, false, 2 /* same access */))
            return null;
        try
        {
            if (GetFileType(copy) != FileTypeDisk) return null;
            var text = new StringBuilder(1024);
            var length = GetFinalPathNameByHandle(copy, text, (uint)text.Capacity, 0);
            if (length == 0 || length >= text.Capacity) return null;
            var path = text.ToString();
            if (path.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) return @"\\" + path[8..];
            return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
        }
        finally { CloseHandle(copy); }
    }

    private readonly record struct HandleEntry(int Pid, ulong Value, uint Access, ushort TypeIndex);

    [StructLayout(LayoutKind.Sequential)]
    private struct RawHandle
    {
        public IntPtr Object; public UIntPtr Pid; public UIntPtr Value;
        public uint Access; public ushort BackTrace, TypeIndex; public uint Attributes, Reserved;
    }

    private static List<HandleEntry> ReadHandleTable()
    {
        var size = 8 << 20;
        for (var attempt = 0; attempt < 6; attempt++, size *= 2)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                var status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, size, out _);
                if (status == StatusInfoLengthMismatch) continue;
                if (status != 0) return [];
                var count = (long)Marshal.ReadIntPtr(buffer);
                var stride = Marshal.SizeOf<RawHandle>();
                var list = new List<HandleEntry>((int)Math.Min(count, 1 << 20));
                for (long i = 0; i < count && (2 * IntPtr.Size) + ((i + 1) * stride) <= size; i++)
                {
                    var raw = Marshal.PtrToStructure<RawHandle>(buffer + 2 * IntPtr.Size + (int)(i * stride));
                    list.Add(new((int)raw.Pid, raw.Value, raw.Access, raw.TypeIndex));
                }
                return list;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        return [];
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, IntPtr info, int length, out int returned);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr sourceHandle, IntPtr targetProcess, out IntPtr target, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll")]
    private static extern uint GetFileType(IntPtr handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(IntPtr handle, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
