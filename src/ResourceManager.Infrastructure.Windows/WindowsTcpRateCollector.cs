using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using ResourceManager.Core;

namespace ResourceManager.Infrastructure.Windows;

/// <summary>
/// IPv4 TCP payload counters from Windows per-connection EStats. Windows only allows enabling and reading these
/// from an elevated process, so a normal launch reports PermissionLimited instead of inventing numbers.
/// UDP, IPv6 and connections that opened and closed between samples are not counted.
/// </summary>
public sealed class WindowsTcpRateCollector : INetworkRateCollector
{
    private const int MaxConnections = 1000;
    private const int RodSize = 96; // sizeof(TCP_ESTATS_DATA_ROD_v0) on 64-bit Windows
    private readonly Dictionary<int, string> _names = [];
    public CollectorState State { get; private set; } = CollectorState.Active;
    public string StatusMessage { get; private set; } = "waiting for first sample";

    public IReadOnlyList<ConnectionBytes> Capture(CancellationToken cancellationToken = default)
    {
        var results = new List<ConnectionBytes>();
        var size = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref size, true, 2, 5, 0);
        if (size < 4 || size > 64 * 1024 * 1024) return Fail(CollectorState.Failed, "TCP table unavailable");
        size += 4096; // the table can grow between the probe and the read
        var table = Marshal.AllocHGlobal(size);
        var rw = Marshal.AllocHGlobal(1);
        var rod = Marshal.AllocHGlobal(RodSize);
        try
        {
            if (GetExtendedTcpTable(table, ref size, true, 2, 5, 0) != 0) return Fail(CollectorState.Failed, "TCP table unavailable");
            var count = Math.Min(Marshal.ReadInt32(table), MaxConnections);
            var denied = 0;
            for (var i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var row = table + 4 + i * 24; // MIB_TCPROW_OWNER_PID; the first 20 bytes are a MIB_TCPROW
                if (Marshal.ReadInt32(row) != 5) continue; // established only
                Marshal.WriteByte(rw, 1);
                var code = SetPerTcpConnectionEStats(row, 1, rw, 0, 1, 0);
                if (code == 5) { denied++; break; }
                if (code != 0) continue;
                for (var b = 0; b < RodSize; b += 8) Marshal.WriteInt64(rod, b, 0);
                if (GetPerTcpConnectionEStats(row, 1, IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0, rod, 0, RodSize) != 0) continue;
                var pid = Marshal.ReadInt32(row, 20);
                var key = $"{Marshal.ReadInt32(row, 4)}:{Marshal.ReadInt32(row, 8)}>{Marshal.ReadInt32(row, 12)}:{Marshal.ReadInt32(row, 16)}";
                results.Add(new(key, pid, Name(pid), (ulong)Marshal.ReadInt64(rod, 16), (ulong)Marshal.ReadInt64(rod, 0)));
            }
            if (denied > 0) return Fail(CollectorState.PermissionLimited, "needs an administrator launch to read per-connection byte counters");
            State = CollectorState.Active;
            StatusMessage = $"IPv4 TCP payload rates · {results.Count} connections measured";
            return results;
        }
        finally { Marshal.FreeHGlobal(rod); Marshal.FreeHGlobal(rw); Marshal.FreeHGlobal(table); }
    }

    private IReadOnlyList<ConnectionBytes> Fail(CollectorState state, string message)
    { State = state; StatusMessage = message; return []; }

    private string Name(int pid)
    {
        if (_names.TryGetValue(pid, out var name)) return name;
        try { using var p = Process.GetProcessById(pid); name = p.ProcessName; } catch { name = "unavailable"; }
        return _names[pid] = name;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, uint reserved);
    [DllImport("iphlpapi.dll")]
    private static extern uint SetPerTcpConnectionEStats(IntPtr row, int type, IntPtr rw, uint version, uint size, uint offset);
    [DllImport("iphlpapi.dll")]
    private static extern uint GetPerTcpConnectionEStats(IntPtr row, int type, IntPtr rw, uint rwVersion, uint rwSize,
        IntPtr ros, uint rosVersion, uint rosSize, IntPtr rod, uint rodVersion, uint rodSize);
}
