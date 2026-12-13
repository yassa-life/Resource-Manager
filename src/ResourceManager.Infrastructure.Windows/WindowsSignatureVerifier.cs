using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ResourceManager.Core;

namespace ResourceManager.Infrastructure.Windows;

/// <summary>Authenticode check via WinVerifyTrust (offline: no revocation lookups, so it never blocks on the network).</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsSignatureVerifier : ISignatureVerifier
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private readonly ConcurrentDictionary<(string Path, DateTime Written), bool?> _cache = new();

    public bool? IsSigned(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        try { return _cache.GetOrAdd((path, File.GetLastWriteTimeUtc(path)), key => Verify(key.Path)); }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    private static bool? Verify(string path)
    {
        var file = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfo>());
        var data = Marshal.AllocHGlobal(Marshal.SizeOf<TrustData>());
        var name = Marshal.StringToHGlobalUni(path);
        try
        {
            Marshal.StructureToPtr(new FileInfo { Size = (uint)Marshal.SizeOf<FileInfo>(), FilePath = name }, file, false);
            var trust = new TrustData
            {
                Size = (uint)Marshal.SizeOf<TrustData>(), UiChoice = 2 /* none */, RevocationChecks = 0,
                UnionChoice = 1 /* file */, File = file, StateAction = 0, ProviderFlags = 0x00001000 /* cache-only revocation */
            };
            Marshal.StructureToPtr(trust, data, false);
            var action = GenericVerifyV2;
            var result = WinVerifyTrust(new IntPtr(-1), ref action, data);
            return result switch
            {
                0 => true,
                0x800B0100 => false,            // TRUST_E_NOSIGNATURE
                0x800B0004 or 0x800B0003 or 0x80096010 or 0x800B0101 or 0x800B0109 => false, // present but not trusted/valid
                _ => null                       // could not be determined
            };
        }
        finally { Marshal.FreeHGlobal(name); Marshal.FreeHGlobal(data); Marshal.FreeHGlobal(file); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfo { public uint Size; public IntPtr FilePath; public IntPtr FileHandle; public IntPtr KnownSubject; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size; public IntPtr PolicyCallbackData, SipClientData;
        public uint UiChoice, RevocationChecks, UnionChoice;
        public IntPtr File;
        public uint StateAction; public IntPtr StateData; public IntPtr UrlReference;
        public uint ProviderFlags, UiContext;
    }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern uint WinVerifyTrust(IntPtr window, ref Guid action, IntPtr data);
}
