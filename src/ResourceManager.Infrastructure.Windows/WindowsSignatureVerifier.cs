using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ResourceManager.Core;

namespace ResourceManager.Infrastructure.Windows;

/// <summary>
/// Authenticode check via WinVerifyTrust (offline: no revocation lookups, so it never blocks on the network).
/// Most Windows files carry no embedded signature; their hash is listed in a signed system catalog instead.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsSignatureVerifier : ISignatureVerifier
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private readonly ConcurrentDictionary<(string Path, DateTime Written), bool?> _cache = new();

    public bool? IsSigned(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        try { return _cache.GetOrAdd((path, File.GetLastWriteTimeUtc(path)), key => Verify(key.Path) switch { false => VerifyCatalog(key.Path) ?? false, var embedded => embedded }); }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    private static bool? Verify(string path)
    {
        var name = Marshal.StringToHGlobalUni(path);
        try { return Verify(1 /* file */, new FileInfo { Size = (uint)Marshal.SizeOf<FileInfo>(), FilePath = name }); }
        finally { Marshal.FreeHGlobal(name); }
    }

    /// <summary>true when a trusted catalog vouches for this exact file; null when no catalog lists it.</summary>
    private static bool? VerifyCatalog(string path)
    {
        if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0)) return null;
        var hash = IntPtr.Zero; var catalog = IntPtr.Zero; var strings = new List<IntPtr>();
        try
        {
            using var file = File.OpenHandle(path, share: FileShare.ReadWrite | FileShare.Delete);
            var size = 0;
            CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, IntPtr.Zero, 0);
            if (size <= 0) return null;
            hash = Marshal.AllocHGlobal(size);
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, hash, 0)) return null;
            catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
            var info = new CatalogPath { Size = (uint)Marshal.SizeOf<CatalogPath>() };
            if (catalog == IntPtr.Zero || !CryptCATCatalogInfoFromContext(catalog, ref info, 0)) return null;
            var bytes = new byte[size];
            Marshal.Copy(hash, bytes, 0, size);
            IntPtr Text(string value) { var text = Marshal.StringToHGlobalUni(value); strings.Add(text); return text; }
            return Verify(2 /* catalog */, new CatalogInfo
            {
                Size = (uint)Marshal.SizeOf<CatalogInfo>(), CatalogFile = Text(info.File), MemberTag = Text(Convert.ToHexString(bytes)),
                MemberFile = Text(path), Hash = hash, HashSize = (uint)size, Admin = admin
            });
        }
        finally
        {
            foreach (var text in strings) Marshal.FreeHGlobal(text);
            if (catalog != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            if (hash != IntPtr.Zero) Marshal.FreeHGlobal(hash);
            CryptCATAdminReleaseContext(admin, 0);
        }
    }

    private static bool? Verify<T>(uint choice, T subject) where T : struct
    {
        var file = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        var data = Marshal.AllocHGlobal(Marshal.SizeOf<TrustData>());
        try
        {
            Marshal.StructureToPtr(subject, file, false);
            var trust = new TrustData
            {
                Size = (uint)Marshal.SizeOf<TrustData>(), UiChoice = 2 /* none */, RevocationChecks = 0,
                UnionChoice = choice, File = file, StateAction = 0, ProviderFlags = 0x00001000 /* cache-only revocation */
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
        finally { Marshal.FreeHGlobal(data); Marshal.FreeHGlobal(file); }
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
    [StructLayout(LayoutKind.Sequential)]
    private struct CatalogInfo
    {
        public uint Size, CatalogVersion;
        public IntPtr CatalogFile, MemberTag, MemberFile, MemberHandle, Hash;
        public uint HashSize;
        public IntPtr CatalogContext, Admin;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogPath { public uint Size; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string File; }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, uint flags);
    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeHandle file, ref int size, IntPtr hash, uint flags);
    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, IntPtr hash, int size, uint flags, IntPtr previous);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr catalog, ref CatalogPath info, uint flags);
    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);
    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern uint WinVerifyTrust(IntPtr window, ref Guid action, IntPtr data);
}
