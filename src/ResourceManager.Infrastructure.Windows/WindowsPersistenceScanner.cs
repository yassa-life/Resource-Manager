using System.Runtime.Versioning;
using System.Xml.Linq;
using Microsoft.Win32;
using ResourceManager.Core;

namespace ResourceManager.Infrastructure.Windows;

/// <summary>Reads the usual auto-start places. Read-only; entries it cannot open are skipped, not guessed.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsPersistenceScanner : IPersistenceScanner
{
    public ValueTask<IReadOnlyList<PersistenceEntry>> ScanAsync(CancellationToken cancellationToken = default)
        => ValueTask.FromResult<IReadOnlyList<PersistenceEntry>>(Scan(cancellationToken));

    private static List<PersistenceEntry> Scan(CancellationToken token)
    {
        var found = new List<PersistenceEntry>();
        ScanRunKeys(found); token.ThrowIfCancellationRequested();
        ScanStartupFolders(found); token.ThrowIfCancellationRequested();
        ScanServices(found, token);
        ScanImageHijacks(found); token.ThrowIfCancellationRequested();
        ScanTasks(found, token);
        return found;
    }

    private static void Add(List<PersistenceEntry> list, PersistenceSource source, string name, string location, string command, string? image = null)
        => list.Add(new(source, name, location, command, image ?? PersistenceRules.ExtractImage(command)));

    private static void ScanRunKeys(List<PersistenceEntry> found)
    {
        (RegistryHive Hive, string Prefix, RegistryView View)[] roots =
        [
            (RegistryHive.CurrentUser, "HKCU", RegistryView.Registry64),
            (RegistryHive.LocalMachine, "HKLM", RegistryView.Registry64),
            (RegistryHive.LocalMachine, "HKLM (32-bit)", RegistryView.Registry32)
        ];
        foreach (var (hive, prefix, view) in roots)
            foreach (var sub in new[] { "Run", "RunOnce" })
            {
                var path = $@"Software\Microsoft\Windows\CurrentVersion\{sub}";
                try
                {
                    using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                    using var key = baseKey.OpenSubKey(path);
                    if (key is null) continue;
                    foreach (var name in key.GetValueNames())
                        if (key.GetValue(name) is string command && command.Length > 0)
                            Add(found, PersistenceSource.RunKey, name, $@"{prefix}\{path}", command);
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
            }
    }

    private static void ScanStartupFolders(List<PersistenceEntry> found)
    {
        foreach (var folder in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
        })
        {
            try
            {
                if (!Directory.Exists(folder)) continue;
                foreach (var file in Directory.EnumerateFiles(folder))
                {
                    if (Path.GetFileName(file).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    // A .lnk target would need COM to resolve, so the shortcut file itself is what gets assessed.
                    Add(found, PersistenceSource.StartupFolder, Path.GetFileName(file), folder, file, file);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static void ScanServices(List<PersistenceEntry> found, CancellationToken token)
    {
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is null) return;
            foreach (var name in services.GetSubKeyNames())
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    using var key = services.OpenSubKey(name);
                    if (key?.GetValue("Start") is not int start || start != 2) continue; // 2 = automatic
                    if (key.GetValue("ImagePath") is not string imagePath || imagePath.Length == 0) continue;
                    // Shared svchost services run a DLL named here, which is the file that matters.
                    string? dll = null;
                    using (var parameters = key.OpenSubKey("Parameters"))
                        if (parameters?.GetValue("ServiceDll") is string serviceDll)
                            dll = PersistenceRules.ExtractImage(serviceDll);
                    Add(found, PersistenceSource.AutoService, key.GetValue("DisplayName") as string is { Length: > 0 } d && !d.StartsWith('@') ? d : name,
                        $@"HKLM\SYSTEM\CurrentControlSet\Services\{name}", imagePath, dll);
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
    }

    private static void ScanImageHijacks(List<PersistenceEntry> found)
    {
        const string path = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(path);
            if (root is null) return;
            foreach (var program in root.GetSubKeyNames())
            {
                using var key = root.OpenSubKey(program);
                if (key?.GetValue("Debugger") is string debugger && debugger.Length > 0)
                    Add(found, PersistenceSource.ImageHijack, program, $@"HKLM\{path}\{program}", debugger);
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { }
    }

    private static void ScanTasks(List<PersistenceEntry> found, CancellationToken token)
    {
        var root = Path.Combine(Environment.SystemDirectory, "Tasks");
        IEnumerable<string> files;
        try { files = Directory.Exists(root) ? Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).ToArray() : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; }

        foreach (var file in files)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var xml = XDocument.Load(file);
                XNamespace ns = xml.Root?.Name.Namespace ?? XNamespace.None;
                var task = xml.Root;
                if (task is null) continue;
                // Only tasks that fire at sign-in or boot are persistence; timed maintenance tasks are noise here.
                var triggers = task.Element(ns + "Triggers");
                if (triggers is null || !triggers.Elements().Any(t => t.Name.LocalName is "LogonTrigger" or "BootTrigger")) continue;
                if (string.Equals((string?)task.Element(ns + "Settings")?.Element(ns + "Enabled"), "false", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (var exec in task.Element(ns + "Actions")?.Elements(ns + "Exec") ?? [])
                {
                    var command = ((string?)exec.Element(ns + "Command") ?? "").Trim();
                    if (command.Length == 0) continue;
                    var arguments = ((string?)exec.Element(ns + "Arguments") ?? "").Trim();
                    var image = PersistenceRules.ExtractImage(command.StartsWith('"') ? command : '"' + command + '"');
                    var relative = Path.GetRelativePath(root, file);
                    Add(found, PersistenceSource.ScheduledTask, relative, @"Task Scheduler\" + relative,
                        arguments.Length == 0 ? command : $"{command} {arguments}", image);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Xml.XmlException) { }
        }
    }
}
