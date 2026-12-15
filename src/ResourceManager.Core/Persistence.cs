namespace ResourceManager.Core;

public enum PersistenceSource { RunKey, StartupFolder, ScheduledTask, AutoService, ImageHijack }

/// <summary>One thing Windows will start without the user asking.</summary>
public sealed record PersistenceEntry(PersistenceSource Source, string Name, string Location, string Command, string? ImagePath);

public sealed record PersistenceItem(
    PersistenceEntry Entry,
    bool? IsSigned,
    int Score,
    RiskSeverity Severity,
    IReadOnlyList<string> Reasons,
    bool IsNew = false)
{
    public string Key => $"{Entry.Source}|{Entry.Location}|{Entry.Name}|{Entry.Command}";
    public string Explanation => Reasons.Count == 0 ? "Nothing unusual found in the available evidence." : string.Join(" ", Reasons);
    public string NewText => IsNew ? "new" : "";
}

public interface IPersistenceScanner
{
    ValueTask<IReadOnlyList<PersistenceEntry>> ScanAsync(CancellationToken cancellationToken = default);
}

/// <summary>Files held open by processes under a folder. Slow, so it is only run on request.</summary>
public interface IOpenFileScanner
{
    string LastCoverage { get; }
    ValueTask<IReadOnlyList<FolderRelationship>> ScanAsync(string folderPath, CancellationToken cancellationToken = default);
}

public static class PersistenceRules
{
    private static readonly string[] WritableMarkers = ["\\temp\\", "\\downloads\\", "\\users\\public\\"];
    private static readonly string[] ProfileMarkers = ["\\appdata\\", "\\programdata\\"];
    private static readonly string[] ScriptHosts =
        ["powershell", "pwsh", "wscript", "cscript", "mshta", "regsvr32", "bitsadmin", "certutil", "cmd.exe /c", "cmd /c"];
    private static readonly string[] Obfuscation = ["-enc ", "-encodedcommand", "-w hidden", "-windowstyle hidden", "frombase64string"];

    public static PersistenceItem Assess(PersistenceEntry entry, bool? signed, bool imageExists)
    {
        var reasons = new List<string>();
        var score = 10;
        var image = (entry.ImagePath ?? "").ToLowerInvariant();
        var command = entry.Command.ToLowerInvariant();

        if (entry.Source == PersistenceSource.ImageHijack)
        { score += 40; reasons.Add("A debugger is attached to this program, so Windows runs another file whenever it starts."); }
        if (entry.ImagePath is not null && !imageExists)
        { score += 25; reasons.Add("It points at a file that does not exist, which can be left over or planted."); }
        if (WritableMarkers.Any(image.Contains))
        { score += 30; reasons.Add("The file lives in a folder any program can write to (temp, downloads or public)."); }
        else if (ProfileMarkers.Any(image.Contains))
        { score += 12; reasons.Add("The file lives in a user data folder rather than Program Files."); }
        if (ScriptHosts.Any(command.Contains))
        { score += 22; reasons.Add("It starts through a script host or built-in tool often used to run hidden code."); }
        if (Obfuscation.Any(command.Contains))
        { score += 25; reasons.Add("The command hides its window or uses encoded input."); }
        if (signed == false)
        { score += 20; reasons.Add("The file has no trusted publisher signature."); }
        else if (signed == true)
        { score -= 15; reasons.Add("The file has a trusted publisher signature."); }
        if (entry.Source == PersistenceSource.StartupFolder)
            score += 5;

        score = Math.Clamp(score, 0, 100);
        var severity = score switch
        {
            >= 65 => RiskSeverity.High,
            >= 40 => RiskSeverity.Medium,
            >= 20 => RiskSeverity.Low,
            _ => RiskSeverity.Informational
        };
        return new PersistenceItem(entry, signed, score, severity, reasons);
    }

    /// <summary>Finds the executable in a command such as <c>"C:\a b\x.exe" -k y</c>, <c>C:\a b\x.exe /s</c> or <c>system32\x.sys</c>.</summary>
    public static string? ExtractImage(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var text = command.Trim();
        if (text.StartsWith("\\??\\", StringComparison.Ordinal)) text = text[4..];
        if (text.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase))
            text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), text[12..]);
        text = Environment.ExpandEnvironmentVariables(text);

        if (text.StartsWith('"'))
        {
            var close = text.IndexOf('"', 1);
            return close > 1 ? Resolve(text[1..close]) : null;
        }
        // Unquoted: grow the candidate one word at a time until a file exists ("C:\Program Files\x\y.exe /s").
        var words = text.Split(' ');
        var candidate = "";
        for (var i = 0; i < words.Length; i++)
        {
            candidate = i == 0 ? words[0] : candidate + " " + words[i];
            var resolved = Resolve(candidate);
            if (File.Exists(resolved)) return resolved;
        }
        return Resolve(words[0]);
    }

    private static string Resolve(string path)
    {
        if (Path.IsPathRooted(path)) return path;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var inWindows = Path.Combine(windows, path);
        if (File.Exists(inWindows)) return inWindows;
        var inSystem = Path.Combine(Environment.SystemDirectory, path);
        return File.Exists(inSystem) ? inSystem : path;
    }
}
