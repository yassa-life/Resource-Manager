using ResourceManager.Core;

namespace ResourceManager.Infrastructure.Windows;

public sealed class WindowsDiskScanner : IDiskScanner
{
    public async IAsyncEnumerable<DiskEntry> ScanAsync(string rootPath,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var seen = 0;
        var pending = new Stack<string>();
        pending.Push(Path.GetFullPath(rootPath));
        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var directory = pending.Pop();
            FileSystemInfo[]? entries = null;
            var accessDenied = false;
            // The directory listing already carries size, dates and attributes, so files need no further reads.
            try { entries = new DirectoryInfo(directory).GetFileSystemInfos(); }
            catch (UnauthorizedAccessException) { accessDenied = true; }
            catch (IOException) { }
            if (accessDenied)
            {
                yield return new DiskEntry(directory, Path.GetFileName(directory), true, 0, 0, string.Empty, DateTimeOffset.MinValue, true);
                continue;
            }
            if (entries is null) continue;

            foreach (var entry in entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (entry is FileInfo file)
                    yield return new DiskEntry(file.FullName, file.Name, false, file.Length, file.Length,
                        file.Extension.ToLowerInvariant(), file.LastWriteTimeUtc);
                else
                {
                    yield return new DiskEntry(entry.FullName, entry.Name, true, 0, 0, string.Empty, entry.LastWriteTimeUtc);
                    if (!entry.Attributes.HasFlag(FileAttributes.ReparsePoint)) pending.Push(entry.FullName);
                }
                if (++seen % 256 == 0) await Task.Yield();
            }
        }
    }
}
