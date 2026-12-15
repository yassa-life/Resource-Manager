namespace ResourceManager.Core;

public sealed record ProcessTreeRow(ProcessSnapshot Process, int Depth);

public static class ProcessTree
{
    /// <summary>Depth-first parent/child order. A parent only counts if it started before the child, which rejects reused PIDs.</summary>
    public static IReadOnlyList<ProcessTreeRow> Flatten(IEnumerable<ProcessSnapshot> processes)
    {
        var all = processes.ToArray();
        var byPid = all.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
        var children = new Dictionary<int, List<ProcessSnapshot>>();
        var roots = new List<ProcessSnapshot>();
        foreach (var p in all)
        {
            if (p.ParentPid is { } parentPid && parentPid != p.Pid && byPid.TryGetValue(parentPid, out var parent)
                && parent.Identity.StartTime <= p.Identity.StartTime)
            {
                if (!children.TryGetValue(parentPid, out var list)) children[parentPid] = list = [];
                list.Add(p);
            }
            else roots.Add(p);
        }

        var rows = new List<ProcessTreeRow>(all.Length);
        var seen = new HashSet<ProcessIdentity>();
        void Visit(ProcessSnapshot p, int depth)
        {
            if (!seen.Add(p.Identity)) return;
            rows.Add(new(p, depth));
            if (children.TryGetValue(p.Pid, out var kids))
                foreach (var kid in kids.OrderBy(k => k.Name, StringComparer.OrdinalIgnoreCase)) Visit(kid, depth + 1);
        }
        foreach (var root in roots.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)) Visit(root, 0);
        return rows;
    }
}
