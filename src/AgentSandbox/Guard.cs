using System.Security.Cryptography;

namespace AgentSandbox;

/// <summary>Before and after a run, fingerprints the project files that other programs run later (git
/// hooks and config, editor tasks, agent settings), so anything the sandbox added or changed there is
/// reported. Protected files can't be changed at all; this catches the ones that didn't exist yet.</summary>
internal static class Guard
{
    private const int MaxFiles = 5000;

    public static Dictionary<string, string> Snapshot(string project, IEnumerable<string> guarded)
    {
        var seen = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rel in guarded)
        {
            var full = Path.Combine(project, rel.Replace('/', '\\'));
            if (File.Exists(full))
            {
                Add(seen, project, full);
            }
            else if (Directory.Exists(full))
            {
                var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
                foreach (var file in Directory.EnumerateFiles(full, "*", options).Take(MaxFiles))
                    Add(seen, project, file);
            }
        }
        return seen;
    }

    public static List<string> Diff(Dictionary<string, string> before, Dictionary<string, string> after)
    {
        var lines = new List<string>();
        foreach (var (path, print) in after.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (!before.TryGetValue(path, out var old)) lines.Add($"+ {path}  (new)");
            else if (old != print) lines.Add($"~ {path}  (changed)");
        }
        foreach (var path in before.Keys.Where(p => !after.ContainsKey(p)).Order(StringComparer.OrdinalIgnoreCase))
            lines.Add($"- {path}  (deleted)");
        return lines;
    }

    private static void Add(Dictionary<string, string> seen, string project, string file)
    {
        var rel = Path.GetRelativePath(project, file).Replace('\\', '/');
        // git init writes sample hooks that git never runs.
        if (rel.StartsWith(".git/hooks/", StringComparison.OrdinalIgnoreCase) && rel.EndsWith(".sample", StringComparison.OrdinalIgnoreCase))
            return;
        try
        {
            var info = new FileInfo(file);
            seen[rel] = info.Length <= 4 << 20
                ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)))
                : $"{info.Length}:{info.LastWriteTimeUtc.Ticks}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            seen[rel] = "unreadable";
        }
    }
}
