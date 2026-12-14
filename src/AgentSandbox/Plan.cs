using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace AgentSandbox;

internal sealed class Options
{
    public string Project = Directory.GetCurrentDirectory();
    public bool Network;
    public List<string> Read = [];
    public List<string> Write = [];
    public List<string> Tools = [];
    public List<string> Protect = [];
    public List<string> Unprotect = [];
    public List<string> KeepEnv = [];
    public bool LessPrivileged;
    public bool Force;
    public bool Quiet;
    public List<string> Command = [];
}

/// <summary>What one sandboxed run gets: its container, the access entries to add, the environment it
/// sees, and the files that would run later outside the sandbox. Making a plan changes nothing.</summary>
internal sealed partial class Plan
{
    public const string ToolsCapabilityName = "agentSandboxTools";

    /// <summary>Developer tools looked up on PATH and made readable, so ordinary work runs inside.</summary>
    public static readonly string[] DefaultTools =
    [
        "git", "node", "npm", "npx", "pnpm", "yarn", "bun", "deno", "python", "python3", "pip", "uv",
        "dotnet", "cargo", "rustc", "go", "java", "pwsh", "rg", "gh",
    ];

    /// <summary>Files in a project that other programs run later, outside any sandbox: git runs hooks and
    /// commands named in its config, editors run tasks, direnv runs .envrc, agents run their hooks.</summary>
    public static readonly string[] DefaultProtected =
    [
        ".git/config", ".git/hooks", ".vscode", ".idea", ".envrc", ".devcontainer",
        ".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", ".claude/commands", ".claude/agents",
        ".mcp.json", ".cursor", ".gemini/settings.json", ".codex/config.toml",
    ];

    public required Options Options { get; init; }
    public required string Project { get; init; }
    public required string ContainerName { get; init; }
    /// <summary>Entries for this project's container alone: the project, extra folders, protections.</summary>
    public required List<Grant> ContainerGrants { get; init; }
    /// <summary>Entries for the tools capability, which every sandbox carries: tool folders and the
    /// "can see it exists" entries on parent folders.</summary>
    public required List<Grant> SharedGrants { get; init; }
    public required List<(string Name, string Folder)> ToolsFound { get; init; }
    public required List<string> Protected { get; init; }
    public required List<string> Watched { get; init; }

    public static string ContainerNameFor(string project)
    {
        var key = Paths.Full(project).ToLowerInvariant();
        return "agent-sandbox." + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)))[..12];
    }

    public static Plan Make(Options o, string containerSid, string toolsSid, string path, IEnumerable<string>? extraToolFolders = null)
    {
        var project = Paths.Full(o.Project);
        if (!Directory.Exists(project))
            throw new UsageException($"the project folder does not exist: {project}");
        foreach (var dir in o.Write.Concat(o.Read).Append(project))
            Refuse(Paths.Full(dir), o.Force);

        var container = new List<Grant> { new(project, containerSid, Access.Write) };
        container.AddRange(o.Write.Select(d => new Grant(Existing(d), containerSid, Access.Write)));
        container.AddRange(o.Read.Select(d => new Grant(Existing(d), containerSid, Access.Read)));

        var protect = DefaultProtected.Where(p => !o.Unprotect.Contains(p, StringComparer.OrdinalIgnoreCase))
            .Concat(o.Protect).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var protectedNow = new List<string>();
        var watched = new List<string>();
        foreach (var rel in protect)
        {
            var full = InProject(project, rel);
            if (Path.Exists(full))
            {
                container.Add(new Grant(full, containerSid, Access.Protect));
                // Its folders up to the project can't be renamed, or a stand-in could take their place.
                for (var dir = Path.GetDirectoryName(full); dir is not null && dir.Length > project.Length; dir = Path.GetDirectoryName(dir))
                    container.Add(new Grant(dir, containerSid, Access.Pin));
                protectedNow.Add(rel);
            }
            else
            {
                watched.Add(rel);
            }
        }

        // A protected folder covers what is inside it; a protected path needs no pin of its own.
        var shut = container.Where(g => g.Access == Access.Protect).Select(g => g.Path).ToList();
        container.RemoveAll(g => (g.Access == Access.Protect && shut.Any(o => o != g.Path && IsUnder(g.Path, o)))
                                 || (g.Access == Access.Pin && shut.Any(o => IsUnder(g.Path, o))));

        var found = FindTools(o.Tools.Concat(DefaultTools).Concat(o.Command.Take(1)), path);
        var toolFolders = found.Select(t => t.Folder).Concat(extraToolFolders ?? [])
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(d => !IsUnder(d, System.Environment.GetFolderPath(System.Environment.SpecialFolder.Windows)))
            .Where(d => !SafeOpenToAll(d, o.LessPrivileged))
            .ToList();
        var shared = toolFolders.Select(d => new Grant(d, toolsSid, Access.Read)).ToList();

        // Each granted folder's parents get "can see it exists", so tools that stat their way up work.
        var opened = container.Where(g => g.Access is Access.Write or Access.Read).Select(g => g.Path).Concat(toolFolders);
        shared.AddRange(Dedupe(Ancestors(opened, toolsSid).ToList()).Where(g => !SafeOpenToAll(g.Path, o.LessPrivileged)));

        return new Plan
        {
            Options = o, Project = project, ContainerName = ContainerNameFor(project), ContainerGrants = Dedupe(container),
            SharedGrants = Dedupe(shared), ToolsFound = found, Protected = protectedNow, Watched = watched,
        };
    }

    /// <summary>Parents of the project that no sandbox can see yet. Until `setup` opens them, git init and
    /// git clone fail (git checks every folder from the drive down) and PowerShell starts in C:\.</summary>
    public static List<string> HiddenParents(string project, string toolsSid, bool lessPrivileged)
    {
        var all = lessPrivileged ? "S-1-15-2-2" : "S-1-15-2-1";
        var hidden = new List<string>();
        for (var dir = Path.GetDirectoryName(project); dir is not null; dir = Path.GetDirectoryName(dir))
        {
            try
            {
                if (!Grants.Shows(dir, toolsSid) && !Grants.Shows(dir, all)) hidden.Add(dir);
            }
            catch (UnauthorizedAccessException)
            {
                hidden.Add(dir);
            }
        }
        return hidden;
    }

    /// <summary>Every path the protections cover, present or not, for the before-and-after comparison.</summary>
    public IEnumerable<string> GuardedPaths => Protected.Concat(Watched);

    // The environment ------------------------------------------------------------------------------

    [GeneratedRegex(@"TOKEN|SECRET|PASSW(OR)?D|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|COOKIE|SESSION_?(KEY|SECRET)|CONNECTION_?STRING|(^|_)AUTH($|_)|^AWS_|^AZURE_CLIENT|^GOOGLE_APPLICATION_CREDENTIALS$|^SSH_AUTH_SOCK$",
        RegexOptions.IgnoreCase)]
    private static partial Regex SecretName();

    public static bool LooksSecret(string name) => SecretName().IsMatch(name);

    /// <summary>The sandbox's environment: yours, without variables that look like secrets (unless kept by
    /// name), with the home and app-data folders moved into the container's own folder.</summary>
    public Dictionary<string, string> SandboxEnvironment(IDictionary<string, string> current, string containerFolder,
        out List<string> removed)
    {
        removed = [];
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in current)
        {
            if (LooksSecret(k) && !Options.KeepEnv.Contains(k, StringComparer.OrdinalIgnoreCase))
                removed.Add(k);
            else
                env[k] = v;
        }
        foreach (var (k, v) in HomeFolders(containerFolder, ContainerName)) env[k] = v;
        env["AGENT_SANDBOX"] = "1";
        env["AGENT_SANDBOX_PROJECT"] = Project;
        removed.Sort(StringComparer.OrdinalIgnoreCase);
        return env;
    }

    /// <summary>Home and app-data folders inside the container's own folder. Windows gives a container
    /// process LOCALAPPDATA\Packages\name\AC\Temp as its temp folder whatever TEMP says, so temp lives
    /// there, under the moved LOCALAPPDATA.</summary>
    public static Dictionary<string, string> HomeFolders(string containerFolder, string containerName)
    {
        var home = Path.Combine(containerFolder, "home");
        var local = Path.Combine(home, "AppData", "Local");
        var temp = Path.Combine(local, "Packages", containerName, "AC", "Temp");
        return new(StringComparer.OrdinalIgnoreCase)
        {
            ["HOME"] = home,
            ["USERPROFILE"] = home,
            ["APPDATA"] = Path.Combine(home, "AppData", "Roaming"),
            ["LOCALAPPDATA"] = local,
            ["TEMP"] = temp,
            ["TMP"] = temp,
        };
    }

    // Tools ------------------------------------------------------------------------------------------

    public static List<(string Name, string Folder)> FindTools(IEnumerable<string> names, string path)
    {
        var dirs = path.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var found = new List<(string, string)>();
        foreach (var name in names.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var exe = Resolve(name, dirs);
            if (exe is not null)
                found.Add((name, InstallFolder(Paths.Full(exe))));
        }
        return found;
    }

    internal static string[] PathExtensions =>
        (System.Environment.GetEnvironmentVariable("PATHEXT") ?? ".COM;.EXE;.BAT;.CMD")
        .Split(';', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Finds a program the way a shell would, on PATH only (never the current folder).</summary>
    internal static string? Resolve(string name, string[] dirs)
    {
        if (name.Contains('\\') || name.Contains('/'))
        {
            var full = Path.GetFullPath(name);
            if (File.Exists(full)) return full;
            return PathExtensions.Select(e => full + e).FirstOrDefault(File.Exists);
        }
        foreach (var dir in dirs)
        {
            // App execution aliases in WindowsApps are links that a container cannot follow.
            if (dir.Contains(@"\Microsoft\WindowsApps", StringComparison.OrdinalIgnoreCase)) continue;
            var candidates = Path.HasExtension(name) && PathExtensions.Contains(Path.GetExtension(name), StringComparer.OrdinalIgnoreCase)
                ? [name]
                : PathExtensions.Select(e => name + e);
            foreach (var candidate in candidates)
            {
                var full = Path.Combine(dir, candidate);
                if (File.Exists(full)) return full;
            }
        }
        return null;
    }

    /// <summary>The folder that holds a tool and what it loads: python.exe's own folder, or the parent of a
    /// bin, cmd or Scripts folder (C:\Program Files\Git for ...\Git\cmd\git.exe). A bin folder right
    /// in the home folder (~\.local\bin) stays alone: its parent holds unrelated things.</summary>
    internal static string InstallFolder(string exe) => InstallFolder(exe,
        System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile));

    internal static string InstallFolder(string exe, string home)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(exe))!;
        var leaf = Path.GetFileName(dir);
        bool binLike = leaf.Equals("bin", StringComparison.OrdinalIgnoreCase) || leaf.Equals("cmd", StringComparison.OrdinalIgnoreCase)
                       || leaf.Equals("Scripts", StringComparison.OrdinalIgnoreCase);
        if (!binLike) return dir;
        var parent = Path.GetDirectoryName(dir);
        var grandparent = parent is null ? null : Path.GetDirectoryName(parent);
        home = home.TrimEnd('\\');
        if (parent is null || grandparent is null
            || string.Equals(grandparent.TrimEnd('\\'), home, StringComparison.OrdinalIgnoreCase)
            || string.Equals(parent.TrimEnd('\\'), home, StringComparison.OrdinalIgnoreCase))
            return dir;
        return parent;
    }

    // Helpers ----------------------------------------------------------------------------------------

    internal static IEnumerable<Grant> Ancestors(IEnumerable<string> paths, string sid)
    {
        foreach (var path in paths)
        {
            for (var parent = Path.GetDirectoryName(path); parent is not null; parent = Path.GetDirectoryName(parent))
                yield return new Grant(parent, sid, Access.Lookup);
        }
    }

    private static List<Grant> Dedupe(List<Grant> grants)
    {
        var seen = new HashSet<(string, string, Access)>();
        return grants.Where(g => seen.Add((g.Path.ToLowerInvariant(), g.Sid, g.Access))).ToList();
    }

    private static string Existing(string dir)
    {
        var full = Paths.Full(dir);
        if (!Path.Exists(full)) throw new UsageException($"no such folder: {full}");
        return full;
    }

    internal static string InProject(string project, string relative)
    {
        var full = Path.GetFullPath(Path.Combine(project, relative.Replace('/', '\\')));
        if (!IsUnder(full, project) || string.Equals(full.TrimEnd('\\'), project, StringComparison.OrdinalIgnoreCase))
            throw new UsageException($"--protect takes a path inside the project: {relative}");
        return full;
    }

    internal static bool IsUnder(string path, string folder)
    {
        var p = Path.GetFullPath(path).TrimEnd('\\') + '\\';
        var f = Path.GetFullPath(folder).TrimEnd('\\') + '\\';
        return p.StartsWith(f, StringComparison.OrdinalIgnoreCase);
    }

    private static bool SafeOpenToAll(string dir, bool lpac)
    {
        try { return Grants.OpenToAllContainers(dir, lpac); }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { return false; }
    }

    /// <summary>Folders under the home folder that hold keys, logins and browser profiles.</summary>
    internal static readonly string[] KeyFolders =
    [
        ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker", @".config\gh", ".claude", ".codex", ".gemini",
        @"AppData\Local\Google", @"AppData\Local\Microsoft", @"AppData\Local\BraveSoftware", @"AppData\Local\Packages",
        @"AppData\Roaming\Microsoft", @"AppData\Roaming\Mozilla", @"AppData\Roaming\Opera Software",
    ];

    /// <summary>Grants that would hand the sandbox your keys or the whole disk are refused.</summary>
    internal static void Refuse(string path, bool force) => Refuse(path, force,
        System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile));

    internal static void Refuse(string path, bool force, string home)
    {
        var p = path.TrimEnd('\\');
        home = home.TrimEnd('\\');
        string? why = null;
        if (Path.GetPathRoot(path)?.TrimEnd('\\') == p) why = "a whole drive";
        else if (string.Equals(p, home, StringComparison.OrdinalIgnoreCase)) why = "your whole home folder";
        else if (IsUnder(home, p)) why = "a folder that holds your home folder";
        else if (new[] { "AppData", @"AppData\Local", @"AppData\Roaming", @"AppData\LocalLow" }
                     .Any(s => string.Equals(p, Path.Combine(home, s), StringComparison.OrdinalIgnoreCase))
                 || KeyFolders.Any(s => IsUnder(p, Path.Combine(home, s))))
            why = "where keys, logins or browser data live";
        if (why is not null && !force)
            throw new UsageException($"refusing to open {p} to the sandbox: it is {why}. Add --force if you mean it.");
    }
}

internal sealed class UsageException(string message) : Exception(message);
