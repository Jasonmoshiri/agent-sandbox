using System.Diagnostics;

namespace AgentSandbox;

/// <summary>`agent-sandbox run`: prepares the container for a project, starts the command inside it, and
/// reports what changed in files that would run outside the sandbox later.</summary>
internal static class Runner
{
    public static int Run(Options o, TextWriter log)
    {
        if (o.Command.Count == 0)
            throw new UsageException("nothing to run: put the command after the options, e.g. agent-sandbox run -- claude");
        var project = Paths.Full(o.Project);
        var pathVar = Environment.GetEnvironmentVariable("PATH") ?? "";
        var exe = Plan.Resolve(o.Command[0], pathVar.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                  ?? throw new UsageException($"{o.Command[0]} was not found on PATH");
        var commandLine = CommandLine.For(exe, o.Command.Skip(1).ToList());

        var name = Plan.ContainerNameFor(project);
        var container = Container.Open(name, "agent-sandbox: " + Path.GetFileName(project));
        var toolsSid = Capabilities.Derive(Plan.ToolsCapabilityName);
        var plan = Plan.Make(o, container.Sid, toolsSid, pathVar);
        var grants = new Grants(Grants.DefaultStateFile);
        grants.RecordContainer(name, project);
        var locked = Apply(grants, plan);
        if (locked.Any(g => g.Sid == container.Sid && g.Access == Access.Write && g.Path == project))
            throw new UsageException($"can't open {Display.Path(project)} to the sandbox: only an administrator can change who may use it");

        var folder = container.Folder;
        var env = plan.SandboxEnvironment(CurrentEnvironment(), folder, out var removed);
        foreach (var dir in new[] { env["USERPROFILE"], env["APPDATA"], env["LOCALAPPDATA"], env["TEMP"] })
            Directory.CreateDirectory(dir);
        if (plan.ToolsFound.Any(t => t.Name == "git")) GitIdentity(env);

        if (!o.Quiet) Banner(log, plan, locked, removed, toolsSid, Plan.HiddenParents(project, toolsSid, o.LessPrivileged));

        var before = Guard.Snapshot(project, plan.GuardedPaths);
        var caps = new List<string> { toolsSid };
        if (o.Network) caps.Add(Capabilities.InternetClient);
        if (o.LessPrivileged) caps.AddRange(Capabilities.LessPrivilegedBasics.Select(Capabilities.Derive));
        int code = Launcher.Run(new LaunchSpec(container.Sid, caps, commandLine, project, env, o.LessPrivileged));
        var changes = Guard.Diff(before, Guard.Snapshot(project, plan.GuardedPaths));
        if (changes.Count > 0)
        {
            log.WriteLine("agent-sandbox: files that run outside the sandbox changed during this run:");
            foreach (var line in changes) log.WriteLine("  " + line);
            log.WriteLine("  Read them before you next use git or open this folder in an editor.");
        }
        return code;
    }

    /// <summary>Adds every planned entry. Returns the ones this user may not add (folders that only an
    /// administrator can change).</summary>
    internal static List<Grant> Apply(Grants grants, Plan plan)
    {
        var locked = new List<Grant>();
        foreach (var grant in plan.ContainerGrants.Concat(plan.SharedGrants))
        {
            try
            {
                grants.Add(grant);
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.AccessControl.PrivilegeNotHeldException)
            {
                locked.Add(grant);
            }
        }
        return locked;
    }

    private static void Banner(TextWriter log, Plan plan, List<Grant> locked, List<string> removed, string toolsSid,
        List<string> hiddenParents)
    {
        var o = plan.Options;
        log.WriteLine($"agent-sandbox: {Display.Path(plan.Project)}  (network {(o.Network ? "on" : "off")}{(o.LessPrivileged ? ", less-privileged" : "")})");
        var lockedFolders = locked.Where(g => g.Sid == toolsSid && g.Access == Access.Read).Select(g => g.Path)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var usable = plan.ToolsFound.Where(t => !lockedFolders.Contains(t.Folder)).Select(t => ToolName(t.Name)).Distinct().ToList();
        var unusable = plan.ToolsFound.Where(t => lockedFolders.Contains(t.Folder)).Select(t => ToolName(t.Name)).Distinct().ToList();
        if (usable.Count > 0) log.WriteLine($"  tools      {string.Join(", ", usable)}");
        if (unusable.Count > 0)
            log.WriteLine($"  no access  {string.Join(", ", unusable)}: installed where only an administrator can open them;"
                          + " run `agent-sandbox setup` once from an administrator terminal");
        var extra = o.Write.Select(d => Display.Path(d) + " (write)").Concat(o.Read.Select(d => Display.Path(d) + " (read)")).ToList();
        if (extra.Count > 0) log.WriteLine($"  also       {string.Join(", ", extra)}");
        if (plan.Protected.Count > 0) log.WriteLine($"  read-only  {string.Join(", ", plan.Protected)}");
        if (removed.Count > 0)
            log.WriteLine($"  env        held back {string.Join(", ", removed)} (pass one with --env NAME)");
        if (hiddenParents.Count > 0)
            log.WriteLine($"  setup      {string.Join(", ", hiddenParents.Select(Display.Path))} hidden from sandboxes: git init/clone"
                          + " fail and PowerShell starts in C:\\ until `agent-sandbox setup` runs once as administrator");
    }

    private static string ToolName(string name) => Path.GetFileNameWithoutExtension(name);

    private static Dictionary<string, string> CurrentEnvironment()
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
            env[(string)e.Key] = e.Value as string ?? "";
        return env;
    }

    /// <summary>The sandbox has its own home folder, so it doesn't see your .gitconfig (with its credential
    /// helpers and aliases). Your commit name and email come along on their own.</summary>
    private static void GitIdentity(Dictionary<string, string> env)
    {
        foreach (var (key, setting) in new[] { ("NAME", "user.name"), ("EMAIL", "user.email") })
        {
            if (env.ContainsKey("GIT_AUTHOR_" + key) && env.ContainsKey("GIT_COMMITTER_" + key)) continue;
            var value = GitConfig(setting);
            if (string.IsNullOrEmpty(value)) continue;
            env.TryAdd("GIT_AUTHOR_" + key, value);
            env.TryAdd("GIT_COMMITTER_" + key, value);
        }
    }

    private static string? GitConfig(string setting)
    {
        try
        {
            var start = new ProcessStartInfo("git", ["config", "--global", "--get", setting])
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
            };
            using var p = Process.Start(start)!;
            var output = p.StandardOutput.ReadToEnd().Trim();
            return p.WaitForExit(5000) && p.ExitCode == 0 ? output : null;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }
}

internal static class Display
{
    private static readonly string Home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\');

    /// <summary>A path as shown to people: the home folder as ~.</summary>
    public static string Path(string path) =>
        path.StartsWith(Home + "\\", StringComparison.OrdinalIgnoreCase) || string.Equals(path, Home, StringComparison.OrdinalIgnoreCase)
            ? "~" + path[Home.Length..]
            : path;
}
