using System.Reflection;

namespace AgentSandbox;

internal static class Program
{
    private const string Usage = """
        agent-sandbox: run a coding agent in a Windows AppContainer that can change only your project.

        usage:
          agent-sandbox run [options] [--] <command> [args...]
          agent-sandbox check [--lpac] [--root DIR] [-v]
                                                prove it here: escapes must fail, everyday work must not
          agent-sandbox status                  what is granted, and to which project
          agent-sandbox revoke [-p DIR]         take back a project's grants and delete its container
          agent-sandbox clean                   take back everything agent-sandbox has granted
          agent-sandbox setup                   once, as administrator: open tool folders that only an
                                                administrator can open (and drive roots, for folder lookups)

        run options:
          -p, --project DIR   the folder the agent may change (default: the current folder)
          --net on|off        internet access (default: off). Services on this computer stay out of reach.
          --read DIR          also let it read DIR (repeatable)
          --write DIR         also let it change DIR (repeatable)
          --tool NAME         also make NAME, found on PATH, usable inside (repeatable)
          --protect PATH      also keep PATH in the project read-only (repeatable)
          --unprotect PATH    let it change a path that is read-only by default, such as .vscode
          --env NAME          pass a variable that looks like a secret (repeatable)
          --lpac              less-privileged container: also refuse what every app may read
          --force             allow --read/--write of a drive, the home folder or a key folder
          -q, --quiet         no summary before the run
        """;

    private static int Main(string[] args)
    {
        try
        {
            return Dispatch(args);
        }
        catch (UsageException e)
        {
            Console.Error.WriteLine("agent-sandbox: " + e.Message);
            return 2;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or UnauthorizedAccessException or IOException)
        {
            Console.Error.WriteLine("agent-sandbox: " + e.Message);
            return 1;
        }
    }

    internal static int Dispatch(string[] args)
    {
        var command = args.ElementAtOrDefault(0);
        var rest = args.Skip(1).ToArray();
        switch (command)
        {
            case "run":
                return Runner.Run(ParseRun(rest), Console.Error);
            case "check":
            {
                int at = Array.IndexOf(rest, "--root");
                string? under = at >= 0 && at + 1 < rest.Length ? rest[at + 1] : null;
                if (at >= 0 && under is null) throw new UsageException("--root needs a folder");
                return Check.Run(rest.Contains("--lpac"), rest.Contains("-v") || rest.Contains("--verbose"), under, Console.Out);
            }
            case "status":
                return Status(Console.Out);
            case "revoke":
                return Revoke(ParseRun([.. rest, "--", "x"]).Project, Console.Out);
            case "clean":
                return Clean(Console.Out);
            case "setup":
                return Setup.Run(Console.Out);
            case "probe":
                return Probe.Run(rest, Console.Out);
            case "--version":
            case "version":
                Console.WriteLine("agent-sandbox " + typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]);
                return 0;
            case null:
            case "-h":
            case "--help":
            case "help":
                Console.WriteLine(Usage);
                return command is null ? 2 : 0;
            default:
                throw new UsageException($"unknown command {command}. Try agent-sandbox --help");
        }
    }

    internal static Options ParseRun(string[] args)
    {
        var o = new Options();
        int i = 0;
        string Value(string flag) => i + 1 < args.Length ? args[++i] : throw new UsageException($"{flag} needs a value");
        for (; i < args.Length; i++)
        {
            var a = args[i];
            switch (a)
            {
                case "--":
                    o.Command.AddRange(args.Skip(i + 1));
                    return o;
                case "-p" or "--project": o.Project = Paths.Full(Value(a)); break;
                case "--net":
                    o.Network = Value(a) switch
                    {
                        "on" => true,
                        "off" => false,
                        var v => throw new UsageException($"--net takes on or off, not {v}"),
                    };
                    break;
                case "--read": o.Read.Add(Paths.Full(Value(a))); break;
                case "--write": o.Write.Add(Paths.Full(Value(a))); break;
                case "--tool": o.Tools.Add(Value(a)); break;
                case "--protect": o.Protect.Add(Value(a)); break;
                case "--unprotect": o.Unprotect.Add(Value(a)); break;
                case "--env": o.KeepEnv.Add(Value(a)); break;
                case "--lpac": o.LessPrivileged = true; break;
                case "--force": o.Force = true; break;
                case "-q" or "--quiet": o.Quiet = true; break;
                default:
                    if (a.StartsWith('-')) throw new UsageException($"unknown option {a}");
                    o.Command.AddRange(args.Skip(i));
                    return o;
            }
        }
        return o;
    }

    private static int Status(TextWriter output)
    {
        var grants = new Grants(Grants.DefaultStateFile);
        if (grants.Recorded.Count == 0 && grants.Containers.Count == 0)
        {
            output.WriteLine("agent-sandbox has granted nothing.");
            return 0;
        }
        var toolsSid = Capabilities.Derive(Plan.ToolsCapabilityName);
        foreach (var (name, project) in grants.Containers.OrderBy(c => c.Value, StringComparer.OrdinalIgnoreCase))
        {
            var sid = SafeSid(name);
            output.WriteLine($"{Display.Path(project)}  ({name})");
            foreach (var g in grants.Recorded.Where(g => g.Sid == sid))
                output.WriteLine($"  {g.Access.ToString().ToLowerInvariant(),-10} {Display.Path(g.Path)}");
        }
        var shared = grants.Recorded.Where(g => g.Sid == toolsSid).ToList();
        if (shared.Count > 0)
        {
            output.WriteLine("shared by every sandbox (tools and folder lookups):");
            foreach (var g in shared)
                output.WriteLine($"  {g.Access.ToString().ToLowerInvariant(),-10} {Display.Path(g.Path)}");
        }
        return 0;
    }

    private static string? SafeSid(string name)
    {
        try { return Container.SidOf(name); }
        catch (System.ComponentModel.Win32Exception) { return null; }
    }

    private static int Revoke(string project, TextWriter output)
    {
        project = Paths.Full(project);
        var name = Plan.ContainerNameFor(project);
        var grants = new Grants(Grants.DefaultStateFile);
        if (!grants.Containers.ContainsKey(name))
        {
            output.WriteLine($"no sandbox has been set up for {Display.Path(project)}");
            return 0;
        }
        var sid = Container.SidOf(name);
        int removed = 0, failed = 0;
        foreach (var g in grants.Recorded.Where(g => g.Sid == sid).ToList())
        {
            if (TryRemove(grants, g, output)) removed++;
            else failed++;
        }
        Container.Delete(name);
        grants.ForgetContainer(name);
        output.WriteLine($"took back {removed} entries for {Display.Path(project)} and deleted its container");
        return failed == 0 ? 0 : 1;
    }

    private static int Clean(TextWriter output)
    {
        var grants = new Grants(Grants.DefaultStateFile);
        int removed = 0, failed = 0;
        foreach (var g in grants.Recorded.ToList())
        {
            if (TryRemove(grants, g, output)) removed++;
            else failed++;
        }
        foreach (var name in grants.Devices.ToList())
        {
            var device = Device.All.FirstOrDefault(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase));
            try
            {
                if (device is not null && device.Remove(Capabilities.Derive(Plan.ToolsCapabilityName))) removed++;
                grants.RecordDevice(name, false);
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                failed++;
                output.WriteLine($"could not take back the entry on {name}: {e.Message}");
            }
        }
        foreach (var name in grants.Containers.Keys.ToList())
        {
            Container.Delete(name);
            grants.ForgetContainer(name);
        }
        output.WriteLine($"took back {removed} entries and deleted every agent-sandbox container");
        if (failed > 0) output.WriteLine($"{failed} entries need an administrator: run agent-sandbox clean from an administrator terminal");
        return failed == 0 ? 0 : 1;
    }

    private static bool TryRemove(Grants grants, Grant g, TextWriter output)
    {
        try
        {
            grants.Remove(g);
            return true;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException)
        {
            output.WriteLine($"  could not take back {g.Access.ToString().ToLowerInvariant()} on {Display.Path(g.Path)}: {e.Message}");
            return false;
        }
    }
}
