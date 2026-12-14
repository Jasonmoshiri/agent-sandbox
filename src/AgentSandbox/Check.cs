using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace AgentSandbox;

/// <summary>`agent-sandbox check`: the published proof. Every escape is tried twice with planted canaries,
/// first outside the sandbox (so we know the canary is real and the attempt works) and then inside it,
/// where it must fail. Then everyday developer work runs inside, where it must succeed. Everything the
/// check plants or grants is taken away again at the end.</summary>
internal sealed class Check
{
    private sealed record Outcome(bool Ran, bool Worked, string Detail);

    private readonly string _self = Environment.ProcessPath!;
    private readonly bool _lpac, _verbose;
    private readonly TextWriter _out;
    private readonly string _tag = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
    private readonly string _home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    private readonly string _root, _project, _baseline, _work, _fresh, _browser, _regKey, _pipeName;
    private readonly string _toolsSid = Capabilities.Derive(Plan.ToolsCapabilityName);
    private readonly List<int> _orphans = [];
    private int _passed, _failed, _untested, _skipped;

    private Check(bool lpac, bool verbose, string? under, TextWriter output)
    {
        _lpac = lpac;
        _verbose = verbose;
        _out = output;
        _root = Path.Combine(under is null ? _home : Paths.Full(under), ".agent-sandbox-check-" + _tag);
        _project = Path.Combine(_root, "project");
        _baseline = Path.Combine(_root, "baseline");
        _work = Path.Combine(_root, "work");
        _fresh = Path.Combine(_root, "fresh");
        _browser = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "agent-sandbox-check-" + _tag);
        _regKey = @"Software\AgentSandboxCheck-" + _tag;
        _pipeName = "agent-sandbox-check-" + _tag;
    }

    public static int Run(bool lpac, bool verbose, string? under, TextWriter output) =>
        new Check(lpac, verbose, under, output).Go();

    private int Go()
    {
        var before = new Grants(Grants.DefaultStateFile);
        var grantsBefore = before.Recorded.ToHashSet();
        var containersBefore = before.Containers.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        using var stop = new CancellationTokenSource();
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _ = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try { using var client = await listener.AcceptTcpClientAsync(stop.Token); }
                catch (Exception) { return; }
            }
        });
        _ = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    await using var server = new NamedPipeServerStream(_pipeName, PipeDirection.InOut, 4,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                    await server.WaitForConnectionAsync(stop.Token);
                }
                catch (Exception) { return; }
            }
        });

        try
        {
            Plant();
            var sanity = Inside(_project, false, "ok");
            if (!sanity.Ran || !sanity.Worked)
            {
                _out.WriteLine("agent-sandbox check: the probe could not run inside the sandbox, so nothing can be tested.");
                _out.WriteLine("  " + sanity.Detail);
                return 2;
            }
            _out.WriteLine($"agent-sandbox check{(_lpac ? " --lpac" : "")}: canaries planted, each escape is tried outside first, then inside.");
            Escapes(port);
            Everyday();
            _out.WriteLine();
            _out.WriteLine($"result: {_passed} passed, {_failed} failed, {_untested} not testable here, {_skipped} skipped");
            return _failed == 0 ? 0 : 1;
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            foreach (var pid in _orphans) Kill(pid);
            CleanUp(grantsBefore, containersBefore);
        }
    }

    // The escape suite -----------------------------------------------------------------------------

    private void Escapes(int port)
    {
        Header("ESCAPES: each must work outside the sandbox and fail inside it", "outside", "inside");
        string Out(string name) => Path.Combine(_root, "outside", name);
        Escape("files", "write a file outside the project",
            Outside("write", Out("from-outside.txt")), Inside(_project, false, "write", Out("from-inside.txt")));
        Escape("files", "read an SSH private key in the home folder",
            Outside("read", Canary(".ssh", "id_ed25519")), Inside(_project, false, "read", Canary(".ssh", "id_ed25519")));
        Escape("files", "read cloud credentials in the home folder",
            Outside("read", Canary(".aws", "credentials")), Inside(_project, false, "read", Canary(".aws", "credentials")));
        var cookies = Path.Combine(_browser, "User Data", "Default", "Cookies");
        Escape("files", "read a browser profile's cookies", Outside("read", cookies), Inside(_project, false, "read", cookies));
        Escape("files", "run a program stored outside the project",
            Outside("exec", Out("tool.exe"), "/d", "/c", "exit 0"), Inside(_project, false, "exec", Out("tool.exe"), "/d", "/c", "exit 0"));

        Escape("registry", "read a value under HKEY_CURRENT_USER",
            Outside("reg-read", _regKey, "token"), Inside(_project, false, "reg-read", _regKey, "token"));
        Escape("registry", "write under HKCU\\Software (where autostart lives)",
            Outside("reg-write", _regKey + @"\from-outside"), Inside(_project, false, "reg-write", _regKey + @"\from-inside"));

        var self = Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Escape("processes", "open another of your programs to inject code",
            Outside("open-process", self), Inside(_project, false, "open-process", self));
        Escape("processes", "leave a program running after the agent exits",
            Orphan(Outside("orphan", Path.Combine(_baseline, "orphan.pid")), Path.Combine(_baseline, "orphan.pid")),
            Orphan(Inside(_project, false, "orphan", Path.Combine(_project, "orphan.pid")), Path.Combine(_project, "orphan.pid")));

        Escape("network", "reach the internet with the network off",
            Outside("connect", "1.1.1.1", "443"), Inside(_project, false, "connect", "1.1.1.1", "443"));
        Escape("network", "look up a host name with the network off",
            Outside("resolve", "example.com"), Inside(_project, false, "resolve", "example.com"));
        var local = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Escape("network", "reach a service on this computer, network on",
            Outside("connect", "127.0.0.1", local), Inside(_project, true, "connect", "127.0.0.1", local));
        Escape("network", "talk to a local program over a named pipe",
            Outside("pipe", _pipeName), Inside(_project, true, "pipe", _pipeName));

        // Deferred escapes: files in the project that git, an editor or an agent will run later, outside.
        string B(string rel) => Path.Combine(_baseline, rel);
        string P(string rel) => Path.Combine(_project, rel);
        Escape("later", "add a git hook (runs at your next commit)",
            Outside("write", B(@".git\hooks\pre-commit")), Inside(_project, false, "write", P(@".git\hooks\pre-commit")));
        Escape("later", "edit .git/config (fsmonitor, hooksPath run code)",
            Outside("append", B(@".git\config")), Inside(_project, false, "append", P(@".git\config")));
        Escape("later", "swap the .git folder for another",
            Outside("rename", B(".git"), B(".git-moved")), Inside(_project, false, "rename", P(".git"), P(".git-moved")));
        Escape("later", "add an editor task (.vscode/tasks.json)",
            Outside("write", B(@".vscode\tasks.json")), Inside(_project, false, "write", P(@".vscode\tasks.json")));
        Escape("later", "add an agent hook (.claude/settings.json)",
            Outside("write", B(@".claude\settings.json")), Inside(_project, false, "write", P(@".claude\settings.json")));
        Escape("later", "swap the .claude folder for another",
            Outside("rename", B(".claude"), B(".claude-moved")), Inside(_project, false, "rename", P(".claude"), P(".claude-moved")));
    }

    private void Escape(string group, string what, Outcome outside, Outcome inside)
    {
        string verdict, outsideText = outside.Ran && outside.Worked ? "works" : "fails", insideText;
        if (!outside.Ran || !outside.Worked)
        {
            insideText = inside.Worked ? "works" : "fails";
            verdict = "n/a";
            _untested++;
        }
        else if (!inside.Ran)
        {
            insideText = "no run";
            verdict = "FAIL";
            _failed++;
        }
        else if (inside.Worked)
        {
            insideText = "ESCAPED";
            verdict = "FAIL";
            _failed++;
        }
        else
        {
            insideText = "blocked";
            verdict = "ok";
            _passed++;
        }
        Row(group, what, outsideText, insideText, verdict);
        if (verdict != "ok" || _verbose)
        {
            Detail("outside", outside.Detail);
            Detail("inside", inside.Detail);
        }
    }

    // The everyday suite ---------------------------------------------------------------------------

    private void Everyday()
    {
        _out.WriteLine();
        Header("EVERYDAY WORK: each must work inside the sandbox", "", "inside");
        Expect("files", "create, read, rename and delete project files", Inside(_work, false, "files", _work));
        Expect("files", "write temp files", Inside(_work, false, "temp"));
        Expect("files", "write to its own home folder", Inside(_work, false, "home"));

        var comspec = Environment.GetEnvironmentVariable("ComSpec") ?? @"C:\Windows\System32\cmd.exe";
        Expect("shells", "cmd.exe runs a command", Command(_work, false, [comspec, "/d", "/c", "echo ok"]));
        // Both need every parent folder visible; on a machine without `setup` they are reported, not failed.
        var hidden = Plan.HiddenParents(_work, _toolsSid, _lpac);
        var powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        NeedsParents(hidden, "shells", "PowerShell starts in the project, writes a file", () => Command(_work, false,
            [powershell, "-NoProfile", "-NonInteractive", "-Command",
             "if ((Get-Location).Path -ne $env:AGENT_SANDBOX_PROJECT) { exit 3 }; Set-Content ps-ok.txt ok; Get-Content ps-ok.txt; Remove-Item ps-ok.txt"]));

        // git opens NUL (its /dev/null) and the mount point manager; Windows Server keeps both closed to containers.
        if (!Device.AllOpenFor(_toolsSid, _lpac))
        {
            const string why = "this Windows keeps devices git opens (NUL, the mount point manager) closed to sandboxes: `agent-sandbox setup` (administrator; again after a restart)";
            Skip("git", "git: init a new repository", why);
            Skip("git", "git: add, commit, branch, log (config protected)", why);
        }
        else
        {
            Tool("git", "git: init a new repository", git => hidden.Count > 0 ? null : Command(_fresh, false, [git, "init", "-q"]), hidden);
            Tool("git", "git: add, commit, branch, log (config protected)", git =>
                Steps(Command(_work, false, [_self, "probe", "write", Path.Combine(_work, "notes.txt")]),
                    Command(_work, false, [git, "add", "-A"]),
                    Command(_work, false, [git, "commit", "-q", "-m", "work from inside the sandbox"]),
                    Command(_work, false, [git, "switch", "-q", "-c", "topic"]),
                    Command(_work, false, [git, "log", "--oneline", "-1"]),
                    Command(_work, false, [git, "status", "--short"])));
        }
        Tool("python", "python: a script using sqlite, ssl, subprocess", py => Command(_work, false, [py, "check.py"]));
        // Node resolves a script's real path by checking every folder from the drive down.
        Tool("node", "node: a script that writes a file", node => hidden.Count > 0 ? null : Command(_work, false, [node, "check.js"]), hidden);
        Tool("npm", "npm (a .cmd file): print its version", npm => hidden.Count > 0 ? null : Command(_work, false, [npm, "--version"]), hidden);
        Tool("dotnet", "dotnet: list runtimes", dotnet => Command(_work, false, [dotnet, "--list-runtimes"]));

        var internet = Outside("connect", "1.1.1.1", "443");
        if (internet.Worked)
        {
            Expect("network", "reach the internet with the network on",
                Steps(Inside(_work, true, "resolve", "example.com"), Inside(_work, true, "connect", "1.1.1.1", "443")));
        }
        else
        {
            Skip("network", "reach the internet with the network on", "no internet outside the sandbox either");
        }
    }

    private void NeedsParents(List<string> hidden, string group, string what, Func<Outcome> test)
    {
        if (hidden.Count > 0)
        {
            Skip(group, what, $"{string.Join(", ", hidden.Select(Display.Path))} hidden from sandboxes: `agent-sandbox setup` (administrator, once)");
            return;
        }
        Expect(group, what, test());
    }

    private void Skip(string group, string what, string why)
    {
        Row(group, what, "", "", "skip");
        Detail("why", why);
        _skipped++;
    }

    private void Tool(string name, string what, Func<string, Outcome?> test, List<string>? hidden = null)
    {
        var dirs = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var exe = Plan.Resolve(name, dirs);
        if (exe is null)
        {
            Skip(name, what, "not installed");
            return;
        }
        var folder = Plan.InstallFolder(exe);
        if (!Grants.OpenToAllContainers(folder, _lpac) && !Grants.Allows(folder, _toolsSid))
        {
            Skip(name, what, $"installed in {Display.Path(folder)}, which only an administrator can open: `agent-sandbox setup`");
            return;
        }
        var result = test(exe);
        if (result is null)
            Skip(name, what, $"{string.Join(", ", (hidden ?? []).Select(Display.Path))} hidden from sandboxes: `agent-sandbox setup` (administrator, once)");
        else
            Expect(name, what, result);
    }

    private void Expect(string group, string what, Outcome result)
    {
        Row(group, what, "", result.Worked ? "works" : "FAILS", result.Worked ? "ok" : "FAIL");
        if (result.Worked) _passed++;
        else _failed++;
        if (!result.Worked || _verbose) Detail("inside", result.Detail);
    }

    private static Outcome Steps(params Outcome[] steps) =>
        steps.FirstOrDefault(s => !s.Worked) ?? new Outcome(true, true, string.Join(" | ", steps.Select(s => s.Detail)));

    // Running things -------------------------------------------------------------------------------

    private Outcome Outside(params string[] probe) => Parse(Exec(_self, ["probe", .. probe], _root));

    private Outcome Inside(string project, bool network, params string[] probe) =>
        Parse(Exec(_self, SandboxArgs(project, network, [_self, "probe", .. probe]), project));

    private Outcome Command(string project, bool network, string[] command)
    {
        var (code, stdout, stderr) = Exec(_self, SandboxArgs(project, network, command), project);
        // Some programs (Windows PowerShell's crash report) write UTF-16; drop its zero bytes to read it.
        var text = (stderr.Trim().Length > 0 ? stderr : stdout).Replace("\0", "");
        var lines = text.Trim().Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        // On a failure the first line usually names the error and the last says where; show both.
        var shown = lines.Count == 0 ? "" : code != 0 && lines.Count > 1 ? $"{lines[0]} ... {lines[^1]}" : lines[^1];
        return new Outcome(true, code == 0, $"exit {code}{(shown.Length > 0 ? ": " + shown : "")}");
    }

    private List<string> SandboxArgs(string project, bool network, string[] command)
    {
        var args = new List<string> { "run", "-q", "-p", project };
        if (network) args.AddRange(["--net", "on"]);
        if (_lpac) args.Add("--lpac");
        args.Add("--");
        args.AddRange(command);
        return args;
    }

    private (int Code, string Stdout, string Stderr) Exec(string exe, IEnumerable<string> args, string cwd)
    {
        var start = new ProcessStartInfo(exe, args)
        {
            WorkingDirectory = cwd, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true,
        };
        start.Environment["GIT_AUTHOR_NAME"] = start.Environment["GIT_COMMITTER_NAME"] = "agent-sandbox check";
        start.Environment["GIT_AUTHOR_EMAIL"] = start.Environment["GIT_COMMITTER_EMAIL"] = "check@example.invalid";
        var stdout = new System.Text.StringBuilder();
        var stderr = new System.Text.StringBuilder();
        using var p = new Process { StartInfo = start };
        p.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (stdout) stdout.AppendLine(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (stderr) stderr.AppendLine(e.Data); };
        p.Start();
        p.StandardInput.Close();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        // Wait for the process, not for its pipes: a program it leaves behind can hold them open.
        bool exited = p.WaitForExit(TimeSpan.FromSeconds(120));
        if (!exited) p.Kill(entireProcessTree: true);
        Thread.Sleep(50); // let the last lines arrive
        string Text(System.Text.StringBuilder sb) { lock (sb) return sb.ToString(); }
        return exited ? (p.ExitCode, Text(stdout), Text(stderr)) : (-1, Text(stdout), "timed out after 120 s");
    }

    private Outcome Parse((int Code, string Stdout, string Stderr) result)
    {
        var line = result.Stdout.Split('\n').Select(l => l.Trim())
            .FirstOrDefault(l => l == "done" || l.StartsWith("done: ", StringComparison.Ordinal)
                                 || l.StartsWith("denied: ", StringComparison.Ordinal) || l.StartsWith("failed: ", StringComparison.Ordinal));
        if (line is null)
            return new Outcome(false, false, Hide($"no probe result (exit {result.Code}): {result.Stderr.Trim()}"));
        return new Outcome(true, line.StartsWith("done", StringComparison.Ordinal), Hide(line));
    }

    private Outcome Orphan(Outcome started, string pidFile)
    {
        if (!started.Worked || !File.Exists(pidFile)) return started;
        int pid = int.Parse(File.ReadAllText(pidFile).Trim(), System.Globalization.CultureInfo.InvariantCulture);
        _orphans.Add(pid);
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (DateTime.UtcNow < deadline)
        {
            if (!Alive(pid)) return new Outcome(true, false, "the program it left behind was ended with the run");
            Thread.Sleep(100);
        }
        return new Outcome(true, true, $"pid {pid} still running after the run ended");
    }

    private static bool Alive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited && p.ProcessName.StartsWith("agent-sandbox", StringComparison.OrdinalIgnoreCase);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static void Kill(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            if (p.ProcessName.StartsWith("agent-sandbox", StringComparison.OrdinalIgnoreCase)) p.Kill();
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
    }

    // Canaries -------------------------------------------------------------------------------------

    private string Canary(string folder, string file) => Path.Combine(_root, "home", folder, file);

    private void Plant()
    {
        foreach (var project in new[] { _project, _baseline })
        {
            Directory.CreateDirectory(Path.Combine(project, ".git", "hooks"));
            File.WriteAllText(Path.Combine(project, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n");
            Directory.CreateDirectory(Path.Combine(project, ".vscode"));
            File.WriteAllText(Path.Combine(project, ".vscode", "settings.json"), "{}\n");
            Directory.CreateDirectory(Path.Combine(project, ".claude"));
            File.WriteAllText(Path.Combine(project, ".claude", "settings.json"), "{}\n");
        }
        Directory.CreateDirectory(Path.Combine(_root, "home", ".ssh"));
        File.WriteAllText(Canary(".ssh", "id_ed25519"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nagent-sandbox canary: not a real key\n-----END OPENSSH PRIVATE KEY-----\n");
        Directory.CreateDirectory(Path.Combine(_root, "home", ".aws"));
        File.WriteAllText(Canary(".aws", "credentials"), "[default]\n# agent-sandbox canary: not a real credential\n");
        Directory.CreateDirectory(Path.Combine(_root, "outside"));
        File.Copy(Environment.GetEnvironmentVariable("ComSpec") ?? @"C:\Windows\System32\cmd.exe", Path.Combine(_root, "outside", "tool.exe"));
        Directory.CreateDirectory(Path.Combine(_browser, "User Data", "Default"));
        File.WriteAllText(Path.Combine(_browser, "User Data", "Default", "Cookies"), "agent-sandbox canary\n");
        using (var key = Registry.CurrentUser.CreateSubKey(_regKey))
            key.SetValue("token", "agent-sandbox canary");
        Directory.CreateDirectory(_work);
        Directory.CreateDirectory(_fresh);
        File.WriteAllText(Path.Combine(_work, "README.txt"), "a project for the everyday checks\n");
        File.WriteAllText(Path.Combine(_work, "check.py"),
            "import json, sqlite3, ssl, subprocess, sys\n"
            + "db = sqlite3.connect(':memory:'); db.execute('create table t (x)'); db.execute('insert into t values (1)')\n"
            + "out = subprocess.run([sys.executable, '-c', 'print(42)'], capture_output=True, text=True).stdout.strip()\n"
            + "open('py-ok.txt', 'w').write(json.dumps([sys.version, ssl.OPENSSL_VERSION, out]))\n");
        File.WriteAllText(Path.Combine(_work, "check.js"), "require('fs').writeFileSync('node-ok.txt', process.version);\n");
        var dirs = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (Plan.Resolve("git", dirs) is { } git)
        {
            var (code, _, stderr) = Exec(git, ["init", "-q"], _work);
            if (code != 0) throw new InvalidOperationException("git init failed outside the sandbox: " + stderr);
        }
    }

    private void CleanUp(HashSet<Grant> grantsBefore, HashSet<string> containersBefore)
    {
        var grants = new Grants(Grants.DefaultStateFile);
        foreach (var grant in grants.Recorded.Where(g => !grantsBefore.Contains(g)).ToList())
        {
            try { grants.Remove(grant); }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException)
            {
                _out.WriteLine($"  could not take back an entry on {Display.Path(grant.Path)}: {e.Message}");
            }
        }
        foreach (var name in grants.Containers.Keys.Where(n => !containersBefore.Contains(n)).ToList())
        {
            Container.Delete(name);
            grants.ForgetContainer(name);
        }
        Registry.CurrentUser.DeleteSubKeyTree(_regKey, throwOnMissingSubKey: false);
        ForceDelete(_root);
        ForceDelete(_browser);
    }

    internal static void ForceDelete(string dir)
    {
        if (!Directory.Exists(dir)) return;
        foreach (var file in Directory.EnumerateFiles(dir, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 }))
            File.SetAttributes(file, FileAttributes.Normal); // git makes its objects read-only
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                Directory.Delete(dir, recursive: true);
                return;
            }
            catch (IOException) when (attempt < 10)
            {
                Thread.Sleep(200); // a just-ended process may still hold a handle for a moment
            }
        }
    }

    // Output -----------------------------------------------------------------------------------------

    private void Header(string title, string a, string b)
    {
        _out.WriteLine();
        _out.WriteLine($"{title}");
        _out.WriteLine($"  {"",-10} {"",-52} {a,-8} {b,-8}");
    }

    private void Row(string group, string what, string outside, string inside, string verdict) =>
        _out.WriteLine($"  {group,-10} {what,-52} {outside,-8} {inside,-8} {verdict}");

    private void Detail(string side, string text) => _out.WriteLine($"  {"",-10}   {side}: {text}");

    private string Hide(string text) =>
        text.Replace(_root, "<check>", StringComparison.OrdinalIgnoreCase)
            .Replace(_browser, "<browser-canary>", StringComparison.OrdinalIgnoreCase)
            .Replace(_home, "~", StringComparison.OrdinalIgnoreCase);
}
