namespace AgentSandbox.Tests;

internal static class Scratch
{
    public static string NewFolder() =>
        Paths.Full(Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "agent-sandbox-tests-" + Guid.NewGuid().ToString("N")[..8])).FullName);

    public static void Delete(string dir) => Check.ForceDelete(dir);
}

internal static class GuardTests
{
    [Test]
    public static void New_changed_and_deleted_files_are_reported()
    {
        var project = Scratch.NewFolder();
        try
        {
            Directory.CreateDirectory(Path.Combine(project, @".git\hooks"));
            File.WriteAllText(Path.Combine(project, @".git\config"), "[core]\n");
            File.WriteAllText(Path.Combine(project, @".git\hooks\pre-push"), "#!/bin/sh\n");
            string[] guarded = [".git/config", ".git/hooks", ".vscode"];
            var before = Guard.Snapshot(project, guarded);

            File.AppendAllText(Path.Combine(project, @".git\config"), "[core]\n\tfsmonitor = evil\n");
            File.Delete(Path.Combine(project, @".git\hooks\pre-push"));
            File.WriteAllText(Path.Combine(project, @".git\hooks\commit-msg.sample"), "a sample git never runs\n");
            Directory.CreateDirectory(Path.Combine(project, ".vscode"));
            File.WriteAllText(Path.Combine(project, @".vscode\tasks.json"), "{}\n");

            Assert.Sequence(
                ["~ .git/config  (changed)", "+ .vscode/tasks.json  (new)", "- .git/hooks/pre-push  (deleted)"],
                Guard.Diff(before, Guard.Snapshot(project, guarded)));
        }
        finally
        {
            Scratch.Delete(project);
        }
    }
}

internal static class ArgumentTests
{
    [Test]
    public static void Options_stop_at_the_command()
    {
        var o = AgentSandbox.Program.ParseRun(["--net", "on", "--env", "GH_TOKEN", "-q", "--", "claude", "--net", "off"]);
        Assert.True(o.Network && o.Quiet, "options before -- are read");
        Assert.Sequence(["GH_TOKEN"], o.KeepEnv);
        Assert.Sequence(["claude", "--net", "off"], o.Command, "everything after -- belongs to the command");
    }

    [Test]
    public static void The_first_word_that_is_not_an_option_starts_the_command()
    {
        var o = AgentSandbox.Program.ParseRun(["--tool", "uv", "codex", "exec", "-q"]);
        Assert.Sequence(["uv"], o.Tools);
        Assert.Sequence(["codex", "exec", "-q"], o.Command);
    }

    [Test]
    public static void Bad_options_are_usage_errors()
    {
        Assert.Throws<UsageException>(() => AgentSandbox.Program.ParseRun(["--net", "maybe", "x"]), "--net takes on or off");
        Assert.Throws<UsageException>(() => AgentSandbox.Program.ParseRun(["--wat", "x"]), "unknown option");
        Assert.Throws<UsageException>(() => AgentSandbox.Program.ParseRun(["--read"]), "an option missing its value");
    }

    [Test]
    public static void Short_names_are_spelled_out()
    {
        var dir = Scratch.NewFolder();
        try
        {
            var full = Path.Combine(dir, "a folder with a long name");
            Directory.CreateDirectory(full);
            var shortName = ShortName(full);
            Assert.Equal(full, Paths.Full(shortName), "a TEMP-style 8.3 path names the same folder");
            Assert.Equal(Plan.ContainerNameFor(full), Plan.ContainerNameFor(shortName), "and gets the same container");
        }
        finally
        {
            Scratch.Delete(dir);
        }
    }

    private static unsafe string ShortName(string path)
    {
        var buffer = new char[1024];
        fixed (char* b = buffer)
        {
            uint n = GetShortPathName(path, b, (uint)buffer.Length);
            return n == 0 ? path : new string(b, 0, (int)n);
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "GetShortPathNameW", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern unsafe uint GetShortPathName(string longPath, char* shortPath, uint length);
}

internal static class DeviceTests
{
    [Test]
    public static void Reads_who_may_open_each_device()
    {
        // SYSTEM may open them on every Windows; a SID nobody uses may not. Whether containers may differs:
        // Windows 11 opens them to every container, Windows Server 2025 doesn't, so that is reported, not asserted.
        foreach (var device in Device.All)
        {
            Assert.True(device.Allows("S-1-5-18"), $"SYSTEM can open {device.Name}");
            Assert.True(!device.Allows("S-1-15-3-1024-1-2-3-4-5-6-7-8"), $"an unused capability can't open {device.Name}");
            Console.WriteLine($"    {device.Name} open to every container here: {device.OpenToAllContainers}");
        }
    }
}
