using System.Runtime.InteropServices;

namespace AgentSandbox.Tests;

internal static partial class CommandLineTests
{
    [LibraryImport("shell32.dll", EntryPoint = "CommandLineToArgvW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CommandLineToArgv(string commandLine, out int count);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint memory);

    // What a C program started with this command line would see as argv.
    private static List<string> Split(string commandLine)
    {
        var argv = CommandLineToArgv(commandLine, out int count);
        try
        {
            return Enumerable.Range(0, count).Select(i => Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, i * nint.Size))!).ToList();
        }
        finally
        {
            LocalFree(argv);
        }
    }

    [Test]
    public static void Arguments_survive_the_round_trip()
    {
        string[] args =
        [
            "plain", "two words", "", "say \"hi\"", @"C:\dir\", @"C:\dir with space\", @"back\\slash", @"x\""y", "tab\there",
            @"\\server\share", "trailing\\", "a\"\"b", "--flag=va lue",
        ];
        var line = CommandLine.For(@"C:\tools\agent.exe", args);
        Assert.Sequence([@"C:\tools\agent.exe", .. args], Split(line));
    }

    [Test]
    public static void Plain_arguments_stay_unquoted()
    {
        Assert.Equal(@"C:\t\a.exe --version -q", CommandLine.For(@"C:\t\a.exe", ["--version", "-q"]));
    }

    [Test]
    public static void Batch_files_run_through_cmd()
    {
        var line = CommandLine.For(@"C:\node\npm.cmd", ["install", "left-pad", "a&b"]);
        Assert.True(line.Contains(" /d /s /c \""), "cmd.exe is called with /d /s /c");
        Assert.True(line.EndsWith("C:\\node\\npm.cmd install left-pad \"a&b\"\""), "the & stays inside quotes: " + line);
    }

    [Test]
    public static void Batch_files_refuse_what_cmd_would_reinterpret()
    {
        foreach (var bad in new[] { "%PATH%", "say \"hi\"", "two\nlines" })
            Assert.Throws<UsageException>(() => CommandLine.For(@"C:\node\npm.cmd", [bad]), $"refuses {bad}");
    }

    [Test]
    public static void Environment_block_is_sorted_and_double_terminated()
    {
        var block = new string(Launcher.EnvironmentBlock(new Dictionary<string, string> { ["b"] = "2", ["A"] = "1", ["Path"] = "x" }));
        Assert.Equal("A=1\0b=2\0Path=x\0\0", block);
    }
}
