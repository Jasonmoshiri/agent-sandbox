namespace AgentSandbox;

internal static class Program
{
    // First step: run a command line in an AppContainer that has been granted nothing yet, to see what breaks.
    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: agent-sandbox <command line>");
            return 2;
        }
        var container = Container.Open("agent-sandbox.first", "agent-sandbox");
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
            env[(string)e.Key] = e.Value as string ?? "";
        var commandLine = string.Join(' ', args);
        return Launcher.Run(new LaunchSpec(container.Sid, [], commandLine, Directory.GetCurrentDirectory(), env));
    }
}
