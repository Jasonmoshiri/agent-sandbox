using System.Text;

namespace AgentSandbox;

/// <summary>Turns a program and its arguments back into the one string CreateProcess takes.</summary>
internal static class CommandLine
{
    /// <summary>A command line for a resolved program. Batch files (.cmd, .bat) run through cmd.exe, which
    /// reads % and quotes its own way, so arguments with those characters are refused rather than guessed
    /// at.</summary>
    public static string For(string exe, IReadOnlyList<string> args)
    {
        var ext = Path.GetExtension(exe);
        if (ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase) || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var a in args)
            {
                if (a.IndexOfAny(['%', '"', '\r', '\n']) >= 0)
                    throw new UsageException($"{Path.GetFileName(exe)} is a batch file, and cmd.exe would read this argument its own way: {a}");
            }
            var comspec = Environment.GetEnvironmentVariable("ComSpec") ?? @"C:\Windows\System32\cmd.exe";
            var inner = string.Join(' ', args.Prepend(exe).Select(BatchQuote));
            return $"{Quote(comspec)} /d /s /c \"{inner}\"";
        }
        return string.Join(' ', args.Prepend(exe).Select(Quote));
    }

    /// <summary>Quotes one argument so CommandLineToArgvW and the C runtime read it back unchanged.</summary>
    public static string Quote(string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny([' ', '\t', '\n', '\v', '"']) < 0)
            return arg;
        var sb = new StringBuilder("\"");
        for (int i = 0; ; i++)
        {
            int backslashes = 0;
            while (i < arg.Length && arg[i] == '\\')
            {
                i++;
                backslashes++;
            }
            if (i == arg.Length)
            {
                sb.Append('\\', backslashes * 2);
                break;
            }
            if (arg[i] == '"')
                sb.Append('\\', backslashes * 2 + 1).Append('"');
            else
                sb.Append('\\', backslashes).Append(arg[i]);
        }
        return sb.Append('"').ToString();
    }

    // Inside double quotes cmd.exe leaves & | < > ^ alone; % and " were refused above.
    private static string BatchQuote(string arg) =>
        arg.Length > 0 && arg.IndexOfAny([' ', '\t', '&', '|', '<', '>', '^', '(', ')', ',', ';', '=', '!']) < 0
            ? arg
            : "\"" + arg + "\"";
}
