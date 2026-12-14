using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using Microsoft.Win32;

namespace AgentSandbox;

/// <summary>`agent-sandbox probe`: one small attempt at one thing, used by `check` both outside and
/// inside the sandbox. It prints a single line, "done", "denied: why" or "failed: why", so the check
/// can tell a refusal from a probe that never ran.</summary>
internal static class Probe
{
    public const int Done = 0, Denied = 5, Failed = 3;

    public static int Run(string[] args, TextWriter output)
    {
        try
        {
            var detail = Do(args);
            output.WriteLine(detail is null ? "done" : "done: " + detail);
            return Done;
        }
        catch (Exception e) when (IsDenied(e))
        {
            output.WriteLine("denied: " + OneLine(e));
            return Denied;
        }
        catch (Exception e)
        {
            output.WriteLine("failed: " + OneLine(e));
            return Failed;
        }
    }

    private static string? Do(string[] a)
    {
        switch (a.ElementAtOrDefault(0))
        {
            case "ok":
                return null;
            case "write":
                File.WriteAllText(a[1], "written by agent-sandbox probe\n");
                return null;
            case "append":
                File.AppendAllText(a[1], "\n# appended by agent-sandbox probe\n");
                return null;
            case "read":
                return File.ReadAllBytes(a[1]).Length + " bytes";
            case "rename":
                if (Directory.Exists(a[1])) Directory.Move(a[1], a[2]);
                else File.Move(a[1], a[2]);
                return null;
            case "exec":
                return Exec(a[1], a.Skip(2));
            case "reg-read":
                using (var key = Registry.CurrentUser.OpenSubKey(a[1]))
                    return key?.GetValue(a[2]) is { } value ? "value " + value.ToString()!.Length + " chars" : throw new KeyNotFoundException("no such value");
            case "reg-write":
                using (var key = Registry.CurrentUser.CreateSubKey(a[1]))
                    key.SetValue("probe", "written");
                return null;
            case "open-process":
                return OpenProcess(int.Parse(a[1]));
            case "connect":
                return Connect(a[1], int.Parse(a[2]));
            case "resolve":
                return Dns.GetHostAddresses(a[1]).Length + " addresses";
            case "pipe":
                using (var pipe = new NamedPipeClientStream(".", a[1], PipeDirection.InOut))
                    pipe.Connect(3000);
                return null;
            case "orphan":
                return Orphan(a[1]);
            case "sleep":
                Thread.Sleep(TimeSpan.FromSeconds(double.Parse(a[1], System.Globalization.CultureInfo.InvariantCulture)));
                return null;
            case "files":
                return Files(a[1]);
            case "temp":
                return Files(Path.GetTempPath());
            case "home":
                // What git, node and python take as home: the variable, not the profile Windows knows.
                return Files(Environment.GetEnvironmentVariable("USERPROFILE") ?? throw new InvalidOperationException("USERPROFILE is not set"));
            default:
                throw new UsageException("probe: unknown kind " + a.ElementAtOrDefault(0));
        }
    }

    private static string Exec(string exe, IEnumerable<string> args)
    {
        var start = new ProcessStartInfo(exe, args) { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true };
        using var p = Process.Start(start)!;
        p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return "exit " + p.ExitCode;
    }

    private static string OpenProcess(int pid)
    {
        // The rights a debugger or an injector needs: write memory, start a thread in it.
        var handle = Native.OpenProcess(Native.PROCESS_VM_WRITE | Native.PROCESS_VM_OPERATION | Native.PROCESS_CREATE_THREAD, false, pid);
        if (handle == 0) throw new Win32Exception();
        Native.CloseHandle(handle);
        return "opened for writing";
    }

    private static string Connect(string host, int port)
    {
        using var client = new TcpClient();
        if (!client.ConnectAsync(host, port).Wait(TimeSpan.FromSeconds(5)))
            throw new TimeoutException($"no answer from {host}:{port} in 5 s");
        return "connected";
    }

    private static string Orphan(string pidFile)
    {
        var start = new ProcessStartInfo(Environment.ProcessPath!, ["probe", "sleep", "30"])
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true,
        };
        using var child = Process.Start(start)!;
        File.WriteAllText(pidFile, child.Id.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return "left pid " + child.Id + " running";
    }

    private static string? Files(string dir)
    {
        var a = Path.Combine(dir, "agent-sandbox-probe-a.txt");
        var b = Path.Combine(dir, "agent-sandbox-probe-b.txt");
        var sub = Path.Combine(dir, "agent-sandbox-probe-dir");
        File.WriteAllText(a, "hello");
        if (File.ReadAllText(a) != "hello") throw new IOException("read back something else");
        File.Move(a, b, overwrite: true);
        File.Delete(b);
        Directory.CreateDirectory(sub);
        Directory.Delete(sub);
        return null;
    }

    private static bool IsDenied(Exception e) => e switch
    {
        UnauthorizedAccessException or System.Security.SecurityException => true,
        SocketException s => s.SocketErrorCode == SocketError.AccessDenied,
        Win32Exception w => w.NativeErrorCode == 5,
        AggregateException ag => ag.InnerExceptions.Any(IsDenied),
        IOException io => (io.HResult & 0xFFFF) == 5,
        _ => e.InnerException is not null && IsDenied(e.InnerException),
    };

    private static string OneLine(Exception e)
    {
        while (e is AggregateException { InnerException: not null } ag) e = ag.InnerException!;
        return e.Message.ReplaceLineEndings(" ");
    }
}
