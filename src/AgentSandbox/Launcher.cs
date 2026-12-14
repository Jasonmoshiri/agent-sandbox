using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace AgentSandbox;

internal sealed record LaunchSpec(
    string ContainerSid,
    IReadOnlyList<string> CapabilitySids,
    string CommandLine,
    string WorkingDirectory,
    IReadOnlyDictionary<string, string> Environment,
    bool LessPrivileged = false);

/// <summary>Starts one process inside an AppContainer, in a job that takes every child down with it,
/// and waits for it. The process shares this console (or pipes) for input and output.</summary>
internal static unsafe class Launcher
{
    public static int Run(LaunchSpec spec)
    {
        var sids = new List<nint>();
        nint attributes = 0, job = 0;
        var pi = default(Native.PROCESS_INFORMATION);
        try
        {
            var container = ToSid(spec.ContainerSid, sids);
            var caps = stackalloc Native.SID_AND_ATTRIBUTES[Math.Max(1, spec.CapabilitySids.Count)];
            for (int i = 0; i < spec.CapabilitySids.Count; i++)
                caps[i] = new Native.SID_AND_ATTRIBUTES { Sid = ToSid(spec.CapabilitySids[i], sids), Attributes = Native.SE_GROUP_ENABLED };
            var security = new Native.SECURITY_CAPABILITIES
            {
                AppContainerSid = container,
                Capabilities = spec.CapabilitySids.Count > 0 ? caps : null,
                CapabilityCount = (uint)spec.CapabilitySids.Count,
            };

            // Only the three standard handles cross over, nothing else this process holds.
            var handles = new List<nint>();
            foreach (var which in new[] { Native.STD_INPUT_HANDLE, Native.STD_OUTPUT_HANDLE, Native.STD_ERROR_HANDLE })
            {
                var h = Native.GetStdHandle(which);
                if (h != 0 && h != -1 && !handles.Contains(h) && Native.SetHandleInformation(h, Native.HANDLE_FLAG_INHERIT, Native.HANDLE_FLAG_INHERIT))
                    handles.Add(h);
            }
            var handleArray = stackalloc nint[Math.Max(1, handles.Count)];
            for (int i = 0; i < handles.Count; i++) handleArray[i] = handles[i];
            uint lpac = Native.PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;

            int count = 1 + (handles.Count > 0 ? 1 : 0) + (spec.LessPrivileged ? 1 : 0);
            nint size = 0;
            Native.InitializeProcThreadAttributeList(0, count, 0, ref size);
            attributes = Marshal.AllocHGlobal(size);
            if (!Native.InitializeProcThreadAttributeList(attributes, count, 0, ref size))
                throw new Win32Exception();
            if (!Native.UpdateProcThreadAttribute(attributes, 0, Native.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    &security, sizeof(Native.SECURITY_CAPABILITIES), 0, 0))
                throw new Win32Exception();
            if (handles.Count > 0 && !Native.UpdateProcThreadAttribute(attributes, 0, Native.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    handleArray, handles.Count * sizeof(nint), 0, 0))
                throw new Win32Exception();
            if (spec.LessPrivileged && !Native.UpdateProcThreadAttribute(attributes, 0,
                    Native.PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &lpac, sizeof(uint), 0, 0))
                throw new Win32Exception();

            var si = new Native.STARTUPINFOEX { lpAttributeList = attributes };
            si.StartupInfo.cb = sizeof(Native.STARTUPINFOEX);
            if (handles.Count > 0)
            {
                si.StartupInfo.dwFlags = Native.STARTF_USESTDHANDLES;
                si.StartupInfo.hStdInput = Native.GetStdHandle(Native.STD_INPUT_HANDLE);
                si.StartupInfo.hStdOutput = Native.GetStdHandle(Native.STD_OUTPUT_HANDLE);
                si.StartupInfo.hStdError = Native.GetStdHandle(Native.STD_ERROR_HANDLE);
            }

            job = Native.CreateJobObject(0, 0);
            if (job == 0) throw new Win32Exception();
            var limits = new Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limits.BasicLimitInformation.LimitFlags = Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!Native.SetInformationJobObject(job, Native.JobObjectExtendedLimitInformation, &limits,
                    (uint)sizeof(Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))
                throw new Win32Exception();

            var commandLine = (spec.CommandLine + '\0').ToCharArray();
            var environment = EnvironmentBlock(spec.Environment);
            fixed (char* cmd = commandLine)
            fixed (char* env = environment)
            {
                if (!Native.CreateProcess(null, cmd, 0, 0, handles.Count > 0,
                        Native.EXTENDED_STARTUPINFO_PRESENT | Native.CREATE_UNICODE_ENVIRONMENT | Native.CREATE_SUSPENDED,
                        env, spec.WorkingDirectory, ref si, out pi))
                    throw new Win32Exception(Marshal.GetLastPInvokeError(), $"could not start: {spec.CommandLine}");
            }
            if (!Native.AssignProcessToJobObject(job, pi.hProcess))
            {
                var error = new Win32Exception();
                Native.TerminateJobObject(job, 1);
                throw error;
            }
            Native.ResumeThread(pi.hThread);

            ConsoleCancelEventHandler ignore = (_, e) => e.Cancel = true; // Ctrl+C belongs to the agent
            Console.CancelKeyPress += ignore;
            try
            {
                Native.WaitForSingleObject(pi.hProcess, Native.INFINITE);
            }
            finally
            {
                Console.CancelKeyPress -= ignore;
            }
            Native.GetExitCodeProcess(pi.hProcess, out var code);
            return unchecked((int)code);
        }
        finally
        {
            if (pi.hThread != 0) Native.CloseHandle(pi.hThread);
            if (pi.hProcess != 0) Native.CloseHandle(pi.hProcess);
            if (job != 0) Native.CloseHandle(job); // ends whatever the agent left running
            if (attributes != 0)
            {
                Native.DeleteProcThreadAttributeList(attributes);
                Marshal.FreeHGlobal(attributes);
            }
            foreach (var s in sids) Native.LocalFree(s);
        }
    }

    private static nint ToSid(string text, List<nint> owned)
    {
        if (!Native.ConvertStringSidToSidW(text, out var sid))
            throw new Win32Exception(Marshal.GetLastPInvokeError(), $"bad SID {text}");
        owned.Add(sid);
        return sid;
    }

    internal static char[] EnvironmentBlock(IReadOnlyDictionary<string, string> environment)
    {
        var sb = new StringBuilder();
        foreach (var (key, value) in environment.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
            sb.Append(key).Append('=').Append(value).Append('\0');
        sb.Append('\0');
        return sb.ToString().ToCharArray();
    }
}
