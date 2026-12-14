using System.Runtime.InteropServices;

namespace AgentSandbox;

/// <summary>An AppContainer profile: a named identity (a SID) that Windows gives a process instead of the
/// user's full rights. The process can open only what grants that SID, a capability it holds, or "all
/// application packages".</summary>
internal sealed class Container
{
    public string Name { get; }
    public string Sid { get; }

    private Container(string name, string sid)
    {
        Name = name;
        Sid = sid;
    }

    /// <summary>Creates the profile, or opens it if it already exists.</summary>
    public static unsafe Container Open(string name, string displayName)
    {
        int hr = Native.CreateAppContainerProfile(name, displayName, displayName, null, 0, out var sid);
        if (hr == Native.HRESULT_ALREADY_EXISTS)
            hr = Native.DeriveAppContainerSidFromAppContainerName(name, out sid);
        Native.Check(hr, $"opening AppContainer profile {name}");
        try { return new Container(name, Native.SidToString(sid)); }
        finally { Native.FreeSid(sid); }
    }

    /// <summary>The profile's own folder: the one place outside its grants the container may write.</summary>
    public string Folder
    {
        get
        {
            Native.Check(Native.GetAppContainerFolderPath(Sid, out var path), "finding the AppContainer folder");
            try { return Marshal.PtrToStringUni(path)!; }
            finally { Native.CoTaskMemFree(path); }
        }
    }

    public static bool Delete(string name) => Native.DeleteAppContainerProfile(name) >= 0;

    /// <summary>The SID a profile name stands for, without creating the profile.</summary>
    public static string SidOf(string name)
    {
        Native.Check(Native.DeriveAppContainerSidFromAppContainerName(name, out var sid), $"deriving the SID of {name}");
        try { return Native.SidToString(sid); }
        finally { Native.FreeSid(sid); }
    }
}

/// <summary>Capability SIDs: extra group-like identities a container can carry.</summary>
internal static class Capabilities
{
    /// <summary>Outbound internet (and DNS). Without it the container has no network at all.</summary>
    public const string InternetClient = "S-1-15-3-1";

    /// <summary>What a less-privileged container needs to start ordinary programs: read the registry's
    /// machine settings (Winsock reads its catalog there), use the system's COM and crypto services, and
    /// register an event log (PowerShell registers one at start; Windows Server refuses it otherwise).</summary>
    public static readonly string[] LessPrivilegedBasics =
        ["registryRead", "lpacCom", "lpacCryptoServices", "lpacAppExperience", "lpacInstrumentation"];

    /// <summary>The SID Windows derives for a named custom capability.</summary>
    public static unsafe string Derive(string name)
    {
        if (!Native.DeriveCapabilitySidsFromName(name, out var groups, out var groupCount, out var caps, out var capCount))
            throw new System.ComponentModel.Win32Exception();
        try
        {
            if (capCount == 0)
                throw new InvalidOperationException($"no capability SID for {name}");
            return Native.SidToString(caps[0]);
        }
        finally
        {
            for (int i = 0; i < groupCount; i++) Native.LocalFree(groups[i]);
            for (int i = 0; i < capCount; i++) Native.LocalFree(caps[i]);
            Native.LocalFree((nint)groups);
            Native.LocalFree((nint)caps);
        }
    }
}
