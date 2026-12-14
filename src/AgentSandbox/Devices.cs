using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Principal;

namespace AgentSandbox;

/// <summary>Windows devices that git opens and that Windows Server, unlike Windows 11, keeps closed to every
/// AppContainer. git opens NUL as /dev/null at every start, and finds its working folder through the mount
/// point manager when a sandbox may not list the folders above it. Windows 11 opens both to every container
/// (ALL APPLICATION PACKAGES, and ALL RESTRICTED APPLICATION PACKAGES for --lpac); Windows Server 2025 opens
/// neither. There `setup` adds one entry for the tools capability to each, as it does for tool folders.
/// Windows builds a device's list anew at every start, so on such a system the entries last until a restart.</summary>
internal sealed record Device(string Name, string Label, int Rights)
{
    /// <summary>What Windows 11 gives every AppContainer on each.</summary>
    public static readonly Device[] All =
    [
        new(@"\\.\NUL", "NUL (git's /dev/null)", 0x1201bf),                       // read and write data, attributes, synchronize
        new(@"\\.\MountPointManager", "the mount point manager (git finds its folder through it)", 0x1200a0), // execute: attributes, synchronize
    ];

    /// <summary>Whether a sandbox can open every one: all containers (or all restricted ones) may, or the tools
    /// capability may.</summary>
    public static bool AllOpenFor(string toolsSid, bool lessPrivileged) =>
        All.All(d => d.Allows(lessPrivileged ? "S-1-15-2-2" : "S-1-15-2-1") || d.Allows(toolsSid));

    /// <summary>Whether Windows itself opens this device to every kind of container, so setup has nothing to do.</summary>
    public bool OpenToAllContainers => Allows("S-1-15-2-1") && Allows("S-1-15-2-2");

    public bool Allows(string sid)
    {
        var target = new SecurityIdentifier(sid);
        var dacl = Read().DiscretionaryAcl;
        return dacl is null || dacl.OfType<CommonAce>().Any(a => a.AceQualifier == AceQualifier.AccessAllowed
            && a.SecurityIdentifier == target && (a.AccessMask & Rights) == Rights);
    }

    /// <summary>Adds the entry for this SID unless it is there. Needs an administrator.</summary>
    public bool Add(string sid) => Edit(dacl =>
    {
        if (Allows(sid)) return false;
        dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, Rights, new SecurityIdentifier(sid), false, null));
        return true;
    });

    /// <summary>Takes this SID's entries off the device. Needs an administrator.</summary>
    public bool Remove(string sid) => Edit(dacl =>
    {
        var target = new SecurityIdentifier(sid);
        bool removed = false;
        for (int i = dacl.Count - 1; i >= 0; i--)
        {
            if (dacl[i] is KnownAce ace && ace.SecurityIdentifier == target)
            {
                dacl.RemoveAce(i);
                removed = true;
            }
        }
        return removed;
    });

    private unsafe RawSecurityDescriptor Read()
    {
        nint handle = Open(Native.READ_CONTROL);
        try
        {
            nint descriptor;
            uint error = Native.GetSecurityInfo(handle, Native.SE_KERNEL_OBJECT, Native.DACL_SECURITY_INFORMATION,
                null, null, null, null, &descriptor);
            if (error != 0) throw new Win32Exception((int)error, $"reading the access list of {Name}");
            try
            {
                var bytes = new byte[Native.GetSecurityDescriptorLength(descriptor)];
                System.Runtime.InteropServices.Marshal.Copy(descriptor, bytes, 0, bytes.Length);
                return new RawSecurityDescriptor(bytes, 0);
            }
            finally { Native.LocalFree(descriptor); }
        }
        finally { Native.CloseHandle(handle); }
    }

    private unsafe bool Edit(Func<RawAcl, bool> change)
    {
        var dacl = Read().DiscretionaryAcl;
        if (dacl is null || !change(dacl)) return false;
        var bytes = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(bytes, 0);
        nint handle = Open(Native.READ_CONTROL | Native.WRITE_DAC);
        try
        {
            fixed (byte* acl = bytes)
            {
                uint error = Native.SetSecurityInfo(handle, Native.SE_KERNEL_OBJECT, Native.DACL_SECURITY_INFORMATION, 0, 0, acl, 0);
                if (error == 5) throw new UnauthorizedAccessException($"only an administrator may change who can open {Name}");
                if (error != 0) throw new Win32Exception((int)error, $"changing the access list of {Name}");
            }
        }
        finally { Native.CloseHandle(handle); }
        return true;
    }

    private nint Open(uint access)
    {
        nint handle = Native.CreateFile(Name, access, Native.FILE_SHARE_READ_WRITE, 0, Native.OPEN_EXISTING, 0, 0);
        if (handle == -1)
        {
            int error = System.Runtime.InteropServices.Marshal.GetLastPInvokeError();
            if (error == 5) throw new UnauthorizedAccessException($"only an administrator may change who can open {Name}");
            throw new Win32Exception(error, $"opening {Name}");
        }
        return handle;
    }
}
