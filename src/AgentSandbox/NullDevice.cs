using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Principal;

namespace AgentSandbox;

/// <summary>The NUL device, which git opens as /dev/null at every start. Windows 11 lets every AppContainer
/// open it (ALL APPLICATION PACKAGES, and ALL RESTRICTED APPLICATION PACKAGES for --lpac); Windows Server
/// 2025 lets none. There `setup` adds one entry for the tools capability, as it does for tool folders.
/// Windows builds NUL's list anew at every start, so on such a system the entry lasts until a restart.</summary>
internal static class NullDevice
{
    public const string Name = @"\\.\NUL";

    /// <summary>What Windows 11 gives every AppContainer on NUL: read and write data, attributes, synchronize.</summary>
    public const int Rights = 0x1201bf;

    private const int ReadWriteData = 0x3;

    /// <summary>Whether a sandbox can open NUL: every container (or every restricted one) may, or the tools
    /// capability may.</summary>
    public static bool OpenFor(string toolsSid, bool lessPrivileged) =>
        Allows(lessPrivileged ? "S-1-15-2-2" : "S-1-15-2-1") || Allows(toolsSid);

    /// <summary>Whether Windows itself opens NUL to every kind of container, so setup has nothing to do.</summary>
    public static bool OpenToAllContainers => Allows("S-1-15-2-1") && Allows("S-1-15-2-2");

    public static bool Allows(string sid)
    {
        var target = new SecurityIdentifier(sid);
        var dacl = Read().DiscretionaryAcl;
        return dacl is null || dacl.OfType<CommonAce>().Any(a => a.AceQualifier == AceQualifier.AccessAllowed
            && a.SecurityIdentifier == target && (a.AccessMask & ReadWriteData) == ReadWriteData);
    }

    /// <summary>Adds the entry for this SID unless it is there. Needs an administrator.</summary>
    public static bool Add(string sid) => Edit(dacl =>
    {
        if (Allows(sid)) return false;
        dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, Rights, new SecurityIdentifier(sid), false, null));
        return true;
    });

    /// <summary>Takes this SID's entries off NUL. Needs an administrator.</summary>
    public static bool Remove(string sid) => Edit(dacl =>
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

    private static unsafe RawSecurityDescriptor Read()
    {
        nint handle = Open(Native.READ_CONTROL);
        try
        {
            nint descriptor;
            uint error = Native.GetSecurityInfo(handle, Native.SE_KERNEL_OBJECT, Native.DACL_SECURITY_INFORMATION,
                null, null, null, null, &descriptor);
            if (error != 0) throw new Win32Exception((int)error, "reading the access list of NUL");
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

    private static unsafe bool Edit(Func<RawAcl, bool> change)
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
                if (error == 5) throw new UnauthorizedAccessException("only an administrator may change who can open NUL");
                if (error != 0) throw new Win32Exception((int)error, "changing the access list of NUL");
            }
        }
        finally { Native.CloseHandle(handle); }
        return true;
    }

    private static nint Open(uint access)
    {
        nint handle = Native.CreateFile(Name, access, Native.FILE_SHARE_READ_WRITE, 0, Native.OPEN_EXISTING, 0, 0);
        if (handle == -1)
        {
            int error = System.Runtime.InteropServices.Marshal.GetLastPInvokeError();
            if (error == 5) throw new UnauthorizedAccessException("only an administrator may change who can open NUL");
            throw new Win32Exception(error, "opening NUL");
        }
        return handle;
    }
}
