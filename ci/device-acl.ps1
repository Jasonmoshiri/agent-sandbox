# Prints who may open the devices git opens: NUL (its /dev/null, at every start) and the mount point
# manager (to name its working folder). Inside an AppContainer each needs an entry for ALL APPLICATION
# PACKAGES (AC), S-1-15-2-2 with --lpac, or a capability the sandbox carries.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NulAcl {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
  [DllImport("advapi32.dll")]
  static extern uint GetSecurityInfo(IntPtr h, int type, uint info, out IntPtr o, out IntPtr g, out IntPtr d, out IntPtr s, out IntPtr sd);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
  static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, uint info, out IntPtr str, out uint len);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  public static string Dacl(string name) {
    IntPtr h = CreateFileW(name, 0x00020000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h == new IntPtr(-1)) return "could not open: error " + Marshal.GetLastWin32Error();
    IntPtr o, g, d, s, sd;
    uint r = GetSecurityInfo(h, 6, 4, out o, out g, out d, out s, out sd);
    CloseHandle(h);
    if (r != 0) return "GetSecurityInfo failed: " + r;
    IntPtr str; uint len;
    ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, out str, out len);
    return Marshal.PtrToStringUni(str);
  }
}
'@
$os = Get-CimInstance Win32_OperatingSystem
"$($os.Caption) $($os.Version)"
foreach ($name in '\\.\NUL', '\\.\MountPointManager') { "$($name): $([NulAcl]::Dacl($name))" }
