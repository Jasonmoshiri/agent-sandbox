# Prints who may open the NUL device on this system. git opens it at every start, so inside an
# AppContainer it needs an entry for ALL APPLICATION PACKAGES (AC), or S-1-15-2-2 with --lpac.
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
  public static string Dacl() {
    IntPtr h = CreateFileW(@"\\.\NUL", 0x00020000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h == new IntPtr(-1)) return "could not open NUL: error " + Marshal.GetLastWin32Error();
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
"NUL: $([NulAcl]::Dacl())"
