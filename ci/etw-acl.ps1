# Temporary: prints who may register the event providers PowerShell registers at start, and the default
# that covers every provider without its own entry. Registering needs TRACELOG_REGISTER_GUIDS (0x800).
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CapSid {
  [DllImport("kernelbase.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool DeriveCapabilitySidsFromName(string name, out IntPtr groupSids, out uint groupCount, out IntPtr sids, out uint count);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
  static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr str);
  public static string Of(string name) {
    IntPtr g, s; uint gc, c;
    if (!DeriveCapabilitySidsFromName(name, out g, out gc, out s, out c)) return "error " + Marshal.GetLastWin32Error();
    IntPtr str; ConvertSidToStringSidW(Marshal.ReadIntPtr(s), out str);
    return Marshal.PtrToStringUni(str);
  }
}
'@
$os = Get-CimInstance Win32_OperatingSystem
"$($os.Caption) $($os.Version)"
foreach ($cap in 'lpacInstrumentation', 'lpacAppExperience', 'lpacCom') { "capability $cap = $([CapSid]::Of($cap))" }
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Security'
$guids = [ordered]@{
  'default (providers without their own entry)' = '0811c1af-7a07-4a06-82ed-869455cdf713'
  'Microsoft-Windows-PowerShell (5.1)'          = 'a0c1853b-5c40-4b15-8766-3cf1c58f985a'
  'PowerShellCore (7)'                          = 'f90714a8-5509-434a-bf6d-b1624c8a19a2'
}
$values = Get-Item $key
foreach ($k in $guids.Keys) {
  $g = $guids[$k]
  $name = $values.GetValueNames() | Where-Object { $_ -ieq $g }
  if (-not $name) { "$k {$g}: no entry of its own"; continue }
  $bytes = $values.GetValue($name)
  $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor($bytes, 0)
  "$k {$g}:"
  foreach ($ace in $sd.DiscretionaryAcl) {
    $reg = if ($ace.AccessMask -band 0x800) { 'REGISTER' } else { '' }
    "  {0,-10} 0x{1:x8} {2} {3}" -f $ace.AceType, $ace.AccessMask, $ace.SecurityIdentifier, $reg
  }
}
