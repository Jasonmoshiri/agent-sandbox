# Temporary: shows Windows PowerShell's full output inside a less-privileged container, and what its
# malware-scan hook (AMSI) loads, to see why it crashes at exit on Windows Server.
param([string]$Exe)
$Exe = (Resolve-Path $Exe).Path
$dir = Join-Path $HOME '.ps-diag'
New-Item -ItemType Directory -Force $dir | Out-Null
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$runs = @(
  @($ps, '-NoProfile', '-NonInteractive', '-Command', "'hello'; Set-Content d.txt ok; Get-Content d.txt"),
  @($ps, '-NoProfile', '-NonInteractive', '-Command', "'plain'"),
  @('pwsh.exe', '-NoProfile', '-NonInteractive', '-Command', "'pwsh 7'; `$PSVersionTable.PSVersion.ToString()")
)
foreach ($mode in @(@(), @('--lpac'))) {
  foreach ($r in $runs) {
    "=== $(if ($mode) { 'lpac' } else { 'normal' }): $($r[0] | Split-Path -Leaf) $($r[-1])"
    $out = & $Exe run -q -p $dir @mode '--' @r 2>&1 | ForEach-Object { "$_".Replace("`0", '') }
    "exit $LASTEXITCODE"
    $out | Where-Object { $_.Trim() } | ForEach-Object { "  $_" }
    "file written: $(Test-Path (Join-Path $dir 'd.txt'))"
    Remove-Item (Join-Path $dir 'd.txt') -ErrorAction SilentlyContinue
  }
}
'=== AMSI providers'
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue | ForEach-Object {
  $id = $_.PSChildName
  $dll = (Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$id\InprocServer32" -ErrorAction SilentlyContinue).'(default)'
  "$id -> $dll"
  if ($dll) {
    $path = [Environment]::ExpandEnvironmentVariables($dll.Trim('"'))
    foreach ($p in @($path, (Split-Path $path))) {
      if (Test-Path $p) { "  $p : $((Get-Acl $p).Sddl)" }
    }
  }
}
'=== Defender'
Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AMRunningMode, AMServiceEnabled, RealTimeProtectionEnabled, AMProductVersion | Format-List | Out-String
