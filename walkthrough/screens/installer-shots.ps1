# Take the installer shots. Runs INSIDE Windows Sandbox only, started by
# installer-shots.wsb. It walks through setup.exe with window messages and saves
# the 1920x1080 pixels of the desktop around the wizard. See RUNBOOK.md.
$ErrorActionPreference = 'Stop'
$out = 'C:\Shots'
if ($env:USERNAME -ne 'WDAGUtilityAccount') { throw 'installer-shots.ps1 runs only inside Windows Sandbox' }
Start-Transcript "$out\log.txt" | Out-Null

Add-Type -AssemblyName System.Drawing
Add-Type @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class Win {
  public delegate bool Each(IntPtr h, IntPtr l);
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int i);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h, int id);
  [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each f, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, Each f, IntPtr l);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  public static string Text(IntPtr h) { var s = new StringBuilder(512); GetWindowText(h, s, 512); return s.ToString(); }
  static string Class(IntPtr h) { var s = new StringBuilder(256); GetClassName(h, s, 256); return s.ToString(); }
  // The wizard: the visible dialog with "Setup" in its title.
  public static IntPtr Wizard() {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, l) => {
      if (IsWindowVisible(h) && Class(h) == "#32770" && Text(h).Contains("Setup")) { found = h; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }
  // The visible control of a class, at any depth.
  public static IntPtr Control(IntPtr wizard, string name) {
    IntPtr found = IntPtr.Zero;
    EnumChildWindows(wizard, (h, l) => { if (IsWindowVisible(h) && Class(h) == name) { found = h; return false; } return true; }, IntPtr.Zero);
    return found;
  }
  // What the wizard's page shows, as "class: text" of each visible control.
  public static string[] Page(IntPtr wizard) {
    var list = new List<string>();
    EnumChildWindows(wizard, (h, l) => { if (IsWindowVisible(h)) list.Add(Class(h) + ": " + Text(h)); return true; }, IntPtr.Zero);
    return list.ToArray();
  }
}
'@
[void][Win]::SetProcessDPIAware()

function Wait-For([string]$what, [int]$seconds, [scriptblock]$test) {
  $end = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $end) {
    $answer = & $test
    if ($answer) { return $answer }
    Start-Sleep -Milliseconds 300
  }
  throw "gave up waiting for $what"
}
function Test-Page([string]$pattern) { [bool]([Win]::Page([Win]::Wizard()) -match $pattern) }
function Step-Wizard { [void][Win]::PostMessage([Win]::Wizard(), 0x111, [IntPtr]1, [IntPtr]::Zero) } # WM_COMMAND, the Next button
function Save-Shot([string]$name) {
  $r = New-Object Win+Rect
  [void][Win]::GetWindowRect([Win]::Wizard(), [ref]$r)
  $x = [Math]::Max(0, [Math]::Min([Win]::GetSystemMetrics(0) - 1920, [int](($r.L + $r.R) / 2) - 960))
  $y = [Math]::Max(0, [Math]::Min([Win]::GetSystemMetrics(1) - 1080, [int](($r.T + $r.B) / 2) - 540))
  $bitmap = New-Object Drawing.Bitmap 1920, 1080
  $graphics = [Drawing.Graphics]::FromImage($bitmap)
  $graphics.CopyFromScreen($x, $y, 0, 0, $bitmap.Size)
  $bitmap.Save("$out\$name.png", [Drawing.Imaging.ImageFormat]::Png)
  $graphics.Dispose(); $bitmap.Dispose()
  Write-Output "$name at $x,$y; wizard $($r.L),$($r.T) to $($r.R),$($r.B)"
  [Win]::Page([Win]::Wizard()) | ForEach-Object { Write-Output "  $($_.Substring(0, [Math]::Min(120, $_.Length)))" }
}

try {
  # The desktop takes the size of the Sandbox's window, which the host maximizes.
  Wait-For 'a desktop of at least 1920x1080' 90 { [Win]::GetSystemMetrics(0) -ge 1920 -and [Win]::GetSystemMetrics(1) -ge 1080 } | Out-Null
  Write-Output "desktop $([Win]::GetSystemMetrics(0))x$([Win]::GetSystemMetrics(1))"
  Start-Sleep -Seconds 5
  # The Sandbox's Windows lacks the Visual C++ runtime, without which Takajo does not start (docs/INSTALL.md).
  Copy-Item C:\Installer\runtime\*.dll C:\Windows\System32
  $setup = (Get-ChildItem C:\Installer\*-setup.exe | Select-Object -First 1).FullName
  Start-Process $setup
  Wait-For 'the wizard' 90 { [Win]::Wizard() -ne [IntPtr]::Zero } | Out-Null
  [void][Win]::SetForegroundWindow([Win]::Wizard())
  Start-Sleep -Seconds 2
  Save-Shot 'install-welcome'
  Step-Wizard
  Wait-For 'the licence page' 20 { Test-Page '^RichEdit' } | Out-Null
  # One page down: the first page has the copyright line, which names a person.
  [void][Win]::PostMessage([Win]::Control([Win]::Wizard(), 'RichEdit20W'), 0x115, [IntPtr]3, [IntPtr]::Zero) # WM_VSCROLL, SB_PAGEDOWN
  Start-Sleep -Seconds 1
  Save-Shot 'install-licence'
  # Any page between the licence and the details keeps its defaults.
  Wait-For 'the details' 60 { if (Test-Page '^SysListView32') { $true } else { Step-Wizard; Start-Sleep -Seconds 2 } } | Out-Null
  # The install, with the download of Hayabusa and Takajo, is over when Next is enabled.
  Wait-For 'the end of the install' 600 { [Win]::IsWindowEnabled([Win]::GetDlgItem([Win]::Wizard(), 1)) } | Out-Null
  Start-Sleep -Seconds 1
  Save-Shot 'install-details'
  'ok' | Set-Content "$out\done.txt"
} catch {
  Write-Output "$_"
  "failed: $_" | Set-Content "$out\done.txt"
} finally {
  Stop-Transcript | Out-Null
}
