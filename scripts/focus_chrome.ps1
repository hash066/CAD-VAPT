# Minimise everything, then bring the Chrome window whose title matches $Match to the front, maximised. Lists all Chrome windows.
param([string]$Match = "CAD-VAPT|New Tab")
Add-Type @"
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public class W {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc p, IntPtr l);
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  public static List<IntPtr> Chrome() { var r = new List<IntPtr>(); EnumWindows((h, l) => { var c = new StringBuilder(256); GetClassName(h, c, 256); if (c.ToString() == "Chrome_WidgetWin_1" && IsWindowVisible(h)) r.Add(h); return true; }, IntPtr.Zero); return r; }
  public static string Title(IntPtr h) { var s = new StringBuilder(512); GetWindowText(h, s, 512); return s.ToString(); }
}
"@
(New-Object -ComObject Shell.Application).MinimizeAll()
Start-Sleep 1
$wins = [W]::Chrome() | ForEach-Object { [pscustomobject]@{ H = $_; T = [W]::Title($_) } } | Where-Object { $_.T }
$wins | ForEach-Object { Write-Output ("window: " + $_.T) }
$t = $wins | Where-Object { $_.T -match $Match } | Select-Object -First 1
if ($t) { [W]::ShowWindow($t.H, 9) | Out-Null; [W]::ShowWindow($t.H, 3) | Out-Null; [W]::SetForegroundWindow($t.H) | Out-Null; Write-Output ("focused: " + $t.T) } else { Write-Output "no match" }
