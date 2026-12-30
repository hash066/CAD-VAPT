# Full-screen dark backdrop so demo windows sit on a clean stage (hides desktop icons). Stops when the file $Flag exists.
param([string]$Flag = "D:\Leave\EL\VAPT\docs\demo\_raw\stage.stop")
Add-Type -AssemblyName System.Windows.Forms
Remove-Item $Flag -ErrorAction SilentlyContinue
$f = New-Object System.Windows.Forms.Form
$f.FormBorderStyle = "None"; $f.StartPosition = "Manual"; $f.BackColor = [System.Drawing.Color]::FromArgb(24, 26, 32)
$f.Bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $f.ShowInTaskbar = $false
$t = New-Object System.Windows.Forms.Timer; $t.Interval = 500
$t.Add_Tick({ if (Test-Path $Flag) { $f.Close() } }); $t.Start()
[void]$f.ShowDialog()
