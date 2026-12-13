# Integration: the Tunnels tab of the standalone window, driven through UI Automation (what a
# screen reader uses) against the real exe and the test SSH server. What test_page.py is to the
# page: forms, the fingerprint question, a poll under an open editor, what ends up in
# tunnels.json. The window's texts and bodies are tested without a window (test_gui_tunnels); this
# is about what connects them, such as a new row's unset fields.
#
# Exit 77 (Skipped) where it cannot work: no desktop, or one too low to show a whole form --
# what is scrolled away is not in the accessibility tree.
#
# -Shots <dir> keeps a picture of every step.
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$SshServer,
    [string]$Shots
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Win {
  public struct Rect { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int height, bool paint);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr context);
}
'@
[void][Win]::SetProcessDpiAwarenessContext([IntPtr](-4))

$script:failures = 0
$script:checks = 0
function Check([bool]$ok, [string]$what) {
    $script:checks++
    if (-not $ok) { $script:failures++; "FAIL $what" | Out-Host }
}

$Element = [Windows.Automation.AutomationElement]
$Scope = [Windows.Automation.TreeScope]
$Type = [Windows.Automation.ControlType]
$chinese = (Get-UICulture).Name -like 'zh*'
function Say([string]$zh, [string]$en) { if ($chinese) { $zh } else { $en } }
function Where-Property($property, $value) { [Windows.Automation.PropertyCondition]::new($property, $value) }

function Pattern($element, $pattern) {
    $found = $null
    if ($element.TryGetCurrentPattern($pattern, [ref]$found)) { $found } else { $null }
}

# Buttons, tabs and check boxes of this name that can be used now.
function Find-Control([string]$name) {
    foreach ($e in $script:window.FindAll($Scope::Descendants, (Where-Property $Element::NameProperty $name))) {
        if ($e.Current.IsEnabled -and $e.Current.ControlType -in $Type::Button, $Type::TabItem, $Type::CheckBox) { $e }
    }
}

function Click([string]$name, [int]$index = 0) {
    $until = [DateTime]::Now.AddSeconds(8)
    do {
        $hits = @(Find-Control $name)
        if ($hits.Count -gt $index) {
            $e = $hits[$index]
            $p = Pattern $e ([Windows.Automation.InvokePattern]::Pattern)
            if ($p) { $p.Invoke() }
            elseif ($p = Pattern $e ([Windows.Automation.SelectionItemPattern]::Pattern)) { $p.Select() }
            elseif ($p = Pattern $e ([Windows.Automation.TogglePattern]::Pattern)) { $p.Toggle() }
            else { Check $false "'$name' can be pressed" }
            Start-Sleep -Milliseconds 250
            return
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::Now -lt $until)
    Check $false "there is a '$name' to press"
}

function Edits { , @($script:window.FindAll($Scope::Descendants, (Where-Property $Element::ControlTypeProperty $Type::Edit))) }
function Field([int]$i) { (Pattern (Edits)[$i] ([Windows.Automation.ValuePattern]::Pattern)).Current.Value }
# The open form's text fields, from the top.
function Fill([string[]]$values) {
    $edits = Edits
    Check ($edits.Count -ge $values.Count) "the form shows $($values.Count) text fields; it shows $($edits.Count)"
    for ($i = 0; $i -lt $values.Count -and $i -lt $edits.Count; $i++) {
        (Pattern $edits[$i] ([Windows.Automation.ValuePattern]::Pattern)).SetValue($values[$i])
    }
}

function Shows([string]$part, [double]$seconds = 12) {
    $until = [DateTime]::Now.AddSeconds($seconds)
    do {
        foreach ($e in $script:window.FindAll($Scope::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            if ($e.Current.Name.Contains($part)) { return $true }
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::Now -lt $until)
    $false
}

function Shot([string]$name) {
    if (-not $Shots) { return }
    Start-Sleep -Milliseconds 350
    $r = New-Object Win+Rect
    [void][Win]::GetWindowRect($script:handle, [ref]$r)
    $bitmap = [Drawing.Bitmap]::new($r.Right - $r.Left, $r.Bottom - $r.Top)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $dc = $graphics.GetHdc()
    [void][Win]::PrintWindow($script:handle, $dc, 2)
    $graphics.ReleaseHdc($dc)
    $bitmap.Save((Join-Path $Shots "$name.png"))
    $graphics.Dispose()
    $bitmap.Dispose()
}

$data = Join-Path ([IO.Path]::GetTempPath()) "pf_window_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory $data | Out-Null
if ($Shots) { New-Item -ItemType Directory -Force $Shots | Out-Null }
function Stored { Get-Content -Raw (Join-Path $data 'tunnels.json') | ConvertFrom-Json }

$password = 'pw-8e21-never-on-disk'
$start = [Diagnostics.ProcessStartInfo]::new($SshServer, "--password $password")
$start.RedirectStandardInput = $start.RedirectStandardOutput = $true
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$ssh = [Diagnostics.Process]::Start($start)
$plugin = $null
$skip = $null
try {
    $server = $ssh.StandardOutput.ReadLine() | ConvertFrom-Json
    $plugin = Start-Process $Exe -ArgumentList '--data-dir', "`"$data`"" -PassThru
    $script:window = $null
    for ($i = 0; $i -lt 150 -and -not $script:window; $i++) {
        Start-Sleep -Milliseconds 100
        foreach ($w in $Element::RootElement.FindAll($Scope::Children, (Where-Property $Element::ProcessIdProperty $plugin.Id))) {
            if ($w.Current.Name -eq (Say '端口转发' 'Port Forwarder')) { $script:window = $w }
        }
    }
    if (-not $script:window) { $skip = 'no window appeared (no desktop?)' }
    else {
        $script:handle = [IntPtr]$script:window.Current.NativeWindowHandle
        $scale = [Win]::GetDpiForWindow($script:handle) / 96.0
        [void][Win]::MoveWindow($script:handle, 20, 0, [int](1000 * $scale), [int](1400 * $scale), $true)
        Start-Sleep -Milliseconds 400
        $r = New-Object Win+Rect
        [void][Win]::GetWindowRect($script:handle, [ref]$r)
        if (($r.Bottom - $r.Top) -lt 1300 * $scale) { $skip = 'the desktop is too low to show a whole form' }
    }
    if (-not $skip) {
        Check (Shows (Say '独立运行' 'Standalone')) 'the window has started'
        Shot '1-rules'
        Click (Say '隧道' 'Tunnels')

        '== an SSH tunnel, from the form to connected' | Out-Host
        Click (Say '新增 SSH 隧道' 'Add SSH tunnel')
        Click (Say '添加转发' 'Add forward')
        Fill 'office', '127.0.0.1', "$($server.port)", 'me', $password, '18080', 'intranet.example', '80'
        Shot '2-ssh-form'
        $sinceSave = [Diagnostics.Stopwatch]::StartNew()
        Click (Say '保存' 'Save')
        Check (Shows $server.fingerprint) "the server's fingerprint is shown, also to a screen reader"
        # The question is younger than the save. Reading the window can take longer than its first
        # second; then there is nothing to say about a click in it.
        if ($sinceSave.ElapsedMilliseconds -lt 600) {
            Click (Say '指纹一致，确认' 'They match, confirm')
            Start-Sleep -Milliseconds 700
            Check (-not (Test-Path (Join-Path $data 'known_hosts.json'))) 'a click in the first second does not answer'
        } else { "   (too slow to try a click in the first second: $($sinceSave.ElapsedMilliseconds) ms)" | Out-Host }
        Shot '3-question'
        Start-Sleep -Milliseconds 1200
        Click (Say '指纹一致，确认' 'They match, confirm')
        Check (Shows (Say '已连接' 'Connected')) 'confirmed: connected'
        Shot '4-connected'
        $before = (Stored).ssh[0]
        Check ($before.forwards[0].dir -eq 'local' -and $before.forwards[0].listen.port -eq 18080 -and
               $before.forwards[0].listen.addr -eq '127.0.0.1' -and -not $before.forwards[0].lanAck) 'the stored forward'

        '== an edit, with polls under it' | Out-Host
        Click (Say '编辑' 'Edit')
        Check ((Field 4) -eq '') 'the password field is empty'
        Fill @('office two')
        Start-Sleep -Milliseconds 2500
        Check ((Field 0) -eq 'office two') 'polls leave an open form alone'
        Click (Say '保存' 'Save')
        Check (Shows 'office two') 'the new name is shown'
        $after = (Stored).ssh[0]
        Check ($after.auth.secretRef -eq $before.auth.secretRef -and $after.forwards[0].id -eq $before.forwards[0].id) `
            'the password and the forward are the ones from before'

        '== an FRP tunnel' | Out-Host
        Click (Say '新增 FRP 隧道' 'Add FRP tunnel')
        Click (Say '添加代理' 'Add proxy')
        Click (Say '添加访问者' 'Add visitor')
        Fill 'home', 'frps.example.com', '7000', 'C:\no such directory\frpc.exe', 'token', 'ssh', '127.0.0.1', '22', '6000',
            'v', 'other', 'key', '19001'
        Shot '5-frp-form'
        Click (Say '保存' 'Save')
        Check (Shows (Say '找不到 frpc.exe' 'frpc.exe was not found')) 'frpc.exe is missing, and the card says so'
        Shot '6-both'
        $frp = (Stored).frp[0]
        Check ($frp.proxies[0].type -eq 'tcp' -and $frp.proxies[0].remotePort -eq 6000) "a new proxy's type is TCP"
        Check ($frp.visitors[0].type -eq 'stcp' -and $frp.visitors[0].listen.addr -eq '127.0.0.1') 'the stored visitor'
        Click (Say '编辑' 'Edit') 1
        Click (Say '保存' 'Save')
        Start-Sleep -Milliseconds 800
        Check (((Stored).frp[0] | ConvertTo-Json -Depth 8) -eq ($frp | ConvertTo-Json -Depth 8)) `
            'saving an untouched form changes nothing'

        '== deleting asks first' | Out-Host
        Click (Say '删除' 'Delete') 1
        Check (Shows (Say '确定删除这条隧道？' 'Delete this tunnel?')) 'it asks'
        Shot '7-asks'
        Check (@((Stored).frp).Count -eq 1) 'nothing is deleted yet'
        Click (Say '删除' 'Delete') 1
        Start-Sleep -Milliseconds 800
        Check (@((Stored).frp).Count -eq 0 -and @((Stored).ssh).Count -eq 1) 'that tunnel is deleted'

        foreach ($f in Get-ChildItem -Recurse -File $data) {
            $bytes = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($f.FullName))
            Check (-not $bytes.Contains($password)) "$($f.Name) does not hold the password"
        }
    }
} finally {
    if ($plugin) {
        [void]$plugin.CloseMainWindow()
        if (-not $plugin.WaitForExit(8000)) {
            $plugin.Kill()
            $plugin.WaitForExit()
            Check $false 'closing the window ends the plugin'
        }
    }
    $ssh.StandardInput.Close()
    if (-not $ssh.WaitForExit(5000)) { $ssh.Kill() }
    Remove-Item -Recurse -Force $data -ErrorAction SilentlyContinue
}
if ($skip) { "skipped: $skip"; exit 77 }
if ($script:failures) { "$($script:failures) of $($script:checks) checks FAILED"; exit 1 }
"all $($script:checks) checks passed"
exit 0
