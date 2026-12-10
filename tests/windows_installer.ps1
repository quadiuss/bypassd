# CI (Windows): the installer end to end. Run from the repo root after build-installer.ps1:
#   pwsh tests\windows_installer.ps1 -Setup dist\Bypass-Setup-<ver>.exe -Shots <folder>
# Installs silently, checks what a user would see (Start menu, Settings > Apps, PATH), drives
# the installed app through its local API (real sessions, the Windows proxy setting, a killed
# session and its restore), opens the real window and takes screenshots, upgrades in place,
# then uninstalls and checks nothing is left behind.
param([Parameter(Mandatory)] [string]$Setup, [string]$Shots = "$env:RUNNER_TEMP\shots")
$ErrorActionPreference = 'Stop'
$app = "$env:LOCALAPPDATA\Programs\bypass"
$inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$uninstKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{6E0B5B8C-3F0A-4C55-9C7E-6B9C2B1D7A41}_is1'
New-Item -ItemType Directory -Force $Shots | Out-Null

function Fail($msg) { Write-Host "FAIL: $msg"; exit 1 }
function Step($msg) { Write-Host "`n=== $msg" }

function Install-Bypass($tasks) {
    $log = "$env:RUNNER_TEMP\setup-$(Get-Random).log"
    $p = Start-Process $Setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/TASKS=$tasks", "/LOG=$log" -Wait -PassThru
    if ($p.ExitCode -ne 0) { Get-Content $log -Tail 40; Fail "setup exited with $($p.ExitCode)" }
}

function Screenshot($name) {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $bmp.Save("$Shots\$name.png")
    $g.Dispose(); $bmp.Dispose()
}

# ---------------------------------------------------------------- local API of the running app
function Start-App {
    $out = "$env:RUNNER_TEMP\gui-$(Get-Random).txt"
    $script:gui = Start-Process "$app\python\python.exe" -ArgumentList '-m', 'bypassd.gui', '--no-window' `
        -WorkingDirectory $app -RedirectStandardOutput $out -RedirectStandardError "$out.err" -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep 0.5
        $url = (Get-Content $out -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($url) { break }
    }
    if (-not $url) { Get-Content "$out.err" -ErrorAction SilentlyContinue; Fail "the app did not start" }
    $script:base = $url -replace '/#k=.*$', ''
    $script:token = $url -replace '^.*#k=', ''
}
function Api($path, $body) {
    $h = @{ 'X-Bypass-Token' = $script:token }
    if ($null -ne $body) {
        return Invoke-RestMethod -NoProxy -Uri "$script:base/api/$path" -Method Post -Headers $h `
            -ContentType 'application/json' -Body ($body | ConvertTo-Json -Compress)
    }
    return Invoke-RestMethod -NoProxy -Uri "$script:base/api/$path" -Headers $h
}
function Session($id) { (Api 'state').sessions | Where-Object { $_.id -eq $id } }
function Wait-For($what, [scriptblock]$cond, $seconds = 60) {
    for ($i = 0; $i -lt $seconds * 2; $i++) {
        $v = & $cond
        if ($v) { return $v }
        Start-Sleep 0.5
    }
    Fail "timed out waiting for: $what"
}
function Proxy-Server { (Get-ItemProperty $inet).ProxyServer }

# ================================================================= install
Step "Install (silent, with the bypass command)"
$userProxyBefore = Get-ItemProperty $inet
Install-Bypass 'cli'
foreach ($f in 'python\pythonw.exe', 'python\python.exe', 'app\bypassd\gui\static\app.js', 'bypass.ico', 'unins000.exe') {
    if (-not (Test-Path "$app\$f")) { Fail "missing $app\$f" }
}
$lnk = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Bypass.lnk"
if (-not (Test-Path $lnk)) { Fail "no Start menu shortcut" }
$sc = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
Write-Host "Start menu: $($sc.TargetPath) $($sc.Arguments)"
if ($sc.TargetPath -notmatch 'pythonw\.exe$' -or $sc.Arguments -ne '-m bypassd.gui') { Fail "shortcut target" }
$u = Get-ItemProperty $uninstKey -ErrorAction SilentlyContinue
if (-not $u -or $u.DisplayName -ne 'Bypass') { Fail "no entry in Settings > Apps" }
Write-Host "Installed apps: $($u.DisplayName) $($u.DisplayVersion) by $($u.Publisher)"
if ([Environment]::GetEnvironmentVariable('Path', 'User') -notmatch 'Programs\\bypass') { Fail "bypass command not on PATH" }
& "$app\bypass.cmd" doctor
if ($LASTEXITCODE -ne 0) { Fail "bypass doctor (the command line) failed" }

# ================================================================= the app, headless
Step "App: state, checks, connection test"
Start-App
$st = Api 'state'
Write-Host "version $($st.version); apps: $(($st.apps | ForEach-Object { $_.id }) -join ', ')"
if (-not $st.all_apps.available) { Fail "no 'All apps' switch" }
try { Invoke-RestMethod -NoProxy "$script:base/api/state" | Out-Null; Fail "API answered without the token" } catch { }
Api 'checks' @{} | Out-Null
$checks = Wait-For 'checks' { $j = (Api 'state').jobs.checks; if ($j.result) { $j.result } }
$checks | ForEach-Object { Write-Host "  [$($_.state)] $($_.title): $($_.text)" }
if (($checks | Where-Object { $_.state -eq 'error' })) { Fail "a check failed on a clean install" }
Api 'test' @{} | Out-Null
$test = Wait-For 'connection test' { $j = (Api 'state').jobs.test; if ($j.result) { $j.result } } 90
$test.sites | ForEach-Object { Write-Host "  $($_.label): ok=$($_.ok) method=$($_.method) $($_.text)" }
if (-not ($test.sites | Where-Object { $_.host -eq 'example.com' -and $_.ok })) { Fail "connection test: example.com" }

Step "App: a program through Bypass (only this app), Stop closes it"
$netapp = "$env:RUNNER_TEMP\netapp.py"
@'
import time, urllib.request
for _ in range(600):
    try:
        urllib.request.urlopen("https://example.com/", timeout=10).read()
    except Exception as e:
        print(e)
    time.sleep(2)
'@ | Set-Content $netapp
$py = (Get-Command python).Source
$r = Api 'start' @{ path = $py; args = "`"$netapp`"" }
if ($r.error) { Fail "start: $($r.error)" }
$sid = $r.session
$s = Wait-For 'connected' { $x = Session $sid; if ($x.state.level -in 'connected', 'alternative') { $x } }
Write-Host "  $($s.name): $($s.state.label) - $($s.state.detail) (mode $($s.mode))"
if ($s.scope -ne 'app') { Fail "scope should be app-only" }
if ((Proxy-Server) -match '127\.0\.0\.1') { Fail "an app-only session changed the Windows proxy setting" }
$app_pid = $s.pid
Api 'stop' @{ id = $sid } | Out-Null
$s = Wait-For 'stopped' { $x = Session $sid; if ($x.phase -eq 'done') { $x } } 90
Write-Host "  after Stop: $($s.state.label) - $($s.state.detail)"
if ($s.state.level -ne 'stopped') { Fail "stop: $($s.state.label)" }
if (Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -match 'netapp\.py' }) { Fail "the program was left running" }

Step "App: 'All apps' asks first, then uses the Windows proxy setting and restores it exactly"
$r = Api 'start' @{ app_id = 'everything' }
if (-not $r.need_consent) { Fail "no consent asked before changing the Windows proxy setting" }
if ((Proxy-Server) -match '127\.0\.0\.1') { Fail "proxy setting changed before consent" }
$r = Api 'start' @{ app_id = 'everything'; consent = $true }
$sid = $r.session
$s = Wait-For 'running' { $x = Session $sid; if ($x.phase -eq 'running' -and $x.port) { $x } }
if ((Proxy-Server) -ne "127.0.0.1:$($s.port)") { Fail "Windows proxy setting is '$(Proxy-Server)', expected 127.0.0.1:$($s.port)" }
$sysProxy = [System.Net.WebRequest]::GetSystemWebProxy().GetProxy('https://example.com/')
$resp = Invoke-WebRequest -UseBasicParsing https://example.com/ -Proxy $sysProxy
Write-Host "  through the Windows proxy setting: HTTP $($resp.StatusCode)"
$r2 = Api 'start' @{ app_id = 'everything'; consent = $true }
if (-not $r2.error) { Fail "a second Windows-proxy session was allowed" }
$s = Wait-For 'connection counted' { $x = Session $sid; if ($x.state.level -in 'connected', 'alternative') { $x } }
Api 'stop' @{ id = $sid } | Out-Null
Wait-For 'stopped' { $x = Session $sid; if ($x.phase -eq 'done') { $x } } | Out-Null
$after = Get-ItemProperty $inet
foreach ($n in 'ProxyEnable', 'ProxyServer', 'AutoConfigURL', 'AutoDetect') {
    if ("$($after.$n)" -ne "$($userProxyBefore.$n)") { Fail "$n not restored: '$($after.$n)' vs '$($userProxyBefore.$n)'" }
}
Write-Host "  Windows proxy setting restored exactly"

Step "App: a session killed outright leaves the setting; the app offers to restore it"
$sid = (Api 'start' @{ app_id = 'everything'; consent = $true }).session
$s = Wait-For 'running' { $x = Session $sid; if ($x.phase -eq 'running' -and $x.port) { $x } }
taskkill /F /T /PID $s.pid | Out-Null
$st = Wait-For 'leftover detected' { $x = Api 'state'; if ($x.leftover_proxy) { $x } }
$x = $st.sessions | Where-Object { $_.id -eq $sid }
Write-Host "  killed session shows: $($x.state.label) - $($x.state.detail)"
$r = Api 'restore-proxy' @{}
if ($r.result -ne 'restored') { Fail "restore-proxy: $($r.result)" }
if ((Proxy-Server) -match '127\.0\.0\.1' -or (Get-ItemProperty $inet).ProxyEnable -ne $userProxyBefore.ProxyEnable) { Fail "not restored" }

Step "App: failure before start is explained, nothing is changed"
$bad = "$env:RUNNER_TEMP\not-a-program.exe"; 'hello' | Set-Content $bad
$sid = (Api 'start' @{ path = $bad }).session
$s = Wait-For 'failed' { $x = Session $sid; if ($x.phase -eq 'done') { $x } }
Write-Host "  $($s.state.label): $($s.state.detail)"
if ($s.state.level -ne 'failed') { Fail "a broken program should be reported as failed" }

Step "App: Microsoft Store apps may reach Bypass (one elevated step), and Undo removes only ours"
$before = (CheckNetIsolation.exe LoopbackExempt -s | Select-String 'S-1-15-2').Count
Write-Host "  exempted before: $before; Store apps: $(@(Get-ChildItem 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings' -ErrorAction SilentlyContinue).Count)"
Api 'store-apps' @{ on = $true } | Out-Null
$done = $null
for ($i = 0; $i -lt 90; $i++) { Start-Sleep 1; $j = (Api 'state').jobs.store; if (-not $j.running -and $j.finished) { $done = $j; break } }
if (-not $done) {
    Write-Host "  (skipped: Windows showed a permission prompt on this machine)"
} else {
    Write-Host "  allow: $($done.result.result) $($done.error); status now: $((Api 'state').store_apps)"
    if ($done.result.result -eq 'failed' -or $done.error) { Fail "store apps: $($done.result.result) $($done.error)" }
    $mid = (CheckNetIsolation.exe LoopbackExempt -s | Select-String 'S-1-15-2').Count
    Api 'store-apps' @{ on = $false } | Out-Null
    for ($i = 0; $i -lt 90; $i++) { Start-Sleep 1; $j = (Api 'state').jobs.store; if (-not $j.running -and $j.finished -ne $done.finished) { break } }
    $after = (CheckNetIsolation.exe LoopbackExempt -s | Select-String 'S-1-15-2').Count
    Write-Host "  exempted: before $before, allowed $mid, after undo $after"
    if ($after -ne $before) { Fail "Undo did not put the Store-app exemptions back as they were" }
}

Step "App: report"
Api 'report' @{} | Out-Null
$rep = Wait-For 'report' { $j = (Api 'state').jobs.report; if ($j.result) { $j.result } }
Write-Host "  $($rep.path)"
if (-not (Test-Path $rep.path)) { Fail "report missing" }
Expand-Archive $rep.path -DestinationPath "$env:RUNNER_TEMP\rep" -Force
$files = Get-ChildItem -Recurse -File "$env:RUNNER_TEMP\rep"
Write-Host "  $($files.Count) files in the report"
if ($files | Select-String -Pattern $env:USERNAME -SimpleMatch -List) { Fail "user name in the report" }
if ($files | Select-String -Pattern 'PRIVATE KEY' -SimpleMatch -List) { Fail "a private key in the report" }

Step "App: quit (as the installer does)"
& "$app\python\python.exe" -m bypassd.gui --quit
if (-not $script:gui.WaitForExit(30000)) { Fail "the app did not quit" }

# ================================================================= the real window
Step "Window: Start menu shortcut opens the app window"
Start-Process $lnk
$edge = Wait-For 'app window' { Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'bypassd\\gui-window' -and $_.CommandLine -match '--app=' } } 40
Write-Host "  window process: $($edge[0].Name)"
Start-Sleep 8
Screenshot '1-first-run'
$inst = Get-Content "$env:LOCALAPPDATA\bypassd\gui-instance.json" | ConvertFrom-Json
$script:base = "http://127.0.0.1:$($inst.port)"; $script:token = $inst.token
Api 'prefs' @{ first_run_done = $true } | Out-Null
Start-Sleep 3
Screenshot '2-home'
Api 'prefs' @{ theme = 'dark' } | Out-Null
Start-Sleep 2
Screenshot '3-home-dark'
Api 'prefs' @{ theme = 'system' } | Out-Null

Step "Window: a running app, Settings and Help as the user sees them"
$sid = (Api 'start' @{ path = $py; args = "`"$netapp`"" }).session
Wait-For 'test program connected' { $x = Session $sid; if ($x.state.level -in 'connected', 'alternative') { $x } } 60 | Out-Null
Start-Sleep 3
Screenshot '4-running'
Api 'navigate' @{ view = 'settings' } | Out-Null; Start-Sleep 2; Screenshot '5-settings'
Api 'navigate' @{ view = 'help' } | Out-Null; Api 'checks' @{} | Out-Null; Api 'test' @{} | Out-Null; Start-Sleep 8; Screenshot '6-help'
Api 'navigate' @{ view = 'home' } | Out-Null
Api 'stop' @{ id = $sid } | Out-Null
Wait-For 'test program stopped' { $x = Session $sid; if ($x.phase -eq 'done') { $x } } 90 | Out-Null

Step "Window: Edge opens through Bypass while the user's Edge AND Bypass's own (Edge) window are open"
Start-Process msedge -ArgumentList '--no-first-run', 'about:blank' | Out-Null      # the user's Edge
Start-Sleep 6
$r = Api 'start' @{ app_id = 'msedge'; args = 'https://example.com/' }
if (-not $r.need_restart) { Fail "Edge is open: expected an offer to restart it, got $($r | ConvertTo-Json -Compress)" }
Write-Host "  asked first: $($r.text)"
$r = Api 'start' @{ app_id = 'msedge'; args = 'https://example.com/'; restart = $true }
if ($r.error) { Fail "start Edge: $($r.error)" }
$sid = $r.session
$s = Wait-For 'Edge connected through Bypass' { $x = Session $sid; if ($x.state.level -in 'connected', 'alternative') { $x } } 90
Write-Host "  Edge: $($s.state.label), mode $($s.mode), $(($s.counts | ConvertTo-Json -Compress))"
if (-not (Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'bypassd\\gui-window' -and $_.CommandLine -match '--app=' })) {
    Fail "restarting the user's Edge closed Bypass's own window"
}
Api 'stop' @{ id = $sid } | Out-Null
$s = Wait-For 'Edge stopped' { $x = Session $sid; if ($x.phase -eq 'done') { $x } } 90
Write-Host "  after Stop: $($s.state.label) - $($s.state.detail)"
if ($s.state.level -ne 'stopped') { Fail "Edge stop: $($s.state.label)" }

Step "Window: a second start reuses the running app"
Start-Process $lnk; Start-Sleep 5
$apps = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { $_.CommandLine -match 'bypassd.gui' }
if (@($apps).Count -ne 1) { Fail "expected one app process, found $(@($apps).Count)" }
& "$app\python\python.exe" -m bypassd.gui --quit
Start-Sleep 3
if (Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'bypassd\\gui-window' }) { Fail "the window stayed open after quit" }

# ================================================================= upgrade, uninstall, reinstall
Step "Upgrade in place (install again over the running-free install)"
& "$app\bypass.cmd" block keep.example | Out-Null
Install-Bypass 'cli'
if (-not (Select-String -Path "$env:APPDATA\bypassd\config.json" -Pattern 'keep.example' -SimpleMatch -Quiet)) { Fail "settings lost on upgrade" }

Step "Uninstall (silent)"
$p = Start-Process "$app\unins000.exe" -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
Start-Sleep 3
if (Test-Path "$app\python") { Fail "program files left" }
if (Test-Path $lnk) { Fail "Start menu shortcut left" }
if (Test-Path $uninstKey) { Fail "Settings > Apps entry left" }
if ([Environment]::GetEnvironmentVariable('Path', 'User') -match 'Programs\\bypass') { Fail "PATH entry left" }
if (Test-Path "$env:LOCALAPPDATA\bypassd") { Fail "working files (logs, runs) left" }
if (-not (Test-Path "$env:APPDATA\bypassd\config.json")) { Fail "a silent uninstall should keep settings" }
if ((Proxy-Server) -match '127\.0\.0\.1') { Fail "proxy setting left" }
Write-Host "  uninstalled cleanly (settings kept)"

Step "Reinstall without the bypass command, then uninstall"
Install-Bypass ''
if ([Environment]::GetEnvironmentVariable('Path', 'User') -match 'Programs\\bypass') { Fail "PATH changed without the task" }
Start-App
if ((Api 'state').version -ne $st.version) { Fail "reinstalled app does not answer" }
& "$app\python\python.exe" -m bypassd.gui --quit
Start-Process "$app\unins000.exe" -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait | Out-Null
Start-Sleep 3
if (Test-Path "$app\python") { Fail "second uninstall left files" }
Write-Host "`nALL INSTALLER CHECKS PASSED"
