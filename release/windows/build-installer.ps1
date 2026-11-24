# Builds dist\Bypass-Setup-<version>.exe from dist\bypass-windows.zip (made by
# release/build-bundles.sh). Needs Inno Setup 6:  winget install JRSoftware.InnoSetup
#   powershell -ExecutionPolicy Bypass -File release\windows\build-installer.ps1
param([string]$Zip = "", [string]$Out = "")
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $Zip) { $Zip = Join-Path $root 'dist\bypass-windows.zip' }
if (-not $Out) { $Out = Join-Path $root 'dist' }
$ver = (Select-String -Path (Join-Path $root 'pyproject.toml') -Pattern '^version = "(.*)"').Matches[0].Groups[1].Value

$work = Join-Path ([IO.Path]::GetTempPath()) "bypass-installer-$PID"
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
Expand-Archive $Zip -DestinationPath $work
$stage = Join-Path $work 'bypass'
$icon = Join-Path $stage 'bypass.ico'
if (-not (Test-Path $icon)) {
    # The bundle's own Python draws the icon (standard library only).
    & (Join-Path $stage 'python\python.exe') (Join-Path $PSScriptRoot 'make_icon.py') $icon
    if ($LASTEXITCODE -ne 0) { throw "icon generation failed" }
}

$iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
if (-not $iscc) {
    foreach ($c in "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
                   "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") {
        if (Test-Path $c) { $iscc = $c; break }
    }
}
if (-not $iscc) { throw "Inno Setup 6 is needed: winget install JRSoftware.InnoSetup" }
New-Item -ItemType Directory -Force $Out | Out-Null
& $iscc "/DAppVersion=$ver" "/DStage=$stage" "/DIcon=$icon" "/DOutDir=$((Resolve-Path $Out).Path)" (Join-Path $PSScriptRoot 'bypass.iss')
if ($LASTEXITCODE -ne 0) { throw "iscc failed" }
Remove-Item -Recurse -Force $work
Get-Item (Join-Path $Out "Bypass-Setup-$ver.exe")
