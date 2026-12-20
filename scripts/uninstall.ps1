<#
.SYNOPSIS
    Cleanly uninstalls BubbleDouble, strips all WFP kill-switch filters, and restores host networking.

.EXAMPLE
    irm https://raw.githubusercontent.com/bubbledouble/bubbledouble/main/scripts/uninstall.ps1 | iex

.EXAMPLE
    # Also delete C:\ProgramData\BubbleDouble (config, encrypted secrets, logs):
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/bubbledouble/bubbledouble/main/scripts/uninstall.ps1))) -PurgeData
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\BubbleDouble",
    [switch]$PurgeData
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdmin)) {
    throw "Please run uninstall.ps1 from an Administrator PowerShell window."
}

Write-Host "[BubbleDouble] Stopping UI and service..." -ForegroundColor Cyan
Get-Process -Name "bubbled-ui" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

$ctlExe = Join-Path $InstallDir "bubbled-ctl.exe"
$svcExe = Join-Path $InstallDir "bubbled-svc.exe"

if (Test-Path $ctlExe) {
    Write-Host "[BubbleDouble] Running emergency-reset to strip WFP sublayer & boot-time filters..." -ForegroundColor Cyan
    & $ctlExe emergency-reset
}

if (Test-Path $svcExe) {
    Write-Host "[BubbleDouble] Uninstalling BubbleDoubleSvc..." -ForegroundColor Cyan
    & $svcExe uninstall
} elseif (Get-Service -Name "BubbleDoubleSvc" -ErrorAction SilentlyContinue) {
    Stop-Service -Name "BubbleDoubleSvc" -Force -ErrorAction SilentlyContinue
    sc.exe delete BubbleDoubleSvc | Out-Null
}

# Remove tray autostart entry
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
if (Test-Path $runKey) {
    Remove-ItemProperty -Path $runKey -Name "BubbleDoubleUI" -ErrorAction SilentlyContinue
}

# Remove Start Menu shortcuts
$startMenuDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\BubbleDouble"
if (Test-Path $startMenuDir) {
    Remove-Item -Path $startMenuDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Remove program binaries
if (Test-Path $InstallDir) {
    Start-Sleep -Seconds 1
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($PurgeData) {
    $dataDir = Join-Path $env:ProgramData "BubbleDouble"
    if (Test-Path $dataDir) {
        Remove-Item -Path $dataDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "[OK] Removed data directory $dataDir" -ForegroundColor Green
    }
}

Write-Host "[OK] BubbleDouble removed cleanly and host network restored." -ForegroundColor Green
