<#
.SYNOPSIS
    BubbleDouble one-line installer & updater for Windows 10 / 11 / Server 2025 (x64).

.DESCRIPTION
    Downloads BubbleDouble (service, CLI, UI) together with official sing-box.exe and wintun.dll,
    installs/updates the BubbleDoubleSvc Windows service, configures Start Menu shortcuts and
    optional tray autostart, and launches the UI.

.EXAMPLE
    # One-line install from GitHub:
    irm https://raw.githubusercontent.com/<OWNER>/bubbledouble/main/scripts/install.ps1 | iex

.EXAMPLE
    # Install with optional xray.exe fallback (for xhttp VLESS nodes):
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/<OWNER>/bubbledouble/main/scripts/install.ps1))) -WithXray

.EXAMPLE
    # Offline / local install from a prebuilt dist\ directory:
    .\install.ps1 -LocalDist .\dist
#>
[CmdletBinding()]
param(
    [string]$Repo = $(if ($env:BUBBLEDOUBLE_REPO) { $env:BUBBLEDOUBLE_REPO } else { "<OWNER>/bubbledouble" }),
    [string]$Version = "latest",
    [string]$InstallDir = "$env:ProgramFiles\BubbleDouble",
    [string]$LocalDist = "",
    [string]$SingBoxVersion = "1.14.10",
    [string]$WintunVersion = "0.14.1",
    [switch]$WithXray,
    [switch]$NoAutostart,
    [switch]$NoLaunchUI,
    [switch]$TestAllowRDP
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Step([string]$msg) {
    Write-Host "[BubbleDouble] $msg" -ForegroundColor Cyan
}

function Write-Ok([string]$msg) {
    Write-Host "[OK] $msg" -ForegroundColor Green
}

function Write-Warn([string]$msg) {
    Write-Host "[WARN] $msg" -ForegroundColor Yellow
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-AdminOrElevate {
    if (Test-IsAdmin) {
        return
    }
    if ([Environment]::Is64BitOperatingSystem -eq $false) {
        throw "BubbleDouble requires 64-bit Windows (x64)."
    }

    Write-Step "Requesting Administrator privileges (UAC)..."
    $scriptFile = $PSCommandPath
    if (-not $scriptFile -or -not (Test-Path $scriptFile)) {
        # Running via `irm ... | iex`: persist a temporary copy so the elevated process can execute it.
        if ($Repo -eq "<OWNER>/bubbledouble") {
            throw "Replace <OWNER> with the GitHub repository owner before running (or set `$env:BUBBLEDOUBLE_REPO='owner/bubbledouble')."
        }
        $scriptFile = Join-Path $env:TEMP "bubbledouble-install.ps1"
        $rawUrl = "https://raw.githubusercontent.com/$Repo/main/scripts/install.ps1"
        Invoke-WebRequest -Uri $rawUrl -OutFile $scriptFile -UseBasicParsing
    }

    $argList = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$scriptFile`"",
        "-Repo", "`"$Repo`"",
        "-Version", "`"$Version`"",
        "-InstallDir", "`"$InstallDir`"",
        "-SingBoxVersion", "`"$SingBoxVersion`"",
        "-WintunVersion", "`"$WintunVersion`""
    )
    if ($LocalDist)    { $argList += @("-LocalDist", "`"$LocalDist`"") }
    if ($WithXray)     { $argList += "-WithXray" }
    if ($NoAutostart)  { $argList += "-NoAutostart" }
    if ($NoLaunchUI)   { $argList += "-NoLaunchUI" }
    if ($TestAllowRDP) { $argList += "-TestAllowRDP" }

    $proc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -Verb RunAs -PassThru -Wait
    exit $proc.ExitCode
}

function Download-File([string]$Url, [string]$OutFile) {
    $headers = @{ "User-Agent" = "BubbleDouble-Installer/1.0" }
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -Headers $headers -UseBasicParsing
}

function Install-SingBox([string]$CoreDir, [string]$TmpDir) {
    $target = Join-Path $CoreDir "sing-box.exe"
    if (Test-Path $target) {
        return
    }
    Write-Step "Downloading official sing-box v$SingBoxVersion (windows-amd64)..."
    $zipPath = Join-Path $TmpDir "sing-box.zip"
    $extractDir = Join-Path $TmpDir "sing-box"
    $url = "https://github.com/SagerNet/sing-box/releases/download/v$SingBoxVersion/sing-box-$SingBoxVersion-windows-amd64.zip"
    Download-File $url $zipPath
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $exe = Get-ChildItem -Path $extractDir -Filter "sing-box.exe" -Recurse | Select-Object -First 1
    if (-not $exe) {
        throw "sing-box.exe not found inside downloaded archive."
    }
    Copy-Item -Path $exe.FullName -Destination $target -Force
    Write-Ok "Installed sing-box.exe v$SingBoxVersion"
}

function Install-Wintun([string]$CoreDir, [string]$TmpDir) {
    $target = Join-Path $CoreDir "wintun.dll"
    if (Test-Path $target) {
        return
    }
    Write-Step "Downloading official wintun.dll v$WintunVersion (amd64)..."
    $zipPath = Join-Path $TmpDir "wintun.zip"
    $extractDir = Join-Path $TmpDir "wintun"
    $url = "https://www.wintun.net/builds/wintun-$WintunVersion.zip"
    Download-File $url $zipPath
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $dll = Join-Path $extractDir "wintun\bin\amd64\wintun.dll"
    if (-not (Test-Path $dll)) {
        $found = Get-ChildItem -Path $extractDir -Filter "wintun.dll" -Recurse | Where-Object { $_.DirectoryName -match "amd64" } | Select-Object -First 1
        if (-not $found) { throw "amd64 wintun.dll not found inside downloaded archive." }
        $dll = $found.FullName
    }
    Copy-Item -Path $dll -Destination $target -Force
    Write-Ok "Installed wintun.dll v$WintunVersion"
}

function Install-Xray([string]$CoreDir, [string]$TmpDir) {
    $target = Join-Path $CoreDir "xray.exe"
    if (Test-Path $target) {
        return
    }
    Write-Step "Downloading official Xray-core (windows-64)..."
    $headers = @{ "User-Agent" = "BubbleDouble-Installer/1.0" }
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/XTLS/Xray-core/releases/latest" -Headers $headers
    $asset = $rel.assets | Where-Object { $_.name -eq "Xray-windows-64.zip" } | Select-Object -First 1
    if (-not $asset) {
        throw "Xray-windows-64.zip asset not found in latest XTLS/Xray-core release."
    }
    $zipPath = Join-Path $TmpDir "xray.zip"
    $extractDir = Join-Path $TmpDir "xray"
    Download-File $asset.browser_download_url $zipPath
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $exe = Get-ChildItem -Path $extractDir -Filter "xray.exe" -Recurse | Select-Object -First 1
    if (-not $exe) {
        throw "xray.exe not found inside downloaded archive."
    }
    Copy-Item -Path $exe.FullName -Destination $target -Force
    Write-Ok "Installed xray.exe ($($rel.tag_name))"
}

function Verify-Sha256IfAvailable([string]$FilePath, [string]$FileName, [string]$SumsFile) {
    if (-not (Test-Path $SumsFile)) {
        return
    }
    $line = Get-Content $SumsFile | Where-Object { $_ -match ([regex]::Escape($FileName)) } | Select-Object -First 1
    if (-not $line) {
        return
    }
    $expected = ($line.Trim() -split "\s+")[0].ToLowerInvariant()
    $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expected -ne $actual) {
        throw "SHA256 mismatch for $FileName! Expected $expected, got $actual."
    }
    Write-Ok "SHA256 verified for $FileName"
}

function New-Shortcut([string]$ShortcutPath, [string]$TargetPath, [string]$Arguments = "", [string]$WorkingDir = "") {
    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($ShortcutPath)
    $sc.TargetPath = $TargetPath
    if ($Arguments)  { $sc.Arguments = $Arguments }
    if ($WorkingDir) { $sc.WorkingDirectory = $WorkingDir }
    $sc.Save()
}

# --- Main ---

if (-not [Environment]::Is64BitOperatingSystem) {
    throw "BubbleDouble requires 64-bit Windows (amd64)."
}

Assert-AdminOrElevate

$coreDir = Join-Path $InstallDir "core"
$tmpDir = Join-Path $env:TEMP ("bubbledouble-setup-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    # 1. Stop running UI & service cleanly if upgrading in-place.
    Get-Process -Name "bubbled-ui" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $existingSvc = Get-Service -Name "BubbleDoubleSvc" -ErrorAction SilentlyContinue
    if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
        Write-Step "Stopping existing BubbleDoubleSvc for in-place upgrade..."
        Stop-Service -Name "BubbleDoubleSvc" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }

    New-Item -ItemType Directory -Force -Path $InstallDir, $coreDir | Out-Null

    # 2. Obtain BubbleDouble binaries (from LocalDist or GitHub Releases).
    if ($LocalDist) {
        if (-not (Test-Path $LocalDist)) {
            throw "LocalDist directory not found: $LocalDist"
        }
        Write-Step "Installing BubbleDouble binaries from local path: $LocalDist"
        foreach ($bin in @("bubbled-svc.exe", "bubbled-ctl.exe", "bubbled-ui.exe")) {
            $src = Join-Path $LocalDist $bin
            if (-not (Test-Path $src)) {
                throw "Required binary missing in LocalDist: $src"
            }
            Copy-Item -Path $src -Destination (Join-Path $InstallDir $bin) -Force
        }
        $localCore = Join-Path $LocalDist "core"
        if (Test-Path $localCore) {
            foreach ($f in @("sing-box.exe", "wintun.dll", "xray.exe")) {
                $src = Join-Path $localCore $f
                if (Test-Path $src) {
                    Copy-Item -Path $src -Destination (Join-Path $coreDir $f) -Force
                }
            }
        }
    } else {
        if ($Repo -eq "<OWNER>/bubbledouble") {
            throw "Please replace <OWNER> with the GitHub username/organization in the install URL (or pass -Repo 'owner/bubbledouble')."
        }
        $headers = @{ "User-Agent" = "BubbleDouble-Installer/1.0" }
        $apiUrl = if ($Version -eq "latest") {
            "https://api.github.com/repos/$Repo/releases/latest"
        } else {
            "https://api.github.com/repos/$Repo/releases/tags/$Version"
        }

        Write-Step "Fetching BubbleDouble release ($Version) from github.com/$Repo..."
        $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers

        $sumsAsset = $release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
        $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"
        if ($sumsAsset) {
            Download-File $sumsAsset.browser_download_url $sumsPath
        }

        $bundleAsset = $release.assets | Where-Object { $_.name -eq "BubbleDouble-windows-amd64.zip" } | Select-Object -First 1
        if ($bundleAsset) {
            Write-Step "Downloading self-contained bundle $($bundleAsset.name) ($($release.tag_name))..."
            $bundleZip = Join-Path $tmpDir $bundleAsset.name
            Download-File $bundleAsset.browser_download_url $bundleZip
            Verify-Sha256IfAvailable $bundleZip $bundleAsset.name $sumsPath

            $unpackDir = Join-Path $tmpDir "bundle"
            Expand-Archive -Path $bundleZip -DestinationPath $unpackDir -Force
            Copy-Item -Path (Join-Path $unpackDir "*") -Destination $InstallDir -Recurse -Force
            Write-Ok "Extracted BubbleDouble $($release.tag_name)"
        } else {
            Write-Step "Downloading individual BubbleDouble binaries ($($release.tag_name))..."
            foreach ($bin in @("bubbled-svc.exe", "bubbled-ctl.exe", "bubbled-ui.exe")) {
                $asset = $release.assets | Where-Object { $_.name -eq $bin } | Select-Object -First 1
                if (-not $asset) {
                    throw "Release $($release.tag_name) is missing asset $bin."
                }
                $dest = Join-Path $InstallDir $bin
                Download-File $asset.browser_download_url $dest
                Verify-Sha256IfAvailable $dest $bin $sumsPath
            }
        }
    }

    # 3. Ensure official core runtime binaries (sing-box.exe, wintun.dll, optional xray.exe) are present.
    Install-SingBox -CoreDir $coreDir -TmpDir $tmpDir
    Install-Wintun  -CoreDir $coreDir -TmpDir $tmpDir
    if ($WithXray) {
        Install-Xray -CoreDir $coreDir -TmpDir $tmpDir
    }

    # 4. Install or restart BubbleDoubleSvc Windows service.
    $svcExe = Join-Path $InstallDir "bubbled-svc.exe"
    $ctlExe = Join-Path $InstallDir "bubbled-ctl.exe"
    $uiExe  = Join-Path $InstallDir "bubbled-ui.exe"

    if (-not $existingSvc) {
        Write-Step "Installing BubbleDoubleSvc Windows service..."
        $installArgs = @("install")
        if ($TestAllowRDP) {
            $installArgs += "--test-allow-rdp"
        }
        & $svcExe @installArgs
        if ($LASTEXITCODE -ne 0) {
            throw "bubbled-svc.exe install failed with exit code $LASTEXITCODE"
        }
    }

    Write-Step "Starting BubbleDoubleSvc..."
    Start-Service -Name "BubbleDoubleSvc"
    Start-Sleep -Seconds 2
    Write-Ok "BubbleDoubleSvc is running"

    # 5. Start Menu shortcuts.
    $startMenuDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\BubbleDouble"
    New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null
    New-Shortcut -ShortcutPath (Join-Path $startMenuDir "BubbleDouble.lnk") -TargetPath $uiExe -WorkingDir $InstallDir
    New-Shortcut -ShortcutPath (Join-Path $startMenuDir "Emergency Network Reset.lnk") -TargetPath $ctlExe -Arguments "emergency-reset" -WorkingDir $InstallDir
    Write-Ok "Created Start Menu shortcuts"

    # 6. Configure tray autostart for current user unless disabled.
    if (-not $NoAutostart) {
        $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
        if (-not (Test-Path $runKey)) {
            New-Item -Path $runKey -Force | Out-Null
        }
        Set-ItemProperty -Path $runKey -Name "BubbleDoubleUI" -Value "`"$uiExe`" --minimized"
        Write-Ok "Enabled tray autostart on Windows login (manageable inside BubbleDouble UI)"
    }

    Write-Host ""
    Write-Ok "BubbleDouble installed successfully into $InstallDir"
    Write-Host "  - Open BubbleDouble UI to configure your Residential SOCKS5 proxy and Protected Apps." -ForegroundColor Gray
    Write-Host "  - Emergency network reset: `"$ctlExe`" emergency-reset" -ForegroundColor Gray

    if (-not $NoLaunchUI) {
        Start-Process -FilePath $uiExe -WorkingDirectory $InstallDir
    }
} finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
