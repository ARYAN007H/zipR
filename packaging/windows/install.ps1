# zipR one-command installer for Windows x86_64
# Usage: irm https://raw.githubusercontent.com/ARYAN007H/zipR/main/packaging/windows/install.ps1 | iex
# Optional env vars:
#   $env:ZIPR_VERSION     = "v0.2.1"  (defaults to latest release)
#   $env:ZIPR_INSTALL_DIR = "C:\path" (defaults to $env:LOCALAPPDATA\Programs\zipR)
#   $env:ZIPR_NO_SETUP    = "1"       (skip running 'zipr.exe setup')

& {
    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    $Repo = 'ARYAN007H/zipR'
    $Asset = 'zipr-x86_64-pc-windows-msvc.zip'
    $InstallDir = if ($env:ZIPR_INSTALL_DIR) {
        $env:ZIPR_INSTALL_DIR
    } else {
        Join-Path $env:LOCALAPPDATA 'Programs\zipR'
    }

    $BaseUrl = if ($env:ZIPR_VERSION) {
        "https://github.com/$Repo/releases/download/$($env:ZIPR_VERSION)"
    } else {
        "https://github.com/$Repo/releases/latest/download"
    }

    $TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("zipr-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

    try {
        $ZipPath = Join-Path $TmpDir $Asset
        $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'
        $UnpackDir = Join-Path $TmpDir 'unpacked'

        Write-Host "Downloading $Asset from $BaseUrl..."
        Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ZipPath -UseBasicParsing
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

        $ExpectedHash = $null
        foreach ($Line in Get-Content -Path $SumsPath) {
            if ($Line -match '^\s*([0-9a-fA-F]{64})\s+\*?\.?[\\/]?(.+?)\s*$') {
                if ($Matches[2] -eq $Asset) {
                    $ExpectedHash = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }

        if (-not $ExpectedHash) {
            throw "No SHA-256 entry for $Asset found in SHA256SUMS.txt"
        }

        $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 verification failed for $Asset (expected $ExpectedHash, got $ActualHash)"
        }
        Write-Host "SHA-256 verified ($ActualHash)."

        Expand-Archive -Path $ZipPath -DestinationPath $UnpackDir -Force

        $ZiprSrc = Get-ChildItem -Path $UnpackDir -Filter 'zipr.exe' -Recurse -File | Select-Object -First 1
        if (-not $ZiprSrc) {
            throw "zipr.exe not found inside $Asset"
        }
        $GuiSrc = Get-ChildItem -Path $UnpackDir -Filter 'zipr-gui.exe' -Recurse -File | Select-Object -First 1
        $IconSrc = Get-ChildItem -Path $UnpackDir -Filter 'zipr.ico' -Recurse -File | Select-Object -First 1

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        $ZiprDst = Join-Path $InstallDir 'zipr.exe'
        Copy-Item -Path $ZiprSrc.FullName -Destination $ZiprDst -Force

        $GuiDst = $null
        if ($GuiSrc) {
            $GuiDst = Join-Path $InstallDir 'zipr-gui.exe'
            Copy-Item -Path $GuiSrc.FullName -Destination $GuiDst -Force
        }

        $IconDst = $null
        if ($IconSrc) {
            $IconDst = Join-Path $InstallDir 'zipr.ico'
            Copy-Item -Path $IconSrc.FullName -Destination $IconDst -Force
        }

        if ($GuiDst) {
            $StartMenuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
            New-Item -ItemType Directory -Path $StartMenuDir -Force | Out-Null
            $ShortcutPath = Join-Path $StartMenuDir 'zipR.lnk'
            $Shell = New-Object -ComObject WScript.Shell
            $Shortcut = $Shell.CreateShortcut($ShortcutPath)
            $Shortcut.TargetPath = $GuiDst
            $Shortcut.WorkingDirectory = $InstallDir
            $Shortcut.Description = 'zipR — Parallel Archive Manager'
            $Shortcut.IconLocation = if ($IconDst) { "$IconDst,0" } else { "$GuiDst,0" }
            $Shortcut.Save()
            Write-Host "Created Start Menu shortcut: $ShortcutPath"
        }

        Write-Host "Installed zipR to $InstallDir"

        if ($env:ZIPR_NO_SETUP -ne '1') {
            & $ZiprDst setup
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "zipr.exe setup exited with code $LASTEXITCODE. You can retry with: `"$ZiprDst`" setup"
            }
        }

        & $ZiprDst --version
    } finally {
        if (Test-Path $TmpDir) {
            Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
