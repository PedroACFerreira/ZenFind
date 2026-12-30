<#
.SYNOPSIS
    Installs ZenFind (zf, zfd, zf-shim, zenfindd, zenfind-ui) for the current user.

.DESCRIPTION
    Next to an unpacked release .zip it installs those files, inside a source checkout it builds with
    Cargo, and anywhere else it downloads a GitHub release and checks its SHA-256.

.EXAMPLE
    irm https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.ps1 | iex

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File install.ps1 -StartAtLogon
#>
param(
    # Release to download, such as v0.9.1. The default is the latest.
    [string]$Version = '',
    # Start the background daemon now and whenever this user logs on.
    [switch]$StartAtLogon,
    # Leave out the desktop app.
    [switch]$NoGui,
    # Skip automatic fd.exe / fdfind.exe shims and coding-agent wiring.
    [switch]$NoWireAgents,
    # Disable automatic 24h GitHub Release background updates.
    [switch]$NoAutoUpdate,
    # Remove everything this script installed.
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
if ($args) { throw "Unknown option: $args" }
# Windows PowerShell 5.1 downloads many times slower while it draws a progress bar.
$ProgressPreference = 'SilentlyContinue'

$RepoSlug = 'PedroACFerreira/ZenFind'
$BinDir = Join-Path $env:USERPROFILE '.local\bin'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunName = 'ZenFind'

# A program that is running cannot be overwritten or deleted, but it can be renamed.
function Remove-Program([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        Remove-Item -LiteralPath $Path -Force
    } catch {
        Move-Item -LiteralPath $Path -Destination "$Path.$([guid]::NewGuid().ToString('N')).old" -Force
    }
}

function Remove-OldPrograms {
    if (Test-Path -LiteralPath $BinDir) {
        Get-ChildItem -LiteralPath $BinDir -File |
            Where-Object { $_.Name -match '^(zf|zfd|zf-shim|zenfindd|zenfind-ui)\.exe\.[0-9a-f]{32}\.old$' } |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

# Returns whether the daemon was running.
function Stop-Daemon {
    $zf = Join-Path $BinDir 'zf.exe'
    if (-not (Test-Path -LiteralPath $zf)) { return $false }
    $said = & $zf --stop-daemon | Out-String
    if ($said -match 'not running') { return $false }
    Get-Process -Name zenfindd -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq (Join-Path $BinDir 'zenfindd.exe') } |
        Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
    return $true
}

function Install-Programs([string]$From) {
    $names = @('zf', 'zenfindd')
    if (-not $NoGui) { $names += 'zenfind-ui' }
    foreach ($name in $names) {
        if (-not (Test-Path -LiteralPath (Join-Path $From "$name.exe"))) {
            throw "Missing expected program: $(Join-Path $From "$name.exe")"
        }
    }
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    foreach ($name in $names) {
        $to = Join-Path $BinDir "$name.exe"
        Remove-Program $to
        Copy-Item -LiteralPath (Join-Path $From "$name.exe") -Destination $to
    }
    # zf does the work of these two when started under their names, so they are links to it where the
    # drive allows that.
    $zf = Join-Path $BinDir 'zf.exe'
    foreach ($name in 'zfd', 'zf-shim') {
        $to = Join-Path $BinDir "$name.exe"
        Remove-Program $to
        try {
            New-Item -ItemType HardLink -Path $to -Target $zf | Out-Null
        } catch {
            Copy-Item -LiteralPath $zf -Destination $to
        }
    }
}

function Build-Programs([string]$Repo) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Building from source needs Rust (https://rustup.rs). To install a release instead, pass -Version.'
    }
    Write-Host 'Building ZenFind release binaries from local checkout...'
    $target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Repo 'target' }
    $build = @('build', '--release', '--locked', '--manifest-path', (Join-Path $Repo 'Cargo.toml'),
        '--target-dir', $target, '-p', 'zenfind-cli', '-p', 'zenfind-daemon', '--bin', 'zf', '--bin', 'zenfindd')
    if (-not $NoGui) { $build += @('-p', 'zenfind-ui', '--bin', 'zenfind-ui') }
    & cargo @build | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit code $LASTEXITCODE)" }
    $out = if ($env:CARGO_BUILD_TARGET) { Join-Path $target $env:CARGO_BUILD_TARGET } else { $target }
    return Join-Path $out 'release'
}

# Downloads, checks and unpacks a release into $Into. Returns the folder with the programs.
function Get-Release([string]$Into) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    # A 32-bit PowerShell sees its own architecture in the first variable and the real one in the second.
    $machine = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    $arch = switch ($machine) {
        'AMD64' { 'x86_64' }
        'ARM64' { 'aarch64' }
        default { throw "Unsupported architecture: $machine" }
    }
    $tag = $Version
    if (-not $tag) {
        if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
            $eff = & curl.exe -fsSLI --proto '=https' --tlsv1.2 -o NUL -w '%{url_effective}' "https://github.com/$RepoSlug/releases/latest" 2>$null
            if ($eff -match '/releases/tag/(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)') { $tag = $Matches[1] }
        }
        if (-not $tag) {
            $tag = (Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$RepoSlug/releases/latest").tag_name
        }
        if (-not $tag) { throw 'Could not determine the latest ZenFind release; pass -Version v0.9.1.' }
    } elseif (-not $tag.StartsWith('v')) {
        $tag = "v$tag"
    }
    if ($tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
        throw "Invalid ZenFind release tag: $tag"
    }
    $stage = "zenfind-$($tag.Substring(1))-$arch-pc-windows-msvc"
    $url = "https://github.com/$RepoSlug/releases/download/$tag"
    $zip = Join-Path $Into "$stage.zip"
    $sums = Join-Path $Into 'SHA256SUMS'
    Write-Host "Downloading $stage.zip..."
    Invoke-WebRequest -UseBasicParsing "$url/SHA256SUMS" -OutFile $sums
    $want = Get-Content -LiteralPath $sums |
        Where-Object { $_ -match "^([0-9a-fA-F]{64}) [ *]$([regex]::Escape("$stage.zip"))$" } |
        ForEach-Object { $_.Substring(0, 64) } |
        Select-Object -First 1
    if (-not $want) { throw "ZenFind $tag has no download for Windows on $arch." }
    Invoke-WebRequest -UseBasicParsing "$url/$stage.zip" -OutFile $zip
    $got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    if ($got -ne $want) { throw "SHA-256 mismatch for $stage.zip: expected $want, got $got" }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $intoFull = [IO.Path]::GetFullPath($Into)
    $intoPrefix = $intoFull.TrimEnd('\') + '\'
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($entry in $archive.Entries) {
            if ([string]::IsNullOrWhiteSpace($entry.FullName)) { continue }
            $entryDest = [IO.Path]::GetFullPath((Join-Path $intoFull $entry.FullName))
            if (-not $entryDest.StartsWith($intoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing to extract $stage.zip with unsafe path '$($entry.FullName)'"
            }
        }
    } finally {
        $archive.Dispose()
    }
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $intoFull)
    return Join-Path $Into $stage
}

# Prepends $BinDir to the user's PATH, leaving entries such as %USERPROFILE%\bin as they are.
function Add-ToUserPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $old = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $entries = @($old -split ';' | Where-Object { $_ })
        $known = @($entries | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
        if ($known -contains $BinDir) { return }
        $key.SetValue('Path', ((@($BinDir) + $entries) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally {
        $key.Close()
    }
    # Setting any variable this way tells running programs to read the new PATH.
    [Environment]::SetEnvironmentVariable('ZENFIND_INSTALL', $null, 'User')
    if (($env:Path -split ';') -notcontains $BinDir) { $env:Path = if ($env:Path) { "$BinDir;$env:Path" } else { $BinDir } }
    Write-Host "Added $BinDir to your PATH (new terminals pick it up)."
}

if ($Uninstall) {
    $zf = Join-Path $BinDir 'zf.exe'
    if (Test-Path -LiteralPath $zf) {
        try {
            & $zf --unwire-agents | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "zf --unwire-agents exited with code $LASTEXITCODE; check backup_manifest.tsv before deleting backups."
            }
        } catch {
            Write-Warning "Failed to run zf --unwire-agents: $_"
        }
    }
    Stop-Daemon | Out-Null
    Remove-ItemProperty -Path $RunKey -Name $RunName -ErrorAction SilentlyContinue
    foreach ($name in 'zf', 'zfd', 'zf-shim', 'zenfindd', 'zenfind-ui') {
        Remove-Program (Join-Path $BinDir "$name.exe")
    }
    Remove-OldPrograms
    if ($env:APPDATA) { Remove-Item -LiteralPath (Join-Path $env:APPDATA 'zenfind\autoupdate') -Force -ErrorAction SilentlyContinue }
    if ($env:LOCALAPPDATA) { Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA 'zenfind\autoupdate.stamp') -Force -ErrorAction SilentlyContinue }
    Write-Host "ZenFind uninstalled cleanly ($BinDir stays on your PATH, as other tools may use it)."
    return
}

$scratch = $null
try {
    # Empty when piped into iex.
    $here = $PSScriptRoot
    if (-not $Version -and $here -and (Test-Path -LiteralPath (Join-Path $here 'zf.exe'))) {
        $from = $here
    } elseif (-not $Version -and $here -and (Test-Path -LiteralPath (Join-Path $here '..\crates\zenfind-core'))) {
        $from = Build-Programs (Split-Path -Parent $here)
    } else {
        $scratch = Join-Path ([IO.Path]::GetTempPath()) "zenfind-install-$([guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $scratch | Out-Null
        $from = Get-Release $scratch
    }
    $wasRunning = Stop-Daemon
    Install-Programs $from
    Remove-OldPrograms
} finally {
    if ($scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue }
}

Add-ToUserPath
$zf = Join-Path $BinDir 'zf.exe'
if ($StartAtLogon) {
    # conhost --headless keeps a console window from flashing up at logon.
    if (-not (Test-Path $RunKey)) { New-Item -Path $RunKey | Out-Null }
    Set-ItemProperty -Path $RunKey -Name $RunName -Value "conhost.exe --headless `"$zf`" --daemon"
}
Write-Host "Installed ZenFind to $BinDir"
if ($StartAtLogon -or $wasRunning) {
    # Not into a pipe: the daemon would hold on to it, and this script would wait for it to end.
    & $zf --daemon
} else {
    Write-Host 'Start the background daemon with: zf --daemon (re-run with -StartAtLogon to start it at every logon)'
}
if (-not $NoWireAgents) {
    & $zf --audit-agents --fix | Out-Host
    $global:LASTEXITCODE = 0
}
if ($NoAutoUpdate) {
    & $zf --auto-update off | Out-Null
} else {
    & $zf --auto-update on | Out-Null
}
$global:LASTEXITCODE = 0
